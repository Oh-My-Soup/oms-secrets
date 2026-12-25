//! CLI (`oms secrets set|list|delete|rename|scan|status`) and slash (`/secrets`) command parsing
//! and structured execution (`[P1-26]`, `CS-34`, `CS-54`, `R19`).
//!
//! Secret values are NEVER accepted as positional CLI or slash command arguments so credentials
//! never leak into shell history, process lists, or command transcripts.

use std::fmt;

use oms_contracts::RelativeResourcePath;
use oms_platform_fs_safe::{
    ConfinedRoot, EntryKind, FsSafeError,
    walk::{DEFAULT_WALK_MAX_DEPTH, WalkConfig, walk_confined},
};
use serde::{Deserialize, Serialize};

use crate::{
    config::SecretsConfig,
    error::SecretsError,
    obfuscator::SecretObfuscator,
    scanner::{CredentialScanner, ScannerOptions, env::collect_env_secrets_from},
    store::{StoredSecretMeta, UserSecretStore},
    types::{SecretKind, SecretName, SecretValue, SecretsMode, masked_secret_preview},
};

/// Maximum files scanned during `oms secrets scan` (`CS-37`).
pub const MAX_SCAN_FILES: usize = 2_048;

/// Maximum bytes read per file during `oms secrets scan` (`1 MiB`, `CS-37`).
pub const MAX_SCAN_FILE_BYTES: usize = 1024 * 1024;

/// Maximum findings emitted by `oms secrets scan` (`CS-37`).
pub const MAX_SCAN_FINDINGS: usize = 512;

/// Canonical usage banner (deliberately generic so rejected arguments are never echoed).
pub const SECRETS_CLI_USAGE: &str = "Usage: oms secrets [list | set <name> [--stdin] [--description <text>] | delete <name> | rename <old> <new> | scan [path] [--env] [--no-entropy] | status]. Secret values are never accepted as command arguments.";

/// Parsed `oms secrets ...` or `/secrets ...` command.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum SecretsCommand {
    /// List stored `@s:<name>` metadata (never values).
    List,
    /// Save or update `@s:<name>` from masked terminal input or `--stdin` (value supplied out-of-band).
    Set {
        name: SecretName,
        from_stdin: bool,
        description: Option<String>,
    },
    /// Remove `@s:<name>` from the encrypted store.
    Delete { name: SecretName },
    /// Rename `@s:<old_name>` to `@s:<new_name>`.
    Rename {
        old_name: SecretName,
        new_name: SecretName,
    },
    /// Scan a confined project directory and/or environment snapshot for leaked credentials.
    Scan {
        target_path: Option<RelativeResourcePath>,
        include_env: bool,
        include_high_entropy: bool,
    },
    /// Show non-secret status summary (vault fingerprint, stored count, session mode).
    Status,
}

/// Optional execution context supplied to [`execute_secrets_command`] for `Scan` and `Status`.
pub struct SecretsCommandContext<'ctx> {
    /// Confined project workspace root used for `scan`.
    pub project_root: Option<&'ctx ConfinedRoot>,
    /// Active `.oms/secrets.yml` configuration (rules + allowlist).
    pub config: &'ctx SecretsConfig,
    /// Optional active session obfuscator for `/secrets status`.
    pub obfuscator: Option<&'ctx SecretObfuscator>,
    /// Optional environment snapshot used by `scan --env` (avoids ambient env coupling in tests).
    pub env_snapshot: Option<&'ctx [(String, String)]>,
}

impl fmt::Debug for SecretsCommandContext<'_> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretsCommandContext")
            .field("has_project_root", &self.project_root.is_some())
            .field("config_mode", &self.config.mode)
            .field("has_obfuscator", &self.obfuscator.is_some())
            .field("env_snapshot_len", &self.env_snapshot.map(<[_]>::len))
            .finish()
    }
}

/// One redacted finding produced by `oms secrets scan` (NEVER contains raw secret bytes).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretScanFinding {
    /// Source location (`relative/path` or `env:<VAR_NAME>`).
    pub location: String,
    /// 1-based line number for file findings (`None` for environment variable findings).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub line_number: Option<usize>,
    /// Secret classification.
    pub kind: SecretKind,
    /// Detector/rule name.
    pub rule_name: String,
    /// Safe masked preview (never contains the secret body).
    pub masked_preview: String,
}

/// Structured report returned by `oms secrets scan`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretScanReport {
    /// Number of regular files scanned.
    pub files_scanned: usize,
    /// Number of files skipped due to `.oms/secrets.yml` `allowlist.paths` or binary/size filters.
    pub files_skipped: usize,
    /// Whether scanning hit an explicit file or finding ceiling.
    pub truncated: bool,
    /// Redacted findings (never raw secrets).
    pub findings: Vec<SecretScanFinding>,
}

/// Structured non-secret status report returned by `oms secrets status` / `/secrets status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretsStatusReport {
    /// Active operational mode (`auto`, `on`, `off`).
    pub mode: SecretsMode,
    /// Number of encrypted `@s:<name>` secrets persisted in [`UserSecretStore`].
    pub stored_secret_count: usize,
    /// Number of reversible secrets tracked in the current session obfuscator (`0` if none).
    pub active_session_secret_count: usize,
    /// Non-reversible 16-character hex fingerprint of the store's active master key.
    pub vault_key_fingerprint: String,
    /// Number of declarative `.oms/secrets.yml` rules loaded.
    pub configured_rule_count: usize,
}

/// Structured, secret-free output returned by [`execute_secrets_command`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
pub enum SecretsCommandOutput {
    Listed {
        secrets: Vec<StoredSecretMeta>,
    },
    Saved {
        meta: StoredSecretMeta,
    },
    Deleted {
        name: SecretName,
        removed: bool,
    },
    Renamed {
        old_name: SecretName,
        meta: StoredSecretMeta,
    },
    Scanned {
        report: SecretScanReport,
    },
    Status {
        status: SecretsStatusReport,
    },
}

/// Parse `oms secrets <args...>` CLI arguments without ever accepting raw secret values.
///
/// Any unexpected positional argument on `set`/`add` is rejected WITHOUT echoing the rejected
/// argument in the error message (in case a user accidentally passed a credential on the CLI).
pub fn parse_cli_args<I, S>(args: I) -> Result<SecretsCommand, SecretsError>
where
    I: IntoIterator<Item = S>,
    S: AsRef<str>,
{
    let tokens: Vec<String> = args
        .into_iter()
        .map(|arg| arg.as_ref().to_owned())
        .collect();
    let Some(action) = tokens.first().map(String::as_str) else {
        return Ok(SecretsCommand::List);
    };
    let rest = tokens.get(1..).unwrap_or(&[]);

    match action {
        "list" | "ls" => {
            if !rest.is_empty() {
                return Err(SecretsError::InvalidCommand {
                    reason: SECRETS_CLI_USAGE.to_owned(),
                });
            }
            Ok(SecretsCommand::List)
        }
        "status" => {
            if !rest.is_empty() {
                return Err(SecretsError::InvalidCommand {
                    reason: SECRETS_CLI_USAGE.to_owned(),
                });
            }
            Ok(SecretsCommand::Status)
        }
        "set" | "add" => parse_set_args(rest),
        "delete" | "rm" | "remove" => {
            if rest.len() != 1 {
                return Err(SecretsError::InvalidCommand {
                    reason: SECRETS_CLI_USAGE.to_owned(),
                });
            }
            let Some(raw_name) = rest.first() else {
                return Err(SecretsError::InvalidCommand {
                    reason: SECRETS_CLI_USAGE.to_owned(),
                });
            };
            Ok(SecretsCommand::Delete {
                name: SecretName::normalize(raw_name)?,
            })
        }
        "rename" | "mv" => {
            if rest.len() != 2 {
                return Err(SecretsError::InvalidCommand {
                    reason: SECRETS_CLI_USAGE.to_owned(),
                });
            }
            let (Some(raw_old), Some(raw_new)) = (rest.first(), rest.get(1)) else {
                return Err(SecretsError::InvalidCommand {
                    reason: SECRETS_CLI_USAGE.to_owned(),
                });
            };
            Ok(SecretsCommand::Rename {
                old_name: SecretName::normalize(raw_old)?,
                new_name: SecretName::normalize(raw_new)?,
            })
        }
        "scan" => parse_scan_args(rest),
        _ => Err(SecretsError::InvalidCommand {
            reason: SECRETS_CLI_USAGE.to_owned(),
        }),
    }
}

/// Parse an interactive `/secrets [...]` slash command string.
///
/// Bare `/secrets` returns [`SecretsCommand::Status`]. Never echoes rejected arguments.
pub fn parse_slash_command(input: &str) -> Result<SecretsCommand, SecretsError> {
    let trimmed = input.trim();
    let without_prefix =
        trimmed
            .strip_prefix("/secrets")
            .ok_or_else(|| SecretsError::InvalidCommand {
                reason: "slash command must start with `/secrets`".to_owned(),
            })?;
    if !without_prefix.is_empty()
        && !without_prefix
            .chars()
            .next()
            .is_some_and(char::is_whitespace)
    {
        return Err(SecretsError::InvalidCommand {
            reason: "slash command must be `/secrets` followed by optional arguments".to_owned(),
        });
    }
    let parts: Vec<&str> = without_prefix.split_whitespace().collect();
    if parts.is_empty() {
        return Ok(SecretsCommand::Status);
    }
    parse_cli_args(parts)
}

/// Execute a parsed [`SecretsCommand`] against `store` and `ctx`.
///
/// For [`SecretsCommand::Set`], callers supply the secret out-of-band via `secret_input` (read
/// from masked TTY input or `--stdin`), failing closed if omitted.
pub fn execute_secrets_command(
    command: &SecretsCommand,
    store: &UserSecretStore,
    ctx: &SecretsCommandContext<'_>,
    secret_input: Option<SecretValue>,
) -> Result<SecretsCommandOutput, SecretsError> {
    match command {
        SecretsCommand::List => {
            let secrets = store.list_meta()?;
            Ok(SecretsCommandOutput::Listed { secrets })
        }
        SecretsCommand::Set {
            name,
            description,
            from_stdin: _,
        } => {
            let value = secret_input.ok_or_else(|| SecretsError::InvalidCommand {
                reason: "secret value must be supplied via masked terminal prompt or `--stdin`"
                    .to_owned(),
            })?;
            let meta = store.set(name, &value, description.as_deref())?;
            Ok(SecretsCommandOutput::Saved { meta })
        }
        SecretsCommand::Delete { name } => {
            let removed = store.delete(name)?;
            Ok(SecretsCommandOutput::Deleted {
                name: name.clone(),
                removed,
            })
        }
        SecretsCommand::Rename { old_name, new_name } => {
            let meta = store.rename(old_name, new_name)?;
            Ok(SecretsCommandOutput::Renamed {
                old_name: old_name.clone(),
                meta,
            })
        }
        SecretsCommand::Scan {
            target_path,
            include_env,
            include_high_entropy,
        } => {
            let report = run_confined_scan(
                ctx,
                target_path.as_ref(),
                *include_env,
                *include_high_entropy,
            )?;
            Ok(SecretsCommandOutput::Scanned { report })
        }
        SecretsCommand::Status => {
            let stored_secret_count = store.list_meta()?.len();
            let vault_key_fingerprint = store.key_fingerprint()?;
            let (mode, active_session_secret_count) = match ctx.obfuscator {
                Some(obfuscator) => (obfuscator.mode(), obfuscator.entry_count()),
                None => (ctx.config.mode, 0),
            };
            Ok(SecretsCommandOutput::Status {
                status: SecretsStatusReport {
                    mode,
                    stored_secret_count,
                    active_session_secret_count,
                    vault_key_fingerprint,
                    configured_rule_count: ctx.config.rules.len(),
                },
            })
        }
    }
}

fn parse_set_args(args: &[String]) -> Result<SecretsCommand, SecretsError> {
    let mut name: Option<SecretName> = None;
    let mut from_stdin = false;
    let mut description: Option<String> = None;
    let mut index = 0_usize;

    while let Some(token) = args.get(index) {
        match token.as_str() {
            "--stdin" => {
                from_stdin = true;
                index = index.saturating_add(1);
            }
            "--description" | "-d" => {
                let Some(desc_val) = args.get(index.saturating_add(1)) else {
                    return Err(SecretsError::InvalidCommand {
                        reason: SECRETS_CLI_USAGE.to_owned(),
                    });
                };
                description = Some(desc_val.clone());
                index = index.saturating_add(2);
            }
            flag if flag.starts_with('-') => {
                return Err(SecretsError::InvalidCommand {
                    reason: SECRETS_CLI_USAGE.to_owned(),
                });
            }
            raw_name => {
                if name.is_some() {
                    // Reject extra positional argument without echoing it (may be a secret!).
                    return Err(SecretsError::InvalidCommand {
                        reason: SECRETS_CLI_USAGE.to_owned(),
                    });
                }
                name = Some(SecretName::normalize(raw_name)?);
                index = index.saturating_add(1);
            }
        }
    }

    let Some(secret_name) = name else {
        return Err(SecretsError::InvalidCommand {
            reason: SECRETS_CLI_USAGE.to_owned(),
        });
    };

    Ok(SecretsCommand::Set {
        name: secret_name,
        from_stdin,
        description,
    })
}

fn parse_scan_args(args: &[String]) -> Result<SecretsCommand, SecretsError> {
    let mut target_path: Option<RelativeResourcePath> = None;
    let mut include_env = false;
    let mut include_high_entropy = true;

    for token in args {
        match token.as_str() {
            "--env" => include_env = true,
            "--no-entropy" => include_high_entropy = false,
            flag if flag.starts_with('-') => {
                return Err(SecretsError::InvalidCommand {
                    reason: SECRETS_CLI_USAGE.to_owned(),
                });
            }
            raw_path => {
                if target_path.is_some() {
                    return Err(SecretsError::InvalidCommand {
                        reason: SECRETS_CLI_USAGE.to_owned(),
                    });
                }
                target_path = Some(RelativeResourcePath::parse(raw_path)?);
            }
        }
    }

    Ok(SecretsCommand::Scan {
        target_path,
        include_env,
        include_high_entropy,
    })
}

fn run_confined_scan(
    ctx: &SecretsCommandContext<'_>,
    target_path: Option<&RelativeResourcePath>,
    include_env: bool,
    include_high_entropy: bool,
) -> Result<SecretScanReport, SecretsError> {
    let scanner = CredentialScanner::new(
        ScannerOptions {
            builtin_patterns: ctx.config.scan_builtin_patterns,
            high_entropy_tokens: include_high_entropy && ctx.config.scan_high_entropy_env,
        },
        ctx.config.rules.clone(),
        ctx.config.allowlist.clone(),
    );

    let mut state = ScanAccumulator::default();

    if include_env {
        let env_candidates = match ctx.env_snapshot {
            Some(snapshot) => collect_env_secrets_from(
                snapshot
                    .iter()
                    .map(|(key, val)| (key.as_str(), val.as_str())),
                &ctx.config.allowlist,
                include_high_entropy && ctx.config.scan_high_entropy_env,
            )?,
            None => collect_env_secrets_from(
                std::env::vars(),
                &ctx.config.allowlist,
                include_high_entropy && ctx.config.scan_high_entropy_env,
            )?,
        };
        for candidate in env_candidates {
            if state.findings.len() >= MAX_SCAN_FINDINGS {
                state.truncated = true;
                state.findings_exhausted = true;
                break;
            }
            state.findings.push(SecretScanFinding {
                location: format!("env:{}", candidate.env_var),
                line_number: None,
                kind: candidate.kind,
                rule_name: "env_scanner".to_owned(),
                masked_preview: masked_secret_preview(candidate.value.expose_secret()),
            });
        }
    }

    if let Some(root) = ctx.project_root {
        if !state.findings_exhausted {
            let target_filter = target_path
                .map(RelativeResourcePath::as_str)
                .filter(|path| !path.is_empty());

            if let Some(target) = target_filter {
                scan_confined_target(root, target, ctx, &scanner, &mut state)?;
            } else {
                scan_confined_root(root, ctx, &scanner, &mut state)?;
            }
        }
    }

    Ok(SecretScanReport {
        files_scanned: state.files_scanned,
        files_skipped: state.files_skipped,
        truncated: state.truncated,
        findings: state.findings,
    })
}

#[derive(Default)]
struct ScanAccumulator {
    findings: Vec<SecretScanFinding>,
    files_scanned: usize,
    files_skipped: usize,
    truncated: bool,
    findings_exhausted: bool,
}

fn scan_confined_root(
    root: &ConfinedRoot,
    ctx: &SecretsCommandContext<'_>,
    scanner: &CredentialScanner,
    state: &mut ScanAccumulator,
) -> Result<(), SecretsError> {
    let walk_cfg = WalkConfig {
        max_entries: MAX_SCAN_FILES,
        include_hidden: true,
        exclude_patterns: vec![
            ".git".to_owned(),
            ".git/**".to_owned(),
            "target".to_owned(),
            "target/**".to_owned(),
            "node_modules".to_owned(),
            "node_modules/**".to_owned(),
        ],
        respect_gitignore_names: false,
        ..WalkConfig::default()
    };

    let walk = walk_confined(root, &walk_cfg)?;
    if walk.truncated {
        state.truncated = true;
    }

    for entry in walk.entries {
        if state.findings_exhausted {
            break;
        }
        if entry.file_type != EntryKind::File {
            continue;
        }
        if !scan_single_confined_file(root, &entry.rel_path, ctx, scanner, state)? {
            break;
        }
    }
    Ok(())
}

fn scan_confined_target(
    root: &ConfinedRoot,
    target: &str,
    ctx: &SecretsCommandContext<'_>,
    scanner: &CredentialScanner,
    state: &mut ScanAccumulator,
) -> Result<(), SecretsError> {
    let stat = root.stat_entry(target)?;
    match stat.kind {
        EntryKind::File => {
            let _ = scan_single_confined_file(root, target, ctx, scanner, state)?;
            Ok(())
        }
        EntryKind::Symlink => Err(SecretsError::FsSafe(FsSafeError::SymlinkBlocked {
            path: target.to_owned(),
        })),
        EntryKind::Other => {
            state.files_skipped = state.files_skipped.saturating_add(1);
            Ok(())
        }
        EntryKind::Directory => {
            let entry_budget = MAX_SCAN_FILES.saturating_mul(16);
            let mut entries_visited = 0_usize;
            let mut stack: Vec<(String, usize)> = vec![(target.to_owned(), 0_usize)];

            while let Some((dir_rel, depth)) = stack.pop() {
                if state.findings_exhausted {
                    break;
                }
                let listing =
                    root.list_dir_page_bounded(&dir_rel, MAX_SCAN_FILES.saturating_add(1))?;
                if listing.truncated {
                    state.truncated = true;
                }

                let mut subdirs: Vec<(String, usize)> = Vec::new();
                for child in listing.entries {
                    entries_visited = entries_visited.saturating_add(1);
                    if entries_visited > entry_budget {
                        state.truncated = true;
                        return Ok(());
                    }
                    let child_rel = format!("{dir_rel}/{}", child.name);
                    match child.kind {
                        EntryKind::File => {
                            if !scan_single_confined_file(root, &child_rel, ctx, scanner, state)? {
                                return Ok(());
                            }
                            if state.findings_exhausted {
                                return Ok(());
                            }
                        }
                        EntryKind::Directory => {
                            if matches!(child.name.as_str(), ".git" | "node_modules") {
                                continue;
                            }
                            let next_depth = depth.saturating_add(1);
                            if next_depth > DEFAULT_WALK_MAX_DEPTH {
                                state.truncated = true;
                                continue;
                            }
                            subdirs.push((child_rel, next_depth));
                        }
                        EntryKind::Symlink | EntryKind::Other => {}
                    }
                }
                for subdir in subdirs.into_iter().rev() {
                    stack.push(subdir);
                }
            }
            Ok(())
        }
    }
}

/// Scan a single regular file at `rel_path` beneath `root`.
///
/// Returns `Ok(false)` when [`MAX_SCAN_FILES`] has been reached and scanning should halt.
fn scan_single_confined_file(
    root: &ConfinedRoot,
    rel_path: &str,
    ctx: &SecretsCommandContext<'_>,
    scanner: &CredentialScanner,
    state: &mut ScanAccumulator,
) -> Result<bool, SecretsError> {
    if ctx.config.allowlist.is_path_allowed(rel_path) {
        state.files_skipped = state.files_skipped.saturating_add(1);
        return Ok(true);
    }
    if state.files_scanned >= MAX_SCAN_FILES {
        state.truncated = true;
        return Ok(false);
    }

    let Ok(bounded) = root.read_file_bounded(rel_path, MAX_SCAN_FILE_BYTES) else {
        state.files_skipped = state.files_skipped.saturating_add(1);
        return Ok(true);
    };
    if bounded.bytes.contains(&0) {
        // Skip binary files.
        state.files_skipped = state.files_skipped.saturating_add(1);
        return Ok(true);
    }
    let file_truncated = bounded.truncated;
    let text = match String::from_utf8(bounded.bytes) {
        Ok(valid) => valid,
        Err(utf8_err) if file_truncated && utf8_err.utf8_error().error_len().is_none() => {
            let valid_up_to = utf8_err.utf8_error().valid_up_to();
            let mut raw = utf8_err.into_bytes();
            raw.truncate(valid_up_to);
            let Ok(valid) = String::from_utf8(raw) else {
                state.files_skipped = state.files_skipped.saturating_add(1);
                return Ok(true);
            };
            valid
        }
        Err(_) => {
            state.files_skipped = state.files_skipped.saturating_add(1);
            return Ok(true);
        }
    };

    if file_truncated {
        state.truncated = true;
    }

    state.files_scanned = state.files_scanned.saturating_add(1);
    let spans = scanner.scan_text(&text)?;
    for span in spans {
        if state.findings.len() >= MAX_SCAN_FINDINGS {
            state.truncated = true;
            state.findings_exhausted = true;
            break;
        }
        let line_number = byte_offset_to_line_number(&text, span.start);
        state.findings.push(SecretScanFinding {
            location: rel_path.to_owned(),
            line_number: Some(line_number),
            kind: span.kind,
            rule_name: span.rule_name,
            masked_preview: span.masked_preview,
        });
    }
    Ok(true)
}

fn byte_offset_to_line_number(text: &str, offset: usize) -> usize {
    let prefix = text.get(..offset).unwrap_or(text);
    prefix
        .bytes()
        .filter(|&byte| byte == b'\n')
        .count()
        .saturating_add(1)
}
