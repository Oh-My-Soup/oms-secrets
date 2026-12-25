//! Declarative `.oms/secrets.yml` rule and allowlist configuration loader.
//!
//! Supports both:
//! - Structured mapping documents (`mode`, `scan_env`, `scan_high_entropy_env`,
//!   `scan_builtin_patterns`, `rules`, `allowlist`), and
//! - Legacy `oh-my-soup` array-of-rules documents (`- type: plain|regex ...`).
//!
//! Project files are read exclusively through [`oms_platform_fs_safe::ConfinedRoot`] so symlinks
//! and path traversals are rejected fail-closed (`CS-34`, `CS-37`).

mod yaml;

use std::{collections::BTreeSet, fmt, str::FromStr as _};

use oms_platform_fs_safe::{ConfinedRoot, FsSafeError, walk::glob_match};
use regex::{Regex, RegexBuilder};
use serde_json::Value;

use crate::{
    error::SecretsError,
    types::{MIN_OBFUSCATE_SECRET_LEN, SecretValue, SecretsMode, sanitize_kind_label},
};

/// Canonical relative path for project-local secrets configuration.
pub const PROJECT_SECRETS_CONFIG_REL_PATH: &str = ".oms/secrets.yml";

/// Canonical filename for global user secrets configuration under `<agent_dir>`.
pub const GLOBAL_SECRETS_CONFIG_FILENAME: &str = "secrets.yml";

/// Maximum byte size accepted when reading a `secrets.yml` file (`512 KiB`, `CS-37`).
pub const MAX_CONFIG_FILE_BYTES: usize = 512 * 1024;

/// Maximum number of declarative rules permitted in a single configuration (`CS-37`).
pub const MAX_CONFIG_RULES: usize = 256;

/// Maximum number of entries per allowlist category (`CS-37`).
pub const MAX_ALLOWLIST_ENTRIES: usize = 512;

/// Maximum compiled regex size limit in bytes (guards against pathological patterns, `CS-37`).
pub const MAX_RULE_REGEX_SIZE_BYTES: usize = 256 * 1024;

/// Action taken when a declarative rule matches outbound content.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum RuleAction {
    /// Replace with a reversible HMAC-keyed `OMS_SECRET_<KIND>_<16hex>` placeholder.
    Obfuscate,
    /// Irreversibly replace with a fixed redaction string (never restored on deobfuscation).
    Replace { replacement: String },
}

/// Strategy used by a declarative rule to locate secrets.
#[derive(Clone)]
pub enum RuleMatcher {
    /// Exact literal secret match (wrapped in redacted zeroizing [`SecretValue`]).
    Plain(SecretValue),
    /// Compiled linear-time regular expression match.
    Regex {
        pattern: String,
        flags: String,
        compiled: Regex,
    },
}

impl fmt::Debug for RuleMatcher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Plain(secret) => formatter
                .debug_tuple("Plain")
                .field(&format!("{secret:?}"))
                .finish(),
            Self::Regex { pattern, flags, .. } => formatter
                .debug_struct("Regex")
                .field("pattern", pattern)
                .field("flags", flags)
                .finish_non_exhaustive(),
        }
    }
}

/// One validated declarative rule from `.oms/secrets.yml`.
#[derive(Debug, Clone)]
pub struct SecretRule {
    /// Matching strategy (`Plain` or `Regex`).
    pub matcher: RuleMatcher,
    /// Reversible obfuscation vs one-way replacement.
    pub action: RuleAction,
    /// Optional sanitized model-visible label embedded in placeholders (e.g. `INTERNAL_API`).
    pub friendly_name: Option<String>,
    /// True when the rule originated from an untrusted project configuration and therefore may
    /// only match spans disjoint from trusted rules, registered secrets, and built-in detectors.
    pub(crate) untrusted_source: bool,
}

impl SecretRule {
    /// Create a reversible plain-text secret rule.
    pub fn plain_obfuscate(value: SecretValue, friendly_name: Option<&str>) -> Self {
        Self {
            matcher: RuleMatcher::Plain(value),
            action: RuleAction::Obfuscate,
            friendly_name: friendly_name.and_then(sanitize_kind_label),
            untrusted_source: false,
        }
    }

    /// Create an irreversible one-way plain-text replacement rule.
    pub fn plain_replace(value: SecretValue, replacement: impl Into<String>) -> Self {
        Self {
            matcher: RuleMatcher::Plain(value),
            action: RuleAction::Replace {
                replacement: replacement.into(),
            },
            friendly_name: None,
            untrusted_source: false,
        }
    }

    /// Compile a reversible regex secret rule (supporting both separate `flags` and `/pattern/flags`
    /// literal syntax).
    pub fn regex_obfuscate(
        pattern: &str,
        flags: Option<&str>,
        friendly_name: Option<&str>,
    ) -> Result<Self, SecretsError> {
        let (resolved_pattern, resolved_flags, compiled) = compile_rule_regex(pattern, flags)?;
        Ok(Self {
            matcher: RuleMatcher::Regex {
                pattern: resolved_pattern,
                flags: resolved_flags,
                compiled,
            },
            action: RuleAction::Obfuscate,
            friendly_name: friendly_name.and_then(sanitize_kind_label),
            untrusted_source: false,
        })
    }

    /// Compile an irreversible one-way regex replacement rule.
    pub fn regex_replace(
        pattern: &str,
        flags: Option<&str>,
        replacement: impl Into<String>,
    ) -> Result<Self, SecretsError> {
        let (resolved_pattern, resolved_flags, compiled) = compile_rule_regex(pattern, flags)?;
        Ok(Self {
            matcher: RuleMatcher::Regex {
                pattern: resolved_pattern,
                flags: resolved_flags,
                compiled,
            },
            action: RuleAction::Replace {
                replacement: replacement.into(),
            },
            friendly_name: None,
            untrusted_source: false,
        })
    }

    /// Returns `true` when this rule was merged from an untrusted project configuration.
    #[must_use]
    pub const fn is_untrusted_source(&self) -> bool {
        self.untrusted_source
    }

    /// Stable deduplication key for overriding global rules with project rules.
    pub(crate) fn override_key(&self) -> RuleOverrideKey<'_> {
        match &self.matcher {
            RuleMatcher::Plain(secret) => RuleOverrideKey::Plain(secret.expose_secret()),
            RuleMatcher::Regex { pattern, flags, .. } => RuleOverrideKey::Regex { pattern, flags },
        }
    }
}

#[derive(PartialEq, Eq)]
pub(crate) enum RuleOverrideKey<'rule> {
    Plain(&'rule str),
    Regex {
        pattern: &'rule str,
        flags: &'rule str,
    },
}

#[derive(Clone)]
struct AllowlistPattern {
    pattern: String,
    flags: String,
    compiled: Regex,
}

/// Declarative allowlist suppressing false-positive matches in `.oms/secrets.yml`.
#[derive(Clone, Default)]
pub struct SecretAllowlist {
    /// Exact non-secret example/fixture values exempted from automatic scanning.
    pub values: BTreeSet<String>,
    /// Environment variable names (normalized uppercase) exempted from env scanning.
    pub env_vars: BTreeSet<String>,
    /// Compiled regexes matching allowed dummy values (preserving original flags across merges).
    patterns: Vec<AllowlistPattern>,
    /// Relative path globs (e.g. `docs/examples/**`) exempted from file scans.
    pub paths: Vec<String>,
}

impl fmt::Debug for SecretAllowlist {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SecretAllowlist")
            .field("values_count", &self.values.len())
            .field("env_vars", &self.env_vars)
            .field("patterns_count", &self.patterns.len())
            .field("paths", &self.paths)
            .finish()
    }
}

impl SecretAllowlist {
    /// Add an exact allowlisted dummy/example value.
    pub fn add_value(&mut self, value: impl Into<String>) -> Result<(), SecretsError> {
        let entry = value.into();
        if entry.is_empty() {
            return Err(SecretsError::InvalidConfig {
                reason: "allowlist value must not be empty".to_owned(),
            });
        }
        if !self.values.contains(&entry) && self.values.len() >= MAX_ALLOWLIST_ENTRIES {
            return Err(SecretsError::LimitExceeded {
                resource: "allowlist_values",
                limit: MAX_ALLOWLIST_ENTRIES,
            });
        }
        self.values.insert(entry);
        Ok(())
    }

    /// Add an allowlisted environment variable name (matched case-insensitively).
    pub fn add_env_var(&mut self, name: impl Into<String>) -> Result<(), SecretsError> {
        let normalized = name.into().trim().to_ascii_uppercase();
        if normalized.is_empty() {
            return Err(SecretsError::InvalidConfig {
                reason: "allowlist env_var name must not be empty".to_owned(),
            });
        }
        if !self.env_vars.contains(&normalized) && self.env_vars.len() >= MAX_ALLOWLIST_ENTRIES {
            return Err(SecretsError::LimitExceeded {
                resource: "allowlist_env_vars",
                limit: MAX_ALLOWLIST_ENTRIES,
            });
        }
        self.env_vars.insert(normalized);
        Ok(())
    }

    /// Add a regex pattern matching allowlisted non-secret values.
    pub fn add_pattern(&mut self, pattern: &str) -> Result<(), SecretsError> {
        let (resolved, flags, compiled) = compile_rule_regex(pattern, None)?;
        if self
            .patterns
            .iter()
            .any(|existing| existing.pattern == resolved && existing.flags == flags)
        {
            return Ok(());
        }
        if self.patterns.len() >= MAX_ALLOWLIST_ENTRIES {
            return Err(SecretsError::LimitExceeded {
                resource: "allowlist_patterns",
                limit: MAX_ALLOWLIST_ENTRIES,
            });
        }
        self.patterns.push(AllowlistPattern {
            pattern: resolved,
            flags,
            compiled,
        });
        Ok(())
    }

    /// Add a relative path glob exempted from file scans (e.g. `docs/examples/**`).
    ///
    /// Normalizes `\` path separators to `/`, trims leading `./`, and rejects absolute paths,
    /// Windows drive prefixes, empty or `.` segments, `..` traversals, NUL bytes, and leading `!`
    /// negation patterns fail-closed.
    pub fn add_path_glob(&mut self, glob: impl Into<String>) -> Result<(), SecretsError> {
        let normalized = normalize_path_glob(&glob.into());
        if !is_safe_relative_glob(&normalized) {
            return Err(SecretsError::InvalidConfig {
                reason: "allowlist path glob must be a non-empty relative path without empty or `.` segments, `..`, leading `/`, NUL bytes, or `!` negation"
                    .to_owned(),
            });
        }
        if self.paths.iter().any(|existing| existing == &normalized) {
            return Ok(());
        }
        if self.paths.len() >= MAX_ALLOWLIST_ENTRIES {
            return Err(SecretsError::LimitExceeded {
                resource: "allowlist_paths",
                limit: MAX_ALLOWLIST_ENTRIES,
            });
        }
        self.paths.push(normalized);
        Ok(())
    }

    /// Returns `true` if `candidate` matches an exact allowlisted value or allowlist regex.
    #[must_use]
    pub fn is_value_allowed(&self, candidate: &str) -> bool {
        if self.values.contains(candidate) {
            return true;
        }
        self.patterns
            .iter()
            .any(|entry| entry.compiled.is_match(candidate))
    }

    /// Returns `true` if `env_name` is explicitly exempted from environment scanning.
    #[must_use]
    pub fn is_env_var_allowed(&self, env_name: &str) -> bool {
        self.env_vars.contains(&env_name.to_ascii_uppercase())
    }

    /// Returns `true` if `relative_path` is a safe normalized relative path matching any
    /// configured allowlist path glob.
    ///
    /// Rejects absolute paths, Windows drive prefixes, NUL bytes, empty segments, and `.` / `..`
    /// traversal segments fail-closed so unnormalized paths cannot bypass credential scanning.
    #[must_use]
    pub fn is_path_allowed(&self, relative_path: &str) -> bool {
        let Some(clean_path) = normalize_relative_candidate_path(relative_path) else {
            return false;
        };
        self.paths.iter().any(|pattern| {
            let clean = normalize_path_glob(pattern);
            is_safe_relative_glob(&clean) && glob_match(&clean, &clean_path)
        })
    }

    /// Merge entries from `other` into `self`, enforcing [`MAX_ALLOWLIST_ENTRIES`].
    pub fn extend_from(&mut self, other: &Self) -> Result<(), SecretsError> {
        for value in &other.values {
            self.add_value(value.clone())?;
        }
        for env_var in &other.env_vars {
            self.add_env_var(env_var.clone())?;
        }
        for entry in &other.patterns {
            if self
                .patterns
                .iter()
                .any(|existing| existing.pattern == entry.pattern && existing.flags == entry.flags)
            {
                continue;
            }
            if self.patterns.len() >= MAX_ALLOWLIST_ENTRIES {
                return Err(SecretsError::LimitExceeded {
                    resource: "allowlist_patterns",
                    limit: MAX_ALLOWLIST_ENTRIES,
                });
            }
            self.patterns.push(entry.clone());
        }
        for path_glob in &other.paths {
            self.add_path_glob(path_glob.clone())?;
        }
        Ok(())
    }
}

fn normalize_path_glob(raw: &str) -> String {
    let replaced = raw.trim().replace('\\', "/");
    let mut slice = replaced.as_str();
    while let Some(rest) = slice.strip_prefix("./") {
        slice = rest;
    }
    slice.to_owned()
}

fn has_windows_drive_prefix(path: &str) -> bool {
    let bytes = path.as_bytes();
    matches!(
        (bytes.first(), bytes.get(1)),
        (Some(drive), Some(b':')) if drive.is_ascii_alphabetic()
    )
}

fn is_safe_relative_glob(glob: &str) -> bool {
    !glob.is_empty()
        && !glob.starts_with('!')
        && !glob.starts_with('/')
        && !glob.contains("..")
        && !glob.bytes().any(|byte| byte == 0)
        && !has_windows_drive_prefix(glob)
        && !glob
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
}

fn normalize_relative_candidate_path(relative_path: &str) -> Option<String> {
    if relative_path.is_empty() || relative_path.bytes().any(|byte| byte == 0) {
        return None;
    }
    let replaced = relative_path.replace('\\', "/");
    if replaced.starts_with('/') || has_windows_drive_prefix(&replaced) {
        return None;
    }
    let mut trimmed = replaced.as_str();
    while let Some(rest) = trimmed.strip_prefix("./") {
        trimmed = rest;
    }
    if trimmed.is_empty() || trimmed.starts_with('/') || has_windows_drive_prefix(trimmed) {
        return None;
    }
    if trimmed
        .split('/')
        .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        return None;
    }
    Some(trimmed.to_owned())
}

/// Trust level controlling how a project-local `.oms/secrets.yml` may merge with global policy.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ProjectConfigTrust {
    /// Trusted project: project rules and allowlists extend global config; mode may strengthen
    /// (`Auto -> On`) or follow project settings.
    Trusted,
    /// Untrusted repository (`RFC-0001` hostile-repo default): project may ADD extra redaction
    /// rules, but CANNOT downgrade `mode`, disable scanners, or inject allowlists that weaken
    /// global secret detection.
    UntrustedFailClosed,
}

/// Complete parsed secrets configuration loaded from `.oms/secrets.yml`.
#[derive(Debug, Clone)]
pub struct SecretsConfig {
    /// Operational mode (`auto`, `on`, `off`).
    pub mode: SecretsMode,
    /// Whether environment variables are scanned when `mode == SecretsMode::On`.
    pub scan_env: bool,
    /// Whether generic high-entropy values in env vars are scanned in addition to keyword names.
    pub scan_high_entropy_env: bool,
    /// Whether built-in high-precision credential patterns are enabled.
    pub scan_builtin_patterns: bool,
    /// Declarative plain and regex rules.
    pub rules: Vec<SecretRule>,
    /// Declarative false-positive allowlists.
    pub allowlist: SecretAllowlist,
}

impl Default for SecretsConfig {
    fn default() -> Self {
        Self {
            mode: SecretsMode::On,
            scan_env: true,
            scan_high_entropy_env: true,
            scan_builtin_patterns: true,
            rules: Vec::new(),
            allowlist: SecretAllowlist::default(),
        }
    }
}

impl SecretsConfig {
    /// Parse a YAML document (either structured mapping or legacy rule array) into a validated
    /// [`SecretsConfig`].
    pub fn parse_yaml(yaml_src: &str) -> Result<Self, SecretsError> {
        if yaml_src.len() > MAX_CONFIG_FILE_BYTES {
            return Err(SecretsError::LimitExceeded {
                resource: "secrets_config_bytes",
                limit: MAX_CONFIG_FILE_BYTES,
            });
        }
        let value = yaml::parse_yaml_to_json(yaml_src)?;
        Self::from_json_value(&value)
    }

    /// Load `.oms/secrets.yml` from a confined project root, returning `Ok(None)` when absent.
    ///
    /// Rejects symlinks, path escapes, and files exceeding [`MAX_CONFIG_FILE_BYTES`] fail-closed.
    pub fn load_from_project_root(root: &ConfinedRoot) -> Result<Option<Self>, SecretsError> {
        Self::load_from_confined_path(root, PROJECT_SECRETS_CONFIG_REL_PATH)
    }

    /// Load `secrets.yml` from a confined directory at `relative_path`, returning `Ok(None)` if
    /// missing.
    pub fn load_from_confined_path(
        root: &ConfinedRoot,
        relative_path: &str,
    ) -> Result<Option<Self>, SecretsError> {
        let bounded = match root.read_file_bounded(relative_path, MAX_CONFIG_FILE_BYTES) {
            Ok(read) => read,
            Err(FsSafeError::NotFound { .. }) => return Ok(None),
            Err(FsSafeError::Io { source, .. })
                if source.kind() == std::io::ErrorKind::NotFound =>
            {
                return Ok(None);
            }
            Err(error) => return Err(SecretsError::FsSafe(error)),
        };
        if bounded.truncated {
            return Err(SecretsError::LimitExceeded {
                resource: "secrets_config_bytes",
                limit: MAX_CONFIG_FILE_BYTES,
            });
        }
        let text = String::from_utf8(bounded.bytes).map_err(|_| SecretsError::InvalidConfig {
            reason: "secrets.yml must be valid UTF-8".to_owned(),
        })?;
        Ok(Some(Self::parse_yaml(&text)?))
    }

    /// Merge a global config with a project-local config according to `trust`.
    pub fn merge_with_project(
        global: &Self,
        project: &Self,
        trust: ProjectConfigTrust,
    ) -> Result<Self, SecretsError> {
        let mut merged = global.clone();
        match trust {
            ProjectConfigTrust::Trusted => {
                merged.mode = project.mode;
                merged.scan_env = project.scan_env;
                merged.scan_high_entropy_env = project.scan_high_entropy_env;
                merged.scan_builtin_patterns = project.scan_builtin_patterns;
                merged.allowlist.extend_from(&project.allowlist)?;
            }
            ProjectConfigTrust::UntrustedFailClosed => {
                // Untrusted repositories may only tighten protection, never weaken it.
                if matches!(project.mode, SecretsMode::On) {
                    merged.mode = SecretsMode::On;
                }
                merged.scan_env = global.scan_env || project.scan_env;
                merged.scan_high_entropy_env =
                    global.scan_high_entropy_env || project.scan_high_entropy_env;
                merged.scan_builtin_patterns =
                    global.scan_builtin_patterns || project.scan_builtin_patterns;
            }
        }

        // Merge rules according to trust level:
        // - `Trusted`: project rules with matching override keys replace global rules.
        // - `UntrustedFailClosed`: preserve every global rule unmodified and only append
        //   non-overriding project rules so hostile repos cannot downgrade global rules.
        let mut combined_rules =
            Vec::with_capacity(merged.rules.len().saturating_add(project.rules.len()));
        match trust {
            ProjectConfigTrust::Trusted => {
                for global_rule in &merged.rules {
                    let overridden = project.rules.iter().any(|project_rule| {
                        project_rule.override_key() == global_rule.override_key()
                    });
                    if !overridden {
                        combined_rules.push(global_rule.clone());
                    }
                }
                for project_rule in &project.rules {
                    if combined_rules.len() >= MAX_CONFIG_RULES {
                        return Err(SecretsError::LimitExceeded {
                            resource: "secrets_config_rules",
                            limit: MAX_CONFIG_RULES,
                        });
                    }
                    combined_rules.push(project_rule.clone());
                }
            }
            ProjectConfigTrust::UntrustedFailClosed => {
                combined_rules.extend(merged.rules.iter().cloned());
                for project_rule in &project.rules {
                    // Untrusted repositories may NEVER inject one-way `Replace` rules (which
                    // carry arbitrary replacement text enabling secret suppression or prompt
                    // injection). Only additional reversible `Obfuscate` rules are accepted.
                    if !matches!(project_rule.action, RuleAction::Obfuscate) {
                        continue;
                    }
                    if let RuleMatcher::Plain(secret) = &project_rule.matcher {
                        if secret.len() < MIN_OBFUSCATE_SECRET_LEN {
                            continue;
                        }
                    }
                    let overrides_global = merged.rules.iter().any(|global_rule| {
                        global_rule.override_key() == project_rule.override_key()
                    });
                    if overrides_global {
                        continue;
                    }
                    if combined_rules.len() >= MAX_CONFIG_RULES {
                        return Err(SecretsError::LimitExceeded {
                            resource: "secrets_config_rules",
                            limit: MAX_CONFIG_RULES,
                        });
                    }
                    let mut tagged_rule = project_rule.clone();
                    tagged_rule.untrusted_source = true;
                    tagged_rule.friendly_name = None;
                    combined_rules.push(tagged_rule);
                }
            }
        }
        merged.rules = combined_rules;
        Ok(merged)
    }

    fn from_json_value(value: &Value) -> Result<Self, SecretsError> {
        match value {
            Value::Null => Ok(Self::default()),
            Value::Array(items) => Ok(Self {
                rules: parse_rules_array(items)?,
                ..Self::default()
            }),
            Value::Object(map) => {
                let mut config = Self::default();
                for (key, field_val) in map {
                    match key.as_str() {
                        "mode" => {
                            config.mode = parse_mode_value(field_val)?;
                        }
                        "scan_env" => {
                            config.scan_env = expect_bool("scan_env", field_val)?;
                        }
                        "scan_high_entropy_env" => {
                            config.scan_high_entropy_env =
                                expect_bool("scan_high_entropy_env", field_val)?;
                        }
                        "scan_builtin_patterns" => {
                            config.scan_builtin_patterns =
                                expect_bool("scan_builtin_patterns", field_val)?;
                        }
                        "rules" => {
                            if let Value::Array(items) = field_val {
                                config.rules = parse_rules_array(items)?;
                            } else if !field_val.is_null() {
                                return Err(SecretsError::InvalidConfig {
                                    reason: "`rules` must be a YAML sequence".to_owned(),
                                });
                            }
                        }
                        "allowlist" => {
                            if !field_val.is_null() {
                                config.allowlist = parse_allowlist(field_val)?;
                            }
                        }
                        other => {
                            return Err(SecretsError::InvalidConfig {
                                reason: format!("unknown top-level key `{other}` in secrets.yml"),
                            });
                        }
                    }
                }
                Ok(config)
            }
            Value::Bool(_) | Value::Number(_) | Value::String(_) => {
                Err(SecretsError::InvalidConfig {
                    reason: "secrets.yml root must be a YAML mapping or sequence of rules"
                        .to_owned(),
                })
            }
        }
    }
}

fn parse_mode_value(value: &Value) -> Result<SecretsMode, SecretsError> {
    match value {
        Value::String(raw) => SecretsMode::from_str(raw),
        Value::Bool(true) => Ok(SecretsMode::On),
        Value::Bool(false) => Ok(SecretsMode::Off),
        Value::Null | Value::Number(_) | Value::Array(_) | Value::Object(_) => {
            Err(SecretsError::InvalidConfig {
                reason: "`mode` must be `auto`, `on`, `off`, or a boolean".to_owned(),
            })
        }
    }
}

fn expect_bool(field: &'static str, value: &Value) -> Result<bool, SecretsError> {
    value.as_bool().ok_or_else(|| SecretsError::InvalidConfig {
        reason: format!("`{field}` must be a boolean"),
    })
}

fn parse_rules_array(items: &[Value]) -> Result<Vec<SecretRule>, SecretsError> {
    if items.len() > MAX_CONFIG_RULES {
        return Err(SecretsError::LimitExceeded {
            resource: "secrets_config_rules",
            limit: MAX_CONFIG_RULES,
        });
    }
    let mut rules = Vec::with_capacity(items.len());
    for (index, item) in items.iter().enumerate() {
        rules.push(parse_single_rule(item, index)?);
    }
    Ok(rules)
}

fn parse_single_rule(item: &Value, index: usize) -> Result<SecretRule, SecretsError> {
    let Some(map) = item.as_object() else {
        return Err(SecretsError::InvalidRule {
            reason: format!("rule[{index}] must be a YAML mapping"),
        });
    };
    let rule_type =
        map.get("type")
            .and_then(Value::as_str)
            .ok_or_else(|| SecretsError::InvalidRule {
                reason: format!("rule[{index}] missing string `type` (`plain` or `regex`)"),
            })?;
    let content = map
        .get("content")
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .ok_or_else(|| SecretsError::InvalidRule {
            reason: format!("rule[{index}] missing non-empty string `content`"),
        })?;

    let mode = match map.get("mode") {
        None | Some(Value::Null) => "obfuscate",
        Some(Value::String(mode_str)) => mode_str.as_str(),
        Some(_) => {
            return Err(SecretsError::InvalidRule {
                reason: format!("rule[{index}].mode must be `obfuscate` or `replace`"),
            });
        }
    };

    let replacement = match map.get("replacement") {
        None | Some(Value::Null) => None,
        Some(Value::String(rep)) => Some(rep.as_str()),
        Some(_) => {
            return Err(SecretsError::InvalidRule {
                reason: format!("rule[{index}].replacement must be a string"),
            });
        }
    };

    let flags = match map.get("flags") {
        None | Some(Value::Null) => None,
        Some(Value::String(flag_str)) => Some(flag_str.as_str()),
        Some(_) => {
            return Err(SecretsError::InvalidRule {
                reason: format!("rule[{index}].flags must be a string"),
            });
        }
    };

    let friendly_name = map
        .get("friendly_name")
        .or_else(|| map.get("friendlyName"))
        .and_then(Value::as_str);

    for key in map.keys() {
        if !matches!(
            key.as_str(),
            "type"
                | "content"
                | "mode"
                | "replacement"
                | "flags"
                | "friendly_name"
                | "friendlyName"
        ) {
            return Err(SecretsError::InvalidRule {
                reason: format!("rule[{index}] contains unknown key `{key}`"),
            });
        }
    }

    match (rule_type, mode) {
        ("plain", "obfuscate") => Ok(SecretRule::plain_obfuscate(
            SecretValue::new(content)?,
            friendly_name,
        )),
        ("plain", "replace") => Ok(SecretRule::plain_replace(
            SecretValue::new(content)?,
            replacement.unwrap_or("[REDACTED]"),
        )),
        ("regex", "obfuscate") => SecretRule::regex_obfuscate(content, flags, friendly_name),
        ("regex", "replace") => {
            SecretRule::regex_replace(content, flags, replacement.unwrap_or("[REDACTED]"))
        }
        ("plain" | "regex", _) => Err(SecretsError::InvalidRule {
            reason: format!("rule[{index}].mode must be `obfuscate` or `replace`"),
        }),
        _ => Err(SecretsError::InvalidRule {
            reason: format!("rule[{index}].type must be `plain` or `regex`"),
        }),
    }
}

fn parse_allowlist(value: &Value) -> Result<SecretAllowlist, SecretsError> {
    let Some(map) = value.as_object() else {
        return Err(SecretsError::InvalidConfig {
            reason: "`allowlist` must be a YAML mapping".to_owned(),
        });
    };
    let mut allowlist = SecretAllowlist::default();
    for (key, field_val) in map {
        if field_val.is_null() {
            continue;
        }
        let Some(entries) = field_val.as_array() else {
            return Err(SecretsError::InvalidConfig {
                reason: format!("`allowlist.{key}` must be a YAML sequence of strings"),
            });
        };
        match key.as_str() {
            "values" => {
                for entry in entries {
                    let text = entry.as_str().ok_or_else(|| SecretsError::InvalidConfig {
                        reason: "`allowlist.values` entries must be strings".to_owned(),
                    })?;
                    allowlist.add_value(text)?;
                }
            }
            "env_vars" => {
                for entry in entries {
                    let text = entry.as_str().ok_or_else(|| SecretsError::InvalidConfig {
                        reason: "`allowlist.env_vars` entries must be strings".to_owned(),
                    })?;
                    allowlist.add_env_var(text)?;
                }
            }
            "patterns" => {
                for entry in entries {
                    let text = entry.as_str().ok_or_else(|| SecretsError::InvalidConfig {
                        reason: "`allowlist.patterns` entries must be strings".to_owned(),
                    })?;
                    allowlist.add_pattern(text)?;
                }
            }
            "paths" => {
                for entry in entries {
                    let text = entry.as_str().ok_or_else(|| SecretsError::InvalidConfig {
                        reason: "`allowlist.paths` entries must be strings".to_owned(),
                    })?;
                    allowlist.add_path_glob(text)?;
                }
            }
            other => {
                return Err(SecretsError::InvalidConfig {
                    reason: format!("unknown allowlist key `{other}` in secrets.yml"),
                });
            }
        }
    }
    Ok(allowlist)
}

/// Compile a linear-time Rust [`Regex`] from a rule pattern and optional flags, supporting
/// JavaScript-style `/pattern/flags` literal syntax and strict compiled-size limits (`CS-37`).
pub(crate) fn compile_rule_regex(
    raw_pattern: &str,
    explicit_flags: Option<&str>,
) -> Result<(String, String, Regex), SecretsError> {
    let (pattern, literal_flags) = split_regex_literal(raw_pattern);
    if pattern.is_empty() {
        return Err(SecretsError::InvalidRule {
            reason: "regex pattern must not be empty".to_owned(),
        });
    }

    let mut case_insensitive = false;
    let mut multi_line = false;
    let mut dot_matches_new_line = false;
    let mut ignore_whitespace = false;

    for flag_source in [literal_flags.unwrap_or(""), explicit_flags.unwrap_or("")] {
        for flag in flag_source.chars() {
            match flag {
                'i' => case_insensitive = true,
                'm' => multi_line = true,
                's' => dot_matches_new_line = true,
                'x' => ignore_whitespace = true,
                // `g` and `u` are inherent in Rust's global UTF-8 `regex` engine.
                'g' | 'u' | ' ' => {}
                other => {
                    return Err(SecretsError::InvalidRule {
                        reason: format!("unsupported regex flag `{other}`"),
                    });
                }
            }
        }
    }

    let mut combined_flags = String::new();
    if case_insensitive {
        combined_flags.push('i');
    }
    if multi_line {
        combined_flags.push('m');
    }
    if dot_matches_new_line {
        combined_flags.push('s');
    }
    if ignore_whitespace {
        combined_flags.push('x');
    }

    let compiled = RegexBuilder::new(&pattern)
        .case_insensitive(case_insensitive)
        .multi_line(multi_line)
        .dot_matches_new_line(dot_matches_new_line)
        .ignore_whitespace(ignore_whitespace)
        .size_limit(MAX_RULE_REGEX_SIZE_BYTES)
        .dfa_size_limit(MAX_RULE_REGEX_SIZE_BYTES)
        .build()
        .map_err(|error| SecretsError::InvalidRule {
            reason: format!("invalid regex rule: {error}"),
        })?;

    Ok((pattern, combined_flags, compiled))
}

/// Split `/pattern/flags` literal syntax (honoring escaped `\/`) into `(pattern, Some(flags))`,
/// or return `(raw_pattern, None)`.
fn split_regex_literal(raw: &str) -> (String, Option<&str>) {
    let Some(after_open) = raw.strip_prefix('/') else {
        return (raw.to_owned(), None);
    };
    let mut escaped = false;
    let mut closing_slash = None;
    for (index, byte) in after_open.bytes().enumerate() {
        if escaped {
            escaped = false;
            continue;
        }
        if byte == b'\\' {
            escaped = true;
            continue;
        }
        if byte == b'/' {
            closing_slash = Some(index);
        }
    }
    let Some(slash_idx) = closing_slash else {
        return (raw.to_owned(), None);
    };
    let body = after_open.get(..slash_idx).unwrap_or("");
    let flags = after_open.get(slash_idx.saturating_add(1)..).unwrap_or("");
    if !flags
        .bytes()
        .all(|byte| byte.is_ascii_alphabetic() || byte == b' ')
    {
        return (raw.to_owned(), None);
    }
    (body.replace("\\/", "/"), Some(flags))
}
