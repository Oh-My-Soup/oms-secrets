//! Environment variable secret collector supporting keyword matching, URL password extraction,
//! vendor patterns, and generic high-entropy env values.

use std::{collections::BTreeSet, fmt};

use sha2::{Digest as _, Sha256};
use zeroize::Zeroize as _;

use crate::{
    config::SecretAllowlist,
    error::SecretsError,
    scanner::{
        entropy::is_high_entropy_secret,
        patterns::{builtin_patterns, has_token_boundaries, matches_literal_gate},
    },
    types::{MIN_OBFUSCATE_SECRET_LEN, SecretKind, SecretValue},
};

/// Maximum number of environment variables inspected in a single scan (`CS-37`).
pub const MAX_ENV_VARS_SCANNED: usize = 4_096;

/// Environment variable name fragments that indicate secret values.
const SECRET_ENV_NAME_KEYWORDS: &[&str] = &[
    "KEY",
    "SECRET",
    "TOKEN",
    "PASSWORD",
    "PASS",
    "AUTH",
    "CREDENTIAL",
    "PRIVATE",
    "OAUTH",
];

/// Standard non-secret system/tooling environment variables excluded from name-based and generic
/// high-entropy value detection to avoid false positives.
const NON_SECRET_SYSTEM_ENV_VARS: &[&str] = &[
    "PATH",
    "HOME",
    "USER",
    "LOGNAME",
    "SHELL",
    "TERM",
    "COLORTERM",
    "PWD",
    "OLDPWD",
    "LANG",
    "LANGUAGE",
    "LS_COLORS",
    "LSCOLORS",
    "PS1",
    "PS2",
    "PROMPT_COMMAND",
    "DISPLAY",
    "WAYLAND_DISPLAY",
    "DBUS_SESSION_BUS_ADDRESS",
    "SSH_AUTH_SOCK",
    "GPG_TTY",
    "EDITOR",
    "VISUAL",
    "PAGER",
    "TMPDIR",
    "TEMP",
    "TMP",
    "RUSTFLAGS",
    "CARGO_HOME",
    "CARGO_TARGET_DIR",
    "CARGO_MANIFEST_DIR",
    "RUSTUP_HOME",
    "NODE_OPTIONS",
    "NPM_CONFIG_CACHE",
    "NPM_CONFIG_PREFIX",
    "NPM_CONFIG_REGISTRY",
    "NPM_CONFIG_USERCONFIG",
    "NPM_CONFIG_GLOBALCONFIG",
    "PYTHONPATH",
    "GOPATH",
    "JAVA_HOME",
    "COMSPEC",
    "SYSTEMROOT",
    "WINDIR",
    "PATHEXT",
    "PROCESSOR_IDENTIFIER",
];

/// One secret candidate discovered while scanning an environment variable map.
///
/// Redacts the secret value in [`fmt::Debug`].
#[derive(Clone)]
pub struct EnvSecretCandidate {
    /// Name of the environment variable where the secret was found.
    pub env_var: String,
    /// Classification of the detected secret.
    pub kind: SecretKind,
    /// Validated zeroizing secret value.
    pub value: SecretValue,
}

impl fmt::Debug for EnvSecretCandidate {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("EnvSecretCandidate")
            .field("env_var", &self.env_var)
            .field("kind", &self.kind)
            .field("value", &"<redacted>")
            .finish()
    }
}

/// Returns `true` if `env_name` contains a secret-indicating word boundary fragment
/// (`KEY`, `SECRET`, `TOKEN`, `PASSWORD`, `PASS`, `AUTH`, `CREDENTIAL`, `PRIVATE`, `OAUTH`).
#[must_use]
pub fn env_name_indicates_secret(env_name: &str) -> bool {
    let upper = env_name.to_ascii_uppercase();
    for segment in upper.split('_') {
        if SECRET_ENV_NAME_KEYWORDS.contains(&segment) {
            return true;
        }
    }
    SECRET_ENV_NAME_KEYWORDS
        .iter()
        .any(|keyword| upper.ends_with(keyword))
}

/// Collect secrets from the current process environment (`std::env::vars()`).
pub fn collect_process_env_secrets(
    allowlist: &SecretAllowlist,
    include_high_entropy: bool,
) -> Result<Vec<EnvSecretCandidate>, SecretsError> {
    collect_env_secrets_from(std::env::vars(), allowlist, include_high_entropy)
}

/// Collect secrets from an arbitrary iterator of `(name, value)` environment pairs without reading
/// or mutating process-global state.
pub fn collect_env_secrets_from<I, K, V>(
    env_vars: I,
    allowlist: &SecretAllowlist,
    include_high_entropy: bool,
) -> Result<Vec<EnvSecretCandidate>, SecretsError>
where
    I: IntoIterator<Item = (K, V)>,
    K: AsRef<str>,
    V: AsRef<str>,
{
    let patterns = builtin_patterns()?;
    let mut candidates = Vec::new();
    let mut seen_digests: BTreeSet<[u8; 32]> = BTreeSet::new();

    for (scanned, (raw_name, raw_value)) in env_vars.into_iter().enumerate() {
        if scanned >= MAX_ENV_VARS_SCANNED {
            break;
        }
        let name = raw_name.as_ref();
        let value = raw_value.as_ref();
        if value.len() < MIN_OBFUSCATE_SECRET_LEN {
            continue;
        }
        if allowlist.is_env_var_allowed(name) {
            continue;
        }

        // Pass 1: Built-in high-precision patterns (including embedded connection-URL passwords).
        let lower = value.to_ascii_lowercase();
        let mut matched_by_pattern = false;
        for pattern in patterns {
            if !matches_literal_gate(value, Some(&lower), pattern) {
                continue;
            }
            for captures in pattern.regex.captures_iter(value) {
                let matched = match pattern.capture_group {
                    Some(group) => captures.get(group),
                    None => captures.get(0),
                };
                let Some(span) = matched else {
                    continue;
                };
                if pattern.require_token_boundaries
                    && !has_token_boundaries(value, span.start(), span.end())
                {
                    continue;
                }
                let secret_str = span.as_str();
                if secret_str.len() < MIN_OBFUSCATE_SECRET_LEN
                    || allowlist.is_value_allowed(secret_str)
                {
                    continue;
                }
                matched_by_pattern = true;
                push_candidate(
                    &mut candidates,
                    &mut seen_digests,
                    name,
                    pattern.kind,
                    secret_str,
                );
                if pattern.kind == SecretKind::UrlPassword {
                    if let Some(mut decoded) = percent_decode_utf8(secret_str) {
                        if decoded != secret_str
                            && decoded.len() >= MIN_OBFUSCATE_SECRET_LEN
                            && !allowlist.is_value_allowed(&decoded)
                        {
                            push_candidate(
                                &mut candidates,
                                &mut seen_digests,
                                name,
                                SecretKind::UrlPassword,
                                &decoded,
                            );
                        }
                        decoded.zeroize();
                    }
                }
            }
        }

        // Pass 2: Secret-named environment variables (excluding known non-secret system vars).
        if !is_system_env_var(name)
            && !allowlist.is_value_allowed(value)
            && env_name_indicates_secret(name)
        {
            // Avoid double-registering the entire URL when we already extracted its password.
            if !(matched_by_pattern && value.contains("://")) {
                push_candidate(
                    &mut candidates,
                    &mut seen_digests,
                    name,
                    SecretKind::EnvVar,
                    value,
                );
            }
            continue;
        }

        // Pass 3: Generic high-entropy values in non-system environment variables.
        if include_high_entropy
            && !matched_by_pattern
            && !is_system_env_var(name)
            && !allowlist.is_value_allowed(value)
            && is_high_entropy_secret(value)
        {
            push_candidate(
                &mut candidates,
                &mut seen_digests,
                name,
                SecretKind::HighEntropy,
                value,
            );
        }
    }

    Ok(candidates)
}

fn push_candidate(
    candidates: &mut Vec<EnvSecretCandidate>,
    seen_digests: &mut BTreeSet<[u8; 32]>,
    env_var: &str,
    kind: SecretKind,
    raw_secret: &str,
) {
    let digest: [u8; 32] = Sha256::digest(raw_secret.as_bytes()).into();
    if seen_digests.contains(&digest) {
        return;
    }
    let Ok(secret_value) = SecretValue::new(raw_secret) else {
        return;
    };
    seen_digests.insert(digest);
    candidates.push(EnvSecretCandidate {
        env_var: env_var.to_owned(),
        kind,
        value: secret_value,
    });
}

fn is_system_env_var(name: &str) -> bool {
    let upper = name.to_ascii_uppercase();
    if NON_SECRET_SYSTEM_ENV_VARS.contains(&upper.as_str()) {
        return true;
    }
    upper.starts_with("LC_") || upper.starts_with("XDG_") || upper.starts_with("RUSTUP_")
}

/// Percent-decode a connection URL password component into UTF-8, returning `None` on malformed
/// percent sequences or non-UTF-8 output.
fn percent_decode_utf8(input: &str) -> Option<String> {
    if !input.contains('%') {
        return None;
    }
    let bytes = input.as_bytes();
    let mut out = Vec::with_capacity(bytes.len());
    let mut index = 0_usize;
    while let Some(&byte) = bytes.get(index) {
        if byte == b'%' {
            let hi = hex_nibble(*bytes.get(index.saturating_add(1))?)?;
            let lo = hex_nibble(*bytes.get(index.saturating_add(2))?)?;
            out.push((hi << 4) | lo);
            index = index.saturating_add(3);
        } else {
            out.push(byte);
            index = index.saturating_add(1);
        }
    }
    String::from_utf8(out).ok()
}

const fn hex_nibble(byte: u8) -> Option<u8> {
    match byte {
        b'0'..=b'9' => Some(byte.saturating_sub(b'0')),
        b'a'..=b'f' => Some(byte.saturating_sub(b'a').saturating_add(10)),
        b'A'..=b'F' => Some(byte.saturating_sub(b'A').saturating_add(10)),
        _ => None,
    }
}
