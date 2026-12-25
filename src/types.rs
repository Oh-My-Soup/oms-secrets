//! Redacted zeroizing secret containers, typed identifiers, and safety bounds (`CS-27`, `CS-37`,
//! `CS-54`, `CS-56`).

use std::{borrow::Borrow, fmt, str::FromStr};

use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq as _;
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::error::SecretsError;

/// Exact byte length of an ephemeral per-session HMAC-SHA256 key (256 bits).
pub const SESSION_HMAC_KEY_LEN: usize = 32;

/// Canonical placeholder prefix for deterministic session tokens.
pub const PLACEHOLDER_PREFIX: &str = "OMS_SECRET_";

/// Exact lowercase hexadecimal suffix length of a placeholder token (64 bits = 16 hex chars).
pub const PLACEHOLDER_HEX_LEN: usize = 16;

/// Maximum UTF-8 byte length of a canonical `@s:<name>` secret identifier (`CS-37`).
pub const MAX_SECRET_NAME_LEN: usize = 64;

/// Maximum UTF-8 byte length of a single secret value (`64 KiB`, accommodating PEM keys and JWTs).
pub const MAX_SECRET_VALUE_BYTES: usize = 64 * 1024;

/// Minimum byte length for reversible obfuscation of plain/env/pattern secrets so ordinary short
/// words are not replaced.
pub const MIN_OBFUSCATE_SECRET_LEN: usize = 8;

/// Maximum number of distinct secrets tracked in a single [`crate::SecretObfuscator`] session.
pub const MAX_SESSION_SECRETS: usize = 4_096;

/// Maximum input byte length scanned in a single obfuscation or detection call (`8 MiB`).
pub const MAX_SCAN_INPUT_BYTES: usize = 8 * 1024 * 1024;

/// Maximum aggregate restored byte length emitted by a single tool-argument deobfuscation call
/// (`8 MiB`, preventing memory amplification from repeated large secrets).
pub const MAX_DEOBFUSCATED_OUTPUT_BYTES: usize = MAX_SCAN_INPUT_BYTES;

/// Maximum number of raw secret spans or replacement candidates processed in a single scan or
/// obfuscation pass (`CS-37`). Inputs exceeding this ceiling fail closed with
/// [`SecretsError::LimitExceeded`].
pub const MAX_SCAN_SPANS: usize = 65_536;

/// Maximum JSON recursion depth permitted while walking tool outputs or tool arguments.
pub const MAX_JSON_WALK_DEPTH: usize = 64;

/// Maximum total JSON values visited during a single tool-argument scan or deobfuscation pass.
pub const MAX_JSON_WALK_NODES: usize = 65_536;

/// Maximum byte length of a sanitized placeholder `<KIND>` label segment.
pub const MAX_PLACEHOLDER_KIND_LEN: usize = 32;

/// Maximum byte length of optional non-secret description metadata on a stored user secret.
pub const MAX_SECRET_DESCRIPTION_BYTES: usize = 256;

/// Heap-allocated UTF-8 secret value that redacts in [`fmt::Debug`]/[`fmt::Display`], compares in
/// constant time, and zeroizes memory on [`Drop`].
///
/// Deliberately omits [`serde::Serialize`] so secrets cannot be accidentally serialized into logs,
/// telemetry, or model payloads (`CS-54`, `R19`).
#[derive(Clone)]
pub struct SecretValue {
    inner: String,
}

impl SecretValue {
    /// Validate and wrap `value` as a [`SecretValue`].
    ///
    /// Rejects empty strings, NUL bytes, and values exceeding [`MAX_SECRET_VALUE_BYTES`].
    pub fn new(value: impl Into<String>) -> Result<Self, SecretsError> {
        let mut inner = value.into();
        if inner.is_empty() {
            return Err(SecretsError::InvalidSecretValue {
                reason: "secret value must not be empty".to_owned(),
            });
        }
        if inner.len() > MAX_SECRET_VALUE_BYTES {
            inner.zeroize();
            return Err(SecretsError::InvalidSecretValue {
                reason: format!(
                    "secret value exceeds maximum length of {MAX_SECRET_VALUE_BYTES} bytes"
                ),
            });
        }
        if inner.bytes().any(|byte| byte == 0) {
            inner.zeroize();
            return Err(SecretsError::InvalidSecretValue {
                reason: "secret value must not contain NUL bytes".to_owned(),
            });
        }
        Ok(Self { inner })
    }

    /// Explicitly borrow the underlying secret string slice.
    #[must_use]
    pub fn expose_secret(&self) -> &str {
        &self.inner
    }

    /// Byte length of the underlying secret.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` if empty (always `false` for validated instances).
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl fmt::Display for SecretValue {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl PartialEq for SecretValue {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.inner.as_bytes().ct_eq(other.inner.as_bytes()))
    }
}

impl Eq for SecretValue {}

impl Zeroize for SecretValue {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl Drop for SecretValue {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SecretValue {}

/// Heap-allocated sensitive byte buffer that zeroizes on [`Drop`] and redacts in [`fmt::Debug`].
#[derive(Clone)]
pub struct ZeroizingBytes {
    inner: Vec<u8>,
}

impl ZeroizingBytes {
    /// Wrap `bytes` in a zeroizing container.
    #[must_use]
    pub const fn new(bytes: Vec<u8>) -> Self {
        Self { inner: bytes }
    }

    /// Borrow the underlying sensitive bytes.
    #[must_use]
    pub fn as_slice(&self) -> &[u8] {
        &self.inner
    }

    /// Byte length of the buffer.
    #[must_use]
    pub const fn len(&self) -> usize {
        self.inner.len()
    }

    /// Returns `true` when the buffer has zero bytes.
    #[must_use]
    pub const fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
}

impl fmt::Debug for ZeroizingBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl fmt::Display for ZeroizingBytes {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl PartialEq for ZeroizingBytes {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.inner.as_slice().ct_eq(other.inner.as_slice()))
    }
}

impl Eq for ZeroizingBytes {}

impl Zeroize for ZeroizingBytes {
    fn zeroize(&mut self) {
        self.inner.zeroize();
    }
}

impl Drop for ZeroizingBytes {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for ZeroizingBytes {}

/// Ephemeral 256-bit per-session HMAC-SHA256 key used to derive deterministic opaque placeholders.
///
/// Redacts to `"<redacted>"` in [`fmt::Debug`]/[`fmt::Display`], compares in constant time, and
/// wipes key material from memory on [`Drop`].
#[derive(Clone)]
pub struct SessionHmacKey {
    bytes: [u8; SESSION_HMAC_KEY_LEN],
}

impl SessionHmacKey {
    /// Generate a fresh 256-bit ephemeral session key from the operating system's cryptographic RNG.
    pub fn generate() -> Result<Self, SecretsError> {
        let mut bytes = [0_u8; SESSION_HMAC_KEY_LEN];
        getrandom::fill(&mut bytes)
            .map_err(|error| SecretsError::Crypto(format!("OS RNG failed: {error}")))?;
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(SecretsError::Crypto(
                "OS RNG produced an all-zero session HMAC key".to_owned(),
            ));
        }
        Ok(Self { bytes })
    }

    /// Wrap an explicit non-zero 32-byte key (primarily for deterministic cross-resume keying or
    /// tests). Fails closed on an all-zero key.
    pub fn from_bytes(bytes: [u8; SESSION_HMAC_KEY_LEN]) -> Result<Self, SecretsError> {
        if bytes.iter().all(|byte| *byte == 0) {
            return Err(SecretsError::Crypto(
                "session HMAC key must not be all zeros".to_owned(),
            ));
        }
        Ok(Self { bytes })
    }

    /// Borrow the raw 32-byte key material.
    #[must_use]
    pub(crate) const fn as_bytes(&self) -> &[u8; SESSION_HMAC_KEY_LEN] {
        &self.bytes
    }
}

impl fmt::Debug for SessionHmacKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl fmt::Display for SessionHmacKey {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl PartialEq for SessionHmacKey {
    fn eq(&self, other: &Self) -> bool {
        bool::from(self.bytes.ct_eq(&other.bytes))
    }
}

impl Eq for SessionHmacKey {}

impl Zeroize for SessionHmacKey {
    fn zeroize(&mut self) {
        self.bytes.zeroize();
    }
}

impl Drop for SessionHmacKey {
    fn drop(&mut self) {
        self.zeroize();
    }
}

impl ZeroizeOnDrop for SessionHmacKey {}

/// Validated canonical identifier for a user-named secret (`@s:<name>`).
///
/// Format: `^[a-z0-9][a-z0-9._-]{0,63}$` (1..=64 ASCII characters, starting with lowercase
/// alphanumeric, never containing path separators, whitespace, or `..`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SecretName(String);

impl SecretName {
    /// Strictly validate `raw` as a canonical [`SecretName`] without silently mutating it.
    pub fn parse(raw: &str) -> Result<Self, SecretsError> {
        if raw.is_empty() || raw.len() > MAX_SECRET_NAME_LEN {
            return Err(SecretsError::InvalidSecretName {
                reason: format!("secret name must be 1..={MAX_SECRET_NAME_LEN} ASCII characters"),
            });
        }
        let mut bytes = raw.bytes();
        let Some(first) = bytes.next() else {
            return Err(SecretsError::InvalidSecretName {
                reason: "secret name must not be empty".to_owned(),
            });
        };
        if !(first.is_ascii_lowercase() || first.is_ascii_digit()) {
            return Err(SecretsError::InvalidSecretName {
                reason: "secret name must start with a lowercase ASCII letter or digit".to_owned(),
            });
        }
        if raw.contains("..") {
            return Err(SecretsError::InvalidSecretName {
                reason: "secret name must not contain `..`".to_owned(),
            });
        }
        if !bytes.all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
        }) {
            return Err(SecretsError::InvalidSecretName {
                reason:
                    "secret name may contain only lowercase ASCII letters, digits, `.`, `_`, and `-`"
                        .to_owned(),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Normalize a user-supplied label (e.g. `"GitHub Prod Key"`) into a canonical [`SecretName`]
    /// (`"github-prod-key"`). Idempotent on already-canonical names.
    pub fn normalize(raw: &str) -> Result<Self, SecretsError> {
        let trimmed = raw.trim();
        let mut out = String::with_capacity(trimmed.len().min(MAX_SECRET_NAME_LEN));
        let mut pending_dash = false;

        for ch in trimmed.chars() {
            let lower = ch.to_ascii_lowercase();
            let valid = lower.is_ascii_lowercase()
                || lower.is_ascii_digit()
                || matches!(lower, '.' | '_' | '-');
            if valid {
                if lower == '-' {
                    if !out.is_empty() {
                        pending_dash = true;
                    }
                    continue;
                }
                if pending_dash && !out.is_empty() {
                    out.push('-');
                    pending_dash = false;
                }
                // Collapse consecutive dots so `..` can never appear.
                if lower == '.' && out.ends_with('.') {
                    continue;
                }
                out.push(lower);
            } else if !out.is_empty() {
                pending_dash = true;
            }
        }

        let trimmed_edges = out.trim_matches(['-', '.', '_']);
        let truncated = if trimmed_edges.len() > MAX_SECRET_NAME_LEN {
            trimmed_edges
                .get(..MAX_SECRET_NAME_LEN)
                .unwrap_or(trimmed_edges)
                .trim_end_matches(['-', '.', '_'])
        } else {
            trimmed_edges
        };

        Self::parse(truncated)
    }

    /// Borrow the canonical secret name string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }

    /// Format this name as an explicit `@s:<name>` reference token.
    #[must_use]
    pub fn as_reference(&self) -> String {
        format!("@s:{}", self.0)
    }
}

impl FromStr for SecretName {
    type Err = SecretsError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl fmt::Display for SecretName {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretName {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Classification of a detected or registered secret driving the `<KIND>` segment of
/// `OMS_SECRET_<KIND>_<16hex>` placeholders.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretKind {
    AwsAccessKey,
    AwsSecretKey,
    GitHubToken,
    GitLabToken,
    OpenAiKey,
    AnthropicKey,
    GoogleApiKey,
    StripeKey,
    StripeWebhook,
    SlackToken,
    NpmToken,
    HuggingFaceToken,
    SendGridKey,
    Jwt,
    BearerToken,
    PrivateKey,
    UrlPassword,
    EnvVar,
    Named,
    HighEntropy,
    CustomRule,
}

impl SecretKind {
    /// Uppercase token segment embedded in `OMS_SECRET_<KIND>_<16hex>`.
    #[must_use]
    pub const fn as_token_label(self) -> &'static str {
        match self {
            Self::AwsAccessKey => "AWS_KEY",
            Self::AwsSecretKey => "AWS_SECRET",
            Self::GitHubToken => "GITHUB",
            Self::GitLabToken => "GITLAB",
            Self::OpenAiKey => "OPENAI",
            Self::AnthropicKey => "ANTHROPIC",
            Self::GoogleApiKey => "GOOGLE",
            Self::StripeKey => "STRIPE",
            Self::StripeWebhook => "STRIPE_WEBHOOK",
            Self::SlackToken => "SLACK",
            Self::NpmToken => "NPM",
            Self::HuggingFaceToken => "HF",
            Self::SendGridKey => "SENDGRID",
            Self::Jwt => "JWT",
            Self::BearerToken => "BEARER",
            Self::PrivateKey => "PRIVATE_KEY",
            Self::UrlPassword => "URL_PASS",
            Self::EnvVar => "ENV",
            Self::Named => "NAMED",
            Self::HighEntropy => "ENTROPY",
            Self::CustomRule => "CUSTOM",
        }
    }
}

impl fmt::Display for SecretKind {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(self.as_token_label())
    }
}

/// Validated opaque reversible placeholder token of the exact form `OMS_SECRET_<KIND>_<16hex>`.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize)]
#[serde(transparent)]
pub struct SecretPlaceholder(String);

impl SecretPlaceholder {
    /// Strictly validate `raw` as an `OMS_SECRET_<KIND>_<16hex>` placeholder.
    pub fn parse(raw: &str) -> Result<Self, SecretsError> {
        let Some(rest) = raw.strip_prefix(PLACEHOLDER_PREFIX) else {
            return Err(SecretsError::InvalidPlaceholder {
                reason: format!("placeholder must begin with `{PLACEHOLDER_PREFIX}`"),
            });
        };
        let Some((kind_part, hex_part)) = rest.rsplit_once('_') else {
            return Err(SecretsError::InvalidPlaceholder {
                reason: "placeholder must contain `<KIND>_<16hex>`".to_owned(),
            });
        };
        if kind_part.is_empty() || kind_part.len() > MAX_PLACEHOLDER_KIND_LEN {
            return Err(SecretsError::InvalidPlaceholder {
                reason: format!(
                    "placeholder kind segment must be 1..={MAX_PLACEHOLDER_KIND_LEN} bytes"
                ),
            });
        }
        if !kind_part
            .bytes()
            .all(|byte| byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        {
            return Err(SecretsError::InvalidPlaceholder {
                reason:
                    "placeholder kind segment may contain only uppercase ASCII, digits, and `_`"
                        .to_owned(),
            });
        }
        if hex_part.len() != PLACEHOLDER_HEX_LEN
            || !hex_part
                .bytes()
                .all(|byte| matches!(byte, b'0'..=b'9' | b'a'..=b'f'))
        {
            return Err(SecretsError::InvalidPlaceholder {
                reason: format!(
                    "placeholder digest suffix must be exactly {PLACEHOLDER_HEX_LEN} lowercase hex chars"
                ),
            });
        }
        Ok(Self(raw.to_owned()))
    }

    /// Construct a validated placeholder from a sanitized kind label and 16-char lowercase hex tag.
    pub(crate) fn from_parts(kind_label: &str, hex_tag: &str) -> Result<Self, SecretsError> {
        Self::parse(&format!("{PLACEHOLDER_PREFIX}{kind_label}_{hex_tag}"))
    }

    /// Borrow the placeholder string slice.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.0
    }
}

impl Borrow<str> for SecretPlaceholder {
    fn borrow(&self) -> &str {
        &self.0
    }
}

impl FromStr for SecretPlaceholder {
    type Err = SecretsError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        Self::parse(raw)
    }
}

impl fmt::Display for SecretPlaceholder {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.0)
    }
}

impl<'de> Deserialize<'de> for SecretPlaceholder {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        let raw = String::deserialize(deserializer)?;
        Self::parse(&raw).map_err(serde::de::Error::custom)
    }
}

/// Sanitize a user-configured friendly label into an uppercase `[A-Z0-9_]` segment capped at
/// [`MAX_PLACEHOLDER_KIND_LEN`], returning `None` if no alphanumeric character remains.
#[must_use]
pub fn sanitize_kind_label(raw: &str) -> Option<String> {
    let mut out = String::with_capacity(raw.len().min(MAX_PLACEHOLDER_KIND_LEN));
    let mut prev_underscore = true;
    for ch in raw.chars() {
        if out.len() >= MAX_PLACEHOLDER_KIND_LEN {
            break;
        }
        if ch.is_ascii_alphanumeric() {
            out.push(ch.to_ascii_uppercase());
            prev_underscore = false;
        } else if !prev_underscore && out.len().saturating_add(1) < MAX_PLACEHOLDER_KIND_LEN {
            out.push('_');
            prev_underscore = true;
        }
    }
    let trimmed = out.trim_matches('_');
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_owned())
    }
}

/// Operational mode controlling automatic secret scanning vs explicit `@s:<name>` protection.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum SecretsMode {
    /// Obfuscate explicitly registered secrets and `@s:<name>` references only.
    #[default]
    Auto,
    /// Everything in `Auto`, plus environment scanning, `.oms/secrets.yml`, and built-in patterns.
    On,
    /// Disable new outbound obfuscation (disallowed deobfuscation sinks still fail closed).
    Off,
}

impl SecretsMode {
    /// Whether automatic credential/env/config scanning is enabled.
    #[must_use]
    pub const fn scanner_enabled(self) -> bool {
        matches!(self, Self::On)
    }

    /// Whether explicit `@s:<name>` and registered-secret protection is active.
    #[must_use]
    pub const fn protection_enabled(self) -> bool {
        !matches!(self, Self::Off)
    }
}

impl FromStr for SecretsMode {
    type Err = SecretsError;

    fn from_str(raw: &str) -> Result<Self, Self::Err> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "auto" => Ok(Self::Auto),
            "on" | "true" => Ok(Self::On),
            "off" | "false" => Ok(Self::Off),
            _ => Err(SecretsError::InvalidConfig {
                reason: "secrets mode must be `auto`, `on`, or `off`".to_owned(),
            }),
        }
    }
}

/// Produce a safe, bounded preview of a detected secret (first/last characters only, never the
/// secret body) for operator scan reports.
#[must_use]
pub fn masked_secret_preview(value: &str) -> String {
    let chars: Vec<char> = value.chars().collect();
    let total = chars.len();
    if total < 12 {
        return "<redacted>".to_owned();
    }
    let head_len = (total / 4).min(4);
    let tail_len = (total / 8).min(2);
    let head: String = chars.iter().take(head_len).collect();
    let tail: String = chars.iter().skip(total.saturating_sub(tail_len)).collect();
    format!("{head}***{tail} ({total} chars)")
}

/// Returns `true` if `raw_name` encodes or overlaps substantially with `secret_value` so a secret
/// value cannot be accidentally stored as its own visible name.
#[must_use]
pub fn name_overlaps_secret_value(raw_name: &str, secret_value: &str) -> bool {
    let norm_name: String = raw_name
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    if norm_name.len() < MIN_OBFUSCATE_SECRET_LEN {
        return false;
    }
    let norm_value: String = secret_value
        .chars()
        .filter(char::is_ascii_alphanumeric)
        .map(|ch| ch.to_ascii_lowercase())
        .collect();
    !norm_value.is_empty() && (norm_value.contains(&norm_name) || norm_name.contains(&norm_value))
}
