//! High-precision credential scanner combining vendor patterns, `.oms/secrets.yml` rules,
//! environment variable collection, and high-entropy token detection.

pub mod entropy;
pub mod env;
pub(crate) mod patterns;

use std::{collections::BTreeMap, fmt};

use crate::{
    config::{RuleMatcher, SecretAllowlist, SecretRule},
    error::SecretsError,
    scanner::{
        entropy::is_high_entropy_secret,
        patterns::{builtin_patterns, has_token_boundaries, matches_literal_gate},
    },
    types::{
        MAX_SCAN_INPUT_BYTES, MAX_SCAN_SPANS, MAX_SECRET_VALUE_BYTES, MIN_OBFUSCATE_SECRET_LEN,
        SecretKind, masked_secret_preview, name_overlaps_secret_value,
    },
};

/// A non-overlapping span of a secret detected in scanned text.
///
/// Redacts matched bytes in [`fmt::Debug`] so logging scan hits never exposes raw secrets
/// (`CS-54`, `R19`).
#[derive(Clone, PartialEq, Eq)]
pub struct DetectedSecretSpan {
    /// Inclusive UTF-8 byte offset where the secret begins.
    pub start: usize,
    /// Exclusive UTF-8 byte offset where the secret ends.
    pub end: usize,
    /// Secret classification (drives placeholder `<KIND>`).
    pub kind: SecretKind,
    /// Rule or detector name (e.g. `"aws_access_key_id"`, `"custom_rule"`).
    pub rule_name: String,
    /// Safe masked preview (never contains the secret body).
    pub masked_preview: String,
    /// Optional custom friendly placeholder label from a rule.
    pub friendly_name: Option<String>,
    /// Internal priority for deterministic overlap resolution (lower wins).
    pub(crate) priority: u8,
}

impl fmt::Debug for DetectedSecretSpan {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DetectedSecretSpan")
            .field("start", &self.start)
            .field("end", &self.end)
            .field("kind", &self.kind)
            .field("rule_name", &self.rule_name)
            .field("masked_preview", &self.masked_preview)
            .field("friendly_name", &self.friendly_name)
            .finish_non_exhaustive()
    }
}

/// Configuration for running [`CredentialScanner`].
#[derive(Debug, Clone)]
pub struct ScannerOptions {
    /// Scan using built-in high-precision vendor patterns (AWS, GitHub, `OpenAI`, Anthropic, etc.).
    pub builtin_patterns: bool,
    /// Scan standalone tokens and `KEY=VALUE` assignments for generic high-entropy secrets.
    pub high_entropy_tokens: bool,
}

impl Default for ScannerOptions {
    fn default() -> Self {
        Self {
            builtin_patterns: true,
            high_entropy_tokens: true,
        }
    }
}

/// High-precision credential scanner backed by built-in patterns, `.oms/secrets.yml` rules, and
/// allowlists.
#[derive(Debug, Clone)]
pub struct CredentialScanner {
    options: ScannerOptions,
    rules: Vec<SecretRule>,
    allowlist: SecretAllowlist,
}

impl CredentialScanner {
    /// Create a scanner with built-in patterns enabled and no custom rules or allowlists.
    #[must_use]
    pub fn builtin_default() -> Self {
        Self {
            options: ScannerOptions::default(),
            rules: Vec::new(),
            allowlist: SecretAllowlist::default(),
        }
    }

    /// Construct a scanner with explicit options, custom rules, and allowlist.
    #[must_use]
    pub fn new(
        options: ScannerOptions,
        rules: Vec<SecretRule>,
        allowlist: SecretAllowlist,
    ) -> Self {
        Self {
            options,
            rules,
            allowlist,
        }
    }

    /// Borrow the active allowlist.
    #[must_use]
    pub const fn allowlist(&self) -> &SecretAllowlist {
        &self.allowlist
    }

    /// Scan `text` and return sorted, non-overlapping [`DetectedSecretSpan`]s (respecting
    /// `allowlist` and [`MAX_SCAN_INPUT_BYTES`]).
    pub fn scan_text(&self, text: &str) -> Result<Vec<DetectedSecretSpan>, SecretsError> {
        if text.len() > MAX_SCAN_INPUT_BYTES {
            return Err(SecretsError::LimitExceeded {
                resource: "scan_input_bytes",
                limit: MAX_SCAN_INPUT_BYTES,
            });
        }
        if text.is_empty() {
            return Ok(Vec::new());
        }

        let mut raw_spans: Vec<DetectedSecretSpan> = Vec::new();

        // 1. Declarative `.oms/secrets.yml` rules (priority 0).
        for (rule_index, rule) in self.rules.iter().enumerate() {
            match &rule.matcher {
                RuleMatcher::Plain(secret) => {
                    let needle = secret.expose_secret();
                    if needle.is_empty() {
                        continue;
                    }
                    let mut offset = 0_usize;
                    while let Some(tail) = text.get(offset..) {
                        let Some(rel) = tail.find(needle) else {
                            break;
                        };
                        let start = offset.saturating_add(rel);
                        let end = start.saturating_add(needle.len());
                        if !self.allowlist.is_value_allowed(needle) {
                            push_detected_span(
                                &mut raw_spans,
                                DetectedSecretSpan {
                                    start,
                                    end,
                                    kind: SecretKind::CustomRule,
                                    rule_name: format!("custom_plain_{rule_index}"),
                                    masked_preview: masked_secret_preview(needle),
                                    friendly_name: rule.friendly_name.clone(),
                                    priority: 0,
                                },
                            )?;
                        }
                        offset = end;
                    }
                }
                RuleMatcher::Regex { compiled, .. } => {
                    for matched in compiled.find_iter(text) {
                        let slice = matched.as_str();
                        if slice.is_empty() || self.allowlist.is_value_allowed(slice) {
                            continue;
                        }
                        push_detected_span(
                            &mut raw_spans,
                            DetectedSecretSpan {
                                start: matched.start(),
                                end: matched.end(),
                                kind: SecretKind::CustomRule,
                                rule_name: format!("custom_regex_{rule_index}"),
                                masked_preview: masked_secret_preview(slice),
                                friendly_name: rule.friendly_name.clone(),
                                priority: 0,
                            },
                        )?;
                    }
                }
            }
        }

        // 2. Built-in vendor credential patterns (priority 1..=3).
        if self.options.builtin_patterns {
            let patterns = builtin_patterns()?;
            let text_lower = text.to_ascii_lowercase();
            for pattern in patterns {
                if !matches_literal_gate(text, Some(&text_lower), pattern) {
                    continue;
                }
                for captures in pattern.regex.captures_iter(text) {
                    let matched = match pattern.capture_group {
                        Some(group) => captures.get(group),
                        None => captures.get(0),
                    };
                    let Some(span) = matched else {
                        continue;
                    };
                    if pattern.require_token_boundaries
                        && !has_token_boundaries(text, span.start(), span.end())
                    {
                        continue;
                    }
                    let secret_slice = span.as_str();
                    if secret_slice.len() < MIN_OBFUSCATE_SECRET_LEN
                        || secret_slice.len() > MAX_SECRET_VALUE_BYTES
                        || self.allowlist.is_value_allowed(secret_slice)
                    {
                        continue;
                    }
                    push_detected_span(
                        &mut raw_spans,
                        DetectedSecretSpan {
                            start: span.start(),
                            end: span.end(),
                            kind: pattern.kind,
                            rule_name: pattern.name.to_owned(),
                            masked_preview: masked_secret_preview(secret_slice),
                            friendly_name: None,
                            priority: pattern.priority,
                        },
                    )?;
                }
            }
        }

        // 3. High-entropy `.env`-style assignments and standalone high-entropy paste values.
        if self.options.high_entropy_tokens {
            self.collect_high_entropy_spans(text, &mut raw_spans)?;
        }

        Ok(deduplicate_spans(raw_spans))
    }

    fn collect_high_entropy_spans(
        &self,
        text: &str,
        out: &mut Vec<DetectedSecretSpan>,
    ) -> Result<(), SecretsError> {
        // Check standalone single-token text (e.g. pasted secret).
        let trimmed = text.trim();
        if !trimmed.is_empty()
            && !trimmed.contains(char::is_whitespace)
            && !self.allowlist.is_value_allowed(trimmed)
            && is_high_entropy_secret(trimmed)
        {
            let start = text.len().saturating_sub(text.trim_start().len());
            let end = start.saturating_add(trimmed.len());
            push_detected_span(
                out,
                DetectedSecretSpan {
                    start,
                    end,
                    kind: SecretKind::HighEntropy,
                    rule_name: "high_entropy_token".to_owned(),
                    masked_preview: masked_secret_preview(trimmed),
                    friendly_name: None,
                    priority: 5,
                },
            )?;
            return Ok(());
        }

        // Scan line-by-line for `ENV_KEY=value` or `key: value` secret assignments.
        let mut line_offset = 0_usize;
        for raw_line in text.split('\n') {
            let line = raw_line.strip_suffix('\r').unwrap_or(raw_line);
            if let Some((var_name, val_start_in_line, val_slice)) = extract_env_assignment(line) {
                if !self.allowlist.is_env_var_allowed(var_name)
                    && !self.allowlist.is_value_allowed(val_slice)
                    && is_high_entropy_secret(val_slice)
                {
                    let start = line_offset.saturating_add(val_start_in_line);
                    let end = start.saturating_add(val_slice.len());
                    push_detected_span(
                        out,
                        DetectedSecretSpan {
                            start,
                            end,
                            kind: SecretKind::HighEntropy,
                            rule_name: "high_entropy_env_assignment".to_owned(),
                            masked_preview: masked_secret_preview(val_slice),
                            friendly_name: None,
                            priority: 4,
                        },
                    )?;
                }
            }
            line_offset = line_offset.saturating_add(raw_line.len()).saturating_add(1);
        }
        Ok(())
    }
}

/// Extract `(var_name, value_start_offset, unquoted_value)` from a `.env`-style assignment line
/// such as `export SECRET_TOKEN="abc..."` or `API_KEY=xyz...`.
fn extract_env_assignment(line: &str) -> Option<(&str, usize, &str)> {
    let trimmed_start = line.trim_start();
    if trimmed_start.is_empty() || trimmed_start.starts_with('#') {
        return None;
    }
    let leading_ws = line.len().saturating_sub(trimmed_start.len());
    let (after_export, export_offset) = match trimmed_start.strip_prefix("export ") {
        Some(rest) => {
            let stripped = rest.trim_start();
            let offset = leading_ws
                .saturating_add(7)
                .saturating_add(rest.len().saturating_sub(stripped.len()));
            (stripped, offset)
        }
        None => (trimmed_start, leading_ws),
    };
    let eq_pos = after_export.find('=')?;
    let raw_key = after_export.get(..eq_pos)?.trim();
    if raw_key.is_empty()
        || !raw_key
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
    {
        return None;
    }
    let raw_val = after_export.get(eq_pos.saturating_add(1)..)?;
    let val_ws_trimmed = raw_val.trim_start();
    let val_base_offset = export_offset
        .saturating_add(eq_pos)
        .saturating_add(1)
        .saturating_add(raw_val.len().saturating_sub(val_ws_trimmed.len()));

    if let Some(after_quote) = val_ws_trimmed.strip_prefix('"') {
        let close = after_quote.find('"')?;
        let inner = after_quote.get(..close)?;
        return Some((raw_key, val_base_offset.saturating_add(1), inner));
    }
    if let Some(after_quote) = val_ws_trimmed.strip_prefix('\'') {
        let close = after_quote.find('\'')?;
        let inner = after_quote.get(..close)?;
        return Some((raw_key, val_base_offset.saturating_add(1), inner));
    }
    let token_end = val_ws_trimmed
        .find(|ch: char| ch.is_whitespace() || ch == '#')
        .unwrap_or(val_ws_trimmed.len());
    let token = val_ws_trimmed.get(..token_end)?;
    if token.is_empty() {
        return None;
    }
    Some((raw_key, val_base_offset, token))
}

fn push_detected_span(
    out: &mut Vec<DetectedSecretSpan>,
    span: DetectedSecretSpan,
) -> Result<(), SecretsError> {
    if out.len() >= MAX_SCAN_SPANS {
        return Err(SecretsError::LimitExceeded {
            resource: "scan_spans",
            limit: MAX_SCAN_SPANS,
        });
    }
    out.push(span);
    Ok(())
}

/// Deterministically resolve overlapping spans in `O(N log N)` time by lowest `priority`, then
/// longest match, then earliest start offset (`CS-37`).
pub(crate) fn deduplicate_spans(mut spans: Vec<DetectedSecretSpan>) -> Vec<DetectedSecretSpan> {
    if spans.len() <= 1 {
        return spans;
    }
    spans.sort_by(|left, right| {
        left.priority
            .cmp(&right.priority)
            .then_with(|| {
                right
                    .end
                    .saturating_sub(right.start)
                    .cmp(&left.end.saturating_sub(left.start))
            })
            .then_with(|| left.start.cmp(&right.start))
    });

    let mut accepted: BTreeMap<usize, DetectedSecretSpan> = BTreeMap::new();
    for candidate in spans {
        if candidate.start >= candidate.end {
            continue;
        }
        let overlaps_prev = accepted
            .range(..=candidate.start)
            .next_back()
            .is_some_and(|(_, existing)| existing.end > candidate.start);
        if overlaps_prev {
            continue;
        }
        let overlaps_next = accepted
            .range(candidate.start..)
            .next()
            .is_some_and(|(&next_start, _)| next_start < candidate.end);
        if overlaps_next {
            continue;
        }
        accepted.insert(candidate.start, candidate);
    }
    accepted.into_values().collect()
}

/// Refuse user-supplied secret names that resemble credentials or contain the secret value itself.
#[must_use]
pub fn is_unsafe_secret_name(raw_name: &str, secret_value: &str) -> bool {
    if name_overlaps_secret_value(raw_name, secret_value) {
        return true;
    }
    let scanner = CredentialScanner::builtin_default();
    scanner
        .scan_text(raw_name)
        .is_ok_and(|spans| !spans.is_empty())
}
