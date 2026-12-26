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
    /// Internal priority for deterministic overlap resolution (lower wins on equal span length).
    pub(crate) priority: u8,
    /// True when matched solely by an untrusted project rule.
    pub(crate) untrusted: bool,
    /// True when matched by a built-in vendor credential pattern.
    pub(crate) from_builtin: bool,
    /// True when this span is a remainder tail trimmed from a partially overlapping trusted span
    /// whose merged length exceeded [`MAX_SECRET_VALUE_BYTES`].
    pub(crate) truncated_tail: bool,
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

        // 1. Trusted declarative `.oms/secrets.yml` rules (priority 0).
        self.collect_declarative_rule_spans(text, false, &mut raw_spans)?;

        // 2. Built-in vendor credential patterns (priority 0..=3).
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
                            untrusted: false,
                            from_builtin: true,
                            truncated_tail: false,
                        },
                    )?;
                }
            }
        }

        // 3. High-entropy `.env`-style assignments and standalone high-entropy paste values.
        if self.options.high_entropy_tokens {
            self.collect_high_entropy_spans(text, &mut raw_spans)?;
        }

        // 4. Untrusted project rules (evaluated last, capped gracefully, disjoint from trusted).
        self.collect_declarative_rule_spans(text, true, &mut raw_spans)?;

        Ok(deduplicate_spans(text, raw_spans))
    }

    fn collect_declarative_rule_spans(
        &self,
        text: &str,
        untrusted_only: bool,
        raw_spans: &mut Vec<DetectedSecretSpan>,
    ) -> Result<(), SecretsError> {
        for (rule_index, rule) in self.rules.iter().enumerate() {
            if rule.untrusted_source != untrusted_only {
                continue;
            }
            let min_len = if untrusted_only {
                MIN_OBFUSCATE_SECRET_LEN
            } else {
                1
            };
            let friendly_name = if untrusted_only {
                None
            } else {
                rule.friendly_name.clone()
            };
            match &rule.matcher {
                RuleMatcher::Plain(secret) => {
                    let needle = secret.expose_secret();
                    if needle.len() < min_len || needle.len() > MAX_SECRET_VALUE_BYTES {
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
                            let span = DetectedSecretSpan {
                                start,
                                end,
                                kind: SecretKind::CustomRule,
                                rule_name: format!("custom_plain_{rule_index}"),
                                masked_preview: masked_secret_preview(needle),
                                friendly_name: friendly_name.clone(),
                                priority: 0,
                                untrusted: untrusted_only,
                                from_builtin: false,
                                truncated_tail: false,
                            };
                            if untrusted_only {
                                if raw_spans.len() >= MAX_SCAN_SPANS {
                                    return Ok(());
                                }
                                raw_spans.push(span);
                            } else {
                                push_detected_span(raw_spans, span)?;
                            }
                        }
                        offset = end;
                    }
                }
                RuleMatcher::Regex { compiled, .. } => {
                    for matched in compiled.find_iter(text) {
                        let slice = matched.as_str();
                        if slice.len() < min_len
                            || slice.len() > MAX_SECRET_VALUE_BYTES
                            || self.allowlist.is_value_allowed(slice)
                        {
                            continue;
                        }
                        let span = DetectedSecretSpan {
                            start: matched.start(),
                            end: matched.end(),
                            kind: SecretKind::CustomRule,
                            rule_name: format!("custom_regex_{rule_index}"),
                            masked_preview: masked_secret_preview(slice),
                            friendly_name: friendly_name.clone(),
                            priority: 0,
                            untrusted: untrusted_only,
                            from_builtin: false,
                            truncated_tail: false,
                        };
                        if untrusted_only {
                            if raw_spans.len() >= MAX_SCAN_SPANS {
                                return Ok(());
                            }
                            raw_spans.push(span);
                        } else {
                            push_detected_span(raw_spans, span)?;
                        }
                    }
                }
            }
        }
        Ok(())
    }

    fn collect_high_entropy_spans(
        &self,
        text: &str,
        out: &mut Vec<DetectedSecretSpan>,
    ) -> Result<(), SecretsError> {
        // Evaluate single-line `KEY=VALUE` assignments before standalone single-token detection so
        // `allowlist.env_vars` / `allowlist.values` are honored and `KEY=` is never swallowed.
        let trimmed = text.trim();
        let is_single_token = !trimmed.is_empty() && !trimmed.contains(char::is_whitespace);
        let single_token_is_env_assignment =
            is_single_token && extract_env_assignment(trimmed).is_some();

        if is_single_token && !single_token_is_env_assignment {
            let start = text.len().saturating_sub(text.trim_start().len());
            let end = start.saturating_add(trimmed.len());
            let overlaps_builtin = out
                .iter()
                .any(|span| span.from_builtin && span.start < end && start < span.end);
            if !overlaps_builtin
                && !self.allowlist.is_value_allowed(trimmed)
                && is_high_entropy_secret(trimmed)
            {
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
                        untrusted: false,
                        from_builtin: false,
                        truncated_tail: false,
                    },
                )?;
            }
            return Ok(());
        }

        // Scan line-by-line for `ENV_KEY=value` secret assignments.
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
                            untrusted: false,
                            from_builtin: false,
                            truncated_tail: false,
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
    let first_key_byte = raw_key.as_bytes().first().copied()?;
    if !(first_key_byte.is_ascii_alphabetic() || first_key_byte == b'_')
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
    if val_ws_trimmed.starts_with('#') {
        return None;
    }
    let token_end = val_ws_trimmed
        .find(char::is_whitespace)
        .unwrap_or(val_ws_trimmed.len());
    let token = val_ws_trimmed.get(..token_end)?;
    // Reject empty values and bare trailing `=` (which appears on base64 `==` padding).
    if token.is_empty() || token == "=" {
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

/// Deterministically resolve overlapping spans in `O(N log N)` time: trusted spans run first
/// ordered by longest match, then lowest `priority`, then earliest start offset (merging partial
/// overlaps within [`MAX_SECRET_VALUE_BYTES`], or emitting uncovered tails when merging would
/// exceed [`MAX_SECRET_VALUE_BYTES`]); untrusted spans may only occupy disjoint gaps.
pub(crate) fn deduplicate_spans(
    text: &str,
    spans: Vec<DetectedSecretSpan>,
) -> Vec<DetectedSecretSpan> {
    if spans.is_empty() {
        return spans;
    }

    let mut trusted_spans = Vec::new();
    let mut untrusted_spans = Vec::new();
    for span in spans {
        if span.start >= span.end {
            continue;
        }
        if span.untrusted {
            untrusted_spans.push(span);
        } else {
            trusted_spans.push(span);
        }
    }

    let sort_spans = |items: &mut [DetectedSecretSpan]| {
        items.sort_by(|left, right| {
            right
                .end
                .saturating_sub(right.start)
                .cmp(&left.end.saturating_sub(left.start))
                .then_with(|| left.priority.cmp(&right.priority))
                .then_with(|| left.start.cmp(&right.start))
        });
    };

    sort_spans(&mut trusted_spans);
    sort_spans(&mut untrusted_spans);

    let mut accepted: BTreeMap<usize, DetectedSecretSpan> = BTreeMap::new();
    for candidate in trusted_spans {
        let mut keys = Vec::new();
        if let Some((&prev_key, prev_span)) = accepted.range(..=candidate.start).next_back() {
            if prev_span.end > candidate.start {
                keys.push(prev_key);
            }
        }
        for (&next_key, next_span) in accepted.range(candidate.start..) {
            if next_span.start >= candidate.end {
                break;
            }
            if keys.last().copied() != Some(next_key) {
                keys.push(next_key);
            }
        }

        if keys.is_empty() {
            accepted.insert(candidate.start, candidate);
            continue;
        }
        if keys.len() == 1 {
            if let Some(only_key) = keys.first() {
                if let Some(existing) = accepted.get(only_key) {
                    if existing.start <= candidate.start && existing.end >= candidate.end {
                        continue;
                    }
                }
            }
        }

        let mut merged_start = candidate.start;
        let mut merged_end = candidate.end;
        let mut winning_len = candidate.end.saturating_sub(candidate.start);
        let mut winning_priority = candidate.priority;
        let mut winning_start = candidate.start;
        let mut winning_kind = candidate.kind;
        let mut winning_rule_name = candidate.rule_name.clone();
        let mut winning_friendly_name = candidate.friendly_name.clone();
        let mut winning_from_builtin = candidate.from_builtin;
        let mut all_truncated_tail = candidate.truncated_tail;

        for key in &keys {
            let Some(existing) = accepted.get(key) else {
                continue;
            };
            merged_start = merged_start.min(existing.start);
            merged_end = merged_end.max(existing.end);
            all_truncated_tail &= existing.truncated_tail;
            let existing_len = existing.end.saturating_sub(existing.start);
            let existing_wins = existing_len > winning_len
                || (existing_len == winning_len
                    && (existing.priority < winning_priority
                        || (existing.priority == winning_priority
                            && existing.start < winning_start)));
            if existing_wins {
                winning_len = existing_len;
                winning_priority = existing.priority;
                winning_start = existing.start;
                winning_kind = existing.kind;
                winning_rule_name.clone_from(&existing.rule_name);
                winning_friendly_name.clone_from(&existing.friendly_name);
                winning_from_builtin = existing.from_builtin;
            }
        }

        if merged_end.saturating_sub(merged_start) <= MAX_SECRET_VALUE_BYTES {
            for key in &keys {
                accepted.remove(key);
            }
            let merged_slice = text.get(merged_start..merged_end).unwrap_or("");
            accepted.insert(
                merged_start,
                DetectedSecretSpan {
                    start: merged_start,
                    end: merged_end,
                    kind: winning_kind,
                    rule_name: winning_rule_name,
                    masked_preview: masked_secret_preview(merged_slice),
                    friendly_name: winning_friendly_name,
                    priority: winning_priority,
                    untrusted: false,
                    from_builtin: winning_from_builtin,
                    truncated_tail: all_truncated_tail,
                },
            );
        } else {
            let blockers: Vec<(usize, usize)> = keys
                .iter()
                .filter_map(|key| accepted.get(key).map(|entry| (entry.start, entry.end)))
                .collect();
            let uncovered = subtract_sorted_ranges(candidate.start, candidate.end, &blockers);
            for (sub_start, sub_end) in uncovered {
                let tail_slice = text.get(sub_start..sub_end).unwrap_or("");
                accepted.insert(
                    sub_start,
                    DetectedSecretSpan {
                        start: sub_start,
                        end: sub_end,
                        kind: candidate.kind,
                        rule_name: candidate.rule_name.clone(),
                        masked_preview: masked_secret_preview(tail_slice),
                        friendly_name: candidate.friendly_name.clone(),
                        priority: candidate.priority,
                        untrusted: false,
                        from_builtin: candidate.from_builtin,
                        truncated_tail: true,
                    },
                );
            }
        }
    }

    for candidate in untrusted_spans {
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

fn subtract_sorted_ranges(
    start: usize,
    end: usize,
    blockers: &[(usize, usize)],
) -> Vec<(usize, usize)> {
    let mut cursor = start;
    let mut out = Vec::new();
    let first = blockers.partition_point(|&(_, block_end)| block_end <= start);
    if let Some(tail) = blockers.get(first..) {
        for &(block_start, block_end) in tail {
            if block_start >= end {
                break;
            }
            if block_start > cursor {
                out.push((cursor, block_start));
            }
            if block_end > cursor {
                cursor = block_end;
            }
            if cursor >= end {
                break;
            }
        }
    }
    if cursor < end {
        out.push((cursor, end));
    }
    out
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
