//! Reversible ephemeral HMAC-SHA256 [`SecretObfuscator`] (`R19`, `CS-54`, `CS-56`).
//!
//! Scans outbound file reads, tool results, and JSON payloads for registered and pattern-matched
//! credentials, replacing them with stable per-session `OMS_SECRET_<KIND>_<16hex>` tokens so raw
//! secrets never reach the LLM provider. Authorized write/edit and brokered secret tools restore
//! placeholders byte-for-byte via [`deobfuscate_tool_arguments`].

mod deobfuscate;
mod overlap;
mod placeholder_scan;
mod table;

use std::{
    collections::HashSet,
    fmt,
    sync::{PoisonError, RwLock, RwLockReadGuard},
};

use oms_contracts::{
    ContentBlock, SecretHandleId, SessionId, ToolArtifact, ToolOutcome, ToolOutput,
};
use serde_json::{Map, Value};

pub use self::deobfuscate::{
    DeobfuscatedArguments, DeobfuscationSink, TargetCapability, deobfuscate_tool_arguments,
};
use self::{
    deobfuscate::contains_session_placeholder_in_json,
    overlap::{
        CandidateEffect, ReplacementCandidate, blocked_by_existing_placeholder, overlaps_any,
        resolve_candidate_overlaps,
    },
    placeholder_scan::{
        collect_known_placeholder_ranges_in_str, contains_session_placeholder_in_str,
    },
    table::SessionSecretTable,
};
use crate::{
    config::{RuleAction, RuleMatcher, SecretsConfig},
    error::SecretsError,
    scanner::{
        CredentialScanner, ScannerOptions,
        env::{collect_env_secrets_from, collect_process_env_secrets},
    },
    types::{
        MAX_JSON_WALK_DEPTH, MAX_SCAN_INPUT_BYTES, MAX_SCAN_SPANS, MIN_OBFUSCATE_SECRET_LEN,
        SecretKind, SecretName, SecretPlaceholder, SecretValue, SecretsMode, SessionHmacKey,
    },
};

/// Result of obfuscating an outbound text payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObfuscatedText {
    /// Model-safe text containing only `OMS_SECRET_<KIND>_<16hex>` placeholders (or one-way
    /// redaction replacements) where secrets occurred.
    pub text: String,
    /// Total number of secret spans replaced.
    pub replacements_made: usize,
    /// Distinct reversible placeholders emitted in this pass.
    pub placeholders_used: Vec<SecretPlaceholder>,
}

/// Ephemeral per-session HMAC-SHA256 secret obfuscator.
///
/// Thread-safe (`Send + Sync`), zeroizes all secret values and key material on [`Drop`], and
/// redacts all sensitive state in [`fmt::Debug`].
pub struct SecretObfuscator {
    session_id: Option<SessionId>,
    mode: RwLock<SecretsMode>,
    config: SecretsConfig,
    table: RwLock<SessionSecretTable>,
}

impl fmt::Debug for SecretObfuscator {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let mode = *self.mode.read().unwrap_or_else(PoisonError::into_inner);
        let (entry_count, named_count) = {
            let guard = self.table.read().unwrap_or_else(PoisonError::into_inner);
            (guard.len(), guard.named_count())
        };
        formatter
            .debug_struct("SecretObfuscator")
            .field("session_id", &self.session_id)
            .field("mode", &mode)
            .field("rule_count", &self.config.rules.len())
            .field("entry_count", &entry_count)
            .field("named_count", &named_count)
            .field("hmac_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl SecretObfuscator {
    /// Construct a new session obfuscator with a freshly generated 256-bit ephemeral HMAC key.
    pub fn new(config: SecretsConfig) -> Result<Self, SecretsError> {
        let key = SessionHmacKey::generate()?;
        Self::build(None, key, config)
    }

    /// Construct a new session obfuscator bound to a typed [`SessionId`] with a fresh ephemeral
    /// HMAC key.
    pub fn with_session_id(
        session_id: SessionId,
        config: SecretsConfig,
    ) -> Result<Self, SecretsError> {
        let key = SessionHmacKey::generate()?;
        Self::build(Some(session_id), key, config)
    }

    /// Construct a session obfuscator with an explicit [`SessionHmacKey`].
    pub fn with_key(hmac_key: SessionHmacKey, config: SecretsConfig) -> Result<Self, SecretsError> {
        Self::build(None, hmac_key, config)
    }

    /// Convenience constructor with default `SecretsMode::On` configuration and a fresh session key.
    pub fn default_enabled() -> Result<Self, SecretsError> {
        Self::new(SecretsConfig::default())
    }

    fn build(
        session_id: Option<SessionId>,
        hmac_key: SessionHmacKey,
        config: SecretsConfig,
    ) -> Result<Self, SecretsError> {
        let mode = config.mode;
        let mut table = SessionSecretTable::new(hmac_key);

        // Pre-register trusted declarative plain obfuscation rules so they always receive stable
        // session tokens. Untrusted project rules are evaluated strictly in the lowest-priority
        // scanner tier so they cannot pre-empt built-in detectors or registered secrets.
        for rule in &config.rules {
            if rule.untrusted_source {
                continue;
            }
            if let (RuleMatcher::Plain(secret), RuleAction::Obfuscate) =
                (&rule.matcher, &rule.action)
            {
                if secret.len() >= MIN_OBFUSCATE_SECRET_LEN {
                    let _ = table.register_reversible(
                        secret.clone(),
                        SecretKind::CustomRule,
                        rule.friendly_name.as_deref(),
                        None,
                        false,
                        false,
                    )?;
                }
            }
        }

        Ok(Self {
            session_id,
            mode: RwLock::new(mode),
            config,
            table: RwLock::new(table),
        })
    }

    /// Return the optional [`SessionId`] associated with this obfuscator.
    #[must_use]
    pub const fn session_id(&self) -> Option<SessionId> {
        self.session_id
    }

    /// Return the current [`SecretsMode`].
    #[must_use]
    pub fn mode(&self) -> SecretsMode {
        *self.mode.read().unwrap_or_else(PoisonError::into_inner)
    }

    /// Update the active [`SecretsMode`] without discarding previously issued session placeholders.
    pub fn set_mode(&self, mode: SecretsMode) {
        let mut guard = self.mode.write().unwrap_or_else(PoisonError::into_inner);
        *guard = mode;
    }

    /// Borrow the underlying [`SecretsConfig`].
    #[must_use]
    pub const fn config(&self) -> &SecretsConfig {
        &self.config
    }

    /// Number of distinct reversible secrets tracked in this session table.
    #[must_use]
    pub fn entry_count(&self) -> usize {
        self.table
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .len()
    }

    /// Register a raw secret value into the session table and return its deterministic placeholder.
    pub fn register_secret(
        &self,
        value: SecretValue,
        kind: SecretKind,
        friendly_name: Option<&str>,
    ) -> Result<SecretPlaceholder, SecretsError> {
        let mut guard = self.table.write().unwrap_or_else(PoisonError::into_inner);
        guard.register_reversible(value, kind, friendly_name, None, true, false)
    }

    /// Register a user-named `@s:<name>` secret into this session and return its placeholder.
    pub fn register_named_secret(
        &self,
        name: SecretName,
        value: SecretValue,
    ) -> Result<SecretPlaceholder, SecretsError> {
        let label = format!("NAMED_{}", name.as_str());
        let mut guard = self.table.write().unwrap_or_else(PoisonError::into_inner);
        guard.register_reversible(
            value,
            SecretKind::Named,
            Some(&label),
            Some(name),
            true,
            false,
        )
    }

    /// Return the active placeholder for a registered `@s:<name>` secret, if present.
    #[must_use]
    pub fn lookup_named_placeholder(&self, name: &SecretName) -> Option<SecretPlaceholder> {
        self.table
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .lookup_placeholder_by_name(name)
    }

    /// Bind an explicit [`SecretHandleId`] to an active session placeholder so brokered
    /// [`oms_contracts::CapabilitySpec::SecretUse`] deobfuscation authorizes ONLY that secret.
    pub fn bind_secret_handle(
        &self,
        placeholder: &SecretPlaceholder,
        handle: SecretHandleId,
    ) -> Result<(), SecretsError> {
        let mut guard = self.table.write().unwrap_or_else(PoisonError::into_inner);
        guard.bind_secret_handle(placeholder, handle)
    }

    pub(crate) fn unbind_named_secret(&self, name: &SecretName) {
        let mut guard = self.table.write().unwrap_or_else(PoisonError::into_inner);
        guard.unbind_named_secret(name);
    }

    /// Scan an iterator of `(name, value)` environment pairs and register matching secrets into
    /// this session obfuscator (honoring `config.scan_env`, `config.scan_high_entropy_env`, and
    /// `config.allowlist`). Returns the count of newly or already registered env secrets.
    pub fn register_env_secrets_from<I, K, V>(&self, env_vars: I) -> Result<usize, SecretsError>
    where
        I: IntoIterator<Item = (K, V)>,
        K: AsRef<str>,
        V: AsRef<str>,
    {
        if !self.mode().scanner_enabled() || !self.config.scan_env {
            return Ok(0);
        }
        let candidates = collect_env_secrets_from(
            env_vars,
            &self.config.allowlist,
            self.config.scan_high_entropy_env,
        )?;
        let count = candidates.len();
        let mut guard = self.table.write().unwrap_or_else(PoisonError::into_inner);
        for candidate in candidates {
            let _ = guard.register_reversible(
                candidate.value,
                candidate.kind,
                None,
                None,
                false,
                false,
            )?;
        }
        Ok(count)
    }

    /// Scan `std::env::vars()` and register detected environment secrets into this session.
    pub fn register_process_env_secrets(&self) -> Result<usize, SecretsError> {
        if !self.mode().scanner_enabled() || !self.config.scan_env {
            return Ok(0);
        }
        let candidates =
            collect_process_env_secrets(&self.config.allowlist, self.config.scan_high_entropy_env)?;
        let count = candidates.len();
        let mut guard = self.table.write().unwrap_or_else(PoisonError::into_inner);
        for candidate in candidates {
            let _ = guard.register_reversible(
                candidate.value,
                candidate.kind,
                None,
                None,
                false,
                false,
            )?;
        }
        Ok(count)
    }

    /// Scan and obfuscate an outbound text string so raw secrets never reach the model.
    pub fn obfuscate_text(&self, text: &str) -> Result<ObfuscatedText, SecretsError> {
        if text.len() > MAX_SCAN_INPUT_BYTES {
            return Err(SecretsError::LimitExceeded {
                resource: "scan_input_bytes",
                limit: MAX_SCAN_INPUT_BYTES,
            });
        }
        let mode = self.mode();
        if text.is_empty() || !mode.protection_enabled() {
            return Ok(ObfuscatedText {
                text: text.to_owned(),
                replacements_made: 0,
                placeholders_used: Vec::new(),
            });
        }

        let existing_placeholder_ranges = collect_known_placeholder_ranges_in_str(self, text);

        // Partition trusted and untrusted candidates so untrusted project rules can never exhaust
        // `MAX_SCAN_SPANS` and cause trusted credentials to fail closed (`LimitExceeded`).
        let mut trusted_actions: Vec<ReplacementCandidate> = Vec::new();
        let mut untrusted_actions: Vec<ReplacementCandidate> = Vec::new();

        // 1. Trusted one-way replace rules (priority 0, irreversible).
        if mode.scanner_enabled() {
            collect_one_way_rule_matches(
                text,
                &self.config,
                &existing_placeholder_ranges,
                &mut trusted_actions,
            )?;
        }

        // 2. Registered session secrets (priority 1, longest first).
        {
            let guard = self.table.read().unwrap_or_else(PoisonError::into_inner);
            for entry in guard.entries_longest_first() {
                if !entry.explicit_user_grant && !mode.scanner_enabled() {
                    continue;
                }
                if entry.untrusted_source
                    && untrusted_actions.len()
                        >= MAX_SCAN_SPANS.saturating_sub(trusted_actions.len())
                {
                    continue;
                }
                let needle = entry.value.expose_secret();
                if needle.is_empty() {
                    continue;
                }
                if !entry.explicit_user_grant && self.config.allowlist.is_value_allowed(needle) {
                    continue;
                }
                let mut offset = 0_usize;
                while let Some(tail) = text.get(offset..) {
                    let Some(rel) = tail.find(needle) else {
                        break;
                    };
                    let start = offset.saturating_add(rel);
                    let end = start.saturating_add(needle.len());
                    if !blocked_by_existing_placeholder(start, end, &existing_placeholder_ranges) {
                        let candidate = ReplacementCandidate {
                            start,
                            end,
                            priority: 1,
                            untrusted: entry.untrusted_source,
                            effect: CandidateEffect::ExistingPlaceholder {
                                placeholder: entry.placeholder.clone(),
                                kind: entry.kind,
                            },
                        };
                        if entry.untrusted_source {
                            if untrusted_actions.len()
                                >= MAX_SCAN_SPANS.saturating_sub(trusted_actions.len())
                            {
                                break;
                            }
                            untrusted_actions.push(candidate);
                        } else {
                            push_replacement_candidate(&mut trusted_actions, candidate)?;
                        }
                    }
                    offset = end;
                }
            }
        }

        // 3. Dynamic regex rules, built-in vendor patterns, and high-entropy assignments (`On`).
        if mode.scanner_enabled() {
            let obfuscate_rules = self
                .config
                .rules
                .iter()
                .filter(|rule| matches!(rule.action, RuleAction::Obfuscate))
                .cloned()
                .collect();
            let scanner = CredentialScanner::new(
                ScannerOptions {
                    builtin_patterns: self.config.scan_builtin_patterns,
                    high_entropy_tokens: self.config.scan_high_entropy_env,
                },
                obfuscate_rules,
                self.config.allowlist.clone(),
            );
            for span in scanner.scan_text(text)? {
                if overlaps_any(span.start, span.end, &existing_placeholder_ranges) {
                    continue;
                }
                let candidate = ReplacementCandidate {
                    start: span.start,
                    end: span.end,
                    priority: span.priority.saturating_add(2),
                    untrusted: span.untrusted,
                    effect: CandidateEffect::MintReversible {
                        kind: span.kind,
                        friendly_name: span.friendly_name,
                        untrusted_source: span.untrusted,
                        redact_if_short: span.truncated_tail,
                    },
                };
                if span.untrusted {
                    if untrusted_actions.len()
                        < MAX_SCAN_SPANS.saturating_sub(trusted_actions.len())
                    {
                        untrusted_actions.push(candidate);
                    }
                } else {
                    push_replacement_candidate(&mut trusted_actions, candidate)?;
                }
            }
        }

        // Admit untrusted project candidates strictly into remaining capacity after all trusted
        // candidates across Steps 1–3 have been collected.
        let remaining_untrusted_capacity = MAX_SCAN_SPANS.saturating_sub(trusted_actions.len());
        trusted_actions.extend(
            untrusted_actions
                .into_iter()
                .take(remaining_untrusted_capacity),
        );

        if trusted_actions.is_empty() {
            return Ok(ObfuscatedText {
                text: text.to_owned(),
                replacements_made: 0,
                placeholders_used: Vec::new(),
            });
        }

        let resolved = resolve_candidate_overlaps(trusted_actions, &existing_placeholder_ranges);
        let mut out = String::with_capacity(text.len());
        let mut placeholders_used: Vec<SecretPlaceholder> = Vec::new();
        let mut seen_placeholders: HashSet<SecretPlaceholder> = HashSet::new();
        let mut replacements_made = 0_usize;
        let mut cursor = 0_usize;

        for candidate in resolved {
            if let Some(prefix) = text.get(cursor..candidate.start) {
                out.push_str(prefix);
            }
            match candidate.effect {
                CandidateEffect::OneWayReplace(replacement) => {
                    out.push_str(&replacement);
                    replacements_made = replacements_made.saturating_add(1);
                }
                CandidateEffect::ExistingPlaceholder { placeholder, .. } => {
                    out.push_str(placeholder.as_str());
                    if seen_placeholders.insert(placeholder.clone()) {
                        placeholders_used.push(placeholder);
                    }
                    replacements_made = replacements_made.saturating_add(1);
                }
                CandidateEffect::MintReversible {
                    kind,
                    friendly_name,
                    untrusted_source,
                    redact_if_short,
                } => {
                    let Some(raw_slice) = text.get(candidate.start..candidate.end) else {
                        cursor = candidate.end;
                        continue;
                    };
                    if redact_if_short && raw_slice.len() < MIN_OBFUSCATE_SECRET_LEN {
                        out.push_str("[REDACTED]");
                        replacements_made = replacements_made.saturating_add(1);
                        cursor = candidate.end;
                        continue;
                    }
                    let secret_val = SecretValue::new(raw_slice)?;
                    let placeholder = {
                        let mut guard = self.table.write().unwrap_or_else(PoisonError::into_inner);
                        if untrusted_source && !guard.can_register_untrusted() {
                            out.push_str(raw_slice);
                            cursor = candidate.end;
                            continue;
                        }
                        guard.register_reversible(
                            secret_val,
                            kind,
                            friendly_name.as_deref(),
                            None,
                            false,
                            untrusted_source,
                        )?
                    };
                    out.push_str(placeholder.as_str());
                    if seen_placeholders.insert(placeholder.clone()) {
                        placeholders_used.push(placeholder);
                    }
                    replacements_made = replacements_made.saturating_add(1);
                }
            }
            cursor = candidate.end;
        }

        if let Some(tail) = text.get(cursor..) {
            out.push_str(tail);
        }

        Ok(ObfuscatedText {
            text: out,
            replacements_made,
            placeholders_used,
        })
    }

    /// Obfuscate a file read result, honoring `.oms/secrets.yml` `allowlist.paths` globs for
    /// non-user-registered secrets while still protecting explicitly registered `@s:<name>` values.
    pub fn obfuscate_file_read(
        &self,
        relative_path: &str,
        content: &str,
    ) -> Result<ObfuscatedText, SecretsError> {
        if self.config.allowlist.is_path_allowed(relative_path) {
            return self.obfuscate_explicit_grants_only(content);
        }
        self.obfuscate_text(content)
    }

    /// Obfuscate all string values in a JSON value (preserving object keys) with bounded depth.
    pub fn obfuscate_json(&self, value: &Value) -> Result<Value, SecretsError> {
        self.obfuscate_json_depth(value, 0)
    }

    /// Obfuscate an outbound [`ToolOutput`] (content blocks, artifact names/labels, redaction
    /// reasons, nested tool outcomes, and `details_json`) so tool results never leak raw secrets
    /// to the model.
    pub fn obfuscate_tool_output(&self, output: &ToolOutput) -> Result<ToolOutput, SecretsError> {
        let mut content_blocks = Vec::with_capacity(output.content_blocks.len());
        for block in &output.content_blocks {
            content_blocks.push(self.obfuscate_content_block(block)?);
        }
        let details_json = self.obfuscate_json(&output.details_json)?;
        let mut artifacts = Vec::with_capacity(output.artifacts.len());
        for artifact in &output.artifacts {
            artifacts.push(ToolArtifact {
                name: self.obfuscate_text(&artifact.name)?.text,
                media_type: artifact.media_type.clone(),
                blob_ref: artifact.blob_ref.clone(),
                digest: artifact.digest.clone(),
                byte_size: artifact.byte_size,
            });
        }
        Ok(ToolOutput {
            content_blocks,
            details_json,
            is_error: output.is_error,
            artifacts,
        })
    }

    /// Capability-gated lossless restoration of placeholders inside tool arguments.
    ///
    /// Delegates directly to [`deobfuscate_tool_arguments`].
    pub fn deobfuscate_tool_arguments(
        &self,
        json_value: &Value,
        target_cap: &TargetCapability,
    ) -> Result<DeobfuscatedArguments, SecretsError> {
        deobfuscate_tool_arguments(self, json_value, target_cap)
    }

    /// Returns `true` if `text` contains at least one placeholder owned by this session.
    #[must_use]
    pub fn contains_known_placeholder(&self, text: &str) -> bool {
        contains_session_placeholder_in_str(self, text)
    }

    /// Returns `true` if `value` contains at least one placeholder owned by this session.
    pub fn contains_known_placeholder_json(&self, value: &Value) -> Result<bool, SecretsError> {
        contains_session_placeholder_in_json(self, value, 0)
    }

    fn read_table(&self) -> RwLockReadGuard<'_, SessionSecretTable> {
        self.table.read().unwrap_or_else(PoisonError::into_inner)
    }

    fn obfuscate_explicit_grants_only(&self, text: &str) -> Result<ObfuscatedText, SecretsError> {
        if text.len() > MAX_SCAN_INPUT_BYTES {
            return Err(SecretsError::LimitExceeded {
                resource: "scan_input_bytes",
                limit: MAX_SCAN_INPUT_BYTES,
            });
        }
        if text.is_empty() || !self.mode().protection_enabled() {
            return Ok(ObfuscatedText {
                text: text.to_owned(),
                replacements_made: 0,
                placeholders_used: Vec::new(),
            });
        }
        let existing_placeholder_ranges = collect_known_placeholder_ranges_in_str(self, text);

        let mut actions = Vec::new();
        {
            let guard = self.table.read().unwrap_or_else(PoisonError::into_inner);
            for entry in guard.entries_longest_first() {
                if !entry.explicit_user_grant {
                    continue;
                }
                let needle = entry.value.expose_secret();
                let mut offset = 0_usize;
                while let Some(tail) = text.get(offset..) {
                    let Some(rel) = tail.find(needle) else {
                        break;
                    };
                    let start = offset.saturating_add(rel);
                    let end = start.saturating_add(needle.len());
                    if !blocked_by_existing_placeholder(start, end, &existing_placeholder_ranges) {
                        push_replacement_candidate(
                            &mut actions,
                            ReplacementCandidate {
                                start,
                                end,
                                priority: 1,
                                untrusted: false,
                                effect: CandidateEffect::ExistingPlaceholder {
                                    placeholder: entry.placeholder.clone(),
                                    kind: entry.kind,
                                },
                            },
                        )?;
                    }
                    offset = end;
                }
            }
        }
        if actions.is_empty() {
            return Ok(ObfuscatedText {
                text: text.to_owned(),
                replacements_made: 0,
                placeholders_used: Vec::new(),
            });
        }

        let resolved = resolve_candidate_overlaps(actions, &existing_placeholder_ranges);
        let mut out = String::with_capacity(text.len());
        let mut placeholders_used = Vec::new();
        let mut seen_placeholders: HashSet<SecretPlaceholder> = HashSet::new();
        let mut replacements_made = 0_usize;
        let mut cursor = 0_usize;

        for candidate in resolved {
            if let Some(prefix) = text.get(cursor..candidate.start) {
                out.push_str(prefix);
            }
            match candidate.effect {
                CandidateEffect::OneWayReplace(replacement) => {
                    out.push_str(&replacement);
                    replacements_made = replacements_made.saturating_add(1);
                }
                CandidateEffect::ExistingPlaceholder { placeholder, .. } => {
                    out.push_str(placeholder.as_str());
                    if seen_placeholders.insert(placeholder.clone()) {
                        placeholders_used.push(placeholder);
                    }
                    replacements_made = replacements_made.saturating_add(1);
                }
                CandidateEffect::MintReversible {
                    kind,
                    friendly_name,
                    ..
                } => {
                    let Some(raw_slice) = text.get(candidate.start..candidate.end) else {
                        cursor = candidate.end;
                        continue;
                    };
                    let secret_val = SecretValue::new(raw_slice)?;
                    let placeholder = {
                        let mut guard = self.table.write().unwrap_or_else(PoisonError::into_inner);
                        guard.register_reversible(
                            secret_val,
                            kind,
                            friendly_name.as_deref(),
                            None,
                            true,
                            false,
                        )?
                    };
                    out.push_str(placeholder.as_str());
                    if seen_placeholders.insert(placeholder.clone()) {
                        placeholders_used.push(placeholder);
                    }
                    replacements_made = replacements_made.saturating_add(1);
                }
            }
            cursor = candidate.end;
        }
        if let Some(tail) = text.get(cursor..) {
            out.push_str(tail);
        }
        Ok(ObfuscatedText {
            text: out,
            replacements_made,
            placeholders_used,
        })
    }

    fn obfuscate_json_depth(&self, value: &Value, depth: usize) -> Result<Value, SecretsError> {
        if depth > MAX_JSON_WALK_DEPTH {
            return Err(SecretsError::LimitExceeded {
                resource: "json_walk_depth",
                limit: MAX_JSON_WALK_DEPTH,
            });
        }
        match value {
            Value::String(text) => Ok(Value::String(self.obfuscate_text(text)?.text)),
            Value::Array(items) => {
                let mut out = Vec::with_capacity(items.len());
                let next_depth = depth.saturating_add(1);
                for item in items {
                    out.push(self.obfuscate_json_depth(item, next_depth)?);
                }
                Ok(Value::Array(out))
            }
            Value::Object(map) => {
                let mut out = Map::with_capacity(map.len());
                let next_depth = depth.saturating_add(1);
                for (key, field_val) in map {
                    out.insert(
                        key.clone(),
                        self.obfuscate_json_depth(field_val, next_depth)?,
                    );
                }
                Ok(Value::Object(out))
            }
            Value::Null | Value::Bool(_) | Value::Number(_) => Ok(value.clone()),
        }
    }

    fn obfuscate_content_block(&self, block: &ContentBlock) -> Result<ContentBlock, SecretsError> {
        match block {
            ContentBlock::Text { text } => Ok(ContentBlock::Text {
                text: self.obfuscate_text(text)?.text,
            }),
            ContentBlock::Reasoning { text, signature } => Ok(ContentBlock::Reasoning {
                text: self.obfuscate_text(text)?.text,
                signature: signature.clone(),
            }),
            ContentBlock::ToolCall(call) => {
                let mut cloned = call.clone();
                cloned.arguments_json = self.obfuscate_json(&call.arguments_json)?;
                Ok(ContentBlock::ToolCall(cloned))
            }
            ContentBlock::ToolResult(result) => {
                let mut cloned = result.clone();
                cloned.outcome = match &result.outcome {
                    ToolOutcome::Completed { output } => ToolOutcome::Completed {
                        output: self.obfuscate_tool_output(output)?,
                    },
                    ToolOutcome::Failed {
                        error_code,
                        message,
                        retryable,
                    } => ToolOutcome::Failed {
                        error_code: error_code.clone(),
                        message: self.obfuscate_text(message)?.text,
                        retryable: *retryable,
                    },
                    ToolOutcome::Denied {
                        reason,
                        hard_denial,
                    } => ToolOutcome::Denied {
                        reason: self.obfuscate_text(reason)?.text,
                        hard_denial: *hard_denial,
                    },
                    ToolOutcome::Cancelled {
                        reason,
                        non_execution_proven,
                    } => ToolOutcome::Cancelled {
                        reason: self.obfuscate_text(reason)?.text,
                        non_execution_proven: *non_execution_proven,
                    },
                    ToolOutcome::OutcomeUnknown {
                        reason,
                        last_observed_state,
                    } => ToolOutcome::OutcomeUnknown {
                        reason: self.obfuscate_text(reason)?.text,
                        last_observed_state: *last_observed_state,
                    },
                };
                Ok(ContentBlock::ToolResult(cloned))
            }
            ContentBlock::ArtifactRef {
                blob_ref,
                media_type,
                label,
            } => {
                let obfuscated_label = match label {
                    Some(text) => Some(self.obfuscate_text(text)?.text),
                    None => None,
                };
                Ok(ContentBlock::ArtifactRef {
                    blob_ref: blob_ref.clone(),
                    media_type: media_type.clone(),
                    label: obfuscated_label,
                })
            }
            ContentBlock::Redacted { reason, digest } => Ok(ContentBlock::Redacted {
                reason: self.obfuscate_text(reason)?.text,
                digest: digest.clone(),
            }),
            ContentBlock::ImageRef { .. } => Ok(block.clone()),
        }
    }
}

fn push_replacement_candidate(
    out: &mut Vec<ReplacementCandidate>,
    candidate: ReplacementCandidate,
) -> Result<(), SecretsError> {
    if out.len() >= MAX_SCAN_SPANS {
        return Err(SecretsError::LimitExceeded {
            resource: "scan_spans",
            limit: MAX_SCAN_SPANS,
        });
    }
    out.push(candidate);
    Ok(())
}

fn collect_one_way_rule_matches(
    text: &str,
    config: &SecretsConfig,
    existing_placeholders: &[(usize, usize)],
    out: &mut Vec<ReplacementCandidate>,
) -> Result<(), SecretsError> {
    for rule in &config.rules {
        if rule.untrusted_source {
            continue;
        }
        let RuleAction::Replace { replacement } = &rule.action else {
            continue;
        };
        match &rule.matcher {
            RuleMatcher::Plain(secret) => {
                let needle = secret.expose_secret();
                if needle.is_empty() || config.allowlist.is_value_allowed(needle) {
                    continue;
                }
                let mut offset = 0_usize;
                while let Some(tail) = text.get(offset..) {
                    let Some(rel) = tail.find(needle) else {
                        break;
                    };
                    let start = offset.saturating_add(rel);
                    let end = start.saturating_add(needle.len());
                    if !overlaps_any(start, end, existing_placeholders) {
                        push_replacement_candidate(
                            out,
                            ReplacementCandidate {
                                start,
                                end,
                                priority: 0,
                                untrusted: false,
                                effect: CandidateEffect::OneWayReplace(replacement.clone()),
                            },
                        )?;
                    }
                    offset = end;
                }
            }
            RuleMatcher::Regex { compiled, .. } => {
                for matched in compiled.find_iter(text) {
                    let slice = matched.as_str();
                    if slice.is_empty()
                        || config.allowlist.is_value_allowed(slice)
                        || overlaps_any(matched.start(), matched.end(), existing_placeholders)
                    {
                        continue;
                    }
                    push_replacement_candidate(
                        out,
                        ReplacementCandidate {
                            start: matched.start(),
                            end: matched.end(),
                            priority: 0,
                            untrusted: false,
                            effect: CandidateEffect::OneWayReplace(replacement.clone()),
                        },
                    )?;
                }
            }
        }
    }
    Ok(())
}
