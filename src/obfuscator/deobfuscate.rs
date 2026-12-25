//! Capability-gated lossless tool argument deobfuscation (`[P1-26]`, `CS-34`, `CS-54`, `R19`).
//!
//! Restores `OMS_SECRET_<KIND>_<16hex>` placeholders ONLY when BOTH the target sink classification
//! and the presented [`oms_contracts::CapabilitySpec`] explicitly authorize secret restoration
//! (`FsWrite` for file write/edit tools or origin-matched `SecretUse` for brokered secret tools).
//! Untrusted shell execution, raw network egress, read-only tools, and log/transcript sinks fail
//! closed immediately.

use std::{fmt, mem, sync::OnceLock};

use oms_contracts::{CapabilitySpec, ToolInvocation};
use oms_security_runtime::parse_canonical_origin;
use regex::Regex;
use serde_json::{Map, Value};
use zeroize::Zeroize as _;

use crate::{
    error::SecretsError,
    obfuscator::SecretObfuscator,
    types::{MAX_JSON_WALK_DEPTH, SecretPlaceholder},
};

/// Explicit classification of the sink receiving deobfuscated tool arguments.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DeobfuscationSink {
    /// Authorized local file write or edit tool (requires [`CapabilitySpec::FsWrite`]).
    FileWriteEdit,
    /// Authorized brokered secret-consuming tool (requires [`CapabilitySpec::SecretUse`] matching
    /// `destination_origin`).
    BrokeredSecretTool {
        /// Canonical origin bound to the secret capability (e.g. `"https://api.example.com"`).
        destination_origin: String,
    },
    /// Shell or arbitrary process execution — ALWAYS DENIED.
    ShellExec,
    /// Raw network egress outside the credential broker — ALWAYS DENIED.
    NetworkEgress,
    /// Logging, telemetry, diagnostics, or transcript persistence — ALWAYS DENIED.
    LogOrTranscript,
    /// Read-only inspection tool — ALWAYS DENIED.
    ReadOnlyTool,
}

impl DeobfuscationSink {
    /// Human-readable sink label for fail-closed denial diagnostics.
    #[must_use]
    pub const fn label(&self) -> &'static str {
        match self {
            Self::FileWriteEdit => "file_write_edit",
            Self::BrokeredSecretTool { .. } => "brokered_secret_tool",
            Self::ShellExec => "shell_exec",
            Self::NetworkEgress => "network_egress",
            Self::LogOrTranscript => "log_or_transcript",
            Self::ReadOnlyTool => "read_only_tool",
        }
    }
}

/// Target capability authorization supplied to [`deobfuscate_tool_arguments`].
///
/// Enforces fail-closed sink authorization (`CS-34`): deobfuscation is permitted ONLY for
/// [`DeobfuscationSink::FileWriteEdit`] paired with [`CapabilitySpec::FsWrite`] or
/// [`DeobfuscationSink::BrokeredSecretTool`] paired with an origin-matched
/// [`CapabilitySpec::SecretUse`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TargetCapability {
    /// Explicit destination sink classification.
    pub sink: DeobfuscationSink,
    /// Resource-scoped OMS capability presented by the caller.
    pub capability: CapabilitySpec,
    /// Optional allowlist of top-level JSON argument keys eligible for placeholder restoration
    /// (e.g. `["content", "old_string", "new_string"]`). When set, any known session placeholder
    /// appearing outside these fields fails closed with [`SecretsError::DeobfuscationDenied`].
    pub allowed_argument_fields: Option<Vec<String>>,
}

impl TargetCapability {
    /// Derive a [`TargetCapability`] directly from a single [`CapabilitySpec`].
    ///
    /// - `FsWrite` maps to [`DeobfuscationSink::FileWriteEdit`] (authorized).
    /// - `SecretUse` maps to [`DeobfuscationSink::BrokeredSecretTool`] (authorized when origin is
    ///   a valid canonical HTTP(S) origin and operation is non-empty).
    /// - All other capabilities (`ProcessSpawn`, `NetworkConnect`, `FsRead`, `SessionRead`,
    ///   `SessionAppend`, `ArtifactRead`, `Delegate`) map to denied sinks and fail closed!
    #[must_use]
    pub fn from_capability(capability: CapabilitySpec) -> Self {
        let sink = match &capability {
            CapabilitySpec::FsWrite { .. } => DeobfuscationSink::FileWriteEdit,
            CapabilitySpec::SecretUse {
                destination_origin, ..
            } => DeobfuscationSink::BrokeredSecretTool {
                destination_origin: destination_origin.clone(),
            },
            CapabilitySpec::ProcessSpawn { .. } => DeobfuscationSink::ShellExec,
            CapabilitySpec::NetworkConnect { .. } => DeobfuscationSink::NetworkEgress,
            CapabilitySpec::FsRead { .. } | CapabilitySpec::Delegate { .. } => {
                DeobfuscationSink::ReadOnlyTool
            }
            CapabilitySpec::SessionRead { .. }
            | CapabilitySpec::SessionAppend { .. }
            | CapabilitySpec::ArtifactRead { .. } => DeobfuscationSink::LogOrTranscript,
        };
        Self {
            sink,
            capability,
            allowed_argument_fields: None,
        }
    }

    /// Construct a target capability for a file write/edit sink. Fails closed on authorization if
    /// `capability` is not [`CapabilitySpec::FsWrite`].
    #[must_use]
    pub const fn for_file_write(capability: CapabilitySpec) -> Self {
        Self {
            sink: DeobfuscationSink::FileWriteEdit,
            capability,
            allowed_argument_fields: None,
        }
    }

    /// Construct a target capability for a brokered secret sink bound to `destination_origin`.
    #[must_use]
    pub fn for_brokered_secret(
        capability: CapabilitySpec,
        destination_origin: impl Into<String>,
    ) -> Self {
        Self {
            sink: DeobfuscationSink::BrokeredSecretTool {
                destination_origin: destination_origin.into(),
            },
            capability,
            allowed_argument_fields: None,
        }
    }

    /// Construct a target capability pairing an explicit sink with a capability grant.
    #[must_use]
    pub const fn for_sink(sink: DeobfuscationSink, capability: CapabilitySpec) -> Self {
        Self {
            sink,
            capability,
            allowed_argument_fields: None,
        }
    }

    /// Restrict deobfuscation to specific top-level JSON argument keys (e.g. `["content"]`).
    #[must_use]
    pub fn with_allowed_argument_fields(mut self, fields: Vec<String>) -> Self {
        self.allowed_argument_fields = Some(fields);
        self
    }

    /// Authorize a [`ToolInvocation`] for `sink` by inspecting all of its `granted_capabilities`.
    ///
    /// Fails closed if the invocation carries ANY disallowed egress, persistence, or delegation
    /// capability (`ProcessSpawn`, `NetworkConnect`, `SessionAppend`, or `Delegate`), preventing
    /// mixed-capability tools from leaking deobfuscated secrets into shell commands, raw sockets,
    /// session transcripts, or delegated child invocations.
    pub fn authorize_invocation(
        invocation: &ToolInvocation,
        sink: &DeobfuscationSink,
    ) -> Result<Self, SecretsError> {
        for cap in &invocation.granted_capabilities {
            match cap {
                CapabilitySpec::ProcessSpawn { .. } => {
                    return Err(SecretsError::DeobfuscationDenied {
                        sink: sink.label().to_owned(),
                        reason: "tool invocation holds process_spawn capability; refusing secret restoration"
                            .to_owned(),
                    });
                }
                CapabilitySpec::NetworkConnect { .. } => {
                    return Err(SecretsError::DeobfuscationDenied {
                        sink: sink.label().to_owned(),
                        reason: "tool invocation holds raw network_connect capability; refusing secret restoration"
                            .to_owned(),
                    });
                }
                CapabilitySpec::SessionAppend { .. } => {
                    return Err(SecretsError::DeobfuscationDenied {
                        sink: sink.label().to_owned(),
                        reason: "tool invocation holds session_append capability; refusing secret restoration"
                            .to_owned(),
                    });
                }
                CapabilitySpec::Delegate { .. } => {
                    return Err(SecretsError::DeobfuscationDenied {
                        sink: sink.label().to_owned(),
                        reason:
                            "tool invocation holds delegate capability; refusing secret restoration"
                                .to_owned(),
                    });
                }
                CapabilitySpec::FsRead { .. }
                | CapabilitySpec::FsWrite { .. }
                | CapabilitySpec::SecretUse { .. }
                | CapabilitySpec::SessionRead { .. }
                | CapabilitySpec::ArtifactRead { .. } => {}
            }
        }

        match sink {
            DeobfuscationSink::FileWriteEdit => {
                let matching = invocation
                    .granted_capabilities
                    .iter()
                    .find(|cap| matches!(cap, CapabilitySpec::FsWrite { .. }))
                    .cloned()
                    .ok_or_else(|| SecretsError::DeobfuscationDenied {
                        sink: sink.label().to_owned(),
                        reason: "tool invocation lacks required fs_write capability".to_owned(),
                    })?;
                let target = Self::for_file_write(matching);
                target.validate_authorized()?;
                Ok(target)
            }
            DeobfuscationSink::BrokeredSecretTool { destination_origin } => {
                let expected = canonicalize_origin(destination_origin, sink.label())?;
                let matching = invocation
                    .granted_capabilities
                    .iter()
                    .find(|cap| match cap {
                        CapabilitySpec::SecretUse {
                            destination_origin: cap_origin,
                            operation,
                            ..
                        } => {
                            !operation.trim().is_empty()
                                && parse_canonical_origin(cap_origin)
                                    .is_ok_and(|granted| granted == expected)
                        }
                        CapabilitySpec::FsRead { .. }
                        | CapabilitySpec::FsWrite { .. }
                        | CapabilitySpec::ProcessSpawn { .. }
                        | CapabilitySpec::NetworkConnect { .. }
                        | CapabilitySpec::SessionRead { .. }
                        | CapabilitySpec::SessionAppend { .. }
                        | CapabilitySpec::ArtifactRead { .. }
                        | CapabilitySpec::Delegate { .. } => false,
                    })
                    .cloned()
                    .ok_or_else(|| SecretsError::DeobfuscationDenied {
                        sink: sink.label().to_owned(),
                        reason:
                            "tool invocation lacks matching secret_use capability for target origin"
                                .to_owned(),
                    })?;
                let target = Self::for_brokered_secret(matching, destination_origin.clone());
                target.validate_authorized()?;
                Ok(target)
            }
            DeobfuscationSink::ShellExec
            | DeobfuscationSink::NetworkEgress
            | DeobfuscationSink::LogOrTranscript
            | DeobfuscationSink::ReadOnlyTool => Err(SecretsError::DeobfuscationDenied {
                sink: sink.label().to_owned(),
                reason: "target sink is never permitted to receive deobfuscated secrets".to_owned(),
            }),
        }
    }

    /// Enforce fail-closed capability and sink authorization (`CS-34`).
    pub fn validate_authorized(&self) -> Result<(), SecretsError> {
        match (&self.sink, &self.capability) {
            (DeobfuscationSink::FileWriteEdit, CapabilitySpec::FsWrite { .. }) => Ok(()),
            (
                DeobfuscationSink::BrokeredSecretTool { destination_origin },
                CapabilitySpec::SecretUse {
                    destination_origin: cap_origin,
                    operation,
                    ..
                },
            ) => {
                let expected = canonicalize_origin(destination_origin, self.sink.label())?;
                let granted = canonicalize_origin(cap_origin, self.sink.label())?;
                if operation.trim().is_empty() {
                    return Err(SecretsError::DeobfuscationDenied {
                        sink: self.sink.label().to_owned(),
                        reason: "secret_use operation must not be empty".to_owned(),
                    });
                }
                if expected != granted {
                    return Err(SecretsError::DeobfuscationDenied {
                        sink: self.sink.label().to_owned(),
                        reason: "secret_use destination_origin does not match target sink origin"
                            .to_owned(),
                    });
                }
                Ok(())
            }
            (DeobfuscationSink::ShellExec, _) => Err(SecretsError::DeobfuscationDenied {
                sink: self.sink.label().to_owned(),
                reason: "shell execution sinks must never receive deobfuscated secrets".to_owned(),
            }),
            (DeobfuscationSink::NetworkEgress, _) => Err(SecretsError::DeobfuscationDenied {
                sink: self.sink.label().to_owned(),
                reason:
                    "raw network egress must never receive deobfuscated secrets; use ScopedHttpCredentialBroker"
                        .to_owned(),
            }),
            (DeobfuscationSink::LogOrTranscript, _) => Err(SecretsError::DeobfuscationDenied {
                sink: self.sink.label().to_owned(),
                reason: "logs, transcripts, and artifacts must never receive deobfuscated secrets"
                    .to_owned(),
            }),
            (DeobfuscationSink::ReadOnlyTool, _) => Err(SecretsError::DeobfuscationDenied {
                sink: self.sink.label().to_owned(),
                reason: "read-only tools are not permitted to receive deobfuscated secrets"
                    .to_owned(),
            }),
            (
                DeobfuscationSink::FileWriteEdit,
                CapabilitySpec::FsRead { .. }
                | CapabilitySpec::ProcessSpawn { .. }
                | CapabilitySpec::NetworkConnect { .. }
                | CapabilitySpec::SecretUse { .. }
                | CapabilitySpec::SessionRead { .. }
                | CapabilitySpec::SessionAppend { .. }
                | CapabilitySpec::ArtifactRead { .. }
                | CapabilitySpec::Delegate { .. },
            ) => Err(SecretsError::DeobfuscationDenied {
                sink: self.sink.label().to_owned(),
                reason: "file_write_edit sink requires CapabilitySpec::FsWrite".to_owned(),
            }),
            (
                DeobfuscationSink::BrokeredSecretTool { .. },
                CapabilitySpec::FsRead { .. }
                | CapabilitySpec::FsWrite { .. }
                | CapabilitySpec::ProcessSpawn { .. }
                | CapabilitySpec::NetworkConnect { .. }
                | CapabilitySpec::SessionRead { .. }
                | CapabilitySpec::SessionAppend { .. }
                | CapabilitySpec::ArtifactRead { .. }
                | CapabilitySpec::Delegate { .. },
            ) => Err(SecretsError::DeobfuscationDenied {
                sink: self.sink.label().to_owned(),
                reason: "brokered_secret_tool sink requires CapabilitySpec::SecretUse".to_owned(),
            }),
        }
    }
}

/// Redacted, zeroizing wrapper around deobfuscated tool arguments (`CS-54`, `R19`).
///
/// Formats as `"<redacted>"` in [`fmt::Debug`] and [`fmt::Display`], and recursively zeroizes all
/// JSON string values when dropped.
pub struct DeobfuscatedArguments {
    value: Value,
    restored_count: usize,
    unknown_placeholders: Vec<SecretPlaceholder>,
}

impl DeobfuscatedArguments {
    /// Explicitly borrow the restored JSON argument value for immediate authorized execution.
    #[must_use]
    pub const fn expose_value(&self) -> &Value {
        &self.value
    }

    /// Explicitly take ownership of the restored JSON value (caller assumes responsibility for not
    /// logging or forwarding it to unauthorized sinks).
    #[must_use]
    pub fn into_value(mut self) -> Value {
        mem::replace(&mut self.value, Value::Null)
    }

    /// Number of session placeholders restored into exact raw secrets.
    #[must_use]
    pub const fn restored_count(&self) -> usize {
        self.restored_count
    }

    /// Well-formed `OMS_SECRET_...` tokens encountered that did not exist in the session table
    /// (left untouched).
    #[must_use]
    pub fn unknown_placeholders(&self) -> &[SecretPlaceholder] {
        &self.unknown_placeholders
    }
}

impl fmt::Debug for DeobfuscatedArguments {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("DeobfuscatedArguments")
            .field("value", &"<redacted>")
            .field("restored_count", &self.restored_count)
            .field("unknown_placeholders", &self.unknown_placeholders)
            .finish()
    }
}

impl fmt::Display for DeobfuscatedArguments {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl Drop for DeobfuscatedArguments {
    fn drop(&mut self) {
        zeroize_json_value(&mut self.value);
    }
}

/// Recursively wipe every [`Value::String`] stored inside a [`serde_json::Value`].
pub(crate) fn zeroize_json_value(value: &mut Value) {
    match value {
        Value::String(text) => text.zeroize(),
        Value::Array(items) => {
            for item in items {
                zeroize_json_value(item);
            }
        }
        Value::Object(map) => {
            for field_val in map.values_mut() {
                zeroize_json_value(field_val);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
}

/// RAII guard for a partially built [`Map`] whose string values are recursively zeroized if
/// dropped before [`Self::into_value`] (e.g. on error mid-restoration, `R19`).
struct ZeroizingJsonMap(Map<String, Value>);

impl ZeroizingJsonMap {
    fn with_capacity(capacity: usize) -> Self {
        Self(Map::with_capacity(capacity))
    }

    fn insert(&mut self, key: String, value: Value) {
        self.0.insert(key, value);
    }

    fn into_value(mut self) -> Value {
        Value::Object(mem::take(&mut self.0))
    }
}

impl Drop for ZeroizingJsonMap {
    fn drop(&mut self) {
        for field_val in self.0.values_mut() {
            zeroize_json_value(field_val);
        }
    }
}

/// RAII guard for a partially built JSON array whose string values are recursively zeroized if
/// dropped before [`Self::into_value`] (`R19`).
struct ZeroizingJsonVec(Vec<Value>);

impl ZeroizingJsonVec {
    fn with_capacity(capacity: usize) -> Self {
        Self(Vec::with_capacity(capacity))
    }

    fn push(&mut self, value: Value) {
        self.0.push(value);
    }

    fn into_value(mut self) -> Value {
        Value::Array(mem::take(&mut self.0))
    }
}

impl Drop for ZeroizingJsonVec {
    fn drop(&mut self) {
        for item in &mut self.0 {
            zeroize_json_value(item);
        }
    }
}

/// Losslessly restore `OMS_SECRET_<KIND>_<16hex>` placeholders inside `json_value` ONLY when
/// `target_cap` explicitly authorizes secret restoration.
///
/// Object keys (tool parameter names) are never rewritten. Disallowed sinks (`ShellExec`,
/// `NetworkEgress`, `LogOrTranscript`, `ReadOnlyTool`) and mismatched capabilities fail closed
/// immediately before any secret lookup occurs (`CS-34`, `CS-54`, `R19`).
pub fn deobfuscate_tool_arguments(
    obfuscator: &SecretObfuscator,
    json_value: &Value,
    target_cap: &TargetCapability,
) -> Result<DeobfuscatedArguments, SecretsError> {
    target_cap.validate_authorized()?;

    let regex = placeholder_token_regex()?;
    let mut restored_count = 0_usize;
    let mut unknown_placeholders = Vec::new();

    let restored = match &target_cap.allowed_argument_fields {
        Some(allowed_fields) => {
            let Value::Object(map) = json_value else {
                return Err(SecretsError::DeobfuscationDenied {
                    sink: target_cap.sink.label().to_owned(),
                    reason: "allowed_argument_fields requires a JSON object argument payload"
                        .to_owned(),
                });
            };

            // Pre-check EVERY disallowed field before restoring ANY allowed field so a denied call
            // never materializes raw secret bytes in memory (`CS-34`, `R19`).
            for (key, field_val) in map {
                let field_allowed = allowed_fields.iter().any(|allowed| allowed == key);
                if !field_allowed
                    && contains_session_placeholder_in_json(obfuscator, field_val, regex, 1)?
                {
                    return Err(SecretsError::DeobfuscationDenied {
                        sink: target_cap.sink.label().to_owned(),
                        reason: format!(
                            "secret placeholder is not permitted in argument field `{key}`"
                        ),
                    });
                }
            }

            let mut out = ZeroizingJsonMap::with_capacity(map.len());
            for (key, field_val) in map {
                let field_allowed = allowed_fields.iter().any(|allowed| allowed == key);
                if field_allowed {
                    let mapped = walk_deobfuscate(
                        obfuscator,
                        field_val,
                        regex,
                        1,
                        &mut restored_count,
                        &mut unknown_placeholders,
                    )?;
                    out.insert(key.clone(), mapped);
                } else {
                    out.insert(key.clone(), field_val.clone());
                }
            }
            out.into_value()
        }
        None => walk_deobfuscate(
            obfuscator,
            json_value,
            regex,
            0,
            &mut restored_count,
            &mut unknown_placeholders,
        )?,
    };

    Ok(DeobfuscatedArguments {
        value: restored,
        restored_count,
        unknown_placeholders,
    })
}

fn walk_deobfuscate(
    obfuscator: &SecretObfuscator,
    value: &Value,
    regex: &Regex,
    depth: usize,
    restored_count: &mut usize,
    unknown_placeholders: &mut Vec<SecretPlaceholder>,
) -> Result<Value, SecretsError> {
    if depth > MAX_JSON_WALK_DEPTH {
        return Err(SecretsError::LimitExceeded {
            resource: "json_walk_depth",
            limit: MAX_JSON_WALK_DEPTH,
        });
    }
    match value {
        Value::String(text) => {
            let replaced = deobfuscate_string_single_pass(
                obfuscator,
                text,
                regex,
                restored_count,
                unknown_placeholders,
            );
            Ok(Value::String(replaced))
        }
        Value::Array(items) => {
            let mut out = ZeroizingJsonVec::with_capacity(items.len());
            let next_depth = depth.saturating_add(1);
            for item in items {
                out.push(walk_deobfuscate(
                    obfuscator,
                    item,
                    regex,
                    next_depth,
                    restored_count,
                    unknown_placeholders,
                )?);
            }
            Ok(out.into_value())
        }
        Value::Object(map) => {
            let mut out = ZeroizingJsonMap::with_capacity(map.len());
            let next_depth = depth.saturating_add(1);
            for (key, field_val) in map {
                out.insert(
                    key.clone(),
                    walk_deobfuscate(
                        obfuscator,
                        field_val,
                        regex,
                        next_depth,
                        restored_count,
                        unknown_placeholders,
                    )?,
                );
            }
            Ok(out.into_value())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(value.clone()),
    }
}

fn deobfuscate_string_single_pass(
    obfuscator: &SecretObfuscator,
    text: &str,
    regex: &Regex,
    restored_count: &mut usize,
    unknown_placeholders: &mut Vec<SecretPlaceholder>,
) -> String {
    if !text.contains("OMS_SECRET_") {
        return text.to_owned();
    }
    let mut out = String::with_capacity(text.len());
    let mut cursor = 0_usize;

    for matched in regex.find_iter(text) {
        if let Some(prefix) = text.get(cursor..matched.start()) {
            out.push_str(prefix);
        }
        let token_str = matched.as_str();
        if let Ok(placeholder) = SecretPlaceholder::parse(token_str) {
            if let Some(raw_secret) = obfuscator.resolve_placeholder_bytes(&placeholder) {
                out.push_str(raw_secret.expose_secret());
                *restored_count = restored_count.saturating_add(1);
            } else {
                out.push_str(token_str);
                if !unknown_placeholders.contains(&placeholder) {
                    unknown_placeholders.push(placeholder);
                }
            }
        } else {
            out.push_str(token_str);
        }
        cursor = matched.end();
    }

    if let Some(tail) = text.get(cursor..) {
        out.push_str(tail);
    }
    out
}

pub(super) fn contains_session_placeholder_in_json(
    obfuscator: &SecretObfuscator,
    value: &Value,
    regex: &Regex,
    depth: usize,
) -> Result<bool, SecretsError> {
    if depth > MAX_JSON_WALK_DEPTH {
        return Err(SecretsError::LimitExceeded {
            resource: "json_walk_depth",
            limit: MAX_JSON_WALK_DEPTH,
        });
    }
    match value {
        Value::String(text) => Ok(contains_session_placeholder_in_str(obfuscator, text, regex)),
        Value::Array(items) => {
            let next_depth = depth.saturating_add(1);
            for item in items {
                if contains_session_placeholder_in_json(obfuscator, item, regex, next_depth)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Value::Object(map) => {
            let next_depth = depth.saturating_add(1);
            for field_val in map.values() {
                if contains_session_placeholder_in_json(obfuscator, field_val, regex, next_depth)? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(false),
    }
}

pub(super) fn contains_session_placeholder_in_str(
    obfuscator: &SecretObfuscator,
    text: &str,
    regex: &Regex,
) -> bool {
    if !text.contains("OMS_SECRET_") {
        return false;
    }
    for matched in regex.find_iter(text) {
        if let Ok(placeholder) = SecretPlaceholder::parse(matched.as_str()) {
            if obfuscator.has_placeholder(&placeholder) {
                return true;
            }
        }
    }
    false
}

static PLACEHOLDER_TOKEN_REGEX: OnceLock<Result<Regex, String>> = OnceLock::new();

pub(super) fn placeholder_token_regex() -> Result<&'static Regex, SecretsError> {
    let cached = PLACEHOLDER_TOKEN_REGEX.get_or_init(|| {
        Regex::new(r"OMS_SECRET_[A-Z0-9_]{1,32}_[0-9a-f]{16}")
            .map_err(|error| format!("failed to compile placeholder regex: {error}"))
    });
    match cached {
        Ok(regex) => Ok(regex),
        Err(reason) => Err(SecretsError::InvalidPlaceholder {
            reason: reason.clone(),
        }),
    }
}

fn canonicalize_origin(raw: &str, sink_label: &str) -> Result<String, SecretsError> {
    parse_canonical_origin(raw).map_err(|_| SecretsError::DeobfuscationDenied {
        sink: sink_label.to_owned(),
        reason: "secret_use destination_origin must be a valid canonical http(s) origin".to_owned(),
    })
}

#[cfg(test)]
mod tests {
    use serde_json::json;

    use super::*;

    #[test]
    fn zeroize_json_value_wipes_nested_strings_in_objects_and_arrays() {
        let mut payload = json!({
            "secret": "SensitiveToken_0123456789",
            "nested": ["InnerSecret_9876543210", { "deep": "DeepSecret_abcdef" }],
            "count": 42,
            "flag": true,
            "empty": null,
        });

        zeroize_json_value(&mut payload);

        assert_eq!(payload["secret"], "");
        assert_eq!(payload["nested"][0], "");
        assert_eq!(payload["nested"][1]["deep"], "");
        assert_eq!(payload["count"], 42);
        assert_eq!(payload["flag"], true);
        assert!(payload["empty"].is_null());
    }
}
