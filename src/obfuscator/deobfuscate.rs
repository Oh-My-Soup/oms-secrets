//! Capability-gated lossless tool argument deobfuscation (`CS-34`, `CS-54`, `R19`).
//!
//! Restores `OMS_SECRET_<KIND>_<16hex>` placeholders ONLY when BOTH the target sink classification
//! and the presented [`oms_contracts::CapabilitySpec`] explicitly authorize secret restoration
//! (`FsWrite` for file write/edit tools or origin-matched `SecretUse` for brokered secret tools).
//! Untrusted shell execution, raw network egress, read-only tools, and log/transcript sinks fail
//! closed immediately.

use std::{collections::HashSet, fmt, mem};

use oms_contracts::{CapabilitySpec, SecretHandleId, ToolInvocation};
use oms_security_runtime::parse_canonical_origin;
use serde_json::{Map, Value};
use zeroize::{Zeroize as _, Zeroizing};

use crate::{
    error::SecretsError,
    obfuscator::{
        SecretObfuscator,
        placeholder_scan::{
            collect_known_placeholder_ranges_with_table, collect_unknown_placeholders,
            contains_session_placeholder_in_str,
        },
    },
    types::{
        MAX_DEOBFUSCATED_OUTPUT_BYTES, MAX_JSON_WALK_DEPTH, MAX_JSON_WALK_NODES,
        MAX_SCAN_INPUT_BYTES, PLACEHOLDER_PREFIX, SecretPlaceholder,
    },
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
                            secret_handle,
                            destination_origin: cap_origin,
                            operation,
                        } => {
                            !secret_handle.as_str().trim().is_empty()
                                && !operation.trim().is_empty()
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
                    secret_handle,
                    destination_origin: cap_origin,
                    operation,
                },
            ) => {
                let expected = canonicalize_origin(destination_origin, self.sink.label())?;
                let granted = canonicalize_origin(cap_origin, self.sink.label())?;
                if secret_handle.as_str().trim().is_empty() {
                    return Err(SecretsError::DeobfuscationDenied {
                        sink: self.sink.label().to_owned(),
                        reason: "secret_use secret_handle must not be empty".to_owned(),
                    });
                }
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

/// Aggregate resource budget enforced across a single tool-argument scan or deobfuscation call.
struct DeobfuscateBudget {
    input_bytes: usize,
    output_bytes: usize,
    nodes_visited: usize,
}

impl DeobfuscateBudget {
    const fn new() -> Self {
        Self {
            input_bytes: 0,
            output_bytes: 0,
            nodes_visited: 0,
        }
    }

    fn visit_node(&mut self) -> Result<(), SecretsError> {
        let next = self
            .nodes_visited
            .checked_add(1)
            .ok_or(SecretsError::LimitExceeded {
                resource: "json_walk_nodes",
                limit: MAX_JSON_WALK_NODES,
            })?;
        if next > MAX_JSON_WALK_NODES {
            return Err(SecretsError::LimitExceeded {
                resource: "json_walk_nodes",
                limit: MAX_JSON_WALK_NODES,
            });
        }
        self.nodes_visited = next;
        Ok(())
    }

    fn charge_input(&mut self, bytes: usize) -> Result<(), SecretsError> {
        let next = self
            .input_bytes
            .checked_add(bytes)
            .ok_or(SecretsError::LimitExceeded {
                resource: "deobfuscate_input_bytes",
                limit: MAX_SCAN_INPUT_BYTES,
            })?;
        if next > MAX_SCAN_INPUT_BYTES {
            return Err(SecretsError::LimitExceeded {
                resource: "deobfuscate_input_bytes",
                limit: MAX_SCAN_INPUT_BYTES,
            });
        }
        self.input_bytes = next;
        Ok(())
    }

    fn charge_output(&mut self, bytes: usize) -> Result<(), SecretsError> {
        let next = self
            .output_bytes
            .checked_add(bytes)
            .ok_or(SecretsError::LimitExceeded {
                resource: "deobfuscated_output_bytes",
                limit: MAX_DEOBFUSCATED_OUTPUT_BYTES,
            })?;
        if next > MAX_DEOBFUSCATED_OUTPUT_BYTES {
            return Err(SecretsError::LimitExceeded {
                resource: "deobfuscated_output_bytes",
                limit: MAX_DEOBFUSCATED_OUTPUT_BYTES,
            });
        }
        self.output_bytes = next;
        Ok(())
    }
}

/// Mutable traversal state shared across recursive JSON deobfuscation.
struct DeobfuscateState<'a> {
    obfuscator: &'a SecretObfuscator,
    sink_label: &'a str,
    authorized_handle: Option<&'a SecretHandleId>,
    budget: DeobfuscateBudget,
    restored_count: usize,
    unknown_placeholders: Vec<SecretPlaceholder>,
    seen_unknown: HashSet<SecretPlaceholder>,
}

/// Losslessly restore `OMS_SECRET_<KIND>_<16hex>` placeholders inside `json_value` ONLY when
/// `target_cap` explicitly authorizes secret restoration.
///
/// Object keys (tool parameter names) are never rewritten. Disallowed sinks (`ShellExec`,
/// `NetworkEgress`, `LogOrTranscript`, `ReadOnlyTool`), mismatched capabilities, and
/// cross-secret placeholders not authorized by `SecretUse::secret_handle` fail closed
/// immediately before any secret lookup occurs (`CS-34`, `CS-54`, `R19`).
pub fn deobfuscate_tool_arguments(
    obfuscator: &SecretObfuscator,
    json_value: &Value,
    target_cap: &TargetCapability,
) -> Result<DeobfuscatedArguments, SecretsError> {
    target_cap.validate_authorized()?;

    let sink_label = target_cap.sink.label();
    let authorized_handle = match (&target_cap.sink, &target_cap.capability) {
        (
            DeobfuscationSink::BrokeredSecretTool { .. },
            CapabilitySpec::SecretUse { secret_handle, .. },
        ) => Some(secret_handle),
        _ => None,
    };

    let mut state = DeobfuscateState {
        obfuscator,
        sink_label,
        authorized_handle,
        budget: DeobfuscateBudget::new(),
        restored_count: 0,
        unknown_placeholders: Vec::new(),
        seen_unknown: HashSet::new(),
    };

    let restored = match &target_cap.allowed_argument_fields {
        Some(allowed_fields) => {
            let Value::Object(map) = json_value else {
                return Err(SecretsError::DeobfuscationDenied {
                    sink: sink_label.to_owned(),
                    reason: "allowed_argument_fields requires a JSON object argument payload"
                        .to_owned(),
                });
            };
            state.budget.visit_node()?;

            // Pre-check EVERY disallowed field before restoring ANY allowed field so a denied call
            // never materializes raw secret bytes in memory.
            for (key, field_val) in map {
                let field_allowed = allowed_fields.iter().any(|allowed| allowed == key);
                if !field_allowed {
                    state.budget.charge_input(key.len())?;
                    state.budget.charge_output(key.len())?;
                    if contains_session_placeholder_in_json_budgeted(
                        obfuscator,
                        field_val,
                        1,
                        &mut state.budget,
                        true,
                    )? {
                        return Err(SecretsError::DeobfuscationDenied {
                            sink: sink_label.to_owned(),
                            reason: format!(
                                "secret placeholder is not permitted in argument field `{key}`"
                            ),
                        });
                    }
                }
            }

            let mut out = ZeroizingJsonMap::with_capacity(map.len());
            for (key, field_val) in map {
                let field_allowed = allowed_fields.iter().any(|allowed| allowed == key);
                if field_allowed {
                    state.budget.charge_input(key.len())?;
                    state.budget.charge_output(key.len())?;
                    let mapped = walk_deobfuscate(&mut state, field_val, 1)?;
                    out.insert(key.clone(), mapped);
                } else {
                    out.insert(key.clone(), field_val.clone());
                }
            }
            out.into_value()
        }
        None => walk_deobfuscate(&mut state, json_value, 0)?,
    };

    Ok(DeobfuscatedArguments {
        value: restored,
        restored_count: state.restored_count,
        unknown_placeholders: state.unknown_placeholders,
    })
}

fn walk_deobfuscate(
    state: &mut DeobfuscateState<'_>,
    value: &Value,
    depth: usize,
) -> Result<Value, SecretsError> {
    if depth > MAX_JSON_WALK_DEPTH {
        return Err(SecretsError::LimitExceeded {
            resource: "json_walk_depth",
            limit: MAX_JSON_WALK_DEPTH,
        });
    }
    state.budget.visit_node()?;
    match value {
        Value::String(text) => {
            let replaced = deobfuscate_string_single_pass(state, text)?;
            Ok(Value::String(replaced))
        }
        Value::Array(items) => {
            let mut out = ZeroizingJsonVec::with_capacity(items.len());
            let next_depth = depth.saturating_add(1);
            for item in items {
                out.push(walk_deobfuscate(state, item, next_depth)?);
            }
            Ok(out.into_value())
        }
        Value::Object(map) => {
            let mut out = ZeroizingJsonMap::with_capacity(map.len());
            let next_depth = depth.saturating_add(1);
            for (key, field_val) in map {
                state.budget.charge_input(key.len())?;
                state.budget.charge_output(key.len())?;
                out.insert(key.clone(), walk_deobfuscate(state, field_val, next_depth)?);
            }
            Ok(out.into_value())
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(value.clone()),
    }
}

fn deobfuscate_string_single_pass(
    state: &mut DeobfuscateState<'_>,
    text: &str,
) -> Result<String, SecretsError> {
    state.budget.charge_input(text.len())?;
    if !text.contains(PLACEHOLDER_PREFIX) {
        state.budget.charge_output(text.len())?;
        return Ok(text.to_owned());
    }

    let (known_spans, mut out) = {
        let guard = state.obfuscator.read_table();
        let known_spans = collect_known_placeholder_ranges_with_table(&guard, text);
        if known_spans.is_empty() {
            drop(guard);
            state.budget.charge_output(text.len())?;
            collect_unknown_placeholders(
                text,
                &mut state.unknown_placeholders,
                &mut state.seen_unknown,
            )?;
            return Ok(text.to_owned());
        }

        // Pre-validate secret_handle authorization and exact expanded output byte length BEFORE
        // allocating so unauthorized cross-secret placeholders or amplification payloads fail
        // closed without materializing raw secret bytes.
        let mut expected_len = 0_usize;
        let mut cursor = 0_usize;
        for &(span_start, span_end) in &known_spans {
            let token_slice = text.get(span_start..span_end).unwrap_or("");
            if let Some(handle) = state.authorized_handle {
                if !guard.is_placeholder_authorized_for_handle(token_slice, handle) {
                    return Err(SecretsError::DeobfuscationDenied {
                        sink: state.sink_label.to_owned(),
                        reason:
                            "placeholder is not authorized by the granted secret_use secret_handle"
                                .to_owned(),
                    });
                }
            }

            let gap_len = span_start.saturating_sub(cursor);
            state.budget.charge_output(gap_len)?;
            expected_len =
                expected_len
                    .checked_add(gap_len)
                    .ok_or(SecretsError::LimitExceeded {
                        resource: "deobfuscated_output_bytes",
                        limit: MAX_DEOBFUSCATED_OUTPUT_BYTES,
                    })?;

            let secret_len = guard
                .lookup_by_placeholder_str(token_slice)
                .map_or(token_slice.len(), crate::types::SecretValue::len);
            state.budget.charge_output(secret_len)?;
            expected_len =
                expected_len
                    .checked_add(secret_len)
                    .ok_or(SecretsError::LimitExceeded {
                        resource: "deobfuscated_output_bytes",
                        limit: MAX_DEOBFUSCATED_OUTPUT_BYTES,
                    })?;
            cursor = span_end;
        }
        let tail_len = text.len().saturating_sub(cursor);
        state.budget.charge_output(tail_len)?;
        expected_len = expected_len
            .checked_add(tail_len)
            .ok_or(SecretsError::LimitExceeded {
                resource: "deobfuscated_output_bytes",
                limit: MAX_DEOBFUSCATED_OUTPUT_BYTES,
            })?;

        let mut built = Zeroizing::new(String::with_capacity(expected_len));
        let mut emit_cursor = 0_usize;
        for &(span_start, span_end) in &known_spans {
            if let Some(gap) = text.get(emit_cursor..span_start) {
                built.push_str(gap);
            }
            let token_slice = text.get(span_start..span_end).unwrap_or("");
            if let Some(raw_secret) = guard.lookup_by_placeholder_str(token_slice) {
                built.push_str(raw_secret.expose_secret());
                state.restored_count = state.restored_count.saturating_add(1);
            } else {
                built.push_str(token_slice);
            }
            emit_cursor = span_end;
        }
        if let Some(tail) = text.get(emit_cursor..) {
            built.push_str(tail);
        }
        (known_spans, built)
    };

    // Scan only the gaps outside restored placeholders so literal prefixes or suffixes adjacent
    // to active placeholders are never misclassified as unknown placeholders.
    let mut gap_cursor = 0_usize;
    for (span_start, span_end) in known_spans {
        if let Some(gap) = text.get(gap_cursor..span_start) {
            collect_unknown_placeholders(
                gap,
                &mut state.unknown_placeholders,
                &mut state.seen_unknown,
            )?;
        }
        gap_cursor = span_end;
    }
    if let Some(tail) = text.get(gap_cursor..) {
        collect_unknown_placeholders(
            tail,
            &mut state.unknown_placeholders,
            &mut state.seen_unknown,
        )?;
    }

    Ok(mem::take(&mut *out))
}

pub(super) fn contains_session_placeholder_in_json(
    obfuscator: &SecretObfuscator,
    value: &Value,
    depth: usize,
) -> Result<bool, SecretsError> {
    let mut budget = DeobfuscateBudget::new();
    contains_session_placeholder_in_json_budgeted(obfuscator, value, depth, &mut budget, false)
}

fn contains_session_placeholder_in_json_budgeted(
    obfuscator: &SecretObfuscator,
    value: &Value,
    depth: usize,
    budget: &mut DeobfuscateBudget,
    charge_output: bool,
) -> Result<bool, SecretsError> {
    if depth > MAX_JSON_WALK_DEPTH {
        return Err(SecretsError::LimitExceeded {
            resource: "json_walk_depth",
            limit: MAX_JSON_WALK_DEPTH,
        });
    }
    budget.visit_node()?;
    match value {
        Value::String(text) => {
            budget.charge_input(text.len())?;
            if charge_output {
                budget.charge_output(text.len())?;
            }
            Ok(contains_session_placeholder_in_str(obfuscator, text))
        }
        Value::Array(items) => {
            let next_depth = depth.saturating_add(1);
            for item in items {
                if contains_session_placeholder_in_json_budgeted(
                    obfuscator,
                    item,
                    next_depth,
                    budget,
                    charge_output,
                )? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Value::Object(map) => {
            let next_depth = depth.saturating_add(1);
            for (key, field_val) in map {
                budget.charge_input(key.len())?;
                if charge_output {
                    budget.charge_output(key.len())?;
                }
                if contains_session_placeholder_in_json_budgeted(
                    obfuscator,
                    field_val,
                    next_depth,
                    budget,
                    charge_output,
                )? {
                    return Ok(true);
                }
            }
            Ok(false)
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => Ok(false),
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
