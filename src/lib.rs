//! `oms-secrets` — Reversible HMAC-keyed secret obfuscation, credential scanners, `.oms/secrets.yml`
//! rules/allowlists, and OS-keychain-encrypted `@s:<name>` user secret storage for OMS (`[P1-26]`).
//!
//! # Security & Architectural Guarantees (RFC-0001, RFC-0002)
//! - `#![forbid(unsafe_code)]`: pure-Rust implementation across all modules (`CS-15`, `CS-64`).
//! - `#![warn(clippy::arithmetic_side_effects)]`: checked/saturating arithmetic on all bounds and
//!   counts (`CS-36`).
//! - **Ephemeral Per-Session HMAC-SHA256 Obfuscation (`[P1-26]`)**: [`SecretObfuscator`] replaces
//!   registered and pattern-matched credentials in outbound tool outputs and file reads with
//!   deterministic `OMS_SECRET_<KIND>_<16hex>` tokens stored in a zeroizing bi-directional table
//!   so the model NEVER observes raw secrets (`R19`, `CS-54`, `CS-56`).
//! - **Fail-Closed Sink-Gated Restoration (`CS-34`)**: [`deobfuscate_tool_arguments`] restores
//!   placeholders byte-for-byte ONLY for explicitly authorized write/edit (`FsWrite`) or
//!   origin-matched brokered secret (`SecretUse`) capabilities, refusing shell, network egress,
//!   read-only, and log/transcript sinks.
//! - **Encrypted `@s:<name>` User Vault**: [`UserSecretStore`] encrypts every stored secret row
//!   with HKDF-SHA256 + AES-256-GCM keyed via [`oms_platform_user::vault::MasterKeyStore`], with
//!   direct registration into [`oms_security_runtime::ScopedHttpCredentialBroker`] returning ONLY
//!   opaque [`oms_contracts::SecretHandleId`] handles.

#![forbid(unsafe_code)]
#![warn(clippy::arithmetic_side_effects)]

pub mod commands;
pub mod config;
pub mod error;
pub mod obfuscator;
pub mod reference;
pub mod scanner;
pub mod store;
pub mod types;

pub use commands::{
    MAX_SCAN_FILE_BYTES, MAX_SCAN_FILES, MAX_SCAN_FINDINGS, SECRETS_CLI_USAGE, SecretScanFinding,
    SecretScanReport, SecretsCommand, SecretsCommandContext, SecretsCommandOutput,
    SecretsStatusReport, execute_secrets_command, parse_cli_args, parse_slash_command,
};
pub use config::{
    GLOBAL_SECRETS_CONFIG_FILENAME, MAX_ALLOWLIST_ENTRIES, MAX_CONFIG_FILE_BYTES, MAX_CONFIG_RULES,
    MAX_RULE_REGEX_SIZE_BYTES, PROJECT_SECRETS_CONFIG_REL_PATH, ProjectConfigTrust, RuleAction,
    RuleMatcher, SecretAllowlist, SecretRule, SecretsConfig,
};
pub use error::SecretsError;
pub use obfuscator::{
    DeobfuscatedArguments, DeobfuscationSink, ObfuscatedText, SecretObfuscator, TargetCapability,
    deobfuscate_tool_arguments,
};
pub use reference::{
    MAX_REFERENCES_PER_INPUT, ResolvedSecretReferences, SECRET_REFERENCE_PREFIX,
    SecretReferenceSpan, UnresolvedReferencePolicy, extract_unique_secret_names,
    parse_secret_references, resolve_references_to_placeholders,
};
pub use scanner::{
    CredentialScanner, DetectedSecretSpan, ScannerOptions,
    entropy::{
        MAX_HIGH_ENTROPY_LEN, MIN_HIGH_ENTROPY_LEN, MIN_SHANNON_ENTROPY, is_high_entropy_secret,
        shannon_entropy,
    },
    env::{
        EnvSecretCandidate, MAX_ENV_VARS_SCANNED, collect_env_secrets_from,
        collect_process_env_secrets, env_name_indicates_secret,
    },
    is_unsafe_secret_name,
};
pub use store::{
    BrokeredUserSecretHandle, DEFAULT_SECRETS_VAULT_ACCOUNT, DEFAULT_SECRETS_VAULT_SERVICE,
    MAX_STORED_USER_SECRETS, SALT_LEN, SecretKeyRotationReport, StoredSecretMeta,
    UserSecretBrokerSpec, UserSecretStore, VaultKeyLocator, revoke_brokered_user_secret,
};
pub use types::{
    MAX_DEOBFUSCATED_OUTPUT_BYTES, MAX_JSON_WALK_DEPTH, MAX_JSON_WALK_NODES,
    MAX_PLACEHOLDER_KIND_LEN, MAX_SCAN_INPUT_BYTES, MAX_SCAN_SPANS, MAX_SECRET_DESCRIPTION_BYTES,
    MAX_SECRET_NAME_LEN, MAX_SECRET_VALUE_BYTES, MAX_SESSION_SECRETS, MIN_OBFUSCATE_SECRET_LEN,
    PLACEHOLDER_HEX_LEN, PLACEHOLDER_PREFIX, SESSION_HMAC_KEY_LEN, SecretKind, SecretName,
    SecretPlaceholder, SecretValue, SecretsMode, SessionHmacKey, ZeroizingBytes,
    masked_secret_preview, name_overlaps_secret_value, sanitize_kind_label,
};
