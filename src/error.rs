//! Typed error hierarchy for `oms-secrets` ensuring raw secret values never reach diagnostics.

use std::io;

use oms_contracts::ContractError;
use oms_platform_fs_safe::FsSafeError;
use oms_platform_user::vault::VaultError;
use oms_sdk::SdkError;
use thiserror::Error;

use crate::types::SecretName;

/// Unified error type returned by `oms-secrets` operations.
///
/// No variant carries raw secret bytes, plaintext credentials, or unredacted YAML lines
/// (`CS-54`, `R19`).
#[derive(Debug, Error)]
pub enum SecretsError {
    /// A `@s:<name>` secret name failed strict validation or safety checks.
    #[error("invalid secret name: {reason}")]
    InvalidSecretName { reason: String },

    /// A secret value failed validation (empty, NUL byte, or exceeds size ceiling).
    #[error("invalid secret value: {reason}")]
    InvalidSecretValue { reason: String },

    /// A placeholder token did not conform to `OMS_SECRET_<KIND>_<16hex>`.
    #[error("invalid secret placeholder: {reason}")]
    InvalidPlaceholder { reason: String },

    /// A `.oms/secrets.yml` rule or regex definition was malformed or exceeded limits.
    #[error("invalid secret rule: {reason}")]
    InvalidRule { reason: String },

    /// A `.oms/secrets.yml` configuration document was malformed.
    #[error("invalid secrets configuration: {reason}")]
    InvalidConfig { reason: String },

    /// A command invocation failed usage or safety validation (without echoing secret values).
    #[error("invalid secrets command: {reason}")]
    InvalidCommand { reason: String },

    /// Deobfuscation was refused fail-closed because the target sink or capability is unauthorized.
    #[error("deobfuscation denied for sink `{sink}`: {reason}")]
    DeobfuscationDenied { sink: String, reason: String },

    /// Requested `@s:<name>` secret was not found in the store.
    #[error("secret `@s:{name}` not found")]
    SecretNotFound { name: SecretName },

    /// Target `@s:<name>` already exists during an exclusive rename or create operation.
    #[error("secret `@s:{name}` already exists")]
    SecretAlreadyExists { name: SecretName },

    /// An explicit safety bound (`CS-37`) was exceeded.
    #[error("secrets limit exceeded for `{resource}` (max {limit})")]
    LimitExceeded {
        resource: &'static str,
        limit: usize,
    },

    /// Cryptographic primitive or OS CSPRNG failure.
    #[error("secrets cryptographic error: {0}")]
    Crypto(String),

    /// Authenticated encryption tag mismatch, wrong master key, or tampered ciphertext.
    #[error("secrets decryption failed ({context}): ciphertext tampered or wrong master key")]
    CryptoTampered { context: &'static str },

    /// Underlying OS keychain / master-key vault error.
    #[error("secrets vault error: {0}")]
    Vault(#[from] VaultError),

    /// `oms-contracts` validation error.
    #[error("contract validation error: {0}")]
    Contract(#[from] ContractError),

    /// `oms-sdk` / broker error.
    #[error("broker or SDK error: {0}")]
    Sdk(#[from] SdkError),

    /// Confined filesystem access error.
    #[error("confined filesystem error: {0}")]
    FsSafe(#[from] FsSafeError),

    /// Underlying SQLite operation error.
    #[error("secrets database error ({context}): {message}")]
    Database {
        context: &'static str,
        message: String,
    },

    /// Underlying filesystem I/O error.
    #[error("secrets I/O error ({context}): {source}")]
    Io {
        context: &'static str,
        #[source]
        source: io::Error,
    },
}
