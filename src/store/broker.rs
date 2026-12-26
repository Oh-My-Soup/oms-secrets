//! Direct registration of `@s:<name>` secrets into [`ScopedHttpCredentialBroker`] returning ONLY
//! opaque [`SecretHandleId`] handles (`R19`, `CS-54`, `CS-56`).

use std::sync::atomic::{AtomicU64, Ordering};

use oms_contracts::{CredentialScope, RedirectPolicy, SecretHandleId};
use oms_security_runtime::{BrokerSecretEntry, ScopedHttpCredentialBroker};

use crate::{
    error::SecretsError,
    types::{SecretName, SecretValue},
};

/// Monotonic broker registration generation preventing collisions across re-registrations.
static USER_SECRET_BROKER_GEN: AtomicU64 = AtomicU64::new(1);

/// Maximum HTTP header name length accepted for brokered secret injection.
const MAX_HEADER_NAME_LEN: usize = 128;

/// Policy specification scoping how a stored `@s:<name>` secret is registered into
/// [`ScopedHttpCredentialBroker`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UserSecretBrokerSpec {
    /// Allowed canonical HTTP origins (`scheme://host[:port]`). Must be non-empty.
    pub allowed_origins: Vec<String>,
    /// Allowed segment-bounded URL path prefixes (empty means all paths on allowed origins).
    pub allowed_path_prefixes: Vec<String>,
    /// Allowed HTTP methods (empty means any method).
    pub allowed_methods: Vec<String>,
    /// Target HTTP header name where the broker injects the secret (e.g. `"authorization"`).
    pub credential_header: String,
    /// Optional prefix prepended to the secret value (e.g. `Some("Bearer ".to_owned())`).
    pub credential_prefix: Option<String>,
    /// Widest redirect policy permitted when using this secret (defaults to [`RedirectPolicy::DenyAll`]).
    pub max_redirect_policy: RedirectPolicy,
    /// Optional credential scope binding to a specific provider instance and account.
    pub credential_scope: Option<CredentialScope>,
    /// Optional expiry timestamp in Unix epoch milliseconds.
    pub expires_at_unix_ms: Option<u64>,
    /// Optional handle namespace prefix (defaults to `"oms-secrets"`).
    pub handle_namespace: Option<String>,
}

impl UserSecretBrokerSpec {
    /// Construct a fail-closed Bearer-token broker registration spec for `allowed_origins` with
    /// [`RedirectPolicy::DenyAll`].
    #[must_use]
    pub fn bearer(allowed_origins: Vec<String>) -> Self {
        Self {
            allowed_origins,
            allowed_path_prefixes: Vec::new(),
            allowed_methods: Vec::new(),
            credential_header: "authorization".to_owned(),
            credential_prefix: Some("Bearer ".to_owned()),
            max_redirect_policy: RedirectPolicy::DenyAll,
            credential_scope: None,
            expires_at_unix_ms: None,
            handle_namespace: None,
        }
    }

    /// Override the credential header name and optional prefix (e.g. `("x-api-key", None)`).
    #[must_use]
    pub fn with_credential_header(
        mut self,
        header: impl Into<String>,
        prefix: Option<impl Into<String>>,
    ) -> Self {
        self.credential_header = header.into();
        self.credential_prefix = prefix.map(Into::into);
        self
    }

    /// Restrict broker injection to specific path prefixes.
    #[must_use]
    pub fn with_allowed_path_prefixes(mut self, prefixes: Vec<String>) -> Self {
        self.allowed_path_prefixes = prefixes;
        self
    }

    /// Restrict broker injection to specific HTTP methods (e.g. `["POST"]`).
    #[must_use]
    pub fn with_allowed_methods(mut self, methods: Vec<String>) -> Self {
        self.allowed_methods = methods;
        self
    }

    /// Attach a [`CredentialScope`] binding this handle to a provider instance and account.
    #[must_use]
    pub fn with_credential_scope(mut self, scope: CredentialScope) -> Self {
        self.credential_scope = Some(scope);
        self
    }

    /// Set an explicit expiry timestamp (Unix milliseconds).
    #[must_use]
    pub const fn with_expires_at_unix_ms(mut self, expires_at_unix_ms: u64) -> Self {
        self.expires_at_unix_ms = Some(expires_at_unix_ms);
        self
    }
}

/// Opaque handle returned after registering a `@s:<name>` secret into
/// [`ScopedHttpCredentialBroker`].
///
/// Contains NO raw secret bytes (`CS-54`, `R19`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BrokeredUserSecretHandle {
    /// Opaque host broker handle passed in [`oms_contracts::HttpBrokerRequest::secret_handle`].
    pub secret_handle: SecretHandleId,
    /// Canonical user secret name (`@s:<name>`).
    pub secret_name: SecretName,
    /// Normalized lowercase HTTP header name configured for broker injection.
    pub credential_header: String,
    /// Optional prefix prepended at transport boundary (e.g. `"Bearer "`).
    pub credential_prefix: Option<String>,
    /// Optional expiry timestamp in Unix epoch milliseconds.
    pub expires_at_unix_ms: Option<u64>,
}

/// Register an unsealed `@s:<name>` secret directly into `broker`, returning ONLY an opaque
/// [`BrokeredUserSecretHandle`].
pub(super) fn register_user_secret_in_broker(
    name: &SecretName,
    secret: &SecretValue,
    broker: &ScopedHttpCredentialBroker,
    spec: &UserSecretBrokerSpec,
) -> Result<BrokeredUserSecretHandle, SecretsError> {
    if spec.allowed_origins.is_empty() {
        return Err(SecretsError::InvalidConfig {
            reason: "broker registration requires at least one allowed origin".to_owned(),
        });
    }
    let normalized_header = validate_header_name(&spec.credential_header)?;
    if secret
        .expose_secret()
        .bytes()
        .any(|byte| matches!(byte, b'\r' | b'\n' | 0))
    {
        return Err(SecretsError::InvalidSecretValue {
            reason: "HTTP credential secret must not contain CR, LF, or NUL bytes".to_owned(),
        });
    }
    if let Some(prefix) = &spec.credential_prefix {
        if prefix.bytes().any(|byte| matches!(byte, b'\r' | b'\n' | 0)) {
            return Err(SecretsError::InvalidConfig {
                reason: "credential prefix must not contain CR, LF, or NUL bytes".to_owned(),
            });
        }
    }

    let namespace = sanitize_handle_segment(
        spec.handle_namespace.as_deref().unwrap_or("oms-secrets"),
        32,
    );
    let name_seg = sanitize_handle_segment(name.as_str(), 64);
    let generation = USER_SECRET_BROKER_GEN.fetch_add(1, Ordering::Relaxed);
    let handle = SecretHandleId::new(format!("{namespace}:user:{name_seg}:g{generation}"))?;

    let mut entry = BrokerSecretEntry::new(
        handle.clone(),
        secret.expose_secret(),
        spec.allowed_origins.clone(),
        spec.allowed_path_prefixes.clone(),
    )?
    .with_allowed_methods(spec.allowed_methods.clone())
    .with_max_redirect_policy(spec.max_redirect_policy.clone());

    if let Some(scope) = &spec.credential_scope {
        entry = entry.with_credential_scope(scope.clone());
    }
    if let Some(expires_at) = spec.expires_at_unix_ms {
        entry = entry.with_expires_at_unix_ms(expires_at);
    }

    broker.register_secret(entry)?;

    Ok(BrokeredUserSecretHandle {
        secret_handle: handle,
        secret_name: name.clone(),
        credential_header: normalized_header,
        credential_prefix: spec.credential_prefix.clone(),
        expires_at_unix_ms: spec.expires_at_unix_ms,
    })
}

/// Revoke a previously registered [`BrokeredUserSecretHandle`] from `broker`.
pub fn revoke_brokered_user_secret(
    broker: &ScopedHttpCredentialBroker,
    handle: &BrokeredUserSecretHandle,
) -> bool {
    broker.revoke_secret(&handle.secret_handle)
}

fn validate_header_name(raw: &str) -> Result<String, SecretsError> {
    let normalized = raw.trim().to_ascii_lowercase();
    if normalized.is_empty() || normalized.len() > MAX_HEADER_NAME_LEN {
        return Err(SecretsError::InvalidConfig {
            reason: format!("HTTP header name must be 1..={MAX_HEADER_NAME_LEN} bytes"),
        });
    }
    if !normalized
        .bytes()
        .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'))
    {
        return Err(SecretsError::InvalidConfig {
            reason: format!("HTTP header name `{normalized}` contains invalid characters"),
        });
    }
    if matches!(
        normalized.as_str(),
        "host" | "content-length" | "transfer-encoding" | "connection" | "te" | "upgrade"
    ) {
        return Err(SecretsError::InvalidConfig {
            reason: format!("HTTP header `{normalized}` is forbidden for credential injection"),
        });
    }
    Ok(normalized)
}

fn sanitize_handle_segment(raw: &str, max_len: usize) -> String {
    let mut out = String::with_capacity(raw.len().min(max_len));
    for ch in raw.chars() {
        if out.len() >= max_len {
            break;
        }
        if ch.is_ascii_alphanumeric() || matches!(ch, '-' | '_' | '.') {
            out.push(ch.to_ascii_lowercase());
        } else {
            out.push('-');
        }
    }
    if out.is_empty() {
        "default".to_owned()
    } else {
        out
    }
}
