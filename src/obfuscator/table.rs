//! Zeroizing bi-directional HMAC-SHA256 session table mapping secrets <-> `OMS_SECRET_<KIND>_<16hex>`.

use std::{
    collections::{BTreeMap, HashMap},
    fmt,
};

use hmac::{Hmac, Mac as _};
use oms_contracts::SecretHandleId;
use sha2::Sha256;
use zeroize::Zeroize as _;

use crate::{
    error::SecretsError,
    types::{
        MAX_SESSION_SECRETS, PLACEHOLDER_HEX_LEN, SecretKind, SecretName, SecretPlaceholder,
        SecretValue, SessionHmacKey, name_overlaps_secret_value, sanitize_kind_label,
    },
};

type HmacSha256 = Hmac<Sha256>;

/// Domain-separation prefix for keyed lookup digests inside the session table.
const LOOKUP_HMAC_DOMAIN: &[u8] = b"oms-secrets:lookup:v1\0";

/// Domain-separation prefix for deterministic `OMS_SECRET_<KIND>_<16hex>` placeholder derivation.
const PLACEHOLDER_HMAC_DOMAIN: &[u8] = b"oms-secrets:placeholder:v1\0";

/// Maximum collision-resolution probe attempts for a 64-bit truncated HMAC tag.
const MAX_COLLISION_PROBES: u32 = 64;

/// Maximum session entries that may be created solely by untrusted project rules so a hostile
/// repository cannot exhaust [`MAX_SESSION_SECRETS`] and starve real credentials.
const MAX_UNTRUSTED_SESSION_SECRETS: usize = 512;

/// Lowercase ASCII hexadecimal digits.
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// One entry stored inside the session bi-directional table.
pub(super) struct SessionSecretEntry {
    pub(super) value: SecretValue,
    pub(super) placeholder: SecretPlaceholder,
    pub(super) kind: SecretKind,
    pub(super) name: Option<SecretName>,
    pub(super) explicit_user_grant: bool,
    pub(super) untrusted_source: bool,
}

impl Drop for SessionSecretEntry {
    fn drop(&mut self) {
        self.value.zeroize();
    }
}

/// Zeroizing bi-directional mapping between raw secrets and ephemeral HMAC-keyed placeholders.
///
/// Raw secrets are stored exclusively inside [`SecretValue`] slots and indexed by keyed
/// HMAC-SHA256 digests so dropping the table leaves no unzeroized secret copies in map keys.
pub(super) struct SessionSecretTable {
    hmac_key: SessionHmacKey,
    entries: Vec<SessionSecretEntry>,
    digest_index: HashMap<[u8; 32], Vec<usize>>,
    placeholder_index: HashMap<SecretPlaceholder, usize>,
    name_index: BTreeMap<SecretName, usize>,
    handle_index: HashMap<SecretHandleId, usize>,
    untrusted_count: usize,
}

impl fmt::Debug for SessionSecretTable {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter
            .debug_struct("SessionSecretTable")
            .field("entry_count", &self.entries.len())
            .field("named_count", &self.name_index.len())
            .field("bound_handle_count", &self.handle_index.len())
            .field("hmac_key", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl Drop for SessionSecretTable {
    fn drop(&mut self) {
        self.hmac_key.zeroize();
        for entry in &mut self.entries {
            entry.value.zeroize();
        }
        self.entries.clear();
        self.digest_index.clear();
        self.placeholder_index.clear();
        self.name_index.clear();
        self.handle_index.clear();
        self.untrusted_count = 0;
    }
}

impl SessionSecretTable {
    pub(super) fn new(hmac_key: SessionHmacKey) -> Self {
        Self {
            hmac_key,
            entries: Vec::new(),
            digest_index: HashMap::new(),
            placeholder_index: HashMap::new(),
            name_index: BTreeMap::new(),
            handle_index: HashMap::new(),
            untrusted_count: 0,
        }
    }

    pub(super) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(super) fn named_count(&self) -> usize {
        self.name_index.len()
    }

    pub(super) fn can_register_untrusted(&self) -> bool {
        self.untrusted_count < MAX_UNTRUSTED_SESSION_SECRETS
            && self.entries.len() < MAX_SESSION_SECRETS
    }

    /// Register or look up a reversible secret in the session table, returning its deterministic
    /// `OMS_SECRET_<KIND>_<16hex>` placeholder.
    pub(super) fn register_reversible(
        &mut self,
        value: SecretValue,
        kind: SecretKind,
        friendly_name: Option<&str>,
        name: Option<SecretName>,
        explicit_user_grant: bool,
        untrusted_source: bool,
    ) -> Result<SecretPlaceholder, SecretsError> {
        let digest = self.compute_lookup_digest(value.expose_secret())?;

        // Reuse existing placeholder if this exact secret value is already registered in-session.
        if let Some(indices) = self.digest_index.get(&digest) {
            for &slot_index in indices {
                if let Some(existing) = self.entries.get_mut(slot_index) {
                    if existing.value == value {
                        if explicit_user_grant {
                            existing.explicit_user_grant = true;
                        }
                        if !untrusted_source && existing.untrusted_source {
                            existing.untrusted_source = false;
                            self.untrusted_count = self.untrusted_count.saturating_sub(1);
                        }
                        if let Some(secret_name) = name {
                            if existing.name.is_none() {
                                existing.name = Some(secret_name.clone());
                            }
                            self.name_index.insert(secret_name, slot_index);
                        }
                        return Ok(existing.placeholder.clone());
                    }
                }
            }
        }

        if self.entries.len() >= MAX_SESSION_SECRETS {
            return Err(SecretsError::LimitExceeded {
                resource: "session_secrets",
                limit: MAX_SESSION_SECRETS,
            });
        }

        let label = self.select_safe_label(kind, friendly_name, value.expose_secret());
        let placeholder = self.derive_unique_placeholder(&label, value.expose_secret())?;
        let slot_index = self.entries.len();

        if let Some(secret_name) = &name {
            self.name_index.insert(secret_name.clone(), slot_index);
        }
        self.placeholder_index
            .insert(placeholder.clone(), slot_index);
        self.digest_index
            .entry(digest)
            .or_default()
            .push(slot_index);
        if untrusted_source {
            self.untrusted_count = self.untrusted_count.saturating_add(1);
        }
        self.entries.push(SessionSecretEntry {
            value,
            placeholder: placeholder.clone(),
            kind,
            name,
            explicit_user_grant,
            untrusted_source,
        });

        Ok(placeholder)
    }

    /// Resolve a placeholder string slice back to its exact [`SecretValue`] without allocating.
    pub(super) fn lookup_by_placeholder_str(&self, raw: &str) -> Option<&SecretValue> {
        let &slot_index = self.placeholder_index.get(raw)?;
        self.entries.get(slot_index).map(|entry| &entry.value)
    }

    /// Resolve a registered `@s:<name>` secret to its placeholder without exposing raw bytes.
    pub(super) fn lookup_placeholder_by_name(
        &self,
        name: &SecretName,
    ) -> Option<SecretPlaceholder> {
        let &slot_index = self.name_index.get(name)?;
        self.entries
            .get(slot_index)
            .map(|entry| entry.placeholder.clone())
    }

    /// Remove any cached `@s:<name>` -> slot mapping after a secret is deleted from persistent
    /// storage while preserving the underlying value in the outbound obfuscation table.
    pub(super) fn unbind_named_secret(&mut self, name: &SecretName) {
        let _ = self.name_index.remove(name);
    }

    /// Bind an explicit [`SecretHandleId`] to a registered session placeholder so brokered
    /// [`oms_contracts::CapabilitySpec::SecretUse`] grants authorize ONLY that secret.
    pub(super) fn bind_secret_handle(
        &mut self,
        placeholder: &SecretPlaceholder,
        handle: SecretHandleId,
    ) -> Result<(), SecretsError> {
        let Some(&slot_index) = self.placeholder_index.get(placeholder) else {
            return Err(SecretsError::InvalidConfig {
                reason: "cannot bind secret handle to unknown session placeholder".to_owned(),
            });
        };
        if let Some(&existing_slot) = self.handle_index.get(&handle) {
            if existing_slot != slot_index {
                return Err(SecretsError::InvalidConfig {
                    reason: "secret handle is already bound to a different session secret"
                        .to_owned(),
                });
            }
            return Ok(());
        }
        self.handle_index.insert(handle, slot_index);
        Ok(())
    }

    /// Return `true` iff `placeholder_raw` is an active session placeholder authorized by `handle`
    /// (either matching the placeholder token directly or explicitly bound via
    /// [`Self::bind_secret_handle`]).
    pub(super) fn is_placeholder_authorized_for_handle(
        &self,
        placeholder_raw: &str,
        handle: &SecretHandleId,
    ) -> bool {
        let Some(&slot_index) = self.placeholder_index.get(placeholder_raw) else {
            return false;
        };
        if handle.as_str() == placeholder_raw {
            return true;
        }
        self.handle_index.get(handle) == Some(&slot_index)
    }

    /// Check whether `raw` matches an active placeholder owned by this session table without
    /// allocating.
    pub(super) fn contains_placeholder_str(&self, raw: &str) -> bool {
        self.placeholder_index.contains_key(raw)
    }

    /// Iterate all registered entries sorted descending by secret byte length so longer secrets
    /// match ahead of shorter substrings.
    pub(super) fn entries_longest_first(&self) -> Vec<&SessionSecretEntry> {
        let mut refs: Vec<&SessionSecretEntry> = self.entries.iter().collect();
        refs.sort_by(|left, right| {
            right
                .value
                .len()
                .cmp(&left.value.len())
                .then_with(|| left.placeholder.as_str().cmp(right.placeholder.as_str()))
        });
        refs
    }

    fn select_safe_label(
        &self,
        kind: SecretKind,
        friendly_name: Option<&str>,
        raw_secret: &str,
    ) -> String {
        let Some(candidate) = friendly_name.and_then(sanitize_kind_label) else {
            return kind.as_token_label().to_owned();
        };
        if name_overlaps_secret_value(&candidate, raw_secret) {
            return kind.as_token_label().to_owned();
        }
        let collides_existing = self
            .entries
            .iter()
            .any(|entry| name_overlaps_secret_value(&candidate, entry.value.expose_secret()));
        if collides_existing {
            return kind.as_token_label().to_owned();
        }
        candidate
    }

    fn compute_lookup_digest(&self, raw_secret: &str) -> Result<[u8; 32], SecretsError> {
        let mut mac = HmacSha256::new_from_slice(self.hmac_key.as_bytes())
            .map_err(|_| SecretsError::Crypto("invalid HMAC-SHA256 key length".to_owned()))?;
        mac.update(LOOKUP_HMAC_DOMAIN);
        mac.update(raw_secret.as_bytes());
        let finalized = mac.finalize().into_bytes();
        let digest: [u8; 32] = finalized
            .as_slice()
            .try_into()
            .map_err(|_| SecretsError::Crypto("unexpected HMAC-SHA256 digest length".to_owned()))?;
        Ok(digest)
    }

    fn derive_unique_placeholder(
        &self,
        label: &str,
        raw_secret: &str,
    ) -> Result<SecretPlaceholder, SecretsError> {
        for counter in 0..MAX_COLLISION_PROBES {
            let mut mac = HmacSha256::new_from_slice(self.hmac_key.as_bytes())
                .map_err(|_| SecretsError::Crypto("invalid HMAC-SHA256 key length".to_owned()))?;
            mac.update(PLACEHOLDER_HMAC_DOMAIN);
            mac.update(label.as_bytes());
            mac.update(&[0]);
            mac.update(raw_secret.as_bytes());
            mac.update(&counter.to_le_bytes());
            let digest = mac.finalize().into_bytes();
            let hex = encode_first_8_bytes_hex(digest.as_slice())?;
            let candidate = SecretPlaceholder::from_parts(label, &hex)?;
            if !self.placeholder_index.contains_key(&candidate) {
                return Ok(candidate);
            }
        }
        Err(SecretsError::Crypto(
            "failed to derive collision-free session placeholder".to_owned(),
        ))
    }
}

fn encode_first_8_bytes_hex(digest: &[u8]) -> Result<String, SecretsError> {
    let prefix = digest
        .get(..8)
        .ok_or_else(|| SecretsError::Crypto("HMAC digest shorter than 8 bytes".to_owned()))?;
    let mut hex = String::with_capacity(PLACEHOLDER_HEX_LEN);
    for &byte in prefix {
        let hi = usize::from(byte >> 4);
        let lo = usize::from(byte & 0x0F);
        let Some(&hi_ch) = HEX_DIGITS.get(hi) else {
            return Err(SecretsError::Crypto("hex nibble out of range".to_owned()));
        };
        let Some(&lo_ch) = HEX_DIGITS.get(lo) else {
            return Err(SecretsError::Crypto("hex nibble out of range".to_owned()));
        };
        hex.push(char::from(hi_ch));
        hex.push(char::from(lo_ch));
    }
    Ok(hex)
}
