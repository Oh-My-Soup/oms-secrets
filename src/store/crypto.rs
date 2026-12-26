//! Pure-Rust AES-256-GCM + HKDF-SHA256 authenticated encryption for [`crate::UserSecretStore`].
//!
//! Every stored user secret row uses:
//! - A fresh 256-bit random salt generated via `getrandom::fill`.
//! - HKDF-SHA256 keyed by [`oms_platform_user::vault::MasterKeyBytes`] and per-row salt with a
//!   domain-separated `info` label to derive a unique 256-bit AES key and 96-bit GCM nonce.
//! - Row-bound associated data (`AAD`) tying ciphertext to `(secret_name, row_uuid)` so rows cannot
//!   be transplanted across names.
//! - Immediate zeroization of derived key/nonce material, salt, and plaintext buffers.

use std::fmt;

use aes_gcm::{
    Aes256Gcm, KeyInit as _, Nonce,
    aead::{Aead as _, Payload},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as BASE64_STANDARD};
use hkdf::Hkdf;
use oms_platform_user::vault::MasterKeyBytes;
use sha2::Sha256;
use zeroize::Zeroize as _;

use crate::{
    error::SecretsError,
    types::{MAX_SECRET_VALUE_BYTES, ZeroizingBytes},
};

/// Per-row random salt byte length (256 bits).
pub const SALT_LEN: usize = 32;

const AES_KEY_LEN: usize = 32;
const GCM_NONCE_LEN: usize = 12;
const GCM_TAG_LEN: usize = 16;
const OKM_LEN: usize = AES_KEY_LEN + GCM_NONCE_LEN;

const ROW_HKDF_INFO: &[u8] = b"oms-secrets:user-secret-row:v1";
const KEY_FINGERPRINT_INFO: &[u8] = b"oms-secrets:key-fingerprint:v1";
const HEX_DIGITS: &[u8; 16] = b"0123456789abcdef";

/// Base64-encoded AES-256-GCM sealed row payload and per-row salt.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct SealedSecretRow {
    pub(super) salt_b64: String,
    pub(super) ciphertext_b64: String,
}

/// AES-256-GCM + HKDF-SHA256 cipher bound to a 256-bit [`MasterKeyBytes`].
///
/// Redacts completely to `"<redacted>"` in [`fmt::Debug`].
#[derive(Clone)]
pub(super) struct SecretVaultCipher {
    master_key: MasterKeyBytes,
}

impl fmt::Debug for SecretVaultCipher {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("<redacted>")
    }
}

impl SecretVaultCipher {
    #[must_use]
    pub(super) const fn new(master_key: MasterKeyBytes) -> Self {
        Self { master_key }
    }

    #[must_use]
    pub(super) const fn master_key(&self) -> &MasterKeyBytes {
        &self.master_key
    }

    /// Compute a non-reversible 16-character lowercase hex fingerprint of the master key.
    pub(super) fn key_fingerprint(&self) -> Result<String, SecretsError> {
        let hkdf = Hkdf::<Sha256>::new(None, self.master_key.as_bytes());
        let mut digest = [0_u8; 8];
        hkdf.expand(KEY_FINGERPRINT_INFO, &mut digest)
            .map_err(|_| {
                SecretsError::Crypto("HKDF expand failed for key fingerprint".to_owned())
            })?;
        let hex = encode_hex(&digest)?;
        digest.zeroize();
        Ok(hex)
    }

    /// Seal `plaintext` under a fresh random salt and row-bound `aad`.
    pub(super) fn seal(
        &self,
        plaintext: &[u8],
        aad: &[u8],
    ) -> Result<SealedSecretRow, SecretsError> {
        if plaintext.len() > MAX_SECRET_VALUE_BYTES {
            return Err(SecretsError::InvalidSecretValue {
                reason: format!("secret plaintext exceeds max {MAX_SECRET_VALUE_BYTES} bytes"),
            });
        }
        let mut salt = [0_u8; SALT_LEN];
        fill_random_nonzero(&mut salt)?;

        let mut okm = derive_key_and_nonce(&self.master_key, &salt)?;
        let sealed = (|| {
            let (key_bytes, nonce_bytes) = okm
                .split_at_checked(AES_KEY_LEN)
                .ok_or_else(|| SecretsError::Crypto("derived OKM split failed".to_owned()))?;
            let cipher = Aes256Gcm::new_from_slice(key_bytes)
                .map_err(|_| SecretsError::Crypto("invalid AES-256-GCM key length".to_owned()))?;
            let nonce = Nonce::from_slice(nonce_bytes);
            let ciphertext = cipher
                .encrypt(
                    nonce,
                    Payload {
                        msg: plaintext,
                        aad,
                    },
                )
                .map_err(|_| SecretsError::Crypto("AES-256-GCM encryption failed".to_owned()))?;
            Ok(SealedSecretRow {
                salt_b64: BASE64_STANDARD.encode(salt),
                ciphertext_b64: BASE64_STANDARD.encode(ciphertext),
            })
        })();
        okm.zeroize();
        salt.zeroize();
        sealed
    }

    /// Unseal a row payload and authenticate it against `aad`, checking encoded bounds BEFORE
    /// allocating decode buffers (`CS-37`).
    pub(super) fn unseal(
        &self,
        salt_b64: &str,
        ciphertext_b64: &str,
        aad: &[u8],
    ) -> Result<ZeroizingBytes, SecretsError> {
        let context = "user_secrets row";
        if salt_b64.len() != base64_encoded_len(SALT_LEN) {
            return Err(SecretsError::CryptoTampered { context });
        }

        let max_ciphertext_bytes = MAX_SECRET_VALUE_BYTES.saturating_add(GCM_TAG_LEN);
        let min_b64_len = base64_encoded_len(GCM_TAG_LEN);
        let max_b64_len = base64_encoded_len(max_ciphertext_bytes);
        if ciphertext_b64.len() < min_b64_len || ciphertext_b64.len() > max_b64_len {
            return Err(SecretsError::CryptoTampered { context });
        }

        let mut salt = [0_u8; SALT_LEN];
        let decoded_salt_len = BASE64_STANDARD
            .decode_slice(salt_b64, &mut salt)
            .map_err(|_| {
                salt.zeroize();
                SecretsError::CryptoTampered { context }
            })?;
        if decoded_salt_len != SALT_LEN {
            salt.zeroize();
            return Err(SecretsError::CryptoTampered { context });
        }

        let ciphertext = BASE64_STANDARD.decode(ciphertext_b64).map_err(|_| {
            salt.zeroize();
            SecretsError::CryptoTampered { context }
        })?;
        if ciphertext.len() < GCM_TAG_LEN || ciphertext.len() > max_ciphertext_bytes {
            salt.zeroize();
            return Err(SecretsError::CryptoTampered { context });
        }

        let mut okm = derive_key_and_nonce(&self.master_key, &salt)?;
        salt.zeroize();

        let opened = (|| {
            let (key_bytes, nonce_bytes) = okm
                .split_at_checked(AES_KEY_LEN)
                .ok_or_else(|| SecretsError::Crypto("derived OKM split failed".to_owned()))?;
            let cipher = Aes256Gcm::new_from_slice(key_bytes)
                .map_err(|_| SecretsError::Crypto("invalid AES-256-GCM key length".to_owned()))?;
            let nonce = Nonce::from_slice(nonce_bytes);
            cipher
                .decrypt(
                    nonce,
                    Payload {
                        msg: &ciphertext,
                        aad,
                    },
                )
                .map(ZeroizingBytes::new)
                .map_err(|_| SecretsError::CryptoTampered { context })
        })();
        okm.zeroize();
        opened
    }
}

/// Construct canonical AEAD associated data binding a sealed secret row to its canonical name and
/// immutable row UUID.
#[must_use]
pub(super) fn user_secret_aad(name: &str, row_uuid: &str) -> Vec<u8> {
    let capacity = 32_usize
        .saturating_add(name.len())
        .saturating_add(row_uuid.len());
    let mut aad = Vec::with_capacity(capacity);
    aad.extend_from_slice(b"oms-secrets:user-secret:v1\0");
    aad.extend_from_slice(name.as_bytes());
    aad.push(0);
    aad.extend_from_slice(row_uuid.as_bytes());
    aad
}

/// Generate a random 128-bit lowercase hex row UUID via OS CSPRNG.
pub(super) fn generate_row_uuid() -> Result<String, SecretsError> {
    let mut bytes = [0_u8; 16];
    fill_random_nonzero(&mut bytes)?;
    encode_hex(&bytes)
}

fn fill_random_nonzero(dest: &mut [u8]) -> Result<(), SecretsError> {
    if dest.is_empty() {
        return Ok(());
    }
    getrandom::fill(dest)
        .map_err(|error| SecretsError::Crypto(format!("OS RNG failed: {error}")))?;
    if dest.iter().all(|byte| *byte == 0) {
        return Err(SecretsError::Crypto(
            "OS RNG produced an all-zero buffer".to_owned(),
        ));
    }
    Ok(())
}

fn derive_key_and_nonce(
    master_key: &MasterKeyBytes,
    salt: &[u8; SALT_LEN],
) -> Result<[u8; OKM_LEN], SecretsError> {
    let hkdf = Hkdf::<Sha256>::new(Some(salt), master_key.as_bytes());
    let mut okm = [0_u8; OKM_LEN];
    hkdf.expand(ROW_HKDF_INFO, &mut okm)
        .map_err(|_| SecretsError::Crypto("HKDF-SHA256 key derivation failed".to_owned()))?;
    Ok(okm)
}

const fn base64_encoded_len(raw_bytes: usize) -> usize {
    raw_bytes.div_ceil(3).saturating_mul(4)
}

fn encode_hex(bytes: &[u8]) -> Result<String, SecretsError> {
    let mut out = String::with_capacity(bytes.len().saturating_mul(2));
    for &byte in bytes {
        let Some(&hi) = HEX_DIGITS.get(usize::from(byte >> 4)) else {
            return Err(SecretsError::Crypto("hex nibble out of range".to_owned()));
        };
        let Some(&lo) = HEX_DIGITS.get(usize::from(byte & 0x0F)) else {
            return Err(SecretsError::Crypto("hex nibble out of range".to_owned()));
        };
        out.push(char::from(hi));
        out.push(char::from(lo));
    }
    Ok(out)
}
