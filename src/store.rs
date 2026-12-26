//! Encrypted persistent [`UserSecretStore`] for user-named `@s:<name>` secrets backed by
//! [`oms_platform_user::vault::MasterKeyStore`] and AES-256-GCM.
//!
//! All secret values are sealed per row with HKDF-SHA256 + AES-256-GCM and row-bound associated
//! data (`AAD`). Plaintext secrets are never written to SQLite, `Debug` output redacts key/cipher
//! state, and unsealed secrets are returned in zeroizing [`SecretValue`] wrappers or registered
//! directly into [`ScopedHttpCredentialBroker`] / [`SecretObfuscator`].

mod broker;
mod crypto;
mod schema;

use std::{
    fmt,
    path::{Path, PathBuf},
    sync::{Arc, Mutex, PoisonError, RwLock},
};

use oms_platform_user::vault::{
    DefaultMasterKeyStore, MasterKeyBytes, MasterKeyStore, PrivateFileKeyStore, VaultPolicy,
};
use oms_sdk::{Clock, SystemClock};
use oms_security_runtime::ScopedHttpCredentialBroker;
use rusqlite::{Connection, OptionalExtension as _, TransactionBehavior, params};
use serde::{Deserialize, Serialize};

use self::{
    broker::register_user_secret_in_broker,
    crypto::{SecretVaultCipher, generate_row_uuid, user_secret_aad},
    schema::{
        db_error, harden_sqlite_db_files, initialize_connection, open_private_db_connection,
        verify_vault_key_fingerprint_tx,
    },
};
pub use self::{
    broker::{BrokeredUserSecretHandle, UserSecretBrokerSpec, revoke_brokered_user_secret},
    crypto::SALT_LEN,
};
use crate::{
    error::SecretsError,
    obfuscator::SecretObfuscator,
    scanner::is_unsafe_secret_name,
    types::{MAX_SECRET_DESCRIPTION_BYTES, SecretName, SecretPlaceholder, SecretValue},
};

/// Default OS vault service identifier for OMS user secrets master keys.
pub const DEFAULT_SECRETS_VAULT_SERVICE: &str = "sh.oms.agent";

/// Default OS vault account identifier for OMS user secrets master keys.
pub const DEFAULT_SECRETS_VAULT_ACCOUNT: &str = "user-secrets-key";

/// Maximum number of user-named secrets listed in a single query (`CS-37`).
pub const MAX_STORED_USER_SECRETS: usize = 4_096;

/// Vault entry coordinates locating the 256-bit master key inside a [`MasterKeyStore`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VaultKeyLocator {
    /// Vault service identifier (default: [`DEFAULT_SECRETS_VAULT_SERVICE`]).
    pub service: String,
    /// Vault account identifier (default: [`DEFAULT_SECRETS_VAULT_ACCOUNT`]).
    pub account: String,
}

impl Default for VaultKeyLocator {
    fn default() -> Self {
        Self {
            service: DEFAULT_SECRETS_VAULT_SERVICE.to_owned(),
            account: DEFAULT_SECRETS_VAULT_ACCOUNT.to_owned(),
        }
    }
}

/// Non-secret metadata for one stored `@s:<name>` entry.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredSecretMeta {
    /// Canonical `@s:<name>` identifier.
    pub name: SecretName,
    /// Optional non-secret operator description.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub description: Option<String>,
    /// Creation timestamp in Unix epoch milliseconds.
    pub created_at_unix_ms: u64,
    /// Last modification timestamp in Unix epoch milliseconds.
    pub updated_at_unix_ms: u64,
}

/// Audit report returned by [`UserSecretStore::rotate_master_key`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretKeyRotationReport {
    /// Number of user secret rows re-sealed under the new master key with fresh salts.
    pub resealed_rows: usize,
    /// Non-reversible 16-char hex fingerprint of the previous master key.
    pub previous_key_fingerprint: String,
    /// Non-reversible 16-char hex fingerprint of the newly active master key.
    pub new_key_fingerprint: String,
    /// Monotonic key generation counter persisted in `secrets_vault_meta`.
    pub key_generation: u64,
}

/// Encrypted SQLite store for user-named `@s:<name>` secrets backed by [`MasterKeyStore`] +
/// AES-256-GCM.
pub struct UserSecretStore {
    connection: Mutex<Connection>,
    cipher: RwLock<SecretVaultCipher>,
    rekey_lock: Mutex<()>,
    key_store: Arc<dyn MasterKeyStore>,
    vault_locator: VaultKeyLocator,
    clock: Arc<dyn Clock>,
}

impl fmt::Debug for UserSecretStore {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        let fingerprint = self
            .cipher
            .read()
            .ok()
            .and_then(|guard| guard.key_fingerprint().ok())
            .unwrap_or_else(|| "unavailable".to_owned());
        formatter
            .debug_struct("UserSecretStore")
            .field("vault_locator", &self.vault_locator)
            .field("key_fingerprint", &fingerprint)
            .field("cipher", &"<redacted>")
            .finish_non_exhaustive()
    }
}

impl UserSecretStore {
    /// Open or create a file-backed encrypted user secret store at `db_path`, loading or creating
    /// its 256-bit master key from `key_store`.
    pub fn open(
        db_path: impl AsRef<Path>,
        key_store: Arc<dyn MasterKeyStore>,
        vault_locator: VaultKeyLocator,
    ) -> Result<Self, SecretsError> {
        Self::open_with_clock(db_path, key_store, vault_locator, Arc::new(SystemClock))
    }

    /// Open or create a file-backed encrypted user secret store using a custom [`Clock`].
    pub fn open_with_clock(
        db_path: impl AsRef<Path>,
        key_store: Arc<dyn MasterKeyStore>,
        vault_locator: VaultKeyLocator,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, SecretsError> {
        let path = db_path.as_ref();
        let (mut connection, open_path) = open_private_db_connection(path)?;
        let master_key =
            key_store.load_or_create_key(&vault_locator.service, &vault_locator.account)?;
        let cipher = SecretVaultCipher::new(master_key);
        let fingerprint = cipher.key_fingerprint()?;
        initialize_connection(&mut connection, true, &fingerprint)?;
        harden_sqlite_db_files(&open_path)?;
        Ok(Self {
            connection: Mutex::new(connection),
            cipher: RwLock::new(cipher),
            rekey_lock: Mutex::new(()),
            key_store,
            vault_locator,
            clock,
        })
    }

    /// Convenience constructor backed by [`DefaultMasterKeyStore`] (`OsKeychainKeyStore`) with an
    /// explicit [`VaultPolicy`] and optional private-file fallback directory.
    pub fn open_with_default_vault(
        db_path: impl AsRef<Path>,
        policy: VaultPolicy,
        fallback_vault_dir: Option<PathBuf>,
    ) -> Result<Self, SecretsError> {
        let key_store = DefaultMasterKeyStore::new(policy, fallback_vault_dir)?;
        Self::open(db_path, Arc::new(key_store), VaultKeyLocator::default())
    }

    /// Convenience constructor backed directly by a hardened [`PrivateFileKeyStore`].
    pub fn open_with_private_file_vault(
        db_path: impl AsRef<Path>,
        vault_dir: PathBuf,
    ) -> Result<Self, SecretsError> {
        let key_store = PrivateFileKeyStore::new(vault_dir);
        Self::open(db_path, Arc::new(key_store), VaultKeyLocator::default())
    }

    /// Open an in-memory encrypted SQLite store (ideal for isolated tests).
    pub fn open_in_memory(
        key_store: Arc<dyn MasterKeyStore>,
        vault_locator: VaultKeyLocator,
        clock: Arc<dyn Clock>,
    ) -> Result<Self, SecretsError> {
        let master_key =
            key_store.load_or_create_key(&vault_locator.service, &vault_locator.account)?;
        let cipher = SecretVaultCipher::new(master_key);
        let fingerprint = cipher.key_fingerprint()?;
        let mut connection = Connection::open_in_memory()
            .map_err(|error| db_error("open in-memory SQLite", &error))?;
        initialize_connection(&mut connection, false, &fingerprint)?;
        Ok(Self {
            connection: Mutex::new(connection),
            cipher: RwLock::new(cipher),
            rekey_lock: Mutex::new(()),
            key_store,
            vault_locator,
            clock,
        })
    }

    /// Return the non-reversible 16-character hex fingerprint of the currently active master key.
    pub fn key_fingerprint(&self) -> Result<String, SecretsError> {
        self.cipher
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .key_fingerprint()
    }

    /// Create or update an encrypted `@s:<name>` secret.
    ///
    /// Refuses unsafe names that resemble credential values or contain the secret itself
    /// (`CS-34`, `CS-54`).
    pub fn set(
        &self,
        name: &SecretName,
        value: &SecretValue,
        description: Option<&str>,
    ) -> Result<StoredSecretMeta, SecretsError> {
        if is_unsafe_secret_name(name.as_str(), value.expose_secret()) {
            return Err(SecretsError::InvalidSecretName {
                reason: "secret name resembles a credential or encodes the secret value".to_owned(),
            });
        }
        let validated_desc = validate_description(description)?;
        let now = u64_to_i64(self.clock.now_unix_ms())?;

        let mut conn = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| db_error("begin set transaction", &error))?;

        let cipher = self.cipher.read().unwrap_or_else(PoisonError::into_inner);
        let active_fingerprint = cipher.key_fingerprint()?;
        verify_vault_key_fingerprint_tx(&transaction, &active_fingerprint)?;

        let existing: Option<(String, i64)> = transaction
            .query_row(
                "SELECT row_uuid, created_at_unix_ms FROM user_secrets WHERE name = ?1",
                [name.as_str()],
                |row| Ok((row.get(0)?, row.get(1)?)),
            )
            .optional()
            .map_err(|error| db_error("lookup existing user secret", &error))?;

        let (row_uuid, created_at_i64) = if let Some((uuid, created_at)) = existing {
            (uuid, created_at)
        } else {
            let count_i64: i64 = transaction
                .query_row("SELECT COUNT(*) FROM user_secrets", [], |row| row.get(0))
                .map_err(|error| db_error("count stored user secrets", &error))?;
            let count = usize::try_from(count_i64).unwrap_or(usize::MAX);
            if count >= MAX_STORED_USER_SECRETS {
                return Err(SecretsError::LimitExceeded {
                    resource: "stored_user_secrets",
                    limit: MAX_STORED_USER_SECRETS,
                });
            }
            (generate_row_uuid()?, now)
        };

        let aad = user_secret_aad(name.as_str(), &row_uuid);
        let sealed = cipher.seal(value.expose_secret().as_bytes(), &aad)?;
        drop(cipher);

        transaction
            .execute(
                "INSERT INTO user_secrets
                    (name, row_uuid, sealed_data, salt, description, created_at_unix_ms, updated_at_unix_ms)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)
                 ON CONFLICT(name) DO UPDATE SET
                    sealed_data = excluded.sealed_data,
                    salt = excluded.salt,
                    description = excluded.description,
                    updated_at_unix_ms = excluded.updated_at_unix_ms",
                params![
                    name.as_str(),
                    row_uuid,
                    sealed.ciphertext_b64,
                    sealed.salt_b64,
                    validated_desc,
                    created_at_i64,
                    now,
                ],
            )
            .map_err(|error| db_error("upsert user secret", &error))?;

        transaction
            .commit()
            .map_err(|error| db_error("commit set transaction", &error))?;

        Ok(StoredSecretMeta {
            name: name.clone(),
            description: validated_desc,
            created_at_unix_ms: i64_to_u64(created_at_i64)?,
            updated_at_unix_ms: i64_to_u64(now)?,
        })
    }

    /// Retrieve and decrypt the secret value for `@s:<name>`, returning `Ok(None)` if absent.
    pub fn get(&self, name: &SecretName) -> Result<Option<SecretValue>, SecretsError> {
        let conn = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT row_uuid, sealed_data, salt FROM user_secrets WHERE name = ?1",
                [name.as_str()],
                |record| Ok((record.get(0)?, record.get(1)?, record.get(2)?)),
            )
            .optional()
            .map_err(|error| db_error("select user secret", &error))?;

        let Some((row_uuid, sealed_data, salt)) = row else {
            return Ok(None);
        };
        let aad = user_secret_aad(name.as_str(), &row_uuid);
        let plaintext = self
            .cipher
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .unseal(&salt, &sealed_data, &aad)?;
        let text = String::from_utf8(plaintext.as_slice().to_vec()).map_err(|_| {
            SecretsError::CryptoTampered {
                context: "user_secrets UTF-8 decode",
            }
        })?;
        Ok(Some(SecretValue::new(text)?))
    }

    /// Return `true` if `@s:<name>` exists in the store without decrypting its payload.
    pub fn has(&self, name: &SecretName) -> Result<bool, SecretsError> {
        let conn = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let found: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM user_secrets WHERE name = ?1",
                [name.as_str()],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| db_error("check user secret existence", &error))?;
        Ok(found.is_some())
    }

    /// List non-secret metadata for all stored `@s:<name>` secrets ordered by most recently updated.
    pub fn list_meta(&self) -> Result<Vec<StoredSecretMeta>, SecretsError> {
        let conn = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let mut stmt = conn
            .prepare(
                "SELECT name, description, created_at_unix_ms, updated_at_unix_ms
                 FROM user_secrets
                 ORDER BY updated_at_unix_ms DESC, name ASC
                 LIMIT ?1",
            )
            .map_err(|error| db_error("prepare list user secrets", &error))?;

        let limit_i64 = i64::try_from(MAX_STORED_USER_SECRETS).unwrap_or(i64::MAX);
        let rows = stmt
            .query_map([limit_i64], |row| {
                let raw_name: String = row.get(0)?;
                let description: Option<String> = row.get(1)?;
                let created_at: i64 = row.get(2)?;
                let updated_at: i64 = row.get(3)?;
                Ok((raw_name, description, created_at, updated_at))
            })
            .map_err(|error| db_error("query list user secrets", &error))?;

        let mut results = Vec::new();
        for entry in rows {
            let (raw_name, description, created_at, updated_at) =
                entry.map_err(|error| db_error("read user secret meta row", &error))?;
            results.push(StoredSecretMeta {
                name: SecretName::parse(&raw_name)?,
                description,
                created_at_unix_ms: i64_to_u64(created_at)?,
                updated_at_unix_ms: i64_to_u64(updated_at)?,
            });
        }
        Ok(results)
    }

    /// Delete `@s:<name>` from the store. Returns `true` if a row was removed.
    pub fn delete(&self, name: &SecretName) -> Result<bool, SecretsError> {
        let mut conn = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| db_error("begin delete transaction", &error))?;
        let active_fingerprint = self
            .cipher
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .key_fingerprint()?;
        verify_vault_key_fingerprint_tx(&transaction, &active_fingerprint)?;
        let deleted = transaction
            .execute("DELETE FROM user_secrets WHERE name = ?1", [name.as_str()])
            .map_err(|error| db_error("delete user secret", &error))?;
        transaction
            .commit()
            .map_err(|error| db_error("commit delete transaction", &error))?;
        Ok(deleted > 0)
    }

    /// Atomically rename `@s:<old_name>` to `@s:<new_name>`, re-sealing the row under AAD bound to
    /// `new_name` and validating that `new_name` does not leak the secret value.
    pub fn rename(
        &self,
        old_name: &SecretName,
        new_name: &SecretName,
    ) -> Result<StoredSecretMeta, SecretsError> {
        let now = u64_to_i64(self.clock.now_unix_ms())?;
        let mut conn = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| db_error("begin rename transaction", &error))?;

        let cipher = self.cipher.read().unwrap_or_else(PoisonError::into_inner);
        let active_fingerprint = cipher.key_fingerprint()?;
        verify_vault_key_fingerprint_tx(&transaction, &active_fingerprint)?;

        let row: Option<(String, String, String, Option<String>, i64, i64)> = transaction
            .query_row(
                "SELECT row_uuid, sealed_data, salt, description, created_at_unix_ms, updated_at_unix_ms
                 FROM user_secrets WHERE name = ?1",
                [old_name.as_str()],
                |record| {
                    Ok((
                        record.get(0)?,
                        record.get(1)?,
                        record.get(2)?,
                        record.get(3)?,
                        record.get(4)?,
                        record.get(5)?,
                    ))
                },
            )
            .optional()
            .map_err(|error| db_error("select source row for rename", &error))?;

        let Some((row_uuid, sealed_data, salt, description, created_at_i64, updated_at_i64)) = row
        else {
            return Err(SecretsError::SecretNotFound {
                name: old_name.clone(),
            });
        };

        if old_name == new_name {
            return Ok(StoredSecretMeta {
                name: new_name.clone(),
                description,
                created_at_unix_ms: i64_to_u64(created_at_i64)?,
                updated_at_unix_ms: i64_to_u64(updated_at_i64)?,
            });
        }

        let target_exists: Option<i64> = transaction
            .query_row(
                "SELECT 1 FROM user_secrets WHERE name = ?1",
                [new_name.as_str()],
                |record| record.get(0),
            )
            .optional()
            .map_err(|error| db_error("check target name for rename", &error))?;
        if target_exists.is_some() {
            return Err(SecretsError::SecretAlreadyExists {
                name: new_name.clone(),
            });
        }

        let old_aad = user_secret_aad(old_name.as_str(), &row_uuid);
        let plaintext = cipher.unseal(&salt, &sealed_data, &old_aad)?;
        let text = String::from_utf8(plaintext.as_slice().to_vec()).map_err(|_| {
            SecretsError::CryptoTampered {
                context: "rename UTF-8 decode",
            }
        })?;
        let secret_val = SecretValue::new(text)?;
        if is_unsafe_secret_name(new_name.as_str(), secret_val.expose_secret()) {
            return Err(SecretsError::InvalidSecretName {
                reason: "new secret name resembles a credential or encodes the secret value"
                    .to_owned(),
            });
        }

        let new_aad = user_secret_aad(new_name.as_str(), &row_uuid);
        let resealed = cipher.seal(secret_val.expose_secret().as_bytes(), &new_aad)?;
        drop(cipher);

        transaction
            .execute(
                "UPDATE user_secrets
                 SET name = ?1, sealed_data = ?2, salt = ?3, updated_at_unix_ms = ?4
                 WHERE name = ?5",
                params![
                    new_name.as_str(),
                    resealed.ciphertext_b64,
                    resealed.salt_b64,
                    now,
                    old_name.as_str(),
                ],
            )
            .map_err(|error| db_error("rename user secret row", &error))?;

        transaction
            .commit()
            .map_err(|error| db_error("commit rename transaction", &error))?;

        Ok(StoredSecretMeta {
            name: new_name.clone(),
            description,
            created_at_unix_ms: i64_to_u64(created_at_i64)?,
            updated_at_unix_ms: i64_to_u64(now)?,
        })
    }

    /// Generate a fresh 256-bit master key, atomically re-seal every stored secret under the new
    /// key with fresh per-row salts, and persist the rotated key in [`MasterKeyStore`] with
    /// rollback safety if the database commit fails.
    pub fn rotate_master_key(&self) -> Result<SecretKeyRotationReport, SecretsError> {
        let _rekey_guard = self
            .rekey_lock
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let new_key = MasterKeyBytes::generate()?;
        let new_cipher = SecretVaultCipher::new(new_key.clone());
        let new_fingerprint = new_cipher.key_fingerprint()?;

        let old_cipher = self
            .cipher
            .read()
            .unwrap_or_else(PoisonError::into_inner)
            .clone();
        let previous_fingerprint = old_cipher.key_fingerprint()?;

        let mut conn = self
            .connection
            .lock()
            .unwrap_or_else(PoisonError::into_inner);
        let transaction = conn
            .transaction_with_behavior(TransactionBehavior::Immediate)
            .map_err(|error| db_error("begin key rotation transaction", &error))?;

        verify_vault_key_fingerprint_tx(&transaction, &previous_fingerprint)?;

        let rows: Vec<(String, String, String, String)> = {
            let mut stmt = transaction
                .prepare("SELECT name, row_uuid, sealed_data, salt FROM user_secrets")
                .map_err(|error| db_error("prepare rotation scan", &error))?;
            let mapped = stmt
                .query_map([], |row| {
                    Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
                })
                .map_err(|error| db_error("query rotation scan", &error))?;
            let mut collected = Vec::new();
            for item in mapped {
                collected.push(item.map_err(|error| db_error("read rotation row", &error))?);
            }
            collected
        };

        let mut resealed = Vec::with_capacity(rows.len());
        for (name, row_uuid, sealed_data, salt) in rows {
            let aad = user_secret_aad(&name, &row_uuid);
            let plaintext = old_cipher.unseal(&salt, &sealed_data, &aad)?;
            let new_row = new_cipher.seal(plaintext.as_slice(), &aad)?;
            resealed.push((name, new_row));
        }

        for (name, row_payload) in &resealed {
            transaction
                .execute(
                    "UPDATE user_secrets SET sealed_data = ?1, salt = ?2 WHERE name = ?3",
                    params![row_payload.ciphertext_b64, row_payload.salt_b64, name],
                )
                .map_err(|error| db_error("update rotated secret row", &error))?;
        }

        let prev_gen_str: String = transaction
            .query_row(
                "SELECT value FROM secrets_vault_meta WHERE key = 'key_generation'",
                [],
                |row| row.get(0),
            )
            .optional()
            .map_err(|error| db_error("read key_generation", &error))?
            .unwrap_or_else(|| "1".to_owned());
        let prev_gen = prev_gen_str.parse::<u64>().unwrap_or(1);
        let new_gen = prev_gen.checked_add(1).ok_or(SecretsError::LimitExceeded {
            resource: "key_generation",
            limit: usize::MAX,
        })?;

        transaction
            .execute(
                "INSERT INTO secrets_vault_meta (key, value) VALUES ('key_fingerprint', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [&new_fingerprint],
            )
            .map_err(|error| db_error("update key_fingerprint", &error))?;
        transaction
            .execute(
                "INSERT INTO secrets_vault_meta (key, value) VALUES ('key_generation', ?1)
                 ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                [new_gen.to_string()],
            )
            .map_err(|error| db_error("update key_generation", &error))?;

        // Persist the new key to the vault first; if DB commit fails, roll vault key back.
        self.key_store.store_key(
            &self.vault_locator.service,
            &self.vault_locator.account,
            &new_key,
        )?;

        if let Err(commit_err) = transaction.commit() {
            if let Err(rollback_err) = self.key_store.store_key(
                &self.vault_locator.service,
                &self.vault_locator.account,
                old_cipher.master_key(),
            ) {
                return Err(SecretsError::Database {
                    context: "commit key rotation transaction (vault rollback also failed)",
                    message: format!("{commit_err}; vault rollback error: {rollback_err}"),
                });
            }
            return Err(db_error("commit key rotation transaction", &commit_err));
        }

        let mut cipher_guard = self.cipher.write().unwrap_or_else(PoisonError::into_inner);
        *cipher_guard = new_cipher;

        Ok(SecretKeyRotationReport {
            resealed_rows: resealed.len(),
            previous_key_fingerprint: previous_fingerprint,
            new_key_fingerprint: new_fingerprint,
            key_generation: new_gen,
        })
    }

    /// Unseal `@s:<name>` and register it directly into [`ScopedHttpCredentialBroker`], returning
    /// ONLY an opaque [`BrokeredUserSecretHandle`] (zero raw secret bytes leave the store/broker
    /// boundary — `R19`, `CS-54`).
    pub fn register_in_broker(
        &self,
        name: &SecretName,
        broker: &ScopedHttpCredentialBroker,
        spec: &UserSecretBrokerSpec,
    ) -> Result<BrokeredUserSecretHandle, SecretsError> {
        let Some(secret) = self.get(name)? else {
            return Err(SecretsError::SecretNotFound { name: name.clone() });
        };
        register_user_secret_in_broker(name, &secret, broker, spec)
    }

    /// Unseal `@s:<name>` and register it directly into a session [`SecretObfuscator`], returning
    /// ONLY its opaque `OMS_SECRET_<KIND>_<16hex>` placeholder.
    pub fn register_in_obfuscator(
        &self,
        name: &SecretName,
        obfuscator: &SecretObfuscator,
    ) -> Result<SecretPlaceholder, SecretsError> {
        let Some(secret) = self.get(name)? else {
            return Err(SecretsError::SecretNotFound { name: name.clone() });
        };
        obfuscator.register_named_secret(name.clone(), secret)
    }
}

fn validate_description(raw: Option<&str>) -> Result<Option<String>, SecretsError> {
    let Some(text) = raw else {
        return Ok(None);
    };
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(None);
    }
    if trimmed.len() > MAX_SECRET_DESCRIPTION_BYTES {
        return Err(SecretsError::InvalidConfig {
            reason: format!(
                "secret description exceeds maximum of {MAX_SECRET_DESCRIPTION_BYTES} bytes"
            ),
        });
    }
    if trimmed
        .bytes()
        .any(|byte| byte == 0 || byte.is_ascii_control())
    {
        return Err(SecretsError::InvalidConfig {
            reason: "secret description must not contain control or NUL bytes".to_owned(),
        });
    }
    Ok(Some(trimmed.to_owned()))
}

fn u64_to_i64(value: u64) -> Result<i64, SecretsError> {
    i64::try_from(value).map_err(|_| SecretsError::Database {
        context: "timestamp conversion",
        message: "unix timestamp overflows signed 64-bit SQLite integer".to_owned(),
    })
}

fn i64_to_u64(value: i64) -> Result<u64, SecretsError> {
    u64::try_from(value).map_err(|_| SecretsError::Database {
        context: "timestamp conversion",
        message: "negative timestamp stored in user_secrets".to_owned(),
    })
}
