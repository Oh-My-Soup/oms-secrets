//! SQLite schema initialization, pragmas, and hardened private file preparation for
//! [`crate::UserSecretStore`].

use std::{
    fs,
    io::ErrorKind,
    path::Path,
    sync::{Mutex, PoisonError},
    thread,
    time::{Duration, Instant},
};

use oms_platform_user::private;
use rusqlite::{Connection, ErrorCode, OptionalExtension as _, TransactionBehavior};

use crate::error::SecretsError;

const SECRETS_SCHEMA_VERSION: u32 = 1;
const SQLITE_BUSY_TIMEOUT_MS: u32 = 5_000;
const WAL_RETRY_TIMEOUT: Duration = Duration::from_secs(5);
const WAL_RETRY_PAUSE: Duration = Duration::from_millis(5);

static CREATE_LOCK: Mutex<()> = Mutex::new(());

const SCHEMA_SQL: &str = r"
CREATE TABLE IF NOT EXISTS secrets_vault_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS user_secrets (
    name TEXT PRIMARY KEY,
    row_uuid TEXT NOT NULL UNIQUE,
    sealed_data TEXT NOT NULL,
    salt TEXT NOT NULL,
    description TEXT,
    created_at_unix_ms INTEGER NOT NULL,
    updated_at_unix_ms INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_user_secrets_updated_at
    ON user_secrets(updated_at_unix_ms DESC, name ASC);
";

/// Ensure the parent directory and database file exist with owner-only private permissions and
/// reject symlink targets and symlinked WAL/SHM sidecars fail-closed (`CS-21`).
pub(super) fn prepare_private_db_path(path: &Path) -> Result<(), SecretsError> {
    if let Some(parent) = path.parent() {
        if !parent.as_os_str().is_empty() {
            private::create_dir_all(parent).map_err(|source| SecretsError::Io {
                context: "prepare private secrets database directory",
                source,
            })?;
        }
    }

    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = Path::new(&sidecar);
        if fs::symlink_metadata(sidecar_path).is_ok_and(|meta| meta.file_type().is_symlink()) {
            return Err(SecretsError::Database {
                context: "open secrets database",
                message: format!("refusing symlink sidecar `{suffix}` for secrets database"),
            });
        }
    }

    let _guard = CREATE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    match private::create_new_file(path).map(drop) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let meta = fs::symlink_metadata(path).map_err(|source| SecretsError::Io {
                context: "inspect existing secrets database path",
                source,
            })?;
            if meta.file_type().is_symlink() {
                return Err(SecretsError::Database {
                    context: "open secrets database",
                    message: "refusing symlink path for secrets database".to_owned(),
                });
            }
            if !meta.is_file() {
                return Err(SecretsError::Database {
                    context: "open secrets database",
                    message: "secrets database path must be a regular file".to_owned(),
                });
            }
            private::restrict_existing(path).map_err(|source| SecretsError::Io {
                context: "restrict secrets database permissions",
                source,
            })?;
            Ok(())
        }
        Err(source) => Err(SecretsError::Io {
            context: "create private secrets database file",
            source,
        }),
    }
}

/// Restrict the SQLite database file and any active `-wal`/`-shm` sidecars to owner-only
/// permissions without following symlinks (`CS-21`).
pub(super) fn harden_sqlite_db_files(path: &Path) -> Result<(), SecretsError> {
    private::restrict_existing(path).map_err(|source| SecretsError::Io {
        context: "restrict secrets database permissions",
        source,
    })?;
    for suffix in ["-wal", "-shm"] {
        let mut sidecar = path.as_os_str().to_os_string();
        sidecar.push(suffix);
        let sidecar_path = Path::new(&sidecar);
        if let Ok(meta) = fs::symlink_metadata(sidecar_path) {
            if meta.file_type().is_symlink() {
                return Err(SecretsError::Database {
                    context: "harden secrets database sidecar",
                    message: format!("refusing symlink sidecar `{suffix}` for secrets database"),
                });
            }
            if meta.is_file() {
                match private::restrict_existing(sidecar_path) {
                    Ok(()) => {}
                    Err(error) if error.kind() == ErrorKind::NotFound => {}
                    Err(source) => {
                        return Err(SecretsError::Io {
                            context: "restrict secrets database sidecar permissions",
                            source,
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

/// Apply security/durability pragmas and initialize schema tables without interfering with sibling
/// tables in a shared `agent.db`.
pub(super) fn initialize_connection(
    connection: &mut Connection,
    is_file_backed: bool,
    key_fingerprint: &str,
) -> Result<(), SecretsError> {
    connection
        .pragma_update(None, "foreign_keys", "ON")
        .map_err(|error| db_error("enable foreign_keys", &error))?;
    connection
        .pragma_update(None, "busy_timeout", SQLITE_BUSY_TIMEOUT_MS)
        .map_err(|error| db_error("set busy_timeout", &error))?;
    connection
        .pragma_update(None, "secure_delete", "ON")
        .map_err(|error| db_error("enable secure_delete", &error))?;
    if is_file_backed {
        enable_wal_with_retry(connection)?;
        connection
            .pragma_update(None, "synchronous", "FULL")
            .map_err(|error| db_error("set synchronous=FULL", &error))?;
    }

    let transaction = connection
        .transaction_with_behavior(TransactionBehavior::Immediate)
        .map_err(|error| db_error("begin secrets schema transaction", &error))?;

    transaction
        .execute_batch(SCHEMA_SQL)
        .map_err(|error| db_error("initialize user_secrets schema", &error))?;

    let existing_version: Option<String> = transaction
        .query_row(
            "SELECT value FROM secrets_vault_meta WHERE key = 'schema_version'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| db_error("read secrets schema_version", &error))?;

    if let Some(raw_version) = existing_version {
        let parsed = raw_version
            .parse::<u32>()
            .map_err(|_| SecretsError::Database {
                context: "parse secrets schema_version",
                message: format!("corrupt secrets schema version `{raw_version}`"),
            })?;
        if parsed > SECRETS_SCHEMA_VERSION {
            return Err(SecretsError::Database {
                context: "check secrets schema_version",
                message: format!(
                    "secrets schema version {parsed} is newer than supported version {SECRETS_SCHEMA_VERSION}"
                ),
            });
        }
    } else {
        transaction
            .execute(
                "INSERT INTO secrets_vault_meta (key, value) VALUES ('schema_version', ?1)",
                [SECRETS_SCHEMA_VERSION.to_string()],
            )
            .map_err(|error| db_error("record secrets schema_version", &error))?;
    }

    transaction
        .execute(
            "INSERT OR IGNORE INTO secrets_vault_meta (key, value) VALUES ('key_fingerprint', ?1)",
            [key_fingerprint],
        )
        .map_err(|error| db_error("record initial key_fingerprint", &error))?;
    transaction
        .execute(
            "INSERT OR IGNORE INTO secrets_vault_meta (key, value) VALUES ('key_generation', '1')",
            [],
        )
        .map_err(|error| db_error("record initial key_generation", &error))?;

    transaction
        .commit()
        .map_err(|error| db_error("commit secrets schema transaction", &error))?;

    Ok(())
}

fn enable_wal_with_retry(connection: &Connection) -> Result<(), SecretsError> {
    let start = Instant::now();
    loop {
        match connection.query_row("PRAGMA journal_mode = WAL;", [], |row| {
            row.get::<_, String>(0)
        }) {
            Ok(mode) => {
                if !mode.eq_ignore_ascii_case("wal") {
                    return Err(SecretsError::Database {
                        context: "enable WAL journal_mode",
                        message: format!("failed to enable WAL mode; got `{mode}`"),
                    });
                }
                return Ok(());
            }
            Err(error) if is_sqlite_locked(&error) && start.elapsed() < WAL_RETRY_TIMEOUT => {
                thread::sleep(WAL_RETRY_PAUSE);
            }
            Err(error) => return Err(db_error("enable WAL journal_mode", &error)),
        }
    }
}

fn is_sqlite_locked(error: &rusqlite::Error) -> bool {
    matches!(
        error.sqlite_error_code(),
        Some(ErrorCode::DatabaseBusy | ErrorCode::DatabaseLocked)
    )
}

pub(super) fn db_error(context: &'static str, error: &rusqlite::Error) -> SecretsError {
    SecretsError::Database {
        context,
        message: error.to_string(),
    }
}
