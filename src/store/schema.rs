//! SQLite schema initialization, pragmas, and hardened private file preparation for
//! [`crate::UserSecretStore`].

use std::{
    fs,
    io::ErrorKind,
    path::{Component, Path, PathBuf},
    sync::{Mutex, PoisonError},
    thread,
    time::{Duration, Instant},
};

use oms_platform_user::{canonicalize, home_dir, private};
use rusqlite::{
    Connection, ErrorCode, OpenFlags, OptionalExtension as _, Transaction, TransactionBehavior,
};

use crate::error::SecretsError;

const SECRETS_SCHEMA_VERSION: u32 = 1;
const SQLITE_BUSY_TIMEOUT_MS: u32 = 5_000;
const WAL_RETRY_TIMEOUT: Duration = Duration::from_secs(5);
const WAL_RETRY_PAUSE: Duration = Duration::from_millis(5);

/// Shared system directories whose permissions must never be mutated when a caller places a DB
/// directly inside them (for example `/tmp`).
const SHARED_DIRS: [&str; 6] = [
    "/",
    "/tmp",
    "/var/tmp",
    "/dev/shm",
    "/private/tmp",
    "/private/var/tmp",
];

/// `SQLite` journal and WAL sidecar suffixes validated and hardened alongside the main DB file.
const SQLITE_SIDECAR_SUFFIXES: [&str; 3] = ["-wal", "-shm", "-journal"];

#[cfg(target_os = "macos")]
const MACOS_ROOT_SYSTEM_SYMLINKS: [&str; 3] = ["/tmp", "/var", "/etc"];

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

fn is_allowed_macos_system_symlink(path: &Path) -> bool {
    #[cfg(target_os = "macos")]
    {
        path.to_str()
            .is_some_and(|raw| MACOS_ROOT_SYSTEM_SYMLINKS.contains(&raw))
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = path;
        false
    }
}

fn is_shared_dir(dir: &Path) -> bool {
    let resolved = canonicalize(dir).unwrap_or_else(|_| dir.to_path_buf());
    resolved
        .to_str()
        .is_some_and(|dir_str| SHARED_DIRS.contains(&dir_str))
        || home_dir().is_some_and(|home| home == resolved)
}

fn inspect_parent_ancestors(dir: &Path) -> Result<bool, SecretsError> {
    let mut acc = PathBuf::new();
    for component in dir.components() {
        match component {
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => {
                acc.push(component);
            }
            Component::Normal(segment) => {
                acc.push(segment);
                match fs::symlink_metadata(&acc) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            if !is_allowed_macos_system_symlink(&acc) {
                                return Err(SecretsError::Database {
                                    context: "open secrets database",
                                    message: format!(
                                        "refusing symlinked parent directory `{}` for secrets database",
                                        acc.display()
                                    ),
                                });
                            }
                        } else if !meta.file_type().is_dir() {
                            return Err(SecretsError::Database {
                                context: "open secrets database",
                                message: format!(
                                    "ancestor `{}` is not a directory for secrets database",
                                    acc.display()
                                ),
                            });
                        }
                    }
                    Err(error) if error.kind() == ErrorKind::NotFound => return Ok(false),
                    Err(source) => {
                        return Err(SecretsError::Io {
                            context: "inspect secrets database parent directory",
                            source,
                        });
                    }
                }
            }
        }
    }
    Ok(true)
}

fn create_trusted_dir_components(dir: &Path) -> Result<(), SecretsError> {
    let mut acc = PathBuf::new();
    for component in dir.components() {
        match component {
            Component::Prefix(_)
            | Component::RootDir
            | Component::CurDir
            | Component::ParentDir => {
                acc.push(component);
            }
            Component::Normal(segment) => {
                acc.push(segment);
                match fs::symlink_metadata(&acc) {
                    Ok(meta) => {
                        if meta.file_type().is_symlink() {
                            if !is_allowed_macos_system_symlink(&acc) {
                                return Err(SecretsError::Database {
                                    context: "open secrets database",
                                    message: format!(
                                        "refusing symlinked parent directory `{}` for secrets database",
                                        acc.display()
                                    ),
                                });
                            }
                        } else if !meta.file_type().is_dir() {
                            return Err(SecretsError::Database {
                                context: "open secrets database",
                                message: format!(
                                    "ancestor `{}` is not a directory for secrets database",
                                    acc.display()
                                ),
                            });
                        }
                    }
                    Err(error) if error.kind() == ErrorKind::NotFound => {
                        private::create_trusted_dir(&acc).map_err(|source| SecretsError::Io {
                            context: "prepare private secrets database directory",
                            source,
                        })?;
                    }
                    Err(source) => {
                        return Err(SecretsError::Io {
                            context: "inspect secrets database parent directory",
                            source,
                        });
                    }
                }
            }
        }
    }
    Ok(())
}

fn validate_optional_regular_file(
    path: &Path,
    context: &'static str,
    role: &str,
) -> Result<bool, SecretsError> {
    match fs::symlink_metadata(path) {
        Ok(meta) => {
            if meta.file_type().is_symlink() {
                return Err(SecretsError::Database {
                    context,
                    message: format!("refusing symlink {role} for secrets database"),
                });
            }
            if !meta.file_type().is_file() {
                return Err(SecretsError::Database {
                    context,
                    message: format!("{role} must be a regular file for secrets database"),
                });
            }
            Ok(true)
        }
        Err(error) if error.kind() == ErrorKind::NotFound => Ok(false),
        Err(source) => Err(SecretsError::Io { context, source }),
    }
}

fn validate_sqlite_sidecars(path: &Path, context: &'static str) -> Result<(), SecretsError> {
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar_path = sqlite_sidecar_path(path, suffix);
        let _ =
            validate_optional_regular_file(&sidecar_path, context, &format!("sidecar `{suffix}`"))?;
    }
    Ok(())
}

fn sqlite_sidecar_path(path: &Path, suffix: &str) -> PathBuf {
    let mut sidecar = path.as_os_str().to_os_string();
    sidecar.push(suffix);
    PathBuf::from(sidecar)
}

fn prepare_private_db_path_locked(path: &Path) -> Result<PathBuf, SecretsError> {
    let file_name = path.file_name().ok_or_else(|| SecretsError::Database {
        context: "open secrets database",
        message: format!(
            "secrets database path `{}` has no valid file name",
            path.display()
        ),
    })?;
    let parent = path.parent().filter(|dir| !dir.as_os_str().is_empty());
    let parent_existed = match parent {
        Some(dir) => inspect_parent_ancestors(dir)?,
        None => true,
    };

    if parent_existed {
        let _ = validate_optional_regular_file(path, "open secrets database", "database path")?;
        validate_sqlite_sidecars(path, "open secrets database")?;
    }

    if let Some(dir) = parent {
        if !parent_existed {
            create_trusted_dir_components(dir)?;
        } else if !is_shared_dir(dir) {
            private::check_owner_only(dir).map_err(|source| SecretsError::Io {
                context: "verify secrets database directory ownership",
                source,
            })?;
            #[cfg(unix)]
            private::restrict_existing(dir).map_err(|source| SecretsError::Io {
                context: "restrict secrets database directory permissions",
                source,
            })?;
        }
        if !inspect_parent_ancestors(dir)? {
            return Err(SecretsError::Database {
                context: "open secrets database",
                message: "secrets database parent directory vanished during preparation".to_owned(),
            });
        }
    }

    // Canonicalize only the verified parent directory (resolving macOS depth-1 OS symlinks such
    // as `/var -> /private/var` and stripping Windows `\\?\` prefixes) and join the uncanonicalized
    // leaf filename so `SQLITE_OPEN_NOFOLLOW`, file creation, and sidecar checks still reject leaf
    // and `-wal`/`-shm`/`-journal` symlinks fail-closed.
    let parent_dir = parent.unwrap_or_else(|| Path::new("."));
    let canonical_parent = canonicalize(parent_dir).map_err(|source| SecretsError::Io {
        context: "canonicalize secrets database parent directory",
        source,
    })?;
    let open_path = canonical_parent.join(file_name);

    match private::create_new_file(&open_path).map(drop) {
        Ok(()) => {}
        Err(error) if error.kind() == ErrorKind::AlreadyExists => {
            let _ = validate_optional_regular_file(
                &open_path,
                "open secrets database",
                "database path",
            )?;
            private::restrict_existing(&open_path).map_err(|source| SecretsError::Io {
                context: "restrict secrets database permissions",
                source,
            })?;
        }
        Err(source) => {
            return Err(SecretsError::Io {
                context: "create private secrets database file",
                source,
            });
        }
    }

    validate_sqlite_sidecars(&open_path, "open secrets database")?;
    Ok(open_path)
}

/// Prepare `path` privately (refusing symlinked ancestors, untrusted parent directories,
/// symlinked/non-regular database files or `-wal`/`-shm`/`-journal` sidecars) and open the
/// `SQLite` connection with `SQLITE_OPEN_NOFOLLOW` while holding [`CREATE_LOCK`] (`CS-21`).
///
/// Returns the opened connection alongside the resolved path (canonicalized verified parent
/// directory joined with the uncanonicalized leaf filename) for subsequent sidecar hardening.
pub(super) fn open_private_db_connection(
    path: &Path,
) -> Result<(Connection, PathBuf), SecretsError> {
    let _guard = CREATE_LOCK.lock().unwrap_or_else(PoisonError::into_inner);
    let open_path = prepare_private_db_path_locked(path)?;

    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX
        | OpenFlags::SQLITE_OPEN_NOFOLLOW;
    match Connection::open_with_flags(&open_path, flags) {
        Ok(conn) => Ok((conn, open_path)),
        Err(error) => {
            if fs::symlink_metadata(&open_path).is_ok_and(|meta| meta.file_type().is_symlink()) {
                return Err(SecretsError::Database {
                    context: "open secrets database",
                    message: "refusing symlink path for secrets database".to_owned(),
                });
            }
            Err(db_error("open SQLite file", &error))
        }
    }
}

/// Restrict the SQLite database file and any active `-wal`/`-shm`/`-journal` sidecars to
/// owner-only permissions, failing closed on symlinks and non-regular files (`CS-21`).
pub(super) fn harden_sqlite_db_files(path: &Path) -> Result<(), SecretsError> {
    if !validate_optional_regular_file(path, "harden secrets database", "database path")? {
        return Err(SecretsError::Database {
            context: "harden secrets database",
            message: "secrets database file is missing".to_owned(),
        });
    }
    private::restrict_existing(path).map_err(|source| SecretsError::Io {
        context: "restrict secrets database permissions",
        source,
    })?;
    for suffix in SQLITE_SIDECAR_SUFFIXES {
        let sidecar_path = sqlite_sidecar_path(path, suffix);
        if !validate_optional_regular_file(
            &sidecar_path,
            "harden secrets database sidecar",
            &format!("sidecar `{suffix}`"),
        )? {
            continue;
        }
        match private::restrict_existing(&sidecar_path) {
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
    Ok(())
}

/// Verify inside an active write transaction that `secrets_vault_meta.key_fingerprint` matches
/// the caller's in-memory master key fingerprint, preventing stale or wrong-key handles from
/// writing mixed-key ciphertext or overwriting a rotated vault key (`R19`, `CS-34`).
pub(super) fn verify_vault_key_fingerprint_tx(
    transaction: &Transaction<'_>,
    expected_fingerprint: &str,
) -> Result<(), SecretsError> {
    let stored: Option<String> = transaction
        .query_row(
            "SELECT value FROM secrets_vault_meta WHERE key = 'key_fingerprint'",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|error| db_error("read secrets_vault_meta key_fingerprint", &error))?;
    match stored.as_deref() {
        Some(actual) if actual == expected_fingerprint => Ok(()),
        _ => Err(SecretsError::CryptoTampered {
            context: "secrets_vault_meta key_fingerprint mismatch",
        }),
    }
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

#[cfg(test)]
mod tests {
    use std::{fs, path::Path};

    use tempfile::TempDir;

    use super::{canonicalize, open_private_db_connection};
    use crate::error::SecretsError;

    #[test]
    fn open_private_db_connection_canonicalizes_verified_parent_and_rejects_leaf_symlinks() {
        let temp = TempDir::new().unwrap();
        let nested_parent = temp.path().join("nested").join("secrets-dir");
        let db_path = nested_parent.join("secrets.db");

        let (conn, open_path) = open_private_db_connection(&db_path).unwrap();
        let expected_open_path = canonicalize(&nested_parent).unwrap().join("secrets.db");
        assert_eq!(open_path, expected_open_path);
        conn.close().unwrap();

        // Reopening an existing database returns the same canonicalized-parent path.
        let (reopened_conn, reopened_path) = open_private_db_connection(&db_path).unwrap();
        assert_eq!(reopened_path, expected_open_path);
        reopened_conn.close().unwrap();

        // Paths with redundant parent traversal across verified real directories canonicalize the
        // parent while keeping the leaf filename intact.
        let sibling_dir = temp.path().join("nested").join("sibling");
        fs::create_dir_all(&sibling_dir).unwrap();
        let dotdot_path = sibling_dir
            .join("..")
            .join("secrets-dir")
            .join("secrets.db");
        let (dotdot_conn, dotdot_open_path) = open_private_db_connection(&dotdot_path).unwrap();
        assert_eq!(dotdot_open_path, expected_open_path);
        dotdot_conn.close().unwrap();

        // Paths without a valid file name fail closed before touching SQLite.
        assert!(matches!(
            open_private_db_connection(&temp.path().join("..")),
            Err(SecretsError::Database {
                context: "open secrets database",
                ..
            })
        ));
        assert!(matches!(
            open_private_db_connection(Path::new("")),
            Err(SecretsError::Database {
                context: "open secrets database",
                ..
            })
        ));
        assert!(matches!(
            open_private_db_connection(Path::new(".")),
            Err(SecretsError::Database {
                context: "open secrets database",
                ..
            })
        ));

        #[cfg(unix)]
        {
            use std::os::unix::fs::symlink;

            use super::sqlite_sidecar_path;

            // Existing and dangling leaf symlinks fail closed inside a verified parent.
            let outside_target = temp.path().join("outside-target.db");
            fs::write(&outside_target, b"").unwrap();
            let linked_leaf = nested_parent.join("linked-leaf.db");
            symlink(&outside_target, &linked_leaf).unwrap();
            assert!(matches!(
                open_private_db_connection(&linked_leaf),
                Err(SecretsError::Database {
                    context: "open secrets database",
                    ..
                })
            ));

            let dangling_leaf = nested_parent.join("dangling-leaf.db");
            symlink(temp.path().join("missing-target.db"), &dangling_leaf).unwrap();
            assert!(matches!(
                open_private_db_connection(&dangling_leaf),
                Err(SecretsError::Database {
                    context: "open secrets database",
                    ..
                })
            ));

            // Non-OS symlinked ancestor directories remain rejected before canonicalization.
            let linked_ancestor = temp.path().join("linked-parent");
            symlink(&nested_parent, &linked_ancestor).unwrap();
            assert!(matches!(
                open_private_db_connection(&linked_ancestor.join("secrets.db")),
                Err(SecretsError::Database {
                    context: "open secrets database",
                    ..
                })
            ));

            // Symlinked sidecars remain rejected fail-closed alongside a regular DB leaf.
            let sidecar_target = temp.path().join("outside-wal.tmp");
            fs::write(&sidecar_target, b"").unwrap();
            let wal_symlink = sqlite_sidecar_path(&db_path, "-wal");
            symlink(&sidecar_target, &wal_symlink).unwrap();
            assert!(matches!(
                open_private_db_connection(&db_path),
                Err(SecretsError::Database {
                    context: "open secrets database",
                    ..
                })
            ));
            fs::remove_file(&wal_symlink).unwrap();
        }
    }
}
