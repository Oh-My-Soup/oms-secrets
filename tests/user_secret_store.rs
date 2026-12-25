//! Integration tests for encrypted `UserSecretStore`, `@s:<name>` reference resolution,
//! `ScopedHttpCredentialBroker` registration, and `oms secrets` / `/secrets` commands.

use std::{
    collections::BTreeMap,
    fs,
    sync::{
        Arc,
        atomic::{AtomicU64, Ordering},
    },
};

use oms_contracts::{CapabilitySpec, HttpBrokerRequest, RedirectPolicy, ResourceHandleId};
use oms_platform_fs_safe::ConfinedRoot;
use oms_platform_user::vault::{PrivateFileKeyStore, VaultPolicy};
use oms_sdk::{Clock, FixedClock, HttpCredentialBroker as _};
use oms_secrets::{
    MAX_SCAN_FILE_BYTES, MAX_SCAN_FILES, SecretName, SecretObfuscator, SecretValue, SecretsCommand,
    SecretsCommandContext, SecretsCommandOutput, SecretsConfig, SecretsError, TargetCapability,
    UnresolvedReferencePolicy, UserSecretBrokerSpec, UserSecretStore, VaultKeyLocator,
    deobfuscate_tool_arguments, execute_secrets_command, extract_unique_secret_names,
    parse_cli_args, parse_secret_references, parse_slash_command,
    resolve_references_to_placeholders, revoke_brokered_user_secret,
};
use oms_security_runtime::{LiveEpochFence, ScopedHttpCredentialBroker};
use rusqlite::Connection;
use serde_json::json;
use tempfile::TempDir;
use tokio::{
    io::{AsyncReadExt as _, AsyncWriteExt as _},
    net::TcpListener,
};

#[test]
fn encrypted_user_secret_store_crud_rename_tamper_detection_and_key_rotation() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("agent.db");
    let vault_dir = dir.path().join("vault");
    let clock = Arc::new(FixedClock::new(1_700_000_000_000));
    let key_store = Arc::new(PrivateFileKeyStore::new(vault_dir.clone()));

    let store = UserSecretStore::open_with_clock(
        &db_path,
        Arc::clone(&key_store) as Arc<dyn oms_platform_user::vault::MasterKeyStore>,
        VaultKeyLocator::default(),
        clock,
    )
    .unwrap();

    let name_api = SecretName::parse("prod.api").unwrap();
    let raw_secret = "MyEncryptedUserSecret_0123456789_XYZ";
    let secret_val = SecretValue::new(raw_secret).unwrap();

    // Debug redacts key/cipher state and never exposes secrets.
    let debug_text = format!("{store:?}");
    assert!(debug_text.contains("<redacted>"));

    // Create + Get + Has + ListMeta.
    let saved = store
        .set(&name_api, &secret_val, Some("Production gateway key"))
        .unwrap();
    assert_eq!(saved.name, name_api);
    assert_eq!(saved.description.as_deref(), Some("Production gateway key"));
    assert!(store.has(&name_api).unwrap());
    assert_eq!(
        store.get(&name_api).unwrap().unwrap().expose_secret(),
        raw_secret
    );
    let listed = store.list_meta().unwrap();
    assert_eq!(listed.len(), 1);
    assert_eq!(listed[0].name, name_api);

    // Raw database bytes on disk MUST NEVER contain the plaintext secret.
    let db_bytes = fs::read(&db_path).unwrap();
    assert!(
        !db_bytes
            .windows(raw_secret.len())
            .any(|window| window == raw_secret.as_bytes()),
        "SQLite file contained plaintext secret bytes!"
    );

    // Unsafe secret name that encodes the value fails closed.
    let unsafe_name = SecretName::normalize("MyEncryptedUserSecret").unwrap();
    assert!(matches!(
        store.set(&unsafe_name, &secret_val, None),
        Err(SecretsError::InvalidSecretName { .. })
    ));

    // Rename atomically re-seals under new AAD.
    let renamed = SecretName::parse("prod.gateway").unwrap();
    let renamed_meta = store.rename(&name_api, &renamed).unwrap();
    assert_eq!(renamed_meta.name, renamed);
    assert!(!store.has(&name_api).unwrap());
    assert_eq!(
        store.get(&renamed).unwrap().unwrap().expose_secret(),
        raw_secret
    );

    // Rotate master key and verify fingerprint/generation change while secret stays readable.
    let before_fp = store.key_fingerprint().unwrap();
    let report = store.rotate_master_key().unwrap();
    assert_eq!(report.resealed_rows, 1);
    assert_eq!(report.previous_key_fingerprint, before_fp);
    assert_ne!(report.new_key_fingerprint, before_fp);
    assert_eq!(report.key_generation, 2);
    assert_eq!(
        store.get(&renamed).unwrap().unwrap().expose_secret(),
        raw_secret
    );

    // Close store cleanly before reopening and before tampering SQLite row.
    drop(store);

    // Reopen via PrivateFileOnly policy and confirm persistence across restarts.
    let reopened = UserSecretStore::open_with_default_vault(
        &db_path,
        VaultPolicy::PrivateFileOnly,
        Some(vault_dir),
    )
    .unwrap();
    assert_eq!(
        reopened.get(&renamed).unwrap().unwrap().expose_secret(),
        raw_secret
    );

    // Tampering with AAD (renaming row directly in SQLite without re-sealing) MUST fail closed.
    {
        let raw_conn = Connection::open(&db_path).unwrap();
        raw_conn
            .execute(
                "UPDATE user_secrets SET name = 'transplanted.name' WHERE name = ?1",
                [renamed.as_str()],
            )
            .unwrap();
    }
    let transplanted = SecretName::parse("transplanted.name").unwrap();
    assert!(matches!(
        reopened.get(&transplanted),
        Err(SecretsError::CryptoTampered { .. })
    ));

    // Delete removes the row cleanly.
    assert!(reopened.delete(&transplanted).unwrap());
    assert!(!reopened.delete(&transplanted).unwrap());
    drop(reopened);
}

#[test]
fn at_secret_reference_parser_and_session_resolution_keep_raw_secrets_off_model_boundary() {
    let dir = TempDir::new().unwrap();
    let store = UserSecretStore::open_with_private_file_vault(
        dir.path().join("secrets.db"),
        dir.path().join("vault"),
    )
    .unwrap();

    let name_stripe = SecretName::parse("stripe.prod").unwrap();
    let raw_stripe = format!("{}{}", "sk_live_", "FakeStripeStored0123456789abcd");
    store
        .set(&name_stripe, &SecretValue::new(&raw_stripe).unwrap(), None)
        .unwrap();

    // Parser recognizes `@s:<name>`, trims sentence punctuation, ignores emails.
    let prompt =
        "Deploy using @s:stripe.prod. Notify ops@s:example.com and compare with @s:stripe.prod!";
    let spans = parse_secret_references(prompt).unwrap();
    assert_eq!(spans.len(), 2);
    assert_eq!(spans[0].name, name_stripe);
    assert_eq!(spans[1].name, name_stripe);
    assert_eq!(
        extract_unique_secret_names(prompt).unwrap(),
        vec![name_stripe.clone()]
    );

    // Resolve `@s:stripe.prod` into a deterministic session placeholder; raw secret never reaches model.
    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let resolved = resolve_references_to_placeholders(
        prompt,
        &store,
        &obfuscator,
        UnresolvedReferencePolicy::FailClosed,
    )
    .unwrap();
    assert!(!resolved.text.contains(&raw_stripe));
    assert!(!resolved.text.contains("@s:stripe.prod"));
    assert!(resolved.text.contains("ops@s:example.com"));
    let placeholder = resolved.resolved.get(&name_stripe).unwrap();
    assert!(
        placeholder
            .as_str()
            .starts_with("OMS_SECRET_NAMED_STRIPE_PROD_")
    );
    assert_eq!(resolved.text.matches(placeholder.as_str()).count(), 2);

    // Model writes placeholder into a config file -> authorized FsWrite restores exact secret.
    let write_args = json!({
        "content": format!("STRIPE_KEY={placeholder}\n"),
    });
    let write_cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    });
    let restored = deobfuscate_tool_arguments(&obfuscator, &write_args, &write_cap).unwrap();
    assert_eq!(
        restored.expose_value()["content"],
        format!("STRIPE_KEY={raw_stripe}\n")
    );

    // Unknown `@s:missing_key` fails closed under FailClosed, and reports cleanly under LeaveUnchanged.
    let missing_prompt = "Use @s:missing_key here";
    assert!(matches!(
        resolve_references_to_placeholders(
            missing_prompt,
            &store,
            &obfuscator,
            UnresolvedReferencePolicy::FailClosed,
        ),
        Err(SecretsError::SecretNotFound { .. })
    ));
    let lenient = resolve_references_to_placeholders(
        missing_prompt,
        &store,
        &obfuscator,
        UnresolvedReferencePolicy::LeaveUnchanged,
    )
    .unwrap();
    assert_eq!(lenient.text, missing_prompt);
    assert_eq!(
        lenient.unresolved,
        vec![SecretName::parse("missing_key").unwrap()]
    );

    drop(store);
}

#[tokio::test]
async fn user_secret_store_registers_into_http_broker_with_opaque_handles_and_transport_injection()
{
    let dir = TempDir::new().unwrap();
    let store = UserSecretStore::open_with_private_file_vault(
        dir.path().join("secrets.db"),
        dir.path().join("vault"),
    )
    .unwrap();

    let name = SecretName::parse("upstream_api").unwrap();
    let raw_token = "BrokerInjectedFakeToken_0123456789";
    store
        .set(&name, &SecretValue::new(raw_token).unwrap(), None)
        .unwrap();

    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let origin = format!("http://127.0.0.1:{port}");
    let server_task = tokio::spawn(async move {
        let (mut socket, _) = listener.accept().await.unwrap();
        let mut req_buf = Vec::new();
        let mut chunk = [0_u8; 1024];
        while !req_buf.windows(4).any(|window| window == b"\r\n\r\n") && req_buf.len() < 8192 {
            let read_len = socket.read(&mut chunk).await.unwrap();
            if read_len == 0 {
                break;
            }
            req_buf.extend_from_slice(&chunk[..read_len]);
        }
        let response = "HTTP/1.1 200 OK\r\nContent-Length: 2\r\nConnection: close\r\n\r\nok";
        socket.write_all(response.as_bytes()).await.unwrap();
        String::from_utf8_lossy(&req_buf).into_owned()
    });

    let epochs = LiveEpochFence::default();
    let broker = ScopedHttpCredentialBroker::new(epochs.clone()).unwrap();
    let spec = UserSecretBrokerSpec::bearer(vec![origin.clone()])
        .with_allowed_path_prefixes(vec!["/v1/items".to_owned()]);
    let handle = store.register_in_broker(&name, &broker, &spec).unwrap();

    // Handle Debug MUST NEVER contain raw secret bytes.
    assert!(!format!("{handle:?}").contains(raw_token));

    let snapshot = epochs.current();
    let response = broker
        .execute_http(HttpBrokerRequest {
            method: "GET".to_owned(),
            url: format!("{origin}/v1/items"),
            headers: BTreeMap::new(),
            body: Vec::new(),
            secret_handle: Some(handle.secret_handle.clone()),
            credential_header: Some(handle.credential_header.clone()),
            credential_prefix: handle.credential_prefix.clone(),
            credential_scope: None,
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms: 5_000,
            lease_epoch: snapshot.lease_epoch,
            policy_epoch: snapshot.policy_epoch,
            capability_epoch: snapshot.capability_epoch,
        })
        .await
        .unwrap();
    assert_eq!(response.status, 200);

    let captured = server_task.await.unwrap();
    assert!(captured.to_ascii_lowercase().contains(&format!(
        "authorization: bearer {}",
        raw_token.to_ascii_lowercase()
    )));

    // Revoking handle immediately invalidates subsequent broker use.
    assert!(revoke_brokered_user_secret(&broker, &handle));
    let next_snapshot = epochs.current();
    let after_revoke = broker
        .execute_http(HttpBrokerRequest {
            method: "GET".to_owned(),
            url: format!("{origin}/v1/items"),
            headers: BTreeMap::new(),
            body: Vec::new(),
            secret_handle: Some(handle.secret_handle.clone()),
            credential_header: Some(handle.credential_header.clone()),
            credential_prefix: handle.credential_prefix.clone(),
            credential_scope: None,
            redirect_policy: RedirectPolicy::DenyAll,
            timeout_ms: 5_000,
            lease_epoch: next_snapshot.lease_epoch,
            policy_epoch: next_snapshot.policy_epoch,
            capability_epoch: next_snapshot.capability_epoch,
        })
        .await;
    assert!(after_revoke.is_err());

    drop(store);
}

#[test]
fn cli_and_slash_secrets_commands_execute_crud_scan_and_refuse_cli_secret_values() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    fs::create_dir_all(workspace.join("docs/examples")).unwrap();
    fs::create_dir_all(workspace.join("src")).unwrap();

    let leaked_key = format!("{}{}", "sk-proj-", "FakeScanLeakedKey0123456789ABCDEF");
    let env_secret = "EnvLeakedSecretValue_9876543210";
    fs::write(
        workspace.join("src/leaked.env"),
        format!("API_KEY={leaked_key}\n"),
    )
    .unwrap();
    fs::write(
        workspace.join("docs/examples/demo.env"),
        format!("API_KEY={leaked_key}\n"),
    )
    .unwrap();

    let mut config = SecretsConfig::default();
    config.allowlist.add_path_glob("docs/examples/**").unwrap();

    let store = UserSecretStore::open_with_private_file_vault(
        dir.path().join("secrets.db"),
        dir.path().join("vault"),
    )
    .unwrap();
    let root = ConfinedRoot::open(&workspace).unwrap();
    let obfuscator = SecretObfuscator::new(config.clone()).unwrap();
    let env_snapshot = vec![("DEPLOY_SECRET".to_owned(), env_secret.to_owned())];
    let ctx = SecretsCommandContext {
        project_root: Some(&root),
        config: &config,
        obfuscator: Some(&obfuscator),
        env_snapshot: Some(&env_snapshot),
    };

    // Refusal test (CS-53): passing a raw secret value as a positional CLI arg is refused AND
    // never echoed in the error message, whereas `set <name> --stdin` succeeds.
    let secret_arg_attempt = "sk-proj-NeverEchoCliArg0123456789ABCD";
    let rejected = parse_cli_args(["set", "mykey", secret_arg_attempt]).unwrap_err();
    assert!(!rejected.to_string().contains(secret_arg_attempt));

    let set_cmd = parse_cli_args(["set", "GitHub Token", "--stdin", "-d", "CI token"]).unwrap();
    assert!(matches!(
        set_cmd,
        SecretsCommand::Set {
            from_stdin: true,
            ..
        }
    ));
    let saved_out = execute_secrets_command(
        &set_cmd,
        &store,
        &ctx,
        Some(SecretValue::new("FakeStoredCiSecret_0123456789").unwrap()),
    )
    .unwrap();
    assert!(matches!(saved_out, SecretsCommandOutput::Saved { .. }));

    // Bare `/secrets` returns Status; `/secrets list` returns metadata only.
    let slash_status = parse_slash_command("/secrets").unwrap();
    let status_out = execute_secrets_command(&slash_status, &store, &ctx, None).unwrap();
    if let SecretsCommandOutput::Status { status } = status_out {
        assert_eq!(status.stored_secret_count, 1);
    } else {
        panic!("expected Status output");
    }

    let list_cmd = parse_slash_command("/secrets list").unwrap();
    let list_out = execute_secrets_command(&list_cmd, &store, &ctx, None).unwrap();
    if let SecretsCommandOutput::Listed { secrets } = list_out {
        assert_eq!(secrets.len(), 1);
        assert_eq!(secrets[0].name.as_str(), "github-token");
    } else {
        panic!("expected Listed output");
    }

    // `oms secrets scan --env` finds src/leaked.env + env:DEPLOY_SECRET, skips docs/examples/demo.env,
    // and never leaks raw secret bytes in the report.
    let scan_cmd = parse_cli_args(["scan", "--env"]).unwrap();
    let scan_out = execute_secrets_command(&scan_cmd, &store, &ctx, None).unwrap();
    let scan_json = serde_json::to_string(&scan_out).unwrap();
    assert!(!scan_json.contains(&leaked_key));
    assert!(!scan_json.contains(env_secret));
    if let SecretsCommandOutput::Scanned { report } = scan_out {
        assert_eq!(report.files_scanned, 1);
        assert_eq!(report.files_skipped, 1);
        assert_eq!(report.findings.len(), 2);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.location == "src/leaked.env")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.location == "env:DEPLOY_SECRET")
        );
    } else {
        panic!("expected Scanned output");
    }

    // Delete via `/secrets delete`.
    let del_cmd = parse_slash_command("/secrets delete github-token").unwrap();
    let del_out = execute_secrets_command(&del_cmd, &store, &ctx, None).unwrap();
    assert!(matches!(
        del_out,
        SecretsCommandOutput::Deleted { removed: true, .. }
    ));

    drop(store);
}

#[test]
fn user_secret_store_rejects_ciphertext_tampering_wrong_key_and_forbidden_broker_headers() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("secrets.db");
    let vault_primary = dir.path().join("vault-primary");
    let vault_wrong = dir.path().join("vault-wrong");

    let store =
        UserSecretStore::open_with_private_file_vault(&db_path, vault_primary.clone()).unwrap();
    let name_alpha = SecretName::parse("alpha_key").unwrap();
    let name_beta = SecretName::parse("beta_key").unwrap();
    store
        .set(
            &name_alpha,
            &SecretValue::new("AlphaSecretValue_0123456789").unwrap(),
            None,
        )
        .unwrap();
    store
        .set(
            &name_beta,
            &SecretValue::new("BetaSecretValue_9876543210").unwrap(),
            None,
        )
        .unwrap();

    // Rename collision and missing rename fail closed.
    assert!(matches!(
        store.rename(&name_alpha, &name_beta),
        Err(SecretsError::SecretAlreadyExists { .. })
    ));
    let missing = SecretName::parse("does_not_exist").unwrap();
    assert!(matches!(
        store.rename(&missing, &SecretName::parse("new_name").unwrap()),
        Err(SecretsError::SecretNotFound { .. })
    ));

    // Forbidden HTTP smuggling header rejected on broker registration.
    let epochs = LiveEpochFence::default();
    let broker = ScopedHttpCredentialBroker::new(epochs).unwrap();
    let bad_spec = UserSecretBrokerSpec::bearer(vec!["https://api.example.com".to_owned()])
        .with_credential_header("Host", None::<&str>);
    assert!(matches!(
        store.register_in_broker(&name_alpha, &broker, &bad_spec),
        Err(SecretsError::InvalidConfig { .. })
    ));

    // Positive control: opening with primary vault decrypts cleanly; wrong master key fails closed.
    drop(store);
    let wrong_key_store =
        UserSecretStore::open_with_private_file_vault(&db_path, vault_wrong).unwrap();
    assert!(matches!(
        wrong_key_store.get(&name_alpha),
        Err(SecretsError::CryptoTampered { .. })
    ));
    drop(wrong_key_store);

    // Bit-flip tampering inside sealed_data fails closed.
    {
        let conn = Connection::open(&db_path).unwrap();
        let orig: String = conn
            .query_row(
                "SELECT sealed_data FROM user_secrets WHERE name = ?1",
                [name_alpha.as_str()],
                |row| row.get(0),
            )
            .unwrap();
        let mut flipped = orig.into_bytes();
        flipped[0] = if flipped[0] == b'A' { b'B' } else { b'A' };
        let tampered = String::from_utf8(flipped).unwrap();
        conn.execute(
            "UPDATE user_secrets SET sealed_data = ?1 WHERE name = ?2",
            [tampered.as_str(), name_alpha.as_str()],
        )
        .unwrap();
    }
    let reopened = UserSecretStore::open_with_private_file_vault(&db_path, vault_primary).unwrap();
    assert!(matches!(
        reopened.get(&name_alpha),
        Err(SecretsError::CryptoTampered { .. })
    ));
    // Untampered sibling row still decrypts cleanly (CS-53 evidence).
    assert_eq!(
        reopened.get(&name_beta).unwrap().unwrap().expose_secret(),
        "BetaSecretValue_9876543210"
    );
    drop(reopened);
}

struct MutableTestClock(AtomicU64);

impl Clock for MutableTestClock {
    fn now_unix_ms(&self) -> u64 {
        self.0.load(Ordering::SeqCst)
    }
}

#[test]
fn self_rename_preserves_persisted_updated_timestamp_while_distinct_rename_updates_it() {
    let dir = TempDir::new().unwrap();
    let clock = Arc::new(MutableTestClock(AtomicU64::new(1_700_000_000_000)));
    let key_store = Arc::new(PrivateFileKeyStore::new(dir.path().join("vault")));
    let store = UserSecretStore::open_with_clock(
        dir.path().join("secrets.db"),
        key_store,
        VaultKeyLocator::default(),
        Arc::clone(&clock) as Arc<dyn Clock>,
    )
    .unwrap();

    let name = SecretName::parse("service.token").unwrap();
    let created = store
        .set(
            &name,
            &SecretValue::new("SelfRenameFixtureSecret_0123456789").unwrap(),
            Some("Service token"),
        )
        .unwrap();
    assert_eq!(created.updated_at_unix_ms, 1_700_000_000_000);

    // Advance the clock and perform a no-op self-rename; returned metadata must match the
    // persisted SQLite row timestamp rather than fabricating a newer unsaved timestamp.
    clock.0.store(1_700_000_060_000, Ordering::SeqCst);
    let self_renamed = store.rename(&name, &name).unwrap();
    let persisted_after_self = store.list_meta().unwrap();
    assert_eq!(self_renamed.updated_at_unix_ms, 1_700_000_000_000);
    assert_eq!(
        persisted_after_self[0].updated_at_unix_ms,
        self_renamed.updated_at_unix_ms
    );

    // Positive control: renaming to a distinct name updates both SQLite and returned metadata.
    let target = SecretName::parse("service.token.v2").unwrap();
    let renamed = store.rename(&name, &target).unwrap();
    let persisted_after_distinct = store.list_meta().unwrap();
    assert_eq!(renamed.updated_at_unix_ms, 1_700_000_060_000);
    assert_eq!(
        persisted_after_distinct[0].updated_at_unix_ms,
        renamed.updated_at_unix_ms
    );

    drop(store);
}

#[test]
fn confined_subdir_scan_ignores_unrelated_file_counts_and_marks_oversized_file_truncation() {
    let dir = TempDir::new().unwrap();
    let workspace = dir.path().join("workspace");
    let filler_dir = workspace.join("a_filler");
    let target_dir = workspace.join("z_target");
    fs::create_dir_all(&filler_dir).unwrap();
    fs::create_dir_all(&target_dir).unwrap();

    // Populate more than MAX_SCAN_FILES unrelated files ahead of `z_target` in lexical order.
    for index in 0..(MAX_SCAN_FILES + 32) {
        fs::write(filler_dir.join(format!("file_{index:04}.txt")), "ok\n").unwrap();
    }

    let leaked_key = format!("{}{}", "sk-proj-", "SubdirScanLeakedKey0123456789ABCD");
    let second_key = format!("{}{}", "AKIA", "0000SUBDIRTEST99");
    fs::write(
        target_dir.join("leaked.env"),
        format!("API_KEY={leaked_key}\n"),
    )
    .unwrap();

    let config = SecretsConfig::default();
    let store = UserSecretStore::open_with_private_file_vault(
        dir.path().join("secrets.db"),
        dir.path().join("vault"),
    )
    .unwrap();
    let root = ConfinedRoot::open(&workspace).unwrap();
    let ctx = SecretsCommandContext {
        project_root: Some(&root),
        config: &config,
        obfuscator: None,
        env_snapshot: None,
    };

    // Scanning `z_target` directly must not be starved by the 2,080 files under `a_filler`.
    let subdir_cmd = parse_cli_args(["scan", "z_target"]).unwrap();
    let subdir_out = execute_secrets_command(&subdir_cmd, &store, &ctx, None).unwrap();
    if let SecretsCommandOutput::Scanned { report } = subdir_out {
        assert_eq!(report.files_scanned, 1);
        assert!(!report.truncated);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].location, "z_target/leaked.env");
    } else {
        panic!("expected Scanned output");
    }

    // Scanning a single file target works without walking unrelated directories.
    let single_cmd = parse_cli_args(["scan", "z_target/leaked.env"]).unwrap();
    let single_out = execute_secrets_command(&single_cmd, &store, &ctx, None).unwrap();
    if let SecretsCommandOutput::Scanned { report } = single_out {
        assert_eq!(report.files_scanned, 1);
        assert!(!report.truncated);
        assert_eq!(report.findings.len(), 1);
        assert_eq!(report.findings[0].location, "z_target/leaked.env");
    } else {
        panic!("expected Scanned output");
    }

    // Adding an oversized file (> MAX_SCAN_FILE_BYTES) marks `report.truncated = true` while
    // still scanning remaining files in the target directory.
    let mut oversized_body = format!("AWS_KEY={second_key}\n");
    oversized_body.push_str(&"x".repeat(MAX_SCAN_FILE_BYTES + 256));
    fs::write(target_dir.join("a_oversized.env"), oversized_body).unwrap();

    let oversized_out = execute_secrets_command(&subdir_cmd, &store, &ctx, None).unwrap();
    if let SecretsCommandOutput::Scanned { report } = oversized_out {
        assert_eq!(report.files_scanned, 2);
        assert!(report.truncated);
        assert_eq!(report.findings.len(), 2);
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.location == "z_target/a_oversized.env")
        );
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.location == "z_target/leaked.env")
        );
    } else {
        panic!("expected Scanned output");
    }

    // Explicit symlink target fails closed on Unix.
    #[cfg(unix)]
    {
        use std::os::unix::fs::symlink;

        use oms_platform_fs_safe::FsSafeError;

        let link_path = workspace.join("symlink_target");
        symlink(&target_dir, &link_path).unwrap();
        let symlink_cmd = parse_cli_args(["scan", "symlink_target"]).unwrap();
        assert!(matches!(
            execute_secrets_command(&symlink_cmd, &store, &ctx, None),
            Err(SecretsError::FsSafe(FsSafeError::SymlinkBlocked { .. }))
        ));
    }

    drop(store);
}

#[test]
fn reference_resolution_reflects_vault_secret_rotation_and_deletion_without_stale_cache() {
    let dir = TempDir::new().unwrap();
    let store = UserSecretStore::open_with_private_file_vault(
        dir.path().join("secrets.db"),
        dir.path().join("vault"),
    )
    .unwrap();
    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let write_cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    });

    let name = SecretName::parse("deploy.token").unwrap();
    let value_v1 = "InitialVaultToken_0123456789";
    let value_v2 = "RotatedVaultToken_9876543210";

    store
        .set(&name, &SecretValue::new(value_v1).unwrap(), None)
        .unwrap();

    // First resolution binds `@s:deploy.token` to value_v1.
    let first = resolve_references_to_placeholders(
        "TOKEN=@s:deploy.token",
        &store,
        &obfuscator,
        UnresolvedReferencePolicy::FailClosed,
    )
    .unwrap();
    let placeholder_v1 = first.resolved.get(&name).unwrap().clone();
    let restored_v1 =
        deobfuscate_tool_arguments(&obfuscator, &json!({ "content": first.text }), &write_cap)
            .unwrap();
    assert_eq!(
        restored_v1.expose_value()["content"],
        format!("TOKEN={value_v1}")
    );

    // Rotate the secret in the vault -> next resolution MUST produce the new value's placeholder.
    store
        .set(&name, &SecretValue::new(value_v2).unwrap(), None)
        .unwrap();
    let second = resolve_references_to_placeholders(
        "TOKEN=@s:deploy.token",
        &store,
        &obfuscator,
        UnresolvedReferencePolicy::FailClosed,
    )
    .unwrap();
    let placeholder_v2 = second.resolved.get(&name).unwrap().clone();
    assert_ne!(placeholder_v1, placeholder_v2);
    let restored_v2 =
        deobfuscate_tool_arguments(&obfuscator, &json!({ "content": second.text }), &write_cap)
            .unwrap();
    assert_eq!(
        restored_v2.expose_value()["content"],
        format!("TOKEN={value_v2}")
    );

    // Delete the secret from the vault -> FailClosed MUST return SecretNotFound and LeaveUnchanged
    // MUST report it as unresolved instead of serving the cached placeholder.
    assert!(store.delete(&name).unwrap());
    assert!(matches!(
        resolve_references_to_placeholders(
            "TOKEN=@s:deploy.token",
            &store,
            &obfuscator,
            UnresolvedReferencePolicy::FailClosed,
        ),
        Err(SecretsError::SecretNotFound { .. })
    ));
    let lenient = resolve_references_to_placeholders(
        "TOKEN=@s:deploy.token",
        &store,
        &obfuscator,
        UnresolvedReferencePolicy::LeaveUnchanged,
    )
    .unwrap();
    assert_eq!(lenient.text, "TOKEN=@s:deploy.token");
    assert_eq!(lenient.unresolved, vec![name.clone()]);
    assert!(obfuscator.lookup_named_placeholder(&name).is_none());

    // Old secret values remain protected against outbound leakage even after unbinding the name.
    let outbound = obfuscator
        .obfuscate_text(&format!("leak={value_v1} leak2={value_v2}"))
        .unwrap();
    assert!(!outbound.text.contains(value_v1));
    assert!(!outbound.text.contains(value_v2));

    drop(store);
}

#[test]
fn stale_and_wrong_key_handles_cannot_write_rename_delete_or_rotate_after_master_key_rotation() {
    let dir = TempDir::new().unwrap();
    let db_path = dir.path().join("secrets.db");
    let vault_dir = dir.path().join("vault");
    let wrong_vault = dir.path().join("wrong-vault");

    let handle_a =
        UserSecretStore::open_with_private_file_vault(&db_path, vault_dir.clone()).unwrap();
    let handle_b =
        UserSecretStore::open_with_private_file_vault(&db_path, vault_dir.clone()).unwrap();

    let name_existing = SecretName::parse("existing.key").unwrap();
    let name_stale = SecretName::parse("stale.write").unwrap();
    let name_renamed = SecretName::parse("renamed.key").unwrap();

    handle_a
        .set(
            &name_existing,
            &SecretValue::new("ExistingSecretValue_0123456789").unwrap(),
            None,
        )
        .unwrap();

    // Handle A rotates the master key, updating secrets_vault_meta.key_fingerprint.
    let report = handle_a.rotate_master_key().unwrap();
    assert_eq!(report.resealed_rows, 1);

    // Handle B still holds the pre-rotation master key in memory and MUST fail closed on set,
    // rename, delete, and rotate_master_key instead of writing mixed-key rows or clobbering the
    // rotated vault key.
    assert!(matches!(
        handle_b.set(
            &name_stale,
            &SecretValue::new("OpaquePayloadValue_9876543210").unwrap(),
            None,
        ),
        Err(SecretsError::CryptoTampered { .. })
    ));
    assert!(matches!(
        handle_b.rename(&name_existing, &name_renamed),
        Err(SecretsError::CryptoTampered { .. })
    ));
    assert!(matches!(
        handle_b.delete(&name_existing),
        Err(SecretsError::CryptoTampered { .. })
    ));
    assert!(matches!(
        handle_b.rotate_master_key(),
        Err(SecretsError::CryptoTampered { .. })
    ));

    // A separate wrong-key handle also fails closed on writes.
    let wrong_handle =
        UserSecretStore::open_with_private_file_vault(&db_path, wrong_vault).unwrap();
    assert!(matches!(
        wrong_handle.set(
            &name_stale,
            &SecretValue::new("WrongKeySecret_1111222233").unwrap(),
            None,
        ),
        Err(SecretsError::CryptoTampered { .. })
    ));

    // Positive control: Handle A and a freshly reopened handle with the rotated vault remain
    // completely intact with zero mixed-key corruption.
    assert!(!handle_a.has(&name_stale).unwrap());
    assert_eq!(
        handle_a
            .get(&name_existing)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "ExistingSecretValue_0123456789"
    );
    drop(wrong_handle);
    drop(handle_b);
    drop(handle_a);

    let reopened = UserSecretStore::open_with_private_file_vault(&db_path, vault_dir).unwrap();
    assert_eq!(
        reopened
            .get(&name_existing)
            .unwrap()
            .unwrap()
            .expose_secret(),
        "ExistingSecretValue_0123456789"
    );
    drop(reopened);
}

#[cfg(unix)]
#[test]
fn open_refuses_symlinked_ancestors_world_writable_parents_and_journal_or_fifo_sidecars() {
    use std::{
        os::unix::fs::{PermissionsExt, symlink},
        process::Command,
    };

    let dir = TempDir::new().unwrap();
    let vault_dir = dir.path().join("vault");

    // 1. Symlinked ancestor directory fails closed without creating nested subdirectories.
    let outside = dir.path().join("outside");
    fs::create_dir(&outside).unwrap();
    let existing_sub = outside.join("existing-sub");
    fs::create_dir(&existing_sub).unwrap();
    let linked_ancestor = dir.path().join("linked-ancestor");
    symlink(&outside, &linked_ancestor).unwrap();

    assert!(
        UserSecretStore::open_with_private_file_vault(
            linked_ancestor.join("new-sub").join("secrets.db"),
            vault_dir.clone(),
        )
        .is_err()
    );
    assert!(!outside.join("new-sub").exists());

    assert!(
        UserSecretStore::open_with_private_file_vault(
            linked_ancestor.join("existing-sub").join("secrets.db"),
            vault_dir.clone(),
        )
        .is_err()
    );
    assert!(!existing_sub.join("secrets.db").exists());

    // 2. World-writable non-shared parent directory fails closed.
    let world_writable = dir.path().join("world-writable");
    fs::create_dir(&world_writable).unwrap();
    fs::set_permissions(&world_writable, fs::Permissions::from_mode(0o777)).unwrap();
    assert!(
        UserSecretStore::open_with_private_file_vault(
            world_writable.join("secrets.db"),
            vault_dir.clone(),
        )
        .is_err()
    );

    // 3. Symlinked `-journal` sidecar fails closed without modifying target permissions.
    let sidecar_dir = dir.path().join("sidecars");
    fs::create_dir(&sidecar_dir).unwrap();
    let db_path = sidecar_dir.join("secrets.db");
    let victim = dir.path().join("victim.txt");
    fs::write(&victim, b"keep").unwrap();
    fs::set_permissions(&victim, fs::Permissions::from_mode(0o644)).unwrap();

    let journal_sidecar = sidecar_dir.join("secrets.db-journal");
    symlink(&victim, &journal_sidecar).unwrap();
    assert!(UserSecretStore::open_with_private_file_vault(&db_path, vault_dir.clone()).is_err());
    assert_eq!(
        fs::symlink_metadata(&victim).unwrap().permissions().mode() & 0o777,
        0o644
    );
    fs::remove_file(&journal_sidecar).unwrap();

    // 4. FIFO and directory sidecars fail closed instead of being ignored.
    let status = Command::new("mkfifo")
        .arg(&journal_sidecar)
        .status()
        .expect("mkfifo should be available on Unix");
    assert!(status.success());
    assert!(UserSecretStore::open_with_private_file_vault(&db_path, vault_dir.clone()).is_err());
    fs::remove_file(&journal_sidecar).unwrap();

    let dir_wal = sidecar_dir.join("secrets.db-wal");
    fs::create_dir(&dir_wal).unwrap();
    assert!(UserSecretStore::open_with_private_file_vault(&db_path, vault_dir.clone()).is_err());
    fs::remove_dir(&dir_wal).unwrap();

    // 5. Positive control: clean nested private path opens and enforces 0o700 / 0o600.
    let clean_db = dir.path().join("priv-a").join("priv-b").join("secrets.db");
    let store = UserSecretStore::open_with_private_file_vault(&clean_db, vault_dir).unwrap();
    assert_eq!(
        fs::symlink_metadata(dir.path().join("priv-a"))
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o700
    );
    assert_eq!(
        fs::symlink_metadata(&clean_db)
            .unwrap()
            .permissions()
            .mode()
            & 0o777,
        0o600
    );
    drop(store);
}
