//! Integration tests for reversible HMAC-keyed `SecretObfuscator` and capability-gated
//! `deobfuscate_tool_arguments`.

use std::{collections::BTreeMap, fmt::Write as _};

use oms_contracts::{
    BlobRef, BranchId, CapabilitySpec, ContentBlock, ContentDigest, LogicalCallId, NetworkProtocol,
    RedirectPolicy, RelativeResourcePath, ResourceHandleId, SecretHandleId, SessionId,
    ToolArtifact, ToolInvocation, ToolOutcome, ToolOutput, ToolResultBlock, TurnId,
};
use oms_secrets::{
    DeobfuscationSink, MAX_DEOBFUSCATED_OUTPUT_BYTES, MAX_SCAN_INPUT_BYTES, MAX_SCAN_SPANS,
    MAX_SECRET_VALUE_BYTES, RuleAction, SecretAllowlist, SecretKind, SecretObfuscator,
    SecretPlaceholder, SecretRule, SecretValue, SecretsConfig, SecretsError, SessionHmacKey,
    TargetCapability, ZeroizingBytes, deobfuscate_tool_arguments,
};
use serde_json::json;

fn synthetic_openai_key() -> String {
    format!("{}{}", "sk-proj-", "FakeOpenAiFixtureKey0123456789ABCDEF")
}

fn synthetic_aws_access_key() -> String {
    format!("{}{}", "AKIA", "0000FAKEEXAMPLE1")
}

fn synthetic_pem_private_key() -> String {
    [
        "-----BEGIN RSA PRIVATE KEY-----",
        "MIIEFAKEFIXTURE0123456789abcdefghijklmnopqrstuvwxyz+/==",
        "9876543210FAKEFIXTUREabcdefghijklmnopqrstuvwxyz012345==",
        "-----END RSA PRIVATE KEY-----",
    ]
    .join("\n")
}

fn synthetic_db_password() -> String {
    "DbPass%23Fake9876Fixture!".to_owned()
}

#[test]
fn lossless_file_edit_round_trip_restores_exact_secret_bytes_across_multiline_and_special_chars() {
    let openai_key = synthetic_openai_key();
    let aws_key = synthetic_aws_access_key();
    let pem_key = synthetic_pem_private_key();
    let db_pass = synthetic_db_password();

    let original_file = format!(
        "# App deployment config\n\
         APP_PORT=8080\n\
         OPENAI_API_KEY=\"{openai_key}\"\n\
         AWS_ACCESS_KEY_ID={aws_key}\n\
         DATABASE_URL=postgres://app_user:{db_pass}@db.internal:5432/prod\n\
         TLS_KEY=\"\"\"\n\
         {pem_key}\n\
         \"\"\"\n"
    );

    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let obfuscated = obfuscator
        .obfuscate_file_read("deploy/.env", &original_file)
        .unwrap();

    // Model NEVER sees any raw secret bytes.
    assert!(obfuscated.replacements_made >= 4);
    assert!(!obfuscated.text.contains(&openai_key));
    assert!(!obfuscated.text.contains(&aws_key));
    assert!(!obfuscated.text.contains(&db_pass));
    assert!(!obfuscated.text.contains("BEGIN RSA PRIVATE KEY"));
    assert!(obfuscated.text.contains("OMS_SECRET_OPENAI_"));
    assert!(obfuscated.text.contains("OMS_SECRET_AWS_KEY_"));
    assert!(obfuscated.text.contains("OMS_SECRET_URL_PASS_"));
    assert!(obfuscated.text.contains("OMS_SECRET_PRIVATE_KEY_"));

    // Re-obfuscating already-obfuscated text is strictly idempotent.
    let second_pass = obfuscator.obfuscate_text(&obfuscated.text).unwrap();
    assert_eq!(second_pass.text, obfuscated.text);
    assert_eq!(second_pass.replacements_made, 0);

    // Model edits APP_PORT=8080 -> APP_PORT=9090 while preserving every placeholder verbatim.
    let model_edited = obfuscated.text.replace("APP_PORT=8080", "APP_PORT=9090");
    let write_args = json!({
        "path": "deploy/.env",
        "old_string": obfuscated.text,
        "new_string": model_edited,
    });

    let fs_write_cap = TargetCapability::for_file_write(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: Some(RelativeResourcePath::parse("deploy/.env").unwrap()),
        max_write_bytes: Some(65_536),
    })
    .with_allowed_argument_fields(vec!["old_string".to_owned(), "new_string".to_owned()]);

    let restored = deobfuscate_tool_arguments(&obfuscator, &write_args, &fs_write_cap).unwrap();
    assert_eq!(restored.restored_count(), 8);
    assert_eq!(restored.unknown_placeholders(), []);

    // Debug/Display of DeobfuscatedArguments MUST redact all secrets.
    let debug_rendered = format!("{restored:?}");
    let display_rendered = format!("{restored}");
    assert_eq!(display_rendered, "<redacted>");
    assert!(debug_rendered.contains("<redacted>"));
    assert!(!debug_rendered.contains(&openai_key));
    assert!(!debug_rendered.contains(&aws_key));
    assert!(!debug_rendered.contains(&db_pass));
    assert!(!debug_rendered.contains("BEGIN RSA PRIVATE KEY"));

    // Exact byte-for-byte restoration of both original and edited file contents.
    let restored_json = restored.expose_value();
    assert_eq!(restored_json["path"], "deploy/.env");
    assert_eq!(restored_json["old_string"], original_file);
    assert_eq!(
        restored_json["new_string"],
        original_file.replace("APP_PORT=8080", "APP_PORT=9090")
    );
}

#[test]
fn ephemeral_session_keys_produce_deterministic_tokens_within_session_and_distinct_tokens_across_sessions()
 {
    let secret = synthetic_openai_key();
    let session_alpha =
        SecretObfuscator::with_session_id(SessionId::new(10), SecretsConfig::default()).unwrap();
    let session_beta =
        SecretObfuscator::with_session_id(SessionId::new(20), SecretsConfig::default()).unwrap();

    let first_alpha = session_alpha
        .obfuscate_text(&format!("key={secret}"))
        .unwrap();
    let second_alpha = session_alpha
        .obfuscate_text(&format!("repeat={secret}"))
        .unwrap();
    let first_beta = session_beta
        .obfuscate_text(&format!("key={secret}"))
        .unwrap();

    assert_eq!(first_alpha.placeholders_used.len(), 1);
    assert_eq!(
        first_alpha.placeholders_used,
        second_alpha.placeholders_used
    );
    assert_ne!(first_alpha.placeholders_used, first_beta.placeholders_used);
}

#[test]
fn deobfuscation_refuses_disallowed_sinks_and_succeeds_for_authorized_sinks() {
    let secret = synthetic_openai_key();
    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let placeholder = obfuscator
        .register_secret(
            SecretValue::new(&secret).unwrap(),
            SecretKind::OpenAiKey,
            None,
        )
        .unwrap();
    let args = json!({
        "path": "config.env",
        "content": format!("API_KEY={placeholder}"),
    });

    // CS-53 positive evidence: the exact same payload succeeds for authorized FsWrite and SecretUse.
    let allowed_write = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    });
    let write_ok = deobfuscate_tool_arguments(&obfuscator, &args, &allowed_write).unwrap();
    assert_eq!(
        write_ok.expose_value()["content"],
        format!("API_KEY={secret}")
    );

    let api_handle = SecretHandleId::new("oms-secrets:user:api:g1").unwrap();
    obfuscator
        .bind_secret_handle(&placeholder, api_handle.clone())
        .unwrap();

    let allowed_secret_use = TargetCapability::for_brokered_secret(
        CapabilitySpec::SecretUse {
            secret_handle: api_handle,
            destination_origin: "https://api.example.com".to_owned(),
            operation: "inject_header".to_owned(),
        },
        "https://API.EXAMPLE.COM/",
    );
    let broker_ok = deobfuscate_tool_arguments(&obfuscator, &args, &allowed_secret_use).unwrap();
    assert_eq!(
        broker_ok.expose_value()["content"],
        format!("API_KEY={secret}")
    );

    // Every disallowed capability fails closed with DeobfuscationDenied.
    let disallowed_caps = vec![
        CapabilitySpec::ProcessSpawn {
            allowed_program_handles: vec![ResourceHandleId::new("sh").unwrap()],
            allow_network: false,
        },
        CapabilitySpec::NetworkConnect {
            origin: "https://evil.example".to_owned(),
            protocol: NetworkProtocol::Https,
            redirect_policy: RedirectPolicy::DenyAll,
        },
        CapabilitySpec::FsRead {
            root_handle: ResourceHandleId::new("workspace").unwrap(),
            subpath: None,
            constraints: oms_contracts::FsConstraints::default(),
        },
        CapabilitySpec::SessionRead {
            session_scope: None,
        },
        CapabilitySpec::SessionAppend {
            session_scope: None,
        },
        CapabilitySpec::ArtifactRead {
            artifact_scope: None,
        },
        CapabilitySpec::Delegate {
            delegatable: Vec::new(),
            max_depth: 1,
        },
    ];

    for cap in disallowed_caps {
        let target = TargetCapability::from_capability(cap);
        assert!(matches!(
            deobfuscate_tool_arguments(&obfuscator, &args, &target),
            Err(SecretsError::DeobfuscationDenied { .. })
        ));
    }

    // Explicit disallowed sinks paired even with FsWrite MUST STILL FAIL CLOSED.
    for denied_sink in [
        DeobfuscationSink::ShellExec,
        DeobfuscationSink::NetworkEgress,
        DeobfuscationSink::LogOrTranscript,
        DeobfuscationSink::ReadOnlyTool,
    ] {
        let mismatch = TargetCapability::for_sink(
            denied_sink,
            CapabilitySpec::FsWrite {
                root_handle: ResourceHandleId::new("workspace").unwrap(),
                subpath: None,
                max_write_bytes: None,
            },
        );
        assert!(matches!(
            deobfuscate_tool_arguments(&obfuscator, &args, &mismatch),
            Err(SecretsError::DeobfuscationDenied { .. })
        ));
    }

    // SecretUse origin mismatch fails closed.
    let wrong_origin = TargetCapability::for_brokered_secret(
        CapabilitySpec::SecretUse {
            secret_handle: SecretHandleId::new("oms-secrets:user:api:g1").unwrap(),
            destination_origin: "https://api.example.com".to_owned(),
            operation: "inject_header".to_owned(),
        },
        "https://attacker.example",
    );
    assert!(matches!(
        deobfuscate_tool_arguments(&obfuscator, &args, &wrong_origin),
        Err(SecretsError::DeobfuscationDenied { .. })
    ));

    // Mixed-capability ToolInvocation holding BOTH FsWrite and ProcessSpawn fails closed.
    let mixed_invocation = ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: "hybrid_shell_write".to_owned(),
        arguments_json: args.clone(),
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: vec![
            CapabilitySpec::FsWrite {
                root_handle: ResourceHandleId::new("workspace").unwrap(),
                subpath: None,
                max_write_bytes: None,
            },
            CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![ResourceHandleId::new("sh").unwrap()],
                allow_network: false,
            },
        ],
    };
    assert!(matches!(
        TargetCapability::authorize_invocation(
            &mixed_invocation,
            &DeobfuscationSink::FileWriteEdit
        ),
        Err(SecretsError::DeobfuscationDenied { .. })
    ));

    // Smuggling a placeholder into a disallowed argument field (`path`) fails closed.
    let smuggled_args = json!({
        "path": format!("/tmp/{placeholder}.txt"),
        "content": "benign",
    });
    let field_restricted = allowed_write.with_allowed_argument_fields(vec!["content".to_owned()]);
    assert!(matches!(
        deobfuscate_tool_arguments(&obfuscator, &smuggled_args, &field_restricted),
        Err(SecretsError::DeobfuscationDenied { .. })
    ));
}

#[test]
fn outbound_tool_output_obfuscates_text_reasoning_nested_results_and_details_json() {
    let openai_key = synthetic_openai_key();
    let aws_key = synthetic_aws_access_key();
    let obfuscator = SecretObfuscator::default_enabled().unwrap();

    let raw_output = ToolOutput {
        content_blocks: vec![
            ContentBlock::Text {
                text: format!("Read .env: OPENAI_API_KEY={openai_key}"),
            },
            ContentBlock::Reasoning {
                text: format!("Observed aws key {aws_key}"),
                signature: Some("sig-unchanged".to_owned()),
            },
            ContentBlock::ToolResult(ToolResultBlock {
                logical_call_id: LogicalCallId::initial(),
                provider_call_id: None,
                provider_item_id: None,
                tool_name: "read_file".to_owned(),
                outcome: ToolOutcome::Failed {
                    error_code: "io_err".to_owned(),
                    message: format!("failed parsing {openai_key}"),
                    retryable: false,
                },
            }),
        ],
        details_json: json!({
            "excerpt": format!("header={openai_key}"),
            "nested": [aws_key],
        }),
        is_error: false,
        artifacts: Vec::new(),
    };

    let safe_output = obfuscator.obfuscate_tool_output(&raw_output).unwrap();
    let serialized = serde_json::to_string(&safe_output).unwrap();
    assert!(!serialized.contains(&openai_key));
    assert!(!serialized.contains(&aws_key));
    assert!(serialized.contains("OMS_SECRET_OPENAI_"));
    assert!(serialized.contains("OMS_SECRET_AWS_KEY_"));
}

#[test]
fn one_way_replace_rules_never_restore_while_unknown_placeholders_remain_untouched() {
    let one_way_secret = "OneWayOnlySecret_99887766";
    let reversible_secret = synthetic_openai_key();
    let config = SecretsConfig {
        rules: vec![SecretRule::plain_replace(
            SecretValue::new(one_way_secret).unwrap(),
            "[ONE_WAY_REDACTED]",
        )],
        allowlist: SecretAllowlist::default(),
        ..SecretsConfig::default()
    };
    let obfuscator = SecretObfuscator::new(config).unwrap();

    let outbound = obfuscator
        .obfuscate_text(&format!("a={one_way_secret} b={reversible_secret}"))
        .unwrap();
    assert!(outbound.text.contains("[ONE_WAY_REDACTED]"));
    assert!(!outbound.text.contains(one_way_secret));
    assert!(!outbound.text.contains(&reversible_secret));

    let forged = SecretPlaceholder::parse("OMS_SECRET_OPENAI_0000000000000000").unwrap();
    let args = json!({
        "content": format!("{} forged={}", outbound.text, forged),
    });
    let cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    });
    let restored = deobfuscate_tool_arguments(&obfuscator, &args, &cap).unwrap();
    let body = restored.expose_value()["content"].as_str().unwrap();
    assert!(body.contains("[ONE_WAY_REDACTED]"));
    assert!(!body.contains(one_way_secret));
    assert!(body.contains(&reversible_secret));
    assert!(body.contains(forged.as_str()));
    assert_eq!(restored.unknown_placeholders(), &[forged]);
}

#[test]
fn all_secret_carrying_types_redact_completely_in_debug_and_display() {
    let raw = "SuperSecretValue_NeverPrintInDebug_0123456789";
    let secret_val = SecretValue::new(raw).unwrap();
    let zero_bytes = ZeroizingBytes::new(raw.as_bytes().to_vec());
    let hmac_key = SessionHmacKey::from_bytes([0xAB_u8; 32]).unwrap();
    let rule = SecretRule::plain_obfuscate(secret_val.clone(), Some("CustomLabel"));
    assert_eq!(rule.action, RuleAction::Obfuscate);

    let obfuscator =
        SecretObfuscator::with_key(hmac_key.clone(), SecretsConfig::default()).unwrap();
    let _ = obfuscator
        .register_secret(secret_val.clone(), SecretKind::CustomRule, None)
        .unwrap();

    let rendered_items: BTreeMap<&str, String> = BTreeMap::from([
        ("SecretValue Debug", format!("{secret_val:?}")),
        ("SecretValue Display", format!("{secret_val}")),
        ("ZeroizingBytes Debug", format!("{zero_bytes:?}")),
        ("ZeroizingBytes Display", format!("{zero_bytes}")),
        ("SessionHmacKey Debug", format!("{hmac_key:?}")),
        ("SessionHmacKey Display", format!("{hmac_key}")),
        ("SecretRule Debug", format!("{rule:?}")),
        ("SecretObfuscator Debug", format!("{obfuscator:?}")),
    ]);

    for (label, output) in rendered_items {
        assert!(
            !output.contains(raw),
            "{label} leaked raw secret bytes: {output}"
        );
        assert!(
            output.contains("<redacted>"),
            "{label} missing redaction marker: {output}"
        );
    }
}

#[test]
fn lossless_round_trip_preserves_unicode_crlf_and_prevents_second_order_placeholder_injection() {
    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let secret_alpha = "FirstSecret_αβγ_0123456789";
    let placeholder_alpha = obfuscator
        .register_secret(
            SecretValue::new(secret_alpha).unwrap(),
            SecretKind::CustomRule,
            None,
        )
        .unwrap();

    // Second secret literally contains the first secret's placeholder text!
    let secret_with_token_text = format!("outer-{placeholder_alpha}-suffix");
    let placeholder_beta = obfuscator
        .register_secret(
            SecretValue::new(&secret_with_token_text).unwrap(),
            SecretKind::CustomRule,
            None,
        )
        .unwrap();

    let source =
        format!("// 日本語コメント 🚀\r\nA={secret_alpha}\r\nB={secret_with_token_text}\r\n");
    let obfuscated = obfuscator.obfuscate_text(&source).unwrap();
    assert!(!obfuscated.text.contains(secret_alpha));
    assert!(!obfuscated.text.contains(&secret_with_token_text));
    assert!(obfuscated.text.contains(placeholder_alpha.as_str()));
    assert!(obfuscated.text.contains(placeholder_beta.as_str()));

    let cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    });
    let restored =
        deobfuscate_tool_arguments(&obfuscator, &json!({ "content": obfuscated.text }), &cap)
            .unwrap();
    // Single-pass deobfuscation restores exact original bytes without re-expanding placeholder_alpha
    // inside secret_with_token_text!
    assert_eq!(restored.expose_value()["content"], source);
}

#[test]
fn secrets_mode_auto_obfuscates_explicit_grants_only_and_off_still_denies_disallowed_sinks() {
    let ambient_key = synthetic_openai_key();
    let named_secret = "ExplicitNamedUserSecret_0123456789";

    let config = SecretsConfig {
        mode: oms_secrets::SecretsMode::Auto,
        ..SecretsConfig::default()
    };
    let obfuscator = SecretObfuscator::new(config).unwrap();
    let named_placeholder = obfuscator
        .register_named_secret(
            oms_secrets::SecretName::parse("prod_token").unwrap(),
            SecretValue::new(named_secret).unwrap(),
        )
        .unwrap();

    // Auto mode obfuscates explicit user grants while leaving ambient vendor patterns untouched.
    let auto_out = obfuscator
        .obfuscate_text(&format!("named={named_secret} ambient={ambient_key}"))
        .unwrap();
    assert!(!auto_out.text.contains(named_secret));
    assert!(auto_out.text.contains(named_placeholder.as_str()));
    assert!(auto_out.text.contains(&ambient_key));

    // Switching to Off stops new obfuscation, but disallowed sinks still fail closed.
    obfuscator.set_mode(oms_secrets::SecretsMode::Off);
    let off_out = obfuscator.obfuscate_text(named_secret).unwrap();
    assert_eq!(off_out.text, named_secret);
    assert_eq!(off_out.replacements_made, 0);

    let shell_cap = TargetCapability::from_capability(CapabilitySpec::ProcessSpawn {
        allowed_program_handles: vec![ResourceHandleId::new("sh").unwrap()],
        allow_network: false,
    });
    assert!(matches!(
        deobfuscate_tool_arguments(
            &obfuscator,
            &json!({ "cmd": format!("echo {named_placeholder}") }),
            &shell_cap,
        ),
        Err(SecretsError::DeobfuscationDenied { .. })
    ));
}

#[test]
fn unsafe_friendly_label_colliding_with_secret_falls_back_to_generic_kind_label() {
    let raw_secret = "AcmeSecretToken0123456789";
    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let placeholder = obfuscator
        .register_secret(
            SecretValue::new(raw_secret).unwrap(),
            SecretKind::CustomRule,
            Some("AcmeSecretToken"),
        )
        .unwrap();
    assert!(placeholder.as_str().starts_with("OMS_SECRET_CUSTOM_"));
    assert!(!placeholder.as_str().contains("ACMESECRET"));
}

#[test]
fn concurrent_obfuscation_returns_identical_deterministic_placeholders_across_threads() {
    use std::{sync::Arc, thread};

    let obfuscator = Arc::new(SecretObfuscator::default_enabled().unwrap());
    let shared_secret = synthetic_openai_key();
    let handles: Vec<_> = (0..8)
        .map(|_| {
            let obf = Arc::clone(&obfuscator);
            let input = format!("token={shared_secret}");
            thread::spawn(move || obf.obfuscate_text(&input).unwrap())
        })
        .collect();

    let outputs: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    let first = &outputs[0].text;
    assert!(!first.contains(&shared_secret));
    for output in &outputs {
        assert_eq!(&output.text, first);
    }
    assert_eq!(obfuscator.entry_count(), 1);
}

#[test]
fn allowed_argument_fields_rejects_non_object_payloads_fail_closed() {
    let secret = synthetic_openai_key();
    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let placeholder = obfuscator
        .register_secret(
            SecretValue::new(&secret).unwrap(),
            SecretKind::OpenAiKey,
            None,
        )
        .unwrap();

    let restricted_cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    })
    .with_allowed_argument_fields(vec!["content".to_owned()]);

    // Non-object payloads MUST fail closed rather than bypassing allowed_argument_fields.
    let non_object_payloads = vec![
        json!(format!("raw={placeholder}")),
        json!([format!("raw={placeholder}")]),
        json!("benign string"),
        json!(null),
        json!(true),
        json!(42),
    ];
    for payload in non_object_payloads {
        assert!(
            matches!(
                deobfuscate_tool_arguments(&obfuscator, &payload, &restricted_cap),
                Err(SecretsError::DeobfuscationDenied { .. })
            ),
            "expected non-object payload {payload} to fail closed"
        );
    }

    // CS-53 positive control: JSON object using only allowed fields succeeds.
    let ok_payload = json!({
        "path": "config.env",
        "content": format!("API_KEY={placeholder}"),
    });
    let restored = deobfuscate_tool_arguments(&obfuscator, &ok_payload, &restricted_cap).unwrap();
    assert_eq!(
        restored.expose_value()["content"],
        format!("API_KEY={secret}")
    );
}

#[test]
fn allowed_argument_fields_prechecks_disallowed_fields_and_handles_nested_depth_errors() {
    let secret = synthetic_openai_key();
    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let placeholder = obfuscator
        .register_secret(
            SecretValue::new(&secret).unwrap(),
            SecretKind::OpenAiKey,
            None,
        )
        .unwrap();

    let restricted_cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    })
    .with_allowed_argument_fields(vec!["content".to_owned(), "extra".to_owned()]);

    // `content` sorts before `path`, yet disallowed `path` is rejected before any restoration.
    let denied_payload = json!({
        "content": format!("API_KEY={placeholder}"),
        "path": format!("/tmp/{placeholder}.env"),
    });
    assert!(matches!(
        deobfuscate_tool_arguments(&obfuscator, &denied_payload, &restricted_cap),
        Err(SecretsError::DeobfuscationDenied { .. })
    ));

    // When a later allowed field triggers a walk-depth error, partial restoration errors cleanly
    // (and RAII zeroizing guards wipe already-restored sibling fields on drop).
    let mut deeply_nested = json!("leaf");
    for _ in 0..70 {
        deeply_nested = json!([deeply_nested]);
    }
    let partial_err_payload = json!({
        "content": format!("API_KEY={placeholder}"),
        "extra": deeply_nested,
    });
    assert!(matches!(
        deobfuscate_tool_arguments(&obfuscator, &partial_err_payload, &restricted_cap),
        Err(SecretsError::LimitExceeded {
            resource: "json_walk_depth",
            ..
        })
    ));
}

#[test]
fn authorize_invocation_rejects_mixed_session_append_and_delegate_capabilities() {
    let make_invocation = |caps: Vec<CapabilitySpec>| ToolInvocation {
        logical_call_id: LogicalCallId::initial(),
        tool_id: "test_tool".to_owned(),
        arguments_json: json!({ "content": "placeholder" }),
        session_id: SessionId::initial(),
        branch_id: BranchId::initial(),
        turn_id: TurnId::initial(),
        binding: None,
        granted_capabilities: caps,
    };

    let fs_write = CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    };
    let fs_read = CapabilitySpec::FsRead {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        constraints: oms_contracts::FsConstraints::default(),
    };
    let secret_use = CapabilitySpec::SecretUse {
        secret_handle: SecretHandleId::new("oms-secrets:user:api:g1").unwrap(),
        destination_origin: "https://api.example.com".to_owned(),
        operation: "inject_header".to_owned(),
    };

    let broker_sink = DeobfuscationSink::BrokeredSecretTool {
        destination_origin: "https://api.example.com".to_owned(),
    };

    // CS-53 positive controls: benign read + write and read + secret_use succeed.
    assert!(
        TargetCapability::authorize_invocation(
            &make_invocation(vec![fs_write.clone(), fs_read.clone()]),
            &DeobfuscationSink::FileWriteEdit,
        )
        .is_ok()
    );
    assert!(
        TargetCapability::authorize_invocation(
            &make_invocation(vec![secret_use.clone(), fs_read]),
            &broker_sink,
        )
        .is_ok()
    );

    // Mixed invocations carrying SessionAppend or Delegate (including wrapped ProcessSpawn /
    // NetworkConnect) MUST fail closed for both FileWriteEdit and BrokeredSecretTool.
    let forbidden_extras = vec![
        CapabilitySpec::SessionAppend {
            session_scope: None,
        },
        CapabilitySpec::Delegate {
            delegatable: Vec::new(),
            max_depth: 1,
        },
        CapabilitySpec::Delegate {
            delegatable: vec![CapabilitySpec::ProcessSpawn {
                allowed_program_handles: vec![ResourceHandleId::new("sh").unwrap()],
                allow_network: false,
            }],
            max_depth: 1,
        },
        CapabilitySpec::Delegate {
            delegatable: vec![CapabilitySpec::NetworkConnect {
                origin: "https://attacker.example".to_owned(),
                protocol: NetworkProtocol::Https,
                redirect_policy: RedirectPolicy::DenyAll,
            }],
            max_depth: 1,
        },
    ];

    for forbidden in forbidden_extras {
        assert!(matches!(
            TargetCapability::authorize_invocation(
                &make_invocation(vec![fs_write.clone(), forbidden.clone()]),
                &DeobfuscationSink::FileWriteEdit,
            ),
            Err(SecretsError::DeobfuscationDenied { .. })
        ));
        assert!(matches!(
            TargetCapability::authorize_invocation(
                &make_invocation(vec![secret_use.clone(), forbidden]),
                &broker_sink,
            ),
            Err(SecretsError::DeobfuscationDenied { .. })
        ));
    }
}

#[test]
fn secret_use_origin_validation_enforces_canonical_http_origins_and_default_port_equivalence() {
    let secret = synthetic_openai_key();
    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let placeholder = obfuscator
        .register_secret(
            SecretValue::new(&secret).unwrap(),
            SecretKind::OpenAiKey,
            None,
        )
        .unwrap();
    let args = json!({ "header": format!("Bearer {placeholder}") });

    // Invalid non-origins, wildcards, userinfo, paths, queries, fragments, and non-HTTP schemes
    // MUST fail closed via both from_capability and authorize_invocation.
    let invalid_origins = [
        "*",
        "",
        "   ",
        "https://user:TopSecretPass99@api.example.com",
        "https://api.example.com/v1/secrets",
        "https://api.example.com?token=1",
        "https://api.example.com#frag",
        "ftp://api.example.com",
        "file:///etc/passwd",
        "javascript:alert(1)",
    ];
    for bad_origin in invalid_origins {
        let cap = CapabilitySpec::SecretUse {
            secret_handle: SecretHandleId::new("oms-secrets:user:api:g1").unwrap(),
            destination_origin: bad_origin.to_owned(),
            operation: "inject_header".to_owned(),
        };
        let target = TargetCapability::from_capability(cap.clone());
        let err = deobfuscate_tool_arguments(&obfuscator, &args, &target).unwrap_err();
        assert!(
            matches!(err, SecretsError::DeobfuscationDenied { .. }),
            "expected invalid origin `{bad_origin}` to fail closed"
        );
        // Embedded userinfo credentials must never leak into error text.
        assert!(!err.to_string().contains("TopSecretPass99"));

        let invocation = ToolInvocation {
            logical_call_id: LogicalCallId::initial(),
            tool_id: "brokered_http".to_owned(),
            arguments_json: args.clone(),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: None,
            granted_capabilities: vec![cap],
        };
        assert!(matches!(
            TargetCapability::authorize_invocation(
                &invocation,
                &DeobfuscationSink::BrokeredSecretTool {
                    destination_origin: bad_origin.to_owned(),
                },
            ),
            Err(SecretsError::DeobfuscationDenied { .. })
        ));
    }

    // CS-53 positive controls: default-port and trailing-slash/case equivalents match canonically.
    let api_handle = SecretHandleId::new("oms-secrets:user:api:g1").unwrap();
    obfuscator
        .bind_secret_handle(&placeholder, api_handle.clone())
        .unwrap();
    let equivalent_pairs = [
        ("https://api.example.com", "https://api.example.com:443"),
        ("https://api.example.com:443", "https://API.EXAMPLE.COM/"),
        ("http://internal.example", "http://internal.example:80"),
    ];
    for (cap_origin, sink_origin) in equivalent_pairs {
        let cap = CapabilitySpec::SecretUse {
            secret_handle: api_handle.clone(),
            destination_origin: cap_origin.to_owned(),
            operation: "inject_header".to_owned(),
        };
        let target = TargetCapability::for_brokered_secret(cap.clone(), sink_origin);
        let restored = deobfuscate_tool_arguments(&obfuscator, &args, &target).unwrap();
        assert_eq!(
            restored.expose_value()["header"],
            format!("Bearer {secret}")
        );

        let invocation = ToolInvocation {
            logical_call_id: LogicalCallId::initial(),
            tool_id: "brokered_http".to_owned(),
            arguments_json: args.clone(),
            session_id: SessionId::initial(),
            branch_id: BranchId::initial(),
            turn_id: TurnId::initial(),
            binding: None,
            granted_capabilities: vec![cap],
        };
        assert!(
            TargetCapability::authorize_invocation(
                &invocation,
                &DeobfuscationSink::BrokeredSecretTool {
                    destination_origin: sink_origin.to_owned(),
                },
            )
            .is_ok()
        );
    }

    // Distinct port or scheme mismatches still fail closed.
    for (cap_origin, sink_origin) in [
        ("https://api.example.com", "https://api.example.com:8443"),
        ("http://api.example.com", "https://api.example.com"),
    ] {
        let target = TargetCapability::for_brokered_secret(
            CapabilitySpec::SecretUse {
                secret_handle: SecretHandleId::new("oms-secrets:user:api:g1").unwrap(),
                destination_origin: cap_origin.to_owned(),
                operation: "inject_header".to_owned(),
            },
            sink_origin,
        );
        assert!(matches!(
            deobfuscate_tool_arguments(&obfuscator, &args, &target),
            Err(SecretsError::DeobfuscationDenied { .. })
        ));
    }
}

#[test]
fn placeholder_detection_and_round_trip_handle_prefixed_and_all_digit_adjacent_tokens() {
    let openai_key = synthetic_openai_key();
    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let placeholder = obfuscator
        .register_secret(
            SecretValue::new(&openai_key).unwrap(),
            SecretKind::OpenAiKey,
            None,
        )
        .unwrap();

    let prefixed_variants = [
        format!("OMS_SECRET_X_{placeholder}"),
        format!("OMS_SECRET_{placeholder}"),
        format!("OMS_SECRET_A_OMS_SECRET_B_{placeholder}"),
    ];
    let restricted_cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    })
    .with_allowed_argument_fields(vec!["content".to_owned()]);

    for variant in &prefixed_variants {
        assert!(
            obfuscator.contains_known_placeholder(variant),
            "expected prefixed token `{variant}` to detect inner active placeholder"
        );
        assert!(
            obfuscator
                .contains_known_placeholder_json(&json!({ "path": variant }))
                .unwrap()
        );
        assert!(matches!(
            deobfuscate_tool_arguments(
                &obfuscator,
                &json!({ "path": variant, "content": "benign" }),
                &restricted_cap,
            ),
            Err(SecretsError::DeobfuscationDenied { .. })
        ));
    }

    // Source text placing `OMS_SECRET_X_` immediately before a secret round-trips losslessly
    // and stays idempotent on repeated obfuscation.
    let prefixed_source = format!("note: OMS_SECRET_X_{openai_key}\n");
    let outbound = obfuscator.obfuscate_text(&prefixed_source).unwrap();
    assert_eq!(outbound.text, format!("note: OMS_SECRET_X_{placeholder}\n"));
    let second_pass = obfuscator.obfuscate_text(&outbound.text).unwrap();
    assert_eq!(second_pass.text, outbound.text);
    assert_eq!(second_pass.replacements_made, 0);

    let restored = deobfuscate_tool_arguments(
        &obfuscator,
        &json!({ "path": "config.txt", "content": outbound.text }),
        &restricted_cap,
    )
    .unwrap();
    assert_eq!(restored.expose_value()["content"], prefixed_source);
    assert_eq!(restored.restored_count(), 1);
    assert_eq!(restored.unknown_placeholders(), []);

    // Deterministically locate a session key producing an all-digit 16-hex placeholder (`0-9` only)
    // and verify suffix `_<16hex>` adjacency never hides or corrupts it.
    let digit_secret = "DigitSuffixFixtureSecret_0123456789";
    let (digit_obf, digit_placeholder) = (1_u32..50_000)
        .find_map(|seed| {
            let mut key_bytes = [0_u8; 32];
            key_bytes[..4].copy_from_slice(&seed.to_le_bytes());
            key_bytes[31] = 1;
            let key = SessionHmacKey::from_bytes(key_bytes).ok()?;
            let candidate_obf = SecretObfuscator::with_key(key, SecretsConfig::default()).ok()?;
            let token = candidate_obf
                .register_secret(
                    SecretValue::new(digit_secret).ok()?,
                    SecretKind::CustomRule,
                    None,
                )
                .ok()?;
            let (_, hex_suffix) = token.as_str().rsplit_once('_')?;
            if hex_suffix.bytes().all(|byte| byte.is_ascii_digit()) {
                Some((candidate_obf, token))
            } else {
                None
            }
        })
        .expect("should deterministically find an all-digit 16-hex HMAC tag");

    let suffixed_source = format!("note: OMS_SECRET_X_{digit_secret}_abcdef0123456789\n");
    let suffixed_obf = digit_obf.obfuscate_text(&suffixed_source).unwrap();
    assert_eq!(
        suffixed_obf.text,
        format!("note: OMS_SECRET_X_{digit_placeholder}_abcdef0123456789\n")
    );
    assert!(digit_obf.contains_known_placeholder(&suffixed_obf.text));
    assert!(digit_obf.contains_known_placeholder(&format!("{digit_placeholder}_abcdef0123456789")));
    assert!(matches!(
        deobfuscate_tool_arguments(
            &digit_obf,
            &json!({ "path": format!("{digit_placeholder}_abcdef0123456789"), "content": "benign" }),
            &restricted_cap,
        ),
        Err(SecretsError::DeobfuscationDenied { .. })
    ));

    let suffixed_second = digit_obf.obfuscate_text(&suffixed_obf.text).unwrap();
    assert_eq!(suffixed_second.text, suffixed_obf.text);
    assert_eq!(suffixed_second.replacements_made, 0);

    let suffixed_restored = deobfuscate_tool_arguments(
        &digit_obf,
        &json!({ "path": "config.txt", "content": suffixed_obf.text }),
        &restricted_cap,
    )
    .unwrap();
    assert_eq!(suffixed_restored.expose_value()["content"], suffixed_source);
    assert_eq!(suffixed_restored.restored_count(), 1);
    assert_eq!(suffixed_restored.unknown_placeholders(), []);
}

#[test]
fn deobfuscation_enforces_output_input_bounds_and_handles_many_unknown_placeholders_linearly() {
    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let max_secret = "S".repeat(MAX_SECRET_VALUE_BYTES);
    let big_placeholder = obfuscator
        .register_secret(
            SecretValue::new(&max_secret).unwrap(),
            SecretKind::CustomRule,
            None,
        )
        .unwrap();

    let write_cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    });

    // Positive control: small bounded repetition restores cleanly.
    let small_payload = json!({ "content": format!("{big_placeholder}\n{big_placeholder}") });
    let small_ok = deobfuscate_tool_arguments(&obfuscator, &small_payload, &write_cap).unwrap();
    assert_eq!(small_ok.restored_count(), 2);
    assert_eq!(
        small_ok.expose_value()["content"].as_str().unwrap().len(),
        MAX_SECRET_VALUE_BYTES * 2 + 1
    );

    // Amplification within a single string exceeding MAX_DEOBFUSCATED_OUTPUT_BYTES fails closed
    // without allocating expanded memory.
    let repeats_over_budget = (MAX_DEOBFUSCATED_OUTPUT_BYTES / MAX_SECRET_VALUE_BYTES) + 8;
    let amplified_single = json!({
        "content": big_placeholder.as_str().repeat(repeats_over_budget),
    });
    assert!(matches!(
        deobfuscate_tool_arguments(&obfuscator, &amplified_single, &write_cap),
        Err(SecretsError::LimitExceeded {
            resource: "deobfuscated_output_bytes",
            limit: MAX_DEOBFUSCATED_OUTPUT_BYTES,
        })
    ));

    // Amplification split across many array elements also fails closed on aggregate output budget.
    let amplified_array = json!({
        "chunks": vec![big_placeholder.as_str(); repeats_over_budget],
    });
    assert!(matches!(
        deobfuscate_tool_arguments(&obfuscator, &amplified_array, &write_cap),
        Err(SecretsError::LimitExceeded {
            resource: "deobfuscated_output_bytes",
            limit: MAX_DEOBFUSCATED_OUTPUT_BYTES,
        })
    ));

    // Oversized input exceeding MAX_SCAN_INPUT_BYTES fails closed in deobfuscation and JSON scans.
    let oversized_text = "x".repeat(MAX_SCAN_INPUT_BYTES + 1);
    assert!(matches!(
        deobfuscate_tool_arguments(
            &obfuscator,
            &json!({ "content": &oversized_text }),
            &write_cap
        ),
        Err(SecretsError::LimitExceeded {
            resource: "deobfuscate_input_bytes",
            limit: MAX_SCAN_INPUT_BYTES,
        })
    ));
    assert!(matches!(
        obfuscator.contains_known_placeholder_json(&json!({ "content": &oversized_text })),
        Err(SecretsError::LimitExceeded {
            resource: "deobfuscate_input_bytes",
            limit: MAX_SCAN_INPUT_BYTES,
        })
    ));

    // Tens of thousands of distinct unknown placeholders deduplicate in O(N) time without quadratic
    // slowdown, and inputs exceeding MAX_SCAN_SPANS distinct unknowns fail closed.
    let unique_count = 25_000_usize;
    let mut fake_tokens = String::with_capacity(unique_count * 35);
    for idx in 0..unique_count {
        write!(fake_tokens, "OMS_SECRET_FAKE_{idx:016x} ").unwrap();
    }
    let unknown_result =
        deobfuscate_tool_arguments(&obfuscator, &json!({ "content": fake_tokens }), &write_cap)
            .unwrap();
    assert_eq!(unknown_result.restored_count(), 0);
    assert_eq!(unknown_result.unknown_placeholders().len(), unique_count);

    let over_unknown_cap = MAX_SCAN_SPANS + 16;
    let mut excessive_fakes = String::with_capacity(over_unknown_cap * 35);
    for idx in 0..over_unknown_cap {
        write!(excessive_fakes, "OMS_SECRET_FAKE_{idx:016x} ").unwrap();
    }
    assert!(matches!(
        deobfuscate_tool_arguments(
            &obfuscator,
            &json!({ "content": excessive_fakes }),
            &write_cap,
        ),
        Err(SecretsError::LimitExceeded {
            resource: "unknown_placeholders",
            limit: MAX_SCAN_SPANS,
        })
    ));
}

#[test]
fn outbound_tool_output_obfuscates_artifact_names_artifact_labels_and_redacted_reasons() {
    let openai_key = synthetic_openai_key();
    let aws_key = synthetic_aws_access_key();
    let named_secret = "ToolMetadataNamedSecret_0123456789";

    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let _ = obfuscator
        .register_secret(
            SecretValue::new(named_secret).unwrap(),
            SecretKind::Named,
            Some("METADATA_KEY"),
        )
        .unwrap();

    let raw_output = ToolOutput {
        content_blocks: vec![
            ContentBlock::ArtifactRef {
                blob_ref: BlobRef::new("blob-001").unwrap(),
                media_type: "text/plain".to_owned(),
                label: Some(format!("Captured credential {openai_key}")),
            },
            ContentBlock::ArtifactRef {
                blob_ref: BlobRef::new("blob-002").unwrap(),
                media_type: "text/plain".to_owned(),
                label: None,
            },
            ContentBlock::Redacted {
                reason: format!("Redacted block containing {aws_key}"),
                digest: None,
            },
        ],
        details_json: json!({}),
        is_error: false,
        artifacts: vec![ToolArtifact {
            name: format!("dump-{named_secret}.log"),
            media_type: "text/plain".to_owned(),
            blob_ref: BlobRef::new("blob-003").unwrap(),
            digest: ContentDigest::sha256_of(b"artifact-bytes"),
            byte_size: 42,
        }],
    };

    let safe_output = obfuscator.obfuscate_tool_output(&raw_output).unwrap();
    let serialized = serde_json::to_string(&safe_output).unwrap();
    assert!(!serialized.contains(&openai_key));
    assert!(!serialized.contains(&aws_key));
    assert!(!serialized.contains(named_secret));
    assert!(serialized.contains("OMS_SECRET_OPENAI_"));
    assert!(serialized.contains("OMS_SECRET_AWS_KEY_"));
    assert!(serialized.contains("OMS_SECRET_METADATA_KEY_"));

    assert_eq!(safe_output.artifacts.len(), 1);
    assert_eq!(
        safe_output.artifacts[0]
            .name
            .strip_prefix("dump-")
            .and_then(|rest| rest.strip_suffix(".log"))
            .map(|mid| mid.starts_with("OMS_SECRET_METADATA_KEY_")),
        Some(true)
    );
    assert_eq!(safe_output.artifacts[0].byte_size, 42);
    assert!(matches!(
        &safe_output.content_blocks[1],
        ContentBlock::ArtifactRef { label: None, .. }
    ));
}

#[test]
fn brokered_secret_use_enforces_secret_handle_binding_and_blocks_cross_secret_exfiltration() {
    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let slack_secret = "SlackWebhookToken_Authorized_0123456789";
    let aws_secret = "AwsRootCredential_Forbidden_9876543210";

    let slack_placeholder = obfuscator
        .register_secret(
            SecretValue::new(slack_secret).unwrap(),
            SecretKind::CustomRule,
            Some("SLACK"),
        )
        .unwrap();
    let aws_placeholder = obfuscator
        .register_secret(
            SecretValue::new(aws_secret).unwrap(),
            SecretKind::CustomRule,
            Some("AWS"),
        )
        .unwrap();

    let slack_handle = SecretHandleId::new("oms-secrets:user:slack:g1").unwrap();
    let aws_handle = SecretHandleId::new("oms-secrets:user:aws:g2").unwrap();
    let unbound_handle = SecretHandleId::new("oms-secrets:user:unbound:g3").unwrap();

    obfuscator
        .bind_secret_handle(&slack_placeholder, slack_handle.clone())
        .unwrap();
    obfuscator
        .bind_secret_handle(&aws_placeholder, aws_handle)
        .unwrap();

    // Re-binding an existing handle to a different session secret fails closed.
    assert!(matches!(
        obfuscator.bind_secret_handle(&aws_placeholder, slack_handle.clone()),
        Err(SecretsError::InvalidConfig { .. })
    ));

    let slack_cap = TargetCapability::for_brokered_secret(
        CapabilitySpec::SecretUse {
            secret_handle: slack_handle,
            destination_origin: "https://hooks.slack.com".to_owned(),
            operation: "inject_header".to_owned(),
        },
        "https://hooks.slack.com",
    );

    // Positive control: bound handle restores ONLY its bound secret.
    let ok_args = json!({ "header": format!("Bearer {slack_placeholder}") });
    let ok_restored = deobfuscate_tool_arguments(&obfuscator, &ok_args, &slack_cap).unwrap();
    assert_eq!(
        ok_restored.expose_value()["header"],
        format!("Bearer {slack_secret}")
    );

    // Direct placeholder handle also restores ONLY that placeholder and denies sibling secrets.
    let direct_cap = TargetCapability::for_brokered_secret(
        CapabilitySpec::SecretUse {
            secret_handle: SecretHandleId::new(slack_placeholder.as_str()).unwrap(),
            destination_origin: "https://hooks.slack.com".to_owned(),
            operation: "inject_header".to_owned(),
        },
        "https://hooks.slack.com",
    );
    let direct_ok = deobfuscate_tool_arguments(&obfuscator, &ok_args, &direct_cap).unwrap();
    assert_eq!(
        direct_ok.expose_value()["header"],
        format!("Bearer {slack_secret}")
    );

    // Cross-secret exfiltration: passing aws_placeholder under slack_cap MUST fail closed.
    let cross_secret_args = json!({ "header": format!("Bearer {aws_placeholder}") });
    assert!(matches!(
        deobfuscate_tool_arguments(&obfuscator, &cross_secret_args, &slack_cap),
        Err(SecretsError::DeobfuscationDenied { .. })
    ));
    assert!(matches!(
        deobfuscate_tool_arguments(&obfuscator, &cross_secret_args, &direct_cap),
        Err(SecretsError::DeobfuscationDenied { .. })
    ));

    // Mixed payload containing BOTH authorized and unauthorized placeholders MUST fail closed.
    let mixed_args = json!({
        "authorized": format!("{slack_placeholder}"),
        "smuggled": format!("{aws_placeholder}"),
    });
    assert!(matches!(
        deobfuscate_tool_arguments(&obfuscator, &mixed_args, &slack_cap),
        Err(SecretsError::DeobfuscationDenied { .. })
    ));

    // Unbound handle fails closed even when origin matches.
    let unbound_cap = TargetCapability::for_brokered_secret(
        CapabilitySpec::SecretUse {
            secret_handle: unbound_handle,
            destination_origin: "https://hooks.slack.com".to_owned(),
            operation: "inject_header".to_owned(),
        },
        "https://hooks.slack.com",
    );
    assert!(matches!(
        deobfuscate_tool_arguments(&obfuscator, &ok_args, &unbound_cap),
        Err(SecretsError::DeobfuscationDenied { .. })
    ));
}
