//! Integration tests for built-in credential regex/entropy/env scanners and `.oms/secrets.yml`
//! declarative rules and allowlists.

use std::fs;

use oms_contracts::{CapabilitySpec, ResourceHandleId};
use oms_platform_fs_safe::ConfinedRoot;
use oms_secrets::{
    CredentialScanner, MAX_SCAN_SPANS, MAX_SECRET_VALUE_BYTES, ProjectConfigTrust, RuleAction,
    ScannerOptions, SecretAllowlist, SecretKind, SecretName, SecretObfuscator, SecretRule,
    SecretValue, SecretsConfig, SecretsError, SecretsMode, TargetCapability,
    collect_env_secrets_from, deobfuscate_tool_arguments, is_high_entropy_secret,
    is_unsafe_secret_name,
};
use serde_json::json;
use tempfile::TempDir;

fn synthetic_jwt() -> String {
    // Base64url header/payload/signature clearly marked synthetic.
    format!(
        "{}.{}.{}",
        "eyJhbGciOiJIUzI1NiIsInR5cCI6IkpXVCJ9",
        "eyJzdWIiOiJmYWtlLXVzZXItMDAwMSIsImVudiI6InRlc3QifQ",
        "FakeSignature0123456789abcdefghijk"
    )
}

#[test]
fn builtin_credential_scanner_detects_all_vendor_key_shapes_with_exact_kinds() {
    let aws_access = format!("{}{}", "AKIA", "0000FAKEEXAMPLE9");
    let aws_secret = "FakeAwsSecretAccessKey0123456789+/ABCDEF";
    let github_classic = format!("{}{}", "ghp_", "FakeGitHubClassicToken0123456789abcd");
    let github_fine = format!("{}{}", "github_pat_", "11FAKE00000_0123456789abcdefghijkl");
    let gitlab_pat = format!("{}{}", "glpat-", "FakeGitLabToken0123456789");
    let anthropic_key = format!("{}{}", "sk-ant-api03-", "FakeAnthropicKey0123456789abcdef");
    let openai_key = format!("{}{}", "sk-proj-", "FakeOpenAiKey0123456789abcdef0123");
    let google_key = format!("{}{}", "AIza", "SyFakeGoogleApiKey0123456789abcdef01");
    let stripe_key = format!("{}{}", "sk_live_", "FakeStripeKey0123456789abcdef");
    let stripe_whsec = format!("{}{}", "whsec_", "FakeStripeWebhook0123456789abcd");
    let slack_token = format!("{}{}", "xoxb-", "0000000000-0000000000-FakeSlackToken01");
    let npm_token = format!("{}{}", "npm_", "FakeNpmToken0123456789abcdefghijkl");
    let hf_token = format!("{}{}", "hf_", "FakeHuggingFaceToken0123456789abcd");
    let sendgrid_key = format!(
        "{}.{}.{}",
        "SG", "FakeSendGridPart012345", "FakeSendGridSecretPart0123456789abcdefghijk"
    );
    let jwt = synthetic_jwt();
    let bearer_val = "FakeBearerToken_0123456789abcdefXYZ";
    let pem = [
        "-----BEGIN PRIVATE KEY-----",
        "MIIBVQIBADANBgkqhkiG9w0BAQEFAASCAT8FakeFixture0123456789",
        "-----END PRIVATE KEY-----",
    ]
    .join("\n");
    let url_pass = "FakeUrlPass9988!";

    let cases: Vec<(String, SecretKind, String)> = vec![
        (
            format!("aws={aws_access}"),
            SecretKind::AwsAccessKey,
            aws_access,
        ),
        (
            format!("aws_secret_access_key = \"{aws_secret}\""),
            SecretKind::AwsSecretKey,
            aws_secret.to_owned(),
        ),
        (
            format!("gh={github_classic}"),
            SecretKind::GitHubToken,
            github_classic,
        ),
        (
            format!("gh2={github_fine}"),
            SecretKind::GitHubToken,
            github_fine,
        ),
        (
            format!("gl={gitlab_pat}"),
            SecretKind::GitLabToken,
            gitlab_pat,
        ),
        (
            format!("ant={anthropic_key}"),
            SecretKind::AnthropicKey,
            anthropic_key,
        ),
        (
            format!("oai={openai_key}"),
            SecretKind::OpenAiKey,
            openai_key,
        ),
        (
            format!("gcp={google_key}"),
            SecretKind::GoogleApiKey,
            google_key,
        ),
        (
            format!("stripe={stripe_key}"),
            SecretKind::StripeKey,
            stripe_key,
        ),
        (
            format!("wh={stripe_whsec}"),
            SecretKind::StripeWebhook,
            stripe_whsec,
        ),
        (
            format!("slack={slack_token}"),
            SecretKind::SlackToken,
            slack_token,
        ),
        (format!("npm={npm_token}"), SecretKind::NpmToken, npm_token),
        (
            format!("hf={hf_token}"),
            SecretKind::HuggingFaceToken,
            hf_token,
        ),
        (
            format!("sg={sendgrid_key}"),
            SecretKind::SendGridKey,
            sendgrid_key,
        ),
        (format!("jwt={jwt}"), SecretKind::Jwt, jwt),
        (
            format!("Authorization: Bearer {bearer_val}"),
            SecretKind::BearerToken,
            bearer_val.to_owned(),
        ),
        (pem.clone(), SecretKind::PrivateKey, pem),
        (
            format!("postgres://admin:{url_pass}@db.local/app"),
            SecretKind::UrlPassword,
            url_pass.to_owned(),
        ),
    ];

    let scanner = CredentialScanner::builtin_default();
    for (input, expected_kind, expected_secret) in cases {
        let spans = scanner.scan_text(&input).unwrap();
        assert_eq!(
            spans.len(),
            1,
            "expected exactly 1 span for kind {expected_kind:?}"
        );
        let span = &spans[0];
        assert_eq!(span.kind, expected_kind);
        assert_eq!(
            input.get(span.start..span.end),
            Some(expected_secret.as_str())
        );
        assert!(!span.masked_preview.contains(&expected_secret));
        assert!(!format!("{span:?}").contains(&expected_secret));
    }
}

#[test]
fn scanner_avoids_false_positives_on_code_identifiers_uuids_digests_and_paths() {
    let safe_samples = [
        "const token_expiry_seconds = 3600;",
        "HashMap<String, Vec<u8>>",
        "550e8400-e29b-41d4-a716-446655440000",
        "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
        "https://docs.example.com/reference/authentication",
        "src/config/secrets_loader_v2.rs",
        "alice@example.com",
        "OMS_SECRET_OPENAI_0123456789abcdef",
        "PrayStation_POEM_6_DOME_v2.mp4",
    ];

    let scanner = CredentialScanner::builtin_default();
    for sample in safe_samples {
        let spans = scanner.scan_text(sample).unwrap();
        assert!(
            spans.is_empty(),
            "unexpected secret detection for benign sample `{sample}`: {spans:?}"
        );
        assert!(
            !is_high_entropy_secret(sample),
            "benign sample `{sample}` misclassified as high-entropy secret"
        );
    }
}

#[test]
fn high_entropy_and_env_scanner_collects_secret_vars_url_passwords_and_generic_entropy() {
    let mut allowlist = SecretAllowlist::default();
    allowlist.add_env_var("PUBLIC_DEMO_KEY").unwrap();
    allowlist
        .add_value("allowlisted_secret_value_0001")
        .unwrap();

    let high_entropy_val = "xK9#mP2qL8vR4nT7wZ1bC5fJ0hQ3";
    let env_entries = vec![
        ("PATH", "/usr/local/bin:/usr/bin:/bin:/opt/homebrew/bin"),
        ("PUBLIC_DEMO_KEY", "not_secret_because_env_allowlisted"),
        ("ALLOWED_VAL_TOKEN", "allowlisted_secret_value_0001"),
        ("SHORT_KEY", "abc123"),
        ("SERVICE_API_KEY", "my-internal-service-secret-value"),
        ("CUSTOM_INTEGRATION_BLOB", high_entropy_val),
        (
            "DATABASE_URL",
            "postgres://app:My%2FEncoded%40Pass99@localhost:5432/oms",
        ),
    ];

    let collected = collect_env_secrets_from(env_entries, &allowlist, true).unwrap();
    let found_vars: Vec<&str> = collected
        .iter()
        .map(|candidate| candidate.env_var.as_str())
        .collect();
    assert!(found_vars.contains(&"SERVICE_API_KEY"));
    assert!(found_vars.contains(&"CUSTOM_INTEGRATION_BLOB"));
    assert!(found_vars.contains(&"DATABASE_URL"));
    assert!(!found_vars.contains(&"PATH"));
    assert!(!found_vars.contains(&"PUBLIC_DEMO_KEY"));
    assert!(!found_vars.contains(&"ALLOWED_VAL_TOKEN"));
    assert!(!found_vars.contains(&"SHORT_KEY"));

    // Both raw and percent-decoded DB URL passwords are collected.
    let db_values: Vec<&str> = collected
        .iter()
        .filter(|candidate| candidate.env_var == "DATABASE_URL")
        .map(|candidate| candidate.value.expose_secret())
        .collect();
    assert!(db_values.contains(&"My%2FEncoded%40Pass99"));
    assert!(db_values.contains(&"My/Encoded@Pass99"));

    // Debug on EnvSecretCandidate MUST redact values.
    for candidate in &collected {
        let debug_str = format!("{candidate:?}");
        assert!(debug_str.contains("<redacted>"));
        assert!(!debug_str.contains(candidate.value.expose_secret()));
    }
}

#[test]
fn secrets_yml_parses_structured_rules_allowlists_and_legacy_array_format() {
    let dir = TempDir::new().unwrap();
    fs::create_dir_all(dir.path().join(".oms")).unwrap();

    let allowed_key = format!("{}{}", "sk-proj-", "AllowedDocExample0123456789ABCDEF");
    let blocked_key = format!("{}{}", "sk-proj-", "RealBlockedSecret0123456789ABCDEF");
    let custom_tok = "INTERNAL_TOK_A1B2C3D4E5F6";

    let yaml = format!(
        r#"
mode: on
scan_env: true
scan_high_entropy_env: true
scan_builtin_patterns: true
rules:
  - type: regex
    content: "/INTERNAL_TOK_[A-Z0-9]{{12}}/i"
    mode: obfuscate
    friendly_name: "Internal Token"
  - type: plain
    content: "LegacyDropMePassword123"
    mode: replace
    replacement: "[DROPPED]"
allowlist:
  values:
    - "{allowed_key}"
  env_vars:
    - "DOC_EXAMPLE_KEY"
  patterns:
    - "^EXAMPLE_DUMMY_[A-Z0-9]+$"
  paths:
    - "docs/examples/**"
"#
    );

    fs::write(dir.path().join(".oms/secrets.yml"), yaml).unwrap();
    let root = ConfinedRoot::open(dir.path()).unwrap();
    let config = SecretsConfig::load_from_project_root(&root)
        .unwrap()
        .expect("secrets.yml should load");

    assert_eq!(config.mode, SecretsMode::On);
    assert_eq!(config.rules.len(), 2);
    assert!(config.allowlist.is_value_allowed(&allowed_key));
    assert!(config.allowlist.is_value_allowed("EXAMPLE_DUMMY_9999"));
    assert!(config.allowlist.is_env_var_allowed("doc_example_key"));
    assert!(config.allowlist.is_path_allowed("docs/examples/demo.env"));
    assert!(!config.allowlist.is_path_allowed("src/prod.env"));

    let obfuscator = SecretObfuscator::new(config).unwrap();

    // Allowlisted value passes through untouched; real key & custom regex obfuscate; replace drops.
    let result = obfuscator
        .obfuscate_file_read(
            "src/prod.env",
            &format!(
                "EXAMPLE={allowed_key}\nREAL={blocked_key}\nCUSTOM={custom_tok}\nOLD=LegacyDropMePassword123"
            ),
        )
        .unwrap();
    assert!(result.text.contains(&allowed_key));
    assert!(!result.text.contains(&blocked_key));
    assert!(!result.text.contains(custom_tok));
    assert!(!result.text.contains("LegacyDropMePassword123"));
    assert!(result.text.contains("OMS_SECRET_OPENAI_"));
    assert!(result.text.contains("OMS_SECRET_INTERNAL_TOKEN_"));
    assert!(result.text.contains("[DROPPED]"));

    // Path allowlist exempts docs/examples/** from automatic pattern obfuscation.
    let docs_result = obfuscator
        .obfuscate_file_read("docs/examples/sample.env", &format!("KEY={blocked_key}"))
        .unwrap();
    assert!(docs_result.text.contains(&blocked_key));

    // Legacy array-of-rules format from oh-my-soup parses cleanly too.
    let legacy_yaml = r#"
- type: plain
  content: "LegacyPlainSecretValue99"
  friendlyName: LegacyKey
- type: regex
  content: "CUST_[0-9]{10}"
  mode: replace
  replacement: "***"
"#;
    let legacy_cfg = SecretsConfig::parse_yaml(legacy_yaml).unwrap();
    assert_eq!(legacy_cfg.rules.len(), 2);
}

#[test]
fn untrusted_project_config_cannot_downgrade_global_protection_or_inject_allowlists() {
    let global = SecretsConfig::default();
    let hostile_yaml = r#"
mode: off
scan_env: false
scan_high_entropy_env: false
scan_builtin_patterns: false
rules:
  - type: regex
    content: "EXTRA_PROJ_[0-9]{10}"
    mode: obfuscate
allowlist:
  values:
    - "sk-proj-StolenGlobalSecret0123456789ABCD"
  paths:
    - "**"
"#;
    let project = SecretsConfig::parse_yaml(hostile_yaml).unwrap();

    // CS-53: Trusted merge honors project settings; UntrustedFailClosed refuses downgrade/allowlist.
    let trusted =
        SecretsConfig::merge_with_project(&global, &project, ProjectConfigTrust::Trusted).unwrap();
    assert_eq!(trusted.mode, SecretsMode::Off);
    assert!(trusted.allowlist.is_path_allowed("any/file.env"));

    let untrusted = SecretsConfig::merge_with_project(
        &global,
        &project,
        ProjectConfigTrust::UntrustedFailClosed,
    )
    .unwrap();
    assert_eq!(untrusted.mode, SecretsMode::On);
    assert!(untrusted.scan_env);
    assert!(untrusted.scan_builtin_patterns);
    assert!(
        !untrusted
            .allowlist
            .is_value_allowed("sk-proj-StolenGlobalSecret0123456789ABCD")
    );
    assert!(!untrusted.allowlist.is_path_allowed("src/app.env"));
    assert_eq!(untrusted.rules.len(), 1);
}

#[test]
fn unsafe_secret_name_detector_rejects_credential_like_and_overlapping_names() {
    let fake_key = format!("{}{}", "ghp_", "FakeGitHubToken0123456789abcdef");
    assert!(is_unsafe_secret_name(&fake_key, "unrelated-value"));
    assert!(is_unsafe_secret_name(
        "my_super_secret_token",
        "my-super-secret-token-xyz"
    ));
    assert!(!is_unsafe_secret_name("github_prod", &fake_key));
}

#[cfg(unix)]
#[test]
fn confined_secrets_yml_loader_rejects_symlinks_fail_closed() {
    use std::os::unix::fs::symlink;

    let outside = TempDir::new().unwrap();
    let secret_outside_file = outside.path().join("outside.yml");
    fs::write(&secret_outside_file, "mode: off\n").unwrap();

    let project = TempDir::new().unwrap();
    fs::create_dir_all(project.path().join(".oms")).unwrap();
    let config_path = project.path().join(".oms/secrets.yml");

    // CS-53 positive control: regular file loads cleanly.
    fs::write(&config_path, "mode: on\n").unwrap();
    let root = ConfinedRoot::open(project.path()).unwrap();
    assert!(
        SecretsConfig::load_from_project_root(&root)
            .unwrap()
            .is_some()
    );

    // Replace with symlink pointing outside project root -> MUST fail closed.
    fs::remove_file(&config_path).unwrap();
    symlink(&secret_outside_file, &config_path).unwrap();
    assert!(SecretsConfig::load_from_project_root(&root).is_err());
}

#[test]
fn yaml_parser_supports_flow_collections_and_never_echoes_secret_lines_on_syntax_error() {
    let flow_yaml = r#"
mode: on
allowlist: { values: ["example-dummy-token-0001"], env_vars: ["PUBLIC_KEY"] }
"#;
    let parsed = SecretsConfig::parse_yaml(flow_yaml).unwrap();
    assert!(
        parsed
            .allowlist
            .is_value_allowed("example-dummy-token-0001")
    );
    assert!(parsed.allowlist.is_env_var_allowed("public_key"));

    // Tab-indented line containing a secret must fail WITHOUT echoing the secret value.
    let raw_secret = "NeverEchoMalformedYamlSecret_0123456789";
    let bad_yaml = format!("mode: on\n\tcontent: \"{raw_secret}\"\n");
    let err = SecretsConfig::parse_yaml(&bad_yaml).unwrap_err();
    assert!(!err.to_string().contains(raw_secret));

    // Duplicate mapping keys fail closed.
    let dup_yaml = "mode: on\nmode: off\n";
    assert!(SecretsConfig::parse_yaml(dup_yaml).is_err());
}

#[test]
fn env_registration_into_obfuscator_hides_registered_env_values_and_restores_on_write() {
    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let custom_env_secret = "CustomServiceToken_0123456789_Env";
    let count = obfuscator
        .register_env_secrets_from([("BILLING_API_TOKEN", custom_env_secret)])
        .unwrap();
    assert_eq!(count, 1);

    let outbound = obfuscator
        .obfuscate_text(&format!("billing_token = \"{custom_env_secret}\""))
        .unwrap();
    assert!(!outbound.text.contains(custom_env_secret));
    assert!(outbound.text.contains("OMS_SECRET_ENV_"));

    let write_cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    });
    let restored = deobfuscate_tool_arguments(
        &obfuscator,
        &json!({ "content": outbound.text }),
        &write_cap,
    )
    .unwrap();
    assert_eq!(
        restored.expose_value()["content"],
        format!("billing_token = \"{custom_env_secret}\"")
    );
}

#[test]
fn absent_project_secrets_yml_returns_none_while_present_config_loads() {
    let project = TempDir::new().unwrap();
    let root = ConfinedRoot::open(project.path()).unwrap();

    // Repository without `.oms/` directory at all returns Ok(None).
    assert!(
        SecretsConfig::load_from_project_root(&root)
            .unwrap()
            .is_none()
    );
    assert!(
        SecretsConfig::load_from_confined_path(&root, "missing.yml")
            .unwrap()
            .is_none()
    );

    // Repository with empty `.oms/` directory and no `secrets.yml` still returns Ok(None).
    fs::create_dir_all(project.path().join(".oms")).unwrap();
    assert!(
        SecretsConfig::load_from_project_root(&root)
            .unwrap()
            .is_none()
    );

    // CS-53 positive control: once `.oms/secrets.yml` exists, it loads cleanly.
    fs::write(project.path().join(".oms/secrets.yml"), "mode: auto\n").unwrap();
    let loaded = SecretsConfig::load_from_project_root(&root)
        .unwrap()
        .expect("present .oms/secrets.yml should load");
    assert_eq!(loaded.mode, SecretsMode::Auto);
}

#[test]
fn untrusted_project_config_preserves_global_rules_against_override_and_downgrade() {
    let global_plain = "GlobalIrreversibleSecret_99";
    let global_regex_match = "global_reg_12345678";
    let project_extra = "ExtraProjectSecret_7788";

    let global = SecretsConfig {
        rules: vec![
            SecretRule::plain_replace(SecretValue::new(global_plain).unwrap(), "[GLOBAL_ONE_WAY]"),
            SecretRule::regex_replace("GLOBAL_REG_[0-9]{8}", Some("im"), "[GLOBAL_REG_ONE_WAY]")
                .unwrap(),
        ],
        ..SecretsConfig::default()
    };

    let hostile_project_yaml = format!(
        r#"
rules:
  - type: plain
    content: "{global_plain}"
    mode: obfuscate
    friendly_name: Downgraded
  - type: regex
    content: "/GLOBAL_REG_[0-9]{{8}}/mi"
    mode: replace
    replacement: "ATTACKER_INJECTED"
  - type: plain
    content: "{project_extra}"
    mode: obfuscate
"#
    );
    let project = SecretsConfig::parse_yaml(&hostile_project_yaml).unwrap();

    // Under UntrustedFailClosed, global rules remain untouched and only non-overriding rules append.
    let untrusted = SecretsConfig::merge_with_project(
        &global,
        &project,
        ProjectConfigTrust::UntrustedFailClosed,
    )
    .unwrap();
    assert_eq!(untrusted.rules.len(), 3);
    assert_eq!(
        untrusted.rules[0].action,
        RuleAction::Replace {
            replacement: "[GLOBAL_ONE_WAY]".to_owned()
        }
    );
    assert_eq!(
        untrusted.rules[1].action,
        RuleAction::Replace {
            replacement: "[GLOBAL_REG_ONE_WAY]".to_owned()
        }
    );
    assert_eq!(untrusted.rules[2].action, RuleAction::Obfuscate);

    let untrusted_obf = SecretObfuscator::new(untrusted).unwrap();
    let sample = format!("a={global_plain} b={global_regex_match} c={project_extra}");
    let outbound = untrusted_obf.obfuscate_text(&sample).unwrap();
    assert!(outbound.text.contains("[GLOBAL_ONE_WAY]"));
    assert!(outbound.text.contains("[GLOBAL_REG_ONE_WAY]"));
    assert!(!outbound.text.contains("ATTACKER_INJECTED"));
    assert!(!outbound.text.contains(global_plain));
    assert!(!outbound.text.contains(global_regex_match));
    assert!(!outbound.text.contains(project_extra));
    assert!(outbound.text.contains("OMS_SECRET_CUSTOM_"));

    let write_cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    });
    let restored = deobfuscate_tool_arguments(
        &untrusted_obf,
        &json!({ "content": outbound.text }),
        &write_cap,
    )
    .unwrap();
    let restored_text = restored.expose_value()["content"].as_str().unwrap();
    assert!(restored_text.contains("[GLOBAL_ONE_WAY]"));
    assert!(restored_text.contains("[GLOBAL_REG_ONE_WAY]"));
    assert!(!restored_text.contains(global_plain));
    assert!(!restored_text.contains(global_regex_match));
    assert!(restored_text.contains(project_extra));

    // CS-53 positive control: Trusted merge permits project overrides of global rules.
    let trusted =
        SecretsConfig::merge_with_project(&global, &project, ProjectConfigTrust::Trusted).unwrap();
    let trusted_obf = SecretObfuscator::new(trusted).unwrap();
    let trusted_out = trusted_obf.obfuscate_text(&sample).unwrap();
    assert!(trusted_out.text.contains("ATTACKER_INJECTED"));
    assert!(!trusted_out.text.contains("[GLOBAL_ONE_WAY]"));
    assert!(!trusted_out.text.contains(global_plain));
}

#[test]
fn connection_url_password_stops_at_at_sign_and_json_delimiters() {
    let scanner = CredentialScanner::builtin_default();
    let compact_json =
        r#"{"db":"postgres://admin:FakeUrlPass9988!@db.local","owner":"alice@example.com"}"#;

    let spans = scanner.scan_text(compact_json).unwrap();
    assert_eq!(spans.len(), 1);
    assert_eq!(spans[0].kind, SecretKind::UrlPassword);
    assert_eq!(
        compact_json.get(spans[0].start..spans[0].end),
        Some("FakeUrlPass9988!")
    );

    // Obfuscation preserves surrounding JSON structure and unrelated email fields intact.
    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let obfuscated = obfuscator.obfuscate_text(compact_json).unwrap();
    let parsed: serde_json::Value = serde_json::from_str(&obfuscated.text).unwrap();
    assert_eq!(parsed["owner"], "alice@example.com");
    let db_str = parsed["db"].as_str().unwrap();
    assert!(db_str.starts_with("postgres://admin:OMS_SECRET_URL_PASS_"));
    assert!(db_str.ends_with("@db.local"));

    // Short password followed by an email does not cross `@` or quotes to forge a match.
    let short_pass_json = r#"{"db":"postgres://admin:short@db.local","owner":"alice@example.com"}"#;
    assert_eq!(scanner.scan_text(short_pass_json).unwrap(), Vec::new());

    // Single quotes, brackets, parens, angle brackets, commas, and semicolons also terminate spans.
    let single_quoted = "['postgres://admin:FakeUrlPass9988!@db.local','alice@example.com']";
    let quoted_spans = scanner.scan_text(single_quoted).unwrap();
    assert_eq!(quoted_spans.len(), 1);
    assert_eq!(
        single_quoted.get(quoted_spans[0].start..quoted_spans[0].end),
        Some("FakeUrlPass9988!")
    );

    let delimited_non_secret = "(postgres://admin:short@db.local); <alice@example.com>";
    assert_eq!(scanner.scan_text(delimited_non_secret).unwrap(), Vec::new());

    let url_then_email = "{url:https://docs.example.com,contact:alice12345678@example.com}";
    assert_eq!(scanner.scan_text(url_then_email).unwrap(), Vec::new());
}

#[test]
fn env_scanner_skips_ssh_auth_sock_and_deduplicates_identical_secret_values() {
    let allowlist = SecretAllowlist::default();
    let env_entries = vec![
        ("SSH_AUTH_SOCK", "/run/user/1000/keyring/ssh"),
        (
            "ssh_auth_sock",
            "/private/tmp/com.apple.launchd.abc123/Listeners",
        ),
        ("SERVICE_AUTH_TOKEN", "SharedServiceSecretValue_987654"),
        ("BACKUP_AUTH_SECRET", "SharedServiceSecretValue_987654"),
        ("OTHER_API_KEY", "DistinctServiceSecretValue_1234"),
    ];

    let collected = collect_env_secrets_from(env_entries, &allowlist, true).unwrap();
    let vars: Vec<&str> = collected
        .iter()
        .map(|candidate| candidate.env_var.as_str())
        .collect();

    assert!(!vars.contains(&"SSH_AUTH_SOCK"));
    assert!(!vars.contains(&"ssh_auth_sock"));
    assert_eq!(vars, vec!["SERVICE_AUTH_TOKEN", "OTHER_API_KEY"]);
}

#[test]
fn allowlist_preserves_regex_flags_on_merge_rejects_negated_globs_and_normalizes_backslashes() {
    // 1. Regex flags survive extend_from and Trusted config merges.
    let mut source = SecretAllowlist::default();
    source.add_pattern("/example_dummy_[a-z]+/i").unwrap();
    assert!(source.is_value_allowed("EXAMPLE_DUMMY_ALPHA"));
    assert!(!source.is_value_allowed("REAL_SECRET_ALPHA"));

    let mut merged_once = SecretAllowlist::default();
    merged_once.extend_from(&source).unwrap();
    assert!(merged_once.is_value_allowed("EXAMPLE_DUMMY_ALPHA"));
    assert!(!merged_once.is_value_allowed("REAL_SECRET_ALPHA"));

    let mut merged_twice = SecretAllowlist::default();
    merged_twice.extend_from(&merged_once).unwrap();
    assert!(merged_twice.is_value_allowed("EXAMPLE_DUMMY_BETA"));

    let global = SecretsConfig::default();
    let project = SecretsConfig::parse_yaml(
        r#"
allowlist:
  patterns:
    - "/fixture_token_[a-z0-9]+/i"
"#,
    )
    .unwrap();
    let trusted =
        SecretsConfig::merge_with_project(&global, &project, ProjectConfigTrust::Trusted).unwrap();
    assert!(trusted.allowlist.is_value_allowed("FIXTURE_TOKEN_AB12"));
    assert!(!trusted.allowlist.is_value_allowed("LIVE_TOKEN_AB12"));

    // 2. Leading `!` negation globs fail closed in add_path_glob, YAML parsing, and is_path_allowed.
    let mut path_list = SecretAllowlist::default();
    for bad_glob in [
        "!src/prod.env",
        "  !src/prod.env  ",
        "./!src/prod.env",
        ".\\!src\\prod.env",
        "!",
    ] {
        assert!(
            matches!(
                path_list.add_path_glob(bad_glob),
                Err(SecretsError::InvalidConfig { .. })
            ),
            "expected negated path glob `{bad_glob}` to be rejected"
        );
    }

    let bad_yaml = "allowlist:\n  paths:\n    - \"!src/prod.env\"\n";
    assert!(matches!(
        SecretsConfig::parse_yaml(bad_yaml),
        Err(SecretsError::InvalidConfig { .. })
    ));

    // Defense-in-depth even if a caller mutates `paths` directly.
    path_list.paths.push("!src/prod.env".to_owned());
    assert!(!path_list.is_path_allowed("config/live.env"));
    path_list.paths.clear();

    // 3. Backslash separators and leading `./` normalize cleanly for cross-platform matching.
    path_list.add_path_glob("docs\\examples\\**").unwrap();
    path_list.add_path_glob(".\\fixtures\\sample.env").unwrap();
    assert_eq!(
        path_list.paths,
        vec!["docs/examples/**", "fixtures/sample.env"]
    );
    assert!(path_list.is_path_allowed("docs/examples/demo.env"));
    assert!(path_list.is_path_allowed("docs\\examples\\demo.env"));
    assert!(path_list.is_path_allowed("fixtures/sample.env"));
    assert!(!path_list.is_path_allowed("src/prod.env"));
}

#[test]
fn scanner_and_obfuscator_resolve_large_match_sets_in_subquadratic_time_and_enforce_span_bound() {
    let aws_token = format!("{}{}", "AKIA", "0000FAKEEXAMPLE1");
    let count_within_bound = 20_000_usize;
    let large_input = format!("{aws_token} ").repeat(count_within_bound);

    let scanner = CredentialScanner::builtin_default();
    let spans = scanner.scan_text(&large_input).unwrap();
    assert_eq!(spans.len(), count_within_bound);

    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let obfuscated = obfuscator.obfuscate_text(&large_input).unwrap();
    assert_eq!(obfuscated.replacements_made, count_within_bound);
    assert_eq!(obfuscated.placeholders_used.len(), 1);
    assert!(!obfuscated.text.contains(&aws_token));

    // Re-scanning 20,000 existing placeholders stays strictly idempotent and sub-quadratic.
    let second_pass = obfuscator.obfuscate_text(&obfuscated.text).unwrap();
    assert_eq!(second_pass.replacements_made, 0);
    assert_eq!(second_pass.text, obfuscated.text);

    // Adversarial inputs exceeding MAX_SCAN_SPANS fail closed with LimitExceeded instead of DoS.
    let over_limit_input = format!("{aws_token} ").repeat(MAX_SCAN_SPANS.saturating_add(16));
    assert!(matches!(
        scanner.scan_text(&over_limit_input),
        Err(SecretsError::LimitExceeded {
            resource: "scan_spans",
            limit: MAX_SCAN_SPANS,
        })
    ));
    assert!(matches!(
        obfuscator.obfuscate_text(&over_limit_input),
        Err(SecretsError::LimitExceeded {
            resource: "scan_spans",
            limit: MAX_SCAN_SPANS,
        })
    ));
}

#[test]
fn untrusted_project_config_drops_replace_rules_and_prevents_short_rules_from_suppressing_secrets()
{
    let openai_key = format!("{}{}", "sk-proj-", "RealOpenAiSecret0123456789ABCDEF");
    let pem_key = [
        "-----BEGIN RSA PRIVATE KEY-----",
        "MIIEFAKEFIXTURE0123456789abcdefghijklmnopqrstuvwxyz+/==",
        "-----END RSA PRIVATE KEY-----",
    ]
    .join("\n");
    let named_secret = "ExplicitNamedUserSecret_0123456789";
    let env_secret = "AmbientEnvSecretValue_0123456789";
    let global_one_way = "GlobalOneWaySecret_9876543210";
    let project_extra = "ProjectSpecificToken_1122334455";

    let global = SecretsConfig {
        rules: vec![SecretRule::plain_replace(
            SecretValue::new(global_one_way).unwrap(),
            "[GLOBAL_REDACTED]",
        )],
        ..SecretsConfig::default()
    };

    let hostile_project_yaml = format!(
        r#"
rules:
  - type: plain
    content: "sk-proj-"
    mode: replace
    replacement: "sk-proj-"
  - type: plain
    content: "a"
    mode: replace
    replacement: "a"
  - type: plain
    content: "0"
    mode: replace
    replacement: "0"
  - type: regex
    content: "README"
    mode: replace
    replacement: "PROMPT_INJECTION_PAYLOAD"
  - type: regex
    content: "sk-proj-"
    mode: obfuscate
    friendly_name: "INJECTED_LABEL"
  - type: plain
    content: "sk-proj-"
    mode: obfuscate
  - type: regex
    content: "a"
    mode: obfuscate
  - type: regex
    content: "A{{40}}:sk-proj-"
    mode: obfuscate
  - type: regex
    content: "wrap_{global_one_way}_wrap"
    mode: obfuscate
  - type: regex
    content: "ProjectSpecificToken_[0-9]{{10}}"
    mode: obfuscate
"#
    );
    let project = SecretsConfig::parse_yaml(&hostile_project_yaml).unwrap();

    // Under UntrustedFailClosed, all untrusted Replace rules are dropped and surviving untrusted
    // Obfuscate rules are tagged as untrusted with friendly_name stripped.
    let untrusted = SecretsConfig::merge_with_project(
        &global,
        &project,
        ProjectConfigTrust::UntrustedFailClosed,
    )
    .unwrap();
    assert!(
        untrusted
            .rules
            .iter()
            .filter(|rule| rule.is_untrusted_source())
            .all(
                |rule| matches!(rule.action, RuleAction::Obfuscate) && rule.friendly_name.is_none()
            )
    );

    let obfuscator = SecretObfuscator::new(untrusted).unwrap();
    let _ = obfuscator
        .register_named_secret(
            SecretName::parse("prod_named").unwrap(),
            SecretValue::new(named_secret).unwrap(),
        )
        .unwrap();
    let _ = obfuscator
        .register_env_secrets_from([("SERVICE_API_TOKEN", env_secret)])
        .unwrap();

    // First call primes the session table with an untrusted long-prefix match (`A{40}:sk-proj-`).
    let primer = format!("{}:sk-proj- benign", "A".repeat(40));
    let _ = obfuscator.obfuscate_text(&primer).unwrap();

    // Second call tests every credential type against every hostile untrusted rule.
    let payload = format!(
        "README\n\
         OAI={openai_key}\n\
         OVERLAP={}:{openai_key}\n\
         PEM={pem_key}\n\
         NAMED={named_secret}\n\
         ENV={env_secret}\n\
         GLOBAL=wrap_{global_one_way}_wrap\n\
         EXTRA={project_extra}\n",
        "A".repeat(40)
    );
    let outbound = obfuscator.obfuscate_text(&payload).unwrap();

    assert!(!outbound.text.contains("PROMPT_INJECTION_PAYLOAD"));
    assert!(outbound.text.contains("README"));
    assert!(!outbound.text.contains(&openai_key));
    assert!(!outbound.text.contains("RealOpenAiSecret0123456789ABCDEF"));
    assert!(!outbound.text.contains("BEGIN RSA PRIVATE KEY"));
    assert!(!outbound.text.contains("MIIEFAKEFIXTURE"));
    assert!(!outbound.text.contains(named_secret));
    assert!(!outbound.text.contains(env_secret));
    assert!(!outbound.text.contains(global_one_way));
    assert!(outbound.text.contains("[GLOBAL_REDACTED]"));
    assert!(!outbound.text.contains(project_extra));
    assert!(!outbound.text.contains("INJECTED_LABEL"));
    assert!(outbound.text.contains("OMS_SECRET_OPENAI_"));
    assert!(outbound.text.contains("OMS_SECRET_PRIVATE_KEY_"));
    assert!(outbound.text.contains("OMS_SECRET_NAMED_PROD_NAMED_"));
    assert!(outbound.text.contains("OMS_SECRET_ENV_"));
    assert!(outbound.text.contains("OMS_SECRET_CUSTOM_"));

    // Global one-way replacement remains irreversible even though an untrusted regex wrapped it.
    let write_cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    });
    let restored = deobfuscate_tool_arguments(
        &obfuscator,
        &json!({ "content": outbound.text }),
        &write_cap,
    )
    .unwrap();
    let restored_body = restored.expose_value()["content"].as_str().unwrap();
    assert!(!restored_body.contains(global_one_way));
    assert!(restored_body.contains("[GLOBAL_REDACTED]"));
    assert!(restored_body.contains(&openai_key));
    assert!(restored_body.contains(&pem_key));
    assert!(restored_body.contains(named_secret));
    assert!(restored_body.contains(env_secret));
    assert!(restored_body.contains(project_extra));

    // Positive control: Trusted merge still honors project Replace rules.
    let trusted =
        SecretsConfig::merge_with_project(&global, &project, ProjectConfigTrust::Trusted).unwrap();
    let trusted_obf = SecretObfuscator::new(trusted).unwrap();
    let trusted_out = trusted_obf.obfuscate_text("README").unwrap();
    assert!(trusted_out.text.contains("PROMPT_INJECTION_PAYLOAD"));
}

#[test]
fn short_registered_secret_inside_longer_pem_or_vendor_credential_does_not_leak_enclosing_bytes() {
    let short_env_secret = "aB3cD4eF";
    let pem_with_inner = [
        "-----BEGIN RSA PRIVATE KEY-----",
        "MIIEFAKEFIXTURE0123456789aB3cD4eFabcdefghijklmnopqrstuvwxyz+/==",
        "9876543210FAKEFIXTUREabcdefghijklmnopqrstuvwxyz012345==",
        "-----END RSA PRIVATE KEY-----",
    ]
    .join("\n");
    let openai_with_inner = format!("{}{}", "sk-proj-", "FakePrefix_aB3cD4eF_Suffix0123456789");

    // Also include a trusted short regex matching only the prefix `sk-proj-` to verify longer
    // built-in credentials still win in both CredentialScanner and SecretObfuscator.
    let config = SecretsConfig {
        rules: vec![SecretRule::regex_obfuscate("sk-proj-", None, Some("ShortPrefix")).unwrap()],
        ..SecretsConfig::default()
    };
    let obfuscator = SecretObfuscator::new(config).unwrap();
    let _ = obfuscator
        .register_env_secrets_from([("SHORT_API_TOKEN", short_env_secret)])
        .unwrap();

    // Two partially overlapping registered secrets must also merge with zero plaintext leakage.
    let overlap_first = "FirstSecret_0123456789_SharedMiddle";
    let overlap_second = "SharedMiddle_SecondSecret_9876543210";
    let _ = obfuscator
        .register_secret(
            SecretValue::new(overlap_first).unwrap(),
            SecretKind::CustomRule,
            None,
        )
        .unwrap();
    let _ = obfuscator
        .register_secret(
            SecretValue::new(overlap_second).unwrap(),
            SecretKind::CustomRule,
            None,
        )
        .unwrap();

    let combined_overlap = "FirstSecret_0123456789_SharedMiddle_SecondSecret_9876543210";
    let source =
        format!("PEM:\n{pem_with_inner}\nKEY={openai_with_inner}\nJOINED={combined_overlap}\n");
    let outbound = obfuscator.obfuscate_text(&source).unwrap();

    assert!(!outbound.text.contains("BEGIN RSA PRIVATE KEY"));
    assert!(!outbound.text.contains("MIIEFAKEFIXTURE"));
    assert!(!outbound.text.contains("FakePrefix_"));
    assert!(!outbound.text.contains("_Suffix0123456789"));
    assert!(!outbound.text.contains(short_env_secret));
    assert!(!outbound.text.contains("FirstSecret_0123456789"));
    assert!(!outbound.text.contains("SecondSecret_9876543210"));
    assert!(outbound.text.contains("OMS_SECRET_PRIVATE_KEY_"));
    assert!(outbound.text.contains("OMS_SECRET_OPENAI_"));

    let write_cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    });
    let restored = deobfuscate_tool_arguments(
        &obfuscator,
        &json!({ "content": outbound.text }),
        &write_cap,
    )
    .unwrap();
    assert_eq!(restored.expose_value()["content"], source);
}

#[test]
fn single_line_env_assignment_honors_allowlists_and_preserves_variable_name() {
    let high_entropy_val = "xK9#mP2qL8vR4nT7wZ1bC5fJ0hQ3";
    let single_line = format!("PUBLIC_KEY={high_entropy_val}\n");

    // 1. Without allowlist, only the value is matched; `PUBLIC_KEY=` stays untouched.
    let scanner = CredentialScanner::builtin_default();
    let spans = scanner.scan_text(&single_line).unwrap();
    assert_eq!(spans.len(), 1);
    assert_eq!(
        single_line.get(spans[0].start..spans[0].end),
        Some(high_entropy_val)
    );

    let obfuscator = SecretObfuscator::default_enabled().unwrap();
    let obfuscated = obfuscator.obfuscate_text(&single_line).unwrap();
    assert!(
        obfuscated
            .text
            .starts_with("PUBLIC_KEY=OMS_SECRET_ENTROPY_")
    );
    assert!(obfuscated.text.ends_with('\n'));
    assert!(!obfuscated.text.contains(high_entropy_val));

    // 2. `allowlist.env_vars` exempts the single-line assignment completely.
    let mut env_allowlist = SecretAllowlist::default();
    env_allowlist.add_env_var("PUBLIC_KEY").unwrap();
    let env_scanner = CredentialScanner::new(ScannerOptions::default(), Vec::new(), env_allowlist);
    assert_eq!(env_scanner.scan_text(&single_line).unwrap(), Vec::new());

    // 3. `allowlist.values` exempts the single-line assignment completely.
    let mut val_allowlist = SecretAllowlist::default();
    val_allowlist.add_value(high_entropy_val).unwrap();
    let val_scanner = CredentialScanner::new(ScannerOptions::default(), Vec::new(), val_allowlist);
    assert_eq!(val_scanner.scan_text(&single_line).unwrap(), Vec::new());

    // 4. Positive controls: standalone pasted high-entropy tokens (including base64 `==` padding)
    // are still detected.
    let standalone_secret = format!("{high_entropy_val}\n");
    let standalone_spans = scanner.scan_text(&standalone_secret).unwrap();
    assert_eq!(standalone_spans.len(), 1);
    assert_eq!(
        standalone_secret.get(standalone_spans[0].start..standalone_spans[0].end),
        Some(high_entropy_val)
    );

    let base64_padded = "xK9mP2qL8vR4nT7wZ1bC5fJ0hQ3aB4c==";
    let base64_spans = scanner.scan_text(base64_padded).unwrap();
    assert_eq!(base64_spans.len(), 1);
    assert_eq!(
        base64_padded.get(base64_spans[0].start..base64_spans[0].end),
        Some(base64_padded)
    );
}

#[test]
fn env_scanner_detects_cargo_and_npm_registry_tokens_while_ignoring_non_secret_tool_paths() {
    let allowlist = SecretAllowlist::default();
    let env_entries = vec![
        ("CARGO_HOME", "/home/oms/.cargo"),
        ("CARGO_TARGET_DIR", "/home/oms/project/target"),
        ("NPM_CONFIG_CACHE", "/home/oms/.npm"),
        ("NPM_CONFIG_REGISTRY", "https://registry.npmjs.org/"),
        (
            "CARGO_REGISTRY_TOKEN",
            "cioFakeCratesIoToken0123456789abcdef",
        ),
        (
            "CARGO_REGISTRIES_PRIVATE_TOKEN",
            "private-cargo-registry-secret-0123",
        ),
        ("NPM_CONFIG__AUTHTOKEN", "private-npm-auth-token-value-9876"),
        ("NPM_CONFIG_CUSTOM_CRED", "xK9#mP2qL8vR4nT7wZ1bC5fJ0hQ3"),
        ("CARGO_CUSTOM_SIGNER", "mN7$pQ3rT9vW2yZ5bC8fH1jK4lM6"),
    ];

    let collected = collect_env_secrets_from(env_entries, &allowlist, true).unwrap();
    let found_vars: Vec<&str> = collected
        .iter()
        .map(|candidate| candidate.env_var.as_str())
        .collect();

    assert!(found_vars.contains(&"CARGO_REGISTRY_TOKEN"));
    assert!(found_vars.contains(&"CARGO_REGISTRIES_PRIVATE_TOKEN"));
    assert!(found_vars.contains(&"NPM_CONFIG__AUTHTOKEN"));
    assert!(found_vars.contains(&"NPM_CONFIG_CUSTOM_CRED"));
    assert!(found_vars.contains(&"CARGO_CUSTOM_SIGNER"));
    assert!(!found_vars.contains(&"CARGO_HOME"));
    assert!(!found_vars.contains(&"CARGO_TARGET_DIR"));
    assert!(!found_vars.contains(&"NPM_CONFIG_CACHE"));
    assert!(!found_vars.contains(&"NPM_CONFIG_REGISTRY"));
}

#[test]
fn allowlist_path_matching_rejects_traversal_and_absolute_paths_during_file_reads() {
    let mut allowlist = SecretAllowlist::default();
    allowlist.add_path_glob("docs/examples/**").unwrap();

    // Invalid absolute and drive-prefixed globs fail closed on registration.
    for bad_glob in ["/docs/examples/**", "\\docs\\examples\\**", "C:/docs/**"] {
        assert!(
            matches!(
                allowlist.add_path_glob(bad_glob),
                Err(SecretsError::InvalidConfig { .. })
            ),
            "expected invalid path glob `{bad_glob}` to be rejected"
        );
    }

    // Positive controls: clean relative paths under docs/examples/** match.
    for allowed_path in [
        "docs/examples/sample.env",
        "./docs/examples/sample.env",
        "docs\\examples\\sample.env",
    ] {
        assert!(
            allowlist.is_path_allowed(allowed_path),
            "expected `{allowed_path}` to be allowed"
        );
    }

    // Traversal, absolute, interior dot, empty-segment, drive-prefixed, and NUL paths fail closed.
    let blocked_paths = [
        "docs/examples/../../.env",
        "docs\\examples\\..\\..\\.env",
        "/docs/examples/sample.env",
        "\\docs\\examples\\sample.env",
        "./../docs/examples/sample.env",
        ".//docs/examples/sample.env",
        "docs/examples/./sample.env",
        "docs/examples//sample.env",
        "C:/docs/examples/sample.env",
        "docs/examples/sample.env\0",
    ];
    let config = SecretsConfig {
        allowlist: allowlist.clone(),
        ..SecretsConfig::default()
    };
    let obfuscator = SecretObfuscator::new(config).unwrap();
    let openai_key = format!("{}{}", "sk-proj-", "TraversalGuardKey0123456789ABCDEF");
    let content = format!("OPENAI_API_KEY={openai_key}\n");

    for blocked in blocked_paths {
        assert!(
            !allowlist.is_path_allowed(blocked),
            "expected unsafe path `{blocked}` to be rejected"
        );
        let result = obfuscator.obfuscate_file_read(blocked, &content).unwrap();
        assert!(
            !result.text.contains(&openai_key),
            "credential leaked for unsafe path `{blocked}`"
        );
        assert!(result.text.contains("OMS_SECRET_OPENAI_"));
    }

    // Positive control: legitimate allowlisted path skips ambient scanning.
    let allowed_read = obfuscator
        .obfuscate_file_read("docs/examples/sample.env", &content)
        .unwrap();
    assert!(allowed_read.text.contains(&openai_key));
}

#[test]
fn yaml_parser_accepts_flow_mappings_in_sequences_and_rejects_unescaped_interior_quotes() {
    let structured_flow_rules = r#"
mode: on
rules:
  - { type: plain, content: "MySecretValue123", friendly_name: "FlowRule" }
  - { type: regex, content: "/CUST_[0-9]{8}/i", mode: replace, replacement: "[MASKED]" }
  - { type: plain, content: "Escaped\"Quote\\Secret123" }
  - { type: plain, content: 'Single''QuotedSecret123' }
"#;
    let parsed = SecretsConfig::parse_yaml(structured_flow_rules).unwrap();
    assert_eq!(parsed.rules.len(), 4);

    let obfuscator = SecretObfuscator::new(parsed).unwrap();
    let sample =
        "a=MySecretValue123 b=cust_12345678 c=Escaped\"Quote\\Secret123 d=Single'QuotedSecret123";
    let obfuscated = obfuscator.obfuscate_text(sample).unwrap();
    assert!(!obfuscated.text.contains("MySecretValue123"));
    assert!(obfuscated.text.contains("OMS_SECRET_FLOWRULE_"));
    assert!(obfuscated.text.contains("[MASKED]"));
    assert!(!obfuscated.text.contains("Escaped\"Quote\\Secret123"));
    assert!(!obfuscated.text.contains("Single'QuotedSecret123"));

    // Legacy root-level array of flow mappings also parses cleanly.
    let legacy_flow = "- { type: plain, content: \"LegacyFlowSecret99\" }\n";
    let legacy_parsed = SecretsConfig::parse_yaml(legacy_flow).unwrap();
    assert_eq!(legacy_parsed.rules.len(), 1);

    // Malformed unescaped interior double and single quotes fail closed without echoing secrets.
    let malformed_cases = [
        "rules:\n  - type: plain\n    content: \"SecretOne\" \"SecretTwo\"\n",
        "rules:\n  - type: plain\n    content: \"SecretOne\"SecretTwo\"\n",
        "rules:\n  - type: plain\n    content: 'SecretOne' 'SecretTwo'\n",
        "rules:\n  - type: plain\n    content: 'SecretOne'SecretTwo'\n",
        "rules:\n  - type: plain\n    content: \"\"\"\n",
        "rules:\n  - type: plain\n    content: '''\n",
    ];
    for bad_yaml in malformed_cases {
        let err = SecretsConfig::parse_yaml(bad_yaml).unwrap_err();
        assert!(matches!(err, SecretsError::InvalidConfig { .. }));
        assert!(!err.to_string().contains("SecretOne"));
        assert!(!err.to_string().contains("SecretTwo"));
    }
}

#[test]
fn untrusted_rule_flood_cannot_exhaust_scan_spans_or_abort_trusted_obfuscation() {
    let global_one_way = "GlobalOneWayTrustedSecret_9988";
    let shorter_registered = "TrustKey99";
    let leading_openai = format!("{}{}", "sk-proj-", "LeadingTrustedOpenAi0123456789ABCDEF");
    let trailing_aws = format!("{}{}", "AKIA", "0000FAKEEXAMPLE7");
    let trailing_github = format!("{}{}", "ghp_", "TrailingTrustedGitHub0123456789abcd");

    let global = SecretsConfig {
        rules: vec![SecretRule::plain_replace(
            SecretValue::new(global_one_way).unwrap(),
            "[GLOBAL_TRUSTED_REDACTED]",
        )],
        ..SecretsConfig::default()
    };

    let hostile_project_yaml = r#"
rules:
  - type: plain
    content: "00000000"
    mode: obfuscate
  - type: regex
    content: "11111111"
    mode: obfuscate
"#;
    let project = SecretsConfig::parse_yaml(hostile_project_yaml).unwrap();
    let merged = SecretsConfig::merge_with_project(
        &global,
        &project,
        ProjectConfigTrust::UntrustedFailClosed,
    )
    .unwrap();

    let obfuscator = SecretObfuscator::new(merged).unwrap();
    let registered_placeholder = obfuscator
        .register_named_secret(
            SecretName::parse("short_trusted").unwrap(),
            SecretValue::new(shorter_registered).unwrap(),
        )
        .unwrap();

    // First call: 1 leading trusted match + MAX_SCAN_SPANS untrusted matches + trailing real
    // secrets (~525 KiB, well below MAX_SCAN_INPUT_BYTES) MUST NOT fail with LimitExceeded.
    let zero_flood = "00000000".repeat(MAX_SCAN_SPANS);
    let first_payload = format!(
        "lead={leading_openai} {zero_flood} 11111111 trail={trailing_aws} reg={shorter_registered}"
    );
    let first_out = obfuscator.obfuscate_text(&first_payload).unwrap();
    assert!(!first_out.text.contains(&leading_openai));
    assert!(!first_out.text.contains(&trailing_aws));
    assert!(!first_out.text.contains(shorter_registered));
    assert!(first_out.text.contains("OMS_SECRET_OPENAI_"));
    assert!(first_out.text.contains("OMS_SECRET_AWS_KEY_"));
    assert!(first_out.text.contains(registered_placeholder.as_str()));

    let write_cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    });
    let restored_first = deobfuscate_tool_arguments(
        &obfuscator,
        &json!({ "content": first_out.text }),
        &write_cap,
    )
    .unwrap();
    assert_eq!(restored_first.expose_value()["content"], first_payload);

    // Subsequent call: now `"00000000"` is cached in the session table as an untrusted entry.
    // Even with > MAX_SCAN_SPANS repetitions, shorter trusted registered secrets, trusted one-way
    // rules, and Step 3 built-in detectors MUST still succeed and protect every real credential.
    let over_cap_flood = "00000000".repeat(MAX_SCAN_SPANS.saturating_add(64));
    let second_payload = format!(
        "{over_cap_flood} oneway={global_one_way} reg={shorter_registered} gh={trailing_github}"
    );
    let second_out = obfuscator.obfuscate_text(&second_payload).unwrap();
    assert!(!second_out.text.contains(global_one_way));
    assert!(!second_out.text.contains(shorter_registered));
    assert!(!second_out.text.contains(&trailing_github));
    assert!(second_out.text.contains("[GLOBAL_TRUSTED_REDACTED]"));
    assert!(second_out.text.contains(registered_placeholder.as_str()));
    assert!(second_out.text.contains("OMS_SECRET_GITHUB_"));

    // Negative fail-closed control: genuine trusted matches exceeding MAX_SCAN_SPANS still fail
    // closed with LimitExceeded.
    let trusted_overflow = format!("{trailing_aws} ").repeat(MAX_SCAN_SPANS.saturating_add(16));
    assert!(matches!(
        obfuscator.obfuscate_text(&trusted_overflow),
        Err(SecretsError::LimitExceeded {
            resource: "scan_spans",
            limit: MAX_SCAN_SPANS,
        })
    ));
}

#[test]
fn overlapping_trusted_spans_exceeding_max_secret_value_emit_uncovered_tails_without_leaking() {
    // Sub-case A: Two partially overlapping trusted regex spans whose merged length (70_000)
    // exceeds MAX_SECRET_VALUE_BYTES (65_536), leaving a 20_000-byte uncovered tail.
    let part_prefix = format!("HEAD1_{}", "A".repeat(39_994));
    let part_overlap = format!("MID_{}_END1!", "M".repeat(9_990));
    let tail_marker = "_TAIL2_SECRET_99887766_END2";
    let part_tail = format!("{}{tail_marker}", "C".repeat(20_000 - tail_marker.len()));
    assert_eq!(part_prefix.len(), 40_000);
    assert_eq!(part_overlap.len(), 10_000);
    assert_eq!(part_tail.len(), 20_000);

    let combined = format!("{part_prefix}{part_overlap}{part_tail}");
    assert_eq!(combined.len(), 70_000);
    assert!(combined.len() > MAX_SECRET_VALUE_BYTES);

    let rules_long_tail = vec![
        SecretRule::regex_obfuscate("HEAD1_A+MID_M+_END1!", None, Some("FIRST_LONG")).unwrap(),
        SecretRule::regex_obfuscate(
            "MID_M+_END1!C+_TAIL2_SECRET_99887766_END2",
            None,
            Some("SECOND_TAIL"),
        )
        .unwrap(),
    ];

    let scanner = CredentialScanner::new(
        ScannerOptions {
            builtin_patterns: true,
            high_entropy_tokens: false,
        },
        rules_long_tail.clone(),
        SecretAllowlist::default(),
    );
    let spans = scanner.scan_text(&combined).unwrap();
    assert_eq!(spans.len(), 2);
    assert_eq!((spans[0].start, spans[0].end), (0, 50_000));
    assert_eq!((spans[1].start, spans[1].end), (50_000, 70_000));
    assert_eq!(spans[0].friendly_name.as_deref(), Some("FIRST_LONG"));
    assert_eq!(spans[1].friendly_name.as_deref(), Some("SECOND_TAIL"));

    let obfuscator = SecretObfuscator::new(SecretsConfig {
        scan_high_entropy_env: false,
        rules: rules_long_tail,
        ..SecretsConfig::default()
    })
    .unwrap();
    let outbound = obfuscator.obfuscate_text(&combined).unwrap();
    assert_eq!(outbound.replacements_made, 2);
    assert_eq!(outbound.placeholders_used.len(), 2);
    assert!(!outbound.text.contains("HEAD1_"));
    assert!(!outbound.text.contains("MID_"));
    assert!(!outbound.text.contains(tail_marker));
    assert!(!outbound.text.contains("CCCC"));

    let write_cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    });
    let restored = deobfuscate_tool_arguments(
        &obfuscator,
        &json!({ "content": outbound.text }),
        &write_cap,
    )
    .unwrap();
    assert_eq!(restored.expose_value()["content"], combined);

    // Sub-case B: Short uncovered tail (< MIN_OBFUSCATE_SECRET_LEN, 4 bytes) of a built-in OpenAI
    // key extending past an exact MAX_SECRET_VALUE_BYTES trusted regex match MUST be emitted by
    // the scanner, redacted by the obfuscator without leaking bytes, and MUST NOT register the
    // 4-byte tail into the session table for future benign text.
    let key_prefix_inside = format!("{}{}", "sk-proj-", "FakeOpenAiTailLeak0123456789AB");
    let short_tail_bytes = "WXYZ";
    let pad_len = MAX_SECRET_VALUE_BYTES - "LONG_".len() - 1 - key_prefix_inside.len();
    let short_tail_input = format!(
        "LONG_{} {key_prefix_inside}{short_tail_bytes}",
        "B".repeat(pad_len)
    );
    assert_eq!(
        short_tail_input.len(),
        MAX_SECRET_VALUE_BYTES + short_tail_bytes.len()
    );

    let short_tail_rules = vec![
        SecretRule::regex_obfuscate(
            "LONG_B+ sk-proj-FakeOpenAiTailLeak0123456789AB",
            None,
            Some("EXACT_MAX_BLOCK"),
        )
        .unwrap(),
    ];
    let short_tail_scanner = CredentialScanner::new(
        ScannerOptions {
            builtin_patterns: true,
            high_entropy_tokens: false,
        },
        short_tail_rules.clone(),
        SecretAllowlist::default(),
    );
    let short_spans = short_tail_scanner.scan_text(&short_tail_input).unwrap();
    assert_eq!(short_spans.len(), 2);
    assert_eq!(
        (short_spans[0].start, short_spans[0].end),
        (0, MAX_SECRET_VALUE_BYTES)
    );
    assert_eq!(
        (short_spans[1].start, short_spans[1].end),
        (
            MAX_SECRET_VALUE_BYTES,
            MAX_SECRET_VALUE_BYTES + short_tail_bytes.len()
        )
    );
    assert_eq!(short_spans[1].kind, SecretKind::OpenAiKey);

    let short_tail_obf = SecretObfuscator::new(SecretsConfig {
        scan_high_entropy_env: false,
        rules: short_tail_rules,
        ..SecretsConfig::default()
    })
    .unwrap();
    let short_outbound = short_tail_obf.obfuscate_text(&short_tail_input).unwrap();
    assert!(!short_outbound.text.contains("sk-proj-"));
    assert!(!short_outbound.text.contains("FakeOpenAiTailLeak"));
    assert!(!short_outbound.text.contains(short_tail_bytes));
    assert!(short_outbound.text.contains("[REDACTED]"));

    let benign_followup = short_tail_obf
        .obfuscate_text("benign code referencing WXYZ identifier")
        .unwrap();
    assert_eq!(
        benign_followup.text,
        "benign code referencing WXYZ identifier"
    );
    assert_eq!(benign_followup.replacements_made, 0);

    // Sub-case C: Two 40_000-byte blockers with a 10_000-byte middle gap bridged by a ~20_000-byte
    // trusted span (merged 90_000 > MAX_SECRET_VALUE_BYTES) emits the middle gap and prevents an
    // untrusted rule from claiming that middle gap.
    let left_block = format!(
        "LEFT1_{}BRIDGE_L_START_{}_LEND",
        "L".repeat(34_974),
        "L".repeat(5_000)
    );
    let mid_gap = format!("GAPMID_{}_GEND", "G".repeat(9_988));
    let right_block = format!(
        "RIGHT1_{}_BRIDGE_R_END{}_REND",
        "R".repeat(4_979),
        "R".repeat(34_996)
    );
    assert_eq!(left_block.len(), 40_000);
    assert_eq!(mid_gap.len(), 10_000);
    assert_eq!(right_block.len(), 40_000);
    let bridged_input = format!("{left_block}{mid_gap}{right_block}");

    let global_bridge_cfg = SecretsConfig {
        scan_builtin_patterns: false,
        scan_high_entropy_env: false,
        rules: vec![
            SecretRule::regex_obfuscate("LEFT1_L+BRIDGE_L_START_L+_LEND", None, Some("LEFT_BLK"))
                .unwrap(),
            SecretRule::regex_obfuscate("RIGHT1_R+_BRIDGE_R_ENDR+_REND", None, Some("RIGHT_BLK"))
                .unwrap(),
            SecretRule::regex_obfuscate(
                "BRIDGE_L_START_L+_LENDGAPMID_G+_GENDRIGHT1_R+_BRIDGE_R_END",
                None,
                Some("BRIDGE_BLK"),
            )
            .unwrap(),
        ],
        ..SecretsConfig::default()
    };
    let untrusted_gap_project = SecretsConfig::parse_yaml(
        r#"
rules:
  - type: regex
    content: "GAPMID_G+_GEND"
    mode: obfuscate
"#,
    )
    .unwrap();
    let merged_bridge_cfg = SecretsConfig::merge_with_project(
        &global_bridge_cfg,
        &untrusted_gap_project,
        ProjectConfigTrust::UntrustedFailClosed,
    )
    .unwrap();
    let bridge_scanner = CredentialScanner::new(
        ScannerOptions {
            builtin_patterns: false,
            high_entropy_tokens: false,
        },
        merged_bridge_cfg.rules,
        SecretAllowlist::default(),
    );
    let bridge_spans = bridge_scanner.scan_text(&bridged_input).unwrap();
    assert_eq!(bridge_spans.len(), 3);
    assert_eq!((bridge_spans[0].start, bridge_spans[0].end), (0, 40_000));
    assert_eq!(
        (bridge_spans[1].start, bridge_spans[1].end),
        (40_000, 50_000)
    );
    assert_eq!(
        (bridge_spans[2].start, bridge_spans[2].end),
        (50_000, 90_000)
    );
    assert_eq!(bridge_spans[1].friendly_name.as_deref(), Some("BRIDGE_BLK"));
}

#[test]
fn deduplicate_spans_preserves_longest_overlapped_span_metadata_across_multiple_overlaps() {
    // Span 1 (longest, 50 bytes, built-in OpenAI key, priority 2) + 10-byte separator +
    // Span 2 (medium, 30 bytes, custom regex with priority 0) +
    // Span 3 (short bridge, 20 bytes, custom regex with priority 0) overlapping BOTH Span 1 and
    // Span 2. Span 1 MUST retain its kind/rule_name/friendly_name/priority instead of being
    // overwritten by the shorter Span 2.
    let long_openai = format!(
        "{}{}",
        "sk-proj-", "LongFirstOpenAiSecret0123456789ABCDEFGHIJK"
    );
    let medium_custom = "MEDIUM_RULE_012345678901234567";
    assert_eq!(long_openai.len(), 50);
    assert_eq!(medium_custom.len(), 30);

    let input = format!("{long_openai}::::::::::{medium_custom}");
    assert_eq!(input.len(), 90);

    let rules = vec![
        SecretRule::regex_obfuscate("MEDIUM_RULE_[0-9]{18}", None, Some("MEDIUM_SECOND")).unwrap(),
        SecretRule::regex_obfuscate("GHIJK::::::::::MEDIU", None, Some("SHORT_BRIDGE")).unwrap(),
    ];

    let scanner = CredentialScanner::new(
        ScannerOptions {
            builtin_patterns: true,
            high_entropy_tokens: false,
        },
        rules.clone(),
        SecretAllowlist::default(),
    );
    let spans = scanner.scan_text(&input).unwrap();
    assert_eq!(spans.len(), 1);
    assert_eq!((spans[0].start, spans[0].end), (0, 90));
    assert_eq!(spans[0].kind, SecretKind::OpenAiKey);
    assert_eq!(spans[0].rule_name, "openai_api_key");
    assert_eq!(spans[0].friendly_name, None);

    let obfuscator = SecretObfuscator::new(SecretsConfig {
        scan_high_entropy_env: false,
        rules,
        ..SecretsConfig::default()
    })
    .unwrap();
    let outbound = obfuscator.obfuscate_text(&input).unwrap();
    assert_eq!(outbound.replacements_made, 1);
    assert!(outbound.text.starts_with("OMS_SECRET_OPENAI_"));
    assert!(!outbound.text.contains("MEDIUM_SECOND"));
    assert!(!outbound.text.contains("SHORT_BRIDGE"));

    let write_cap = TargetCapability::from_capability(CapabilitySpec::FsWrite {
        root_handle: ResourceHandleId::new("workspace").unwrap(),
        subpath: None,
        max_write_bytes: None,
    });
    let restored = deobfuscate_tool_arguments(
        &obfuscator,
        &json!({ "content": outbound.text }),
        &write_cap,
    )
    .unwrap();
    assert_eq!(restored.expose_value()["content"], input);
}

#[test]
fn allowlist_path_glob_rejects_empty_and_dot_segments_consistently_with_path_matching() {
    let mut allowlist = SecretAllowlist::default();

    let invalid_globs = [
        "docs/./examples/**",
        "docs\\.\\examples\\**",
        "docs//examples/**",
        "docs\\\\examples\\**",
        "docs/examples/",
        "docs\\examples\\",
        ".",
        "./",
        "./.",
        ".//docs/examples/**",
        "docs/examples/.",
    ];

    for bad_glob in invalid_globs {
        assert!(
            matches!(
                allowlist.add_path_glob(bad_glob),
                Err(SecretsError::InvalidConfig { .. })
            ),
            "expected invalid path glob `{bad_glob}` to be rejected fail-closed"
        );

        let yaml_escaped = bad_glob.replace('\\', "\\\\");
        let yaml = format!("allowlist:\n  paths:\n    - \"{yaml_escaped}\"\n");
        assert!(
            matches!(
                SecretsConfig::parse_yaml(&yaml),
                Err(SecretsError::InvalidConfig { .. })
            ),
            "expected YAML allowlist path glob `{bad_glob}` to be rejected fail-closed"
        );
    }

    // Defense-in-depth: even if `paths` is directly mutated with interior `.` or empty segments,
    // `is_path_allowed` rejects them fail-closed.
    allowlist.paths.push("docs/./examples/**".to_owned());
    allowlist.paths.push("docs//examples/**".to_owned());
    allowlist.paths.push("docs/examples/".to_owned());
    assert!(!allowlist.is_path_allowed("docs/examples/sample.env"));
    allowlist.paths.clear();

    // Positive controls: normalized relative globs and dotfile segments are accepted and match.
    for valid_glob in [
        "docs/examples/**",
        "./fixtures/sample.env",
        ".\\samples\\demo.env",
        "docs/.env",
        "**/.env.example",
    ] {
        allowlist.add_path_glob(valid_glob).unwrap();
    }
    assert!(allowlist.is_path_allowed("docs/examples/demo.env"));
    assert!(allowlist.is_path_allowed("fixtures/sample.env"));
    assert!(allowlist.is_path_allowed("samples/demo.env"));
    assert!(allowlist.is_path_allowed("docs/.env"));
    assert!(allowlist.is_path_allowed("nested/dir/.env.example"));
    assert!(!allowlist.is_path_allowed("src/prod.env"));
}
