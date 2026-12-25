//! Integration tests for built-in credential regex/entropy/env scanners and `.oms/secrets.yml`
//! declarative rules and allowlists.

use std::fs;

use oms_contracts::{CapabilitySpec, ResourceHandleId};
use oms_platform_fs_safe::ConfinedRoot;
use oms_secrets::{
    CredentialScanner, MAX_SCAN_SPANS, ProjectConfigTrust, RuleAction, SecretAllowlist, SecretKind,
    SecretObfuscator, SecretRule, SecretValue, SecretsConfig, SecretsError, SecretsMode,
    TargetCapability, collect_env_secrets_from, deobfuscate_tool_arguments, is_high_entropy_secret,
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
