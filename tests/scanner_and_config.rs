//! Integration tests for built-in credential regex/entropy/env scanners and `.oms/secrets.yml`
//! declarative rules and allowlists.

use std::fs;

use oms_platform_fs_safe::ConfinedRoot;
use oms_secrets::{
    CredentialScanner, ProjectConfigTrust, SecretAllowlist, SecretKind, SecretObfuscator,
    SecretsConfig, SecretsMode, collect_env_secrets_from, is_high_entropy_secret,
    is_unsafe_secret_name,
};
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
    use oms_contracts::{CapabilitySpec, ResourceHandleId};
    use oms_secrets::{TargetCapability, deobfuscate_tool_arguments};
    use serde_json::json;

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
