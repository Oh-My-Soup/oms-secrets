//! Built-in high-precision vendor credential patterns using guaranteed linear-time regexes.

use std::sync::OnceLock;

use regex::{Regex, RegexBuilder};

use crate::{config::MAX_RULE_REGEX_SIZE_BYTES, error::SecretsError, types::SecretKind};

/// A single compiled built-in credential detector rule.
pub(crate) struct BuiltinPattern {
    pub(crate) name: &'static str,
    pub(crate) kind: SecretKind,
    pub(crate) priority: u8,
    /// Optional 1-based capture group holding the secret bytes; `None` uses the whole match.
    pub(crate) capture_group: Option<usize>,
    /// Whether the matched span must be bounded on both sides by non-identifier characters
    /// (`[^A-Za-z0-9_-]`).
    pub(crate) require_token_boundaries: bool,
    /// Fast literal substring gate: at least one must appear in text before running the regex.
    pub(crate) literal_prefixes: &'static [&'static str],
    /// Whether literal prefix matching is ASCII case-insensitive.
    pub(crate) case_insensitive_prefixes: bool,
    pub(crate) regex: Regex,
}

struct PatternSpec {
    name: &'static str,
    kind: SecretKind,
    priority: u8,
    pattern: &'static str,
    capture_group: Option<usize>,
    require_token_boundaries: bool,
    literal_prefixes: &'static [&'static str],
    case_insensitive_prefixes: bool,
}

/// Ordered vendor-prefix and structured credential detectors.
///
/// Lower `priority` wins during overlap resolution (so `AnthropicKey` beats generic `OpenAiKey`,
/// and `PrivateKey` beats inner base64 substrings).
const BUILTIN_SPECS: &[PatternSpec] = &[
    PatternSpec {
        name: "pem_private_key",
        kind: SecretKind::PrivateKey,
        priority: 0,
        pattern: r"(?s)-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----.+?-----END [A-Z0-9 ]*PRIVATE KEY-----",
        capture_group: None,
        require_token_boundaries: false,
        literal_prefixes: &["-----BEGIN "],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "anthropic_api_key",
        kind: SecretKind::AnthropicKey,
        priority: 1,
        pattern: r"sk-ant-(?:api|oat|ort)[0-9]{0,2}-[A-Za-z0-9_-]{20,}|sk-ant-[A-Za-z0-9_-]{20,}",
        capture_group: None,
        require_token_boundaries: true,
        literal_prefixes: &["sk-ant-"],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "github_fine_grained_pat",
        kind: SecretKind::GitHubToken,
        priority: 1,
        pattern: r"github_pat_[A-Za-z0-9_]{22,}",
        capture_group: None,
        require_token_boundaries: true,
        literal_prefixes: &["github_pat_"],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "github_classic_token",
        kind: SecretKind::GitHubToken,
        priority: 1,
        pattern: r"gh[opusr]_[A-Za-z0-9]{20,}",
        capture_group: None,
        require_token_boundaries: true,
        literal_prefixes: &["ghp_", "gho_", "ghu_", "ghs_", "ghr_"],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "gitlab_pat",
        kind: SecretKind::GitLabToken,
        priority: 1,
        pattern: r"glpat-[A-Za-z0-9_-]{20,}",
        capture_group: None,
        require_token_boundaries: true,
        literal_prefixes: &["glpat-"],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "aws_access_key_id",
        kind: SecretKind::AwsAccessKey,
        priority: 1,
        pattern: r"(?:AKIA|ASIA)[A-Z0-9]{16}",
        capture_group: None,
        require_token_boundaries: true,
        literal_prefixes: &["AKIA", "ASIA"],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "aws_secret_access_key",
        kind: SecretKind::AwsSecretKey,
        priority: 2,
        pattern: r"(?i)\baws[_-]?secret[_-]?(?:access[_-]?)?key\b\s*[:=]\s*['\x22]?([A-Za-z0-9/+=]{40})['\x22]?",
        capture_group: Some(1),
        require_token_boundaries: false,
        literal_prefixes: &["aws"],
        case_insensitive_prefixes: true,
    },
    PatternSpec {
        name: "google_api_key",
        kind: SecretKind::GoogleApiKey,
        priority: 1,
        pattern: r"AIza[A-Za-z0-9_-]{30,}",
        capture_group: None,
        require_token_boundaries: true,
        literal_prefixes: &["AIza"],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "stripe_secret_key",
        kind: SecretKind::StripeKey,
        priority: 1,
        pattern: r"(?:sk|rk)_(?:live|test)_[A-Za-z0-9]{20,}",
        capture_group: None,
        require_token_boundaries: true,
        literal_prefixes: &["sk_live_", "sk_test_", "rk_live_", "rk_test_"],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "stripe_webhook_secret",
        kind: SecretKind::StripeWebhook,
        priority: 1,
        pattern: r"whsec_[A-Za-z0-9]{20,}",
        capture_group: None,
        require_token_boundaries: true,
        literal_prefixes: &["whsec_"],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "slack_token",
        kind: SecretKind::SlackToken,
        priority: 1,
        pattern: r"xox[abprs]-[A-Za-z0-9-]{10,}",
        capture_group: None,
        require_token_boundaries: true,
        literal_prefixes: &["xoxa-", "xoxb-", "xoxp-", "xoxr-", "xoxs-"],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "npm_token",
        kind: SecretKind::NpmToken,
        priority: 1,
        pattern: r"npm_[A-Za-z0-9]{24,}",
        capture_group: None,
        require_token_boundaries: true,
        literal_prefixes: &["npm_"],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "huggingface_token",
        kind: SecretKind::HuggingFaceToken,
        priority: 1,
        pattern: r"hf_[A-Za-z0-9]{24,}",
        capture_group: None,
        require_token_boundaries: true,
        literal_prefixes: &["hf_"],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "sendgrid_api_key",
        kind: SecretKind::SendGridKey,
        priority: 1,
        pattern: r"SG\.[A-Za-z0-9_-]{22}\.[A-Za-z0-9_-]{43}",
        capture_group: None,
        require_token_boundaries: true,
        literal_prefixes: &["SG."],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "openai_api_key",
        kind: SecretKind::OpenAiKey,
        priority: 2,
        pattern: r"sk-(?:proj|svcacct|admin|test)-[A-Za-z0-9_-]{20,}|sk-[A-Za-z0-9_-]{24,}",
        capture_group: None,
        require_token_boundaries: true,
        literal_prefixes: &["sk-"],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "jwt_token",
        kind: SecretKind::Jwt,
        priority: 2,
        pattern: r"eyJ[A-Za-z0-9_-]{10,}\.eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}",
        capture_group: None,
        require_token_boundaries: true,
        literal_prefixes: &["eyJ"],
        case_insensitive_prefixes: false,
    },
    PatternSpec {
        name: "bearer_token",
        kind: SecretKind::BearerToken,
        priority: 3,
        pattern: r"(?i)\bBearer[ \t]+([A-Za-z0-9._~+/=-]{20,})",
        capture_group: Some(1),
        require_token_boundaries: true,
        literal_prefixes: &["bearer"],
        case_insensitive_prefixes: true,
    },
    PatternSpec {
        name: "connection_url_password",
        kind: SecretKind::UrlPassword,
        priority: 3,
        pattern: r"(?i)[a-z][a-z0-9+.-]*://[^/:@?#\s'\x22,}\])>;]+:([^/@?#\s'\x22,}\])>;]{8,})@",
        capture_group: Some(1),
        require_token_boundaries: false,
        literal_prefixes: &["://"],
        case_insensitive_prefixes: false,
    },
];

static COMPILED_BUILTIN_PATTERNS: OnceLock<Result<Vec<BuiltinPattern>, String>> = OnceLock::new();

/// Return the lazily compiled built-in credential patterns without panicking.
pub(crate) fn builtin_patterns() -> Result<&'static [BuiltinPattern], SecretsError> {
    let cached = COMPILED_BUILTIN_PATTERNS.get_or_init(|| {
        let mut compiled = Vec::with_capacity(BUILTIN_SPECS.len());
        for spec in BUILTIN_SPECS {
            let regex = RegexBuilder::new(spec.pattern)
                .size_limit(MAX_RULE_REGEX_SIZE_BYTES)
                .dfa_size_limit(MAX_RULE_REGEX_SIZE_BYTES)
                .build()
                .map_err(|error| format!("failed to compile builtin `{}`: {error}", spec.name))?;
            compiled.push(BuiltinPattern {
                name: spec.name,
                kind: spec.kind,
                priority: spec.priority,
                capture_group: spec.capture_group,
                require_token_boundaries: spec.require_token_boundaries,
                literal_prefixes: spec.literal_prefixes,
                case_insensitive_prefixes: spec.case_insensitive_prefixes,
                regex,
            });
        }
        Ok(compiled)
    });
    match cached {
        Ok(patterns) => Ok(patterns.as_slice()),
        Err(reason) => Err(SecretsError::InvalidRule {
            reason: reason.clone(),
        }),
    }
}

/// Fast pre-check determining whether `text` contains at least one literal prefix of `pattern`.
pub(crate) fn matches_literal_gate(
    text: &str,
    text_lower: Option<&str>,
    pattern: &BuiltinPattern,
) -> bool {
    if pattern.literal_prefixes.is_empty() {
        return true;
    }
    if pattern.case_insensitive_prefixes {
        let haystack = text_lower.unwrap_or(text);
        pattern
            .literal_prefixes
            .iter()
            .any(|prefix| haystack.contains(prefix))
    } else {
        pattern
            .literal_prefixes
            .iter()
            .any(|prefix| text.contains(prefix))
    }
}

/// Verify that `start..end` inside `text` is not glued directly to an ASCII identifier character
/// (`[A-Za-z0-9_-]`) on either side.
#[must_use]
pub(crate) fn has_token_boundaries(text: &str, start: usize, end: usize) -> bool {
    let bytes = text.as_bytes();
    let left_ok = start == 0
        || bytes
            .get(start.saturating_sub(1))
            .is_none_or(|byte| !is_token_boundary_char(*byte));
    let right_ok = bytes
        .get(end)
        .is_none_or(|byte| !is_token_boundary_char(*byte));
    left_ok && right_ok
}

const fn is_token_boundary_char(byte: u8) -> bool {
    byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'-')
}
