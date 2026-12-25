//! `@s:<name>` reference parser and session placeholder resolver (`[P1-26]`, `R19`, `CS-54`).
//!
//! Recognizes explicit `@s:<name>` secret references at token boundaries (never matching inside
//! email addresses like `alice@s:example.com`), validates canonical [`SecretName`] identifiers,
//! and resolves them into deterministic session `OMS_SECRET_<KIND>_<16hex>` placeholders via
//! [`UserSecretStore`] and [`SecretObfuscator`].

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::{
    error::SecretsError,
    obfuscator::SecretObfuscator,
    store::UserSecretStore,
    types::{MAX_SCAN_INPUT_BYTES, MAX_SECRET_NAME_LEN, SecretName, SecretPlaceholder},
};

/// Maximum number of `@s:<name>` references parsed from a single input string (`CS-37`).
pub const MAX_REFERENCES_PER_INPUT: usize = 256;

/// Canonical reference prefix for user-named secrets.
pub const SECRET_REFERENCE_PREFIX: &str = "@s:";

/// One validated `@s:<name>` occurrence inside an input string.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SecretReferenceSpan {
    /// Canonical secret name parsed from `@s:<name>`.
    pub name: SecretName,
    /// Inclusive UTF-8 byte offset of `@`.
    pub start: usize,
    /// Exclusive UTF-8 byte offset immediately following `<name>`.
    pub end: usize,
}

/// Policy controlling how [`resolve_references_to_placeholders`] behaves when a `@s:<name>`
/// reference is absent from [`UserSecretStore`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum UnresolvedReferencePolicy {
    /// Fail closed with [`SecretsError::SecretNotFound`] (default, `CS-34`).
    #[default]
    FailClosed,
    /// Leave unknown `@s:<name>` references untouched and report them in `unresolved`.
    LeaveUnchanged,
}

/// Result of resolving `@s:<name>` references into model-safe session placeholders.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ResolvedSecretReferences {
    /// Rewritten text where every resolved `@s:<name>` has been replaced by its deterministic
    /// `OMS_SECRET_<KIND>_<16hex>` placeholder.
    pub text: String,
    /// Mapping of resolved secret names to their session placeholders (never raw values).
    pub resolved: BTreeMap<SecretName, SecretPlaceholder>,
    /// Secret names referenced in the input that were not found (only populated under
    /// [`UnresolvedReferencePolicy::LeaveUnchanged`]).
    pub unresolved: Vec<SecretName>,
}

/// Parse all valid `@s:<name>` reference spans from `text`.
///
/// Enforces token-start boundaries so email addresses such as `user@s:domain.test` are ignored,
/// and trims trailing sentence punctuation (e.g. `@s:api_key.` -> `api_key`) while preserving
/// interior dots (e.g. `@s:prod.api.key`).
pub fn parse_secret_references(text: &str) -> Result<Vec<SecretReferenceSpan>, SecretsError> {
    if text.len() > MAX_SCAN_INPUT_BYTES {
        return Err(SecretsError::LimitExceeded {
            resource: "scan_input_bytes",
            limit: MAX_SCAN_INPUT_BYTES,
        });
    }
    if !text.contains(SECRET_REFERENCE_PREFIX) {
        return Ok(Vec::new());
    }

    let bytes = text.as_bytes();
    let mut spans = Vec::new();
    let mut search_from = 0_usize;

    while let Some(tail) = text.get(search_from..) {
        let Some(rel) = tail.find(SECRET_REFERENCE_PREFIX) else {
            break;
        };
        let start = search_from.saturating_add(rel);
        let name_start = start.saturating_add(SECRET_REFERENCE_PREFIX.len());

        // Require a valid left boundary before `@` so email-like strings are not misparsed.
        let left_ok = start == 0
            || bytes
                .get(start.saturating_sub(1))
                .is_none_or(|byte| is_reference_left_boundary(*byte));
        if !left_ok {
            search_from = name_start;
            continue;
        }

        let mut scan = name_start;
        let max_end = name_start
            .saturating_add(MAX_SECRET_NAME_LEN)
            .min(bytes.len());
        while scan < max_end {
            let Some(&byte) = bytes.get(scan) else {
                break;
            };
            if is_reference_name_byte(byte) {
                scan = scan.saturating_add(1);
            } else {
                break;
            }
        }

        // Trim trailing `.` so prose like `"Use @s:openai_key."` parses `openai_key`.
        while scan > name_start && bytes.get(scan.saturating_sub(1)) == Some(&b'.') {
            scan = scan.saturating_sub(1);
        }

        // Verify the name did not get truncated mid-identifier by MAX_SECRET_NAME_LEN.
        let truncated_mid_ident = scan == name_start.saturating_add(MAX_SECRET_NAME_LEN)
            && bytes
                .get(scan)
                .is_some_and(|byte| is_reference_name_byte(*byte));

        if scan > name_start && !truncated_mid_ident {
            if let Some(raw_name) = text.get(name_start..scan) {
                if let Ok(name) = SecretName::parse(raw_name) {
                    if spans.len() >= MAX_REFERENCES_PER_INPUT {
                        return Err(SecretsError::LimitExceeded {
                            resource: "secret_references_per_input",
                            limit: MAX_REFERENCES_PER_INPUT,
                        });
                    }
                    spans.push(SecretReferenceSpan {
                        name,
                        start,
                        end: scan,
                    });
                    search_from = scan;
                    continue;
                }
            }
        }
        search_from = name_start;
    }

    Ok(spans)
}

/// Extract the deduplicated list of [`SecretName`]s referenced as `@s:<name>` in `text`, in order
/// of first appearance.
pub fn extract_unique_secret_names(text: &str) -> Result<Vec<SecretName>, SecretsError> {
    let spans = parse_secret_references(text)?;
    let mut unique = Vec::new();
    for span in spans {
        if !unique.contains(&span.name) {
            unique.push(span.name);
        }
    }
    Ok(unique)
}

/// Resolve all `@s:<name>` references in `text` against `store`, registering each secret into
/// `obfuscator` and replacing `@s:<name>` with its deterministic `OMS_SECRET_...` placeholder so
/// the raw secret never reaches the model (`R19`, `CS-54`).
pub fn resolve_references_to_placeholders(
    text: &str,
    store: &UserSecretStore,
    obfuscator: &SecretObfuscator,
    policy: UnresolvedReferencePolicy,
) -> Result<ResolvedSecretReferences, SecretsError> {
    let spans = parse_secret_references(text)?;
    if spans.is_empty() {
        return Ok(ResolvedSecretReferences {
            text: text.to_owned(),
            resolved: BTreeMap::new(),
            unresolved: Vec::new(),
        });
    }

    let mut resolved: BTreeMap<SecretName, SecretPlaceholder> = BTreeMap::new();
    let mut unresolved: Vec<SecretName> = Vec::new();

    for span in &spans {
        if resolved.contains_key(&span.name) || unresolved.contains(&span.name) {
            continue;
        }
        // Prefer an already-active session placeholder before decrypting from the vault.
        if let Some(existing) = obfuscator.lookup_named_placeholder(&span.name) {
            resolved.insert(span.name.clone(), existing);
            continue;
        }
        match store.register_in_obfuscator(&span.name, obfuscator) {
            Ok(placeholder) => {
                resolved.insert(span.name.clone(), placeholder);
            }
            Err(SecretsError::SecretNotFound { name }) => match policy {
                UnresolvedReferencePolicy::FailClosed => {
                    return Err(SecretsError::SecretNotFound { name });
                }
                UnresolvedReferencePolicy::LeaveUnchanged => {
                    unresolved.push(name);
                }
            },
            Err(other) => return Err(other),
        }
    }

    let mut rewritten = String::with_capacity(text.len());
    let mut cursor = 0_usize;
    for span in &spans {
        if let Some(prefix) = text.get(cursor..span.start) {
            rewritten.push_str(prefix);
        }
        if let Some(placeholder) = resolved.get(&span.name) {
            rewritten.push_str(placeholder.as_str());
        } else if let Some(original) = text.get(span.start..span.end) {
            rewritten.push_str(original);
        }
        cursor = span.end;
    }
    if let Some(tail) = text.get(cursor..) {
        rewritten.push_str(tail);
    }

    Ok(ResolvedSecretReferences {
        text: rewritten,
        resolved,
        unresolved,
    })
}

const fn is_reference_left_boundary(byte: u8) -> bool {
    byte.is_ascii_whitespace()
        || matches!(
            byte,
            b'(' | b'[' | b'{' | b'"' | b'\'' | b'=' | b':' | b',' | b';' | b'<' | b'`'
        )
}

const fn is_reference_name_byte(byte: u8) -> bool {
    byte.is_ascii_lowercase() || byte.is_ascii_digit() || matches!(byte, b'.' | b'_' | b'-')
}
