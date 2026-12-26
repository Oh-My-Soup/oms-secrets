//! High-precision Shannon entropy and shape heuristics for detecting generic secrets without
//! flagging ordinary source code identifiers, file paths, UUIDs, or hex digests.

use crate::types::{PLACEHOLDER_PREFIX, SecretPlaceholder};

/// Minimum length of a standalone high-entropy credential candidate.
pub const MIN_HIGH_ENTROPY_LEN: usize = 20;

/// Maximum length of a standalone high-entropy credential candidate.
pub const MAX_HIGH_ENTROPY_LEN: usize = 512;

/// Minimum Shannon entropy (bits per byte) required for generic high-entropy detection.
pub const MIN_SHANNON_ENTROPY: f64 = 3.6;

/// Compute the Shannon entropy (bits per byte) of an ASCII byte slice up to
/// [`MAX_HIGH_ENTROPY_LEN`] bytes.
#[must_use]
pub fn shannon_entropy(text: &str) -> f64 {
    let bytes = text.as_bytes();
    if bytes.is_empty() {
        return 0.0;
    }
    let capped_len = bytes.len().min(usize::from(u16::MAX));
    let Some(capped_slice) = bytes.get(..capped_len) else {
        return 0.0;
    };
    let Ok(total_u16) = u16::try_from(capped_slice.len()) else {
        return 0.0;
    };
    let total = f64::from(total_u16);
    let mut counts = [0_u16; 256];
    for &byte in capped_slice {
        if let Some(slot) = counts.get_mut(usize::from(byte)) {
            *slot = slot.saturating_add(1);
        }
    }
    let mut entropy = 0.0_f64;
    for count in counts {
        if count == 0 {
            continue;
        }
        let probability = f64::from(count) / total;
        entropy -= probability * probability.log2();
    }
    entropy
}

/// Returns `true` if `candidate` looks like an opaque generated high-entropy credential rather
/// than an ordinary identifier, URL, file path, UUID, hex digest, or OMS placeholder.
#[must_use]
pub fn is_high_entropy_secret(candidate: &str) -> bool {
    let trimmed = candidate.trim();
    let len = trimmed.len();
    if !(MIN_HIGH_ENTROPY_LEN..=MAX_HIGH_ENTROPY_LEN).contains(&len) {
        return false;
    }
    if !trimmed.bytes().all(|byte| (0x21..=0x7E).contains(&byte)) {
        return false;
    }
    if is_known_non_secret_shape(trimmed) {
        return false;
    }

    let has_lower = trimmed.bytes().any(|byte| byte.is_ascii_lowercase());
    let has_upper = trimmed.bytes().any(|byte| byte.is_ascii_uppercase());
    let has_digit = trimmed.bytes().any(|byte| byte.is_ascii_digit());
    let has_symbol = trimmed.bytes().any(|byte| !byte.is_ascii_alphanumeric());

    let class_count = u8::from(has_lower)
        .saturating_add(u8::from(has_upper))
        .saturating_add(u8::from(has_digit))
        .saturating_add(u8::from(has_symbol));

    if class_count < 3 && !(len >= 32 && has_digit && (has_lower || has_upper)) {
        return false;
    }

    shannon_entropy(trimmed) >= MIN_SHANNON_ENTROPY
}

fn is_known_non_secret_shape(value: &str) -> bool {
    // Already an OMS reversible placeholder or `@s:` reference.
    if value.starts_with(PLACEHOLDER_PREFIX) && SecretPlaceholder::parse(value).is_ok() {
        return true;
    }
    if value.starts_with("@s:") {
        return true;
    }
    if value.starts_with("$$") && value.ends_with("$$") {
        return true;
    }
    // URLs and relative/Windows paths.
    if value.contains("://")
        || value.starts_with("./")
        || value.starts_with("../")
        || value.starts_with("~/")
        || value.starts_with('/')
    {
        return true;
    }
    if looks_like_windows_drive_path(value) || looks_like_email(value) || looks_like_uuid(value) {
        return true;
    }
    // Common filesystem path with multiple segments (unless base64 with `=` padding).
    if value.contains('/') && !value.ends_with('=') && !looks_like_base64_secret(value) {
        return true;
    }
    if value.contains('\\') {
        return true;
    }
    // Standard 32/40/64-char hex checksum digests (MD5, SHA-1, SHA-256).
    if is_hex_digest(value) {
        return true;
    }
    // Readable snake_case, kebab-case, camelCase, or dotted identifiers/filenames.
    let without_at = value.strip_prefix('@').unwrap_or(value);
    is_readable_identifier_or_filename(without_at)
}

fn looks_like_windows_drive_path(value: &str) -> bool {
    let bytes = value.as_bytes();
    matches!(
        (bytes.first(), bytes.get(1), bytes.get(2)),
        (Some(drive), Some(b':'), Some(b'\\' | b'/')) if drive.is_ascii_alphabetic()
    )
}

fn looks_like_email(value: &str) -> bool {
    let Some((local, domain)) = value.split_once('@') else {
        return false;
    };
    !local.is_empty() && !domain.is_empty() && !domain.contains('@') && domain.contains('.')
}

fn looks_like_uuid(value: &str) -> bool {
    if value.len() != 36 {
        return false;
    }
    let bytes = value.as_bytes();
    for (index, &byte) in bytes.iter().enumerate() {
        let expect_dash = matches!(index, 8 | 13 | 18 | 23);
        if expect_dash {
            if byte != b'-' {
                return false;
            }
        } else if !byte.is_ascii_hexdigit() {
            return false;
        }
    }
    true
}

fn is_hex_digest(value: &str) -> bool {
    matches!(value.len(), 32 | 40 | 64) && value.bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn looks_like_base64_secret(value: &str) -> bool {
    value.len() >= 32
        && value
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'+' | b'/' | b'='))
        && value.bytes().any(|byte| byte.is_ascii_uppercase())
        && value.bytes().any(|byte| byte.is_ascii_lowercase())
        && value.bytes().any(|byte| byte.is_ascii_digit())
}

fn is_readable_identifier_or_filename(value: &str) -> bool {
    // Strip an optional short file extension (`.rs`, `.json`, `.mp4`, etc.).
    let stem = match value.rsplit_once('.') {
        Some((prefix, ext))
            if !prefix.is_empty()
                && (1..=5).contains(&ext.len())
                && ext.bytes().all(|byte| byte.is_ascii_alphanumeric()) =>
        {
            if is_hex_digest(prefix) {
                return true;
            }
            prefix
        }
        _ => value,
    };

    let mut has_lowercase_word = false;
    let mut segment_count = 0_usize;
    for segment in stem.split(|ch: char| {
        matches!(
            ch,
            '-' | '_' | '.' | ',' | '(' | ')' | '<' | '>' | '[' | ']' | '{' | '}' | '&' | ':'
        )
    }) {
        if segment.is_empty() {
            continue;
        }
        segment_count = segment_count.saturating_add(1);
        if !is_readable_name_segment(segment) {
            return false;
        }
        if contains_three_consecutive_lowercase(segment) {
            has_lowercase_word = true;
        }
    }
    segment_count > 0 && has_lowercase_word
}

fn is_readable_name_segment(segment: &str) -> bool {
    // Pure digits or media/arch tag like `1080p`.
    if segment.bytes().all(|byte| byte.is_ascii_digit()) {
        return true;
    }
    let letters_prefix_len = segment.bytes().take_while(u8::is_ascii_alphabetic).count();
    let Some(letters) = segment.get(..letters_prefix_len) else {
        return false;
    };
    let Some(trailing) = segment.get(letters_prefix_len..) else {
        return false;
    };
    if letters.is_empty() || !trailing.bytes().all(|byte| byte.is_ascii_digit()) {
        return false;
    }
    let all_lower = letters.bytes().all(|byte| byte.is_ascii_lowercase());
    let all_upper = letters.bytes().all(|byte| byte.is_ascii_uppercase());
    all_lower || all_upper || letters.len() >= 4
}

fn contains_three_consecutive_lowercase(segment: &str) -> bool {
    let mut run = 0_usize;
    for byte in segment.bytes() {
        if byte.is_ascii_lowercase() {
            run = run.saturating_add(1);
            if run >= 3 {
                return true;
            }
        } else {
            run = 0;
        }
    }
    false
}
