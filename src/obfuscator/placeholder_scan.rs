//! Linear-time non-greedy `OMS_SECRET_<KIND>_<16hex>` placeholder scanner.
//!
//! Enumerates every syntactically valid candidate ending at each `OMS_SECRET_` prefix position so
//! literal `OMS_SECRET_<PREFIX>_` strings before an active placeholder or all-digit hex suffixes
//! followed by `_<16hex>` can never hide active session placeholders.

use std::collections::HashSet;

use crate::{
    error::SecretsError,
    obfuscator::{SecretObfuscator, table::SessionSecretTable},
    types::{
        MAX_PLACEHOLDER_KIND_LEN, MAX_SCAN_SPANS, PLACEHOLDER_HEX_LEN, PLACEHOLDER_PREFIX,
        SecretPlaceholder,
    },
};

pub(super) fn contains_session_placeholder_in_str(
    obfuscator: &SecretObfuscator,
    text: &str,
) -> bool {
    if !text.contains(PLACEHOLDER_PREFIX) {
        return false;
    }
    let guard = obfuscator.read_table();
    let mut search_from = 0_usize;
    while let Some(tail) = text.get(search_from..) {
        let Some(rel) = tail.find(PLACEHOLDER_PREFIX) else {
            break;
        };
        let pos = search_from.saturating_add(rel);
        let ends = valid_placeholder_ends_at(text, pos);
        for end in ends.iter_longest_first() {
            if text
                .get(pos..end)
                .is_some_and(|candidate| guard.contains_placeholder_str(candidate))
            {
                return true;
            }
        }
        search_from = pos.saturating_add(PLACEHOLDER_PREFIX.len());
    }
    false
}

pub(super) fn collect_known_placeholder_ranges_in_str(
    obfuscator: &SecretObfuscator,
    text: &str,
) -> Vec<(usize, usize)> {
    if !text.contains(PLACEHOLDER_PREFIX) {
        return Vec::new();
    }
    let guard = obfuscator.read_table();
    collect_known_placeholder_ranges_with_table(&guard, text)
}

pub(super) fn collect_known_placeholder_ranges_with_table(
    table: &SessionSecretTable,
    text: &str,
) -> Vec<(usize, usize)> {
    let mut ranges = Vec::new();
    let mut search_from = 0_usize;
    while let Some(tail) = text.get(search_from..) {
        let Some(rel) = tail.find(PLACEHOLDER_PREFIX) else {
            break;
        };
        let pos = search_from.saturating_add(rel);
        let ends = valid_placeholder_ends_at(text, pos);
        let matched_end = ends.iter_longest_first().find(|&end| {
            text.get(pos..end)
                .is_some_and(|candidate| table.contains_placeholder_str(candidate))
        });
        if let Some(end) = matched_end {
            ranges.push((pos, end));
            search_from = end;
        } else {
            search_from = pos.saturating_add(PLACEHOLDER_PREFIX.len());
        }
    }
    ranges
}

pub(super) fn collect_unknown_placeholders(
    gap: &str,
    unknown_placeholders: &mut Vec<SecretPlaceholder>,
    seen_unknown: &mut HashSet<SecretPlaceholder>,
) -> Result<(), SecretsError> {
    if !gap.contains(PLACEHOLDER_PREFIX) {
        return Ok(());
    }
    let mut search_from = 0_usize;
    while let Some(tail) = gap.get(search_from..) {
        let Some(rel) = tail.find(PLACEHOLDER_PREFIX) else {
            break;
        };
        let pos = search_from.saturating_add(rel);
        let ends = valid_placeholder_ends_at(gap, pos);
        if let Some(end) = ends.longest() {
            if let Some(token_str) = gap.get(pos..end) {
                if let Ok(placeholder) = SecretPlaceholder::parse(token_str) {
                    if !seen_unknown.contains(&placeholder) {
                        if unknown_placeholders.len() >= MAX_SCAN_SPANS {
                            return Err(SecretsError::LimitExceeded {
                                resource: "unknown_placeholders",
                                limit: MAX_SCAN_SPANS,
                            });
                        }
                        seen_unknown.insert(placeholder.clone());
                        unknown_placeholders.push(placeholder);
                    }
                }
            }
            search_from = end;
        } else {
            search_from = pos.saturating_add(PLACEHOLDER_PREFIX.len());
        }
    }
    Ok(())
}

/// Stack-allocated list of syntactically valid placeholder end offsets starting at a single
/// `OMS_SECRET_` prefix position (at most [`MAX_PLACEHOLDER_KIND_LEN`] entries, zero allocations).
struct CandidateEnds {
    items: [usize; MAX_PLACEHOLDER_KIND_LEN],
    len: usize,
}

impl CandidateEnds {
    const fn new() -> Self {
        Self {
            items: [0_usize; MAX_PLACEHOLDER_KIND_LEN],
            len: 0,
        }
    }

    fn push(&mut self, end: usize) {
        if let Some(slot) = self.items.get_mut(self.len) {
            *slot = end;
            self.len = self.len.saturating_add(1);
        }
    }

    fn longest(&self) -> Option<usize> {
        self.len
            .checked_sub(1)
            .and_then(|idx| self.items.get(idx).copied())
    }

    fn iter_longest_first(&self) -> impl Iterator<Item = usize> + '_ {
        self.items
            .get(..self.len)
            .unwrap_or(&[])
            .iter()
            .rev()
            .copied()
    }
}

/// Enumerate all syntactically valid end byte offsets for `OMS_SECRET_<KIND>_<16hex>` starting at
/// `start` (where `text[start..]` begins with [`PLACEHOLDER_PREFIX`]).
fn valid_placeholder_ends_at(text: &str, start: usize) -> CandidateEnds {
    let bytes = text.as_bytes();
    let kind_start = start.saturating_add(PLACEHOLDER_PREFIX.len());
    let max_kind_end = kind_start
        .saturating_add(MAX_PLACEHOLDER_KIND_LEN)
        .min(bytes.len());
    let mut ends = CandidateEnds::new();

    for offset in kind_start..=max_kind_end {
        let Some(&byte) = bytes.get(offset) else {
            break;
        };
        if offset > kind_start && byte == b'_' {
            let hex_start = offset.saturating_add(1);
            let hex_end = hex_start.saturating_add(PLACEHOLDER_HEX_LEN);
            if let Some(hex_slice) = bytes.get(hex_start..hex_end) {
                if hex_slice
                    .iter()
                    .all(|&hex_byte| matches!(hex_byte, b'0'..=b'9' | b'a'..=b'f'))
                {
                    ends.push(hex_end);
                }
            }
        }
        if offset == max_kind_end
            || !(byte.is_ascii_uppercase() || byte.is_ascii_digit() || byte == b'_')
        {
            break;
        }
    }
    ends
}
