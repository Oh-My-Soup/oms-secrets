//! Deterministic trust-tiered overlap resolution for outbound secret replacement candidates.
//!
//! Guarantees:
//! - Trusted one-way `Replace` rules cannot be overridden or converted into reversible tokens.
//! - Longer enclosing trusted secrets take precedence over shorter inner substrings so short
//!   registered secrets or rules cannot leak surrounding bytes of PEM keys or vendor credentials.
//! - Partially overlapping trusted reversible secrets merge when bounded and safe, or redact
//!   every uncovered tail so zero secret bytes leak in plaintext.
//! - Untrusted project rules may only claim spans strictly disjoint from all trusted spans.

use std::collections::BTreeMap;

use crate::types::{
    MAX_SECRET_VALUE_BYTES, MIN_OBFUSCATE_SECRET_LEN, SecretKind, SecretPlaceholder,
};

pub(super) enum CandidateEffect {
    OneWayReplace(String),
    ExistingPlaceholder {
        placeholder: SecretPlaceholder,
        kind: SecretKind,
    },
    MintReversible {
        kind: SecretKind,
        friendly_name: Option<String>,
        untrusted_source: bool,
        redact_if_short: bool,
    },
}

impl CandidateEffect {
    fn kind(&self) -> SecretKind {
        match self {
            Self::OneWayReplace(_) => SecretKind::CustomRule,
            Self::ExistingPlaceholder { kind, .. } | Self::MintReversible { kind, .. } => *kind,
        }
    }

    fn friendly_name(&self) -> Option<&str> {
        match self {
            Self::MintReversible { friendly_name, .. } => friendly_name.as_deref(),
            Self::OneWayReplace(_) | Self::ExistingPlaceholder { .. } => None,
        }
    }

    fn redact_if_short(&self) -> bool {
        match self {
            Self::MintReversible {
                redact_if_short, ..
            } => *redact_if_short,
            Self::OneWayReplace(_) | Self::ExistingPlaceholder { .. } => false,
        }
    }
}

pub(super) struct ReplacementCandidate {
    pub(super) start: usize,
    pub(super) end: usize,
    pub(super) priority: u8,
    pub(super) untrusted: bool,
    pub(super) effect: CandidateEffect,
}

/// Returns `true` if `[start, end)` overlaps any interval in the sorted, disjoint slice `ranges`
/// in `O(log M)` time.
pub(super) fn overlaps_any(start: usize, end: usize, ranges: &[(usize, usize)]) -> bool {
    let idx = ranges.partition_point(|&(_, range_end)| range_end <= start);
    ranges
        .get(idx)
        .is_some_and(|&(range_start, _)| range_start < end)
}

/// Returns `true` if `(start, end)` would corrupt an already-emitted placeholder (either by
/// lying inside/equal to it or partially straddling a boundary), while still permitting a longer
/// registered secret that strictly encloses placeholder-shaped text, in `O(log M)` time over the
/// sorted disjoint `ranges` slice.
pub(super) fn blocked_by_existing_placeholder(
    start: usize,
    end: usize,
    ranges: &[(usize, usize)],
) -> bool {
    let first = ranges.partition_point(|&(_, range_end)| range_end <= start);
    let past_last = ranges.partition_point(|&(range_start, _)| range_start < end);
    if first >= past_last {
        return false;
    }
    let check_not_strictly_enclosed = |&(range_start, range_end): &(usize, usize)| {
        let strictly_encloses =
            start <= range_start && end >= range_end && (start < range_start || end > range_end);
        !strictly_encloses
    };
    if ranges.get(first).is_some_and(check_not_strictly_enclosed) {
        return true;
    }
    let last = past_last.saturating_sub(1);
    last > first && ranges.get(last).is_some_and(check_not_strictly_enclosed)
}

/// Deterministically resolve overlapping replacement candidates across trust tiers in
/// `O(N log N)` time.
pub(super) fn resolve_candidate_overlaps(
    candidates: Vec<ReplacementCandidate>,
    existing_placeholders: &[(usize, usize)],
) -> Vec<ReplacementCandidate> {
    if candidates.is_empty() {
        return candidates;
    }

    let mut trusted_one_way = Vec::new();
    let mut trusted_reversible = Vec::new();
    let mut untrusted_reversible = Vec::new();

    for candidate in candidates {
        if candidate.start >= candidate.end {
            continue;
        }
        if candidate.untrusted {
            if !matches!(candidate.effect, CandidateEffect::OneWayReplace(_)) {
                untrusted_reversible.push(candidate);
            }
        } else if matches!(candidate.effect, CandidateEffect::OneWayReplace(_)) {
            trusted_one_way.push(candidate);
        } else {
            trusted_reversible.push(candidate);
        }
    }

    let mut accepted: BTreeMap<usize, ReplacementCandidate> = BTreeMap::new();

    // Tier 1: Trusted one-way replacement rules (locked irreversible spans).
    sort_by_length_then_priority(&mut trusted_one_way);
    for candidate in trusted_one_way {
        let keys = overlapping_keys(&accepted, candidate.start, candidate.end);
        if keys.is_empty() {
            accepted.insert(candidate.start, candidate);
            continue;
        }
        let blockers = collect_span_bounds(&accepted, &keys);
        let uncovered = subtract_sorted_ranges(candidate.start, candidate.end, &blockers);
        if let CandidateEffect::OneWayReplace(replacement) = candidate.effect {
            for (sub_start, sub_end) in uncovered {
                accepted.insert(
                    sub_start,
                    ReplacementCandidate {
                        start: sub_start,
                        end: sub_end,
                        priority: candidate.priority,
                        untrusted: false,
                        effect: CandidateEffect::OneWayReplace(replacement.clone()),
                    },
                );
            }
        }
    }

    let locked_one_way_ranges: Vec<(usize, usize)> = accepted
        .values()
        .map(|entry| (entry.start, entry.end))
        .collect();

    // Tier 2: Trusted reversible secrets (registered secrets, trusted custom rules, built-ins,
    // high-entropy detectors). Longest span wins so inner substrings never leak enclosing secrets.
    sort_by_length_then_priority(&mut trusted_reversible);
    for candidate in trusted_reversible {
        if !overlaps_any(candidate.start, candidate.end, &locked_one_way_ranges) {
            insert_trusted_reversible(
                &mut accepted,
                candidate,
                &locked_one_way_ranges,
                existing_placeholders,
            );
            continue;
        }
        let uncovered =
            subtract_sorted_ranges(candidate.start, candidate.end, &locked_one_way_ranges);
        let kind = candidate.effect.kind();
        let friendly = candidate.effect.friendly_name().map(str::to_owned);
        for (sub_start, sub_end) in uncovered {
            let effect = if sub_end.saturating_sub(sub_start) >= MIN_OBFUSCATE_SECRET_LEN {
                CandidateEffect::MintReversible {
                    kind,
                    friendly_name: friendly.clone(),
                    untrusted_source: false,
                    redact_if_short: false,
                }
            } else {
                CandidateEffect::OneWayReplace("[REDACTED]".to_owned())
            };
            insert_trusted_reversible(
                &mut accepted,
                ReplacementCandidate {
                    start: sub_start,
                    end: sub_end,
                    priority: candidate.priority,
                    untrusted: false,
                    effect,
                },
                &locked_one_way_ranges,
                existing_placeholders,
            );
        }
    }

    // Tier 3: Untrusted project obfuscation rules (strictly disjoint from all accepted spans).
    sort_by_length_then_priority(&mut untrusted_reversible);
    for candidate in untrusted_reversible {
        if !has_overlap(&accepted, candidate.start, candidate.end) {
            accepted.insert(candidate.start, candidate);
        }
    }

    accepted.into_values().collect()
}

fn sort_by_length_then_priority(items: &mut [ReplacementCandidate]) {
    items.sort_by(|left, right| {
        right
            .end
            .saturating_sub(right.start)
            .cmp(&left.end.saturating_sub(left.start))
            .then_with(|| left.priority.cmp(&right.priority))
            .then_with(|| left.start.cmp(&right.start))
    });
}

fn has_overlap(accepted: &BTreeMap<usize, ReplacementCandidate>, start: usize, end: usize) -> bool {
    let overlaps_prev = accepted
        .range(..=start)
        .next_back()
        .is_some_and(|(_, existing)| existing.end > start);
    if overlaps_prev {
        return true;
    }
    accepted
        .range(start..)
        .next()
        .is_some_and(|(&next_start, _)| next_start < end)
}

fn overlapping_keys(
    accepted: &BTreeMap<usize, ReplacementCandidate>,
    start: usize,
    end: usize,
) -> Vec<usize> {
    let mut keys = Vec::new();
    if let Some((&prev_key, prev_cand)) = accepted.range(..=start).next_back() {
        if prev_cand.end > start {
            keys.push(prev_key);
        }
    }
    for (&next_key, next_cand) in accepted.range(start..) {
        if next_cand.start >= end {
            break;
        }
        if keys.last().copied() != Some(next_key) {
            keys.push(next_key);
        }
    }
    keys
}

fn collect_span_bounds(
    accepted: &BTreeMap<usize, ReplacementCandidate>,
    keys: &[usize],
) -> Vec<(usize, usize)> {
    keys.iter()
        .filter_map(|key| accepted.get(key).map(|entry| (entry.start, entry.end)))
        .collect()
}

fn subtract_sorted_ranges(
    start: usize,
    end: usize,
    blockers: &[(usize, usize)],
) -> Vec<(usize, usize)> {
    let mut cursor = start;
    let mut out = Vec::new();
    let first = blockers.partition_point(|&(_, block_end)| block_end <= start);
    if let Some(tail) = blockers.get(first..) {
        for &(block_start, block_end) in tail {
            if block_start >= end {
                break;
            }
            if block_start > cursor {
                out.push((cursor, block_start));
            }
            if block_end > cursor {
                cursor = block_end;
            }
            if cursor >= end {
                break;
            }
        }
    }
    if cursor < end {
        out.push((cursor, end));
    }
    out
}

fn insert_trusted_reversible(
    accepted: &mut BTreeMap<usize, ReplacementCandidate>,
    candidate: ReplacementCandidate,
    locked_one_way_ranges: &[(usize, usize)],
    existing_placeholders: &[(usize, usize)],
) {
    let keys = overlapping_keys(accepted, candidate.start, candidate.end);
    if keys.is_empty() {
        accepted.insert(candidate.start, candidate);
        return;
    }

    if keys.len() == 1 {
        if let Some(only_key) = keys.first() {
            if let Some(existing) = accepted.get(only_key) {
                if existing.start <= candidate.start && existing.end >= candidate.end {
                    return;
                }
            }
        }
    }

    let mut merged_start = candidate.start;
    let mut merged_end = candidate.end;
    let mut all_reversible = !matches!(candidate.effect, CandidateEffect::OneWayReplace(_));
    let mut all_redact_if_short = candidate.effect.redact_if_short();
    let mut winning_len = candidate.end.saturating_sub(candidate.start);
    let mut winning_priority = candidate.priority;
    let mut winning_start = candidate.start;
    let mut winning_kind = candidate.effect.kind();
    let mut winning_friendly = candidate.effect.friendly_name().map(str::to_owned);

    for key in &keys {
        let Some(existing) = accepted.get(key) else {
            continue;
        };
        if matches!(existing.effect, CandidateEffect::OneWayReplace(_)) {
            all_reversible = false;
            break;
        }
        merged_start = merged_start.min(existing.start);
        merged_end = merged_end.max(existing.end);
        all_redact_if_short &= existing.effect.redact_if_short();
        let existing_len = existing.end.saturating_sub(existing.start);
        let existing_wins = existing_len > winning_len
            || (existing_len == winning_len
                && (existing.priority < winning_priority
                    || (existing.priority == winning_priority && existing.start < winning_start)));
        if existing_wins {
            winning_len = existing_len;
            winning_priority = existing.priority;
            winning_start = existing.start;
            winning_kind = existing.effect.kind();
            winning_friendly = existing.effect.friendly_name().map(str::to_owned);
        }
    }

    let merged_len = merged_end.saturating_sub(merged_start);
    let can_merge = all_reversible
        && merged_len <= MAX_SECRET_VALUE_BYTES
        && !overlaps_any(merged_start, merged_end, locked_one_way_ranges)
        && !blocked_by_existing_placeholder(merged_start, merged_end, existing_placeholders);

    if can_merge {
        for key in &keys {
            accepted.remove(key);
        }
        accepted.insert(
            merged_start,
            ReplacementCandidate {
                start: merged_start,
                end: merged_end,
                priority: winning_priority,
                untrusted: false,
                effect: CandidateEffect::MintReversible {
                    kind: winning_kind,
                    friendly_name: winning_friendly,
                    untrusted_source: false,
                    redact_if_short: all_redact_if_short,
                },
            },
        );
        return;
    }

    let blockers = collect_span_bounds(accepted, &keys);
    let uncovered = subtract_sorted_ranges(candidate.start, candidate.end, &blockers);
    let kind = candidate.effect.kind();
    let friendly = candidate.effect.friendly_name().map(str::to_owned);
    for (sub_start, sub_end) in uncovered {
        let effect = if sub_end.saturating_sub(sub_start) >= MIN_OBFUSCATE_SECRET_LEN {
            CandidateEffect::MintReversible {
                kind,
                friendly_name: friendly.clone(),
                untrusted_source: false,
                redact_if_short: false,
            }
        } else {
            CandidateEffect::OneWayReplace("[REDACTED]".to_owned())
        };
        accepted.insert(
            sub_start,
            ReplacementCandidate {
                start: sub_start,
                end: sub_end,
                priority: candidate.priority,
                untrusted: false,
                effect,
            },
        );
    }
}
