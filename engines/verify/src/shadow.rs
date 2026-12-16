//! Shadow comparison (RFC Phase 1/2 gates): compare the new planner's
//! selection and a legacy selector's selection against ground truth - the
//! nodeids that actually failed in a full or nightly run. A failed nodeid
//! outside a selection is an escape. Rates are escapes over total failures;
//! with no failures both rates are 0 and the comparison carries no signal
//! (callers must aggregate over many runs, not one).
//!
//! Canary selections are tracked separately: a failure caught only because
//! the deterministic canary sampled it is still a TIA escape (the true TIA
//! selection did not include it), never silently counted as TIA coverage.

use std::collections::BTreeSet;

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ShadowReport {
    /// True TIA (non-canary) selection count.
    pub planned_count: usize,
    /// Canary-only selection count (nodeids not selected by TIA).
    pub canary_count: usize,
    /// Total selection count including canary (`planned_count + canary_count`).
    pub selected_count: usize,
    pub legacy_count: usize,
    pub ground_truth_failed_count: usize,
    /// TIA escapes: failed nodeids the true TIA selection did not include.
    /// Includes failures caught only by the canary.
    pub escapes: Vec<String>,
    /// Failed nodeids caught only because the canary sampled them. Always a
    /// subset of `escapes`.
    pub canary_caught: Vec<String>,
    /// Canary-only selected nodeids, reported separately from TIA coverage.
    pub canary_selected: Vec<String>,
    /// Failed nodeids the legacy selector did not select.
    pub legacy_escapes: Vec<String>,
    pub escape_rate: f64,
    pub legacy_escape_rate: f64,
    /// Selected by the new planner (including canary) but not by legacy.
    pub only_in_planned: Vec<String>,
    /// Selected by legacy but not by the new planner (including canary).
    pub only_in_legacy: Vec<String>,
}

fn set(items: impl IntoIterator<Item = impl AsRef<str>>) -> BTreeSet<String> {
    items
        .into_iter()
        .map(|s| s.as_ref().trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

fn rate(escapes: usize, failures: usize) -> f64 {
    if failures == 0 {
        0.0
    } else {
        escapes as f64 / failures as f64
    }
}

/// Compare `planned` (true TIA selection excluding canary), `canary`
/// (canary-only selection), and `legacy` against `ground_truth_failed`.
///
/// A canary nodeid that is also in `planned` is treated as part of the true
/// TIA selection and is not double-counted as canary.
pub fn compare_with_canary<I, C, J, K>(
    planned: I,
    canary: C,
    legacy: J,
    ground_truth_failed: K,
) -> ShadowReport
where
    I: IntoIterator,
    I::Item: AsRef<str>,
    C: IntoIterator,
    C::Item: AsRef<str>,
    J: IntoIterator,
    J::Item: AsRef<str>,
    K: IntoIterator,
    K::Item: AsRef<str>,
{
    let planned = set(planned);
    let raw_canary = set(canary);
    let canary_selected: BTreeSet<String> = raw_canary.difference(&planned).cloned().collect();
    let total: BTreeSet<String> = planned.union(&canary_selected).cloned().collect();
    let legacy = set(legacy);
    let failed = set(ground_truth_failed);
    let escapes: Vec<String> = failed.difference(&planned).cloned().collect();
    let canary_caught: Vec<String> = escapes
        .iter()
        .filter(|nodeid| canary_selected.contains(*nodeid))
        .cloned()
        .collect();
    let legacy_escapes: Vec<String> = failed.difference(&legacy).cloned().collect();
    ShadowReport {
        planned_count: planned.len(),
        canary_count: canary_selected.len(),
        selected_count: total.len(),
        legacy_count: legacy.len(),
        ground_truth_failed_count: failed.len(),
        escape_rate: rate(escapes.len(), failed.len()),
        legacy_escape_rate: rate(legacy_escapes.len(), failed.len()),
        only_in_planned: total.difference(&legacy).cloned().collect(),
        only_in_legacy: legacy.difference(&total).cloned().collect(),
        escapes,
        canary_caught,
        canary_selected: canary_selected.into_iter().collect(),
        legacy_escapes,
    }
}

/// Compare `planned` and `legacy` selections against `ground_truth_failed`
/// with no canary selections.
pub fn compare<I, J, K>(planned: I, legacy: J, ground_truth_failed: K) -> ShadowReport
where
    I: IntoIterator,
    I::Item: AsRef<str>,
    J: IntoIterator,
    J::Item: AsRef<str>,
    K: IntoIterator,
    K::Item: AsRef<str>,
{
    compare_with_canary(
        planned,
        std::iter::empty::<&str>(),
        legacy,
        ground_truth_failed,
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn escapes_are_failures_outside_the_selection() {
        let r = compare(["a", "b", "c"], ["a", "b", "c", "d"], ["a", "z"]);
        assert_eq!(r.escapes, vec!["z"]);
        assert_eq!(r.legacy_escapes, vec!["z"]);
        assert_eq!(r.escape_rate, 0.5);
        assert_eq!(r.only_in_legacy, vec!["d"]);
        assert!(r.only_in_planned.is_empty());
    }

    #[test]
    fn planner_can_beat_legacy_on_the_same_ground_truth() {
        let r = compare(["a", "b"], ["a"], ["b"]);
        assert!(r.escapes.is_empty());
        assert_eq!(r.escape_rate, 0.0);
        assert_eq!(r.legacy_escape_rate, 1.0);
        assert_eq!(r.only_in_planned, vec!["b"]);
    }

    #[test]
    fn no_failures_means_zero_rates_and_dedup() {
        let r = compare(["a", "a", " a "], ["a"], Vec::<String>::new());
        assert_eq!(r.planned_count, 1);
        assert_eq!(r.escape_rate, 0.0);
        assert_eq!(r.legacy_escape_rate, 0.0);
        assert!(r.escapes.is_empty());
    }

    #[test]
    fn canary_caught_failure_is_still_a_tia_escape() {
        let r = compare_with_canary(["a"], ["c"], ["a", "c"], ["a", "c"]);
        assert_eq!(r.planned_count, 1);
        assert_eq!(r.canary_count, 1);
        assert_eq!(r.selected_count, 2);
        assert_eq!(r.canary_selected, vec!["c"]);
        assert_eq!(r.escapes, vec!["c"]);
        assert_eq!(r.canary_caught, vec!["c"]);
        assert_eq!(r.escape_rate, 0.5);
        assert_eq!(r.legacy_escape_rate, 0.0);
        assert!(r.only_in_planned.is_empty());
    }

    #[test]
    fn true_tia_escape_is_not_hidden_by_canary() {
        let r = compare_with_canary(["a"], ["c"], ["a", "c"], ["a", "z"]);
        assert_eq!(r.escapes, vec!["z"]);
        assert!(r.canary_caught.is_empty());
        assert_eq!(r.escape_rate, 0.5);
        assert_eq!(r.canary_count, 1);
        assert_eq!(r.selected_count, 2);
    }

    #[test]
    fn canary_overlapping_tia_is_not_double_counted() {
        let r = compare_with_canary(["a", "b"], ["b", "c"], ["a", "b"], ["a", "b", "c"]);
        assert_eq!(r.planned_count, 2);
        assert_eq!(r.canary_count, 1);
        assert_eq!(r.selected_count, 3);
        assert_eq!(r.canary_selected, vec!["c"]);
        assert_eq!(r.escapes, vec!["c"]);
        assert_eq!(r.canary_caught, vec!["c"]);
    }
}
