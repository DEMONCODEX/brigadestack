//! Shadow comparison (RFC Phase 1/2 gates): compare the new planner's
//! selection and a legacy selector's selection against ground truth - the
//! nodeids that actually failed in a full or nightly run. A failed nodeid
//! outside a selection is an escape. Rates are escapes over total failures;
//! with no failures both rates are 0 and the comparison carries no signal
//! (callers must aggregate over many runs, not one).

use std::collections::BTreeSet;

use serde::Serialize;

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct ShadowReport {
    pub planned_count: usize,
    pub legacy_count: usize,
    pub ground_truth_failed_count: usize,
    /// Failed nodeids the new planner did not select.
    pub escapes: Vec<String>,
    /// Failed nodeids the legacy selector did not select.
    pub legacy_escapes: Vec<String>,
    pub escape_rate: f64,
    pub legacy_escape_rate: f64,
    /// Selected by the new planner but not by legacy (extra coverage).
    pub only_in_planned: Vec<String>,
    /// Selected by legacy but not by the new planner (dropped coverage).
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

/// Compare `planned` and `legacy` selections against `ground_truth_failed`.
pub fn compare<I, J, K>(planned: I, legacy: J, ground_truth_failed: K) -> ShadowReport
where
    I: IntoIterator,
    I::Item: AsRef<str>,
    J: IntoIterator,
    J::Item: AsRef<str>,
    K: IntoIterator,
    K::Item: AsRef<str>,
{
    let planned = set(planned);
    let legacy = set(legacy);
    let failed = set(ground_truth_failed);
    let escapes: Vec<String> = failed.difference(&planned).cloned().collect();
    let legacy_escapes: Vec<String> = failed.difference(&legacy).cloned().collect();
    ShadowReport {
        planned_count: planned.len(),
        legacy_count: legacy.len(),
        ground_truth_failed_count: failed.len(),
        escape_rate: rate(escapes.len(), failed.len()),
        legacy_escape_rate: rate(legacy_escapes.len(), failed.len()),
        only_in_planned: planned.difference(&legacy).cloned().collect(),
        only_in_legacy: legacy.difference(&planned).cloned().collect(),
        escapes,
        legacy_escapes,
    }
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
}
