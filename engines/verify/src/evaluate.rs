//! Shared verdict core in shadow mode (RFC 3.1, Phase 1B):
//! `evaluate(plan, evidence) -> verdict`.
//!
//! This is the one pure function every future caller (local gate, push
//! gate, CI aggregator) is meant to share. In Phase 1B it is computed
//! and compared, not obeyed: the Python gate keeps deciding until the
//! RFC Phase 1/2 exit gates pass on measured data.
//!
//! Rules, in precedence order:
//!
//! 1. Any final `fail` or `error` outcome anywhere in the evidence is a
//!    `fail` verdict. A pass verdict while the evidence contains a
//!    failure would be a lie, even for a nodeid outside the plan.
//! 2. Otherwise, doubt is `indeterminate`, never `pass`: no terminal
//!    events at all, an empty selection (a plan that selects nothing
//!    proves nothing), a selected nodeid with no terminal event, a
//!    selected nodeid that only skipped, a same-retry conflict at any
//!    retry level, or a `meta.collected` count that disagrees with the
//!    number of distinct terminal nodeids (truncated evidence).
//! 3. Otherwise `pass`: every selected nodeid has a final pass outcome
//!    (a pass on a later retry counts, with the recovery recorded).
//!
//! Conflicted nodeids are excluded from the pass/fail buckets entirely,
//! so the verdict never depends on the order lines appeared in a file.
//!
//! Extra terminal nodeids outside the plan never block a pass by
//! themselves; they are reported as `unexpected` so shadow tooling can
//! see evidence the planner did not ask for.

use std::collections::BTreeSet;

use serde::{Deserialize, Serialize};

use crate::planner::Plan;
use crate::protocol::{Batch, TerminalOutcome};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum VerdictKind {
    Pass,
    Fail,
    Indeterminate,
}

impl VerdictKind {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::Fail => "fail",
            Self::Indeterminate => "indeterminate",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct Verdict {
    pub verdict: VerdictKind,
    pub selected_count: usize,
    /// Selected nodeids whose final outcome is pass.
    pub passed_nodeids: Vec<String>,
    /// Selected nodeids whose final outcome is fail.
    pub failed_nodeids: Vec<String>,
    /// Selected nodeids whose final outcome is error.
    pub error_nodeids: Vec<String>,
    /// Selected nodeids whose final outcome is skip.
    pub skipped_nodeids: Vec<String>,
    /// Selected nodeids with no terminal event in the evidence.
    pub missing_nodeids: Vec<String>,
    /// Terminal nodeids in the evidence that the plan did not select.
    pub unexpected_nodeids: Vec<String>,
    /// Final fail/error nodeids outside the plan (subset of unexpected).
    pub unexpected_failed_nodeids: Vec<String>,
    /// Selected nodeids that passed only after an earlier bad attempt.
    pub recovered_on_retry_nodeids: Vec<String>,
    /// Nodeids with conflicting same-retry terminal outcomes.
    pub conflicted_nodeids: Vec<String>,
    /// Sorted, prefixed reasons (`failed:<nodeid>`, `missing:<nodeid>`, ...).
    pub reasons: Vec<String>,
}

/// Evaluate `evidence` against the planner's `plan`. Pure and total:
/// every input yields a verdict, and unknown evidence is indeterminate.
pub fn evaluate(plan: &Plan, evidence: &Batch) -> Verdict {
    let selected: BTreeSet<String> = plan
        .selected
        .iter()
        .map(|s| s.nodeid.trim().to_string())
        .filter(|n| !n.is_empty())
        .collect();
    let agg = evidence.aggregate();

    let mut passed = Vec::new();
    let mut failed = Vec::new();
    let mut errors = Vec::new();
    let mut skipped = Vec::new();
    let mut missing = Vec::new();
    let mut recovered = Vec::new();
    let mut reasons: BTreeSet<String> = BTreeSet::new();

    for nodeid in &selected {
        match agg.get(nodeid) {
            None => {
                missing.push(nodeid.clone());
                reasons.insert(format!("missing:{nodeid}"));
            }
            Some(o) => {
                // Conflicted evidence goes in no bucket: neither passed,
                // nor failed, nor recovered. The conflict reason below
                // forces indeterminate.
                if o.conflict {
                    continue;
                }
                if o.recovered_on_retry && o.outcome == TerminalOutcome::Pass {
                    recovered.push(nodeid.clone());
                }
                match o.outcome {
                    TerminalOutcome::Pass => {
                        passed.push(nodeid.clone());
                    }
                    TerminalOutcome::Fail => {
                        failed.push(nodeid.clone());
                        reasons.insert(format!("failed:{nodeid}"));
                    }
                    TerminalOutcome::Error => {
                        errors.push(nodeid.clone());
                        reasons.insert(format!("error:{nodeid}"));
                    }
                    TerminalOutcome::Skip => {
                        skipped.push(nodeid.clone());
                        reasons.insert(format!("skipped:{nodeid}"));
                    }
                }
            }
        }
    }

    let mut unexpected = Vec::new();
    let mut unexpected_failed = Vec::new();
    for (nodeid, o) in &agg {
        if selected.contains(nodeid) {
            continue;
        }
        unexpected.push(nodeid.clone());
        if o.conflict {
            continue;
        }
        match o.outcome {
            TerminalOutcome::Fail => {
                unexpected_failed.push(nodeid.clone());
                reasons.insert(format!("unexpected_failed:{nodeid}"));
            }
            TerminalOutcome::Error => {
                unexpected_failed.push(nodeid.clone());
                reasons.insert(format!("unexpected_error:{nodeid}"));
            }
            TerminalOutcome::Pass | TerminalOutcome::Skip => {}
        }
    }

    let mut conflicted = Vec::new();
    for (nodeid, o) in &agg {
        if o.conflict {
            conflicted.push(nodeid.clone());
            reasons.insert(format!("conflict:{nodeid}"));
        }
    }

    if agg.is_empty() {
        reasons.insert("no_terminal_events".to_string());
    }
    if selected.is_empty() {
        reasons.insert("empty_selection".to_string());
    }
    // RFC 3.3 cross-check: when runners report how many nodeids they
    // collected, the distinct terminal nodeids must agree. A mismatch
    // means truncated or padded evidence; doubt is indeterminate. Sums
    // over metas so merged per-shard batches balance.
    let collected: Option<u64> = evidence
        .metas
        .iter()
        .filter_map(|m| m.collected)
        .reduce(|acc, n| acc.saturating_add(n));
    let collected_mismatch = collected.is_some_and(|n| n != agg.len() as u64);
    if let Some(n) = collected {
        if collected_mismatch {
            reasons.insert(format!("collected_mismatch:{n}!={}", agg.len()));
        }
    }

    let verdict = if !failed.is_empty() || !errors.is_empty() || !unexpected_failed.is_empty() {
        VerdictKind::Fail
    } else if !missing.is_empty()
        || !skipped.is_empty()
        || !conflicted.is_empty()
        || agg.is_empty()
        || selected.is_empty()
        || collected_mismatch
    {
        VerdictKind::Indeterminate
    } else {
        VerdictKind::Pass
    };

    Verdict {
        verdict,
        selected_count: selected.len(),
        passed_nodeids: passed,
        failed_nodeids: failed,
        error_nodeids: errors,
        skipped_nodeids: skipped,
        missing_nodeids: missing,
        unexpected_nodeids: unexpected,
        unexpected_failed_nodeids: unexpected_failed,
        recovered_on_retry_nodeids: recovered,
        conflicted_nodeids: conflicted,
        reasons: reasons.into_iter().collect(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::planner::{Plan, Selection, SelectionSource};
    use crate::protocol::parse_batch;

    fn plan_with(ids: &[&str]) -> Plan {
        Plan {
            changed_files: vec!["src/foo.py".into()],
            selected: ids
                .iter()
                .map(|id| Selection {
                    nodeid: id.to_string(),
                    sources: vec![SelectionSource::Dynamic],
                    matched_files: vec!["src/foo.py".into()],
                })
                .collect(),
            source_counts: Default::default(),
        }
    }

    fn batch(text: &str) -> Batch {
        parse_batch(text, "events.jsonl").unwrap()
    }

    #[test]
    fn all_selected_passing_is_pass() {
        let v = evaluate(
            &plan_with(&["a", "b"]),
            &batch(
                "{\"event\":\"pass\",\"nodeid\":\"a\",\"duration_s\":1,\"retry\":0}\n{\"event\":\"pass\",\"nodeid\":\"b\",\"duration_s\":1,\"retry\":0}\n",
            ),
        );
        assert_eq!(v.verdict, VerdictKind::Pass);
        assert_eq!(v.passed_nodeids, vec!["a", "b"]);
        assert!(v.reasons.is_empty());
    }

    #[test]
    fn a_selected_failure_is_fail_and_beats_missing() {
        let v = evaluate(
            &plan_with(&["a", "b"]),
            &batch("{\"event\":\"fail\",\"nodeid\":\"a\",\"duration_s\":1,\"retry\":0}\n"),
        );
        assert_eq!(v.verdict, VerdictKind::Fail);
        assert_eq!(v.failed_nodeids, vec!["a"]);
        assert_eq!(v.missing_nodeids, vec!["b"]);
    }

    #[test]
    fn missing_and_skipped_are_indeterminate_never_pass() {
        let missing = evaluate(
            &plan_with(&["a", "b"]),
            &batch("{\"event\":\"pass\",\"nodeid\":\"a\",\"duration_s\":1,\"retry\":0}\n"),
        );
        assert_eq!(missing.verdict, VerdictKind::Indeterminate);
        let skipped = evaluate(
            &plan_with(&["a"]),
            &batch("{\"event\":\"skip\",\"nodeid\":\"a\",\"reason\":\"no db\"}\n"),
        );
        assert_eq!(skipped.verdict, VerdictKind::Indeterminate);
        assert_eq!(skipped.skipped_nodeids, vec!["a"]);
    }

    #[test]
    fn empty_evidence_is_indeterminate_even_for_an_empty_plan() {
        let v = evaluate(&plan_with(&[]), &batch(""));
        assert_eq!(v.verdict, VerdictKind::Indeterminate);
        assert!(v.reasons.contains(&"no_terminal_events".to_string()));
    }

    #[test]
    fn recovered_on_retry_passes_and_is_recorded() {
        let v = evaluate(
            &plan_with(&["a"]),
            &batch(
                "{\"nodeid\":\"a\",\"outcome\":\"failed\",\"duration_seconds\":1,\"attempt\":1}\n{\"nodeid\":\"a\",\"outcome\":\"passed\",\"duration_seconds\":1,\"attempt\":2,\"recovered_on_retry\":true}\n",
            ),
        );
        assert_eq!(v.verdict, VerdictKind::Pass);
        assert_eq!(v.recovered_on_retry_nodeids, vec!["a"]);
    }

    #[test]
    fn unexpected_failure_outside_plan_is_still_fail() {
        let v = evaluate(
            &plan_with(&["a"]),
            &batch(
                "{\"event\":\"pass\",\"nodeid\":\"a\",\"duration_s\":1,\"retry\":0}\n{\"event\":\"error\",\"nodeid\":\"z\",\"duration_s\":1,\"retry\":0}\n",
            ),
        );
        assert_eq!(v.verdict, VerdictKind::Fail);
        assert_eq!(v.unexpected_nodeids, vec!["z"]);
        assert_eq!(v.unexpected_failed_nodeids, vec!["z"]);
    }

    #[test]
    fn extra_passes_outside_plan_do_not_block_pass() {
        let v = evaluate(
            &plan_with(&["a"]),
            &batch(
                "{\"event\":\"pass\",\"nodeid\":\"a\",\"duration_s\":1,\"retry\":0}\n{\"event\":\"pass\",\"nodeid\":\"z\",\"duration_s\":1,\"retry\":0}\n",
            ),
        );
        assert_eq!(v.verdict, VerdictKind::Pass);
        assert_eq!(v.unexpected_nodeids, vec!["z"]);
    }

    #[test]
    fn empty_selection_is_indeterminate_never_pass() {
        let v = evaluate(
            &plan_with(&[]),
            &batch("{\"event\":\"pass\",\"nodeid\":\"a\",\"duration_s\":1,\"retry\":0}\n"),
        );
        assert_eq!(v.verdict, VerdictKind::Indeterminate);
        assert!(v.reasons.contains(&"empty_selection".to_string()));
    }

    #[test]
    fn collected_count_mismatch_is_indeterminate_and_match_passes() {
        let mismatch = evaluate(
            &plan_with(&["a"]),
            &batch(
                "{\"event\":\"meta\",\"collected\":400}\n{\"event\":\"pass\",\"nodeid\":\"a\",\"duration_s\":1,\"retry\":0}\n",
            ),
        );
        assert_eq!(mismatch.verdict, VerdictKind::Indeterminate);
        assert!(
            mismatch
                .reasons
                .contains(&"collected_mismatch:400!=1".to_string()),
            "{:?}",
            mismatch.reasons
        );
        let match_count = evaluate(
            &plan_with(&["a"]),
            &batch(
                "{\"event\":\"meta\",\"collected\":1}\n{\"event\":\"pass\",\"nodeid\":\"a\",\"duration_s\":1,\"retry\":0}\n",
            ),
        );
        assert_eq!(match_count.verdict, VerdictKind::Pass);
    }

    #[test]
    fn conflict_order_does_not_change_the_verdict() {
        let pass_first = "{\"event\":\"pass\",\"nodeid\":\"a\",\"duration_s\":1,\"retry\":0}\n{\"event\":\"fail\",\"nodeid\":\"a\",\"duration_s\":1,\"retry\":0}\n";
        let fail_first = "{\"event\":\"fail\",\"nodeid\":\"a\",\"duration_s\":1,\"retry\":0}\n{\"event\":\"pass\",\"nodeid\":\"a\",\"duration_s\":1,\"retry\":0}\n";
        for text in [pass_first, fail_first] {
            let v = evaluate(&plan_with(&["a"]), &batch(text));
            assert_eq!(v.verdict, VerdictKind::Indeterminate, "{text}");
            assert_eq!(v.conflicted_nodeids, vec!["a"]);
            assert!(v.passed_nodeids.is_empty());
            assert!(v.failed_nodeids.is_empty());
            assert!(v.recovered_on_retry_nodeids.is_empty());
        }
    }

    #[test]
    fn start_only_selected_nodeid_is_missing_not_passed() {
        let v = evaluate(
            &plan_with(&["a"]),
            &batch("{\"event\":\"start\",\"nodeid\":\"a\"}\n"),
        );
        assert_eq!(v.verdict, VerdictKind::Indeterminate);
        assert_eq!(v.missing_nodeids, vec!["a"]);
    }

    #[test]
    fn conflict_without_failure_is_indeterminate() {
        let v = evaluate(
            &plan_with(&["a"]),
            &batch(
                "{\"event\":\"pass\",\"nodeid\":\"a\",\"duration_s\":1,\"retry\":0}\n{\"event\":\"skip\",\"nodeid\":\"a\",\"reason\":\"rerun\",\"retry\":0}\n",
            ),
        );
        assert_eq!(v.verdict, VerdictKind::Indeterminate);
        assert_eq!(v.conflicted_nodeids, vec!["a"]);
        assert!(v.passed_nodeids.is_empty());
    }
}
