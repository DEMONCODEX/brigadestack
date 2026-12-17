//! Nightly/offline CAS escape-audit core (RFC section 3.5).
//!
//! Shadow/opt-in only: compares recorded per-nodeid CAS hits against fresh
//! full-run ground truth (RFC 3.3 JSONL event streams or a caller-provided
//! rerun report). When a cached `pass` disagrees with a fresh `fail` or
//! `error`, the audit flags an escape, purges the entry plus its sibling
//! closure entries from the CAS store (when provided), marks the nodeid
//! volatile, and emits deterministic JSON and structured audit events.
//!
//! Fail-closed on missing evidence: empty hit lists, empty ground truth,
//! missing nodeids, skipped ground-truth outcomes, or conflicted fresh
//! outcomes produce `status = "incomplete"`, never `"clean"`.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Result, bail};
use serde::{Deserialize, Serialize};

use crate::cas::{CasOutcome, CasStore, PurgedEntry};
use crate::protocol::Batch;

pub const ESCAPE_AUDIT_SCHEMA: &str = "brigade.verify-cas-escape-audit.v1";
pub const RERUN_REPORT_SCHEMA: &str = "brigade.verify-rerun-report.v1";

/// One observed CAS hit to audit against fresh execution ground truth.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasHitRecord {
    pub key_hex: String,
    pub nodeid: String,
    pub closure_hash: String,
    pub cached_outcome: CasOutcome,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub env_fingerprint: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<String>,
}

/// One fresh full-run outcome for a nodeid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RerunOutcome {
    pub nodeid: String,
    pub outcome: CasOutcome,
    #[serde(default)]
    pub conflict: bool,
}

/// Caller-provided fresh rerun report JSON (alternative to raw RFC 3.3 JSONL).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RerunReport {
    pub schema: String,
    pub outcomes: Vec<RerunOutcome>,
}

/// Overall escape-audit verdict.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum EscapeAuditStatus {
    Clean,
    EscapeDetected,
    Incomplete,
}

/// A confirmed cache escape: cached pass vs fresh fail/error.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscapeMismatch {
    pub key_hex: String,
    pub nodeid: String,
    pub closure_hash: String,
    pub cached_outcome: CasOutcome,
    pub fresh_outcome: CasOutcome,
}

/// A hit whose ground truth was absent, skipped, or conflicted.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MissingEvidence {
    pub key_hex: String,
    pub nodeid: String,
    pub reason: String,
}

/// A non-escape disagreement (for example cached fail vs fresh pass).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NonEscapeDiscrepancy {
    pub key_hex: String,
    pub nodeid: String,
    pub cached_outcome: CasOutcome,
    pub fresh_outcome: CasOutcome,
}

/// Deterministic structured audit event emitted by the escape-audit core.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditEvent {
    pub kind: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodeid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_hash: Option<String>,
    pub detail: String,
}

/// Deterministic JSON output of an escape-audit run.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EscapeAuditReport {
    pub schema: String,
    pub status: EscapeAuditStatus,
    pub audited_at_unix: i64,
    pub hits_checked: usize,
    pub ground_truth_count: usize,
    pub verified_hits: usize,
    pub escapes: Vec<EscapeMismatch>,
    pub missing_evidence: Vec<MissingEvidence>,
    pub non_escape_discrepancies: Vec<NonEscapeDiscrepancy>,
    pub purged_entries: Vec<PurgedEntry>,
    pub volatile_nodeids: Vec<String>,
    pub audit_events: Vec<AuditEvent>,
}

/// Derive fresh ground-truth outcomes from a parsed RFC 3.3 event batch.
pub fn rerun_outcomes_from_batch(batch: &Batch) -> BTreeMap<String, RerunOutcome> {
    let mut out = BTreeMap::new();
    for (nodeid, agg) in batch.aggregate() {
        out.insert(
            nodeid.clone(),
            RerunOutcome {
                nodeid,
                outcome: CasOutcome::from(agg.outcome),
                conflict: agg.conflict,
            },
        );
    }
    out
}

/// Validate and index a caller-provided rerun report.
pub fn rerun_outcomes_from_report(report: &RerunReport) -> Result<BTreeMap<String, RerunOutcome>> {
    if report.schema != RERUN_REPORT_SCHEMA {
        bail!(
            "unsupported rerun report schema {:?} (expected {RERUN_REPORT_SCHEMA})",
            report.schema
        );
    }
    let mut out: BTreeMap<String, RerunOutcome> = BTreeMap::new();
    for item in &report.outcomes {
        if item.nodeid.trim().is_empty() {
            bail!("rerun report outcome has empty nodeid");
        }
        if let Some(prev) = out.get(&item.nodeid) {
            if prev.outcome != item.outcome || prev.conflict != item.conflict {
                let mut conflicted = prev.clone();
                conflicted.conflict = true;
                out.insert(item.nodeid.clone(), conflicted);
            }
        } else {
            out.insert(item.nodeid.clone(), item.clone());
        }
    }
    Ok(out)
}

/// Audit recorded CAS hits against fresh ground truth.
///
/// When `store` is `Some`, each detected escape purges the entry plus its
/// closure siblings and marks the nodeid volatile in the local `CasStore`.
/// When `store` is `None`, the report still flags every escaped nodeid as
/// volatile and emits the audit events for an external (e.g. Hub) purge.
pub fn run_escape_audit(
    hits: &[CasHitRecord],
    ground_truth: &BTreeMap<String, RerunOutcome>,
    store: Option<&CasStore>,
    audited_at_unix: i64,
) -> Result<EscapeAuditReport> {
    let mut sorted_hits: Vec<&CasHitRecord> = hits.iter().collect();
    for hit in &sorted_hits {
        if hit.key_hex.trim().is_empty() {
            bail!("CAS hit record has empty key_hex");
        }
        if hit.nodeid.trim().is_empty() {
            bail!("CAS hit record has empty nodeid");
        }
        if hit.closure_hash.trim().is_empty() {
            bail!("CAS hit record has empty closure_hash");
        }
    }
    sorted_hits.sort_by(|a, b| {
        a.nodeid
            .cmp(&b.nodeid)
            .then_with(|| a.key_hex.cmp(&b.key_hex))
            .then_with(|| a.closure_hash.cmp(&b.closure_hash))
    });

    let mut verified_hits = 0usize;
    let mut escapes = Vec::new();
    let mut missing_evidence = Vec::new();
    let mut non_escape_discrepancies = Vec::new();
    let mut purged_by_key: BTreeMap<String, PurgedEntry> = BTreeMap::new();
    let mut volatile_set: BTreeSet<String> = BTreeSet::new();
    let mut audit_events = Vec::new();

    for hit in &sorted_hits {
        let Some(fresh) = ground_truth.get(&hit.nodeid) else {
            missing_evidence.push(MissingEvidence {
                key_hex: hit.key_hex.clone(),
                nodeid: hit.nodeid.clone(),
                reason: "missing_ground_truth".to_string(),
            });
            continue;
        };
        if fresh.conflict {
            missing_evidence.push(MissingEvidence {
                key_hex: hit.key_hex.clone(),
                nodeid: hit.nodeid.clone(),
                reason: "conflicted_ground_truth".to_string(),
            });
            continue;
        }
        if fresh.outcome == CasOutcome::Skip {
            missing_evidence.push(MissingEvidence {
                key_hex: hit.key_hex.clone(),
                nodeid: hit.nodeid.clone(),
                reason: "skipped_ground_truth".to_string(),
            });
            continue;
        }
        match (hit.cached_outcome, fresh.outcome) {
            (CasOutcome::Pass, CasOutcome::Fail | CasOutcome::Error) => {
                escapes.push(EscapeMismatch {
                    key_hex: hit.key_hex.clone(),
                    nodeid: hit.nodeid.clone(),
                    closure_hash: hit.closure_hash.clone(),
                    cached_outcome: hit.cached_outcome,
                    fresh_outcome: fresh.outcome,
                });
                audit_events.push(AuditEvent {
                    kind: "cas.escape_detected".to_string(),
                    nodeid: Some(hit.nodeid.clone()),
                    key_hex: Some(hit.key_hex.clone()),
                    closure_hash: Some(hit.closure_hash.clone()),
                    detail: format!(
                        "cached pass disagreed with fresh {:?} outcome",
                        fresh.outcome
                    ),
                });
                if let Some(cas) = store {
                    let purged =
                        cas.purge_escape_siblings(&hit.key_hex, &hit.closure_hash, &hit.nodeid)?;
                    for entry in purged {
                        if !purged_by_key.contains_key(&entry.key_hex) {
                            audit_events.push(AuditEvent {
                                kind: "cas.entry_purged".to_string(),
                                nodeid: Some(entry.nodeid.clone()),
                                key_hex: Some(entry.key_hex.clone()),
                                closure_hash: Some(entry.closure_hash.clone()),
                                detail: format!("purged due to {}", entry.reason),
                            });
                            purged_by_key.insert(entry.key_hex.clone(), entry);
                        }
                    }
                    cas.mark_volatile(
                        &hit.nodeid,
                        &format!("cache escape on key {}", hit.key_hex),
                        audited_at_unix,
                    )?;
                }
                if volatile_set.insert(hit.nodeid.clone()) {
                    audit_events.push(AuditEvent {
                        kind: "cas.nodeid_marked_volatile".to_string(),
                        nodeid: Some(hit.nodeid.clone()),
                        key_hex: Some(hit.key_hex.clone()),
                        closure_hash: Some(hit.closure_hash.clone()),
                        detail: if store.is_some() {
                            "marked volatile in local CAS store".to_string()
                        } else {
                            "flagged volatile for downstream purge".to_string()
                        },
                    });
                }
            }
            (CasOutcome::Pass, CasOutcome::Pass) => {
                verified_hits += 1;
            }
            (cached, fresh_out) if cached == fresh_out => {
                verified_hits += 1;
            }
            (cached, fresh_out) => {
                non_escape_discrepancies.push(NonEscapeDiscrepancy {
                    key_hex: hit.key_hex.clone(),
                    nodeid: hit.nodeid.clone(),
                    cached_outcome: cached,
                    fresh_outcome: fresh_out,
                });
            }
        }
    }

    let status = if !escapes.is_empty() {
        EscapeAuditStatus::EscapeDetected
    } else if sorted_hits.is_empty() || ground_truth.is_empty() || !missing_evidence.is_empty() {
        let reason = if sorted_hits.is_empty() {
            "no CAS hit records provided"
        } else if ground_truth.is_empty() {
            "no fresh ground-truth outcomes provided"
        } else {
            "one or more CAS hits lacked usable fresh ground-truth evidence"
        };
        audit_events.push(AuditEvent {
            kind: "cas.audit_incomplete".to_string(),
            nodeid: None,
            key_hex: None,
            closure_hash: None,
            detail: reason.to_string(),
        });
        EscapeAuditStatus::Incomplete
    } else {
        audit_events.push(AuditEvent {
            kind: "cas.audit_clean".to_string(),
            nodeid: None,
            key_hex: None,
            closure_hash: None,
            detail: format!("verified {} CAS hit(s) with zero escapes", verified_hits),
        });
        EscapeAuditStatus::Clean
    };

    Ok(EscapeAuditReport {
        schema: ESCAPE_AUDIT_SCHEMA.to_string(),
        status,
        audited_at_unix,
        hits_checked: sorted_hits.len(),
        ground_truth_count: ground_truth.len(),
        verified_hits,
        escapes,
        missing_evidence,
        non_escape_discrepancies,
        purged_entries: purged_by_key.into_values().collect(),
        volatile_nodeids: volatile_set.into_iter().collect(),
        audit_events,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cas::{CasKeyInput, CasPutRequest, CasResult};
    use crate::hermetic::{
        BaseResolution, BaseSourceKind, ControlFileRecord, ControlSource, CustodyClass,
        HermeticManifest, ManifestFile, SnapshotSource,
    };
    use crate::sha256::sha256_hex;

    fn hex(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn empty_env_digest() -> String {
        sha256_hex(
            serde_json::json!({
                "vars": BTreeMap::<String, String>::new(),
                "path_pins": Vec::<crate::hermetic::PathPin>::new(),
                "interpreter_pin": Option::<crate::hermetic::PathPin>::None,
            })
            .to_string()
            .as_bytes(),
        )
    }

    fn make_req(nodeid: &str, test_file: &str, shared_file: &str) -> CasPutRequest {
        let mut hashes = BTreeMap::new();
        hashes.insert(test_file.into(), hex(1));
        hashes.insert(shared_file.into(), hex(2));
        let key_input = CasKeyInput {
            nodeid: nodeid.into(),
            observed_files: vec![shared_file.into()],
            file_hashes: hashes,
            env_fingerprint: empty_env_digest(),
            engine_version: "engine-1".into(),
            plugin_version: "plugin-1".into(),
        };
        let events = format!(
            "{{\"event\":\"pass\",\"nodeid\":\"{nodeid}\",\"duration_s\":0.01,\"retry\":0}}\n"
        );
        let manifest = HermeticManifest {
            schema: "brigade.verify-hermetic.v1".into(),
            mode: "shadow".into(),
            tree_kind: "snapshot".into(),
            source: SnapshotSource {
                kind: "commit".into(),
                commit: Some("deadbeef".into()),
                git_tree: None,
                snapshot_id: Some(hex(0x44)),
                generation: Some(1),
            },
            base: BaseResolution {
                source: BaseSourceKind::MergeBase,
                commit: Some("base".into()),
                default_branch_tip: Some("tip".into()),
                reference: Some("refs/remotes/origin/main".into()),
                fallback_source: None,
                message: None,
            },
            custody_class: CustodyClass::BasePinned,
            custody_downgraded: false,
            control_files: vec![ControlFileRecord {
                path: "verify/required-check.json".into(),
                source: ControlSource::Base,
                sha256: Some(hex(0x55)),
                bytes: Some(12),
                mode: Some("100644".into()),
            }],
            files: vec![
                ManifestFile {
                    path: test_file.into(),
                    sha256: hex(1),
                    bytes: 1,
                    mode: "100644".into(),
                },
                ManifestFile {
                    path: shared_file.into(),
                    sha256: hex(2),
                    bytes: 1,
                    mode: "100644".into(),
                },
            ],
            links: vec![],
            skipped: vec![],
            env: BTreeMap::new(),
            path_pins: vec![],
            interpreter_pin: None,
            env_fingerprint: empty_env_digest(),
            snapshot_digest: hex(0x66),
        };
        CasPutRequest {
            key_input,
            result: CasResult {
                events_jsonl: events,
                outcome: CasOutcome::Pass,
                log_digests: vec![],
            },
            manifest,
            custody: None,
            created_at_unix: Some(10),
        }
    }

    #[test]
    fn escape_purges_sibling_closure_and_marks_volatile() {
        let store = CasStore::open_in_memory().unwrap();
        // Two nodeids in the same test file sharing the exact same closure hash.
        let e1 = store
            .put(&make_req(
                "tests/test_a.py::test_one",
                "tests/test_a.py",
                "src/a.py",
            ))
            .unwrap();
        let e2 = store
            .put(&make_req(
                "tests/test_a.py::test_two",
                "tests/test_a.py",
                "src/a.py",
            ))
            .unwrap();
        // An unrelated nodeid with a different closure hash.
        let e3 = store
            .put(&make_req(
                "tests/test_b.py::test_other",
                "tests/test_b.py",
                "src/b.py",
            ))
            .unwrap();
        assert_eq!(e1.key.closure_hash, e2.key.closure_hash);
        assert_ne!(e1.key.closure_hash, e3.key.closure_hash);

        let hits = vec![
            CasHitRecord {
                key_hex: e1.key.key_hex.clone(),
                nodeid: e1.key.nodeid.clone(),
                closure_hash: e1.key.closure_hash.clone(),
                cached_outcome: CasOutcome::Pass,
                env_fingerprint: None,
                source: Some("local".into()),
            },
            CasHitRecord {
                key_hex: e3.key.key_hex.clone(),
                nodeid: e3.key.nodeid.clone(),
                closure_hash: e3.key.closure_hash.clone(),
                cached_outcome: CasOutcome::Pass,
                env_fingerprint: None,
                source: Some("local".into()),
            },
        ];
        let mut truth = BTreeMap::new();
        truth.insert(
            e1.key.nodeid.clone(),
            RerunOutcome {
                nodeid: e1.key.nodeid.clone(),
                outcome: CasOutcome::Fail,
                conflict: false,
            },
        );
        truth.insert(
            e3.key.nodeid.clone(),
            RerunOutcome {
                nodeid: e3.key.nodeid.clone(),
                outcome: CasOutcome::Pass,
                conflict: false,
            },
        );

        let report = run_escape_audit(&hits, &truth, Some(&store), 500).unwrap();
        assert_eq!(report.status, EscapeAuditStatus::EscapeDetected);
        assert_eq!(report.escapes.len(), 1);
        assert_eq!(report.verified_hits, 1);
        assert_eq!(report.volatile_nodeids, vec![e1.key.nodeid.clone()]);
        assert_eq!(report.purged_entries.len(), 2);
        assert!(store.is_volatile(&e1.key.nodeid).unwrap());
        assert!(!store.is_volatile(&e3.key.nodeid).unwrap());
        // Both e1 and sibling e2 are purged; unrelated e3 survives.
        assert!(store.get(&e1.key.key_hex).unwrap().is_none());
        assert!(store.get(&e2.key.key_hex).unwrap().is_none());
        assert!(store.get(&e3.key.key_hex).unwrap().is_some());
        // Subsequent put for volatile nodeid is refused.
        assert!(
            store
                .put(&make_req(
                    "tests/test_a.py::test_one",
                    "tests/test_a.py",
                    "src/a.py"
                ))
                .is_err()
        );
    }

    #[test]
    fn missing_evidence_fails_closed_as_incomplete() {
        let truth = BTreeMap::new();
        let report_empty = run_escape_audit(&[], &truth, None, 10).unwrap();
        assert_eq!(report_empty.status, EscapeAuditStatus::Incomplete);

        let hits = vec![CasHitRecord {
            key_hex: hex(1),
            nodeid: "tests/test_a.py::test_missing".into(),
            closure_hash: hex(2),
            cached_outcome: CasOutcome::Pass,
            env_fingerprint: None,
            source: None,
        }];
        let report_missing = run_escape_audit(&hits, &truth, None, 10).unwrap();
        assert_eq!(report_missing.status, EscapeAuditStatus::Incomplete);
        assert_eq!(report_missing.missing_evidence.len(), 1);
        assert_eq!(
            report_missing.missing_evidence[0].reason,
            "missing_ground_truth"
        );
    }
}
