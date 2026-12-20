//! End-to-end behavior of the work core on temporary workspaces.

use std::fs;
use std::sync::{Arc, Barrier};
use std::thread;
use std::time::Duration;

use brigade_work::claims::{self, claim_record};
use brigade_work::json::{self, Value};
use brigade_work::ledger::{Ledger, LedgerSession, readiness_block_for_task, resolve_readiness};
use brigade_work::outcome::{self, OutcomeRecord};
use brigade_work::{
    BriefArgs, ClaimArgs, ErrorKind, NextSource, ReassignArgs, ReleaseArgs, Timestamp, Workspace,
    build_brief, claim_task, reassign_task, release_tasks,
};
use tempfile::TempDir;

fn workspace() -> (TempDir, Workspace) {
    let dir = tempfile::tempdir().unwrap();
    let workspace = Workspace::open(dir.path()).unwrap();
    (dir, workspace)
}

fn write_ledger(workspace: &Workspace, text: &str) {
    fs::create_dir_all(workspace.work_root()).unwrap();
    fs::write(workspace.tasks_path(), text).unwrap();
}

fn task(id: &str, created_at: &str) -> String {
    format!(
        r#"{{"id": "{id}", "text": "Do {id}", "status": "pending", "source": "manual", "type": "task", "priority": "normal", "acceptance": [], "created_at": "{created_at}", "updated_at": "{created_at}"}}"#
    )
}

fn seed(workspace: &Workspace, tasks: &[String], edges: &str) {
    write_ledger(
        workspace,
        &format!(
            r#"{{"version": 2, "tasks": [{}], "edges": [{edges}]}}"#,
            tasks.join(", ")
        ),
    );
}

fn seed_abc(workspace: &Workspace) {
    seed(
        workspace,
        &[
            task("a", "2026-01-01T00:00:00+00:00"),
            task("b", "2026-01-02T00:00:00+00:00"),
            task("c", "2026-01-03T00:00:00+00:00"),
        ],
        "",
    );
}

fn claim(
    workspace: &Workspace,
    task_id: &str,
    actor: &str,
    claim_id: &str,
) -> brigade_work::Result<brigade_work::ClaimOutcome> {
    claim_task(
        workspace,
        &ClaimArgs {
            task_id: Some(task_id.to_string()),
            actor: actor.to_string(),
            claim_id: Some(claim_id.to_string()),
            ..ClaimArgs::default()
        },
    )
}

fn stored_task(workspace: &Workspace, task_id: &str) -> Value {
    Ledger::read(workspace)
        .unwrap()
        .find_task(task_id)
        .unwrap()
        .clone()
}

fn lock_is_free(workspace: &Workspace) -> bool {
    !workspace.tasks_lock_path().exists()
}

#[test]
fn missing_ledger_reads_as_empty_and_writes_nothing() {
    let (_dir, workspace) = workspace();
    let ledger = Ledger::read(&workspace).unwrap();
    assert_eq!(
        ledger.to_value().to_line(),
        r#"{"edges": [], "tasks": [], "version": 2}"#
    );
    let err = claim(&workspace, "a", "alice", "claim-1").unwrap_err();
    assert_eq!((err.reason.as_str(), err.exit_code), ("unknown_task", 1));
    assert!(!workspace.tasks_path().exists());
    assert!(lock_is_free(&workspace));
    let brief = build_brief(&workspace, &BriefArgs::default()).unwrap();
    assert_eq!(brief.next_source, NextSource::DefaultReview);
    assert!(brief.pending_tasks.is_empty());
}

#[test]
fn legacy_v1_ledger_is_read_and_upgraded_on_write() {
    let (_dir, workspace) = workspace();
    // Version 1: no edges, no version-2 claim fields, plus a key this crate does not know.
    write_ledger(
        &workspace,
        r#"{"version": 1, "tasks": [{"id": "a", "text": "Old task", "created_at": "2025-01-01T00:00:00+00:00", "custom": {"keep": [1, 2.5, null]}}], "note": "kept"}"#,
    );
    let ledger = Ledger::read(&workspace).unwrap();
    assert!(resolve_readiness(&ledger).is_ready("a"));
    claim(&workspace, "a", "alice", "claim-1").unwrap();
    let raw = json::parse(&fs::read_to_string(workspace.tasks_path()).unwrap()).unwrap();
    assert_eq!(raw.get("version"), Some(&Value::int(2)));
    assert_eq!(raw.get("edges"), Some(&Value::Array(Vec::new())));
    assert_eq!(raw.get("note"), Some(&Value::str("kept")));
    let stored = stored_task(&workspace, "a");
    assert_eq!(
        stored.get("custom").unwrap().to_line(),
        r#"{"keep": [1, 2.5, null]}"#
    );
    assert_eq!(stored.get("status"), Some(&Value::str("in_progress")));
}

#[test]
fn legacy_flat_claim_fields_are_honored_and_replaced() {
    let (_dir, workspace) = workspace();
    write_ledger(
        &workspace,
        r#"{"tasks": [{"id": "a", "text": "Flat", "status": "in_progress", "assignee": "alice", "claim_id": "claim-old", "claimed_at": "2026-01-01T00:00:00+00:00", "item_revision": 4}]}"#,
    );
    let err = claim(&workspace, "a", "bob", "claim-new").unwrap_err();
    assert_eq!(err.reason, "already_claimed");
    assert_eq!(err.details.get("holder"), Some(&Value::str("alice")));
    let again = claim(&workspace, "a", "alice", "claim-old").unwrap();
    assert!(again.idempotent && !again.created);
    let moved = reassign_task(
        &workspace,
        &ReassignArgs {
            task_id: "a".into(),
            to_actor: "bob".into(),
            claim_id: Some("claim-old".into()),
            new_claim_id: Some("claim-new".into()),
            ..ReassignArgs::default()
        },
    )
    .unwrap();
    assert_eq!(moved.claim.item_revision, "5");
    let stored = stored_task(&workspace, "a");
    assert!(stored.get("claim_id").is_none() && stored.get("claimed_at").is_none());
    assert_eq!(claim_record(&stored).unwrap().claim_id, "claim-new");
}

#[test]
fn corrupt_partial_and_unsupported_ledgers_fail_closed() {
    let cases: [(&str, &str, &str); 9] = [
        ("{not json", "corrupt_ledger", "invalid JSON"),
        (
            r#"{"version": 2, "tasks": [{"id": "a""#,
            "corrupt_ledger",
            "invalid JSON",
        ),
        ("", "corrupt_ledger", "invalid JSON"),
        ("[]", "corrupt_ledger", "root must be an object"),
        (
            r#"{"version": 3, "tasks": []}"#,
            "unsupported_ledger_version",
            "newer than supported 2",
        ),
        (
            r#"{"version": 0}"#,
            "unsupported_ledger_version",
            "invalid version 0",
        ),
        (
            r#"{"version": "2"}"#,
            "unsupported_ledger_version",
            "invalid version '2'",
        ),
        (
            r#"{"version": true}"#,
            "unsupported_ledger_version",
            "invalid version True",
        ),
        (
            r#"{"version": 2.0}"#,
            "unsupported_ledger_version",
            "invalid version 2.0",
        ),
    ];
    for (text, reason, fragment) in cases {
        let (_dir, workspace) = workspace();
        write_ledger(&workspace, text);
        let err = Ledger::read(&workspace).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Ledger, "{text}");
        assert_eq!((err.reason.as_str(), err.exit_code), (reason, 2), "{text}");
        assert!(err.message.contains(fragment), "{text}: {err}");
        // Mutations and the brief refuse too, and the bad file is left exactly as found.
        assert_eq!(
            claim(&workspace, "a", "alice", "claim-1")
                .unwrap_err()
                .reason,
            reason
        );
        assert_eq!(
            build_brief(&workspace, &BriefArgs::default())
                .unwrap_err()
                .reason,
            reason
        );
        assert_eq!(fs::read_to_string(workspace.tasks_path()).unwrap(), text);
        assert!(lock_is_free(&workspace));
    }
}

#[test]
fn non_list_tasks_and_malformed_entries_are_tolerated() {
    let (_dir, workspace) = workspace();
    write_ledger(
        &workspace,
        r#"{"version": 2, "tasks": {"a": 1}, "edges": "nope"}"#,
    );
    let ledger = Ledger::read(&workspace).unwrap();
    assert!(ledger.tasks().is_empty() && ledger.edges().is_empty());

    write_ledger(
        &workspace,
        r#"{"tasks": ["junk", 7, {"text": "no id"}, {"id": "a", "text": "ok"}], "edges": [{"source": "a"}, "x", {"source": " a ", "target": "b", "type": "blocks"}]}"#,
    );
    let ledger = Ledger::read(&workspace).unwrap();
    assert_eq!(ledger.tasks().len(), 4);
    assert_eq!(ledger.edges().len(), 1);
    claim(&workspace, "a", "alice", "claim-1").unwrap();
    // The entries this crate cannot interpret survive the rewrite.
    assert_eq!(Ledger::read(&workspace).unwrap().tasks().len(), 4);
}

#[test]
fn claim_release_reclaim_tracks_revisions() {
    let (_dir, workspace) = workspace();
    seed_abc(&workspace);
    let first = claim(&workspace, "a", " alice ", "claim-1").unwrap();
    assert!(first.created && !first.idempotent);
    assert_eq!(first.assignee, "alice");
    assert_eq!(first.claim.item_revision, "1");
    assert!(Timestamp::parse_iso(&first.claim.claimed_at).is_some());
    let stored = stored_task(&workspace, "a");
    assert_eq!(stored.get("status"), Some(&Value::str("in_progress")));
    assert_eq!(stored.get("assignee"), Some(&Value::str("alice")));
    assert_eq!(
        stored.get("updated_at"),
        Some(&Value::str(first.claim.claimed_at.clone()))
    );
    assert_eq!(stored.get("claim").unwrap(), &first.claim.to_json());

    let released = release_tasks(
        &workspace,
        &ReleaseArgs {
            claim_ids: Some(vec!["claim-1".into()]),
            ..ReleaseArgs::default()
        },
    )
    .unwrap();
    assert_eq!(released.released.len(), 1);
    assert_eq!(released.released[0].released, first.claim);
    let stored = stored_task(&workspace, "a");
    assert_eq!(stored.get("status"), Some(&Value::str("pending")));
    assert_eq!(stored.get("item_revision"), Some(&Value::int(2)));
    for key in ["assignee", "claim", "claim_id", "claimed_at"] {
        assert!(stored.get(key).is_none(), "{key}");
    }

    let second = claim(&workspace, "a", "bob", "claim-2").unwrap();
    assert!(second.created);
    assert_eq!(second.claim.item_revision, "3");
    assert!(lock_is_free(&workspace));
}

#[test]
fn same_claim_id_is_idempotent_and_a_different_one_is_refused() {
    let (_dir, workspace) = workspace();
    seed_abc(&workspace);
    let first = claim(&workspace, "a", "alice", "claim-1").unwrap();
    let before = fs::read(workspace.tasks_path()).unwrap();

    let retry = claim(&workspace, "a", "alice", "claim-1").unwrap();
    assert!(retry.idempotent && !retry.created);
    assert_eq!(retry.claim, first.claim);

    // A different claim id is refused even for the same actor.
    for actor in ["alice", "bob"] {
        let err = claim(&workspace, "a", actor, "claim-2").unwrap_err();
        assert_eq!(err.kind, ErrorKind::Claim);
        assert_eq!(
            (err.reason.as_str(), err.exit_code),
            ("already_claimed", 13)
        );
        assert_eq!(err.message, "task a is held by alice");
        assert_eq!(err.details.get("claim_id"), Some(&Value::str("claim-1")));
    }
    assert_eq!(fs::read(workspace.tasks_path()).unwrap(), before);
}

#[test]
fn guards_and_fencing_mismatches_are_refused_without_writing() {
    let (_dir, workspace) = workspace();
    seed_abc(&workspace);
    claim(&workspace, "a", "alice", "claim-1").unwrap();
    let before = fs::read(workspace.tasks_path()).unwrap();

    let err = claim_task(
        &workspace,
        &ClaimArgs {
            task_id: Some("b".into()),
            actor: "bob".into(),
            if_status: Some("in_progress".into()),
            ..ClaimArgs::default()
        },
    )
    .unwrap_err();
    assert_eq!((err.reason.as_str(), err.exit_code), ("guard_mismatch", 13));
    assert_eq!(
        err.message,
        "guard mismatch: expected status 'in_progress', found 'pending'"
    );

    // A reaper that matched alice's old claim must not clear a newer one.
    let err = release_tasks(
        &workspace,
        &ReleaseArgs {
            task_ids: Some(vec!["a".into()]),
            if_actor: Some("bob".into()),
            ..ReleaseArgs::default()
        },
    )
    .unwrap_err();
    assert_eq!((err.reason.as_str(), err.exit_code), ("guard_mismatch", 13));
    assert_eq!(
        err.message,
        "guard mismatch: expected actor 'bob', found 'alice'"
    );
    assert!(err.details.contains_key("skipped"));

    let stale = release_tasks(
        &workspace,
        &ReleaseArgs {
            claim_ids: Some(vec!["claim-stale".into()]),
            ..ReleaseArgs::default()
        },
    )
    .unwrap();
    assert!(stale.released.is_empty() && stale.skipped.is_empty());

    let err = reassign_task(
        &workspace,
        &ReassignArgs {
            task_id: "a".into(),
            to_actor: "bob".into(),
            claim_id: Some("claim-stale".into()),
            ..ReassignArgs::default()
        },
    )
    .unwrap_err();
    assert_eq!(
        (err.reason.as_str(), err.exit_code),
        ("claim_id_mismatch", 13)
    );
    assert_eq!(
        err.details.get("actual_claim_id"),
        Some(&Value::str("claim-1"))
    );

    let err = reassign_task(
        &workspace,
        &ReassignArgs {
            task_id: "b".into(),
            to_actor: "bob".into(),
            ..ReassignArgs::default()
        },
    )
    .unwrap_err();
    assert_eq!((err.reason.as_str(), err.exit_code), ("not_claimed", 1));

    assert_eq!(fs::read(workspace.tasks_path()).unwrap(), before);
    assert!(lock_is_free(&workspace));
}

#[test]
fn empty_and_missing_filters_fail_closed() {
    let (_dir, workspace) = workspace();
    seed_abc(&workspace);
    claim(&workspace, "a", "alice", "claim-1").unwrap();
    let cases = [
        ReleaseArgs::default(),
        ReleaseArgs {
            actors: Some(Vec::new()),
            ..ReleaseArgs::default()
        },
        ReleaseArgs {
            actors: Some(vec!["  ".into()]),
            ..ReleaseArgs::default()
        },
        ReleaseArgs {
            task_ids: Some(vec!["a".into()]),
            if_actor: Some("".into()),
            ..ReleaseArgs::default()
        },
    ];
    for (index, args) in cases.iter().enumerate() {
        match release_tasks(&workspace, args) {
            Err(err) => {
                let expected = if index == 0 {
                    "missing_filter"
                } else {
                    "empty_filter"
                };
                assert_eq!(
                    (err.reason.as_str(), err.exit_code),
                    (expected, 2),
                    "case {index}"
                );
            }
            // A blank guard is reported per matched task, as in Python.
            Ok(outcome) => {
                assert!(outcome.released.is_empty(), "case {index}");
                assert_eq!(outcome.skipped[0].reason, "empty_filter");
            }
        }
    }
    let err = claim(&workspace, "b", "   ", "claim-2").unwrap_err();
    assert_eq!((err.reason.as_str(), err.exit_code), ("empty_filter", 2));
    assert!(claim_record(&stored_task(&workspace, "a")).is_some());
}

#[test]
fn concurrent_claims_of_one_task_have_exactly_one_winner() {
    let (_dir, workspace) = workspace();
    seed_abc(&workspace);
    let contenders = 12;
    let barrier = Arc::new(Barrier::new(contenders));
    let handles: Vec<_> = (0..contenders)
        .map(|index| {
            let workspace = workspace.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                claim(
                    &workspace,
                    "a",
                    &format!("actor-{index}"),
                    &format!("claim-{index}"),
                )
            })
        })
        .collect();
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    let winners: Vec<_> = results
        .iter()
        .filter_map(|result| result.as_ref().ok())
        .collect();
    assert_eq!(winners.len(), 1);
    assert!(winners[0].created);
    for err in results.iter().filter_map(|result| result.as_ref().err()) {
        assert_eq!(
            (err.reason.as_str(), err.exit_code),
            ("already_claimed", 13)
        );
        assert_eq!(
            err.details.get("holder"),
            Some(&Value::str(winners[0].assignee.clone()))
        );
    }
    let stored = claim_record(&stored_task(&workspace, "a")).unwrap();
    assert_eq!(stored, winners[0].claim);
    assert_eq!(stored.item_revision, "1");
    assert!(lock_is_free(&workspace));
}

#[test]
fn concurrent_claim_next_hands_out_each_task_once() {
    let (_dir, workspace) = workspace();
    let tasks: Vec<String> = (0..6)
        .map(|index| {
            task(
                &format!("t{index}"),
                &format!("2026-01-0{}T00:00:00+00:00", index + 1),
            )
        })
        .collect();
    seed(&workspace, &tasks, "");
    let barrier = Arc::new(Barrier::new(8));
    let handles: Vec<_> = (0..8)
        .map(|index| {
            let workspace = workspace.clone();
            let barrier = Arc::clone(&barrier);
            thread::spawn(move || {
                barrier.wait();
                claim_task(
                    &workspace,
                    &ClaimArgs {
                        actor: format!("actor-{index}"),
                        claim_next: true,
                        ..ClaimArgs::default()
                    },
                )
            })
        })
        .collect();
    let results: Vec<_> = handles
        .into_iter()
        .map(|handle| handle.join().unwrap())
        .collect();
    let mut claimed: Vec<String> = results
        .iter()
        .filter_map(|result| result.as_ref().ok())
        .map(|outcome| outcome.task_id.py_str())
        .collect();
    claimed.sort();
    assert_eq!(claimed, ["t0", "t1", "t2", "t3", "t4", "t5"]);
    let losers: Vec<_> = results
        .iter()
        .filter_map(|result| result.as_ref().err())
        .collect();
    assert_eq!(losers.len(), 2);
    for err in losers {
        assert_eq!((err.reason.as_str(), err.exit_code), ("no_ready", 1));
    }
}

#[test]
fn claim_next_prefers_priority_then_age() {
    let (_dir, workspace) = workspace();
    let urgent = task("late-urgent", "2026-03-01T00:00:00+00:00")
        .replace(r#""priority": "normal""#, r#""priority": " URGENT ""#);
    seed(
        &workspace,
        &[
            task("old-normal", "2026-01-01T00:00:00+00:00"),
            urgent,
            task("blocked", "2025-01-01T00:00:00+00:00"),
        ],
        r#"{"source": "old-normal", "target": "blocked", "type": "blocks"}"#,
    );
    let next = |actor: &str| {
        claim_task(
            &workspace,
            &ClaimArgs {
                actor: actor.into(),
                claim_next: true,
                ..ClaimArgs::default()
            },
        )
    };
    let first = next("alice").unwrap();
    assert_eq!(first.task_id, Value::str("late-urgent"));
    assert_eq!(first.ready_count, Some(2));
    assert!(first.claim.claim_id.starts_with("claim-") && first.claim.claim_id.len() == 38);
    assert_eq!(next("bob").unwrap().task_id, Value::str("old-normal"));
    assert_eq!(next("carol").unwrap_err().reason, "no_ready");
}

#[test]
fn readiness_blocks_claims_and_explains_why() {
    let (_dir, workspace) = workspace();
    seed(
        &workspace,
        &[
            task("a", "2026-01-01T00:00:00+00:00"),
            task("b", "2026-01-02T00:00:00+00:00"),
            task("parent", "2026-01-03T00:00:00+00:00"),
            task("child", "2026-01-04T00:00:00+00:00"),
            task("x", "2026-01-05T00:00:00+00:00"),
            task("y", "2026-01-06T00:00:00+00:00"),
            task("orphaned", "2026-01-07T00:00:00+00:00"),
            task("weird", "2026-01-08T00:00:00+00:00"),
            task("note", "2026-01-09T00:00:00+00:00"),
        ],
        r#"{"source": "a", "target": "b", "type": "blocks"},
           {"source": "parent", "target": "child", "type": "parent-child"},
           {"source": "a", "target": "parent", "type": "blocks"},
           {"source": "x", "target": "y", "type": "blocks"},
           {"source": "y", "target": "x", "type": "blocks"},
           {"source": "ghost", "target": "orphaned", "type": "blocks", "id": "edge-1"},
           {"source": "weird", "target": "note", "type": "Blocks"},
           {"source": "a", "target": "note", "type": "discovered-from"}"#,
    );
    let ledger = Ledger::read(&workspace).unwrap();
    let readiness = resolve_readiness(&ledger);
    let ready: Vec<&str> = readiness
        .ready
        .iter()
        .map(|item| item.id.as_str())
        .collect();
    assert_eq!(ready, ["a"]);
    let reason = |id: &str| readiness_block_for_task(&ledger, id).unwrap().reason;
    assert_eq!(reason("b"), "open_blockers");
    assert_eq!(reason("parent"), "parent_not_startable");
    assert_eq!(reason("child"), "open_blockers");
    assert_eq!(reason("x"), "dependency_cycle");
    assert_eq!(reason("orphaned"), "missing_dependency");
    assert_eq!(reason("weird"), "unknown_edge_type");
    assert_eq!(reason("note"), "unknown_edge_type");
    assert_eq!(reason("nope"), "not_ready");
    assert_eq!(readiness.cycles.len(), 1);
    assert_eq!(readiness.cycles[0].nodes, ["x", "y"]);
    assert_eq!(readiness.unknown_types, ["Blocks"]);
    assert_eq!(
        readiness.orphans[0].repair_commands,
        ["brigade work task edge remove --id edge-1"]
    );
    let child = readiness_block_for_task(&ledger, "child").unwrap();
    assert_eq!(child.blockers[0].id, "a");
    assert_eq!(child.blockers[0].via, ["parent", "child"]);

    let err = claim(&workspace, "b", "alice", "claim-1").unwrap_err();
    assert_eq!((err.reason.as_str(), err.exit_code), ("not_ready", 13));
    assert_eq!(
        err.message,
        "task b is not ready to start (reason=open_blockers)"
    );
    assert_eq!(
        err.details.get("block").unwrap().get("reason"),
        Some(&Value::str("open_blockers"))
    );

    // Finishing the blocker makes its dependents claimable.
    let text = fs::read_to_string(workspace.tasks_path()).unwrap();
    fs::write(
        workspace.tasks_path(),
        text.replacen(r#""status": "pending""#, r#""status": "done""#, 1),
    )
    .unwrap();
    claim(&workspace, "b", "alice", "claim-1").unwrap();
    let (unblocked, _) =
        brigade_work::ledger::close_side_effects(&Ledger::read(&workspace).unwrap(), "a");
    assert_eq!(
        unblocked
            .iter()
            .map(|item| item.id.as_str())
            .collect::<Vec<_>>(),
        ["child"]
    );
}

fn plan_receipt(decisions: &str) -> String {
    format!(
        r#"{{"schema": "brigade.plan-receipt.v1", "task_id": "a", "kind": "plan", "generation": 1, "decisions": {decisions}}}"#
    )
}

#[test]
fn plan_decision_gate_blocks_claims_until_resolved() {
    let (_dir, workspace) = workspace();
    seed_abc(&workspace);
    fs::create_dir_all(workspace.plans_dir()).unwrap();
    let receipt_path = workspace.plan_receipt_path("a", "plan");
    let pending = r#"[{"id": "db", "prompt": "Which store?", "options": ["sqlite", "json"]}]"#;
    fs::write(&receipt_path, plan_receipt(pending)).unwrap();
    let err = claim(&workspace, "a", "alice", "claim-1").unwrap_err();
    assert_eq!(
        (err.reason.as_str(), err.exit_code),
        ("unresolved_plan_decisions", 2)
    );
    assert!(err.message.ends_with("before dependent work begins: db"));

    // `claim --next` walks past the gated task instead of failing.
    let next = claim_task(
        &workspace,
        &ClaimArgs {
            actor: "alice".into(),
            claim_next: true,
            ..ClaimArgs::default()
        },
    )
    .unwrap();
    assert_eq!(next.task_id, Value::str("b"));
    assert_eq!(
        build_brief(&workspace, &BriefArgs::default())
            .unwrap()
            .next_task_id,
        Some(Value::str("c"))
    );

    fs::write(&receipt_path, "{broken").unwrap();
    let err = claim(&workspace, "a", "alice", "claim-1").unwrap_err();
    assert_eq!(
        (err.reason.as_str(), err.exit_code),
        ("corrupt_plan_receipt", 2)
    );

    fs::write(
        &receipt_path,
        plan_receipt(r#"[{"id": "db", "options": []}]"#),
    )
    .unwrap();
    let err = claim(&workspace, "a", "alice", "claim-1").unwrap_err();
    assert_eq!(err.reason, "malformed_plan_decisions");
    assert_eq!(
        err.message,
        "plan receipt decisions[0] field 'options' must be a non-empty list of non-empty strings"
    );

    let resolved = r#"[{"id": "db", "prompt": "Which store?", "options": ["sqlite", "json"], "selected": "json", "rationale": "matches Python", "evidence_ref": "docs/x.md"}]"#;
    fs::write(&receipt_path, plan_receipt(resolved)).unwrap();
    assert!(claim(&workspace, "a", "alice", "claim-1").unwrap().created);
}

#[test]
fn stamped_plan_binding_must_match_the_receipt() {
    let (_dir, workspace) = workspace();
    let decisions = json::parse("[]").unwrap();
    let digest = brigade_work::plans::plan_receipt_digest(
        &Value::str("a"),
        &Value::str("plan"),
        &Value::int(1),
        &decisions,
    );
    let bound = task("a", "2026-01-01T00:00:00+00:00").replacen(
        '{',
        &format!(r#"{{"plan_receipt": {{"schema": "brigade.plan-receipt.v1", "task_id": "a", "kind": "plan", "generation": 1, "digest": "{digest}"}}, "#),
        1,
    );
    seed(&workspace, &[bound], "");
    let err = claim(&workspace, "a", "alice", "claim-1").unwrap_err();
    assert_eq!(
        (err.reason.as_str(), err.exit_code),
        ("missing_plan_receipt", 2)
    );

    fs::create_dir_all(workspace.plans_dir()).unwrap();
    let receipt_path = workspace.plan_receipt_path("a", "plan");
    fs::write(
        &receipt_path,
        plan_receipt("[]").replace(r#""generation": 1"#, r#""generation": 2"#),
    )
    .unwrap();
    assert_eq!(
        claim(&workspace, "a", "alice", "claim-1")
            .unwrap_err()
            .reason,
        "plan_receipt_mismatch"
    );
    // Decisions edited after the binding was stamped no longer match its digest.
    let edited = r#"[{"id": "db", "options": ["x"], "selected": "x", "rationale": "r", "evidence_ref": "e"}]"#;
    fs::write(&receipt_path, plan_receipt(edited)).unwrap();
    assert_eq!(
        claim(&workspace, "a", "alice", "claim-1")
            .unwrap_err()
            .reason,
        "plan_receipt_mismatch"
    );
    fs::write(&receipt_path, plan_receipt("[]")).unwrap();
    assert!(claim(&workspace, "a", "alice", "claim-1").unwrap().created);
}

#[test]
fn a_held_lock_times_out_instead_of_overwriting() {
    let (_dir, workspace) = workspace();
    seed_abc(&workspace);
    let before = fs::read(workspace.tasks_path()).unwrap();
    let holder = LedgerSession::begin(&workspace).unwrap();
    let impatient = workspace
        .clone()
        .with_ledger_lock_deadline(Duration::from_millis(150));
    let err = claim(&impatient, "a", "alice", "claim-1").unwrap_err();
    assert_eq!(err.kind, ErrorKind::LockTimeout);
    assert!(
        err.message
            .starts_with("task ledger lock stayed busy for 0.15s: ")
    );
    assert_eq!(fs::read(workspace.tasks_path()).unwrap(), before);
    // A session dropped without commit writes nothing and frees the lock.
    drop(holder);
    assert_eq!(fs::read(workspace.tasks_path()).unwrap(), before);
    assert!(claim(&impatient, "a", "alice", "claim-1").unwrap().created);
}

#[test]
fn crashed_writer_debris_does_not_corrupt_or_block_the_ledger() {
    let (_dir, workspace) = workspace();
    seed_abc(&workspace);
    // A writer that died mid-write leaves a partial temp file beside the ledger
    // and its lock directory behind; the ledger itself is still the old version.
    fs::write(
        workspace.work_root().join(".tasks.json.deadbeef.tmp"),
        r#"{"version": 2, "tasks": [{"id""#,
    )
    .unwrap();
    let lock = workspace.tasks_lock_path();
    fs::create_dir(&lock).unwrap();
    let dead_pid = {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        child.wait().unwrap();
        child.id()
    };
    fs::write(lock.join("pid"), format!("{dead_pid}\n")).unwrap();
    assert_eq!(Ledger::read(&workspace).unwrap().tasks().len(), 3);
    let quick = workspace
        .clone()
        .with_ledger_lock_deadline(Duration::from_secs(5));
    assert!(claim(&quick, "a", "alice", "claim-1").unwrap().created);
    assert!(lock_is_free(&workspace));
    // The rewrite is a complete document, and no temp file of ours is left over.
    let ledger = Ledger::read(&workspace).unwrap();
    assert_eq!(ledger.tasks().len(), 3);
    let leftovers: Vec<String> = fs::read_dir(workspace.work_root())
        .unwrap()
        .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(".tmp") && name != ".tasks.json.deadbeef.tmp")
        .collect();
    assert!(leftovers.is_empty(), "{leftovers:?}");
}

#[test]
fn stale_claims_are_reported_and_released_by_age() {
    let (_dir, workspace) = workspace();
    seed_abc(&workspace);
    claim(&workspace, "a", "alice", "claim-a").unwrap();
    claim(&workspace, "b", "bob", "claim-b").unwrap();
    // Backdate alice's claim by 30 hours.
    let old = Timestamp(Timestamp::now().0 - 30 * 3_600_000_000).isoformat();
    let fresh = claim_record(&stored_task(&workspace, "a"))
        .unwrap()
        .claimed_at;
    let text = fs::read_to_string(workspace.tasks_path()).unwrap();
    fs::write(workspace.tasks_path(), text.replace(&fresh, &old)).unwrap();

    let ledger = Ledger::read(&workspace).unwrap();
    let stale = claims::list_stale_claims(&ledger, 24.0, Timestamp::now());
    assert_eq!(stale.len(), 1);
    assert_eq!(stale[0].assignee, "alice");
    assert!((30.0..30.1).contains(&stale[0].age_hours));

    let brief = build_brief(&workspace, &BriefArgs::default()).unwrap();
    assert_eq!(brief.active_claims.len(), 2);
    assert_eq!(brief.stale_claims.len(), 1);
    assert_eq!(brief.next_task_id, Some(Value::str("c")));

    let released = release_tasks(
        &workspace,
        &ReleaseArgs {
            stale_after_hours: Some(24.0),
            ..ReleaseArgs::default()
        },
    )
    .unwrap();
    assert_eq!(released.released.len(), 1);
    assert_eq!(released.released[0].task_id, Value::str("a"));
    assert!(claim_record(&stored_task(&workspace, "b")).is_some());
}

#[test]
fn brief_round_trips_sessions_tasks_and_claims() {
    let (_dir, workspace) = workspace();
    seed(
        &workspace,
        &[
            task("a", "2026-01-01T00:00:00+00:00"),
            task("b", "2026-01-02T00:00:00+00:00"),
        ],
        r#"{"source": "a", "target": "b", "type": "blocks"}"#,
    );
    let root = workspace.work_root();
    for (name, body) in [
        (
            "20260101-000000-first",
            r#"{"id": "first", "status": "ended", "title": "First", "started_at": "2026-01-01T00:00:00+00:00", "ended_at": "2026-01-01T01:00:00+00:00", "notes": [{"text": "n1"}, {"text": "n2"}], "end": {"git": {"branch": "main", "dirty_files": ["x", "y"]}, "dogfood": {"next": "ship it"}}}"#,
        ),
        (
            "20260102-000000-second",
            r#"{"status": "active", "title": "Second", "started_at": "2026-01-02T00:00:00+00:00"}"#,
        ),
        ("broken", "{nope"),
    ] {
        fs::create_dir_all(root.join(name)).unwrap();
        fs::write(root.join(name).join("session.json"), body).unwrap();
    }
    fs::create_dir_all(root.join("plans")).unwrap();
    fs::write(workspace.current_path(), "20260102-000000-second\n").unwrap();
    claim(&workspace, "a", "alice", "claim-1").unwrap();

    let brief = build_brief(
        &workspace,
        &BriefArgs {
            limit: 1,
            ..BriefArgs::default()
        },
    )
    .unwrap();
    assert_eq!(brief.skipped_sessions, 1);
    assert_eq!(brief.recent_sessions.len(), 1);
    let latest = brief.latest_session.as_ref().unwrap();
    assert_eq!(
        latest.get("id"),
        Some(&Value::str("20260102-000000-second"))
    );
    let active = brief.active_session.as_ref().unwrap();
    assert_eq!(active.get("valid"), Some(&Value::Bool(true)));
    assert_eq!(active.get("title"), Some(&Value::str("Second")));
    assert_eq!(
        brief.suggested_command,
        "brigade work end --note \"...\" --handoff"
    );
    assert_eq!(brief.pending_tasks.len(), 1);
    assert!(brief.ready_tasks.is_empty());
    assert_eq!(brief.next_source, NextSource::TaskLedgerBlocked);
    assert_eq!(brief.next, "Do b");

    // The JSON form parses back to the same payload and keeps the Python key names.
    let payload = brief.to_json();
    let reparsed = json::parse(&payload.to_pretty()).unwrap();
    assert_eq!(reparsed, payload);
    for key in [
        "target",
        "active_session",
        "latest_session",
        "recent_sessions",
        "skipped_sessions",
        "tasks_path",
        "pending_tasks",
        "ready_tasks",
        "ready",
        "next",
        "next_source",
        "task_id",
        "suggested_command",
        "claims",
        "outcome_loop",
    ] {
        assert!(payload.get(key).is_some(), "{key}");
    }
    let ready = payload.get("ready").unwrap();
    assert_eq!(ready.get("blocked_count"), Some(&Value::int(1)));
    assert_eq!(ready.get("pending_count"), Some(&Value::int(1)));
    assert_eq!(
        payload.get("claims").unwrap().get("active_count"),
        Some(&Value::int(1))
    );

    let first = build_brief(
        &workspace,
        &BriefArgs {
            limit: 5,
            ..BriefArgs::default()
        },
    )
    .unwrap();
    let older = &first.recent_sessions[1];
    assert_eq!(older.get("latest_note"), Some(&Value::str("n2")));
    assert_eq!(older.get("branch"), Some(&Value::str("main")));
    assert_eq!(older.get("dirty_files"), Some(&Value::int(2)));
    assert_eq!(older.get("next"), Some(&Value::str("ship it")));
}

fn record(artifact: &str, signal: i64) -> OutcomeRecord {
    OutcomeRecord {
        artifact_id: artifact.to_string(),
        artifact_kind: "card".to_string(),
        task_id: "task-1".to_string(),
        source: "verify".to_string(),
        signal_value: signal,
        evidence_ref: ".brigade/work/verify-runs/r1/receipt.json".to_string(),
        ts: "2026-01-01T00:00:00+00:00".to_string(),
        ..OutcomeRecord::default()
    }
}

#[test]
fn outcome_records_round_trip_with_a_valid_digest_chain() {
    let (_dir, workspace) = workspace();
    assert!(outcome::load_records(&workspace).is_empty());
    assert_eq!(outcome::validate_ledger(&workspace).unwrap(), None);

    let mut rich = record("card-b", -1);
    rich.content_fingerprint = Some("ab".repeat(32));
    rich.context = json::parse(r#"{"harness": "codex", "nested": {"digest": "content"}}"#)
        .unwrap()
        .as_object()
        .cloned();
    rich.attribution_source = brigade_work::AttributionSource::SessionObserved;
    let first = outcome::append_records(&workspace, &[record("card-a", 1), rich.clone()]).unwrap();
    let second = outcome::append_records(&workspace, &[record("card-ü", 0)]).unwrap();
    assert_eq!(first.len(), 2);
    assert_eq!(
        outcome::validate_ledger(&workspace).unwrap(),
        Some(second[0].clone())
    );

    let loaded = outcome::load_records(&workspace);
    assert_eq!(loaded, [record("card-a", 1), rich, record("card-ü", 0)]);
    let rows = outcome::load_rows(&workspace);
    assert_eq!(rows[0].get("prev_digest"), Some(&Value::Null));
    assert_eq!(
        rows[1].get("prev_digest"),
        Some(&Value::str(first[0].clone()))
    );
    assert_eq!(
        rows[2].get("prev_digest"),
        Some(&Value::str(first[1].clone()))
    );
    assert_eq!(rows[0].get("schema_version"), Some(&Value::int(1)));
    assert!(rows[0].get("context").is_none());
    // The file is ASCII JSONL with one newline-terminated row per record.
    let raw = fs::read_to_string(workspace.outcome_records_path()).unwrap();
    assert!(raw.is_ascii() && raw.ends_with('\n') && raw.lines().count() == 3);
    assert_eq!(fs::read(workspace.outcome_lock_path()).unwrap(), b"\0");

    let brief = build_brief(&workspace, &BriefArgs::default()).unwrap();
    assert_eq!(brief.outcome.record_count, 3);
    assert_eq!(brief.outcome.last_digest, Some(second[0].clone()));
    assert_eq!(brief.outcome.chain_error, None);
}

#[test]
fn tampered_or_broken_outcome_ledgers_refuse_appends() {
    let (_dir, workspace) = workspace();
    outcome::append_records(&workspace, &[record("card-a", 1), record("card-b", 1)]).unwrap();
    let path = workspace.outcome_records_path();
    let good = fs::read_to_string(&path).unwrap();
    let lines: Vec<&str> = good.lines().collect();

    let cases = [
        (
            good.replacen(r#""signal_value": 1"#, r#""signal_value": -1"#, 1),
            "ledger corrupt at line 1: digest mismatch",
        ),
        (
            format!("{}\n", lines[1]),
            "ledger corrupt at line 1: digest chain break",
        ),
        (
            format!("{}\n\n{}\n", lines[0], lines[1]),
            "ledger corrupt at line 2: empty",
        ),
        (
            format!("{}\nnot json\n", lines[0]),
            "ledger corrupt at line 2: is not valid JSON",
        ),
        (
            format!("{}\n[1]\n", lines[0]),
            "ledger corrupt at line 2: is not an object",
        ),
    ];
    for (content, expected) in cases {
        fs::write(&path, &content).unwrap();
        let err = outcome::append_records(&workspace, &[record("card-c", 1)]).unwrap_err();
        assert_eq!(err.kind, ErrorKind::Outcome);
        assert!(err.message.starts_with(expected), "{err}");
        assert!(err.message.contains("brigade outcome doctor"));
        assert_eq!(fs::read_to_string(&path).unwrap(), content);
    }
    // Lenient readers still see what parses; the brief reports the break.
    assert_eq!(outcome::load_records(&workspace).len(), 1);
    let brief = build_brief(&workspace, &BriefArgs::default()).unwrap();
    assert!(brief.outcome.chain_error.is_some());
}

#[test]
fn interrupted_outcome_appends_are_truncated_or_finalized() {
    let (_dir, workspace) = workspace();
    outcome::append_records(&workspace, &[record("card-a", 1), record("card-b", 1)]).unwrap();
    let path = workspace.outcome_records_path();
    let good = fs::read_to_string(&path).unwrap();
    let first_line_end = good.find('\n').unwrap() + 1;

    // A row cut off mid-write is dropped; the completed row before it stays.
    fs::write(&path, &good[..good.len() - 20]).unwrap();
    assert!(
        outcome::validate_ledger(&workspace)
            .unwrap_err()
            .message
            .contains("incomplete trailing record")
    );
    outcome::append_records(&workspace, &[record("card-c", 1)]).unwrap();
    let ids: Vec<String> = outcome::load_records(&workspace)
        .into_iter()
        .map(|r| r.artifact_id)
        .collect();
    assert_eq!(ids, ["card-a", "card-c"]);
    assert!(
        fs::read_to_string(&path)
            .unwrap()
            .starts_with(&good[..first_line_end])
    );
    outcome::validate_ledger(&workspace).unwrap();

    // A complete, signed, correctly linked row that only lacks its newline is kept.
    fs::write(&path, good.trim_end_matches('\n')).unwrap();
    outcome::append_records(&workspace, &[record("card-c", 1)]).unwrap();
    let ids: Vec<String> = outcome::load_records(&workspace)
        .into_iter()
        .map(|r| r.artifact_id)
        .collect();
    assert_eq!(ids, ["card-a", "card-b", "card-c"]);
    outcome::validate_ledger(&workspace).unwrap();

    // Legacy rows without a digest are passed over rather than rejected.
    fs::write(
        &path,
        "{\"artifact_id\": \"legacy\", \"signal_value\": \"1\"}\n",
    )
    .unwrap();
    let digests = outcome::append_records(&workspace, &[record("card-d", 1)]).unwrap();
    let rows = outcome::load_rows(&workspace);
    assert_eq!(rows[1].get("prev_digest"), Some(&Value::Null));
    assert_eq!(
        outcome::validate_ledger(&workspace).unwrap(),
        Some(digests[0].clone())
    );
    assert_eq!(outcome::load_records(&workspace)[0].signal_value, 1);
}

#[cfg(unix)]
#[test]
fn a_busy_outcome_lock_is_reported_not_bypassed() {
    use std::os::unix::io::AsRawFd;
    let (_dir, workspace) = workspace();
    outcome::append_records(&workspace, &[record("card-a", 1)]).unwrap();
    let before = fs::read(workspace.outcome_records_path()).unwrap();
    let holder = fs::File::open(workspace.outcome_lock_path()).unwrap();
    // SAFETY: flock on a descriptor owned by this test.
    assert_eq!(
        unsafe { libc::flock(holder.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) },
        0
    );
    let impatient = workspace
        .clone()
        .with_outcome_lock_wait(Duration::from_millis(100));
    let err = outcome::append_records(&impatient, &[record("card-b", 1)]).unwrap_err();
    assert!(
        err.message
            .starts_with("could not acquire outcome ledger lock: "),
        "{err}"
    );
    assert_eq!(fs::read(workspace.outcome_records_path()).unwrap(), before);
    drop(holder);
    outcome::append_records(&impatient, &[record("card-b", 1)]).unwrap();
}

#[test]
fn concurrent_outcome_appends_keep_one_unbroken_chain() {
    let (_dir, workspace) = workspace();
    let handles: Vec<_> = (0..8)
        .map(|index| {
            let workspace = workspace.clone();
            thread::spawn(move || {
                for round in 0..5 {
                    outcome::append_records(
                        &workspace,
                        &[record(&format!("card-{index}-{round}"), 1)],
                    )
                    .unwrap();
                }
            })
        })
        .collect();
    for handle in handles {
        handle.join().unwrap();
    }
    outcome::validate_ledger(&workspace).unwrap();
    assert_eq!(outcome::load_records(&workspace).len(), 40);
}

#[test]
fn outcome_target_inside_a_repo_must_be_a_workspace() {
    let dir = tempfile::tempdir().unwrap();
    let init = std::process::Command::new("git")
        .args(["init", "-q"])
        .arg(dir.path())
        .status();
    if !init.is_ok_and(|status| status.success()) {
        eprintln!("skipped: git is not available");
        return;
    }
    let sub = dir.path().join("pkg");
    fs::create_dir(&sub).unwrap();
    let nested = Workspace::open(&sub).unwrap();
    let err = outcome::append_records(&nested, &[record("card-a", 1)]).unwrap_err();
    assert!(
        err.message
            .contains("lacks .brigade/config.json; rerun with --target"),
        "{err}"
    );
    assert!(!nested.outcome_records_path().exists());
    fs::create_dir(sub.join(".brigade")).unwrap();
    fs::write(sub.join(".brigade/config.json"), "{}").unwrap();
    outcome::append_records(&nested, &[record("card-a", 1)]).unwrap();
    outcome::append_records(
        &Workspace::open(dir.path()).unwrap(),
        &[record("card-a", 1)],
    )
    .unwrap();
}

#[test]
fn invalid_targets_are_rejected() {
    let dir = tempfile::tempdir().unwrap();
    let err = Workspace::open(dir.path().join("missing")).unwrap_err();
    assert_eq!((err.kind, err.exit_code), (ErrorKind::InvalidTarget, 2));
    let file = dir.path().join("file");
    fs::write(&file, "").unwrap();
    assert_eq!(
        Workspace::open(&file).unwrap_err().kind,
        ErrorKind::InvalidTarget
    );
}
