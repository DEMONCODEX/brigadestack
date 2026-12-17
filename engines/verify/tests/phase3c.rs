//! Phase 3C end-to-end: `brigade-verify quarantine` CLI surface
//! (`update`, `status`, `release`, `list`), retry-lineage classification,
//! duplicate idempotency, clean-streak auto-release at exact 50, failure
//! streak reset, stale >30d reporting, zero-suite percentage, and strict
//! malformed-input refusal without creating a store file.

use std::fs;
use std::path::PathBuf;
use std::process::{Command, Output};

use serde_json::Value;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_brigade-verify"))
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

fn parse_stdout_json(out: &Output) -> Value {
    assert!(
        out.status.success(),
        "expected exit 0, got {:?}\nstdout:\n{}\nstderr:\n{}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    serde_json::from_slice(&out.stdout).expect("stdout must be valid JSON")
}

#[test]
fn status_and_list_on_absent_db_do_not_create_file_and_report_null_percent() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("nested").join("quarantine.db");
    let db_str = db.to_str().unwrap();

    let st = parse_stdout_json(&run(&[
        "quarantine",
        "--db",
        db_str,
        "status",
        "--as-of-unix",
        "1700000000",
    ]));
    assert!(!db.exists(), "status must not create an absent DB");
    assert_eq!(st["mode"], "shadow");
    assert_eq!(st["suite_empty"], true);
    assert_eq!(st["totals"]["distinct_nodeids"], 0);
    assert!(st["quarantined_bps"].is_null());
    assert!(st["quarantined_percent"].is_null());
    assert_eq!(st["slo"]["slo_ok"], true);

    let ls = parse_stdout_json(&run(&[
        "quarantine",
        "--db",
        db_str,
        "list",
        "--as-of-unix",
        "1700000000",
    ]));
    assert!(!db.exists(), "list must not create an absent DB");
    assert_eq!(ls["count"], 0);
    assert_eq!(ls["nodeids"].as_array().unwrap().len(), 0);
}

#[test]
fn multi_stream_update_dedup_stale_and_manual_release() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("quarantine.db");
    let db_str = db.to_str().unwrap();

    // Split retry lineage across two shard event files (fail retry 0 in shard0,
    // pass retry 1 in shard1), plus a legacy recovered_on_retry and a clean pass.
    let shard0 = dir.path().join("shard0.jsonl");
    let shard1 = dir.path().join("shard1.jsonl");
    fs::write(
        &shard0,
        concat!(
            "{\"event\":\"fail\",\"nodeid\":\"tests/b.py::test_flake\",\"duration_s\":0.1,\"retry\":0}\n",
            "{\"event\":\"pass\",\"nodeid\":\"tests/a.py::test_clean\",\"duration_s\":0.1,\"retry\":0}\n",
        ),
    )
    .unwrap();
    fs::write(
        &shard1,
        concat!(
            "{\"event\":\"pass\",\"nodeid\":\"tests/b.py::test_flake\",\"duration_s\":0.1,\"retry\":1}\n",
            "{\"nodeid\":\"tests/c.py::test_legacy\",\"outcome\":\"passed\",\"duration_seconds\":0.2,\"attempt\":2,\"recovered_on_retry\":true}\n",
        ),
    )
    .unwrap();

    let s0 = shard0.to_str().unwrap();
    let s1 = shard1.to_str().unwrap();
    let t0 = 1_700_000_000i64;
    let t0_s = t0.to_string();

    let u1 = parse_stdout_json(&run(&[
        "quarantine",
        "--db",
        db_str,
        "update",
        "--events",
        s0,
        "--events",
        s1,
        "--observed-at-unix",
        &t0_s,
    ]));
    assert_eq!(u1["duplicate"], false);
    assert_eq!(u1["stream_count"], 2);
    assert_eq!(u1["observed_nodeids"], 3);
    assert_eq!(
        u1["newly_quarantined"],
        serde_json::json!(["tests/b.py::test_flake", "tests/c.py::test_legacy"])
    );

    // Re-ingest the exact same two files in reversed order without --run-id -> idempotent duplicate.
    let u2 = parse_stdout_json(&run(&[
        "quarantine",
        "--db",
        db_str,
        "update",
        "--events",
        s1,
        "--events",
        s0,
        "--observed-at-unix",
        &t0_s,
    ]));
    assert_eq!(u2["duplicate"], true);
    assert_eq!(u2["observed_nodeids"], 0);

    // Check stale boundary: exact 30 days (not stale) vs 30 days + 1s (stale).
    let at_30d = (t0 + 30 * 86_400).to_string();
    let st_30d = parse_stdout_json(&run(&[
        "quarantine",
        "--db",
        db_str,
        "status",
        "--as-of-unix",
        &at_30d,
    ]));
    assert_eq!(st_30d["totals"]["distinct_nodeids"], 3);
    assert_eq!(st_30d["totals"]["quarantined_count"], 2);
    assert_eq!(st_30d["totals"]["ingested_runs"], 1);
    assert_eq!(st_30d["stale_nodeids"].as_array().unwrap().len(), 0);
    assert_eq!(st_30d["slo"]["within_quarantined_budget"], false);
    assert_eq!(st_30d["slo"]["within_stale_budget"], true);

    let at_30d_plus_1 = (t0 + 30 * 86_400 + 1).to_string();
    let st_stale = parse_stdout_json(&run(&[
        "quarantine",
        "--db",
        db_str,
        "status",
        "--as-of-unix",
        &at_30d_plus_1,
    ]));
    assert_eq!(st_stale["stale_nodeids"].as_array().unwrap().len(), 2);
    assert_eq!(st_stale["stale_nodeids"][0]["action"], "fix_or_delete");
    assert_eq!(st_stale["slo"]["within_stale_budget"], false);
    assert_eq!(st_stale["slo"]["slo_ok"], false);

    // List --stale-only returns the 2 stale nodeids in sorted order.
    let ls_stale = parse_stdout_json(&run(&[
        "quarantine",
        "--db",
        db_str,
        "list",
        "--stale-only",
        "--as-of-unix",
        &at_30d_plus_1,
    ]));
    assert_eq!(ls_stale["count"], 2);
    assert_eq!(ls_stale["nodeids"][0]["nodeid"], "tests/b.py::test_flake");
    assert_eq!(ls_stale["nodeids"][1]["nodeid"], "tests/c.py::test_legacy");

    // Explicit manual release preserves history.
    let rel_time = (t0 + 31 * 86_400).to_string();
    let rel = parse_stdout_json(&run(&[
        "quarantine",
        "--db",
        db_str,
        "release",
        "--nodeid",
        "tests/b.py::test_flake",
        "--reason",
        "fixed timing race",
        "--actor",
        "maintainer",
        "--at-unix",
        &rel_time,
    ]));
    assert_eq!(rel["state"], "released");
    assert_eq!(rel["eligible_for_gate"], true);
    assert_eq!(rel["non_blocking"], false);
    assert_eq!(rel["history"].as_array().unwrap().len(), 3);

    // List --state released --include-history shows the released nodeid with history.
    let ls_rel = parse_stdout_json(&run(&[
        "quarantine",
        "--db",
        db_str,
        "list",
        "--state",
        "released",
        "--include-history",
        "--as-of-unix",
        &rel_time,
    ]));
    assert_eq!(ls_rel["count"], 1);
    assert_eq!(ls_rel["nodeids"][0]["nodeid"], "tests/b.py::test_flake");
    assert_eq!(
        ls_rel["nodeids"][0]["history"][2]["event_type"],
        "released_manual"
    );
}

#[test]
fn clean_streak_policy_override_and_malformed_input_refusal() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("quarantine.db");
    let db_str = db.to_str().unwrap();

    // Malformed JSONL must fail loudly without creating the DB or printing stdout.
    let bad_events = dir.path().join("bad.jsonl");
    fs::write(&bad_events, "{not json}\n").unwrap();
    let bad_out = run(&[
        "quarantine",
        "--db",
        db_str,
        "update",
        "--events",
        bad_events.to_str().unwrap(),
    ]);
    assert!(!bad_out.status.success());
    assert!(bad_out.stdout.is_empty());
    assert!(!db.exists(), "malformed input must not create DB");

    // Malformed policy JSON must fail loudly without creating the DB.
    let bad_policy = dir.path().join("bad-policy.json");
    fs::write(
        &bad_policy,
        r#"{"schema":"brigade.verify-quarantine-policy.v1","clean_streak_to_release":0}"#,
    )
    .unwrap();
    let good_flake = dir.path().join("flake.jsonl");
    fs::write(
        &good_flake,
        concat!(
            "{\"event\":\"fail\",\"nodeid\":\"tests/x.py::test_s\",\"duration_s\":0.1,\"retry\":0}\n",
            "{\"event\":\"pass\",\"nodeid\":\"tests/x.py::test_s\",\"duration_s\":0.1,\"retry\":1}\n",
        ),
    )
    .unwrap();
    let bad_pol_out = run(&[
        "quarantine",
        "--db",
        db_str,
        "update",
        "--events",
        good_flake.to_str().unwrap(),
        "--policy",
        bad_policy.to_str().unwrap(),
    ]);
    assert!(!bad_pol_out.status.success());
    assert!(!db.exists(), "invalid policy must not create DB");

    // Valid policy with clean_streak_to_release = 2: flake -> quarantine, 1 pass -> still quarantined,
    // 1 fail -> resets streak to 0, 2 passes -> auto-released.
    let policy_path = dir.path().join("policy.json");
    fs::write(
        &policy_path,
        r#"{"schema":"brigade.verify-quarantine-policy.v1","intermittent_threshold":1,"clean_streak_to_release":2,"max_quarantined_bps":200,"stale_after_days":30}"#,
    )
    .unwrap();
    let pol = policy_path.to_str().unwrap();

    let pass_file = dir.path().join("pass.jsonl");
    fs::write(
        &pass_file,
        "{\"event\":\"pass\",\"nodeid\":\"tests/x.py::test_s\",\"duration_s\":0.1,\"retry\":0}\n",
    )
    .unwrap();
    let fail_file = dir.path().join("fail.jsonl");
    fs::write(
        &fail_file,
        "{\"event\":\"fail\",\"nodeid\":\"tests/x.py::test_s\",\"duration_s\":0.1,\"retry\":0}\n",
    )
    .unwrap();

    parse_stdout_json(&run(&[
        "quarantine",
        "--db",
        db_str,
        "update",
        "--events",
        good_flake.to_str().unwrap(),
        "--run-id",
        "r0",
        "--observed-at-unix",
        "1000",
        "--policy",
        pol,
    ]));

    // 1st pass -> still quarantined
    let p1 = parse_stdout_json(&run(&[
        "quarantine",
        "--db",
        db_str,
        "update",
        "--events",
        pass_file.to_str().unwrap(),
        "--run-id",
        "r1",
        "--observed-at-unix",
        "1001",
        "--policy",
        pol,
    ]));
    assert!(p1["auto_released"].as_array().unwrap().is_empty());

    // Fail resets streak and records non-blocking failure
    let f1 = parse_stdout_json(&run(&[
        "quarantine",
        "--db",
        db_str,
        "update",
        "--events",
        fail_file.to_str().unwrap(),
        "--run-id",
        "r2",
        "--observed-at-unix",
        "1002",
        "--policy",
        pol,
    ]));
    assert_eq!(
        f1["non_blocking_quarantined_failures"],
        serde_json::json!(["tests/x.py::test_s"])
    );

    // Conflicting --run-id with different content must be refused
    let conflict = run(&[
        "quarantine",
        "--db",
        db_str,
        "update",
        "--events",
        pass_file.to_str().unwrap(),
        "--run-id",
        "r2",
        "--observed-at-unix",
        "1003",
        "--policy",
        pol,
    ]);
    assert!(!conflict.status.success());

    // Two clean passes after reset -> auto-released
    parse_stdout_json(&run(&[
        "quarantine",
        "--db",
        db_str,
        "update",
        "--events",
        pass_file.to_str().unwrap(),
        "--run-id",
        "r3",
        "--observed-at-unix",
        "1004",
        "--policy",
        pol,
    ]));
    let p_rel = parse_stdout_json(&run(&[
        "quarantine",
        "--db",
        db_str,
        "update",
        "--events",
        pass_file.to_str().unwrap(),
        "--run-id",
        "r4",
        "--observed-at-unix",
        "1005",
        "--policy",
        pol,
    ]));
    assert_eq!(
        p_rel["auto_released"],
        serde_json::json!(["tests/x.py::test_s"])
    );
}
