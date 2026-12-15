//! Phase 1D: `brigade-verify summarize` turns merged nightly JSONL
//! artifacts into the final-outcome lists shadow reporting consumes:
//! every terminal nodeid (the known set) and the ground-truth failures,
//! folded with the same retry rules `evaluate` applies. The fold must
//! live here, in the engine, not in a second implementation in the
//! nightly report script.

use brigade_verify_engine::{TerminalOutcome, parse_batch};

fn write_events(dir: &std::path::Path, name: &str, lines: &[&str]) -> std::path::PathBuf {
    let path = dir.join(name);
    std::fs::write(&path, lines.join("\n") + "\n").unwrap();
    path
}

#[test]
fn summarize_cli_folds_merged_shard_events_into_ground_truth() {
    let dir = tempfile::tempdir().unwrap();
    // Two shard files, as the nightly matrix uploads them. Nodeid "a"
    // fails on retry 0 in shard 0 and passes on retry 1 (recovered);
    // "b" passes in shard 0 and conflicts in shard 1 at the same retry;
    // "c" is a plain failure; "d" only skipped.
    let s0 = write_events(
        dir.path(),
        "verify-events-0.jsonl",
        &[
            r#"{"event":"fail","nodeid":"a","duration_s":1,"retry":0,"touched":["src/foo.py"]}"#,
            r#"{"event":"pass","nodeid":"b","duration_s":1,"retry":0}"#,
            r#"{"event":"fail","nodeid":"c","duration_s":1,"retry":0}"#,
        ],
    );
    let s1 = write_events(
        dir.path(),
        "verify-events-1.jsonl",
        &[
            r#"{"event":"pass","nodeid":"a","duration_s":1,"retry":1,"touched":["src/foo.py"]}"#,
            r#"{"event":"fail","nodeid":"b","duration_s":1,"retry":0}"#,
            r#"{"event":"skip","nodeid":"d","reason":"no db"}"#,
        ],
    );

    let out = std::process::Command::new(env!("CARGO_BIN_EXE_brigade-verify"))
        .args([
            "summarize",
            "--events",
            &s0.to_string_lossy(),
            "--events",
            &s1.to_string_lossy(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "summarize CLI failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value =
        serde_json::from_slice(&out.stdout).expect("summarize must print JSON");
    let list = |key: &str| -> Vec<String> {
        value[key]
            .as_array()
            .unwrap_or_else(|| panic!("{key} must be an array"))
            .iter()
            .map(|v| v.as_str().unwrap().to_string())
            .collect()
    };
    assert_eq!(list("terminal_nodeids"), ["a", "b", "c", "d"]);
    assert_eq!(list("passed_nodeids"), ["a"]);
    assert_eq!(list("recovered_on_retry_nodeids"), ["a"]);
    // c failed outright; b is conflicted with a deterministic fail
    // outcome, so it stays in the ground-truth failures.
    assert_eq!(list("failed_nodeids"), ["b", "c"]);
    assert_eq!(list("conflicted_nodeids"), ["b"]);
    assert_eq!(list("skipped_nodeids"), ["d"]);
    assert!(list("error_nodeids").is_empty());

    // The library fold agrees with the CLI, and a recovered nodeid is a
    // final pass, never a ground-truth failure.
    let mut text = std::fs::read_to_string(&s0).unwrap();
    text.push_str(&std::fs::read_to_string(&s1).unwrap());
    let batch = parse_batch(&text, "merged.jsonl").unwrap();
    let summary = batch.summarize();
    assert_eq!(summary.failed_nodeids, ["b", "c"]);
    assert_eq!(
        batch.aggregate()["a"].outcome,
        TerminalOutcome::Pass,
        "recovered-on-retry must fold to pass"
    );
}

#[test]
fn summarize_cli_rejects_missing_files_like_edges() {
    let out = std::process::Command::new(env!("CARGO_BIN_EXE_brigade-verify"))
        .args(["summarize", "--events", "does-not-exist.jsonl"])
        .output()
        .unwrap();
    assert!(!out.status.success(), "missing events file must fail");
}
