//! Phase 3B end-to-end: the opt-in `brigade-verify changed-lines` CLI
//! (diff from a file or stdin, repeatable event streams, policy waivers,
//! threshold override, deterministic JSON, and non-clap exit codes).

use std::io::Write;
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

use brigade_verify_engine::CHANGED_LINES_POLICY_SCHEMA;
use serde_json::Value;

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_brigade-verify"))
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

fn run_stdin(args: &[&str], stdin: &[u8]) -> Output {
    let mut child = Command::new(bin())
        .args(args)
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    child.stdin.take().unwrap().write_all(stdin).unwrap();
    child.wait_with_output().unwrap()
}

fn json(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e}); stderr: {}",
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn write(dir: &Path, name: &str, text: &str) -> String {
    let path = dir.join(name);
    std::fs::write(&path, text).unwrap();
    path.to_str().unwrap().to_string()
}

// src/app.py gains executable lines 10, 11, 12 plus a comment at 13;
// engines/gen/out.rs gains executable lines 1 and 2; old.py is deleted.
const DIFF: &str = concat!(
    "diff --git a/src/app.py b/src/app.py\n",
    "index 1111111..2222222 100644\n",
    "--- a/src/app.py\n",
    "+++ b/src/app.py\n",
    "@@ -10 +10,4 @@ def run():\n",
    "-    return 0\n",
    "+    a = 1\n",
    "+    b = 2\n",
    "+    return a + b\n",
    "+    # done\n",
    "diff --git a/engines/gen/out.rs b/engines/gen/out.rs\n",
    "new file mode 100644\n",
    "--- /dev/null\n",
    "+++ b/engines/gen/out.rs\n",
    "@@ -0,0 +1,2 @@\n",
    "+pub fn gen() {}\n",
    "+pub fn more() {}\n",
    "diff --git a/old.py b/old.py\n",
    "deleted file mode 100644\n",
    "--- a/old.py\n",
    "+++ /dev/null\n",
    "@@ -1 +0,0 @@\n",
    "-x = 1\n",
);

const SHARD0: &str = concat!(
    "{\"event\":\"fail\",\"nodeid\":\"tests/test_app.py::t\",\"duration_s\":1,\"retry\":0,\"covered\":[[\"src/app.py\",10,10]]}\n",
    "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::t\",\"duration_s\":1,\"retry\":1,\"covered\":[[\"src/app.py\",10,10],[\"src/app.py\",11,11]]}\n",
);
const SHARD1: &str = "{\"event\":\"pass\",\"nodeid\":\"tests/test_app.py::u\",\"duration_s\":1,\"retry\":0,\"covered\":[[\"src/app.py\",11,12]]}\n";

fn uncovered(report: &Value, path: &str) -> Vec<u64> {
    report["files"]
        .as_array()
        .unwrap()
        .iter()
        .find(|f| f["path"] == path)
        .unwrap()["uncovered_lines"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_u64().unwrap())
        .collect()
}

#[test]
fn shards_union_and_waiver_keeps_lines_visible() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let diff = write(dir, "change.diff", DIFF);
    let s0 = write(dir, "shard0.jsonl", SHARD0);
    let s1 = write(dir, "shard1.jsonl", SHARD1);

    // Without a waiver: 3 of 5 gated lines covered = 6000 bps < 8000.
    let out = run(&[
        "changed-lines",
        "--diff",
        &diff,
        "--events",
        &s0,
        "--events",
        &s1,
    ]);
    assert_eq!(
        out.status.code(),
        Some(6),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let r = json(&out);
    assert_eq!(r["status"], "below_threshold");
    assert_eq!(r["mode"], "shadow");
    assert_eq!(r["gated"]["executable_lines"], 5);
    assert_eq!(r["gated"]["covered_lines"], 3);
    assert_eq!(r["gated"]["rate_bps"], 6000);
    assert_eq!(r["coverage"]["event_streams"], 2);
    assert_eq!(uncovered(&r, "src/app.py"), Vec::<u64>::new());
    assert_eq!(uncovered(&r, "engines/gen/out.rs"), vec![1, 2]);
    assert_eq!(r["deleted_files"], serde_json::json!(["old.py"]));

    // The same threshold met via override.
    let out = run(&[
        "changed-lines",
        "--diff",
        &diff,
        "--events",
        &s0,
        "--events",
        &s1,
        "--threshold-bps",
        "6000",
    ]);
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(json(&out)["threshold_source"], "cli");

    // Waiving the generated file: gated passes, lines stay reported.
    let policy = write(
        dir,
        "policy.json",
        &format!(
            "{{\"schema\":\"{CHANGED_LINES_POLICY_SCHEMA}\",\"waivers\":[{{\"prefix\":\"engines/gen/\",\"reason\":\"generated code\"}}]}}"
        ),
    );
    let out = run(&[
        "changed-lines",
        "--diff",
        &diff,
        "--events",
        &s0,
        "--events",
        &s1,
        "--policy",
        &policy,
        "--base",
        "abc123",
        "--head",
        "def456",
    ]);
    assert_eq!(
        out.status.code(),
        Some(0),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let r = json(&out);
    assert_eq!(r["status"], "pass");
    assert_eq!(r["gated"]["rate_bps"], 10_000);
    assert_eq!(r["all_measured"]["executable_lines"], 5);
    assert_eq!(r["all_measured"]["uncovered_lines"], 2);
    assert_eq!(uncovered(&r, "engines/gen/out.rs"), vec![1, 2]);
    assert_eq!(r["diff"]["base"], "abc123");
    assert_eq!(r["diff"]["head"], "def456");
    assert_eq!(r["policy"]["authority"], "caller_supplied");
    assert_eq!(r["policy"]["sha256"].as_str().unwrap().len(), 64);

    // Deterministic: identical bytes on rerun, regardless of shard order.
    let a = run(&[
        "changed-lines",
        "--diff",
        &diff,
        "--events",
        &s0,
        "--events",
        &s1,
    ]);
    let b = run(&[
        "changed-lines",
        "--diff",
        &diff,
        "--events",
        &s1,
        "--events",
        &s0,
    ]);
    assert_eq!(a.stdout, b.stdout);
}

#[test]
fn stdin_crlf_diff_matches_file_input() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let diff = write(dir, "change.diff", DIFF);
    let s1 = write(dir, "shard1.jsonl", SHARD1);
    let from_file = run(&["changed-lines", "--diff", &diff, "--events", &s1]);
    let crlf = DIFF.replace('\n', "\r\n");
    let from_stdin = run_stdin(
        &["changed-lines", "--diff", "-", "--events", &s1],
        crlf.as_bytes(),
    );
    assert_eq!(from_file.status.code(), Some(6));
    assert_eq!(from_stdin.status.code(), Some(6));
    let mut a = json(&from_file);
    let mut b = json(&from_stdin);
    // Only the raw-bytes digest differs between LF and CRLF input.
    a["diff"]["sha256"] = Value::Null;
    b["diff"]["sha256"] = Value::Null;
    assert_eq!(a, b);
}

#[test]
fn empty_diff_reports_no_changed_lines() {
    let out = run_stdin(&["changed-lines", "--diff", "-"], b"");
    assert_eq!(out.status.code(), Some(7));
    let r = json(&out);
    assert_eq!(r["status"], "no_changed_lines");
    assert_eq!(r["gated"]["rate_bps"], Value::Null);
}

#[test]
fn invalid_inputs_fail_without_a_report() {
    let tmp = tempfile::tempdir().unwrap();
    let dir = tmp.path();
    let diff = write(dir, "change.diff", DIFF);
    let bad_diff = write(
        dir,
        "bad.diff",
        "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n@@ -1 +1,3 @@\n-a\n+b\n",
    );
    let bad_policy = write(
        dir,
        "bad-policy.json",
        &format!(
            "{{\"schema\":\"{CHANGED_LINES_POLICY_SCHEMA}\",\"waivers\":[{{\"path\":\"src/*.py\",\"reason\":\"glob\"}}]}}"
        ),
    );
    let bad_events = write(dir, "bad.jsonl", "{\"event\":\"pass\"}\n");
    let cases: Vec<Vec<&str>> = vec![
        vec!["changed-lines", "--diff", &bad_diff],
        vec!["changed-lines", "--diff", &diff, "--policy", &bad_policy],
        vec!["changed-lines", "--diff", &diff, "--events", &bad_events],
        vec!["changed-lines", "--diff", &diff, "--threshold-bps", "10001"],
    ];
    for args in cases {
        let out = run(&args);
        assert_eq!(out.status.code(), Some(1), "{args:?}");
        assert!(out.stdout.is_empty(), "{args:?} printed a report");
    }
    // Missing required --diff is a clap usage error, distinct from 6/7.
    assert_eq!(run(&["changed-lines"]).status.code(), Some(2));
}
