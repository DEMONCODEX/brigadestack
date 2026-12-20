//! Integration tests for `brigade memory` and `brigade handoff`.

use std::fs;
use std::path::Path;
use std::process::{Command, Output};

use brigade_cli::EXIT_NOT_PORTED;
use serde_json::Value;
use tempfile::TempDir;

fn brigade(args: &[&str]) -> Output {
    Command::new(env!("CARGO_BIN_EXE_brigade"))
        .args(args)
        .output()
        .expect("run brigade")
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

fn seed_memory_card(root: &Path, filename: &str, content: &str) {
    let dir = root.join("memory").join("cards");
    fs::create_dir_all(&dir).unwrap();
    fs::write(dir.join(filename), content).unwrap();
}

#[test]
fn memory_search_logs_and_returns_parity_json() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();
    seed_memory_card(
        tmp.path(),
        "rust-cli-wiring.md",
        concat!(
            "---\n",
            "id: rust-cli-wiring\n",
            "title: Rust CLI wiring contract\n",
            "tags: [rust, cli, parity]\n",
            "summary: Wire brigade-work, brigade-memory, and brigade-fleet-client into engines/brigade.\n",
            "---\n\n",
            "Unported verbs return exit code 3.\n",
        ),
    );

    let out = brigade(&["memory", "search", "parity", "--target", target, "--json"]);
    assert!(out.status.success(), "{}", stderr(&out));
    let payload: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(payload["query"], "parity");
    assert_eq!(payload["match_count"], 1);
    assert_eq!(payload["matches"][0]["title"], "Rust CLI wiring contract");

    // Search-log semantics: brigade-memory appends a redacted entry to the search log
    let log_path = brigade_memory::search_log::search_log_path(tmp.path());
    assert!(
        log_path.is_file(),
        "search log was not written at {}",
        log_path.display()
    );
    let entries = brigade_memory::search_log::read_entries(tmp.path());
    assert_eq!(entries.len(), 1);
    assert_eq!(
        entries[0].get("query").and_then(Value::as_str),
        Some("parity")
    );
    assert_eq!(
        entries[0]
            .get("card_ids")
            .and_then(Value::as_array)
            .map(Vec::len),
        Some(1)
    );

    // Unported flags return exit 3
    let archived = brigade(&[
        "memory",
        "search",
        "parity",
        "--target",
        target,
        "--include-archived",
    ]);
    assert_eq!(archived.status.code(), Some(i32::from(EXIT_NOT_PORTED)));
}

#[test]
fn memory_recall_returns_bounded_results_and_handles_missing_target() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();
    seed_memory_card(
        tmp.path(),
        "brigadestack-setup.md",
        concat!(
            "---\n",
            "id: brigadestack-setup\n",
            "title: BrigadeStack workspace conventions\n",
            "tags: [brigadestack, workflow]\n",
            "summary: Keep Python intact during Rust CLI migration.\n",
            "---\n\n",
            "Details about brigadestack.\n",
        ),
    );

    let out = brigade(&[
        "memory",
        "recall",
        "--target",
        target,
        "--cwd",
        target,
        "--query",
        "brigadestack",
        "--json",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let payload: Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(payload["match_count"], 1);
    assert_eq!(payload["matches"][0]["card_id"], "brigadestack-setup");

    // Read-only / missing target returns graceful empty JSON payload
    let missing = tmp.path().join("no-such-hub");
    let empty = brigade(&[
        "memory",
        "recall",
        "--target",
        missing.to_str().unwrap(),
        "--cwd",
        target,
        "--json",
    ]);
    assert!(empty.status.success(), "{}", stderr(&empty));
    let empty_payload: Value = serde_json::from_str(&stdout(&empty)).unwrap();
    assert_eq!(empty_payload["match_count"], 0);
}

#[test]
fn handoff_draft_list_show_and_lint_roundtrip() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    // Draft a valid no-card handoff
    let draft = brigade(&[
        "handoff",
        "draft",
        "--target",
        target,
        "--inbox",
        "codex",
        "--type",
        "workflow",
        "--id",
        "rust-cli-smoke",
        "--title",
        "Rust CLI integration smoke handoff",
        "--summary",
        "Document the Rust CLI integration test fixture.",
        "--fact",
        "The Rust brigade binary wires work, memory, handoff, node, and fleet.",
        "--evidence",
        "engines/brigade/tests/memory_handoff.rs",
        "--action",
        "no-card",
        "--content",
        "Keep unported verbs on exit code 3 until ported.",
        "--json",
    ]);
    assert!(draft.status.success(), "stderr={}", stderr(&draft));
    let draft_json: Value = serde_json::from_str(&stdout(&draft)).unwrap();
    assert_eq!(draft_json["valid"], true);
    let written_path = draft_json["path"].as_str().unwrap().to_string();
    assert!(Path::new(&written_path).is_file());

    // List drafts
    let list = brigade(&["handoff", "list", "--target", target, "--json"]);
    assert!(list.status.success(), "{}", stderr(&list));
    let list_json: Value = serde_json::from_str(&stdout(&list)).unwrap();
    assert_eq!(list_json["counts"]["total"], 1);
    let draft_id = list_json["drafts"][0]["id"].as_str().unwrap().to_string();

    // Show draft
    let show = brigade(&["handoff", "show", &draft_id, "--target", target, "--json"]);
    assert!(show.status.success(), "{}", stderr(&show));
    let show_json: Value = serde_json::from_str(&stdout(&show)).unwrap();
    assert_eq!(show_json["draft"]["id"], draft_id);

    // Lint the written file -> exit 0
    let lint = brigade(&[
        "handoff",
        "lint",
        &written_path,
        "--target",
        target,
        "--json",
    ]);
    assert!(lint.status.success(), "{}", stderr(&lint));
    let lint_json: Value = serde_json::from_str(&stdout(&lint)).unwrap();
    assert_eq!(lint_json["valid"], true);
    assert_eq!(lint_json["count"], 1);
    assert_eq!(lint_json["strict"], false);

    // Lint without explicit paths discovers pending inbox drafts
    let default_lint = brigade(&["handoff", "lint", "--target", target, "--json"]);
    assert!(default_lint.status.success(), "{}", stderr(&default_lint));
    let default_lint_json: Value = serde_json::from_str(&stdout(&default_lint)).unwrap();
    assert_eq!(default_lint_json["valid"], true);
    assert_eq!(default_lint_json["count"], 1);

    // An invalid draft in the pending inbox fails `handoff lint` even without explicit paths
    let bad_inbox_path = Path::new(&written_path)
        .parent()
        .unwrap()
        .join("2026-01-01-bad-inbox.md");
    fs::write(&bad_inbox_path, "# Missing required sections\n").unwrap();
    let default_bad = brigade(&["handoff", "lint", "--target", target, "--json"]);
    assert_eq!(default_bad.status.code(), Some(1));
    let default_bad_json: Value = serde_json::from_str(&stdout(&default_bad)).unwrap();
    assert_eq!(default_bad_json["valid"], false);
    assert_eq!(default_bad_json["count"], 2);
    fs::remove_file(&bad_inbox_path).unwrap();

    // Lint a broken explicit handoff -> exit 1
    let bad_path = tmp.path().join("bad-handoff.md");
    fs::write(&bad_path, "# Missing required sections\n").unwrap();
    let bad_lint = brigade(&[
        "handoff",
        "lint",
        bad_path.to_str().unwrap(),
        "--target",
        target,
        "--json",
    ]);
    assert_eq!(bad_lint.status.code(), Some(1));
    let bad_json: Value = serde_json::from_str(&stdout(&bad_lint)).unwrap();
    assert_eq!(bad_json["valid"], false);

    // Unported flags return exit 3
    let guard_lint = brigade(&[
        "handoff",
        "lint",
        &written_path,
        "--target",
        target,
        "--content-guard",
    ]);
    assert_eq!(guard_lint.status.code(), Some(i32::from(EXIT_NOT_PORTED)));
}
