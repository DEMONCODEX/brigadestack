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
fn memory_search_hub_mode_stays_not_ported_and_never_logs_locally() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();
    seed_memory_card(
        tmp.path(),
        "rust-cli-wiring.md",
        "---\nid: rust-cli-wiring\ntitle: Rust CLI wiring\nsummary: local search fixture\n---\n\nhub mode fixture.\n",
    );
    let config_dir = tmp.path().join(".brigade");
    fs::create_dir_all(&config_dir).unwrap();
    fs::write(
        config_dir.join("memory-care.toml"),
        "[hub]\nmode = \"read\"\n",
    )
    .unwrap();

    let out = brigade(&["memory", "search", "hub", "--target", target, "--json"]);
    assert_eq!(out.status.code(), Some(i32::from(EXIT_NOT_PORTED)));
    assert!(stderr(&out).contains("not ported"));
    // The local path would have written the query to this plaintext log.
    assert!(!brigade_memory::search_log::search_log_path(tmp.path()).exists());
}

#[test]
fn memory_search_accepts_zero_limit_and_missing_target_like_python() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();
    seed_memory_card(
        tmp.path(),
        "zero-limit.md",
        "---\nid: zero-limit\ntitle: Zero limit\nsummary: local search fixture\n---\n\nzero limit body.\n",
    );

    // Python allows `--limit 0`: match_count reports all matches, matches is empty.
    let zero = brigade(&[
        "memory", "search", "zero", "--target", target, "--limit", "0", "--json",
    ]);
    assert!(zero.status.success(), "{}", stderr(&zero));
    let zero_json: Value = serde_json::from_str(&stdout(&zero)).unwrap();
    assert_eq!(zero_json["match_count"], 1);
    assert_eq!(zero_json["matches"].as_array().unwrap().len(), 0);

    // A target that does not exist yet returns an empty payload with exit 0.
    let missing = tmp.path().join("no-such-memory-root");
    let empty = brigade(&[
        "memory",
        "search",
        "whatever",
        "--target",
        missing.to_str().unwrap(),
        "--json",
    ]);
    assert!(empty.status.success(), "{}", stderr(&empty));
    let empty_json: Value = serde_json::from_str(&stdout(&empty)).unwrap();
    assert_eq!(empty_json["match_count"], 0);
    assert_eq!(empty_json["matches"].as_array().unwrap().len(), 0);
}

#[test]
fn memory_search_limit_one_truncates_matches_and_keeps_match_count() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();
    for index in 1..=2 {
        let body = if index == 1 {
            "Parity search body 1."
        } else {
            "Parity parity parity search body 2."
        };
        seed_memory_card(
            tmp.path(),
            &format!("parity-search-{index}.md"),
            &format!(
                "---\n\
                 id: parity-search-{index}\n\
                 title: Parity search card {index}\n\
                 tags: [rust, parity]\n\
                 summary: Truncation fixture {index}.\n\
                 ---\n\n\
                 {body}\n"
            ),
        );
    }

    let json_out = brigade(&[
        "memory", "search", "parity", "--target", target, "--limit", "1", "--json",
    ]);
    assert!(json_out.status.success(), "{}", stderr(&json_out));
    let payload: Value = serde_json::from_str(&stdout(&json_out)).unwrap();
    assert_eq!(payload["query"], "parity");
    assert_eq!(payload["match_count"], 2);
    let matches = payload["matches"].as_array().unwrap();
    assert_eq!(matches.len(), 1);
    assert_eq!(matches[0]["card_id"], "parity-search-2");
    assert_eq!(matches[0]["path"], "memory/cards/parity-search-2.md");

    let text_out = brigade(&[
        "memory", "search", "parity", "--target", target, "--limit", "1",
    ]);
    assert!(text_out.status.success(), "{}", stderr(&text_out));
    let text = stdout(&text_out);
    let lines: Vec<&str> = text.lines().collect();
    assert_eq!(
        lines.first().copied(),
        Some("memory search: parity (2 match(es))")
    );
    assert_eq!(
        lines.len(),
        2,
        "expected header plus one result line, got:\n{text}"
    );
    assert!(
        lines[1].starts_with("- memory/cards/parity-search-2.md  ["),
        "unexpected result line: {}",
        lines[1]
    );
    assert!(
        lines[1].ends_with("]  Parity search card 2"),
        "unexpected result line: {}",
        lines[1]
    );

    let entries = brigade_memory::search_log::read_entries(tmp.path());
    assert_eq!(entries.len(), 2);
    for entry in &entries {
        let ids = entry
            .get("card_ids")
            .and_then(Value::as_array)
            .expect("search log entry has card_ids");
        assert_eq!(ids.len(), 1);
        assert_eq!(ids[0].as_str(), Some("parity-search-2"));
    }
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
fn memory_recall_clamps_limit_to_one_through_five() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();
    for index in 1..=6 {
        seed_memory_card(
            tmp.path(),
            &format!("parity-card-{index}.md"),
            &format!(
                "---\n\
                 id: parity-card-{index}\n\
                 title: Parity recall card {index}\n\
                 tags: [rust, parity]\n\
                 summary: Recall clamp fixture {index}.\n\
                 ---\n\n\
                 Parity body {index}.\n"
            ),
        );
    }

    let low = brigade(&[
        "memory", "recall", "--target", target, "--cwd", target, "--query", "parity", "--limit",
        "0", "--json",
    ]);
    assert!(low.status.success(), "{}", stderr(&low));
    let low_json: Value = serde_json::from_str(&stdout(&low)).unwrap();
    assert_eq!(low_json["limit"], 1);
    assert_eq!(low_json["match_count"], 1);
    assert_eq!(low_json["matches"].as_array().unwrap().len(), 1);

    let high = brigade(&[
        "memory", "recall", "--target", target, "--cwd", target, "--query", "parity", "--limit",
        "99", "--json",
    ]);
    assert!(high.status.success(), "{}", stderr(&high));
    let high_json: Value = serde_json::from_str(&stdout(&high)).unwrap();
    assert_eq!(high_json["limit"], 5);
    assert_eq!(high_json["match_count"], 5);
    assert_eq!(high_json["matches"].as_array().unwrap().len(), 5);
}

#[test]
fn handoff_draft_list_and_show_roundtrip() {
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

    // `handoff lint` stays NotPorted (exit 3) until Python's untrusted
    // prompt-injection scan is ported; do not claim a zero-signal lint result.
    let lint = brigade(&[
        "handoff",
        "lint",
        &written_path,
        "--target",
        target,
        "--json",
    ]);
    assert_eq!(lint.status.code(), Some(i32::from(EXIT_NOT_PORTED)));
    assert!(stderr(&lint).contains("not ported"));
    let default_lint = brigade(&["handoff", "lint", "--target", target, "--json"]);
    assert_eq!(default_lint.status.code(), Some(i32::from(EXIT_NOT_PORTED)));
    let guard_lint = brigade(&[
        "handoff",
        "lint",
        &written_path,
        "--target",
        target,
        "--content-guard",
    ]);
    assert_eq!(guard_lint.status.code(), Some(i32::from(EXIT_NOT_PORTED)));
    assert!(Path::new(&written_path).is_file());
}
