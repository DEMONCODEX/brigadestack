//! Parity with the Python implementation.
//!
//! `retrieval_matches_the_python_reference` always runs: it compares Rust
//! search over the repository's retrieval fixtures with rankings recorded
//! from Python in `tests/fixtures/retrieval-expected.json`.
//!
//! The `live_*` tests run the Python package side by side on temporary
//! workspaces. They need a Python with `brigade` importable:
//! `BRIGADE_PARITY_PYTHON`, or the repository's `.venv/bin/python`. Without
//! one they print a notice and pass.
use brigade_memory::handoff::{self, DraftRequest};
use brigade_memory::{recall, search, search_log};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::process::Command;

const FIXTURES: [&str; 2] = [
    "evals/memory-retrieval",
    "evals/memory-retrieval/identifiers",
];

fn repo() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../..")
        .canonicalize()
        .unwrap()
}

fn python() -> Option<PathBuf> {
    if let Some(path) = std::env::var_os("BRIGADE_PARITY_PYTHON") {
        return Some(PathBuf::from(path));
    }
    let venv = repo().join(".venv/bin/python");
    if venv.is_file() {
        return Some(venv);
    }
    eprintln!("parity: no Python with brigade found; set BRIGADE_PARITY_PYTHON. Skipping.");
    None
}

/// Run the Python reference with a throwaway HOME.
fn reference(python: &Path, home: &Path, args: &[&str]) -> Value {
    let script = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/parity/python_reference.py");
    let output = Command::new(python)
        .arg(script)
        .args(args)
        .env("HOME", home)
        .env("PYTHONPATH", repo().join("src"))
        .env_remove("BRIGADE_HUB_URL")
        .output()
        .unwrap();
    assert!(
        output.status.success(),
        "{args:?}: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    serde_json::from_slice(&output.stdout).unwrap()
}

/// A digest of one match's path and card id, as `python_reference.py` records it.
fn match_key(path: &str, card_id: &str) -> String {
    let digest = Sha256::digest(format!("{path}\n{card_id}"));
    digest[..8]
        .iter()
        .map(|byte| format!("{byte:02x}"))
        .collect()
}

fn rust_retrieval() -> Value {
    let mut out = serde_json::Map::new();
    for fixture in FIXTURES {
        let root = repo().join(fixture);
        let queries: Value =
            serde_json::from_slice(&std::fs::read(root.join("queries.json")).unwrap()).unwrap();
        let rows: Vec<Value> = queries["queries"]
            .as_array()
            .unwrap()
            .iter()
            .map(|query| {
                let text = query["query"].as_str().unwrap();
                let payload = search::search_cards(&root, text, 5, None).unwrap();
                json!({
                    "id": query["id"],
                    "query": text,
                    "match_count": payload.match_count,
                    "matches": payload.matches.iter().map(|m| json!([match_key(&m.path, &m.card_id), m.score])).collect::<Vec<_>>(),
                })
            })
            .collect();
        out.insert(fixture.to_string(), rows.into());
    }
    Value::Object(out)
}

#[test]
fn retrieval_matches_the_python_reference() {
    let expected: Value =
        serde_json::from_str(include_str!("fixtures/retrieval-expected.json")).unwrap();
    let actual = rust_retrieval();
    let mut queries = 0;
    for fixture in FIXTURES {
        let (want, got) = (
            expected[fixture].as_array().unwrap(),
            actual[fixture].as_array().unwrap(),
        );
        assert_eq!(want.len(), got.len(), "{fixture}");
        for (want, got) in want.iter().zip(got) {
            assert_eq!(want, got, "{fixture} {}", want["id"]);
            queries += 1;
        }
    }
    assert_eq!(
        queries,
        32 + expected[FIXTURES[1]].as_array().unwrap().len()
    );
}

#[test]
fn live_retrieval_reference_is_current() {
    let Some(python) = python() else { return };
    let home = tempfile::tempdir().unwrap();
    let live = reference(
        &python,
        home.path(),
        &["retrieval", repo().to_str().unwrap()],
    );
    let recorded: Value =
        serde_json::from_str(include_str!("fixtures/retrieval-expected.json")).unwrap();
    assert_eq!(
        live, recorded,
        "regenerate tests/fixtures/retrieval-expected.json"
    );
}

fn copy_cards(to: &Path) {
    let from = repo().join("evals/memory-retrieval/memory/cards");
    let cards = to.join("memory/cards");
    std::fs::create_dir_all(&cards).unwrap();
    for entry in std::fs::read_dir(from).unwrap().flatten() {
        std::fs::copy(entry.path(), cards.join(entry.file_name())).unwrap();
    }
}

#[test]
fn live_search_payload_and_log_match_python() {
    let Some(python) = python() else { return };
    let (home, dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    copy_cards(dir.path());
    let cards = dir.path().join("memory/cards");
    std::fs::write(
        cards.join("unicode.md"),
        "---\nid: card-0f8fad5b-d9cb-469f-a165-70867728950e\ntitle: \"Café Straße ǅ\"\ntags: ['naïve', 'İstanbul']\nsummary: résumé of the café\naliases: [old-cafe]\n---\nThe café serves ﬁne coffee. ^c-abc123\n",
    )
    .unwrap();
    std::fs::write(
        cards.join("no-frontmatter.md"),
        "plain body about restic\r\nsecond line\n",
    )
    .unwrap();
    std::fs::create_dir_all(cards.join("decay")).unwrap();
    std::fs::write(
        cards.join("decay/old.md"),
        "---\ntitle: restic decayed\n---\nrestic\n",
    )
    .unwrap();
    let target = dir.path().to_str().unwrap();
    for (query, limit) in [
        ("restic snapshot prune", 20),
        ("handoff inbox", 3),
        ("CAFÉ strasse", 20),
        ("the", 20),
        ("--- ???", 20),
        (":", 20),
        ("zzzznotfound", 20),
        ("memory card budget", 1),
    ] {
        let want = reference(
            &python,
            home.path(),
            &["search", target, query, &limit.to_string()],
        );
        let got = search::search_cards(dir.path(), query, limit, None)
            .unwrap()
            .to_json();
        assert_eq!(got, want, "query {query:?}");
    }
    // Rust writes the search log; Python reads it and reports the same status.
    for query in [
        "restic snapshot prune",
        "restic backup",
        "zzzznotfound",
        "handoff inbox",
    ] {
        search::search(dir.path(), query, 20).unwrap();
    }
    let want = reference(&python, home.path(), &["search-status", target]);
    assert_eq!(search_log::search_recall_status(dir.path()).to_json(), want);
    assert_eq!(want["searches"], 4);
    // Recall over the same workspace.
    let want = reference(
        &python,
        home.path(),
        &["recall", target, target, "restic snapshot prune"],
    );
    let got = recall::recall(dir.path(), dir.path(), 5, Some("restic snapshot prune"));
    assert_eq!(got.to_json()["matches"], want["matches"]);
    assert_eq!(want["matches"].as_array().map(Vec::len), Some(2));
}

const HANDOFFS: [(&str, &str); 12] = [
    (
        "valid-card.md",
        "# Memory Handoff\n\n## Type\n\nworkflow\n\n## Title\n\nBackups\n\n## Summary\n\nNightly restic backups.\n\n## Durable facts\n\n- Restic runs nightly.\n\n## Recommended memory action\n\ncreate-card\n\n## Target card\n\nbackups.md\n\n## Suggested card content\n\n```markdown\n---\ntitle: Backups\ncategory: ops\ntags: [backup]\n---\n\nRestic runs nightly.\n```\n",
    ),
    (
        "valid-doc.md",
        "## Type\nworkflow\n## Title\nT\n## Summary\nS\n## Recommended memory action\nno-card\n## Target document\nrules/style.md\n## Suggested document content\nUse tabs.\n",
    ),
    (
        "freeform.md",
        "Just a note about backups.\n\n- Type: workflow\n- Title: thing\n",
    ),
    (
        "synonyms.md",
        "## Kind\nworkflow\n## Name\nT\n## Overview\nS\n## Action\nno-card\n## Document\nTOOLS.md\n## Document content\nUse restic.\n## Extra heading\nstuff\n",
    ),
    (
        "out-of-order.md",
        "## Title\nT\n## Type\nworkflow\n## Summary\nS\n## Summary\nagain\n## Recommended memory action\nNO-CARD\n## Target document\n../etc/passwd\n## Suggested document content\nx\n## nested\ny\n",
    ),
    (
        "bad-card.md",
        "## Type\nworkflow\n## Title\nT\n## Summary\nS\n## Recommended memory action\ncreate-card\n## Target card\nsub/dir.md\n## Suggested card content\n```python\n---\ntitle: x\n---\n```\n## Target document\nUSER.md\n",
    ),
    (
        "bad-frontmatter.md",
        "## Type\nworkflow\n## Title\nT\n## Summary\nS\n## Recommended memory action\ncreate-card\n## Target card\nnew.md\n## Suggested card content\n---\ntitle:\ntags: nope\ncreated: yesterday\nlast_validated: 2026-01-05\n---\nbody\n",
    ),
    (
        "update-missing.md",
        "## Type\nworkflow\n## Title\nT\n## Summary\nS\n## Recommended memory action\nupdate-card\n## Target card\nabsent.md\n## Expected card SHA256\nnothex\n## Suggested card content\n---\ntitle: T\ncategory: c\ntags: [a]\n---\nbody\n",
    ),
    (
        "update-live.md",
        "## Type\nworkflow\n## Title\nT\n## Summary\nS\n## Recommended memory action\nupdate-card\n## Target card\nrestic-backup-schedule.md\n## Expected card SHA256\n0000000000000000000000000000000000000000000000000000000000000000\n## Suggested card content\n---\ntitle: T\ncategory: c\ntags: [a]\n---\nbody\n",
    ),
    (
        "create-existing.md",
        "## Type\nworkflow\n## Title\nT\n## Summary\nS\n## Recommended memory action\ncreate-card\n## Target card\nrestic-backup-schedule.md\n## Suggested card content\n---\ntitle: T\ncategory: c\ntags: [a]\n---\nbody\n",
    ),
    (
        "readability.md",
        "## Type\nworkflow\n## Title\nRestic backup schedule\n## Summary\nThis replaces the claim in `mcp-sync-ownership.md`.\n## Durable facts\n- It broke yesterday in that file.\n- The same error as before, 3 days ago.\n<!-- it\nhidden -->\n- Restic snapshot prune runs weekly.\n## Recommended memory action\nno-card\n## Target document\n.learnings/LEARNINGS.md\n## Suggested document content\nRestic prune runs weekly.\n",
    ),
    (
        "preference.md",
        "## Type\npreference\n## Title\nT\n## Summary\nS\n## Recommended memory action\nno-card\n## Target document\nUSER.md\n## Suggested document content\n- Prefers spaces\n## Superseded preference\n- Prefers tabs\n",
    ),
];

#[test]
fn live_lint_matches_python() {
    let Some(python) = python() else { return };
    let (home, dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    copy_cards(dir.path());
    let inbox = dir.path().join(".codex/memory-handoffs");
    std::fs::create_dir_all(&inbox).unwrap();
    let mut paths = Vec::new();
    for (name, text) in HANDOFFS {
        std::fs::write(inbox.join(name), text).unwrap();
        paths.push(inbox.join(name));
    }
    paths.push(inbox.join("missing.md"));
    let mut args = vec!["lint", dir.path().to_str().unwrap()];
    args.extend(paths.iter().map(|path| path.to_str().unwrap()));
    let want = reference(&python, home.path(), &args);
    let got = handoff::lint_paths(dir.path(), &paths, None);
    let want = want.as_array().unwrap();
    assert_eq!(got.len(), want.len());
    let mut invalid = 0;
    for (got, want) in got.iter().zip(want) {
        let mut got = got.to_json();
        let mut want = want.clone();
        if want["path"]
            .as_str()
            .is_some_and(|path| path.ends_with("/missing.md"))
        {
            // The OS error text is formatted differently; the rest must agree.
            for value in [&mut got, &mut want] {
                let error = value["errors"][0].as_str().unwrap().to_string();
                assert!(error.starts_with("cannot read handoff file: "), "{error}");
                value["errors"] = json!([]);
            }
        }
        assert_eq!(got, want, "{}", want["path"]);
        invalid += usize::from(want["valid"] == false);
    }
    assert!(
        invalid >= 7,
        "the corpus should exercise failures, got {invalid}"
    );
}

/// Drop fields that depend on the clock.
fn timeless(mut draft: Value) -> Value {
    draft["age_hours"] = Value::Null;
    draft
}

#[test]
fn live_drafts_round_trip_between_python_and_rust() {
    let Some(python) = python() else { return };
    let (home, dir) = (tempfile::tempdir().unwrap(), tempfile::tempdir().unwrap());
    copy_cards(dir.path());
    let target = dir.path().to_str().unwrap();
    let card = "---\ntitle: Backups\ncategory: ops\ntags: [backup]\n---\n\nRestic runs nightly.\n";
    let facts = vec!["Restic runs nightly at 02:00 UTC.".to_string()];

    // Rust writes three drafts.
    let mut create = DraftRequest::new(dir.path(), "Rust backups", "Nightly restic backups.");
    create.action = "create-card";
    create.target_card = Some("rust-backups.md");
    create.content = Some(card);
    create.facts = &facts;
    create.now = Some(1_767_225_600.0);
    let created = handoff::build_draft(&create).unwrap();
    let mut update = DraftRequest::new(dir.path(), "Rust update", "Updates the restic card.");
    update.action = "update-card";
    update.target_card = Some("restic-backup-schedule.md");
    update.content = Some(card);
    update.inbox = "claude";
    update.now = Some(1_767_225_601.0);
    let updated = handoff::build_draft(&update).unwrap();
    let mut note = DraftRequest::new(dir.path(), "Rust note", "A learning.");
    note.content = Some("Use `restic check` after a prune.");
    note.now = Some(1_767_225_602.0);
    let noted = handoff::build_draft(&note).unwrap();

    // Python lints them with the ingester's rules and accepts all three.
    let paths = [&created.path, &updated.path, &noted.path];
    let mut args = vec!["lint", target];
    args.extend(paths.iter().map(|path| path.to_str().unwrap()));
    let lint = reference(&python, home.path(), &args);
    for (result, draft) in lint
        .as_array()
        .unwrap()
        .iter()
        .zip([&created, &updated, &noted])
    {
        assert_eq!(result["valid"], true, "{result}");
        assert_eq!(*result, draft.lint.to_json());
    }

    // Python writes the same three requests; the files are byte-identical apart from the name.
    let request = dir.path().join("request.json");
    let python_draft = |body: Value| {
        std::fs::write(&request, body.to_string()).unwrap();
        reference(
            &python,
            home.path(),
            &["draft", target, request.to_str().unwrap()],
        )
    };
    let py_created = python_draft(
        json!({"title": "Rust backups", "summary": "Nightly restic backups.",
        "action": "create-card", "target_card": "py-backups.md", "content": card, "fact": facts, "draft_id": "py-create"}),
    );
    let py_updated = python_draft(
        json!({"title": "Rust update", "summary": "Updates the restic card.",
        "action": "update-card", "target_card": "restic-backup-schedule.md", "content": card, "inbox": "claude", "draft_id": "py-update"}),
    );
    let py_noted = python_draft(json!({"title": "Rust note", "summary": "A learning.",
        "content": "Use `restic check` after a prune.", "draft_id": "py-note"}));
    for (py, rust) in [
        (&py_created, &created),
        (&py_updated, &updated),
        (&py_noted, &noted),
    ] {
        let py = &py["payload"];
        assert_eq!(py["valid"], true, "{py}");
        let py_text = std::fs::read_to_string(py["path"].as_str().unwrap()).unwrap();
        let rust_text = std::fs::read_to_string(&rust.path).unwrap();
        assert_eq!(
            py_text.replace("py-backups.md", "rust-backups.md"),
            rust_text
        );
        assert_eq!(py["expected_sha"], json!(rust.expected_sha));
        assert_eq!(py["inbox"], json!(rust.inbox));
    }

    // Both refuse the same bad drafts with the same problems.
    let mut bad = DraftRequest::new(dir.path(), "Bad", "S");
    bad.action = "create-card";
    bad.target_card = Some("restic-backup-schedule.md");
    bad.content = Some("no front matter");
    let rust_refusal = match handoff::build_draft(&bad) {
        Err(brigade_memory::Error::DraftRefused(problems)) => problems,
        other => panic!("{other:?}"),
    };
    let py_refusal = python_draft(
        json!({"title": "Bad", "summary": "S", "action": "create-card",
        "target_card": "restic-backup-schedule.md", "content": "no front matter"}),
    );
    assert_eq!(py_refusal["refused"], json!(rust_refusal));
    let py_invalid =
        python_draft(json!({"title": " ", "summary": "S", "action": "nope", "content": "x"}));
    let mut invalid = DraftRequest::new(dir.path(), " ", "S");
    invalid.action = "nope";
    invalid.content = Some("x");
    assert_eq!(
        py_invalid["invalid"],
        json!(handoff::build_draft(&invalid).unwrap_err().to_string())
    );

    // An ingest receipt written in the Python layout reconciles one draft on both sides.
    let runs = dir.path().join(".brigade/handoffs/ingest-runs");
    std::fs::create_dir_all(&runs).unwrap();
    std::fs::write(
        runs.join("20260102-run.json"),
        json!({"run_id": "run-7", "completed_at": "2026-01-02T00:00:00+00:00", "log_path": "/tmp/x.log",
            "processed_handoff_paths": [created.path], "skipped_handoff_paths": [{"path": noted.path}],
            "promoted_card_targets": [{"handoff_path": created.path, "target_card": "rust-backups.md"}],
            "warning_count": 1, "no_reply": 0})
        .to_string(),
    )
    .unwrap();

    // `handoff list` and `handoff show` agree on all six drafts.
    let want = reference(&python, home.path(), &["list", target]);
    let queue = handoff::list_drafts(dir.path(), None).unwrap();
    let got = queue.to_json(20);
    assert_eq!(got["counts"], want["counts"]);
    assert_eq!(want["counts"]["total"], 6);
    assert_eq!(want["counts"]["ingested"], 1);
    assert_eq!(got["latest_ingest_run"], want["latest_ingest_run"]);
    for key in ["target", "handoff_root", "ingest_runs_root", "archives"] {
        assert_eq!(got[key], want[key], "{key}");
    }
    let by_id = |payload: &Value| -> Vec<Value> {
        let mut drafts: Vec<Value> = payload["drafts"]
            .as_array()
            .unwrap()
            .iter()
            .cloned()
            .map(timeless)
            .collect();
        drafts.sort_by_key(|draft| draft["id"].as_str().unwrap().to_string());
        drafts
    };
    assert_eq!(by_id(&got), by_id(&want));
    let shown = reference(&python, home.path(), &["show", target, "20260101-000000"]);
    let rust_shown = handoff::show_draft(dir.path(), "20260101-000000", None).unwrap();
    assert_eq!(
        timeless(rust_shown.to_json()),
        timeless(shown["draft"].clone())
    );
    assert_eq!(rust_shown.ingestion_status.as_deref(), Some("ingested"));
}
