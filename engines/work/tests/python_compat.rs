//! Bidirectional compatibility with the Python `brigade` core.
//!
//! These tests drive the real Python modules through `tests/pycompat.py` on the
//! same workspace the Rust crate reads and writes. They need a Python that can
//! `import brigade`: `BRIGADE_PYTHON`, else the repository's `.venv`. Without
//! one they report themselves skipped; set `BRIGADE_WORK_REQUIRE_PYTHON=1` to
//! make that a failure instead.

use std::fs;
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::Duration;

use brigade_work::claims::claim_record;
use brigade_work::json::{self, Value};
use brigade_work::ledger::{Ledger, LedgerSession, resolve_readiness};
use brigade_work::outcome::{self, OutcomeRecord};
use brigade_work::{
    BriefArgs, ClaimArgs, ErrorKind, ReleaseArgs, Timestamp, Workspace, build_brief, claim_task,
    release_tasks,
};

fn repo_root() -> PathBuf {
    Path::new(env!("CARGO_MANIFEST_DIR")).join("../..")
}

fn python() -> Option<PathBuf> {
    let candidates = [
        std::env::var_os("BRIGADE_PYTHON").map(PathBuf::from),
        Some(repo_root().join(".venv/bin/python")),
    ];
    let found = candidates.into_iter().flatten().find(|python| {
        Command::new(python)
            .args(["-c", "import brigade"])
            .stderr(Stdio::null())
            .status()
            .is_ok_and(|status| status.success())
    });
    if found.is_none() {
        assert!(
            std::env::var_os("BRIGADE_WORK_REQUIRE_PYTHON").is_none(),
            "BRIGADE_WORK_REQUIRE_PYTHON is set but no Python can import brigade"
        );
        eprintln!("skipped: no Python with the brigade package (set BRIGADE_PYTHON)");
    }
    found
}

fn command(python: &Path, args: &[&str]) -> Command {
    let mut command = Command::new(python);
    command
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("tests/pycompat.py"))
        .args(args)
        .env_remove("BRIGADE_SCANNER_RUN_ID")
        .stdin(Stdio::null());
    command
}

fn run(python: &Path, args: &[&str]) -> Value {
    let output = command(python, args).output().unwrap();
    assert!(
        output.status.success(),
        "pycompat {args:?} failed:\n{}",
        String::from_utf8_lossy(&output.stderr)
    );
    let stdout = String::from_utf8(output.stdout).unwrap();
    json::parse(stdout.lines().last().unwrap()).unwrap()
}

fn strings(value: &Value) -> Vec<String> {
    value
        .as_array()
        .unwrap()
        .iter()
        .map(Value::py_str)
        .collect()
}

fn text(value: &Value, key: &str) -> String {
    value.get(key).unwrap().as_str().unwrap().to_string()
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
fn python_and_rust_share_one_workspace_in_both_directions() {
    let Some(python) = python() else { return };
    let dir = tempfile::tempdir().unwrap();
    let workspace = Workspace::open(dir.path()).unwrap();
    let target = workspace.root().to_str().unwrap().to_string();

    // --- Python writes; Rust reads. -------------------------------------
    let seeded = run(&python, &["seed", &target]);
    let ids = strings(seeded.get("ids").unwrap());
    let ledger = Ledger::read(&workspace).unwrap();
    assert_eq!(ledger.tasks().len(), 6);
    // Rust renders the Python-written ledger back to the identical bytes.
    assert_eq!(
        format!("{}\n", ledger.to_value().to_pretty()),
        fs::read_to_string(workspace.tasks_path()).unwrap()
    );
    // Same readiness verdicts, diagnostics, and ordering.
    assert_eq!(
        resolve_readiness(&ledger).to_json(true).to_line(),
        seeded.get("readiness").unwrap().to_line()
    );
    let brief = build_brief(&workspace, &BriefArgs::default()).unwrap();
    let brief_ids =
        |tasks: &[Value]| -> Vec<String> { tasks.iter().map(|task| text(task, "id")).collect() };
    assert_eq!(
        brief_ids(&brief.pending_tasks),
        strings(seeded.get("pending").unwrap())
    );
    assert_eq!(
        brief_ids(&brief.ready_tasks),
        strings(seeded.get("ready").unwrap())
    );
    let startable = strings(seeded.get("startable").unwrap());
    assert_eq!(
        brief.next_task_id.as_ref().map(Value::py_str),
        startable.first().cloned()
    );
    // The claim Python made is the claim Rust sees.
    let py_claim = claim_record(ledger.find_task(&ids[0]).unwrap()).unwrap();
    assert_eq!(
        py_claim.to_json().to_line(),
        seeded.get("claim").unwrap().to_line()
    );
    assert_eq!(brief.active_claims.len(), 1);
    let stale = brigade_work::list_stale_claims(&ledger, 0.0, Timestamp::now());
    let py_stale = &seeded.get("stale").unwrap().as_array().unwrap()[0];
    assert_eq!(stale[0].claim_id, text(py_stale, "claim_id"));
    assert_eq!(stale[0].claimed_at, text(py_stale, "claimed_at"));
    assert_eq!(
        outcome::validate_ledger(&workspace).unwrap(),
        Some(text(&seeded, "outcome_digest"))
    );
    let loaded = outcome::load_records(&workspace);
    assert_eq!(loaded.len(), 2);
    assert_eq!(loaded[1].content_fingerprint, Some("ab".repeat(32)));

    // --- Rust updates the Python-produced state. -------------------------
    let claim = |task: &str, actor: &str, claim_id: &str| {
        claim_task(
            &workspace,
            &ClaimArgs {
                task_id: Some(task.to_string()),
                actor: actor.to_string(),
                claim_id: Some(claim_id.to_string()),
                ..ClaimArgs::default()
            },
        )
    };
    let refused = claim(&ids[0], "rust-actor", "claim-from-rust").unwrap_err();
    assert_eq!(
        (refused.reason.as_str(), refused.exit_code),
        ("already_claimed", 13)
    );
    assert_eq!(refused.details.get("holder"), Some(&Value::str("py-actor")));
    assert!(
        claim(&ids[0], "py-actor", "claim-from-python")
            .unwrap()
            .idempotent
    );
    assert_eq!(
        claim(&ids[1], "rust-actor", "claim-from-rust")
            .unwrap_err()
            .reason,
        "not_ready"
    );
    let rust_claim = claim(&ids[2], "rust-actor", "claim-from-rust").unwrap();
    assert!(rust_claim.created);
    let released = release_tasks(
        &workspace,
        &ReleaseArgs {
            claim_ids: Some(vec!["claim-from-python".into()]),
            ..ReleaseArgs::default()
        },
    )
    .unwrap();
    assert_eq!(released.released.len(), 1);
    let rust_digests = outcome::append_records(
        &workspace,
        &[record("card-rust-1", 1), record("card-rust-ü", 0)],
    )
    .unwrap();

    // --- Python reads and updates the Rust-produced state. ---------------
    let checked = run(
        &python,
        &["check", &target, &ids[2], "claim-from-rust", &ids[0]],
    );
    assert_eq!(checked.get("version"), Some(&Value::int(2)));
    assert_eq!(
        checked.get("rust_record").unwrap().to_line(),
        rust_claim.claim.to_json().to_line()
    );
    let retry = checked.get("retry").unwrap();
    assert_eq!(retry.get("idempotent"), Some(&Value::Bool(true)));
    assert_eq!(retry.get("created"), Some(&Value::Bool(false)));
    let conflict = checked.get("conflict").unwrap();
    assert_eq!(conflict.get("reason"), Some(&Value::str("already_claimed")));
    assert_eq!(conflict.get("exit_code"), Some(&Value::int(13)));
    assert_eq!(conflict.get("holder"), Some(&Value::str("rust-actor")));
    // Python saw Rust's release (revision 1 claim, 2 release) and re-claimed at revision 3.
    assert_eq!(checked.get("released_task_revision"), Some(&Value::int(2)));
    let reclaimed = checked.get("reclaimed").unwrap();
    assert_eq!(reclaimed.get("created"), Some(&Value::Bool(true)));
    assert_eq!(
        reclaimed.get("claim").unwrap().get("item_revision"),
        Some(&Value::int(3))
    );
    assert_eq!(
        checked.get("released").unwrap().get("released_count"),
        Some(&Value::int(1))
    );
    // Python validated the chain Rust extended, read Rust's rows, and appended after them.
    assert_eq!(text(&checked, "outcome_digest_before"), rust_digests[1]);
    let py_records = checked.get("records").unwrap().as_array().unwrap();
    assert_eq!(py_records.len(), 4);
    assert_eq!(text(&py_records[3], "artifact_id"), "card-rust-ü");
    assert_eq!(py_records[3].get("signal_value"), Some(&Value::int(0)));
    assert_eq!(text(&py_records[2], "attribution_source"), "caller_typed");

    // --- And Rust agrees with where Python left things. -------------------
    let ledger = Ledger::read(&workspace).unwrap();
    assert_eq!(
        resolve_readiness(&ledger).to_json(true).to_line(),
        checked.get("readiness").unwrap().to_line()
    );
    assert_eq!(
        format!("{}\n", ledger.to_value().to_pretty()),
        fs::read_to_string(workspace.tasks_path()).unwrap()
    );
    assert!(claim_record(ledger.find_task(&ids[2]).unwrap()).is_none());
    assert_eq!(
        claim_record(ledger.find_task(&ids[0]).unwrap())
            .unwrap()
            .claim_id,
        "claim-python-2"
    );
    assert_eq!(
        outcome::validate_ledger(&workspace).unwrap(),
        Some(text(&checked, "outcome_digest_after"))
    );
    assert_eq!(outcome::load_records(&workspace).len(), 5);
}

#[test]
fn python_and_rust_exclude_each_other_on_the_task_ledger_lock() {
    let Some(python) = python() else { return };
    let dir = tempfile::tempdir().unwrap();
    let workspace = Workspace::open(dir.path()).unwrap();
    let target = workspace.root().to_str().unwrap().to_string();
    let ids = strings(run(&python, &["seed", &target]).get("ids").unwrap());
    let before = fs::read(workspace.tasks_path()).unwrap();

    // Python holds the lock: Rust waits, then times out without writing.
    let mut holder = command(&python, &["hold-lock", &target, "1.5"])
        .stdout(Stdio::piped())
        .spawn()
        .unwrap();
    let mut lines = BufReader::new(holder.stdout.take().unwrap()).lines();
    assert_eq!(lines.next().unwrap().unwrap(), "locked");
    let impatient = workspace
        .clone()
        .with_ledger_lock_deadline(Duration::from_millis(200));
    let args = ClaimArgs {
        task_id: Some(ids[2].clone()),
        actor: "rust-actor".into(),
        claim_id: Some("claim-from-rust".into()),
        ..ClaimArgs::default()
    };
    let err = claim_task(&impatient, &args).unwrap_err();
    assert_eq!(err.kind, ErrorKind::LockTimeout);
    assert_eq!(fs::read(workspace.tasks_path()).unwrap(), before);
    // A patient Rust claimant gets the lock once Python lets go.
    assert!(claim_task(&workspace, &args).unwrap().created);
    assert!(holder.wait().unwrap().success());

    let released = release_tasks(
        &workspace,
        &ReleaseArgs {
            claim_ids: Some(vec!["claim-from-rust".into()]),
            ..ReleaseArgs::default()
        },
    )
    .unwrap();
    assert_eq!(released.released.len(), 1);

    // Rust holds the lock: Python times out, then succeeds after the release.
    let session = LedgerSession::begin(&workspace).unwrap();
    let blocked = run(&python, &["try-claim", &target, &ids[2], "0.3"]);
    assert!(text(&blocked, "timeout").starts_with("task ledger lock stayed busy for 0.3s"));
    drop(session);
    let claimed = run(&python, &["try-claim", &target, &ids[2], "5"]);
    let claimed = claimed.get("claimed").unwrap();
    assert_eq!(claimed.get("created"), Some(&Value::Bool(true)));
    // Revisions: Rust claim 1, Rust release 2, Python claim 3.
    assert_eq!(
        claimed.get("claim").unwrap().get("item_revision"),
        Some(&Value::int(3))
    );
}

#[test]
fn json_rendering_and_digests_match_python_byte_for_byte() {
    let Some(python) = python() else { return };
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("doc.json");
    let source = r#"{
        "z": [0.1, 1e16, 1.5e-7, 1e22, 123456789012345680000.0, 5e-324, 1.7976931348623157e308, -0.0, 3.0, 100.0, 1e-5, 0.0001],
        "ints": [0, -1, 9007199254740993, 123456789012345678901234567890, -98765432109876543210],
        "text": "naïve café ☕ \u2028 \ud83d\ude00 \"quoted\" back\\slash \t tab \u0000 \u007f /",
        "empty": {"list": [], "dict": {}, "str": ""},
        "nested": {"digest": "kept", "b": [true, false, null, {"a": 1}]},
        "digest": "excluded",
        "ключ": "значение",
        "A": 1, "a": 2, "_": 3, "10": 4, "9": 5
    }"#;
    fs::write(&path, source).unwrap();
    let python_view = run(&python, &["dumps", path.to_str().unwrap()]);
    let value = json::parse(source).unwrap();
    assert_eq!(value.to_pretty(), text(&python_view, "pretty"));
    assert_eq!(value.to_line(), text(&python_view, "line"));
    assert_eq!(value.to_compact(), text(&python_view, "compact"));
    assert_eq!(
        outcome::row_digest(value.as_object().unwrap()),
        text(&python_view, "digest")
    );
    // Timestamps have the shape Python's `datetime.now(timezone.utc).isoformat()` produces.
    let python_now = text(&python_view, "now_shape");
    let rust_now = Timestamp::now().isoformat();
    assert_eq!(
        python_now.len(),
        rust_now.len(),
        "{python_now} vs {rust_now}"
    );
    assert!(rust_now.ends_with("+00:00") && Timestamp::parse_iso(&python_now).is_some());
}

#[test]
fn float_rendering_and_timestamp_parsing_match_python_on_a_generated_corpus() {
    let Some(python) = python() else { return };
    let dir = tempfile::tempdir().unwrap();
    let counts = run(&python, &["corpus", dir.path().to_str().unwrap()]);
    assert!(counts.get("floats").is_some());

    // Python's rendering of each float, read and re-rendered by Rust, is unchanged.
    let floats = fs::read_to_string(dir.path().join("floats.json")).unwrap();
    let rendered = json::parse(&floats).unwrap().to_line();
    if rendered != floats {
        let differing: Vec<(&str, &str)> = floats
            .split(", ")
            .zip(rendered.split(", "))
            .filter(|(python, rust)| python != rust)
            .take(10)
            .collect();
        panic!("float renderings differ (python, rust): {differing:?}");
    }

    // Every timestamp spelling parses to the same instant, or is rejected by both.
    let stamps = json::parse(&fs::read_to_string(dir.path().join("stamps.json")).unwrap()).unwrap();
    let mut mismatches = Vec::new();
    for pair in stamps.as_array().unwrap() {
        let pair = pair.as_array().unwrap();
        let stamp = pair[0].as_str().unwrap();
        let expected = match &pair[1] {
            Value::Null => None,
            other => Some(other.py_str().parse::<i64>().unwrap()),
        };
        let actual = Timestamp::parse_iso(stamp).map(|stamp| stamp.0);
        if actual != expected {
            mismatches.push(format!("{stamp:?}: python {expected:?}, rust {actual:?}"));
        }
    }
    assert!(
        mismatches.is_empty(),
        "{} mismatches: {:#?}",
        mismatches.len(),
        &mismatches[..mismatches.len().min(15)]
    );
}
