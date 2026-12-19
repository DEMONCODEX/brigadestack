//! End-to-end gate execution core: plan acceptance, real command execution
//! with scrubbed env/timeouts/bounded output, protocol ingestion, fail-closed
//! evaluate reuse, receipt persistence, and CAS key computation.
//!
//! Command execution tests use a small Python stub discovered from the test
//! host (the repository's Python tooling is normally available). Tests skip
//! only when no Python interpreter is installed.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};
use std::time::Instant;

use brigade_verify_engine::receipt_index::ReceiptIndex;
use brigade_verify_engine::{GATE_REPORT_SCHEMA, sha256_hex};
use serde_json::{Value, json};

fn binary() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_brigade-verify"))
}

fn python_exe() -> Option<String> {
    for candidate in ["python3", "python"] {
        let out = Command::new(candidate)
            .args(["-c", "import sys; print(sys.executable)"])
            .output()
            .ok()?;
        if out.status.success() {
            let path = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if !path.is_empty() {
                return Some(path);
            }
        }
    }
    None
}

fn write(path: &Path, text: &str) {
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).unwrap();
    }
    std::fs::write(path, text).unwrap();
}

fn stub(dir: &Path, name: &str, body: &str) -> String {
    let path = dir.join(name);
    write(&path, body);
    path.to_string_lossy().into_owned()
}

fn run(args: &[String], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(binary());
    cmd.args(args);
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn run_ok(args: &[String], env: &[(&str, &str)]) -> Output {
    let out = run(args, env);
    assert!(
        out.status.success(),
        "gate command failed (code {:?})\nstdout: {}\nstderr: {}",
        out.status.code(),
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    );
    out
}

fn report_of(out: &Output) -> Value {
    serde_json::from_slice(&out.stdout).unwrap_or_else(|e| {
        panic!(
            "stdout is not JSON ({e})\nstdout: {}\nstderr: {}",
            String::from_utf8_lossy(&out.stdout),
            String::from_utf8_lossy(&out.stderr)
        )
    })
}

fn str_arg(path: &Path) -> String {
    path.to_string_lossy().into_owned()
}

fn setup_repo(dir: &Path) {
    write(&dir.join("src/app.py"), "VALUE = 1\n");
    write(
        &dir.join("tests/test_app.py"),
        "def test_x():\n    assert True\n",
    );
}

fn dynamic_plan_args(dir: &Path, nodeid: &str, changed: &str) -> Vec<String> {
    let edges = dir.join("edges.json");
    write(
        &edges,
        &serde_json::to_string(&json!([
            {"nodeid": nodeid, "touched": [changed]}
        ]))
        .unwrap(),
    );
    let known = dir.join("known.txt");
    write(&known, &format!("{nodeid}\n"));
    vec![
        "--changed".to_string(),
        changed.to_string(),
        "--dynamic".to_string(),
        str_arg(&edges),
        "--known".to_string(),
        str_arg(&known),
        "--canary-bps".to_string(),
        "0".to_string(),
    ]
}

#[test]
fn pass_with_events_persists_gate_receipt_and_computes_cas_keys() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    setup_repo(&repo);
    let script = stub(
        &repo,
        "emit_pass.py",
        r#"import json, sys
with open(sys.argv[1], 'w', encoding='utf-8') as f:
    f.write(json.dumps({'event':'pass','nodeid':'tests/test_app.py::test_x','duration_s':0.01,'retry':0,'touched':['src/app.py']}) + '\n')
"#,
    );
    let command = json!({
        "id": "pytest",
        "argv": [py, script, "{events}"],
        "timeout_s": 10
    })
    .to_string();
    let db = tmp.path().join("receipts.db");
    let mut args = vec![
        "gate".to_string(),
        "run".to_string(),
        "--root".to_string(),
        str_arg(&repo),
        "--command-json".to_string(),
        command,
        "--db".to_string(),
        str_arg(&db),
        "--id".to_string(),
        "gate-1".to_string(),
        "--head".to_string(),
        "deadbeef".to_string(),
    ];
    args.extend(dynamic_plan_args(
        &repo,
        "tests/test_app.py::test_x",
        "src/app.py",
    ));
    let out = run_ok(&args, &[]);
    let report = report_of(&out);
    assert_eq!(report["schema"], GATE_REPORT_SCHEMA);
    assert_eq!(report["mode"], "gate");
    assert_eq!(report["verdict"], "pass");
    assert_eq!(report["selected"][0], "tests/test_app.py::test_x");
    assert_eq!(report["selected_sources"][0]["sources"][0], "dynamic");
    assert_eq!(report["commands"][0]["id"], "pytest");
    assert_eq!(report["commands"][0]["status"], "passed");
    assert_eq!(report["commands"][0]["event_count"], 1);
    assert_eq!(report["event_verdict"]["verdict"], "pass");
    assert_eq!(report["dynamic_edges"][0]["touched"][0], "src/app.py");
    assert_eq!(report["env_fingerprint"].as_str().unwrap().len(), 64);
    let cas = &report["cas_keys"][0];
    assert_eq!(cas["nodeid"], "tests/test_app.py::test_x");
    assert_eq!(cas["key_hex"].as_str().unwrap().len(), 64);
    let closure: Vec<&str> = cas["closure_files"]
        .as_array()
        .unwrap()
        .iter()
        .map(|f| f["path"].as_str().unwrap())
        .collect();
    assert_eq!(closure, vec!["src/app.py", "tests/test_app.py"]);
    assert_eq!(
        cas["closure_files"][0]["content_hash"],
        sha256_hex(b"VALUE = 1\n")
    );

    let stored = ReceiptIndex::open(&db)
        .unwrap()
        .get("gate-1")
        .unwrap()
        .expect("gate receipt persisted");
    assert_eq!(stored.head_sha, "deadbeef");
    assert_eq!(stored.status, "gate_pass");
    let payload: Value = serde_json::from_str(&stored.payload_json).unwrap();
    assert_eq!(payload["mode"], "gate");
    assert_eq!(payload["verdict"], "pass");
    assert_eq!(payload["commands"][0]["status"], "passed");
}

#[test]
fn nonzero_exit_fails_even_when_events_report_pass() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    setup_repo(&repo);
    let script = stub(
        &repo,
        "emit_then_fail.py",
        r#"import json, sys
with open(sys.argv[1], 'w', encoding='utf-8') as f:
    f.write(json.dumps({'event':'pass','nodeid':'tests/test_app.py::test_x','duration_s':0.01,'retry':0}) + '\n')
sys.exit(7)
"#,
    );
    let command = json!({"id":"pytest","argv":[py, script, "{events}"]}).to_string();
    let mut args = vec![
        "gate".to_string(),
        "run".to_string(),
        "--root".to_string(),
        str_arg(&repo),
        "--command-json".to_string(),
        command,
    ];
    args.extend(dynamic_plan_args(
        &repo,
        "tests/test_app.py::test_x",
        "src/app.py",
    ));
    let out = run(&args, &[]);
    assert_eq!(out.status.code(), Some(4));
    let report = report_of(&out);
    assert_eq!(report["verdict"], "fail");
    assert_eq!(report["commands"][0]["status"], "failed");
    assert_eq!(report["commands"][0]["exit_code"], 7);
    assert!(
        report["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "command_failed:pytest")
    );
}

#[test]
fn missing_events_are_indeterminate_never_pass() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    setup_repo(&repo);
    let script = stub(&repo, "no_events.py", "pass\n");
    let command = json!({"id":"no-events","argv":[py, script, "{events}"]}).to_string();
    let mut args = vec![
        "gate".to_string(),
        "run".to_string(),
        "--root".to_string(),
        str_arg(&repo),
        "--command-json".to_string(),
        command,
    ];
    args.extend(dynamic_plan_args(
        &repo,
        "tests/test_app.py::test_x",
        "src/app.py",
    ));
    let out = run(&args, &[]);
    assert_eq!(out.status.code(), Some(5));
    let report = report_of(&out);
    assert_eq!(report["verdict"], "indeterminate");
    assert_eq!(report["commands"][0]["status"], "events_missing");
    assert_eq!(report["event_verdict"]["verdict"], "indeterminate");
    assert_eq!(
        report["event_verdict"]["missing_nodeids"][0],
        "tests/test_app.py::test_x"
    );
    assert!(
        report["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "events_missing:no-events")
    );
}

#[test]
fn malformed_jsonl_is_indeterminate_never_pass() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    setup_repo(&repo);
    let script = stub(
        &repo,
        "bad_events.py",
        "import sys\nopen(sys.argv[1], 'w', encoding='utf-8').write('not json\\n')\n",
    );
    let command = json!({"id":"bad","argv":[py, script, "{events}"]}).to_string();
    let mut args = vec![
        "gate".to_string(),
        "run".to_string(),
        "--root".to_string(),
        str_arg(&repo),
        "--command-json".to_string(),
        command,
    ];
    args.extend(dynamic_plan_args(
        &repo,
        "tests/test_app.py::test_x",
        "src/app.py",
    ));
    let out = run(&args, &[]);
    assert_eq!(out.status.code(), Some(5));
    let report = report_of(&out);
    assert_eq!(report["verdict"], "indeterminate");
    assert_eq!(report["commands"][0]["status"], "events_invalid");
    assert_eq!(report["event_verdict"]["verdict"], "indeterminate");
    assert!(
        report["reasons"]
            .as_array()
            .unwrap()
            .iter()
            .any(|r| r == "events_invalid:bad")
    );
}

#[test]
fn timeout_kills_command_and_fails() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    setup_repo(&repo);
    let script = stub(&repo, "slow.py", "import time\ntime.sleep(30)\n");
    let command = json!({
        "id": "slow",
        "argv": [py, script],
        "timeout_s": 1
    })
    .to_string();
    let started = Instant::now();
    let out = run(
        &[
            "gate".to_string(),
            "run".to_string(),
            "--root".to_string(),
            str_arg(&repo),
            "--command-json".to_string(),
            command,
        ],
        &[],
    );
    let elapsed = started.elapsed().as_secs();
    assert!(
        elapsed < 15,
        "timeout did not kill command promptly: {elapsed}s"
    );
    assert_eq!(out.status.code(), Some(4));
    let report = report_of(&out);
    assert_eq!(report["verdict"], "fail");
    assert_eq!(report["commands"][0]["status"], "timed_out");
    assert_eq!(report["commands"][0]["timed_out"], true);
    assert!(
        report["commands"][0]["error"]
            .as_str()
            .unwrap()
            .contains("timed out")
    );
}

#[test]
fn conflicting_events_use_shared_evaluate_semantics() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    setup_repo(&repo);
    let script = stub(
        &repo,
        "conflict.py",
        r#"import json, sys
lines = [
    {'event':'pass','nodeid':'tests/test_app.py::test_x','duration_s':0.01,'retry':0},
    {'event':'fail','nodeid':'tests/test_app.py::test_x','duration_s':0.01,'retry':0},
]
with open(sys.argv[1], 'w', encoding='utf-8') as f:
    for line in lines:
        f.write(json.dumps(line) + '\n')
"#,
    );
    let command = json!({"id":"conflict","argv":[py, script, "{events}"]}).to_string();
    let mut args = vec![
        "gate".to_string(),
        "run".to_string(),
        "--root".to_string(),
        str_arg(&repo),
        "--command-json".to_string(),
        command,
    ];
    args.extend(dynamic_plan_args(
        &repo,
        "tests/test_app.py::test_x",
        "src/app.py",
    ));
    let out = run(&args, &[]);
    assert_eq!(out.status.code(), Some(5));
    let report = report_of(&out);
    assert_eq!(report["verdict"], "indeterminate");
    assert_eq!(report["commands"][0]["status"], "passed");
    assert_eq!(report["commands"][0]["event_count"], 2);
    assert_eq!(report["event_verdict"]["verdict"], "indeterminate");
    assert_eq!(
        report["event_verdict"]["conflicted_nodeids"][0],
        "tests/test_app.py::test_x"
    );
}

#[test]
fn commands_without_events_are_command_level_only() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    setup_repo(&repo);
    let script = stub(&repo, "ok.py", "print('ok')\n");
    let command = json!({"id":"check","argv":[py, script]}).to_string();

    // No selected nodeids: all-passed command-level evidence is a pass.
    let out = run_ok(
        &[
            "gate".to_string(),
            "run".to_string(),
            "--root".to_string(),
            str_arg(&repo),
            "--command-json".to_string(),
            command.clone(),
        ],
        &[],
    );
    let report = report_of(&out);
    assert_eq!(report["verdict"], "pass");
    assert_eq!(report["commands"][0]["status"], "passed");
    assert_eq!(report["commands"][0]["emits_events"], false);
    assert!(report.get("event_verdict").is_none());

    // With a selected nodeid, a no-events command cannot pretend to satisfy it.
    let known = repo.join("known.txt");
    write(&known, "tests/test_app.py::test_x\n");
    let out = run(
        &[
            "gate".to_string(),
            "run".to_string(),
            "--root".to_string(),
            str_arg(&repo),
            "--changed".to_string(),
            "src/app.py".to_string(),
            "--known".to_string(),
            str_arg(&known),
            "--canary-bps".to_string(),
            "0".to_string(),
            "--command-json".to_string(),
            command,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(5));
    let report = report_of(&out);
    assert_eq!(report["verdict"], "indeterminate");
    assert_eq!(report["commands"][0]["status"], "passed");
    assert_eq!(report["event_verdict"]["verdict"], "indeterminate");
    assert_eq!(
        report["event_verdict"]["missing_nodeids"][0],
        "tests/test_app.py::test_x"
    );
}

#[test]
fn scrubbed_env_and_secret_redaction_keep_secrets_out_of_report() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    setup_repo(&repo);
    let script = stub(
        &repo,
        "env_check.py",
        r#"import os, sys
leaked = [k for k in ('BRIGADE_SECRET_LEAK','PYTHONPATH','PYTEST_ADDOPTS') if k in os.environ]
if leaked:
    print('LEAKED', leaked)
    sys.exit(9)
print('arg=' + sys.argv[1])
"#,
    );
    let command = json!({
        "id": "env-check",
        "argv": [py, script, "--token=s3cr3t-value"]
    })
    .to_string();
    let out = run_ok(
        &[
            "gate".to_string(),
            "run".to_string(),
            "--root".to_string(),
            str_arg(&repo),
            "--command-json".to_string(),
            command,
        ],
        &[
            ("BRIGADE_SECRET_LEAK", "leak-sentinel-xyz"),
            ("PYTHONPATH", "/evil-sentinel"),
            ("PYTEST_ADDOPTS", "-p evil-sentinel"),
        ],
    );
    let raw = String::from_utf8_lossy(&out.stdout);
    assert!(
        !raw.contains("s3cr3t-value"),
        "secret leaked in report: {raw}"
    );
    assert!(
        !raw.contains("leak-sentinel-xyz"),
        "caller env leaked: {raw}"
    );
    assert!(!raw.contains("/evil-sentinel"), "caller env leaked: {raw}");
    let report = report_of(&out);
    assert_eq!(report["verdict"], "pass");
    assert_eq!(report["commands"][0]["argv"][2], "--token=<redacted>");
    assert!(
        report["commands"][0]["stdout"]
            .as_str()
            .unwrap()
            .contains("arg=--token=<redacted>")
    );
}

#[test]
fn gate_plan_derives_python_imports_and_run_accepts_existing_plan_output() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    write(&repo.join("src/pkg/foo.py"), "VALUE = 1\n");
    write(
        &repo.join("tests/test_a.py"),
        "from pkg.foo import VALUE\n\ndef test_a():\n    assert VALUE == 1\n",
    );
    let known = repo.join("known.txt");
    write(&known, "tests/test_a.py::test_a\n");
    let script = stub(
        &repo,
        "emit.py",
        r#"import json, sys
line = {'event':'pass','nodeid':'tests/test_a.py::test_a','duration_s':0.01,'retry':0,'touched':['src/pkg/foo.py']}
open(sys.argv[1], 'w', encoding='utf-8').write(json.dumps(line) + '\n')
"#,
    );
    let command = json!({
        "id": "pytest",
        "argv": [py, script, "{events}"]
    })
    .to_string();
    let plan_out = run_ok(
        &[
            "gate".to_string(),
            "plan".to_string(),
            "--root".to_string(),
            str_arg(&repo),
            "--changed".to_string(),
            "src/pkg/foo.py".to_string(),
            "--known".to_string(),
            str_arg(&known),
            "--canary-bps".to_string(),
            "0".to_string(),
            "--derive-static-imports".to_string(),
            "--command-json".to_string(),
            command,
        ],
        &[],
    );
    let plan: Value = serde_json::from_slice(&plan_out.stdout).unwrap();
    assert_eq!(plan["schema"], "brigade.verify_gate_plan.v1");
    assert_eq!(
        plan["plan"]["selected"][0]["nodeid"],
        "tests/test_a.py::test_a"
    );
    assert_eq!(plan["plan"]["selected"][0]["sources"][0], "static");
    let plan_file = tmp.path().join("gate-plan.json");
    write(&plan_file, &String::from_utf8_lossy(&plan_out.stdout));

    let run_out = run_ok(
        &[
            "gate".to_string(),
            "run".to_string(),
            "--root".to_string(),
            str_arg(&repo),
            "--plan".to_string(),
            str_arg(&plan_file),
        ],
        &[],
    );
    let report = report_of(&run_out);
    assert_eq!(report["verdict"], "pass");

    // Existing `brigade-verify plan` output (no gate schema) is accepted too.
    let edges = repo.join("edges.json");
    write(
        &edges,
        &serde_json::to_string(&json!([
            {"nodeid": "tests/test_a.py::test_a", "touched": ["src/pkg/foo.py"]}
        ]))
        .unwrap(),
    );
    let legacy_plan_out = run_ok(
        &[
            "plan".to_string(),
            "--changed".to_string(),
            "src/pkg/foo.py".to_string(),
            "--dynamic".to_string(),
            str_arg(&edges),
            "--known".to_string(),
            str_arg(&known),
            "--canary-bps".to_string(),
            "0".to_string(),
        ],
        &[],
    );
    let legacy_plan_file = tmp.path().join("legacy-plan.json");
    write(
        &legacy_plan_file,
        &String::from_utf8_lossy(&legacy_plan_out.stdout),
    );
    let legacy_command = json!({
        "id": "pytest",
        "argv": [py, script, "{events}"]
    })
    .to_string();
    let legacy_run = run_ok(
        &[
            "gate".to_string(),
            "run".to_string(),
            "--root".to_string(),
            str_arg(&repo),
            "--plan".to_string(),
            str_arg(&legacy_plan_file),
            "--command-json".to_string(),
            legacy_command,
        ],
        &[],
    );
    assert_eq!(report_of(&legacy_run)["verdict"], "pass");
}

#[test]
fn env_fingerprint_and_cas_keys_are_deterministic_across_runs() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    setup_repo(&repo);
    let script = stub(
        &repo,
        "emit_with_meta.py",
        r#"import json, os, sys
if not os.path.isdir(os.environ.get('TMPDIR', '')):
    sys.exit(9)
lines = [
    {'event': 'meta', 'runner_version': 'pytest-runner/9'},
    {'event': 'pass', 'nodeid': 'tests/test_app.py::test_x', 'duration_s': 0.01, 'retry': 0, 'touched': ['src/app.py']},
]
with open(sys.argv[1], 'w', encoding='utf-8') as f:
    for line in lines:
        f.write(json.dumps(line) + '\n')
"#,
    );
    let command = json!({
        "id": "pytest",
        "argv": [py, script, "{events}"],
        "timeout_s": 10
    })
    .to_string();
    let run_once = || -> Value {
        let mut args = vec![
            "gate".to_string(),
            "run".to_string(),
            "--root".to_string(),
            str_arg(&repo),
            "--command-json".to_string(),
            command.clone(),
        ];
        args.extend(dynamic_plan_args(
            &repo,
            "tests/test_app.py::test_x",
            "src/app.py",
        ));
        report_of(&run_ok(&args, &[]))
    };
    let first = run_once();
    let second = run_once();
    assert_eq!(first["verdict"], "pass");
    assert_eq!(first["env_fingerprint"], second["env_fingerprint"]);
    assert_eq!(first["cas_keys"], second["cas_keys"]);
    assert_eq!(first["cas_keys"][0]["plugin_version"], "pytest-runner/9");

    let env_out = run_ok(&["scrubbed-env".to_string()], &[]);
    let env: Value = serde_json::from_slice(&env_out.stdout).unwrap();
    assert_eq!(first["env_fingerprint"], env["digest"]);
}

#[test]
fn descendant_holding_output_pipes_open_never_passes() {
    let Some(py) = python_exe() else {
        return;
    };
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    setup_repo(&repo);
    let script = stub(
        &repo,
        "spawn_holder.py",
        r#"import subprocess, sys
subprocess.Popen([sys.executable, '-c', 'import time; time.sleep(10)'])
print('parent done')
"#,
    );
    let command = json!({
        "id": "holder",
        "argv": [py, script],
        "timeout_s": 10
    })
    .to_string();
    let started = Instant::now();
    let out = run(
        &[
            "gate".to_string(),
            "run".to_string(),
            "--root".to_string(),
            str_arg(&repo),
            "--command-json".to_string(),
            command,
        ],
        &[],
    );
    assert!(
        started.elapsed().as_secs() < 15,
        "gate waited too long for descendant output pipes"
    );
    assert_eq!(out.status.code(), Some(4));
    let report = report_of(&out);
    assert_eq!(report["verdict"], "fail");
    assert_eq!(report["commands"][0]["status"], "failed");
    assert!(
        report["commands"][0]["error"]
            .as_str()
            .unwrap_or("")
            .contains("output pipe did not close"),
        "{report}"
    );
}

#[test]
fn command_cwd_accepts_subdir_and_rejects_symlink_escape() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    setup_repo(&repo);
    std::fs::create_dir_all(repo.join("sub")).unwrap();
    let command = json!({
        "id": "subdir",
        "argv": [str_arg(&binary()), "--version"],
        "cwd": "sub"
    })
    .to_string();
    let out = run_ok(
        &[
            "gate".to_string(),
            "run".to_string(),
            "--root".to_string(),
            str_arg(&repo),
            "--command-json".to_string(),
            command,
        ],
        &[],
    );
    assert_eq!(report_of(&out)["verdict"], "pass");

    #[cfg(unix)]
    {
        let outside = tmp.path().join("outside");
        std::fs::create_dir_all(&outside).unwrap();
        std::os::unix::fs::symlink(&outside, repo.join("escape")).unwrap();
        let command = json!({
            "id": "escape",
            "argv": [str_arg(&binary()), "--version"],
            "cwd": "escape"
        })
        .to_string();
        let out = run(
            &[
                "gate".to_string(),
                "run".to_string(),
                "--root".to_string(),
                str_arg(&repo),
                "--command-json".to_string(),
                command,
            ],
            &[],
        );
        assert_eq!(out.status.code(), Some(4));
        let report = report_of(&out);
        assert_eq!(report["verdict"], "fail");
        assert_eq!(report["commands"][0]["status"], "spawn_error");
        assert!(
            report["commands"][0]["error"]
                .as_str()
                .unwrap_or("")
                .contains("escapes the repository root"),
            "{report}"
        );
    }
}

#[test]
fn gate_run_rejects_malformed_empty_and_unknown_plan_inputs() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    setup_repo(&repo);
    let cases = [
        ("{}", "plan object"),
        (r#"{"selections":[]}"#, "plan object"),
        (
            r#"{"schema":"brigade.verify_gate_plan.v1","commands":[]}"#,
            "must contain a \"plan\"",
        ),
        (
            r#"{"schema":"brigade.verify_gate_plan.v1","plan":{}}"#,
            "plan object must contain",
        ),
        (r#"{"affected_tests":[]}"#, "plan object"),
        ("[]", "must be a JSON object"),
        ("{", "parsing gate plan"),
    ];
    for (idx, (body, needle)) in cases.iter().enumerate() {
        let path = tmp.path().join(format!("bad-plan-{idx}.json"));
        write(&path, body);
        let out = run(
            &[
                "gate".to_string(),
                "run".to_string(),
                "--root".to_string(),
                str_arg(&repo),
                "--plan".to_string(),
                str_arg(&path),
            ],
            &[],
        );
        assert_eq!(out.status.code(), Some(1), "case {idx}: {body}");
        assert!(
            out.stdout.is_empty(),
            "case {idx} printed stdout: {}",
            String::from_utf8_lossy(&out.stdout)
        );
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(needle), "case {idx}: {stderr}");
    }
}

#[test]
fn gate_run_validates_id_head_and_plan_conflicts_before_executing() {
    let tmp = tempfile::tempdir().unwrap();
    let repo = tmp.path().join("repo");
    setup_repo(&repo);
    let marker_db = tmp.path().join("sentinel.db");
    let marker_command = json!({
        "id": "marker",
        "argv": [
            str_arg(&binary()),
            "receipt",
            "--db",
            str_arg(&marker_db),
            "put",
            "--id",
            "sentinel",
            "--head",
            "deadbeef",
            "--payload-json",
            "{}"
        ]
    })
    .to_string();

    let cases = [
        (vec!["--id", "gate-1"], "pass --id and --head together"),
        (
            vec!["--id", "   ", "--head", "deadbeef"],
            "--id must not be empty",
        ),
        (
            vec!["--id", "gate-1", "--head", "   "],
            "--head must not be empty",
        ),
    ];
    for (extra, needle) in cases {
        let mut args = vec![
            "gate".to_string(),
            "run".to_string(),
            "--root".to_string(),
            str_arg(&repo),
            "--command-json".to_string(),
            marker_command.clone(),
        ];
        args.extend(extra.into_iter().map(str::to_string));
        let out = run(&args, &[]);
        assert_eq!(out.status.code(), Some(1), "{needle}");
        assert!(out.stdout.is_empty(), "{needle}");
        let stderr = String::from_utf8_lossy(&out.stderr);
        assert!(stderr.contains(needle), "{stderr}");
        assert!(
            !marker_db.exists(),
            "command ran before validation: {needle}"
        );
    }

    let plan = tmp.path().join("plan.json");
    write(&plan, r#"{"selected":[]}"#);
    let out = run(
        &[
            "gate".to_string(),
            "run".to_string(),
            "--root".to_string(),
            str_arg(&repo),
            "--plan".to_string(),
            str_arg(&plan),
            "--canary-bps".to_string(),
            "100".to_string(),
            "--command-json".to_string(),
            marker_command,
        ],
        &[],
    );
    assert_eq!(out.status.code(), Some(1));
    assert!(out.stdout.is_empty());
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(
        stderr.contains("pass either --plan or planner flags"),
        "{stderr}"
    );
    assert!(!marker_db.exists(), "command ran despite --plan conflict");
}
