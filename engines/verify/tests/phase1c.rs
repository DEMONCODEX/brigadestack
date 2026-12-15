//! Phase 1C end-to-end: the Python pytest plugin
//! (`scripts/brigade_verify_plugin.py`) observes a real pytest run and
//! emits the RFC 3.3 JSONL protocol. This test runs that plugin in a
//! subprocess, then feeds its output through the same paths production
//! shadow tooling uses: `parse_batch` dynamic edges, the planner, the
//! shared `evaluate` core, and the `edges` CLI.
//!
//! The test skips (returns early) when no Python with pytest is
//! available, matching the repo's other environment-gated integration
//! tests: the Rust-only CI jobs must not become Python-environment jobs.

use brigade_verify_engine::planner::{Edge, PlanInput};
use brigade_verify_engine::{VerdictKind, evaluate, parse_batch, plan};

fn python_with_pytest() -> Option<String> {
    let candidates = ["python", "python3", "py"];
    for candidate in candidates {
        let ok = std::process::Command::new(candidate)
            .args(["-c", "import pytest"])
            .stdout(std::process::Stdio::null())
            .stderr(std::process::Stdio::null())
            .status()
            .map(|s| s.success())
            .unwrap_or(false);
        if ok {
            return Some(candidate.to_string());
        }
    }
    None
}

#[test]
fn pytest_plugin_events_feed_edges_planner_and_evaluate() {
    let Some(python) = python_with_pytest() else {
        return;
    };
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::create_dir(root.join("pkg")).unwrap();
    std::fs::write(
        root.join("pkg/__init__.py"),
        "def f():\n    return 1\n\ndef g():\n    return 2\n",
    )
    .unwrap();
    std::fs::write(
        root.join("test_probe.py"),
        "from pkg import f\n\ndef test_f():\n    assert f() == 1\n\ndef test_other():\n    assert True\n",
    )
    .unwrap();
    std::fs::write(root.join("pytest.ini"), "[pytest]\n").unwrap();

    let scripts = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../scripts");
    let events = root.join("events.jsonl");
    let mut pythonpath_entries = vec![scripts];
    if let Ok(existing) = std::env::var("PYTHONPATH") {
        pythonpath_entries.extend(std::env::split_paths(&existing));
    }
    let joined =
        std::env::join_paths(&pythonpath_entries).expect("PYTHONPATH entries must be valid paths");
    let mut probe = std::process::Command::new(&python);
    probe
        .args([
            "-m",
            "pytest",
            "-q",
            "-p",
            "brigade_verify_plugin",
            &format!("--brigade-verify-events-out={}", events.display()),
            &format!("--brigade-verify-root={}", root.display()),
            &root.join("test_probe.py").to_string_lossy(),
        ])
        .current_dir(root)
        .env("PYTHONPATH", joined);
    // The plugin must never inherit a coverage tracer from the outer
    // environment: shadow observation runs untraced by pytest-cov.
    for (key, _) in std::env::vars_os() {
        let key_text = key.to_string_lossy();
        if key_text.starts_with("COV_CORE_") || key_text.starts_with("COVERAGE_") {
            probe.env_remove(&key);
        }
    }
    let out = probe.output().unwrap();
    assert!(
        out.status.success(),
        "pytest probe failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    let text = std::fs::read_to_string(&events).unwrap();
    let batch = parse_batch(&text, "events.jsonl").expect("plugin output must parse as RFC JSONL");
    let edges = batch.dynamic_edges();
    let f_edge = edges
        .iter()
        .find(|e| e.nodeid == "test_probe.py::test_f")
        .expect("test_f must produce a dynamic edge");
    assert!(
        f_edge.touched.iter().any(|p| p == "pkg/__init__.py"),
        "test_f edge must touch pkg/__init__.py, got {:?}",
        f_edge.touched
    );
    let other_edge = edges
        .iter()
        .find(|e| e.nodeid == "test_probe.py::test_other")
        .expect("test_other must produce a dynamic edge");
    assert!(
        !other_edge.touched.iter().any(|p| p == "pkg/__init__.py"),
        "test_other must not claim pkg/__init__.py, got {:?}",
        other_edge.touched
    );

    // Covered line ranges ride along on the terminal event.
    let agg = batch.aggregate();
    let f_outcome = &agg["test_probe.py::test_f"];
    assert_eq!(
        f_outcome.outcome,
        brigade_verify_engine::TerminalOutcome::Pass
    );
    assert!(
        f_outcome
            .covered
            .iter()
            .any(|c| c.path == "pkg/__init__.py" && c.start_line == 2 && c.end_line == 2),
        "test_f covered must include pkg/__init__.py line 2, got {:?}",
        f_outcome.covered
    );

    // The edges feed the planner: changing pkg/__init__.py selects test_f
    // through the dynamic source, and not test_other.
    let p = plan(&PlanInput {
        changed_files: vec!["pkg/__init__.py".to_string()],
        dynamic_edges: edges.clone(),
        known_nodeids: vec![
            "test_probe.py::test_f".to_string(),
            "test_probe.py::test_other".to_string(),
        ],
        ..Default::default()
    });
    let selected: Vec<&str> = p.selected.iter().map(|s| s.nodeid.as_str()).collect();
    assert_eq!(selected, vec!["test_probe.py::test_f"], "plan: {p:?}");
    assert_eq!(
        p.selected[0].sources,
        vec![brigade_verify_engine::SelectionSource::Dynamic]
    );

    // And the same evidence evaluates clean against that plan.
    let verdict = evaluate(&p, &batch);
    assert_eq!(verdict.verdict, VerdictKind::Pass, "verdict: {verdict:?}");

    // The CLI closes the loop exactly as a shadow job would run it.
    let edges_out = std::process::Command::new(env!("CARGO_BIN_EXE_brigade-verify"))
        .args(["edges", "--events", &events.to_string_lossy()])
        .output()
        .unwrap();
    assert!(
        edges_out.status.success(),
        "edges CLI failed: {}",
        String::from_utf8_lossy(&edges_out.stderr)
    );
    let cli_edges: Vec<Edge> =
        serde_json::from_slice(&edges_out.stdout).expect("edges CLI must print planner edge JSON");
    assert!(
        cli_edges.iter().any(|e| e.nodeid == "test_probe.py::test_f"
            && e.touched.iter().any(|p| p == "pkg/__init__.py"))
    );
}
