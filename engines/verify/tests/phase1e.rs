//! Phase 1E: `brigade-verify serve` daemon end to end over real
//! loopback TCP and stdio subprocesses (both transports are std-only,
//! so the same tests run on Windows and Linux). Covers the stat-cached
//! snapshot refresh delta feeding a plan, evaluate over the wire,
//! receipt reads against a seeded index, clean shutdown, and idle
//! timeout exit.

use std::io::{BufRead, BufReader, Write};
use std::process::{Child, Command, Stdio};
use std::sync::mpsc;
use std::time::{Duration, Instant};

use brigade_verify_engine::receipt_index::{Receipt, ReceiptIndex};

fn binary() -> &'static str {
    env!("CARGO_BIN_EXE_brigade-verify")
}

/// Kills and reaps the daemon on drop, so a panicking assertion can
/// never leak a test daemon (whose default idle timeout is 300 s).
struct DaemonGuard(Child);

impl Drop for DaemonGuard {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
    }
}

fn wait_exit(guard: &mut DaemonGuard, timeout: Duration) -> std::process::ExitStatus {
    let deadline = Instant::now() + timeout;
    loop {
        if let Some(status) = guard.0.try_wait().unwrap() {
            return status;
        }
        assert!(
            Instant::now() < deadline,
            "daemon did not exit in {timeout:?}"
        );
        std::thread::sleep(Duration::from_millis(25));
    }
}

/// Spawn the daemon on an ephemeral loopback port and return the child
/// plus its bound address, parsed from the stderr ready line. The
/// caller owns the child and reaps it with `wait_exit`.
#[allow(clippy::zombie_processes)]
fn spawn_tcp_daemon(
    root: &std::path::Path,
    db: &std::path::Path,
    extra: &[&str],
) -> (DaemonGuard, String) {
    let mut child = Command::new(binary())
        .args(["serve", "--transport", "tcp", "--bind", "127.0.0.1:0"])
        .arg("--root")
        .arg(root)
        .arg("--db")
        .arg(db)
        .args(extra)
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let stderr = child.stderr.take().unwrap();
    let (tx, rx) = mpsc::channel::<String>();
    std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines().map_while(Result::ok) {
            let _ = tx.send(line);
        }
    });
    let deadline = Instant::now() + Duration::from_secs(15);
    loop {
        let remaining = deadline
            .checked_duration_since(Instant::now())
            .expect("daemon never printed its ready line");
        let line = rx
            .recv_timeout(remaining)
            .expect("daemon ready line timed out");
        if let Some(rest) = line.strip_prefix("brigade-verify serve listening on ") {
            let addr = rest.split_whitespace().next().unwrap().to_string();
            return (DaemonGuard(child), addr);
        }
    }
}

fn rpc(addr: &str, request: serde_json::Value) -> serde_json::Value {
    let mut stream = std::net::TcpStream::connect(addr).unwrap();
    stream
        .set_read_timeout(Some(Duration::from_secs(10)))
        .unwrap();
    let mut reader = BufReader::new(stream.try_clone().unwrap());
    writeln!(stream, "{request}").unwrap();
    stream.flush().unwrap();
    let mut line = String::new();
    reader.read_line(&mut line).unwrap();
    assert!(!line.trim().is_empty(), "daemon closed without responding");
    serde_json::from_str(line.trim()).unwrap()
}

fn selected_ids(plan: &serde_json::Value) -> Vec<String> {
    plan["selected"]
        .as_array()
        .unwrap()
        .iter()
        .map(|s| s["nodeid"].as_str().unwrap().to_string())
        .collect()
}

fn seed_receipt(db: &std::path::Path) {
    let index = ReceiptIndex::open(db).unwrap();
    index
        .put(&Receipt {
            id: "r1".into(),
            head_sha: "abc123".into(),
            status: "shadow_pass".into(),
            created_at_unix: 42,
            payload_json: "{\"verdict\":\"pass\"}".into(),
        })
        .unwrap();
}

#[test]
fn tcp_daemon_serves_status_plan_evaluate_receipt_and_shuts_down_cleanly() {
    let dir = tempfile::tempdir().unwrap();
    let root = dir.path();
    std::fs::write(root.join("src.py"), "x = 1\n").unwrap();
    // The index lives outside the scanned root so its WAL sidecars never
    // perturb snapshot file counts.
    let db_dir = tempfile::tempdir().unwrap();
    let db = db_dir.path().join("receipts.db");
    seed_receipt(&db);

    let (mut child, addr) = spawn_tcp_daemon(root, &db, &[]);

    let status = rpc(addr.as_str(), serde_json::json!({ "op": "status" }));
    assert_eq!(status["ok"], true, "{status}");
    assert_eq!(status["result"]["snapshot"]["files"], 1);
    assert_eq!(status["result"]["transport"], "tcp");

    // Edit a file, then a plan that omits changed_files but asks for a
    // refresh must select through the snapshot delta.
    std::fs::write(root.join("src.py"), "x = 123456789\n").unwrap();
    let refreshed = rpc(addr.as_str(), serde_json::json!({ "op": "refresh" }));
    assert_eq!(
        refreshed["result"]["changed_files"],
        serde_json::json!(["src.py"])
    );
    assert_eq!(refreshed["result"]["snapshot"]["hashed_in_scan"], 1);

    let planned = rpc(
        addr.as_str(),
        serde_json::json!({
            "op": "plan",
            "dynamic_edges": [{ "nodeid": "t.py::test_a", "touched": ["src.py"] }],
            "known_nodeids": ["t.py::test_a"]
        }),
    );
    assert_eq!(selected_ids(&planned["result"]), vec!["t.py::test_a"]);

    // One connection can carry follow-up requests.
    let events = "{\"event\":\"pass\",\"nodeid\":\"t.py::test_a\",\"duration_s\":1,\"retry\":0}\n";
    let evaluated = rpc(
        addr.as_str(),
        serde_json::json!({
            "op": "evaluate",
            "changed_files": ["src.py"],
            "dynamic_edges": [{ "nodeid": "t.py::test_a", "touched": ["src.py"] }],
            "events": events
        }),
    );
    assert_eq!(
        evaluated["result"]["verdict"]["verdict"], "pass",
        "{evaluated}"
    );

    let receipt = rpc(
        addr.as_str(),
        serde_json::json!({ "op": "receipt", "action": "get", "id": "r1" }),
    );
    assert_eq!(receipt["result"]["head_sha"], "abc123");
    let count = rpc(
        addr.as_str(),
        serde_json::json!({ "op": "receipt", "action": "count" }),
    );
    assert_eq!(count["result"]["count"], 1);

    let bogus = rpc(addr.as_str(), serde_json::json!({ "op": "nope" }));
    assert_eq!(bogus["ok"], false);

    let shutdown = rpc(addr.as_str(), serde_json::json!({ "op": "shutdown" }));
    assert_eq!(shutdown["result"]["shutting_down"], true);
    let status = wait_exit(&mut child, Duration::from_secs(10));
    assert!(status.success(), "clean shutdown must exit 0, got {status}");
}

#[test]
fn call_subcommand_talks_to_the_daemon() {
    let dir = tempfile::tempdir().unwrap();
    let (mut child, addr) = spawn_tcp_daemon(dir.path(), &dir.path().join("r.db"), &[]);
    let out = Command::new(binary())
        .args([
            "call",
            "--addr",
            &addr,
            "--request-json",
            r#"{"op":"ping"}"#,
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "call failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["ok"], true);
    assert_eq!(value["result"]["mode"], "shadow");

    // Pretty-printed multi-line request JSON goes out as one NDJSON
    // line, not as several bogus requests.
    let pretty = "{\n  \"op\": \"ping\"\n}\n";
    let out = Command::new(binary())
        .args(["call", "--addr", &addr, "--request-json", pretty])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "multi-line call failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );
    let value: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(value["result"]["mode"], "shadow");

    // An error envelope exits nonzero with the daemon's message.
    let out = Command::new(binary())
        .args([
            "call",
            "--addr",
            &addr,
            "--request-json",
            r#"{"op":"bogus"}"#,
        ])
        .output()
        .unwrap();
    assert!(!out.status.success(), "unknown op must fail the call");

    let shutdown = rpc(addr.as_str(), serde_json::json!({ "op": "shutdown" }));
    assert_eq!(shutdown["ok"], true);
    let status = wait_exit(&mut child, Duration::from_secs(10));
    assert!(status.success());
}

#[test]
fn stdio_daemon_answers_lines_and_exits_on_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(dir.path().join("a.py"), "a = 1\n").unwrap();
    let mut child = DaemonGuard(
        Command::new(binary())
            .args(["serve", "--transport", "stdio"])
            .arg("--root")
            .arg(dir.path())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::null())
            .spawn()
            .unwrap(),
    );
    let mut stdin = child.0.stdin.take().unwrap();
    let mut reader = BufReader::new(child.0.stdout.take().unwrap());

    let ask = |stdin: &mut std::process::ChildStdin,
               reader: &mut BufReader<std::process::ChildStdout>,
               line: &str|
     -> serde_json::Value {
        writeln!(stdin, "{line}").unwrap();
        stdin.flush().unwrap();
        let mut out = String::new();
        reader.read_line(&mut out).unwrap();
        serde_json::from_str(out.trim()).unwrap()
    };

    let status = ask(&mut stdin, &mut reader, r#"{"op":"status"}"#);
    assert_eq!(status["result"]["transport"], "stdio");
    assert_eq!(status["result"]["snapshot"]["files"], 1);

    let planned = ask(
        &mut stdin,
        &mut reader,
        r#"{"op":"plan","changed_files":["a.py"],"dynamic_edges":[{"nodeid":"t.py::x","touched":["a.py"]}]}"#,
    );
    assert_eq!(selected_ids(&planned["result"]), vec!["t.py::x"]);

    let bad = ask(&mut stdin, &mut reader, "not json");
    assert_eq!(bad["ok"], false);

    let shutdown = ask(&mut stdin, &mut reader, r#"{"op":"shutdown"}"#);
    assert_eq!(shutdown["result"]["shutting_down"], true);
    drop(stdin);
    let status = wait_exit(&mut child, Duration::from_secs(10));
    assert!(status.success(), "stdio shutdown must exit 0, got {status}");
}

#[test]
fn stalled_connection_blocks_neither_other_clients_nor_shutdown() {
    let dir = tempfile::tempdir().unwrap();
    // Idle timeout disabled on purpose: the stalled client must not be
    // able to wedge the daemon forever.
    let (mut child, addr) = spawn_tcp_daemon(
        dir.path(),
        &dir.path().join("r.db"),
        &["--idle-timeout-secs", "0"],
    );
    let mut stalled = std::net::TcpStream::connect(&addr).unwrap();
    // A partial line, never completed, and the socket held open.
    stalled.write_all(b"{\"op\":\"sta").unwrap();
    stalled.flush().unwrap();

    let status = rpc(addr.as_str(), serde_json::json!({ "op": "status" }));
    assert_eq!(status["ok"], true, "{status}");

    let shutdown = rpc(addr.as_str(), serde_json::json!({ "op": "shutdown" }));
    assert_eq!(shutdown["result"]["shutting_down"], true);
    let status = wait_exit(&mut child, Duration::from_secs(10));
    assert!(status.success(), "shutdown past a stalled client: {status}");
    drop(stalled);
}

#[test]
fn idle_timeout_exits_the_daemon_without_any_request() {
    let dir = tempfile::tempdir().unwrap();
    let (mut child, _addr) = spawn_tcp_daemon(
        dir.path(),
        &dir.path().join("r.db"),
        &["--idle-timeout-secs", "1"],
    );
    let status = wait_exit(&mut child, Duration::from_secs(15));
    assert!(status.success(), "idle exit must be clean, got {status}");
}
