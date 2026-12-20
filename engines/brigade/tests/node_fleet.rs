//! Integration tests for `brigade node` and `brigade fleet` (mock HTTP hub only).

use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpListener;
use std::process::{Command, Output};
use std::sync::Arc;
use std::thread;

use brigade_cli::EXIT_NOT_PORTED;
use serde_json::Value;
use tempfile::TempDir;

fn brigade_with_env(args: &[&str], env: &[(&str, &str)]) -> Output {
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_brigade"));
    cmd.args(args);
    cmd.env_remove("BRIGADE_FLEET_HUB_URL");
    cmd.env_remove("BRIGADE_FLEET_TOKEN");
    cmd.env_remove("BRIGADE_FLEET_NODE_TOKEN");
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().expect("run brigade")
}

fn stdout(o: &Output) -> String {
    String::from_utf8(o.stdout.clone()).unwrap()
}

fn stderr(o: &Output) -> String {
    String::from_utf8(o.stderr.clone()).unwrap()
}

/// Minimal single-threaded mock Fleet Hub bound to 127.0.0.1:0.
fn spawn_mock_hub(
    routes: HashMap<String, String>,
    expected_requests: usize,
) -> (String, thread::JoinHandle<()>) {
    let listener = TcpListener::bind("127.0.0.1:0").expect("bind mock hub");
    let addr = listener.local_addr().unwrap();
    let routes = Arc::new(routes);
    let handle = thread::spawn(move || {
        for _ in 0..expected_requests {
            let (mut stream, _) = listener.accept().expect("accept");
            let mut buf = [0u8; 4096];
            let n = stream.read(&mut buf).unwrap_or(0);
            let req = String::from_utf8_lossy(&buf[..n]);
            let raw_path = req
                .lines()
                .next()
                .and_then(|line| line.split_whitespace().nth(1))
                .unwrap_or("/");
            let path = raw_path.split('?').next().unwrap_or(raw_path);
            let (status, body) = match routes.get(path) {
                Some(b) => ("200 OK", b.as_str()),
                None => ("404 Not Found", r#"{"error":"not found"}"#),
            };
            let response = format!(
                "HTTP/1.1 {status}\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{body}",
                body.len()
            );
            let _ = stream.write_all(response.as_bytes());
        }
    });
    (format!("http://{addr}"), handle)
}

#[test]
fn node_initializes_and_reuses_workspace_and_machine_identity() {
    let tmp = TempDir::new().unwrap();
    let target = tmp.path().to_str().unwrap();

    // Workspace target identity
    let first = brigade_with_env(&["node", "--target", target, "--json"], &[]);
    assert!(first.status.success(), "{}", stderr(&first));
    let id1: Value = serde_json::from_str(&stdout(&first)).unwrap();
    assert!(id1["node_id"].as_str().unwrap().len() >= 12);
    assert!(tmp.path().join(".brigade").join("node.toml").is_file());

    // Second invocation returns identical node_id
    let second = brigade_with_env(&["node", "--target", target, "--json"], &[]);
    assert!(second.status.success());
    let id2: Value = serde_json::from_str(&stdout(&second)).unwrap();
    assert_eq!(id1["node_id"], id2["node_id"]);
    assert_eq!(id1["short_id"], id2["short_id"]);

    // `--machine` uses isolated BRIGADE_HOME so real user home is never touched
    let home = TempDir::new().unwrap();
    let machine = brigade_with_env(
        &["node", "--machine", "--json"],
        &[("BRIGADE_HOME", home.path().to_str().unwrap())],
    );
    assert!(machine.status.success(), "{}", stderr(&machine));
    let m_json: Value = serde_json::from_str(&stdout(&machine)).unwrap();
    assert!(m_json["node_id"].as_str().is_some());
    assert!(home.path().join(".brigade").join("node.toml").is_file());
}

#[test]
fn fleet_read_only_commands_against_mock_hub() {
    let mut routes = HashMap::new();
    routes.insert(
        "/status".to_string(),
        r#"{"runs":[{"node_id":"node-abcdef123456","repo":"brigadestack","run_id":"r1","seat":"dev","harness":"codex","state":"running","exit_status":null,"ts":"2026-01-01T00:00:00Z"}]}"#.to_string(),
    );
    routes.insert(
        "/preference".to_string(),
        r#"{"preference":{"mode":"auto"}}"#.to_string(),
    );
    routes.insert(
        "/claims".to_string(),
        r#"{"claims":[{"target":"brigadestack","owner_node":"node-abcdef123456","owner_conductor":"c1","harness":"codex","session":"s1","acquired_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T01:00:00Z","expired":false}]}"#.to_string(),
    );
    routes.insert(
        "/sessions".to_string(),
        r#"{"sessions":[{"node_id":"node-abcdef123456","harness":"codex","session_id":"s1","repo_identity":"brigadestack","branch":"main","dirty_paths":["a.rs"],"dirty_truncated":false,"heartbeat_at":"2026-01-01T00:00:00Z","expires_at":"2026-01-01T01:00:00Z"}],"nodes_unknown":["node-offline"]}"#.to_string(),
    );
    routes.insert(
        "/nodes".to_string(),
        r#"{"nodes":[{"node_id":"node-abcdef123456","label":"laptop","created_at":"2026-01-01T00:00:00Z","revoked_at":null}]}"#.to_string(),
    );

    // 2 requests for status (+preferences), 1 for claims, 1 for sessions, 1 for nodes list = 5
    let (hub_url, handle) = spawn_mock_hub(routes, 5);
    let isolated_home = TempDir::new().unwrap();
    let env = [
        ("BRIGADE_HOME", isolated_home.path().to_str().unwrap()),
        ("BRIGADE_FLEET_HUB_URL", hub_url.as_str()),
        ("BRIGADE_FLEET_TOKEN", "test-token"),
    ];

    // `fleet status --json`
    let status = brigade_with_env(&["fleet", "status", "--json"], &env);
    assert!(status.status.success(), "{}", stderr(&status));
    let s_json: Value = serde_json::from_str(&stdout(&status)).unwrap();
    assert_eq!(s_json["runs"][0]["run_id"], "r1");
    assert_eq!(s_json["preference"]["mode"], "auto");

    // `fleet claims --json`
    let claims = brigade_with_env(&["fleet", "claims", "--json"], &env);
    assert!(claims.status.success(), "{}", stderr(&claims));
    let c_json: Value = serde_json::from_str(&stdout(&claims)).unwrap();
    assert_eq!(c_json["claims"][0]["target"], "brigadestack");

    // `fleet sessions --json` (emits nodes_unknown warning on stderr)
    let sessions = brigade_with_env(&["fleet", "sessions", "--json"], &env);
    assert!(sessions.status.success(), "{}", stderr(&sessions));
    let sess_json: Value = serde_json::from_str(&stdout(&sessions)).unwrap();
    assert_eq!(sess_json[0]["session_id"], "s1");
    assert!(stderr(&sessions).contains("node-offline"));

    // `fleet nodes list --json`
    let nodes = brigade_with_env(&["fleet", "nodes", "list", "--json"], &env);
    assert!(nodes.status.success(), "{}", stderr(&nodes));
    let n_json: Value = serde_json::from_str(&stdout(&nodes)).unwrap();
    assert_eq!(n_json["nodes"][0]["label"], "laptop");

    handle.join().unwrap();

    // Unported write/dashboard flags on `fleet claims` and `fleet sessions` exit 3 without contacting any hub
    let acq = brigade_with_env(&["fleet", "claims", "--acquire", "repo"], &[]);
    assert_eq!(acq.status.code(), Some(i32::from(EXIT_NOT_PORTED)));
    let acq_labels = brigade_with_env(
        &[
            "fleet",
            "claims",
            "--acquire",
            "repo",
            "--harness",
            "codex",
            "--session",
            "s1",
            "--role",
            "impl",
            "--job",
            "j1",
        ],
        &[],
    );
    assert_eq!(acq_labels.status.code(), Some(i32::from(EXIT_NOT_PORTED)));
    let ttl = brigade_with_env(&["fleet", "claims", "--ttl", "60"], &[]);
    assert_eq!(ttl.status.code(), Some(i32::from(EXIT_NOT_PORTED)));
    let rel_path = brigade_with_env(&["fleet", "claims", "--release", "repo", "--path"], &[]);
    assert_eq!(rel_path.status.code(), Some(i32::from(EXIT_NOT_PORTED)));
    let dash = brigade_with_env(&["fleet", "sessions", "--dashboard"], &[]);
    assert_eq!(dash.status.code(), Some(i32::from(EXIT_NOT_PORTED)));

    // Missing hub URL returns clean error exit 1
    let no_hub = brigade_with_env(
        &["fleet", "status"],
        &[("BRIGADE_HOME", isolated_home.path().to_str().unwrap())],
    );
    assert_eq!(no_hub.status.code(), Some(1));
    assert!(stderr(&no_hub).contains("error:"));
}
