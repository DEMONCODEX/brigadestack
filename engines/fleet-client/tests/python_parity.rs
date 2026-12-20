//! Cross-checks against the Python client itself. Opt-in: set
//! `BRIGADE_PARITY_PYTHON` to an interpreter that can import `brigade`
//! (for example `.venv/bin/python`) and run
//! `cargo test -p brigade-fleet-client --test python_parity -- --ignored`.
#![cfg(unix)]
use brigade_fleet_client::{Secret, messages::message_scope, node};
use std::{path::Path, process::Command};

fn python(home: &Path, code: &str) -> String {
    let interpreter = std::env::var("BRIGADE_PARITY_PYTHON")
        .expect("set BRIGADE_PARITY_PYTHON to a Python that can import brigade");
    let output = Command::new(interpreter)
        .args(["-c", code])
        .env("BRIGADE_HOME", home)
        .env("HOME", home)
        .env_remove("BRIGADE_FLEET_HUB_URL")
        .env_remove("BRIGADE_FLEET_TOKEN")
        .env_remove("BRIGADE_FLEET_NODE_TOKEN")
        .output()
        .expect("python runs");
    assert!(
        output.status.success(),
        "python failed: {}",
        String::from_utf8_lossy(&output.stderr)
    );
    String::from_utf8(output.stdout).unwrap().trim().to_string()
}

#[test]
#[ignore = "needs BRIGADE_PARITY_PYTHON"]
fn python_reads_the_identity_rust_created() {
    let dir = tempfile::tempdir().unwrap();
    let identity = node::ensure_identity(dir.path()).unwrap();
    let code = "import sys; from pathlib import Path; from brigade import node\n\
                i = node.ensure_identity(Path(sys.argv[1] if len(sys.argv) > 1 else '.'))\n\
                print(i.node_id, i.hostname, i.platform, len(i.roles), node.short_node_id(i.node_id))";
    let code = code.replace(
        "sys.argv[1] if len(sys.argv) > 1 else '.'",
        &format!("{:?}", dir.path()),
    );
    let seen = python(dir.path(), &code);
    assert_eq!(
        seen,
        format!(
            "{} {} {} 0 {}",
            identity.node_id,
            identity.hostname,
            identity.platform,
            identity.short_id()
        )
    );
    // Python's ensure_identity left the Rust file untouched.
    assert_eq!(
        std::fs::read_to_string(node::node_path(dir.path())).unwrap(),
        node::format_node_toml(&identity)
    );
}

#[test]
#[ignore = "needs BRIGADE_PARITY_PYTHON"]
fn rust_reads_the_identity_python_created_and_formats_it_identically() {
    let dir = tempfile::tempdir().unwrap();
    let code = format!(
        "from pathlib import Path; from brigade import node\nprint(node.ensure_identity(Path({:?})).node_id)",
        dir.path()
    );
    let python_id = python(dir.path(), &code);
    let written = std::fs::read_to_string(node::node_path(dir.path())).unwrap();
    let identity = node::ensure_identity(dir.path()).unwrap();
    assert_eq!(identity.node_id, python_id);
    assert_eq!(
        node::format_node_toml(&identity),
        written,
        "byte-identical file format"
    );
    assert_eq!(identity.platform, node::python_platform());
    // The hostname default is the same short name on both sides.
    assert_eq!(
        identity.hostname,
        node::new_identity(None, None).unwrap().hostname
    );
}

#[test]
#[ignore = "needs BRIGADE_PARITY_PYTHON"]
fn the_message_scope_and_hub_identity_agree() {
    let dir = tempfile::tempdir().unwrap();
    let identity = node::ensure_identity(dir.path()).unwrap();
    let token = "t".repeat(40);
    let code = format!(
        "from brigade import fleet_client\nfrom brigade.fleet_client_message_credentials import message_scope\n\
         print(message_scope('https://hub.example/base/', {token:?}), fleet_client.resolve_node_id())"
    );
    let seen = python(dir.path(), &code);
    assert_eq!(
        seen,
        format!(
            "{} {}",
            message_scope("https://hub.example/base/", &Secret::new(token)),
            identity.node_id
        )
    );
}
