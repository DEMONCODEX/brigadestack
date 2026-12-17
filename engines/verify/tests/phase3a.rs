//! Phase 3A end-to-end: the local CAS CLI surface (put/get/lookup/stats),
//! hermetic-only write refusal, and optional Phase 2B custody validation.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::{Command, Output};

use brigade_verify_engine::cas::{
    CasCustodyStamp, CasKeyInput, CasOutcome, CasPutRequest, CasResult, LogDigest,
};
use brigade_verify_engine::hermetic::{
    BaseResolution, BaseSourceKind, ControlFileRecord, ControlSource, CustodyClass,
    HermeticManifest, ManifestFile, SnapshotSource,
};
use brigade_verify_engine::receipt_index::ReceiptIndex;
use brigade_verify_engine::{PrincipalSideAttestation, enroll_principal};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_brigade-verify"))
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

fn hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn empty_env_digest() -> String {
    brigade_verify_engine::sha256_hex(
        serde_json::json!({
            "vars": BTreeMap::<String, String>::new(),
            "path_pins": Vec::<brigade_verify_engine::hermetic::PathPin>::new(),
            "interpreter_pin": Option::<brigade_verify_engine::hermetic::PathPin>::None,
        })
        .to_string()
        .as_bytes(),
    )
}

fn test_hashes() -> BTreeMap<String, String> {
    let mut map = BTreeMap::new();
    map.insert("tests/test_a.py".into(), hex(1));
    map.insert("src/a.py".into(), hex(2));
    map
}

fn manifest() -> HermeticManifest {
    HermeticManifest {
        schema: "brigade.verify-hermetic.v1".into(),
        mode: "shadow".into(),
        tree_kind: "snapshot".into(),
        source: SnapshotSource {
            kind: "commit".into(),
            commit: Some("deadbeef".into()),
            git_tree: None,
            snapshot_id: Some(hex(0x44)),
            generation: Some(1),
        },
        base: BaseResolution {
            source: BaseSourceKind::MergeBase,
            commit: Some("base".into()),
            default_branch_tip: Some("tip".into()),
            reference: Some("refs/remotes/origin/main".into()),
            fallback_source: None,
            message: None,
        },
        custody_class: CustodyClass::BasePinned,
        custody_downgraded: false,
        control_files: vec![ControlFileRecord {
            path: "verify/required-check.json".into(),
            source: ControlSource::Base,
            sha256: Some(hex(0x55)),
            bytes: Some(12),
            mode: Some("100644".into()),
        }],
        files: vec![
            ManifestFile {
                path: "tests/test_a.py".into(),
                sha256: hex(1),
                bytes: 1,
                mode: "100644".into(),
            },
            ManifestFile {
                path: "src/a.py".into(),
                sha256: hex(2),
                bytes: 1,
                mode: "100644".into(),
            },
        ],
        links: Vec::new(),
        skipped: Vec::new(),
        snapshot_digest: hex(0x66),
        env_fingerprint: empty_env_digest(),
        env: BTreeMap::new(),
        interpreter_pin: None,
        path_pins: Vec::new(),
    }
}

fn request() -> CasPutRequest {
    CasPutRequest {
        key_input: CasKeyInput {
            nodeid: "tests/test_a.py::test_one".into(),
            observed_files: vec!["src/a.py".into()],
            file_hashes: test_hashes(),
            env_fingerprint: empty_env_digest(),
            engine_version: "engine-test".into(),
            plugin_version: "plugin-test".into(),
        },
        result: CasResult {
            events_jsonl: "{\"event\":\"pass\",\"nodeid\":\"tests/test_a.py::test_one\",\"duration_s\":0.1,\"retry\":0}\n".into(),
            outcome: CasOutcome::Pass,
            log_digests: vec![LogDigest {
                label: "stdout".into(),
                sha256: hex(0x77),
            }],
        },
        manifest: manifest(),
        custody: None,
        created_at_unix: Some(100),
    }
}

#[test]
fn cli_cas_put_get_lookup_stats_and_read_commands_do_not_create_store() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("cas.db");
    let db_s = db.to_str().unwrap();
    let req_file = dir.path().join("request.json");
    let input_file = dir.path().join("input.json");
    let req = request();
    std::fs::write(&req_file, serde_json::to_string_pretty(&req).unwrap()).unwrap();
    std::fs::write(
        &input_file,
        serde_json::to_string_pretty(&req.key_input).unwrap(),
    )
    .unwrap();

    // Read commands on an absent store print empty results and create nothing.
    let out = run(&["cas", "--db", db_s, "get", "--key-hex", &hex(0)]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    assert_eq!(String::from_utf8_lossy(&out.stdout).trim(), "null");
    assert!(!db.exists(), "cas get must not create the store");
    let out = run(&["cas", "--db", db_s, "stats"]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let stats: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stats["entries"], 0);
    assert!(!db.exists(), "cas stats must not create the store");

    // Put then inspect by key, by input, and via stats.
    let out = run(&[
        "cas",
        "--db",
        db_s,
        "put",
        "--request-file",
        req_file.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let entry: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    let key_hex = entry["key"]["key_hex"].as_str().unwrap().to_string();
    assert_eq!(key_hex.len(), 64);
    assert_eq!(entry["result"]["outcome"], "pass");
    assert_eq!(entry["hermetic"]["tree_kind"], "snapshot");

    let out = run(&["cas", "--db", db_s, "get", "--key-hex", &key_hex]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let got: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(got, entry);

    let out = run(&[
        "cas",
        "--db",
        db_s,
        "lookup",
        "--input-file",
        input_file.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let looked: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(looked, entry);

    let out = run(&["cas", "--db", db_s, "stats"]);
    let stats: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stats["entries"], 1);
    assert_eq!(stats["distinct_nodeids"], 1);
    assert_eq!(stats["with_custody_stamp"], 0);
}

#[test]
fn cli_cas_refuses_non_hermetic_request_and_writes_nothing() {
    let dir = tempfile::tempdir().unwrap();
    let db = dir.path().join("cas.db");
    let req_file = dir.path().join("request.json");
    let mut req = request();
    req.manifest.custody_class = CustodyClass::FallbackHead;
    req.manifest.custody_downgraded = true;
    std::fs::write(&req_file, serde_json::to_string_pretty(&req).unwrap()).unwrap();
    let out = run(&[
        "cas",
        "--db",
        db.to_str().unwrap(),
        "put",
        "--request-file",
        req_file.to_str().unwrap(),
    ]);
    assert!(!out.status.success(), "non-hermetic put must fail");
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("hermetic"), "{stderr}");
    assert!(
        !db.exists(),
        "a refused put must not create the CAS store file"
    );
    let out = run(&["cas", "--db", db.to_str().unwrap(), "stats"]);
    let stats: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stats["entries"], 0);
}

#[test]
fn cli_cas_custody_db_requires_and_validates_stamp() {
    let dir = tempfile::tempdir().unwrap();
    let cas_db = dir.path().join("cas.db");
    let receipt_db = dir.path().join("receipts.db");
    let custody_dir = dir.path().join("custody");
    let att = PrincipalSideAttestation::attest("admin").unwrap();
    let (principal_id, key_id, generation, policy_digest) = {
        let index = ReceiptIndex::open(&receipt_db).unwrap();
        let (record, policy) = enroll_principal(
            &index,
            &custody_dir,
            None,
            &att,
            "verifier-cas",
            "policy-cas",
            10,
            Some([33u8; 32]),
        )
        .unwrap();
        (
            record.principal_id,
            record.key_id,
            policy.generation,
            policy.policy_digest,
        )
    };

    // Unsigned request with --custody-db refuses and stores nothing.
    let unsigned_file = dir.path().join("unsigned.json");
    std::fs::write(
        &unsigned_file,
        serde_json::to_string_pretty(&request()).unwrap(),
    )
    .unwrap();
    let out = run(&[
        "cas",
        "--db",
        cas_db.to_str().unwrap(),
        "put",
        "--request-file",
        unsigned_file.to_str().unwrap(),
        "--custody-db",
        receipt_db.to_str().unwrap(),
    ]);
    assert!(
        !out.status.success(),
        "unsigned request with custody db must fail"
    );
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("unsigned"), "{stderr}");

    // Valid stamp passes and is recorded.
    let mut signed = request();
    signed.custody = Some(CasCustodyStamp {
        principal_id,
        key_id,
        generation,
        policy_digest,
    });
    let signed_file = dir.path().join("signed.json");
    std::fs::write(&signed_file, serde_json::to_string_pretty(&signed).unwrap()).unwrap();
    // A stamped request without --custody-db is refused and creates nothing.
    let unstored_db = dir.path().join("never-created.db");
    let out = run(&[
        "cas",
        "--db",
        unstored_db.to_str().unwrap(),
        "put",
        "--request-file",
        signed_file.to_str().unwrap(),
    ]);
    assert!(
        !out.status.success(),
        "plain put must refuse a custody stamp"
    );
    assert!(!unstored_db.exists());
    let out = run(&[
        "cas",
        "--db",
        cas_db.to_str().unwrap(),
        "put",
        "--request-file",
        signed_file.to_str().unwrap(),
        "--custody-db",
        receipt_db.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );
    let entry: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(entry["custody"]["principal_id"], "verifier-cas");
    let out = run(&["cas", "--db", cas_db.to_str().unwrap(), "stats"]);
    let stats: serde_json::Value = serde_json::from_slice(&out.stdout).unwrap();
    assert_eq!(stats["with_custody_stamp"], 1);
}
