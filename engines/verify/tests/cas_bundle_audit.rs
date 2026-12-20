//! Integration tests for Phase 3 signed portable CAS bundles, CLI
//! export/import/verify, schema migration/back-compat, and escape auditing.
//!
//! Linux and Windows safe: uses `std::env::temp_dir()` with unique per-test
//! directories and forward-slash repo-relative paths.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Command;
use std::sync::atomic::{AtomicU64, Ordering};

use brigade_verify_engine::hermetic::{
    BaseResolution, BaseSourceKind, ControlFileRecord, ControlSource, CustodyClass, PathPin,
    SnapshotSource,
};
use brigade_verify_engine::{
    CasHitRecord, CasKeyInput, CasOutcome, CasPutRequest, CasResult, CasStore, EscapeAuditReport,
    EscapeAuditStatus, HermeticManifest, ManifestFile, PrincipalSideAttestation,
    RERUN_REPORT_SCHEMA, ReceiptIndex, RerunOutcome, RerunReport, SignedCasBundle,
    enroll_principal, publish_policy, sha256_hex,
};

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("brigade-verify-p3-{tag}-{pid}-{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn empty_env_digest() -> String {
    sha256_hex(
        serde_json::json!({
            "vars": BTreeMap::<String, String>::new(),
            "path_pins": Vec::<PathPin>::new(),
            "interpreter_pin": Option::<PathPin>::None,
        })
        .to_string()
        .as_bytes(),
    )
}

fn make_request(nodeid: &str, test_file: &str, dep_file: &str) -> CasPutRequest {
    let mut hashes = BTreeMap::new();
    hashes.insert(test_file.into(), hex(0x11));
    hashes.insert(dep_file.into(), hex(0x22));
    let key_input = CasKeyInput {
        nodeid: nodeid.into(),
        observed_files: vec![dep_file.into()],
        file_hashes: hashes,
        env_fingerprint: empty_env_digest(),
        engine_version: "engine-p3".into(),
        plugin_version: "plugin-p3".into(),
    };
    let events =
        format!("{{\"event\":\"pass\",\"nodeid\":\"{nodeid}\",\"duration_s\":0.01,\"retry\":0}}\n");
    let manifest = HermeticManifest {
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
                path: test_file.into(),
                sha256: hex(0x11),
                bytes: 1,
                mode: "100644".into(),
            },
            ManifestFile {
                path: dep_file.into(),
                sha256: hex(0x22),
                bytes: 1,
                mode: "100644".into(),
            },
        ],
        links: vec![],
        skipped: vec![],
        env: BTreeMap::new(),
        path_pins: vec![],
        interpreter_pin: None,
        env_fingerprint: empty_env_digest(),
        snapshot_digest: hex(0x66),
    };
    CasPutRequest {
        key_input,
        result: CasResult {
            events_jsonl: events,
            outcome: CasOutcome::Pass,
            log_digests: vec![],
        },
        manifest,
        custody: None,
        created_at_unix: Some(100),
    }
}

fn verify_bin() -> Command {
    Command::new(env!("CARGO_BIN_EXE_brigade-verify"))
}

#[test]
fn cli_export_verify_import_and_tamper_refusal() {
    let dir = unique_dir("cli-bundle");
    let worktree = dir.join("repo");
    let custody = dir.join("custody");
    std::fs::create_dir_all(&worktree).unwrap();
    std::fs::create_dir_all(&custody).unwrap();
    let receipts_db = dir.join("receipts.db");
    let src_cas_db = dir.join("src-cas.db");
    let dst_cas_db = dir.join("dst-cas.db");
    let bundle_path = dir.join("bundle.json");

    let index = ReceiptIndex::open(&receipts_db).unwrap();
    let att = PrincipalSideAttestation::attest("op").unwrap();
    enroll_principal(
        &index,
        &custody,
        Some(&worktree),
        &att,
        "verifier-1",
        "policy-v1",
        10,
        None,
    )
    .unwrap();

    let src = CasStore::open(&src_cas_db).unwrap();
    let e1 = src
        .put(&make_request(
            "tests/test_a.py::test_one",
            "tests/test_a.py",
            "src/a.py",
        ))
        .unwrap();

    // Export signed bundle via CLI.
    let out = verify_bin()
        .args([
            "cas",
            "--db",
            src_cas_db.to_str().unwrap(),
            "export-bundle",
            "--custody-db",
            receipts_db.to_str().unwrap(),
            "--custody-dir",
            custody.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
            "--principal-id",
            "verifier-1",
            "--out-file",
            bundle_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        out.status.success(),
        "export-bundle failed: {}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Verify bundle via CLI.
    let verify_out = verify_bin()
        .args([
            "cas",
            "--db",
            dst_cas_db.to_str().unwrap(),
            "verify-bundle",
            "--bundle-file",
            bundle_path.to_str().unwrap(),
            "--custody-db",
            receipts_db.to_str().unwrap(),
            "--custody-dir",
            custody.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        verify_out.status.success(),
        "verify-bundle failed: {}",
        String::from_utf8_lossy(&verify_out.stderr)
    );

    // Import bundle into a fresh destination CAS DB.
    let import_out = verify_bin()
        .args([
            "cas",
            "--db",
            dst_cas_db.to_str().unwrap(),
            "import-bundle",
            "--bundle-file",
            bundle_path.to_str().unwrap(),
            "--custody-db",
            receipts_db.to_str().unwrap(),
            "--custody-dir",
            custody.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(
        import_out.status.success(),
        "import-bundle failed: {}",
        String::from_utf8_lossy(&import_out.stderr)
    );

    let dst = CasStore::open_read_only(&dst_cas_db).unwrap();
    let fetched = dst.get(&e1.key.key_hex).unwrap().unwrap();
    assert_eq!(fetched.key.nodeid, "tests/test_a.py::test_one");
    assert_eq!(fetched.custody.unwrap().generation, 1);

    // Tamper the bundle and verify CLI refuses without writing.
    let mut bundle: SignedCasBundle =
        serde_json::from_str(&std::fs::read_to_string(&bundle_path).unwrap()).unwrap();
    bundle.entries[0].signature_hex = "00".repeat(64);
    let bad_bundle_path = dir.join("bad-bundle.json");
    std::fs::write(
        &bad_bundle_path,
        serde_json::to_string_pretty(&bundle).unwrap(),
    )
    .unwrap();
    let untouched_db = dir.join("untouched.db");
    let bad_out = verify_bin()
        .args([
            "cas",
            "--db",
            untouched_db.to_str().unwrap(),
            "import-bundle",
            "--bundle-file",
            bad_bundle_path.to_str().unwrap(),
            "--custody-db",
            receipts_db.to_str().unwrap(),
            "--custody-dir",
            custody.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!bad_out.status.success());
    assert!(!untouched_db.exists());

    // Advance generation and verify stale bundle is refused.
    publish_policy(&index, &custody, Some(&worktree), &att, "policy-v2", 1, 20).unwrap();
    let stale_out = verify_bin()
        .args([
            "cas",
            "--db",
            untouched_db.to_str().unwrap(),
            "verify-bundle",
            "--bundle-file",
            bundle_path.to_str().unwrap(),
            "--custody-db",
            receipts_db.to_str().unwrap(),
            "--custody-dir",
            custody.to_str().unwrap(),
            "--worktree",
            worktree.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!stale_out.status.success());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn cli_escape_audit_purges_siblings_marks_volatile_and_fails_closed() {
    let dir = unique_dir("cli-audit");
    let cas_db = dir.join("cas.db");
    let hits_path = dir.join("hits.json");
    let report_in_path = dir.join("rerun-report.json");
    let audit_out_path = dir.join("audit-out.json");

    let store = CasStore::open(&cas_db).unwrap();
    let e1 = store
        .put(&make_request(
            "tests/test_x.py::test_escaped",
            "tests/test_x.py",
            "src/x.py",
        ))
        .unwrap();
    let e2 = store
        .put(&make_request(
            "tests/test_x.py::test_sibling",
            "tests/test_x.py",
            "src/x.py",
        ))
        .unwrap();
    let e3 = store
        .put(&make_request(
            "tests/test_y.py::test_clean",
            "tests/test_y.py",
            "src/y.py",
        ))
        .unwrap();
    drop(store);

    let hits = vec![
        CasHitRecord {
            key_hex: e1.key.key_hex.clone(),
            nodeid: e1.key.nodeid.clone(),
            closure_hash: e1.key.closure_hash.clone(),
            cached_outcome: CasOutcome::Pass,
            env_fingerprint: None,
            source: Some("hub".into()),
        },
        CasHitRecord {
            key_hex: e3.key.key_hex.clone(),
            nodeid: e3.key.nodeid.clone(),
            closure_hash: e3.key.closure_hash.clone(),
            cached_outcome: CasOutcome::Pass,
            env_fingerprint: None,
            source: Some("hub".into()),
        },
    ];
    std::fs::write(&hits_path, serde_json::to_string_pretty(&hits).unwrap()).unwrap();

    let rerun = RerunReport {
        schema: RERUN_REPORT_SCHEMA.to_string(),
        outcomes: vec![
            RerunOutcome {
                nodeid: e1.key.nodeid.clone(),
                outcome: CasOutcome::Fail,
                conflict: false,
            },
            RerunOutcome {
                nodeid: e3.key.nodeid.clone(),
                outcome: CasOutcome::Pass,
                conflict: false,
            },
        ],
    };
    std::fs::write(
        &report_in_path,
        serde_json::to_string_pretty(&rerun).unwrap(),
    )
    .unwrap();

    // Run audit-escapes with --apply-purge: must exit non-zero because escape detected,
    // while writing the deterministic report and purging siblings + marking volatile.
    let audit_cmd = verify_bin()
        .args([
            "cas",
            "--db",
            cas_db.to_str().unwrap(),
            "audit-escapes",
            "--hits-file",
            hits_path.to_str().unwrap(),
            "--rerun-report",
            report_in_path.to_str().unwrap(),
            "--apply-purge",
            "--out-file",
            audit_out_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(!audit_cmd.status.success());

    let parsed: EscapeAuditReport =
        serde_json::from_str(&std::fs::read_to_string(&audit_out_path).unwrap()).unwrap();
    assert_eq!(parsed.status, EscapeAuditStatus::EscapeDetected);
    assert_eq!(parsed.escapes.len(), 1);
    assert_eq!(parsed.purged_entries.len(), 2);
    assert_eq!(parsed.volatile_nodeids, vec![e1.key.nodeid.clone()]);

    let store = CasStore::open_read_only(&cas_db).unwrap();
    assert!(store.is_volatile(&e1.key.nodeid).unwrap());
    assert!(store.get(&e1.key.key_hex).unwrap().is_none());
    assert!(store.get(&e2.key.key_hex).unwrap().is_none());
    assert!(store.get(&e3.key.key_hex).unwrap().is_some());
    drop(store);

    // Clear volatile flag via CLI.
    let clear_cmd = verify_bin()
        .args([
            "cas",
            "--db",
            cas_db.to_str().unwrap(),
            "volatile-clear",
            "--nodeid",
            &e1.key.nodeid,
        ])
        .output()
        .unwrap();
    assert!(clear_cmd.status.success());
    let store = CasStore::open_read_only(&cas_db).unwrap();
    assert!(!store.is_volatile(&e1.key.nodeid).unwrap());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pre_volatile_cas_store_migrates_cleanly_and_opens_readonly() {
    let dir = unique_dir("migrate");
    let cas_db = dir.join("legacy-cas.db");

    // Seed a valid Phase 3A store, then drop cas_volatile_nodeids to simulate
    // a pre-Phase-3 database on disk.
    let store = CasStore::open(&cas_db).unwrap();
    let entry = store
        .put(&make_request(
            "tests/test_m.py::test_legacy",
            "tests/test_m.py",
            "src/m.py",
        ))
        .unwrap();
    drop(store);

    {
        let conn = rusqlite::Connection::open(&cas_db).unwrap();
        conn.execute("DROP TABLE cas_volatile_nodeids", []).unwrap();
    }

    // Read-only open works on pre-volatile DB without error.
    let ro = CasStore::open_read_only(&cas_db).unwrap();
    assert!(!ro.is_volatile(&entry.key.nodeid).unwrap());
    assert!(ro.list_volatile().unwrap().is_empty());
    assert_eq!(
        ro.get(&entry.key.key_hex).unwrap().unwrap().key.nodeid,
        entry.key.nodeid
    );
    drop(ro);

    // Read-write open additively creates cas_volatile_nodeids while preserving rows.
    let rw = CasStore::open(&cas_db).unwrap();
    assert_eq!(
        rw.get(&entry.key.key_hex).unwrap().unwrap().key.nodeid,
        entry.key.nodeid
    );
    rw.mark_volatile(&entry.key.nodeid, "test", 42).unwrap();
    assert!(rw.is_volatile(&entry.key.nodeid).unwrap());

    let _ = std::fs::remove_dir_all(&dir);
}
