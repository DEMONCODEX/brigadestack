//! Integration tests for the additive Hub-shared per-nodeid CAS store and
//! authenticated `/verify-cas` route (RFC section 3.5, Phase 3).
//!
//! Linux and Windows safe: uses `std::env::temp_dir()` with unique per-test
//! directories and forward-slash repo-relative paths.

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};

use axum::body::Body;
use axum::http::{Method, Request, StatusCode, header};
use brigade_hub::verify_cas::{HubCasStore, VERIFY_CAS_CONFIG_SCHEMA, VerifyCasConfig, sha256_hex};
use brigade_hub::verify_cas_route::VerifyCasRoute;
use brigade_verify_engine::hermetic::{
    BaseResolution, BaseSourceKind, ControlFileRecord, ControlSource, CustodyClass, PathPin,
    SnapshotSource,
};
use brigade_verify_engine::{
    CasKeyInput, CasOutcome, CasPutRequest, CasResult, CasStore, HermeticManifest, ManifestFile,
    PrincipalSideAttestation, ReceiptIndex, SignedCasBundle, SignedCasEntry, TrustedVerifier,
    enroll_principal, export_cas_bundle, import_cas_bundle_with_keyring, sign_cas_entry,
};
use http_body_util::BodyExt;

static COUNTER: AtomicU64 = AtomicU64::new(0);

fn unique_dir(tag: &str) -> PathBuf {
    let n = COUNTER.fetch_add(1, Ordering::Relaxed);
    let pid = std::process::id();
    let dir = std::env::temp_dir().join(format!("brigade-hub-cas-{tag}-{pid}-{n}"));
    let _ = std::fs::remove_dir_all(&dir);
    std::fs::create_dir_all(&dir).unwrap();
    dir
}

fn hex(byte: u8) -> String {
    format!("{byte:02x}").repeat(32)
}

fn empty_env_digest() -> String {
    brigade_verify_engine::sha256_hex(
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
        engine_version: "engine-hub-test".into(),
        plugin_version: "plugin-hub-test".into(),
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

struct TestEnv {
    dir: PathBuf,
    verifier: TrustedVerifier,
    route: VerifyCasRoute,
    store: Arc<HubCasStore>,
    index: ReceiptIndex,
    custody: PathBuf,
    worktree: PathBuf,
    writer_token: String,
    reader_token: String,
}

fn setup_env(tag: &str) -> TestEnv {
    let dir = unique_dir(tag);
    let worktree = dir.join("repo");
    let custody = dir.join("custody");
    std::fs::create_dir_all(&worktree).unwrap();
    std::fs::create_dir_all(&custody).unwrap();
    let index = ReceiptIndex::open(dir.join("receipts.db")).unwrap();
    let att = PrincipalSideAttestation::attest("op").unwrap();
    let (enrolled, _) = enroll_principal(
        &index,
        &custody,
        Some(&worktree),
        &att,
        "verifier-hub-1",
        "policy-v1",
        10,
        None,
    )
    .unwrap();
    let verifier = TrustedVerifier {
        principal_id: enrolled.principal_id,
        key_id: enrolled.key_id,
        public_key_hex: enrolled.public_key_hex,
    };
    let writer_token = "verifier-write-secret-token".to_string();
    let reader_token = "shadow-reader-secret-token".to_string();
    let cfg = VerifyCasConfig {
        schema: VERIFY_CAS_CONFIG_SCHEMA.to_string(),
        db_path: dir.join("hub-cas.db").to_str().unwrap().to_string(),
        generation: 1,
        policy_digest: Some("policy-v1".to_string()),
        verifiers: vec![verifier.clone()],
        verifier_write_token_sha256s: vec![sha256_hex(writer_token.as_bytes())],
        read_token_sha256s: vec![sha256_hex(reader_token.as_bytes())],
    };
    let store = Arc::new(HubCasStore::open(cfg).unwrap());
    let route = VerifyCasRoute::new(store.clone());
    TestEnv {
        dir,
        verifier,
        route,
        store,
        index,
        custody,
        worktree,
        writer_token,
        reader_token,
    }
}

async fn call_route(
    route: &VerifyCasRoute,
    method: Method,
    uri: &str,
    token: Option<&str>,
    body: serde_json::Value,
) -> (StatusCode, serde_json::Value) {
    let mut builder = Request::builder().method(method).uri(uri);
    if let Some(t) = token {
        builder = builder.header(header::AUTHORIZATION, format!("Bearer {t}"));
    }
    let body_bytes = body.to_string().into_bytes();
    builder = builder.header(header::CONTENT_LENGTH, body_bytes.len());
    let req = builder.body(Body::empty()).unwrap();
    let (parts, _) = req.into_parts();
    let resp = match route.admit(&parts) {
        Ok(role) => route.handle(role, &body_bytes),
        Err(refusal) => *refusal,
    };
    let status = resp.status();
    let bytes = resp.into_body().collect().await.unwrap().to_bytes();
    let parsed: serde_json::Value = serde_json::from_slice(&bytes).unwrap();
    (status, parsed)
}

#[tokio::test]
async fn hub_cas_auth_role_enforcement_and_signed_round_trip() {
    let env = setup_env("roundtrip");
    let local = CasStore::open_in_memory().unwrap();
    let e1 = local
        .put(&make_request(
            "tests/test_a.py::test_one",
            "tests/test_a.py",
            "src/a.py",
        ))
        .unwrap();
    let signed = sign_cas_entry(
        &env.index,
        &env.custody,
        Some(&env.worktree),
        "verifier-hub-1",
        &e1,
    )
    .unwrap();

    // Missing token -> 401.
    let (st, _) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas",
        None,
        serde_json::json!({ "action": "stats" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Query token -> 401 even if bearer header is valid.
    let (st, _) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas?token=leak",
        Some(&env.writer_token),
        serde_json::json!({ "action": "stats" }),
    )
    .await;
    assert_eq!(st, StatusCode::UNAUTHORIZED);

    // Non-POST method -> 405.
    let (st, _) = call_route(
        &env.route,
        Method::GET,
        "/verify-cas",
        Some(&env.reader_token),
        serde_json::json!({}),
    )
    .await;
    assert_eq!(st, StatusCode::METHOD_NOT_ALLOWED);

    // Reader cannot write -> 403 Forbidden.
    let (st, _) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas",
        Some(&env.reader_token),
        serde_json::json!({ "action": "put_entry", "entry": signed }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Verifier Principal writes signed entry -> 200 OK.
    let (st, body) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas",
        Some(&env.writer_token),
        serde_json::json!({ "action": "put_entry", "entry": signed }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["stored"], true);

    // Reader can fetch verified entry -> 200 OK.
    let (st, body) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas",
        Some(&env.reader_token),
        serde_json::json!({ "action": "get", "key_hex": e1.key.key_hex }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let fetched: SignedCasEntry = serde_json::from_value(body["entry"].clone()).unwrap();
    assert_eq!(fetched.entry.key.nodeid, "tests/test_a.py::test_one");

    // Reader exports bundle from Hub and author imports it into a fresh local CasStore.
    let (st, body) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas",
        Some(&env.reader_token),
        serde_json::json!({ "action": "export_bundle" }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let bundle: SignedCasBundle = serde_json::from_value(body).unwrap();
    assert_eq!(bundle.entries.len(), 1);

    let mut keyring = BTreeMap::new();
    keyring.insert(env.verifier.principal_id.clone(), env.verifier.clone());
    let author_local = CasStore::open_in_memory().unwrap();
    let report =
        import_cas_bundle_with_keyring(&author_local, &keyring, 1, Some("policy-v1"), &bundle)
            .unwrap();
    assert_eq!(report.entries_verified, 1);
    assert!(author_local.get(&e1.key.key_hex).unwrap().is_some());

    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test]
async fn hub_cas_refuses_unsigned_tampered_and_wrong_generation_entries() {
    let env = setup_env("refusals");
    let local = CasStore::open_in_memory().unwrap();
    let e1 = local
        .put(&make_request(
            "tests/test_b.py::test_one",
            "tests/test_b.py",
            "src/b.py",
        ))
        .unwrap();
    let valid = sign_cas_entry(
        &env.index,
        &env.custody,
        Some(&env.worktree),
        "verifier-hub-1",
        &e1,
    )
    .unwrap();

    // Unsigned entry -> 422.
    let mut unsigned = valid.clone();
    unsigned.signature_hex.clear();
    let (st, _) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas",
        Some(&env.writer_token),
        serde_json::json!({ "action": "put_entry", "entry": unsigned }),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // Tampered outcome -> 422.
    let mut tampered = valid.clone();
    tampered.entry.result.outcome = CasOutcome::Fail;
    let (st, _) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas",
        Some(&env.writer_token),
        serde_json::json!({ "action": "put_entry", "entry": tampered }),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // Wrong generation -> 422.
    let mut wrong_gen = valid.clone();
    wrong_gen.generation = 2;
    let (st, _) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas",
        Some(&env.writer_token),
        serde_json::json!({ "action": "put_entry", "entry": wrong_gen }),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // Unknown signer -> 422.
    let mut unknown = valid.clone();
    unknown.signer_principal_id = "rogue-host".into();
    let (st, _) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas",
        Some(&env.writer_token),
        serde_json::json!({ "action": "put_entry", "entry": unknown }),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    assert_eq!(env.store.stats().unwrap().entries, 0);
    let _ = std::fs::remove_dir_all(&env.dir);
}

#[tokio::test]
async fn hub_cas_purge_siblings_volatile_and_audit_log() {
    let env = setup_env("purge");
    let local = CasStore::open_in_memory().unwrap();
    let e1 = local
        .put(&make_request(
            "tests/test_p.py::test_escaped",
            "tests/test_p.py",
            "src/p.py",
        ))
        .unwrap();
    let e2 = local
        .put(&make_request(
            "tests/test_p.py::test_sibling",
            "tests/test_p.py",
            "src/p.py",
        ))
        .unwrap();
    let e3 = local
        .put(&make_request(
            "tests/test_q.py::test_other",
            "tests/test_q.py",
            "src/q.py",
        ))
        .unwrap();
    let bundle = export_cas_bundle(
        &local,
        &env.index,
        &env.custody,
        Some(&env.worktree),
        "verifier-hub-1",
        None,
        200,
    )
    .unwrap();

    // Put bundle as Verifier Principal.
    let (st, body) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas",
        Some(&env.writer_token),
        serde_json::json!({ "action": "put_bundle", "bundle": bundle }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["entries_stored"], 3);

    // Reader cannot purge -> 403.
    let (st, _) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas",
        Some(&env.reader_token),
        serde_json::json!({
            "action": "purge_escape",
            "key_hex": e1.key.key_hex,
            "closure_hash": e1.key.closure_hash,
            "nodeid": e1.key.nodeid,
            "reason": "nightly escape"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::FORBIDDEN);

    // Verifier Principal purges escape + siblings.
    let (st, body) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas",
        Some(&env.writer_token),
        serde_json::json!({
            "action": "purge_escape",
            "key_hex": e1.key.key_hex,
            "closure_hash": e1.key.closure_hash,
            "nodeid": e1.key.nodeid,
            "reason": "nightly escape"
        }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    assert_eq!(body["volatile_marked"], true);
    assert_eq!(body["purged_entries"].as_array().unwrap().len(), 2);

    // Both e1 and sibling e2 are gone; unrelated e3 survives.
    assert!(env.store.get_verified(&e1.key.key_hex).unwrap().is_none());
    assert!(env.store.get_verified(&e2.key.key_hex).unwrap().is_none());
    assert!(env.store.get_verified(&e3.key.key_hex).unwrap().is_some());

    // Re-writing volatile nodeid is refused.
    let signed_e1 = sign_cas_entry(
        &env.index,
        &env.custody,
        Some(&env.worktree),
        "verifier-hub-1",
        &e1,
    )
    .unwrap();
    let (st, _) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas",
        Some(&env.writer_token),
        serde_json::json!({ "action": "put_entry", "entry": signed_e1 }),
    )
    .await;
    assert_eq!(st, StatusCode::UNPROCESSABLE_ENTITY);

    // Audit log has put + purge + mark_volatile events.
    let (st, body) = call_route(
        &env.route,
        Method::POST,
        "/verify-cas",
        Some(&env.reader_token),
        serde_json::json!({ "action": "audit_log", "limit": 50 }),
    )
    .await;
    assert_eq!(st, StatusCode::OK);
    let kinds: Vec<String> = body["events"]
        .as_array()
        .unwrap()
        .iter()
        .map(|e| e["event_kind"].as_str().unwrap().to_string())
        .collect();
    assert!(kinds.contains(&"put".to_string()));
    assert!(kinds.contains(&"purge".to_string()));
    assert!(kinds.contains(&"mark_volatile".to_string()));

    let _ = std::fs::remove_dir_all(&env.dir);
}

#[test]
fn hub_cas_re_verifies_on_read_and_migrates_existing_db() {
    let env = setup_env("reverify");
    let local = CasStore::open_in_memory().unwrap();
    let e1 = local
        .put(&make_request(
            "tests/test_r.py::test_one",
            "tests/test_r.py",
            "src/r.py",
        ))
        .unwrap();
    let signed = sign_cas_entry(
        &env.index,
        &env.custody,
        Some(&env.worktree),
        "verifier-hub-1",
        &e1,
    )
    .unwrap();
    env.store
        .put_signed_entry(&signed, "verifier-hub-1", 100)
        .unwrap();
    drop(env.route);
    drop(env.store);

    let db_path = env.dir.join("hub-cas.db");

    // Simulate an older DB missing hub_cas_volatile_nodeids and hub_cas_audit_log.
    {
        let conn = rusqlite::Connection::open(&db_path).unwrap();
        conn.execute("DROP TABLE hub_cas_volatile_nodeids", [])
            .unwrap();
        conn.execute("DROP TABLE hub_cas_audit_log", []).unwrap();
    }

    // Reopen at generation 1: migrates tables additively and serves verified entry.
    let cfg_v1 = VerifyCasConfig {
        schema: VERIFY_CAS_CONFIG_SCHEMA.to_string(),
        db_path: db_path.to_str().unwrap().to_string(),
        generation: 1,
        policy_digest: Some("policy-v1".to_string()),
        verifiers: vec![env.verifier.clone()],
        verifier_write_token_sha256s: vec![sha256_hex(env.writer_token.as_bytes())],
        read_token_sha256s: vec![],
    };
    let reopened = HubCasStore::open(cfg_v1).unwrap();
    assert!(reopened.get_verified(&e1.key.key_hex).unwrap().is_some());
    drop(reopened);

    // Reopen at generation 2: stale gen-1 entry is refused on read!
    let cfg_v2 = VerifyCasConfig {
        schema: VERIFY_CAS_CONFIG_SCHEMA.to_string(),
        db_path: db_path.to_str().unwrap().to_string(),
        generation: 2,
        policy_digest: Some("policy-v2".to_string()),
        verifiers: vec![env.verifier.clone()],
        verifier_write_token_sha256s: vec![sha256_hex(env.writer_token.as_bytes())],
        read_token_sha256s: vec![],
    };
    let reopened_v2 = HubCasStore::open(cfg_v2).unwrap();
    assert!(reopened_v2.get_verified(&e1.key.key_hex).is_err());

    let _ = std::fs::remove_dir_all(&env.dir);
}
