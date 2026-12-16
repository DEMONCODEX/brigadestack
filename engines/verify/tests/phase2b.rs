//! Phase 2B end-to-end: Verifier Principal custody, Ed25519 signing, and
//! generation-bound policy publication over the real CLI and library.

use std::path::{Path, PathBuf};
use std::process::{Command, Output};

use brigade_verify_engine::custody::{
    PrincipalSideAttestation, enroll_principal, revoke_principal, sign_receipt,
    verify_signed_receipt,
};
use brigade_verify_engine::receipt_index::{Receipt, ReceiptIndex};

fn bin() -> PathBuf {
    PathBuf::from(env!("CARGO_BIN_EXE_brigade-verify"))
}

fn run(args: &[&str]) -> Output {
    Command::new(bin()).args(args).output().unwrap()
}

fn stdout(out: &Output) -> String {
    String::from_utf8_lossy(&out.stdout).to_string()
}
fn stderr(out: &Output) -> String {
    String::from_utf8_lossy(&out.stderr).to_string()
}

fn setup() -> (tempfile::TempDir, PathBuf, PathBuf, PathBuf) {
    let dir = tempfile::tempdir().unwrap();
    let worktree = dir.path().join("worktree");
    std::fs::create_dir_all(&worktree).unwrap();
    let custody = dir.path().join("custody-home");
    let db = dir.path().join("receipts.db");
    (dir, worktree, custody, db)
}

#[test]
fn cli_enroll_sign_verify_publish_revoke_lifecycle() {
    let (_dir, worktree, custody, db) = setup();
    let db_s = db.to_str().unwrap();
    let wt_s = worktree.to_str().unwrap();
    let cust_s = custody.to_str().unwrap();

    // Enrollment without the principal-side flag refuses.
    let out = run(&[
        "principal",
        "--db",
        db_s,
        "--custody-dir",
        cust_s,
        "--worktree",
        wt_s,
        "enroll",
        "--principal-id",
        "verifier-a",
        "--actor",
        "admin",
    ]);
    assert!(!out.status.success(), "agent-side enroll must refuse");

    // Custody inside the worktree refuses.
    let inside = worktree.join("keys");
    let out = run(&[
        "principal",
        "--db",
        db_s,
        "--custody-dir",
        inside.to_str().unwrap(),
        "--worktree",
        wt_s,
        "enroll",
        "--principal-id",
        "verifier-a",
        "--actor",
        "admin",
        "--i-am-the-verifier-principal",
    ]);
    assert!(!out.status.success(), "in-worktree custody must refuse");
    assert!(stderr(&out).contains("worktree"), "{}", stderr(&out));

    // Principal-side enrollment succeeds at generation 1.
    let out = run(&[
        "principal",
        "--db",
        db_s,
        "--custody-dir",
        cust_s,
        "--worktree",
        wt_s,
        "enroll",
        "--principal-id",
        "verifier-a",
        "--actor",
        "admin",
        "--i-am-the-verifier-principal",
        "--policy-digest",
        "pd1",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let v: serde_json::Value = serde_json::from_str(&stdout(&out)).unwrap();
    assert_eq!(v["published_policy"]["generation"], 1);
    assert_eq!(v["principal"]["status"], "active");

    // Sign and store; verify reads it back as current.
    let out = run(&[
        "sign-receipt",
        "--db",
        db_s,
        "--custody-dir",
        cust_s,
        "--worktree",
        wt_s,
        "--principal-id",
        "verifier-a",
        "--id",
        "r1",
        "--head",
        "abc",
        "--status",
        "pass",
        "--payload-json",
        "{\"verdict\":\"pass\"}",
        "--created-at-unix",
        "7",
        "--store",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let signed_file = worktree.parent().unwrap().join("signed.json");
    std::fs::write(&signed_file, stdout(&out)).unwrap();

    let out = run(&[
        "verify-receipt",
        "--db",
        db_s,
        "--custody-dir",
        cust_s,
        "--worktree",
        wt_s,
        "--id",
        "r1",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("\"Current\"") || stdout(&out).contains("current"),
        "{}",
        stdout(&out)
    );

    // Unsigned receipt (plain payload) is refused by verify-receipt.
    let out = run(&[
        "receipt",
        "--db",
        db_s,
        "put",
        "--id",
        "plain",
        "--head",
        "abc",
        "--status",
        "pass",
        "--payload-json",
        "{\"verdict\":\"pass\"}",
        "--created-at-unix",
        "8",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = run(&[
        "verify-receipt",
        "--db",
        db_s,
        "--custody-dir",
        cust_s,
        "--worktree",
        wt_s,
        "--id",
        "plain",
    ]);
    assert!(!out.status.success(), "unsigned receipt must be refused");

    // Tampered signed envelope (status flipped) is refused.
    let mut val: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(&signed_file).unwrap()).unwrap();
    val["receipt"]["status"] = serde_json::json!("fail");
    let tampered = worktree.parent().unwrap().join("tampered.json");
    std::fs::write(&tampered, val.to_string()).unwrap();
    let out = run(&[
        "verify-receipt",
        "--db",
        db_s,
        "--custody-dir",
        cust_s,
        "--worktree",
        wt_s,
        "--signed-file",
        tampered.to_str().unwrap(),
    ]);
    assert!(!out.status.success(), "tampered receipt must be refused");

    // Row/envelope binding: copying the genuine r1 envelope onto a
    // different row id and head must not verify as that row.
    let out = run(&[
        "receipt",
        "--db",
        db_s,
        "put",
        "--id",
        "r2",
        "--head",
        "victim-head",
        "--status",
        "pass",
        "--payload-file",
        signed_file.to_str().unwrap(),
        "--created-at-unix",
        "7",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = run(&[
        "verify-receipt",
        "--db",
        db_s,
        "--custody-dir",
        cust_s,
        "--worktree",
        wt_s,
        "--id",
        "r2",
    ]);
    assert!(
        !out.status.success(),
        "envelope copied onto another row must be refused: {}",
        stdout(&out)
    );

    // Policy publish with a stale expected generation holds.
    let out = run(&[
        "principal",
        "--db",
        db_s,
        "--custody-dir",
        cust_s,
        "--worktree",
        wt_s,
        "publish",
        "--policy-digest",
        "pd2",
        "--expected-generation",
        "99",
        "--actor",
        "admin",
        "--i-am-the-verifier-principal",
    ]);
    assert!(!out.status.success(), "stale-generation publish must hold");
    let out = run(&[
        "principal",
        "--db",
        db_s,
        "--custody-dir",
        cust_s,
        "--worktree",
        wt_s,
        "publish",
        "--policy-digest",
        "pd2",
        "--expected-generation",
        "1",
        "--actor",
        "admin",
        "--i-am-the-verifier-principal",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));

    // The generation-1 envelope still verifies but is flagged stale.
    let out = run(&[
        "verify-receipt",
        "--db",
        db_s,
        "--custody-dir",
        cust_s,
        "--worktree",
        wt_s,
        "--signed-file",
        signed_file.to_str().unwrap(),
    ]);
    assert!(
        out.status.success(),
        "stale receipt stays readable: {}",
        stderr(&out)
    );
    assert!(
        stdout(&out).contains("stale_generation"),
        "{}",
        stdout(&out)
    );

    // Revoke tombstones; verification of the old envelope now refuses.
    let out = run(&[
        "principal",
        "--db",
        db_s,
        "--custody-dir",
        cust_s,
        "--worktree",
        wt_s,
        "revoke",
        "--principal-id",
        "verifier-a",
        "--actor",
        "admin",
        "--i-am-the-verifier-principal",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    let out = run(&[
        "principal",
        "--db",
        db_s,
        "--custody-dir",
        cust_s,
        "--worktree",
        wt_s,
        "list",
    ]);
    assert!(out.status.success(), "{}", stderr(&out));
    assert!(
        stdout(&out).contains("\"revoked\""),
        "tombstone must remain listed: {}",
        stdout(&out)
    );
    let out = run(&[
        "verify-receipt",
        "--db",
        db_s,
        "--custody-dir",
        cust_s,
        "--worktree",
        wt_s,
        "--signed-file",
        signed_file.to_str().unwrap(),
    ]);
    assert!(
        !out.status.success(),
        "revoked signer receipt must be refused"
    );
}

#[test]
fn restoring_receipt_db_alone_cannot_resurrect_revoked_verifier() {
    let dir = tempfile::tempdir().unwrap();
    let custody = dir.path().join("custody");
    let db = dir.path().join("receipts.db");
    let receipt = Receipt {
        id: "r1".into(),
        head_sha: "abc".into(),
        status: "pass".into(),
        created_at_unix: 7,
        payload_json: "{}".into(),
    };
    let att = PrincipalSideAttestation::attest("admin").unwrap();
    let signed;
    {
        let idx = ReceiptIndex::open(&db).unwrap();
        enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-a",
            "pd",
            1,
            Some([21u8; 32]),
        )
        .unwrap();
        signed = sign_receipt(&idx, &custody, None, "verifier-a", &receipt).unwrap();
    }
    // Snapshot the whole DB file set, then revoke, then restore only the DB.
    let backup = dir.path().join("db-backup");
    std::fs::create_dir_all(&backup).unwrap();
    for suffix in ["", "-wal", "-shm"] {
        let src = PathBuf::from(format!("{}{suffix}", db.display()));
        if src.exists() {
            std::fs::copy(&src, backup.join(format!("receipts.db{suffix}"))).unwrap();
        }
    }
    {
        let idx = ReceiptIndex::open(&db).unwrap();
        revoke_principal(&idx, &custody, None, &att, "verifier-a", 2).unwrap();
    }
    for suffix in ["", "-wal", "-shm"] {
        let src = backup.join(format!("receipts.db{suffix}"));
        let dst = PathBuf::from(format!("{}{suffix}", db.display()));
        if src.exists() {
            std::fs::copy(&src, &dst).unwrap();
        } else if dst.exists() && !suffix.is_empty() {
            std::fs::remove_file(&dst).ok();
        }
    }
    // Custody-aware verification against the restored (stale) DB must
    // refuse: ledger generation 2 != store generation 1.
    let idx = ReceiptIndex::open(&db).unwrap();
    assert_eq!(idx.current_generation().unwrap(), 1, "restored DB is stale");
    assert!(
        verify_signed_receipt(&idx, Some(&custody), None, &signed).is_err(),
        "restoring the receipt DB alone must not resurrect the revoked verifier"
    );
    // And signing under the restored DB with the advanced ledger refuses.
    assert!(sign_receipt(&idx, &custody, None, "verifier-a", &receipt).is_err());
}

#[test]
fn pre_2b_v1_database_migrates_additively_and_keeps_receipts() {
    let Some(python) = ["python", "python3", "py"].into_iter().find(|c| {
        Command::new(c)
            .arg("-c")
            .arg("import sqlite3")
            .output()
            .is_ok_and(|o| o.status.success())
    }) else {
        return; // no python with sqlite3 on this host; CLI coverage above stands
    };
    let dir = tempfile::tempdir().unwrap();
    let db: PathBuf = dir.path().join("old.db");
    let db_disp = db.display().to_string().replace('\\', "/");
    let script = format!(
        "import sqlite3; c=sqlite3.connect(r'{db_disp}'); \
         c.executescript('''CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL); \
         CREATE TABLE receipts (id TEXT PRIMARY KEY, head_sha TEXT NOT NULL, status TEXT NOT NULL, created_at_unix INTEGER NOT NULL, payload_json TEXT NOT NULL); \
         CREATE INDEX receipts_head_idx ON receipts (head_sha, created_at_unix, id); \
         INSERT INTO meta VALUES ('schema_version','1'); \
         INSERT INTO receipts VALUES ('old-1','abc','pass',1,'{{\"v\":1}}');'''); c.commit()"
    );
    let out = Command::new(python).arg("-c").arg(script).output().unwrap();
    assert!(
        out.status.success(),
        "{}",
        String::from_utf8_lossy(&out.stderr)
    );

    // Opening migrates additively; the old receipt remains readable and
    // custody state starts empty at generation 0.
    let idx = ReceiptIndex::open(&db).unwrap();
    let old = idx
        .get("old-1")
        .unwrap()
        .expect("old receipt must survive migration");
    assert_eq!(old.payload_json, "{\"v\":1}");
    assert_eq!(idx.current_generation().unwrap(), 0);
    assert!(idx.published_policy().unwrap().is_none());
    assert!(idx.list_principals().unwrap().is_empty());
    let _: &Path = &db;
}
