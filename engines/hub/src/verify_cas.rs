//! Additive Hub-shared per-nodeid CAS store (RFC section 3.5, Phase 3).
//!
//! Shadow/opt-in only: completely self-contained in its own SQLite database
//! and route, leaving default Hub storage and existing schema ownership
//! untouched. Only authenticated Verifier Principals may write or purge
//! entries; every write and every read re-verifies Ed25519 signature, key id,
//! generation, policy digest, hermetic proof, and row integrity without
//! trusting the submitting host.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;
use std::sync::Mutex;

use brigade_verify_engine::{
    PurgedEntry, SIGNED_CAS_BUNDLE_SCHEMA, SignedCasBundle, SignedCasEntry, TrustedVerifier,
    VolatileNodeid, verify_signed_cas_bundle_with_keyring, verify_signed_cas_entry_with_key,
};
use rusqlite::{Connection, OptionalExtension, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const VERIFY_CAS_CONFIG_SCHEMA: &str = "brigade.hub-verify-cas-config.v1";
pub const HUB_CAS_SCHEMA_VERSION: u32 = 1;

const HUB_CAS_SCHEMA_SQL: &str = r#"
CREATE TABLE IF NOT EXISTS hub_cas_meta (
    key TEXT PRIMARY KEY,
    value TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS hub_cas_entries (
    key_hex TEXT PRIMARY KEY,
    nodeid TEXT NOT NULL,
    closure_hash TEXT NOT NULL,
    env_fingerprint TEXT NOT NULL,
    engine_version TEXT NOT NULL,
    plugin_version TEXT NOT NULL,
    outcome TEXT NOT NULL,
    signer_principal_id TEXT NOT NULL,
    key_id TEXT NOT NULL,
    generation INTEGER NOT NULL,
    policy_digest TEXT NOT NULL,
    entry_sha256 TEXT NOT NULL,
    signature_hex TEXT NOT NULL,
    signed_entry_json TEXT NOT NULL,
    stored_at_unix INTEGER NOT NULL,
    row_sha256 TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hub_cas_nodeid ON hub_cas_entries(nodeid);
CREATE INDEX IF NOT EXISTS idx_hub_cas_closure ON hub_cas_entries(closure_hash);
CREATE INDEX IF NOT EXISTS idx_hub_cas_generation ON hub_cas_entries(generation);

CREATE TABLE IF NOT EXISTS hub_cas_volatile_nodeids (
    nodeid TEXT PRIMARY KEY,
    reason TEXT NOT NULL,
    marked_at_unix INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS hub_cas_audit_log (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    occurred_at_unix INTEGER NOT NULL,
    event_kind TEXT NOT NULL,
    actor TEXT NOT NULL,
    nodeid TEXT,
    key_hex TEXT,
    closure_hash TEXT,
    detail_json TEXT NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_hub_cas_audit_kind ON hub_cas_audit_log(event_kind);
"#;

/// Caller role resolved from the HTTP `Authorization: Bearer <token>` header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CallerRole {
    VerifierPrincipal,
    Reader,
}

/// Configuration for the opt-in Hub shared CAS endpoint (`/verify-cas`).
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct VerifyCasConfig {
    pub schema: String,
    pub db_path: String,
    pub generation: i64,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy_digest: Option<String>,
    pub verifiers: Vec<TrustedVerifier>,
    pub verifier_write_token_sha256s: Vec<String>,
    #[serde(default)]
    pub read_token_sha256s: Vec<String>,
}

/// Aggregate statistics for the Hub shared CAS store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubCasStats {
    pub schema_version: u32,
    pub generation: i64,
    pub entries: usize,
    pub distinct_nodeids: usize,
    pub volatile_nodeids: usize,
    pub audit_events: usize,
}

/// One row from the append-only Hub CAS audit log.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubCasAuditRecord {
    pub id: i64,
    pub occurred_at_unix: i64,
    pub event_kind: String,
    pub actor: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub nodeid: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_hex: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub closure_hash: Option<String>,
    pub detail: serde_json::Value,
}

/// Result of importing a signed CAS bundle into the Hub store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubCasBundlePutReport {
    pub entries_stored: usize,
    pub stored_keys: Vec<String>,
}

/// Result of purging an escaped entry and its closure siblings in the Hub store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HubCasPurgeReport {
    pub nodeid: String,
    pub purged_entries: Vec<PurgedEntry>,
    pub volatile_marked: bool,
}

/// Errors returned by the Hub CAS store.
#[derive(Debug)]
pub enum HubCasError {
    Config(String),
    Verification(String),
    Storage(String),
}

impl std::fmt::Display for HubCasError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Config(msg) => write!(f, "verify-cas config error: {msg}"),
            Self::Verification(msg) => write!(f, "verify-cas verification refused: {msg}"),
            Self::Storage(msg) => write!(f, "verify-cas storage error: {msg}"),
        }
    }
}

impl std::error::Error for HubCasError {}

/// Thread-safe Hub shared CAS store backed by SQLite.
pub struct HubCasStore {
    conn: Mutex<Connection>,
    keyring: BTreeMap<String, TrustedVerifier>,
    generation: i64,
    policy_digest: Option<String>,
    verifier_write_digests: Vec<[u8; 32]>,
    read_digests: Vec<[u8; 32]>,
}

impl VerifyCasConfig {
    pub fn load(path: &Path) -> Result<Self, HubCasError> {
        let text = std::fs::read_to_string(path)
            .map_err(|e| HubCasError::Config(format!("reading {}: {e}", path.display())))?;
        let cfg: Self = serde_json::from_str(&text)
            .map_err(|e| HubCasError::Config(format!("parsing {}: {e}", path.display())))?;
        cfg.validate()?;
        Ok(cfg)
    }

    pub fn validate(&self) -> Result<(), HubCasError> {
        if self.schema != VERIFY_CAS_CONFIG_SCHEMA {
            return Err(HubCasError::Config(format!(
                "unsupported schema {:?} (expected {VERIFY_CAS_CONFIG_SCHEMA})",
                self.schema
            )));
        }
        if self.db_path.trim().is_empty() {
            return Err(HubCasError::Config("db_path must not be empty".into()));
        }
        if self.generation < 1 {
            return Err(HubCasError::Config(format!(
                "generation must be >= 1, got {}",
                self.generation
            )));
        }
        if self.verifiers.is_empty() {
            return Err(HubCasError::Config(
                "at least one trusted Verifier Principal is required".into(),
            ));
        }
        let mut seen = BTreeSet::new();
        for v in &self.verifiers {
            if v.principal_id.trim().is_empty() {
                return Err(HubCasError::Config(
                    "verifier principal_id must not be empty".into(),
                ));
            }
            if !seen.insert(v.principal_id.clone()) {
                return Err(HubCasError::Config(format!(
                    "duplicate verifier principal_id {:?}",
                    v.principal_id
                )));
            }
            if v.key_id.trim().is_empty() {
                return Err(HubCasError::Config(format!(
                    "verifier {:?} key_id must not be empty",
                    v.principal_id
                )));
            }
            decode_hex_32(&v.public_key_hex, "public_key_hex")?;
        }
        if self.verifier_write_token_sha256s.is_empty() {
            return Err(HubCasError::Config(
                "at least one verifier_write_token_sha256s entry is required".into(),
            ));
        }
        for d in &self.verifier_write_token_sha256s {
            decode_hex_32(d, "verifier_write_token_sha256")?;
        }
        for d in &self.read_token_sha256s {
            decode_hex_32(d, "read_token_sha256")?;
        }
        Ok(())
    }
}

impl HubCasStore {
    pub fn open(config: VerifyCasConfig) -> Result<Self, HubCasError> {
        config.validate()?;
        let db_path = Path::new(&config.db_path);
        if db_path != Path::new(":memory:") {
            if let Some(parent) = db_path.parent() {
                if !parent.as_os_str().is_empty() {
                    std::fs::create_dir_all(parent).map_err(|e| {
                        HubCasError::Storage(format!(
                            "creating parent directory {}: {e}",
                            parent.display()
                        ))
                    })?;
                }
            }
        }
        let conn = if db_path == Path::new(":memory:") {
            Connection::open_in_memory()
        } else {
            Connection::open(db_path)
        }
        .map_err(|e| HubCasError::Storage(format!("opening {}: {e}", db_path.display())))?;
        Self::from_connection(conn, config)
    }

    pub fn from_connection(conn: Connection, config: VerifyCasConfig) -> Result<Self, HubCasError> {
        config.validate()?;
        conn.busy_timeout(std::time::Duration::from_secs(5))
            .map_err(|e| HubCasError::Storage(format!("busy_timeout: {e}")))?;
        let _ = conn.pragma_update(None, "journal_mode", "WAL");
        let _ = conn.pragma_update(None, "synchronous", "NORMAL");
        conn.execute_batch(HUB_CAS_SCHEMA_SQL)
            .map_err(|e| HubCasError::Storage(format!("initializing schema: {e}")))?;
        conn.execute(
            "INSERT OR IGNORE INTO hub_cas_meta (key, value) VALUES ('schema_version', ?1)",
            params![HUB_CAS_SCHEMA_VERSION.to_string()],
        )
        .map_err(|e| HubCasError::Storage(format!("writing schema_version: {e}")))?;

        let mut keyring = BTreeMap::new();
        for v in config.verifiers {
            keyring.insert(v.principal_id.clone(), v);
        }
        let mut verifier_write_digests =
            Vec::with_capacity(config.verifier_write_token_sha256s.len());
        for d in &config.verifier_write_token_sha256s {
            verifier_write_digests.push(decode_hex_32(d, "verifier_write_token_sha256")?);
        }
        let mut read_digests = Vec::with_capacity(config.read_token_sha256s.len());
        for d in &config.read_token_sha256s {
            read_digests.push(decode_hex_32(d, "read_token_sha256")?);
        }
        Ok(Self {
            conn: Mutex::new(conn),
            keyring,
            generation: config.generation,
            policy_digest: config.policy_digest,
            verifier_write_digests,
            read_digests,
        })
    }

    /// Authenticate a bearer token in constant time.
    pub fn authenticate(&self, bearer_token: &str) -> Option<CallerRole> {
        if bearer_token.is_empty() {
            return None;
        }
        let digest = sha256_bytes(bearer_token.as_bytes());
        if self
            .verifier_write_digests
            .iter()
            .any(|expected| bool::from(expected.ct_eq(&digest)))
        {
            return Some(CallerRole::VerifierPrincipal);
        }
        if self
            .read_digests
            .iter()
            .any(|expected| bool::from(expected.ct_eq(&digest)))
        {
            return Some(CallerRole::Reader);
        }
        None
    }

    /// Verify a `SignedCasEntry` against the Hub's trusted verifier keyring,
    /// active generation, and optional policy digest.
    pub fn verify_entry(&self, signed: &SignedCasEntry) -> Result<(), HubCasError> {
        let trusted = self
            .keyring
            .get(&signed.signer_principal_id)
            .ok_or_else(|| {
                HubCasError::Verification(format!(
                    "unknown signer principal {:?}",
                    signed.signer_principal_id
                ))
            })?;
        if trusted.key_id != signed.key_id {
            return Err(HubCasError::Verification(format!(
                "key_id {:?} does not match trusted key_id {:?} for principal {:?}",
                signed.key_id, trusted.key_id, signed.signer_principal_id
            )));
        }
        verify_signed_cas_entry_with_key(
            &trusted.public_key_hex,
            signed,
            Some(self.generation),
            self.policy_digest.as_deref(),
        )
        .map_err(|e| HubCasError::Verification(e.to_string()))
    }

    /// Verify and store one signed CAS entry. Only callable after Verifier
    /// Principal authentication.
    pub fn put_signed_entry(
        &self,
        signed: &SignedCasEntry,
        actor: &str,
        now_unix: i64,
    ) -> Result<(), HubCasError> {
        self.verify_entry(signed)?;
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| HubCasError::Storage("store mutex poisoned".into()))?;
        let tx = conn
            .transaction()
            .map_err(|e| HubCasError::Storage(format!("starting put transaction: {e}")))?;
        if is_volatile_conn(&tx, &signed.entry.key.nodeid)? {
            return Err(HubCasError::Verification(format!(
                "refusing Hub CAS write for volatile nodeid {:?}",
                signed.entry.key.nodeid
            )));
        }
        store_entry_conn(&tx, signed, actor, now_unix)?;
        tx.commit()
            .map_err(|e| HubCasError::Storage(format!("committing put transaction: {e}")))
    }

    /// Verify every entry in a signed bundle fail-closed, then store them
    /// atomically.
    pub fn put_signed_bundle(
        &self,
        bundle: &SignedCasBundle,
        actor: &str,
        now_unix: i64,
    ) -> Result<HubCasBundlePutReport, HubCasError> {
        verify_signed_cas_bundle_with_keyring(
            &self.keyring,
            self.generation,
            self.policy_digest.as_deref(),
            bundle,
        )
        .map_err(|e| HubCasError::Verification(e.to_string()))?;

        let mut conn = self
            .conn
            .lock()
            .map_err(|_| HubCasError::Storage("store mutex poisoned".into()))?;
        for signed in &bundle.entries {
            if is_volatile_conn(&conn, &signed.entry.key.nodeid)? {
                return Err(HubCasError::Verification(format!(
                    "refusing Hub CAS bundle write for volatile nodeid {:?}",
                    signed.entry.key.nodeid
                )));
            }
        }
        let tx = conn
            .transaction()
            .map_err(|e| HubCasError::Storage(format!("starting transaction: {e}")))?;
        let mut stored_keys = Vec::with_capacity(bundle.entries.len());
        for signed in &bundle.entries {
            store_entry_conn(&tx, signed, actor, now_unix)?;
            stored_keys.push(signed.entry.key.key_hex.clone());
        }
        tx.commit()
            .map_err(|e| HubCasError::Storage(format!("committing bundle transaction: {e}")))?;
        Ok(HubCasBundlePutReport {
            entries_stored: stored_keys.len(),
            stored_keys,
        })
    }

    /// Fetch and re-verify one signed CAS entry by key hex.
    ///
    /// Returns `Ok(None)` when absent or when the entry's nodeid is volatile.
    /// Refuses tampered rows or entries that fail verification against the
    /// Hub's current active keyring / generation.
    pub fn get_verified(&self, key_hex: &str) -> Result<Option<SignedCasEntry>, HubCasError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| HubCasError::Storage("store mutex poisoned".into()))?;
        let row: Option<(String, String, String)> = conn
            .query_row(
                "SELECT nodeid, signed_entry_json, row_sha256 FROM hub_cas_entries WHERE key_hex = ?1",
                params![key_hex],
                |r| Ok((r.get(0)?, r.get(1)?, r.get(2)?)),
            )
            .optional()
            .map_err(|e| HubCasError::Storage(format!("querying key {key_hex}: {e}")))?;
        let Some((nodeid, json, stored_row_sha)) = row else {
            return Ok(None);
        };
        if is_volatile_conn(&conn, &nodeid)? {
            return Ok(None);
        }
        let actual_row_sha = sha256_hex(json.as_bytes());
        if actual_row_sha != stored_row_sha {
            return Err(HubCasError::Verification(format!(
                "Hub CAS row integrity mismatch for key {key_hex}"
            )));
        }
        let signed: SignedCasEntry = serde_json::from_str(&json).map_err(|e| {
            HubCasError::Verification(format!("parsing stored entry {key_hex}: {e}"))
        })?;
        if signed.entry.key.key_hex != key_hex {
            return Err(HubCasError::Verification(format!(
                "stored entry key_hex {:?} != requested key {key_hex}",
                signed.entry.key.key_hex
            )));
        }
        self.verify_entry(&signed)?;
        Ok(Some(signed))
    }

    /// Export verified, non-volatile entries as a deterministic `SignedCasBundle`.
    pub fn export_verified_bundle(
        &self,
        key_hexes: Option<&[String]>,
        exported_at_unix: i64,
    ) -> Result<SignedCasBundle, HubCasError> {
        let keys: Vec<String> = if let Some(filter) = key_hexes {
            let mut sorted = filter.to_vec();
            sorted.sort();
            sorted.dedup();
            sorted
        } else {
            let conn = self
                .conn
                .lock()
                .map_err(|_| HubCasError::Storage("store mutex poisoned".into()))?;
            let mut out = Vec::new();
            if let Some(pd) = &self.policy_digest {
                let mut stmt = conn
                    .prepare(
                        "SELECT key_hex FROM hub_cas_entries \
                         WHERE generation = ?1 AND policy_digest = ?2 \
                         ORDER BY key_hex ASC",
                    )
                    .map_err(|e| HubCasError::Storage(format!("preparing key list: {e}")))?;
                let rows = stmt
                    .query_map(params![self.generation, pd], |r| r.get::<_, String>(0))
                    .map_err(|e| HubCasError::Storage(format!("querying key list: {e}")))?;
                for r in rows {
                    out.push(r.map_err(|e| HubCasError::Storage(e.to_string()))?);
                }
            } else {
                let mut stmt = conn
                    .prepare(
                        "SELECT key_hex FROM hub_cas_entries \
                         WHERE generation = ?1 \
                         ORDER BY key_hex ASC",
                    )
                    .map_err(|e| HubCasError::Storage(format!("preparing key list: {e}")))?;
                let rows = stmt
                    .query_map(params![self.generation], |r| r.get::<_, String>(0))
                    .map_err(|e| HubCasError::Storage(format!("querying key list: {e}")))?;
                for r in rows {
                    out.push(r.map_err(|e| HubCasError::Storage(e.to_string()))?);
                }
            }
            out
        };

        let mut entries = Vec::new();
        for key in &keys {
            if let Some(signed) = self.get_verified(key)? {
                entries.push(signed);
            }
        }
        Ok(SignedCasBundle {
            schema: SIGNED_CAS_BUNDLE_SCHEMA.to_string(),
            exported_at_unix,
            entries,
        })
    }

    /// Purge an escaped entry plus all sibling entries sharing its closure hash,
    /// mark the nodeid volatile, and record append-only audit events.
    pub fn purge_escape_siblings(
        &self,
        escaped_key_hex: &str,
        closure_hash: &str,
        nodeid: &str,
        reason: &str,
        actor: &str,
        now_unix: i64,
    ) -> Result<HubCasPurgeReport, HubCasError> {
        if nodeid.trim().is_empty() {
            return Err(HubCasError::Verification("nodeid must not be empty".into()));
        }
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| HubCasError::Storage("store mutex poisoned".into()))?;
        let tx = conn
            .transaction()
            .map_err(|e| HubCasError::Storage(format!("starting purge tx: {e}")))?;
        let candidates: Vec<(String, String, String)> = {
            let mut stmt = tx
                .prepare(
                    "SELECT key_hex, nodeid, closure_hash FROM hub_cas_entries \
                     WHERE key_hex = ?1 OR closure_hash = ?2 OR nodeid = ?3 \
                     ORDER BY key_hex ASC",
                )
                .map_err(|e| HubCasError::Storage(e.to_string()))?;
            let rows = stmt
                .query_map(params![escaped_key_hex, closure_hash, nodeid], |r| {
                    Ok((r.get(0)?, r.get(1)?, r.get(2)?))
                })
                .map_err(|e| HubCasError::Storage(e.to_string()))?;
            let mut out = Vec::new();
            for r in rows {
                out.push(r.map_err(|e| HubCasError::Storage(e.to_string()))?);
            }
            out
        };

        let mut purged_entries = Vec::new();
        for (k, n, c) in candidates {
            tx.execute(
                "DELETE FROM hub_cas_entries WHERE key_hex = ?1",
                params![&k],
            )
            .map_err(|e| HubCasError::Storage(e.to_string()))?;
            let purge_reason = if k == escaped_key_hex {
                "escape_entry"
            } else if c == closure_hash {
                "escape_closure_sibling"
            } else {
                "escape_volatile_nodeid"
            };
            append_audit_conn(
                &tx,
                now_unix,
                "purge",
                actor,
                Some(&n),
                Some(&k),
                Some(&c),
                &serde_json::json!({
                    "reason": purge_reason,
                    "trigger_nodeid": nodeid,
                    "detail": reason,
                }),
            )?;
            purged_entries.push(PurgedEntry {
                key_hex: k,
                nodeid: n,
                closure_hash: c,
                reason: purge_reason.to_string(),
            });
        }

        tx.execute(
            "INSERT INTO hub_cas_volatile_nodeids (nodeid, reason, marked_at_unix) \
             VALUES (?1, ?2, ?3) \
             ON CONFLICT(nodeid) DO UPDATE SET reason = excluded.reason, marked_at_unix = excluded.marked_at_unix",
            params![nodeid, reason, now_unix],
        )
        .map_err(|e| HubCasError::Storage(e.to_string()))?;
        append_audit_conn(
            &tx,
            now_unix,
            "mark_volatile",
            actor,
            Some(nodeid),
            Some(escaped_key_hex),
            Some(closure_hash),
            &serde_json::json!({ "reason": reason }),
        )?;
        tx.commit()
            .map_err(|e| HubCasError::Storage(format!("committing purge tx: {e}")))?;

        Ok(HubCasPurgeReport {
            nodeid: nodeid.to_string(),
            purged_entries,
            volatile_marked: true,
        })
    }

    pub fn list_volatile(&self) -> Result<Vec<VolatileNodeid>, HubCasError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| HubCasError::Storage("store mutex poisoned".into()))?;
        let mut stmt = conn
            .prepare(
                "SELECT nodeid, reason, marked_at_unix FROM hub_cas_volatile_nodeids ORDER BY nodeid ASC",
            )
            .map_err(|e| HubCasError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map([], |r| {
                Ok(VolatileNodeid {
                    nodeid: r.get(0)?,
                    reason: r.get(1)?,
                    marked_at_unix: r.get(2)?,
                })
            })
            .map_err(|e| HubCasError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| HubCasError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn clear_volatile(
        &self,
        nodeid: &str,
        actor: &str,
        now_unix: i64,
    ) -> Result<bool, HubCasError> {
        let mut conn = self
            .conn
            .lock()
            .map_err(|_| HubCasError::Storage("store mutex poisoned".into()))?;
        let tx = conn
            .transaction()
            .map_err(|e| HubCasError::Storage(format!("starting clear_volatile tx: {e}")))?;
        let removed = tx
            .execute(
                "DELETE FROM hub_cas_volatile_nodeids WHERE nodeid = ?1",
                params![nodeid],
            )
            .map_err(|e| HubCasError::Storage(e.to_string()))?;
        if removed > 0 {
            append_audit_conn(
                &tx,
                now_unix,
                "clear_volatile",
                actor,
                Some(nodeid),
                None,
                None,
                &serde_json::json!({ "cleared": true }),
            )?;
        }
        tx.commit()
            .map_err(|e| HubCasError::Storage(format!("committing clear_volatile tx: {e}")))?;
        Ok(removed > 0)
    }

    pub fn list_audit_log(&self, limit: usize) -> Result<Vec<HubCasAuditRecord>, HubCasError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| HubCasError::Storage("store mutex poisoned".into()))?;
        let capped = limit.clamp(1, 1000) as i64;
        let mut stmt = conn
            .prepare(
                "SELECT id, occurred_at_unix, event_kind, actor, nodeid, key_hex, closure_hash, detail_json \
                 FROM hub_cas_audit_log ORDER BY id DESC LIMIT ?1",
            )
            .map_err(|e| HubCasError::Storage(e.to_string()))?;
        let rows = stmt
            .query_map(params![capped], |r| {
                let detail_str: String = r.get(7)?;
                let detail: serde_json::Value = serde_json::from_str(&detail_str)
                    .unwrap_or(serde_json::Value::String(detail_str));
                Ok(HubCasAuditRecord {
                    id: r.get(0)?,
                    occurred_at_unix: r.get(1)?,
                    event_kind: r.get(2)?,
                    actor: r.get(3)?,
                    nodeid: r.get(4)?,
                    key_hex: r.get(5)?,
                    closure_hash: r.get(6)?,
                    detail,
                })
            })
            .map_err(|e| HubCasError::Storage(e.to_string()))?;
        let mut out = Vec::new();
        for r in rows {
            out.push(r.map_err(|e| HubCasError::Storage(e.to_string()))?);
        }
        Ok(out)
    }

    pub fn stats(&self) -> Result<HubCasStats, HubCasError> {
        let conn = self
            .conn
            .lock()
            .map_err(|_| HubCasError::Storage("store mutex poisoned".into()))?;
        let (entries, distinct_nodeids): (i64, i64) = conn
            .query_row(
                "SELECT COUNT(*), COUNT(DISTINCT nodeid) FROM hub_cas_entries",
                [],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|e| HubCasError::Storage(e.to_string()))?;
        let volatile_nodeids: i64 = conn
            .query_row("SELECT COUNT(*) FROM hub_cas_volatile_nodeids", [], |r| {
                r.get(0)
            })
            .map_err(|e| HubCasError::Storage(e.to_string()))?;
        let audit_events: i64 = conn
            .query_row("SELECT COUNT(*) FROM hub_cas_audit_log", [], |r| r.get(0))
            .map_err(|e| HubCasError::Storage(e.to_string()))?;
        Ok(HubCasStats {
            schema_version: HUB_CAS_SCHEMA_VERSION,
            generation: self.generation,
            entries: entries.max(0) as usize,
            distinct_nodeids: distinct_nodeids.max(0) as usize,
            volatile_nodeids: volatile_nodeids.max(0) as usize,
            audit_events: audit_events.max(0) as usize,
        })
    }
}

fn is_volatile_conn(conn: &Connection, nodeid: &str) -> Result<bool, HubCasError> {
    let found: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM hub_cas_volatile_nodeids WHERE nodeid = ?1",
            params![nodeid],
            |r| r.get(0),
        )
        .optional()
        .map_err(|e| HubCasError::Storage(e.to_string()))?;
    Ok(found.is_some())
}

fn store_entry_conn(
    conn: &Connection,
    signed: &SignedCasEntry,
    actor: &str,
    now_unix: i64,
) -> Result<(), HubCasError> {
    let signed_json = serde_json::to_string_pretty(signed)
        .map_err(|e| HubCasError::Storage(format!("serializing signed entry: {e}")))?;
    let row_sha256 = sha256_hex(signed_json.as_bytes());
    let outcome = serde_json::to_value(signed.entry.result.outcome)
        .ok()
        .and_then(|v| v.as_str().map(str::to_string))
        .unwrap_or_else(|| "unknown".into());
    conn.execute(
        "INSERT INTO hub_cas_entries (
            key_hex, nodeid, closure_hash, env_fingerprint,
            engine_version, plugin_version, outcome,
            signer_principal_id, key_id, generation, policy_digest,
            entry_sha256, signature_hex, signed_entry_json,
            stored_at_unix, row_sha256
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14, ?15, ?16)
        ON CONFLICT(key_hex) DO UPDATE SET
            nodeid = excluded.nodeid,
            closure_hash = excluded.closure_hash,
            env_fingerprint = excluded.env_fingerprint,
            engine_version = excluded.engine_version,
            plugin_version = excluded.plugin_version,
            outcome = excluded.outcome,
            signer_principal_id = excluded.signer_principal_id,
            key_id = excluded.key_id,
            generation = excluded.generation,
            policy_digest = excluded.policy_digest,
            entry_sha256 = excluded.entry_sha256,
            signature_hex = excluded.signature_hex,
            signed_entry_json = excluded.signed_entry_json,
            stored_at_unix = excluded.stored_at_unix,
            row_sha256 = excluded.row_sha256",
        params![
            signed.entry.key.key_hex,
            signed.entry.key.nodeid,
            signed.entry.key.closure_hash,
            signed.entry.key.env_fingerprint,
            signed.entry.key.engine_version,
            signed.entry.key.plugin_version,
            outcome,
            signed.signer_principal_id,
            signed.key_id,
            signed.generation,
            signed.policy_digest,
            signed.entry_sha256,
            signed.signature_hex,
            signed_json,
            now_unix,
            row_sha256,
        ],
    )
    .map_err(|e| HubCasError::Storage(format!("writing entry: {e}")))?;
    append_audit_conn(
        conn,
        now_unix,
        "put",
        actor,
        Some(&signed.entry.key.nodeid),
        Some(&signed.entry.key.key_hex),
        Some(&signed.entry.key.closure_hash),
        &serde_json::json!({
            "signer_principal_id": signed.signer_principal_id,
            "key_id": signed.key_id,
            "generation": signed.generation,
            "entry_sha256": signed.entry_sha256,
        }),
    )
}

#[allow(clippy::too_many_arguments)]
fn append_audit_conn(
    conn: &Connection,
    occurred_at_unix: i64,
    event_kind: &str,
    actor: &str,
    nodeid: Option<&str>,
    key_hex: Option<&str>,
    closure_hash: Option<&str>,
    detail: &serde_json::Value,
) -> Result<(), HubCasError> {
    let detail_json = serde_json::to_string(detail)
        .map_err(|e| HubCasError::Storage(format!("serializing audit detail: {e}")))?;
    conn.execute(
        "INSERT INTO hub_cas_audit_log (
            occurred_at_unix, event_kind, actor, nodeid, key_hex, closure_hash, detail_json
        ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
        params![
            occurred_at_unix,
            event_kind,
            actor,
            nodeid,
            key_hex,
            closure_hash,
            detail_json,
        ],
    )
    .map_err(|e| HubCasError::Storage(format!("writing audit event: {e}")))?;
    Ok(())
}

pub fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    let mut hasher = Sha256::new();
    hasher.update(data);
    hasher.finalize().into()
}

pub fn sha256_hex(data: &[u8]) -> String {
    brigade_verify_engine::sha256_hex(data)
}

fn decode_hex_32(s: &str, what: &str) -> Result<[u8; 32], HubCasError> {
    if s.len() != 64 {
        return Err(HubCasError::Config(format!(
            "{what} must be 64 hex chars, got {}",
            s.len()
        )));
    }
    let mut out = [0u8; 32];
    for i in 0..32 {
        out[i] = u8::from_str_radix(&s[i * 2..i * 2 + 2], 16)
            .map_err(|_| HubCasError::Config(format!("{what} contains invalid hex")))?;
    }
    Ok(out)
}
