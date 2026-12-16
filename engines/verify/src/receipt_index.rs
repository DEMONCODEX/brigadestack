//! Indexed SQLite receipt store (RFC 3.1): one row per receipt, WAL mode,
//! schema versioned in a meta table. Replaces scanning a directory of JSON
//! files. Phase 1A stores and retrieves receipts only; it does not judge
//! them.

use std::path::Path;
use std::time::Duration;

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};

pub const SCHEMA_VERSION: i64 = 1;

/// How long a writer waits for the SQLite lock before failing. WAL allows
/// one writer; a daemon and a CLI on the same file must not fail instantly
/// with `SQLITE_BUSY` when they merely overlap.
const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const SCHEMA_SQL: &str = "CREATE TABLE IF NOT EXISTS meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
             CREATE TABLE IF NOT EXISTS receipts (
                 id TEXT PRIMARY KEY,
                 head_sha TEXT NOT NULL,
                 status TEXT NOT NULL,
                 created_at_unix INTEGER NOT NULL,
                 payload_json TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS receipts_head_idx ON receipts (head_sha, created_at_unix, id);";

/// Phase 2B custody schema, applied additively on every writable open.
/// Existing v1 databases gain these objects without losing receipts; a
/// read-only open of a pre-2B database simply has no custody state.
const CUSTODY_SCHEMA_SQL: &str = "CREATE TABLE IF NOT EXISTS verifier_principals (
                 principal_id TEXT PRIMARY KEY,
                 key_id TEXT NOT NULL,
                 public_key_hex TEXT NOT NULL,
                 status TEXT NOT NULL CHECK (status IN ('active', 'revoked')),
                 created_at_unix INTEGER NOT NULL,
                 updated_at_unix INTEGER NOT NULL,
                 updated_by TEXT NOT NULL
             );";

pub const META_GENERATION_KEY: &str = "verifier_generation";
pub const META_POLICY_DIGEST_KEY: &str = "verifier_policy_digest";
pub const META_PUBLICATION_DIGEST_KEY: &str = "verifier_publication_digest";
pub const META_POLICY_JSON_KEY: &str = "verifier_policy_json";

/// Lifecycle status of a Verifier Principal record. Records are never
/// deleted: revocation flips `active` to `revoked` and the row remains as
/// the tombstone, mirroring `memory_verifiers` in the Hub verifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PrincipalStatus {
    Active,
    Revoked,
}

impl PrincipalStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            PrincipalStatus::Active => "active",
            PrincipalStatus::Revoked => "revoked",
        }
    }
}

/// One Verifier Principal record as stored in the receipt index. The
/// public key here is the reference every custody copy must match.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PrincipalRecord {
    pub principal_id: String,
    pub key_id: String,
    pub public_key_hex: String,
    pub status: PrincipalStatus,
    pub created_at_unix: i64,
    pub updated_at_unix: i64,
    pub updated_by: String,
}

/// One active principal in a published policy snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ActivePrincipal {
    pub principal_id: String,
    pub key_id: String,
    pub public_key_hex: String,
}

/// The generation-bound policy publication stored in `meta`: the active
/// verifier-principal set plus the caller policy digest, bound to a
/// durable monotonic generation. `publication_digest` is SHA-256 over the
/// canonical `(generation, policy_digest, active set)` lines, so a reader
/// can check a publication against either store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PublishedPolicy {
    pub generation: i64,
    pub policy_digest: String,
    pub publication_digest: String,
    pub active_principals: Vec<ActivePrincipal>,
    pub updated_by: String,
    pub updated_at_unix: i64,
}

/// Canonical publication digest over generation, policy digest, and the
/// sorted active set. Shared by the receipt store and the custody ledger
/// so both compute byte-identical digests.
pub fn publication_digest(
    generation: i64,
    policy_digest: &str,
    active: &[ActivePrincipal],
) -> String {
    let mut canonical =
        format!("brigade-verify-policy-v1\ngeneration={generation}\npolicy={policy_digest}\n");
    let mut sorted: Vec<&ActivePrincipal> = active.iter().collect();
    sorted.sort_by(|a, b| a.principal_id.cmp(&b.principal_id));
    for p in sorted {
        canonical.push_str(&format!(
            "principal={}\nkey_id={}\npublic_key={}\n",
            p.principal_id, p.key_id, p.public_key_hex
        ));
    }
    crate::sha256::sha256_hex(canonical.as_bytes())
}

/// One stored receipt. `payload_json` is the caller-supplied receipt body,
/// validated as JSON at write time and stored verbatim.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Receipt {
    pub id: String,
    pub head_sha: String,
    pub status: String,
    pub created_at_unix: i64,
    pub payload_json: String,
}

pub struct ReceiptIndex {
    conn: Connection,
}

impl ReceiptIndex {
    /// Open (creating if needed) the index at `path`, enable WAL, and apply
    /// the v1 schema. Parent directories are created.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("creating receipt index directory {}", parent.display())
                })?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("opening receipt index {}", path.display()))?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.pragma_update(None, "foreign_keys", "ON")?;
        conn.execute_batch(SCHEMA_SQL)?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO NOTHING",
            params![SCHEMA_VERSION.to_string()],
        )?;
        let index = Self { conn };
        index.check_schema_version()?;
        index.ensure_custody_schema()?;
        Ok(index)
    }

    /// Open an existing index strictly read-only: no file or directory
    /// creation, no WAL pragma, no DDL. The daemon's receipt queries use
    /// this so a query can never mutate the store. The schema-version
    /// check still runs through read queries; a missing or foreign
    /// schema is an error, never a silent empty result.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("opening receipt index read-only {}", path.display()))?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        let index = Self { conn };
        index.check_schema_version()?;
        Ok(index)
    }

    /// In-memory index for tests and ephemeral CLI use.
    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.pragma_update(None, "journal_mode", "MEMORY")?;
        conn.execute_batch(SCHEMA_SQL)?;
        conn.execute(
            "INSERT INTO meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO NOTHING",
            params![SCHEMA_VERSION.to_string()],
        )?;
        let index = Self { conn };
        index.check_schema_version()?;
        index.ensure_custody_schema()?;
        Ok(index)
    }

    /// Refuse to operate on a database written by a different schema
    /// version. Without this check a future-version database opens cleanly
    /// and fails later with a misleading column error.
    fn check_schema_version(&self) -> Result<()> {
        let found = self.schema_version()?;
        if found != SCHEMA_VERSION {
            bail!(
                "receipt index schema version {found} is not supported by this binary (expected {SCHEMA_VERSION})"
            );
        }
        Ok(())
    }

    pub fn schema_version(&self) -> Result<i64> {
        let v: String = self.conn.query_row(
            "SELECT value FROM meta WHERE key = 'schema_version'",
            [],
            |r| r.get(0),
        )?;
        v.parse()
            .with_context(|| format!("schema_version {v:?} is not an integer"))
    }

    /// Store a receipt. Rejects empty ids/heads/statuses and non-JSON
    /// payloads. Re-putting the same id replaces the row.
    pub fn put(&self, receipt: &Receipt) -> Result<()> {
        if receipt.id.trim().is_empty() {
            bail!("receipt id must not be empty");
        }
        if receipt.head_sha.trim().is_empty() {
            bail!("receipt head_sha must not be empty");
        }
        if receipt.status.trim().is_empty() {
            bail!("receipt status must not be empty");
        }
        serde_json::from_str::<serde_json::Value>(&receipt.payload_json)
            .with_context(|| format!("receipt {} payload is not valid JSON", receipt.id))?;
        self.conn.execute(
            "INSERT INTO receipts (id, head_sha, status, created_at_unix, payload_json)
             VALUES (?1, ?2, ?3, ?4, ?5)
             ON CONFLICT(id) DO UPDATE SET
                 head_sha = excluded.head_sha,
                 status = excluded.status,
                 created_at_unix = excluded.created_at_unix,
                 payload_json = excluded.payload_json",
            params![
                receipt.id,
                receipt.head_sha,
                receipt.status,
                receipt.created_at_unix,
                receipt.payload_json
            ],
        )?;
        Ok(())
    }

    pub fn get(&self, id: &str) -> Result<Option<Receipt>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, head_sha, status, created_at_unix, payload_json
             FROM receipts WHERE id = ?1",
        )?;
        let mut rows = stmt.query(params![id])?;
        match rows.next()? {
            Some(row) => Ok(Some(Receipt {
                id: row.get(0)?,
                head_sha: row.get(1)?,
                status: row.get(2)?,
                created_at_unix: row.get(3)?,
                payload_json: row.get(4)?,
            })),
            None => Ok(None),
        }
    }

    /// All receipts for a head commit, oldest first.
    pub fn list_by_head(&self, head_sha: &str) -> Result<Vec<Receipt>> {
        let mut stmt = self.conn.prepare(
            "SELECT id, head_sha, status, created_at_unix, payload_json
             FROM receipts WHERE head_sha = ?1
             ORDER BY created_at_unix ASC, id ASC",
        )?;
        let rows = stmt.query_map(params![head_sha], |row| {
            Ok(Receipt {
                id: row.get(0)?,
                head_sha: row.get(1)?,
                status: row.get(2)?,
                created_at_unix: row.get(3)?,
                payload_json: row.get(4)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    fn ensure_custody_schema(&self) -> Result<()> {
        self.conn.execute_batch(CUSTODY_SCHEMA_SQL)?;
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, '0') ON CONFLICT(key) DO NOTHING",
            params![META_GENERATION_KEY],
        )?;
        Ok(())
    }

    fn custody_table_exists(&self) -> Result<bool> {
        let n: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name='verifier_principals'",
            [],
            |r| r.get(0),
        )?;
        Ok(n > 0)
    }

    fn meta_get(&self, key: &str) -> Result<Option<String>> {
        let mut stmt = self.conn.prepare("SELECT value FROM meta WHERE key = ?1")?;
        let mut rows = stmt.query(params![key])?;
        match rows.next()? {
            Some(row) => Ok(Some(row.get(0)?)),
            None => Ok(None),
        }
    }

    fn meta_set(&self, key: &str, value: &str) -> Result<()> {
        self.conn.execute(
            "INSERT INTO meta (key, value) VALUES (?1, ?2)
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            params![key, value],
        )?;
        Ok(())
    }

    /// Durable generation counter (0 before the first publication).
    pub fn current_generation(&self) -> Result<i64> {
        match self.meta_get(META_GENERATION_KEY)? {
            Some(v) if !v.is_empty() => v
                .parse()
                .with_context(|| format!("verifier generation {v:?} is not an integer")),
            _ => Ok(0),
        }
    }

    /// The current generation-bound publication, if one was ever written.
    /// A pre-2B database (no custody table) reads as never published.
    pub fn published_policy(&self) -> Result<Option<PublishedPolicy>> {
        match self.meta_get(META_POLICY_JSON_KEY)? {
            Some(json) if !json.trim().is_empty() => Ok(Some(
                serde_json::from_str(&json)
                    .context("stored verifier policy publication is not valid JSON")?,
            )),
            _ => Ok(None),
        }
    }

    fn store_publication(&self, policy: &PublishedPolicy) -> Result<()> {
        let json = serde_json::to_string(policy)?;
        self.meta_set(META_GENERATION_KEY, &policy.generation.to_string())?;
        self.meta_set(META_POLICY_DIGEST_KEY, &policy.policy_digest)?;
        self.meta_set(META_PUBLICATION_DIGEST_KEY, &policy.publication_digest)?;
        self.meta_set(META_POLICY_JSON_KEY, &json)?;
        Ok(())
    }

    /// Run `f` inside one IMMEDIATE transaction so a principal row change
    /// and its generation-bound publication commit or roll back together.
    fn in_immediate_tx<T>(&self, f: impl FnOnce(&Self) -> Result<T>) -> Result<T> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        match f(self) {
            Ok(v) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(v)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    fn advance_publication(
        &self,
        policy_digest: &str,
        updated_by: &str,
        updated_at_unix: i64,
        active: Vec<ActivePrincipal>,
    ) -> Result<PublishedPolicy> {
        let generation = self.current_generation()? + 1;
        let digest = publication_digest(generation, policy_digest, &active);
        let policy = PublishedPolicy {
            generation,
            policy_digest: policy_digest.to_string(),
            publication_digest: digest,
            active_principals: active,
            updated_by: updated_by.to_string(),
            updated_at_unix,
        };
        self.store_publication(&policy)?;
        Ok(policy)
    }

    fn active_principals(&self) -> Result<Vec<ActivePrincipal>> {
        if !self.custody_table_exists()? {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT principal_id, key_id, public_key_hex FROM verifier_principals
             WHERE status = 'active' ORDER BY principal_id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(ActivePrincipal {
                principal_id: row.get(0)?,
                key_id: row.get(1)?,
                public_key_hex: row.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// All principal records including revoked tombstones, sorted by id.
    /// A pre-2B database reads as empty rather than erroring.
    pub fn list_principals(&self) -> Result<Vec<PrincipalRecord>> {
        if !self.custody_table_exists()? {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT principal_id, key_id, public_key_hex, status, created_at_unix, updated_at_unix, updated_by
             FROM verifier_principals ORDER BY principal_id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let status_s: String = row.get(3)?;
            let status = match status_s.as_str() {
                "active" => PrincipalStatus::Active,
                "revoked" => PrincipalStatus::Revoked,
                other => {
                    return Err(rusqlite::Error::InvalidColumnType(
                        3,
                        format!("unknown principal status {other}"),
                        rusqlite::types::Type::Text,
                    ));
                }
            };
            Ok(PrincipalRecord {
                principal_id: row.get(0)?,
                key_id: row.get(1)?,
                public_key_hex: row.get(2)?,
                status,
                created_at_unix: row.get(4)?,
                updated_at_unix: row.get(5)?,
                updated_by: row.get(6)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    pub fn principal_record(&self, principal_id: &str) -> Result<Option<PrincipalRecord>> {
        Ok(self
            .list_principals()?
            .into_iter()
            .find(|r| r.principal_id == principal_id))
    }

    /// Enroll a Verifier Principal and publish the new active set at the
    /// next generation. The row is the record every custody copy must
    /// match. A revoked id can never be re-enrolled (tombstone); an active
    /// duplicate or a key change under the same id is refused.
    pub fn enroll_principal(
        &self,
        record: &PrincipalRecord,
        policy_digest: &str,
    ) -> Result<PublishedPolicy> {
        if record.principal_id.trim().is_empty()
            || record.key_id.trim().is_empty()
            || record.public_key_hex.trim().is_empty()
        {
            bail!("principal_id, key_id, and public_key_hex must not be empty");
        }
        if record.status != PrincipalStatus::Active {
            bail!("a newly enrolled principal must start active");
        }
        if !self.custody_table_exists()? {
            bail!("verifier principal table is missing; open the index writable to migrate");
        }
        if let Some(existing) = self.principal_record(&record.principal_id)? {
            match existing.status {
                PrincipalStatus::Revoked => bail!(
                    "principal {} is revoked (tombstone) and cannot be re-enrolled; use a new principal id",
                    record.principal_id
                ),
                PrincipalStatus::Active => {
                    bail!("principal {} is already enrolled", record.principal_id)
                }
            }
        }
        if self
            .list_principals()?
            .iter()
            .any(|r| r.key_id == record.key_id)
        {
            bail!(
                "key {} is already bound to another principal record",
                record.key_id
            );
        }
        self.in_immediate_tx(|idx| {
            idx.conn.execute(
                "INSERT INTO verifier_principals
                 (principal_id, key_id, public_key_hex, status, created_at_unix, updated_at_unix, updated_by)
                 VALUES (?1, ?2, ?3, 'active', ?4, ?5, ?6)",
                params![
                    record.principal_id,
                    record.key_id,
                    record.public_key_hex,
                    record.created_at_unix,
                    record.updated_at_unix,
                    record.updated_by
                ],
            )?;
            let active = idx.active_principals()?;
            idx.advance_publication(
                policy_digest,
                &record.updated_by,
                record.updated_at_unix,
                active,
            )
        })
    }

    /// Revoke a principal: the row stays as a revoked tombstone (never
    /// deleted), the active set is republished at the next generation, and
    /// the prior policy digest is preserved.
    pub fn revoke_principal(
        &self,
        principal_id: &str,
        updated_by: &str,
        updated_at_unix: i64,
    ) -> Result<PublishedPolicy> {
        let existing = self
            .principal_record(principal_id)?
            .with_context(|| format!("unknown verifier principal {principal_id}"))?;
        if existing.status == PrincipalStatus::Revoked {
            bail!("principal {principal_id} is already revoked");
        }
        let prior_digest = self
            .published_policy()?
            .map(|p| p.policy_digest)
            .unwrap_or_default();
        self.in_immediate_tx(|idx| {
            idx.conn.execute(
                "UPDATE verifier_principals SET status = 'revoked', updated_at_unix = ?2, updated_by = ?3
                 WHERE principal_id = ?1",
                params![principal_id, updated_at_unix, updated_by],
            )?;
            let active = idx.active_principals()?;
            idx.advance_publication(&prior_digest, updated_by, updated_at_unix, active)
        })
    }

    /// Explicitly advance the generation with a new caller policy digest.
    /// A write whose expected generation does not match the current
    /// generation is held (refused) rather than passing as current - this
    /// is what stops a restored copy of either store from publishing.
    pub fn publish_policy(
        &self,
        policy_digest: &str,
        expected_generation: i64,
        updated_by: &str,
        updated_at_unix: i64,
    ) -> Result<PublishedPolicy> {
        let current = self.current_generation()?;
        if expected_generation != current {
            bail!(
                "policy write held: expected generation {expected_generation} does not match current generation {current}"
            );
        }
        self.in_immediate_tx(|idx| {
            let active = idx.active_principals()?;
            idx.advance_publication(policy_digest, updated_by, updated_at_unix, active)
        })
    }

    pub fn count(&self) -> Result<i64> {
        self.conn
            .query_row("SELECT COUNT(*) FROM receipts", [], |r| r.get(0))
            .map_err(Into::into)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receipt(id: &str, head: &str, ts: i64) -> Receipt {
        Receipt {
            id: id.into(),
            head_sha: head.into(),
            status: "pass".into(),
            created_at_unix: ts,
            payload_json: "{\"verdict\":\"pass\"}".into(),
        }
    }

    #[test]
    fn put_get_list_and_count() {
        let idx = ReceiptIndex::open_in_memory().unwrap();
        idx.put(&receipt("r2", "abc", 2)).unwrap();
        idx.put(&receipt("r1", "abc", 1)).unwrap();
        idx.put(&receipt("r3", "def", 3)).unwrap();
        assert_eq!(idx.count().unwrap(), 3);
        assert_eq!(idx.get("r1").unwrap().unwrap().head_sha, "abc");
        assert!(idx.get("missing").unwrap().is_none());
        let listed = idx.list_by_head("abc").unwrap();
        assert_eq!(
            listed.iter().map(|r| r.id.as_str()).collect::<Vec<_>>(),
            vec!["r1", "r2"]
        );
        assert_eq!(idx.schema_version().unwrap(), SCHEMA_VERSION);
    }

    #[test]
    fn put_replaces_same_id_and_rejects_bad_payload() {
        let idx = ReceiptIndex::open_in_memory().unwrap();
        idx.put(&receipt("r1", "abc", 1)).unwrap();
        let mut updated = receipt("r1", "abc", 9);
        updated.status = "fail".into();
        idx.put(&updated).unwrap();
        assert_eq!(idx.count().unwrap(), 1);
        assert_eq!(idx.get("r1").unwrap().unwrap().status, "fail");

        let mut bad = receipt("bad", "abc", 1);
        bad.payload_json = "not json".into();
        assert!(idx.put(&bad).is_err());
        assert!(idx.put(&receipt("", "abc", 1)).is_err());
        assert!(idx.get("bad").unwrap().is_none());
    }

    #[test]
    fn open_rejects_a_foreign_schema_version() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("receipts.db");
        {
            let idx = ReceiptIndex::open(&db).unwrap();
            idx.conn
                .execute(
                    "UPDATE meta SET value = '999' WHERE key = 'schema_version'",
                    [],
                )
                .unwrap();
        }
        let err = ReceiptIndex::open(&db)
            .err()
            .expect("must reject schema 999");
        assert!(err.to_string().contains("999"), "{err}");
    }

    #[test]
    fn file_backed_index_persists_across_reopen() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("receipts.db");
        {
            let idx = ReceiptIndex::open(&db).unwrap();
            idx.put(&receipt("r1", "abc", 1)).unwrap();
        }
        let idx = ReceiptIndex::open(&db).unwrap();
        assert_eq!(idx.count().unwrap(), 1);
        assert_eq!(idx.list_by_head("abc").unwrap().len(), 1);
    }
}
