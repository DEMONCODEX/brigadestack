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
