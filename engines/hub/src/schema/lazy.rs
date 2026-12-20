//! Rust-owned lazy/optional v51 schema families.
//!
//! Fresh v51 databases intentionally leave these families absent.
//! `schema/lazy-v51.json` is the reviewed catalog captured from Python's
//! first-use `ensure_schema` functions by `lockstep.py`. Native paths and the
//! managed front's matched proxied routes create a family at its first-use
//! boundary through [`EnsureCommand`] inside the shared writer transaction, so
//! the same audit trail, WAL mode and rollback rules apply as for startup
//! schema work; the front marks the request for Python's managed handshake so
//! its matching `ensure_schema` verifies the objects and skips local DDL.
//! Standalone Python and unclassified callers keep their own DDL;
//! [`ensure_path`] is the standalone bootstrap helper for callers and tests
//! that need an explicit BEGIN IMMEDIATE, version recheck and WAL/secure
//! storage setup.
use super::ownership;
use crate::writer::{self, ReadTx, WriteTx};
use rusqlite::types::Value as SqlValue;
use rusqlite::{Connection, OpenFlags};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{BTreeMap, HashSet};
use std::fmt;
use std::path::Path;
use std::sync::OnceLock;

const CONTRACT_JSON: &str = include_str!("../../schema/lazy-v51.json");

#[derive(Deserialize)]
struct Contract {
    user_version: i64,
    families: BTreeMap<String, Family>,
}

#[derive(Deserialize)]
struct Family {
    statements: Vec<String>,
    objects: Vec<ObjectRef>,
    #[serde(default)]
    column_upgrades: Vec<ColumnUpgrade>,
}

#[derive(Deserialize)]
struct ObjectRef {
    kind: String,
    name: String,
}

#[derive(Deserialize)]
struct ColumnUpgrade {
    table: String,
    column: String,
    ddl: String,
}

/// Result of a lazy-family ensure.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum LazyEnsured {
    /// Every reviewed object and column was already present.
    Present,
    /// Rust created the absent family from the canonical lazy DDL.
    Created,
    /// Rust added a missing additive column to an existing legacy table.
    Upgraded,
    /// A pre-v51 or otherwise non-current database was left untouched.
    Legacy(i64),
}

#[derive(Debug)]
pub enum EnsureError {
    Sqlite(rusqlite::Error),
    UnknownFamily(String),
    NewerSchema(String),
    UnsupportedSchema(i64),
    InvalidStructure(String),
}

impl fmt::Display for EnsureError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            EnsureError::Sqlite(error) => write!(f, "{error}"),
            EnsureError::UnknownFamily(family) => write!(f, "unknown lazy schema family: {family}"),
            EnsureError::NewerSchema(message) => f.write_str(message),
            EnsureError::UnsupportedSchema(version) => {
                write!(
                    f,
                    "lazy schema requires current v51, database is v{version}"
                )
            }
            EnsureError::InvalidStructure(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for EnsureError {}

impl From<rusqlite::Error> for EnsureError {
    fn from(error: rusqlite::Error) -> Self {
        EnsureError::Sqlite(error)
    }
}

fn contract() -> &'static Contract {
    static CACHE: OnceLock<Contract> = OnceLock::new();
    CACHE.get_or_init(|| {
        let contract: Contract =
            serde_json::from_str(CONTRACT_JSON).expect("lazy-v51.json is valid generated JSON");
        assert_eq!(
            contract.user_version,
            super::supported_version(),
            "lazy-v51.json user_version must match required.json"
        );
        contract
    })
}

pub fn family_names() -> Vec<&'static str> {
    contract().families.keys().map(String::as_str).collect()
}

pub fn known(family: &str) -> bool {
    contract().families.contains_key(family)
}

fn current_version<R: ReadTx + ?Sized>(tx: &R) -> rusqlite::Result<i64> {
    let rows = tx.query("PRAGMA user_version", &[])?;
    Ok(rows
        .first()
        .and_then(|row| row.first())
        .and_then(|value| match value {
            SqlValue::Integer(version) => Some(*version),
            _ => None,
        })
        .unwrap_or(0))
}

fn existing_objects<R: ReadTx + ?Sized>(tx: &R) -> rusqlite::Result<HashSet<(String, String)>> {
    let rows = tx.query(
        "SELECT type, name FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'",
        &[],
    )?;
    Ok(rows
        .into_iter()
        .filter_map(|row| match (row.first(), row.get(1)) {
            (Some(SqlValue::Text(kind)), Some(SqlValue::Text(name))) => {
                Some((kind.clone(), name.clone()))
            }
            _ => None,
        })
        .collect())
}

fn table_exists<R: ReadTx + ?Sized>(tx: &R, table: &str) -> rusqlite::Result<bool> {
    let rows = tx.query(
        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?",
        &[SqlValue::Text(table.to_string())],
    )?;
    Ok(!rows.is_empty())
}

fn table_columns<R: ReadTx + ?Sized>(tx: &R, table: &str) -> rusqlite::Result<HashSet<String>> {
    let escaped = table.replace('"', "\"\"");
    let rows = tx.query(&format!("PRAGMA table_info(\"{escaped}\")"), &[])?;
    Ok(rows
        .into_iter()
        .filter_map(|row| match row.get(1) {
            Some(SqlValue::Text(name)) => Some(name.clone()),
            _ => None,
        })
        .collect())
}

fn missing_columns<'a, R: ReadTx + ?Sized>(
    tx: &R,
    spec: &'a Family,
) -> Result<Vec<&'a ColumnUpgrade>, EnsureError> {
    let mut missing = Vec::new();
    let mut columns_by_table: BTreeMap<&str, Option<HashSet<String>>> = BTreeMap::new();
    for upgrade in &spec.column_upgrades {
        let cached = match columns_by_table.get(upgrade.table.as_str()) {
            Some(columns) => columns.clone(),
            None => {
                let columns = if table_exists(tx, &upgrade.table)? {
                    Some(table_columns(tx, &upgrade.table)?)
                } else {
                    None
                };
                columns_by_table.insert(&upgrade.table, columns.clone());
                columns
            }
        };
        if let Some(columns) = cached {
            if !columns.contains(&upgrade.column) {
                missing.push(upgrade);
            }
        }
    }
    Ok(missing)
}

fn validate_snapshot(actual: &Value, family: &str, spec: &Family) -> Result<(), EnsureError> {
    let required = super::required_value();
    for object in &spec.objects {
        match object.kind.as_str() {
            "table" => {
                let Some(table) = actual["tables"].get(object.name.as_str()) else {
                    return Err(EnsureError::InvalidStructure(format!(
                        "lazy schema family {family}: table {} is missing",
                        object.name
                    )));
                };
                let exact = required["optional"]["tables"].get(object.name.as_str()) == Some(table);
                let variant = required["variants"]
                    .get(object.name.as_str())
                    .and_then(Value::as_array)
                    .is_some_and(|variants| {
                        variants
                            .iter()
                            .any(|variant| super::matches_table(table, variant))
                    });
                if !exact && !variant {
                    return Err(EnsureError::InvalidStructure(format!(
                        "lazy schema family {family}: table {} has an unsupported definition",
                        object.name
                    )));
                }
            }
            "trigger" => {
                let expected = required["optional"]["triggers"].get(object.name.as_str());
                if actual["triggers"].get(object.name.as_str()).is_none()
                    || expected.is_none()
                    || actual["triggers"].get(object.name.as_str()) != expected
                {
                    return Err(EnsureError::InvalidStructure(format!(
                        "lazy schema family {family}: trigger {} has an unsupported definition",
                        object.name
                    )));
                }
            }
            "index" => {
                // The table snapshot carries complete index definitions; the
                // table check above already validates this index exactly.
            }
            other => {
                return Err(EnsureError::InvalidStructure(format!(
                    "lazy schema family {family}: unknown object kind {other}"
                )));
            }
        }
    }
    Ok(())
}

/// Ensure one lazy family inside the caller's write transaction.
///
/// The caller must already hold the write lock (the shared writer does, and
/// [`ensure_path`] takes it explicitly). The version is rechecked before any
/// DDL, an absent family is created from the canonical Python-mirrored DDL, and
/// the resulting structure is validated against `required.json` before
/// returning. Any failure leaves rollback to the caller's transaction.
pub fn ensure(tx: &dyn WriteTx, family: &str) -> Result<LazyEnsured, EnsureError> {
    let contract = contract();
    let spec = contract
        .families
        .get(family)
        .ok_or_else(|| EnsureError::UnknownFamily(family.to_string()))?;
    let supported = super::supported_version();
    let version = current_version(tx)?;
    if version > supported {
        return Err(EnsureError::NewerSchema(super::NEWER_SCHEMA.to_string()));
    }
    if version != supported {
        return Err(EnsureError::UnsupportedSchema(version));
    }
    let existing = existing_objects(tx)?;
    let objects_complete = spec
        .objects
        .iter()
        .all(|object| existing.contains(&(object.kind.clone(), object.name.clone())));
    let missing_before = missing_columns(tx, spec)?;
    if objects_complete && missing_before.is_empty() {
        validate_family_tx(tx, family, spec)?;
        return Ok(LazyEnsured::Present);
    }
    for statement in &spec.statements {
        tx.execute(statement, &[])?;
    }
    for upgrade in missing_columns(tx, spec)? {
        tx.execute(&upgrade.ddl, &[])?;
    }
    let outcome = if objects_complete {
        LazyEnsured::Upgraded
    } else {
        LazyEnsured::Created
    };
    validate_family_tx(tx, family, spec)?;
    Ok(outcome)
}

fn validate_family_tx(tx: &dyn WriteTx, family: &str, spec: &Family) -> Result<(), EnsureError> {
    let tables: Vec<String> = spec
        .objects
        .iter()
        .filter(|object| object.kind == "table")
        .map(|object| object.name.clone())
        .collect();
    let triggers: Vec<String> = spec
        .objects
        .iter()
        .filter(|object| object.kind == "trigger")
        .map(|object| object.name.clone())
        .collect();
    let actual = super::family_snapshot_tx(tx, &tables, &triggers)?;
    validate_snapshot(&actual, family, spec)
}

/// Shared-writer command that creates or validates one lazy family.
///
/// Native routes and the managed front's proxied-route pre-ensure use this
/// same command so both run inside the audited hub writer transaction with
/// rollback on any validation failure.
pub struct EnsureCommand {
    pub family: &'static str,
}

impl writer::Command for EnsureCommand {
    fn apply(&self, tx: &dyn writer::WriteTx) -> Result<serde_json::Value, writer::ApplyError> {
        match ensure(tx, self.family) {
            Ok(outcome) => Ok(serde_json::json!({
                "ok": true,
                "changed": !matches!(outcome, LazyEnsured::Present),
            })),
            Err(EnsureError::Sqlite(error)) => Err(error.into()),
            Err(_) => Err(writer::ApplyError::Rejected(writer::Failure {
                status: 503,
                reason: "schema-changed",
            })),
        }
    }
}

/// Read-only validation of one present lazy family against `required.json`.
pub fn validate(conn: &Connection, family: &str) -> Result<(), String> {
    let contract = contract();
    let spec = contract
        .families
        .get(family)
        .ok_or_else(|| format!("unknown lazy schema family: {family}"))?;
    let actual = super::snapshot(conn).map_err(|error| error.to_string())?;
    validate_snapshot(&actual, family, spec).map_err(|error| error.to_string())
}

struct ConnTx<'a>(&'a Connection);

impl ReadTx for ConnTx<'_> {
    fn query(&self, sql: &str, params: &[SqlValue]) -> rusqlite::Result<Vec<Vec<SqlValue>>> {
        let mut statement = self.0.prepare(sql)?;
        let count = statement.column_count();
        statement
            .query_map(rusqlite::params_from_iter(params), |row| {
                (0..count).map(|i| row.get(i)).collect()
            })?
            .collect()
    }
}

impl WriteTx for ConnTx<'_> {
    fn execute(&self, sql: &str, params: &[SqlValue]) -> rusqlite::Result<usize> {
        self.0.execute(sql, rusqlite::params_from_iter(params))
    }
}

/// Standalone bootstrap ensure for one lazy family at `path`.
///
/// Mirrors `ownership::ensure`'s audited connection, WAL switch, private
/// storage, `BEGIN IMMEDIATE` write lock, in-lock version recheck, validate
/// before commit, and rollback on any failure. A pre-v51 database is reported
/// as [`LazyEnsured::Legacy`] and left untouched for Python's migration.
pub fn ensure_path(path: &Path, family: &str) -> Result<LazyEnsured, String> {
    let target = super::audit::routed(path);
    ownership::secure_storage(&target)?;
    let outcome = ensure_path_open(path, family);
    ownership::secure_storage(&target)?;
    outcome
}

fn ensure_path_open(path: &Path, family: &str) -> Result<LazyEnsured, String> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = super::audit::open_bootstrap(path, flags)
        .map_err(|error| format!("fleet hub database {}: {error}", path.display()))?;
    conn.busy_timeout(ownership::BUSY_TIMEOUT)
        .map_err(|error| error.to_string())?;
    let supported = super::supported_version();
    let version = ownership::user_version(&conn)?;
    if version > supported {
        return Err(ownership::unsupported(path, version, supported));
    }
    if version < 0 {
        return Err(format!(
            "fleet hub database {} has invalid schema version {version}",
            path.display()
        ));
    }
    if version != supported {
        return Ok(LazyEnsured::Legacy(version));
    }
    if !known(family) {
        return Err(format!("unknown lazy schema family: {family}"));
    }
    ownership::ensure_wal(&conn)?;
    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| error.to_string())?;
    let result = (|| -> Result<LazyEnsured, String> {
        let version = ownership::user_version(&conn)?;
        if version > supported {
            return Err(ownership::unsupported(path, version, supported));
        }
        if version < 0 {
            return Err(format!(
                "fleet hub database {} has invalid schema version {version}",
                path.display()
            ));
        }
        if version != supported {
            return Ok(LazyEnsured::Legacy(version));
        }
        let tx = ConnTx(&conn);
        let outcome = ensure(&tx, family).map_err(|error| error.to_string())?;
        validate(&conn, family)?;
        Ok(outcome)
    })();
    match result {
        Ok(LazyEnsured::Legacy(version)) => {
            let _ = conn.execute_batch("ROLLBACK");
            Ok(LazyEnsured::Legacy(version))
        }
        Ok(outcome) => {
            conn.execute_batch("COMMIT")
                .map_err(|error| error.to_string())?;
            Ok(outcome)
        }
        Err(error) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(error)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn catalog_covers_expected_families() {
        assert_eq!(
            family_names(),
            vec![
                "fleet_mcp_reports",
                "fleet_model_inventory",
                "fleet_node_projects",
                "fleet_policy_migration",
                "fleet_project_boards",
                "fleet_skills_review",
                "fleet_t3_observations",
                "work_edges",
            ]
        );
        for family in family_names() {
            assert!(known(family));
            let spec = &contract().families[family];
            assert!(!spec.statements.is_empty(), "{family}");
            assert!(!spec.objects.is_empty(), "{family}");
        }
        assert!(!known("missing_family"));
    }

    #[test]
    fn ensure_refuses_newer_schema_inside_a_transaction() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE t(x); PRAGMA user_version=52")
            .unwrap();
        let error = ensure(&ConnTx(&conn), "work_edges").unwrap_err();
        assert!(matches!(error, EnsureError::NewerSchema(_)), "{error:?}");
        assert_eq!(current_version(&ConnTx(&conn)).unwrap(), 52);
    }

    #[test]
    fn ensure_refuses_unmanaged_pre_v51_schema() {
        let conn = Connection::open_in_memory().unwrap();
        conn.execute_batch("CREATE TABLE t(x); PRAGMA user_version=50")
            .unwrap();
        let error = ensure(&ConnTx(&conn), "work_edges").unwrap_err();
        assert!(
            matches!(error, EnsureError::UnsupportedSchema(50)),
            "{error:?}"
        );
    }

    #[test]
    fn ensure_rejects_unknown_family() {
        let conn = Connection::open_in_memory().unwrap();
        let error = ensure(&ConnTx(&conn), "no_such_family").unwrap_err();
        assert!(matches!(error, EnsureError::UnknownFamily(_)), "{error:?}");
    }
}
