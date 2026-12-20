//! Rust-owned schema readiness for fresh, pre-v51, and current-v51 hub databases.
//!
//! Fresh databases are created from the canonical DDL and default rows captured
//! from Python's fresh `init_db` (`schema/fresh-v51.sql` and
//! `schema/fresh-v51-seed.sql`, checked by `lockstep.py`). Pre-v51 databases are
//! migrated in place in one write transaction from `schema/migrate-v51.json`
//! and `schema/repair-v51.json`, then validated against `required.json` before
//! commit so any failure rolls back whole. Current v51 databases are validated
//! against the reviewed `required.json` contract and receive the same
//! same-version additive repairs as Python's `init_db`.
use rusqlite::{Connection, OpenFlags};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const FRESH_V51_SQL: &str = include_str!("../../schema/fresh-v51.sql");
pub const FRESH_V51_SEED_SQL: &str = include_str!("../../schema/fresh-v51-seed.sql");
/// The timestamp token `lockstep.py` writes into the seed file (`_NOW_SQL`).
/// Executing the file directly still yields a valid second-precision
/// timestamp, but Rust replaces the token with its own clock's Python
/// `isoformat` timestamp (see `seed_sql`), matching what Python's
/// `fleet_hub._utc_now()` seeds under the same clock -- acceptance clock file
/// included, so seeded rows carry no fraction at a whole-second clock value
/// and carry microseconds otherwise, exactly as Python would stamp them.
const SEED_NOW_SQL: &str = "strftime('%Y-%m-%dT%H:%M:%S+00:00', 'now')";
pub(crate) const BUSY_TIMEOUT: Duration = Duration::from_millis(30_000);

/// The seed script with every seeded timestamp stamped from `clock` (the
/// `--test-clock-file` path, if any) instead of SQLite's wall-clock `'now'`.
fn seed_sql(clock: Option<&str>) -> String {
    let stamp = crate::wire::iso_us(crate::wire::epoch_us(clock)).replace('\'', "''");
    FRESH_V51_SEED_SQL.replace(SEED_NOW_SQL, &format!("'{stamp}'"))
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Ensured {
    /// Rust created the canonical v51 schema in a new or empty database.
    Created,
    /// The database already held a contract-valid v51 schema.
    Current,
    /// Rust applied same-version v51 additive repairs in one write transaction.
    Repaired,
    /// Rust migrated a pre-v51 database to canonical v51 in one write transaction.
    Migrated(i64),
}

/// Ensure schema readiness for `path`.
///
/// A missing, empty, or schema-less database gets the canonical v51 schema,
/// WAL mode, and `user_version=51` in one write transaction. A pre-v51 database
/// is migrated in place to canonical v51 in one write transaction and validated
/// before commit. A v51 database is validated against the reviewed contract and
/// switched to WAL if needed. A newer database is refused. `clock` is the
/// acceptance clock file (`--test-clock-file`), when configured: fresh seeding
/// and migration timestamps stamp from that clock, as Python's `init_db` does
/// under `hub_clock.py`, instead of the wall clock.
pub fn ensure(path: &Path, clock: Option<&str>) -> Result<Ensured, String> {
    // Follow the same audit route as `ensure_open`; never touch the configured
    // path when the read-only audit redirects database access elsewhere.
    let target = crate::schema::audit::routed(path);
    secure_storage(&target)?;
    let outcome = ensure_open(path, clock)?;
    // SQLite creates `-wal` and `-shm` while opening; secure those too.
    secure_storage(&target)?;
    Ok(outcome)
}

fn ensure_open(path: &Path, clock: Option<&str>) -> Result<Ensured, String> {
    let flags = OpenFlags::SQLITE_OPEN_READ_WRITE
        | OpenFlags::SQLITE_OPEN_CREATE
        | OpenFlags::SQLITE_OPEN_NO_MUTEX;
    let conn = crate::schema::audit::open_bootstrap(path, flags)
        .map_err(|error| format!("fleet hub database {}: {error}", path.display()))?;
    conn.busy_timeout(BUSY_TIMEOUT)
        .map_err(|error| error.to_string())?;
    let supported = super::supported_version();
    let version = user_version(&conn)?;
    if version > supported {
        return Err(unsupported(path, version, supported));
    }
    if version < 0 {
        return Err(format!(
            "fleet hub database {} has invalid schema version {version}",
            path.display()
        ));
    }
    if version == supported {
        return ensure_current(&conn, path, supported, clock);
    }
    // Fresh or pre-v51 database: WAL is a file-level mode and cannot change
    // inside the transaction that creates or migrates the schema.
    ensure_wal(&conn)?;
    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| error.to_string())?;
    let result = create_or_migrate(&conn, path, supported, clock);
    match result {
        Ok(outcome) => {
            if matches!(
                outcome,
                Ensured::Created | Ensured::Repaired | Ensured::Migrated(_)
            ) {
                conn.execute_batch("COMMIT")
                    .map_err(|error| error.to_string())?;
            } else {
                let _ = conn.execute_batch("ROLLBACK");
            }
            Ok(outcome)
        }
        Err(error) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(error)
        }
    }
}

/// Current v51 path: validate claims, inspect additive repairs read-only, and
/// only take the write lock when a repair is needed. The fast path stays
/// read-only apart from ensuring WAL, matching Python's no-DDL fast path.
fn ensure_current(
    conn: &Connection,
    path: &Path,
    supported: i64,
    clock: Option<&str>,
) -> Result<Ensured, String> {
    super::repair::validate_claims(conn)?;
    let missing = super::repair::missing_additive(conn)?;
    if missing.is_empty() {
        super::check(conn)?;
        ensure_wal(conn)?;
        return Ok(Ensured::Current);
    }
    ensure_wal(conn)?;
    conn.execute_batch("BEGIN IMMEDIATE")
        .map_err(|error| error.to_string())?;
    let result = repair_current(conn, path, supported, clock);
    match result {
        Ok(outcome) => {
            if matches!(
                outcome,
                Ensured::Created | Ensured::Repaired | Ensured::Migrated(_)
            ) {
                conn.execute_batch("COMMIT")
                    .map_err(|error| error.to_string())?;
            } else {
                let _ = conn.execute_batch("ROLLBACK");
            }
            Ok(outcome)
        }
        Err(error) => {
            let _ = conn.execute_batch("ROLLBACK");
            Err(error)
        }
    }
}

fn repair_current(
    conn: &Connection,
    path: &Path,
    supported: i64,
    clock: Option<&str>,
) -> Result<Ensured, String> {
    // Re-check under the write lock: another process may have finished first.
    let version = user_version(conn)?;
    if version > supported {
        return Err(unsupported(path, version, supported));
    }
    if version < 0 {
        return Err(format!(
            "fleet hub database {} has invalid schema version {version}",
            path.display()
        ));
    }
    if version != supported {
        return create_or_migrate(conn, path, supported, clock);
    }
    let missing = super::repair::missing_additive(conn)?;
    if missing.is_empty() {
        super::repair::validate_claims(conn)?;
        super::check(conn)?;
        return Ok(Ensured::Current);
    }
    for ddl in missing {
        conn.execute_batch(&ddl)
            .map_err(|error| format!("same-version v51 schema repair: {error}"))?;
    }
    super::repair::ensure_events(conn)?;
    super::repair::validate_claims(conn)?;
    super::check(conn)?;
    Ok(Ensured::Repaired)
}

fn create_or_migrate(
    conn: &Connection,
    path: &Path,
    supported: i64,
    clock: Option<&str>,
) -> Result<Ensured, String> {
    // Re-check under the write lock: another process may have finished first.
    let version = user_version(conn)?;
    if version > supported {
        return Err(unsupported(path, version, supported));
    }
    if version < 0 {
        return Err(format!(
            "fleet hub database {} has invalid schema version {version}",
            path.display()
        ));
    }
    if version == supported {
        let missing = super::repair::missing_additive(conn)?;
        if missing.is_empty() {
            super::repair::validate_claims(conn)?;
            super::check(conn)?;
            return Ok(Ensured::Current);
        }
        for ddl in missing {
            conn.execute_batch(&ddl)
                .map_err(|error| format!("same-version v51 schema repair: {error}"))?;
        }
        super::repair::ensure_events(conn)?;
        super::repair::validate_claims(conn)?;
        super::check(conn)?;
        return Ok(Ensured::Repaired);
    }
    if version == 0 && schema_objects(conn)? == 0 {
        conn.execute_batch(FRESH_V51_SQL)
            .map_err(|error| format!("fresh v51 schema: {error}"))?;
        conn.execute_batch(&seed_sql(clock))
            .map_err(|error| format!("fresh v51 schema defaults: {error}"))?;
        conn.pragma_update(None, "user_version", supported)
            .map_err(|error| error.to_string())?;
        // Validate before committing so a damaged canonical script rolls back whole.
        super::check(conn)?;
        return Ok(Ensured::Created);
    }
    super::migrate::migrate_legacy(conn, clock)?;
    conn.pragma_update(None, "user_version", supported)
        .map_err(|error| error.to_string())?;
    super::repair::validate_claims(conn)?;
    // Validate before committing so any unsupported/corrupt schema rolls back whole.
    super::check(conn)?;
    Ok(Ensured::Migrated(version))
}

pub(crate) fn user_version(conn: &Connection) -> Result<i64, String> {
    conn.pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|error| error.to_string())
}

fn schema_objects(conn: &Connection) -> Result<i64, String> {
    conn.query_row(
        "SELECT COUNT(*) FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%' \
         AND type IN ('table','index','trigger','view')",
        [],
        |row| row.get(0),
    )
    .map_err(|error| error.to_string())
}

pub(crate) fn unsupported(path: &Path, version: i64, supported: i64) -> String {
    format!(
        "{}: fleet hub database {} has schema version {version}; this brigade supports {supported}",
        super::NEWER_SCHEMA,
        path.display()
    )
}

pub(crate) fn ensure_wal(conn: &Connection) -> Result<(), String> {
    let current: String = conn
        .pragma_query_value(None, "journal_mode", |row| row.get(0))
        .map_err(|error| error.to_string())?;
    if current.eq_ignore_ascii_case("wal") {
        return Ok(());
    }
    let mode: String = conn
        .query_row("PRAGMA journal_mode=WAL", [], |row| row.get(0))
        .map_err(|error| error.to_string())?;
    if mode.eq_ignore_ascii_case("wal") {
        Ok(())
    } else {
        Err(format!(
            "fleet hub database could not switch to WAL (journal mode {mode})"
        ))
    }
}

/// Match Python's `_secure_hub_database_storage`: private parent when created,
/// regular database/sidecar files, and mode 0600 for the database files.
pub(crate) fn secure_storage(path: &Path) -> Result<(), String> {
    if path.file_name().is_none() {
        return Err(format!(
            "fleet hub database path has no file name: {}",
            path.display()
        ));
    }
    let parent = path
        .parent()
        .filter(|parent| !parent.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    if !parent.exists() {
        create_private_dir(parent)?;
    }
    let parent_info = std::fs::metadata(parent)
        .map_err(|error| format!("could not inspect fleet hub database directory: {error}"))?;
    if !parent_info.is_dir() {
        return Err("fleet hub database parent must be a directory".into());
    }
    for suffix in ["", "-wal", "-shm", "-journal"] {
        let mut name = path.as_os_str().to_os_string();
        name.push(suffix);
        let candidate = PathBuf::from(name);
        let creating = suffix.is_empty();
        secure_file(&candidate, creating)?;
    }
    Ok(())
}

#[cfg(unix)]
fn create_private_dir(parent: &Path) -> Result<(), String> {
    use std::os::unix::fs::{DirBuilderExt, PermissionsExt};
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true).mode(0o700);
    builder
        .create(parent)
        .map_err(|error| format!("could not secure fleet hub database directory: {error}"))?;
    std::fs::set_permissions(parent, std::fs::Permissions::from_mode(0o700))
        .map_err(|error| format!("could not secure fleet hub database directory: {error}"))
}

#[cfg(not(unix))]
fn create_private_dir(parent: &Path) -> Result<(), String> {
    std::fs::create_dir_all(parent)
        .map_err(|error| format!("could not secure fleet hub database directory: {error}"))
}

fn secure_file(path: &Path, create: bool) -> Result<(), String> {
    match std::fs::symlink_metadata(path) {
        Ok(info) => secure_existing(path, &info),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound && create => {
            let mut options = std::fs::OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            match options.open(path) {
                Ok(_) => Ok(()),
                Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
                    let info = std::fs::symlink_metadata(path).map_err(|error| {
                        format!("could not inspect fleet hub database file: {error}")
                    })?;
                    secure_existing(path, &info)
                }
                Err(error) => Err(format!("could not create fleet hub database file: {error}")),
            }
        }
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(format!(
            "could not inspect fleet hub database file: {error}"
        )),
    }
}

fn secure_existing(path: &Path, info: &std::fs::Metadata) -> Result<(), String> {
    if !info.file_type().is_file() {
        return Err("fleet hub database files must be regular files".into());
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if info.permissions().mode() & 0o777 != 0o600 {
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
                .map_err(|error| format!("could not secure fleet hub database file: {error}"))?;
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temp_path(name: &str) -> PathBuf {
        std::env::temp_dir()
            .join(format!("hub-ownership-{}-{name}", std::process::id()))
            .join("hub.db")
    }

    fn cleanup(path: &Path) {
        if let Some(parent) = path.parent() {
            let _ = std::fs::remove_dir_all(parent);
        }
    }

    fn open(path: &Path) -> Connection {
        Connection::open(path).unwrap()
    }

    fn pragma_i64(conn: &Connection, pragma: &str) -> i64 {
        conn.pragma_query_value(None, pragma, |row| row.get(0))
            .unwrap()
    }

    #[test]
    fn fresh_bootstrap_seeds_timestamps_from_the_test_clock() {
        // Python's fresh `init_db` stamps its default rows from
        // `fleet_hub._utc_now()`; under `hub_clock.py` that is the acceptance
        // clock file. Storage parity compares those rows, so Rust fresh
        // seeding must stamp from `--test-clock-file` the same way, in
        // Python `isoformat` shape: no fraction at a whole second, and
        // microseconds (`%f`) otherwise.
        for (name, clock_text, expected) in [
            ("clockwhole", "1772409600\n", "2026-03-02T00:00:00+00:00"),
            (
                "clockquarter",
                "1772409600.25\n",
                "2026-03-02T00:00:00.250000+00:00",
            ),
        ] {
            let path = temp_path(name);
            cleanup(&path);
            std::fs::create_dir_all(path.parent().unwrap()).unwrap();
            let clock = path.parent().unwrap().join("clock");
            std::fs::write(&clock, clock_text).unwrap();
            assert_eq!(
                ensure(&path, Some(clock.to_str().unwrap())).unwrap(),
                Ensured::Created
            );
            let conn = open(&path);
            let one = |sql: &str| -> String { conn.query_row(sql, [], |row| row.get(0)).unwrap() };
            for sql in [
                "SELECT updated_at FROM fleet_policy_meta WHERE singleton=1",
                "SELECT created_at FROM fleet_policy_revisions WHERE revision=1",
                "SELECT updated_at FROM fleet_quota_meta WHERE singleton=1",
                "SELECT updated_at FROM model_roster_meta WHERE singleton=1",
            ] {
                assert_eq!(one(sql), expected, "{sql}");
            }
            let many = |sql: &str| -> Vec<String> {
                let mut stmt = conn.prepare(sql).unwrap();
                stmt.query_map([], |row| row.get::<_, String>(0))
                    .unwrap()
                    .collect::<Result<_, _>>()
                    .unwrap()
            };
            assert_eq!(
                many("SELECT updated_at FROM model_consumer_defaults ORDER BY consumer"),
                [expected, expected]
            );
            assert_eq!(
                many("SELECT created_at FROM retired_models ORDER BY family"),
                [expected, expected]
            );
            drop(conn);
            cleanup(&path);
        }
    }

    #[test]
    fn fresh_bootstrap_creates_canonical_v51_wal_and_reopens_idempotently() {
        let path = temp_path("fresh");
        cleanup(&path);
        assert_eq!(ensure(&path, None).unwrap(), Ensured::Created);
        {
            let conn = open(&path);
            assert_eq!(pragma_i64(&conn, "user_version"), 51);
            let journal: String = conn
                .pragma_query_value(None, "journal_mode", |row| row.get(0))
                .unwrap();
            assert_eq!(journal, "wal");
            super::super::check(&conn).unwrap();
            // Fresh Python objects include the optional v51 roster, local gates,
            // and latest-status projection.
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name IN \
                     ('fleet_master_roster_revisions','ci_local_gates','fleet_latest_status')",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 3);
            // Fresh init_db also seeds default policy, quota, roster and work rows.
            for (table, expected) in [
                ("fleet_policy_meta", 1),
                ("fleet_policy_revisions", 1),
                ("fleet_quota_meta", 1),
                ("model_consumer_defaults", 2),
                ("model_roster_meta", 1),
                ("retired_models", 2),
                ("work_schema_meta", 1),
            ] {
                let rows: i64 = conn
                    .query_row(&format!("SELECT COUNT(*) FROM {table}"), [], |row| {
                        row.get(0)
                    })
                    .unwrap();
                assert_eq!(rows, expected, "{table} default rows");
            }
            let policy_revision: i64 = conn
                .query_row("SELECT revision FROM fleet_policy_revisions", [], |row| {
                    row.get(0)
                })
                .unwrap();
            assert_eq!(policy_revision, 1);
            let updated_at: String = conn
                .query_row(
                    "SELECT updated_at FROM model_roster_meta WHERE singleton=1",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert!(updated_at.ends_with("+00:00"), "{updated_at}");
            // Python fresh init_db's fleet_message_sends backfill leaves a
            // `sqlite_sequence` entry at seq 0; the captured seed reproduces
            // it so a Rust-created database dumps in the same rowid order.
            let seq: (String, i64) = conn
                .query_row(
                    "SELECT name, seq FROM sqlite_sequence WHERE name='fleet_message_sends'",
                    [],
                    |row| Ok((row.get(0)?, row.get(1)?)),
                )
                .unwrap();
            assert_eq!(seq, ("fleet_message_sends".into(), 0));
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file = std::fs::metadata(&path).unwrap();
            assert_eq!(file.permissions().mode() & 0o777, 0o600);
            let dir = std::fs::metadata(path.parent().unwrap()).unwrap();
            assert_eq!(dir.permissions().mode() & 0o777, 0o700);
        }
        let before = {
            let conn = open(&path);
            pragma_i64(&conn, "schema_version")
        };
        assert_eq!(ensure(&path, None).unwrap(), Ensured::Current);
        let after = {
            let conn = open(&path);
            pragma_i64(&conn, "schema_version")
        };
        assert_eq!(before, after, "reopen changed schema");
        cleanup(&path);
    }

    #[test]
    fn empty_existing_file_is_bootstrapped_and_secured() {
        let path = temp_path("empty");
        cleanup(&path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::File::create(&path).unwrap();
        assert_eq!(ensure(&path, None).unwrap(), Ensured::Created);
        {
            let conn = open(&path);
            assert_eq!(pragma_i64(&conn, "user_version"), 51);
            super::super::check(&conn).unwrap();
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let file = std::fs::metadata(&path).unwrap();
            assert_eq!(file.permissions().mode() & 0o777, 0o600);
        }
        cleanup(&path);
    }

    #[test]
    fn newer_schema_is_refused_with_newer_schema_message() {
        let path = temp_path("newer");
        cleanup(&path);
        ensure(&path, None).unwrap();
        {
            let conn = open(&path);
            conn.pragma_update(None, "user_version", 52_i64).unwrap();
        }
        let error = ensure(&path, None).unwrap_err();
        assert!(error.contains(super::super::NEWER_SCHEMA), "{error}");
        assert!(error.contains("schema version 52"), "{error}");
        assert!(error.contains("supports 51"), "{error}");
        let conn = open(&path);
        assert_eq!(pragma_i64(&conn, "user_version"), 52);
        cleanup(&path);
    }

    #[test]
    fn legacy_schema_is_migrated_to_current_v51() {
        let fixture = include_str!("../../schema/upgrade-fixtures/schema-45.sql");
        let path = temp_path("legacy45");
        cleanup(&path);
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        {
            let conn = open(&path);
            conn.execute_batch(fixture).unwrap();
        }
        assert_eq!(ensure(&path, None).unwrap(), Ensured::Migrated(45));
        let conn = open(&path);
        assert_eq!(pragma_i64(&conn, "user_version"), 51);
        let mode: String = conn
            .pragma_query_value(None, "journal_mode", |r| r.get(0))
            .unwrap();
        assert_eq!(mode.to_lowercase(), "wal");
        super::super::check(&conn).unwrap();
        assert_eq!(ensure(&path, None).unwrap(), Ensured::Current);
        cleanup(&path);
    }

    #[test]
    fn current_v51_repairs_additive_objects_and_validates_the_reviewed_contract() {
        let path = temp_path("contract");
        cleanup(&path);
        ensure(&path, None).unwrap();
        {
            let conn = open(&path);
            conn.execute_batch("DROP TABLE ci_local_gates").unwrap();
        }
        // Additive repair recreates an older v51 object in one transaction.
        assert_eq!(ensure(&path, None).unwrap(), Ensured::Repaired);
        {
            let conn = open(&path);
            let count: i64 = conn
                .query_row(
                    "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name='ci_local_gates'",
                    [],
                    |row| row.get(0),
                )
                .unwrap();
            assert_eq!(count, 1);
            conn.execute_batch("DROP TABLE fleet_findings").unwrap();
        }
        let error = ensure(&path, None).unwrap_err();
        assert!(error.contains("schema-changed"), "{error}");
        cleanup(&path);
    }

    #[test]
    fn current_v51_refuses_damaged_claim_fence_structures() {
        let path = temp_path("fence");
        cleanup(&path);
        ensure(&path, None).unwrap();
        {
            let conn = open(&path);
            conn.execute_batch(
                "DROP TABLE claim_fences; \
                 CREATE TABLE claim_fences (target TEXT NOT NULL PRIMARY KEY, generation INTEGER NOT NULL)",
            )
            .unwrap();
        }
        let error = ensure(&path, None).unwrap_err();
        assert!(
            error.contains("claim generation fence storage has an unsupported definition"),
            "{error}"
        );
        cleanup(&path);
    }

    #[test]
    fn restored_rollback_journal_database_is_switched_to_wal() {
        let path = temp_path("wal");
        cleanup(&path);
        ensure(&path, None).unwrap();
        {
            let conn = open(&path);
            let mode: String = conn
                .query_row("PRAGMA journal_mode=DELETE", [], |row| row.get(0))
                .unwrap();
            assert_eq!(mode, "delete");
        }
        let before = pragma_i64(&open(&path), "schema_version");
        assert_eq!(ensure(&path, None).unwrap(), Ensured::Current);
        {
            let conn = open(&path);
            let mode: String = conn
                .pragma_query_value(None, "journal_mode", |row| row.get(0))
                .unwrap();
            assert_eq!(mode, "wal");
            assert_eq!(pragma_i64(&conn, "schema_version"), before);
        }
        cleanup(&path);
    }
}
