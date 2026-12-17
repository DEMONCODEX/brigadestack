//! Rust-owned historical pre-v51 migrations.
//!
//! Mirrors Python's `fleet_hub._apply_schema` in exact order using the DDL and
//! constants captured in `schema/migrate-v51.json` (lockstep-checked against
//! Python by `engines/hub/schema/lockstep.py`) together with the shared
//! additive repair and claim validation helpers in `schema::repair`.
//!
//! Callers run `migrate_legacy` inside an active `BEGIN IMMEDIATE` transaction;
//! any error leaves the transaction for the caller to `ROLLBACK`, so a failed
//! migration never commits partial DDL or data mutations.
use base64::Engine as _;
use rusqlite::{Connection, OptionalExtension, params, types::Value};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use std::collections::HashSet;
use std::sync::OnceLock;

const CONTRACT: &str = include_str!("../../schema/migrate-v51.json");

#[derive(Deserialize)]
struct Contract {
    events_schema: String,
    events_additive_columns: Vec<[String; 2]>,
    claims_schema: String,
    claims_additive_columns: Vec<[String; 2]>,
    claim_fences_schema: String,
    claim_retired_schema: String,
    claim_retired_indexes: Vec<String>,
    max_claim_targets: i64,
    core_tables_and_indexes: Vec<String>,
    cloud_provider_aliases: Vec<[String; 2]>,
    model_policy_schema: String,
    core_lease_indexes: Vec<String>,
    grokbot_schema: String,
    grokbot_job_additive_columns: Vec<[String; 2]>,
    grokbot_operation_additive_columns: Vec<[String; 2]>,
    run_preference_schema: String,
    run_preference_additive_columns: Vec<String>,
    sessions_schema: String,
    sessions_additive_columns: Vec<String>,
    additive_indexes: Vec<String>,
    model_roster: ModelRosterContract,
    worklore: WorkloreContract,
    worklore_campaigns_statements: Vec<String>,
    policy: PolicyContract,
    routing_statements: Vec<String>,
    telemetry_additive_columns: Vec<[String; 2]>,
    delegation_statements: Vec<String>,
    enrollment_statements: Vec<String>,
    messages: MessagesContract,
    audit_statements: Vec<String>,
    admin_stats: AdminStatsContract,
    actions: ActionsContract,
    ci_statements: Vec<String>,
    findings_statements: Vec<String>,
}

#[derive(Deserialize)]
struct ModelRosterContract {
    roster_columns: Vec<[String; 2]>,
    schemas: Vec<String>,
    lease_linkage_columns: Vec<[String; 2]>,
    permanent_retired_families: Vec<[String; 2]>,
    permanent_retired_reason: String,
    consumers: Vec<String>,
}

#[derive(Deserialize)]
struct WorkloreContract {
    reconcile_version: i64,
    schema_statements: Vec<String>,
    index_statements: Vec<String>,
    import_link_types: Vec<String>,
    adapter_import_key_retention: i64,
    owner_import_key_retention: i64,
    adapter_sync_event_retention: i64,
    adapter_sync_event_types: Vec<String>,
}

#[derive(Deserialize)]
struct PolicyContract {
    statements: Vec<String>,
    revision_columns: String,
    policy_schema: String,
    empty_document_json: String,
    empty_document_digest: String,
}

#[derive(Deserialize)]
struct MessagesContract {
    table_schema: String,
    principal_schema: String,
    sends_schema: String,
    indexes: Vec<String>,
    grants_schema: String,
    sender_daily_window_seconds: i64,
}

#[derive(Deserialize)]
struct AdminStatsContract {
    snapshots_statements: Vec<String>,
    weeks_schema: String,
}

#[derive(Deserialize)]
struct ActionsContract {
    pre_column_statements: Vec<String>,
    post_column_statements: Vec<String>,
}

fn contract() -> &'static Contract {
    static VALUE: OnceLock<Contract> = OnceLock::new();
    VALUE.get_or_init(|| serde_json::from_str(CONTRACT).expect("migrate-v51.json is valid JSON"))
}

fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>, String> {
    let escaped = table.replace('"', "\"\"");
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info(\"{escaped}\")"))
        .map_err(|e| e.to_string())?;
    let mut columns = HashSet::new();
    for name in stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| e.to_string())?
    {
        columns.insert(name.map_err(|e| e.to_string())?);
    }
    Ok(columns)
}

fn table_pk_columns(conn: &Connection, table: &str) -> Result<HashSet<String>, String> {
    let escaped = table.replace('"', "\"\"");
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info(\"{escaped}\")"))
        .map_err(|e| e.to_string())?;
    let mut pk = HashSet::new();
    for row in stmt
        .query_map([], |row| {
            Ok((row.get::<_, String>(1)?, row.get::<_, i64>(5)?))
        })
        .map_err(|e| e.to_string())?
    {
        let (name, pk_idx) = row.map_err(|e| e.to_string())?;
        if pk_idx != 0 {
            pk.insert(name);
        }
    }
    Ok(pk)
}

fn master_exists_nocase(conn: &Connection, name: &str) -> Result<bool, String> {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE name = ? COLLATE NOCASE",
        [name],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .map(|row| row.is_some())
    .map_err(|e| e.to_string())
}

fn table_exists(conn: &Connection, name: &str) -> Result<bool, String> {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type = 'table' AND name = ?",
        [name],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .map(|row| row.is_some())
    .map_err(|e| e.to_string())
}

fn exec_all(conn: &Connection, statements: &[String], context: &str) -> Result<(), String> {
    for sql in statements {
        conn.execute_batch(sql)
            .map_err(|e| format!("{context}: {e}"))?;
    }
    Ok(())
}

/// Migrate a pre-v51 hub database in place to canonical v51 structure and data
/// semantics. Must be called inside an active `BEGIN IMMEDIATE` transaction.
pub(crate) fn migrate_legacy(conn: &Connection, clock: Option<&str>) -> Result<(), String> {
    let c = contract();
    let now_us = crate::wire::epoch_us(clock);
    let now_iso = crate::wire::iso_us(now_us);
    let now_epoch = (now_us as f64) / 1_000_000.0;

    // 1. events table + additive columns
    conn.execute_batch(&c.events_schema)
        .map_err(|e| format!("events schema: {e}"))?;
    let event_cols = table_columns(conn, "events")?;
    for [col, kind] in &c.events_additive_columns {
        if !event_cols.contains(col) {
            conn.execute_batch(&format!("ALTER TABLE events ADD COLUMN {col} {kind}"))
                .map_err(|e| format!("events.{col}: {e}"))?;
        }
    }

    // 2. claims table migration
    let mut claims_cols = table_columns(conn, "claims")?;
    if !claims_cols.is_empty() && !claims_cols.contains("holder_token") {
        conn.execute_batch("DROP TABLE claims")
            .map_err(|e| format!("drop legacy claims: {e}"))?;
        claims_cols.clear();
    }
    conn.execute_batch(&c.claims_schema)
        .map_err(|e| format!("claims schema: {e}"))?;
    if !claims_cols.is_empty() {
        for [col, kind] in &c.claims_additive_columns {
            if !claims_cols.contains(col) {
                conn.execute_batch(&format!("ALTER TABLE claims ADD COLUMN {col} {kind}"))
                    .map_err(|e| format!("claims.{col}: {e}"))?;
            }
        }
    }

    // 3. claim fences & retired-holder fences
    migrate_claim_fences(conn, c, now_epoch)?;

    // 4. core tables & indexes
    exec_all(conn, &c.core_tables_and_indexes, "core schema")?;

    // 5. cloud provider alias canonicalization
    for [alias, canonical] in &c.cloud_provider_aliases {
        conn.execute(
            "UPDATE cloud_leases SET provider = ? WHERE provider = ?",
            params![canonical, alias],
        )
        .map_err(|e| format!("canonicalize cloud_leases ({alias}): {e}"))?;
        let canonical_exists: Option<i64> = conn
            .query_row(
                "SELECT 1 FROM cloud_provider_state WHERE provider = ?",
                [canonical],
                |row| row.get(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if canonical_exists.is_none() {
            conn.execute(
                "UPDATE cloud_provider_state SET provider = ? WHERE provider = ?",
                params![canonical, alias],
            )
            .map_err(|e| format!("canonicalize cloud_provider_state ({alias}): {e}"))?;
        } else {
            conn.execute(
                "DELETE FROM cloud_provider_state WHERE provider = ?",
                [alias],
            )
            .map_err(|e| format!("delete alias cloud_provider_state ({alias}): {e}"))?;
        }
    }

    // 6. model_policy v8 PK recreation + schema + core lease indexes
    let mp_pk = table_pk_columns(conn, "model_policy")?;
    if !mp_pk.is_empty() && (mp_pk.len() != 1 || !mp_pk.contains("seat")) {
        conn.execute_batch(
            "CREATE TABLE _model_policy_new (\
                seat TEXT NOT NULL PRIMARY KEY,\
                provider TEXT NOT NULL,\
                model TEXT NOT NULL,\
                enabled INTEGER NOT NULL,\
                limit_count INTEGER,\
                notes TEXT,\
                updated_at TEXT NOT NULL\
             );\
             INSERT INTO _model_policy_new (seat, provider, model, enabled, limit_count, notes, updated_at) \
             SELECT seat, provider, model, enabled, limit_count, notes, updated_at \
             FROM model_policy WHERE seat IS NOT NULL;\
             DROP TABLE model_policy;\
             ALTER TABLE _model_policy_new RENAME TO model_policy;",
        )
        .map_err(|e| format!("recreate model_policy: {e}"))?;
    }
    conn.execute_batch(&c.model_policy_schema)
        .map_err(|e| format!("model_policy schema: {e}"))?;
    exec_all(conn, &c.core_lease_indexes, "core lease indexes")?;

    // 7. grokbot schema + additive columns
    conn.execute_batch(&c.grokbot_schema)
        .map_err(|e| format!("grokbot schema: {e}"))?;
    let job_cols = table_columns(conn, "grokbot_jobs")?;
    for [col, kind] in &c.grokbot_job_additive_columns {
        if !job_cols.contains(col) {
            conn.execute_batch(&format!("ALTER TABLE grokbot_jobs ADD COLUMN {col} {kind}"))
                .map_err(|e| format!("grokbot_jobs.{col}: {e}"))?;
        }
    }
    let op_cols = table_columns(conn, "grokbot_operations")?;
    for [col, kind] in &c.grokbot_operation_additive_columns {
        if !op_cols.contains(col) {
            conn.execute_batch(&format!(
                "ALTER TABLE grokbot_operations ADD COLUMN {col} {kind}"
            ))
            .map_err(|e| format!("grokbot_operations.{col}: {e}"))?;
        }
    }

    // 8. run_preference schema + chef->orchestrator rename + additive columns
    conn.execute_batch(&c.run_preference_schema)
        .map_err(|e| format!("run_preference schema: {e}"))?;
    let mut pref_cols = table_columns(conn, "run_preference")?;
    if pref_cols.contains("chef") && !pref_cols.contains("orchestrator") {
        conn.execute_batch("ALTER TABLE run_preference RENAME COLUMN chef TO orchestrator")
            .map_err(|e| format!("run_preference rename chef: {e}"))?;
        pref_cols.remove("chef");
        pref_cols.insert("orchestrator".to_owned());
    }
    for col in &c.run_preference_additive_columns {
        if !pref_cols.contains(col) {
            conn.execute_batch(&format!("ALTER TABLE run_preference ADD COLUMN {col} TEXT"))
                .map_err(|e| format!("run_preference.{col}: {e}"))?;
        }
    }

    // 9. interactive_sessions + additive columns + additive indexes
    conn.execute_batch(&c.sessions_schema)
        .map_err(|e| format!("sessions schema: {e}"))?;
    let sess_cols = table_columns(conn, "interactive_sessions")?;
    for col in &c.sessions_additive_columns {
        if !sess_cols.contains(col) {
            conn.execute_batch(&format!(
                "ALTER TABLE interactive_sessions ADD COLUMN {col} TEXT"
            ))
            .map_err(|e| format!("interactive_sessions.{col}: {e}"))?;
        }
    }
    exec_all(conn, &c.additive_indexes, "additive indexes")?;

    // 10. model_roster
    migrate_model_roster(conn, &c.model_roster, &now_iso)?;

    // 11. worklore_store
    migrate_worklore(conn, &c.worklore)?;

    // 12. worklore_campaigns
    exec_all(
        conn,
        &c.worklore_campaigns_statements,
        "worklore_campaigns schema",
    )?;

    // 13. fleet_hub_policy
    migrate_policy(conn, &c.policy, &now_iso)?;

    // 14. fleet_quota + fleet_hub_routing + telemetry additive columns
    exec_all(conn, &c.routing_statements, "routing/quota schema")?;
    let quota_meta_exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM fleet_quota_meta WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if quota_meta_exists.is_none() {
        conn.execute(
            "INSERT INTO fleet_quota_meta (singleton, version, updated_at) VALUES (1, 0, ?)",
            [&now_iso],
        )
        .map_err(|e| format!("seed fleet_quota_meta: {e}"))?;
    }
    let telemetry_cols = table_columns(conn, "fleet_machine_telemetry")?;
    for [col, kind] in &c.telemetry_additive_columns {
        if !telemetry_cols.contains(col) {
            conn.execute_batch(&format!(
                "ALTER TABLE fleet_machine_telemetry ADD COLUMN {col} {kind}"
            ))
            .map_err(|e| format!("fleet_machine_telemetry.{col}: {e}"))?;
        }
    }

    // 15. fleet_policy_delegation
    exec_all(conn, &c.delegation_statements, "delegation schema")?;

    // 16. fleet_hub_enrollment
    exec_all(conn, &c.enrollment_statements, "enrollment schema")?;

    // 17. fleet_hub_messages + fleet_hub_message_grants (prune_messages=False at startup)
    migrate_messages(conn, &c.messages, now_us)?;

    // 18. fleet_hub_audit
    exec_all(conn, &c.audit_statements, "audit schema")?;

    // 19-20. questions & paging are ensured together with step 25 via repair::missing_additive,
    // after admin_stats, actions, ci, findings tables are in place.
    // 21. fleet_admin_stats (prune=False at startup)
    exec_all(
        conn,
        &c.admin_stats.snapshots_statements,
        "admin_stats snapshots schema",
    )?;
    let new_history = !master_exists_nocase(conn, "admin_stats_weeks")?;
    conn.execute_batch(&c.admin_stats.weeks_schema)
        .map_err(|e| format!("admin_stats_weeks schema: {e}"))?;
    if new_history {
        let has_snapshots: Option<i64> = conn
            .query_row("SELECT 1 FROM admin_stats_snapshots LIMIT 1", [], |row| {
                row.get(0)
            })
            .optional()
            .map_err(|e| e.to_string())?;
        if has_snapshots.is_some() {
            return Err(
                "legacy admin_stats_snapshots has rows without admin_stats_weeks; \
                 run once with --engine python to backfill weekly history"
                    .into(),
            );
        }
    }

    // 22. fleet_hub_actions
    exec_all(
        conn,
        &c.actions.pre_column_statements,
        "actions pre-column schema",
    )?;
    let action_cols = table_columns(conn, "agent_actions")?;
    if !action_cols.contains("destination_thread") {
        conn.execute_batch("ALTER TABLE agent_actions ADD COLUMN destination_thread TEXT")
            .map_err(|e| format!("agent_actions.destination_thread: {e}"))?;
    }
    exec_all(
        conn,
        &c.actions.post_column_statements,
        "actions post-column schema",
    )?;

    // 23. fleet_ci_schema
    exec_all(conn, &c.ci_statements, "ci schema")?;

    // 24. fleet_hub_findings
    exec_all(conn, &c.findings_statements, "findings schema")?;

    // 25. questions, paging, message_keys, identity, status_projection (+ backfills),
    // and any remaining additive columns/indexes via the lockstep repair contract
    for ddl in super::repair::missing_additive(conn)? {
        conn.execute_batch(&ddl)
            .map_err(|e| format!("legacy migration additive repair: {e}"))?;
    }

    // 26. fleet_hub_events (+ producer backfill)
    super::repair::ensure_events(conn)?;

    Ok(())
}

fn migrate_claim_fences(conn: &Connection, c: &Contract, now_epoch: f64) -> Result<(), String> {
    if master_exists_nocase(conn, "claim_fences")? {
        super::repair::validate_fences(conn)?;
    } else {
        let mut stmt = conn
            .prepare(&format!(
                "SELECT target FROM claims ORDER BY target LIMIT {}",
                c.max_claim_targets + 1
            ))
            .map_err(|e| e.to_string())?;
        let targets: Vec<String> = stmt
            .query_map([], |row| row.get(0))
            .map_err(|e| e.to_string())?
            .collect::<rusqlite::Result<_>>()
            .map_err(|e| e.to_string())?;
        if targets.len() as i64 > c.max_claim_targets {
            return Err("claim generation fence capacity exceeded during migration".into());
        }
        conn.execute_batch(&c.claim_fences_schema)
            .map_err(|e| format!("claim_fences schema: {e}"))?;
        for target in targets {
            conn.execute(
                "INSERT INTO claim_fences (target, generation) VALUES (?, 1)",
                [target],
            )
            .map_err(|e| format!("seed claim_fences: {e}"))?;
        }
    }

    let legacy_retired = if master_exists_nocase(conn, "claim_retired_holders")? {
        let cols = table_columns(conn, "claim_retired_holders")?;
        let legacy = !cols.contains("retired_at");
        super::repair::validate_retired(conn, legacy)?;
        if legacy {
            conn.execute_batch(
                "ALTER TABLE claim_retired_holders RENAME TO claim_retired_holders_v33",
            )
            .map_err(|e| format!("rename claim_retired_holders: {e}"))?;
            conn.execute_batch(&c.claim_retired_schema)
                .map_err(|e| format!("claim_retired_holders schema: {e}"))?;
            conn.execute(
                "INSERT INTO claim_retired_holders \
                 SELECT target, owner_node, holder_token, generation, ? FROM claim_retired_holders_v33",
                [now_epoch],
            )
            .map_err(|e| format!("copy claim_retired_holders: {e}"))?;
            conn.execute_batch("DROP TABLE claim_retired_holders_v33")
                .map_err(|e| format!("drop claim_retired_holders_v33: {e}"))?;
        }
        legacy
    } else {
        conn.execute_batch(&c.claim_retired_schema)
            .map_err(|e| format!("claim_retired_holders schema: {e}"))?;
        true
    };
    if legacy_retired {
        exec_all(conn, &c.claim_retired_indexes, "claim_retired indexes")?;
    }
    super::repair::validate_retired(conn, false)
}

fn migrate_model_roster(
    conn: &Connection,
    mr: &ModelRosterContract,
    now_iso: &str,
) -> Result<(), String> {
    let mp_cols = table_columns(conn, "model_policy")?;
    if !mp_cols.is_empty() {
        for [name, def] in &mr.roster_columns {
            if !mp_cols.contains(name) {
                conn.execute_batch(&format!("ALTER TABLE model_policy ADD COLUMN {def}"))
                    .map_err(|e| format!("model_policy.{name}: {e}"))?;
            }
        }
    }
    exec_all(conn, &mr.schemas, "model_roster schema")?;
    let lease_cols = table_columns(conn, "model_leases")?;
    if !lease_cols.is_empty() {
        for [name, def] in &mr.lease_linkage_columns {
            if !lease_cols.contains(name) {
                conn.execute_batch(&format!("ALTER TABLE model_leases ADD COLUMN {def}"))
                    .map_err(|e| format!("model_leases.{name}: {e}"))?;
            }
        }
    }
    let meta_exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM model_roster_meta WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if meta_exists.is_none() {
        conn.execute(
            "INSERT INTO model_roster_meta (singleton, revision, updated_at, updated_by) \
             VALUES (1, 1, ?, 'schema-v15')",
            [now_iso],
        )
        .map_err(|e| format!("seed model_roster_meta: {e}"))?;
    }
    let policy_migration_activated = if table_exists(conn, "fleet_policy_migration")? {
        conn.query_row(
            "SELECT activated FROM fleet_policy_migration WHERE singleton = 1",
            [],
            |row| row.get::<_, i64>(0),
        )
        .optional()
        .map_err(|e| e.to_string())?
            == Some(1)
    } else {
        false
    };
    if !policy_migration_activated {
        for [provider, family] in &mr.permanent_retired_families {
            conn.execute(
                "INSERT OR IGNORE INTO retired_models \
                 (provider, family, match_kind, permanent, reason_code, created_at) \
                 VALUES (?, ?, 'family-prefix', 1, ?, ?)",
                params![provider, family, &mr.permanent_retired_reason, now_iso],
            )
            .map_err(|e| format!("seed retired_models: {e}"))?;
        }
        for consumer in &mr.consumers {
            conn.execute(
                "INSERT OR IGNORE INTO model_consumer_defaults (consumer, seat, updated_at) \
                 VALUES (?, '', ?)",
                params![consumer, now_iso],
            )
            .map_err(|e| format!("seed model_consumer_defaults: {e}"))?;
        }
    }
    Ok(())
}

fn migrate_worklore(conn: &Connection, wl: &WorkloreContract) -> Result<(), String> {
    let reconciled = if table_exists(conn, "work_schema_meta")? {
        conn.query_row(
            "SELECT value FROM work_schema_meta WHERE key = 'reconciled_version'",
            [],
            |row| row.get::<_, String>(0),
        )
        .optional()
        .map_err(|e| e.to_string())?
        .and_then(|raw| raw.parse::<i64>().ok())
        .unwrap_or(0)
    } else {
        0
    };
    exec_all(conn, &wl.schema_statements, "worklore schema")?;

    let mut import_cols = table_columns(conn, "work_import_keys")?;
    if !import_cols.contains("unchanged") {
        conn.execute_batch(
            "ALTER TABLE work_import_keys ADD COLUMN unchanged INTEGER NOT NULL DEFAULT 0",
        )
        .map_err(|e| format!("work_import_keys.unchanged: {e}"))?;
        import_cols.insert("unchanged".to_owned());
    }
    if !import_cols.contains("owner_node") {
        conn.execute_batch("ALTER TABLE work_import_keys ADD COLUMN owner_node TEXT")
            .map_err(|e| format!("work_import_keys.owner_node: {e}"))?;
        conn.execute_batch(
            "UPDATE work_import_keys SET owner_node = \
             (SELECT cursors.owner_node FROM work_sync_cursors cursors \
              WHERE cursors.adapter_id = work_import_keys.adapter_id) \
             WHERE owner_node IS NULL",
        )
        .map_err(|e| format!("backfill work_import_keys.owner_node: {e}"))?;
        import_cols.insert("owner_node".to_owned());
    }

    let event_cols = table_columns(conn, "work_events")?;
    if !event_cols.contains("seq") {
        conn.execute_batch("ALTER TABLE work_events ADD COLUMN seq INTEGER NOT NULL DEFAULT 0")
            .map_err(|e| format!("work_events.seq: {e}"))?;
        conn.execute_batch("UPDATE work_events SET seq = rowid")
            .map_err(|e| format!("backfill work_events.seq: {e}"))?;
    }

    let mut link_cols = table_columns(conn, "work_links")?;
    if !link_cols.contains("adapter_id") {
        conn.execute_batch("ALTER TABLE work_links ADD COLUMN adapter_id TEXT")
            .map_err(|e| format!("work_links.adapter_id: {e}"))?;
        conn.execute_batch("ALTER TABLE work_links ADD COLUMN owner_node TEXT")
            .map_err(|e| format!("work_links.owner_node: {e}"))?;
        backfill_work_link_owners(conn, &wl.import_link_types)?;
        link_cols.insert("adapter_id".to_owned());
    }
    if !link_cols.contains("source_version") {
        conn.execute_batch("ALTER TABLE work_links ADD COLUMN source_version TEXT")
            .map_err(|e| format!("work_links.source_version: {e}"))?;
    }

    if !import_cols.contains("refused") {
        conn.execute_batch(
            "ALTER TABLE work_import_keys ADD COLUMN refused INTEGER NOT NULL DEFAULT 0",
        )
        .map_err(|e| format!("work_import_keys.refused: {e}"))?;
    }

    exec_all(conn, &wl.index_statements, "worklore indexes")?;

    if reconciled < wl.reconcile_version {
        let mut stmt = conn
            .prepare(
                "SELECT work_id, link_type, external_key, external_updated_at FROM work_links \
                 WHERE source_version IS NULL AND adapter_id IS NOT NULL \
                 AND external_updated_at IS NOT NULL",
            )
            .map_err(|e| e.to_string())?;
        let rows: Vec<(String, String, String, String)> = stmt
            .query_map([], |row| {
                Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
            })
            .map_err(|e| e.to_string())?
            .collect::<rusqlite::Result<_>>()
            .map_err(|e| e.to_string())?;
        for (work_id, link_type, external_key, external_updated_at) in rows {
            if is_valid_iso_datetime(&external_updated_at) {
                conn.execute(
                    "UPDATE work_links SET source_version = ? \
                     WHERE work_id = ? AND link_type = ? AND external_key = ?",
                    params![external_updated_at, work_id, link_type, external_key],
                )
                .map_err(|e| format!("backfill work_links.source_version: {e}"))?;
            }
        }
        conn.execute(
            "INSERT INTO work_schema_meta (key, value) VALUES ('reconciled_version', ?) \
             ON CONFLICT(key) DO UPDATE SET value = excluded.value",
            [wl.reconcile_version.to_string()],
        )
        .map_err(|e| format!("upsert work_schema_meta: {e}"))?;
    }

    prune_work_import_keys_to_quota(
        conn,
        wl.adapter_import_key_retention,
        wl.owner_import_key_retention,
    )?;
    prune_work_adapter_events_to_quota(
        conn,
        &wl.adapter_sync_event_types,
        wl.adapter_sync_event_retention,
    )?;
    Ok(())
}

fn backfill_work_link_owners(
    conn: &Connection,
    import_link_types: &[String],
) -> Result<(), String> {
    let allowed: HashSet<&str> = import_link_types.iter().map(String::as_str).collect();
    let mut stmt = conn
        .prepare("SELECT work_id, detail_json, node_id FROM work_events ORDER BY seq ASC")
        .map_err(|e| e.to_string())?;
    let rows: Vec<(String, Option<String>, Option<String>)> = stmt
        .query_map([], |row| Ok((row.get(0)?, row.get(1)?, row.get(2)?)))
        .map_err(|e| e.to_string())?
        .collect::<rusqlite::Result<_>>()
        .map_err(|e| e.to_string())?;
    let mut claimed: HashSet<(String, String, String)> = HashSet::new();
    for (work_id, detail_json, node_id) in rows {
        let Ok(serde_json::Value::Object(detail)) =
            serde_json::from_str::<serde_json::Value>(detail_json.as_deref().unwrap_or("{}"))
        else {
            continue;
        };
        let Some(external_key) = detail.get("external_key").and_then(|v| v.as_str()) else {
            continue;
        };
        let Some(adapter_id) = detail
            .get("adapter_id")
            .and_then(|v| v.as_str())
            .filter(|s| !s.is_empty())
        else {
            continue;
        };
        let Some(link_type) = detail
            .get("link_type")
            .and_then(|v| v.as_str())
            .filter(|s| allowed.contains(s))
        else {
            continue;
        };
        let claim = (
            work_id.clone(),
            link_type.to_owned(),
            external_key.to_owned(),
        );
        if !claimed.insert(claim) {
            continue;
        }
        conn.execute(
            "UPDATE work_links SET adapter_id = ?, owner_node = ? \
             WHERE work_id = ? AND link_type = ? AND external_key = ?",
            params![adapter_id, node_id, work_id, link_type, external_key],
        )
        .map_err(|e| format!("backfill work_links owner: {e}"))?;
    }
    Ok(())
}

fn prune_work_import_keys_to_quota(
    conn: &Connection,
    adapter_keep: i64,
    owner_keep: i64,
) -> Result<(), String> {
    for (column, keep) in [("adapter_id", adapter_keep), ("owner_node", owner_keep)] {
        let mut stmt = conn
            .prepare(&format!(
                "SELECT {column} FROM work_import_keys GROUP BY {column} HAVING COUNT(*) > ?"
            ))
            .map_err(|e| e.to_string())?;
        let keys: Vec<Option<String>> = stmt
            .query_map([keep], |row| row.get(0))
            .map_err(|e| e.to_string())?
            .collect::<rusqlite::Result<_>>()
            .map_err(|e| e.to_string())?;
        for key in keys {
            match key {
                None => {
                    conn.execute(
                        &format!(
                            "DELETE FROM work_import_keys WHERE {column} IS NULL AND rowid NOT IN (\
                             SELECT rowid FROM work_import_keys WHERE {column} IS NULL \
                             ORDER BY received_at DESC, rowid DESC LIMIT ?)"
                        ),
                        [keep],
                    )
                    .map_err(|e| format!("prune work_import_keys ({column} NULL): {e}"))?;
                }
                Some(val) => {
                    conn.execute(
                        &format!(
                            "DELETE FROM work_import_keys WHERE {column} = ? AND rowid NOT IN (\
                             SELECT rowid FROM work_import_keys WHERE {column} = ? \
                             ORDER BY received_at DESC, rowid DESC LIMIT ?)"
                        ),
                        params![val, val, keep],
                    )
                    .map_err(|e| format!("prune work_import_keys ({column}): {e}"))?;
                }
            }
        }
    }
    Ok(())
}

fn prune_work_adapter_events_to_quota(
    conn: &Connection,
    event_types: &[String],
    keep: i64,
) -> Result<(), String> {
    if event_types.is_empty() {
        return Ok(());
    }
    let placeholders = vec!["?"; event_types.len()].join(", ");
    let query = format!(
        "SELECT work_id FROM work_events WHERE actor_type = 'adapter' \
         AND event_type IN ({placeholders}) GROUP BY work_id HAVING COUNT(*) > ?"
    );
    let mut query_params: Vec<Value> = event_types.iter().cloned().map(Value::Text).collect();
    query_params.push(Value::Integer(keep));
    let mut stmt = conn.prepare(&query).map_err(|e| e.to_string())?;
    let work_ids: Vec<String> = stmt
        .query_map(rusqlite::params_from_iter(query_params), |row| row.get(0))
        .map_err(|e| e.to_string())?
        .collect::<rusqlite::Result<_>>()
        .map_err(|e| e.to_string())?;
    let scope =
        format!("work_id = ? AND actor_type = 'adapter' AND event_type IN ({placeholders})");
    let delete_sql = format!(
        "DELETE FROM work_events WHERE {scope} AND seq NOT IN (\
         SELECT seq FROM work_events WHERE {scope} ORDER BY seq DESC LIMIT ?)"
    );
    for work_id in work_ids {
        let mut del_params: Vec<Value> = Vec::with_capacity(event_types.len() * 2 + 3);
        del_params.push(Value::Text(work_id.clone()));
        del_params.extend(event_types.iter().cloned().map(Value::Text));
        del_params.push(Value::Text(work_id));
        del_params.extend(event_types.iter().cloned().map(Value::Text));
        del_params.push(Value::Integer(keep));
        conn.execute(&delete_sql, rusqlite::params_from_iter(del_params))
            .map_err(|e| format!("prune work_events: {e}"))?;
    }
    Ok(())
}

fn migrate_policy(conn: &Connection, p: &PolicyContract, now_iso: &str) -> Result<(), String> {
    exec_all(conn, &p.statements, "policy schema")?;
    let meta_exists: Option<i64> = conn
        .query_row(
            "SELECT 1 FROM fleet_policy_meta WHERE singleton = 1",
            [],
            |row| row.get(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if meta_exists.is_none() {
        conn.execute(
            &format!(
                "INSERT OR IGNORE INTO fleet_policy_revisions ({}) \
                 VALUES (1, ?, ?, ?, 'schema', 'initial empty policy', ?, NULL)",
                p.revision_columns
            ),
            params![
                &p.policy_schema,
                &p.empty_document_digest,
                &p.empty_document_json,
                now_iso
            ],
        )
        .map_err(|e| format!("seed fleet_policy_revisions: {e}"))?;
        conn.execute(
            "INSERT INTO fleet_policy_meta (singleton, current_revision, updated_at, updated_by) \
             VALUES (1, 1, ?, 'schema')",
            [now_iso],
        )
        .map_err(|e| format!("seed fleet_policy_meta: {e}"))?;
    }
    Ok(())
}

fn migrate_messages(conn: &Connection, m: &MessagesContract, now_us: i64) -> Result<(), String> {
    conn.execute_batch(&m.table_schema)
        .map_err(|e| format!("fleet_messages schema: {e}"))?;
    let cols = table_columns(conn, "fleet_messages")?;
    for col in ["client_id", "payload_hash", "received_at"] {
        if !cols.contains(col) {
            conn.execute_batch(&format!("ALTER TABLE fleet_messages ADD COLUMN {col} TEXT"))
                .map_err(|e| format!("fleet_messages.{col}: {e}"))?;
        }
    }
    for col in [
        "sender_label",
        "thread",
        "kind",
        "envelope",
        "content_state",
    ] {
        if !cols.contains(col) {
            conn.execute_batch(&format!("ALTER TABLE fleet_messages ADD COLUMN {col} TEXT"))
                .map_err(|e| format!("fleet_messages.{col}: {e}"))?;
        }
    }
    if !cols.contains("envelope_bytes") {
        conn.execute_batch("ALTER TABLE fleet_messages ADD COLUMN envelope_bytes INTEGER")
            .map_err(|e| format!("fleet_messages.envelope_bytes: {e}"))?;
    }
    if !cols.contains("sealed_reply_to") {
        conn.execute_batch("ALTER TABLE fleet_messages ADD COLUMN sealed_reply_to INTEGER")
            .map_err(|e| format!("fleet_messages.sealed_reply_to: {e}"))?;
    }
    if !cols.contains("is_reply") {
        conn.execute_batch(
            "ALTER TABLE fleet_messages ADD COLUMN is_reply INTEGER NOT NULL DEFAULT 0",
        )
        .map_err(|e| format!("fleet_messages.is_reply: {e}"))?;
        conn.execute_batch(
            "UPDATE fleet_messages SET is_reply = 1 \
             WHERE reply_to IS NOT NULL OR sealed_reply_to IS NOT NULL",
        )
        .map_err(|e| format!("backfill fleet_messages.is_reply: {e}"))?;
    }
    conn.execute_batch(
        "UPDATE fleet_messages SET sealed_reply_to = reply_to \
         WHERE envelope IS NOT NULL AND sealed_reply_to IS NULL AND reply_to IS NOT NULL",
    )
    .map_err(|e| format!("backfill fleet_messages.sealed_reply_to: {e}"))?;
    conn.execute_batch(
        "UPDATE fleet_messages SET client_id = 'legacy-' || id WHERE client_id IS NULL",
    )
    .map_err(|e| format!("backfill fleet_messages.client_id: {e}"))?;
    conn.execute_batch(
        "UPDATE fleet_messages SET received_at = created_at WHERE received_at IS NULL",
    )
    .map_err(|e| format!("backfill fleet_messages.received_at: {e}"))?;

    // Backfill payload_hash matching Python json.dumps([...], ensure_ascii=False)
    let missing_hashes: Vec<(i64, Vec<Value>)> = {
        let mut stmt = conn
            .prepare(
                "SELECT id, recipient, subject, body, reference, priority, reply_to \
                 FROM fleet_messages WHERE payload_hash IS NULL",
            )
            .map_err(|e| e.to_string())?;
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                vec![
                    row.get::<_, Value>(1)?,
                    row.get::<_, Value>(2)?,
                    row.get::<_, Value>(3)?,
                    row.get::<_, Value>(4)?,
                    row.get::<_, Value>(5)?,
                    row.get::<_, Value>(6)?,
                ],
            ))
        })
        .map_err(|e| e.to_string())?
        .collect::<rusqlite::Result<_>>()
        .map_err(|e| e.to_string())?
    };
    for (id, fields) in missing_hashes {
        let digest = payload_digest(&fields);
        conn.execute(
            "UPDATE fleet_messages SET payload_hash = ? WHERE id = ?",
            params![digest, id],
        )
        .map_err(|e| format!("backfill fleet_messages.payload_hash: {e}"))?;
    }

    // Principals
    conn.execute_batch(&m.principal_schema)
        .map_err(|e| format!("fleet_message_principals schema: {e}"))?;
    let mut p_cols = table_columns(conn, "fleet_message_principals")?;
    if !p_cols.contains("role") {
        conn.execute_batch(
            "ALTER TABLE fleet_message_principals ADD COLUMN role TEXT NOT NULL DEFAULT 'agent'",
        )
        .map_err(|e| format!("fleet_message_principals.role: {e}"))?;
        p_cols.insert("role".to_owned());
    }
    if !p_cols.contains("person") {
        conn.execute_batch("ALTER TABLE fleet_message_principals ADD COLUMN person TEXT")
            .map_err(|e| format!("fleet_message_principals.person: {e}"))?;
        p_cols.insert("person".to_owned());
    }
    if !p_cols.contains("enrollment_id") {
        conn.execute_batch("ALTER TABLE fleet_message_principals ADD COLUMN enrollment_id TEXT")
            .map_err(|e| format!("fleet_message_principals.enrollment_id: {e}"))?;
        p_cols.insert("enrollment_id".to_owned());
    }
    if !p_cols.contains("authorization_enrollment_epoch") {
        conn.execute_batch(
            "ALTER TABLE fleet_message_principals ADD COLUMN authorization_enrollment_epoch TEXT",
        )
        .map_err(|e| format!("fleet_message_principals.authorization_enrollment_epoch: {e}"))?;
        p_cols.insert("authorization_enrollment_epoch".to_owned());
    }
    let grant_select = if p_cols.contains("grant_epoch") {
        "grant_epoch"
    } else {
        "NULL"
    };
    type PrincipalEpochRow = (String, Option<String>, Option<String>, Option<String>);
    let need_auth_epoch: Vec<PrincipalEpochRow> = {
        let mut stmt = conn
            .prepare(&format!(
                "SELECT name, enrollment_id, token_hash, {grant_select} \
                 FROM fleet_message_principals WHERE authorization_enrollment_epoch IS NULL"
            ))
            .map_err(|e| e.to_string())?;
        stmt.query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .map_err(|e| e.to_string())?
        .collect::<rusqlite::Result<_>>()
        .map_err(|e| e.to_string())?
    };
    for (name, enrollment_id, token_hash, grant_epoch) in need_auth_epoch {
        let epoch = fresh_epoch(&[
            enrollment_id.as_deref(),
            token_hash.as_deref(),
            grant_epoch.as_deref(),
        ])?;
        conn.execute(
            "UPDATE fleet_message_principals SET authorization_enrollment_epoch = ? WHERE name = ?",
            params![epoch, name],
        )
        .map_err(|e| format!("backfill authorization_enrollment_epoch: {e}"))?;
    }

    // fleet_message_sends + backfill
    conn.execute_batch(&m.sends_schema)
        .map_err(|e| format!("fleet_message_sends schema: {e}"))?;
    let send_cutoff = crate::wire::iso_us(now_us - m.sender_daily_window_seconds * 1_000_000);
    conn.execute(
        "INSERT OR IGNORE INTO fleet_message_sends (sender, client_id, received_at) \
         SELECT m.sender, m.client_id, m.received_at FROM fleet_messages AS m \
         WHERE m.received_at IS NOT NULL AND m.received_at >= ? AND NOT EXISTS (\
             SELECT 1 FROM fleet_message_sends AS s \
             WHERE s.sender = m.sender AND s.client_id = m.client_id)",
        [&send_cutoff],
    )
    .map_err(|e| format!("backfill fleet_message_sends: {e}"))?;

    // Message indexes
    exec_all(conn, &m.indexes, "fleet_messages indexes")?;

    // fleet_message_send_grants + grant_epoch
    conn.execute_batch(&m.grants_schema)
        .map_err(|e| format!("fleet_message_send_grants schema: {e}"))?;
    let p_cols_after = table_columns(conn, "fleet_message_principals")?;
    if !p_cols_after.contains("grant_epoch") {
        conn.execute_batch("ALTER TABLE fleet_message_principals ADD COLUMN grant_epoch TEXT")
            .map_err(|e| format!("fleet_message_principals.grant_epoch: {e}"))?;
    }
    let need_grant_epoch: Vec<PrincipalEpochRow> = {
        let mut stmt = conn
            .prepare(
                "SELECT name, authorization_enrollment_epoch, enrollment_id, token_hash \
                 FROM fleet_message_principals WHERE grant_epoch IS NULL",
            )
            .map_err(|e| e.to_string())?;
        stmt.query_map([], |row| {
            Ok((row.get(0)?, row.get(1)?, row.get(2)?, row.get(3)?))
        })
        .map_err(|e| e.to_string())?
        .collect::<rusqlite::Result<_>>()
        .map_err(|e| e.to_string())?
    };
    for (name, auth_epoch, enrollment_id, token_hash) in need_grant_epoch {
        let epoch = fresh_epoch(&[
            auth_epoch.as_deref(),
            enrollment_id.as_deref(),
            token_hash.as_deref(),
        ])?;
        conn.execute(
            "UPDATE fleet_message_principals SET grant_epoch = ? WHERE name = ?",
            params![epoch, name],
        )
        .map_err(|e| format!("backfill grant_epoch: {e}"))?;
    }
    Ok(())
}

fn fresh_epoch(existing: &[Option<&str>]) -> Result<String, String> {
    loop {
        let mut bytes = [0u8; 24];
        crate::platform::random_bytes(&mut bytes)
            .map_err(|e| format!("generate principal epoch: {e}"))?;
        let candidate = base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes);
        if !existing.contains(&Some(candidate.as_str())) {
            return Ok(candidate);
        }
    }
}

/// SHA-256 of Python's `json.dumps(list(fields), ensure_ascii=False).encode()`.
fn payload_digest(fields: &[Value]) -> String {
    let mut out = String::from("[");
    for (i, value) in fields.iter().enumerate() {
        if i > 0 {
            out.push_str(", ");
        }
        match value {
            Value::Null => out.push_str("null"),
            Value::Integer(n) => out.push_str(&n.to_string()),
            Value::Real(f) => out.push_str(&f.to_string()),
            Value::Text(s) => push_python_json_str(&mut out, s),
            Value::Blob(_) => out.push_str("null"),
        }
    }
    out.push(']');
    let hash = Sha256::digest(out.as_bytes());
    let mut hex = String::with_capacity(64);
    for byte in hash {
        use std::fmt::Write as _;
        let _ = write!(&mut hex, "{byte:02x}");
    }
    hex
}

fn push_python_json_str(out: &mut String, s: &str) {
    out.push('"');
    for ch in s.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\u{08}' => out.push_str("\\b"),
            '\u{0c}' => out.push_str("\\f"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            c if (c as u32) < 0x20 => {
                use std::fmt::Write as _;
                let _ = write!(out, "\\u{:04x}", c as u32);
            }
            c => out.push(c),
        }
    }
    out.push('"');
}

/// Match Python `worklore_validate.as_datetime` acceptance for ISO-8601 timestamps.
fn is_valid_iso_datetime(s: &str) -> bool {
    let s = s.strip_suffix('Z').unwrap_or(s);
    let bytes = s.as_bytes();
    if bytes.len() < 10 {
        return false;
    }
    let parse_u32 =
        |slice: &[u8]| -> Option<u32> { std::str::from_utf8(slice).ok()?.parse::<u32>().ok() };
    if bytes[4] != b'-' || bytes[7] != b'-' {
        return false;
    }
    let (Some(year), Some(month), Some(day)) = (
        parse_u32(&bytes[0..4]),
        parse_u32(&bytes[5..7]),
        parse_u32(&bytes[8..10]),
    ) else {
        return false;
    };
    if !(1..=9999).contains(&year) || !(1..=12).contains(&month) || !(1..=31).contains(&day) {
        return false;
    }
    let max_day = match month {
        1 | 3 | 5 | 7 | 8 | 10 | 12 => 31,
        4 | 6 | 9 | 11 => 30,
        2 => {
            if (year % 4 == 0 && year % 100 != 0) || year % 400 == 0 {
                29
            } else {
                28
            }
        }
        _ => return false,
    };
    if day > max_day {
        return false;
    }
    if bytes.len() == 10 {
        return true;
    }
    if !matches!(bytes[10], b'T' | b't' | b' ') {
        return false;
    }
    let rest = &bytes[11..];
    if rest.len() < 5 || rest[2] != b':' {
        return false;
    }
    let (Some(hour), Some(min)) = (parse_u32(&rest[0..2]), parse_u32(&rest[3..5])) else {
        return false;
    };
    if hour > 23 || min > 59 {
        return false;
    }
    let mut idx = 5;
    if idx < rest.len() && rest[idx] == b':' {
        if rest.len() < idx + 3 {
            return false;
        }
        let Some(sec) = parse_u32(&rest[idx + 1..idx + 3]) else {
            return false;
        };
        if sec > 59 {
            return false;
        }
        idx += 3;
        if idx < rest.len() && rest[idx] == b'.' {
            idx += 1;
            let start = idx;
            while idx < rest.len() && rest[idx].is_ascii_digit() {
                idx += 1;
            }
            if idx == start {
                return false;
            }
        }
    }
    if idx == rest.len() {
        return true;
    }
    if !matches!(rest[idx], b'+' | b'-') {
        return false;
    }
    let tz = &rest[idx + 1..];
    if tz.len() == 5 && tz[2] == b':' {
        let (Some(th), Some(tm)) = (parse_u32(&tz[0..2]), parse_u32(&tz[3..5])) else {
            return false;
        };
        return th < 24 && tm < 60;
    }
    if tz.len() == 4 {
        let (Some(th), Some(tm)) = (parse_u32(&tz[0..2]), parse_u32(&tz[2..4])) else {
            return false;
        };
        return th < 24 && tm < 60;
    }
    false
}
