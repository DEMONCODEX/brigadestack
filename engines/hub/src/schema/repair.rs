//! Rust mirror of Python's same-version v51 additive schema repairs.
//!
//! `repair-v51.json` is generated from Python's schema modules by
//! `lockstep.py --capture-repair`, so the DDL and ordering have one source.
//! This module applies the same read-only inspection and repair list that
//! `fleet_hub._init_schema` uses for a current v51 database, runs
//! `fleet_hub_events.ensure_schema` (including the producer backfill), and
//! validates claim fencing rows like `fleet_hub_claims.validate_schema`.
use rusqlite::{Connection, OptionalExtension, params};
use serde::Deserialize;
use serde_json::Value;
use std::collections::{HashMap, HashSet};
use std::sync::OnceLock;

const CONTRACT_JSON: &str = include_str!("../../schema/repair-v51.json");

#[derive(Deserialize)]
struct Contract {
    additive_columns: Vec<Column>,
    additive_indexes: Vec<Index>,
    reply_backfills: Vec<ReplyBackfill>,
    sealed_acked_index: Index,
    schema_objects: Vec<Object>,
    status_projection: StatusProjection,
    questions: Questions,
    paging: Paging,
    message_keys: ObjectGroup,
    identity: ObjectGroup,
    events: Events,
    claims: Claims,
}

#[derive(Deserialize)]
struct Column {
    table: String,
    column: String,
    ddl: String,
}

#[derive(Deserialize)]
struct Index {
    name: String,
    ddl: String,
}

#[derive(Deserialize)]
struct ReplyBackfill {
    column: String,
    sql: String,
}

#[derive(Deserialize)]
struct Object {
    kind: String,
    name: String,
    ddl: String,
}

#[derive(Deserialize)]
struct NamedObject {
    name: String,
    ddl: String,
}

#[derive(Deserialize)]
struct StatusProjection {
    legacy_active_index: String,
    objects: Vec<Object>,
    backfill: Vec<String>,
}

#[derive(Deserialize)]
struct Questions {
    objects: Vec<NamedObject>,
    additive_columns: Vec<NamedObject>,
    legacy_filter: String,
    legacy_update: String,
    trigger_name: String,
    trigger_ddl: String,
}

#[derive(Deserialize)]
struct Paging {
    objects: Vec<Object>,
    visibility_prefix: String,
    visible_update: String,
    last_access_column: String,
    last_access_alter: String,
    last_access_backfill: String,
}

#[derive(Deserialize)]
struct ObjectGroup {
    objects: Vec<Object>,
}

#[derive(Deserialize)]
struct Events {
    schema: Vec<String>,
    producer_column: String,
    producer_column_ddl: String,
    generation_column: String,
    generation_column_ddl: String,
    producer_index_ddl: String,
    message_created: String,
}

#[derive(Deserialize)]
struct Claims {
    max_claim_targets: i64,
    max_retired_holders: i64,
    max_generation: i64,
    fence_schema: String,
    retired_schema: String,
    retired_legacy_schema: String,
    retired_indexes: Vec<String>,
}

fn contract() -> &'static Contract {
    static CACHE: OnceLock<Contract> = OnceLock::new();
    CACHE.get_or_init(|| {
        serde_json::from_str(CONTRACT_JSON).expect("repair-v51.json is valid generated JSON")
    })
}

fn existing_objects(
    conn: &Connection,
) -> Result<HashMap<(String, String), Option<String>>, String> {
    let mut stmt = conn
        .prepare("SELECT type,name,sql FROM sqlite_schema")
        .map_err(|e| e.to_string())?;
    let rows = stmt
        .query_map([], |row| {
            Ok((
                (row.get::<_, String>(0)?, row.get::<_, String>(1)?),
                row.get::<_, Option<String>>(2)?,
            ))
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<HashMap<_, _>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(rows)
}

fn object_exists(conn: &Connection, kind: &str, name: &str) -> Result<bool, String> {
    conn.query_row(
        "SELECT 1 FROM sqlite_master WHERE type=? AND name=? LIMIT 1",
        params![kind, name],
        |row| row.get::<_, i64>(0),
    )
    .optional()
    .map(|row| row.is_some())
    .map_err(|e| e.to_string())
}

fn quote_identifier(name: &str) -> String {
    format!("\"{}\"", name.replace('"', "\"\""))
}

fn table_columns(conn: &Connection, table: &str) -> Result<HashSet<String>, String> {
    let mut stmt = conn
        .prepare(&format!("PRAGMA table_info({})", quote_identifier(table)))
        .map_err(|e| e.to_string())?;
    let columns = stmt
        .query_map([], |row| row.get::<_, String>(1))
        .map_err(|e| e.to_string())?
        .collect::<Result<HashSet<_>, _>>()
        .map_err(|e| e.to_string())?;
    Ok(columns)
}

fn normalized_trigger(sql: &str) -> String {
    let tokens: Vec<&str> = sql.split_whitespace().collect();
    let mut kept = Vec::with_capacity(tokens.len());
    let mut i = 0;
    while i < tokens.len() {
        if i + 2 < tokens.len()
            && tokens[i].eq_ignore_ascii_case("IF")
            && tokens[i + 1].eq_ignore_ascii_case("NOT")
            && tokens[i + 2].eq_ignore_ascii_case("EXISTS")
        {
            i += 3;
            continue;
        }
        kept.push(tokens[i]);
        i += 1;
    }
    kept.join(" ").trim_end_matches(';').to_owned()
}

/// The DDL and data statements Python `_missing_additive_columns` returns for
/// a current v51 database, in the same order. Read-only.
pub fn missing_additive(conn: &Connection) -> Result<Vec<String>, String> {
    let contract = contract();
    let existing = existing_objects(conn)?;
    let mut missing = Vec::new();

    let absent: Vec<&Object> = contract
        .schema_objects
        .iter()
        .filter(|object| !existing.contains_key(&(object.kind.clone(), object.name.clone())))
        .collect();
    for object in &absent {
        if object.kind == "table" {
            missing.push(object.ddl.clone());
        }
    }
    let created: HashSet<&str> = absent
        .iter()
        .filter(|object| object.kind == "table")
        .map(|object| object.name.as_str())
        .collect();
    for column in &contract.additive_columns {
        if created.contains(column.table.as_str()) {
            continue;
        }
        if !table_columns(conn, &column.table)?.contains(&column.column) {
            missing.push(column.ddl.clone());
        }
    }
    let message_columns = table_columns(conn, "fleet_messages")?;
    for backfill in &contract.reply_backfills {
        if !message_columns.contains(&backfill.column) {
            missing.push(backfill.sql.clone());
        }
    }
    for object in &absent {
        if object.kind == "index" {
            missing.push(object.ddl.clone());
        }
    }

    let projection = &contract.status_projection;
    if existing.contains_key(&("index".into(), projection.legacy_active_index.clone())) {
        missing.push(format!(
            "DROP INDEX IF EXISTS {}",
            projection.legacy_active_index
        ));
    }
    let mut absent_projection = Vec::new();
    for object in &projection.objects {
        let key = (object.kind.clone(), object.name.clone());
        match existing.get(&key) {
            None => absent_projection.push((object.kind.as_str(), object.ddl.as_str())),
            Some(sql)
                if object.kind == "trigger" && sql.as_deref() != Some(object.ddl.as_str()) =>
            {
                missing.push(format!("DROP TRIGGER {}", object.name));
                absent_projection.push((object.kind.as_str(), object.ddl.as_str()));
            }
            _ => {}
        }
    }
    for (_, ddl) in &absent_projection {
        missing.push((*ddl).to_owned());
    }
    if absent_projection.iter().any(|(kind, _)| *kind != "index") {
        missing.extend(projection.backfill.iter().cloned());
    }

    for index in &contract.additive_indexes {
        if !object_exists(conn, "index", &index.name)? {
            missing.push(index.ddl.clone());
        }
    }
    if !existing.contains_key(&("index".into(), contract.sealed_acked_index.name.clone())) {
        missing.push(contract.sealed_acked_index.ddl.clone());
    }

    let questions = &contract.questions;
    let mut names = HashSet::new();
    {
        let mut stmt = conn
            .prepare("SELECT name FROM sqlite_master WHERE name LIKE 'fleet_questions%'")
            .map_err(|e| e.to_string())?;
        for name in stmt
            .query_map([], |row| row.get::<_, String>(0))
            .map_err(|e| e.to_string())?
        {
            names.insert(name.map_err(|e| e.to_string())?);
        }
    }
    let mut repairs: Vec<String> = questions
        .objects
        .iter()
        .filter(|object| !names.contains(&object.name))
        .map(|object| object.ddl.clone())
        .collect();
    if names.contains("fleet_questions") {
        let columns = table_columns(conn, "fleet_questions")?;
        for column in &questions.additive_columns {
            if !columns.contains(&column.name) {
                repairs.insert(0, column.ddl.clone());
            }
        }
        let legacy = conn
            .query_row(
                &format!(
                    "SELECT 1 FROM fleet_messages WHERE {} LIMIT 1",
                    questions.legacy_filter
                ),
                [],
                |row| row.get::<_, i64>(0),
            )
            .optional()
            .map_err(|e| e.to_string())?;
        if legacy.is_some() {
            repairs.push(questions.legacy_update.clone());
        }
    }
    let trigger: Option<Option<String>> = conn
        .query_row(
            "SELECT sql FROM sqlite_master WHERE name=?",
            [&questions.trigger_name],
            |row| row.get::<_, Option<String>>(0),
        )
        .optional()
        .map_err(|e| e.to_string())?;
    if let Some(sql) = trigger {
        if normalized_trigger(sql.as_deref().unwrap_or(""))
            != normalized_trigger(&questions.trigger_ddl)
        {
            repairs.push(format!("DROP TRIGGER {}", questions.trigger_name));
            repairs.push(questions.trigger_ddl.clone());
        }
    }
    missing.extend(repairs);

    let paging = &contract.paging;
    let mut paging_missing = Vec::new();
    for object in &paging.objects {
        if !object_exists(conn, &object.kind, &object.name)? {
            paging_missing.push(object.ddl.clone());
        }
    }
    let mut repaired = false;
    for object in &paging.objects {
        if object.kind == "trigger" && object.name.starts_with(&paging.visibility_prefix) {
            let old: Option<Option<String>> = conn
                .query_row(
                    "SELECT sql FROM sqlite_master WHERE type='trigger' AND name=?",
                    [&object.name],
                    |row| row.get::<_, Option<String>>(0),
                )
                .optional()
                .map_err(|e| e.to_string())?;
            if let Some(old) = old {
                let expected = object.ddl.replacen("IF NOT EXISTS ", "", 1);
                if old.as_deref() != Some(expected.as_str()) {
                    paging_missing.push(format!("DROP TRIGGER {}", object.name));
                    paging_missing.push(object.ddl.clone());
                    repaired = true;
                }
            }
        }
    }
    if repaired {
        paging_missing.push(paging.visible_update.clone());
    }
    let snapshot_columns = table_columns(conn, "fleet_read_snapshots")?;
    if !snapshot_columns.is_empty() && !snapshot_columns.contains(&paging.last_access_column) {
        paging_missing.push(paging.last_access_alter.clone());
        paging_missing.push(paging.last_access_backfill.clone());
    }
    missing.extend(paging_missing);

    for group in [&contract.message_keys, &contract.identity] {
        for object in &group.objects {
            if !object_exists(conn, &object.kind, &object.name)? {
                missing.push(object.ddl.clone());
            }
        }
    }
    Ok(missing)
}

/// Python `fleet_hub_events.ensure_schema`: idempotent event objects, additive
/// columns, the producer backfill for rows written before the column existed,
/// and the producer index.
pub fn ensure_events(conn: &Connection) -> Result<(), String> {
    let events = &contract().events;
    for sql in &events.schema {
        conn.execute_batch(sql)
            .map_err(|e| format!("events schema: {e}"))?;
    }
    if !table_columns(conn, "fleet_events")?.contains(&events.producer_column) {
        conn.execute_batch(&events.producer_column_ddl)
            .map_err(|e| format!("events producer column: {e}"))?;
    }
    if !table_columns(conn, "fleet_event_subscriptions")?.contains(&events.generation_column) {
        conn.execute_batch(&events.generation_column_ddl)
            .map_err(|e| format!("events generation column: {e}"))?;
    }
    backfill_producer(conn, &events.message_created)?;
    conn.execute_batch(&events.producer_index_ddl)
        .map_err(|e| format!("events producer index: {e}"))?;
    Ok(())
}

fn backfill_producer(conn: &Connection, message_created: &str) -> Result<(), String> {
    let rows = {
        let mut stmt = conn
            .prepare("SELECT seq, name, subject, data FROM fleet_events WHERE producer=''")
            .map_err(|e| e.to_string())?;
        stmt.query_map([], |row| {
            Ok((
                row.get::<_, i64>(0)?,
                row.get::<_, String>(1)?,
                row.get::<_, String>(2)?,
                row.get::<_, Option<String>>(3)?,
            ))
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?
    };
    for (seq, name, subject, data) in rows {
        let mut producer = subject;
        if name == message_created {
            if let Some(data) = data {
                if let Ok(Value::Object(object)) = serde_json::from_str::<Value>(&data) {
                    if let Some(Value::String(sender)) = object.get("sender") {
                        if !sender.is_empty() {
                            producer = sender.clone();
                        }
                    }
                }
            }
        }
        conn.execute(
            "UPDATE fleet_events SET producer=? WHERE seq=?",
            params![producer, seq],
        )
        .map_err(|e| e.to_string())?;
    }
    Ok(())
}

fn normalize_sql(sql: &str) -> String {
    sql.split_whitespace().collect::<Vec<_>>().join(" ")
}

fn validate_structure(
    conn: &Connection,
    table: &str,
    schema: &str,
    indexes: &[String],
    label: &str,
) -> Result<(), String> {
    let mut stmt = conn
        .prepare("SELECT type, sql FROM sqlite_master WHERE tbl_name = ? COLLATE NOCASE")
        .map_err(|e| e.to_string())?;
    let entries = stmt
        .query_map([table], |row| {
            Ok((row.get::<_, String>(0)?, row.get::<_, Option<String>>(1)?))
        })
        .map_err(|e| e.to_string())?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|e| e.to_string())?;
    if entries.is_empty() {
        return Err(format!("{label} storage is missing or corrupt"));
    }
    let tables: Vec<String> = entries
        .iter()
        .filter(|(kind, _)| kind == "table")
        .map(|(_, sql)| normalize_sql(sql.as_deref().unwrap_or("")))
        .collect();
    let mut others: Vec<(String, String)> = entries
        .iter()
        .filter(|(kind, sql)| kind != "table" && !(kind == "index" && sql.is_none()))
        .map(|(kind, sql)| (kind.clone(), normalize_sql(sql.as_deref().unwrap_or(""))))
        .collect();
    others.sort();
    let mut declared: Vec<(String, String)> = indexes
        .iter()
        .map(|sql| ("index".to_owned(), normalize_sql(sql)))
        .collect();
    declared.sort();
    if tables.len() != 1 || others != declared || tables[0] != normalize_sql(schema) {
        return Err(format!("{label} storage has an unsupported definition"));
    }
    Ok(())
}

fn fence_error(error: rusqlite::Error) -> String {
    let text = error.to_string();
    if text.starts_with("no such table:") || text.starts_with("no such column:") {
        "claim generation fence is missing or corrupt".into()
    } else {
        text
    }
}

fn retired_error(error: rusqlite::Error) -> String {
    let text = error.to_string();
    if text.starts_with("no such table:") || text.starts_with("no such column:") {
        "claim retired-holder fence is missing or corrupt".into()
    } else {
        text
    }
}

fn query_exists(conn: &Connection, sql: &str) -> rusqlite::Result<bool> {
    Ok(conn
        .query_row(sql, [], |row| row.get::<_, i64>(0))
        .optional()?
        .is_some())
}

pub(crate) fn validate_fences(conn: &Connection) -> Result<(), String> {
    let claims = &contract().claims;
    validate_structure(
        conn,
        "claim_fences",
        &claims.fence_schema,
        &[],
        "claim generation fence",
    )?;
    let invalid = query_exists(
        conn,
        &format!(
            "SELECT 1 FROM claim_fences WHERE typeof(generation) != 'integer' OR generation < 1 \
             OR generation > {} LIMIT 1",
            claims.max_generation
        ),
    )
    .map_err(fence_error)?;
    let missing = query_exists(
        conn,
        "SELECT 1 FROM claims c LEFT JOIN claim_fences f ON f.target = c.target \
         WHERE f.target IS NULL LIMIT 1",
    )
    .map_err(fence_error)?;
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM claim_fences", [], |row| row.get(0))
        .map_err(fence_error)?;
    if invalid || missing {
        return Err("claim generation fence is missing or corrupt".into());
    }
    if count > claims.max_claim_targets {
        return Err("claim generation fence capacity exceeded".into());
    }
    Ok(())
}

pub(crate) fn validate_retired(conn: &Connection, legacy: bool) -> Result<(), String> {
    let claims = &contract().claims;
    let schema = if legacy {
        &claims.retired_legacy_schema
    } else {
        &claims.retired_schema
    };
    let indexes = if legacy {
        &[][..]
    } else {
        &claims.retired_indexes[..]
    };
    validate_structure(
        conn,
        "claim_retired_holders",
        schema,
        indexes,
        "claim retired-holder fence",
    )?;
    let timestamp_check = if legacy {
        ""
    } else {
        " OR typeof(r.retired_at) NOT IN ('integer', 'real') OR r.retired_at < 0 \
         OR r.retired_at > 1.7976931348623157e308"
    };
    let invalid = query_exists(
        conn,
        &format!(
            "SELECT 1 FROM claim_retired_holders r LEFT JOIN claim_fences f ON f.target = r.target \
             WHERE f.target IS NULL OR typeof(r.generation) != 'integer' OR r.generation < 1 \
             OR r.generation > f.generation OR typeof(r.owner_node) != 'text' \
             OR length(r.owner_node) NOT BETWEEN 1 AND 128 OR typeof(r.holder_token) != 'text' \
             OR length(r.holder_token) NOT BETWEEN 1 AND 128{timestamp_check} LIMIT 1"
        ),
    )
    .map_err(retired_error)?;
    let count: i64 = conn
        .query_row("SELECT COUNT(*) FROM claim_retired_holders", [], |row| {
            row.get(0)
        })
        .map_err(retired_error)?;
    if invalid {
        return Err("claim retired-holder fence is missing or corrupt".into());
    }
    if count > claims.max_retired_holders {
        return Err("claim retired-holder fence capacity exceeded".into());
    }
    Ok(())
}

/// Python `fleet_hub_claims.validate_schema`: read-only integrity check of the
/// claim generation and retired-holder fences.
pub fn validate_claims(conn: &Connection) -> Result<(), String> {
    validate_fences(conn)?;
    let version: i64 = conn
        .pragma_query_value(None, "user_version", |row| row.get(0))
        .map_err(|e| e.to_string())?;
    if version < 33 {
        return Ok(());
    }
    validate_retired(conn, version == 33)
}
