//! Derived owner liveness for one Worklore ownership snapshot, matching
//! `worklore_liveness`. The Python module is the oracle: every missing table,
//! NULL or malformed stamp fails to `unknown` instead of raising.

use super::store::{Row, query, sql_text};
use super::{parse_datetime_with_tz, py_text};
use crate::policy::PyValue;
use rusqlite::Connection;
use rusqlite::functions::FunctionFlags;
use rusqlite::types::{Value as Sql, ValueRef};

const STALE_AFTER_SECONDS: i64 = 1800;
const CLAIM_ROW_LIMIT: i64 = 1025;
const CASEFOLD_FUNCTION: &str = "brigade_casefold";
const LIVE_SESSION_SQL: &str = "SELECT MAX(heartbeat_at) FROM interactive_sessions \
     WHERE node_id = ? AND brigade_casefold(repo_identity) = ? \
     AND state = 'active' AND expires_at > ? \
     AND NOT (coalesce(json_extract(cloud_context_json, '$.version'), 0) = 2 \
     AND coalesce(json_extract(cloud_context_json, '$.reported_state'), '') \
     IN ('completed', 'failed', 'cancelled'))";
const SESSION_SQL: &str = "SELECT state, expires_at, heartbeat_at, ended_at, \
     CASE WHEN coalesce(json_extract(cloud_context_json, '$.version'), 0) = 2 \
     AND coalesce(json_extract(cloud_context_json, '$.reported_state'), '') \
     IN ('completed', 'failed', 'cancelled') THEN 1 ELSE 0 END \
     FROM interactive_sessions \
     WHERE node_id = ? AND brigade_casefold(repo_identity) = ? \
     ORDER BY coalesce(ended_at, heartbeat_at) DESC, heartbeat_at DESC, started_at DESC, harness, session_id \
     LIMIT 1";
const TERMINAL_STATUSES: [&str; 3] = ["completed", "canceled", "archived"];
const TERMINAL_STATES: [&str; 4] = [
    "run.completed",
    "run.failed",
    "run.interrupted",
    "run.orphaned",
];
const TERMINAL_STATE_SUFFIXES: [&str; 10] = [
    ".completed",
    ".failed",
    ".interrupted",
    ".cancelled",
    ".canceled",
    ".cancel-acknowledged",
    ".timed_out",
    ".timeout",
    ".orphaned",
    ".expired",
];

#[derive(Clone, Debug, Default)]
pub struct OwnerFacts {
    pub owner_node: Option<String>,
    pub item_terminal: bool,
    pub has_live_session: bool,
    pub session_ended: bool,
    pub has_live_claim: bool,
    pub lease_expired: bool,
    pub run_terminal: bool,
    pub newest_fact_at: Option<String>,
}

/// Python `str.casefold()` for the repository and claim-target comparisons.
pub fn casefold(value: &str) -> String {
    let lowered = crate::memory::text::py_lower(value);
    let mut out = String::with_capacity(lowered.len());
    for ch in lowered.chars() {
        match ch {
            'ß' => out.push_str("ss"),
            'ſ' => out.push('s'),
            '\u{fb00}' => out.push_str("ff"),
            '\u{fb01}' => out.push_str("fi"),
            '\u{fb02}' => out.push_str("fl"),
            '\u{fb03}' => out.push_str("ffi"),
            '\u{fb04}' => out.push_str("ffl"),
            '\u{fb05}' | '\u{fb06}' => out.push_str("st"),
            '\u{03c2}' => out.push('\u{03c3}'),
            '\u{00b5}' => out.push('\u{03bc}'),
            '\u{0149}' => out.push_str("\u{02bc}n"),
            _ => out.push(ch),
        }
    }
    out
}

/// `_read`/`_read_all`: an older database without the table has no fact.
fn relaxed_query(c: &Connection, sql: &str, params: &[Sql]) -> Vec<Row> {
    query(c, sql, params).unwrap_or_default()
}

/// `_parse_stamp`: replace uppercase `Z`, parse Python 3.12 fromisoformat, and
/// accept only a timezone-aware result. Returns UTC microseconds.
pub fn parse_stamp(raw: &PyValue) -> Option<i64> {
    let text = py_text(raw)?;
    if text.is_empty() {
        return None;
    }
    let normalized = text.replace('Z', "+00:00");
    let (micros, has_tz) = parse_datetime_with_tz(&normalized)?;
    has_tz.then_some(micros)
}

fn latest_stamp(stamps: &[PyValue]) -> Option<String> {
    let mut best: Option<(i64, String)> = None;
    for raw in stamps {
        let Some(parsed) = parse_stamp(raw) else {
            continue;
        };
        let Some(text) = py_text(raw) else {
            continue;
        };
        if best
            .as_ref()
            .is_none_or(|(best_time, _)| parsed > *best_time)
        {
            best = Some((parsed, text.to_string()));
        }
    }
    best.map(|(_, text)| text)
}

fn deadline_lapsed(deadline: Option<&PyValue>, now_micros: i64) -> bool {
    let Some(text) = deadline.and_then(py_text) else {
        return false;
    };
    let Some((stamp, has_tz)) = parse_datetime_with_tz(text) else {
        return false;
    };
    has_tz && stamp <= now_micros
}

fn item_terminal(c: &Connection, work_id: &str) -> bool {
    let rows = relaxed_query(
        c,
        "SELECT status FROM work_items WHERE work_id = ?",
        &[sql_text(work_id)],
    );
    let Some(row) = rows.first() else {
        return false;
    };
    row[0]
        .as_str()
        .is_some_and(|status| TERMINAL_STATUSES.contains(&status))
}

fn repo_identity(snapshot: &PyValue) -> Option<String> {
    if !matches!(snapshot, PyValue::Object(_)) {
        return None;
    }
    for key in ["repo_identity", "campaign_repo"] {
        if let Some(value) = snapshot.get(key).and_then(py_text) {
            if !value.is_empty() {
                return Some(value.to_string());
            }
        }
    }
    None
}

fn names_repo(target: &PyValue, repo: &str) -> bool {
    let Some(target) = py_text(target) else {
        return false;
    };
    if target.is_empty() {
        return false;
    }
    let without_issue = target.split_once('#').map_or(target, |(before, _)| before);
    let base = without_issue
        .split_once('@')
        .map_or(without_issue, |(before, _)| before);
    !base.is_empty() && casefold(base) == casefold(repo)
}

fn ended_after(ended_at: &PyValue, ownership_updated: Option<&PyValue>) -> bool {
    let Some(ended) = parse_stamp(ended_at) else {
        return false;
    };
    let Some(updated) = ownership_updated.and_then(parse_stamp) else {
        return false;
    };
    ended > updated
}

/// Register Python `str.casefold()` for SQL, matching
/// `worklore_liveness._register_casefold`.
fn register_casefold(c: &Connection) {
    let _ = c.create_scalar_function(
        CASEFOLD_FUNCTION,
        1,
        FunctionFlags::SQLITE_UTF8 | FunctionFlags::SQLITE_DETERMINISTIC,
        |ctx| {
            let text = match ctx.get_raw(0) {
                ValueRef::Null => String::new(),
                ValueRef::Text(bytes) => String::from_utf8_lossy(bytes).into_owned(),
                ValueRef::Integer(value) => value.to_string(),
                ValueRef::Real(value) => crate::wire::py_float(value),
                ValueRef::Blob(bytes) => format!("b'{}'", String::from_utf8_lossy(bytes)),
            };
            Ok(casefold(&text))
        },
    );
}

fn session_facts(
    c: &Connection,
    owner_node: &str,
    repo: &str,
    now_epoch: f64,
    ownership_updated: Option<&PyValue>,
) -> (bool, bool, Vec<PyValue>) {
    register_casefold(c);
    let repo_fold = casefold(repo);
    let live_rows = relaxed_query(
        c,
        LIVE_SESSION_SQL,
        &[
            sql_text(owner_node),
            sql_text(&repo_fold),
            Sql::Real(now_epoch),
        ],
    );
    if let Some(heartbeat) = live_rows
        .first()
        .and_then(|row| row.first())
        .filter(|value| !matches!(value, PyValue::Null))
    {
        return (true, false, vec![heartbeat.clone()]);
    }
    let rows = relaxed_query(
        c,
        SESSION_SQL,
        &[sql_text(owner_node), sql_text(&repo_fold)],
    );
    let Some(row) = rows.first() else {
        return (false, false, Vec::new());
    };
    let state = py_text(&row[0]).unwrap_or("");
    let ended = state == "ended" && ended_after(&row[3], ownership_updated);
    let stamps = if ended {
        vec![row[2].clone(), row[3].clone()]
    } else {
        vec![row[2].clone()]
    };
    (false, ended, stamps)
}

fn claim_facts(
    c: &Connection,
    owner_node: &str,
    repo: &str,
    now_epoch: f64,
) -> (bool, Vec<PyValue>) {
    let rows = relaxed_query(
        c,
        "SELECT target, expires_at, renewed_at, acquired_at FROM claims \
         WHERE owner_node = ? AND expires_at > ? ORDER BY expires_at DESC, target LIMIT ?",
        &[
            sql_text(owner_node),
            Sql::Real(now_epoch),
            Sql::Integer(CLAIM_ROW_LIMIT),
        ],
    );
    let mut live = false;
    let mut stamps = Vec::new();
    for row in rows {
        if !names_repo(&row[0], repo) {
            continue;
        }
        live = true;
        stamps.push(row[2].clone());
        stamps.push(row[3].clone());
    }
    (live, stamps)
}

fn is_terminal_state(state: &str) -> bool {
    TERMINAL_STATES.contains(&state)
        || TERMINAL_STATE_SUFFIXES
            .iter()
            .any(|suffix| state.ends_with(suffix))
}

fn linked_run(
    c: &Connection,
    work_id: &str,
    owner_node: &str,
    generation_start: Option<i64>,
) -> (bool, Option<PyValue>) {
    let Some(generation_start) = generation_start else {
        return (false, None);
    };
    let link_rows = relaxed_query(
        c,
        "SELECT node_id, run_id FROM work_events WHERE work_id = ? \
         AND event_type = 'execution-linked' AND node_id = ? AND seq > ? \
         ORDER BY seq DESC LIMIT 1",
        &[
            sql_text(work_id),
            sql_text(owner_node),
            Sql::Integer(generation_start),
        ],
    );
    let Some(link) = link_rows.first() else {
        return (false, None);
    };
    let (Some(node), Some(run)) = (link[0].as_str(), link[1].as_str()) else {
        return (false, None);
    };
    let event_rows = relaxed_query(
        c,
        "SELECT state, ts FROM events WHERE node_id = ? AND run_id = ? \
         ORDER BY sequence DESC, ts DESC LIMIT 1",
        &[sql_text(node), sql_text(run)],
    );
    let Some(event) = event_rows.first() else {
        return (false, None);
    };
    let terminal = event[0].as_str().is_some_and(is_terminal_state);
    let stamp = match &event[1] {
        value @ PyValue::Str(_) => Some(value.clone()),
        _ => None,
    };
    (terminal, stamp)
}

pub fn owner_facts(
    c: &Connection,
    snapshot: &PyValue,
    work_id: &str,
    now: &str,
    generation_start: Option<i64>,
) -> OwnerFacts {
    let raw_owner = snapshot.get("owner_node").and_then(py_text);
    let owner_node = raw_owner.filter(|value| !value.is_empty());
    let item_terminal = item_terminal(c, work_id);
    let Some(owner_node) = owner_node else {
        return OwnerFacts {
            item_terminal,
            ..OwnerFacts::default()
        };
    };
    let now_micros = parse_stamp(&PyValue::s(now));
    let Some(now_micros) = now_micros else {
        return OwnerFacts {
            owner_node: Some(owner_node.to_string()),
            item_terminal,
            ..OwnerFacts::default()
        };
    };
    let now_epoch = now_micros as f64 / 1_000_000.0;
    let repo = repo_identity(snapshot);
    let mut has_live_session = false;
    let mut session_ended = false;
    let mut has_live_claim = false;
    let mut stamps: Vec<PyValue> = Vec::new();
    if let Some(repo) = repo.as_deref() {
        let ownership_updated = snapshot.get("updated_at");
        let (live_session, ended, session_stamps) =
            session_facts(c, owner_node, repo, now_epoch, ownership_updated);
        has_live_session = live_session;
        session_ended = ended;
        stamps.extend(session_stamps);
        let (live_claim, claim_stamps) = claim_facts(c, owner_node, repo, now_epoch);
        has_live_claim = live_claim;
        stamps.extend(claim_stamps);
    }
    let mut run_terminal = false;
    if repo.is_some() {
        let (terminal, stamp) = linked_run(c, work_id, owner_node, generation_start);
        run_terminal = terminal;
        if let Some(stamp) = stamp {
            stamps.push(stamp);
        }
    }
    let lease_expired = deadline_lapsed(snapshot.get("expires_at"), now_micros);
    let newest = latest_stamp(&stamps);
    OwnerFacts {
        owner_node: Some(owner_node.to_string()),
        item_terminal,
        has_live_session,
        session_ended,
        has_live_claim,
        lease_expired,
        run_terminal,
        newest_fact_at: newest,
    }
}

fn verdict(facts: &OwnerFacts) -> (&'static str, &'static str) {
    if facts.owner_node.is_none() || facts.item_terminal {
        return ("unknown", "none");
    }
    if facts.lease_expired {
        return ("expired-observation", "lease");
    }
    if facts.has_live_session {
        return ("live-owner", "session");
    }
    if facts.has_live_claim {
        return ("live-owner", "claim");
    }
    if facts.run_terminal {
        return ("terminal-execution", "run");
    }
    if facts.session_ended {
        return ("idle-owner", "session");
    }
    ("unknown", "none")
}

pub fn derive_owner_liveness(facts: &OwnerFacts) -> &'static str {
    verdict(facts).0
}

pub fn derive_owner_liveness_basis(facts: &OwnerFacts) -> &'static str {
    verdict(facts).1
}

pub fn freshness_for(stamp: Option<&PyValue>, now: &str) -> &'static str {
    let Some(observed) = stamp.and_then(parse_stamp) else {
        return "unknown";
    };
    let Some(current) = parse_stamp(&PyValue::s(now)) else {
        return "unknown";
    };
    let age = current - observed;
    if age < 0 {
        "future"
    } else if age > STALE_AFTER_SECONDS * 1_000_000 {
        "stale"
    } else {
        "recent"
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_stamp_replaces_z_and_requires_timezone() {
        assert_eq!(
            parse_stamp(&PyValue::s("2026-01-01T00:00:00Z")),
            parse_stamp(&PyValue::s("2026-01-01T00:00:00+00:00"))
        );
        assert!(parse_stamp(&PyValue::s("2026-01-01T00:00:00")).is_none());
        assert!(parse_stamp(&PyValue::s("")).is_none());
        assert!(parse_stamp(&PyValue::Int(1)).is_none());
        assert!(parse_stamp(&PyValue::s("2026-02-30T00:00:00Z")).is_none());
    }

    #[test]
    fn freshness_matches_python_window() {
        let now = "2026-01-01T00:30:00+00:00";
        assert_eq!(
            freshness_for(Some(&PyValue::s("2026-01-01T00:00:00+00:00")), now),
            "recent"
        );
        assert_eq!(
            freshness_for(Some(&PyValue::s("2025-12-31T23:59:59+00:00")), now),
            "stale"
        );
        assert_eq!(
            freshness_for(Some(&PyValue::s("2026-01-01T00:30:01+00:00")), now),
            "future"
        );
        assert_eq!(freshness_for(None, now), "unknown");
        assert_eq!(freshness_for(Some(&PyValue::Int(1)), now), "unknown");
    }

    #[test]
    fn names_repo_strips_issue_and_worktree_suffixes() {
        assert!(names_repo(&PyValue::s("owner/repo#12"), "Owner/Repo"));
        assert!(names_repo(&PyValue::s("owner/repo@wt-1"), "owner/repo"));
        assert!(!names_repo(&PyValue::s("owner/other"), "owner/repo"));
        assert!(!names_repo(&PyValue::s(""), "owner/repo"));
        assert!(!names_repo(&PyValue::Int(3), "owner/repo"));
    }

    #[test]
    fn session_facts_filters_and_folds_repository_in_sql() {
        let c = Connection::open_in_memory().unwrap();
        c.execute_batch(
            "CREATE TABLE interactive_sessions (\
             node_id TEXT, repo_identity TEXT, state TEXT, expires_at REAL, \
             heartbeat_at TEXT, ended_at TEXT, started_at TEXT, harness TEXT, \
             session_id TEXT, cloud_context_json TEXT)",
        )
        .unwrap();
        let insert = |node: &str,
                      repo: Option<&str>,
                      state: &str,
                      expires: f64,
                      heartbeat: &str,
                      ended: Option<&str>| {
            c.execute(
                "INSERT INTO interactive_sessions VALUES (?,?,?,?,?,?,?,?,?,NULL)",
                rusqlite::params![
                    node,
                    repo,
                    state,
                    expires,
                    heartbeat,
                    ended,
                    "2026-01-01T00:00:00+00:00",
                    "claude",
                    format!("{node}-{heartbeat}-{state}"),
                ],
            )
            .unwrap();
        };
        for index in 0..64 {
            insert(
                "node-a",
                Some("other/repo"),
                "active",
                2000.0,
                &format!("2026-01-01T00:00:{:02}+00:00", index % 60),
                None,
            );
        }
        insert(
            "node-a",
            Some("example/STRASSE"),
            "active",
            1000.0,
            "2026-01-01T00:00:05+00:00",
            None,
        );
        assert_eq!(
            session_facts(&c, "node-a", "Example/Stra\u{00df}e", 500.0, None),
            (true, false, vec![PyValue::s("2026-01-01T00:00:05+00:00")])
        );

        for index in 0..64 {
            insert(
                "node-b",
                Some("other/repo"),
                "ended",
                2000.0,
                &format!("2026-01-01T01:00:{:02}+00:00", index % 60),
                Some(&format!("2026-01-01T01:00:{:02}+00:00", index % 60)),
            );
        }
        insert(
            "node-b",
            Some("example/STRASSE"),
            "ended",
            1000.0,
            "2026-01-01T00:00:09+00:00",
            Some("2026-01-01T00:00:10+00:00"),
        );
        let (live, ended, stamps) = session_facts(
            &c,
            "node-b",
            "Example/Stra\u{00df}e",
            500.0,
            Some(&PyValue::s("2025-12-31T23:00:00+00:00")),
        );
        assert!(!live);
        assert!(ended);
        assert_eq!(
            stamps,
            vec![
                PyValue::s("2026-01-01T00:00:09+00:00"),
                PyValue::s("2026-01-01T00:00:10+00:00"),
            ]
        );
    }

    #[test]
    fn verdict_precedence_matches_python() {
        let mut facts = OwnerFacts {
            owner_node: Some("node-a".into()),
            item_terminal: true,
            has_live_session: true,
            lease_expired: true,
            ..OwnerFacts::default()
        };
        assert_eq!(verdict(&facts), ("unknown", "none"));
        facts.item_terminal = false;
        assert_eq!(verdict(&facts), ("expired-observation", "lease"));
        facts.lease_expired = false;
        assert_eq!(verdict(&facts), ("live-owner", "session"));
        facts.has_live_session = false;
        facts.has_live_claim = true;
        assert_eq!(verdict(&facts), ("live-owner", "claim"));
        facts.has_live_claim = false;
        facts.run_terminal = true;
        assert_eq!(verdict(&facts), ("terminal-execution", "run"));
        facts.run_terminal = false;
        facts.session_ended = true;
        assert_eq!(verdict(&facts), ("idle-owner", "session"));
    }
}
