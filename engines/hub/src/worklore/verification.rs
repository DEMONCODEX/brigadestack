//! Verification read projections: required-check observations and
//! merge-completion readiness, matching `worklore_required_checks` and
//! `worklore_merge_completion`.

use super::campaigns;
use super::ownership;
use super::store::{self, get_item, query, sql_text};
use super::{
    WErr, WResult, compact_json, parse_datetime_with_tz, parse_stored, py_object, py_str, py_text,
    sha256_hex, utc_now,
};
use crate::policy::PyValue;
use rusqlite::Connection;
use rusqlite::types::Value as Sql;
use std::cmp::Ordering;

const EVENT: &str = "required-checks-observed";
const TERMINAL_STATUSES: [&str; 3] = ["completed", "canceled", "archived"];
const MAX_PREDECESSORS: usize = 12;
pub(super) const MAX_AGE_SECONDS: i64 = 300;
const MAX_PROVIDER_ID: i64 = i64::MAX;

#[derive(Clone, Debug, PartialEq, Eq)]
pub(super) struct PrReference {
    pub repository: String,
    pub pr_number: i64,
}

impl PrReference {
    pub(super) fn to_py(&self) -> PyValue {
        py_object(vec![
            ("repository", PyValue::s(&self.repository)),
            ("pr_number", PyValue::Int(self.pr_number)),
        ])
    }
}

#[derive(Clone, Debug)]
pub(super) struct PrLink {
    pub(super) link_id: PyValue,
    pub(super) reference: PrReference,
}

impl PrLink {
    pub(super) fn digest_value(&self) -> PyValue {
        PyValue::Array(vec![self.link_id.clone(), self.reference.to_py()])
    }
}

pub(super) fn digest(value: &PyValue) -> String {
    sha256_hex(&compact_json(value, true, true))
}

pub(super) fn is_terminal_status(status: &str) -> bool {
    TERMINAL_STATUSES.contains(&status)
}

/// `claude_actions_evidence._repository`: ASCII GitHub owner/repository.
pub(super) fn repository(value: &PyValue) -> Option<String> {
    let text = py_text(value)?;
    if text.is_empty() || text.chars().count() > 140 {
        return None;
    }
    let (owner, repo) = text.split_once('/')?;
    if repo.contains('/') {
        return None;
    }
    let owner_ok = {
        let bytes = owner.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 39
            && bytes[0].is_ascii_alphanumeric()
            && bytes[1..]
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || *b == b'-')
    };
    let repo_ok = {
        let bytes = repo.as_bytes();
        !bytes.is_empty()
            && bytes.len() <= 100
            && bytes
                .iter()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    if !owner_ok || !repo_ok {
        return None;
    }
    if matches!(repo, "." | "..") || repo.to_ascii_lowercase().ends_with(".git") {
        return None;
    }
    Some(text.to_ascii_lowercase())
}

/// `claude_actions_evidence._provider_id` on a parsed JSON integer.
pub(super) fn provider_id_value(value: &PyValue) -> Option<i64> {
    let parsed = match value {
        PyValue::Int(value) => *value,
        PyValue::UInt(value) => i64::try_from(*value).ok()?,
        PyValue::BigInt(text) => text.parse::<i64>().ok()?,
        _ => return None,
    };
    if (1..=MAX_PROVIDER_ID).contains(&parsed) {
        Some(parsed)
    } else {
        None
    }
}

/// `_provider_id(int(digits))`.
fn provider_id(digits: &str) -> Option<i64> {
    if digits.is_empty()
        || digits.len() > 19
        || digits.as_bytes()[0] == b'0'
        || !digits.bytes().all(|b| b.is_ascii_digit())
    {
        return None;
    }
    let value = digits.parse::<u64>().ok()?;
    if value == 0 || value > MAX_PROVIDER_ID as u64 {
        return None;
    }
    Some(value as i64)
}

pub(super) fn pr_link_from_url(url: &str) -> Option<PrReference> {
    let rest = url.strip_prefix("https://github.com/")?;
    let parts: Vec<&str> = rest.split('/').collect();
    if parts.len() != 4 || parts[2] != "pull" {
        return None;
    }
    if parts[0].is_empty() || parts[1].is_empty() {
        return None;
    }
    let repo_text = format!("{}/{}", parts[0], parts[1]);
    let repository = repository(&PyValue::s(&repo_text))?;
    let pr_number = provider_id(parts[3])?;
    Some(PrReference {
        repository,
        pr_number,
    })
}

/// `worklore_required_checks._pr_link`.
fn pr_link(c: &Connection, work_id: &str) -> WResult<Option<PrLink>> {
    let links = store::list_links(c, work_id)?;
    let mut matches: Vec<(PrLink, PyValue)> = Vec::new();
    for link in links {
        let Some(link_type) = link.get("link_type").and_then(py_text) else {
            continue;
        };
        if !matches!(link_type, "url" | "github") {
            continue;
        }
        let Some(url) = link.get("url").and_then(py_text) else {
            continue;
        };
        let Some(reference) = pr_link_from_url(url) else {
            continue;
        };
        let link_id = link.get("link_id").cloned().unwrap_or(PyValue::Null);
        let stale_at = link.get("stale_at").cloned().unwrap_or(PyValue::Null);
        matches.push((PrLink { link_id, reference }, stale_at));
    }
    if matches.len() != 1 {
        return Ok(None);
    }
    let (link, stale_at) = matches.pop().unwrap();
    if !matches!(stale_at, PyValue::Null) {
        return Ok(None);
    }
    Ok(Some(link))
}

pub(super) fn py_to_sql(value: &PyValue) -> WResult<Sql> {
    match value {
        PyValue::Null => Ok(Sql::Null),
        PyValue::Bool(b) => Ok(Sql::Integer(i64::from(*b))),
        PyValue::Int(v) => Ok(Sql::Integer(*v)),
        PyValue::UInt(v) => i64::try_from(*v).map(Sql::Integer).map_err(|_| {
            // Python sqlite3 raises OverflowError for ints outside INTEGER;
            // `worklore_http.handle` maps it to field-bound.
            WErr::field_bound("request field is out of bounds")
        }),
        PyValue::BigInt(text) => text
            .parse::<i64>()
            .map(Sql::Integer)
            .map_err(|_| WErr::field_bound("request field is out of bounds")),
        PyValue::Float(v) => Ok(Sql::Real(*v)),
        PyValue::Str(s) => Ok(Sql::Text(s.clone())),
        // Python sqlite3 rejects list/dict bindings as ProgrammingError,
        // which the handler maps to internal-error.
        PyValue::Array(_) | PyValue::Object(_) => {
            Err(WErr::new("internal-error", "internal error"))
        }
    }
}

fn py_cmp(a: &PyValue, b: &PyValue) -> Ordering {
    match (a, b) {
        (PyValue::Str(x), PyValue::Str(y)) => x.cmp(y),
        (PyValue::Int(x), PyValue::Int(y)) => x.cmp(y),
        (PyValue::Bool(x), PyValue::Bool(y)) => x.cmp(y),
        (PyValue::Null, PyValue::Null) => Ordering::Equal,
        (PyValue::Float(x), PyValue::Float(y)) => x.partial_cmp(y).unwrap_or(Ordering::Equal),
        _ => py_str(a).cmp(&py_str(b)),
    }
}

pub(super) fn row_cmp(a: &[PyValue], b: &[PyValue]) -> Ordering {
    for (left, right) in a.iter().zip(b.iter()) {
        let order = py_cmp(left, right);
        if order != Ordering::Equal {
            return order;
        }
    }
    a.len().cmp(&b.len())
}

struct Predecessors {
    graph: PyValue,
    predecessors: Option<Vec<PyValue>>,
}

/// `worklore_required_checks._predecessors`.
fn predecessors(c: &Connection, work_id: &str) -> WResult<Predecessors> {
    if campaigns::table_missing(c, "work_edges") {
        return Ok(Predecessors {
            graph: PyValue::Array(Vec::new()),
            predecessors: Some(Vec::new()),
        });
    }
    let mut pending = vec![work_id.to_string()];
    let mut visited: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut bindings: Vec<Vec<PyValue>> = Vec::new();
    let mut blockers: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
    let limit = (2 * MAX_PREDECESSORS + 1) as i64;
    while let Some(target) = pending.pop() {
        if !visited.insert(target.clone()) {
            continue;
        }
        let rows = query(
            c,
            "SELECT edge_id, source_work_id, target_work_id, edge_type FROM work_edges \
             WHERE target_work_id=? ORDER BY edge_id LIMIT ?",
            &[sql_text(&target), Sql::Integer(limit)],
        )?;
        if bindings.len() + rows.len() > 2 * MAX_PREDECESSORS {
            return Ok(Predecessors {
                graph: PyValue::Null,
                predecessors: None,
            });
        }
        for row in rows {
            bindings.push(row.clone());
            let source = row[1].clone();
            let kind = py_text(&row[3]).unwrap_or("");
            match kind {
                "blocks" => {
                    if let Some(source_text) = py_text(&source) {
                        blockers.insert(source_text.to_string());
                    }
                }
                "parent-child" => pending.push(py_str(&source)),
                _ => {
                    return Ok(Predecessors {
                        graph: PyValue::Null,
                        predecessors: None,
                    });
                }
            }
        }
    }
    if blockers.len() > MAX_PREDECESSORS {
        return Ok(Predecessors {
            graph: PyValue::Null,
            predecessors: None,
        });
    }
    bindings.sort_by(|a, b| row_cmp(a, b));
    let mut refs: Vec<PyValue> = Vec::new();
    let mut versions: Vec<PyValue> = Vec::new();
    let mut missing = false;
    for predecessor in blockers {
        let item = get_item(c, &predecessor)?;
        let link = pr_link(c, &predecessor)?;
        let version = item.get("version").cloned().unwrap_or(PyValue::Null);
        let link_value = link.as_ref().map_or(PyValue::Null, PrLink::digest_value);
        versions.push(PyValue::Array(vec![
            PyValue::s(&predecessor),
            version,
            link_value,
        ]));
        if let Some(link) = link {
            refs.push(py_object(vec![
                ("work_id", PyValue::s(&predecessor)),
                ("repository", PyValue::s(&link.reference.repository)),
                ("pr_number", PyValue::Int(link.reference.pr_number)),
            ]));
        } else {
            missing = true;
        }
    }
    Ok(Predecessors {
        graph: PyValue::Array(vec![
            PyValue::Array(bindings.into_iter().map(PyValue::Array).collect()),
            PyValue::Array(versions),
        ]),
        predecessors: if missing { None } else { Some(refs) },
    })
}

pub(super) struct Snapshot {
    pub(super) state: String,
    pub(super) active: bool,
    pub(super) binding: PyValue,
}

/// `worklore_required_checks._snapshot`.
pub(super) fn snapshot(c: &Connection, work_id: &str, now: &str) -> WResult<Snapshot> {
    let item = get_item(c, work_id)?;
    let holder = ownership::current(c, work_id)?;
    let link = pr_link(c, work_id)?;
    let graph = predecessors(c, work_id)?;
    let status = item.get("status").and_then(py_text).unwrap_or("");
    let owner_node = holder.get("owner_node").cloned().unwrap_or(PyValue::Null);
    let owner_binding = py_to_sql(&owner_node)?;
    let active = !is_terminal_status(status)
        && holder.get("state").and_then(py_text) == Some("owned")
        && !ownership::expired(&holder, now)
        && !query(
            c,
            "SELECT 1 FROM nodes WHERE node_id=? AND revoked_at IS NULL",
            &[owner_binding],
        )?
        .is_empty();
    let identity = py_object(vec![
        ("work_id", PyValue::s(work_id)),
        (
            "version",
            item.get("version").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "ownership_revision",
            holder.get("revision").cloned().unwrap_or(PyValue::Null),
        ),
        (
            "ownership_generation",
            holder.get("generation").cloned().unwrap_or(PyValue::Null),
        ),
    ]);
    let link_digest = link.as_ref().map_or(PyValue::Null, PrLink::digest_value);
    let digest_payload = PyValue::Array(vec![
        identity.clone(),
        PyValue::Bool(active),
        link_digest,
        graph.graph,
    ]);
    let state = digest(&digest_payload);
    let link_binding = link
        .as_ref()
        .map_or(PyValue::Null, |link| link.reference.to_py());
    let predecessors_binding = graph.predecessors.map_or(PyValue::Null, PyValue::Array);
    let mut binding = identity;
    binding.set("link", link_binding);
    binding.set("predecessors", predecessors_binding);
    Ok(Snapshot {
        state,
        active,
        binding,
    })
}

/// `worklore_required_checks._latest`.
pub(super) fn latest(c: &Connection, work_id: &str) -> WResult<(PyValue, PyValue)> {
    let rows = query(
        c,
        "SELECT event_id, detail_json FROM work_events WHERE work_id=? AND event_type=? \
         ORDER BY seq DESC LIMIT 1",
        &[sql_text(work_id), sql_text(EVENT)],
    )?;
    let Some(row) = rows.into_iter().next() else {
        return Ok((PyValue::Null, PyValue::Object(Vec::new())));
    };
    let detail = parse_stored(&py_str(&row[1]))?;
    Ok((row[0].clone(), detail))
}

/// `worklore_required_checks._fresh`.
pub(super) fn fresh(observed_at: Option<&PyValue>, now: &str) -> bool {
    let Some(text) = observed_at.and_then(py_text) else {
        return false;
    };
    let (Some((observed, observed_tz)), Some((current, current_tz))) =
        (parse_datetime_with_tz(text), parse_datetime_with_tz(now))
    else {
        return false;
    };
    if observed_tz != current_tz {
        return false;
    }
    let age = current - observed;
    (0..=MAX_AGE_SECONDS * 1_000_000).contains(&age)
}

pub(super) fn is_none(value: Option<&PyValue>) -> bool {
    value.is_none_or(|value| matches!(value, PyValue::Null))
}

/// `worklore_required_checks._view` over already-loaded snapshot/latest parts.
pub(super) fn view_value(
    snap: &Snapshot,
    latest_id: &PyValue,
    latest: &PyValue,
    now: &str,
) -> PyValue {
    let matching = snap.active
        && latest.get("state").and_then(py_text) == Some(snap.state.as_str())
        && fresh(latest.get("observed_at"), now);
    let recorded = matching
        && is_none(latest.get("waiting_reason"))
        && latest.get("checks").is_some_and(PyValue::truthy);
    let reason = if matching {
        latest
            .get("waiting_reason")
            .filter(|value| value.truthy())
            .cloned()
            .unwrap_or_else(|| PyValue::s("current-comparison-required"))
    } else {
        PyValue::s("observation-required")
    };
    let mut binding = snap.binding.clone();
    binding.set(
        "token",
        PyValue::s(&digest(&PyValue::Array(vec![
            PyValue::s(&snap.state),
            latest_id.clone(),
        ]))),
    );
    let evidence_binding = if recorded {
        PyValue::s(&digest(&PyValue::Array(vec![
            PyValue::s(&snap.state),
            latest_id.clone(),
            latest.get("fingerprint").cloned().unwrap_or(PyValue::Null),
        ])))
    } else {
        PyValue::Null
    };
    py_object(vec![
        ("binding", binding),
        ("evidence_binding", evidence_binding),
        ("state", PyValue::s("waiting")),
        (
            "subject",
            if matching {
                latest.get("subject").cloned().unwrap_or(PyValue::Null)
            } else {
                PyValue::Null
            },
        ),
        (
            "checks",
            if matching {
                latest.get("checks").cloned().unwrap_or(PyValue::Null)
            } else {
                PyValue::Array(Vec::new())
            },
        ),
        ("waiting_reason", reason),
        (
            "observed_at",
            if matching {
                latest.get("observed_at").cloned().unwrap_or(PyValue::Null)
            } else {
                PyValue::Null
            },
        ),
    ])
}

/// `worklore_required_checks.read`.
pub fn required_checks_read(
    c: &Connection,
    work_id: &str,
    clock: Option<&str>,
) -> WResult<PyValue> {
    let now = utc_now(clock);
    let snap = snapshot(c, work_id, &now)?;
    let (latest_id, latest) = latest(c, work_id)?;
    Ok(view_value(&snap, &latest_id, &latest, &now))
}

/// `worklore_merge_completion._checks_current`.
pub(super) fn checks_current(active: bool, latest: &PyValue, state: &str, now: &str) -> bool {
    let subject = latest.get("subject");
    active
        && latest.get("state").and_then(py_text) == Some(state)
        && is_none(latest.get("waiting_reason"))
        && latest.get("checks").is_some_and(PyValue::truthy)
        && fresh(latest.get("observed_at"), now)
        && matches!(subject, Some(PyValue::Object(_)))
        && matches!(
            subject.and_then(|value| value.get("predecessors")),
            Some(PyValue::Array(_))
        )
}

/// `worklore_merge_completion.read`.
pub fn merge_completion_read(
    c: &Connection,
    work_id: &str,
    clock: Option<&str>,
) -> WResult<PyValue> {
    let now = utc_now(clock);
    let snap = snapshot(c, work_id, &now)?;
    let (latest_id, latest) = latest(c, work_id)?;
    let usable = checks_current(snap.active, &latest, &snap.state, &now);
    let mut binding = snap.binding;
    binding.set(
        "token",
        PyValue::s(&digest(&PyValue::Array(vec![
            PyValue::s(&snap.state),
            latest_id,
            latest.get("fingerprint").cloned().unwrap_or(PyValue::Null),
        ]))),
    );
    let check_subject = if usable {
        latest.get("subject").cloned().unwrap_or(PyValue::Null)
    } else {
        PyValue::Null
    };
    let actions_commit_shas = if usable {
        let values = latest
            .get("checks")
            .and_then(PyValue::as_array)
            .map(|checks| {
                checks
                    .iter()
                    .map(|row| {
                        row.get("actions_commit_sha")
                            .cloned()
                            .unwrap_or(PyValue::Null)
                    })
                    .collect()
            })
            .unwrap_or_default();
        PyValue::Array(values)
    } else {
        PyValue::Array(Vec::new())
    };
    binding.set("check_subject", check_subject);
    binding.set("actions_commit_shas", actions_commit_shas);
    Ok(py_object(vec![
        ("state", PyValue::s("waiting")),
        (
            "waiting_reason",
            PyValue::s(if usable {
                "merge-observation-required"
            } else {
                "required-checks-not-current"
            }),
        ),
        ("binding", binding),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn py_to_sql_rejects_python_overflow_like_the_handler() {
        for value in [
            PyValue::BigInt("9223372036854775808".into()),
            PyValue::BigInt("-9223372036854775809".into()),
            PyValue::UInt(u64::MAX),
        ] {
            let error = py_to_sql(&value).unwrap_err();
            assert_eq!(error.code, "field-bound");
            assert_eq!(error.message, "request field is out of bounds");
        }
        assert!(py_to_sql(&PyValue::Int(i64::MAX)).is_ok());
        assert!(py_to_sql(&PyValue::Int(i64::MIN)).is_ok());
        assert_eq!(
            py_to_sql(&PyValue::Array(Vec::new())).unwrap_err().code,
            "internal-error"
        );
        assert_eq!(
            py_to_sql(&PyValue::Object(Vec::new())).unwrap_err().code,
            "internal-error"
        );
    }

    #[test]
    fn repository_and_pr_reference_match_python() {
        assert_eq!(
            repository(&PyValue::s("Owner/Repo")),
            Some("owner/repo".into())
        );
        assert_eq!(repository(&PyValue::s("owner/.git")), None);
        assert_eq!(repository(&PyValue::s("owner/..")), None);
        assert_eq!(repository(&PyValue::s("owner/repo/extra")), None);
        assert_eq!(repository(&PyValue::s("bad owner/repo")), None);
        assert_eq!(
            pr_link_from_url("https://github.com/Owner/Repo/pull/12")
                .map(|r| (r.repository, r.pr_number)),
            Some(("owner/repo".into(), 12))
        );
        assert_eq!(
            pr_link_from_url("https://github.com/Owner/Repo/pull/0"),
            None
        );
        assert_eq!(
            pr_link_from_url("https://github.com/Owner/Repo/pull/12/extra"),
            None
        );
        assert_eq!(
            pr_link_from_url("https://github.com/Owner/Repo/issues/12"),
            None
        );
        assert_eq!(provider_id("9223372036854775807"), Some(i64::MAX));
        assert_eq!(provider_id("9223372036854775808"), None);
    }

    #[test]
    fn fresh_requires_matching_timezone_awareness() {
        let now = "2026-01-01T00:05:00+00:00";
        assert!(fresh(Some(&PyValue::s("2026-01-01T00:00:00+00:00")), now));
        assert!(fresh(Some(&PyValue::s("2026-01-01T00:00:00Z")), now));
        assert!(!fresh(Some(&PyValue::s("2026-01-01T00:00:00")), now));
        assert!(!fresh(Some(&PyValue::s("2025-12-31T23:59:59+00:00")), now));
        assert!(!fresh(Some(&PyValue::s("2026-01-01T00:10:00+00:00")), now));
        assert!(!fresh(Some(&PyValue::s("2026-01-01T00:05:01+00:00")), now));
        assert!(!fresh(None, now));
    }

    #[test]
    fn digest_canonicalizes_sorted_keys() {
        let value = py_object(vec![("b", PyValue::Int(2)), ("a", PyValue::s("caf\u{e9}"))]);
        let text = compact_json(&value, true, true);
        assert_eq!(text, r#"{"a":"caf\u00e9","b":2}"#);
        assert_eq!(digest(&value).len(), 64);
    }
}
