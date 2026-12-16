//! Dependency graphs, burn queue and claimable ready reads matching
//! `worklore_edges`, `work_cmd.edges` and `worklore_store_operations`.

use super::campaigns::member_excluded;
use super::ownership::CandidateAuthority;
use super::query::{
    Query, bounded_cursor, cursor_int, decode_cursor, encode_cursor, parse_limit,
    precheck_limit_len,
};
use super::store::{LinkSummary, Row, link_summary, query, row_to_item, sql_text};
use super::{WErr, WResult, py_int, py_object, py_str, py_text, utc_now};
use crate::policy::PyValue;
use crate::wire::py_trim;
use rusqlite::{Connection, types::Value as Sql};
use std::collections::{HashMap, HashSet};

const READY_PAGE_DEFAULT: usize = 50;
const READY_MAX_ITEMS: usize = 2000;
const READY_MAX_EDGES: usize = 4000;
const BURN_PAGE_DEFAULT: usize = 50;
const BURN_SCAN_MAX: usize = 2000;
const BURN_SCAN_CHUNK: usize = 200;
const ACCEPTANCE_MAX_ITEMS: usize = 20;
const ATTEMPT_LIMIT: i64 = 2;
pub(crate) const TERMINAL_STATUSES: [&str; 3] = ["completed", "canceled", "archived"];
const EXCLUSION_BUCKETS: [&str; 19] = [
    "acceptance-required",
    "not-ready",
    "not-eligible",
    "manual-mode",
    "blocker",
    "attempt-limit",
    "review-after",
    "source-policy",
    "open-blockers",
    "parent-not-startable",
    "dependency-conflict",
    "ready-graph-too-large",
    "campaign-not-authorized",
    "campaign-ineligible",
    "campaign-concurrency-limit",
    "ownership-conflict",
    "ownership-capacity-exhausted",
    "holder-mismatch",
    "unreadable",
];
const ITEM_COLUMNS: &str = "work_id, title, description, kind, scope, status, priority, burn_eligible, burn_rank, token_appetite, execution_mode, acceptance_json, blocker, review_after, spend_by, ready_at, attempt_count, version, created_at, updated_at, archived_at";

#[derive(Clone, Debug)]
pub(crate) struct Edge {
    pub(crate) source: String,
    pub(crate) target: String,
    pub(crate) kind: String,
    pub(crate) id: String,
}

fn table_exists(c: &Connection, name: &str) -> WResult<bool> {
    let rows = query(
        c,
        "SELECT 1 FROM sqlite_schema WHERE type='table' AND name=?",
        &[sql_text(name)],
    )?;
    Ok(!rows.is_empty())
}

fn graph_too_large() -> WErr {
    WErr::new(
        "ready-graph-too-large",
        format!(
            "ready view supports at most {READY_MAX_ITEMS} work items and {READY_MAX_EDGES} dependency edges"
        ),
    )
}

#[derive(Clone, Debug)]
pub(crate) struct RawEdge {
    pub(crate) source: String,
    pub(crate) target: String,
    pub(crate) kind: String,
    pub(crate) id: String,
}

#[derive(Clone, Debug)]
pub(crate) struct Task {
    pub(crate) id: String,
    pub(crate) text: PyValue,
    pub(crate) projected_status: String,
    pub(crate) priority: PyValue,
    pub(crate) created_at: PyValue,
    pub(crate) created_sort: String,
}

struct Ledger {
    edges: Vec<RawEdge>,
    tasks: HashMap<String, Task>,
}

fn load_ledger(c: &Connection, linked_only: bool) -> WResult<Ledger> {
    let mut edges = Vec::new();
    if table_exists(c, "work_edges")? {
        let rows = query(
            c,
            "SELECT edge_id, source_work_id, target_work_id, edge_type, created_at FROM work_edges LIMIT ?",
            &[Sql::Integer((READY_MAX_EDGES + 1) as i64)],
        )?;
        if rows.len() > READY_MAX_EDGES {
            return Err(graph_too_large());
        }
        for row in rows {
            let Some(source) = py_text(&row[1]) else {
                continue;
            };
            let Some(target) = py_text(&row[2]) else {
                continue;
            };
            let kind = match &row[3] {
                PyValue::Str(text) => text.clone(),
                _ => String::new(),
            };
            let id = py_text(&row[0]).map(py_trim).unwrap_or("").to_string();
            edges.push(RawEdge {
                source: source.to_string(),
                target: target.to_string(),
                kind,
                id,
            });
        }
    }
    let mut tasks = HashMap::new();
    if linked_only && edges.is_empty() {
        return Ok(Ledger { edges, tasks });
    }
    let mut sql = "SELECT work_id, title, status, priority, created_at FROM work_items".to_string();
    if linked_only {
        sql.push_str(
            " WHERE work_id IN (SELECT source_work_id FROM work_edges UNION SELECT target_work_id FROM work_edges)",
        );
    }
    sql.push_str(" LIMIT ?");
    let rows = query(c, &sql, &[Sql::Integer((READY_MAX_ITEMS + 1) as i64)])?;
    if rows.len() > READY_MAX_ITEMS {
        return Err(graph_too_large());
    }
    for row in rows {
        let Some(id) = py_text(&row[0]) else {
            continue;
        };
        let id = id.to_string();
        if py_trim(&id).is_empty() {
            continue;
        }
        let status = py_text(&row[2]).unwrap_or("");
        let projected_status = if status == "ready" {
            "pending"
        } else if TERMINAL_STATUSES.contains(&status) {
            "done"
        } else {
            "in_progress"
        };
        let created_sort = if row[4].truthy() {
            py_str(&row[4])
        } else {
            String::new()
        };
        tasks.insert(
            id.clone(),
            Task {
                id,
                text: row[1].clone(),
                projected_status: projected_status.to_string(),
                priority: row[3].clone(),
                created_at: row[4].clone(),
                created_sort,
            },
        );
    }
    Ok(Ledger { edges, tasks })
}

pub(crate) fn normalize_edges(raw: &[RawEdge]) -> Vec<Edge> {
    let mut seen = HashSet::new();
    let mut edges = Vec::new();
    for edge in raw {
        let source = py_trim(&edge.source).to_string();
        let target = py_trim(&edge.target).to_string();
        if source.is_empty() || target.is_empty() {
            continue;
        }
        let identity = (source.clone(), target.clone(), edge.kind.clone());
        if !seen.insert(identity) {
            continue;
        }
        edges.push(Edge {
            source,
            target,
            kind: edge.kind.clone(),
            id: py_trim(&edge.id).to_string(),
        });
    }
    edges.sort_by(|a, b| {
        (
            a.kind.as_str(),
            a.source.as_str(),
            a.target.as_str(),
            a.id.as_str(),
        )
            .cmp(&(
                b.kind.as_str(),
                b.source.as_str(),
                b.target.as_str(),
                b.id.as_str(),
            ))
    });
    edges
}

fn task_status(tasks: &HashMap<String, Task>, id: &str) -> String {
    match tasks.get(id) {
        None => "missing".into(),
        Some(task) => {
            let status = task.projected_status.trim();
            if status.is_empty() {
                "pending".into()
            } else {
                status.to_string()
            }
        }
    }
}

fn is_terminal_task_status(status: &str) -> bool {
    matches!(status, "done" | "cancelled" | "dismissed")
}

fn is_open_blocker_status(status: &str) -> bool {
    status != "missing" && !is_terminal_task_status(status)
}

fn children_by_parent(edges: &[Edge]) -> HashMap<String, Vec<String>> {
    let mut map: HashMap<String, Vec<String>> = HashMap::new();
    for edge in edges {
        if edge.kind == "parent-child" {
            map.entry(edge.source.clone())
                .or_default()
                .push(edge.target.clone());
        }
    }
    for children in map.values_mut() {
        children.sort();
        children.dedup();
    }
    map
}

fn propagate(seeds: &HashSet<String>, children: &HashMap<String, Vec<String>>) -> HashSet<String> {
    let mut reached = seeds.clone();
    let mut pending: Vec<String> = seeds.iter().cloned().collect();
    while let Some(item) = pending.pop() {
        if let Some(kids) = children.get(&item) {
            for child in kids {
                if reached.insert(child.clone()) {
                    pending.push(child.clone());
                }
            }
        }
    }
    reached
}

pub(crate) fn cycle_nodes(edges: &[Edge]) -> HashSet<String> {
    let mut adjacency: HashMap<String, HashSet<String>> = HashMap::new();
    for edge in edges {
        if edge.kind == "blocks" || edge.kind == "parent-child" {
            adjacency
                .entry(edge.source.clone())
                .or_default()
                .insert(edge.target.clone());
            adjacency.entry(edge.target.clone()).or_default();
        }
    }
    let mut nodes: Vec<String> = adjacency.keys().cloned().collect();
    nodes.sort();
    let index: HashMap<String, usize> = nodes
        .iter()
        .enumerate()
        .map(|(i, node)| (node.clone(), i))
        .collect();
    let count = nodes.len();
    let mut graph: Vec<Vec<usize>> = vec![Vec::new(); count];
    let mut reverse: Vec<Vec<usize>> = vec![Vec::new(); count];
    for (source, targets) in &adjacency {
        let Some(&from) = index.get(source) else {
            continue;
        };
        for target in targets {
            if let Some(&to) = index.get(target) {
                graph[from].push(to);
                reverse[to].push(from);
            }
        }
    }
    let mut visited = vec![false; count];
    let mut order = Vec::with_capacity(count);
    for start in 0..count {
        if visited[start] {
            continue;
        }
        let mut stack: Vec<(usize, usize)> = vec![(start, 0)];
        visited[start] = true;
        while let Some((node, next)) = stack.last_mut() {
            if *next < graph[*node].len() {
                let neighbour = graph[*node][*next];
                *next += 1;
                if !visited[neighbour] {
                    visited[neighbour] = true;
                    stack.push((neighbour, 0));
                }
            } else {
                order.push(*node);
                stack.pop();
            }
        }
    }
    let mut component = vec![usize::MAX; count];
    let mut cyclic = HashSet::new();
    let mut component_id = 0;
    for &start in order.iter().rev() {
        if component[start] != usize::MAX {
            continue;
        }
        let mut members = Vec::new();
        let mut stack = vec![start];
        component[start] = component_id;
        while let Some(node) = stack.pop() {
            members.push(node);
            for &neighbour in &reverse[node] {
                if component[neighbour] == usize::MAX {
                    component[neighbour] = component_id;
                    stack.push(neighbour);
                }
            }
        }
        let self_loop = members.iter().any(|&node| graph[node].contains(&node));
        if members.len() > 1 || self_loop {
            for node in members {
                cyclic.insert(nodes[node].clone());
            }
        }
        component_id += 1;
    }
    cyclic
}

pub(crate) fn dependency_refusals(
    edges: &[Edge],
    tasks: &HashMap<String, Task>,
) -> HashMap<String, String> {
    let children = children_by_parent(edges);
    let mut missing: HashSet<String> = children
        .keys()
        .filter(|parent| !tasks.contains_key(*parent))
        .cloned()
        .collect();
    let mut open_blocked = HashSet::new();
    for edge in edges {
        if edge.kind != "blocks" {
            continue;
        }
        let status = task_status(tasks, &edge.source);
        if status == "missing" {
            missing.insert(edge.target.clone());
        } else if is_open_blocker_status(&status) {
            open_blocked.insert(edge.target.clone());
        }
    }
    let mut refusals = HashMap::new();
    for node in propagate(&open_blocked, &children) {
        refusals.insert(node, "open_blockers".to_string());
    }
    for node in propagate(&missing, &children) {
        refusals.insert(node, "missing_dependency".to_string());
    }
    for node in cycle_nodes(edges) {
        refusals.insert(node, "dependency_cycle".to_string());
    }
    for node in children.keys() {
        refusals.insert(node.clone(), "parent_not_startable".to_string());
    }
    let mut unknown_blocked = HashSet::new();
    for edge in edges {
        if !matches!(
            edge.kind.as_str(),
            "blocks" | "parent-child" | "discovered-from"
        ) {
            unknown_blocked.insert(edge.source.clone());
            unknown_blocked.insert(edge.target.clone());
        }
    }
    for node in unknown_blocked {
        refusals.insert(node, "unknown_edge_type".to_string());
    }
    refusals
}

fn is_ready_candidate(task: &Task) -> bool {
    let Some(text) = py_text(&task.text) else {
        return false;
    };
    !py_trim(text).is_empty() && task.projected_status == "pending"
}

fn iter_ready_tasks(ledger: &Ledger) -> Vec<Task> {
    let edges = normalize_edges(&ledger.edges);
    let refusals = dependency_refusals(&edges, &ledger.tasks);
    let mut ready: Vec<Task> = ledger
        .tasks
        .values()
        .filter(|task| !refusals.contains_key(&task.id) && is_ready_candidate(task))
        .cloned()
        .collect();
    ready.sort_by(|a, b| {
        (a.created_sort.as_str(), a.id.as_str()).cmp(&(b.created_sort.as_str(), b.id.as_str()))
    });
    ready
}

pub fn claimable_ready(
    c: &Connection,
    q: &Query,
    caller_node: Option<&str>,
    clock: Option<&str>,
) -> WResult<PyValue> {
    let page_size = parse_limit(q.get("limit"), READY_PAGE_DEFAULT, 100)?;
    let ledger = load_ledger(c, false)?;
    let tasks = iter_ready_tasks(&ledger);
    let mut authority = CandidateAuthority::new(caller_node, utc_now(clock));
    let mut page: Vec<Task> = Vec::new();
    for task in tasks {
        if authority.refusal(c, &task.id, None)?.is_none() {
            page.push(task);
            if page.len() > page_size {
                break;
            }
        }
    }
    let truncated = page.len() > page_size;
    let items: Vec<PyValue> = page
        .into_iter()
        .take(page_size)
        .map(|task| {
            py_object(vec![
                ("work_id", PyValue::s(&task.id)),
                ("title", task.text),
                ("status", PyValue::s("ready")),
                ("priority", task.priority),
                ("created_at", task.created_at),
            ])
        })
        .collect();
    let count = items.len() as i64;
    Ok(py_object(vec![
        ("items", PyValue::Array(items)),
        ("ready_count", PyValue::Int(count)),
        ("truncated", PyValue::Bool(truncated)),
    ]))
}

#[derive(Clone, Debug)]
struct BurnKey {
    burn_rank: i64,
    spend_by: String,
    ready_at: String,
    work_id: String,
}

impl BurnKey {
    fn second(&self) -> i64 {
        if self.spend_by.is_empty() { 1 } else { 0 }
    }
}

fn burn_rows(c: &Connection, after: Option<&BurnKey>, limit: usize) -> WResult<Vec<Row>> {
    let mut params = Vec::new();
    let predicate = match after {
        Some(after) => {
            params.push(Sql::Integer(after.burn_rank));
            params.push(Sql::Integer(after.second()));
            params.push(Sql::Text(after.spend_by.clone()));
            params.push(Sql::Text(after.ready_at.clone()));
            params.push(Sql::Text(after.work_id.clone()));
            " WHERE (burn_rank, (spend_by IS NULL OR spend_by = ''), (COALESCE(spend_by, '')), (COALESCE(ready_at, '')), work_id) > (?, ?, ?, ?, ?)"
        }
        None => "",
    };
    params.push(Sql::Integer(limit as i64));
    query(
        c,
        &format!(
            "SELECT {ITEM_COLUMNS} FROM work_items{predicate} ORDER BY burn_rank ASC, (spend_by IS NULL OR spend_by = '') ASC, COALESCE(spend_by, '') ASC, COALESCE(ready_at, '') ASC, work_id ASC LIMIT ?"
        ),
        &params,
    )
}

fn burn_key(row: &Row) -> WResult<BurnKey> {
    let burn_rank =
        py_int(&row[8]).ok_or_else(|| WErr::field_bound("request field is out of bounds"))?;
    let spend_by = if matches!(row[14], PyValue::Null) {
        String::new()
    } else {
        py_str(&row[14])
    };
    let ready_at = if matches!(row[15], PyValue::Null) {
        String::new()
    } else {
        py_str(&row[15])
    };
    Ok(BurnKey {
        burn_rank,
        spend_by,
        ready_at,
        work_id: py_str(&row[0]),
    })
}

fn review_after_future(value: Option<&PyValue>, now: &str) -> bool {
    match value {
        None | Some(PyValue::Null) => false,
        Some(PyValue::Str(text)) if text.is_empty() => false,
        Some(PyValue::Str(text)) => {
            let Some(parsed) = super::parse_iso_us(text) else {
                return true;
            };
            let Some(current) = super::parse_iso_us(now) else {
                return true;
            };
            parsed > current
        }
        Some(_) => true,
    }
}

fn source_policies(summary: &LinkSummary) -> Vec<String> {
    if summary.has_source_link && !summary.has_eligible_non_stale_source_link {
        return vec!["stale-source".into()];
    }
    match &summary.blocking_policy {
        None => Vec::new(),
        Some(policy) => vec![policy.clone()],
    }
}

fn exclusion_bucket(
    item: &PyValue,
    summary: &LinkSummary,
    now: &str,
    campaign_excluded: bool,
) -> Option<&'static str> {
    let status = item.get("status").and_then(py_text).unwrap_or("");
    if status != "ready" {
        return Some("not-ready");
    }
    let burn_eligible = item.get("burn_eligible").is_some_and(PyValue::truthy);
    if campaign_excluded || !burn_eligible {
        return Some("not-eligible");
    }
    match item.get("effective_acceptance") {
        Some(PyValue::Array(items)) if !items.is_empty() && items.len() <= ACCEPTANCE_MAX_ITEMS => {
        }
        _ => return Some("acceptance-required"),
    }
    if item
        .get("execution_mode")
        .and_then(py_text)
        .is_some_and(|mode| mode == "manual")
    {
        return Some("manual-mode");
    }
    if let Some(PyValue::Str(blocker)) = item.get("blocker") {
        if !blocker.is_empty() {
            return Some("blocker");
        }
    }
    if item.get("attempt_count").and_then(py_int).unwrap_or(0) >= ATTEMPT_LIMIT {
        return Some("attempt-limit");
    }
    if review_after_future(item.get("review_after"), now) {
        return Some("review-after");
    }
    if source_policies(summary)
        .iter()
        .any(|policy| policy != "eligible")
    {
        return Some("source-policy");
    }
    None
}

struct CandidateChecks {
    now: String,
    authority: CandidateAuthority,
    dependencies: Option<HashMap<String, String>>,
    graph_limit: Option<&'static str>,
}

impl CandidateChecks {
    fn new(caller_node: Option<&str>, now: String) -> Self {
        let authority = CandidateAuthority::new(caller_node, now.clone());
        Self {
            now,
            authority,
            dependencies: None,
            graph_limit: None,
        }
    }

    fn has_incident_edge(c: &Connection, work_id: &str) -> WResult<bool> {
        let rows = query(
            c,
            "SELECT 1 FROM work_edges WHERE source_work_id = ? OR target_work_id = ? LIMIT 1",
            &[sql_text(work_id), sql_text(work_id)],
        )?;
        Ok(!rows.is_empty())
    }

    fn refusal(
        &mut self,
        c: &Connection,
        work_id: &str,
        item: &PyValue,
    ) -> WResult<Option<&'static str>> {
        if self.dependencies.is_none() {
            let ledger = match load_ledger(c, true) {
                Ok(ledger) => ledger,
                Err(error) if error.code == "ready-graph-too-large" => {
                    self.dependencies = Some(HashMap::new());
                    self.graph_limit = Some("ready-graph-too-large");
                    Ledger {
                        edges: Vec::new(),
                        tasks: HashMap::new(),
                    }
                }
                Err(error) => return Err(error),
            };
            if self.dependencies.is_none() {
                let edges = normalize_edges(&ledger.edges);
                self.dependencies = Some(dependency_refusals(&edges, &ledger.tasks));
            }
        }
        if let Some(limit) = self.graph_limit {
            if Self::has_incident_edge(c, work_id)? {
                return Ok(Some(limit));
            }
        }
        if let Some(reason) = self.dependencies.as_ref().unwrap().get(work_id) {
            let code = match reason.as_str() {
                "parent_not_startable" => "parent-not-startable",
                "open_blockers" => "open-blockers",
                _ => "dependency-conflict",
            };
            return Ok(Some(code));
        }
        self.authority.refusal(c, work_id, Some(item))
    }
}

pub fn burn_queue(
    c: &Connection,
    q: &Query,
    caller_node: Option<&str>,
    clock: Option<&str>,
) -> WResult<PyValue> {
    let limit_raw = q.get("limit");
    let cursor_raw = q.get("cursor");
    // Python evaluates bounded arguments before burn_queue validates the range.
    precheck_limit_len(limit_raw, 100)?;
    let cursor_bounded = bounded_cursor(cursor_raw, 512)?;
    let page_size = parse_limit(limit_raw, BURN_PAGE_DEFAULT, 100)?;
    let cursor = match cursor_bounded {
        Some(raw) => Some(decode_cursor(
            raw,
            "burn",
            &["burn_rank", "spend_by", "ready_at", "work_id"],
        )?),
        None => None,
    };
    let mut after = match &cursor {
        Some(cursor) => {
            let burn_rank = cursor_int(cursor.get("burn_rank").unwrap_or(""))?;
            Some(BurnKey {
                burn_rank,
                spend_by: cursor.get("spend_by").unwrap_or("").to_string(),
                ready_at: cursor.get("ready_at").unwrap_or("").to_string(),
                work_id: cursor.get("work_id").unwrap_or("").to_string(),
            })
        }
        None => None,
    };
    let mut checks = CandidateChecks::new(caller_node, utc_now(clock));
    let mut exclusions: HashMap<&'static str, i64> =
        EXCLUSION_BUCKETS.iter().map(|name| (*name, 0)).collect();
    let mut eligible = Vec::new();
    let mut scanned = 0;
    while eligible.len() < page_size && scanned < BURN_SCAN_MAX {
        let chunk = BURN_SCAN_CHUNK.min(BURN_SCAN_MAX - scanned);
        let rows = burn_rows(c, after.as_ref(), chunk)?;
        if rows.is_empty() {
            break;
        }
        for row in rows {
            scanned += 1;
            after = Some(burn_key(&row)?);
            let work_id = py_str(&row[0]);
            let summary = link_summary(c, &work_id)?;
            let item = row_to_item(&row, &summary)?;
            let campaign_excluded = member_excluded(c, &work_id).unwrap_or(true);
            let mut bucket = exclusion_bucket(&item, &summary, &checks.now, campaign_excluded);
            if bucket.is_none() {
                bucket = checks.refusal(c, &work_id, &item)?;
            }
            if let Some(bucket) = bucket {
                if let Some(count) = exclusions.get_mut(bucket) {
                    *count += 1;
                }
            } else {
                eligible.push(item);
            }
            if eligible.len() >= page_size {
                break;
            }
        }
    }
    let next_cursor = match &after {
        Some(after) if !burn_rows(c, Some(after), 1)?.is_empty() => Some(encode_cursor(
            "burn",
            &[
                ("burn_rank", after.burn_rank.to_string()),
                ("spend_by", after.spend_by.clone()),
                ("ready_at", after.ready_at.clone()),
                ("work_id", after.work_id.clone()),
            ],
        )),
        _ => None,
    };
    let exclusion_fields: Vec<(&str, PyValue)> = EXCLUSION_BUCKETS
        .iter()
        .map(|name| (*name, PyValue::Int(*exclusions.get(name).unwrap_or(&0))))
        .collect();
    Ok(py_object(vec![
        ("items", PyValue::Array(eligible)),
        ("exclusions", py_object(exclusion_fields)),
        (
            "next_cursor",
            next_cursor.map_or(PyValue::Null, PyValue::Str),
        ),
    ]))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn review_after_follows_python_fromisoformat_forms() {
        let now = "2026-01-01T00:00:00+00:00";
        for past in [
            "20250101",
            "2025-W01-3",
            "2025-01-01T12",
            "20250101T120000",
            "2025-01-01T12:00:00.123456789",
            "2025-01-01T12:00:00+02:30",
            "2025-01-01T12:00:00 Z",
            "2025-01-01T12 Z",
            "2025-01-01T12 +02:00",
            "20250101T120Z",
            "2025-01-01T120Z",
            "2025-01-01T12:34:56:123456",
            "2025-01-01T12:34:56:123456+02:30",
            "2025-01-01T12:00:00.123456.789Z",
            "2025-01-01T12:00:00.123456.789+02:00",
            "20260101",
        ] {
            let value = PyValue::s(past);
            assert!(
                !review_after_future(Some(&value), now),
                "expected not future: {past}"
            );
        }
        for future in [
            "20260102",
            "2026-W01-5",
            "2026-01-02T00",
            "20260102T000000",
            "2025-02-30",
            "2025-01-01T12:00:00z",
            "2025-01-01T12:00:00.123456.789",
            "2025-01-01T12  Z",
            "not-a-timestamp",
        ] {
            let value = PyValue::s(future);
            assert!(
                review_after_future(Some(&value), now),
                "expected fail-closed future: {future}"
            );
        }
    }
}
