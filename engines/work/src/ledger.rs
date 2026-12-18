//! The task ledger (`.brigade/work/tasks.json`): fail-closed reads, normalized
//! atomic writes, and the dependency-edge readiness resolver.
//!
//! Tasks are kept as raw JSON objects so fields this crate does not interpret
//! survive a read-modify-write untouched.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io;

use crate::clock::Timestamp;
use crate::error::{ErrorKind, Result, WorkError};
use crate::fsio;
use crate::json::{self, Map, Value, object, py_strip, shlex_quote};
use crate::lock::{LedgerLock, acquire_ledger_lock};
use crate::workspace::{TASK_LEDGER_VERSION, TASK_SEAT_CLASSES, Workspace};

pub const EDGE_TYPES: [&str; 3] = ["blocks", "parent-child", "discovered-from"];
pub const TERMINAL_TASK_STATUSES: [&str; 3] = ["done", "cancelled", "dismissed"];

pub const REASON_CORRUPT_LEDGER: &str = "corrupt_ledger";
pub const REASON_UNSUPPORTED_LEDGER_VERSION: &str = "unsupported_ledger_version";
pub const REASON_UNKNOWN_EDGE_TYPE: &str = "unknown_edge_type";
pub const REASON_DEPENDENCY_CYCLE: &str = "dependency_cycle";
pub const REASON_MISSING_DEPENDENCY: &str = "missing_dependency";
pub const REASON_OPEN_CHILDREN: &str = "open_children";

/// A normalized dependency edge.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Edge {
    pub source: String,
    pub target: String,
    /// The stored type, verbatim. Anything but an exact [`EDGE_TYPES`] token
    /// blocks both endpoints.
    pub edge_type: String,
    pub id: Option<String>,
    pub created_at: Option<String>,
}

impl Edge {
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("source".into(), Value::str(self.source.clone()));
        map.insert("target".into(), Value::str(self.target.clone()));
        map.insert("type".into(), Value::str(self.edge_type.clone()));
        if let Some(id) = &self.id {
            map.insert("id".into(), Value::str(id.clone()));
        }
        if let Some(created_at) = &self.created_at {
            map.insert("created_at".into(), Value::str(created_at.clone()));
        }
        Value::Object(map)
    }

    fn sort_key(&self) -> (&str, &str, &str, &str) {
        (
            &self.edge_type,
            &self.source,
            &self.target,
            self.id.as_deref().unwrap_or(""),
        )
    }
}

fn stripped_nonempty(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(py_strip)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

/// `edges.normalize_edges`: drop malformed records, dedupe by
/// `(source, target, type)`, and sort.
pub fn normalize_edges(raw: Option<&Value>) -> Vec<Edge> {
    let Some(Value::Array(items)) = raw else {
        return Vec::new();
    };
    let mut edges: Vec<Edge> = Vec::new();
    let mut seen: BTreeSet<(String, String, String)> = BTreeSet::new();
    for item in items {
        if item.as_object().is_none() {
            continue;
        }
        let (Some(source), Some(target)) = (
            stripped_nonempty(item.get("source")),
            stripped_nonempty(item.get("target")),
        ) else {
            continue;
        };
        let edge_type = item
            .get("type")
            .and_then(Value::as_str)
            .unwrap_or("")
            .to_string();
        if !seen.insert((source.clone(), target.clone(), edge_type.clone())) {
            continue;
        }
        edges.push(Edge {
            source,
            target,
            edge_type,
            id: stripped_nonempty(item.get("id")),
            created_at: stripped_nonempty(item.get("created_at")),
        });
    }
    edges.sort_by(|a, b| a.sort_key().cmp(&b.sort_key()));
    edges
}

/// The parsed ledger document.
#[derive(Debug, Clone, PartialEq)]
pub struct Ledger {
    root: Map,
}

impl Default for Ledger {
    fn default() -> Self {
        Ledger::empty()
    }
}

impl Ledger {
    /// What Python returns when `tasks.json` does not exist.
    pub fn empty() -> Ledger {
        let mut root = Map::new();
        root.insert("version".into(), Value::int(TASK_LEDGER_VERSION));
        root.insert("tasks".into(), Value::Array(Vec::new()));
        root.insert("edges".into(), Value::Array(Vec::new()));
        Ledger { root }
    }

    /// Validate and normalize a decoded document (`_read_task_ledger` after `json.loads`).
    pub fn from_value(value: Value, path_text: &str) -> Result<Ledger> {
        let Value::Object(mut root) = value else {
            return Err(ledger_error(
                REASON_CORRUPT_LEDGER,
                format!("task ledger is corrupt (root must be an object): {path_text}"),
            )
            .with("path", path_text));
        };
        let unsupported = |message: String, version: Value| {
            ledger_error(REASON_UNSUPPORTED_LEDGER_VERSION, message)
                .with("path", path_text)
                .with("version", version)
                .with("supported", TASK_LEDGER_VERSION)
        };
        match root.get("version").cloned() {
            None => {}
            Some(Value::Int(text)) => {
                let negative = text.starts_with('-');
                let small = text.parse::<i64>().ok();
                if negative || small == Some(0) {
                    return Err(unsupported(
                        format!("task ledger has invalid version {text}: {path_text}"),
                        Value::Int(text),
                    ));
                }
                if small.is_none_or(|version| version > TASK_LEDGER_VERSION) {
                    return Err(unsupported(
                        format!(
                            "task ledger version {text} is newer than supported {TASK_LEDGER_VERSION}: {path_text}"
                        ),
                        Value::Int(text),
                    ));
                }
            }
            Some(other) => {
                return Err(unsupported(
                    format!(
                        "task ledger has invalid version {}: {path_text}",
                        other.py_repr()
                    ),
                    other,
                ));
            }
        }
        let mut ledger = Ledger {
            root: std::mem::take(&mut root),
        };
        ledger.normalize();
        Ok(ledger)
    }

    /// `edges.ensure_ledger_edges`: normalized edges, current version, a `tasks` list.
    fn normalize(&mut self) {
        let edges = normalize_edges(self.root.get("edges"));
        self.set_edges(&edges);
        self.root
            .insert("version".into(), Value::int(TASK_LEDGER_VERSION));
        if !matches!(self.root.get("tasks"), Some(Value::Array(_))) {
            self.root.insert("tasks".into(), Value::Array(Vec::new()));
        }
    }

    pub fn as_map(&self) -> &Map {
        &self.root
    }

    pub fn to_value(&self) -> Value {
        Value::Object(self.root.clone())
    }

    /// Every entry of `tasks`, including non-object entries, in stored order.
    pub fn tasks(&self) -> &[Value] {
        match self.root.get("tasks") {
            Some(Value::Array(items)) => items,
            _ => &[],
        }
    }

    pub(crate) fn tasks_mut(&mut self) -> &mut Vec<Value> {
        if !matches!(self.root.get("tasks"), Some(Value::Array(_))) {
            self.root.insert("tasks".into(), Value::Array(Vec::new()));
        }
        match self.root.get_mut("tasks") {
            Some(Value::Array(items)) => items,
            _ => unreachable!("tasks was just set to an array"),
        }
    }

    pub fn edges(&self) -> Vec<Edge> {
        normalize_edges(self.root.get("edges"))
    }

    pub(crate) fn set_edges(&mut self, edges: &[Edge]) {
        self.root.insert(
            "edges".into(),
            Value::Array(edges.iter().map(Edge::to_json).collect()),
        );
    }

    /// The index of the task with exactly this id, else of the only task whose
    /// id starts with it (`_find_task`).
    pub fn find_task_index(&self, task_id: &str) -> Option<usize> {
        let mut matches: Vec<usize> = Vec::new();
        for (index, task) in self.tasks().iter().enumerate() {
            if task.as_object().is_none() {
                continue;
            }
            match task.get("id") {
                Some(Value::Str(id)) if id == task_id => return Some(index),
                Some(Value::Str(id)) if id.starts_with(task_id) => matches.push(index),
                _ => {}
            }
        }
        if matches.len() == 1 {
            Some(matches[0])
        } else {
            None
        }
    }

    pub fn find_task(&self, task_id: &str) -> Option<&Value> {
        self.find_task_index(task_id)
            .map(|index| &self.tasks()[index])
    }

    /// `_task_map`: tasks by id, in first-seen order; a later duplicate id replaces the value.
    pub(crate) fn task_map(&self) -> TaskMap<'_> {
        let mut order: Vec<&str> = Vec::new();
        let mut by_id: BTreeMap<&str, &Value> = BTreeMap::new();
        for task in self.tasks() {
            if task.as_object().is_none() {
                continue;
            }
            if let Some(Value::Str(id)) = task.get("id") {
                if py_strip(id).is_empty() {
                    continue;
                }
                if by_id.insert(id.as_str(), task).is_none() {
                    order.push(id.as_str());
                }
            }
        }
        TaskMap { order, by_id }
    }

    /// Read `tasks.json`. A missing file is the empty ledger; anything
    /// unreadable, undecodable, or from a newer schema is an error.
    pub fn read(workspace: &Workspace) -> Result<Ledger> {
        let path = workspace.tasks_path();
        let path_text = path.display().to_string();
        let bytes = match fs::read(&path) {
            Ok(bytes) => bytes,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Ledger::empty()),
            Err(err) => {
                return Err(ledger_error(
                    REASON_CORRUPT_LEDGER,
                    format!("task ledger is unreadable: {path_text}"),
                )
                .with("path", path_text.as_str())
                .with("error", err.to_string()));
            }
        };
        let value = json::parse_bytes(&bytes).map_err(|err| {
            ledger_error(
                REASON_CORRUPT_LEDGER,
                format!("task ledger is corrupt (invalid JSON): {path_text}"),
            )
            .with("path", path_text.as_str())
            .with("error", err.to_string())
        })?;
        Ledger::from_value(value, &path_text)
    }

    /// Normalize and write `tasks.json` atomically. Callers must hold the
    /// task-ledger lock, which [`LedgerSession`] guarantees.
    pub(crate) fn write(&mut self, workspace: &Workspace) -> Result<()> {
        self.normalize();
        let path = workspace.tasks_path();
        fsio::write_json(&path, &self.to_value()).map_err(|err| WorkError::io("write", &path, &err))
    }
}

fn ledger_error(reason: &str, message: String) -> WorkError {
    WorkError::new(ErrorKind::Ledger, reason, message, 2)
}

pub(crate) struct TaskMap<'a> {
    order: Vec<&'a str>,
    by_id: BTreeMap<&'a str, &'a Value>,
}

impl<'a> TaskMap<'a> {
    pub(crate) fn get(&self, id: &str) -> Option<&'a Value> {
        self.by_id.get(id).copied()
    }

    pub(crate) fn contains(&self, id: &str) -> bool {
        self.by_id.contains_key(id)
    }

    fn in_order(&self) -> impl Iterator<Item = (&'a str, &'a Value)> + '_ {
        self.order.iter().map(|id| (*id, self.by_id[id]))
    }
}

/// `_status_of`: the task's status, `pending` when absent or blank, `missing` for no task.
pub fn status_of(task: Option<&Value>) -> String {
    let Some(task) = task else {
        return "missing".to_string();
    };
    match task.get("status") {
        Some(Value::Str(status)) if !py_strip(status).is_empty() => status.clone(),
        _ => "pending".to_string(),
    }
}

pub fn is_terminal_status(status: &str) -> bool {
    TERMINAL_TASK_STATUSES.contains(&status)
}

fn is_open_blocker_status(status: &str) -> bool {
    status != "missing" && !is_terminal_status(status)
}

fn text_of(task: Option<&Value>) -> String {
    match task.and_then(|task| task.get("text")) {
        Some(value) if value.is_truthy() => value.py_str(),
        _ => String::new(),
    }
}

/// `str(task.get(a) or task.get(b) or "")`.
pub(crate) fn first_truthy_str(task: &Value, keys: &[&str]) -> String {
    keys.iter()
        .filter_map(|key| task.get(key))
        .find(|value| value.is_truthy())
        .map(Value::py_str)
        .unwrap_or_default()
}

fn is_ready_candidate(task: &Value) -> bool {
    matches!(task.get("text"), Some(Value::Str(text)) if !py_strip(text).is_empty())
        && status_of(Some(task)) == "pending"
}

fn sorted_unique(map: &mut BTreeMap<String, Vec<String>>) {
    for values in map.values_mut() {
        values.sort();
        values.dedup();
    }
}

fn children_by_parent(edges: &[Edge]) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for edge in edges.iter().filter(|edge| edge.edge_type == "parent-child") {
        map.entry(edge.source.clone())
            .or_default()
            .push(edge.target.clone());
    }
    sorted_unique(&mut map);
    map
}

fn parents_by_child(edges: &[Edge]) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for edge in edges.iter().filter(|edge| edge.edge_type == "parent-child") {
        map.entry(edge.target.clone())
            .or_default()
            .push(edge.source.clone());
    }
    sorted_unique(&mut map);
    map
}

fn direct_blockers(edges: &[Edge]) -> BTreeMap<String, Vec<String>> {
    let mut map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for edge in edges.iter().filter(|edge| edge.edge_type == "blocks") {
        map.entry(edge.target.clone())
            .or_default()
            .push(edge.source.clone());
    }
    sorted_unique(&mut map);
    map
}

fn unknown_type_blocked_ids(edges: &[Edge]) -> BTreeSet<String> {
    let mut blocked = BTreeSet::new();
    for edge in edges {
        if !EDGE_TYPES.contains(&edge.edge_type.as_str()) {
            blocked.insert(edge.source.clone());
            blocked.insert(edge.target.clone());
        }
    }
    blocked
}

/// A cyclic strongly connected component of the `blocks` + `parent-child` graph.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Cycle {
    pub nodes: Vec<String>,
}

impl Cycle {
    pub fn to_json(&self) -> Value {
        object([
            ("reason", Value::str(REASON_DEPENDENCY_CYCLE)),
            ("nodes", json::string_array(self.nodes.iter().cloned())),
        ])
    }
}

/// `find_readiness_cycles`: iterative Tarjan over readiness-affecting edges.
pub fn find_readiness_cycles(edges: &[Edge]) -> Vec<Cycle> {
    let mut index_of: BTreeMap<&str, usize> = BTreeMap::new();
    let mut names: Vec<&str> = Vec::new();
    let mut adjacency: Vec<BTreeSet<usize>> = Vec::new();
    for edge in edges {
        if edge.edge_type != "blocks" && edge.edge_type != "parent-child" {
            continue;
        }
        let mut endpoints = [0usize; 2];
        for (slot, name) in endpoints
            .iter_mut()
            .zip([edge.source.as_str(), edge.target.as_str()])
        {
            *slot = *index_of.entry(name).or_insert_with(|| {
                names.push(name);
                adjacency.push(BTreeSet::new());
                names.len() - 1
            });
        }
        adjacency[endpoints[0]].insert(endpoints[1]);
    }
    let count = names.len();
    let neighbors: Vec<Vec<usize>> = adjacency
        .iter()
        .map(|set| set.iter().copied().collect())
        .collect();
    const UNVISITED: usize = usize::MAX;
    let mut indices = vec![UNVISITED; count];
    let mut lowlink = vec![0usize; count];
    let mut on_stack = vec![false; count];
    let mut stack: Vec<usize> = Vec::new();
    let mut next_index = 0usize;
    let mut cycles: Vec<Cycle> = Vec::new();
    for root in 0..count {
        if indices[root] != UNVISITED {
            continue;
        }
        let mut frames: Vec<(usize, usize)> = Vec::new();
        indices[root] = next_index;
        lowlink[root] = next_index;
        next_index += 1;
        stack.push(root);
        on_stack[root] = true;
        frames.push((root, 0));
        while let Some(&(node, cursor)) = frames.last() {
            if cursor < neighbors[node].len() {
                frames.last_mut().expect("frame exists").1 += 1;
                let neighbor = neighbors[node][cursor];
                if indices[neighbor] == UNVISITED {
                    indices[neighbor] = next_index;
                    lowlink[neighbor] = next_index;
                    next_index += 1;
                    stack.push(neighbor);
                    on_stack[neighbor] = true;
                    frames.push((neighbor, 0));
                } else if on_stack[neighbor] {
                    lowlink[node] = lowlink[node].min(indices[neighbor]);
                }
                continue;
            }
            frames.pop();
            if let Some(&(parent, _)) = frames.last() {
                lowlink[parent] = lowlink[parent].min(lowlink[node]);
            }
            if lowlink[node] != indices[node] {
                continue;
            }
            let mut component: Vec<usize> = Vec::new();
            loop {
                let member = stack.pop().expect("component members are on the stack");
                on_stack[member] = false;
                component.push(member);
                if member == node {
                    break;
                }
            }
            if component.len() > 1 || adjacency[node].contains(&node) {
                let mut nodes: Vec<String> =
                    component.iter().map(|&i| names[i].to_string()).collect();
                nodes.sort();
                cycles.push(Cycle { nodes });
            }
        }
    }
    cycles.sort_by(|a, b| a.nodes.cmp(&b.nodes));
    cycles
}

fn ancestor_ids(task_id: &str, parents: &BTreeMap<String, Vec<String>>) -> Vec<String> {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut stack: Vec<String> = parents.get(task_id).cloned().unwrap_or_default();
    while let Some(parent) = stack.pop() {
        if !seen.insert(parent.clone()) {
            continue;
        }
        if let Some(more) = parents.get(&parent) {
            stack.extend(more.iter().cloned());
        }
    }
    seen.into_iter().collect()
}

/// An unfinished task that blocks another, and the path it blocks through.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenBlocker {
    pub id: String,
    pub title: String,
    pub status: String,
    pub via: Vec<String>,
}

impl OpenBlocker {
    pub fn to_json(&self) -> Value {
        object([
            ("id", Value::str(self.id.clone())),
            ("title", Value::str(self.title.clone())),
            ("status", Value::str(self.status.clone())),
            ("via", json::string_array(self.via.iter().cloned())),
        ])
    }
}

/// A dependency edge whose source task does not exist.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct MissingDependency {
    pub id: String,
    pub via: Vec<String>,
    /// `brigade work task edge remove ...` commands that would drop the dangling edge.
    pub repair_commands: Vec<String>,
}

impl MissingDependency {
    pub fn to_json(&self) -> Value {
        object([
            ("id", Value::str(self.id.clone())),
            ("via", json::string_array(self.via.iter().cloned())),
            ("status", Value::str("missing")),
            (
                "repair_commands",
                json::string_array(self.repair_commands.iter().cloned()),
            ),
        ])
    }
}

/// Why a pending task is not ready.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BlockedTask {
    pub id: String,
    pub title: String,
    pub status: String,
    /// `unknown_edge_type`, `parent_not_startable`, `dependency_cycle`,
    /// `missing_dependency`, `open_blockers`, or `not_ready`.
    pub reason: String,
    pub blockers: Vec<OpenBlocker>,
    pub blocking_dependencies: Vec<OpenBlocker>,
    pub missing_dependencies: Vec<MissingDependency>,
    /// False for the synthetic `not_ready` entry, which Python emits without
    /// the two dependency lists.
    pub has_dependency_lists: bool,
}

impl BlockedTask {
    pub fn to_json(&self) -> Value {
        let list =
            |items: &[OpenBlocker]| Value::Array(items.iter().map(OpenBlocker::to_json).collect());
        let mut map = Map::new();
        map.insert("id".into(), Value::str(self.id.clone()));
        map.insert("title".into(), Value::str(self.title.clone()));
        map.insert("status".into(), Value::str(self.status.clone()));
        map.insert("reason".into(), Value::str(self.reason.clone()));
        map.insert("blockers".into(), list(&self.blockers));
        if self.has_dependency_lists {
            map.insert(
                "blocking_dependencies".into(),
                list(&self.blocking_dependencies),
            );
            map.insert(
                "missing_dependencies".into(),
                Value::Array(
                    self.missing_dependencies
                        .iter()
                        .map(MissingDependency::to_json)
                        .collect(),
                ),
            );
        }
        Value::Object(map)
    }
}

/// A task that can be started now.
#[derive(Debug, Clone, PartialEq)]
pub struct ReadyTask {
    pub id: String,
    pub text: String,
    pub status: String,
    /// Stored verbatim; `"manual"` when absent.
    pub source: Value,
    /// Stored verbatim; `"task"` when absent.
    pub task_type: Value,
    /// Stored verbatim; `"normal"` when absent.
    pub priority: Value,
    pub created_at: Value,
    pub seat_class: Option<String>,
    pub spend_by: Option<String>,
}

impl ReadyTask {
    pub fn to_json(&self) -> Value {
        let mut map = Map::new();
        map.insert("id".into(), Value::str(self.id.clone()));
        map.insert("text".into(), Value::str(self.text.clone()));
        map.insert("status".into(), Value::str(self.status.clone()));
        map.insert("source".into(), self.source.clone());
        map.insert("type".into(), self.task_type.clone());
        map.insert("priority".into(), self.priority.clone());
        map.insert("created_at".into(), self.created_at.clone());
        if let Some(seat_class) = &self.seat_class {
            map.insert("seat_class".into(), Value::str(seat_class.clone()));
        }
        if let Some(spend_by) = &self.spend_by {
            map.insert("spend_by".into(), Value::str(spend_by.clone()));
        }
        Value::Object(map)
    }

    fn created_key(&self) -> String {
        if self.created_at.is_truthy() {
            self.created_at.py_str()
        } else {
            String::new()
        }
    }

    /// `claiming.ready_sort_key`: priority rank, then `created_at`, then id.
    pub(crate) fn claim_sort_key(&self) -> (u8, String, String) {
        (
            priority_rank(&self.priority),
            self.created_key(),
            self.id.clone(),
        )
    }
}

/// `constants.PRIORITY_RANK`, with unknown values ranked as `normal`.
pub fn priority_rank(value: &Value) -> u8 {
    let text = value.as_str().map(|text| py_strip(text).to_lowercase());
    match text.as_deref() {
        Some("urgent") => 0,
        Some("high") => 1,
        Some("low") => 3,
        _ => 2,
    }
}

/// The computed ready set and its diagnostics (`edges.ReadinessResult`).
#[derive(Debug, Clone, PartialEq)]
pub struct Readiness {
    pub ready: Vec<ReadyTask>,
    pub blocked: Vec<BlockedTask>,
    pub cycles: Vec<Cycle>,
    pub orphans: Vec<MissingDependency>,
    pub parents: Vec<String>,
    pub unknown_type_count: usize,
    pub unknown_types: Vec<String>,
}

impl Readiness {
    /// `ReadinessResult.as_dict(explain=...)`.
    pub fn to_json(&self, explain: bool) -> Value {
        let mut map = Map::new();
        map.insert(
            "ready".into(),
            Value::Array(self.ready.iter().map(ReadyTask::to_json).collect()),
        );
        map.insert("ready_count".into(), self.ready.len().into());
        map.insert("blocked_count".into(), self.blocked.len().into());
        map.insert("cycle_count".into(), self.cycles.len().into());
        map.insert("orphan_count".into(), self.orphans.len().into());
        map.insert(
            "parent_ids".into(),
            json::string_array(self.parents.iter().cloned()),
        );
        map.insert("unknown_type_count".into(), self.unknown_type_count.into());
        map.insert(
            "unknown_types".into(),
            json::string_array(self.unknown_types.iter().cloned()),
        );
        if explain {
            map.insert(
                "blocked".into(),
                Value::Array(self.blocked.iter().map(BlockedTask::to_json).collect()),
            );
            map.insert(
                "cycles".into(),
                Value::Array(self.cycles.iter().map(Cycle::to_json).collect()),
            );
            map.insert(
                "orphans".into(),
                Value::Array(
                    self.orphans
                        .iter()
                        .map(MissingDependency::to_json)
                        .collect(),
                ),
            );
        }
        Value::Object(map)
    }

    pub fn is_ready(&self, task_id: &str) -> bool {
        self.ready.iter().any(|item| item.id == task_id)
    }
}

fn blocker_paths(
    task_id: &str,
    tasks: &TaskMap<'_>,
    blockers: &BTreeMap<String, Vec<String>>,
    parents: &BTreeMap<String, Vec<String>>,
    edges: &[Edge],
) -> (Vec<OpenBlocker>, Vec<MissingDependency>) {
    let mut open: Vec<OpenBlocker> = Vec::new();
    let mut orphans: Vec<MissingDependency> = Vec::new();
    let mut consider = |blocker_id: &str, via: Vec<String>| {
        let task = tasks.get(blocker_id);
        let status = status_of(task);
        if status == "missing" {
            if !orphans.iter().any(|item| item.id == blocker_id) {
                orphans.push(MissingDependency {
                    id: blocker_id.to_string(),
                    via,
                    repair_commands: Vec::new(),
                });
            }
            return;
        }
        if !is_open_blocker_status(&status) || open.iter().any(|item| item.id == blocker_id) {
            return;
        }
        open.push(OpenBlocker {
            id: blocker_id.to_string(),
            title: text_of(task),
            status,
            via,
        });
    };
    for blocker_id in blockers.get(task_id).into_iter().flatten() {
        consider(blocker_id, vec![task_id.to_string()]);
    }
    let ancestors = ancestor_ids(task_id, parents);
    for ancestor in &ancestors {
        if !tasks.contains(ancestor) {
            consider(ancestor, vec![task_id.to_string()]);
        }
        for blocker_id in blockers.get(ancestor).into_iter().flatten() {
            consider(blocker_id, vec![ancestor.clone(), task_id.to_string()]);
        }
    }
    for orphan in &mut orphans {
        for edge in edges {
            let affects = edge.edge_type == "blocks" || edge.edge_type == "parent-child";
            let targets_dependency = edge.target == task_id || ancestors.contains(&edge.target);
            if !(affects && edge.source == orphan.id && targets_dependency) {
                continue;
            }
            let mut command = "brigade work task edge remove".to_string();
            match &edge.id {
                Some(id) if !id.is_empty() => {
                    command.push_str(&format!(" --id {}", shlex_quote(id)))
                }
                _ => command.push_str(&format!(
                    " --type {} --source {} --edge-target {}",
                    shlex_quote(&edge.edge_type),
                    shlex_quote(&edge.source),
                    shlex_quote(&edge.target)
                )),
            }
            orphan.repair_commands.push(command);
        }
    }
    open.sort_by(|a, b| (&a.id, &a.via).cmp(&(&b.id, &b.via)));
    orphans.sort_by(|a, b| (&a.id, &a.via).cmp(&(&b.id, &b.via)));
    (open, orphans)
}

/// `edges.resolve_readiness`: which pending tasks can start, and why the rest cannot.
pub fn resolve_readiness(ledger: &Ledger) -> Readiness {
    let edges = ledger.edges();
    let tasks = ledger.task_map();
    let parent_set: BTreeSet<String> = edges
        .iter()
        .filter(|edge| edge.edge_type == "parent-child")
        .map(|edge| edge.source.clone())
        .collect();
    let blockers = direct_blockers(&edges);
    let parents = parents_by_child(&edges);
    let cycles = find_readiness_cycles(&edges);
    let cycle_nodes: BTreeSet<&str> = cycles
        .iter()
        .flat_map(|cycle| cycle.nodes.iter().map(String::as_str))
        .collect();
    let unknown_blocked = unknown_type_blocked_ids(&edges);

    let mut candidates: Vec<(&str, &Value)> = tasks
        .in_order()
        .filter(|(_, task)| is_ready_candidate(task))
        .collect();
    candidates.sort_by_cached_key(|(_, task)| first_truthy_str(task, &["created_at", "id"]));

    let mut ready: Vec<ReadyTask> = Vec::new();
    let mut blocked: Vec<BlockedTask> = Vec::new();
    let mut orphans: Vec<MissingDependency> = Vec::new();
    for (task_id, task) in candidates {
        let (open, missing) = blocker_paths(task_id, &tasks, &blockers, &parents, &edges);
        orphans.extend(missing.iter().cloned());
        let reason = if unknown_blocked.contains(task_id) {
            Some(REASON_UNKNOWN_EDGE_TYPE)
        } else if parent_set.contains(task_id) {
            Some("parent_not_startable")
        } else if cycle_nodes.contains(task_id) {
            Some(REASON_DEPENDENCY_CYCLE)
        } else if !missing.is_empty() {
            Some(REASON_MISSING_DEPENDENCY)
        } else if !open.is_empty() {
            Some("open_blockers")
        } else {
            None
        };
        if let Some(reason) = reason {
            let shown = matches!(reason, "open_blockers" | REASON_MISSING_DEPENDENCY);
            blocked.push(BlockedTask {
                id: task_id.to_string(),
                title: text_of(Some(task)),
                status: status_of(Some(task)),
                reason: reason.to_string(),
                blockers: if shown { open.clone() } else { Vec::new() },
                blocking_dependencies: open,
                missing_dependencies: missing,
                has_dependency_lists: true,
            });
            continue;
        }
        let metadata = task
            .get("metadata")
            .filter(|value| value.as_object().is_some());
        let seat_class = metadata
            .and_then(|meta| meta.get("seat_class"))
            .and_then(Value::as_str)
            .map(py_strip)
            .filter(|seat| TASK_SEAT_CLASSES.contains(seat))
            .map(str::to_string);
        let spend_by = metadata
            .and_then(|meta| meta.get("spend_by"))
            .and_then(Value::as_str)
            .map(py_strip)
            .filter(|spend| Timestamp::parse_iso(spend).is_some())
            .map(str::to_string);
        ready.push(ReadyTask {
            id: task_id.to_string(),
            text: text_of(Some(task)),
            status: status_of(Some(task)),
            source: task
                .get("source")
                .cloned()
                .unwrap_or_else(|| Value::str("manual")),
            task_type: task
                .get("type")
                .cloned()
                .unwrap_or_else(|| Value::str("task")),
            priority: task
                .get("priority")
                .cloned()
                .unwrap_or_else(|| Value::str("normal")),
            created_at: task.get("created_at").cloned().unwrap_or(Value::Null),
            seat_class,
            spend_by,
        });
    }
    ready.sort_by_cached_key(|item| (item.created_key(), item.id.clone()));
    blocked.sort_by(|a, b| a.id.cmp(&b.id));
    let mut seen: BTreeSet<(String, Vec<String>)> = BTreeSet::new();
    orphans.retain(|item| seen.insert((item.id.clone(), item.via.clone())));
    orphans.sort_by(|a, b| (&a.id, &a.via).cmp(&(&b.id, &b.via)));

    let unknown: Vec<&Edge> = edges
        .iter()
        .filter(|edge| !EDGE_TYPES.contains(&edge.edge_type.as_str()))
        .collect();
    let unknown_types: BTreeSet<String> =
        unknown.iter().map(|edge| edge.edge_type.clone()).collect();
    Readiness {
        ready,
        blocked,
        cycles,
        orphans,
        parents: parent_set.into_iter().collect(),
        unknown_type_count: unknown.len(),
        unknown_types: unknown_types.into_iter().collect(),
    }
}

/// `claiming.readiness_block_for_task`: the blocked entry for a task that is not
/// ready, or `None` when it is.
pub fn readiness_block_for_task(ledger: &Ledger, task_id: &str) -> Option<BlockedTask> {
    let resolution = resolve_readiness(ledger);
    if resolution.is_ready(task_id) {
        return None;
    }
    if let Some(found) = resolution
        .blocked
        .into_iter()
        .find(|item| item.id == task_id)
    {
        return Some(found);
    }
    // Python keys this fallback map by `str(task.get("id"))` over truthy ids; the last wins.
    let task = ledger.tasks().iter().rfind(|task| {
        task.as_object().is_some()
            && task
                .get("id")
                .is_some_and(|id| id.is_truthy() && id.py_str() == task_id)
    });
    let status = match task {
        Some(task) => {
            let status = first_truthy_str(task, &["status"]);
            if status.is_empty() {
                "pending".to_string()
            } else {
                status
            }
        }
        None => "missing".to_string(),
    };
    Some(BlockedTask {
        id: task_id.to_string(),
        title: text_of(task),
        status,
        reason: "not_ready".to_string(),
        blockers: Vec::new(),
        blocking_dependencies: Vec::new(),
        missing_dependencies: Vec::new(),
        has_dependency_lists: false,
    })
}

/// A non-terminal child of a parent task.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OpenChild {
    pub id: String,
    pub title: String,
    pub status: String,
}

impl OpenChild {
    pub fn to_json(&self) -> Value {
        object([
            ("id", Value::str(self.id.clone())),
            ("title", Value::str(self.title.clone())),
            ("status", Value::str(self.status.clone())),
        ])
    }
}

/// `edges.open_children_for_parent`.
pub fn open_children_for_parent(ledger: &Ledger, parent_id: &str) -> Vec<OpenChild> {
    let edges = ledger.edges();
    let tasks = ledger.task_map();
    children_by_parent(&edges)
        .get(parent_id)
        .into_iter()
        .flatten()
        .filter_map(|child_id| {
            let task = tasks.get(child_id);
            let status = status_of(task);
            (!is_terminal_status(&status)).then(|| OpenChild {
                id: child_id.clone(),
                title: text_of(task),
                status,
            })
        })
        .collect()
}

/// A parent whose children are all terminal after a close.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CompletableParent {
    pub id: String,
    pub title: String,
    pub status: String,
    pub children: Vec<String>,
}

impl CompletableParent {
    pub fn to_json(&self) -> Value {
        object([
            ("id", Value::str(self.id.clone())),
            ("title", Value::str(self.title.clone())),
            ("status", Value::str(self.status.clone())),
            (
                "children",
                json::string_array(self.children.iter().cloned()),
            ),
        ])
    }
}

/// `edges.close_side_effects`: what closing `closed_task_id` unblocked. The task
/// must already be terminal in `ledger`.
pub fn close_side_effects(
    ledger: &Ledger,
    closed_task_id: &str,
) -> (Vec<ReadyTask>, Vec<CompletableParent>) {
    let edges = ledger.edges();
    let tasks = ledger.task_map();
    let after = resolve_readiness(ledger);
    let children = children_by_parent(&edges);
    let mut affected: BTreeSet<String> = edges
        .iter()
        .filter(|edge| edge.edge_type == "blocks" && edge.source == closed_task_id)
        .map(|edge| edge.target.clone())
        .collect();
    let mut stack: Vec<String> = affected.iter().cloned().collect();
    while let Some(node) = stack.pop() {
        for child in children.get(&node).into_iter().flatten() {
            if affected.insert(child.clone()) {
                stack.push(child.clone());
            }
        }
    }
    let newly_unblocked: Vec<ReadyTask> = after
        .ready
        .into_iter()
        .filter(|item| affected.contains(&item.id))
        .collect();
    let mut completable: Vec<CompletableParent> = Vec::new();
    for parent_id in parents_by_child(&edges)
        .get(closed_task_id)
        .into_iter()
        .flatten()
    {
        let Some(kids) = children.get(parent_id).filter(|kids| !kids.is_empty()) else {
            continue;
        };
        if kids
            .iter()
            .all(|child| is_terminal_status(&status_of(tasks.get(child))))
        {
            let parent = tasks.get(parent_id);
            completable.push(CompletableParent {
                id: parent_id.clone(),
                title: text_of(parent),
                status: status_of(parent),
                children: kids.clone(),
            });
        }
    }
    completable.sort_by(|a, b| a.id.cmp(&b.id));
    (newly_unblocked, completable)
}

/// A read-modify-write transaction on the task ledger. Holds the cross-process
/// task-ledger lock from [`LedgerSession::begin`] until it is dropped, so the
/// ledger it read cannot change underneath it; nothing is written without
/// [`LedgerSession::commit`].
pub struct LedgerSession<'a> {
    workspace: &'a Workspace,
    pub ledger: Ledger,
    _lock: LedgerLock,
}

impl<'a> LedgerSession<'a> {
    /// Take the lock (waiting up to the workspace's deadline), then read the ledger.
    pub fn begin(workspace: &'a Workspace) -> Result<LedgerSession<'a>> {
        let lock = acquire_ledger_lock(workspace)?;
        let ledger = Ledger::read(workspace)?;
        Ok(LedgerSession {
            workspace,
            ledger,
            _lock: lock,
        })
    }

    pub fn workspace(&self) -> &Workspace {
        self.workspace
    }

    /// Write the ledger atomically, then release the lock.
    pub fn commit(mut self) -> Result<()> {
        self.ledger.write(self.workspace)
    }
}
