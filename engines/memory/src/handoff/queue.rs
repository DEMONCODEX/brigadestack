//! The draft queue: `handoff list`, `handoff show` and the ingest receipts
//! they reconcile against (`handoff_cmd/drafts.py`, `handoff_cmd/sources.py`).
//!
//! Everything here reads. Python's `handoff list` also rewrites
//! `archive.jsonl` when a receipt changes an archived record; this port
//! returns the refreshed records and leaves the file alone.
use super::lint::{LintContext, LintResult, lint_file};
use super::sections::{canonicalize, casefold, parse_sections};
use super::{
    HANDOFF_DRAFT_STALE_HOURS, IGNORED_HANDOFF_NAME, SOURCES_REL, WRITER_INBOXES,
    archive_records_path, ingest_runs_root, state_root,
};
use crate::pyjson::{self, Style};
use crate::pytext::{py_float_repr, py_splitlines, py_trim};
use crate::{Error, Result, fsio, pytime};
use serde_json::{Map, Value, json};
use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

const SCANNER_KEYS: [&str; 8] = [
    "scanner_id",
    "scanner_source",
    "scanner_run_id",
    "scanner_receipt_path",
    "scanner_output_path_snapshot",
    "scanner_import_path",
    "sweep_id",
    "sweep_issue_id",
];
const LESSON_OUTBOX_REL: &str = ".brigade/lesson-review";

/// One inbox an ingester watches.
#[derive(Clone, Debug, PartialEq)]
pub struct WatchedInbox {
    pub root: PathBuf,
    pub inbox: String,
}

fn resolved(path: &Path) -> PathBuf {
    fsio::resolve(&fsio::expand_user(path))
}

fn under(target: &Path, value: &str) -> PathBuf {
    let path = fsio::expand_user(Path::new(value));
    fsio::resolve(&if path.is_absolute() {
        path
    } else {
        target.join(path)
    })
}

fn normalize_inbox(value: &str) -> String {
    let normalized = py_trim(value).replace('\\', "/");
    let normalized = normalized.trim_matches('/');
    normalized
        .strip_prefix("./")
        .unwrap_or(normalized)
        .to_string()
}

/// `_load_sources`: the watched inboxes of `.brigade/handoff-sources.json`.
/// The error is the reason the file is invalid.
pub fn load_sources(
    target: &Path,
    sources_path: &Path,
) -> std::result::Result<Vec<WatchedInbox>, String> {
    let data =
        fsio::read_bounded(sources_path, fsio::MAX_STATE_BYTES).map_err(|error| match error {
            fsio::ReadError::TooLarge => "file is too large".to_string(),
            fsio::ReadError::Io(error) => error.to_string(),
        })?;
    let payload: Value =
        serde_json::from_slice(&data).map_err(|error| format!("invalid JSON: {error}"))?;
    let payload = payload.as_object().ok_or("root must be a JSON object")?;
    let sources = payload
        .get("sources")
        .and_then(Value::as_array)
        .ok_or("sources must be a list")?;
    let defaults = || {
        WRITER_INBOXES
            .iter()
            .map(|(_, rel)| (*rel).to_string())
            .collect::<Vec<_>>()
    };
    let lesson_outbox = fsio::resolve(&target.join(LESSON_OUTBOX_REL));
    let mut watched = Vec::new();
    for (index, entry) in sources.iter().enumerate() {
        let (root, inboxes) = match entry {
            Value::String(root) => (Some(root.as_str()), Some(defaults())),
            Value::Object(entry) => (
                entry.get("root").map_or(Some("."), Value::as_str),
                match entry.get("inboxes") {
                    None => Some(defaults()),
                    Some(Value::Array(items)) => items
                        .iter()
                        .map(|item| item.as_str().map(str::to_string))
                        .collect(),
                    Some(_) => None,
                },
            ),
            _ => return Err(format!("sources[{index}] must be an object or string")),
        };
        let root = root
            .filter(|root| !py_trim(root).is_empty())
            .ok_or_else(|| format!("sources[{index}].root must be a non-empty string"))?;
        let inboxes =
            inboxes.ok_or_else(|| format!("sources[{index}].inboxes must be a list of strings"))?;
        let root = under(target, root);
        for inbox in inboxes {
            let normalized = normalize_inbox(&inbox);
            if normalized.is_empty() {
                continue;
            }
            if fsio::resolve(&root.join(&normalized)).starts_with(&lesson_outbox) {
                return Err(format!(
                    "sources[{index}].inboxes may not include the lesson review outbox"
                ));
            }
            watched.push(WatchedInbox {
                root: root.clone(),
                inbox: normalized,
            });
        }
    }
    if let Some(ingestor) = payload.get("ingestor").filter(|value| !value.is_null()) {
        let ingestor = ingestor.as_object().ok_or("ingestor must be an object")?;
        let truthy = |key: &str| ingestor.get(key).filter(|value| json_truthy(value));
        if let Some(log) = truthy("last_run_log")
            .or(truthy("log_path"))
            .or(truthy("latest_log"))
        {
            if log.as_str().is_none_or(|log| py_trim(log).is_empty()) {
                return Err("ingestor.last_run_log must be a non-empty string".into());
            }
            if ingestor
                .get("stale_after_minutes")
                .is_some_and(|v| !v.as_i64().is_some_and(|n| n >= 1) || v.is_f64())
            {
                return Err("ingestor.stale_after_minutes must be a positive integer".into());
            }
            if ingestor.get("warning_patterns").is_some_and(|v| {
                !v.as_array()
                    .is_some_and(|items| items.iter().all(Value::is_string))
            }) {
                return Err("ingestor.warning_patterns must be a list of strings".into());
            }
        }
    }
    Ok(watched)
}

/// Python truthiness of a JSON value.
fn json_truthy(value: &Value) -> bool {
    match value {
        Value::Null => false,
        Value::Bool(b) => *b,
        Value::Number(n) => n.as_f64().is_some_and(|f| f != 0.0),
        Value::String(s) => !s.is_empty(),
        Value::Array(items) => !items.is_empty(),
        Value::Object(map) => !map.is_empty(),
    }
}

/// `str(value)` for a JSON scalar. `None` for a list or an object, whose
/// Python repr this port does not reproduce; callers skip those.
fn py_str(value: &Value) -> Option<String> {
    Some(match value {
        Value::Null => "None".into(),
        Value::Bool(true) => "True".into(),
        Value::Bool(false) => "False".into(),
        Value::Number(n) if n.is_f64() => py_float_repr(n.as_f64()?),
        Value::Number(n) => n.to_string(),
        Value::String(s) => s.clone(),
        _ => return None,
    })
}

struct InboxSpec {
    path: PathBuf,
    label: String,
    watched: bool,
}

/// `_draft_inbox_specs`: the writer inboxes plus every configured inbox, the
/// source config errors, and whether a config was loaded.
fn inbox_specs(target: &Path, sources: Option<&Path>) -> (Vec<InboxSpec>, Vec<String>, bool) {
    let sources_path = sources.map_or_else(|| target.join(SOURCES_REL), resolved);
    let (watched, errors, loaded) = if sources_path.is_file() {
        match load_sources(target, &sources_path) {
            Ok(watched) => (watched, Vec::new(), true),
            Err(reason) => (
                Vec::new(),
                vec![format!(
                    "invalid handoff source config {}: {reason}",
                    sources_path.display()
                )],
                false,
            ),
        }
    } else if sources.is_some() {
        (
            Vec::new(),
            vec![format!(
                "handoff source config not found: {}",
                sources_path.display()
            )],
            false,
        )
    } else {
        (Vec::new(), Vec::new(), false)
    };
    let watched_paths: Vec<PathBuf> = watched
        .iter()
        .map(|item| fsio::resolve(&item.root.join(&item.inbox)))
        .collect();
    let mut specs: Vec<InboxSpec> = Vec::new();
    let mut put = |spec: InboxSpec| match specs
        .iter_mut()
        .find(|s| s.path == spec.path && s.label == spec.label)
    {
        Some(slot) => *slot = spec,
        None => specs.push(spec),
    };
    for (_, rel) in WRITER_INBOXES {
        let path = fsio::resolve(&target.join(rel));
        let watched = watched_paths.contains(&path);
        put(InboxSpec {
            path,
            label: rel.to_string(),
            watched,
        });
    }
    for (item, path) in watched.iter().zip(&watched_paths) {
        let label = if item.root == target {
            item.inbox.clone()
        } else {
            path.to_string_lossy().into_owned()
        };
        put(InboxSpec {
            path: path.clone(),
            label,
            watched: true,
        });
    }
    (specs, errors, loaded)
}

/// One ingest run, normalized (`_normalize_ingest_receipt`). `raw` is the
/// normalized JSON object, `outcomes` included.
#[derive(Clone, Debug, PartialEq)]
pub struct IngestReceipt {
    pub run_id: String,
    pub started_at: Option<String>,
    pub completed_at: Option<String>,
    pub log_path: String,
    pub raw: Map<String, Value>,
}
impl IngestReceipt {
    /// The per-handoff outcomes: `path`, `status` (`ingested`, `skipped` or
    /// `failed`), `run_id`, `completed_at`, `log_path` and the targets.
    pub fn outcomes(&self) -> &[Value] {
        self.raw
            .get("outcomes")
            .and_then(Value::as_array)
            .map_or(&[], Vec::as_slice)
    }
    fn len(&self, key: &str) -> usize {
        self.raw
            .get(key)
            .and_then(Value::as_array)
            .map_or(0, Vec::len)
    }
    /// `_receipt_summary`: the `latest_ingest_run` object of the queue payload.
    pub fn summary(&self) -> Value {
        let mut counts: BTreeMap<String, u64> = BTreeMap::new();
        for outcome in self.outcomes() {
            let status = outcome
                .get("status")
                .and_then(Value::as_str)
                .filter(|s| !s.is_empty());
            *counts
                .entry(status.unwrap_or("unknown").to_string())
                .or_default() += 1;
        }
        let get = |key: &str| self.raw.get(key).cloned().unwrap_or(Value::Null);
        json!({
            "run_id": self.run_id,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "source_root": get("source_root"),
            "inbox_paths": get("inbox_paths"),
            "warning_count": get("warning_count"),
            "warning_events": get("warning_events"),
            "malformed": self.len("malformed_handoff_paths"),
            "unreachable_sources": self.len("unreachable_sources"),
            "no_reply": get("no_reply"),
            "safe_summary": get("safe_summary"),
            "log_path": self.log_path,
            "outcome_counts": counts,
            "processed": self.len("processed_handoff_paths"),
            "skipped": self.len("skipped_handoff_paths"),
            "failed": self.len("failed_handoff_paths"),
        })
    }
}

fn receipt_list(value: Option<&Value>) -> Vec<Value> {
    match value {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(items)) => items.clone(),
        Some(other) => vec![other.clone()],
    }
}

fn nonblank(value: Option<&Value>) -> Option<String> {
    value
        .and_then(Value::as_str)
        .map(py_trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
}

fn receipt_path_value(item: &Value) -> Option<String> {
    match item {
        Value::String(_) => nonblank(Some(item)),
        Value::Object(map) => ["handoff_path", "path", "draft_path"]
            .iter()
            .find_map(|key| nonblank(map.get(*key))),
        _ => None,
    }
}

fn receipt_target_value(item: &Value) -> Option<String> {
    let map = item.as_object()?;
    [
        "target",
        "target_card",
        "target_document",
        "card",
        "document",
    ]
    .iter()
    .find_map(|key| nonblank(map.get(*key)))
}

/// `_path_match_keys`: the spellings one handoff path is matched under: as
/// written, its file name, and resolved under `target`. Python iterates a
/// set here; this order is fixed.
fn path_match_keys(target: &Path, value: &str) -> Vec<String> {
    let raw = fsio::expand_user(Path::new(value));
    let name = raw
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let full = if raw.is_absolute() {
        raw.clone()
    } else {
        target.join(&raw)
    };
    let mut keys: Vec<String> = Vec::new();
    for key in [
        value.to_string(),
        name,
        fsio::resolve(&full).to_string_lossy().into_owned(),
    ] {
        if !key.is_empty() && !keys.contains(&key) {
            keys.push(key);
        }
    }
    keys
}

fn receipt_outcomes(target: &Path, receipt: &Map<String, Value>) -> Vec<Value> {
    let mut outcomes: Vec<(String, Map<String, Value>)> = Vec::new();
    let mut add = |path: &str, status: &str, card: Option<String>, document: Option<String>| {
        let entry = [
            ("path", json!(path)),
            ("status", json!(status)),
            (
                "run_id",
                receipt.get("run_id").cloned().unwrap_or(Value::Null),
            ),
            (
                "completed_at",
                receipt.get("completed_at").cloned().unwrap_or(Value::Null),
            ),
            (
                "log_path",
                receipt.get("log_path").cloned().unwrap_or(Value::Null),
            ),
            ("target_card", json!(card)),
            ("target_document", json!(document)),
        ];
        for key in path_match_keys(target, path) {
            let at = match outcomes.iter().position(|(held, _)| *held == key) {
                Some(at) => at,
                None => {
                    outcomes.push((key, Map::new()));
                    outcomes.len() - 1
                }
            };
            for (name, value) in &entry {
                if !value.is_null() {
                    outcomes[at].1.insert((*name).to_string(), value.clone());
                }
            }
        }
    };
    let items = |key: &str| {
        receipt
            .get(key)
            .and_then(Value::as_array)
            .cloned()
            .unwrap_or_default()
    };
    for path in items("processed_handoff_paths") {
        if let Some(path) = path.as_str() {
            add(path, "ingested", None, None);
        }
    }
    for item in items("promoted_card_targets") {
        if let Some(path) = item.get("handoff_path").and_then(Value::as_str) {
            add(path, "ingested", receipt_target_value(&item), None);
        }
    }
    for item in items("routed_document_targets") {
        if let Some(path) = item.get("handoff_path").and_then(Value::as_str) {
            add(path, "ingested", None, receipt_target_value(&item));
        }
    }
    for path in items("skipped_handoff_paths") {
        if let Some(path) = path.as_str() {
            add(path, "skipped", None, None);
        }
    }
    for path in items("failed_handoff_paths") {
        if let Some(path) = path.as_str() {
            add(path, "failed", None, None);
        }
    }
    let mut unique: Vec<Map<String, Value>> = Vec::new();
    for (_, outcome) in outcomes {
        let same = |held: &Map<String, Value>| {
            held.get("path") == outcome.get("path") && held.get("status") == outcome.get("status")
        };
        match unique.iter_mut().find(|held| same(held)) {
            Some(slot) => *slot = outcome,
            None => unique.push(outcome),
        }
    }
    unique.into_iter().map(Value::Object).collect()
}

/// `_normalize_ingest_receipt`. `None` when the receipt has no run id or a
/// field Python would refuse.
pub fn normalize_ingest_receipt(
    target: &Path,
    payload: &Map<String, Value>,
    stem: Option<&str>,
) -> Option<IngestReceipt> {
    let truthy = |key: &str| payload.get(key).filter(|value| json_truthy(value));
    let run_id = match truthy("run_id") {
        Some(value) => py_str(value)?,
        None => stem.unwrap_or("").to_string(),
    };
    let run_id = py_trim(&run_id).to_string();
    if run_id.is_empty() {
        return None;
    }
    let text = |key: &str| payload.get(key).and_then(Value::as_str).map(str::to_string);
    let text_or = |key: &str, default: &str| match truthy(key) {
        Some(value) => py_str(value),
        None => Some(default.to_string()),
    };
    let paths = |key: &str| -> Vec<Value> {
        receipt_list(payload.get(key))
            .iter()
            .filter_map(receipt_path_value)
            .map(Value::String)
            .collect()
    };
    let targets = |key: &str| -> Vec<Value> {
        receipt_list(payload.get(key))
            .iter()
            .filter_map(|item| {
                receipt_path_value(item)
                    .map(|path| json!({"handoff_path": path, "target": receipt_target_value(item)}))
            })
            .collect()
    };
    let warning_count = match truthy("warning_count") {
        None => 0,
        Some(Value::Bool(_)) => 1,
        Some(Value::Number(n)) => n
            .as_i64()
            .or_else(|| n.as_f64().map(|f| f.trunc() as i64))?,
        Some(Value::String(s)) => py_trim(s).parse::<i64>().ok()?,
        Some(_) => return None,
    };
    let (started_at, completed_at) = (text("started_at"), text("completed_at"));
    let log_path = text_or("log_path", "")?;
    let mut raw = Map::new();
    raw.insert("run_id".into(), json!(run_id));
    raw.insert("started_at".into(), json!(started_at));
    raw.insert("completed_at".into(), json!(completed_at));
    raw.insert(
        "source_root".into(),
        json!(text_or("source_root", &target.to_string_lossy())?),
    );
    raw.insert(
        "inbox_paths".into(),
        receipt_list(payload.get("inbox_paths"))
            .iter()
            .filter_map(py_str)
            .filter(|item| !item.is_empty())
            .collect(),
    );
    raw.insert(
        "processed_handoff_paths".into(),
        paths("processed_handoff_paths").into(),
    );
    raw.insert(
        "promoted_card_targets".into(),
        targets("promoted_card_targets").into(),
    );
    raw.insert(
        "routed_document_targets".into(),
        targets("routed_document_targets").into(),
    );
    raw.insert(
        "skipped_handoff_paths".into(),
        paths("skipped_handoff_paths").into(),
    );
    raw.insert(
        "failed_handoff_paths".into(),
        paths("failed_handoff_paths").into(),
    );
    raw.insert(
        "malformed_handoff_paths".into(),
        paths("malformed_handoff_paths").into(),
    );
    raw.insert(
        "unreachable_sources".into(),
        receipt_list(payload.get("unreachable_sources"))
            .into_iter()
            .filter(|item| item.as_str().is_some_and(|s| !py_trim(s).is_empty()))
            .collect(),
    );
    raw.insert(
        "no_reply".into(),
        json!(payload.get("no_reply").is_some_and(json_truthy)),
    );
    raw.insert(
        "warning_events".into(),
        receipt_list(payload.get("warning_events"))
            .into_iter()
            .filter(Value::is_object)
            .collect(),
    );
    raw.insert("warning_count".into(), json!(warning_count));
    raw.insert("safe_summary".into(), json!(text_or("safe_summary", "")?));
    raw.insert("log_path".into(), json!(log_path));
    for key in ["owner", "recorded_by", "recorded_at", "producer_run_id"] {
        if let Some(value) = nonblank(payload.get(key)) {
            raw.insert(key.into(), json!(value));
        }
    }
    let outcomes = receipt_outcomes(target, &raw);
    raw.insert("outcomes".into(), outcomes.into());
    Some(IngestReceipt {
        run_id,
        started_at,
        completed_at,
        log_path,
        raw,
    })
}

/// `_ingest_receipts`: every readable receipt under
/// `.brigade/handoffs/ingest-runs/*.json`, newest first.
pub fn ingest_receipts(target: &Path) -> Vec<IngestReceipt> {
    let target = resolved(target);
    let mut receipts: Vec<IngestReceipt> = sorted_files(&ingest_runs_root(&target), ".json")
        .into_iter()
        .filter_map(|path| {
            let data = fsio::read_bounded(&path, fsio::MAX_STATE_BYTES).ok()?;
            let payload: Value = serde_json::from_slice(&data).ok()?;
            let stem = path.file_stem()?.to_string_lossy().into_owned();
            normalize_ingest_receipt(&target, payload.as_object()?, Some(&stem))
        })
        .collect();
    let key = |receipt: &IngestReceipt| {
        let stamp = |value: &Option<String>| value.clone().filter(|s| !s.is_empty());
        stamp(&receipt.completed_at)
            .or(stamp(&receipt.started_at))
            .unwrap_or_else(|| receipt.run_id.clone())
    };
    receipts.sort_by_key(|receipt| std::cmp::Reverse(key(receipt)));
    receipts
}

/// The regular files in `dir` whose name ends with `suffix`, sorted by name.
fn sorted_files(dir: &Path, suffix: &str) -> Vec<PathBuf> {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return Vec::new();
    };
    let mut names: Vec<String> = entries
        .flatten()
        .map(|entry| entry.file_name().to_string_lossy().into_owned())
        .filter(|name| name.ends_with(suffix))
        .collect();
    names.sort();
    names
        .into_iter()
        .map(|name| dir.join(name))
        .filter(|path| path.is_file())
        .collect()
}

/// `_ingest_outcomes_by_path`: the newest outcome under each path spelling.
fn outcomes_by_path(target: &Path, receipts: &[IngestReceipt]) -> BTreeMap<String, Value> {
    let mut mapped = BTreeMap::new();
    for receipt in receipts {
        for outcome in receipt.outcomes() {
            if let Some(path) = outcome.get("path").and_then(Value::as_str) {
                for key in path_match_keys(target, path) {
                    mapped.entry(key).or_insert_with(|| outcome.clone());
                }
            }
        }
    }
    mapped
}

fn outcome_for<'a>(
    target: &Path,
    path: &str,
    outcomes: &'a BTreeMap<String, Value>,
) -> Option<&'a Value> {
    path_match_keys(target, path)
        .iter()
        .find_map(|key| outcomes.get(key))
}

/// One draft in a writer inbox (`HandoffDraft`).
#[derive(Clone, Debug, PartialEq)]
pub struct HandoffDraft {
    /// The file stem.
    pub id: String,
    pub path: PathBuf,
    /// The inbox label: a repo-relative inbox, or a full path outside the target.
    pub inbox: String,
    pub created_at: Option<String>,
    pub modified_at: Option<String>,
    pub age_hours: Option<f64>,
    /// Older than 72 hours.
    pub stale: bool,
    pub lint: LintResult,
    pub action: Option<String>,
    pub target_card: Option<String>,
    pub target_document: Option<String>,
    pub source_import_id: Option<String>,
    pub source_fingerprint: Option<String>,
    pub scanner_provenance: BTreeMap<String, String>,
    /// `reviewed` when lint passes, else `pending`.
    pub status: &'static str,
    /// Whether a configured ingester watches the draft's inbox.
    pub watched: bool,
    /// `ingested`, `skipped` or `failed` from the newest matching receipt.
    pub ingestion_status: Option<String>,
    pub ingest_run_id: Option<String>,
    pub ingest_log_path: Option<String>,
}
impl HandoffDraft {
    pub fn to_json(&self) -> Value {
        json!({
            "id": self.id,
            "path": self.path.to_string_lossy(),
            "inbox": self.inbox,
            "created_at": self.created_at,
            "modified_at": self.modified_at,
            "age_hours": self.age_hours,
            "stale": self.stale,
            "lint": self.lint.to_json(),
            "action": self.action,
            "target_card": self.target_card,
            "target_document": self.target_document,
            "source_import_id": self.source_import_id,
            "source_fingerprint": self.source_fingerprint,
            "scanner_provenance": self.scanner_provenance,
            "status": self.status,
            "watched": self.watched,
            "ingestion_status": self.ingestion_status,
            "ingest_run_id": self.ingest_run_id,
            "ingest_log_path": self.ingest_log_path,
        })
    }
    /// The `handoff show` text.
    pub fn to_text(&self) -> String {
        let or_none = |value: &Option<String>| value.clone().unwrap_or_else(|| "None".into());
        let mut lines = vec![
            format!("handoff: {}", self.id),
            format!("status: {}", self.status),
            format!("path: {}", self.path.display()),
            format!("inbox: {}", self.inbox),
            format!("modified_at: {}", or_none(&self.modified_at)),
            format!(
                "age_hours: {}",
                self.age_hours.map_or_else(|| "None".into(), py_float_repr)
            ),
            format!("stale: {}", if self.stale { "True" } else { "False" }),
            format!("lint: {}", if self.lint.valid { "ok" } else { "fail" }),
            format!(
                "ingestion_status: {}",
                self.ingestion_status.as_deref().unwrap_or("unreconciled")
            ),
        ];
        let mut optional = |label: &str, value: &Option<String>| {
            if let Some(value) = value.as_deref().filter(|v| !v.is_empty()) {
                lines.push(format!("{label}: {value}"));
            }
        };
        optional("ingest_run_id", &self.ingest_run_id);
        optional("ingest_log_path", &self.ingest_log_path);
        optional("action", &Some(or_none(&self.action)));
        optional("target_card", &self.target_card);
        optional("target_document", &self.target_document);
        optional("source_import_id", &self.source_import_id);
        optional("source_fingerprint", &self.source_fingerprint);
        if !self.scanner_provenance.is_empty() {
            lines.push("scanner_provenance:".into());
            lines.extend(
                self.scanner_provenance
                    .iter()
                    .map(|(key, value)| format!("  {key}: {value}")),
            );
        }
        lines.extend(
            self.lint
                .errors
                .iter()
                .map(|error| format!("error: {error}")),
        );
        lines.join("\n")
    }
}

/// `_extract_handoff_key_values`: `key: value` lines, the first of each key.
fn key_values(text: &str) -> BTreeMap<String, String> {
    let mut values = BTreeMap::new();
    for line in py_splitlines(text) {
        let stripped = py_trim(line);
        let stripped = stripped.strip_prefix("- ").map_or(stripped, py_trim);
        let Some((key, value)) = stripped.split_once(':') else {
            continue;
        };
        let key = casefold(py_trim(key).trim_matches('`')).replace(' ', "_");
        let value = py_trim(value).trim_matches('`');
        if !key.is_empty() && !value.is_empty() {
            values.entry(key).or_insert_with(|| value.to_string());
        }
    }
    values
}

fn round2(value: f64) -> f64 {
    format!("{value:.2}").parse().unwrap_or(value)
}

fn file_times(path: &Path) -> (Option<String>, Option<String>, Option<f64>) {
    let Ok(metadata) = std::fs::metadata(path) else {
        return (None, None, None);
    };
    let seconds = |time: std::io::Result<std::time::SystemTime>| {
        time.ok()?
            .duration_since(std::time::UNIX_EPOCH)
            .ok()
            .map(|d| d.as_secs_f64())
    };
    let modified = seconds(metadata.modified());
    #[cfg(unix)]
    let created = {
        use std::os::unix::fs::MetadataExt;
        Some(metadata.ctime() as f64)
    };
    #[cfg(not(unix))]
    let created = seconds(metadata.created());
    (
        created.map(pytime::iso_offset_from_seconds),
        modified.map(pytime::iso_offset_from_seconds),
        modified,
    )
}

fn draft_summary(
    path: &Path,
    target: &Path,
    inbox: &str,
    watched: bool,
    outcomes: &BTreeMap<String, Value>,
    now: f64,
) -> HandoffDraft {
    let text = fsio::read_bounded(path, fsio::MAX_HANDOFF_BYTES)
        .map(|data| fsio::decode_replace(&data))
        .unwrap_or_default();
    let sections = canonicalize(&parse_sections(&text)).sections;
    let lint = lint_file(path, &mut LintContext::default());
    let values = key_values(&text);
    let first = |keys: &[&str]| keys.iter().find_map(|key| values.get(*key).cloned());
    let (created_at, modified_at, modified) = file_times(path);
    let age_hours = modified.map(|seconds| round2((now - seconds) / 3600.0));
    let outcome = outcome_for(target, &path.to_string_lossy(), outcomes);
    let outcome_text = |key: &str| {
        outcome
            .and_then(|o| o.get(key))
            .filter(|v| json_truthy(v))
            .and_then(py_str)
    };
    HandoffDraft {
        id: path
            .file_stem()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned(),
        path: path.to_path_buf(),
        inbox: inbox.to_string(),
        created_at,
        modified_at,
        age_hours,
        stale: age_hours.is_some_and(|age| age > HANDOFF_DRAFT_STALE_HOURS),
        action: lint.action.clone(),
        status: if lint.valid { "reviewed" } else { "pending" },
        lint,
        target_card: sections.first_line("Target card"),
        target_document: sections.first_line("Target document"),
        source_import_id: first(&["import", "import_id", "source_import_id"]),
        source_fingerprint: first(&["source_fingerprint", "handoff_source_fingerprint"]),
        scanner_provenance: SCANNER_KEYS
            .iter()
            .filter_map(|key| {
                values
                    .get(*key)
                    .map(|value| ((*key).to_string(), value.clone()))
            })
            .collect(),
        watched,
        ingestion_status: outcome_text("status"),
        ingest_run_id: outcome_text("run_id"),
        ingest_log_path: outcome_text("log_path"),
    }
}

/// `_drafts`: every draft in the writer and configured inboxes, newest
/// first, and the source config errors.
pub fn drafts(target: &Path, sources: Option<&Path>) -> (Vec<HandoffDraft>, Vec<String>, bool) {
    let target = resolved(target);
    let (specs, errors, loaded) = inbox_specs(&target, sources);
    let receipts = ingest_receipts(&target);
    let outcomes = outcomes_by_path(&target, &receipts);
    let now = pytime::now_seconds();
    let mut found: Vec<HandoffDraft> = Vec::new();
    for spec in &specs {
        if !spec.path.is_dir() {
            continue;
        }
        for path in sorted_files(&spec.path, ".md") {
            let name = path.file_name().unwrap_or_default().to_string_lossy();
            if name.starts_with('.') || name == IGNORED_HANDOFF_NAME {
                continue;
            }
            found.push(draft_summary(
                &fsio::resolve(&path),
                &target,
                &spec.label,
                spec.watched,
                &outcomes,
                now,
            ));
        }
    }
    let key = |draft: &HandoffDraft| {
        draft
            .modified_at
            .clone()
            .filter(|m| !m.is_empty())
            .unwrap_or_else(|| draft.id.clone())
    };
    found.sort_by_key(|draft| std::cmp::Reverse(key(draft)));
    (found, errors, loaded)
}

/// `_archive_records` with each record's newest ingest outcome applied.
fn archive_records(target: &Path, outcomes: &BTreeMap<String, Value>) -> Vec<Value> {
    let Ok(data) = fsio::read_bounded(&archive_records_path(target), fsio::MAX_STATE_BYTES) else {
        return Vec::new();
    };
    let Ok(text) = String::from_utf8(data) else {
        return Vec::new();
    };
    pyjson::jsonl_objects(&text)
        .into_iter()
        .map(|mut record| {
            let outcome = ["archive_path", "path"].iter().find_map(|key| {
                let value = record.get(*key)?.as_str().filter(|v| !v.is_empty())?;
                outcome_for(target, value, outcomes)
            });
            if let Some(outcome) = outcome {
                let get = |key: &str| outcome.get(key).cloned().unwrap_or(Value::Null);
                record.insert("ingestion_status".into(), get("status"));
                record.insert("ingest_run_id".into(), get("run_id"));
                record.insert("ingest_log_path".into(), get("log_path"));
                for key in ["target_card", "target_document"] {
                    if json_truthy(&get(key)) && !record.get(key).is_some_and(json_truthy) {
                        record.insert(key.into(), get(key));
                    }
                }
            }
            Value::Object(record)
        })
        .collect()
}

/// The draft queue (`draft_queue_payload`).
#[derive(Clone, Debug, PartialEq)]
pub struct DraftQueue {
    pub target: String,
    pub drafts: Vec<HandoffDraft>,
    /// The `archive.jsonl` records with their ingest outcomes.
    pub archives: Vec<Value>,
    pub latest_ingest_run: Option<IngestReceipt>,
    /// Source config problems.
    pub errors: Vec<String>,
    pub sources_loaded: bool,
}
impl DraftQueue {
    fn count(&self, test: impl Fn(&HandoffDraft) -> bool) -> usize {
        self.drafts.iter().filter(|draft| test(draft)).count()
    }
    /// The health checks Python reports, except the two that cross-check
    /// `work` imports (`handoff_draft_missing_source_import` and
    /// `handoff_draft_changed_source_fingerprint`), which are not ported.
    pub fn checks(&self) -> Vec<Value> {
        let ids = |test: &dyn Fn(&HandoffDraft) -> bool| -> Vec<String> {
            self.drafts
                .iter()
                .filter(|draft| test(draft))
                .map(|draft| draft.id.clone())
                .collect()
        };
        let check = |name: &str, items: Vec<String>, detail: String| {
            let status = if items.is_empty() { "ok" } else { "warn" };
            let shown: Vec<&String> = items.iter().take(10).collect();
            json!({"status": status, "name": name, "detail": if items.is_empty() { "none".to_string() } else { detail }, "items": shown})
        };
        let stale = ids(&|d| d.stale);
        let unreconciled = ids(&|d| d.stale && d.ingestion_status.is_none());
        let invalid = ids(&|d| !d.lint.valid);
        let uncovered = ids(&|d| !d.watched);
        let sources_detail = if !self.errors.is_empty() {
            self.errors.join("; ")
        } else if self.sources_loaded {
            "configured".into()
        } else {
            "default writer inboxes".into()
        };
        vec![
            json!({
                "status": if self.errors.is_empty() { "ok" } else { "warn" },
                "name": "handoff_draft_sources",
                "detail": sources_detail,
                "items": self.errors,
            }),
            check(
                "handoff_draft_stale",
                stale.clone(),
                format!("{} stale pending handoff draft(s)", stale.len()),
            ),
            check(
                "handoff_draft_unreconciled",
                unreconciled.clone(),
                format!(
                    "{} stale handoff draft(s) not represented in recent ingest receipts",
                    unreconciled.len()
                ),
            ),
            check(
                "handoff_draft_invalid",
                invalid.clone(),
                format!("{} invalid handoff draft(s)", invalid.len()),
            ),
            check(
                "handoff_draft_uncovered_inbox",
                uncovered.clone(),
                format!(
                    "{} handoff draft(s) are in inboxes not covered by source config",
                    uncovered.len()
                ),
            ),
        ]
    }
    /// The `handoff list --json` payload with at most `limit` drafts. Counts
    /// cover every draft.
    pub fn to_json(&self, limit: usize) -> Value {
        let target = Path::new(&self.target);
        let checks = self.checks();
        let issues: Vec<Value> = checks
            .iter()
            .filter(|check| check["status"] != "ok")
            .cloned()
            .collect();
        let status = |name: &str| self.count(|d| d.ingestion_status.as_deref() == Some(name));
        json!({
            "target": self.target,
            "handoff_root": state_root(target).to_string_lossy(),
            "drafts": self.drafts.iter().take(limit).map(HandoffDraft::to_json).collect::<Vec<_>>(),
            "archives": self.archives,
            "ingest_runs_root": ingest_runs_root(target).to_string_lossy(),
            "latest_ingest_run": self.latest_ingest_run.as_ref().map(IngestReceipt::summary),
            "counts": {
                "pending": self.count(|d| d.status == "pending"),
                "reviewed": self.count(|d| d.status == "reviewed"),
                "archived": self.archives.len(),
                "ingested": status("ingested"),
                "skipped": status("skipped"),
                "failed": status("failed"),
                "total": self.drafts.len(),
            },
            "checks": checks,
            "issue_count": issues.len(),
            "top_issue": issues.first(),
            "issues": issues,
        })
    }
    pub fn to_json_text(&self, limit: usize) -> String {
        pyjson::dumps(&self.to_json(limit), Style::Indent2)
    }
    /// The `handoff list` text with at most `limit` drafts.
    pub fn to_text(&self, limit: usize) -> String {
        let mut lines = vec![
            format!("handoff drafts: {}", self.target),
            format!(
                "handoff_root: {}",
                state_root(Path::new(&self.target)).display()
            ),
            format!("drafts: {}", self.drafts.len()),
            format!("pending: {}", self.count(|d| d.status == "pending")),
            format!("reviewed: {}", self.count(|d| d.status == "reviewed")),
            format!("archived: {}", self.archives.len()),
        ];
        if let Some(latest) = &self.latest_ingest_run {
            lines.push(format!(
                "latest_ingest_run: {} completed={}",
                latest.run_id,
                latest.completed_at.as_deref().unwrap_or("None")
            ));
        }
        for draft in self.drafts.iter().take(limit) {
            let target = [&draft.target_document, &draft.target_card]
                .into_iter()
                .find_map(|value| value.as_deref().filter(|v| !v.is_empty()))
                .unwrap_or("");
            lines.push(format!(
                "- {} [{}] lint={} ingest={} target={}: {}",
                draft.id,
                draft.status,
                if draft.lint.valid { "ok" } else { "fail" },
                draft.ingestion_status.as_deref().unwrap_or("unreconciled"),
                target,
                draft.path.display()
            ));
        }
        lines.join("\n")
    }
}

/// `draft_queue_payload`: every draft, the archive records and the newest
/// ingest receipt. Read-only.
pub fn draft_queue(target: &Path, sources: Option<&Path>) -> DraftQueue {
    let target = resolved(target);
    let (found, errors, sources_loaded) = drafts(&target, sources);
    let receipts = ingest_receipts(&target);
    let archives = archive_records(&target, &outcomes_by_path(&target, &receipts));
    DraftQueue {
        target: target.to_string_lossy().into_owned(),
        drafts: found,
        archives,
        latest_ingest_run: receipts.into_iter().next(),
        errors,
        sources_loaded,
    }
}

/// `handoff list`: the queue of `target`, which must be a directory.
pub fn list_drafts(target: &Path, sources: Option<&Path>) -> Result<DraftQueue> {
    let target = resolved(target);
    if !target.is_dir() {
        return Err(Error::Invalid(format!(
            "--target is not a directory: {}",
            target.display()
        )));
    }
    Ok(draft_queue(&target, sources))
}

/// `_find_draft`: one draft by id, id prefix, file name or path.
/// [`Error::NotFound`] when nothing matches (exit code 1 in Python);
/// [`Error::Invalid`] when the id is ambiguous or the source config is broken.
pub fn find_draft(target: &Path, id_or_path: &str, sources: Option<&Path>) -> Result<HandoffDraft> {
    let target = resolved(target);
    let (found, errors, _) = drafts(&target, sources);
    if !errors.is_empty() {
        return Err(Error::Invalid(errors.join("; ")));
    }
    let raw = fsio::expand_user(Path::new(id_or_path));
    let mut candidates: Vec<HandoffDraft> = if raw.is_absolute() || raw.components().count() > 1 {
        let wanted = fsio::resolve(&if raw.is_absolute() {
            raw
        } else {
            target.join(raw)
        });
        found
            .into_iter()
            .filter(|draft| draft.path == wanted)
            .collect()
    } else {
        found
            .into_iter()
            .filter(|draft| {
                draft.id == id_or_path
                    || draft
                        .path
                        .file_name()
                        .is_some_and(|name| name.to_string_lossy() == id_or_path)
                    || draft.id.starts_with(id_or_path)
            })
            .collect()
    };
    match candidates.len() {
        0 => Err(Error::NotFound(format!(
            "handoff draft not found: {id_or_path}"
        ))),
        1 => Ok(candidates.remove(0)),
        _ => Err(Error::Invalid(format!(
            "handoff draft id is ambiguous: {id_or_path}"
        ))),
    }
}

/// `handoff show`: one draft of `target`, which must be a directory.
pub fn show_draft(target: &Path, id_or_path: &str, sources: Option<&Path>) -> Result<HandoffDraft> {
    let target = resolved(target);
    if !target.is_dir() {
        return Err(Error::Invalid(format!(
            "--target is not a directory: {}",
            target.display()
        )));
    }
    find_draft(&target, id_or_path, sources)
}

/// The `handoff show --json` payload.
pub fn show_json(target: &Path, draft: &HandoffDraft) -> Value {
    json!({"target": resolved(target).to_string_lossy(), "draft": draft.to_json()})
}

#[cfg(test)]
mod tests {
    use super::*;

    const DRAFT: &str = "# Memory Handoff\n\n## Type\n\nworkflow\n\n## Title\n\nT\n\n## Summary\n\nS\n\n- import: imp-1\n- `scanner id`: `scan-9`\n\n## Recommended memory action\n\nno-card\n\n## Target document\n\nTOOLS.md\n\n## Suggested document content\n\nUse restic.\n";

    fn workspace() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        let inbox = dir.path().join(".codex/memory-handoffs");
        std::fs::create_dir_all(&inbox).unwrap();
        std::fs::write(inbox.join("20260101-000000-good.md"), DRAFT).unwrap();
        std::fs::write(inbox.join("20260101-000001-bad.md"), "just a note\n").unwrap();
        std::fs::write(inbox.join("TEMPLATE.md"), DRAFT).unwrap();
        std::fs::write(inbox.join(".hidden.md"), DRAFT).unwrap();
        dir
    }

    #[test]
    fn lists_drafts_and_skips_templates() {
        let dir = workspace();
        let queue = list_drafts(dir.path(), None).unwrap();
        let mut ids: Vec<(&str, &str)> = queue
            .drafts
            .iter()
            .map(|d| (d.id.as_str(), d.status))
            .collect();
        ids.sort();
        assert_eq!(
            ids,
            [
                ("20260101-000000-good", "reviewed"),
                ("20260101-000001-bad", "pending")
            ]
        );
        let good = queue
            .drafts
            .iter()
            .find(|d| d.status == "reviewed")
            .unwrap();
        assert_eq!(good.target_document.as_deref(), Some("TOOLS.md"));
        assert_eq!(good.source_import_id.as_deref(), Some("imp-1"));
        assert_eq!(
            good.scanner_provenance
                .get("scanner_id")
                .map(String::as_str),
            Some("scan-9")
        );
        assert!(!good.watched && !good.stale);
        let payload = queue.to_json(1);
        assert_eq!(payload["counts"]["total"], 2);
        assert_eq!(payload["drafts"].as_array().unwrap().len(), 1);
        assert_eq!(payload["top_issue"]["name"], "handoff_draft_invalid");
        assert!(list_drafts(&dir.path().join("absent"), None).is_err());
    }

    #[test]
    fn finds_by_id_prefix_name_and_path() {
        let dir = workspace();
        let find = |id: &str| find_draft(dir.path(), id, None);
        assert_eq!(find("20260101-000000").unwrap().id, "20260101-000000-good");
        assert_eq!(
            find("20260101-000001-bad.md").unwrap().id,
            "20260101-000001-bad"
        );
        assert_eq!(
            find(".codex/memory-handoffs/20260101-000000-good.md")
                .unwrap()
                .id,
            "20260101-000000-good"
        );
        assert!(
            matches!(find("2026"), Err(Error::Invalid(m)) if m == "handoff draft id is ambiguous: 2026")
        );
        assert!(
            matches!(find("nope"), Err(Error::NotFound(m)) if m == "handoff draft not found: nope")
        );
    }

    #[test]
    fn receipts_reconcile_drafts() {
        let dir = workspace();
        let runs = ingest_runs_root(dir.path());
        std::fs::create_dir_all(&runs).unwrap();
        std::fs::write(
            runs.join("run-1.json"),
            r#"{"completed_at": "2026-01-02T00:00:00+00:00", "log_path": "/tmp/log",
                "processed_handoff_paths": [".codex/memory-handoffs/20260101-000000-good.md"],
                "routed_document_targets": [{"path": "20260101-000000-good.md", "target_document": "TOOLS.md"}],
                "failed_handoff_paths": "20260101-000001-bad.md", "warning_count": "2"}"#,
        )
        .unwrap();
        std::fs::write(runs.join("broken.json"), "[1]").unwrap();
        let receipts = ingest_receipts(dir.path());
        assert_eq!(receipts.len(), 1);
        assert_eq!(receipts[0].run_id, "run-1");
        let summary = receipts[0].summary();
        assert_eq!(
            (summary["processed"].as_u64(), summary["failed"].as_u64()),
            (Some(1), Some(1))
        );
        assert_eq!(summary["warning_count"], 2);
        let queue = draft_queue(dir.path(), None);
        let status = |id: &str| {
            queue
                .drafts
                .iter()
                .find(|d| d.id.ends_with(id))
                .unwrap()
                .ingestion_status
                .clone()
        };
        assert_eq!(status("good").as_deref(), Some("ingested"));
        assert_eq!(status("bad").as_deref(), Some("failed"));
        assert_eq!(queue.drafts[0].ingest_run_id.as_deref(), Some("run-1"));
        assert!(
            queue
                .to_text(20)
                .contains("latest_ingest_run: run-1 completed=2026-01-02T00:00:00+00:00")
        );
    }

    #[test]
    fn source_config_adds_watched_inboxes() {
        let dir = workspace();
        let other = dir.path().join("notes/inbox");
        std::fs::create_dir_all(&other).unwrap();
        std::fs::write(other.join("x.md"), DRAFT).unwrap();
        std::fs::create_dir_all(dir.path().join(".brigade")).unwrap();
        std::fs::write(
            dir.path().join(SOURCES_REL),
            r#"{"sources": [{"root": ".", "inboxes": ["./notes/inbox/", ".codex/memory-handoffs"]}]}"#,
        )
        .unwrap();
        let queue = draft_queue(dir.path(), None);
        assert!(queue.sources_loaded && queue.errors.is_empty());
        assert_eq!(queue.drafts.len(), 3);
        assert!(queue.drafts.iter().all(|d| d.watched));
        assert!(queue.drafts.iter().any(|d| d.inbox == "notes/inbox"));
        std::fs::write(
            dir.path().join(SOURCES_REL),
            r#"{"sources": [{"inboxes": [".brigade/lesson-review/out"]}]}"#,
        )
        .unwrap();
        let queue = draft_queue(dir.path(), None);
        assert!(
            queue.errors[0]
                .ends_with("sources[0].inboxes may not include the lesson review outbox")
        );
        assert!(find_draft(dir.path(), "x", None).is_err());
    }
}
