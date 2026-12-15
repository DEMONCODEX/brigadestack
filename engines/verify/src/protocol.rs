//! Structured per-nodeid JSONL runner protocol (RFC 3.3, Phase 1B).
//!
//! Two wire shapes are accepted, because both exist today:
//!
//! - RFC shape: `{"event": "pass", "nodeid": "...", "duration_s": 0.042,
//!   "touched": [...], "covered": [["path", 10, 42]], "retry": 0}` with a
//!   closed vocabulary (`start`, `pass`, `fail`, `error`, `skip`, `meta`).
//! - Legacy CI telemetry shape written by `scripts/ci_pytest_shard.py`:
//!   `{"nodeid": "...", "outcome": "passed", "duration_seconds": 0.042,
//!   "attempt": 1, "shard_index": 0, "shard_count": 4,
//!   "recovered_on_retry": false}`.
//!
//! Parsing is strict where the RFC is strict: an unknown event or outcome,
//! a missing required field, a negative or non-finite duration, or an
//! invalid covered range is an error naming the file and line. Unknown
//! extra fields are ignored so a newer plugin can add facts without
//! breaking this reader. Blank lines are skipped.
//!
//! Aggregation folds the event stream into one final outcome per nodeid.
//! The terminal event with the highest `retry` wins; two different
//! terminal outcomes at the same retry level mark the nodeid conflicted
//! instead of silently picking one. `touched` and the files named by
//! `covered` union across every attempt, which is exactly the dynamic
//! edge the planner consumes.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, bail};
use serde::{Serialize, Serializer};

use crate::planner::{Edge, normalize_path};

/// One normalized protocol event, from either wire shape.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EventKind {
    Start,
    Pass,
    Fail,
    Error,
    Skip,
    Meta,
}

/// Terminal outcome of one attempt. `skip` is terminal but not a pass.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum TerminalOutcome {
    Pass,
    Fail,
    Error,
    Skip,
}

/// One covered line range: `[path, start_line, end_line]`, 1-based,
/// inclusive, as in the RFC 3.3 example payload.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CoveredRange {
    pub path: String,
    pub start_line: u64,
    pub end_line: u64,
}

impl Serialize for CoveredRange {
    fn serialize<S: Serializer>(&self, ser: S) -> std::result::Result<S::Ok, S::Error> {
        use serde::ser::SerializeTuple;
        let mut t = ser.serialize_tuple(3)?;
        t.serialize_element(&self.path)?;
        t.serialize_element(&self.start_line)?;
        t.serialize_element(&self.end_line)?;
        t.end()
    }
}

/// Batch-level facts from a `meta` event. Every field is optional: the
/// legacy telemetry shape carries none of them.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize)]
pub struct Meta {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub runner_version: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub env_fingerprint: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pid: Option<i64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub worker_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub collected: Option<u64>,
}

#[derive(Debug, Clone, PartialEq)]
pub struct NodeEvent {
    pub kind: EventKind,
    pub nodeid: Option<String>,
    pub duration_s: Option<f64>,
    /// Normalized, sorted, de-duplicated touched files.
    pub touched: Vec<String>,
    pub covered: Vec<CoveredRange>,
    /// Retry lineage: 0 for the first attempt (legacy `attempt` 1).
    pub retry: u32,
    pub shard: Option<String>,
    pub reason: Option<String>,
    pub recovered_on_retry: bool,
    pub meta: Option<Meta>,
}

/// One parsed JSONL batch: the events in stream order plus the metas.
#[derive(Debug, Clone, Default)]
pub struct Batch {
    pub events: Vec<NodeEvent>,
    pub metas: Vec<Meta>,
}

/// Final per-nodeid outcome after folding every attempt in a batch.
#[derive(Debug, Clone, PartialEq)]
pub struct NodeOutcome {
    pub nodeid: String,
    pub outcome: TerminalOutcome,
    /// Number of terminal attempts seen for this nodeid.
    pub attempts: usize,
    pub max_retry: u32,
    /// Two different terminal outcomes at the same retry level.
    pub conflict: bool,
    pub total_duration_s: f64,
    pub recovered_on_retry: bool,
    /// Normalized touched files unioned with every covered path.
    pub touched: Vec<String>,
    pub covered: Vec<CoveredRange>,
}

impl Batch {
    /// Fold the stream into final outcomes, keyed by nodeid (sorted).
    pub fn aggregate(&self) -> BTreeMap<String, NodeOutcome> {
        struct Acc {
            terminals: Vec<(u32, TerminalOutcome, bool)>,
            duration: f64,
            touched: BTreeSet<String>,
            covered: Vec<CoveredRange>,
            covered_seen: BTreeSet<(String, u64, u64)>,
        }
        let mut acc: BTreeMap<String, Acc> = BTreeMap::new();
        for ev in &self.events {
            let Some(nodeid) = &ev.nodeid else {
                continue;
            };
            let a = acc.entry(nodeid.clone()).or_insert_with(|| Acc {
                terminals: Vec::new(),
                duration: 0.0,
                touched: BTreeSet::new(),
                covered: Vec::new(),
                covered_seen: BTreeSet::new(),
            });
            a.touched.extend(ev.touched.iter().cloned());
            for c in &ev.covered {
                a.touched.insert(c.path.clone());
                if a.covered_seen
                    .insert((c.path.clone(), c.start_line, c.end_line))
                {
                    a.covered.push(c.clone());
                }
            }
            let outcome = match ev.kind {
                EventKind::Pass => Some(TerminalOutcome::Pass),
                EventKind::Fail => Some(TerminalOutcome::Fail),
                EventKind::Error => Some(TerminalOutcome::Error),
                EventKind::Skip => Some(TerminalOutcome::Skip),
                EventKind::Start | EventKind::Meta => None,
            };
            if let Some(o) = outcome {
                a.terminals.push((ev.retry, o, ev.recovered_on_retry));
                a.duration += ev.duration_s.unwrap_or(0.0);
            }
        }
        let mut out = BTreeMap::new();
        for (nodeid, a) in acc {
            if a.terminals.is_empty() {
                continue;
            }
            let max_retry = a.terminals.iter().map(|(r, _, _)| *r).max().unwrap_or(0);
            let at_max: Vec<TerminalOutcome> = a
                .terminals
                .iter()
                .filter(|(r, _, _)| *r == max_retry)
                .map(|(_, o, _)| *o)
                .collect();
            let conflict = at_max.iter().any(|o| *o != at_max[0]);
            let outcome = at_max[0];
            let flagged_recovered = a.terminals.iter().any(|(_, _, rec)| *rec);
            let earlier_bad = a
                .terminals
                .iter()
                .any(|(r, o, _)| *r < max_retry && *o != TerminalOutcome::Pass);
            let mut covered = a.covered;
            covered.sort_by(|x, y| {
                (x.path.as_str(), x.start_line, x.end_line).cmp(&(
                    y.path.as_str(),
                    y.start_line,
                    y.end_line,
                ))
            });
            out.insert(
                nodeid.clone(),
                NodeOutcome {
                    nodeid,
                    outcome,
                    attempts: a.terminals.len(),
                    max_retry,
                    conflict,
                    total_duration_s: (a.duration * 1e6).round() / 1e6,
                    recovered_on_retry: flagged_recovered
                        || (earlier_bad && outcome == TerminalOutcome::Pass),
                    touched: a.touched.into_iter().collect(),
                    covered,
                },
            );
        }
        out
    }

    /// Dynamic coverage edges (`nodeid -> touched`) for the planner.
    /// Nodeids observed with no touched or covered files produce no
    /// edge: claiming coverage from an empty observation would under-
    /// select on the next plan.
    pub fn dynamic_edges(&self) -> Vec<Edge> {
        self.aggregate()
            .values()
            .filter(|o| !o.touched.is_empty())
            .map(|o| Edge {
                nodeid: o.nodeid.clone(),
                touched: o.touched.clone(),
                files: Vec::new(),
            })
            .collect()
    }

    pub fn terminal_count(&self) -> usize {
        self.aggregate().len()
    }
}

fn ctx(source: &str, line: usize) -> String {
    format!("{source}:{line}")
}

fn req_str(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    at: &str,
) -> Result<String> {
    let v = obj
        .get(key)
        .with_context(|| format!("{at}: missing required field {key:?}"))?;
    let s = v
        .as_str()
        .with_context(|| format!("{at}: field {key:?} must be a string"))?;
    if s.trim().is_empty() {
        bail!("{at}: field {key:?} must not be empty");
    }
    Ok(s.trim().to_string())
}

fn opt_duration(
    obj: &serde_json::Map<String, serde_json::Value>,
    keys: &[&str],
    at: &str,
) -> Result<Option<f64>> {
    for k in keys {
        if let Some(v) = obj.get(*k) {
            let d = v
                .as_f64()
                .with_context(|| format!("{at}: field {k:?} must be a number"))?;
            if !d.is_finite() || d < 0.0 {
                bail!("{at}: field {k:?} must be finite and >= 0, got {d}");
            }
            return Ok(Some(d));
        }
    }
    Ok(None)
}

fn opt_u64(
    obj: &serde_json::Map<String, serde_json::Value>,
    key: &str,
    at: &str,
) -> Result<Option<u64>> {
    match obj.get(key) {
        None => Ok(None),
        Some(v) => v
            .as_u64()
            .map(Some)
            .with_context(|| format!("{at}: field {key:?} must be a non-negative integer")),
    }
}

fn parse_touched(
    obj: &serde_json::Map<String, serde_json::Value>,
    at: &str,
) -> Result<Vec<String>> {
    let mut out = BTreeSet::new();
    for key in ["touched", "files"] {
        if let Some(v) = obj.get(key) {
            let arr = v
                .as_array()
                .with_context(|| format!("{at}: field {key:?} must be an array"))?;
            for item in arr {
                let s = item
                    .as_str()
                    .with_context(|| format!("{at}: field {key:?} entries must be strings"))?;
                let n = normalize_path(s);
                if !n.is_empty() {
                    out.insert(n);
                }
            }
        }
    }
    Ok(out.into_iter().collect())
}

fn parse_covered(
    obj: &serde_json::Map<String, serde_json::Value>,
    at: &str,
) -> Result<Vec<CoveredRange>> {
    let mut out = Vec::new();
    let Some(v) = obj.get("covered") else {
        return Ok(out);
    };
    let arr = v
        .as_array()
        .with_context(|| format!("{at}: field \"covered\" must be an array"))?;
    for item in arr {
        let range = if let Some(a) = item.as_array() {
            if a.len() != 3 {
                bail!("{at}: covered entries must be [path, start, end]");
            }
            let path = a[0]
                .as_str()
                .with_context(|| format!("{at}: covered path must be a string"))?;
            let start = a[1]
                .as_u64()
                .with_context(|| format!("{at}: covered start must be an integer"))?;
            let end = a[2]
                .as_u64()
                .with_context(|| format!("{at}: covered end must be an integer"))?;
            (path.to_string(), start, end)
        } else if let Some(o) = item.as_object() {
            let path = o
                .get("path")
                .or_else(|| o.get("file"))
                .and_then(|p| p.as_str())
                .with_context(|| format!("{at}: covered object needs a path string"))?
                .to_string();
            let start = o
                .get("start")
                .or_else(|| o.get("start_line"))
                .and_then(|p| p.as_u64())
                .with_context(|| format!("{at}: covered object needs an integer start"))?;
            let end = o
                .get("end")
                .or_else(|| o.get("end_line"))
                .and_then(|p| p.as_u64())
                .with_context(|| format!("{at}: covered object needs an integer end"))?;
            (path, start, end)
        } else {
            bail!("{at}: covered entries must be arrays or objects");
        };
        let path = normalize_path(&range.0);
        if path.is_empty() || range.1 == 0 || range.2 < range.1 {
            bail!(
                "{at}: covered range {:?} must name a path and satisfy 1 <= start <= end",
                range.0
            );
        }
        out.push(CoveredRange {
            path,
            start_line: range.1,
            end_line: range.2,
        });
    }
    Ok(out)
}

fn parse_meta(obj: &serde_json::Map<String, serde_json::Value>, at: &str) -> Result<Meta> {
    let pid = match obj.get("pid") {
        None => None,
        Some(v) => v
            .as_i64()
            .map(Some)
            .with_context(|| format!("{at}: field \"pid\" must be an integer"))?,
    };
    let worker_id = match obj.get("worker_id") {
        None => None,
        Some(v) => Some(
            v.as_str()
                .map(str::to_string)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
                .with_context(|| {
                    format!("{at}: field \"worker_id\" must be a string or integer")
                })?,
        ),
    };
    Ok(Meta {
        runner_version: obj
            .get("runner_version")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        env_fingerprint: obj
            .get("env_fingerprint")
            .and_then(|v| v.as_str())
            .map(str::to_string),
        pid,
        worker_id,
        collected: opt_u64(obj, "collected", at)?,
    })
}

fn parse_rfc(obj: &serde_json::Map<String, serde_json::Value>, at: &str) -> Result<NodeEvent> {
    let event = req_str(obj, "event", at)?;
    let touched = parse_touched(obj, at)?;
    let covered = parse_covered(obj, at)?;
    let retry_raw = opt_u64(obj, "retry", at)?.unwrap_or(0);
    let retry = u32::try_from(retry_raw)
        .map_err(|_| anyhow::anyhow!("{at}: field \"retry\" is too large"))?;
    let shard = match obj.get("shard") {
        None => None,
        Some(v) => Some(
            v.as_str()
                .map(str::to_string)
                .or_else(|| v.as_i64().map(|n| n.to_string()))
                .with_context(|| format!("{at}: field \"shard\" must be a string or integer"))?,
        ),
    };
    match event.as_str() {
        "meta" => Ok(NodeEvent {
            kind: EventKind::Meta,
            nodeid: None,
            duration_s: None,
            touched,
            covered,
            retry,
            shard,
            reason: None,
            recovered_on_retry: false,
            meta: Some(parse_meta(obj, at)?),
        }),
        "start" => Ok(NodeEvent {
            kind: EventKind::Start,
            nodeid: Some(req_str(obj, "nodeid", at)?),
            duration_s: opt_duration(obj, &["duration_s", "duration_seconds"], at)?,
            touched,
            covered,
            retry,
            shard,
            reason: None,
            recovered_on_retry: false,
            meta: None,
        }),
        "pass" | "fail" | "error" => {
            let duration = opt_duration(obj, &["duration_s", "duration_seconds"], at)?
                .with_context(|| format!("{at}: {event} requires duration_s"))?;
            Ok(NodeEvent {
                kind: match event.as_str() {
                    "pass" => EventKind::Pass,
                    "fail" => EventKind::Fail,
                    _ => EventKind::Error,
                },
                nodeid: Some(req_str(obj, "nodeid", at)?),
                duration_s: Some(duration),
                touched,
                covered,
                retry,
                shard,
                reason: None,
                recovered_on_retry: false,
                meta: None,
            })
        }
        "skip" => Ok(NodeEvent {
            kind: EventKind::Skip,
            nodeid: Some(req_str(obj, "nodeid", at)?),
            duration_s: opt_duration(obj, &["duration_s", "duration_seconds"], at)?,
            touched,
            covered,
            retry,
            shard,
            reason: Some(req_str(obj, "reason", at)?),
            recovered_on_retry: false,
            meta: None,
        }),
        other => bail!(
            "{at}: unknown event {other:?} (closed vocabulary: start, pass, fail, error, skip, meta)"
        ),
    }
}

fn parse_legacy(obj: &serde_json::Map<String, serde_json::Value>, at: &str) -> Result<NodeEvent> {
    let nodeid = req_str(obj, "nodeid", at)?;
    let outcome = req_str(obj, "outcome", at)?;
    let kind = match outcome.as_str() {
        "passed" | "xpass" | "xpassed" => EventKind::Pass,
        "failed" => EventKind::Fail,
        "error" | "timeout" | "missing" => EventKind::Error,
        "skipped" | "xfail" | "xfailed" => EventKind::Skip,
        other => bail!("{at}: unknown legacy outcome {other:?}"),
    };
    let attempt = opt_u64(obj, "attempt", at)?.unwrap_or(1);
    if attempt == 0 {
        bail!("{at}: field \"attempt\" must be >= 1");
    }
    let recovered = match obj.get("recovered_on_retry") {
        None => false,
        Some(v) => v
            .as_bool()
            .with_context(|| format!("{at}: field \"recovered_on_retry\" must be a boolean"))?,
    };
    let shard = match (
        opt_u64(obj, "shard_index", at)?,
        opt_u64(obj, "shard_count", at)?,
    ) {
        (Some(i), Some(c)) => Some(format!("{i}/{c}")),
        (Some(i), None) => Some(i.to_string()),
        _ => None,
    };
    Ok(NodeEvent {
        kind,
        nodeid: Some(nodeid),
        duration_s: opt_duration(obj, &["duration_seconds", "duration_s"], at)?,
        touched: parse_touched(obj, at)?,
        covered: parse_covered(obj, at)?,
        retry: u32::try_from(attempt - 1)
            .map_err(|_| anyhow::anyhow!("{at}: field \"attempt\" is too large"))?,
        shard,
        reason: Some(outcome),
        recovered_on_retry: recovered,
        meta: None,
    })
}

/// Parse one JSONL document. `source` names the file in error messages.
pub fn parse_batch(text: &str, source: &str) -> Result<Batch> {
    let mut batch = Batch::default();
    for (idx, line) in text.lines().enumerate() {
        let line_no = idx + 1;
        if line.trim().is_empty() {
            continue;
        }
        let at = ctx(source, line_no);
        let value: serde_json::Value =
            serde_json::from_str(line).with_context(|| format!("{at}: invalid JSON"))?;
        let obj = value
            .as_object()
            .with_context(|| format!("{at}: each line must be a JSON object"))?;
        let ev = if obj.contains_key("event") {
            parse_rfc(obj, &at)?
        } else if obj.contains_key("nodeid") && obj.contains_key("outcome") {
            parse_legacy(obj, &at)?
        } else {
            bail!("{at}: expected an RFC event object or a legacy nodeid/outcome object");
        };
        if let Some(m) = &ev.meta {
            batch.metas.push(m.clone());
        }
        batch.events.push(ev);
    }
    Ok(batch)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rfc_events_parse_and_aggregate_with_retry_lineage() {
        let text = concat!(
            "{\"event\":\"meta\",\"runner_version\":\"2\",\"collected\":2}\n",
            "{\"event\":\"start\",\"nodeid\":\"tests/test_a.py::test_x\"}\n",
            "{\"event\":\"fail\",\"nodeid\":\"tests/test_a.py::test_x\",\"duration_s\":0.5,\"retry\":0,\"touched\":[\"src/foo.py\"]}\n",
            "{\"event\":\"pass\",\"nodeid\":\"tests/test_a.py::test_x\",\"duration_s\":0.25,\"retry\":1,\"touched\":[\"./src//foo.py\",\"src/bar.py\"],\"covered\":[[\"src/bar.py\",10,42]]}\n",
            "{\"event\":\"pass\",\"nodeid\":\"tests/test_a.py::test_y\",\"duration_s\":1,\"retry\":0}\n",
        );
        let b = parse_batch(text, "events.jsonl").unwrap();
        assert_eq!(b.metas.len(), 1);
        let agg = b.aggregate();
        let x = &agg["tests/test_a.py::test_x"];
        assert_eq!(x.outcome, TerminalOutcome::Pass);
        assert_eq!(x.attempts, 2);
        assert!(x.recovered_on_retry);
        assert_eq!(x.touched, vec!["src/bar.py", "src/foo.py"]);
        assert_eq!(x.total_duration_s, 0.75);
        let edges = b.dynamic_edges();
        assert_eq!(edges.len(), 1);
        assert_eq!(edges[0].touched, vec!["src/bar.py", "src/foo.py"]);
    }

    #[test]
    fn legacy_ci_telemetry_shape_parses() {
        let text = concat!(
            "{\"nodeid\":\"t.py::test_x\",\"outcome\":\"passed\",\"duration_seconds\":0.5,\"shard_index\":1,\"shard_count\":4,\"attempt\":1,\"recovered_on_retry\":false}\n",
            "{\"nodeid\":\"t.py::test_y\",\"outcome\":\"failed\",\"duration_seconds\":2,\"attempt\":2,\"recovered_on_retry\":false}\n",
            "{\"nodeid\":\"t.py::test_z\",\"outcome\":\"xfailed\",\"duration_seconds\":0.1,\"attempt\":1}\n",
        );
        let b = parse_batch(text, "nodeid-events-1.jsonl").unwrap();
        assert_eq!(b.events[0].kind, EventKind::Pass);
        assert_eq!(b.events[0].retry, 0);
        assert_eq!(b.events[0].shard.as_deref(), Some("1/4"));
        assert_eq!(b.events[1].retry, 1);
        assert_eq!(b.events[2].kind, EventKind::Skip);
        assert!(b.dynamic_edges().is_empty());
    }

    #[test]
    fn strictness_rejects_unknown_and_missing_fields_with_line_numbers() {
        let cases = [
            "{\"event\":\"bogus\",\"nodeid\":\"x\"}\n",
            "{\"event\":\"pass\",\"nodeid\":\"x\"}\n",
            "{\"event\":\"pass\",\"duration_s\":1}\n",
            "{\"event\":\"pass\",\"nodeid\":\"x\",\"duration_s\":-1}\n",
            "{\"event\":\"skip\",\"nodeid\":\"x\"}\n",
            "{\"event\":\"pass\",\"nodeid\":\"x\",\"duration_s\":1,\"covered\":[[\"a.py\",5,2]]}\n",
            "{\"nodeid\":\"x\",\"outcome\":\"mystery\"}\n",
            "{\"nodeid\":\"x\",\"outcome\":\"passed\",\"attempt\":0}\n",
            "not json\n",
            "[1,2]\n",
        ];
        for (i, text) in cases.iter().enumerate() {
            let err = parse_batch(text, "f.jsonl")
                .err()
                .unwrap_or_else(|| panic!("case {i} must fail: {text}"));
            assert!(err.to_string().contains("f.jsonl:1"), "case {i}: {err}");
        }
    }

    #[test]
    fn same_retry_conflicting_terminals_are_flagged_not_guessed() {
        let text = concat!(
            "{\"event\":\"pass\",\"nodeid\":\"x\",\"duration_s\":1,\"retry\":0}\n",
            "{\"event\":\"fail\",\"nodeid\":\"x\",\"duration_s\":1,\"retry\":0}\n",
        );
        let b = parse_batch(text, "f.jsonl").unwrap();
        let o = &b.aggregate()["x"];
        assert!(o.conflict);
    }

    #[test]
    fn blank_lines_are_skipped_and_empty_batch_is_valid() {
        let b = parse_batch("\n\n", "f.jsonl").unwrap();
        assert!(b.events.is_empty());
        assert!(b.aggregate().is_empty());
    }
}
