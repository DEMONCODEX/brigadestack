//! The verified outcome ledger (`memory/outcome/records.jsonl`): lenient
//! loading for readers, and a locked, digest-chained append for writers.
//!
//! Each stored row carries `prev_digest` (the previous signed row's digest) and
//! `digest` (sha256 of the row's compact sorted-key JSON without `digest`).
//! Appends hold an exclusive `flock` on `.records.lock`, repair an interrupted
//! trailing row, and refuse to extend a ledger whose completed rows do not
//! validate.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Seek, SeekFrom, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

use crate::error::{ErrorKind, Result, WorkError};
use crate::fsio;
use crate::json::{self, Map, Value, py_strip};
use crate::plans::hex;
use crate::workspace::Workspace;

pub const OUTCOME_RECORD_SCHEMA_VERSION: i64 = 1;
pub const CALLER_TYPED: &str = "caller_typed";
pub const SESSION_OBSERVED: &str = "session_observed";

const LOCK_POLL: Duration = Duration::from_millis(10);

fn outcome_error(reason: &str, message: impl Into<String>) -> WorkError {
    WorkError::new(ErrorKind::Outcome, reason, message, 1)
}

/// Who named the artifact a signal is attributed to.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum AttributionSource {
    /// An explicit artifact id from the caller. Also how rows without the field read.
    #[default]
    CallerTyped,
    /// Read from hook session state; counts toward hurt only.
    SessionObserved,
}

impl AttributionSource {
    pub fn as_str(self) -> &'static str {
        match self {
            AttributionSource::CallerTyped => CALLER_TYPED,
            AttributionSource::SessionObserved => SESSION_OBSERVED,
        }
    }
}

/// One verified (or neutral) signal for an artifact on a single task
/// (`outcome.OutcomeRecord`).
#[derive(Debug, Clone, PartialEq, Default)]
pub struct OutcomeRecord {
    pub artifact_id: String,
    /// `card` or `skill`.
    pub artifact_kind: String,
    pub task_id: String,
    pub source: String,
    /// `+1`, `0`, or `-1`.
    pub signal_value: i64,
    pub evidence_ref: String,
    /// ISO-8601 timestamp.
    pub ts: String,
    pub code_graph_delta: Option<Map>,
    pub context_eval: Option<Map>,
    pub content_fingerprint: Option<String>,
    pub context: Option<Map>,
    pub capability_fingerprint: Option<String>,
    pub route: Option<Map>,
    pub route_fingerprint: Option<String>,
    pub reused_evidence_ref: Option<String>,
    pub attribution_source: AttributionSource,
}

fn str_field(payload: &Value, key: &str) -> String {
    payload.get(key).map(Value::py_str).unwrap_or_default()
}

fn opt_map(payload: &Value, key: &str) -> Option<Map> {
    payload.get(key).and_then(Value::as_object).cloned()
}

fn opt_str(payload: &Value, key: &str) -> Option<String> {
    payload
        .get(key)
        .and_then(Value::as_str)
        .filter(|text| !text.is_empty())
        .map(str::to_string)
}

/// Python's `int(value)` for the JSON values a row can hold.
fn py_int(value: &Value) -> Option<i64> {
    match value {
        Value::Bool(flag) => Some(i64::from(*flag)),
        Value::Int(text) => text.parse().ok(),
        Value::Float(number) if number.is_finite() => Some(number.trunc() as i64),
        Value::Str(text) => {
            let text = py_strip(text).replace('_', "");
            text.strip_prefix('+').unwrap_or(&text).parse().ok()
        }
        _ => None,
    }
}

impl OutcomeRecord {
    /// `_record_from_dict`: `None` when the row has no `artifact_id` or an
    /// unusable `signal_value`.
    pub fn from_row(payload: &Value) -> Option<OutcomeRecord> {
        payload.as_object()?;
        let artifact_id = payload.get("artifact_id")?.py_str();
        let signal_value = match payload.get("signal_value") {
            Some(value) => py_int(value)?,
            None => 0,
        };
        let observed =
            payload.get("attribution_source").and_then(Value::as_str) == Some(SESSION_OBSERVED);
        Some(OutcomeRecord {
            artifact_id,
            artifact_kind: str_field(payload, "artifact_kind"),
            task_id: str_field(payload, "task_id"),
            source: str_field(payload, "source"),
            signal_value,
            evidence_ref: str_field(payload, "evidence_ref"),
            ts: str_field(payload, "ts"),
            code_graph_delta: opt_map(payload, "code_graph_delta"),
            context_eval: opt_map(payload, "context_eval"),
            content_fingerprint: opt_str(payload, "content_fingerprint"),
            context: opt_map(payload, "context"),
            capability_fingerprint: opt_str(payload, "capability_fingerprint"),
            route: opt_map(payload, "route"),
            route_fingerprint: opt_str(payload, "route_fingerprint"),
            reused_evidence_ref: opt_str(payload, "reused_evidence_ref"),
            attribution_source: if observed {
                AttributionSource::SessionObserved
            } else {
                AttributionSource::CallerTyped
            },
        })
    }

    /// `_record_payload`: the row before `prev_digest` and `digest` are stamped.
    pub fn to_row(&self) -> Map {
        let mut row = Map::new();
        row.insert("artifact_id".into(), Value::str(self.artifact_id.clone()));
        row.insert(
            "artifact_kind".into(),
            Value::str(self.artifact_kind.clone()),
        );
        row.insert("task_id".into(), Value::str(self.task_id.clone()));
        row.insert("source".into(), Value::str(self.source.clone()));
        row.insert("signal_value".into(), Value::int(self.signal_value));
        row.insert("evidence_ref".into(), Value::str(self.evidence_ref.clone()));
        row.insert("ts".into(), Value::str(self.ts.clone()));
        row.insert(
            "attribution_source".into(),
            Value::str(self.attribution_source.as_str()),
        );
        row.insert(
            "schema_version".into(),
            Value::int(OUTCOME_RECORD_SCHEMA_VERSION),
        );
        let maps = [
            ("code_graph_delta", &self.code_graph_delta),
            ("context_eval", &self.context_eval),
            ("context", &self.context),
            ("route", &self.route),
        ];
        for (key, value) in maps {
            if let Some(value) = value {
                row.insert(key.into(), Value::Object(value.clone()));
            }
        }
        let strings = [
            ("content_fingerprint", &self.content_fingerprint),
            ("capability_fingerprint", &self.capability_fingerprint),
            ("route_fingerprint", &self.route_fingerprint),
            ("reused_evidence_ref", &self.reused_evidence_ref),
        ];
        for (key, value) in strings {
            if let Some(value) = value {
                row.insert(key.into(), Value::str(value.clone()));
            }
        }
        row
    }
}

/// `localio.canonical_json_digest(row, exclude_keys={"digest"})`: the top-level
/// `digest` key only; a nested `digest` is content.
pub fn row_digest(row: &Map) -> String {
    let mut normalized = row.clone();
    normalized.remove("digest");
    hex(&Sha256::digest(
        Value::Object(normalized).to_compact().as_bytes(),
    ))
}

/// `str.splitlines()` boundaries.
fn is_str_line_break(ch: char) -> bool {
    matches!(
        ch,
        '\n' | '\r'
            | '\x0b'
            | '\x0c'
            | '\x1c'
            | '\x1d'
            | '\x1e'
            | '\u{85}'
            | '\u{2028}'
            | '\u{2029}'
    )
}

/// `localio.read_jsonl_dicts`: every line that parses to a JSON object.
/// Malformed lines are skipped; an unreadable or non-UTF-8 file reads as empty.
pub fn load_rows(workspace: &Workspace) -> Vec<Value> {
    let path = workspace.outcome_records_path();
    if !path.is_file() {
        return Vec::new();
    }
    let Ok(text) = fs::read_to_string(&path) else {
        return Vec::new();
    };
    text.split(is_str_line_break)
        .filter(|line| !py_strip(line).is_empty())
        .filter_map(|line| json::parse(line).ok())
        .filter(|value| value.as_object().is_some())
        .collect()
}

/// `outcome_cmd.load_records`. This reader is deliberately lenient and does
/// not check the digest chain; use [`validate_ledger`] for that.
pub fn load_records(workspace: &Workspace) -> Vec<OutcomeRecord> {
    load_rows(workspace)
        .iter()
        .filter_map(OutcomeRecord::from_row)
        .collect()
}

/// `outcome_cmd.load_status`: the `artifacts` map of `status.json`, empty when
/// the file is missing or malformed.
pub fn load_status(workspace: &Workspace) -> Map {
    fsio::read_json_object(&workspace.outcome_status_path())
        .and_then(|payload| payload.get("artifacts").and_then(Value::as_object).cloned())
        .unwrap_or_default()
}

fn corrupt(line_no: usize, kind: &str, path: &Path, detail: &str) -> WorkError {
    let suffix = if detail.is_empty() {
        String::new()
    } else {
        format!(" ({detail})")
    };
    outcome_error(
        "corrupt_outcome_ledger",
        format!(
            "ledger corrupt at line {line_no}: {kind}{suffix}; inspect with `brigade outcome doctor` before repair: {}",
            path.display()
        ),
    )
    .with("path", path.display().to_string())
    .with("line", line_no)
    .with("kind", kind)
}

/// `bytes.splitlines()`: breaks on `\n`, `\r\n`, and `\r` only.
fn split_byte_lines(raw: &[u8]) -> Vec<&[u8]> {
    let mut lines = Vec::new();
    let mut start = 0;
    let mut index = 0;
    while index < raw.len() {
        let byte = raw[index];
        if byte == b'\n' || byte == b'\r' {
            lines.push(&raw[start..index]);
            if byte == b'\r' && raw.get(index + 1) == Some(&b'\n') {
                index += 1;
            }
            start = index + 1;
        }
        index += 1;
    }
    if start < raw.len() {
        lines.push(&raw[start..]);
    }
    lines
}

fn is_blank_bytes(line: &[u8]) -> bool {
    line.iter()
        .all(|byte| matches!(byte, b' ' | b'\t' | b'\n' | b'\r' | 0x0b | 0x0c))
}

/// `_validate_completed_ledger_bytes`: check every completed row and return
/// the last signed digest. Rows without a `digest` are legacy rows and are
/// passed over; they neither extend nor break the chain.
pub fn validate_ledger_bytes(raw: &[u8], path: &Path) -> Result<Option<String>> {
    if raw.is_empty() {
        return Ok(None);
    }
    if raw.last() != Some(&b'\n') {
        let line_no = raw.iter().filter(|byte| **byte == b'\n').count() + 1;
        return Err(corrupt(line_no, "incomplete trailing record", path, ""));
    }
    let mut previous: Option<String> = None;
    for (index, line) in split_byte_lines(raw).into_iter().enumerate() {
        let line_no = index + 1;
        if is_blank_bytes(line) {
            return Err(corrupt(line_no, "empty", path, "empty ledger line"));
        }
        let row = json::parse_bytes(line)
            .map_err(|err| corrupt(line_no, "is not valid JSON", path, &err.to_string()))?;
        let Some(row) = row.as_object() else {
            return Err(corrupt(
                line_no,
                "is not an object",
                path,
                "ledger line is not an object",
            ));
        };
        let Some(recorded) = row
            .get("digest")
            .and_then(Value::as_str)
            .filter(|digest| !digest.is_empty())
        else {
            continue;
        };
        if row_digest(row) != recorded {
            return Err(corrupt(line_no, "digest mismatch", path, ""));
        }
        if let Some(actual_prev) = row.get("prev_digest") {
            let expected: Value = previous.clone().into();
            if !actual_prev.py_eq(&expected) {
                return Err(corrupt(
                    line_no,
                    "digest chain break",
                    path,
                    &format!(
                        "expected prev_digest={}, actual={}",
                        expected.py_repr(),
                        actual_prev.py_repr()
                    ),
                ));
            }
        }
        previous = Some(recorded.to_string());
    }
    Ok(previous)
}

fn validate_path(path: &Path) -> Result<Option<String>> {
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read(path).map_err(|err| {
        outcome_error(
            "outcome_ledger_io",
            format!("could not read outcome ledger: {}: {err}", path.display()),
        )
    })?;
    validate_ledger_bytes(&raw, path)
}

/// Validate the whole ledger file and return the last signed digest, if any.
pub fn validate_ledger(workspace: &Workspace) -> Result<Option<String>> {
    validate_path(&workspace.outcome_records_path())
}

/// The exclusive append lock on `.records.lock`, released on drop.
struct AppendLock {
    file: File,
}

#[cfg(unix)]
fn try_flock(file: &File) -> io::Result<bool> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: `flock` on a descriptor this process owns for the duration of the call.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(true);
    }
    let err = io::Error::last_os_error();
    match err.raw_os_error() {
        Some(code) if code == libc::EWOULDBLOCK || code == libc::EINTR => Ok(false),
        _ => Err(err),
    }
}

#[cfg(not(unix))]
fn try_flock(_file: &File) -> io::Result<bool> {
    Err(io::Error::new(
        io::ErrorKind::Unsupported,
        "outcome ledger locking is only implemented for POSIX flock",
    ))
}

impl AppendLock {
    /// `_records_append_lock`: open (creating) the lock file, make sure it holds
    /// the sentinel byte, and poll for the exclusive lock until `wait` runs out.
    fn acquire(lock_path: &Path, wait: Duration) -> Result<AppendLock> {
        let shown = lock_path.display();
        if let Some(parent) = lock_path.parent() {
            fs::create_dir_all(parent).map_err(|err| WorkError::io("create", parent, &err))?;
        }
        let mut file = OpenOptions::new()
            .read(true)
            .append(true)
            .create(true)
            .open(lock_path)
            .map_err(|err| {
                outcome_error(
                    "outcome_lock",
                    format!("could not open outcome ledger lock: {shown}: {err}"),
                )
            })?;
        let failed = |err: io::Error| {
            outcome_error(
                "outcome_lock",
                format!("could not acquire outcome ledger lock: {shown}: {err}"),
            )
        };
        if file.metadata().map_err(failed)?.len() == 0 {
            file.write_all(b"\0").map_err(failed)?;
            file.flush().map_err(failed)?;
        }
        let deadline = Instant::now() + wait;
        loop {
            if try_flock(&file).map_err(failed)? {
                return Ok(AppendLock { file });
            }
            if Instant::now() >= deadline {
                return Err(outcome_error(
                    "outcome_lock_busy",
                    format!("could not acquire outcome ledger lock: {shown}"),
                ));
            }
            std::thread::sleep(LOCK_POLL);
        }
    }
}

impl Drop for AppendLock {
    fn drop(&mut self) {
        #[cfg(unix)]
        {
            use std::os::unix::io::AsRawFd;
            // SAFETY: unlocking a descriptor this value owns. Closing it would also unlock.
            unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
        }
    }
}

/// `_recoverable_trailing_record`: a complete, correctly signed row that links
/// to the valid prefix and only lacks its newline.
fn recoverable_tail(payload: &Value, prefix: &[u8], path: &Path) -> bool {
    let Some(row) = payload.as_object() else {
        return false;
    };
    let Some(recorded) = row
        .get("digest")
        .and_then(Value::as_str)
        .filter(|digest| !digest.is_empty())
    else {
        return false;
    };
    if row_digest(row) != recorded {
        return false;
    }
    let Some(actual_prev) = row.get("prev_digest") else {
        return false;
    };
    match validate_ledger_bytes(prefix, path) {
        Ok(expected) => actual_prev.py_eq(&expected.into()),
        Err(_) => false,
    }
}

/// `_recover_interrupted_append`: finalize a recoverable trailing row, or
/// truncate a partial one. Completed rows are never touched.
fn recover_interrupted_append(path: &Path) -> Result<()> {
    if !path.is_file() {
        return Ok(());
    }
    let mut finalize = false;
    let mut run = || -> io::Result<()> {
        let mut file = OpenOptions::new().read(true).write(true).open(path)?;
        let mut data = Vec::new();
        file.read_to_end(&mut data)?;
        if data.is_empty() || data.last() == Some(&b'\n') {
            return Ok(());
        }
        let truncate_to = data
            .iter()
            .rposition(|byte| *byte == b'\n')
            .map_or(0, |index| index + 1);
        let tail = &data[truncate_to..];
        let payload = std::str::from_utf8(tail)
            .ok()
            .and_then(|text| json::parse(text).ok());
        if payload.is_some_and(|payload| recoverable_tail(&payload, &data[..truncate_to], path)) {
            finalize = true;
            file.seek(SeekFrom::End(0))?;
            file.write_all(b"\n")?;
        } else {
            file.set_len(truncate_to as u64)?;
        }
        file.flush()?;
        file.sync_all()
    };
    run().map_err(|err| {
        let detail = if finalize {
            "could not finalize interrupted outcome ledger row"
        } else {
            "could not recover interrupted outcome ledger write"
        };
        outcome_error(
            "outcome_ledger_io",
            format!("{detail}: {}: {err}", path.display()),
        )
    })
}

fn git_toplevel(target: &Path) -> Option<String> {
    let output = Command::new("git")
        .arg("-C")
        .arg(target)
        .args(["rev-parse", "--show-toplevel"])
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let text = String::from_utf8_lossy(&output.stdout);
    let text = py_strip(&text);
    (!text.is_empty()).then(|| text.to_string())
}

/// Refuse a target that is a subdirectory of a git repository and is not itself
/// a Brigade workspace: the ledger would land in the wrong place.
fn check_target_is_workspace_root(workspace: &Workspace) -> Result<()> {
    let target = workspace.root();
    let Some(repo_root) = git_toplevel(target) else {
        return Ok(());
    };
    let resolved_root = fs::canonicalize(&repo_root).unwrap_or_else(|_| repo_root.clone().into());
    if target != resolved_root && !target.join(".brigade").join("config.json").is_file() {
        return Err(outcome_error(
            "outcome_target_not_workspace_root",
            format!(
                "outcome ledger target {} is inside git repository {} but lacks .brigade/config.json; rerun with --target {}",
                target.display(),
                resolved_root.display(),
                resolved_root.display()
            ),
        ));
    }
    Ok(())
}

/// Append records to the outcome ledger (`outcome_cmd.append_records`) and
/// return each new row's digest.
///
/// Durability is row-scoped, not transactional, as in Python: an interrupted
/// batch may leave its earlier rows on disk, each a valid link in the chain.
pub fn append_records(workspace: &Workspace, records: &[OutcomeRecord]) -> Result<Vec<String>> {
    check_target_is_workspace_root(workspace)?;
    let path = workspace.outcome_records_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| WorkError::io("create", parent, &err))?;
    }
    let _lock = AppendLock::acquire(
        &workspace.outcome_lock_path(),
        workspace.outcome_lock_wait(),
    )?;
    recover_interrupted_append(&path)?;
    let mut prev_digest = validate_path(&path)?;
    let mut digests = Vec::with_capacity(records.len());
    let mut buffer = String::new();
    for record in records {
        let mut row = record.to_row();
        row.insert("prev_digest".into(), prev_digest.clone().into());
        let digest = row_digest(&row);
        row.insert("digest".into(), Value::str(digest.clone()));
        buffer.push_str(&Value::Object(row).to_line());
        buffer.push('\n');
        prev_digest = Some(digest.clone());
        digests.push(digest);
    }
    let write = || -> io::Result<()> {
        let mut file = OpenOptions::new().append(true).create(true).open(&path)?;
        file.write_all(buffer.as_bytes())?;
        file.flush()?;
        file.sync_all()
    };
    write().map_err(|err| {
        outcome_error(
            "outcome_ledger_io",
            format!(
                "could not append outcome ledger records: {}: {err}",
                path.display()
            ),
        )
    })?;
    Ok(digests)
}
