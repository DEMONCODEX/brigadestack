//! `brigade-verify serve`: shadow-mode daemon (RFC 3.1, Phase 1E).
//!
//! The daemon holds a stat-cached snapshot of one workspace tree (see
//! `snapshot`) and answers plan / evaluate / status / receipt queries
//! over newline-delimited JSON. It is strictly read-only and shadow: it
//! never runs tests, never writes receipts, and its verdicts are advisory
//! measurements the Python gate does not obey. Killing it degrades to the
//! one-shot CLI with identical results, only slower.
//!
//! Transports are std-only and cross-platform: TCP on the loopback
//! interface (default `127.0.0.1:0`, with the bound address printed to
//! stderr) works identically on Windows and Linux without a Unix-socket
//! or named-pipe dependency, and stdio serves harnesses that already
//! pipesubprocess JSON lines. One request per line, one response per
//! line: `{"ok":true,"result":...}` or `{"ok":false,"error":"..."}`.
//!
//! Ops: `status` (alias `ping`), `refresh`, `plan`, `evaluate`,
//! `receipt` (`get`/`list`/`count`), `shutdown`. `plan` and `evaluate`
//! accept the planner inputs inline; `changed_files` may be omitted, in
//! which case the delta from the most recent snapshot refresh is used,
//! and `"refresh":true` rescans first. `evaluate` takes the JSONL event
//! stream as a string (`events`). The daemon exits on `shutdown`, on
//! stdin EOF (stdio), or after `--idle-timeout-secs` with no request
//! (0 disables the timeout). TCP binds are refused unless they resolve
//! to loopback addresses only, and each TCP connection is served on its
//! own thread so one stalled client cannot wedge the others.

use std::io::{BufRead, BufReader, Write};
use std::net::{TcpListener, ToSocketAddrs};
use std::path::PathBuf;
use std::sync::{Arc, Mutex, mpsc};
use std::time::{Duration, Instant};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};

use crate::evaluate::evaluate;
use crate::planner::{Edge, OwnershipRule, PlanInput, plan};
use crate::protocol::parse_batch;
use crate::receipt_index::ReceiptIndex;
use crate::snapshot::{Snapshot, scan};

/// Largest single request line accepted, in bytes.
pub const MAX_REQUEST_BYTES: usize = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Transport {
    Tcp,
    Stdio,
}

impl Transport {
    pub fn label(self) -> &'static str {
        match self {
            Self::Tcp => "tcp",
            Self::Stdio => "stdio",
        }
    }
}

#[derive(Debug, Clone)]
pub struct ServeConfig {
    pub root: PathBuf,
    pub db: PathBuf,
    pub bind: String,
    pub idle_timeout_secs: u64,
    pub transport: Transport,
}

#[derive(Debug, Default, Deserialize)]
struct Request {
    op: String,
    #[serde(default)]
    refresh: bool,
    changed_files: Option<Vec<String>>,
    #[serde(default)]
    dynamic_edges: Vec<Edge>,
    #[serde(default)]
    static_edges: Vec<Edge>,
    #[serde(default)]
    static_affected_files: Vec<String>,
    #[serde(default)]
    known_nodeids: Vec<String>,
    #[serde(default)]
    ownership: Vec<OwnershipRule>,
    events: Option<String>,
    events_text: Option<String>,
    action: Option<String>,
    id: Option<String>,
    head: Option<String>,
}

impl Request {
    fn plan_input(&self, fallback_changed: &[String]) -> PlanInput {
        PlanInput {
            changed_files: self
                .changed_files
                .clone()
                .unwrap_or_else(|| fallback_changed.to_vec()),
            dynamic_edges: self.dynamic_edges.clone(),
            static_edges: self.static_edges.clone(),
            static_affected_files: self.static_affected_files.clone(),
            known_nodeids: self.known_nodeids.clone(),
            ownership: self.ownership.clone(),
        }
    }
}

#[derive(Debug, Serialize)]
struct SnapshotSummary {
    files: usize,
    total_bytes: u64,
    generation: u64,
    snapshot_id: String,
    scanned_at_unix: i64,
    hashed_in_scan: usize,
    reused_in_scan: usize,
    changed_vs_prev: Vec<String>,
    scan_errors: Vec<String>,
}

impl From<&Snapshot> for SnapshotSummary {
    fn from(s: &Snapshot) -> Self {
        Self {
            files: s.file_count(),
            total_bytes: s.total_bytes(),
            generation: s.generation,
            snapshot_id: s.snapshot_id.clone(),
            scanned_at_unix: s.scanned_at_unix,
            hashed_in_scan: s.hashed_in_scan,
            reused_in_scan: s.reused_in_scan,
            changed_vs_prev: s.changed_vs_prev.clone(),
            scan_errors: s.scan_errors.clone(),
        }
    }
}

/// Daemon state. Requests are handled one at a time under a mutex on
/// TCP (one thread per connection, so a stalled client cannot block
/// the others) and on the main thread over stdio.
pub struct DaemonState {
    root: PathBuf,
    db: PathBuf,
    transport: Transport,
    idle_timeout_secs: u64,
    started: Instant,
    snapshot: Snapshot,
    last_delta: Vec<String>,
    requests_served: u64,
    shutdown: bool,
}

impl DaemonState {
    pub fn new(
        root: PathBuf,
        db: PathBuf,
        transport: Transport,
        idle_timeout_secs: u64,
    ) -> Result<Self> {
        if !root.is_dir() {
            bail!("serve root {} is not a directory", root.display());
        }
        let snapshot = scan(&root, None);
        Ok(Self {
            root,
            db,
            transport,
            idle_timeout_secs,
            started: Instant::now(),
            snapshot,
            last_delta: Vec::new(),
            requests_served: 0,
            shutdown: false,
        })
    }

    fn refresh(&mut self) -> Vec<String> {
        let next = scan(&self.root, Some(&self.snapshot));
        let delta = next.changed_vs_prev.clone();
        self.snapshot = next;
        self.last_delta = delta.clone();
        delta
    }

    fn status(&self) -> serde_json::Value {
        serde_json::json!({
            "mode": "shadow",
            "version": env!("CARGO_PKG_VERSION"),
            "pid": std::process::id(),
            "transport": self.transport.label(),
            "root": self.root.display().to_string(),
            "db": self.db.display().to_string(),
            "uptime_secs": self.started.elapsed().as_secs(),
            "idle_timeout_secs": if self.idle_timeout_secs == 0 {
                serde_json::Value::Null
            } else {
                serde_json::json!(self.idle_timeout_secs)
            },
            "requests_served": self.requests_served,
            "snapshot": SnapshotSummary::from(&self.snapshot),
            "last_delta": self.last_delta,
        })
    }

    fn handle(&mut self, request: &Request) -> Result<serde_json::Value> {
        match request.op.as_str() {
            "status" | "ping" => Ok(self.status()),
            "refresh" => {
                let changed = self.refresh();
                Ok(serde_json::json!({
                    "changed_files": changed,
                    "snapshot": SnapshotSummary::from(&self.snapshot),
                }))
            }
            "plan" => {
                if request.refresh {
                    self.refresh();
                }
                let input = request.plan_input(&self.last_delta);
                Ok(serde_json::to_value(plan(&input))?)
            }
            "evaluate" => {
                if request.refresh {
                    self.refresh();
                }
                let events = request
                    .events
                    .as_ref()
                    .or(request.events_text.as_ref())
                    .context("evaluate requires \"events\" (JSONL text)")?;
                let batch = parse_batch(events, "daemon-evaluate")?;
                let input = request.plan_input(&self.last_delta);
                let p = plan(&input);
                let verdict = evaluate(&p, &batch);
                Ok(serde_json::json!({
                    "verdict": verdict,
                    "plan": p,
                }))
            }
            "receipt" => self.receipt_query(request),
            "shutdown" => {
                self.shutdown = true;
                Ok(serde_json::json!({ "shutting_down": true }))
            }
            other => bail!(
                "unknown op {other:?} (expected status, refresh, plan, evaluate, receipt, shutdown)"
            ),
        }
    }

    fn receipt_query(&self, request: &Request) -> Result<serde_json::Value> {
        // Validate the action and its arguments first, identically
        // whether or not the index file exists.
        match request.action.as_deref() {
            Some("get") => {
                request
                    .id
                    .as_deref()
                    .context("receipt get requires \"id\"")?;
            }
            Some("list") => {
                request
                    .head
                    .as_deref()
                    .context("receipt list requires \"head\"")?;
            }
            Some("count") => {}
            other => bail!("unknown receipt action {other:?} (expected get, list, count)"),
        }
        // Read-only: an absent index reads as empty instead of being
        // created by a query, and an existing index is opened through
        // SQLite's read-only flag (no WAL pragma, no DDL, no writes).
        if !self.db.exists() {
            return match request.action.as_deref() {
                Some("get") => Ok(serde_json::Value::Null),
                Some("count") => Ok(serde_json::json!({ "count": 0 })),
                _ => Ok(serde_json::json!([])),
            };
        }
        let index = ReceiptIndex::open_read_only(&self.db)?;
        match request.action.as_deref() {
            Some("get") => {
                let id = request
                    .id
                    .as_deref()
                    .context("receipt get requires \"id\"")?;
                Ok(serde_json::to_value(index.get(id)?)?)
            }
            Some("list") => {
                let head = request
                    .head
                    .as_deref()
                    .context("receipt list requires \"head\"")?;
                Ok(serde_json::to_value(index.list_by_head(head)?)?)
            }
            Some("count") => Ok(serde_json::json!({ "count": index.count()? })),
            other => bail!("unknown receipt action {other:?} (expected get, list, count)"),
        }
    }

    /// Handle one request line. Returns the response line (no trailing
    /// newline) and whether the daemon should exit after sending it.
    /// Every failure, including malformed JSON, becomes an error
    /// response rather than a dead daemon.
    pub fn handle_line(&mut self, line: &str) -> (String, bool) {
        self.requests_served += 1;
        let response = match serde_json::from_str::<Request>(line) {
            Ok(request) => match self.handle(&request) {
                Ok(result) => serde_json::json!({ "ok": true, "result": result }),
                Err(e) => serde_json::json!({ "ok": false, "error": format!("{e:#}") }),
            },
            Err(e) => serde_json::json!({
                "ok": false,
                "error": format!("invalid request: {e}"),
            }),
        };
        (response.to_string(), self.shutdown)
    }

    fn idle_expired(&self, last_activity: Instant) -> bool {
        self.idle_timeout_secs > 0
            && last_activity.elapsed() > Duration::from_secs(self.idle_timeout_secs)
    }
}

/// Run the daemon until shutdown, idle timeout, or transport EOF.
pub fn serve(config: &ServeConfig) -> Result<()> {
    let mut state = DaemonState::new(
        config.root.clone(),
        config.db.clone(),
        config.transport,
        config.idle_timeout_secs,
    )?;
    match config.transport {
        Transport::Tcp => serve_tcp(config, state),
        Transport::Stdio => serve_stdio(&mut state),
    }
}

/// Refuse any bind that does not resolve exclusively to loopback
/// addresses: the daemon is unauthenticated by design and must never
/// be reachable from another host.
fn ensure_loopback(bind: &str) -> Result<()> {
    let addrs: Vec<std::net::SocketAddr> = bind
        .to_socket_addrs()
        .with_context(|| format!("resolving bind address {bind}"))?
        .collect();
    if addrs.is_empty() || !addrs.iter().all(|a| a.ip().is_loopback()) {
        bail!(
            "refusing non-loopback bind address {bind}: brigade-verify serve is a local-only daemon"
        );
    }
    Ok(())
}

fn lock_state(shared: &Arc<Mutex<DaemonState>>) -> std::sync::MutexGuard<'_, DaemonState> {
    shared
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn serve_tcp(config: &ServeConfig, state: DaemonState) -> Result<()> {
    ensure_loopback(&config.bind)?;
    let listener =
        TcpListener::bind(&config.bind).with_context(|| format!("binding {}", config.bind))?;
    let addr = listener
        .local_addr()
        .context("reading bound listener address")?;
    eprintln!("brigade-verify serve listening on {addr} transport=tcp");
    listener
        .set_nonblocking(true)
        .context("setting listener nonblocking")?;
    let shared = Arc::new(Mutex::new(state));
    let last_activity = Arc::new(Mutex::new(Instant::now()));
    loop {
        {
            let st = lock_state(&shared);
            let idle = *last_activity.lock().unwrap_or_else(|p| p.into_inner());
            if st.shutdown || st.idle_expired(idle) {
                break;
            }
        }
        match listener.accept() {
            Ok((stream, _)) => {
                let shared = Arc::clone(&shared);
                let last_activity = Arc::clone(&last_activity);
                // One thread per connection: a client that connects
                // and stalls must not block other clients or shutdown.
                std::thread::spawn(move || {
                    serve_connection(stream, &shared, &last_activity);
                });
            }
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(20));
            }
            Err(e) if e.kind() == std::io::ErrorKind::Interrupted => continue,
            Err(e) => return Err(e).context("accepting loopback connection"),
        }
    }
    Ok(())
}

/// Why reading one request line failed.
enum LineError {
    Io(std::io::Error),
    TooLarge,
}

impl From<std::io::Error> for LineError {
    fn from(e: std::io::Error) -> Self {
        Self::Io(e)
    }
}

fn too_large_response() -> String {
    serde_json::json!({
        "ok": false,
        "error": format!("request exceeds {MAX_REQUEST_BYTES} bytes"),
    })
    .to_string()
}

/// Serve one TCP connection on its own thread until the client closes
/// it, the daemon is asked to shut down, or the idle timeout expires.
/// State is touched only briefly under the mutex per request, so a
/// stalled connection holds no lock and blocks nobody.
fn serve_connection(
    stream: std::net::TcpStream,
    shared: &Arc<Mutex<DaemonState>>,
    last_activity: &Arc<Mutex<Instant>>,
) {
    // Bounded per-connection inactivity: even with the daemon idle
    // timeout disabled (0), a silent connection is dropped after this
    // allowance so its thread cannot linger forever.
    const CONNECTION_INACTIVITY: Duration = Duration::from_secs(30 * 60);
    let _ = stream.set_read_timeout(Some(Duration::from_millis(250)));
    let mut writer = match stream.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    let mut reader = BufReader::new(stream);
    let mut pending: Vec<u8> = Vec::new();
    let mut connected_at = Instant::now();
    loop {
        {
            let st = lock_state(shared);
            let idle_since = *last_activity.lock().unwrap_or_else(|p| p.into_inner());
            if st.shutdown || st.idle_expired(idle_since) {
                return;
            }
        }
        if connected_at.elapsed() > CONNECTION_INACTIVITY && pending.is_empty() {
            return;
        }
        match read_request_line(&mut reader, &mut pending) {
            Ok(Some(line)) => {
                connected_at = Instant::now();
                let (response, shutdown) = lock_state(shared).handle_line(&line);
                *last_activity.lock().unwrap_or_else(|p| p.into_inner()) = Instant::now();
                if writeln!(writer, "{response}").is_err() || writer.flush().is_err() {
                    return;
                }
                if shutdown {
                    return;
                }
            }
            Ok(None) => return,
            Err(LineError::TooLarge) => {
                let _ = writeln!(writer, "{}", too_large_response());
                let _ = writer.flush();
                return;
            }
            Err(LineError::Io(e))
                if e.kind() == std::io::ErrorKind::TimedOut
                    || e.kind() == std::io::ErrorKind::WouldBlock =>
            {
                continue;
            }
            Err(LineError::Io(_)) => return,
        }
    }
}

/// Read one newline-terminated request line (lossy UTF-8, trailing
/// whitespace trimmed), enforcing the cap on the accepted line: a
/// request whose content exceeds `MAX_REQUEST_BYTES` is `TooLarge`,
/// never silently truncated or accepted. Bytes are buffered in
/// `pending` across calls so pipelined requests stay framed. On
/// `TooLarge` the caller resynchronizes by discarding through the
/// next newline before reading again.
fn read_request_line<R: BufRead>(
    reader: &mut R,
    pending: &mut Vec<u8>,
) -> Result<Option<String>, LineError> {
    loop {
        if let Some(pos) = pending.iter().position(|&b| b == b'\n') {
            if pos > MAX_REQUEST_BYTES {
                pending.drain(..=pos);
                return Err(LineError::TooLarge);
            }
            let line: Vec<u8> = pending.drain(..=pos).collect();
            let text = String::from_utf8_lossy(&line).trim_end().to_string();
            return Ok(Some(text));
        }
        if pending.len() > MAX_REQUEST_BYTES {
            // No newline yet and already over the cap: discard through
            // the next newline (or EOF) so the stream resynchronizes.
            let chunk = reader.fill_buf()?;
            match chunk.iter().position(|&b| b == b'\n') {
                Some(nl) => {
                    let n = nl + 1;
                    pending.clear();
                    reader.consume(n);
                    return Err(LineError::TooLarge);
                }
                None => {
                    let n = chunk.len();
                    if n == 0 {
                        pending.clear();
                        return Err(LineError::TooLarge);
                    }
                    reader.consume(n);
                    continue;
                }
            }
        }
        let chunk = reader.fill_buf()?;
        if chunk.is_empty() {
            if pending.is_empty() {
                return Ok(None);
            }
            if pending.len() > MAX_REQUEST_BYTES {
                pending.clear();
                return Err(LineError::TooLarge);
            }
            let text = String::from_utf8_lossy(pending).trim_end().to_string();
            pending.clear();
            return Ok(Some(text));
        }
        let owned: Vec<u8> = chunk.to_vec();
        let n = owned.len();
        pending.extend_from_slice(&owned);
        reader.consume(n);
    }
}

fn serve_stdio(state: &mut DaemonState) -> Result<()> {
    eprintln!("brigade-verify serve listening on stdio transport=stdio");
    // Bounded channel: a fast producer cannot grow memory without
    // limit ahead of the handler. `Err(())` marks an over-cap line
    // (already discarded through its newline by the reader).
    let (tx, rx) = mpsc::sync_channel::<Result<String, ()>>(16);
    std::thread::spawn(move || {
        let stdin = std::io::stdin();
        let mut reader = BufReader::new(stdin.lock());
        let mut pending: Vec<u8> = Vec::new();
        loop {
            match read_request_line(&mut reader, &mut pending) {
                Ok(Some(line)) => {
                    if tx.send(Ok(line)).is_err() {
                        break;
                    }
                }
                Ok(None) => break,
                Err(LineError::TooLarge) => {
                    if tx.send(Err(())).is_err() {
                        break;
                    }
                }
                Err(LineError::Io(_)) => break,
            }
        }
    });
    let stdout = std::io::stdout();
    let mut out = stdout.lock();
    let mut last_activity = Instant::now();
    loop {
        if state.shutdown || state.idle_expired(last_activity) {
            break;
        }
        match rx.recv_timeout(Duration::from_millis(50)) {
            Ok(Err(())) => {
                writeln!(out, "{}", too_large_response())?;
                out.flush()?;
                last_activity = Instant::now();
            }
            Ok(Ok(line)) => {
                let trimmed = line.trim();
                if trimmed.is_empty() {
                    continue;
                }
                let (response, shutdown) = state.handle_line(trimmed);
                writeln!(out, "{response}")?;
                out.flush()?;
                last_activity = Instant::now();
                if shutdown {
                    break;
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => continue,
            Err(mpsc::RecvTimeoutError::Disconnected) => break,
        }
    }
    Ok(())
}

/// One-shot TCP client used by `brigade-verify call`: send one request
/// line, print the single response line, disconnect.
pub fn call(addr: &str, request_json: &str) -> Result<serde_json::Value> {
    // Re-serialize compactly: pretty-printed multi-line JSON (the
    // usual --request-file shape) must go out as one NDJSON line, not
    // as several bogus requests.
    let compact = serde_json::from_str::<serde_json::Value>(request_json)
        .context("request is not valid JSON")?
        .to_string();
    let mut stream = std::net::TcpStream::connect(addr)
        .with_context(|| format!("connecting to brigade-verify daemon at {addr}"))?;
    stream
        .set_read_timeout(Some(Duration::from_secs(60)))
        .context("setting daemon read timeout")?;
    let mut reader = BufReader::new(
        stream
            .try_clone()
            .context("cloning daemon connection for reading")?,
    );
    writeln!(stream, "{compact}").context("sending daemon request")?;
    stream.flush().context("flushing daemon request")?;
    // The daemon keeps the connection open for follow-up requests, so
    // read exactly one response line rather than to EOF.
    let mut line = String::new();
    reader
        .read_line(&mut line)
        .context("reading daemon response")?;
    if line.trim().is_empty() {
        bail!("daemon closed the connection without responding");
    }
    let value: serde_json::Value =
        serde_json::from_str(line.trim()).context("parsing daemon response as JSON")?;
    match value.get("ok").and_then(|v| v.as_bool()) {
        Some(true) => Ok(value),
        Some(false) => bail!(
            "daemon error: {}",
            value
                .get("error")
                .and_then(|v| v.as_str())
                .unwrap_or("unknown error")
        ),
        None => bail!("daemon response is missing the \"ok\" envelope"),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::receipt_index::Receipt;

    fn test_state(dir: &std::path::Path) -> DaemonState {
        std::fs::write(dir.join("src.py"), "x = 1\n").unwrap();
        DaemonState::new(
            dir.to_path_buf(),
            dir.join("receipts.db"),
            Transport::Tcp,
            0,
        )
        .unwrap()
    }

    fn ask(state: &mut DaemonState, line: &str) -> serde_json::Value {
        let (response, _) = state.handle_line(line);
        serde_json::from_str(&response).unwrap()
    }

    #[test]
    fn status_plan_evaluate_and_receipt_queries() {
        let dir = tempfile::tempdir().unwrap();
        // The index lives outside the scanned root so its WAL sidecars
        // never perturb snapshot file counts.
        let db_dir = tempfile::tempdir().unwrap();
        let db = db_dir.path().join("receipts.db");
        {
            let index = ReceiptIndex::open(&db).unwrap();
            index
                .put(&Receipt {
                    id: "r1".into(),
                    head_sha: "abc".into(),
                    status: "shadow_pass".into(),
                    created_at_unix: 7,
                    payload_json: "{\"verdict\":\"pass\"}".into(),
                })
                .unwrap();
        }
        std::fs::write(dir.path().join("src.py"), "x = 1\n").unwrap();
        let mut state = DaemonState::new(dir.path().to_path_buf(), db, Transport::Tcp, 0).unwrap();

        let status = ask(&mut state, r#"{"op":"status"}"#);
        assert_eq!(status["ok"], true);
        assert_eq!(status["result"]["mode"], "shadow");
        assert_eq!(status["result"]["snapshot"]["files"], 1);
        assert_eq!(status["result"]["transport"], "tcp");

        let plan_resp = ask(
            &mut state,
            r#"{"op":"plan","changed_files":["src.py"],"dynamic_edges":[{"nodeid":"t.py::test_a","touched":["src.py"]}],"known_nodeids":["t.py::test_a","t.py::test_b"]}"#,
        );
        let selected: Vec<&str> = plan_resp["result"]["selected"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["nodeid"].as_str().unwrap())
            .collect();
        assert_eq!(selected, vec!["t.py::test_a", "t.py::test_b"]);

        let events = "{\"event\":\"pass\",\"nodeid\":\"t.py::test_a\",\"duration_s\":1,\"retry\":0}\n{\"event\":\"pass\",\"nodeid\":\"t.py::test_b\",\"duration_s\":1,\"retry\":0}\n";
        let eval_req = serde_json::json!({
            "op": "evaluate",
            "changed_files": ["src.py"],
            "dynamic_edges": [{"nodeid": "t.py::test_a", "touched": ["src.py"]}],
            "known_nodeids": ["t.py::test_a", "t.py::test_b"],
            "events": events,
        });
        let eval_resp = ask(&mut state, &eval_req.to_string());
        // test_b is unobserved, so both are selected; both passed.
        assert_eq!(
            eval_resp["result"]["verdict"]["verdict"], "pass",
            "{eval_resp}"
        );

        let get = ask(&mut state, r#"{"op":"receipt","action":"get","id":"r1"}"#);
        assert_eq!(get["result"]["head_sha"], "abc");
        let list = ask(
            &mut state,
            r#"{"op":"receipt","action":"list","head":"abc"}"#,
        );
        assert_eq!(list["result"].as_array().unwrap().len(), 1);
        let count = ask(&mut state, r#"{"op":"receipt","action":"count"}"#);
        assert_eq!(count["result"]["count"], 1);
    }

    #[test]
    fn refresh_delta_feeds_a_plan_that_omits_changed_files() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = test_state(dir.path());
        std::fs::write(dir.path().join("src.py"), "x = 22222\n").unwrap();
        let refreshed = ask(&mut state, r#"{"op":"refresh"}"#);
        assert_eq!(
            refreshed["result"]["changed_files"],
            serde_json::json!(["src.py"])
        );
        assert_eq!(refreshed["result"]["snapshot"]["hashed_in_scan"], 1);

        let planned = ask(
            &mut state,
            r#"{"op":"plan","dynamic_edges":[{"nodeid":"t.py::test_a","touched":["src.py"]}]}"#,
        );
        let selected: Vec<&str> = planned["result"]["selected"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| s["nodeid"].as_str().unwrap())
            .collect();
        assert_eq!(selected, vec!["t.py::test_a"]);
    }

    #[test]
    fn errors_are_responses_not_crashes() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = test_state(dir.path());
        for line in [
            "not json",
            r#"{"op":"bogus"}"#,
            r#"{"op":"evaluate"}"#,
            r#"{"op":"receipt","action":"explode"}"#,
            r#"{}"#,
        ] {
            let resp = ask(&mut state, line);
            assert_eq!(resp["ok"], false, "{line} -> {resp}");
            assert!(resp["error"].as_str().unwrap().len() > 3);
        }
        // The daemon is still alive and answering after all of that.
        let status = ask(&mut state, r#"{"op":"ping"}"#);
        assert_eq!(status["ok"], true);
    }

    #[test]
    fn receipt_queries_on_a_missing_index_read_as_empty() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = test_state(dir.path());
        let get = ask(&mut state, r#"{"op":"receipt","action":"get","id":"nope"}"#);
        assert!(get["result"].is_null(), "{get}");
        let count = ask(&mut state, r#"{"op":"receipt","action":"count"}"#);
        assert_eq!(count["result"]["count"], 0);
        assert!(
            !dir.path().join("receipts.db").exists(),
            "a read-only query must not create the index"
        );
    }

    #[test]
    fn bind_addresses_must_resolve_to_loopback_only() {
        assert!(ensure_loopback("127.0.0.1:0").is_ok());
        assert!(ensure_loopback("0.0.0.0:12345").is_err());
        assert!(ensure_loopback("[::]:12345").is_err());
    }

    #[test]
    fn receipt_list_requires_head_even_when_the_index_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = test_state(dir.path());
        let resp = ask(&mut state, r#"{"op":"receipt","action":"list"}"#);
        assert_eq!(resp["ok"], false, "{resp}");
        assert!(resp["error"].as_str().unwrap().contains("head"));
    }

    #[test]
    fn read_only_open_reads_a_seeded_index() {
        let dir = tempfile::tempdir().unwrap();
        let db = dir.path().join("receipts.db");
        {
            let index = ReceiptIndex::open(&db).unwrap();
            index
                .put(&Receipt {
                    id: "r1".into(),
                    head_sha: "abc".into(),
                    status: "pass".into(),
                    created_at_unix: 1,
                    payload_json: "{}".into(),
                })
                .unwrap();
        }
        let index = ReceiptIndex::open_read_only(&db).unwrap();
        assert_eq!(index.get("r1").unwrap().unwrap().head_sha, "abc");
        assert_eq!(index.count().unwrap(), 1);
    }

    #[test]
    fn shutdown_op_reports_and_flags() {
        let dir = tempfile::tempdir().unwrap();
        let mut state = test_state(dir.path());
        let (response, shutdown) = state.handle_line(r#"{"op":"shutdown"}"#);
        assert!(shutdown);
        let value: serde_json::Value = serde_json::from_str(&response).unwrap();
        assert_eq!(value["result"]["shutting_down"], true);
    }
}
