//! Configure and inspect the clone-local Git push gate.
//!
//! Mirrors `src/brigade/work_cmd/push_gate.py`.

use std::env;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use brigade_verify_engine::work_plan::planner_env;
use brigade_verify_engine::work_push::{RECEIPT_LIMIT, push_inventory, terminal_text};
use clap::{Args, Subcommand};
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::work_verify_lifecycle::{
    archive_verify_run, resolve_verify_archive_config, resolve_verify_runs_keep,
    verify_archive_root,
};
use crate::commands::work_verify_push_gate_hook::{push_diagnostic, py_repr, run_hook, shell_arg};
use crate::commands::work_verify_push_gate_log::{
    build_report, format_utc_iso_py, is_valid_iso_date, log_path, now_utc_parts,
    parse_aware_iso_timestamp, read_rows,
};

const MODE_KEY: &str = "brigade.pushGate";
pub const ENFORCE_V1_NOTICE: &str = "enforce is configured but this hook block is version 1 and will not block pushes; replace the block";
const SHEBANG: &[u8] = b"#!/usr/bin/env bash\n";
const MANAGED_HEADER: &[u8] = b"# Brigade managed minimal push gate\n";
const PACKAGED_PRE_PUSH: &[u8] = include_bytes!("../../../../src/brigade/templates/hooks/pre-push");
const PRUNE_GRACE_SECONDS: i64 = 60;
const GIT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_HOOK_READ_BYTES: usize = 128 * 1024;

static HOOK_TMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Args)]
pub struct WorkVerifyPushGateArgs {
    #[command(subcommand)]
    pub command: WorkVerifyPushGateCommand,
}

#[derive(Debug, Subcommand)]
pub enum WorkVerifyPushGateCommand {
    /// Run the configured check from a Git pre-push hook.
    Run(PushGateRunArgs),
    /// Install or configure the pre-push gate.
    Install(PushGateInstallArgs),
    /// Show push-gate status for a repository.
    Status(PushGateStatusArgs),
    /// Unset the clone-local push-gate mode and remove a minimal hook.
    Uninstall(PushGateTargetArgs),
    /// Summarize push-gate telemetry for a repository.
    Report(PushGateReportArgs),
    /// Archive and prune old local verification receipts.
    Prune(PushGateTargetArgs),
}

#[derive(Debug, Args)]
pub struct PushGateRunArgs {
    /// Use the v2 hook protocol.
    #[arg(long = "hook-v2")]
    pub hook_v2: bool,
}

#[derive(Debug, Args)]
pub struct PushGateInstallArgs {
    /// Repository to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Push-gate mode (`warn`, `enforce`, or `off`).
    #[arg(long, value_name = "{warn,enforce,off}")]
    pub mode: Option<String>,
    /// Update only the Brigade block in the hook.
    #[arg(long = "block-only")]
    pub block_only: bool,
    /// Print the proposed diff.
    #[arg(long = "dry-run")]
    pub dry_run: bool,
    /// Allow insertion when the block is absent.
    #[arg(long = "confirm-insert")]
    pub confirm_insert: bool,
}

#[derive(Debug, Args)]
pub struct PushGateStatusArgs {
    /// Repository to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Args)]
pub struct PushGateTargetArgs {
    /// Repository to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
}

#[derive(Debug, Args)]
pub struct PushGateReportArgs {
    /// Repository to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// Only include rows on or after YYYY-MM-DD.
    #[arg(long, value_name = "YYYY-MM-DD")]
    pub since: Option<String>,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

#[derive(Debug, Clone)]
pub struct Repository {
    pub root: PathBuf,
    pub common: PathBuf,
    pub hook: PathBuf,
}

pub(crate) struct GitOutput {
    pub status: i32,
    pub stdout: String,
    pub stderr: String,
}

fn push_gate_git_env() -> std::collections::BTreeMap<OsString, OsString> {
    let mut env_map: std::collections::BTreeMap<OsString, OsString> = planner_env()
        .into_iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        .collect();
    for (k, v) in env::vars_os() {
        let Some(name) = k.to_str() else {
            continue;
        };
        let keep = matches!(
            name,
            "GIT_CONFIG_GLOBAL"
                | "GIT_CONFIG_SYSTEM"
                | "GIT_CONFIG_NOSYSTEM"
                | "GIT_CONFIG_COUNT"
                | "GIT_CONFIG_PARAMETERS"
                | "XDG_CONFIG_HOME"
        ) || name.starts_with("GIT_CONFIG_KEY_")
            || name.starts_with("GIT_CONFIG_VALUE_");
        if keep {
            env_map.entry(k).or_insert(v);
        }
    }
    env_map
}

pub(crate) fn git_with_timeout(
    target: &Path,
    args: &[&str],
    timeout: Duration,
) -> Result<GitOutput, String> {
    const MAX_OUTPUT: usize = 1024 * 1024;
    if timeout.is_zero() {
        return Err("git command timed out".to_string());
    }
    let mut command = Command::new("git");
    command
        .arg("-C")
        .arg(target)
        .args(args)
        .env_clear()
        .envs(push_gate_git_env())
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command
        .spawn()
        .map_err(|_| "git command timed out or failed to launch".to_string())?;
    let mut stdout_pipe = child
        .stdout
        .take()
        .ok_or_else(|| "git command failed to capture stdout".to_string())?;
    let mut stderr_pipe = child
        .stderr
        .take()
        .ok_or_else(|| "git command failed to capture stderr".to_string())?;
    let exceeded = Arc::new(AtomicBool::new(false));
    let stdout_exceeded = Arc::clone(&exceeded);
    let stderr_exceeded = Arc::clone(&exceeded);
    let (stdout_tx, stdout_rx) = mpsc::channel::<Vec<u8>>();
    let (stderr_tx, stderr_rx) = mpsc::channel::<Vec<u8>>();
    let _stdout_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 64 * 1024];
        loop {
            match stdout_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len().saturating_add(n) > MAX_OUTPUT {
                        stdout_exceeded.store(true, Ordering::SeqCst);
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(_) => break,
            }
        }
        let _ = stdout_tx.send(buf);
    });
    let _stderr_reader = std::thread::spawn(move || {
        let mut buf = Vec::new();
        let mut chunk = [0u8; 64 * 1024];
        loop {
            match stderr_pipe.read(&mut chunk) {
                Ok(0) => break,
                Ok(n) => {
                    if buf.len().saturating_add(n) > MAX_OUTPUT {
                        stderr_exceeded.store(true, Ordering::SeqCst);
                        break;
                    }
                    buf.extend_from_slice(&chunk[..n]);
                }
                Err(_) => break,
            }
        }
        let _ = stderr_tx.send(buf);
    });
    let deadline = Instant::now() + timeout;
    let status = loop {
        if exceeded.load(Ordering::SeqCst) {
            let _ = child.kill();
            let _ = child.wait();
            return Err("git command output exceeded limit".to_string());
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return Err("git command timed out".to_string());
                }
                std::thread::sleep(Duration::from_millis(5));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err("git command timed out or failed to launch".to_string());
            }
        }
    };
    let stdout = stdout_rx
        .recv_timeout(Duration::from_secs(1))
        .map_err(|_| "git command timed out".to_string())?;
    let stderr = stderr_rx
        .recv_timeout(Duration::from_secs(1))
        .map_err(|_| "git command timed out".to_string())?;
    if exceeded.load(Ordering::SeqCst) {
        return Err("git command output exceeded limit".to_string());
    }
    Ok(GitOutput {
        status: status.code().unwrap_or(1),
        stdout: String::from_utf8_lossy(&stdout).into_owned(),
        stderr: String::from_utf8_lossy(&stderr).into_owned(),
    })
}

fn git_simple(target: &Path, args: &[&str]) -> Result<GitOutput, String> {
    git_with_timeout(target, args, GIT_TIMEOUT)
}

pub fn read_mode(target: &Path, local: bool) -> Result<Option<String>, String> {
    let args: &[&str] = if local {
        &["config", "--local", "--includes", "--get", MODE_KEY]
    } else {
        &["config", "--get", MODE_KEY]
    };
    let res = git_simple(target, args)?;
    if res.status != 0 && (res.status != 1 || !res.stderr.is_empty()) {
        let detail = res.stderr.trim();
        let msg = if detail.is_empty() {
            format!("Git exited with status {}", res.status)
        } else {
            detail.to_string()
        };
        return Err(msg);
    }
    if res.status == 0 {
        let stdout = res.stdout.as_str();
        let trimmed = stdout
            .strip_suffix("\r\n")
            .or_else(|| stdout.strip_suffix('\n'))
            .or_else(|| stdout.strip_suffix('\r'))
            .unwrap_or(stdout);
        Ok(Some(trimmed.to_string()))
    } else {
        Ok(None)
    }
}

fn write_mode(target: &Path, value: Option<&str>) -> Result<(), String> {
    let res = match value {
        None => git_simple(target, &["config", "--local", "--unset-all", MODE_KEY])?,
        Some(v) => git_simple(target, &["config", "--local", "--replace-all", MODE_KEY, v])?,
    };
    if res.status != 0 && !(value.is_none() && res.status == 5) {
        return Err(format!("could not update Git config key {MODE_KEY}"));
    }
    Ok(())
}

impl Repository {
    pub fn locate(target: &Path) -> Result<Option<Self>, String> {
        let res = git_simple(
            target,
            &[
                "rev-parse",
                "--path-format=absolute",
                "--show-toplevel",
                "--git-common-dir",
                "--git-path",
                "hooks",
            ],
        )?;
        if res.status != 0 {
            let err = res.stderr.trim();
            if !err.is_empty()
                && !err.contains("not a git repository")
                && !err.contains("must be run in a work tree")
            {
                return Err(err.to_string());
            }
            return Ok(None);
        }
        let lines: Vec<&str> = res.stdout.lines().collect();
        if lines.len() < 3 {
            return Ok(None);
        }
        let root = PathBuf::from(lines[0]);
        let common_raw = PathBuf::from(lines[1]);
        let common = fs::canonicalize(&common_raw).unwrap_or(common_raw);
        let hooks = PathBuf::from(lines[2]);
        Ok(Some(Self {
            root,
            common,
            hook: hooks.join("pre-push"),
        }))
    }
}

pub fn normalized_mode(mode: Option<&str>) -> String {
    mode.unwrap_or("").trim().to_ascii_lowercase()
}

fn normalize_newlines(raw: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(raw.len());
    let mut i = 0;
    while i < raw.len() {
        if raw[i] == b'\r' && i + 1 < raw.len() && raw[i + 1] == b'\n' {
            out.push(b'\n');
            i += 2;
        } else {
            out.push(raw[i]);
            i += 1;
        }
    }
    out
}

fn guard_bytes() -> Vec<u8> {
    normalize_newlines(PACKAGED_PRE_PUSH)
}

fn find_gate_block(raw: &[u8]) -> Option<(usize, usize, u32)> {
    const BEGIN_PREFIX: &[u8] = b"# BEGIN Brigade push gate v";
    const END_PREFIX: &[u8] = b"# END Brigade push gate v";

    let mut pos = 0usize;
    while pos < raw.len() {
        let line_end = match raw[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => pos + rel + 1,
            None => raw.len(),
        };
        let line = &raw[pos..line_end];
        if let Some(rest) = line.strip_prefix(BEGIN_PREFIX) {
            if let Some(ver_bytes) = rest.strip_suffix(b"\n") {
                if !ver_bytes.is_empty() && ver_bytes.iter().all(u8::is_ascii_digit) {
                    if let Ok(ver_str) = std::str::from_utf8(ver_bytes) {
                        if let Ok(version) = ver_str.parse::<u32>() {
                            let mut expected_end =
                                Vec::with_capacity(END_PREFIX.len() + ver_bytes.len() + 1);
                            expected_end.extend_from_slice(END_PREFIX);
                            expected_end.extend_from_slice(ver_bytes);
                            expected_end.push(b'\n');

                            let mut search = line_end;
                            while search < raw.len() {
                                let end_line_end =
                                    match raw[search..].iter().position(|&b| b == b'\n') {
                                        Some(rel) => search + rel + 1,
                                        None => raw.len(),
                                    };
                                if &raw[search..end_line_end] == expected_end.as_slice() {
                                    return Some((pos, end_line_end, version));
                                }
                                search = end_line_end;
                            }
                        }
                    }
                }
            }
        }
        pos = line_end;
    }
    None
}

fn snippet() -> Result<Vec<u8>, String> {
    let guard = guard_bytes();
    let (start, end, _) = find_gate_block(&guard)
        .ok_or_else(|| "packaged pre-push template has no push gate".to_string())?;
    Ok(guard[start..end].to_vec())
}

fn minimal_hook() -> Result<Vec<u8>, String> {
    let snip = snippet()?;
    let mut out = Vec::with_capacity(SHEBANG.len() + MANAGED_HEADER.len() + 20 + snip.len() + 7);
    out.extend_from_slice(SHEBANG);
    out.extend_from_slice(MANAGED_HEADER);
    out.extend_from_slice(b"STDIN_REFS=\"$(cat)\"\n");
    out.extend_from_slice(&snip);
    out.extend_from_slice(b"exit 0\n");
    Ok(out)
}

fn read_hook(path: &Path) -> Result<Option<Vec<u8>>, String> {
    let meta = match fs::metadata(path) {
        Ok(m) => m,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(err) => return Err(err.to_string()),
    };
    if !meta.is_file() {
        return Ok(Some(Vec::new()));
    }
    use std::io::Read;
    let file = fs::File::open(path).map_err(|e| e.to_string())?;
    let mut buf = Vec::new();
    file.take(MAX_HOOK_READ_BYTES as u64)
        .read_to_end(&mut buf)
        .map_err(|e| e.to_string())?;
    Ok(Some(buf))
}

fn is_executable(path: &Path) -> bool {
    let Ok(meta) = fs::metadata(path) else {
        return false;
    };
    if !meta.is_file() {
        return false;
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        meta.permissions().mode() & 0o111 != 0
    }
    #[cfg(not(unix))]
    {
        true
    }
}

fn which_executable(name: &str) -> Option<PathBuf> {
    let path_var = env::var_os("PATH")?;
    #[cfg(windows)]
    let exts: Vec<String> = {
        let raw = env::var("PATHEXT").unwrap_or_else(|_| ".COM;.EXE;.BAT;.CMD".to_string());
        raw.split(';')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(ToString::to_string)
            .collect()
    };
    for dir in env::split_paths(&path_var) {
        let candidate = dir.join(name);
        if is_executable(&candidate) {
            return Some(candidate);
        }
        #[cfg(windows)]
        {
            if Path::new(name).extension().is_none() {
                for ext in &exts {
                    let with_ext = dir.join(format!("{name}{ext}"));
                    if is_executable(&with_ext) {
                        return Some(with_ext);
                    }
                }
            }
        }
    }
    None
}

fn timeout_state() -> &'static str {
    let Some(executable) = which_executable("timeout") else {
        return "missing";
    };
    let mut cmd = Command::new(&executable);
    cmd.args(["-k", "1", "1", "true"])
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let Ok(mut child) = cmd.spawn() else {
        return "incompatible";
    };
    let deadline = Instant::now() + GIT_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                return if status.success() {
                    "usable"
                } else {
                    "incompatible"
                };
            }
            Ok(None) => {
                if Instant::now() >= deadline {
                    let _ = child.kill();
                    let _ = child.wait();
                    return "incompatible";
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return "incompatible";
            }
        }
    }
}

fn find_block_markers(raw: &[u8]) -> Vec<(usize, usize)> {
    let mut markers = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let line_end_no_lf = match raw[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => pos + rel,
            None => raw.len(),
        };
        let line = &raw[pos..line_end_no_lf];
        let mut idx = 0usize;
        while idx < line.len() && matches!(line[idx], b' ' | b'\t') {
            idx += 1;
        }
        if idx < line.len() && line[idx] == b'#' {
            idx += 1;
            while idx < line.len() && matches!(line[idx], b' ' | b'\t') {
                idx += 1;
            }
            let after_kw = if line[idx..].starts_with(b"BEGIN") {
                Some(idx + 5)
            } else if line[idx..].starts_with(b"END") {
                Some(idx + 3)
            } else {
                None
            };
            if let Some(mut j) = after_kw {
                let space_start = j;
                while j < line.len() && matches!(line[j], b' ' | b'\t') {
                    j += 1;
                }
                if j > space_start && line[j..].starts_with(b"Brigade push gate") {
                    markers.push((pos, line_end_no_lf));
                }
            }
        }
        pos = if line_end_no_lf < raw.len() {
            line_end_no_lf + 1
        } else {
            raw.len()
        };
    }
    markers
}

fn parse_block_boundary(marker: &[u8]) -> Option<(&'static str, String)> {
    let trimmed = marker.strip_suffix(b"\r").unwrap_or(marker);
    let (kind, rest) = if let Some(r) = trimmed.strip_prefix(b"# BEGIN Brigade push gate v") {
        ("BEGIN", r)
    } else {
        let r = trimmed.strip_prefix(b"# END Brigade push gate v")?;
        ("END", r)
    };
    if rest.is_empty() || !rest.iter().all(u8::is_ascii_digit) {
        return None;
    }
    let ver = std::str::from_utf8(rest).ok()?.to_string();
    Some((kind, ver))
}

fn is_word_or_hyphen(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_' || b == b'-'
}

fn has_gate_token(line: &[u8]) -> bool {
    const NEEDLE: &[u8] = b"push-gate";
    if line.len() < NEEDLE.len() {
        return false;
    }
    let mut i = 0;
    while i + NEEDLE.len() <= line.len() {
        if &line[i..i + NEEDLE.len()] == NEEDLE {
            let before_ok = i == 0 || !is_word_or_hyphen(line[i - 1]);
            let after_ok =
                i + NEEDLE.len() == line.len() || !is_word_or_hyphen(line[i + NEEDLE.len()]);
            if before_ok && after_ok {
                return true;
            }
        }
        i += 1;
    }
    false
}

fn outside_gate_lines(raw: &[u8], markers: &[(usize, usize)]) -> Vec<usize> {
    if !matches!(markers.len(), 0 | 2) {
        return Vec::new();
    }
    let (start, end) = if markers.len() == 2 {
        (markers[0].0, markers[1].1)
    } else {
        (0, 0)
    };
    let physical: Vec<&[u8]> = raw.split(|&b| b == b'\n').collect();
    let mut lines = Vec::new();
    let mut offset = 0usize;
    let mut index = 0usize;
    while index < physical.len() {
        let number = index + 1;
        let line_start = offset;
        let mut line = physical[index];
        offset += line.len() + 1;
        index += 1;
        if start <= line_start && line_start < end {
            continue;
        }
        let mut parts: Vec<&[u8]> = Vec::new();
        while index < physical.len() {
            let content = line.strip_suffix(b"\r").unwrap_or(line);
            let trailing = content.iter().rev().take_while(|&&b| b == b'\\').count();
            if trailing % 2 == 0 {
                break;
            }
            if start <= offset && offset < end {
                break;
            }
            parts.push(&content[..content.len() - 1]);
            line = physical[index];
            offset += line.len() + 1;
            index += 1;
        }
        parts.push(line);
        let joined: Vec<u8> = parts.into_iter().flatten().copied().collect();
        if has_gate_token(&joined) {
            lines.push(number);
        }
    }
    lines
}

fn outside_gate_message(lines: &[usize]) -> String {
    let location = if lines.len() == 1 {
        format!("line {}", lines[0])
    } else {
        let joined = lines
            .iter()
            .map(usize::to_string)
            .collect::<Vec<_>>()
            .join(", ");
        format!("lines {joined}")
    };
    format!(
        "Brigade gate command is mentioned on {location} outside the marked block. \
         Each mention must be moved inside the markers, removed, or reworded before the block can be replaced."
    )
}

fn is_bash_shebang(first_line: &[u8]) -> bool {
    let line = first_line.strip_suffix(b"\r").unwrap_or(first_line);
    let Some(mut rest) = line.strip_prefix(b"#!") else {
        return false;
    };
    while let Some(b' ' | b'\t') = rest.first().copied() {
        rest = &rest[1..];
    }
    if rest.is_empty() {
        return false;
    }
    // Extract first token (non-whitespace)
    let tok1_end = rest
        .iter()
        .position(|&b| b == b' ' || b == b'\t')
        .unwrap_or(rest.len());
    let tok1 = &rest[..tok1_end];
    let after_tok1 = &rest[tok1_end..];

    let tok1_base = match tok1.iter().rposition(|&b| b == b'/') {
        Some(pos) => &tok1[pos + 1..],
        None => tok1,
    };

    let bash_tok = if tok1_base == b"env" {
        let mut r = after_tok1;
        let ws_start = r.len();
        while let Some(b' ' | b'\t') = r.first().copied() {
            r = &r[1..];
        }
        if r.len() == ws_start || r.is_empty() {
            return false;
        }
        // Optional `-S` flag
        let next_end = r
            .iter()
            .position(|&b| b == b' ' || b == b'\t')
            .unwrap_or(r.len());
        let next_tok = &r[..next_end];
        if next_tok == b"-S" {
            r = &r[next_end..];
            let ws2_start = r.len();
            while let Some(b' ' | b'\t') = r.first().copied() {
                r = &r[1..];
            }
            if r.len() == ws2_start || r.is_empty() {
                return false;
            }
            let b_end = r
                .iter()
                .position(|&b| b == b' ' || b == b'\t')
                .unwrap_or(r.len());
            &r[..b_end]
        } else {
            next_tok
        }
    } else {
        tok1
    };

    let bash_base = match bash_tok.iter().rposition(|&b| b == b'/') {
        Some(pos) => &bash_tok[pos + 1..],
        None => bash_tok,
    };
    bash_base == b"bash" || bash_base == b"bash.exe"
}

fn is_invocation_boundary_char(b: u8) -> bool {
    b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'/' | b'\'' | b'"' | b'-')
}

fn match_quoted_word(slice: &[u8], word: &[u8]) -> Option<usize> {
    if slice.starts_with(word) {
        return Some(word.len());
    }
    if slice.len() >= word.len() + 2 {
        let q = slice[0];
        if (q == b'\'' || q == b'"')
            && &slice[1..1 + word.len()] == word
            && slice[1 + word.len()] == q
        {
            return Some(word.len() + 2);
        }
    }
    None
}

fn count_non_comment_gate_invocations(raw: &[u8]) -> usize {
    const WORDS: &[&[u8]] = &[b"brigade", b"work", b"verify", b"push-gate", b"run"];
    let mut count = 0usize;
    let mut i = 0usize;
    while i < raw.len() {
        if i > 0 && is_invocation_boundary_char(raw[i - 1]) {
            i += 1;
            continue;
        }
        let mut cur = i;
        let mut matched = true;
        for (idx, word) in WORDS.iter().enumerate() {
            if idx > 0 {
                let ws_start = cur;
                while cur < raw.len() && matches!(raw[cur], b' ' | b'\t') {
                    cur += 1;
                }
                if cur == ws_start {
                    matched = false;
                    break;
                }
            }
            if let Some(len) = match_quoted_word(&raw[cur..], word) {
                cur += len;
            } else {
                matched = false;
                break;
            }
        }
        if matched && (cur == raw.len() || !is_invocation_boundary_char(raw[cur])) {
            let line_start = raw[..i]
                .iter()
                .rposition(|&b| b == b'\n')
                .map_or(0, |p| p + 1);
            let prefix = &raw[line_start..i];
            let first_non_ws = prefix
                .iter()
                .copied()
                .find(|&b| !matches!(b, b' ' | b'\t' | b'\r'));
            if first_non_ws != Some(b'#') {
                count += 1;
            }
            i = cur;
        } else {
            i += 1;
        }
    }
    count
}

fn find_capture_refs(raw: &[u8]) -> Vec<(usize, usize, &'static [u8])> {
    const TARGET: &[u8] = b"STDIN_REFS=\"$(cat)\"";
    let mut found = Vec::new();
    let mut pos = 0usize;
    while pos < raw.len() {
        let line_end = match raw[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => pos + rel + 1,
            None => raw.len(),
        };
        let line = &raw[pos..line_end];
        if let Some(rest) = line.strip_prefix(TARGET) {
            if rest == b"\n" {
                found.push((pos, line_end, b"\n" as &[u8]));
            } else if rest == b"\r\n" {
                found.push((pos, line_end, b"\r\n" as &[u8]));
            }
        }
        pos = line_end;
    }
    found
}

fn replace_lf_with(bytes: &[u8], newline: &[u8]) -> Vec<u8> {
    if newline == b"\n" {
        return bytes.to_vec();
    }
    let mut out = Vec::with_capacity(bytes.len() + bytes.len() / 16);
    for &b in bytes {
        if b == b'\n' {
            out.extend_from_slice(newline);
        } else {
            out.push(b);
        }
    }
    out
}

fn block_replacement(raw: &[u8], insert: bool, preview: bool) -> Result<(Vec<u8>, String), String> {
    let first_line = raw.split(|&b| b == b'\n').next().unwrap_or(&[]);
    if !is_bash_shebang(first_line) {
        return Err("The effective pre-push hook must start with a Bash interpreter line.".into());
    }
    let markers = find_block_markers(raw);
    let outside = outside_gate_lines(raw, &markers);
    if !outside.is_empty() {
        return Err(format!(
            "{} Then run the command again.",
            outside_gate_message(&outside)
        ));
    }
    let calls = count_non_comment_gate_invocations(raw);
    let (start, end, newline, action) = if markers.is_empty() {
        if !(insert || preview) {
            return Err("No Brigade block found. Pass --confirm-insert to insert it.".into());
        }
        let captures = find_capture_refs(raw);
        if captures.len() != 1 {
            return Err(
                "Insertion needs one STDIN_REFS=\"$(cat)\" line to locate the gate.".into(),
            );
        }
        let (_, cap_end, nl) = captures[0];
        (
            cap_end,
            cap_end,
            nl,
            "Insert the Brigade push gate block".to_string(),
        )
    } else {
        if markers.len() > 2 {
            return Err("The hook contains multiple Brigade push gate block markers.".into());
        }
        let mut boundaries = Vec::with_capacity(markers.len());
        for &(m_start, m_end) in &markers {
            match parse_block_boundary(&raw[m_start..m_end]) {
                Some(b) => boundaries.push(b),
                None => {
                    let line = raw[..m_start].iter().filter(|&&b| b == b'\n').count() + 1;
                    return Err(format!(
                        "Invalid Brigade block marker on line {line}. Use the exact marker with no indentation or trailing spaces."
                    ));
                }
            }
        }
        if boundaries.len() != 2 {
            return Err("The hook contains damaged Brigade push gate block markers.".into());
        }
        let (begin_kind, begin_ver) = &boundaries[0];
        let (end_kind, end_ver) = &boundaries[1];
        if *begin_kind != "BEGIN" || *end_kind != "END" || begin_ver != end_ver {
            return Err("The hook contains damaged Brigade push gate block markers.".into());
        }
        if calls != 1 {
            return Err(
                "The marked Brigade block must contain exactly one gate invocation.".into(),
            );
        }
        let start = markers[0].0;
        let mut end = markers[1].1;
        if end < raw.len() && raw[end] == b'\n' {
            end += 1;
        }
        let nl: &[u8] = if raw[markers[0].0..markers[0].1].ends_with(b"\r") {
            b"\r\n"
        } else {
            b"\n"
        };
        (
            start,
            end,
            nl,
            format!("Replace the Brigade push gate block v{begin_ver}"),
        )
    };

    let snip = replace_lf_with(&snippet()?, newline);
    let mut updated = Vec::with_capacity(raw.len() + snip.len());
    updated.extend_from_slice(&raw[..start]);
    updated.extend_from_slice(&snip);
    updated.extend_from_slice(&raw[end..]);
    Ok((updated, action))
}

fn enforce_issue(info: &JsonMap<String, JsonValue>, will_create: bool) -> Option<String> {
    let wired = info
        .get("wired")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let hook_version = info.get("hook_version").and_then(JsonValue::as_u64);
    let mode = info
        .get("mode")
        .and_then(JsonValue::as_str)
        .unwrap_or("off");
    let current = info
        .get("current")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let brigade_on_path = info
        .get("brigade_on_path")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let timeout_on_path = info
        .get("timeout_on_path")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);

    if !wired && !will_create {
        return Some(
            "Wire the effective executable pre-push hook with the current Brigade block.".into(),
        );
    }
    if hook_version == Some(1) {
        return Some(if mode == "enforce" {
            ENFORCE_V1_NOTICE.to_string()
        } else {
            "Replace the version 1 hook block before enabling enforce mode.".into()
        });
    }
    if !current && !will_create {
        return Some("Replace the installed Brigade hook block with the current block.".into());
    }
    if !brigade_on_path {
        return Some("Put brigade on Git's PATH.".into());
    }
    if !timeout_on_path {
        return Some("Put GNU coreutils timeout with -k support on Git's PATH.".into());
    }
    None
}

pub fn status(repo: &Repository) -> Result<JsonMap<String, JsonValue>, String> {
    let configured = read_mode(&repo.root, true)
        .map_err(|e| format!("Git could not read the configuration: {e}"))?;
    let effective = read_mode(&repo.root, false)
        .map_err(|e| format!("Git could not read the configuration: {e}"))?;
    let mode = normalized_mode(configured.as_deref());
    let raw = read_hook(&repo.hook)?;
    let normalized = raw.as_deref().map(normalize_newlines).unwrap_or_default();
    let gate_match = find_gate_block(&normalized);
    let min_hook = minimal_hook()?;
    let guard = guard_bytes();
    let snip = snippet()?;
    let hook_verified = normalized == min_hook || normalized == guard;
    let current = gate_match
        .map(|(s, e, _)| &normalized[s..e] == snip.as_slice())
        .unwrap_or(false);
    let executable = raw.is_some() && is_executable(&repo.hook);
    let wired = executable
        && gate_match
            .map(|(s, e, _)| {
                normalized[s..e]
                    .windows(b"brigade work verify push-gate run".len())
                    .any(|w| w == b"brigade work verify push-gate run")
            })
            .unwrap_or(false);
    let brigade_on_path = which_executable("brigade").is_some();
    let t_state = timeout_state();
    let timeout_on_path = t_state == "usable";

    let rows = read_rows(&log_path(&repo.common))?;
    let (now_secs, now_nanos) = now_utc_parts();
    let recent_secs = now_secs - 7 * 86_400;
    let mut latest: Option<(i64, u32)> = None;
    let mut recent_gate_errors: u64 = 0;
    for row in &rows {
        let Some(ts) = row
            .get("time")
            .and_then(JsonValue::as_str)
            .and_then(parse_aware_iso_timestamp)
        else {
            continue;
        };
        if latest.is_none_or(|prev| ts > prev) {
            latest = Some(ts);
        }
        if row.get("result").and_then(JsonValue::as_str) == Some("gate_error")
            && (ts.0 > recent_secs || (ts.0 == recent_secs && ts.1 >= now_nanos))
        {
            recent_gate_errors += 1;
        }
    }

    let markers = find_block_markers(&normalized);
    let outside = outside_gate_lines(&normalized, &markers);

    let effective_mode = if mode == "warn" || mode == "enforce" {
        mode.as_str()
    } else {
        "off"
    };
    let ignored_mode = if effective != configured {
        effective
    } else {
        None
    };
    let invalid_mode = !mode.is_empty() && !matches!(mode.as_str(), "off" | "warn" | "enforce");
    let will_run =
        matches!(mode.as_str(), "warn" | "enforce") && wired && brigade_on_path && timeout_on_path;
    let last_push = latest.map(|(s, n)| format_utc_iso_py(s, n));

    let mut info = JsonMap::new();
    info.insert("mode".into(), json!(effective_mode));
    info.insert("configured_mode".into(), json!(configured));
    info.insert("ignored_mode".into(), json!(ignored_mode));
    info.insert("invalid_mode".into(), json!(invalid_mode));
    info.insert(
        "hook_path".into(),
        json!(repo.hook.to_string_lossy().to_string()),
    );
    info.insert("hook_exists".into(), json!(raw.is_some()));
    info.insert("hook_executable".into(), json!(executable));
    info.insert(
        "hook_version".into(),
        match gate_match {
            Some((_, _, v)) => json!(v),
            None => JsonValue::Null,
        },
    );
    info.insert("current".into(), json!(current));
    info.insert("hook_verified".into(), json!(hook_verified));
    info.insert("outside_gate_lines".into(), json!(outside));
    info.insert("wired".into(), json!(wired));
    info.insert("brigade_on_path".into(), json!(brigade_on_path));
    info.insert("timeout_on_path".into(), json!(timeout_on_path));
    info.insert("timeout_state".into(), json!(t_state));
    info.insert("will_run".into(), json!(will_run));
    info.insert("last_push".into(), json!(last_push));
    info.insert("recent_gate_errors".into(), json!(recent_gate_errors));
    let enforce_eff = mode == "enforce" && hook_verified && enforce_issue(&info, false).is_none();
    info.insert("enforce_effective".into(), json!(enforce_eff));
    Ok(info)
}

pub fn describe(info: &JsonMap<String, JsonValue>, include_issue: bool) -> String {
    let mut mode = info
        .get("mode")
        .and_then(JsonValue::as_str)
        .unwrap_or("off")
        .to_string();
    if info
        .get("invalid_mode")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false)
    {
        let cfg = info
            .get("configured_mode")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        mode.push_str(&format!(
            " (unrecognised brigade.pushGate value {})",
            py_repr(cfg)
        ));
    }
    let wired = info
        .get("wired")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let active = if wired { "wired" } else { "not wired" };
    let brigade_on_path = info
        .get("brigade_on_path")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let mut path_status = if brigade_on_path {
        "brigade on PATH".to_string()
    } else {
        "cannot run: brigade missing from PATH".to_string()
    };
    let timeout_on_path = info
        .get("timeout_on_path")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let t_state = info
        .get("timeout_state")
        .and_then(JsonValue::as_str)
        .unwrap_or("missing");
    let mode_raw = info
        .get("mode")
        .and_then(JsonValue::as_str)
        .unwrap_or("off");
    if timeout_on_path {
        path_status.push_str(", timeout on PATH");
    } else if t_state == "incompatible" {
        path_status.push_str(", timeout on PATH does not support the required -k invocation");
    } else if mode_raw == "warn" {
        path_status.push_str(", configured but will not run: timeout missing from PATH");
    } else {
        path_status.push_str(", timeout missing from PATH");
    }
    let version = match info.get("hook_version").and_then(JsonValue::as_u64) {
        Some(v) => format!("v{v}"),
        None => "none".to_string(),
    };
    let current = info
        .get("current")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let freshness = if wired && !current {
        ", update available"
    } else {
        ""
    };
    let hook_path = info
        .get("hook_path")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let last_push = info
        .get("last_push")
        .and_then(JsonValue::as_str)
        .unwrap_or("none");
    let recent_err = info
        .get("recent_gate_errors")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);

    let mut description = format!(
        "mode={mode}, {active}, hook={hook_path}, version={version}{freshness}, {path_status}, \
         last push={last_push}, last 7 days gate errors={recent_err}"
    );
    if let Some(ignored) = info.get("ignored_mode").and_then(JsonValue::as_str) {
        description.push_str(&format!(
            ". Ignored Git config value {}. Only clone-local config and its includes select the push gate mode.",
            py_repr(ignored)
        ));
    }
    let hook_verified = info
        .get("hook_verified")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    if info
        .get("hook_version")
        .and_then(JsonValue::as_u64)
        .is_some()
        && !hook_verified
    {
        description.push_str(
            ". Block present, hook not verified. Enforcement cannot be confirmed because the hook has other content.",
        );
    }
    if let Some(arr) = info.get("outside_gate_lines").and_then(JsonValue::as_array) {
        let outside: Vec<usize> = arr
            .iter()
            .filter_map(JsonValue::as_u64)
            .map(|n| n as usize)
            .collect();
        if !outside.is_empty() {
            description.push_str(&format!(". {}", outside_gate_message(&outside)));
        }
    }
    if include_issue && mode == "enforce" {
        if let Some(issue) = enforce_issue(info, false) {
            description.push_str(&format!(". {issue}"));
        }
    }
    terminal_text(&description)
}

fn create_minimal_hook(repo: &Repository) -> Result<bool, String> {
    if let Some(parent) = repo.hook.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let mut file = match OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&repo.hook)
    {
        Ok(f) => f,
        Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => return Ok(false),
        Err(err) => return Err(err.to_string()),
    };
    let content = minimal_hook()?;
    if let Err(err) = file.write_all(&content) {
        let _ = fs::remove_file(&repo.hook);
        return Err(err.to_string());
    }
    drop(file);
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if let Err(err) = fs::set_permissions(&repo.hook, fs::Permissions::from_mode(0o755)) {
            let _ = fs::remove_file(&repo.hook);
            return Err(err.to_string());
        }
    }
    Ok(true)
}

fn install_mode(repo: &Repository, mode: &str, stdout: &mut Vec<String>) -> Result<(), String> {
    let hook_parent_resolved = repo
        .hook
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .unwrap_or_else(|| repo.hook.parent().unwrap_or(Path::new("")).to_path_buf());
    let hook_exists = fs::symlink_metadata(&repo.hook).is_ok();
    let can_create = hook_parent_resolved == repo.common.join("hooks") && !hook_exists;

    if mode != "enforce" {
        write_mode(&repo.root, Some(mode))?;
        if can_create {
            create_minimal_hook(repo)?;
        }
    }
    let mut info = status(repo)?;
    let mut issue = if mode == "enforce" {
        enforce_issue(&info, can_create)
    } else {
        None
    };
    let should_write_mode =
        mode == "enforce" && info.get("mode").and_then(JsonValue::as_str) != Some(mode);
    if should_write_mode && issue.is_none() {
        let source = git_simple(
            &repo.root,
            &[
                "config",
                "--local",
                "--includes",
                "--null",
                "--show-origin",
                "--get",
                MODE_KEY,
            ],
        )?;
        if !matches!(source.status, 0 | 1) {
            return Err(format!("could not locate Git config key {MODE_KEY}"));
        }
        let raw_origin = source.stdout.split('\0').next().unwrap_or("");
        let origin = raw_origin.strip_prefix("file:").unwrap_or(raw_origin);
        if !origin.is_empty() {
            let resolved_origin =
                fs::canonicalize(repo.root.join(origin)).unwrap_or_else(|_| repo.root.join(origin));
            if resolved_origin != repo.common.join("config") {
                issue = Some(format!(
                    "Set {MODE_KEY}=enforce in the included Git config {}.",
                    py_repr(origin)
                ));
            }
        }
    }
    if mode == "enforce" && issue.is_none() {
        let created = can_create && create_minimal_hook(repo)?;
        if can_create && !created {
            return Err(
                "The effective pre-push hook appeared during install. Inspect it and retry.".into(),
            );
        }
        if should_write_mode {
            if let Err(err) = write_mode(&repo.root, Some(mode)) {
                if created {
                    if let Ok(Some(cur)) = read_hook(&repo.hook) {
                        if let Ok(min) = minimal_hook() {
                            if cur == min {
                                let _ = fs::remove_file(&repo.hook);
                            }
                        }
                    }
                }
                return Err(err);
            }
        }
        info = status(repo)?;
    }

    stdout.push(describe(&info, issue.is_none()));
    let wired = info
        .get("wired")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    let current = info
        .get("current")
        .and_then(JsonValue::as_bool)
        .unwrap_or(false);
    if !wired || !current {
        stdout.push(
            "The effective hook was left in place. Add or update these lines after capturing pre-push input:"
                .into(),
        );
        let snip = snippet()?;
        let snip_str = String::from_utf8_lossy(&snip);
        stdout.push(snip_str.trim_end_matches('\n').to_string());
        if info.get("hook_version").and_then(JsonValue::as_u64) == Some(1)
            && issue.is_none()
            && info.get("mode").and_then(JsonValue::as_str) != Some("enforce")
        {
            stdout.push("The version 1 hook block must be replaced before it can enforce.".into());
        }
        stdout.push(
            "For a Brigade content guard hook, refresh from the shipped templates/hooks/pre-push file."
                .into(),
        );
    }
    if let Some(err) = issue {
        return Err(err);
    }
    Ok(())
}

fn format_compact_utc_stamp() -> String {
    let (secs, nanos) = now_utc_parts();
    let iso = format_utc_iso_py(secs, nanos);
    // iso is YYYY-MM-DDTHH:MM:SS[.ffffff]+00:00
    let date_part = &iso[0..10].replace('-', "");
    let time_part = &iso[11..19].replace(':', "");
    let micros = nanos / 1000;
    format!("{date_part}T{time_part}{micros:06}Z")
}

fn backslashreplace_utf8(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len());
    let mut rest = bytes;
    while !rest.is_empty() {
        match std::str::from_utf8(rest) {
            Ok(valid) => {
                out.push_str(valid);
                break;
            }
            Err(err) => {
                let valid_len = err.valid_up_to();
                if valid_len > 0 {
                    out.push_str(&String::from_utf8_lossy(&rest[..valid_len]));
                }
                let invalid_len = err.error_len().unwrap_or(1);
                for &b in &rest[valid_len..valid_len + invalid_len] {
                    use std::fmt::Write as _;
                    let _ = write!(&mut out, "\\x{b:02x}");
                }
                rest = &rest[valid_len + invalid_len..];
            }
        }
    }
    out
}

fn split_lines_keepends(raw: &[u8]) -> Vec<&[u8]> {
    let mut out = Vec::new();
    let mut pos = 0;
    while pos < raw.len() {
        let end = match raw[pos..].iter().position(|&b| b == b'\n') {
            Some(rel) => pos + rel + 1,
            None => raw.len(),
        };
        out.push(&raw[pos..end]);
        pos = end;
    }
    out
}

fn format_hunk_range(start: usize, count: usize) -> String {
    if count == 1 {
        format!("{}", start + 1)
    } else if count == 0 {
        format!("{start},0")
    } else {
        format!("{},{count}", start + 1)
    }
}

fn unified_diff_lines(
    before: &[u8],
    after: &[u8],
    from_label: &str,
    to_label: &str,
) -> Vec<String> {
    let a = split_lines_keepends(before);
    let b = split_lines_keepends(after);
    let n = a.len();
    let m = b.len();

    let mut prefix = 0;
    while prefix < n && prefix < m && a[prefix] == b[prefix] {
        prefix += 1;
    }
    let mut suffix = 0;
    while suffix < n - prefix && suffix < m - prefix && a[n - 1 - suffix] == b[m - 1 - suffix] {
        suffix += 1;
    }

    #[derive(Clone, Copy)]
    enum Op {
        Equal(usize, usize),
        Delete(usize),
        Insert(usize),
    }

    let mut ops = Vec::with_capacity(n.max(m));
    for k in 0..prefix {
        ops.push(Op::Equal(k, k));
    }

    let mid_a = &a[prefix..n - suffix];
    let mid_b = &b[prefix..m - suffix];
    let mid_n = mid_a.len();
    let mid_m = mid_b.len();

    const MAX_DP_CELLS: usize = 1_000_000;
    if mid_n.saturating_mul(mid_m) <= MAX_DP_CELLS {
        let mut dp = vec![vec![0usize; mid_m + 1]; mid_n + 1];
        for i in (0..mid_n).rev() {
            for j in (0..mid_m).rev() {
                dp[i][j] = if mid_a[i] == mid_b[j] {
                    dp[i + 1][j + 1] + 1
                } else {
                    dp[i + 1][j].max(dp[i][j + 1])
                };
            }
        }
        let (mut i, mut j) = (0, 0);
        while i < mid_n && j < mid_m {
            if mid_a[i] == mid_b[j] {
                ops.push(Op::Equal(prefix + i, prefix + j));
                i += 1;
                j += 1;
            } else if dp[i + 1][j] >= dp[i][j + 1] {
                ops.push(Op::Delete(prefix + i));
                i += 1;
            } else {
                ops.push(Op::Insert(prefix + j));
                j += 1;
            }
        }
        while i < mid_n {
            ops.push(Op::Delete(prefix + i));
            i += 1;
        }
        while j < mid_m {
            ops.push(Op::Insert(prefix + j));
            j += 1;
        }
    } else {
        for i in 0..mid_n {
            ops.push(Op::Delete(prefix + i));
        }
        for j in 0..mid_m {
            ops.push(Op::Insert(prefix + j));
        }
    }

    for k in 0..suffix {
        ops.push(Op::Equal(n - suffix + k, m - suffix + k));
    }

    let has_changes = ops.iter().any(|op| !matches!(op, Op::Equal(_, _)));
    if !has_changes {
        return Vec::new();
    }

    // Group ops into hunks with 3 lines of context
    let ctx = 3usize;
    let mut change_indices = Vec::new();
    for (idx, op) in ops.iter().enumerate() {
        if !matches!(op, Op::Equal(_, _)) {
            change_indices.push(idx);
        }
    }
    let mut hunks: Vec<(usize, usize)> = Vec::new();
    for idx in change_indices {
        let start = idx.saturating_sub(ctx);
        let end = (idx + ctx + 1).min(ops.len());
        if let Some(last) = hunks.last_mut() {
            if start <= last.1 {
                last.1 = last.1.max(end);
                continue;
            }
        }
        hunks.push((start, end));
    }

    let mut out = vec![format!("--- {from_label}"), format!("+++ {to_label}")];
    for (h_start, h_end) in hunks {
        let slice = &ops[h_start..h_end];
        let a_start = slice
            .iter()
            .find_map(|op| match *op {
                Op::Equal(ai, _) | Op::Delete(ai) => Some(ai),
                Op::Insert(_) => None,
            })
            .unwrap_or(0);
        let b_start = slice
            .iter()
            .find_map(|op| match *op {
                Op::Equal(_, bi) | Op::Insert(bi) => Some(bi),
                Op::Delete(_) => None,
            })
            .unwrap_or(0);
        let a_count = slice
            .iter()
            .filter(|op| matches!(op, Op::Equal(_, _) | Op::Delete(_)))
            .count();
        let b_count = slice
            .iter()
            .filter(|op| matches!(op, Op::Equal(_, _) | Op::Insert(_)))
            .count();
        out.push(format!(
            "@@ -{} +{} @@",
            format_hunk_range(a_start, a_count),
            format_hunk_range(b_start, b_count)
        ));
        for op in slice {
            let (prefix, bytes) = match *op {
                Op::Equal(ai, _) => (' ', a[ai]),
                Op::Delete(ai) => ('-', a[ai]),
                Op::Insert(bi) => ('+', b[bi]),
            };
            let trimmed = bytes
                .strip_suffix(b"\r\n")
                .or_else(|| bytes.strip_suffix(b"\n"))
                .unwrap_or(bytes);
            out.push(terminal_text(&format!(
                "{prefix}{}",
                backslashreplace_utf8(trimmed)
            )));
        }
    }
    out
}

fn install_block(
    repo: &Repository,
    insert: bool,
    preview: bool,
    stdout: &mut Vec<String>,
) -> Result<(), String> {
    let hooks = repo
        .hook
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .unwrap_or_else(|| repo.hook.parent().unwrap_or(Path::new("")).to_path_buf());
    let path = match fs::canonicalize(&repo.hook) {
        Ok(p) => p,
        Err(err) if err.kind() == std::io::ErrorKind::NotFound => {
            return Err("no effective pre-push hook to update".into());
        }
        Err(err) => return Err(err.to_string()),
    };
    let original = fs::metadata(&path).map_err(|e| e.to_string())?;
    if !path.starts_with(&hooks) {
        return Err("The effective pre-push hook points outside the hooks directory.".into());
    }
    if !original.is_file() {
        return Err("The effective pre-push hook must be a regular file.".into());
    }
    #[cfg(unix)]
    let orig_mode = {
        use std::os::unix::fs::PermissionsExt;
        original.permissions().mode() & 0o7777
    };
    if !preview {
        #[cfg(unix)]
        {
            if orig_mode & 0o222 == 0 {
                return Err("The effective pre-push hook is not writable.".into());
            }
            if OpenOptions::new().write(true).open(&path).is_err() {
                return Err("The effective pre-push hook is not writable.".into());
            }
        }
        #[cfg(not(unix))]
        {
            if original.permissions().readonly() {
                return Err("The effective pre-push hook is not writable.".into());
            }
        }
    }
    let raw = fs::read(&path).map_err(|e| e.to_string())?;
    let (updated, action) = block_replacement(&raw, insert, preview)?;
    if raw == updated {
        stdout.push("The Brigade push gate block is already current.".into());
        return Ok(());
    }
    if preview {
        let diff = unified_diff_lines(&raw, &updated, "pre-push (before)", "pre-push (after)");
        stdout.extend(diff);
        return Ok(());
    }

    stdout.push(terminal_text(&format!(
        "{action} in {}.",
        repo.hook.display()
    )));
    let stamp = format_compact_utc_stamp();
    let hook_name = repo
        .hook
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("pre-push");
    let backup = repo.hook.with_file_name(format!("{hook_name}.{stamp}.bak"));
    let parent = path
        .parent()
        .ok_or_else(|| "hook path has no parent".to_string())?;
    let pid = std::process::id();
    let seq = HOOK_TMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp = parent.join(format!(".{hook_name}.{pid}.{seq}.tmp"));
    let backup_tmp = parent.join(format!(".{hook_name}.{pid}.{seq}.bak.tmp"));

    let write_res = (|| -> Result<(), String> {
        {
            let mut options = OpenOptions::new();
            options.write(true).create_new(true);
            #[cfg(unix)]
            {
                use std::os::unix::fs::OpenOptionsExt;
                options.mode(0o600);
            }
            let mut f = options.open(&tmp).map_err(|e| e.to_string())?;
            f.write_all(&updated)
                .and_then(|()| f.sync_all())
                .map_err(|e| e.to_string())?;
        }
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            fs::set_permissions(&tmp, fs::Permissions::from_mode(orig_mode))
                .map_err(|e| e.to_string())?;
        }
        let backup_res = (|| -> Result<(), String> {
            {
                let mut options = OpenOptions::new();
                options.write(true).create_new(true);
                #[cfg(unix)]
                {
                    use std::os::unix::fs::OpenOptionsExt;
                    options.mode(0o600);
                }
                let mut bf = options.open(&backup_tmp).map_err(|e| e.to_string())?;
                bf.write_all(&raw)
                    .and_then(|()| bf.sync_all())
                    .map_err(|e| e.to_string())?;
            }
            #[cfg(unix)]
            {
                use std::os::unix::fs::PermissionsExt;
                fs::set_permissions(&backup_tmp, fs::Permissions::from_mode(orig_mode))
                    .map_err(|e| e.to_string())?;
            }
            fs::hard_link(&backup_tmp, &backup).map_err(|e| e.to_string())?;
            Ok(())
        })();
        let _ = fs::remove_file(&backup_tmp);
        backup_res?;
        let finish_res = (|| -> Result<(), String> {
            let current = fs::metadata(&path).map_err(|e| e.to_string())?;
            let re_resolved = fs::canonicalize(&repo.hook).map_err(|e| e.to_string())?;
            let mut changed = re_resolved != path;
            #[cfg(unix)]
            {
                use std::os::unix::fs::MetadataExt;
                if original.dev() != current.dev()
                    || original.ino() != current.ino()
                    || original.mtime() != current.mtime()
                    || original.mtime_nsec() != current.mtime_nsec()
                    || original.ctime() != current.ctime()
                    || original.ctime_nsec() != current.ctime_nsec()
                    || original.mode() != current.mode()
                {
                    changed = true;
                }
            }
            #[cfg(not(unix))]
            {
                if original.len() != current.len()
                    || original.modified().ok() != current.modified().ok()
                    || fs::read(&path).ok().as_deref() != Some(raw.as_slice())
                {
                    changed = true;
                }
            }
            if changed {
                return Err(
                    "The pre-push hook changed during the update. Inspect it and retry.".into(),
                );
            }
            fs::rename(&tmp, &path).map_err(|e| e.to_string())?;
            Ok(())
        })();
        if finish_res.is_err() {
            let _ = fs::remove_file(&backup);
        }
        finish_res
    })();
    let _ = fs::remove_file(&tmp);
    let _ = fs::remove_file(&backup_tmp);
    write_res?;

    let backup_arg = shell_arg(&backup.to_string_lossy());
    let path_arg = shell_arg(&path.to_string_lossy());
    stdout.push(format!(
        "Restore the previous hook with: cp -p -- {backup_arg} {path_arg}"
    ));
    Ok(())
}

fn uninstall(repo: &Repository) -> Result<(), String> {
    write_mode(&repo.root, None)?;
    let hook_parent_resolved = repo
        .hook
        .parent()
        .and_then(|p| fs::canonicalize(p).ok())
        .unwrap_or_default();
    let is_symlink = fs::symlink_metadata(&repo.hook)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(false);
    if hook_parent_resolved == repo.common.join("hooks") && !is_symlink {
        if let Ok(Some(cur)) = read_hook(&repo.hook) {
            if let Ok(min) = minimal_hook() {
                if cur == min {
                    fs::remove_file(&repo.hook).map_err(|e| e.to_string())?;
                }
            }
        }
    }
    Ok(())
}

fn mtime_secs_f64(path: &Path) -> Result<f64, String> {
    let meta = fs::symlink_metadata(path).map_err(|e| e.to_string())?;
    let modified = meta.modified().map_err(|e| e.to_string())?;
    let dur = modified
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO);
    Ok(dur.as_secs_f64())
}

fn run_prune(repo: &Repository) -> CommandOutcome {
    let keep = match resolve_verify_runs_keep(&repo.root) {
        Ok(k) => k,
        Err(err) => {
            return CommandOutcome::err(1, terminal_text(&format!("push gate: {err}")));
        }
    };
    if keep > RECEIPT_LIMIT {
        return CommandOutcome::err(
            1,
            terminal_text(&format!(
                "push gate: Set verify_runs_keep in .brigade/config.json to at most {RECEIPT_LIMIT}."
            )),
        );
    }

    let report = push_inventory(&repo.root);
    let mut stderr_lines: Vec<String> = Vec::new();
    for item in &report.stray {
        let remedy = (!item.remedy.is_empty()).then_some(item.remedy.as_str());
        push_diagnostic(&mut stderr_lines, &[&item.message], remedy);
    }
    if !report.ok {
        let err_msg = format!(
            "push gate: {}",
            report.error.as_deref().unwrap_or("inventory failed")
        );
        push_diagnostic(&mut stderr_lines, &[&err_msg], report.remedy.as_deref());
        return CommandOutcome::err(1, stderr_lines.join("\n"));
    }

    let now_secs = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or(Duration::ZERO)
        .as_secs_f64();
    let cutoff = now_secs - PRUNE_GRACE_SECONDS as f64;
    let receipts_root = repo.root.join(".brigade").join("work").join("verify-runs");

    let mut runs = report.runs;
    runs.sort_by(|a, b| {
        (b.started_secs, b.started_nanos, &b.name).cmp(&(a.started_secs, a.started_nanos, &a.name))
    });

    let total_runs = runs.len();
    let mut stale: Vec<PathBuf> = Vec::new();
    for item in runs.iter().skip(keep) {
        let started_epoch = item.started_secs as f64 + (item.started_nanos as f64 / 1e9);
        if item.running || started_epoch > cutoff {
            continue;
        }
        let path = receipts_root.join(&item.name);
        let dir_m = match mtime_secs_f64(&path) {
            Ok(m) => m,
            Err(err) => {
                stderr_lines.push(terminal_text(&format!("push gate: {err}")));
                return CommandOutcome::err(1, stderr_lines.join("\n"));
            }
        };
        let rec_m = match mtime_secs_f64(&path.join("receipt.json")) {
            Ok(m) => m,
            Err(err) => {
                stderr_lines.push(terminal_text(&format!("push gate: {err}")));
                return CommandOutcome::err(1, stderr_lines.join("\n"));
            }
        };
        if dir_m.max(rec_m) <= cutoff {
            stale.push(path);
        }
    }

    let mut removed = 0usize;
    if !stale.is_empty() {
        let (_, configured_archive) = match resolve_verify_archive_config(&repo.root) {
            Ok(cfg) => cfg,
            Err(err) => {
                stderr_lines.push(terminal_text(&format!("push gate: {err}")));
                return CommandOutcome::err(1, stderr_lines.join("\n"));
            }
        };
        let archive_res = (|| -> Result<usize, String> {
            let archive = verify_archive_root(&repo.root, None)?
                .ok_or_else(|| "verify archival is disabled".to_string())?;
            if archive.exists() {
                #[cfg(unix)]
                {
                    use std::os::unix::fs::PermissionsExt;
                    let mode = fs::metadata(&archive)
                        .map_err(|e| e.to_string())?
                        .permissions()
                        .mode();
                    if mode & 0o222 == 0 {
                        return Err("archive directory has no write permissions".into());
                    }
                }
            }
            let mut count = 0usize;
            for path in stale.iter().rev() {
                archive_verify_run(path, &archive)?;
                let dir_m = mtime_secs_f64(path)?;
                let rec_m = mtime_secs_f64(&path.join("receipt.json"))?;
                if dir_m.max(rec_m) <= cutoff {
                    fs::remove_dir_all(path).map_err(|e| e.to_string())?;
                    count += 1;
                }
            }
            Ok(count)
        })();
        match archive_res {
            Ok(n) => removed = n,
            Err(err) => {
                stderr_lines.push(terminal_text(&format!(
                    "push gate: Could not write or complete pruning via verify archive {}: {err}",
                    py_repr(&configured_archive.to_string_lossy())
                )));
                return CommandOutcome::err(1, stderr_lines.join("\n"));
            }
        }
    }

    let remaining = total_runs.saturating_sub(removed);
    if remaining > RECEIPT_LIMIT {
        stderr_lines.push(terminal_text(&format!(
            "push gate: {remaining} receipts remain in {}. Wait for active runs and the {PRUNE_GRACE_SECONDS}-second grace period, then retry.",
            py_repr(&receipts_root.to_string_lossy())
        )));
        return CommandOutcome::err(1, stderr_lines.join("\n"));
    }

    let stdout =
        format!("Pruned {removed} local verify run(s). Local receipts remaining: {remaining}.");
    CommandOutcome {
        exit_code: 0,
        stdout: Some(stdout),
        stderr: if stderr_lines.is_empty() {
            None
        } else {
            Some(stderr_lines.join("\n"))
        },
    }
}

fn format_report_line(label: &str, info: &JsonValue) -> String {
    let counts = info
        .get("results")
        .and_then(JsonValue::as_object)
        .map(|obj| {
            let mut pairs: Vec<String> = obj
                .iter()
                .map(|(k, v)| format!("{k}={}", v.as_u64().unwrap_or(0)))
                .collect();
            pairs.sort();
            pairs.join(", ")
        })
        .filter(|s| !s.is_empty())
        .unwrap_or_else(|| "no results".to_string());
    let share = info
        .get("would_block_share")
        .and_then(JsonValue::as_f64)
        .unwrap_or(0.0)
        * 100.0;
    let blocked = info.get("blocked").and_then(JsonValue::as_u64).unwrap_or(0);
    let gate_errors = info
        .get("gate_errors")
        .and_then(JsonValue::as_u64)
        .unwrap_or(0);
    let fmt_ms = |v: Option<&JsonValue>| -> String {
        match v {
            Some(JsonValue::Number(n)) => format!("{n} ms"),
            _ => "n/a".to_string(),
        }
    };
    let median = fmt_ms(info.get("median_ms"));
    let p95 = fmt_ms(info.get("p95_ms"));
    terminal_text(&format!(
        "{label}  {counts} | would block {share:.1}% | blocked rows {blocked} | gate errors {gate_errors} | median {median} | p95 {p95}"
    ))
}

fn render_report_text(report: &JsonValue) -> String {
    let mut lines = vec![format_report_line("Total", report)];
    if let Some(days) = report.get("days").and_then(JsonValue::as_object) {
        for (day, info) in days {
            lines.push(format_report_line(day, info));
        }
    }
    lines.join("\n")
}

pub fn dispatch(args: &WorkVerifyPushGateArgs) -> CommandOutcome {
    match &args.command {
        WorkVerifyPushGateCommand::Run(a) => run_hook(a.hook_v2),
        WorkVerifyPushGateCommand::Install(a) => {
            if let Some(ref m) = a.mode {
                if !matches!(m.as_str(), "warn" | "enforce" | "off") {
                    return CommandOutcome::err(
                        2,
                        "push gate: expected mode warn, enforce, or off",
                    );
                }
            }
            if a.block_only && a.mode.is_some() {
                return CommandOutcome::err(
                    2,
                    "push gate: --block-only cannot be used with --mode",
                );
            }
            if !a.block_only && (a.dry_run || a.confirm_insert) {
                return CommandOutcome::err(
                    2,
                    "push gate: --dry-run and --confirm-insert require --block-only",
                );
            }
            let repo = match Repository::locate(&a.target) {
                Ok(Some(r)) => r,
                Ok(None) => return CommandOutcome::err(1, "push gate: a Git worktree is required"),
                Err(e) => return CommandOutcome::err(1, terminal_text(&format!("push gate: {e}"))),
            };
            let mut stdout = Vec::new();
            let res = if a.block_only {
                install_block(&repo, a.confirm_insert, a.dry_run, &mut stdout)
            } else {
                install_mode(&repo, a.mode.as_deref().unwrap_or("warn"), &mut stdout)
            };
            let out_opt = if stdout.is_empty() {
                None
            } else {
                Some(stdout.join("\n"))
            };
            match res {
                Ok(()) => CommandOutcome {
                    exit_code: 0,
                    stdout: out_opt,
                    stderr: None,
                },
                Err(e) => CommandOutcome {
                    exit_code: 1,
                    stdout: out_opt,
                    stderr: Some(terminal_text(&format!("push gate: {e}"))),
                },
            }
        }
        WorkVerifyPushGateCommand::Status(a) => {
            let repo = match Repository::locate(&a.target) {
                Ok(Some(r)) => r,
                Ok(None) => return CommandOutcome::err(1, "push gate: a Git worktree is required"),
                Err(e) => return CommandOutcome::err(1, terminal_text(&format!("push gate: {e}"))),
            };
            match status(&repo) {
                Ok(info) => {
                    if a.json {
                        let text = serde_json::to_string(&JsonValue::Object(info))
                            .unwrap_or_else(|_| "{}".into());
                        CommandOutcome::ok(text)
                    } else {
                        CommandOutcome::ok(describe(&info, true))
                    }
                }
                Err(e) => CommandOutcome::err(1, terminal_text(&format!("push gate: {e}"))),
            }
        }
        WorkVerifyPushGateCommand::Uninstall(a) => {
            let repo = match Repository::locate(&a.target) {
                Ok(Some(r)) => r,
                Ok(None) => return CommandOutcome::err(1, "push gate: a Git worktree is required"),
                Err(e) => return CommandOutcome::err(1, terminal_text(&format!("push gate: {e}"))),
            };
            match uninstall(&repo) {
                Ok(()) => CommandOutcome::ok(terminal_text(&format!(
                    "push gate: mode unset for {}",
                    repo.root.display()
                ))),
                Err(e) => CommandOutcome::err(1, terminal_text(&format!("push gate: {e}"))),
            }
        }
        WorkVerifyPushGateCommand::Report(a) => {
            if let Some(ref since) = a.since {
                if !is_valid_iso_date(since) {
                    return CommandOutcome::err(
                        2,
                        format!("error: invalid --since value '{since}': expected YYYY-MM-DD"),
                    );
                }
            }
            let repo = match Repository::locate(&a.target) {
                Ok(Some(r)) => r,
                Ok(None) => return CommandOutcome::err(1, "push gate: a Git worktree is required"),
                Err(e) => return CommandOutcome::err(1, terminal_text(&format!("push gate: {e}"))),
            };
            match read_rows(&log_path(&repo.common)) {
                Ok(rows) => {
                    let report = build_report(&rows, a.since.as_deref());
                    if a.json {
                        let text = serde_json::to_string(&report).unwrap_or_else(|_| "{}".into());
                        CommandOutcome::ok(text)
                    } else {
                        CommandOutcome::ok(render_report_text(&report))
                    }
                }
                Err(e) => CommandOutcome::err(1, terminal_text(&format!("push gate: {e}"))),
            }
        }
        WorkVerifyPushGateCommand::Prune(a) => {
            let repo = match Repository::locate(&a.target) {
                Ok(Some(r)) => r,
                Ok(None) => return CommandOutcome::err(1, "push gate: a Git worktree is required"),
                Err(e) => return CommandOutcome::err(1, terminal_text(&format!("push gate: {e}"))),
            };
            run_prune(&repo)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn bash_shebang_accepts_bash_and_rejects_other_shells() {
        assert!(is_bash_shebang(b"#!/usr/bin/env bash"));
        assert!(is_bash_shebang(b"#!/usr/bin/env -S bash -euo pipefail"));
        assert!(is_bash_shebang(b"#!/bin/bash"));
        assert!(is_bash_shebang(b"#!/bin/bash\r"));
        assert!(is_bash_shebang(b"#!/usr/bin/bash.exe -e"));
        assert!(!is_bash_shebang(b"#!/bin/sh"));
        assert!(!is_bash_shebang(b"#!/usr/bin/env zsh"));
        assert!(!is_bash_shebang(b"echo hi"));
    }

    #[test]
    fn packaged_template_has_v2_gate_block() {
        let guard = guard_bytes();
        let (_, _, version) = find_gate_block(&guard).expect("v2 block");
        assert_eq!(version, 2);
        let snip = snippet().expect("snippet");
        assert!(snip.starts_with(b"# BEGIN Brigade push gate v2\n"));
        assert!(snip.ends_with(b"# END Brigade push gate v2\n"));
    }

    #[test]
    fn outside_gate_lines_handles_line_continuations() {
        let raw = b"#!/usr/bin/env bash\necho push-\\\ngate\n# BEGIN Brigade push gate v2\nbrigade work verify push-gate run --hook-v2\n# END Brigade push gate v2\n";
        let markers = find_block_markers(raw);
        assert_eq!(outside_gate_lines(raw, &markers), vec![2]);
    }

    #[test]
    fn gate_invocation_skips_comments_and_counts_quoted() {
        let raw = b"# brigade work verify push-gate run\n'brigade' \"work\" verify push-gate run --hook-v2\n";
        assert_eq!(count_non_comment_gate_invocations(raw), 1);
    }
}
