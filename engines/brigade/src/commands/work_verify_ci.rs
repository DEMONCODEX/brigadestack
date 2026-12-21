//! `brigade work verify ci` — fetch and record per-commit GitHub check evidence.
//!
//! Mirrors `src/brigade/work_cmd/verify_ci.py` (schema `brigade.verify_ci.v1`),
//! including `closeout_evidence` and `closeout_summary` helpers for future
//! closeout integration.

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::mpsc;
use std::time::{Duration, Instant, SystemTime};

use brigade_verify_engine::sha256_hex;
use brigade_verify_engine::work_plan::{TREE_FINGERPRINT_EVIDENCE_PATHS, planner_env};
use brigade_work::json::shlex_quote;
use clap::Args;
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use crate::CommandOutcome;
use crate::commands::work_verify_run::{format_utc_iso, run_git_bounded_limited_with_env};
use crate::commands::{expand_user, json_pretty};

pub const DEFAULT_CHECK_NAME: &str = "ci-gate";
const CI_APP_SLUG: &str = "github-actions";
const SCHEMA: &str = "brigade.verify_ci.v1";
const RECORD_DIR: &str = ".brigade/work/verify-ci";
const STATE_DIR: &str = ".brigade/work";
const GIT_TIMEOUT: Duration = Duration::from_secs(30);
const GH_TIMEOUT: Duration = Duration::from_secs(30);
const GH_STDOUT_LIMIT: usize = 16 * 1024 * 1024;
const GH_STDERR_LIMIT: usize = 1024 * 1024;

const GH_ENV_ALLOWLIST: &[&str] = &[
    "PATH",
    "HOME",
    "USERPROFILE",
    "XDG_CONFIG_HOME",
    "XDG_DATA_HOME",
    "XDG_CACHE_HOME",
    "XDG_STATE_HOME",
    "GH_TOKEN",
    "GITHUB_TOKEN",
    "GH_HOST",
    "GH_CONFIG_DIR",
    "GH_ENTERPRISE_TOKEN",
    "GITHUB_ENTERPRISE_TOKEN",
    "HTTP_PROXY",
    "HTTPS_PROXY",
    "NO_PROXY",
    "http_proxy",
    "https_proxy",
    "no_proxy",
    "SSL_CERT_FILE",
    "SSL_CERT_DIR",
    "SYSTEMROOT",
    "WINDIR",
    "COMSPEC",
    "PATHEXT",
    "SYSTEMDRIVE",
    "APPDATA",
    "LOCALAPPDATA",
    "TMPDIR",
    "TEMP",
    "TMP",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TERM",
    "TZ",
];

static TEMP_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Args)]
pub struct WorkVerifyCiArgs {
    /// Git checkout to inspect.
    #[arg(short = 't', long, default_value = ".")]
    pub target: PathBuf,
    /// GitHub check name.
    #[arg(long, default_value = DEFAULT_CHECK_NAME)]
    pub check: String,
    /// Print machine-readable JSON.
    #[arg(long)]
    pub json: bool,
}

fn exit_code_for_state(state: &str) -> u8 {
    match state {
        "passed" => 0,
        "failed" => 1,
        _ => 2,
    }
}

fn is_git_sha(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64)
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn ci_git_env() -> BTreeMap<OsString, OsString> {
    let mut env_map: BTreeMap<OsString, OsString> = planner_env()
        .into_iter()
        .map(|(k, v)| (OsString::from(k), OsString::from(v)))
        .collect();
    for (key, value) in std::env::vars_os() {
        let Some(name) = key.to_str() else {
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
            env_map.insert(key, value);
        }
    }
    env_map
}

fn git_value(target: &Path, args: &[&str]) -> Option<String> {
    let os_args: Vec<OsString> = args.iter().map(OsString::from).collect();
    let env = ci_git_env();
    let out = run_git_bounded_limited_with_env(
        target,
        &os_args,
        GIT_TIMEOUT,
        Some(64 * 1024 * 1024),
        Some(1024 * 1024),
        Some(&env),
    )?;
    if !out.status.success() {
        return None;
    }
    let text = String::from_utf8(out.stdout).ok()?;
    let trimmed = text.trim();
    (!trimmed.is_empty()).then(|| trimmed.to_string())
}

fn head_identity(target: &Path) -> Option<(String, String)> {
    let head = git_value(target, &["rev-parse", "--verify", "HEAD"])?;
    if !is_git_sha(&head) {
        return None;
    }
    let tree_spec = format!("{head}^{{tree}}");
    let tree = git_value(target, &["rev-parse", "--verify", &tree_spec])?;
    if !is_git_sha(&tree) {
        return None;
    }
    Some((head, tree))
}

fn is_valid_github_owner(owner: &str) -> bool {
    !owner.is_empty()
        && owner
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'-')
}

fn is_valid_github_repo(repo: &str) -> bool {
    !repo.is_empty()
        && repo != "."
        && repo != ".."
        && repo
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
}

pub(crate) fn parse_github_repository(remote: &str) -> Option<String> {
    let path = if let Some(rest) = remote.strip_prefix("git@github.com:") {
        rest
    } else {
        let (scheme, after_scheme) = remote.split_once("://")?;
        if !matches!(
            scheme.to_ascii_lowercase().as_str(),
            "https" | "ssh" | "git"
        ) {
            return None;
        }
        let authority_end = after_scheme
            .find(['/', '?', '#'])
            .unwrap_or(after_scheme.len());
        let authority = &after_scheme[..authority_end];
        let rest = &after_scheme[authority_end..];
        let host_port = authority.rsplit_once('@').map_or(authority, |(_, hp)| hp);
        let host = if let Some((h, port)) = host_port.rsplit_once(':') {
            if port.bytes().all(|b| b.is_ascii_digit()) {
                h
            } else {
                return None;
            }
        } else {
            host_port
        };
        if !host.eq_ignore_ascii_case("github.com") {
            return None;
        }
        let path_part = rest.split(['?', '#']).next().unwrap_or("");
        path_part.strip_prefix('/').unwrap_or(path_part)
    };
    let trimmed = path.trim_end_matches('/');
    let repo_slug = trimmed.strip_suffix(".git").unwrap_or(trimmed);
    let (owner, repo) = repo_slug.split_once('/')?;
    if repo.contains('/') || !is_valid_github_owner(owner) || !is_valid_github_repo(repo) {
        return None;
    }
    Some(repo_slug.to_string())
}

fn github_repository(target: &Path, remote_name: &str) -> Option<String> {
    let remote = git_value(target, &["remote", "get-url", remote_name])?;
    parse_github_repository(&remote)
}

fn missing_origin_reason(target: &Path) -> String {
    let remotes_raw = git_value(target, &["remote"]).unwrap_or_default();
    let remotes: Vec<&str> = remotes_raw
        .lines()
        .filter(|line| !line.is_empty())
        .collect();
    let source = remotes
        .iter()
        .copied()
        .find(|name| github_repository(target, name).is_some());
    let mut prefix = "No GitHub origin remote was found. ".to_string();
    if !remotes.is_empty() {
        prefix.push_str(&format!("Existing remotes: {}. ", remotes.join(", ")));
    }
    let has_origin = remotes.contains(&"origin");
    match source {
        None => {
            if has_origin {
                format!(
                    "{prefix}Point origin at GitHub with: git remote set-url origin https://github.com/OWNER/REPOSITORY.git"
                )
            } else {
                format!(
                    "{prefix}Add one with: git remote add origin https://github.com/OWNER/REPOSITORY.git"
                )
            }
        }
        Some(src) => {
            if has_origin {
                let url = git_value(target, &["remote", "get-url", src]).unwrap_or_default();
                format!(
                    "{prefix}Point origin at GitHub with: git remote set-url origin {}",
                    shlex_quote(&url)
                )
            } else {
                format!(
                    "{prefix}Rename {src} to origin with: git remote rename {} origin",
                    shlex_quote(src)
                )
            }
        }
    }
}

fn gh_env() -> BTreeMap<OsString, OsString> {
    let mut env = BTreeMap::new();
    for key in GH_ENV_ALLOWLIST {
        if let Some(val) = std::env::var_os(key) {
            env.insert(OsString::from(*key), val);
        }
    }
    env
}

enum ProcessError {
    Spawn,
    Timeout,
    LimitExceeded,
}

fn run_command_bounded(
    program: &str,
    args: &[String],
    cwd: &Path,
    env: &BTreeMap<OsString, OsString>,
    timeout: Duration,
    max_stdout: usize,
    max_stderr: usize,
) -> Result<Output, ProcessError> {
    let mut command = Command::new(program);
    command
        .args(args)
        .current_dir(cwd)
        .env_clear()
        .envs(env)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().map_err(|_| ProcessError::Spawn)?;
    let mut stdout_pipe = child.stdout.take().ok_or(ProcessError::Spawn)?;
    let mut stderr_pipe = child.stderr.take().ok_or(ProcessError::Spawn)?;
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
                    if buf.len().saturating_add(n) > max_stdout {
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
                    if buf.len().saturating_add(n) > max_stderr {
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
            return Err(ProcessError::LimitExceeded);
        }
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) if Instant::now() >= deadline => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ProcessError::Timeout);
            }
            Ok(None) => std::thread::sleep(Duration::from_millis(10)),
            Err(_) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(ProcessError::Spawn);
            }
        }
    };
    let stdout = stdout_rx
        .recv_timeout(Duration::from_secs(2))
        .map_err(|_| ProcessError::Timeout)?;
    let stderr = stderr_rx
        .recv_timeout(Duration::from_secs(2))
        .map_err(|_| ProcessError::Timeout)?;
    if exceeded.load(Ordering::SeqCst) {
        return Err(ProcessError::LimitExceeded);
    }
    Ok(Output {
        status,
        stdout,
        stderr,
    })
}

fn named_runs(output: &str, check_name: &str) -> Result<Vec<JsonMap<String, JsonValue>>, ()> {
    let parsed: JsonValue = serde_json::from_str(output).map_err(|_| ())?;
    let pages = parsed.as_array().ok_or(())?;
    if pages.is_empty() {
        return Err(());
    }
    let mut runs = Vec::new();
    for page in pages {
        let page_obj = page.as_object().ok_or(())?;
        let check_runs = page_obj
            .get("check_runs")
            .and_then(JsonValue::as_array)
            .ok_or(())?;
        for run in check_runs {
            let run_obj = run.as_object().ok_or(())?;
            let name = run_obj.get("name").and_then(JsonValue::as_str).ok_or(())?;
            if name == check_name {
                let id_val = run_obj.get("id").ok_or(())?;
                if id_val.as_i64().is_none() && id_val.as_u64().is_none() {
                    return Err(());
                }
                runs.push(run_obj.clone());
            }
        }
    }
    Ok(runs)
}

fn run_id_key(run: &JsonMap<String, JsonValue>) -> i128 {
    match run.get("id") {
        Some(v) => {
            if let Some(i) = v.as_i64() {
                i128::from(i)
            } else if let Some(u) = v.as_u64() {
                i128::from(u)
            } else {
                i128::MIN
            }
        }
        None => i128::MIN,
    }
}

fn trusted_ci_run(run: &JsonMap<String, JsonValue>) -> bool {
    run.get("app")
        .and_then(JsonValue::as_object)
        .and_then(|app| app.get("slug"))
        .and_then(JsonValue::as_str)
        == Some(CI_APP_SLUG)
}

fn reason_map(reason: impl Into<String>) -> JsonMap<String, JsonValue> {
    let mut map = JsonMap::new();
    map.insert("reason".to_string(), JsonValue::String(reason.into()));
    map
}

fn fetch_check_with_timeout(
    target: &Path,
    repository: &str,
    head: &str,
    check_name: &str,
    timeout: Duration,
) -> JsonMap<String, JsonValue> {
    let args = vec![
        "api".to_string(),
        format!("repos/{repository}/commits/{head}/check-runs"),
        "--hostname".to_string(),
        "github.com".to_string(),
        "--method".to_string(),
        "GET".to_string(),
        "--paginate".to_string(),
        "--slurp".to_string(),
        "-f".to_string(),
        format!("check_name={check_name}"),
        "-f".to_string(),
        "filter=all".to_string(),
        "-F".to_string(),
        "per_page=100".to_string(),
    ];
    let output = match run_command_bounded(
        "gh",
        &args,
        target,
        &gh_env(),
        timeout,
        GH_STDOUT_LIMIT,
        GH_STDERR_LIMIT,
    ) {
        Ok(out) => out,
        Err(ProcessError::Spawn) => return reason_map("gh is unavailable."),
        Err(ProcessError::Timeout) => return reason_map("The gh request timed out."),
        Err(ProcessError::LimitExceeded) => {
            return reason_map("GitHub returned an unreadable check-run response.");
        }
    };
    if !output.status.success() {
        return reason_map("gh could not read check runs. Check authentication and connectivity.");
    }
    let stdout = match String::from_utf8(output.stdout) {
        Ok(s) => s,
        Err(_) => return reason_map("GitHub returned an unreadable check-run response."),
    };
    let mut runs = match named_runs(&stdout, check_name) {
        Ok(r) => r,
        Err(()) => return reason_map("GitHub returned an unreadable check-run response."),
    };
    if runs.is_empty() {
        return reason_map("No check run with that name was found for HEAD.");
    }
    if check_name == DEFAULT_CHECK_NAME {
        let trusted: Vec<_> = runs.into_iter().filter(trusted_ci_run).collect();
        if trusted.is_empty() {
            return reason_map(
                "The ci-gate check runs for HEAD are untrusted: none came from the GitHub Actions app.",
            );
        }
        runs = trusted;
    }

    let decisive: Vec<_> = runs
        .iter()
        .filter(|item| {
            !(item.get("status").and_then(JsonValue::as_str) == Some("completed")
                && item.get("conclusion").and_then(JsonValue::as_str) == Some("cancelled"))
        })
        .collect();

    if decisive.is_empty() {
        let newest = runs
            .iter()
            .max_by_key(|item| run_id_key(item))
            .expect("runs is non-empty");
        let url = newest
            .get("html_url")
            .and_then(JsonValue::as_str)
            .map(|s| JsonValue::String(s.to_string()))
            .unwrap_or(JsonValue::Null);
        let mut out = JsonMap::new();
        out.insert(
            "check_run_id".to_string(),
            newest.get("id").cloned().unwrap_or(JsonValue::Null),
        );
        out.insert("status".to_string(), json!("completed"));
        out.insert("conclusion".to_string(), json!("cancelled"));
        out.insert("html_url".to_string(), url);
        out.insert(
            "reason".to_string(),
            json!(format!(
                "Every check run with that name for HEAD was cancelled ({}).",
                runs.len()
            )),
        );
        return out;
    }

    let run = decisive
        .into_iter()
        .max_by_key(|item| run_id_key(item))
        .expect("decisive is non-empty");
    if run.get("head_sha").and_then(JsonValue::as_str) != Some(head) {
        return reason_map("The newest check run belongs to a different head.");
    }
    let Some(status) = run.get("status").and_then(JsonValue::as_str) else {
        return reason_map("GitHub returned an unreadable check-run response.");
    };
    let Some(conclusion_val) = run.get("conclusion") else {
        return reason_map("GitHub returned an unreadable check-run response.");
    };
    let conclusion_ok = conclusion_val.is_null() || conclusion_val.is_string();
    let Some(url) = run.get("html_url").and_then(JsonValue::as_str) else {
        return reason_map("GitHub returned an unreadable check-run response.");
    };
    if !conclusion_ok {
        return reason_map("GitHub returned an unreadable check-run response.");
    }

    let mut fields = JsonMap::new();
    fields.insert(
        "check_run_id".to_string(),
        run.get("id").cloned().unwrap_or(JsonValue::Null),
    );
    fields.insert("status".to_string(), json!(status));
    fields.insert("conclusion".to_string(), conclusion_val.clone());
    fields.insert("html_url".to_string(), json!(url));

    if status == "completed" {
        let state = if conclusion_val.as_str() == Some("success") {
            "passed"
        } else {
            "failed"
        };
        fields.insert("state".to_string(), json!(state));
    } else if matches!(
        status,
        "queued" | "in_progress" | "waiting" | "requested" | "pending"
    ) {
        fields.insert("state".to_string(), json!("pending"));
    } else {
        fields.insert(
            "reason".to_string(),
            json!("GitHub returned an unrecognized check status."),
        );
    }
    fields
}

pub(crate) fn record_path(target: &Path, head: &str, check_name: &str) -> PathBuf {
    let dir = target.join(RECORD_DIR);
    if check_name == DEFAULT_CHECK_NAME {
        dir.join(format!("{head}.json"))
    } else {
        let digest = &sha256_hex(check_name.as_bytes())[..12];
        dir.join(format!("{head}.{digest}.json"))
    }
}

struct TempDirGuard(PathBuf);

impl TempDirGuard {
    fn create(prefix: &str) -> Result<Self, String> {
        let base = std::env::temp_dir();
        let pid = std::process::id();
        for _ in 0..64 {
            let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
            let candidate = base.join(format!("{prefix}-{pid}-{seq}"));
            match fs::create_dir(&candidate) {
                Ok(()) => return Ok(Self(candidate)),
                Err(err) if err.kind() == std::io::ErrorKind::AlreadyExists => continue,
                Err(err) => return Err(err.to_string()),
            }
        }
        Err("could not create temporary directory".to_string())
    }

    fn path(&self) -> &Path {
        &self.0
    }
}

impl Drop for TempDirGuard {
    fn drop(&mut self) {
        let _ = fs::remove_dir_all(&self.0);
    }
}

fn run_git_with_env(
    target: &Path,
    args: &[&str],
    env: &BTreeMap<OsString, OsString>,
    timeout: Duration,
) -> Option<Output> {
    let mut full_args = Vec::with_capacity(args.len() + 2);
    full_args.push("-C".to_string());
    full_args.push(target.to_string_lossy().into_owned());
    for a in args {
        full_args.push((*a).to_string());
    }
    run_command_bounded(
        "git",
        &full_args,
        target,
        env,
        timeout,
        64 * 1024 * 1024,
        1024 * 1024,
    )
    .ok()
}

fn tree_fingerprint_with_head(
    target: &Path,
    extra_untracked_paths: &[&str],
) -> Option<(String, String)> {
    let temp = TempDirGuard::create("brigade-verify-ci-idx").ok()?;
    let index_file = temp.path().join("index");
    let mut env = ci_git_env();
    env.insert(
        OsString::from("GIT_INDEX_FILE"),
        index_file.into_os_string(),
    );

    let head_out = run_git_with_env(target, &["rev-parse", "HEAD"], &env, GIT_TIMEOUT)?;
    if !head_out.status.success() {
        return None;
    }
    let head_sha = String::from_utf8(head_out.stdout).ok()?.trim().to_string();
    if head_sha.is_empty() {
        return None;
    }

    if !run_git_with_env(target, &["read-tree", "HEAD"], &env, GIT_TIMEOUT)?
        .status
        .success()
    {
        return None;
    }
    if !run_git_with_env(target, &["add", "-A"], &env, GIT_TIMEOUT)?
        .status
        .success()
    {
        return None;
    }

    let export_glob = TREE_FINGERPRINT_EVIDENCE_PATHS
        .iter()
        .find_map(|path| path.strip_suffix("-cursor.json"))
        .map(|prefix| format!(":(glob){prefix}-*.jsonl"));
    let mut reset_args: Vec<&str> = vec!["reset", "-q", "HEAD", "--"];
    reset_args.extend(TREE_FINGERPRINT_EVIDENCE_PATHS);
    if let Some(glob) = export_glob.as_deref() {
        reset_args.push(glob);
    }
    if !run_git_with_env(target, &reset_args, &env, GIT_TIMEOUT)?
        .status
        .success()
    {
        return None;
    }

    if !extra_untracked_paths.is_empty() {
        let mut rm_args = vec!["rm", "-r", "-q", "--cached", "--ignore-unmatch", "--"];
        rm_args.extend_from_slice(extra_untracked_paths);
        if !run_git_with_env(target, &rm_args, &env, GIT_TIMEOUT)?
            .status
            .success()
        {
            return None;
        }
        let mut reset_extra = vec!["reset", "-q", "HEAD", "--"];
        reset_extra.extend_from_slice(extra_untracked_paths);
        if !run_git_with_env(target, &reset_extra, &env, GIT_TIMEOUT)?
            .status
            .success()
        {
            return None;
        }
        let mut ls_args = vec!["ls-files", "--"];
        ls_args.extend_from_slice(extra_untracked_paths);
        let tracked = run_git_with_env(target, &ls_args, &env, GIT_TIMEOUT)?;
        if !tracked.status.success() {
            return None;
        }
        if !tracked.stdout.is_empty() {
            let mut add_u = vec!["add", "-u", "--"];
            add_u.extend_from_slice(extra_untracked_paths);
            if !run_git_with_env(target, &add_u, &env, GIT_TIMEOUT)?
                .status
                .success()
            {
                return None;
            }
        }
    }

    let write_out = run_git_with_env(target, &["write-tree"], &env, GIT_TIMEOUT)?;
    if !write_out.status.success() {
        return None;
    }
    let tree_sha = String::from_utf8(write_out.stdout).ok()?.trim().to_string();
    if tree_sha.is_empty() {
        return None;
    }
    Some((tree_sha, head_sha))
}

fn path_to_posix(path: &Path) -> String {
    path.components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect::<Vec<_>>()
        .join("/")
}

fn tree_state(target: &Path, head: &str, tree: &str) -> &'static str {
    let Some(target_live) = tree_fingerprint_with_head(target, &[STATE_DIR]) else {
        return "unreadable";
    };
    let Some(root_value) = git_value(target, &["rev-parse", "--show-toplevel"]) else {
        return "unreadable";
    };
    let root = brigade_memory::fsio::resolve(Path::new(&root_value));
    let Ok(relative_target) = target.strip_prefix(&root) else {
        return "unreadable";
    };
    let rel_state_posix = path_to_posix(&relative_target.join(STATE_DIR));
    let repository_live = if root == target {
        target_live
    } else {
        let Some(repo_fp) = tree_fingerprint_with_head(&root, &[STATE_DIR, &rel_state_posix])
        else {
            return "unreadable";
        };
        repo_fp
    };
    if repository_live.0 == tree && repository_live.1 == head {
        return "clean";
    }
    if root == target {
        return "dirty";
    }
    let rel_target_str = relative_target.to_string_lossy().into_owned();
    let exclude_spec = format!(":(exclude){rel_state_posix}");
    let os_args: Vec<OsString> = vec![
        OsString::from("status"),
        OsString::from("--porcelain"),
        OsString::from("--untracked-files=all"),
        OsString::from("--"),
        OsString::from(rel_target_str),
        OsString::from(exclude_spec),
    ];
    let env = ci_git_env();
    let Some(scoped) = run_git_bounded_limited_with_env(
        &root,
        &os_args,
        GIT_TIMEOUT,
        Some(64 * 1024 * 1024),
        Some(1024 * 1024),
        Some(&env),
    ) else {
        return "unreadable";
    };
    if !scoped.status.success() {
        return "unreadable";
    }
    if scoped.stdout.is_empty() {
        "dirty_outside_target"
    } else {
        "dirty"
    }
}

fn write_json_atomic(path: &Path, value: &JsonValue) -> Result<(), String> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|e| e.to_string())?;
    }
    let parent = path
        .parent()
        .ok_or_else(|| "record path has no parent".to_string())?;
    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("record");
    let pid = std::process::id();
    let seq = TEMP_COUNTER.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.{pid}.{seq}.tmp"));
    let body = format!("{}\n", json_pretty(value));
    {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .open(&tmp_path)
            .map_err(|e| e.to_string())?;
        if let Err(err) = file
            .write_all(body.as_bytes())
            .and_then(|()| file.sync_all())
        {
            let _ = fs::remove_file(&tmp_path);
            return Err(err.to_string());
        }
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err.to_string());
    }
    Ok(())
}

pub fn run_verify_ci(args: &WorkVerifyCiArgs) -> CommandOutcome {
    verify_ci_with_timeout(&args.target, &args.check, args.json, GH_TIMEOUT)
}

pub fn verify_ci_with_timeout(
    raw_target: &Path,
    check_name: &str,
    json_output: bool,
    gh_timeout: Duration,
) -> CommandOutcome {
    let target = brigade_memory::fsio::resolve(&expand_user(raw_target));
    let Some((head, tree)) = head_identity(&target) else {
        return CommandOutcome::err(
            2,
            "error: cannot resolve a committed HEAD and tree for --target",
        );
    };
    let state = tree_state(&target, &head, &tree);
    match state {
        "unreadable" => {
            return CommandOutcome::err(
                2,
                "error: could not read the working tree state from git. Nothing was recorded.",
            );
        }
        "dirty" => {
            return CommandOutcome::err(
                2,
                "error: the working tree differs from HEAD. Commit and push your changes first.",
            );
        }
        "dirty_outside_target" => {
            return CommandOutcome::err(
                2,
                "error: the working tree differs from HEAD outside --target. Commit and push your changes first.",
            );
        }
        _ => {}
    }

    let repository = github_repository(&target, "origin");
    let fetched = match &repository {
        Some(repo) => fetch_check_with_timeout(&target, repo, &head, check_name, gh_timeout),
        None => reason_map(missing_origin_reason(&target)),
    };

    let mut record = JsonMap::new();
    record.insert("schema".to_string(), json!(SCHEMA));
    record.insert("head_sha".to_string(), json!(head));
    record.insert("tree_id".to_string(), json!(tree));
    record.insert(
        "repository".to_string(),
        repository.map_or(JsonValue::Null, JsonValue::String),
    );
    record.insert("check_name".to_string(), json!(check_name));
    record.insert("check_run_id".to_string(), JsonValue::Null);
    record.insert("status".to_string(), JsonValue::Null);
    record.insert("conclusion".to_string(), JsonValue::Null);
    record.insert("html_url".to_string(), JsonValue::Null);
    record.insert("state".to_string(), json!("unknown"));
    record.insert(
        "fetched_at".to_string(),
        json!(format_utc_iso(SystemTime::now())),
    );
    for (k, v) in fetched {
        record.insert(k, v);
    }

    let record_val = JsonValue::Object(record.clone());
    if write_json_atomic(&record_path(&target, &head, check_name), &record_val).is_err() {
        return CommandOutcome::err(2, "error: could not write the CI evidence record");
    }

    let record_state = record
        .get("state")
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown");
    let exit_code = exit_code_for_state(record_state);
    let stdout = if json_output {
        json_pretty(&record_val)
    } else {
        let short_head = &head[..head.len().min(12)];
        let mut lines = vec![format!(
            "CI on HEAD: {record_state} ({check_name}, {short_head})"
        )];
        if let Some(reason) = record
            .get("reason")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        {
            lines.push(reason.to_string());
        }
        lines.join("\n")
    };

    CommandOutcome {
        exit_code,
        stdout: Some(stdout),
        stderr: None,
    }
}

fn read_json_dict(path: &Path) -> Option<JsonMap<String, JsonValue>> {
    let raw = fs::read_to_string(path).ok()?;
    let parsed: JsonValue = serde_json::from_str(&raw).ok()?;
    parsed.as_object().cloned()
}

/// Return the stored record for the required check, or `unknown`.
///
/// Mirrors `verify_ci.closeout_evidence(target)` for future closeout use.
pub fn closeout_evidence(target: &Path) -> JsonMap<String, JsonValue> {
    let resolved = brigade_memory::fsio::resolve(&expand_user(target));
    let identity = head_identity(&resolved);
    let (head, tree) = match &identity {
        Some((h, t)) => (Some(h.as_str()), Some(t.as_str())),
        None => (None, None),
    };
    let mut unknown = JsonMap::new();
    unknown.insert(
        "head_sha".to_string(),
        head.map_or(JsonValue::Null, |h| json!(h)),
    );
    unknown.insert(
        "tree_id".to_string(),
        tree.map_or(JsonValue::Null, |t| json!(t)),
    );
    unknown.insert("state".to_string(), json!("unknown"));
    unknown.insert("hint".to_string(), json!("brigade work verify ci"));

    let record = head.and_then(|h| read_json_dict(&record_path(&resolved, h, DEFAULT_CHECK_NAME)));
    let Some(mut record) = record else {
        return unknown;
    };
    let valid_state = record
        .get("state")
        .and_then(JsonValue::as_str)
        .is_some_and(|s| matches!(s, "passed" | "failed" | "pending" | "unknown"));
    let matches_identity = record.get("schema").and_then(JsonValue::as_str) == Some(SCHEMA)
        && record.get("check_name").and_then(JsonValue::as_str) == Some(DEFAULT_CHECK_NAME)
        && record.get("head_sha").and_then(JsonValue::as_str) == head
        && record.get("tree_id").and_then(JsonValue::as_str) == tree
        && valid_state;
    if !matches_identity {
        return unknown;
    }

    let state = match (head, tree) {
        (Some(h), Some(t)) => tree_state(&resolved, h, t),
        _ => "unreadable",
    };
    match state {
        "clean" => record,
        "dirty" => {
            if record.get("state").and_then(JsonValue::as_str) == Some("failed") {
                record.insert(
                    "reason".to_string(),
                    json!("Local changes are not covered by this failed CI result."),
                );
                record
            } else {
                unknown.insert(
                    "reason".to_string(),
                    json!("The working tree differs from HEAD, so the saved CI result does not cover it."),
                );
                unknown
            }
        }
        "dirty_outside_target" => {
            unknown.insert(
                "reason".to_string(),
                json!("The working tree differs from HEAD outside --target, so the saved CI result does not cover it."),
            );
            unknown
        }
        _ => {
            unknown.insert(
                "reason".to_string(),
                json!("The working tree state could not be read from git."),
            );
            unknown
        }
    }
}

/// Format a one-line CI summary matching `verify_ci.closeout_summary(evidence)`.
pub fn closeout_summary(evidence: &JsonMap<String, JsonValue>) -> String {
    let state = evidence
        .get("state")
        .and_then(JsonValue::as_str)
        .unwrap_or("unknown");
    let mut summary = format!("CI on HEAD: {state}");
    if let Some(check_name) = evidence
        .get("check_name")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
    {
        let head = evidence
            .get("head_sha")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        let short_head: String = head.chars().take(12).collect();
        summary.push_str(&format!(" ({check_name}, {short_head}"));
        if let Some(fetched) = evidence
            .get("fetched_at")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        {
            summary.push_str(&format!(", fetched {fetched})"));
        } else {
            summary.push(')');
        }
    }
    for key in ["reason", "hint"] {
        if let Some(detail) = evidence
            .get(key)
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
        {
            summary = format!("{}. {detail}", summary.trim_end_matches('.'));
        }
    }
    summary
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_github_remotes_like_python() {
        assert_eq!(
            parse_github_repository("https://github.com/example-org/example-repo.git"),
            Some("example-org/example-repo".to_string())
        );
        assert_eq!(
            parse_github_repository(concat!("git@", "github.com:example-org/example-repo.git")),
            Some("example-org/example-repo".to_string())
        );
        assert_eq!(
            parse_github_repository(concat!(
                "ssh://git@",
                "github.com/example-org/example-repo.git"
            )),
            Some("example-org/example-repo".to_string())
        );
        assert_eq!(
            parse_github_repository("git://github.com/example-org/example-repo/"),
            Some("example-org/example-repo".to_string())
        );
        assert_eq!(
            parse_github_repository("https://example.invalid/example-org/example-repo.git"),
            None
        );
        assert_eq!(
            parse_github_repository("https://github.com/example-org/.."),
            None
        );
        assert_eq!(
            parse_github_repository("https://github.com/example-org/."),
            None
        );
        assert_eq!(
            parse_github_repository("https://github.com/example-org/repo/extra"),
            None
        );
    }

    #[test]
    fn closeout_summary_matches_python_format() {
        let mut ev = JsonMap::new();
        ev.insert("state".into(), json!("passed"));
        ev.insert("check_name".into(), json!("ci-gate"));
        ev.insert("head_sha".into(), json!("abcdef1234567890"));
        ev.insert("fetched_at".into(), json!("2026-12-21T00:00:00+00:00"));
        assert_eq!(
            closeout_summary(&ev),
            "CI on HEAD: passed (ci-gate, abcdef123456, fetched 2026-12-21T00:00:00+00:00)"
        );

        let mut unk = JsonMap::new();
        unk.insert("state".into(), json!("unknown"));
        unk.insert(
            "reason".into(),
            json!("The working tree differs from HEAD."),
        );
        unk.insert("hint".into(), json!("brigade work verify ci"));
        assert_eq!(
            closeout_summary(&unk),
            "CI on HEAD: unknown. The working tree differs from HEAD. brigade work verify ci"
        );
    }
}
