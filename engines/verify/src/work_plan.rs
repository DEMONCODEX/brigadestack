//! Required-test planning for the work-verify cutover.
//!
//! This is the Rust authority for `brigade work verify required`: it resolves
//! the base, reads `verify/required-tests.json` from that base, materializes
//! the base-pinned planner and the head snapshot, runs the planner with a
//! restricted environment, validates its output against the head tree, and
//! writes the same `brigade.verify_required.v1` record the Python planner
//! wrote. The Python command is a thin caller that only prints the payload.
//!
//! Fail-closed: every malformed input, missing planner file, planner error,
//! invalid selected path, or timeout becomes an error payload with
//! `local_requirement: "ci"`; nothing is selected by default.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, ExitStatus, Stdio};
use std::thread;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use serde::{Deserialize, Serialize};
use serde_json::Value;

use crate::sha256::sha256_hex;

pub const CONFIG_PATH: &str = "verify/required-tests.json";
pub const CONFIG_SCHEMA: &str = "brigade.verify_required_config.v1";
pub const PLAN_SCHEMA: &str = "brigade.verify_required.v1";
pub const PLANNER_TIMEOUT_SECS: u64 = 60;

const PLANNER_PREFIX: &str = "{planner_dir}/";
const PLANNER_TOKENS: [&str; 7] = [
    "{base}",
    "{head}",
    "{output}",
    "{planner_dir}",
    "{repo}",
    "{python}",
    "{head_dir}",
];
const PLANNER_ENV: [&str; 9] = [
    "PATH",
    "HOME",
    "USERPROFILE",
    "LANG",
    "LC_ALL",
    "LC_CTYPE",
    "TMPDIR",
    "TEMP",
    "TMP",
];
const WINDOWS_PLANNER_ENV: [&str; 5] =
    ["SYSTEMROOT", "WINDIR", "COMSPEC", "PATHEXT", "SYSTEMDRIVE"];
/// Paths excluded from the worktree tree fingerprint (generated evidence).
pub const TREE_FINGERPRINT_EVIDENCE_PATHS: [&str; 8] = [
    ".brigade/work/verify-runs",
    ".brigade/proof",
    ".brigade/work/verify-required",
    ".brigade/work/evidence-import-state.json",
    ".brigade/work/evidence-import-state.lock",
    "memory/outcome/records.jsonl",
    "memory/outcome/.records.lock",
    ".brigade/work/miseledger-export-cursor.json",
];
const TREE_FINGERPRINT_EVIDENCE_GLOB: &str = ":(glob).brigade/work/miseledger-export-*.jsonl";

/// Options for one required-test plan.
#[derive(Debug, Clone)]
pub struct RequiredPlanOptions {
    pub root: PathBuf,
    /// Plan against the live working tree (snapshot) instead of HEAD.
    pub worktree: bool,
    /// Optional explicit commit/tree-ish overrides (tests and callers that
    /// already resolved them); `None` resolves HEAD and the trusted base.
    pub base: Option<String>,
    pub head: Option<String>,
    /// Overall deadline for planning; `None` keeps the per-command 30 s/60 s
    /// caps without a total budget (the non-worktree path).
    pub deadline_secs: Option<u64>,
    /// Write the `.brigade/work/verify-required/` record file.
    pub write_record: bool,
}

impl RequiredPlanOptions {
    pub fn new(root: impl Into<PathBuf>) -> Self {
        Self {
            root: root.into(),
            worktree: false,
            base: None,
            head: None,
            deadline_secs: None,
            write_record: true,
        }
    }
}

/// The plan payload, byte-for-byte compatible with the Python JSON shape.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct RequiredPlanPayload {
    pub schema: String,
    pub base: Option<String>,
    pub base_source: Option<String>,
    pub base_trusted: bool,
    pub head_sha: Option<String>,
    pub tree_id: Option<String>,
    pub covers_worktree: bool,
    pub planned_at: String,
    pub record_path: Option<String>,
    pub mode: String,
    pub local_requirement: String,
    pub tests: Vec<String>,
    pub run_argv: Vec<String>,
    pub reasons: Vec<Value>,
    pub planner_digest: Option<String>,
    pub reason: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub test_files_total: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub planner_reported_digest: Option<String>,
}

impl RequiredPlanPayload {
    /// Process exit code for this plan, matching the Python command:
    /// 0 for selective/full, 1 for error, 3 for unconfigured.
    pub fn exit_code(&self) -> i32 {
        match self.mode.as_str() {
            "error" => 1,
            "unconfigured" => 3,
            _ => 0,
        }
    }
}

/// One planner result before it is wrapped in the record payload.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct PlanFields {
    pub mode: String,
    pub tests: Vec<String>,
    pub run_argv: Vec<String>,
    pub planner_digest: Option<String>,
    pub local_requirement: String,
    pub reason: Option<String>,
    pub reasons: Vec<Value>,
    pub test_files_total: Option<u64>,
    pub planner_reported_digest: Option<String>,
}

impl PlanFields {
    fn failure(reason: impl Into<String>) -> Self {
        Self {
            mode: "error".into(),
            local_requirement: "ci".into(),
            reason: Some(reason.into()),
            ..Self::default()
        }
    }

    fn unconfigured(reason: impl Into<String>) -> Self {
        Self {
            mode: "unconfigured".into(),
            local_requirement: "unknown".into(),
            reason: Some(reason.into()),
            ..Self::default()
        }
    }
}

/// One parsed `verify/required-tests.json`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RequiredConfig {
    pub planner_files: Vec<String>,
    pub planner_argv: Vec<String>,
    pub run_argv: Vec<String>,
    pub mode_key: String,
    pub selected_key: String,
    pub digest_key: Option<String>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct TreeEntry {
    pub(crate) mode: Vec<u8>,
    pub(crate) oid: Vec<u8>,
}

pub(crate) type TreeEntries = BTreeMap<String, TreeEntry>;

pub(crate) struct Git<'a> {
    root: &'a Path,
    env: BTreeMap<String, String>,
    deadline: Option<Instant>,
}

impl<'a> Git<'a> {
    pub(crate) fn new(
        root: &'a Path,
        env: BTreeMap<String, String>,
        deadline: Option<Instant>,
    ) -> Self {
        Self {
            root,
            env,
            deadline,
        }
    }

    fn command(&self) -> Command {
        let mut command = self.plain_command();
        command
            .arg("--no-replace-objects")
            .arg("--literal-pathspecs");
        command
    }

    /// Git without pathspec-literal or replace-object overrides, matching
    /// the Python tree fingerprint (which relies on `:(glob)` magic).
    fn plain_command(&self) -> Command {
        let mut command = Command::new("git");
        command
            .current_dir(self.root)
            .stdin(Stdio::null())
            .env_clear()
            .envs(&self.env);
        command
    }

    fn run_plain(&self, args: &[&str]) -> Result<Vec<u8>> {
        let mut command = self.plain_command();
        command.args(args);
        let timeout = remaining(self.deadline, 30)?;
        let (status, stdout, stderr) = run_with_timeout(command, timeout, None)
            .with_context(|| format!("running git {}", args.first().copied().unwrap_or("")))?;
        if !status.success() {
            bail!(
                "git {} failed (exit {:?}): {}",
                args.first().copied().unwrap_or(""),
                status.code(),
                String::from_utf8_lossy(&stderr).trim()
            );
        }
        Ok(stdout)
    }

    pub(crate) fn run_output(&self, args: &[&str]) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
        let mut command = self.command();
        command.args(args);
        let timeout = remaining(self.deadline, 30)?;
        run_with_timeout(command, timeout, None)
            .with_context(|| format!("running git {}", args.first().copied().unwrap_or("")))
    }

    pub(crate) fn run(&self, args: &[&str]) -> Result<Vec<u8>> {
        let (status, stdout, stderr) = self.run_output(args)?;
        if !status.success() {
            let detail = String::from_utf8_lossy(&stderr);
            bail!(
                "git {} failed (exit {:?}){}",
                args.first().copied().unwrap_or(""),
                status.code(),
                if detail.trim().is_empty() {
                    String::new()
                } else {
                    format!(": {}", detail.trim())
                }
            );
        }
        Ok(stdout)
    }

    pub(crate) fn run_with_input(&self, args: &[&str], input: Vec<u8>) -> Result<Vec<u8>> {
        let mut command = self.command();
        command.args(args);
        let timeout = remaining(self.deadline, 30)?;
        let (status, stdout, stderr) = run_with_timeout(command, timeout, Some(input))
            .with_context(|| format!("running git {}", args.first().copied().unwrap_or("")))?;
        if !status.success() {
            bail!(
                "git {} failed (exit {:?}): {}",
                args.first().copied().unwrap_or(""),
                status.code(),
                String::from_utf8_lossy(&stderr).trim()
            );
        }
        Ok(stdout)
    }
}

/// Restricted environment for the planner and its Git commands.
pub fn planner_env() -> BTreeMap<String, String> {
    let mut out = BTreeMap::new();
    for (key, value) in std::env::vars_os() {
        let key = key.to_string_lossy();
        let allowed = if cfg!(windows) {
            PLANNER_ENV
                .iter()
                .chain(WINDOWS_PLANNER_ENV.iter())
                .any(|name| name.eq_ignore_ascii_case(&key))
        } else {
            PLANNER_ENV.contains(&key.as_ref())
        };
        if allowed {
            let key = if cfg!(windows) {
                key.to_ascii_uppercase()
            } else {
                key.into_owned()
            };
            out.insert(key, value.to_string_lossy().into_owned());
        }
    }
    out
}

fn remaining(deadline: Option<Instant>, limit: u64) -> Result<Duration> {
    let remaining = match deadline {
        None => Duration::from_secs(limit),
        Some(deadline) => {
            let left = deadline.saturating_duration_since(Instant::now());
            left.min(Duration::from_secs(limit))
        }
    };
    if remaining.is_zero() {
        bail!("required-test planning timed out");
    }
    Ok(remaining)
}

/// Run a command with a timeout, capturing bounded-by-the-OS output.
///
/// Reader threads drain both pipes so a large `cat-file --batch` response
/// cannot deadlock on the pipe buffer while the parent waits.
fn run_with_timeout(
    mut command: Command,
    timeout: Duration,
    input: Option<Vec<u8>>,
) -> Result<(ExitStatus, Vec<u8>, Vec<u8>)> {
    command
        .stdin(if input.is_some() {
            Stdio::piped()
        } else {
            Stdio::null()
        })
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = command.spawn().context("spawning command")?;
    let stdin = child.stdin.take();
    let writer = match (stdin, input) {
        (Some(mut stdin), Some(data)) => Some(thread::spawn(move || {
            let _ = stdin.write_all(&data);
        })),
        _ => None,
    };
    let stdout = child.stdout.take();
    let stderr = child.stderr.take();
    let stdout_reader = stdout.map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let stderr_reader = stderr.map(|mut pipe| {
        thread::spawn(move || {
            let mut buf = Vec::new();
            let _ = pipe.read_to_end(&mut buf);
            buf
        })
    });
    let started = Instant::now();
    let status = loop {
        match child.try_wait() {
            Ok(Some(status)) => break status,
            Ok(None) => {
                if started.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    if let Some(writer) = writer {
                        let _ = writer.join();
                    }
                    for reader in [stdout_reader, stderr_reader].into_iter().flatten() {
                        let _ = reader.join();
                    }
                    bail!("command timed out after {}s", timeout.as_secs());
                }
                thread::sleep(Duration::from_millis(5));
            }
            Err(err) => {
                let _ = child.kill();
                let _ = child.wait();
                return Err(err).context("waiting for command");
            }
        }
    };
    if let Some(writer) = writer {
        let _ = writer.join();
    }
    let stdout = stdout_reader
        .and_then(|reader| reader.join().ok())
        .unwrap_or_default();
    let stderr = stderr_reader
        .and_then(|reader| reader.join().ok())
        .unwrap_or_default();
    Ok((status, stdout, stderr))
}

fn commit_id(raw: &[u8]) -> Result<String> {
    let value = String::from_utf8_lossy(raw).trim().to_string();
    if !is_object_id(&value) {
        bail!("Git did not return an object ID");
    }
    Ok(value)
}

fn is_object_id(value: &str) -> bool {
    matches!(value.len(), 40 | 64) && value.bytes().all(|b| b.is_ascii_hexdigit())
}

pub(crate) fn tree_entries(
    git: &Git<'_>,
    commit: &str,
    path: Option<&str>,
    include_trees: bool,
) -> Result<TreeEntries> {
    let mut args: Vec<&str> = vec!["ls-tree", "-z", "--full-tree", commit];
    if path.is_none() {
        args.push("-r");
        if include_trees {
            args.push("-t");
        }
    }
    if let Some(path) = path {
        args.push("--");
        args.push(path);
    }
    let raw = git.run(&args)?;
    let mut entries = TreeEntries::new();
    for entry in raw.split(|b| *b == 0) {
        if entry.is_empty() {
            continue;
        }
        let Some(tab) = entry.iter().position(|b| *b == b'\t') else {
            bail!("git ls-tree returned a malformed entry");
        };
        let attrs = &entry[..tab];
        let name = String::from_utf8_lossy(&entry[tab + 1..]).into_owned();
        let mut fields = attrs.split(|b| *b == b' ');
        let (Some(mode), Some(kind), Some(oid)) = (fields.next(), fields.next(), fields.next())
        else {
            bail!("git ls-tree returned a malformed entry");
        };
        entries.insert(
            name,
            TreeEntry {
                mode: if kind == b"blob" {
                    mode.to_vec()
                } else {
                    Vec::new()
                },
                oid: oid.to_vec(),
            },
        );
    }
    Ok(entries)
}

pub(crate) fn regular_mode(mode: &[u8]) -> bool {
    mode == b"100644" || mode == b"100755"
}

fn read_blob(git: &Git<'_>, entry: &TreeEntry, path: &str) -> Result<Vec<u8>> {
    if !regular_mode(&entry.mode) {
        bail!("{path} is not a regular file");
    }
    let oid = commit_id(&entry.oid)?;
    git.run(&["cat-file", "blob", &oid])
}

/// Repository-relative path shape accepted by planner materialization.
pub fn is_repo_path(path: &str) -> bool {
    !path.starts_with('-')
        && !path.contains(['\\', ':', '\0', '\r', '\n'])
        && path.split('/').all(|part| !matches!(part, "" | "." | ".."))
}

fn is_windows_reserved(part: &str) -> bool {
    let base = part.split('.').next().unwrap_or(part).to_ascii_uppercase();
    matches!(base.as_str(), "CON" | "PRN" | "AUX" | "NUL")
        || (base.len() == 4
            && (base.starts_with("COM") || base.starts_with("LPT"))
            && matches!(base.as_bytes()[3], b'1'..=b'9'))
}

fn materialize_file(directory: &Path, name: &str, blob: &[u8]) -> Result<PathBuf> {
    let parts: Vec<&str> = name.split('/').collect();
    if !is_repo_path(name)
        || parts.iter().any(|part| part.eq_ignore_ascii_case(".git"))
        || (cfg!(windows)
            && parts.iter().any(|part| {
                part.ends_with(' ') || part.ends_with('.') || is_windows_reserved(part)
            }))
    {
        bail!("cannot materialize repository path {name:?}");
    }
    let path = directory.join(name);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).with_context(|| format!("creating {}", parent.display()))?;
    }
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .with_context(|| format!("materializing {}", path.display()))?;
    file.write_all(blob)
        .with_context(|| format!("writing {}", path.display()))?;
    Ok(path)
}

fn json_object(raw: &[u8], label: &str) -> Result<serde_json::Map<String, Value>> {
    let value: Value =
        serde_json::from_slice(raw).with_context(|| format!("{label} must be valid UTF-8 JSON"))?;
    match value {
        Value::Object(map) => Ok(map),
        _ => bail!("{label} must be a JSON object"),
    }
}

fn config_at(
    git: &Git<'_>,
    base: &str,
    entries: Option<&TreeEntries>,
) -> Result<Option<RequiredConfig>> {
    let owned;
    let entries = match entries {
        Some(entries) => entries,
        None => {
            owned = tree_entries(git, base, Some(CONFIG_PATH), false)?;
            &owned
        }
    };
    let Some(entry) = entries.get(CONFIG_PATH) else {
        return Ok(None);
    };
    let config = json_object(
        &read_blob(git, entry, CONFIG_PATH)?,
        "required-tests config",
    )?;
    if config.get("schema").and_then(Value::as_str) != Some(CONFIG_SCHEMA) {
        bail!("required-tests config has an unsupported schema");
    }
    let string_array = |key: &str| -> Result<Vec<String>> {
        let items = config.get(key).and_then(Value::as_array).with_context(|| {
            format!("required-tests config {key} must be a non-empty string array")
        })?;
        let out: Vec<String> = items
            .iter()
            .map(|item| {
                item.as_str()
                    .filter(|value| !value.is_empty())
                    .map(str::to_string)
                    .with_context(|| {
                        format!("required-tests config {key} must be a non-empty string array")
                    })
            })
            .collect::<Result<_>>()?;
        if out.is_empty() {
            bail!("required-tests config {key} must be a non-empty string array");
        }
        Ok(out)
    };
    let planner_files = string_array("planner_files")?;
    let unique: BTreeSet<&String> = planner_files.iter().collect();
    if planner_files.iter().any(|path| !is_repo_path(path)) || unique.len() != planner_files.len() {
        bail!("planner_files must list distinct repository-relative paths");
    }
    let planner_argv = string_array("planner_argv")?;
    for item in &planner_argv {
        if PLANNER_TOKENS.contains(&item.as_str()) {
            continue;
        }
        let suffix = item.strip_prefix(PLANNER_PREFIX).unwrap_or(item);
        if suffix.contains('{') || suffix.contains('}') || (suffix != item && !is_repo_path(suffix))
        {
            bail!(
                "planner placeholders must be whole argv elements or start with {{planner_dir}}/"
            );
        }
    }
    let run_argv = string_array("run_argv")?;
    if run_argv
        .iter()
        .filter(|item| item.as_str() == "{tests}")
        .count()
        != 1
        || run_argv
            .iter()
            .any(|item| (item.contains('{') || item.contains('}')) && item != "{tests}")
    {
        bail!("run_argv must contain one whole {{tests}} element");
    }
    let string_field = |key: &str| -> Result<String> {
        config
            .get(key)
            .and_then(Value::as_str)
            .filter(|value| !value.is_empty())
            .map(str::to_string)
            .with_context(|| format!("required-tests config {key} must be a string"))
    };
    let mode_key = string_field("mode_key")?;
    let selected_key = string_field("selected_key")?;
    let digest_key = match config.get("digest_key") {
        None => None,
        Some(value) => Some(
            value
                .as_str()
                .filter(|value| !value.is_empty())
                .map(str::to_string)
                .context("required-tests config digest_key must be a string")?,
        ),
    };
    Ok(Some(RequiredConfig {
        planner_files,
        planner_argv,
        run_argv,
        mode_key,
        selected_key,
        digest_key,
    }))
}

fn copy_planner(git: &Git<'_>, base: &str, files: &[String], directory: &Path) -> Result<String> {
    let mut digest = Vec::new();
    let mut sorted: Vec<&String> = files.iter().collect();
    sorted.sort();
    for name in sorted {
        let entries = tree_entries(git, base, Some(name), false)?;
        let Some(entry) = entries.get(name) else {
            bail!("planner file is missing at the base: {name}");
        };
        let blob = read_blob(git, entry, name)?;
        let path = materialize_file(directory, name, &blob)?;
        if entry.mode == b"100755" && !cfg!(windows) {
            set_executable(&path)?;
        }
        digest.extend_from_slice(name.as_bytes());
        digest.push(0);
        digest.extend_from_slice(blob.len().to_string().as_bytes());
        digest.push(0);
        digest.extend_from_slice(&blob);
    }
    Ok(sha256_hex(&digest))
}

fn set_executable(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mut permissions = fs::metadata(path)?.permissions();
        permissions.set_mode(0o700);
        fs::set_permissions(path, permissions)?;
    }
    #[cfg(not(unix))]
    {
        let _ = path;
    }
    Ok(())
}

fn copy_head(
    git: &Git<'_>,
    entries: &TreeEntries,
    directory: &Path,
    snapshot: bool,
    planner: Option<(&Path, &TreeEntries)>,
) -> Result<Option<String>> {
    // Group head paths by object id, preserving ls-tree order.
    let mut by_oid: Vec<(Vec<u8>, Vec<String>)> = Vec::new();
    let mut index: BTreeMap<Vec<u8>, usize> = BTreeMap::new();
    for (name, entry) in entries {
        if !regular_mode(&entry.mode) {
            if snapshot {
                continue;
            }
            bail!("HEAD snapshot entry is not a regular file: {name:?}");
        }
        let oid = commit_id(&entry.oid)?.into_bytes();
        match index.get(&oid) {
            Some(position) => by_oid[*position].1.push(name.clone()),
            None => {
                index.insert(oid.clone(), by_oid.len());
                by_oid.push((oid, vec![name.clone()]));
            }
        }
    }
    let planner_inputs: Vec<(String, Vec<u8>, Vec<u8>)> = match planner {
        Some((_, planner_entries)) => planner_entries
            .iter()
            .map(|(name, entry)| {
                Ok((
                    name.clone(),
                    entry.mode.clone(),
                    commit_id(&entry.oid)?.into_bytes(),
                ))
            })
            .collect::<Result<_>>()?,
        None => Vec::new(),
    };
    let mut request = Vec::new();
    for (_, _, oid) in &planner_inputs {
        request.extend_from_slice(oid);
        request.push(b'\n');
    }
    for (oid, _) in &by_oid {
        request.extend_from_slice(oid);
        request.push(b'\n');
    }
    let output = if request.is_empty() {
        Vec::new()
    } else {
        git.run_with_input(&["cat-file", "--batch"], request)?
    };

    // Parse the batch stream in request order.
    let mut cursor = 0usize;
    let mut read_blob_at = |expected: &[u8]| -> Result<Vec<u8>> {
        let newline = output[cursor..]
            .iter()
            .position(|b| *b == b'\n')
            .map(|position| cursor + position)
            .context("HEAD snapshot blob is unreadable")?;
        let header = &output[cursor..newline];
        let fields: Vec<&[u8]> = header.split(|b| *b == b' ').collect();
        if fields.len() != 3 || fields[0] != expected || fields[1] != b"blob" {
            bail!("HEAD snapshot blob is unreadable");
        }
        let size: usize = std::str::from_utf8(fields[2])?.parse()?;
        let start = newline + 1;
        let end = start + size;
        if output.len() < end + 1 || output[end] != b'\n' {
            bail!("HEAD snapshot blob is incomplete");
        }
        let data = output[start..end].to_vec();
        cursor = end + 1;
        Ok(data)
    };

    let mut digest = Vec::new();
    let planner_dir = planner.map(|(dir, _)| dir);
    for (name, mode, oid) in &planner_inputs {
        let data = read_blob_at(oid)?;
        let dir = planner_dir.context("planner directory is required")?;
        let path = materialize_file(dir, name, &data)?;
        if mode == b"100755" && !cfg!(windows) {
            set_executable(&path)?;
        }
        digest.extend_from_slice(name.as_bytes());
        digest.push(0);
        digest.extend_from_slice(data.len().to_string().as_bytes());
        digest.push(0);
        digest.extend_from_slice(&data);
    }
    for (oid, paths) in &by_oid {
        let data = read_blob_at(oid)?;
        for name in paths {
            let path = materialize_file(directory, name, &data)?;
            if snapshot && entries[name].mode == b"100755" && !cfg!(windows) {
                set_executable(&path)?;
            }
        }
    }
    Ok(planner.map(|_| sha256_hex(&digest)))
}

/// Run the planner with discarded output. Its process group is killed on
/// timeout and after exit, so no descendant outlives it and no reader thread
/// can block the plan on an inherited pipe.
fn run_planner_process(mut command: Command, timeout: Duration) -> Result<ExitStatus> {
    command
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::null());
    let mut child = command.spawn().context("spawning required-test planner")?;
    let pid = child.id();
    let started = Instant::now();
    loop {
        #[cfg(target_os = "linux")]
        let exited = match crate::gate::child_has_exited_without_reaping(pid) {
            Ok(exited) => exited,
            Err(err) => {
                crate::gate::kill_process_group(pid);
                let _ = child.kill();
                let _ = child.wait();
                return Err(err).context("waiting for required-test planner");
            }
        };
        #[cfg(not(target_os = "linux"))]
        let exited = match child.try_wait() {
            Ok(Some(_)) => true,
            Ok(None) => false,
            Err(err) => {
                crate::gate::kill_process_group(pid);
                let _ = child.kill();
                let _ = child.wait();
                return Err(err).context("waiting for required-test planner");
            }
        };
        if exited {
            // Supervise the group even on a clean exit: a planner must not
            // leave background children behind.
            crate::gate::kill_process_group(pid);
            return child.wait().context("reaping required-test planner");
        }
        if started.elapsed() >= timeout {
            crate::gate::kill_process_group(pid);
            let _ = child.kill();
            let _ = child.wait();
            bail!("planner timed out");
        }
        thread::sleep(Duration::from_millis(5));
    }
}

#[allow(clippy::too_many_arguments)]
fn run_planner(
    root: &Path,
    base: &str,
    head: &str,
    config: &RequiredConfig,
    entries: &TreeEntries,
    snapshot: bool,
    deadline: Option<Instant>,
    base_entries: Option<&TreeEntries>,
    git_dir: Option<String>,
) -> Result<(serde_json::Map<String, Value>, String)> {
    let temp = tempfile::tempdir().context("creating required planner directory")?;
    let scratch = fs::canonicalize(temp.path())?;
    let directory = scratch.join("planner");
    let output = scratch.join("plan.json");
    let env = planner_env();
    let git = Git::new(root, env.clone(), deadline);
    let mut digest = match base_entries {
        None => Some(copy_planner(&git, base, &config.planner_files, &directory)?),
        Some(_) => None,
    };
    let mut replacements: BTreeMap<&str, String> = BTreeMap::from([
        ("{base}", base.to_string()),
        ("{head}", head.to_string()),
        ("{output}", output.to_string_lossy().into_owned()),
        ("{planner_dir}", directory.to_string_lossy().into_owned()),
        ("{repo}", root.to_string_lossy().into_owned()),
        ("{python}", python_executable()),
    ]);
    let mut env = env;
    let mut git_dir = git_dir;
    if snapshot
        || config
            .planner_argv
            .iter()
            .any(|token| token == "{head_dir}")
    {
        let head_dir = scratch.join("head");
        fs::create_dir(&head_dir)?;
        match base_entries {
            None => {
                copy_head(&git, entries, &head_dir, snapshot, None)?;
            }
            Some(base_entries) => {
                let mut planner_entries = TreeEntries::new();
                let mut files: Vec<&String> = config.planner_files.iter().collect();
                files.sort();
                for name in files {
                    let Some(entry) = base_entries.get(name) else {
                        bail!("planner file is missing at the base: {name}");
                    };
                    if !regular_mode(&entry.mode) {
                        bail!("{name} is not a regular file");
                    }
                    planner_entries.insert(name.clone(), entry.clone());
                }
                match copy_head(
                    &git,
                    entries,
                    &head_dir,
                    true,
                    Some((&directory, &planner_entries)),
                ) {
                    Ok(value) => digest = value,
                    Err(_) => {
                        // Replay exceptional cases in the original order so the
                        // receipt keeps the existing planner-versus-HEAD diagnosis.
                        if directory.exists() {
                            fs::remove_dir_all(&directory)?;
                        }
                        fs::remove_dir_all(&head_dir)?;
                        fs::create_dir(&head_dir)?;
                        digest = Some(copy_planner(&git, base, &config.planner_files, &directory)?);
                        copy_head(&git, entries, &head_dir, true, None)?;
                    }
                }
            }
        }
        if git_dir.is_none() {
            let raw = git.run(&["rev-parse", "--absolute-git-dir"])?;
            let value = String::from_utf8_lossy(&raw)
                .trim_end_matches(['\n', '\r'])
                .to_string();
            if !Path::new(&value).is_absolute() {
                bail!(
                    "required-test snapshot planning needs Git 2.13 or newer (--absolute-git-dir)"
                );
            }
            git_dir = Some(value);
        }
        env.insert("GIT_DIR".into(), git_dir.unwrap_or_default());
        env.insert(
            "GIT_WORK_TREE".into(),
            head_dir.to_string_lossy().into_owned(),
        );
        env.insert("GIT_NO_REPLACE_OBJECTS".into(), "1".into());
        replacements.insert("{head_dir}", head_dir.to_string_lossy().into_owned());
        if snapshot {
            replacements.insert("{repo}", head_dir.to_string_lossy().into_owned());
        }
    }
    let mut argv: Vec<String> = config
        .planner_argv
        .iter()
        .map(|item| match item.strip_prefix(PLANNER_PREFIX) {
            Some(rest) => directory.join(rest).to_string_lossy().into_owned(),
            None => replacements
                .get(item.as_str())
                .cloned()
                .unwrap_or_else(|| item.clone()),
        })
        .collect();
    if config.planner_argv.first().map(String::as_str) == Some("{python}") {
        // Keep imports beside the copied script while ignoring PYTHONPATH and site startup code.
        argv.insert(1, "-E".into());
        argv.insert(2, "-S".into());
    }
    let mut command = Command::new(&argv[0]);
    command
        .args(&argv[1..])
        .current_dir(&directory)
        .env_clear()
        .envs(&env);
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        command.process_group(0);
    }
    let timeout = remaining(deadline, PLANNER_TIMEOUT_SECS)?;
    let status = run_planner_process(command, timeout)?;
    if !status.success() {
        bail!(
            "planner exited with status {:?}",
            status.code().unwrap_or(-1)
        );
    }
    let raw = fs::read(&output).with_context(|| format!("reading {}", output.display()))?;
    let plan = json_object(&raw, "planner output")?;
    let digest = digest.context("planner digest was not computed")?;
    Ok((plan, digest))
}

fn python_executable() -> String {
    std::env::var("PYTHON").unwrap_or_else(|_| {
        if cfg!(windows) {
            "python".to_string()
        } else {
            "python3".to_string()
        }
    })
}

fn run_argv(template: &[String], tests: &[String]) -> Vec<String> {
    let at = template
        .iter()
        .position(|item| item == "{tests}")
        .unwrap_or(0);
    let paths: Vec<String> = tests
        .iter()
        .map(|name| {
            if name.starts_with('@') {
                format!("./{name}")
            } else {
                name.clone()
            }
        })
        .collect();
    let mut out = Vec::new();
    out.extend(template[..at].iter().cloned());
    out.extend(paths);
    out.extend(template[at + 1..].iter().cloned());
    out
}

fn plan_fields(
    plan: &serde_json::Map<String, Value>,
    config: &RequiredConfig,
    entries: &TreeEntries,
    digest: &str,
) -> Result<PlanFields> {
    let mode = plan
        .get(&config.mode_key)
        .and_then(Value::as_str)
        .context("planner output mode must be selective or full")?;
    if !matches!(mode, "selective" | "full") {
        bail!("planner output mode must be selective or full");
    }
    let selected_value = plan
        .get(&config.selected_key)
        .context("planner output selected value must name test files")?;
    let selected: Vec<String> = match selected_value {
        Value::Array(items) => items
            .iter()
            .map(|item| {
                item.as_str()
                    .map(str::to_string)
                    .context("planner output selected value must name test files")
            })
            .collect::<Result<_>>()?,
        Value::Object(map) => map.keys().cloned().collect(),
        _ => bail!("planner output selected value must name test files"),
    };
    if mode == "selective" && selected.is_empty() {
        bail!("selective plan selected no tests");
    }
    for name in &selected {
        if !is_repo_path(name) {
            bail!("invalid repository-relative test path: {name:?}");
        }
        let Some(entry) = entries.get(name) else {
            bail!("selected test is missing at HEAD: {name:?}");
        };
        if !regular_mode(&entry.mode) {
            bail!("selected test is not a regular file at HEAD: {name:?}");
        }
    }
    let selective = mode == "selective";
    let reasons: Vec<Value> = if selective {
        Vec::new()
    } else {
        match plan.get("full_triggers") {
            None => Vec::new(),
            Some(Value::Array(items)) => items.clone(),
            Some(_) => bail!("planner output full_triggers must be a list"),
        }
    };
    let tests: Vec<String> = if selective {
        let unique: BTreeSet<String> = selected.into_iter().collect();
        unique.into_iter().collect()
    } else {
        Vec::new()
    };
    let planner_reported_digest = config
        .digest_key
        .as_ref()
        .and_then(|key| plan.get(key))
        .and_then(Value::as_str)
        .map(str::to_string);
    Ok(PlanFields {
        mode: mode.to_string(),
        run_argv: if selective {
            run_argv(&config.run_argv, &tests)
        } else {
            Vec::new()
        },
        tests,
        planner_digest: Some(digest.to_string()),
        local_requirement: if selective { "tests" } else { "ci" }.into(),
        reason: Some(
            if selective {
                "planner selected repository test files"
            } else {
                "planner requires CI"
            }
            .into(),
        ),
        reasons,
        test_files_total: None,
        planner_reported_digest,
    })
}

fn plan_at(
    root: &Path,
    base: &str,
    head: &str,
    snapshot: bool,
    deadline: Option<Instant>,
    git_dir: Option<String>,
) -> Result<(PlanFields, Option<RequiredConfig>, TreeEntries)> {
    let env = planner_env();
    let git = Git::new(root, env, deadline);
    let base_entries = if snapshot {
        Some(tree_entries(&git, base, None, true)?)
    } else {
        None
    };
    let config = config_at(&git, base, base_entries.as_ref())?;
    let Some(config) = config else {
        return Ok((
            PlanFields::unconfigured(format!("{CONFIG_PATH} does not exist at the base commit")),
            None,
            TreeEntries::new(),
        ));
    };
    let entries = tree_entries(&git, head, None, false)?;
    let (plan, digest) = run_planner(
        root,
        base,
        head,
        &config,
        &entries,
        snapshot,
        deadline,
        base_entries.as_ref(),
        git_dir,
    )?;
    if snapshot {
        if let Some(detail) = plan.get("error") {
            let reason = detail
                .as_str()
                .map(|text| text.split_whitespace().collect::<Vec<_>>().join(" "))
                .map(|text| text.chars().take(160).collect::<String>())
                .unwrap_or_default();
            bail!(
                "{}",
                if reason.is_empty() {
                    "planner reported an error".to_string()
                } else {
                    format!("planner reported an error ({reason})")
                }
            );
        }
    }
    let mut fields = plan_fields(&plan, &config, &entries, &digest)?;
    if snapshot {
        if let Some(total) = plan.get("test_files_total") {
            let total = total
                .as_u64()
                .context("planner output has an invalid test_files_total")?;
            if total < fields.tests.len() as u64 {
                bail!("planner output has an invalid test_files_total");
            }
            fields.test_files_total = Some(total);
        }
    }
    remaining(deadline, PLANNER_TIMEOUT_SECS)?;
    Ok((fields, Some(config), entries))
}

/// Plan from a verified tree object and the base-pinned planner.
pub(crate) fn plan_snapshot(
    root: &Path,
    base: &str,
    tree: &str,
    deadline: Option<Instant>,
    git_dir: Option<String>,
) -> Result<(PlanFields, Option<RequiredConfig>, TreeEntries)> {
    let base = commit_id(base.as_bytes())?;
    let tree = commit_id(tree.as_bytes())?;
    plan_at(root, &base, &tree, true, deadline, git_dir)
}

/// Build the working-tree tree object and HEAD commit the way the Python
/// gate did: temporary index, `read-tree HEAD`, `add -A`, reset the evidence
/// paths back to HEAD, then `write-tree`.
pub fn worktree_tree(
    root: &Path,
    env: &BTreeMap<String, String>,
    deadline: Option<Instant>,
) -> Result<(String, String)> {
    let temp = tempfile::tempdir().context("creating tree fingerprint index directory")?;
    let index = temp.path().join("index");
    let mut git_env = env.clone();
    git_env.insert(
        "GIT_INDEX_FILE".into(),
        index.to_string_lossy().into_owned(),
    );
    let git = Git::new(root, git_env, deadline);
    // Plain Git: `:(glob)` magic in the evidence pathspec must stay active.
    let head = commit_id(&git.run_plain(&["rev-parse", "HEAD"])?)?;
    git.run_plain(&["read-tree", "HEAD"])?;
    git.run_plain(&["add", "-A"])?;
    let mut args: Vec<&str> = vec!["reset", "-q", "HEAD", "--"];
    args.extend(TREE_FINGERPRINT_EVIDENCE_PATHS);
    args.push(TREE_FINGERPRINT_EVIDENCE_GLOB);
    git.run_plain(&args)?;
    let tree = commit_id(&git.run_plain(&["write-tree"])?)?;
    Ok((tree, head))
}

/// Compute the required-test plan and (optionally) write its record.
pub fn plan_required(options: &RequiredPlanOptions) -> RequiredPlanPayload {
    let deadline = options
        .deadline_secs
        .map(|secs| Instant::now() + Duration::from_secs(secs));
    let mut payload = RequiredPlanPayload {
        schema: PLAN_SCHEMA.into(),
        base: None,
        base_source: None,
        base_trusted: false,
        head_sha: None,
        tree_id: None,
        covers_worktree: false,
        planned_at: utc_now_iso_z(),
        record_path: None,
        mode: "error".into(),
        local_requirement: "ci".into(),
        tests: Vec::new(),
        run_argv: Vec::new(),
        reasons: Vec::new(),
        planner_digest: None,
        reason: None,
        test_files_total: None,
        planner_reported_digest: None,
    };
    let mut record_root: Option<PathBuf> = None;
    let result = (|| -> Result<()> {
        let target = fs::canonicalize(&options.root)
            .with_context(|| format!("resolving {}", options.root.display()))?;
        if !target.is_dir() {
            bail!("target must be an existing repository root");
        }
        record_root = Some(target.clone());
        let env = planner_env();
        let git = Git::new(&target, env.clone(), deadline);
        let root = match String::from_utf8_lossy(&git.run(&["rev-parse", "--show-toplevel"])?)
            .trim()
            .to_string()
        {
            root if root.is_empty() => bail!("target must be a Git repository root"),
            root => fs::canonicalize(root)?,
        };
        record_root = Some(root.clone());
        let head = match &options.head {
            Some(head) => commit_id(head.as_bytes())?,
            None => commit_id(&git.run(&["rev-parse", "--verify", "HEAD^{commit}"])?)?,
        };
        payload.head_sha = Some(head.clone());
        if target != root {
            bail!("target must be the repository root, not a subdirectory");
        }
        let tree = if options.worktree {
            let (tree, snapshot_head) = worktree_tree(&root, &env, deadline)?;
            if snapshot_head != head {
                bail!("could not snapshot the working tree at HEAD");
            }
            payload.covers_worktree = true;
            tree
        } else {
            let tree =
                commit_id(&git.run(&["rev-parse", "--verify", &format!("{head}^{{tree}}")])?)?;
            payload.covers_worktree = worktree_tree(&root, &env, deadline)
                .map(|(worktree, _)| worktree == tree)
                .unwrap_or(false);
            tree
        };
        payload.tree_id = Some(tree.clone());
        let (base, source) = match &options.base {
            Some(base) => (commit_id(base.as_bytes())?, "default_branch".to_string()),
            None => {
                let resolution = crate::hermetic::resolve_base(&root, None, None, &trusted_env());
                match resolution.source {
                    crate::hermetic::BaseSourceKind::MergeBase => (
                        resolution
                            .commit
                            .clone()
                            .context("default base is unresolved")?,
                        "default_branch".to_string(),
                    ),
                    crate::hermetic::BaseSourceKind::NoRemote => (
                        resolution
                            .commit
                            .clone()
                            .context("default base is unresolved")?,
                        "no_remote".to_string(),
                    ),
                    _ => bail!(
                        "{}",
                        resolution
                            .message
                            .clone()
                            .unwrap_or_else(|| "default base is unresolved".into())
                    ),
                }
            }
        };
        payload.base = Some(base.clone());
        payload.base_source = Some(source.clone());
        payload.base_trusted = source == "default_branch";
        let (fields, _config, _entries) = if options.worktree {
            plan_snapshot(&root, &base, &tree, deadline, None)?
        } else {
            plan_at(&root, &base, &head, false, None, None)?
        };
        payload.mode = fields.mode;
        payload.local_requirement = fields.local_requirement;
        payload.tests = fields.tests;
        payload.run_argv = fields.run_argv;
        payload.reasons = fields.reasons;
        payload.planner_digest = fields.planner_digest;
        if fields.reason.is_some() {
            payload.reason = fields.reason;
        }
        payload.test_files_total = fields.test_files_total;
        payload.planner_reported_digest = fields.planner_reported_digest;
        Ok(())
    })();
    if let Err(err) = result {
        let fields = PlanFields::failure(format!("{err:#}"));
        payload.mode = fields.mode;
        payload.local_requirement = fields.local_requirement;
        payload.tests = fields.tests;
        payload.run_argv = fields.run_argv;
        payload.reason = fields.reason;
    }
    if options.write_record {
        if let Some(root) = record_root {
            match record_path(
                &root,
                if options.worktree {
                    payload.tree_id.as_deref()
                } else {
                    payload.head_sha.as_deref()
                },
                payload.base.as_deref(),
                options.worktree,
            ) {
                Ok(path) => {
                    payload.record_path = Some(path.to_string_lossy().into_owned());
                    let body = serde_json::to_string_pretty(&payload)
                        .map(|mut text| {
                            text.push('\n');
                            text
                        })
                        .unwrap_or_default();
                    if let Err(err) = write_atomic(&path, &body) {
                        payload.planner_reported_digest = None;
                        let fields = PlanFields::failure(format!(
                            "cannot write verification record: {err:#}"
                        ));
                        payload.mode = fields.mode;
                        payload.local_requirement = fields.local_requirement;
                        payload.reason = fields.reason;
                        payload.record_path = None;
                    }
                }
                Err(err) => {
                    payload.planner_reported_digest = None;
                    let fields =
                        PlanFields::failure(format!("cannot write verification record: {err:#}"));
                    payload.mode = fields.mode;
                    payload.local_requirement = fields.local_requirement;
                    payload.reason = fields.reason;
                }
            }
        }
    }
    payload
}

fn trusted_env() -> BTreeMap<String, String> {
    crate::hermetic::process_env()
        .into_iter()
        .filter(|(key, _)| !key.to_ascii_uppercase().starts_with("GIT_"))
        .collect()
}

fn record_path(
    target: &Path,
    head_or_tree: Option<&str>,
    base: Option<&str>,
    worktree: bool,
) -> Result<PathBuf> {
    let suffix = if worktree { ".worktree" } else { "" };
    let head = head_or_tree.unwrap_or("unknown");
    let base = base
        .map(|base| &base[..base.len().min(12)])
        .unwrap_or("unknown");
    let path = target
        .join(".brigade")
        .join("work")
        .join("verify-required")
        .join(format!("{head}.{base}{suffix}.json"));
    let parent = path.parent().context("record path has no parent")?;
    // Walk the existing prefix instead of canonicalizing the whole parent:
    // before verify-required exists, canonicalize would simply fail open.
    let mut current = target.to_path_buf();
    for component in parent.strip_prefix(target).unwrap_or(parent).components() {
        current.push(component);
        match fs::symlink_metadata(&current) {
            Ok(metadata) if metadata.file_type().is_symlink() => {
                bail!("verification record directory resolves through a symbolic link");
            }
            Ok(_) => {}
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => break,
            Err(err) => {
                return Err(err).with_context(|| format!("reading {}", current.display()));
            }
        }
    }
    Ok(path)
}

fn write_atomic(path: &Path, body: &str) -> Result<()> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)?;
    }
    let temp = path.with_extension(format!("json.tmp-{}", std::process::id()));
    fs::write(&temp, body)?;
    fs::rename(&temp, path)?;
    Ok(())
}

/// UTC timestamp with a `Z` suffix, matching `localio.utc_now_iso_z`.
pub fn utc_now_iso_z() -> String {
    let seconds = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|duration| duration.as_secs() as i64)
        .unwrap_or(0);
    let days = seconds.div_euclid(86_400);
    let rest = seconds.rem_euclid(86_400);
    let (year, month, day) = civil_from_days(days);
    format!(
        "{year:04}-{month:02}-{day:02}T{:02}:{:02}:{:02}Z",
        rest / 3600,
        (rest % 3600) / 60,
        rest % 60
    )
}

/// Howard Hinnant's days-from-civil inverse.
fn civil_from_days(days: i64) -> (i64, u32, u32) {
    let z = days + 719_468;
    let era = if z >= 0 { z } else { z - 146_096 } / 146_097;
    let doe = z - era * 146_097;
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let y = yoe + era * 400;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    (if m <= 2 { y + 1 } else { y }, m as u32, d as u32)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn init_repo(root: &Path) {
        let run = |args: &[&str]| {
            let status = Command::new("git")
                .args(args)
                .current_dir(root)
                .env_clear()
                .env("PATH", std::env::var("PATH").unwrap_or_default())
                .env("HOME", std::env::var("HOME").unwrap_or_default())
                .env("GIT_AUTHOR_NAME", "T")
                .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
                .env("GIT_COMMITTER_NAME", "T")
                .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
                .status()
                .unwrap();
            assert!(status.success(), "git {args:?}");
        };
        run(&["init", "-q", "-b", "main"]);
    }

    fn commit_all(root: &Path, message: &str) {
        let status = Command::new("git")
            .args(["add", "-A"])
            .current_dir(root)
            .status()
            .unwrap();
        assert!(status.success());
        let status = Command::new("git")
            .args([
                "-c",
                "user.name=T",
                "-c",
                "user.email=t@example.invalid",
                "commit",
                "-q",
                "-m",
                message,
            ])
            .current_dir(root)
            .env("GIT_AUTHOR_NAME", "T")
            .env("GIT_AUTHOR_EMAIL", "t@example.invalid")
            .env("GIT_COMMITTER_NAME", "T")
            .env("GIT_COMMITTER_EMAIL", "t@example.invalid")
            .status()
            .unwrap();
        assert!(status.success());
    }

    #[test]
    fn repo_path_rejects_escapes_and_options() {
        assert!(is_repo_path("tests/test_a.py"));
        for bad in [
            "", "/abs", "../x", "a/../b", "a//b", "-x", r"a\\b", "a:b", "a\0b",
        ] {
            assert!(!is_repo_path(bad), "{bad:?}");
        }
    }

    #[test]
    fn civil_from_days_epoch_and_known_dates() {
        assert_eq!(civil_from_days(0), (1970, 1, 1));
        assert_eq!(civil_from_days(19_723), (2024, 1, 1));
    }

    #[test]
    fn run_argv_splices_tests_and_escapes_leading_at() {
        let template = vec![
            "./scripts/verify-focused".to_string(),
            "--".to_string(),
            "{tests}".to_string(),
        ];
        assert_eq!(
            run_argv(&template, &["tests/a.py".into(), "@argfile".into()]),
            vec!["./scripts/verify-focused", "--", "tests/a.py", "./@argfile"]
        );
    }

    #[test]
    fn worktree_tree_keeps_glob_pathspec_magic() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        init_repo(root);
        fs::write(root.join("README.md"), "hi\n").unwrap();
        commit_all(root, "initial");
        let env = planner_env();
        let head_tree = String::from_utf8_lossy(
            &Git::new(root, env.clone(), None)
                .run_plain(&["rev-parse", "HEAD^{tree}"])
                .unwrap(),
        )
        .trim()
        .to_string();
        fs::create_dir_all(root.join(".brigade/work")).unwrap();
        fs::write(
            root.join(".brigade/work/miseledger-export-run.jsonl"),
            "{}\n",
        )
        .unwrap();
        let (tree, _) = worktree_tree(root, &env, None).unwrap();
        assert_eq!(tree, head_tree);
    }

    #[test]
    fn record_path_rejects_a_symlinked_ancestor_before_it_exists() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        init_repo(root);
        fs::write(root.join("README.md"), "hi\n").unwrap();
        commit_all(root, "initial");
        let outside = tmp.path().join("outside");
        fs::create_dir_all(&outside).unwrap();
        fs::create_dir_all(root.join(".brigade")).unwrap();
        #[cfg(unix)]
        std::os::unix::fs::symlink(&outside, root.join(".brigade/work")).unwrap();
        #[cfg(not(unix))]
        return;
        let payload = plan_required(&RequiredPlanOptions::new(root));
        assert!(payload.record_path.is_none());
        assert_eq!(payload.mode, "error");
        assert!(
            payload
                .reason
                .unwrap()
                .contains("verification record directory resolves through a symbolic link")
        );
    }

    #[cfg(target_os = "linux")]
    #[test]
    fn planner_process_kills_descendants_on_timeout_and_exit() {
        use std::time::Duration;

        fn assert_dead(pid: &str) {
            for _ in 0..200 {
                if !Path::new(&format!("/proc/{pid}")).exists() {
                    return;
                }
                thread::sleep(Duration::from_millis(10));
            }
            panic!("descendant {pid} survived the planner");
        }

        let tmp = tempfile::tempdir().unwrap();
        let pidfile = tmp.path().join("timeout.pid");
        let mut command = Command::new("sh");
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        command.args([
            "-c",
            &format!("sleep 30 & echo $! > {}; sleep 30", pidfile.display()),
        ]);
        let started = Instant::now();
        let err = run_planner_process(command, Duration::from_millis(500)).unwrap_err();
        assert!(err.to_string().contains("planner timed out"), "{err:#}");
        assert!(started.elapsed() < Duration::from_secs(10));
        assert_dead(fs::read_to_string(&pidfile).unwrap().trim());

        let pidfile = tmp.path().join("exit.pid");
        let mut command = Command::new("sh");
        {
            use std::os::unix::process::CommandExt;
            command.process_group(0);
        }
        command.args([
            "-c",
            &format!("sleep 30 & echo $! > {}; exit 0", pidfile.display()),
        ]);
        let status = run_planner_process(command, Duration::from_secs(10)).unwrap();
        assert!(status.success());
        assert_dead(fs::read_to_string(&pidfile).unwrap().trim());
    }

    #[test]
    fn plan_required_reports_unconfigured_repository() {
        let tmp = tempfile::tempdir().unwrap();
        init_repo(tmp.path());
        fs::write(tmp.path().join("README.md"), "hi\n").unwrap();
        commit_all(tmp.path(), "initial");
        let payload = plan_required(&RequiredPlanOptions::new(tmp.path()));
        assert_eq!(payload.mode, "unconfigured");
        assert_eq!(payload.exit_code(), 3);
        assert!(payload.reason.unwrap().contains(CONFIG_PATH));
    }

    #[test]
    fn plan_required_runs_base_pinned_planner_for_head_and_worktree() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        init_repo(root);
        fs::create_dir_all(root.join("scripts")).unwrap();
        fs::create_dir_all(root.join("verify")).unwrap();
        fs::create_dir_all(root.join("tests")).unwrap();
        fs::write(
            root.join("scripts/planner.py"),
            r#"import argparse, json
parser = argparse.ArgumentParser()
parser.add_argument("--base")
parser.add_argument("--repo")
parser.add_argument("--output")
args = parser.parse_args()
json.dump({"mode": "selective", "selected": ["tests/test_a.py"], "full_triggers": []}, open(args.output, "w"))
"#,
        )
        .unwrap();
        fs::write(
            root.join("verify/required-tests.json"),
            r#"{
  "schema": "brigade.verify_required_config.v1",
  "planner_files": ["scripts/planner.py"],
  "planner_argv": ["{python}", "{planner_dir}/scripts/planner.py", "--base", "{base}", "--repo", "{head_dir}", "--output", "{output}"],
  "mode_key": "mode",
  "selected_key": "selected",
  "run_argv": ["./scripts/verify-focused", "--", "{tests}"]
}"#,
        )
        .unwrap();
        fs::write(root.join("tests/test_a.py"), "def test_a():\n    pass\n").unwrap();
        commit_all(root, "initial");

        let mut options = RequiredPlanOptions::new(root);
        let payload = plan_required(&options);
        assert_eq!(payload.mode, "selective", "{payload:?}");
        assert_eq!(payload.tests, vec!["tests/test_a.py".to_string()]);
        assert_eq!(
            payload.run_argv,
            vec![
                "./scripts/verify-focused".to_string(),
                "--".to_string(),
                "tests/test_a.py".to_string()
            ]
        );
        assert!(payload.covers_worktree);
        assert!(payload.record_path.is_some());

        options.worktree = true;
        options.deadline_secs = Some(60);
        let payload = plan_required(&options);
        assert_eq!(payload.mode, "selective", "{payload:?}");
        assert!(payload.covers_worktree);
        assert_eq!(payload.tests, vec!["tests/test_a.py".to_string()]);
    }

    #[test]
    fn plan_required_reports_error_outside_git() {
        let tmp = tempfile::tempdir().unwrap();
        let payload = plan_required(&RequiredPlanOptions::new(tmp.path()));
        assert_eq!(payload.mode, "error");
        assert_eq!(payload.local_requirement, "ci");
    }
}
