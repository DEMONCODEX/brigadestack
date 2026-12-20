//! The task-ledger lock: `brigade.runguard`'s directory lock, as the Python
//! `_task_ledger_lock` uses it.
//!
//! The lock is a directory at `.brigade/work/tasks.json.lock` holding `pid` and
//! `owner.json`. It is published by building a private sibling directory and
//! renaming it into place, so exactly one publisher wins. A lock whose recorded
//! pids are all dead is stale; recoverers serialize on an OS file lock
//! (`.tasks.json.lock.recovery-gate`), re-judge the lock under it, and only then
//! rename it away. Release renames the directory away only while it still has the
//! device and inode this holder published.
//!
//! Python and Rust writers therefore exclude each other, and either can take
//! over from a crashed holder of the other.

use std::fs;
use std::io;
use std::path::{Path, PathBuf};
use std::thread;
use std::time::{Duration, Instant};

use crate::clock::Timestamp;
use crate::error::{ErrorKind, Result, WorkError};
use crate::ids::uuid4_hex;
use crate::json::{self, Value};
use crate::workspace::{Workspace, inside_scanner_run};

const RETRY_INTERVAL: Duration = Duration::from_millis(50);
const RECOVERY_GATE_BUSY_RETRY: Duration = Duration::from_secs(2);
const RECOVERY_GATE_BUSY_POLL: Duration = Duration::from_millis(20);
const ACQUIRE_ATTEMPTS: usize = 8;

/// A held task-ledger lock. Dropping it releases the lock.
#[derive(Debug)]
pub struct LedgerLock {
    path: PathBuf,
    owner_token: String,
    identity: (u64, u64),
}

impl LedgerLock {
    /// The token recorded in `owner.json` for this hold.
    pub fn owner_token(&self) -> &str {
        &self.owner_token
    }

    pub fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for LedgerLock {
    fn drop(&mut self) {
        release(&self.path, &self.owner_token, self.identity);
    }
}

fn lock_error(message: String) -> WorkError {
    WorkError::new(ErrorKind::Lock, "run_lock", message, 2)
}

/// Take the task-ledger lock, retrying a busy lock every 50ms until the
/// workspace's deadline (`_acquire_task_ledger_lock`).
pub fn acquire_ledger_lock(workspace: &Workspace) -> Result<LedgerLock> {
    let path = workspace.tasks_lock_path();
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|err| WorkError::io("create", parent, &err))?;
    }
    let requested = workspace.ledger_lock_deadline();
    let deadline = Instant::now() + requested;
    loop {
        match acquire_once(&path) {
            Ok(lock) => return Ok(lock),
            Err(err) if err.kind == ErrorKind::Lock => {
                let now = Instant::now();
                if now >= deadline {
                    if inside_scanner_run() {
                        return Err(err);
                    }
                    return Err(WorkError::new(
                        ErrorKind::LockTimeout,
                        "task_ledger_lock_timeout",
                        format!(
                            "task ledger lock stayed busy for {}s: {}",
                            format_seconds(requested),
                            path.display()
                        ),
                        2,
                    )
                    .with("path", path.display().to_string())
                    .with("cause", err.message));
                }
                thread::sleep(RETRY_INTERVAL.min(deadline - now));
            }
            Err(err) => return Err(err),
        }
    }
}

/// Python's `f"{seconds:g}"` for the durations used here.
fn format_seconds(duration: Duration) -> String {
    let seconds = duration.as_secs_f64();
    if seconds.fract() == 0.0 {
        format!("{seconds:.0}")
    } else {
        format!("{seconds}")
    }
}

#[derive(Debug, Clone, PartialEq)]
struct Snapshot {
    identity: (u64, u64),
    owner_token: Option<Value>,
    stale: bool,
}

#[cfg(unix)]
fn identity_of(meta: &fs::Metadata) -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    (meta.dev(), meta.ino())
}

#[cfg(not(unix))]
fn identity_of(_meta: &fs::Metadata) -> (u64, u64) {
    (0, 0)
}

/// `_lock_path_is_directory`: `None` when nothing is there, an error when it is not a directory.
fn lock_is_directory(path: &Path) -> Result<Option<()>> {
    match fs::symlink_metadata(path) {
        Ok(meta) if meta.is_dir() => Ok(Some(())),
        Ok(_) => Err(lock_error(format!(
            "malformed run lock is not a directory: {}",
            path.display()
        ))),
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(lock_error(format!(
            "could not inspect run lock {}: {err}",
            path.display()
        ))),
    }
}

fn read_owner(lock_dir: &Path) -> Option<Value> {
    let bytes = fs::read(lock_dir.join("owner.json")).ok()?;
    json::parse_bytes(&bytes)
        .ok()
        .filter(|value| value.as_object().is_some())
}

/// `_lock_snapshot`: one read of the lock's identity and liveness verdict.
fn snapshot(path: &Path) -> Result<Option<Snapshot>> {
    let meta = match fs::symlink_metadata(path) {
        Ok(meta) => meta,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(err) => {
            return Err(lock_error(format!(
                "could not inspect run lock {}: {err}",
                path.display()
            )));
        }
    };
    if !meta.is_dir() {
        return Err(lock_error(format!(
            "malformed run lock is not a directory: {}",
            path.display()
        )));
    }
    let mut pids: Vec<i64> = Vec::new();
    match fs::read(path.join("pid")) {
        Ok(bytes) => {
            if let Some(pid) = std::str::from_utf8(&bytes)
                .ok()
                .and_then(|text| json::py_strip(text).parse::<i64>().ok())
            {
                pids.push(pid);
            }
        }
        Err(err)
            if matches!(
                err.kind(),
                io::ErrorKind::NotFound | io::ErrorKind::NotADirectory
            ) => {}
        Err(err) => {
            return Err(lock_error(format!(
                "could not inspect run lock {}: {err}",
                path.display()
            )));
        }
    }
    let owner = read_owner(path);
    if let Some(Value::Int(text)) = owner.as_ref().and_then(|value| value.get("pid")) {
        match text.parse::<i64>() {
            Ok(pid) => pids.push(pid),
            // A pid too large to be a process id cannot be probed; treat the
            // owner as alive rather than authorize recovery on a guess.
            Err(_) => pids.push(i64::MAX),
        }
    }
    let stale = !pids.iter().any(|pid| pid_is_active(*pid));
    Ok(Some(Snapshot {
        identity: identity_of(&meta),
        owner_token: owner
            .as_ref()
            .and_then(|value| value.get("owner_token"))
            .cloned(),
        stale,
    }))
}

/// `_pid_is_active`: `kill(pid, 0)`; only "no such process" means dead.
#[cfg(unix)]
fn pid_is_active(pid: i64) -> bool {
    let Ok(pid) = libc::pid_t::try_from(pid) else {
        return true;
    };
    // SAFETY: signal 0 performs the permission and existence checks only.
    if unsafe { libc::kill(pid, 0) } == 0 {
        return true;
    }
    io::Error::last_os_error().raw_os_error() != Some(libc::ESRCH)
}

#[cfg(not(unix))]
fn pid_is_active(_pid: i64) -> bool {
    true
}

/// `_publish_lock`. `Ok(None)` means another directory is already at `path`.
fn publish(path: &Path) -> Result<Option<LedgerLock>> {
    let owner_token = uuid4_hex();
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let candidate = path.with_file_name(format!(".{name}.{owner_token}.tmp"));
    fs::create_dir(&candidate).map_err(|err| WorkError::io("create", &candidate, &err))?;
    let pid = std::process::id();
    let owner = json::object([
        ("schema", Value::str("brigade.run_lock.v1")),
        ("owner_token", Value::str(owner_token.clone())),
        ("pid", Value::int(i64::from(pid))),
        ("run_dir", Value::Null),
        ("acquired_at", Value::str(Timestamp::now().isoformat())),
    ]);
    let filled = fs::write(candidate.join("pid"), format!("{pid}\n"))
        .and_then(|()| fs::write(candidate.join("owner.json"), owner.to_line()));
    if let Err(err) = filled {
        let _ = fs::remove_dir_all(&candidate);
        return Err(WorkError::io("write", &candidate, &err));
    }
    // `rename` onto an existing non-empty directory fails, and a lock directory
    // is never empty, so this either publishes or leaves the holder untouched.
    if let Err(err) = fs::rename(&candidate, path) {
        let _ = fs::remove_dir_all(&candidate);
        let occupied = matches!(
            err.kind(),
            io::ErrorKind::DirectoryNotEmpty | io::ErrorKind::AlreadyExists
        ) || lock_is_directory(path)?.is_some();
        if occupied {
            return Ok(None);
        }
        return Err(WorkError::io("publish", path, &err));
    }
    let meta = fs::metadata(path).map_err(|err| WorkError::io("stat", path, &err))?;
    Ok(Some(LedgerLock {
        path: path.to_path_buf(),
        owner_token,
        identity: identity_of(&meta),
    }))
}

fn sibling(path: &Path, suffix: &str) -> PathBuf {
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    path.with_file_name(format!(".{name}.{suffix}"))
}

/// `_stale_claims`: `.tasks.json.lock.*.stale` siblings, sorted.
fn stale_claims(path: &Path) -> Vec<PathBuf> {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let prefix = format!(".{name}.");
    let Some(parent) = path.parent() else {
        return Vec::new();
    };
    let Ok(entries) = fs::read_dir(parent) else {
        return Vec::new();
    };
    let mut claims: Vec<PathBuf> = entries
        .filter_map(|entry| entry.ok())
        .filter(|entry| {
            let file_name = entry.file_name();
            let text = file_name.to_string_lossy();
            text.len() > prefix.len() + ".stale".len() - 1
                && text.starts_with(&prefix)
                && text.ends_with(".stale")
        })
        .map(|entry| entry.path())
        .collect();
    claims.sort();
    claims
}

fn recovery_claim_path(path: &Path) -> PathBuf {
    sibling(
        path,
        &format!("recovering-{}-{}.stale", std::process::id(), uuid4_hex()),
    )
}

/// `_restore_claimed_lock`: put a claimed directory back when `path` is free.
fn restore_claimed(path: &Path, claimed: &Path) -> PathBuf {
    if fs::symlink_metadata(path).is_ok() || fs::rename(claimed, path).is_err() {
        return claimed.to_path_buf();
    }
    path.to_path_buf()
}

enum Claim {
    /// The lock is live, gone, or changed while being judged.
    NotStale,
    /// Another recoverer holds the recovery gate.
    GateBusy,
    Claimed(PathBuf, Option<Value>),
}

/// `_claim_stale_lock`.
fn claim_stale(path: &Path) -> Result<Claim> {
    let Some(judged) = snapshot(path)? else {
        return Ok(Claim::NotStale);
    };
    if !judged.stale {
        return Ok(Claim::NotStale);
    }
    let Some(_gate) = RecoveryGate::try_hold(path)? else {
        return Ok(Claim::GateBusy);
    };
    if snapshot(path)?.as_ref() != Some(&judged) {
        return Ok(Claim::NotStale);
    }
    let claimed = recovery_claim_path(path);
    match fs::rename(path, &claimed) {
        Ok(()) => {}
        Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(Claim::NotStale),
        Err(err) => return Err(WorkError::io("claim", path, &err)),
    }
    // A recycled owner pid can make the claimed lock look live again.
    if snapshot(&claimed)?.as_ref() != Some(&judged) {
        restore_claimed(path, &claimed);
        return Ok(Claim::NotStale);
    }
    let owner = read_owner(&claimed);
    Ok(Claim::Claimed(claimed, owner))
}

fn claim_stale_patiently(path: &Path) -> Result<Claim> {
    let mut deadline: Option<Instant> = None;
    loop {
        match claim_stale(path)? {
            Claim::GateBusy => {
                let now = Instant::now();
                let limit = *deadline.get_or_insert(now + RECOVERY_GATE_BUSY_RETRY);
                if now >= limit {
                    return Err(lock_error(format!(
                        "run lock recovery gate {} stayed busy; the dead lock is {}",
                        RecoveryGate::path_for(path).display(),
                        path.display()
                    )));
                }
                thread::sleep(RECOVERY_GATE_BUSY_POLL);
            }
            other => return Ok(other),
        }
    }
}

/// Dispose of a claimed dead lock the way `_invoke_before_terminalize` does for
/// a lock with no run directory: quarantine it as `.orphaned`.
///
/// A lock that names a run directory belongs to `brigade run` recovery, which
/// rewrites that run's artifacts. This crate does not port that, so such a lock
/// is put back and reported instead of being discarded.
fn terminalize(
    path: &Path,
    claimed: &Path,
    owner: Option<&Value>,
    restore_to: &Path,
) -> Result<()> {
    let names_run = owner
        .and_then(|value| value.get("run_dir"))
        .and_then(Value::as_str)
        .is_some_and(|run_dir| !run_dir.is_empty());
    if names_run {
        let restored = restore_claimed(restore_to, claimed);
        return Err(lock_error(format!(
            "stale lock at {} names a run directory and needs `brigade runs recover`; lock retained at {}",
            path.display(),
            restored.display()
        )));
    }
    let quarantined = sibling(path, &format!("{}.orphaned", uuid4_hex()));
    let _ = fs::rename(claimed, quarantined);
    Ok(())
}

/// `_recover_pending_claims` for claims left by a recoverer that died mid-way.
fn recover_pending_claims(path: &Path) -> Result<()> {
    let name = path
        .file_name()
        .unwrap_or_default()
        .to_string_lossy()
        .into_owned();
    let recovering_prefix = format!(".{name}.recovering-");
    for stale in stale_claims(path) {
        let pre_owner = read_owner(&stale);
        let file_name = stale
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .into_owned();
        let recovery_pid = file_name
            .strip_prefix(&recovering_prefix)
            .and_then(|rest| rest.strip_suffix(".stale"))
            .and_then(|rest| rest.split('-').next())
            .and_then(|raw| raw.parse::<i64>().ok());
        if recovery_pid.is_some_and(pid_is_active) {
            return Err(lock_error(format!(
                "stale run lock recovery is still active: {}",
                stale.display()
            )));
        }
        let claimed = recovery_claim_path(path);
        match fs::rename(&stale, &claimed) {
            Ok(()) => {}
            Err(err) if err.kind() == io::ErrorKind::NotFound => continue,
            Err(err) => {
                return Err(lock_error(format!(
                    "could not claim stale run lock {}: {err}",
                    stale.display()
                )));
            }
        }
        let still_stale = snapshot(&claimed)?.is_none_or(|snap| snap.stale);
        if !still_stale {
            restore_claimed(&stale, &claimed);
            return Err(lock_error(format!(
                "stale run lock owner process is still active: {}",
                stale.display()
            )));
        }
        let owner = read_owner(&claimed);
        let token =
            |value: &Option<Value>| value.as_ref().and_then(|v| v.get("owner_token")).cloned();
        if token(&pre_owner) != token(&owner) {
            let restored = restore_claimed(&stale, &claimed);
            return Err(lock_error(format!(
                "run lock owner changed during pending claim recovery; lock restored at {}",
                restored.display()
            )));
        }
        terminalize(path, &claimed, owner.as_ref(), &stale)?;
    }
    Ok(())
}

/// `runguard._acquire_lock` with no run directory.
fn acquire_once(path: &Path) -> Result<LedgerLock> {
    for _ in 0..ACQUIRE_ATTEMPTS {
        let Some(lock) = publish(path)? else {
            if lock_is_directory(path)?.is_none() {
                continue;
            }
            match claim_stale_patiently(path)? {
                Claim::Claimed(claimed, owner) => {
                    terminalize(path, &claimed, owner.as_ref(), path)?;
                }
                _ => {
                    if lock_is_directory(path)?.is_none() {
                        continue;
                    }
                    return Err(lock_error(format!(
                        "another brigade run appears active: {}. Remove the lock only if no run is active.",
                        path.display()
                    )));
                }
            }
            continue;
        };
        if stale_claims(path).is_empty() {
            return Ok(lock);
        }
        drop(lock);
        recover_pending_claims(path)?;
    }
    Err(lock_error(format!(
        "could not acquire run lock: {}",
        path.display()
    )))
}

/// `_release_posix_lock`: remove the lock only while it is still the published directory.
fn release(path: &Path, owner_token: &str, identity: (u64, u64)) {
    let Ok(visible) = fs::metadata(path) else {
        return;
    };
    if identity_of(&visible) != identity {
        return;
    }
    let release_path = sibling(path, &format!("{owner_token}.release"));
    if fs::rename(path, &release_path).is_err() {
        return;
    }
    match fs::metadata(&release_path) {
        Ok(released) if identity_of(&released) == identity => {
            let _ = fs::remove_dir_all(&release_path);
        }
        Ok(_) => {
            // The directory changed between the check and the rename: it is
            // someone else's lock, so put it back.
            if fs::symlink_metadata(path).is_err() {
                let _ = fs::rename(&release_path, path);
            }
        }
        Err(_) => {}
    }
}

/// The stale-recovery gate: an exclusive, non-blocking `flock` on a sibling
/// file. The kernel drops it when the holder exits, so it never goes stale.
struct RecoveryGate {
    #[cfg_attr(not(unix), allow(dead_code))]
    file: fs::File,
}

impl RecoveryGate {
    fn path_for(path: &Path) -> PathBuf {
        sibling(path, "recovery-gate")
    }

    #[cfg(unix)]
    fn try_hold(path: &Path) -> Result<Option<RecoveryGate>> {
        use std::os::unix::fs::OpenOptionsExt;
        use std::os::unix::io::AsRawFd;
        let gate = Self::path_for(path);
        let gate_error = |action: &str, err: &io::Error| {
            lock_error(format!(
                "could not {action} run lock recovery gate {}: {err}. Stale lock recovery cannot proceed: \
                 remove {} or fix its permissions (file locking must work here); the dead lock is {}",
                gate.display(),
                gate.display(),
                path.display()
            ))
        };
        let file = fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .mode(0o600)
            .open(&gate)
            .map_err(|err| gate_error("open", &err))?;
        // SAFETY: `file` owns a valid descriptor for the duration of the call.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) } == 0 {
            return Ok(Some(RecoveryGate { file }));
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::WouldBlock {
            return Ok(None);
        }
        Err(gate_error("lock", &err))
    }

    #[cfg(not(unix))]
    fn try_hold(path: &Path) -> Result<Option<RecoveryGate>> {
        Err(WorkError::new(
            ErrorKind::Unsupported,
            "unsupported_platform",
            format!(
                "stale task-ledger lock recovery is not implemented on this platform: {}",
                path.display()
            ),
            2,
        ))
    }
}

#[cfg(unix)]
impl Drop for RecoveryGate {
    fn drop(&mut self) {
        use std::os::unix::io::AsRawFd;
        // SAFETY: `file` is still open; closing it would release the lock as well.
        unsafe { libc::flock(self.file.as_raw_fd(), libc::LOCK_UN) };
    }
}

#[cfg(all(test, unix))]
mod tests {
    use super::*;

    fn workspace() -> (tempfile::TempDir, Workspace) {
        let dir = tempfile::tempdir().unwrap();
        let workspace = Workspace::open(dir.path())
            .unwrap()
            .with_ledger_lock_deadline(Duration::from_millis(200));
        (dir, workspace)
    }

    fn siblings(workspace: &Workspace) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(workspace.work_root())
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    /// A pid that is certainly not running: a reaped child of this process.
    fn dead_pid() -> u32 {
        let mut child = std::process::Command::new("true").spawn().unwrap();
        let pid = child.id();
        child.wait().unwrap();
        pid
    }

    fn plant_lock(dir: &Path, pid: u32, run_dir: Option<&str>) {
        fs::create_dir_all(dir).unwrap();
        fs::write(dir.join("pid"), format!("{pid}\n")).unwrap();
        let owner = json::object([
            ("schema", Value::str("brigade.run_lock.v1")),
            (
                "owner_token",
                Value::str("feedfacefeedfacefeedfacefeedface"),
            ),
            ("pid", Value::int(i64::from(pid))),
            ("run_dir", Value::from(run_dir)),
            ("acquired_at", Value::str("2026-01-01T00:00:00+00:00")),
        ]);
        fs::write(dir.join("owner.json"), owner.to_line()).unwrap();
    }

    #[test]
    fn lock_publishes_python_metadata_and_releases_cleanly() {
        let (_dir, workspace) = workspace();
        let lock = acquire_ledger_lock(&workspace).unwrap();
        let path = workspace.tasks_lock_path();
        assert_eq!(
            fs::read_to_string(path.join("pid")).unwrap(),
            format!("{}\n", std::process::id())
        );
        let owner = read_owner(&path).unwrap();
        assert_eq!(
            owner.get("schema"),
            Some(&Value::str("brigade.run_lock.v1"))
        );
        assert_eq!(
            owner.get("owner_token"),
            Some(&Value::str(lock.owner_token()))
        );
        assert_eq!(owner.get("run_dir"), Some(&Value::Null));
        assert_eq!(
            owner.get("pid"),
            Some(&Value::int(i64::from(std::process::id())))
        );
        drop(lock);
        assert!(siblings(&workspace).is_empty());
    }

    #[test]
    fn a_live_holder_times_out_the_second_acquirer() {
        let (_dir, workspace) = workspace();
        let held = acquire_ledger_lock(&workspace).unwrap();
        let err = acquire_ledger_lock(&workspace).unwrap_err();
        assert_eq!(err.kind, ErrorKind::LockTimeout);
        assert!(
            err.message
                .starts_with("task ledger lock stayed busy for 0.2s: ")
        );
        drop(held);
        acquire_ledger_lock(&workspace).unwrap();
    }

    #[test]
    fn a_dead_holder_is_quarantined_not_deleted() {
        let (_dir, workspace) = workspace();
        plant_lock(&workspace.tasks_lock_path(), dead_pid(), None);
        let lock = acquire_ledger_lock(&workspace).unwrap();
        let names = siblings(&workspace);
        assert!(
            names.iter().any(|name| name.ends_with(".orphaned")),
            "{names:?}"
        );
        assert!(names.contains(&".tasks.json.lock.recovery-gate".to_string()));
        assert!(names.contains(&"tasks.json.lock".to_string()));
        drop(lock);
        assert!(!workspace.tasks_lock_path().exists());
    }

    #[test]
    fn a_dead_run_lock_is_left_for_run_recovery() {
        let (_dir, workspace) = workspace();
        plant_lock(
            &workspace.tasks_lock_path(),
            dead_pid(),
            Some("/tmp/some-run"),
        );
        let err = acquire_ledger_lock(&workspace).unwrap_err();
        assert!(matches!(err.kind, ErrorKind::Lock | ErrorKind::LockTimeout));
        assert!(workspace.tasks_lock_path().join("owner.json").is_file());
    }

    #[test]
    fn a_busy_recovery_gate_blocks_takeover() {
        let (_dir, workspace) = workspace();
        let path = workspace.tasks_lock_path();
        plant_lock(&path, dead_pid(), None);
        let gate = RecoveryGate::try_hold(&path).unwrap().unwrap();
        assert!(matches!(claim_stale(&path).unwrap(), Claim::GateBusy));
        assert!(path.join("owner.json").is_file());
        drop(gate);
        assert!(matches!(claim_stale(&path).unwrap(), Claim::Claimed(..)));
    }

    #[test]
    fn an_abandoned_recovery_claim_is_cleaned_up_before_the_lock_is_granted() {
        let (_dir, workspace) = workspace();
        let path = workspace.tasks_lock_path();
        let dead = dead_pid();
        let abandoned = sibling(&path, &format!("recovering-{dead}-0123.stale"));
        plant_lock(&abandoned, dead, None);
        let lock = acquire_ledger_lock(&workspace).unwrap();
        assert!(!abandoned.exists());
        assert!(
            siblings(&workspace)
                .iter()
                .any(|name| name.ends_with(".orphaned"))
        );
        drop(lock);
    }

    #[test]
    fn a_lock_path_that_is_a_file_is_refused() {
        let (_dir, workspace) = workspace();
        fs::create_dir_all(workspace.work_root()).unwrap();
        fs::write(workspace.tasks_lock_path(), "").unwrap();
        let err = acquire_ledger_lock(&workspace).unwrap_err();
        assert_eq!(err.kind, ErrorKind::LockTimeout);
        let cause = err.details.get("cause").and_then(Value::as_str).unwrap();
        assert!(
            cause.contains("malformed run lock is not a directory"),
            "{cause}"
        );
        assert!(workspace.tasks_lock_path().is_file());
    }

    #[test]
    fn release_leaves_a_replacement_lock_alone() {
        let (_dir, workspace) = workspace();
        let lock = acquire_ledger_lock(&workspace).unwrap();
        let path = workspace.tasks_lock_path();
        // Simulate this holder having been (wrongly) displaced by another owner.
        let aside = sibling(&path, "aside");
        fs::rename(&path, &aside).unwrap();
        plant_lock(&path, std::process::id(), None);
        drop(lock);
        assert!(path.join("owner.json").is_file());
    }

    #[test]
    fn only_one_thread_holds_the_lock_at_a_time() {
        use std::sync::Arc;
        use std::sync::atomic::{AtomicUsize, Ordering};
        let dir = tempfile::tempdir().unwrap();
        let workspace = Workspace::open(dir.path()).unwrap();
        let inside = Arc::new(AtomicUsize::new(0));
        let overlaps = Arc::new(AtomicUsize::new(0));
        let handles: Vec<_> = (0..8)
            .map(|_| {
                let workspace = workspace.clone();
                let inside = Arc::clone(&inside);
                let overlaps = Arc::clone(&overlaps);
                thread::spawn(move || {
                    for _ in 0..5 {
                        let _lock = acquire_ledger_lock(&workspace).unwrap();
                        if inside.fetch_add(1, Ordering::SeqCst) != 0 {
                            overlaps.fetch_add(1, Ordering::SeqCst);
                        }
                        thread::sleep(Duration::from_millis(1));
                        inside.fetch_sub(1, Ordering::SeqCst);
                    }
                })
            })
            .collect();
        for handle in handles {
            handle.join().unwrap();
        }
        assert_eq!(overlaps.load(Ordering::SeqCst), 0);
    }
}
