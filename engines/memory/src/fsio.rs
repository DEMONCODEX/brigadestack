//! Bounded reads, atomic writes and the advisory lock the local state files share.
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::path::{Component, Path, PathBuf};
use std::time::{Duration, Instant};

/// The most bytes of one card search reads. Python reads a card whole; a
/// larger card is skipped here and reported, so one file cannot exhaust memory.
pub const MAX_CARD_BYTES: u64 = 8 * 1024 * 1024;
/// `instruction_inventory.INSPECTION_CEILING`: the most bytes of one handoff lint reads.
pub const MAX_HANDOFF_BYTES: u64 = 1024 * 1024;
/// The most bytes of one JSON or JSONL state file (search log, receipt, source config).
pub const MAX_STATE_BYTES: u64 = 16 * 1024 * 1024;

/// `Path.resolve()`: absolute, symlinks resolved for the part that exists,
/// `.` and `..` folded in the rest. Never fails on a missing path.
pub fn resolve(path: &Path) -> PathBuf {
    let absolute = if path.is_absolute() {
        path.to_path_buf()
    } else {
        std::env::current_dir().unwrap_or_default().join(path)
    };
    if let Ok(found) = canonical(&absolute) {
        return found;
    }
    let mut existing = absolute.clone();
    let mut rest = Vec::new();
    while canonical(&existing).is_err() {
        match (existing.file_name(), existing.parent()) {
            (Some(name), Some(parent)) => {
                rest.push(name.to_os_string());
                existing = parent.to_path_buf();
            }
            _ => return lexical(&absolute),
        }
    }
    let mut out = canonical(&existing).unwrap_or(existing);
    for name in rest.into_iter().rev() {
        out.push(name);
    }
    lexical(&out)
}
/// `fs::canonicalize` without the Windows extended-length prefix, which
/// `Path.resolve()` never returns. Paths are hashed and printed, so both
/// languages must spell them the same way.
fn canonical(path: &Path) -> io::Result<PathBuf> {
    let found = fs::canonicalize(path)?;
    // The plain spelling is used only when it names the same file: a name
    // ending in a space or a dot is reachable through the prefix alone.
    if cfg!(windows) {
        if let Some(plain) = found.to_str().and_then(without_verbatim_prefix) {
            if fs::canonicalize(&plain).is_ok_and(|again| again == found) {
                return Ok(PathBuf::from(plain));
            }
        }
    }
    Ok(found)
}
/// `\\?\C:\x` as `C:\x` and `\\?\UNC\host\share` as `\\host\share`.
fn without_verbatim_prefix(path: &str) -> Option<String> {
    let rest = path.strip_prefix(r"\\?\")?;
    if let Some(unc) = rest.strip_prefix(r"UNC\") {
        return Some(format!(r"\\{unc}"));
    }
    let bytes = rest.as_bytes();
    (bytes.len() >= 2 && bytes[0].is_ascii_alphabetic() && bytes[1] == b':')
        .then(|| rest.to_string())
}
fn lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for component in path.components() {
        match component {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other),
        }
    }
    out
}

/// `Path.expanduser()` for a leading `~` or `~/`. Other paths are returned as given.
pub fn expand_user(path: &Path) -> PathBuf {
    let Ok(rest) = path.strip_prefix("~") else {
        return path.to_path_buf();
    };
    match std::env::var_os("HOME").or_else(|| std::env::var_os("USERPROFILE")) {
        Some(home) => PathBuf::from(home).join(rest),
        None => path.to_path_buf(),
    }
}

/// A path relative to `base` with `/` separators, as `relative_to(...).as_posix()`.
pub fn posix_relative(path: &Path, base: &Path) -> Option<String> {
    let rel = path.strip_prefix(base).ok()?;
    let parts: Vec<String> = rel
        .components()
        .map(|c| c.as_os_str().to_string_lossy().into_owned())
        .collect();
    Some(parts.join("/"))
}

pub fn is_symlink(path: &Path) -> bool {
    fs::symlink_metadata(path).is_ok_and(|m| m.file_type().is_symlink())
}

/// Why a bounded read returned no bytes.
#[derive(Debug)]
pub enum ReadError {
    TooLarge,
    Io(io::Error),
}
impl From<io::Error> for ReadError {
    fn from(error: io::Error) -> Self {
        ReadError::Io(error)
    }
}

/// Read at most `limit` bytes of a file. A longer file is `TooLarge`, never a truncated read.
pub fn read_bounded(path: &Path, limit: u64) -> std::result::Result<Vec<u8>, ReadError> {
    let file = File::open(path)?;
    if !file.metadata()?.is_file() {
        return Err(ReadError::Io(io::Error::other("not a regular file")));
    }
    let mut data = Vec::new();
    file.take(limit + 1).read_to_end(&mut data)?;
    if data.len() as u64 > limit {
        return Err(ReadError::TooLarge);
    }
    Ok(data)
}

/// The last `limit` bytes of a file, and whether earlier bytes were left out.
pub fn read_tail(path: &Path, limit: u64) -> io::Result<(Vec<u8>, bool)> {
    use std::io::{Seek, SeekFrom};
    let mut file = File::open(path)?;
    let size = file.metadata()?.len();
    let cut = size > limit;
    if cut {
        file.seek(SeekFrom::Start(size - limit))?;
    }
    let mut data = Vec::new();
    file.take(limit).read_to_end(&mut data)?;
    Ok((data, cut))
}

/// Text as `Path.read_text(encoding="utf-8", errors="replace")` returns it:
/// invalid bytes become U+FFFD and `\r\n` and `\r` become `\n`.
pub fn decode_replace(data: &[u8]) -> String {
    universal_newlines(&String::from_utf8_lossy(data))
}
/// Python's universal newline translation on read.
pub fn universal_newlines(text: &str) -> String {
    if !text.contains('\r') {
        return text.to_string();
    }
    text.replace("\r\n", "\n").replace('\r', "\n")
}

/// Random bytes as lowercase hex, from the operating system.
pub fn random_hex(bytes: usize) -> io::Result<String> {
    let mut buf = vec![0u8; bytes];
    getrandom::fill(&mut buf).map_err(|e| io::Error::other(e.to_string()))?;
    Ok(buf.iter().map(|b| format!("{b:02x}")).collect())
}

fn sync_dir(path: &Path) {
    #[cfg(unix)]
    if let Ok(dir) = File::open(path) {
        let _ = dir.sync_all();
    }
    #[cfg(not(unix))]
    let _ = path;
}

fn create_private(path: &Path) -> io::Result<File> {
    let mut options = OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    options.open(path)
}

/// `localio.write_text_atomic`: a temp file in the same directory, fsync,
/// then a replace, so a reader sees the old file or the whole new one.
pub fn write_text_atomic(path: &Path, data: &str) -> io::Result<()> {
    let parent = path.parent().unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let tmp = parent.join(format!(".{name}.{}.tmp", random_hex(4)?));
    let result = (|| {
        let mut file = create_private(&tmp)?;
        file.write_all(data.as_bytes())?;
        file.sync_all()?;
        fs::rename(&tmp, path)
    })();
    if result.is_err() {
        let _ = fs::remove_file(&tmp);
    }
    result?;
    sync_dir(parent);
    Ok(())
}

/// `handoff_publish.publish_handoff`: write `text` to `dir/name` so it
/// appears complete or not at all. The temp name is dot-prefixed and not
/// `*.md`, so no ingester or draft queue lists it. With `replace` false an
/// existing name is `AlreadyExists` and is left untouched.
pub fn publish_file(dir: &Path, name: &str, text: &str, replace: bool) -> io::Result<PathBuf> {
    let tmp = dir.join(format!(".handoff-{}.tmp", random_hex(16)?));
    let dest = dir.join(name);
    let result = (|| {
        let mut file = create_private(&tmp)?;
        file.write_all(text.as_bytes())?;
        file.sync_all()?;
        drop(file);
        if replace {
            fs::rename(&tmp, &dest)
        } else {
            // A hard link never follows or replaces the destination, symlinks included.
            fs::hard_link(&tmp, &dest)
        }
    })();
    let _ = fs::remove_file(&tmp);
    result?;
    sync_dir(dir);
    Ok(dest)
}

/// An exclusive advisory lock on one lock file, released on drop. It is the
/// same `flock` Python's `inbox_lock.held_file_lock` takes, so a Rust writer
/// and a Python writer exclude each other.
#[derive(Debug)]
pub struct FileLock {
    _file: File,
}
impl FileLock {
    /// Take the lock, retrying until `deadline` passes (`TimedOut` after that).
    pub fn acquire(path: &Path, deadline: Duration) -> io::Result<FileLock> {
        let mut options = OpenOptions::new();
        options.read(true).write(true).create(true).truncate(false);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600).custom_flags(libc::O_NOFOLLOW);
        }
        let file = options.open(path)?;
        let end = Instant::now() + deadline;
        loop {
            if try_lock(&file)? {
                return Ok(FileLock { _file: file });
            }
            if Instant::now() >= end {
                return Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    format!("lock stayed busy: {}", path.display()),
                ));
            }
            std::thread::sleep(Duration::from_millis(20));
        }
    }
}
#[cfg(unix)]
fn try_lock(file: &File) -> io::Result<bool> {
    use std::os::unix::io::AsRawFd;
    // SAFETY: `flock` on a descriptor this process owns for the whole call.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX | libc::LOCK_NB) };
    if rc == 0 {
        return Ok(true);
    }
    let error = io::Error::last_os_error();
    match error.raw_os_error() {
        Some(code) if code == libc::EWOULDBLOCK || code == libc::EAGAIN || code == libc::EACCES => {
            Ok(false)
        }
        Some(code) if code == libc::EINTR => Ok(false),
        _ => Err(error),
    }
}
#[cfg(not(unix))]
fn try_lock(file: &File) -> io::Result<bool> {
    match file.try_lock() {
        Ok(()) => Ok(true),
        Err(std::fs::TryLockError::WouldBlock) => Ok(false),
        Err(std::fs::TryLockError::Error(error)) => Err(error),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn verbatim_prefixes_are_dropped() {
        assert_eq!(
            without_verbatim_prefix(r"\\?\C:\a\b").as_deref(),
            Some(r"C:\a\b")
        );
        assert_eq!(
            without_verbatim_prefix(r"\\?\UNC\host\share\x").as_deref(),
            Some(r"\\host\share\x")
        );
        assert_eq!(without_verbatim_prefix(r"\\?\Volume{1}\x"), None);
        assert_eq!(without_verbatim_prefix("/srv/x"), None);
    }

    #[test]
    fn tail_reads_the_end() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("log");
        fs::write(&path, "abcdef").unwrap();
        assert_eq!(read_tail(&path, 4).unwrap(), (b"cdef".to_vec(), true));
        assert_eq!(read_tail(&path, 6).unwrap(), (b"abcdef".to_vec(), false));
    }

    #[test]
    fn bounded_read_refuses_a_longer_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("a.txt");
        fs::write(&path, b"12345").unwrap();
        assert_eq!(read_bounded(&path, 5).unwrap(), b"12345");
        assert!(matches!(read_bounded(&path, 4), Err(ReadError::TooLarge)));
    }

    #[test]
    fn decode_matches_python_read_text() {
        assert_eq!(decode_replace(b"a\r\nb\rc\xff"), "a\nb\nc\u{fffd}");
    }

    #[test]
    fn publish_never_replaces_unless_asked() {
        let dir = tempfile::tempdir().unwrap();
        publish_file(dir.path(), "x.md", "one", false).unwrap();
        let again = publish_file(dir.path(), "x.md", "two", false).unwrap_err();
        assert_eq!(again.kind(), io::ErrorKind::AlreadyExists);
        assert_eq!(fs::read_to_string(dir.path().join("x.md")).unwrap(), "one");
        publish_file(dir.path(), "x.md", "two", true).unwrap();
        assert_eq!(fs::read_to_string(dir.path().join("x.md")).unwrap(), "two");
        let names: Vec<_> = fs::read_dir(dir.path()).unwrap().collect();
        assert_eq!(names.len(), 1);
    }

    #[test]
    fn lock_times_out_while_held() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.lock");
        let held = FileLock::acquire(&path, Duration::from_millis(50)).unwrap();
        let busy = FileLock::acquire(&path, Duration::from_millis(50)).unwrap_err();
        assert_eq!(busy.kind(), io::ErrorKind::TimedOut);
        drop(held);
        FileLock::acquire(&path, Duration::from_millis(50)).unwrap();
    }

    #[test]
    fn resolve_keeps_missing_tail() {
        let dir = tempfile::tempdir().unwrap();
        let base = fs::canonicalize(dir.path()).unwrap();
        assert_eq!(
            resolve(&dir.path().join("a/../b/c.md")),
            base.join("b/c.md")
        );
    }
}
