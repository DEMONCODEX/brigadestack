//! Stat-cached workspace snapshot (RFC 3.1, Phase 1E).
//!
//! The daemon scans the tree once, recording per-file identity (relative
//! path, size, mtime) plus a content fingerprint. A later refresh re-stats
//! every file but only re-reads and re-hashes files whose size or mtime
//! changed, so a one-line edit costs one file read instead of a whole-tree
//! hash. The fingerprint is FNV-1a-64: a change detector for cache
//! invalidation inside one daemon lifetime, not a cryptographic digest and
//! never a trust root (receipt signing is Phase 2 custody work).
//!
//! Symlinked directories are never followed, symlinked files are recorded
//! by their link stat but never read through, and the usual heavy or
//! tool-owned trees (`.git`, `target`, `.brigade`, `__pycache__`,
//! `node_modules`, `.venv`) are skipped. Paths are repo-relative with
//! forward slashes, matching the planner's normalization.
//!
//! Honest limitation of any stat cache: a same-size edit that preserves
//! mtime (and, on Unix, ctime) is invisible until something else about
//! the file changes. That is the accepted RFC 3.1 trade-off; the
//! fingerprint is an invalidation signal, not proof of content.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::Serialize;

/// Directory names never descended into during a snapshot scan.
pub const SKIP_DIRS: [&str; 6] = [
    ".git",
    ".brigade",
    ".venv",
    "__pycache__",
    "node_modules",
    "target",
];

/// Per-file identity recorded by a scan.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileEntry {
    pub size: u64,
    /// Modification time as nanoseconds since the Unix epoch (0 when the
    /// platform cannot report one).
    pub mtime_unix_nanos: i64,
    /// Inode change time where the platform exposes one (Unix); 0
    /// elsewhere. Part of the stat cache key so mtime-preserving edits
    /// are still noticed there.
    pub ctime_unix_nanos: i64,
    /// Content fingerprint, or `None` for symlinks (never read through)
    /// and for files that could not be read during this scan (retried
    /// on the next refresh, never cached as a hit).
    pub content_hash: Option<String>,
    pub is_symlink: bool,
}

/// One scan of the tree plus how it differs from the scan it reused.
#[derive(Debug, Clone, Serialize)]
pub struct Snapshot {
    /// Repo-relative path -> identity, sorted by path.
    pub entries: BTreeMap<String, FileEntry>,
    /// Monotonic scan number: starts at 1, increments when a refresh
    /// observes any change versus its predecessor.
    pub generation: u64,
    pub scanned_at_unix: i64,
    /// Files read and hashed during this scan.
    pub hashed_in_scan: usize,
    /// Files whose cached fingerprint was reused without a read.
    pub reused_in_scan: usize,
    /// Sorted repo-relative paths added, removed, or modified versus the
    /// previous scan. Empty for the first scan and for a no-change refresh.
    pub changed_vs_prev: Vec<String>,
    /// Combined fingerprint over every entry, for cheap equality checks.
    pub snapshot_id: String,
    /// Repo-relative paths that could not be read during this scan
    /// (unreadable directory or entry). Their previous entries, if any,
    /// are retained so a transient error does not masquerade as a wave
    /// of removals followed by re-additions.
    pub scan_errors: Vec<String>,
}

impl Snapshot {
    pub fn file_count(&self) -> usize {
        self.entries.len()
    }

    pub fn total_bytes(&self) -> u64 {
        self.entries.values().map(|e| e.size).sum()
    }
}

fn ctime_nanos(meta: &std::fs::Metadata) -> i64 {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        meta.ctime_nsec()
    }
    #[cfg(not(unix))]
    {
        let _ = meta;
        0
    }
}

fn mtime_nanos(meta: &std::fs::Metadata) -> i64 {
    match meta.modified() {
        Ok(t) => t
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_nanos().min(i64::MAX as u128) as i64)
            .unwrap_or(0),
        Err(_) => 0,
    }
}

/// FNV-1a 64-bit fingerprint of `bytes`, rendered as 16 hex digits.
pub fn content_hash(bytes: &[u8]) -> String {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for &b in bytes {
        hash ^= u64::from(b);
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
    }
    format!("{hash:016x}")
}

fn hash_file(path: &Path) -> Option<String> {
    // Files in a test-impact snapshot are source files; a generous cap
    // keeps a stray multi-gigabyte blob from being read into memory whole.
    // Oversized files fall back to a size+mtime-seeded fingerprint so a
    // stat change still invalidates them.
    const MAX_HASH_BYTES: u64 = 64 * 1024 * 1024;
    let meta = std::fs::metadata(path).ok()?;
    if meta.len() > MAX_HASH_BYTES {
        return Some(content_hash(
            format!(
                "oversized:{}:{}:{}",
                meta.len(),
                mtime_nanos(&meta),
                ctime_nanos(&meta)
            )
            .as_bytes(),
        ));
    }
    let bytes = std::fs::read(path).ok()?;
    Some(content_hash(&bytes))
}

fn changed_paths(
    prev: &BTreeMap<String, FileEntry>,
    next: &BTreeMap<String, FileEntry>,
) -> Vec<String> {
    let mut changed = Vec::new();
    for (path, entry) in next {
        match prev.get(path) {
            None => changed.push(path.clone()),
            Some(old)
                if old.size != entry.size
                    || old.mtime_unix_nanos != entry.mtime_unix_nanos
                    || old.ctime_unix_nanos != entry.ctime_unix_nanos
                    || old.content_hash != entry.content_hash =>
            {
                changed.push(path.clone())
            }
            _ => {}
        }
    }
    for path in prev.keys() {
        if !next.contains_key(path) {
            changed.push(path.clone());
        }
    }
    changed.sort();
    changed
}

fn snapshot_id(entries: &BTreeMap<String, FileEntry>) -> String {
    let mut acc: u64 = 0xcbf2_9ce4_8422_2325;
    let mut mix = |bytes: &[u8]| {
        for &b in bytes {
            acc ^= u64::from(b);
            acc = acc.wrapping_mul(0x0000_0100_0000_01b3);
        }
        acc ^= 0xff;
        acc = acc.wrapping_mul(0x0000_0100_0000_01b3);
    };
    for (path, e) in entries {
        mix(path.as_bytes());
        mix(e.size.to_le_bytes().as_slice());
        mix(e.mtime_unix_nanos.to_le_bytes().as_slice());
        mix(e.ctime_unix_nanos.to_le_bytes().as_slice());
        mix(e.content_hash.as_deref().unwrap_or("").as_bytes());
    }
    format!("{acc:016x}")
}

fn walk(
    dir: &Path,
    rel_prefix: &str,
    prev: Option<&BTreeMap<String, FileEntry>>,
    out: &mut BTreeMap<String, FileEntry>,
    hashed: &mut usize,
    reused: &mut usize,
    errors: &mut Vec<String>,
) {
    let read = match std::fs::read_dir(dir) {
        Ok(read) => read,
        Err(_) => {
            errors.push(if rel_prefix.is_empty() {
                ".".to_string()
            } else {
                rel_prefix.to_string()
            });
            // Retain the previous entries below this directory so a
            // transient read failure is not reported as mass removals.
            if let Some(prev) = prev {
                for (path, entry) in prev {
                    if rel_prefix.is_empty()
                        || path == rel_prefix
                        || path.starts_with(&format!("{rel_prefix}/"))
                    {
                        out.insert(path.clone(), entry.clone());
                    }
                }
            }
            return;
        }
    };
    let mut children: Vec<PathBuf> = read.flatten().map(|e| e.path()).collect();
    children.sort();
    for path in children {
        let name = path
            .file_name()
            .map(|n| n.to_string_lossy().into_owned())
            .unwrap_or_default();
        let rel = if rel_prefix.is_empty() {
            name.clone()
        } else {
            format!("{rel_prefix}/{name}")
        };
        let meta = match std::fs::symlink_metadata(&path) {
            Ok(meta) => meta,
            Err(_) => {
                errors.push(rel.clone());
                if let Some(old) = prev.and_then(|p| p.get(&rel)) {
                    out.insert(rel, old.clone());
                }
                continue;
            }
        };
        let ft = meta.file_type();
        if ft.is_symlink() {
            out.insert(
                rel,
                FileEntry {
                    size: meta.len(),
                    mtime_unix_nanos: mtime_nanos(&meta),
                    ctime_unix_nanos: ctime_nanos(&meta),
                    content_hash: None,
                    is_symlink: true,
                },
            );
            continue;
        }
        if ft.is_dir() {
            if SKIP_DIRS.contains(&name.as_str()) {
                continue;
            }
            walk(&path, &rel, prev, out, hashed, reused, errors);
            continue;
        }
        if !ft.is_file() {
            continue;
        }
        let size = meta.len();
        let mtime = mtime_nanos(&meta);
        let ctime = ctime_nanos(&meta);
        // A cached fingerprint is reused only when every stat field
        // matches AND the previous scan actually produced a hash: a
        // failed read (None) is retried on every refresh, never
        // silently carried as a hit.
        let cached = prev.and_then(|p| p.get(&rel)).filter(|old| {
            !old.is_symlink
                && old.size == size
                && old.mtime_unix_nanos == mtime
                && old.ctime_unix_nanos == ctime
                && old.content_hash.is_some()
        });
        let (hash, did_hash) = match cached {
            Some(old) => (old.content_hash.clone(), false),
            None => (hash_file(&path), true),
        };
        if did_hash {
            *hashed += 1;
        } else {
            *reused += 1;
        }
        out.insert(
            rel,
            FileEntry {
                size,
                mtime_unix_nanos: mtime,
                ctime_unix_nanos: ctime,
                content_hash: hash,
                is_symlink: false,
            },
        );
    }
}

/// Scan `root`, reusing fingerprints from `prev` for files whose size and
/// mtime are unchanged. `prev`'s generation carries forward, incrementing
/// only when the scan observes a change.
pub fn scan(root: &Path, prev: Option<&Snapshot>) -> Snapshot {
    let mut entries = BTreeMap::new();
    let (mut hashed, mut reused) = (0usize, 0usize);
    let mut scan_errors = Vec::new();
    walk(
        root,
        "",
        prev.map(|s| &s.entries),
        &mut entries,
        &mut hashed,
        &mut reused,
        &mut scan_errors,
    );
    let changed_vs_prev = match prev {
        Some(p) => changed_paths(&p.entries, &entries),
        None => Vec::new(),
    };
    let generation = match prev {
        Some(p) if changed_vs_prev.is_empty() => p.generation,
        Some(p) => p.generation + 1,
        None => 1,
    };
    let id = snapshot_id(&entries);
    Snapshot {
        entries,
        generation,
        scanned_at_unix: SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_secs() as i64)
            .unwrap_or(0),
        hashed_in_scan: hashed,
        reused_in_scan: reused,
        changed_vs_prev,
        snapshot_id: id,
        scan_errors,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn write(root: &Path, rel: &str, text: &str) {
        let path = root.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).unwrap();
        }
        std::fs::write(path, text).unwrap();
    }

    #[test]
    fn first_scan_hashes_everything_and_second_scan_reuses_all() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "src/a.py", "one\n");
        write(dir.path(), "src/b.py", "two\n");
        write(dir.path(), "README.md", "hi\n");
        let first = scan(dir.path(), None);
        assert_eq!(first.file_count(), 3);
        assert_eq!(first.hashed_in_scan, 3);
        assert_eq!(first.reused_in_scan, 0);
        assert_eq!(first.generation, 1);
        assert!(first.changed_vs_prev.is_empty());
        assert!(first.entries.values().all(|e| e.content_hash.is_some()));

        let second = scan(dir.path(), Some(&first));
        assert_eq!(
            second.hashed_in_scan, 0,
            "unchanged files must not be re-read"
        );
        assert_eq!(second.reused_in_scan, 3);
        assert_eq!(second.generation, 1);
        assert!(second.changed_vs_prev.is_empty());
        assert_eq!(second.snapshot_id, first.snapshot_id);
    }

    #[test]
    fn refresh_hashes_only_the_edited_file_and_reports_the_delta() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "src/a.py", "one\n");
        write(dir.path(), "src/b.py", "two\n");
        let first = scan(dir.path(), None);
        // Different size guarantees the stat changes on every platform.
        write(dir.path(), "src/a.py", "one, edited and longer\n");
        let second = scan(dir.path(), Some(&first));
        assert_eq!(second.hashed_in_scan, 1);
        assert_eq!(second.reused_in_scan, 1);
        assert_eq!(second.changed_vs_prev, vec!["src/a.py"]);
        assert_eq!(second.generation, 2);
        assert_ne!(second.snapshot_id, first.snapshot_id);
    }

    #[test]
    fn refresh_reports_added_and_removed_files() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "keep.py", "keep\n");
        write(dir.path(), "gone.py", "gone\n");
        let first = scan(dir.path(), None);
        std::fs::remove_file(dir.path().join("gone.py")).unwrap();
        write(dir.path(), "new.py", "new\n");
        let second = scan(dir.path(), Some(&first));
        assert_eq!(second.changed_vs_prev, vec!["gone.py", "new.py"]);
        assert_eq!(second.file_count(), 2);
    }

    #[test]
    fn skipped_trees_are_never_indexed() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "src/a.py", "one\n");
        write(dir.path(), ".git/config", "secret\n");
        write(dir.path(), "target/debug/build.out", "blob\n");
        write(dir.path(), ".brigade/work/x.json", "{}\n");
        write(dir.path(), "src/__pycache__/a.cpython.pyc", "bytecode\n");
        let snap = scan(dir.path(), None);
        assert_eq!(
            snap.file_count(),
            1,
            "{:?}",
            snap.entries.keys().collect::<Vec<_>>()
        );
        assert!(snap.entries.contains_key("src/a.py"));
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_subtree_is_retained_and_reported_not_removed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "src/a.py", "one\n");
        write(dir.path(), "locked/b.py", "two\n");
        let first = scan(dir.path(), None);
        let locked = dir.path().join("locked");
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o000)).unwrap();
        let second = scan(dir.path(), Some(&first));
        // Restore before assertions drop the tempdir.
        std::fs::set_permissions(&locked, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert_eq!(second.scan_errors, vec!["locked"]);
        assert!(second.entries.contains_key("locked/b.py"));
        assert!(
            second.changed_vs_prev.is_empty(),
            "{:?}",
            second.changed_vs_prev
        );
    }

    #[cfg(unix)]
    #[test]
    fn unreadable_file_hash_is_retried_not_cached_as_a_hit() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "a.py", "one\n");
        let target = dir.path().join("a.py");
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o000)).unwrap();
        let first = scan(dir.path(), None);
        let second = scan(dir.path(), Some(&first));
        std::fs::set_permissions(&target, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(first.entries["a.py"].content_hash.is_none());
        assert_eq!(second.hashed_in_scan, 1, "failed hash must be retried");
        assert_eq!(second.reused_in_scan, 0);
    }

    #[cfg(unix)]
    #[test]
    fn symlinked_directories_are_not_followed() {
        let dir = tempfile::tempdir().unwrap();
        write(dir.path(), "real/a.py", "one\n");
        std::os::unix::fs::symlink(dir.path().join("real"), dir.path().join("link")).unwrap();
        let snap = scan(dir.path(), None);
        assert!(snap.entries.contains_key("link"));
        assert!(snap.entries["link"].is_symlink);
        assert!(!snap.entries.contains_key("link/a.py"));
        assert_eq!(snap.file_count(), 2);
    }

    #[test]
    fn content_hash_is_deterministic_and_sensitive() {
        assert_eq!(content_hash(b"abc"), content_hash(b"abc"));
        assert_ne!(content_hash(b"abc"), content_hash(b"abd"));
        assert_eq!(content_hash(b""), "cbf29ce484222325");
    }
}
