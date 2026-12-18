//! Durable file primitives matching `brigade.localio`.

use std::fs::{self, File, OpenOptions};
use std::io::{self, Write};
use std::path::{Path, PathBuf};

use crate::ids::uuid4_hex;
use crate::json::{self, Value};

/// `localio.write_text_atomic`: write a sibling temporary file, fsync it, rename
/// it over `path`, then fsync the directory. A reader sees the old bytes or the
/// new bytes, never a mixture; a failure before the rename leaves `path` as it was
/// and removes the temporary file.
pub fn write_text_atomic(path: &Path, data: &str) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or(Path::new("."));
    fs::create_dir_all(parent)?;
    let name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "path has no file name"))?
        .to_string_lossy()
        .into_owned();
    let (tmp_path, mut file) = create_temp(parent, &name)?;
    let written = (|| {
        file.write_all(data.as_bytes())?;
        file.flush()?;
        file.sync_all()?;
        drop(file);
        before_replace(path)?;
        fs::rename(&tmp_path, path)
    })();
    if let Err(err) = written {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    fsync_directory(parent)
}

/// `localio.write_json`: indented, key-sorted JSON with a trailing newline, atomically.
pub fn write_json(path: &Path, payload: &Value) -> io::Result<()> {
    write_text_atomic(path, &(payload.to_pretty() + "\n"))
}

fn create_temp(parent: &Path, name: &str) -> io::Result<(PathBuf, File)> {
    for _ in 0..16 {
        let candidate = parent.join(format!(".{name}.{}.tmp", &uuid4_hex()[..8]));
        let mut options = OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        match options.open(&candidate) {
            Ok(file) => return Ok((candidate, file)),
            Err(err) if err.kind() == io::ErrorKind::AlreadyExists => continue,
            Err(err) => return Err(err),
        }
    }
    Err(io::Error::new(
        io::ErrorKind::AlreadyExists,
        "could not create a unique temporary file",
    ))
}

#[cfg(unix)]
pub(crate) fn fsync_directory(dir: &Path) -> io::Result<()> {
    let handle = File::open(dir)?;
    if !handle.metadata()?.is_dir() {
        return Err(io::Error::other("atomic-write parent is not a directory"));
    }
    handle.sync_all()
}

#[cfg(not(unix))]
pub(crate) fn fsync_directory(_dir: &Path) -> io::Result<()> {
    Ok(())
}

/// `helpers._read_json`: the parsed object at `path`, or `None` when the file is
/// missing, unreadable, not JSON, or not an object.
pub fn read_json_object(path: &Path) -> Option<Value> {
    let bytes = fs::read(path).ok()?;
    json::parse_bytes(&bytes)
        .ok()
        .filter(|value| value.as_object().is_some())
}

#[cfg(not(test))]
fn before_replace(_path: &Path) -> io::Result<()> {
    Ok(())
}

#[cfg(test)]
thread_local! {
    /// Test hook: fail the write after the temporary file is durable but before the rename.
    pub(crate) static FAIL_BEFORE_REPLACE: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn before_replace(_path: &Path) -> io::Result<()> {
    if FAIL_BEFORE_REPLACE.with(std::cell::Cell::get) {
        return Err(io::Error::other("injected crash before replace"));
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn entries(dir: &Path) -> Vec<String> {
        let mut names: Vec<String> = fs::read_dir(dir)
            .unwrap()
            .map(|entry| entry.unwrap().file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        names
    }

    #[test]
    fn atomic_write_replaces_and_leaves_no_temp_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("nested").join("state.json");
        write_json(&path, &json::object([("a", 1i64)])).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\n  \"a\": 1\n}\n");
        write_json(&path, &json::object([("a", 2i64)])).unwrap();
        assert_eq!(fs::read_to_string(&path).unwrap(), "{\n  \"a\": 2\n}\n");
        assert_eq!(entries(path.parent().unwrap()), ["state.json"]);
    }

    #[test]
    fn interrupted_write_keeps_the_previous_file() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        write_text_atomic(&path, "old\n").unwrap();
        FAIL_BEFORE_REPLACE.with(|flag| flag.set(true));
        let result = write_text_atomic(&path, "new\n");
        FAIL_BEFORE_REPLACE.with(|flag| flag.set(false));
        assert!(result.is_err());
        assert_eq!(fs::read_to_string(&path).unwrap(), "old\n");
        assert_eq!(entries(dir.path()), ["state.json"]);
    }

    #[cfg(unix)]
    #[test]
    fn written_file_is_owner_only_like_mkstemp() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("state.json");
        write_text_atomic(&path, "x").unwrap();
        assert_eq!(
            fs::metadata(&path).unwrap().permissions().mode() & 0o777,
            0o600
        );
    }

    #[test]
    fn read_json_object_is_lenient() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("x.json");
        assert!(read_json_object(&path).is_none());
        fs::write(&path, "[1]").unwrap();
        assert!(read_json_object(&path).is_none());
        fs::write(&path, "{\"a\": 1").unwrap();
        assert!(read_json_object(&path).is_none());
        fs::write(&path, "{\"a\": 1}").unwrap();
        assert_eq!(
            read_json_object(&path).unwrap().get("a"),
            Some(&Value::int(1))
        );
    }
}
