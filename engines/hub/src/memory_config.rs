//! Reads `[memory]` from hub.toml natively. The hub calls this only for a
//! native memory route, so a hub without memory never reads the file.
use serde_json::{Map, Value, json};
use std::{path::Path, time::Duration};

/// The whole lookup, existence check and read together. A FIFO with no
/// writer or a stalled mount cannot hold startup past this.
pub const LOOKUP_DEADLINE: Duration = Duration::from_secs(10);

/// Maximum `hub.toml` size read into memory (1 MiB). Prevents an oversized
/// regular file or pseudo-file from exhausting hub memory at startup.
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

/// `Ok(Ok(table))` to open memory with, `Ok(Err(reason))` when memory should
/// answer as unavailable, or `Err` when the operator named the file with
/// `--memory-config` and it cannot be read, which stops startup.
pub async fn load(path: &Path, explicit: bool) -> Result<Result<Value, String>, String> {
    load_within(path, explicit, LOOKUP_DEADLINE).await
}

pub(crate) async fn load_within(
    path: &Path,
    explicit: bool,
    deadline: Duration,
) -> Result<Result<Value, String>, String> {
    let lookup = match tokio::time::timeout(deadline, lookup(path)).await {
        Ok(lookup) => lookup,
        Err(_) => Lookup::Failed(format!(
            "reading hub.toml timed out after {} s",
            deadline.as_secs_f64()
        )),
    };
    match lookup {
        Lookup::Found(table) => Ok(Ok(table)),
        // A missing default file means lexical mode. A missing file the
        // operator named is a typo, so it stops startup rather than quietly
        // running lexical.
        Lookup::Missing if explicit => Err(format!(
            "memory configuration {} does not exist",
            path.display()
        )),
        Lookup::Missing => Ok(Ok(json!({}))),
        Lookup::Failed(reason) if explicit => Err(format!(
            "memory configuration {} could not be read: {reason}",
            path.display()
        )),
        Lookup::Failed(reason) => Ok(Err(reason)),
    }
}

enum Lookup {
    Found(Value),
    Missing,
    Failed(String),
}

async fn lookup(path: &Path) -> Lookup {
    let path = path.to_path_buf();
    // Run existence check and read on a dedicated OS thread rather than
    // Tokio's blocking pool, so a stalled mount that times out cannot hold
    // Tokio runtime shutdown indefinitely.
    match run_detached(move || lookup_blocking(&path)).await {
        Ok(result) => result,
        Err(reason) => Lookup::Failed(reason),
    }
}

fn lookup_blocking(path: &Path) -> Lookup {
    if matches!(path.try_exists(), Ok(false)) {
        return Lookup::Missing;
    }
    match read_blocking_path(path) {
        Ok(table) => Lookup::Found(table),
        Err(reason) => Lookup::Failed(reason),
    }
}

#[cfg(test)]
async fn read(path: &Path) -> Result<Value, String> {
    let path = path.to_path_buf();
    run_detached(move || read_blocking_path(&path)).await?
}

async fn run_detached<T, F>(work: F) -> Result<T, String>
where
    T: Send + 'static,
    F: FnOnce() -> T + Send + 'static,
{
    let (tx, rx) = tokio::sync::oneshot::channel();
    std::thread::Builder::new()
        .name("hub-memory-config".into())
        .spawn(move || {
            let _ = tx.send(work());
        })
        .map_err(|e| format!("starting hub.toml reader thread failed: {e}"))?;
    rx.await
        .map_err(|_| "hub.toml reader thread exited without a result".to_string())
}

fn read_blocking_path(path: &Path) -> Result<Value, String> {
    // The file existed a moment ago, so one gone by the time it is opened is a
    // read failure, not lexical mode.
    let path = std::path::absolute(path).map_err(|e| e.to_string())?;
    read_blocking(&path)
}

fn read_blocking(path: &Path) -> Result<Value, String> {
    let mut open = std::fs::OpenOptions::new();
    open.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        // A FIFO with no writer then fails the regular-file check below
        // instead of holding open(2), and no thread is left holding it.
        open.custom_flags(libc::O_NONBLOCK);
    }
    let file = open
        .open(path)
        .map_err(|e| format!("cannot open {}: {e}", path.display()))?;
    let meta = file
        .metadata()
        .map_err(|e| format!("cannot inspect {}: {e}", path.display()))?;
    if !meta.is_file() {
        return Err(format!("{} is not a regular file", path.display()));
    }
    if meta.len() > MAX_CONFIG_BYTES {
        return Err(format!(
            "{} exceeds the {MAX_CONFIG_BYTES} byte size limit",
            path.display()
        ));
    }
    let mut text = String::new();
    use std::io::Read;
    file.take(MAX_CONFIG_BYTES + 1)
        .read_to_string(&mut text)
        .map_err(|e| format!("cannot read {}: {e}", path.display()))?;
    if text.len() as u64 > MAX_CONFIG_BYTES {
        return Err(format!(
            "{} exceeds the {MAX_CONFIG_BYTES} byte size limit",
            path.display()
        ));
    }
    parse(&text, path)
}

fn parse(text: &str, path: &Path) -> Result<Value, String> {
    // Use `e.message()` rather than `Display` so parse errors never echo
    // raw lines from `hub.toml` into startup output or hub logs.
    let document: toml::Table = toml::from_str(text)
        .map_err(|e| format!("invalid TOML in {}: {}", path.display(), e.message()))?;
    let Some(memory) = document.get("memory") else {
        return Ok(json!({}));
    };
    let toml::Value::Table(memory) = memory else {
        return Err(format!("[memory] in {} is not a table", path.display()));
    };
    let mut memory = table_to_json(memory, path)?;
    normalize_token_file(&mut memory, path);
    Ok(memory)
}

fn table_to_json(table: &toml::Table, path: &Path) -> Result<Value, String> {
    let mut object = Map::new();
    for (key, item) in table {
        object.insert(key.clone(), to_json(item, path)?);
    }
    Ok(Value::Object(object))
}

fn to_json(value: &toml::Value, path: &Path) -> Result<Value, String> {
    Ok(match value {
        toml::Value::String(text) => Value::String(text.clone()),
        toml::Value::Integer(number) => Value::Number((*number).into()),
        toml::Value::Float(number) => serde_json::Number::from_f64(*number)
            .map(Value::Number)
            .ok_or_else(|| {
                format!(
                    "[memory] in {} holds a number JSON cannot represent",
                    path.display()
                )
            })?,
        toml::Value::Boolean(flag) => Value::Bool(*flag),
        toml::Value::Datetime(datetime) => Value::String(datetime.to_string()),
        toml::Value::Array(items) => Value::Array(
            items
                .iter()
                .map(|item| to_json(item, path))
                .collect::<Result<_, _>>()?,
        ),
        toml::Value::Table(table) => table_to_json(table, path)?,
    })
}

/// Match the old Python resolver: expand a leading `~` against the home
/// directory, then resolve a relative token file beside the config file.
fn normalize_token_file(memory: &mut Value, path: &Path) {
    let Some(embedder) = memory.get_mut("embedder").and_then(Value::as_object_mut) else {
        return;
    };
    let Some(Value::String(token)) = embedder.get("token_file") else {
        return;
    };
    let expanded = crate::expand_user(token);
    let token = Path::new(&expanded);
    let resolved = if token.is_absolute() {
        token.to_path_buf()
    } else {
        path.parent().unwrap_or_else(|| Path::new("")).join(token)
    };
    embedder.insert(
        "token_file".into(),
        Value::String(resolved.to_string_lossy().into_owned()),
    );
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::PathBuf;

    fn dir() -> PathBuf {
        let d = std::env::temp_dir().join(format!(
            "hub-memory-config-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&d).unwrap();
        d
    }

    fn config(d: &Path, text: &str) -> PathBuf {
        let toml = d.join("hub.toml");
        std::fs::write(&toml, text).unwrap();
        toml
    }

    #[tokio::test]
    async fn a_missing_default_file_is_lexical_mode() {
        let d = dir();
        assert_eq!(
            load(&d.join("absent.toml"), false).await.unwrap().unwrap(),
            json!({})
        );
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn a_named_config_that_does_not_exist_stops_startup() {
        let d = dir();
        let error = load(&d.join("typo.toml"), true).await.unwrap_err();
        assert!(error.contains("does not exist"), "{error}");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn a_config_gone_after_the_existence_check_is_a_read_failure() {
        // The race: the hub saw the file, then it went before the read. The
        // read must not answer `{}`, which would mean lexical mode.
        let d = dir();
        let reason = read(&d.join("gone.toml")).await.unwrap_err();
        assert!(reason.contains("cannot open"), "{reason}");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn an_absent_memory_table_is_an_empty_table() {
        let d = dir();
        let toml = config(&d, "[other]\nvalue = 1\n");
        assert_eq!(load(&toml, false).await.unwrap().unwrap(), json!({}));
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn memory_that_is_not_a_table_is_an_error() {
        let d = dir();
        let toml = config(&d, "memory = 3\n");
        let reason = load(&toml, false).await.unwrap().unwrap_err();
        assert!(
            reason.contains("[memory]") && reason.contains("not a table"),
            "{reason}"
        );
        let error = load(&toml, true).await.unwrap_err();
        assert!(error.contains("could not be read"), "{error}");
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn a_relative_token_file_resolves_beside_the_config() {
        let d = dir();
        let toml = config(&d, "[memory.embedder]\ntoken_file = \"embedder.token\"\n");
        let value = load(&toml, false).await.unwrap().unwrap();
        assert_eq!(
            value["embedder"]["token_file"],
            json!(d.join("embedder.token").to_string_lossy().into_owned())
        );
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn a_token_file_tilde_expands_to_the_home_directory() {
        let d = dir();
        let toml = config(&d, "[memory.embedder]\ntoken_file = \"~/embedder.token\"\n");
        let value = load(&toml, false).await.unwrap().unwrap();
        assert_eq!(
            value["embedder"]["token_file"],
            json!(crate::expand_user("~/embedder.token"))
        );
        std::fs::remove_dir_all(d).unwrap();
    }

    #[cfg(unix)]
    #[tokio::test]
    async fn a_fifo_is_rejected_without_holding_it_open() {
        use std::os::unix::ffi::OsStrExt;
        let d = dir();
        let fifo = d.join("hub.toml");
        let name = std::ffi::CString::new(fifo.as_os_str().as_bytes()).unwrap();
        // SAFETY: `name` is a valid NUL-terminated path.
        assert_eq!(unsafe { libc::mkfifo(name.as_ptr(), 0o600) }, 0);
        let deadline = Duration::from_millis(500);
        let started = std::time::Instant::now();
        let reason = load_within(&fifo, false, deadline)
            .await
            .unwrap()
            .unwrap_err();
        assert!(
            reason.contains("not a regular file") && !reason.contains("timed out"),
            "{reason}"
        );
        let error = load_within(&fifo, true, deadline).await.unwrap_err();
        assert!(
            error.contains("could not be read") && error.contains("not a regular file"),
            "{error}"
        );
        assert!(started.elapsed() < Duration::from_secs(2));
        // A writer-side open fails with ENXIO while no process is opening or
        // holding the FIFO for reading, so a live reader would make it succeed.
        // SAFETY: `name` is a valid NUL-terminated path.
        let fd = unsafe { libc::open(name.as_ptr(), libc::O_WRONLY | libc::O_NONBLOCK) };
        let enxio = std::io::Error::last_os_error().raw_os_error() == Some(libc::ENXIO);
        if fd >= 0 {
            // SAFETY: `fd` was just opened and is closed once.
            unsafe { libc::close(fd) };
        }
        assert!(
            fd < 0 && enxio,
            "a rejected FIFO reader still has the FIFO open"
        );
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn an_oversized_config_file_is_rejected() {
        let d = dir();
        let huge = "#".repeat(MAX_CONFIG_BYTES as usize + 1);
        let toml = config(&d, &huge);
        let reason = load(&toml, false).await.unwrap().unwrap_err();
        assert!(reason.contains("size limit"), "{reason}");
        let error = load(&toml, true).await.unwrap_err();
        assert!(
            error.contains("could not be read") && error.contains("size limit"),
            "{error}"
        );
        std::fs::remove_dir_all(d).unwrap();
    }

    #[tokio::test]
    async fn unreadable_toml_reports_memory_unavailable() {
        let d = dir();
        let toml = config(&d, "[memory\nsecret = \"do-not-echo\"\n");
        let reason = load(&toml, false).await.unwrap().unwrap_err();
        assert!(reason.contains("invalid TOML"), "{reason}");
        assert!(!reason.contains("Python"), "{reason}");
        assert!(!reason.contains("do-not-echo"), "{reason}");
        assert!(load(&toml, true).await.is_err());
        std::fs::write(&toml, "[memory]\nretrieval = \"lexical\"\n").unwrap();
        assert_eq!(
            load(&toml, false).await.unwrap().unwrap(),
            json!({"retrieval": "lexical"})
        );
        std::fs::remove_dir_all(d).unwrap();
    }
}
