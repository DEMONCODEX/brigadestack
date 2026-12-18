//! Per-machine identity stored at `.brigade/node.toml`. Ports `brigade.node`.
//!
//! `node_id` is a UUIDv4 generated once. An existing file is parsed and never
//! rewritten, so the Python and Rust clients share one identity.
use crate::{
    error::{FleetError, Result},
    home::Env,
};
use std::{
    io::Write,
    path::{Path, PathBuf},
};

pub const NODE_DIR: &str = ".brigade";
pub const NODE_FILE: &str = "node.toml";
pub const SHORT_ID_LEN: usize = 8;
/// What `resolve_node_id` answers when the machine has no usable identity.
pub const UNKNOWN_NODE_ID: &str = "unknown";

/// The persisted identity. Hostname and platform are snapshots from the
/// first init and are not a security identity.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct NodeIdentity {
    pub node_id: String,
    pub hostname: String,
    pub roles: Vec<String>,
    pub platform: String,
}

impl NodeIdentity {
    pub fn short_id(&self) -> String {
        short_node_id(&self.node_id)
    }
}

/// `node_path`: `<target>/.brigade/node.toml`.
pub fn node_path(target: &Path) -> PathBuf {
    target.join(NODE_DIR).join(NODE_FILE)
}

/// `short_node_id`: the first eight hex digits, lowercased.
pub fn short_node_id(node_id: &str) -> String {
    node_id
        .replace('-', "")
        .to_lowercase()
        .chars()
        .take(SHORT_ID_LEN)
        .collect()
}

fn invalid(message: &str) -> FleetError {
    FleetError::Identity(message.into())
}

/// Python's `UUID(raw)` then `version == 4`, returned in canonical form.
/// `UUID()` accepts braces, a `urn:uuid:` prefix, any case and no hyphens.
pub fn parse_uuid4(value: &str) -> Option<String> {
    let hex: String = value
        .trim()
        .replace("urn:", "")
        .replace("uuid:", "")
        .trim_matches(|c| c == '{' || c == '}')
        .replace('-', "");
    if hex.len() != 32 || !hex.bytes().all(|b| b.is_ascii_hexdigit()) {
        return None;
    }
    let hex = hex.to_ascii_lowercase();
    let bytes = hex.as_bytes();
    // `UUID.version` is defined only for the RFC 4122 variant.
    if bytes[12] != b'4' || !matches!(bytes[16], b'8' | b'9' | b'a' | b'b') {
        return None;
    }
    Some(format!(
        "{}-{}-{}-{}-{}",
        &hex[..8],
        &hex[8..12],
        &hex[12..16],
        &hex[16..20],
        &hex[20..]
    ))
}

/// A fresh random UUIDv4 in canonical form (`str(uuid4())`).
pub fn new_uuid4() -> Result<String> {
    let mut bytes = [0u8; 16];
    getrandom::fill(&mut bytes)
        .map_err(|_| FleetError::Identity("no operating system random source".into()))?;
    bytes[6] = (bytes[6] & 0x0f) | 0x40;
    bytes[8] = (bytes[8] & 0x3f) | 0x80;
    let hex: String = bytes.iter().map(|b| format!("{b:02x}")).collect();
    Ok(parse_uuid4(&hex).expect("version and variant bits were just set"))
}

/// `uuid4().hex`: the fencing token and idempotency key format.
pub fn new_token_hex() -> Result<String> {
    Ok(new_uuid4()?.replace('-', ""))
}

fn parse_roles(value: Option<&toml::Value>) -> Result<Vec<String>> {
    let error = || invalid("roles must be a list of strings");
    match value {
        None => Ok(Vec::new()),
        Some(toml::Value::String(s)) => Ok(Some(s.trim())
            .filter(|s| !s.is_empty())
            .map(String::from)
            .into_iter()
            .collect()),
        Some(toml::Value::Array(items)) => items
            .iter()
            .map(|item| match item.as_str().map(str::trim) {
                Some(role) if !role.is_empty() => Ok(role.to_string()),
                _ => Err(error()),
            })
            .collect(),
        Some(_) => Err(error()),
    }
}

fn parse_identity(payload: &toml::Table) -> Result<NodeIdentity> {
    let text = |key: &str, message: &str| match payload.get(key).and_then(|v| v.as_str()) {
        Some(value) if !value.trim().is_empty() => Ok(value.trim().to_string()),
        _ => Err(invalid(message)),
    };
    let hostname = text("hostname", "hostname must be a non-empty string")?;
    let platform = text("platform", "platform must be a non-empty string")?;
    let node_id = payload
        .get("node_id")
        .and_then(|v| v.as_str())
        .and_then(parse_uuid4)
        .ok_or_else(|| invalid("node_id must be a uuid4 string"))?;
    Ok(NodeIdentity {
        node_id,
        hostname,
        roles: parse_roles(payload.get("roles"))?,
        platform,
    })
}

/// `load_identity`: the persisted identity, or `None` when the file is
/// absent or not a regular file. An unreadable or invalid file is an error.
/// Never rewrites the file.
pub fn load_identity(target: &Path) -> Result<Option<NodeIdentity>> {
    let path = node_path(target);
    let unreadable =
        |e: std::io::Error| FleetError::Identity(format!("could not read {}: {e}", path.display()));
    match std::fs::metadata(&path) {
        Ok(meta) if meta.is_file() => {}
        Ok(_) => return Ok(None),
        Err(e)
            if matches!(
                e.kind(),
                std::io::ErrorKind::NotFound | std::io::ErrorKind::NotADirectory
            ) =>
        {
            return Ok(None);
        }
        Err(e) => return Err(unreadable(e)),
    }
    let text = std::fs::read_to_string(&path).map_err(unreadable)?;
    let payload = text.parse::<toml::Table>().map_err(|e| {
        FleetError::Identity(format!(
            "invalid node identity file {}: {}",
            path.display(),
            e.message()
        ))
    })?;
    parse_identity(&payload).map(Some)
}

/// `json.dumps(value)` with its default `ensure_ascii=True`, which is also a
/// valid TOML basic string. Byte-identical to the Python writer.
fn json_string(value: &str) -> String {
    let mut out = String::from("\"");
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            c if c.is_ascii() && c >= ' ' => out.push(c),
            c => {
                let mut units = [0u16; 2];
                for unit in c.encode_utf16(&mut units) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

/// `_format_node_toml`: the exact file the Python client writes.
pub fn format_node_toml(identity: &NodeIdentity) -> String {
    let roles: Vec<String> = identity.roles.iter().map(|r| json_string(r)).collect();
    format!(
        "# Per-machine Brigade identity. Do not commit.\nnode_id = {}\nhostname = {}\nroles = [{}]\nplatform = {}\n",
        json_string(&identity.node_id),
        json_string(&identity.hostname),
        roles.join(", "),
        json_string(&identity.platform),
    )
}

/// Python's `sys.platform` for this build target.
pub fn python_platform() -> &'static str {
    match std::env::consts::OS {
        "macos" => "darwin",
        "windows" => "win32",
        other => other,
    }
}

#[cfg(unix)]
fn raw_hostname() -> String {
    let mut buffer = [0u8; 256];
    // SAFETY: the buffer is valid for its length and gethostname writes at
    // most that many bytes.
    let ok = unsafe { libc::gethostname(buffer.as_mut_ptr().cast(), buffer.len()) } == 0;
    if !ok {
        return String::new();
    }
    let end = buffer.iter().position(|b| *b == 0).unwrap_or(buffer.len());
    String::from_utf8_lossy(&buffer[..end]).into_owned()
}

#[cfg(not(unix))]
fn raw_hostname() -> String {
    std::env::var("COMPUTERNAME").unwrap_or_default()
}

/// `_new_identity`: a fresh id, the short hostname and the platform.
pub fn new_identity(hostname: Option<&str>, platform: Option<&str>) -> Result<NodeIdentity> {
    let raw = hostname.map_or_else(raw_hostname, String::from);
    let host = raw.split('.').next().unwrap_or("").trim();
    Ok(NodeIdentity {
        node_id: new_uuid4()?,
        hostname: if host.is_empty() { "local" } else { host }.to_string(),
        roles: Vec::new(),
        platform: platform.unwrap_or(python_platform()).to_string(),
    })
}

/// `localio.write_text_exclusive`: write a private temporary file beside the
/// destination, sync it, then hard-link it into place. The link fails when
/// the name is taken, so an existing entry is never followed or replaced.
fn write_text_exclusive(path: &Path, data: &str) -> std::io::Result<()> {
    let parent = path.parent().unwrap_or(Path::new("."));
    std::fs::create_dir_all(parent)?;
    let name = path.file_name().unwrap_or_default().to_string_lossy();
    let mut temporary = tempfile::Builder::new()
        .prefix(&format!(".{name}."))
        .suffix(".tmp")
        .tempfile_in(parent)?;
    temporary.write_all(data.as_bytes())?;
    temporary.as_file().sync_all()?;
    std::fs::hard_link(temporary.path(), path)
}

/// `ensure_identity`: load `.brigade/node.toml`, creating it once if missing.
/// The stored `node_id` is returned unchanged even when the hostname or
/// platform have drifted. A corrupt existing file is never overwritten, and
/// two racing creators agree on one file.
pub fn ensure_identity(target: &Path) -> Result<NodeIdentity> {
    if let Some(existing) = load_identity(target)? {
        return Ok(existing);
    }
    let path = node_path(target);
    let identity = new_identity(None, None)?;
    match write_text_exclusive(&path, &format_node_toml(&identity)) {
        Ok(()) => Ok(identity),
        Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => load_identity(target)?
            .ok_or_else(|| {
                FleetError::Identity(format!(
                    "node identity file appeared then vanished: {}",
                    path.display()
                ))
            }),
        Err(e) => Err(FleetError::Identity(format!(
            "could not write {}: {e}",
            path.display()
        ))),
    }
}

/// `resolve_node_id`: the machine's hub-facing node id, read from the
/// per-user home, else `"unknown"`. Never fails and never creates a file.
/// A workspace `.brigade/node.toml` is never this machine's hub identity.
pub fn resolve_node_id(env: &Env) -> String {
    env.home_identity_target()
        .ok()
        .and_then(|target| load_identity(&target).ok().flatten())
        .map_or_else(|| UNKNOWN_NODE_ID.to_string(), |identity| identity.node_id)
}

/// `_node_id_is_claimable`: `^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$` and never
/// the literal `"unknown"`, mirroring the hub's `CLAIM_ID_PATTERN`.
pub fn node_id_is_claimable(node_id: &str) -> bool {
    let bytes = node_id.as_bytes();
    node_id != UNKNOWN_NODE_ID
        && (1..=128).contains(&bytes.len())
        && bytes[0].is_ascii_alphanumeric()
        && bytes
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn uuid4_parsing_matches_python_uuid() {
        let canonical = "3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1b";
        assert_eq!(parse_uuid4(canonical).as_deref(), Some(canonical));
        for spelling in [
            "3F2B8C1E-9A4D-4E7F-8B21-6C5D4E3F2A1B",
            "3f2b8c1e9a4d4e7f8b216c5d4e3f2a1b",
            "{3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1b}",
            "urn:uuid:3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1b",
            "  3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1b\n",
        ] {
            assert_eq!(
                parse_uuid4(spelling).as_deref(),
                Some(canonical),
                "{spelling}"
            );
        }
        for refused in [
            "",
            "not-a-uuid",
            "3f2b8c1e-9a4d-1e7f-8b21-6c5d4e3f2a1b", // version 1
            "3f2b8c1e-9a4d-4e7f-0b21-6c5d4e3f2a1b", // not the RFC 4122 variant
            "3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1",
        ] {
            assert_eq!(parse_uuid4(refused), None, "{refused}");
        }
    }

    #[test]
    fn fresh_ids_are_valid_and_distinct() {
        let first = new_uuid4().unwrap();
        let second = new_uuid4().unwrap();
        assert_ne!(first, second);
        assert_eq!(parse_uuid4(&first).as_deref(), Some(first.as_str()));
        let hex = new_token_hex().unwrap();
        assert_eq!(hex.len(), 32);
        assert!(hex.bytes().all(|b| b.is_ascii_hexdigit()));
    }

    #[test]
    fn the_file_format_is_the_python_writer_byte_for_byte() {
        let identity = NodeIdentity {
            node_id: "3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1b".into(),
            hostname: "kitchen".into(),
            roles: vec!["conductor".into(), "q\"uo\\te".into()],
            platform: "linux".into(),
        };
        assert_eq!(
            format_node_toml(&identity),
            "# Per-machine Brigade identity. Do not commit.\nnode_id = \"3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1b\"\nhostname = \"kitchen\"\nroles = [\"conductor\", \"q\\\"uo\\\\te\"]\nplatform = \"linux\"\n"
        );
        assert_eq!(
            json_string("caf\u{e9}\u{1f600}\u{7f}"),
            "\"caf\\u00e9\\ud83d\\ude00\u{7f}\""
        );
    }

    #[test]
    fn init_creates_once_and_a_second_init_keeps_the_id() {
        let dir = tempfile::tempdir().unwrap();
        assert_eq!(load_identity(dir.path()), Ok(None));
        let first = ensure_identity(dir.path()).unwrap();
        let bytes = std::fs::read(node_path(dir.path())).unwrap();
        let second = ensure_identity(dir.path()).unwrap();
        assert_eq!(first, second);
        assert_eq!(std::fs::read(node_path(dir.path())).unwrap(), bytes);
        assert_eq!(first.short_id().len(), 8);
        assert!(first.roles.is_empty());
        assert!(!first.hostname.contains('.'));
        // No temporary file is left beside the identity.
        let entries: Vec<_> = std::fs::read_dir(dir.path().join(NODE_DIR))
            .unwrap()
            .map(|e| e.unwrap().file_name())
            .collect();
        assert_eq!(entries, [std::ffi::OsString::from(NODE_FILE)]);
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = std::fs::metadata(node_path(dir.path()))
                .unwrap()
                .permissions()
                .mode();
            assert_eq!(mode & 0o777, 0o600);
        }
    }

    #[test]
    fn racing_creators_agree_on_one_identity() {
        let dir = tempfile::tempdir().unwrap();
        let target = dir.path().to_path_buf();
        let ids: Vec<String> = std::thread::scope(|scope| {
            let handles: Vec<_> = (0..16)
                .map(|_| scope.spawn(|| ensure_identity(&target).unwrap().node_id))
                .collect();
            handles.into_iter().map(|h| h.join().unwrap()).collect()
        });
        assert!(ids.iter().all(|id| id == &ids[0]), "{ids:?}");
    }

    #[test]
    fn a_corrupt_file_is_an_error_and_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = node_path(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        for (text, message) in [
            ("node_id = [", "invalid node identity file"),
            (
                "hostname = \"h\"\nplatform = \"linux\"\n",
                "node_id must be a uuid4 string",
            ),
            (
                "node_id = \"3f2b8c1e-9a4d-1e7f-8b21-6c5d4e3f2a1b\"\nhostname = \"h\"\nplatform = \"linux\"\n",
                "node_id must be a uuid4 string",
            ),
            (
                "node_id = \"3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1b\"\nplatform = \"linux\"\n",
                "hostname must be a non-empty string",
            ),
            (
                "node_id = \"3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1b\"\nhostname = \"h\"\nplatform = \" \"\n",
                "platform must be a non-empty string",
            ),
            (
                "node_id = \"3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1b\"\nhostname = \"h\"\nplatform = \"linux\"\nroles = [\"a\", 3]\n",
                "roles must be a list of strings",
            ),
        ] {
            std::fs::write(&path, text).unwrap();
            let error = ensure_identity(dir.path()).unwrap_err();
            assert!(error.to_string().contains(message), "{error}");
            assert_eq!(std::fs::read_to_string(&path).unwrap(), text);
        }
    }

    #[test]
    fn an_existing_python_file_loads_with_normalized_fields() {
        let dir = tempfile::tempdir().unwrap();
        let path = node_path(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        std::fs::write(
            &path,
            "# Per-machine Brigade identity. Do not commit.\nnode_id = \"3F2B8C1E-9A4D-4E7F-8B21-6C5D4E3F2A1B\"\nhostname = \" kitchen \"\nroles = \" conductor \"\nplatform = \"darwin\"\ncenter_url = \"https://center.example\"\n",
        )
        .unwrap();
        let identity = load_identity(dir.path()).unwrap().unwrap();
        assert_eq!(identity.node_id, "3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1b");
        assert_eq!(identity.hostname, "kitchen");
        assert_eq!(identity.roles, ["conductor"]);
        assert_eq!(identity.platform, "darwin");
        assert_eq!(identity.short_id(), "3f2b8c1e");
    }

    #[test]
    fn a_non_regular_identity_path_is_absent() {
        let dir = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(node_path(dir.path())).unwrap();
        assert_eq!(load_identity(dir.path()), Ok(None));
        // `.brigade` being a file makes the parent not a directory.
        let other = tempfile::tempdir().unwrap();
        std::fs::write(other.path().join(NODE_DIR), "").unwrap();
        assert_eq!(load_identity(other.path()), Ok(None));
    }

    #[test]
    fn the_hub_identity_comes_from_the_home_and_never_fails() {
        let dir = tempfile::tempdir().unwrap();
        let env = Env::with_brigade_home(dir.path());
        assert_eq!(resolve_node_id(&env), UNKNOWN_NODE_ID);
        let identity = ensure_identity(dir.path()).unwrap();
        assert_eq!(resolve_node_id(&env), identity.node_id);
        std::fs::write(node_path(dir.path()), "broken = [").unwrap();
        assert_eq!(resolve_node_id(&env), UNKNOWN_NODE_ID);
        assert_eq!(
            resolve_node_id(&Env::with_brigade_home("relative")),
            UNKNOWN_NODE_ID
        );
    }

    #[test]
    fn claimable_ids_follow_the_hub_pattern() {
        assert!(node_id_is_claimable("3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1b"));
        assert!(node_id_is_claimable("a"));
        assert!(node_id_is_claimable(&"a".repeat(128)));
        for refused in ["unknown", "", "-a", ".a", "a b", "a/b", &"a".repeat(129)] {
            assert!(!node_id_is_claimable(refused), "{refused}");
        }
    }
}
