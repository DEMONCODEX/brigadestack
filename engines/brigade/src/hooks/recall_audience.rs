//! Host-bound memory recall audience marker (`local` vs `connector`).
//!
//! Mirrors `src/brigade/claude_hooks/recall_audience.py`.

use std::env;
use std::fs;
use std::path::{Path, PathBuf};

use brigade_memory::pyjson::{self, Style};
use serde_json::{Value, json};

use crate::hooks::paths::brigade_home;

pub const LOCAL: &str = "local";
pub const CONNECTOR: &str = "connector";
pub const AUDIENCE_ENV: &str = "BRIGADE_RECALL_AUDIENCE";
pub const REMOTE_ENV: &str = "CLAUDE_CODE_REMOTE";
pub const MARKER_DIR: &str = "claude-hooks";
pub const MARKER_NAME: &str = "recall-audience.json";
pub const MARKER_VERSION: i64 = 2;
pub const OPT_IN_COMMAND: &str = "brigade work hooks install --target . --recall-audience local";
pub const NOT_ENABLED: &str = "local recall not enabled";
pub const NO_MACHINE_ID: &str = "this host has no readable machine id";
pub const OPT_OUT_FAILED: &str =
    "local recall may still be on: could not replace or remove the marker";
pub const OUTSIDE_PROFILE: &str =
    "the Brigade home is outside the user profile, so local recall is not available on Windows";

const MARKER_MAX_BYTES: u64 = 4096;

#[cfg(target_os = "macos")]
const MACHINE_ID_OPTIONAL: bool = true;
#[cfg(not(target_os = "macos"))]
const MACHINE_ID_OPTIONAL: bool = false;

pub fn marker_path() -> PathBuf {
    brigade_home().join(MARKER_DIR).join(MARKER_NAME)
}

/// True when the environment marks this session as outside the operator's machines.
pub fn env_narrows() -> bool {
    if let Ok(remote) = env::var(REMOTE_ENV) {
        let lower = remote.trim().to_ascii_lowercase();
        if !matches!(lower.as_str(), "" | "0" | "false" | "no" | "off") {
            return true;
        }
    }
    if let Ok(raw) = env::var(AUDIENCE_ENV) {
        let lower = raw.trim().to_ascii_lowercase();
        if !matches!(lower.as_str(), "" | LOCAL) {
            return true;
        }
    }
    false
}

fn current_host() -> String {
    #[cfg(unix)]
    {
        use std::ffi::c_char;
        unsafe extern "C" {
            fn gethostname(name: *mut c_char, len: usize) -> i32;
        }
        let mut buf = [0u8; 256];
        let rc = unsafe { gethostname(buf.as_mut_ptr().cast::<c_char>(), buf.len()) };
        if rc == 0 {
            let len = buf.iter().position(|&b| b == 0).unwrap_or(buf.len());
            return String::from_utf8_lossy(&buf[..len]).into_owned();
        }
        String::new()
    }
    #[cfg(not(unix))]
    {
        env::var("COMPUTERNAME")
            .or_else(|_| env::var("HOSTNAME"))
            .unwrap_or_default()
    }
}

fn current_machine_id() -> Option<String> {
    #[cfg(target_os = "macos")]
    {
        None
    }
    #[cfg(all(unix, not(target_os = "macos")))]
    {
        for candidate in ["/etc/machine-id", "/var/lib/dbus/machine-id"] {
            if let Ok(bytes) = fs::read(candidate) {
                if let Ok(text) = std::str::from_utf8(&bytes) {
                    if text.is_ascii() {
                        let trimmed = text.trim();
                        if !trimmed.is_empty() {
                            return Some(trimmed.to_string());
                        }
                    }
                }
            }
        }
        None
    }
    #[cfg(not(unix))]
    {
        None
    }
}

fn binding_value(home_identity: Option<[u64; 2]>) -> Value {
    let mid = match current_machine_id() {
        Some(v) => Value::String(v),
        None => Value::Null,
    };
    let home = match home_identity {
        Some([dev, ino]) => json!([dev, ino]),
        None => Value::Null,
    };
    json!({
        "host": current_host(),
        "machine_id": mid,
        "home": home,
    })
}

fn validate_marker(raw: &Value, home_identity: Option<[u64; 2]>) -> Option<String> {
    let Some(obj) = raw.as_object() else {
        return Some("marker malformed or from an older Brigade".to_string());
    };
    if obj.get("v").and_then(Value::as_i64) != Some(MARKER_VERSION) {
        return Some("marker malformed or from an older Brigade".to_string());
    }
    if obj.get("audience").and_then(Value::as_str) != Some(LOCAL) {
        return Some(NOT_ENABLED.to_string());
    }
    let binding = binding_value(home_identity);
    let binding_obj = binding.as_object().expect("binding is an object");
    if binding_obj.get("machine_id") == Some(&Value::Null) && !MACHINE_ID_OPTIONAL {
        return Some(NO_MACHINE_ID.to_string());
    }
    if home_identity.is_none()
        || binding_obj
            .iter()
            .any(|(key, expected)| obj.get(key) != Some(expected))
    {
        return Some("marker written on another host".to_string());
    }
    None
}

fn connector_body() -> String {
    let val = json!({
        "v": MARKER_VERSION,
        "audience": CONNECTOR,
    });
    format!("{}\n", pyjson::dumps(&val, Style::Default))
}

fn make_marker_body(audience_value: &str, identity: Option<[u64; 2]>) -> Result<String, String> {
    if audience_value != LOCAL {
        return Ok(connector_body());
    }
    let Some(id) = identity else {
        return Err("the Brigade home has no device and inode".to_string());
    };
    let mid = match current_machine_id() {
        Some(v) => Value::String(v),
        None => Value::Null,
    };
    let payload = json!({
        "v": MARKER_VERSION,
        "audience": LOCAL,
        "host": current_host(),
        "machine_id": mid,
        "home": [id[0], id[1]],
    });
    Ok(format!("{}\n", pyjson::dumps(&payload, Style::Default)))
}

#[cfg(unix)]
mod unix_impl {
    use super::*;
    use std::ffi::{CString, c_char};
    use std::fs::{File, Permissions};
    use std::io::{self, Read, Write};
    use std::os::fd::{AsRawFd, FromRawFd};
    use std::os::unix::ffi::OsStrExt;
    use std::os::unix::fs::{DirBuilderExt, MetadataExt, OpenOptionsExt, PermissionsExt};

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    const O_NOFOLLOW: i32 = 0o100000;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "aarch64",
            target_arch = "arm",
            target_arch = "powerpc",
            target_arch = "powerpc64"
        )
    ))]
    const O_DIRECTORY: i32 = 0o40000;

    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    const O_NOFOLLOW: i32 = 0o400000;
    #[cfg(all(
        any(target_os = "linux", target_os = "android"),
        any(
            target_arch = "x86",
            target_arch = "x86_64",
            target_arch = "riscv64",
            target_arch = "s390x",
            target_arch = "loongarch64"
        )
    ))]
    const O_DIRECTORY: i32 = 0o200000;

    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_NONBLOCK: i32 = 0o4000;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_CLOEXEC: i32 = 0o2000000;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_WRONLY: i32 = 0o1;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_CREAT: i32 = 0o100;
    #[cfg(any(target_os = "linux", target_os = "android"))]
    const O_TRUNC: i32 = 0o1000;

    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const O_NOFOLLOW: i32 = 0x0100;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const O_NONBLOCK: i32 = 0x0004;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const O_DIRECTORY: i32 = 0x100000;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const O_CLOEXEC: i32 = 0x1000000;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const O_WRONLY: i32 = 0x0001;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const O_CREAT: i32 = 0x0200;
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    const O_TRUNC: i32 = 0x0400;

    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    const O_NOFOLLOW: i32 = 0;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    const O_NONBLOCK: i32 = 0;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    const O_DIRECTORY: i32 = 0;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    const O_CLOEXEC: i32 = 0;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    const O_WRONLY: i32 = 1;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    const O_CREAT: i32 = 0x40;
    #[cfg(not(any(
        target_os = "linux",
        target_os = "android",
        target_os = "macos",
        target_os = "ios"
    )))]
    const O_TRUNC: i32 = 0x200;

    const O_RDONLY: i32 = 0;
    const S_ISVTX: u32 = 0o1000;

    unsafe extern "C" {
        fn geteuid() -> u32;
        fn openat(dirfd: i32, pathname: *const c_char, flags: i32, ...) -> i32;
        fn mkdirat(dirfd: i32, pathname: *const c_char, mode: u32) -> i32;
        fn renameat(
            olddirfd: i32,
            oldpath: *const c_char,
            newdirfd: i32,
            newpath: *const c_char,
        ) -> i32;
        fn unlinkat(dirfd: i32, pathname: *const c_char, flags: i32) -> i32;
    }

    fn absolutize(path: &Path) -> PathBuf {
        let abs = if path.is_absolute() {
            path.to_path_buf()
        } else {
            env::current_dir().unwrap_or_default().join(path)
        };
        let mut out = PathBuf::new();
        for comp in abs.components() {
            match comp {
                std::path::Component::CurDir => {}
                std::path::Component::ParentDir => {
                    out.pop();
                }
                other => out.push(other),
            }
        }
        out
    }

    fn check_dir_file(dir: &File, label: &str) -> Result<(), String> {
        let meta = dir.metadata().map_err(|_| format!("{label} unreadable"))?;
        if !meta.is_dir() {
            return Err(format!("{label} is not a directory"));
        }
        let euid = unsafe { geteuid() };
        if meta.uid() != euid {
            return Err(format!("{label} is owned by another user"));
        }
        if (meta.mode() & 0o022) != 0 {
            return Err(format!("{label} is group or world writable"));
        }
        Ok(())
    }

    fn open_child_dir(
        parent: &File,
        name: &CString,
        parent_path: &Path,
        child_name: &str,
        label: &str,
    ) -> Result<File, String> {
        let fd = unsafe {
            openat(
                parent.as_raw_fd(),
                name.as_ptr(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
            )
        };
        if fd >= 0 {
            return Ok(unsafe { File::from_raw_fd(fd) });
        }
        let err = io::Error::last_os_error();
        if err.kind() == io::ErrorKind::NotFound {
            return Err(format!("{label} missing"));
        }
        match fs::symlink_metadata(parent_path.join(child_name)) {
            Ok(meta) if meta.file_type().is_symlink() => Err(format!("{label} is a symlink")),
            Ok(_) => Err(format!("{label} is not a directory")),
            Err(_) => Err(format!("{label} unreadable")),
        }
    }

    pub struct Dirs {
        _parent: File,
        home: File,
        hooks: File,
    }

    impl Dirs {
        pub fn open(create: bool) -> Result<Self, String> {
            let home = absolutize(&brigade_home());
            if create {
                let mut builder = fs::DirBuilder::new();
                builder.recursive(true).mode(0o700);
                builder
                    .create(&home)
                    .map_err(|e| format!("cannot create the Brigade home: {e}"))?;
            }
            let Some(parent_path) = home.parent() else {
                return Err("the Brigade home unreadable".to_string());
            };
            let Some(home_name_os) = home.file_name() else {
                return Err("the Brigade home unreadable".to_string());
            };
            let home_name = CString::new(home_name_os.as_bytes())
                .map_err(|_| "the Brigade home unreadable".to_string())?;
            let home_name_str = home_name_os.to_string_lossy().into_owned();

            let parent = fs::OpenOptions::new()
                .read(true)
                .custom_flags(O_DIRECTORY | O_CLOEXEC)
                .open(parent_path)
                .map_err(|e| {
                    if e.kind() == io::ErrorKind::NotFound {
                        "the Brigade home missing".to_string()
                    } else {
                        "the Brigade home unreadable".to_string()
                    }
                })?;
            let pmeta = parent
                .metadata()
                .map_err(|_| "the Brigade home's parent unreadable".to_string())?;
            let euid = unsafe { geteuid() };
            if pmeta.uid() != euid && pmeta.uid() != 0 {
                return Err("the Brigade home's parent is owned by another user".to_string());
            }
            if (pmeta.mode() & 0o022) != 0 && (pmeta.mode() & S_ISVTX) == 0 {
                return Err(
                    "the Brigade home's parent is writable by others without the sticky bit"
                        .to_string(),
                );
            }

            let home_file = open_child_dir(
                &parent,
                &home_name,
                parent_path,
                &home_name_str,
                "the Brigade home",
            )?;
            check_dir_file(&home_file, "the Brigade home")?;

            let marker_dir_c = CString::new(MARKER_DIR).expect("static marker dir");
            if create {
                let rc = unsafe { mkdirat(home_file.as_raw_fd(), marker_dir_c.as_ptr(), 0o700) };
                if rc != 0 {
                    let err = io::Error::last_os_error();
                    if err.kind() != io::ErrorKind::AlreadyExists {
                        return Err(format!("cannot create {MARKER_DIR}/: {err}"));
                    }
                }
            }

            let hooks_label = format!("{MARKER_DIR}/");
            let hooks_file =
                open_child_dir(&home_file, &marker_dir_c, &home, MARKER_DIR, &hooks_label)?;
            check_dir_file(&hooks_file, &hooks_label)?;

            Ok(Self {
                _parent: parent,
                home: home_file,
                hooks: hooks_file,
            })
        }

        pub fn home_identity(&self) -> Option<[u64; 2]> {
            let meta = self.home.metadata().ok()?;
            Some([meta.dev(), meta.ino()])
        }

        pub fn load_marker(&self) -> Result<Value, String> {
            let name = CString::new(MARKER_NAME).expect("static marker name");
            let fd = unsafe {
                openat(
                    self.hooks.as_raw_fd(),
                    name.as_ptr(),
                    O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                )
            };
            if fd < 0 {
                let err = io::Error::last_os_error();
                if err.kind() == io::ErrorKind::NotFound {
                    return Err(NOT_ENABLED.to_string());
                }
                return Err("marker unreadable".to_string());
            }
            let mut file = unsafe { File::from_raw_fd(fd) };
            let meta = file
                .metadata()
                .map_err(|_| "marker unreadable".to_string())?;
            if !meta.is_file() {
                return Err("marker is not a regular file".to_string());
            }
            let euid = unsafe { geteuid() };
            if meta.uid() != euid {
                return Err("marker owned by another user".to_string());
            }
            if (meta.mode() & 0o077) != 0 {
                return Err("marker readable or writable by others".to_string());
            }
            if meta.size() > MARKER_MAX_BYTES {
                return Err("marker too large".to_string());
            }
            let mut data = Vec::new();
            std::io::Read::by_ref(&mut file)
                .take(MARKER_MAX_BYTES + 1)
                .read_to_end(&mut data)
                .map_err(|_| "marker unreadable".to_string())?;
            if (data.len() as u64) > MARKER_MAX_BYTES {
                return Err("marker too large".to_string());
            }
            let text = std::str::from_utf8(&data).map_err(|_| "marker unreadable".to_string())?;
            let val: Value =
                serde_json::from_str(text).map_err(|_| "marker unreadable".to_string())?;
            if val.is_object() {
                Ok(val)
            } else {
                Err("marker malformed or from an older Brigade".to_string())
            }
        }

        pub fn write_marker(&self, body: &str) -> io::Result<()> {
            let tmp_name = format!(".{MARKER_NAME}.{}.tmp", std::process::id());
            let tmp_c = CString::new(tmp_name.as_bytes()).expect("valid tmp name");
            let dst_c = CString::new(MARKER_NAME).expect("static marker name");
            let fd = unsafe {
                openat(
                    self.hooks.as_raw_fd(),
                    tmp_c.as_ptr(),
                    O_WRONLY | O_CREAT | O_TRUNC | O_NOFOLLOW | O_CLOEXEC,
                    0o600u32,
                )
            };
            if fd < 0 {
                return Err(io::Error::last_os_error());
            }
            let write_result = (|| -> io::Result<()> {
                let mut file = unsafe { File::from_raw_fd(fd) };
                file.set_permissions(Permissions::from_mode(0o600))?;
                file.write_all(body.as_bytes())?;
                file.sync_all()?;
                Ok(())
            })();
            if let Err(err) = write_result {
                unsafe {
                    unlinkat(self.hooks.as_raw_fd(), tmp_c.as_ptr(), 0);
                }
                return Err(err);
            }
            let rc = unsafe {
                renameat(
                    self.hooks.as_raw_fd(),
                    tmp_c.as_ptr(),
                    self.hooks.as_raw_fd(),
                    dst_c.as_ptr(),
                )
            };
            if rc != 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    unlinkat(self.hooks.as_raw_fd(), tmp_c.as_ptr(), 0);
                }
                return Err(err);
            }
            Ok(())
        }

        pub fn unlink_marker(&self) -> io::Result<()> {
            let dst_c = CString::new(MARKER_NAME).expect("static marker name");
            let rc = unsafe { unlinkat(self.hooks.as_raw_fd(), dst_c.as_ptr(), 0) };
            if rc != 0 {
                let err = io::Error::last_os_error();
                if err.kind() != io::ErrorKind::NotFound {
                    return Err(err);
                }
            }
            Ok(())
        }
    }

    pub fn read_problem() -> Option<String> {
        let dirs = match Dirs::open(false) {
            Ok(d) => d,
            Err(refused) => {
                return Some(if refused.ends_with(" missing") {
                    NOT_ENABLED.to_string()
                } else {
                    refused
                });
            }
        };
        let loaded = match dirs.load_marker() {
            Ok(v) => v,
            Err(reason) => return Some(reason),
        };
        validate_marker(&loaded, dirs.home_identity())
    }

    pub fn write_audience(audience_value: &str) -> Option<String> {
        if audience_value == LOCAL && current_machine_id().is_none() && !MACHINE_ID_OPTIONAL {
            return Some(NO_MACHINE_ID.to_string());
        }
        let dirs = match Dirs::open(true) {
            Ok(d) => d,
            Err(refused) => return Some(refused),
        };
        let body = match make_marker_body(audience_value, dirs.home_identity()) {
            Ok(b) => b,
            Err(refused) => return Some(refused),
        };
        if let Err(err) = dirs.write_marker(&body) {
            return Some(format!("cannot write {}: {err}", marker_path().display()));
        }
        None
    }

    pub fn opt_out_host() -> bool {
        let Ok(dirs) = Dirs::open(true) else {
            return read_problem().is_some();
        };
        let _ = dirs.write_marker(&connector_body());
        if dirs.unlink_marker().is_ok() {
            return true;
        }
        match dirs.load_marker() {
            Ok(val) => {
                val.get("v").and_then(Value::as_i64) == Some(MARKER_VERSION)
                    && val.get("audience").and_then(Value::as_str) == Some(CONNECTOR)
            }
            Err(_) => false,
        }
    }
}

#[cfg(not(unix))]
mod windows_impl {
    use super::*;
    use crate::hooks::paths::operator_home;

    fn home_in_profile() -> bool {
        let Some(profile) = env::var_os("USERPROFILE")
            .filter(|v| !v.is_empty())
            .map(PathBuf::from)
            .or_else(operator_home)
        else {
            return false;
        };
        let Ok(profile_real) = fs::canonicalize(profile) else {
            return false;
        };
        let Ok(home_real) = fs::canonicalize(brigade_home()) else {
            return false;
        };
        home_real.starts_with(profile_real)
    }

    pub fn read_problem() -> Option<String> {
        if !home_in_profile() {
            return Some(OUTSIDE_PROFILE.to_string());
        }
        let path = marker_path();
        let meta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => {
                return Some(NOT_ENABLED.to_string());
            }
            Err(_) => return Some("marker unreadable".to_string()),
        };
        if !meta.is_file() {
            return Some("marker is not a regular file".to_string());
        }
        if meta.len() > MARKER_MAX_BYTES {
            return Some("marker too large".to_string());
        }
        let Ok(text) = fs::read_to_string(&path) else {
            return Some("marker unreadable".to_string());
        };
        let Ok(val) = serde_json::from_str::<Value>(&text) else {
            return Some("marker unreadable".to_string());
        };
        validate_marker(&val, None)
    }

    pub fn write_audience(audience_value: &str) -> Option<String> {
        if audience_value == LOCAL && current_machine_id().is_none() && !MACHINE_ID_OPTIONAL {
            return Some(NO_MACHINE_ID.to_string());
        }
        if audience_value == LOCAL && !home_in_profile() {
            return Some(OUTSIDE_PROFILE.to_string());
        }
        let path = marker_path();
        if let Some(parent) = path.parent() {
            if let Err(err) = fs::create_dir_all(parent) {
                return Some(format!("cannot write {}: {err}", path.display()));
            }
        }
        let body = match make_marker_body(audience_value, None) {
            Ok(b) => b,
            Err(refused) => return Some(refused),
        };
        if let Err(err) = fs::write(&path, body) {
            return Some(format!("cannot write {}: {err}", path.display()));
        }
        None
    }

    pub fn opt_out_host() -> bool {
        let path = marker_path();
        if let Some(parent) = path.parent() {
            let _ = fs::create_dir_all(parent);
        }
        let _ = fs::write(&path, connector_body());
        match fs::remove_file(&path) {
            Ok(()) => true,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => true,
            Err(_) => fs::read_to_string(&path)
                .ok()
                .and_then(|t| serde_json::from_str::<Value>(&t).ok())
                .is_some_and(|v| {
                    v.get("v").and_then(Value::as_i64) == Some(MARKER_VERSION)
                        && v.get("audience").and_then(Value::as_str) == Some(CONNECTOR)
                }),
        }
    }
}

/// Why the marker does not grant `local` here, or `None` when it does.
pub fn marker_problem() -> Option<String> {
    #[cfg(unix)]
    {
        unix_impl::read_problem()
    }
    #[cfg(not(unix))]
    {
        windows_impl::read_problem()
    }
}

/// `local` only with a valid marker and no narrowing environment, else `connector`.
pub fn audience() -> &'static str {
    if env_narrows() || marker_problem().is_some() {
        CONNECTOR
    } else {
        LOCAL
    }
}

/// Opt this host in to local recall. Returns why it refused, or `None` once the marker is valid.
pub fn write_marker() -> Option<String> {
    if env_narrows() {
        return Some("this environment marks the session as remote".to_string());
    }
    #[cfg(unix)]
    let write_err = unix_impl::write_audience(LOCAL);
    #[cfg(not(unix))]
    let write_err = windows_impl::write_audience(LOCAL);
    write_err.or_else(marker_problem)
}

/// Opt this host out. Returns a fixed refusal unless recall is left on connector.
pub fn opt_out() -> Option<String> {
    #[cfg(unix)]
    let done = unix_impl::opt_out_host();
    #[cfg(not(unix))]
    let done = windows_impl::opt_out_host();
    if done {
        None
    } else {
        Some(format!("{OPT_OUT_FAILED} ({})", marker_path().display()))
    }
}

/// `(status, name, detail)` for doctor: `"ok"` with a valid marker, `"warn"` / `"info"` otherwise.
pub fn doctor_check(recall_active: bool) -> (String, String, String) {
    let name = "claude hooks: recall audience".to_string();
    if env_narrows() {
        return (
            "warn".to_string(),
            name,
            "this environment marks the session as remote, so recall withholds private-class text"
                .to_string(),
        );
    }
    match marker_problem() {
        None => (
            "ok".to_string(),
            name,
            format!("local recall enabled ({})", marker_path().display()),
        ),
        Some(ref problem) if problem == NOT_ENABLED => (
            if recall_active { "warn" } else { "info" }.to_string(),
            name,
            format!(
                "{NOT_ENABLED}, so recall withholds private-class text; run `{OPT_IN_COMMAND}`"
            ),
        ),
        Some(problem) => (
            "warn".to_string(),
            name,
            format!(
                "local recall marker refused: {problem} ({}), so recall withholds private-class text; fix it, then run `{OPT_IN_COMMAND}`",
                marker_path().display()
            ),
        ),
    }
}
