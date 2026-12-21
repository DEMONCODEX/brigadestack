//! Held-directory no-follow I/O and verified open(2) flags for Unix hook code.
//!
//! The flag constants are only defined for OS/architecture combinations whose
//! values match the deployed libc/kernel ABI. Unsupported Unix targets fail at
//! compile time instead of silently dropping `O_NOFOLLOW`/`O_DIRECTORY`.

use std::ffi::{CStr, CString, OsStr, OsString, c_char, c_int, c_void};
use std::fs::{self, File};
use std::io::{self, Read, Write};
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, Instant, SystemTime};

#[cfg(any(
    target_os = "android",
    not(any(target_os = "linux", target_os = "macos", target_os = "ios"))
))]
compile_error!(
    "hook Unix I/O flags are only verified for Linux (supported arches), macOS, and iOS; add verified constants before building on Android or other Unix targets"
);

#[cfg(all(
    target_os = "linux",
    not(any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    ))
))]
compile_error!(
    "hook Unix open(2) flags are not verified for this Linux/Android architecture; add verified constants before building here"
);

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
pub const O_NOFOLLOW: i32 = 0o100000;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "aarch64",
        target_arch = "arm",
        target_arch = "powerpc",
        target_arch = "powerpc64"
    )
))]
pub const O_DIRECTORY: i32 = 0o40000;

#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
pub const O_NOFOLLOW: i32 = 0o400000;
#[cfg(all(
    target_os = "linux",
    any(
        target_arch = "x86",
        target_arch = "x86_64",
        target_arch = "riscv64",
        target_arch = "s390x",
        target_arch = "loongarch64"
    )
))]
pub const O_DIRECTORY: i32 = 0o200000;

#[cfg(target_os = "linux")]
pub const O_NONBLOCK: i32 = 0o4000;
#[cfg(target_os = "linux")]
pub const O_CLOEXEC: i32 = 0o2000000;
#[cfg(target_os = "linux")]
pub const O_RDWR: i32 = 0o2;
#[cfg(target_os = "linux")]
pub const O_WRONLY: i32 = 0o1;
#[cfg(target_os = "linux")]
pub const O_CREAT: i32 = 0o100;
#[cfg(target_os = "linux")]
pub const O_EXCL: i32 = 0o200;
#[cfg(target_os = "linux")]
pub const O_APPEND: i32 = 0o2000;
#[cfg(target_os = "linux")]
pub const O_TRUNC: i32 = 0o1000;

#[cfg(any(target_os = "macos", target_os = "ios"))]
pub const O_NOFOLLOW: i32 = 0x0100;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub const O_NONBLOCK: i32 = 0x0004;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub const O_DIRECTORY: i32 = 0x100000;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub const O_CLOEXEC: i32 = 0x1000000;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub const O_RDWR: i32 = 0x0002;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub const O_WRONLY: i32 = 0x0001;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub const O_CREAT: i32 = 0x0200;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub const O_EXCL: i32 = 0x0800;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub const O_APPEND: i32 = 0x0008;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub const O_TRUNC: i32 = 0x0400;

#[cfg(target_os = "linux")]
pub const O_RDONLY: i32 = 0;
#[cfg(target_os = "linux")]
const O_PATH: i32 = 0o10000000;
#[cfg(any(target_os = "macos", target_os = "ios"))]
pub const O_RDONLY: i32 = 0;

#[cfg(target_os = "linux")]
const ELOOP: i32 = 40;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const ELOOP: i32 = 62;
#[cfg(target_os = "linux")]
const ENXIO: i32 = 6;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const ENXIO: i32 = 6;
#[cfg(target_os = "linux")]
const EOPNOTSUPP: i32 = 95;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const EOPNOTSUPP: i32 = 45;
#[cfg(target_os = "linux")]
const EISDIR: i32 = 21;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const EISDIR: i32 = 21;
#[cfg(target_os = "linux")]
const ENOTDIR: i32 = 20;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const ENOTDIR: i32 = 20;
#[cfg(target_os = "linux")]
const EINTR: i32 = 4;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const EINTR: i32 = 4;
#[cfg(target_os = "linux")]
const EAGAIN: i32 = 11;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const EAGAIN: i32 = 35;
#[cfg(target_os = "linux")]
const EEXIST: i32 = 17;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const EEXIST: i32 = 17;
#[cfg(target_os = "linux")]
const AT_REMOVEDIR: i32 = 0x200;
#[cfg(any(target_os = "macos", target_os = "ios"))]
const AT_REMOVEDIR: i32 = 0x80;

static REPLACE_SEQ: AtomicU64 = AtomicU64::new(0);

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn renameat2(
        olddirfd: i32,
        oldpath: *const c_char,
        newdirfd: i32,
        newpath: *const c_char,
        flags: u32,
    ) -> i32;
}

unsafe extern "C" {
    fn openat(dirfd: i32, pathname: *const c_char, flags: i32, ...) -> i32;
    fn mkdirat(dirfd: i32, pathname: *const c_char, mode: u32) -> i32;
    fn renameat(
        olddirfd: i32,
        oldpath: *const c_char,
        newdirfd: i32,
        newpath: *const c_char,
    ) -> i32;
    fn unlinkat(dirfd: i32, pathname: *const c_char, flags: i32) -> i32;
    fn fdopendir(fd: i32) -> *mut c_void;
    fn closedir(dirp: *mut c_void) -> i32;
    fn close(fd: i32) -> i32;
    fn flock(fd: i32, operation: i32) -> i32;
}

#[cfg(target_os = "linux")]
#[repr(C)]
struct Dirent {
    d_ino: u64,
    d_off: i64,
    d_reclen: u16,
    d_type: u8,
    d_name: [c_char; 256],
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
#[repr(C)]
struct Dirent {
    d_ino: u64,
    d_seekoff: u64,
    d_reclen: u16,
    d_namlen: u16,
    d_type: u8,
    d_name: [c_char; 1024],
}

#[cfg(target_os = "linux")]
unsafe extern "C" {
    fn readdir64(dirp: *mut c_void) -> *mut Dirent;
    fn __errno_location() -> *mut i32;
}

#[cfg(any(target_os = "macos", target_os = "ios"))]
unsafe extern "C" {
    #[cfg_attr(
        all(target_os = "macos", target_arch = "x86_64"),
        link_name = "readdir$INODE64"
    )]
    fn readdir(dirp: *mut c_void) -> *mut Dirent;
    fn __error() -> *mut i32;
}

unsafe fn next_dir_entry(dirp: *mut c_void) -> *mut Dirent {
    #[cfg(target_os = "linux")]
    unsafe {
        readdir64(dirp)
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    unsafe {
        readdir(dirp)
    }
}

unsafe fn cvt_fd(fd: c_int) -> io::Result<File> {
    if fd < 0 {
        Err(io::Error::last_os_error())
    } else {
        Ok(unsafe { File::from_raw_fd(fd) })
    }
}

/// Open `name` relative to a held directory descriptor with the caller's flags.
pub fn open_child(dir: &File, name: &str, flags: i32, mode: u32) -> io::Result<File> {
    let name = CString::new(name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "NUL in child name"))?;
    let fd = unsafe { openat(dir.as_raw_fd(), name.as_ptr(), flags, mode) };
    unsafe { cvt_fd(fd) }
}

/// Strip trailing `/` separators so POSIX path resolution cannot force-deref a
/// symlink via a trailing slash; keep the filesystem root `/`.
fn strip_trailing_slashes(path: &Path) -> PathBuf {
    let mut bytes = path.as_os_str().as_bytes().to_vec();
    while bytes.len() > 1 && bytes.last() == Some(&b'/') {
        bytes.pop();
    }
    PathBuf::from(OsStr::from_bytes(&bytes).to_os_string())
}

/// Open a directory path without following a final symlink.
pub fn open_directory_nofollow(path: &Path) -> io::Result<File> {
    let normalized = strip_trailing_slashes(path);
    let mut opts = fs::OpenOptions::new();
    opts.read(true)
        .custom_flags(O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    opts.open(normalized)
}

fn dev_ino(meta: &fs::Metadata) -> (u64, u64) {
    (meta.dev(), meta.ino())
}

fn errno_ptr() -> *mut i32 {
    #[cfg(target_os = "linux")]
    unsafe {
        __errno_location()
    }
    #[cfg(any(target_os = "macos", target_os = "ios"))]
    unsafe {
        __error()
    }
}

/// Distinguishes containment/integrity violations (fail closed) from ordinary
/// filesystem I/O failures such as read-only workspaces or permission denied
/// (fail open with degraded envelope).
#[derive(Debug, Clone)]
pub enum AnchoredError {
    Integrity(String),
    Io(String),
}

impl std::fmt::Display for AnchoredError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Integrity(msg) | Self::Io(msg) => f.write_str(msg),
        }
    }
}

fn classify_os_error(context: &str, err: io::Error) -> AnchoredError {
    if matches!(
        err.raw_os_error(),
        Some(ELOOP | ENOTDIR | EISDIR | ENXIO | EOPNOTSUPP)
    ) {
        AnchoredError::Integrity(format!("{context}: {err}"))
    } else {
        AnchoredError::Io(format!("{context}: {err}"))
    }
}

/// A held, no-follow chain from an existing root directory down through
/// fixed components. Missing components are reported as `Ok(None)`, matching
/// Python's `FileNotFoundError` handling; any other failure is integrity.
pub struct AnchoredDir {
    root_path: PathBuf,
    root: File,
    components: Vec<String>,
    chain: Vec<File>,
}

impl AnchoredDir {
    pub fn open_chain(root_path: &Path, components: &[&str]) -> Result<Option<Self>, String> {
        let root_path = strip_trailing_slashes(root_path);
        let root = match open_directory_nofollow(&root_path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(format!("could not open target directory: {err}")),
        };
        let mut chain = Vec::with_capacity(components.len());
        let mut parent = &root;
        for name in components {
            let child = match open_child(
                parent,
                name,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                0,
            ) {
                Ok(file) => file,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(format!("could not open {name}: {err}")),
            };
            chain.push(child);
            parent = chain.last().expect("just pushed");
        }
        let anchored = Self {
            root_path,
            root,
            components: components.iter().map(|name| (*name).to_string()).collect(),
            chain,
        };
        anchored.validate()?;
        Ok(Some(anchored))
    }

    /// Typed variant of [`Self::open_chain`] distinguishing integrity from I/O errors.
    pub fn open_chain_typed(
        root_path: &Path,
        components: &[&str],
    ) -> Result<Option<Self>, AnchoredError> {
        let root_path = strip_trailing_slashes(root_path);
        let root = match open_directory_nofollow(&root_path) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(classify_os_error("could not open target directory", err)),
        };
        let mut chain = Vec::with_capacity(components.len());
        let mut parent = &root;
        for name in components {
            let child = match open_child(
                parent,
                name,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                0,
            ) {
                Ok(file) => file,
                Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
                Err(err) => return Err(classify_os_error(&format!("could not open {name}"), err)),
            };
            chain.push(child);
            parent = chain.last().expect("just pushed");
        }
        let anchored = Self {
            root_path,
            root,
            components: components.iter().map(|name| (*name).to_string()).collect(),
            chain,
        };
        anchored.validate().map_err(AnchoredError::Integrity)?;
        Ok(Some(anchored))
    }

    /// Open or create a held, no-follow chain beneath an existing root directory.
    ///
    /// Never follows a symlink at `root_path` or any component in `components`.
    /// When `leaf_mode` is provided, the final directory component has its mode
    /// tightened after creation/open.
    pub fn ensure_chain(
        root_path: &Path,
        components: &[&str],
        leaf_mode: Option<u32>,
    ) -> Result<Self, String> {
        Self::ensure_chain_typed(root_path, components, leaf_mode).map_err(|e| e.to_string())
    }

    /// Typed variant of [`Self::ensure_chain`] distinguishing integrity violations
    /// from ordinary filesystem I/O errors (e.g. read-only or permission-denied dirs).
    pub fn ensure_chain_typed(
        root_path: &Path,
        components: &[&str],
        leaf_mode: Option<u32>,
    ) -> Result<Self, AnchoredError> {
        let root_path = strip_trailing_slashes(root_path);
        let root = open_directory_nofollow(&root_path)
            .map_err(|err| classify_os_error("could not open target directory", err))?;
        let mut chain = Vec::with_capacity(components.len());
        let mut parent = &root;
        for (idx, name) in components.iter().enumerate() {
            validate_child_name(name).map_err(AnchoredError::Integrity)?;
            let is_leaf = idx + 1 == components.len();
            let dir_mode = if is_leaf {
                leaf_mode.unwrap_or(0o755)
            } else {
                0o755
            };
            let (child, created) = match open_child(
                parent,
                name,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                0,
            ) {
                Ok(file) => (file, false),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {
                    let cname = CString::new(name.as_bytes()).map_err(|_| {
                        AnchoredError::Integrity("NUL in directory component".to_string())
                    })?;
                    let rc = unsafe { mkdirat(parent.as_raw_fd(), cname.as_ptr(), dir_mode) };
                    let created_here = if rc == 0 {
                        true
                    } else {
                        let mkdir_err = io::Error::last_os_error();
                        if mkdir_err.kind() != io::ErrorKind::AlreadyExists {
                            return Err(classify_os_error(
                                &format!("could not create {name}"),
                                mkdir_err,
                            ));
                        }
                        false
                    };
                    let opened = open_child(
                        parent,
                        name,
                        O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                        0,
                    )
                    .map_err(|err| classify_os_error(&format!("could not open {name}"), err))?;
                    (opened, created_here)
                }
                Err(err) => {
                    return Err(classify_os_error(&format!("could not open {name}"), err));
                }
            };
            if is_leaf {
                if let Some(mode) = leaf_mode {
                    if created {
                        let _ = child.set_permissions(fs::Permissions::from_mode(mode));
                    } else if let Ok(meta) = child.metadata() {
                        let current = meta.permissions().mode() & 0o7777;
                        let tightened = current & mode;
                        if tightened != current {
                            let _ = child.set_permissions(fs::Permissions::from_mode(tightened));
                        }
                    }
                }
            }
            chain.push(child);
            parent = chain.last().expect("just pushed");
        }
        let anchored = Self {
            root_path,
            root,
            components: components.iter().map(|name| (*name).to_string()).collect(),
            chain,
        };
        anchored.validate().map_err(AnchoredError::Integrity)?;
        Ok(anchored)
    }

    fn leaf(&self) -> &File {
        self.chain.last().unwrap_or(&self.root)
    }

    /// Revalidate the root and every named child against the held descriptors.
    pub fn validate(&self) -> Result<(), String> {
        let root_named = fs::symlink_metadata(&self.root_path)
            .map_err(|err| format!("target directory changed: {err}"))?;
        if root_named.file_type().is_symlink() || !root_named.is_dir() {
            return Err("target directory is not a plain directory".to_string());
        }
        let root_held = self
            .root
            .metadata()
            .map_err(|err| format!("target directory unreadable: {err}"))?;
        if dev_ino(&root_named) != dev_ino(&root_held) {
            return Err("target directory changed during I/O".to_string());
        }
        let mut parent = &self.root;
        for (index, name) in self.components.iter().enumerate() {
            let child = open_child(
                parent,
                name,
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                0,
            )
            .map_err(|err| format!("session directory changed: {err}"))?;
            let named = child
                .metadata()
                .map_err(|err| format!("session directory unreadable: {err}"))?;
            let held = self.chain[index]
                .metadata()
                .map_err(|err| format!("held session directory unreadable: {err}"))?;
            if dev_ino(&named) != dev_ino(&held) {
                return Err("session directory changed during I/O".to_string());
            }
            parent = &self.chain[index];
        }
        Ok(())
    }

    /// Read at most `limit` raw child names from the held leaf directory.
    pub fn child_names(&self, limit: usize) -> Result<Vec<OsString>, String> {
        if limit == 0 {
            return Ok(Vec::new());
        }
        self.validate()?;
        let leaf = self.leaf();
        let dot = CString::new(".").expect("static dot");
        let fd = unsafe {
            openat(
                leaf.as_raw_fd(),
                dot.as_ptr(),
                O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
                0,
            )
        };
        if fd < 0 {
            return Err(format!(
                "could not open session directory: {}",
                io::Error::last_os_error()
            ));
        }
        let dirp = unsafe { fdopendir(fd) };
        if dirp.is_null() {
            let err = io::Error::last_os_error();
            unsafe {
                close(fd);
            }
            return Err(format!("could not enumerate session directory: {err}"));
        }
        let mut names = Vec::new();
        let mut read_err: Option<i32> = None;
        unsafe {
            *errno_ptr() = 0;
            while names.len() < limit {
                let entry = next_dir_entry(dirp);
                if entry.is_null() {
                    let errno = *errno_ptr();
                    if errno != 0 {
                        read_err = Some(errno);
                    }
                    break;
                }
                let name_ptr = std::ptr::addr_of!((*entry).d_name).cast::<c_char>();
                let cname = CStr::from_ptr(name_ptr);
                let bytes = cname.to_bytes();
                if bytes == b"." || bytes == b".." {
                    continue;
                }
                names.push(OsStr::from_bytes(bytes).to_os_string());
            }
            closedir(dirp);
        }
        if let Some(errno) = read_err {
            return Err(format!(
                "could not enumerate session directory: {}",
                io::Error::from_raw_os_error(errno)
            ));
        }
        self.validate()?;
        Ok(names)
    }

    /// Open and read a contained regular file from the held leaf directory.
    ///
    /// Symlinks, FIFOs, directories, and multi-link files are refused; missing
    /// files return `Ok(None)`. The chain is revalidated before and after read.
    pub fn read_regular(&self, name: &str, max_bytes: usize) -> Result<Option<Vec<u8>>, String> {
        validate_child_name(name)?;
        self.validate()?;
        let leaf = self.leaf();
        let mut file = match open_child(
            leaf,
            name,
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
            0,
        ) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => {
                self.validate()?;
                return Ok(None);
            }
            Err(err) => return Err(format!("open failed: {err}")),
        };
        let meta = file
            .metadata()
            .map_err(|err| format!("fstat failed: {err}"))?;
        if !meta.is_file() || meta.nlink() > 1 {
            return Err("not a single-link regular file".to_string());
        }
        let mut buf = Vec::new();
        std::io::Read::take(&mut file, max_bytes as u64)
            .read_to_end(&mut buf)
            .map_err(|err| format!("read failed: {err}"))?;
        self.validate()?;
        Ok(Some(buf))
    }

    /// Return a child file's mtime only when it is a regular file.
    ///
    /// Linux uses `O_PATH | O_NOFOLLOW` so special files are never opened for
    /// read and unreadable regular files still yield fstat metadata. Other
    /// Unix targets fall back to a non-blocking no-follow open and skip entries
    /// whose type cannot be opened safely.
    pub fn candidate_mtime(&self, name: &str) -> Result<Option<SystemTime>, String> {
        validate_child_name(name)?;
        let leaf = self.leaf();
        #[cfg(target_os = "linux")]
        const CANDIDATE_FLAGS: i32 = O_PATH | O_NOFOLLOW | O_CLOEXEC;
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        const CANDIDATE_FLAGS: i32 = O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC;
        let file = match open_child(leaf, name, CANDIDATE_FLAGS, 0) {
            Ok(file) => file,
            Err(err)
                if err.kind() == io::ErrorKind::NotFound
                    || err.raw_os_error() == Some(ELOOP)
                    || matches!(
                        err.raw_os_error(),
                        Some(code)
                            if code == ENXIO || code == EOPNOTSUPP || code == EISDIR || code == ENOTDIR
                    ) =>
            {
                return Ok(None);
            }
            Err(err) => return Err(format!("open failed: {err}")),
        };
        let meta = file
            .metadata()
            .map_err(|err| format!("fstat failed: {err}"))?;
        if !meta.is_file() {
            return Ok(None);
        }
        meta.modified()
            .map(Some)
            .map_err(|err| format!("mtime failed: {err}"))
    }

    /// Open (creating if needed) a single-link regular lock file under the held
    /// leaf directory and take an exclusive advisory `flock` within a bounded wait.
    pub fn lock_exclusive(&self, name: &str) -> Result<File, String> {
        self.lock_exclusive_typed(name).map_err(|e| e.to_string())
    }

    /// Typed variant of [`Self::lock_exclusive`].
    pub fn lock_exclusive_typed(&self, name: &str) -> Result<File, AnchoredError> {
        validate_child_name(name).map_err(AnchoredError::Integrity)?;
        self.validate().map_err(AnchoredError::Integrity)?;
        let file = open_child(
            self.leaf(),
            name,
            O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK,
            0o600,
        )
        .map_err(|err| classify_os_error("lock open failed", err))?;
        let meta = file
            .metadata()
            .map_err(|err| classify_os_error("lock fstat failed", err))?;
        if !meta.is_file() || meta.nlink() != 1 {
            return Err(AnchoredError::Integrity(
                "lock file is not a single-link regular file".to_string(),
            ));
        }
        let _ = file.set_permissions(fs::Permissions::from_mode(0o600));
        let deadline = Instant::now() + Duration::from_millis(250);
        loop {
            // LOCK_EX | LOCK_NB
            let rc = unsafe { flock(file.as_raw_fd(), 2 | 4) };
            if rc == 0 {
                break;
            }
            let err = io::Error::last_os_error();
            let code = err.raw_os_error();
            if code == Some(EINTR) {
                continue;
            }
            if code == Some(EAGAIN) {
                if Instant::now() >= deadline {
                    return Err(AnchoredError::Io("session state lock busy".to_string()));
                }
                std::thread::sleep(Duration::from_millis(5));
                continue;
            }
            return Err(classify_os_error("lock failed", err));
        }
        // Revalidate the locked inode is still the named single-link regular file.
        let named = open_child(
            self.leaf(),
            name,
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
            0,
        )
        .map_err(|err| classify_os_error("lock revalidation failed", err))?;
        let named_meta = named
            .metadata()
            .map_err(|err| classify_os_error("lock revalidation fstat failed", err))?;
        let held_meta = file
            .metadata()
            .map_err(|err| classify_os_error("lock held fstat failed", err))?;
        if !named_meta.is_file()
            || named_meta.nlink() != 1
            || dev_ino(&named_meta) != dev_ino(&held_meta)
        {
            return Err(AnchoredError::Integrity(
                "lock file changed while acquiring".to_string(),
            ));
        }
        self.validate().map_err(AnchoredError::Integrity)?;
        Ok(file)
    }

    /// Read at most `max_bytes` from the tail of a contained single-link regular file.
    pub fn read_tail_regular(
        &self,
        name: &str,
        max_bytes: usize,
    ) -> Result<Option<Vec<u8>>, String> {
        use std::io::{Read, Seek, SeekFrom};
        validate_child_name(name)?;
        self.validate()?;
        let leaf = self.leaf();
        let mut file = match open_child(
            leaf,
            name,
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
            0,
        ) {
            Ok(file) => file,
            Err(err) if err.kind() == io::ErrorKind::NotFound => return Ok(None),
            Err(err) => return Err(format!("open failed: {err}")),
        };
        let meta = file
            .metadata()
            .map_err(|err| format!("fstat failed: {err}"))?;
        if !meta.is_file() || meta.nlink() > 1 {
            return Err("not a single-link regular file".to_string());
        }
        let len = meta.len();
        let want = (max_bytes as u64).min(len);
        if want < len {
            file.seek(SeekFrom::End(-(want as i64)))
                .map_err(|err| format!("seek failed: {err}"))?;
        }
        let mut buf = Vec::new();
        std::io::Read::take(&mut file, want)
            .read_to_end(&mut buf)
            .map_err(|err| format!("read failed: {err}"))?;
        self.validate()?;
        Ok(Some(buf))
    }

    /// Atomically write a regular file inside the held leaf directory.
    ///
    /// Refuses symlinked, non-regular, or multi-link existing destinations and
    /// revalidates the entire directory chain before and after replacement.
    pub fn write_file_atomic(&self, name: &str, data: &[u8], mode: u32) -> Result<(), String> {
        self.write_file_atomic_typed(name, data, mode)
            .map_err(|e| e.to_string())
    }

    /// Typed variant of [`Self::write_file_atomic`].
    pub fn write_file_atomic_typed(
        &self,
        name: &str,
        data: &[u8],
        mode: u32,
    ) -> Result<(), AnchoredError> {
        validate_child_name(name).map_err(AnchoredError::Integrity)?;
        self.validate().map_err(AnchoredError::Integrity)?;
        let leaf = self.leaf();
        match open_child(
            leaf,
            name,
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
            0,
        ) {
            Ok(existing) => {
                let meta = existing
                    .metadata()
                    .map_err(|err| classify_os_error("fstat failed", err))?;
                if !meta.is_file() || meta.nlink() > 1 {
                    return Err(AnchoredError::Integrity(
                        "destination is not a single-link regular file".to_string(),
                    ));
                }
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => {}
            Err(err) => return Err(classify_os_error("destination check failed", err)),
        }
        replace_file_atomic(leaf, name, data, mode)
            .map_err(|err| classify_os_error("write failed", err))?;
        self.validate().map_err(AnchoredError::Integrity)?;
        Ok(())
    }

    /// Remove a contained file inside the held leaf directory, ignoring missing files.
    pub fn unlink_file(&self, name: &str) -> Result<(), String> {
        validate_child_name(name)?;
        self.validate()?;
        let leaf = self.leaf();
        let cname = CString::new(name.as_bytes()).map_err(|_| "NUL in child name".to_string())?;
        let rc = unsafe { unlinkat(leaf.as_raw_fd(), cname.as_ptr(), 0) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() != io::ErrorKind::NotFound {
                return Err(format!("unlink failed: {err}"));
            }
        }
        self.validate()?;
        Ok(())
    }

    /// Atomically rename a contained file within the held leaf directory.
    pub fn rename_file(&self, old_name: &str, new_name: &str) -> Result<bool, String> {
        validate_child_name(old_name)?;
        validate_child_name(new_name)?;
        self.validate()?;
        let leaf = self.leaf();
        let cold =
            CString::new(old_name.as_bytes()).map_err(|_| "NUL in child name".to_string())?;
        let cnew =
            CString::new(new_name.as_bytes()).map_err(|_| "NUL in child name".to_string())?;
        let rc = unsafe {
            renameat(
                leaf.as_raw_fd(),
                cold.as_ptr(),
                leaf.as_raw_fd(),
                cnew.as_ptr(),
            )
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if err.kind() == io::ErrorKind::NotFound {
                return Ok(false);
            }
            return Err(format!("rename failed: {err}"));
        }
        self.validate()?;
        Ok(true)
    }

    /// Rename inside the held leaf without overwriting an existing destination when supported.
    pub fn rename_file_noreplace(&self, old_name: &str, new_name: &str) -> Result<bool, String> {
        validate_child_name(old_name)?;
        validate_child_name(new_name)?;
        self.validate()?;
        let leaf = self.leaf();
        let cold =
            CString::new(old_name.as_bytes()).map_err(|_| "NUL in child name".to_string())?;
        let cnew =
            CString::new(new_name.as_bytes()).map_err(|_| "NUL in child name".to_string())?;
        #[cfg(target_os = "linux")]
        let rc = unsafe {
            // RENAME_NOREPLACE = 1
            renameat2(
                leaf.as_raw_fd(),
                cold.as_ptr(),
                leaf.as_raw_fd(),
                cnew.as_ptr(),
                1,
            )
        };
        #[cfg(any(target_os = "macos", target_os = "ios"))]
        let rc = {
            match open_child(
                leaf,
                new_name,
                O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
                0,
            ) {
                Ok(_) => return Ok(false),
                Err(err) if err.kind() == io::ErrorKind::NotFound => {}
                Err(err) => return Err(format!("destination check failed: {err}")),
            }
            unsafe {
                renameat(
                    leaf.as_raw_fd(),
                    cold.as_ptr(),
                    leaf.as_raw_fd(),
                    cnew.as_ptr(),
                )
            }
        };
        if rc != 0 {
            let err = io::Error::last_os_error();
            let code = err.raw_os_error();
            if err.kind() == io::ErrorKind::NotFound || code == Some(EEXIST) {
                return Ok(false);
            }
            return Err(format!("rename failed: {err}"));
        }
        self.validate()?;
        Ok(true)
    }

    /// Remove an empty child directory of the held leaf directory, ignoring missing/non-empty.
    pub fn remove_empty_dir(&self, name: &str) -> Result<(), String> {
        validate_child_name(name)?;
        self.validate()?;
        let leaf = self.leaf();
        let cname = CString::new(name.as_bytes()).map_err(|_| "NUL in child name".to_string())?;
        let rc = unsafe { unlinkat(leaf.as_raw_fd(), cname.as_ptr(), AT_REMOVEDIR) };
        if rc != 0 {
            let err = io::Error::last_os_error();
            if !matches!(
                err.raw_os_error(),
                Some(code) if code == 2 || code == 39 || code == 66 || code == 20
            ) {
                return Err(format!("rmdir failed: {err}"));
            }
        }
        Ok(())
    }

    /// Append one diagnostic line to a bounded private regular file inside the held leaf.
    pub fn append_bounded_log(
        &self,
        name: &str,
        line: &[u8],
        max_bytes: usize,
        mode: u32,
    ) -> Result<(), String> {
        validate_child_name(name)?;
        if max_bytes == 0 {
            return Ok(());
        }
        self.validate()?;
        let line = if line.len() > max_bytes {
            let text = String::from_utf8_lossy(line);
            let mut out = Vec::with_capacity(max_bytes);
            for ch in text.chars() {
                let mut buf = [0u8; 4];
                let encoded = ch.encode_utf8(&mut buf);
                if out.len() + encoded.len() >= max_bytes {
                    break;
                }
                out.extend_from_slice(encoded.as_bytes());
            }
            out.push(b'\n');
            out
        } else {
            line.to_vec()
        };
        let existing_len = match open_child(
            self.leaf(),
            name,
            O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
            0,
        ) {
            Ok(file) => {
                let meta = file
                    .metadata()
                    .map_err(|err| format!("fstat failed: {err}"))?;
                if !meta.is_file() || meta.nlink() > 1 {
                    return Err("log destination is not a single-link regular file".to_string());
                }
                Some(usize::try_from(meta.len()).unwrap_or(usize::MAX))
            }
            Err(err) if err.kind() == io::ErrorKind::NotFound => None,
            Err(err) => return Err(format!("log destination check failed: {err}")),
        };
        if existing_len.is_some_and(|len| len.saturating_add(line.len()) > max_bytes) {
            let keep_existing = max_bytes.saturating_sub(line.len());
            let existing = self
                .read_tail_regular(name, keep_existing.saturating_add(1))?
                .unwrap_or_default();
            let tail = if existing.len() > keep_existing {
                &existing[existing.len() - keep_existing..]
            } else {
                &existing[..]
            };
            let trimmed = match tail.iter().position(|&b| b == b'\n') {
                Some(pos) => &tail[pos + 1..],
                None => tail,
            };
            let mut combined = Vec::with_capacity(trimmed.len() + line.len());
            combined.extend_from_slice(trimmed);
            combined.extend_from_slice(&line);
            if combined.len() > max_bytes {
                let drop = combined.len() - max_bytes;
                combined.drain(..drop);
                if let Some(pos) = combined.iter().position(|&b| b == b'\n') {
                    combined.drain(..=pos);
                }
            }
            return self.write_file_atomic(name, &combined, mode);
        }
        let mut file = open_child(
            self.leaf(),
            name,
            O_WRONLY | O_CREAT | O_APPEND | O_NOFOLLOW | O_CLOEXEC,
            mode,
        )
        .map_err(|err| format!("log open failed: {err}"))?;
        let meta = file
            .metadata()
            .map_err(|err| format!("log fstat failed: {err}"))?;
        if !meta.is_file() || meta.nlink() > 1 {
            return Err("log file is not a single-link regular file".to_string());
        }
        let _ = file.set_permissions(fs::Permissions::from_mode(mode));
        file.write_all(&line)
            .map_err(|err| format!("log write failed: {err}"))?;
        self.validate()?;
        Ok(())
    }
}

fn validate_child_name(name: &str) -> Result<(), String> {
    if name.is_empty() || name == "." || name == ".." || name.contains('/') || name.contains('\0') {
        return Err("path component is not a single contained name".to_string());
    }
    Ok(())
}

/// Atomically replace `name` inside a held directory, creating a private temp.
pub fn replace_file_atomic(dir: &File, name: &str, data: &[u8], mode: u32) -> io::Result<()> {
    validate_child_name(name).map_err(|msg| io::Error::new(io::ErrorKind::InvalidInput, msg))?;
    let seq = REPLACE_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_name = format!(".{name}.{}.{seq}.tmp", std::process::id());
    let tmp_c = CString::new(tmp_name.as_bytes()).expect("valid temp name");
    let dst_c = CString::new(name.as_bytes()).expect("valid child name");
    let fd = unsafe {
        openat(
            dir.as_raw_fd(),
            tmp_c.as_ptr(),
            O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC,
            mode,
        )
    };
    if fd < 0 {
        return Err(io::Error::last_os_error());
    }
    let write_res = (|| -> io::Result<()> {
        let mut file = unsafe { File::from_raw_fd(fd) };
        file.set_permissions(fs::Permissions::from_mode(mode))?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        unsafe {
            unlinkat(dir.as_raw_fd(), tmp_c.as_ptr(), 0);
        }
        return Err(err);
    }
    let rc = unsafe {
        renameat(
            dir.as_raw_fd(),
            tmp_c.as_ptr(),
            dir.as_raw_fd(),
            dst_c.as_ptr(),
        )
    };
    if rc != 0 {
        let err = io::Error::last_os_error();
        unsafe {
            unlinkat(dir.as_raw_fd(), tmp_c.as_ptr(), 0);
        }
        return Err(err);
    }
    dir.sync_all()?;
    Ok(())
}

/// Fsync the resolved parent directory after a rename, matching Python localio.
pub fn fsync_directory(path: &Path) -> io::Result<()> {
    let resolved = fs::canonicalize(path)?;
    let dir = open_directory_nofollow(&resolved)?;
    if !dir.metadata()?.is_dir() {
        return Err(io::Error::other("atomic-write parent is not a directory"));
    }
    dir.sync_all()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn child_names_excludes_dot_entries_from_limit() {
        let tmp = tempfile::TempDir::new().unwrap();
        let sub = tmp.path().join("sessions");
        fs::create_dir(&sub).unwrap();
        fs::write(sub.join("a.json"), b"{}").unwrap();
        fs::write(sub.join("b.json"), b"{}").unwrap();

        let held = AnchoredDir::open_chain(tmp.path(), &["sessions"])
            .unwrap()
            .expect("sessions dir exists");
        let mut names: Vec<String> = held
            .child_names(2)
            .unwrap()
            .into_iter()
            .map(|n| n.to_string_lossy().into_owned())
            .collect();
        names.sort();
        assert_eq!(names, vec!["a.json", "b.json"]);
    }

    #[test]
    fn append_bounded_log_caps_single_line_and_rotates_to_tail() {
        let tmp = tempfile::TempDir::new().unwrap();
        let held = AnchoredDir::ensure_chain(tmp.path(), &["logs"], Some(0o700)).unwrap();
        let huge = format!("{}\n", "z".repeat(200));
        held.append_bounded_log("hook.log", huge.as_bytes(), 64, 0o600)
            .unwrap();
        let data = held.read_regular("hook.log", 128).unwrap().unwrap();
        assert!(data.len() <= 64);
        for i in 0..8 {
            let line = format!("line-{i}-{}\n", "x".repeat(20));
            held.append_bounded_log("hook.log", line.as_bytes(), 64, 0o600)
                .unwrap();
        }
        let data = held.read_regular("hook.log", 128).unwrap().unwrap();
        assert!(data.len() <= 64);
        let text = String::from_utf8_lossy(&data);
        assert!(text.contains("line-7-"), "newest line must survive: {text}");
        assert!(
            !text.contains("line-0-"),
            "oldest line should rotate out: {text}"
        );
    }
}
