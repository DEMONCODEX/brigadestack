//! Receipt lifecycle parity for `brigade work verify run`:
//! - identity capture (`changes.patch` + `changes_patch_sha256` + tree-stability check)
//! - markdown summary (`summary.md`)
//! - canonical JSON digest, command log digests, and optional HMAC signing / workspace signing
//! - config-driven retention and archival (`verify_runs_keep`, `verify_archive_enabled`,
//!   `verify_archive_dir`, integrity checks, append-only `index.jsonl`)

use std::collections::BTreeMap;
use std::ffi::OsString;
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Component, Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use brigade_memory::pyjson::{self, Style};
use brigade_verify_engine::sha256_hex;
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use crate::commands::work_verify::{py_field, verify_runs_root};
use crate::commands::work_verify_run::{format_utc_iso, read_worktree_identity, run_git_bounded};

pub(super) const DEFAULT_VERIFY_RUNS_KEEP: usize = 50;
pub(super) const DEFAULT_VERIFY_ARCHIVE_DIR: &str = ".brigade/work/verify-archive";
const VERIFY_ARCHIVE_INDEX_NAME: &str = "index.jsonl";
const VERIFY_ARCHIVE_INDEX_SCHEMA: &str = "brigade.verify_archive_index.v1";
const VERIFY_ARCHIVE_INDEX_SCHEMA_VERSION: u64 = 1;
const KEY_ENV: &str = "BRIGADE_RECEIPT_SIGNING_KEY_FILE";
const KEY_NAME: &str = "receipt-signing-key";
const PATCH_TIMEOUT: Duration = Duration::from_secs(30);
const UNTRACKED_ENUM_TIMEOUT: Duration = Duration::from_secs(120);
const UNTRACKED_ENUM_BUDGET_BYTES: usize = 16 * 1024 * 1024;
const WORKSPACE_SIGN_DOMAIN: &str = "brigade.work-verify.v1\n";

static STAGING_COUNTER: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone)]
pub(super) struct CapturedIdentity {
    pub baseline_commit: Option<String>,
    pub tree_fingerprint: Option<String>,
    pub tree_fingerprint_head: Option<String>,
    pub changes_patch_sha256: Option<String>,
}

impl CapturedIdentity {
    fn unavailable() -> Self {
        Self {
            baseline_commit: None,
            tree_fingerprint: None,
            tree_fingerprint_head: None,
            changes_patch_sha256: None,
        }
    }
}

pub(super) fn hex_encode(bytes: &[u8]) -> String {
    let mut out = String::with_capacity(bytes.len() * 2);
    for b in bytes {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{b:02x}");
    }
    out
}

fn hex_decode(raw: &str) -> Result<Vec<u8>, String> {
    let bytes = raw.as_bytes();
    let mut out = Vec::with_capacity(bytes.len() / 2);
    let mut i = 0usize;
    while i < bytes.len() {
        if bytes[i].is_ascii_whitespace() {
            i += 1;
            continue;
        }
        if i + 1 >= bytes.len() {
            return Err("hex string must have even length".into());
        }
        let hi = (bytes[i] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex character".to_string())?;
        let lo = (bytes[i + 1] as char)
            .to_digit(16)
            .ok_or_else(|| "invalid hex character".to_string())?;
        out.push(((hi << 4) | lo) as u8);
        i += 2;
    }
    Ok(out)
}

pub(super) fn sha256_bytes_hex(bytes: &[u8]) -> String {
    sha256_hex(bytes)
}

/// Minimal streaming SHA-256 (FIPS 180-4) so large log files are hashed in
/// bounded chunks without pulling an extra crate into `brigade-cli`.
struct StreamingSha256 {
    state: [u32; 8],
    buf: [u8; 64],
    buf_len: usize,
    total_bytes: u64,
}

impl StreamingSha256 {
    const K: [u32; 64] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4,
        0xab1c5ed5, 0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe,
        0x9bdc06a7, 0xc19bf174, 0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f,
        0x4a7484aa, 0x5cb0a9dc, 0x76f988da, 0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967, 0x27b70a85, 0x2e1b2138, 0x4d2c6dfc,
        0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85, 0xa2bfe8a1, 0xa81a664b,
        0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070, 0x19a4c116,
        0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7,
        0xc67178f2,
    ];

    fn new() -> Self {
        Self {
            state: [
                0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab,
                0x5be0cd19,
            ],
            buf: [0u8; 64],
            buf_len: 0,
            total_bytes: 0,
        }
    }

    fn compress(state: &mut [u32; 8], block: &[u8; 64]) {
        let mut w = [0u32; 64];
        for i in 0..16 {
            w[i] = u32::from_be_bytes([
                block[i * 4],
                block[i * 4 + 1],
                block[i * 4 + 2],
                block[i * 4 + 3],
            ]);
        }
        for i in 16..64 {
            let s0 = w[i - 15].rotate_right(7) ^ w[i - 15].rotate_right(18) ^ (w[i - 15] >> 3);
            let s1 = w[i - 2].rotate_right(17) ^ w[i - 2].rotate_right(19) ^ (w[i - 2] >> 10);
            w[i] = w[i - 16]
                .wrapping_add(s0)
                .wrapping_add(w[i - 7])
                .wrapping_add(s1);
        }
        let (mut a, mut b, mut c, mut d, mut e, mut f, mut g, mut h) = (
            state[0], state[1], state[2], state[3], state[4], state[5], state[6], state[7],
        );
        for (&k, &wi) in Self::K.iter().zip(w.iter()) {
            let s1 = e.rotate_right(6) ^ e.rotate_right(11) ^ e.rotate_right(25);
            let ch = (e & f) ^ ((!e) & g);
            let t1 = h
                .wrapping_add(s1)
                .wrapping_add(ch)
                .wrapping_add(k)
                .wrapping_add(wi);
            let s0 = a.rotate_right(2) ^ a.rotate_right(13) ^ a.rotate_right(22);
            let maj = (a & b) ^ (a & c) ^ (b & c);
            let t2 = s0.wrapping_add(maj);
            h = g;
            g = f;
            f = e;
            e = d.wrapping_add(t1);
            d = c;
            c = b;
            b = a;
            a = t1.wrapping_add(t2);
        }
        for (s, v) in state.iter_mut().zip([a, b, c, d, e, f, g, h]) {
            *s = s.wrapping_add(v);
        }
    }

    fn update(&mut self, mut data: &[u8]) {
        self.total_bytes = self.total_bytes.wrapping_add(data.len() as u64);
        if self.buf_len > 0 {
            let need = 64 - self.buf_len;
            let take = need.min(data.len());
            self.buf[self.buf_len..self.buf_len + take].copy_from_slice(&data[..take]);
            self.buf_len += take;
            data = &data[take..];
            if self.buf_len == 64 {
                let block = self.buf;
                Self::compress(&mut self.state, &block);
                self.buf_len = 0;
            }
        }
        let mut chunks = data.chunks_exact(64);
        for chunk in &mut chunks {
            let mut block = [0u8; 64];
            block.copy_from_slice(chunk);
            Self::compress(&mut self.state, &block);
        }
        let rem = chunks.remainder();
        if !rem.is_empty() {
            self.buf[..rem.len()].copy_from_slice(rem);
            self.buf_len = rem.len();
        }
    }

    fn finalize(mut self) -> [u8; 32] {
        let bit_len = self.total_bytes.wrapping_mul(8);
        let mut tail = [0u8; 128];
        tail[..self.buf_len].copy_from_slice(&self.buf[..self.buf_len]);
        tail[self.buf_len] = 0x80;
        let tail_len = if self.buf_len < 56 { 64 } else { 128 };
        tail[tail_len - 8..tail_len].copy_from_slice(&bit_len.to_be_bytes());
        for chunk in tail[..tail_len].chunks_exact(64) {
            let mut block = [0u8; 64];
            block.copy_from_slice(chunk);
            Self::compress(&mut self.state, &block);
        }
        let mut out = [0u8; 32];
        for (i, word) in self.state.iter().enumerate() {
            out[i * 4..(i + 1) * 4].copy_from_slice(&word.to_be_bytes());
        }
        out
    }
}

pub(super) fn file_sha256(path: &Path) -> Result<String, String> {
    let mut file = File::open(path).map_err(|err| format!("opening {}: {err}", path.display()))?;
    let mut hasher = StreamingSha256::new();
    let mut buf = vec![0u8; 64 * 1024];
    loop {
        let n = file
            .read(&mut buf)
            .map_err(|err| format!("reading {}: {err}", path.display()))?;
        if n == 0 {
            break;
        }
        hasher.update(&buf[..n]);
    }
    Ok(hex_encode(&hasher.finalize()))
}

/// Canonical sorted-key compact JSON SHA-256 digest matching Python
/// `localio.canonical_json_digest(payload, exclude_keys=...)`.
///
/// `exclude_keys` applies to the top-level object only.
pub(super) fn canonical_json_digest(
    payload: &JsonMap<String, JsonValue>,
    exclude_keys: &[&str],
) -> String {
    let filtered: JsonMap<String, JsonValue> = payload
        .iter()
        .filter(|(key, _)| !exclude_keys.contains(&key.as_str()))
        .map(|(k, v)| (k.clone(), v.clone()))
        .collect();
    let rendered = pyjson::dumps(&JsonValue::Object(filtered), Style::Compact);
    sha256_bytes_hex(rendered.as_bytes())
}

/// RFC 2104 HMAC-SHA256 lowercase hex digest.
pub(super) fn hmac_sha256_hex(key: &[u8], message: &[u8]) -> String {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        let mut h = StreamingSha256::new();
        h.update(key);
        block[..32].copy_from_slice(&h.finalize());
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = StreamingSha256::new();
    inner.update(&block.map(|b| b ^ 0x36));
    inner.update(message);
    let inner_digest = inner.finalize();

    let mut outer = StreamingSha256::new();
    outer.update(&block.map(|b| b ^ 0x5c));
    outer.update(&inner_digest);
    hex_encode(&outer.finalize())
}

fn key_id(key: &[u8]) -> String {
    sha256_bytes_hex(key)[..8].to_string()
}

fn expand_tilde(raw: &str) -> PathBuf {
    if raw == "~" || raw.starts_with("~/") || raw.starts_with("~\\") {
        let home = std::env::var_os("HOME")
            .or_else(|| std::env::var_os("USERPROFILE"))
            .map(PathBuf::from);
        if let Some(home) = home {
            if raw == "~" {
                return home;
            }
            return home.join(&raw[2..]);
        }
    }
    PathBuf::from(raw)
}

fn signing_key_path(target: &Path) -> PathBuf {
    if let Ok(configured) = std::env::var(KEY_ENV) {
        if !configured.is_empty() {
            return expand_tilde(&configured);
        }
    }
    let resolved = fs::canonicalize(target).unwrap_or_else(|_| target.to_path_buf());
    resolved.join(".brigade").join(KEY_NAME)
}

/// Load the optional legacy receipt signing key (`BRIGADE_RECEIPT_SIGNING_KEY_FILE`
/// or `<target>/.brigade/receipt-signing-key`).
///
/// Returns `Ok(None)` when the key file does not exist; `Err` when present but
/// malformed or unreadable (matching Python `receipt_signing.load_key`).
pub(super) fn load_key(target: &Path) -> Result<Option<(Vec<u8>, String)>, String> {
    let path = signing_key_path(target);
    if !path.is_file() {
        return Ok(None);
    }
    let raw = fs::read_to_string(&path)
        .map_err(|err| format!("reading signing key {}: {err}", path.display()))?;
    let key = hex_decode(&raw)?;
    if key.len() != 32 {
        return Err(format!(
            "receipt signing key must be 32 bytes: {}",
            path.display()
        ));
    }
    let id = key_id(&key);
    Ok(Some((key, id)))
}

/// Fixed-path confined workspace authority key (`.brigade/receipt-signing-key`).
///
/// Never honors `BRIGADE_RECEIPT_SIGNING_KEY_FILE` and verifies regular-file,
/// single-link, current-owner, and private-mode (`0o077 == 0`) confinement on Unix.
#[cfg(unix)]
pub(super) fn load_workspace_key(target: &Path) -> Option<(Vec<u8>, String)> {
    use std::os::unix::fs::MetadataExt;

    unsafe extern "C" {
        fn getuid() -> u32;
    }

    let resolved_target = fs::canonicalize(target).ok()?;
    let brigade_dir = resolved_target.join(".brigade");
    let dir_meta = fs::symlink_metadata(&brigade_dir).ok()?;
    if dir_meta.file_type().is_symlink() || !dir_meta.is_dir() {
        return None;
    }
    let path = brigade_dir.join(KEY_NAME);
    let link_meta = fs::symlink_metadata(&path).ok()?;
    if link_meta.file_type().is_symlink() || !link_meta.is_file() {
        return None;
    }
    let mut file = File::open(&path).ok()?;
    let before = file.metadata().ok()?;
    let current_uid = unsafe { getuid() };
    if !before.is_file()
        || before.nlink() != 1
        || before.uid() != current_uid
        || (before.mode() & 0o077) != 0
        || before.size() > 256
    {
        return None;
    }
    let mut data = Vec::new();
    Read::by_ref(&mut file)
        .take(257)
        .read_to_end(&mut data)
        .ok()?;
    let after = file.metadata().ok()?;
    let live = fs::symlink_metadata(&path).ok()?;
    if before.dev() != after.dev()
        || before.ino() != after.ino()
        || before.mode() != after.mode()
        || before.nlink() != after.nlink()
        || before.uid() != after.uid()
        || before.gid() != after.gid()
        || before.size() != after.size()
        || before.mtime_nsec() != after.mtime_nsec()
        || before.ctime_nsec() != after.ctime_nsec()
        || (live.dev(), live.ino()) != (before.dev(), before.ino())
        || !live.is_file()
        || data.len() as u64 != before.size()
    {
        return None;
    }
    let text = std::str::from_utf8(&data).ok()?;
    let key = hex_decode(text).ok()?;
    if key.len() != 32 {
        return None;
    }
    let id = key_id(&key);
    Some((key, id))
}

#[cfg(not(unix))]
pub(super) fn load_workspace_key(_target: &Path) -> Option<(Vec<u8>, String)> {
    None
}

/// Collect bounded Git patch (`changes.patch`) matching Python
/// `runguard.collect_changes_patch(target, patch_path, count_tracked=False)`.
pub(super) fn collect_changes_patch(target: &Path, patch_path: &Path) -> Result<(), String> {
    if let Some(parent) = patch_path.parent() {
        fs::create_dir_all(parent)
            .map_err(|err| format!("creating {}: {err}", parent.display()))?;
    }

    let tracked_args = vec![
        OsString::from("diff"),
        OsString::from("--binary"),
        OsString::from("--src-prefix=a/"),
        OsString::from("--dst-prefix=b/"),
        OsString::from("HEAD"),
    ];
    let tracked_out = run_git_bounded(target, &tracked_args, PATCH_TIMEOUT)
        .ok_or_else(|| "failed to collect tracked diff".to_string())?;
    if !tracked_out.status.success() {
        let detail = String::from_utf8_lossy(&tracked_out.stderr);
        return Err(format!("failed to collect tracked diff: {}", detail.trim()));
    }

    let untracked_args = vec![
        OsString::from("ls-files"),
        OsString::from("--others"),
        OsString::from("--exclude-standard"),
        OsString::from("-z"),
    ];
    let untracked_out = run_git_bounded(target, &untracked_args, UNTRACKED_ENUM_TIMEOUT)
        .ok_or_else(|| "failed to list untracked files".to_string())?;
    if !untracked_out.status.success() {
        let detail = String::from_utf8_lossy(&untracked_out.stderr);
        return Err(format!("failed to list untracked files: {}", detail.trim()));
    }
    if untracked_out.stdout.len() > UNTRACKED_ENUM_BUDGET_BYTES {
        return Err(format!(
            "failed to list untracked files: untracked-path list exceeded {UNTRACKED_ENUM_BUDGET_BYTES} byte enumeration limit"
        ));
    }

    let mut untracked: Vec<String> = untracked_out
        .stdout
        .split(|&b| b == 0)
        .filter(|item| !item.is_empty())
        .map(|item| String::from_utf8_lossy(item).into_owned())
        .collect();
    untracked.sort();

    let mut combined: Vec<u8> = Vec::new();
    if !tracked_out.stdout.is_empty() {
        combined.extend_from_slice(&tracked_out.stdout);
        if !combined.ends_with(b"\n") {
            combined.push(b'\n');
        }
    }
    for relpath in untracked {
        let args = vec![
            OsString::from("diff"),
            OsString::from("--no-index"),
            OsString::from("--binary"),
            OsString::from("--src-prefix=a/"),
            OsString::from("--dst-prefix=b/"),
            OsString::from("--"),
            OsString::from("/dev/null"),
            OsString::from(&relpath),
        ];
        let out = run_git_bounded(target, &args, PATCH_TIMEOUT)
            .ok_or_else(|| format!("failed to collect untracked diff for {relpath}"))?;
        let code = out.status.code().unwrap_or(-1);
        if code != 0 && code != 1 {
            let detail = String::from_utf8_lossy(&out.stderr);
            return Err(format!(
                "failed to collect untracked diff for {relpath}: {}",
                detail.trim()
            ));
        }
        if !out.stdout.is_empty() {
            combined.extend_from_slice(&out.stdout);
            if !combined.ends_with(b"\n") {
                combined.push(b'\n');
            }
        }
    }

    fs::write(patch_path, &combined)
        .map_err(|err| format!("writing {}: {err}", patch_path.display()))?;
    Ok(())
}

/// Capture worktree identity (`baseline_commit`, `tree_fingerprint`,
/// `tree_fingerprint_head`, `changes.patch`, `changes_patch_sha256`).
///
/// Mirrors Python `verify_receipt_details._capture_verify_identity`:
/// re-fingerprints after collecting `changes.patch` and removes the patch +
/// returns unavailable identity if the tree changed during capture.
pub(super) fn capture_verify_identity(target: &Path, run_dir: &Path) -> CapturedIdentity {
    let patch_path = run_dir.join("changes.patch");
    let (Some(tree_before), Some(head_before)) = read_worktree_identity(target) else {
        return CapturedIdentity::unavailable();
    };
    if collect_changes_patch(target, &patch_path).is_err() {
        let _ = fs::remove_file(&patch_path);
        return CapturedIdentity::unavailable();
    }
    let Ok(patch_sha256) = file_sha256(&patch_path) else {
        let _ = fs::remove_file(&patch_path);
        return CapturedIdentity::unavailable();
    };
    let (tree_after, head_after) = read_worktree_identity(target);
    if tree_after.as_deref() != Some(tree_before.as_str())
        || head_after.as_deref() != Some(head_before.as_str())
    {
        let _ = fs::remove_file(&patch_path);
        return CapturedIdentity::unavailable();
    }
    CapturedIdentity {
        baseline_commit: Some(head_before.clone()),
        tree_fingerprint: Some(tree_before),
        tree_fingerprint_head: Some(head_before),
        changes_patch_sha256: Some(patch_sha256),
    }
}

/// Stamp `digests` (algorithm, sorted log hashes, canonical `receipt_sha256`,
/// optional HMAC `signature`/`key_id`, and optional confined
/// `workspace_signature`/`workspace_key_id`).
///
/// Fail-closed: removes `digests` on any digest or signing failure so a wrong
/// digest is never written.
pub(super) fn stamp_receipt_digests_and_signatures(
    target: &Path,
    run_dir: &Path,
    receipt: &mut JsonMap<String, JsonValue>,
) {
    let is_reused = receipt
        .get("reused_from")
        .and_then(JsonValue::as_str)
        .is_some_and(|s| !s.is_empty());

    let mut log_digests: BTreeMap<String, String> = BTreeMap::new();
    if !is_reused {
        if let Some(commands) = receipt.get("commands").and_then(JsonValue::as_array) {
            for command in commands {
                let Some(obj) = command.as_object() else {
                    continue;
                };
                for key in ["stdout_log_path", "stderr_log_path"] {
                    let Some(value) = obj
                        .get(key)
                        .and_then(JsonValue::as_str)
                        .filter(|s| !s.is_empty())
                    else {
                        continue;
                    };
                    let path = PathBuf::from(value);
                    let log_name = path
                        .strip_prefix(run_dir)
                        .map(|rel| rel.to_string_lossy().into_owned())
                        .unwrap_or_else(|_| {
                            path.file_name()
                                .map(|n| n.to_string_lossy().into_owned())
                                .unwrap_or_else(|| value.to_string())
                        });
                    if let Ok(digest) = file_sha256(&path) {
                        log_digests.insert(log_name, digest);
                    }
                }
            }
        }
    }

    let receipt_sha256 = canonical_json_digest(receipt, &["digests"]);
    let logs_map: JsonMap<String, JsonValue> = log_digests
        .into_iter()
        .map(|(k, v)| (k, JsonValue::String(v)))
        .collect();

    let mut digests = JsonMap::new();
    digests.insert("algorithm".into(), JsonValue::String("sha256".into()));
    digests.insert("logs".into(), JsonValue::Object(logs_map));
    digests.insert(
        "receipt_sha256".into(),
        JsonValue::String(receipt_sha256.clone()),
    );

    match load_key(target) {
        Ok(Some((key, id))) => {
            digests.insert(
                "signature".into(),
                JsonValue::String(hmac_sha256_hex(&key, receipt_sha256.as_bytes())),
            );
            digests.insert("key_id".into(), JsonValue::String(id));
        }
        Ok(None) => {}
        Err(_) => {
            receipt.remove("digests");
            return;
        }
    }

    if let Some((ws_key, ws_id)) = load_workspace_key(target) {
        let msg = format!("{WORKSPACE_SIGN_DOMAIN}{receipt_sha256}");
        digests.insert(
            "workspace_signature".into(),
            JsonValue::String(hmac_sha256_hex(&ws_key, msg.as_bytes())),
        );
        digests.insert("workspace_key_id".into(), JsonValue::String(ws_id));
    }

    receipt.insert("digests".into(), JsonValue::Object(digests));
}

/// Write `summary.md` matching Python `_write_verify_markdown`.
pub(super) fn write_verify_markdown(
    run_dir: &Path,
    receipt: &JsonMap<String, JsonValue>,
) -> Result<(), String> {
    let mut lines = vec![
        "# Brigade Work Verification".to_string(),
        String::new(),
        format!("- Run: `{}`", py_field(receipt, "run_id")),
        format!("- Status: {}", py_field(receipt, "status")),
        format!("- Target: `{}`", py_field(receipt, "target")),
        format!("- Started: {}", py_field(receipt, "started_at")),
        format!("- Completed: {}", py_field(receipt, "completed_at")),
        String::new(),
    ];

    let baseline = receipt
        .get("baseline_commit")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty());
    let fingerprint = receipt
        .get("tree_fingerprint")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty());
    let patch_hash = receipt
        .get("changes_patch_sha256")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty());
    if let (Some(baseline), Some(fingerprint), Some(patch_hash)) =
        (baseline, fingerprint, patch_hash)
    {
        lines.push(format!("- Baseline commit: `{baseline}`"));
        lines.push(format!("- Tree fingerprint: `{fingerprint}`"));
        lines.push(format!("- Patch hash: `{patch_hash}`"));
        lines.push(format!(
            "- verified tree {fingerprint} = baseline {baseline} + patch {patch_hash}"
        ));
    }
    if lines.last().is_some_and(|l| !l.is_empty()) {
        lines.push(String::new());
    }

    lines.push("## Commands".to_string());
    lines.push(String::new());
    if let Some(commands) = receipt.get("commands").and_then(JsonValue::as_array) {
        for command in commands {
            let Some(obj) = command.as_object() else {
                continue;
            };
            lines.push(format!(
                "- `{}`: exit={} status={}",
                py_field(obj, "command"),
                py_field(obj, "exit_code"),
                py_field(obj, "status"),
            ));
        }
    }

    lines.push(String::new());
    lines.push("## Evidence".to_string());
    lines.push(String::new());
    if let Some(evidence) = receipt.get("evidence").and_then(JsonValue::as_object) {
        if let Some(session) = evidence.get("session").and_then(JsonValue::as_object) {
            lines.push(format!(
                "- Session: `{}` status={}",
                py_field(session, "id"),
                py_field(session, "status"),
            ));
        }
        if let Some(latest) = evidence.get("latest_verify").and_then(JsonValue::as_object) {
            lines.push(format!(
                "- Previous verification: `{}` status={}",
                py_field(latest, "run_id"),
                py_field(latest, "status"),
            ));
        }
    }
    if let Some(delta) = receipt
        .get("code_graph_delta")
        .and_then(JsonValue::as_object)
    {
        let summary = delta
            .get("summary")
            .and_then(JsonValue::as_str)
            .filter(|s| !s.is_empty())
            .unwrap_or("code graph delta unavailable");
        lines.push(format!("- Code graph delta: {summary}"));
    }

    let mut content = lines.join("\n");
    content.push('\n');
    let path = run_dir.join("summary.md");
    fs::write(&path, content).map_err(|err| format!("writing {}: {err}", path.display()))
}

// ---------------------------------------------------------------------------
// Retention / Archive helpers
// ---------------------------------------------------------------------------

fn read_workspace_config(target: &Path) -> Option<JsonMap<String, JsonValue>> {
    for dir in [".brigade", ".solo-mise"] {
        let path = target.join(dir).join("config.json");
        let Ok(raw) = fs::read_to_string(&path) else {
            continue;
        };
        let stripped = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
        if let Ok(JsonValue::Object(map)) = serde_json::from_str::<JsonValue>(stripped) {
            return Some(map);
        }
    }
    None
}

pub(super) fn resolve_verify_runs_keep(target: &Path) -> usize {
    let Some(cfg) = read_workspace_config(target) else {
        return DEFAULT_VERIFY_RUNS_KEEP;
    };
    let Some(val) = cfg.get("verify_runs_keep") else {
        return DEFAULT_VERIFY_RUNS_KEEP;
    };
    if val.is_boolean() {
        return DEFAULT_VERIFY_RUNS_KEEP;
    }
    match val.as_u64().and_then(|n| usize::try_from(n).ok()) {
        Some(n) if n >= 1 => n,
        _ => DEFAULT_VERIFY_RUNS_KEEP,
    }
}

pub(super) fn resolve_verify_archive_config(target: &Path) -> Result<(bool, PathBuf), String> {
    let default_dir = target.join(DEFAULT_VERIFY_ARCHIVE_DIR);
    let Some(cfg) = read_workspace_config(target) else {
        return Ok((true, default_dir));
    };
    let enabled = match cfg.get("verify_archive_enabled") {
        None => true,
        Some(JsonValue::Bool(b)) => *b,
        Some(_) => return Err("verify_archive_enabled must be a boolean".into()),
    };
    let archive_dir = match cfg.get("verify_archive_dir") {
        None => default_dir,
        Some(JsonValue::String(raw)) if !raw.trim().is_empty() => {
            let expanded = expand_tilde(raw.trim());
            if expanded.is_absolute() {
                expanded
            } else {
                target.join(expanded)
            }
        }
        Some(_) => return Err("verify_archive_dir must be a non-empty string".into()),
    };
    Ok((enabled, archive_dir))
}

fn normalize_path_lexical(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for comp in path.components() {
        match comp {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

fn resolve_non_strict(path: &Path) -> PathBuf {
    if let Ok(canon) = fs::canonicalize(path) {
        return canon;
    }
    let mut tail: Vec<OsString> = Vec::new();
    let mut cur = path.to_path_buf();
    while !cur.exists() {
        if let Some(name) = cur.file_name() {
            tail.push(name.to_os_string());
        } else {
            break;
        }
        if !cur.pop() {
            break;
        }
    }
    let mut base = fs::canonicalize(&cur).unwrap_or_else(|_| normalize_path_lexical(&cur));
    for part in tail.into_iter().rev() {
        base.push(part);
    }
    normalize_path_lexical(&base)
}

pub(super) fn verify_archive_root(
    target: &Path,
    archive_root_override: Option<&Path>,
) -> Result<Option<PathBuf>, String> {
    let resolved = match archive_root_override {
        None => {
            let (enabled, path) = resolve_verify_archive_config(target)?;
            if !enabled {
                return Ok(None);
            }
            path
        }
        Some(override_path) => {
            let expanded = expand_tilde(&override_path.to_string_lossy());
            if expanded.is_absolute() {
                expanded
            } else {
                target.join(expanded)
            }
        }
    };
    let runs_root = resolve_non_strict(&verify_runs_root(target));
    let resolved = resolve_non_strict(&resolved);
    if resolved.starts_with(&runs_root) || runs_root.starts_with(&resolved) {
        return Err(format!(
            "verify archive root overlaps verify runs root: {}",
            resolved.display()
        ));
    }
    Ok(Some(resolved))
}

type TreeManifest = BTreeMap<String, (String, Option<String>)>;

fn verify_archive_tree_manifest(root: &Path) -> Result<TreeManifest, String> {
    let root_meta = fs::symlink_metadata(root).map_err(|err| {
        format!(
            "verify archive tree is unreadable: {}: {err}",
            root.display()
        )
    })?;
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return Err(format!(
            "verify archive tree is not a regular directory: {}",
            root.display()
        ));
    }
    let mut manifest = TreeManifest::new();
    let mut pending = vec![root.to_path_buf()];
    while let Some(dir) = pending.pop() {
        let mut children: Vec<PathBuf> = fs::read_dir(&dir)
            .map_err(|err| {
                format!(
                    "verify archive tree is unreadable: {}: {err}",
                    dir.display()
                )
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|err| {
                format!(
                    "verify archive tree is unreadable: {}: {err}",
                    dir.display()
                )
            })?
            .into_iter()
            .map(|e| e.path())
            .collect();
        children.sort();
        for child in children {
            let relative = child
                .strip_prefix(root)
                .map(|p| p.to_string_lossy().replace('\\', "/"))
                .map_err(|err| format!("verify archive entry path error: {err}"))?;
            let meta = fs::symlink_metadata(&child).map_err(|err| {
                format!(
                    "verify archive entry is unreadable: {}: {err}",
                    child.display()
                )
            })?;
            if meta.file_type().is_symlink() {
                return Err(format!(
                    "verify archive tree contains a symlink: {}",
                    child.display()
                ));
            }
            if meta.is_dir() {
                manifest.insert(relative, ("directory".into(), None));
                pending.push(child);
                continue;
            }
            if meta.is_file() {
                let sha = file_sha256(&child)?;
                manifest.insert(relative, ("file".into(), Some(sha)));
                continue;
            }
            return Err(format!(
                "verify archive tree contains a special file: {}",
                child.display()
            ));
        }
    }
    Ok(manifest)
}

fn copy_dir_regular(src: &Path, dst: &Path) -> Result<(), String> {
    fs::create_dir(dst).map_err(|err| format!("creating {}: {err}", dst.display()))?;
    let mut entries: Vec<PathBuf> = fs::read_dir(src)
        .map_err(|err| format!("reading {}: {err}", src.display()))?
        .collect::<Result<Vec<_>, _>>()
        .map_err(|err| format!("reading {}: {err}", src.display()))?
        .into_iter()
        .map(|e| e.path())
        .collect();
    entries.sort();
    for entry in entries {
        let meta = fs::symlink_metadata(&entry)
            .map_err(|err| format!("stating {}: {err}", entry.display()))?;
        if meta.file_type().is_symlink() {
            return Err(format!(
                "verify archive tree contains a symlink: {}",
                entry.display()
            ));
        }
        let name = entry
            .file_name()
            .ok_or_else(|| format!("missing filename for {}", entry.display()))?;
        let target = dst.join(name);
        if meta.is_dir() {
            copy_dir_regular(&entry, &target)?;
        } else if meta.is_file() {
            fs::copy(&entry, &target).map_err(|err| {
                format!("copying {} to {}: {err}", entry.display(), target.display())
            })?;
        } else {
            return Err(format!(
                "verify archive tree contains a special file: {}",
                entry.display()
            ));
        }
    }
    Ok(())
}

fn assert_archived_receipt_integrity(archived_receipt: &Path) -> Result<(), String> {
    let raw = fs::read_to_string(archived_receipt).map_err(|err| {
        format!(
            "verify archive receipt is unreadable: {}: {err}",
            archived_receipt.display()
        )
    })?;
    let parsed: JsonValue = serde_json::from_str(&raw).map_err(|err| {
        format!(
            "verify archive receipt is unreadable: {}: {err}",
            archived_receipt.display()
        )
    })?;
    let JsonValue::Object(payload) = parsed else {
        return Err(format!(
            "verify archive receipt is not a JSON object: {}",
            archived_receipt.display()
        ));
    };
    let Some(digests) = payload.get("digests").and_then(JsonValue::as_object) else {
        return Ok(());
    };
    let Some(expected) = digests
        .get("receipt_sha256")
        .and_then(JsonValue::as_str)
        .filter(|s| !s.is_empty())
    else {
        return Ok(());
    };
    let actual = canonical_json_digest(&payload, &["digests"]);
    if actual != expected {
        return Err(format!(
            "verify archive receipt digest mismatch: {}",
            archived_receipt.display()
        ));
    }
    Ok(())
}

fn read_receipt_json_object(dir: &Path) -> Option<JsonMap<String, JsonValue>> {
    let path = dir.join("receipt.json");
    let raw = fs::read_to_string(path).ok()?;
    let JsonValue::Object(map) = serde_json::from_str::<JsonValue>(&raw).ok()? else {
        return None;
    };
    Some(map)
}

fn build_archive_index_entry(
    run_dir: &Path,
    dest: &Path,
    receipt_file_sha256: Option<&str>,
    already_archived: bool,
) -> JsonValue {
    let receipt = read_receipt_json_object(dest);
    let digests = receipt
        .as_ref()
        .and_then(|r| r.get("digests"))
        .and_then(JsonValue::as_object);
    let run_id = run_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    json!({
        "schema": VERIFY_ARCHIVE_INDEX_SCHEMA,
        "schema_version": VERIFY_ARCHIVE_INDEX_SCHEMA_VERSION,
        "run_id": run_id,
        "archived_at": format_utc_iso(SystemTime::now()),
        "source_run_dir": run_dir.display().to_string(),
        "archive_run_dir": dest.display().to_string(),
        "already_archived": already_archived,
        "receipt_file_sha256": receipt_file_sha256,
        "receipt_schema_version": receipt.as_ref().and_then(|r| r.get("schema_version")).cloned().unwrap_or(JsonValue::Null),
        "receipt_sha256": digests.and_then(|d| d.get("receipt_sha256")).cloned().unwrap_or(JsonValue::Null),
        "signature": digests.and_then(|d| d.get("signature")).cloned().unwrap_or(JsonValue::Null),
        "key_id": digests.and_then(|d| d.get("key_id")).cloned().unwrap_or(JsonValue::Null),
        "status": receipt.as_ref().and_then(|r| r.get("status")).cloned().unwrap_or(JsonValue::Null),
        "started_at": receipt.as_ref().and_then(|r| r.get("started_at")).cloned().unwrap_or(JsonValue::Null),
        "completed_at": receipt.as_ref().and_then(|r| r.get("completed_at")).cloned().unwrap_or(JsonValue::Null),
    })
}

fn append_verify_archive_index(archive_root: &Path, entry: &JsonValue) -> Result<(), String> {
    let index_path = archive_root.join(VERIFY_ARCHIVE_INDEX_NAME);
    let mut file = OpenOptions::new()
        .create(true)
        .append(true)
        .open(&index_path)
        .map_err(|err| format!("opening {}: {err}", index_path.display()))?;
    let mut line = pyjson::dumps(entry, Style::Default);
    line.push('\n');
    file.write_all(line.as_bytes())
        .map_err(|err| format!("appending {}: {err}", index_path.display()))
}

fn staging_suffix() -> String {
    let seq = STAGING_COUNTER.fetch_add(1, Ordering::Relaxed);
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let seed = format!("{}:{}:{seq}", std::process::id(), nanos);
    sha256_bytes_hex(seed.as_bytes())[..8].to_string()
}

pub(super) fn archive_verify_run(run_dir: &Path, archive_root: &Path) -> Result<JsonValue, String> {
    let run_id = run_dir
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .ok_or_else(|| format!("invalid run_dir: {}", run_dir.display()))?;
    let dest = archive_root.join(&run_id);
    let source_manifest = verify_archive_tree_manifest(run_dir)?;
    let receipt_path = run_dir.join("receipt.json");
    let source_receipt_sha = if receipt_path.is_file() {
        Some(file_sha256(&receipt_path)?)
    } else {
        None
    };

    if fs::symlink_metadata(&dest).is_ok_and(|m| m.file_type().is_symlink()) {
        return Err(format!(
            "verify archive conflict: {} is a symlink",
            dest.display()
        ));
    }
    if dest.exists() {
        let dest_manifest = verify_archive_tree_manifest(&dest)?;
        if dest_manifest != source_manifest {
            return Err(format!(
                "verify archive conflict: {} already exists with different evidence",
                dest.display()
            ));
        }
        let dest_receipt = dest.join("receipt.json");
        let dest_sha = if dest_receipt.is_file() {
            Some(file_sha256(&dest_receipt)?)
        } else {
            None
        };
        if dest_sha != source_receipt_sha {
            return Err(format!(
                "verify archive conflict: {} already exists with different evidence",
                dest.display()
            ));
        }
        if dest_sha.is_some() {
            assert_archived_receipt_integrity(&dest_receipt)?;
        }
        let entry = build_archive_index_entry(run_dir, &dest, dest_sha.as_deref(), true);
        append_verify_archive_index(archive_root, &entry)?;
        return Ok(entry);
    }

    fs::create_dir_all(archive_root)
        .map_err(|err| format!("creating {}: {err}", archive_root.display()))?;
    let staging = archive_root.join(format!(".{run_id}.staging-{}", staging_suffix()));
    let result = (|| -> Result<(), String> {
        copy_dir_regular(run_dir, &staging)?;
        if verify_archive_tree_manifest(&staging)? != source_manifest {
            return Err(format!("verify archive copy tree mismatch: {run_id}"));
        }
        if let Some(expected_sha) = &source_receipt_sha {
            let copied_sha = file_sha256(&staging.join("receipt.json"))?;
            if &copied_sha != expected_sha {
                return Err(format!(
                    "verify archive copy integrity check failed: {run_id}"
                ));
            }
            assert_archived_receipt_integrity(&staging.join("receipt.json"))?;
        }
        fs::rename(&staging, &dest).map_err(|err| {
            format!(
                "renaming {} to {}: {err}",
                staging.display(),
                dest.display()
            )
        })?;
        if verify_archive_tree_manifest(run_dir)? != source_manifest {
            return Err(format!(
                "verify archive source changed during copy: {run_id}"
            ));
        }
        Ok(())
    })();
    if let Err(err) = result {
        let _ = fs::remove_dir_all(&staging);
        return Err(err);
    }

    let archived_receipt_sha = if source_receipt_sha.is_some() {
        Some(file_sha256(&dest.join("receipt.json"))?)
    } else {
        None
    };
    let entry = build_archive_index_entry(run_dir, &dest, archived_receipt_sha.as_deref(), false);
    append_verify_archive_index(archive_root, &entry)?;
    Ok(entry)
}

/// Cap retained verify-run directories, archiving receipt evidence before deletion.
///
/// Best-effort: never aborts a verify run; never deletes a stale run dir when
/// archival fails; ignores symlinked run dirs and overlapping archive roots.
pub(super) fn prune_verify_runs(
    target: &Path,
    keep_override: Option<usize>,
    archive_root_override: Option<&Path>,
    preserve_run_dir: Option<&Path>,
) -> usize {
    let keep = keep_override.unwrap_or_else(|| resolve_verify_runs_keep(target));
    let root = verify_runs_root(target);
    let Ok(root_meta) = fs::symlink_metadata(&root) else {
        return 0;
    };
    if root_meta.file_type().is_symlink() || !root_meta.is_dir() {
        return 0;
    }
    let resolved_archive = match verify_archive_root(target, archive_root_override) {
        Ok(path) => path,
        Err(_) => return 0,
    };

    let Ok(entries) = fs::read_dir(&root) else {
        return 0;
    };
    let mut run_dirs: Vec<PathBuf> = entries
        .flatten()
        .map(|e| e.path())
        .filter(|p| {
            fs::symlink_metadata(p).is_ok_and(|m| !m.file_type().is_symlink() && m.is_dir())
        })
        .collect();
    run_dirs.sort_by(|a, b| b.file_name().cmp(&a.file_name()));
    if let Some(preserve) = preserve_run_dir {
        if let Some(pos) = run_dirs.iter().position(|p| p == preserve) {
            let current = run_dirs.remove(pos);
            run_dirs.insert(0, current);
        }
    }
    if run_dirs.len() <= keep {
        return 0;
    }

    let mut removed = 0usize;
    for stale in run_dirs[keep..].iter().rev() {
        if preserve_run_dir.is_some_and(|p| p == stale) {
            continue;
        }
        if !stale.join("receipt.json").is_file() {
            continue;
        }
        if let Some(archive_root) = resolved_archive.as_deref() {
            if archive_verify_run(stale, archive_root).is_err() {
                continue;
            }
        }
        if fs::remove_dir_all(stale).is_ok() {
            removed += 1;
        }
    }
    removed
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn canonical_json_digest_excludes_only_top_level_digests() {
        let mut payload: JsonMap<String, JsonValue> = serde_json::from_value(json!({
            "b": 2,
            "a": {"digests": "kept"},
            "digests": {"algorithm": "sha256", "receipt_sha256": "ignored"}
        }))
        .unwrap();
        let d1 = canonical_json_digest(&payload, &["digests"]);
        payload.remove("digests");
        let d2 = canonical_json_digest(&payload, &["digests"]);
        assert_eq!(d1, d2);
        // Matches hashlib.sha256(b'{"a":{"digests":"kept"},"b":2}').hexdigest()
        let expected = sha256_bytes_hex(br#"{"a":{"digests":"kept"},"b":2}"#);
        assert_eq!(d1, expected);
    }

    #[test]
    fn hmac_sha256_matches_rfc4231_case_2() {
        // RFC 4231 Test Case 2: key = "Jefe", data = "what do ya want for nothing?"
        let mac = hmac_sha256_hex(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            mac,
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn verify_archive_root_rejects_overlap_both_ways() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        assert!(verify_archive_root(root, Some(Path::new(".brigade/work/verify-runs"))).is_err());
        assert!(
            verify_archive_root(root, Some(Path::new(".brigade/work/verify-runs/sub"))).is_err()
        );
        assert!(verify_archive_root(root, Some(Path::new(".brigade/work"))).is_err());
        assert!(verify_archive_root(root, Some(Path::new(".brigade/work/verify-archive"))).is_ok());
    }

    #[test]
    fn hex_decode_accepts_wrapped_keys_like_python_fromhex() {
        let wrapped = format!(
            "{}\n{} {}\n",
            "01".repeat(16),
            "02".repeat(8),
            "03".repeat(8)
        );
        let decoded = hex_decode(&wrapped).unwrap();
        assert_eq!(decoded.len(), 32);
        assert_eq!(&decoded[..16], &[0x01; 16]);
        assert_eq!(&decoded[16..24], &[0x02; 8]);
        assert_eq!(&decoded[24..32], &[0x03; 8]);
        assert!(hex_decode("0 1").is_err());
    }

    #[test]
    fn invalid_verify_archive_dir_aborts_pruning() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        fs::create_dir_all(root.join(".brigade/work/verify-runs/20260101-000001-a")).unwrap();
        fs::create_dir_all(root.join(".brigade/work/verify-runs/20260101-000002-b")).unwrap();
        fs::write(
            root.join(".brigade/work/verify-runs/20260101-000001-a/receipt.json"),
            "{}",
        )
        .unwrap();
        fs::write(
            root.join(".brigade/work/verify-runs/20260101-000002-b/receipt.json"),
            "{}",
        )
        .unwrap();
        fs::write(
            root.join(".brigade/config.json"),
            r#"{"verify_runs_keep":1,"verify_archive_enabled":false,"verify_archive_dir":"  "}"#,
        )
        .unwrap();
        assert_eq!(prune_verify_runs(root, None, None, None), 0);
        assert!(
            root.join(".brigade/work/verify-runs/20260101-000001-a")
                .is_dir()
        );
        assert!(
            root.join(".brigade/work/verify-runs/20260101-000002-b")
                .is_dir()
        );
    }

    #[test]
    fn prune_preserves_current_run_and_active_dirs() {
        let tmp = tempfile::tempdir().unwrap();
        let root = tmp.path();
        let runs = root.join(".brigade/work/verify-runs");
        let active = runs.join("20260101-000001-active");
        let older = runs.join("20260101-000002-ffffff");
        let current = runs.join("20260101-000002-000001");
        fs::create_dir_all(&active).unwrap();
        fs::create_dir_all(&older).unwrap();
        fs::create_dir_all(&current).unwrap();
        fs::write(older.join("receipt.json"), "{}").unwrap();
        fs::write(current.join("receipt.json"), "{}").unwrap();
        fs::write(
            root.join(".brigade/config.json"),
            r#"{"verify_runs_keep":1,"verify_archive_enabled":false}"#,
        )
        .unwrap();
        assert_eq!(prune_verify_runs(root, None, None, Some(&current)), 1);
        assert!(current.is_dir(), "current run must never be pruned");
        assert!(
            active.is_dir(),
            "active run without receipt.json must not be pruned"
        );
        assert!(!older.exists(), "older completed run should be pruned");
    }
}
