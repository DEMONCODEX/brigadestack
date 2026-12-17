//! Phase 2B Verifier Principal custody and Ed25519 receipt signing.
//!
//! Custody rules (RFC section 3.2, mirroring
//! `engines/hub/src/memory/verifier.rs`):
//! - The Verifier Principal is a host-level identity distinct from the
//!   working agent. Enrollment and revocation are principal-side admin
//!   actions only (see [`PrincipalSideAttestation`]); the working-agent
//!   path has no enroll/revoke entry point here.
//! - Signing keys live outside the agent worktree, never under `.brigade/`.
//!   [`validate_custody_dir`] refuses in-worktree and `.brigade/` paths.
//! - Principal records are immutable apart from the active-to-revoked
//!   transition; revocation tombstones the record in both stores and the
//!   row/file is never deleted.
//! - Every custody copy (key file, ledger, receipt-store record) must match
//!   the principal record or signing/verification is refused.
//! - The active set is published bound to a durable generation in both the
//!   receipt store `meta` and the custody ledger. Restoring either store
//!   alone leaves a generation/digest mismatch, so verification holds
//!   instead of resurrecting a revoked verifier.
//!
//! Residual limit, stated plainly: on a single-user host where the agent
//! and the Verifier Principal run as the same OS user, this separation is
//! procedural, not cryptographic. The process that can read the key file
//! can read it whatever path checks say. Custody classes in the RFC
//! (`verifier-same-account`) exist to record exactly that; this slice does
//! not claim OS account separation it cannot enforce.

use std::fmt;
use std::path::{Component, Path, PathBuf};

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::receipt_index::{
    ActivePrincipal, PrincipalRecord, PrincipalStatus, PublishedPolicy, Receipt, ReceiptIndex,
    publication_digest,
};
use crate::sha256::sha256_hex;

pub const CUSTODY_SCHEMA: &str = "brigade.verify-custody.v1";
pub const SIGNING_DOMAIN: &str = "brigade-verify-receipt-v1";
pub const LEDGER_FILE: &str = "custody.json";
const KEYS_DIR: &str = "keys";

/// Explicit principal-side attestation. Enrollment/revocation require one;
/// there is deliberately no constructor that infers it from environment or
/// cwd. On a single-user host this is procedural (see module docs).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PrincipalSideAttestation {
    actor: String,
}

impl PrincipalSideAttestation {
    pub fn attest(actor: impl Into<String>) -> Result<Self> {
        let actor = actor.into();
        if actor.trim().is_empty() {
            bail!("principal-side actor must not be empty");
        }
        Ok(Self { actor })
    }
    pub fn actor(&self) -> &str {
        &self.actor
    }
}

/// The custody-side ledger: a second durable copy of the principal records
/// plus the published generation/digest, kept outside the worktree.
/// Cross-checked against the receipt store on every operation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CustodyLedger {
    pub schema: String,
    pub generation: i64,
    pub policy_digest: String,
    pub publication_digest: String,
    pub principals: Vec<PrincipalRecord>,
}

impl CustodyLedger {
    fn empty() -> Self {
        Self {
            schema: CUSTODY_SCHEMA.to_string(),
            generation: 0,
            policy_digest: String::new(),
            publication_digest: String::new(),
            principals: Vec::new(),
        }
    }
    pub fn active_principals(&self) -> Vec<ActivePrincipal> {
        let mut out: Vec<ActivePrincipal> = self
            .principals
            .iter()
            .filter(|p| p.status == PrincipalStatus::Active)
            .map(|p| ActivePrincipal {
                principal_id: p.principal_id.clone(),
                key_id: p.key_id.clone(),
                public_key_hex: p.public_key_hex.clone(),
            })
            .collect();
        out.sort_by(|a, b| a.principal_id.cmp(&b.principal_id));
        out
    }
}

/// A signed receipt envelope. Stored as the payload of a receipt-index row
/// by the `sign-receipt --store` CLI path; the signature covers every
/// field of the inner receipt plus signer, key, generation, and policy
/// digest, so tampering with any of them breaks verification.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedReceipt {
    pub receipt: Receipt,
    pub signer_principal_id: String,
    pub key_id: String,
    pub generation: i64,
    pub policy_digest: String,
    pub payload_sha256: String,
    pub signature_hex: String,
}

/// Outcome of a successful verification. A receipt signed under a
/// superseded generation is still readable - it verifies - but is flagged
/// stale so a reader never mistakes it for current policy.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "status", rename_all = "snake_case")]
pub enum VerificationStatus {
    Current,
    StaleGeneration {
        signed_generation: i64,
        current_generation: i64,
    },
}

/// Secret key material. Debug intentionally redacts the secret.
pub struct KeyMaterial {
    pub principal_id: String,
    pub key_id: String,
    pub public_key_hex: String,
    secret: [u8; 32],
}

impl KeyMaterial {
    pub(crate) fn sign_bytes(&self, payload: &[u8]) -> [u8; 64] {
        let signing = SigningKey::from_bytes(&self.secret);
        signing.sign(payload).to_bytes()
    }
}

impl Drop for KeyMaterial {
    fn drop(&mut self) {
        for b in &mut self.secret {
            std::hint::black_box(*b);
            *b = 0;
        }
        std::hint::black_box(&self.secret);
    }
}

impl fmt::Debug for KeyMaterial {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KeyMaterial")
            .field("principal_id", &self.principal_id)
            .field("key_id", &self.key_id)
            .field("public_key_hex", &self.public_key_hex)
            .field("secret", &"<redacted>")
            .finish()
    }
}

/// Default custody location: `<home>/.brigade-verifier`. The home is taken
/// from `USERPROFILE` (Windows) or `HOME` (Unix) so this never depends on
/// the worktree-relative cwd.
pub fn default_custody_dir() -> Result<PathBuf> {
    let home = std::env::var_os("USERPROFILE")
        .or_else(|| std::env::var_os("HOME"))
        .filter(|v| !v.is_empty())
        .ok_or_else(|| anyhow::anyhow!("no home directory (USERPROFILE/HOME unset)"))?;
    Ok(PathBuf::from(home).join(".brigade-verifier"))
}

fn lexical_normalize(path: &Path) -> PathBuf {
    let mut out = PathBuf::new();
    for c in path.components() {
        match c {
            Component::CurDir => {}
            Component::ParentDir => {
                out.pop();
            }
            other => out.push(other.as_os_str()),
        }
    }
    out
}

/// Custody must be absolute, outside any `.brigade/` tree, and outside the
/// worktree when one is given. This is the Phase 2B enforcement of "keys
/// never live in the agent worktree".
pub fn validate_custody_dir(custody_dir: &Path, worktree_root: Option<&Path>) -> Result<()> {
    if !custody_dir.is_absolute() {
        bail!(
            "custody dir {} must be an absolute path outside the worktree",
            custody_dir.display()
        );
    }
    for c in custody_dir.components() {
        if let Component::Normal(s) = c {
            // Windows and default macOS filesystems are case-insensitive,
            // so `.BRIGADE` is the same directory as `.brigade` there.
            let is_brigade = if cfg!(any(windows, target_os = "macos")) {
                s.to_string_lossy().eq_ignore_ascii_case(".brigade")
            } else {
                s == ".brigade"
            };
            if is_brigade {
                bail!(
                    "custody dir {} must not be under a .brigade/ directory",
                    custody_dir.display()
                );
            }
        }
    }
    #[cfg(windows)]
    {
        // Refuse the well-known shared Public tree, where another local
        // user could read or replace key/ledger files. This is narrower
        // than DACL verification (std exposes no ACL API): profile ACLs
        // remain the protection, but a world-shared location is refused
        // outright instead of assumed safe.
        if let Some(public) = std::env::var_os("PUBLIC").filter(|v| !v.is_empty()) {
            let public = PathBuf::from(public);
            let dir_cmp = canonicalize_ancestor(&lexical_normalize(custody_dir));
            let pub_cmp = canonicalize_ancestor(&lexical_normalize(&public));
            if dir_cmp == pub_cmp || dir_cmp.starts_with(&pub_cmp) {
                bail!(
                    "custody dir {} must not be under the shared PUBLIC directory {}",
                    custody_dir.display(),
                    public.display()
                );
            }
        }
    }
    if let Some(root) = worktree_root {
        let root_abs = if root.is_absolute() {
            lexical_normalize(root)
        } else {
            lexical_normalize(
                &std::env::current_dir()
                    .context("reading current directory")?
                    .join(root),
            )
        };
        // Resolve upward to the repository root (the ancestor holding
        // `.git`) so a caller standing in a subdirectory still gets the
        // whole-worktree containment check, not just their cwd subtree.
        let root_abs = resolve_repo_root(&root_abs);
        let dir_abs = lexical_normalize(custody_dir);
        // Compare canonical forms (symlink resolution). A not-yet-created
        // custody dir canonicalizes via its nearest existing ancestor so
        // the Windows `\\?\` prefix asymmetry cannot hide containment.
        let dir_cmp = canonicalize_ancestor(&dir_abs);
        let root_cmp = canonicalize_ancestor(&root_abs);
        if dir_cmp == root_cmp || dir_cmp.starts_with(&root_cmp) {
            bail!(
                "custody dir {} must not be inside the worktree {}",
                custody_dir.display(),
                root.display()
            );
        }
    }
    Ok(())
}

/// Walk up from `start` to the nearest ancestor containing a `.git`
/// entry (directory or worktree file). Returns `start` unchanged when no
/// ancestor is a repository root.
pub fn resolve_repo_root(start: &Path) -> PathBuf {
    let mut cur = Some(start);
    while let Some(p) = cur {
        if p.join(".git").exists() {
            return p.to_path_buf();
        }
        cur = p.parent();
    }
    start.to_path_buf()
}

fn canonicalize_ancestor(path: &Path) -> PathBuf {
    let mut current: &Path = path;
    let mut suffix: Vec<std::ffi::OsString> = Vec::new();
    loop {
        if let Ok(canon) = std::fs::canonicalize(current) {
            let mut out = canon;
            for part in suffix.iter().rev() {
                out.push(part);
            }
            return out;
        }
        match (current.parent(), current.file_name()) {
            (Some(parent), Some(name)) => {
                suffix.push(name.to_os_string());
                current = parent;
            }
            _ => return path.to_path_buf(),
        }
    }
}

fn ensure_dir(dir: &Path) -> Result<()> {
    std::fs::create_dir_all(dir)
        .with_context(|| format!("creating custody directory {}", dir.display()))?;
    restrict_dir(dir)
}

#[cfg(unix)]
fn restrict_dir(dir: &Path) -> Result<()> {
    use std::os::unix::fs::PermissionsExt;
    std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
        .with_context(|| format!("restricting custody directory {}", dir.display()))?;
    Ok(())
}

#[cfg(windows)]
fn restrict_dir(dir: &Path) -> Result<()> {
    // Windows has no mode bits reachable through std. The custody dir is
    // expected to sit under the principal's user profile, whose ACLs are
    // the protection; we additionally refuse to proceed if the directory
    // somehow landed read-only-writable oddity is not applicable, so the
    // explicit handling here is: verify the dir exists and is a directory,
    // and rely on profile ACLs + the readonly secret files below. This is
    // the documented Windows residual, not a silent no-op claim of 0700.
    let md = std::fs::metadata(dir)
        .with_context(|| format!("stating custody directory {}", dir.display()))?;
    if !md.is_dir() {
        bail!("custody path {} is not a directory", dir.display());
    }
    Ok(())
}

#[cfg(not(any(unix, windows)))]
fn restrict_dir(_dir: &Path) -> Result<()> {
    Ok(())
}

#[allow(clippy::permissions_set_readonly_false)] // Windows-only block: clearing our own readonly before rewrite
fn write_secret_file(path: &Path, bytes: &[u8]) -> Result<()> {
    // Refuse to follow a pre-planted symlink/reparse point, and create
    // the replacement exclusively so the Unix 0600 mode applies from the
    // first byte rather than after a truncate of a looser file.
    if let Ok(md) = std::fs::symlink_metadata(path) {
        if md.file_type().is_symlink() {
            bail!(
                "refusing to write secret through symlink {}",
                path.display()
            );
        }
    }
    #[cfg(windows)]
    if path.exists() {
        // Clear the readonly attribute protect_secret_file set last time
        // so the exclusive recreate below can proceed.
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_readonly(false);
        let _ = std::fs::set_permissions(path, perms);
    }
    if path.exists() {
        std::fs::remove_file(path)
            .with_context(|| format!("replacing secret file {}", path.display()))?;
    }
    let mut opts = std::fs::OpenOptions::new();
    opts.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        opts.mode(0o600);
    }
    {
        use std::io::Write;
        let mut f = opts
            .open(path)
            .with_context(|| format!("writing secret file {}", path.display()))?;
        f.write_all(bytes)?;
        f.sync_all().ok();
    }
    protect_secret_file(path)
}

fn protect_secret_file(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600))
            .with_context(|| format!("restricting secret file {}", path.display()))?;
    }
    #[cfg(windows)]
    {
        // Readonly attribute: stops casual overwrite/tamper by other
        // processes running as the user; the owner can clear it, which is
        // the single-user-host residual stated in the module docs.
        let mut perms = std::fs::metadata(path)?.permissions();
        perms.set_readonly(true);
        std::fs::set_permissions(path, perms)
            .with_context(|| format!("protecting secret file {}", path.display()))?;
    }
    #[cfg(not(any(unix, windows)))]
    {
        let _ = path;
    }
    Ok(())
}

fn check_secret_file_permissions(path: &Path) -> Result<()> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode();
        if mode & 0o077 != 0 {
            bail!(
                "secret file {} has group/other permissions (mode {:o}); expected 0600-class",
                path.display(),
                mode & 0o777
            );
        }
    }
    #[cfg(windows)]
    {
        // Explicit Windows handling: the file must carry the readonly
        // attribute our writer sets. A copy that lost it is refused
        // rather than silently used as an unprotected secret.
        if !std::fs::metadata(path)?.permissions().readonly() {
            bail!(
                "secret file {} is not readonly-protected on Windows; refusing to use it",
                path.display()
            );
        }
    }
    Ok(())
}

fn ledger_path(dir: &Path) -> PathBuf {
    dir.join(LEDGER_FILE)
}
fn keys_dir(dir: &Path) -> PathBuf {
    dir.join(KEYS_DIR)
}
fn secret_path(dir: &Path, key_id: &str) -> PathBuf {
    keys_dir(dir).join(format!("{key_id}.key"))
}

/// Load the custody ledger, or the empty generation-0 ledger if none was
/// written yet. Refuses a ledger from a foreign schema.
pub fn load_ledger(custody_dir: &Path, worktree_root: Option<&Path>) -> Result<CustodyLedger> {
    validate_custody_dir(custody_dir, worktree_root)?;
    let path = ledger_path(custody_dir);
    if !path.exists() {
        return Ok(CustodyLedger::empty());
    }
    let text = std::fs::read_to_string(&path)
        .with_context(|| format!("reading custody ledger {}", path.display()))?;
    let ledger: CustodyLedger =
        serde_json::from_str(&text).with_context(|| format!("parsing {}", path.display()))?;
    if ledger.schema != CUSTODY_SCHEMA {
        bail!(
            "custody ledger schema {:?} is not supported (expected {CUSTODY_SCHEMA})",
            ledger.schema
        );
    }
    Ok(ledger)
}

fn save_ledger(dir: &Path, ledger: &CustodyLedger) -> Result<()> {
    ensure_dir(dir)?;
    ensure_dir(&keys_dir(dir))?;
    let body = serde_json::to_string_pretty(ledger)?;
    let path = ledger_path(dir);
    // Atomic replace: write a synced temp file beside the ledger, then
    // rename over it, so a crash or full disk leaves either the old or
    // the new ledger, never a truncated file that blocks recovery.
    let temp = path.with_extension(format!("json.{}.tmp", std::process::id()));
    {
        use std::io::Write;
        let mut f = std::fs::File::create(&temp)
            .with_context(|| format!("creating temp custody ledger {}", temp.display()))?;
        if let Err(e) = f.write_all(body.as_bytes()).and_then(|()| f.sync_all()) {
            let _ = std::fs::remove_file(&temp);
            return Err(e).with_context(|| format!("writing custody ledger {}", temp.display()));
        }
    }
    if let Err(e) = std::fs::rename(&temp, &path) {
        let _ = std::fs::remove_file(&temp);
        return Err(e).with_context(|| format!("replacing custody ledger {}", path.display()));
    }
    // The rename is durable once the directory entry is synced; Windows
    // cannot open a directory this way and NTFS journals the rename.
    #[cfg(unix)]
    if let Ok(d) = std::fs::File::open(dir) {
        d.sync_all().ok();
    }
    Ok(())
}

pub(crate) fn records_equal(a: &PrincipalRecord, b: &PrincipalRecord) -> bool {
    a.principal_id == b.principal_id
        && a.key_id == b.key_id
        && a.public_key_hex == b.public_key_hex
        && a.status == b.status
}

/// Refuse when ledger and receipt store disagree - the cross-store check
/// that makes restoring either store alone unable to resurrect a revoked
/// verifier or publish stale policy as current.
fn cross_check(ledger: &CustodyLedger, index: &ReceiptIndex) -> Result<()> {
    let generation = index.current_generation()?;
    if ledger.generation != generation {
        bail!(
            "custody generation mismatch: ledger generation {} != receipt store generation {}; policy writes are held until the stores are resynced by the principal",
            ledger.generation,
            generation
        );
    }
    if let Some(policy) = index.published_policy()? {
        if policy.publication_digest != ledger.publication_digest {
            bail!(
                "custody publication digest mismatch: ledger {} != receipt store {}; policy writes are held",
                ledger.publication_digest,
                policy.publication_digest
            );
        }
        if policy.policy_digest != ledger.policy_digest {
            bail!(
                "custody policy digest mismatch: ledger {:?} != receipt store {:?}",
                ledger.policy_digest,
                policy.policy_digest
            );
        }
    }
    let store_records = index.list_principals()?;
    for rec in &ledger.principals {
        match store_records
            .iter()
            .find(|r| r.principal_id == rec.principal_id)
        {
            Some(store) if records_equal(store, rec) => {}
            Some(store) => bail!(
                "principal {} record mismatch between custody ledger (key {} status {:?}) and receipt store (key {} status {:?}); refusing",
                rec.principal_id,
                rec.key_id,
                rec.status,
                store.key_id,
                store.status
            ),
            None => bail!(
                "principal {} present in custody ledger but absent from receipt store; refusing",
                rec.principal_id
            ),
        }
    }
    for rec in &store_records {
        if !ledger
            .principals
            .iter()
            .any(|r| r.principal_id == rec.principal_id)
        {
            bail!(
                "principal {} present in receipt store but absent from custody ledger; refusing",
                rec.principal_id
            );
        }
    }
    Ok(())
}

pub fn key_id_for_public_key(public_key: &[u8]) -> String {
    format!("ed25519-{}", &sha256_hex(public_key)[..32])
}

pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub(crate) fn hex_decode(s: &str, what: &str) -> Result<Vec<u8>> {
    let s = s.trim();
    if s.len() % 2 != 0 || !s.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("{what} is not valid hex");
    }
    let mut out = Vec::with_capacity(s.len() / 2);
    let bytes = s.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = char::from(bytes[i]).to_digit(16).unwrap() as u8;
        let lo = char::from(bytes[i + 1]).to_digit(16).unwrap() as u8;
        out.push((hi << 4) | lo);
    }
    Ok(out)
}

/// Enroll a new Verifier Principal: generate (or accept, for tests) key
/// material under custody, write the ledger at the next generation, then
/// enroll in the receipt store and publish. Rolls the ledger and key file
/// back best-effort if the store write refuses.
#[allow(clippy::too_many_arguments)]
#[allow(clippy::permissions_set_readonly_false)] // Windows-only rollback block below
pub fn enroll_principal(
    index: &ReceiptIndex,
    custody_dir: &Path,
    worktree_root: Option<&Path>,
    attestation: &PrincipalSideAttestation,
    principal_id: &str,
    policy_digest: &str,
    now_unix: i64,
    test_secret: Option<[u8; 32]>,
) -> Result<(PrincipalRecord, PublishedPolicy)> {
    validate_custody_dir(custody_dir, worktree_root)?;
    if principal_id.trim().is_empty() {
        bail!("principal_id must not be empty");
    }
    let mut ledger = load_ledger(custody_dir, worktree_root)?;
    cross_check(&ledger, index)?;
    if ledger
        .principals
        .iter()
        .any(|p| p.principal_id == principal_id)
    {
        bail!("principal {principal_id} already has a custody record (active or tombstoned)");
    }
    let mut secret: [u8; 32] = match test_secret {
        Some(s) => s,
        None => {
            let mut s = [0u8; 32];
            getrandom::fill(&mut s)
                .map_err(|e| anyhow::anyhow!("generating Ed25519 secret key material: {e}"))?;
            s
        }
    };
    let signing = SigningKey::from_bytes(&secret);
    let verifying = signing.verifying_key();
    let public_key_hex = hex_encode(&verifying.to_bytes());
    let key_id = key_id_for_public_key(&verifying.to_bytes());
    let record = PrincipalRecord {
        principal_id: principal_id.to_string(),
        key_id: key_id.clone(),
        public_key_hex,
        status: PrincipalStatus::Active,
        created_at_unix: now_unix,
        updated_at_unix: now_unix,
        updated_by: attestation.actor.clone(),
    };
    let next_generation = index.current_generation()? + 1;
    let mut new_ledger = ledger.clone();
    new_ledger.principals.push(record.clone());
    new_ledger.generation = next_generation;
    new_ledger.policy_digest = policy_digest.to_string();
    new_ledger.publication_digest = publication_digest(
        next_generation,
        policy_digest,
        &new_ledger.active_principals(),
    );
    ensure_dir(custody_dir)?;
    ensure_dir(&keys_dir(custody_dir))?;
    let secret_file = secret_path(custody_dir, &key_id);
    let key_existed = secret_file.exists();
    let written = write_secret_file(&secret_file, &secret);
    secret.fill(0);
    written?;
    save_ledger(custody_dir, &new_ledger)?;
    match index.enroll_principal(&record, policy_digest) {
        Ok(published) => {
            if published.generation != next_generation
                || published.publication_digest != new_ledger.publication_digest
            {
                bail!("internal generation mismatch after enroll");
            }
            ledger.principals = new_ledger.principals;
            Ok((record, published))
        }
        Err(e) => {
            // Best-effort rollback so a refused enroll leaves no usable
            // key, but never delete a key file this call did not create
            // (a pre-existing key may belong to another principal record
            // or an orphaned file).
            if !key_existed {
                #[cfg(windows)]
                if secret_file.exists() {
                    let mut p = std::fs::metadata(&secret_file)?.permissions();
                    p.set_readonly(false);
                    let _ = std::fs::set_permissions(&secret_file, p);
                }
                let _ = std::fs::remove_file(&secret_file);
            }
            let _ = save_ledger(custody_dir, &ledger);
            Err(e).context("enrolling principal in receipt store (custody rolled back)")
        }
    }
}

/// Revoke a principal in both stores. The record remains as a tombstone in
/// both; only its status changes, and the generation advances.
pub fn revoke_principal(
    index: &ReceiptIndex,
    custody_dir: &Path,
    worktree_root: Option<&Path>,
    attestation: &PrincipalSideAttestation,
    principal_id: &str,
    now_unix: i64,
) -> Result<(PrincipalRecord, PublishedPolicy)> {
    validate_custody_dir(custody_dir, worktree_root)?;
    let mut ledger = load_ledger(custody_dir, worktree_root)?;
    cross_check(&ledger, index)?;
    let pos = ledger
        .principals
        .iter()
        .position(|p| p.principal_id == principal_id)
        .with_context(|| format!("unknown custody principal {principal_id}"))?;
    if ledger.principals[pos].status == PrincipalStatus::Revoked {
        bail!("principal {principal_id} is already revoked");
    }
    let next_generation = index.current_generation()? + 1;
    let old_ledger = ledger.clone();
    ledger.principals[pos].status = PrincipalStatus::Revoked;
    ledger.principals[pos].updated_at_unix = now_unix;
    ledger.principals[pos].updated_by = attestation.actor.clone();
    ledger.generation = next_generation;
    ledger.publication_digest = publication_digest(
        next_generation,
        &ledger.policy_digest,
        &ledger.active_principals(),
    );
    save_ledger(custody_dir, &ledger)?;
    match index.revoke_principal(principal_id, attestation.actor(), now_unix) {
        Ok(published) => {
            let record = ledger.principals[pos].clone();
            Ok((record, published))
        }
        Err(e) => {
            let _ = save_ledger(custody_dir, &old_ledger);
            Err(e).context("revoking principal in receipt store (ledger rolled back)")
        }
    }
}

/// Explicit generation advance with a new policy digest. Refuses when the
/// expected generation is not the current one in either store.
pub fn publish_policy(
    index: &ReceiptIndex,
    custody_dir: &Path,
    worktree_root: Option<&Path>,
    attestation: &PrincipalSideAttestation,
    policy_digest: &str,
    expected_generation: i64,
    now_unix: i64,
) -> Result<PublishedPolicy> {
    validate_custody_dir(custody_dir, worktree_root)?;
    let mut ledger = load_ledger(custody_dir, worktree_root)?;
    cross_check(&ledger, index)?;
    let current = index.current_generation()?;
    if expected_generation != current {
        bail!(
            "policy write held: expected generation {expected_generation} does not match current generation {current}"
        );
    }
    let next_generation = current + 1;
    let old_ledger = ledger.clone();
    ledger.generation = next_generation;
    ledger.policy_digest = policy_digest.to_string();
    ledger.publication_digest =
        publication_digest(next_generation, policy_digest, &ledger.active_principals());
    save_ledger(custody_dir, &ledger)?;
    match index.publish_policy(
        policy_digest,
        expected_generation,
        attestation.actor(),
        now_unix,
    ) {
        Ok(p) => Ok(p),
        Err(e) => {
            let _ = save_ledger(custody_dir, &old_ledger);
            Err(e).context("publishing policy in receipt store (ledger rolled back)")
        }
    }
}

/// Resync helper for the documented recovery path: rewrite the ledger from
/// the receipt store (or refuse if the receipt store has no publication).
/// The store's publication digest is recomputed from its own records
/// before it is trusted. When the existing ledger is AHEAD of the store
/// (higher generation, or a different digest at the same generation) -
/// the signature of a store restored to a pre-revocation snapshot - the
/// resync refuses unless `accept_rollback` is explicitly set, so a stale
/// store cannot silently resurrect a revoked verifier through the repair
/// path. A conscious rollback is exactly what the flag is for; it is
/// never the default.
pub fn resync_ledger_from_store(
    index: &ReceiptIndex,
    custody_dir: &Path,
    worktree_root: Option<&Path>,
    attestation: &PrincipalSideAttestation,
    accept_rollback: bool,
) -> Result<CustodyLedger> {
    validate_custody_dir(custody_dir, worktree_root)?;
    let _ = attestation;
    let Some(policy) = index.published_policy()? else {
        bail!("receipt store has no published policy to resync from");
    };
    let principals = index.list_principals()?;
    let active: Vec<ActivePrincipal> = principals
        .iter()
        .filter(|p| p.status == PrincipalStatus::Active)
        .map(|p| ActivePrincipal {
            principal_id: p.principal_id.clone(),
            key_id: p.key_id.clone(),
            public_key_hex: p.public_key_hex.clone(),
        })
        .collect();
    let recomputed = publication_digest(policy.generation, &policy.policy_digest, &active);
    if recomputed != policy.publication_digest {
        bail!(
            "receipt store publication digest {} does not recompute from its own records ({}); refusing to resync from a tampered store",
            policy.publication_digest,
            recomputed
        );
    }
    let existing = match load_ledger(custody_dir, worktree_root) {
        Ok(ledger) => Some(ledger),
        Err(e) => {
            // A damaged/unparseable ledger must not block recovery, but
            // rebuilding from the store without knowing what the ledger
            // held is a rollback decision and needs the explicit flag.
            if !accept_rollback {
                bail!(
                    "custody ledger is unreadable ({e}); pass accept_rollback to rebuild it from the receipt store"
                );
            }
            // Keep the damaged file beside the new ledger for audit.
            let path = ledger_path(custody_dir);
            if path.exists() {
                let _ = std::fs::rename(&path, path.with_extension("json.corrupt"));
            }
            None
        }
    };
    if let Some(existing) = &existing {
        let ahead = existing.generation > policy.generation
            || (existing.generation == policy.generation
                && !existing.publication_digest.is_empty()
                && existing.publication_digest != policy.publication_digest)
            || (existing.generation == 0 && policy.generation > 0);
        if ahead && !accept_rollback {
            bail!(
                "custody ledger generation {} is ahead of (or diverges from) receipt store generation {}; resync would roll back current policy. Pass accept_rollback only as a conscious principal decision",
                existing.generation,
                policy.generation
            );
        }
    }
    let ledger = CustodyLedger {
        schema: CUSTODY_SCHEMA.to_string(),
        generation: policy.generation,
        policy_digest: policy.policy_digest.clone(),
        publication_digest: policy.publication_digest.clone(),
        principals,
    };
    save_ledger(custody_dir, &ledger)?;
    Ok(ledger)
}

/// Load and cross-check signing key material for an active principal.
/// Refuses revoked principals, record mismatches, key mismatches, and
/// (Unix) loose secret-file permissions.
pub fn load_signing_key(
    index: &ReceiptIndex,
    custody_dir: &Path,
    worktree_root: Option<&Path>,
    principal_id: &str,
) -> Result<KeyMaterial> {
    validate_custody_dir(custody_dir, worktree_root)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        if custody_dir.exists() {
            let mode = std::fs::metadata(custody_dir)?.permissions().mode();
            if mode & 0o077 != 0 {
                bail!(
                    "custody directory {} has group/other permissions (mode {:o}); expected 0700-class",
                    custody_dir.display(),
                    mode & 0o777
                );
            }
        }
    }
    let ledger = load_ledger(custody_dir, worktree_root)?;
    cross_check(&ledger, index)?;
    let store_record = index
        .principal_record(principal_id)?
        .with_context(|| format!("unknown verifier principal {principal_id}"))?;
    if store_record.status != PrincipalStatus::Active {
        bail!("principal {principal_id} is revoked; signing refused");
    }
    let ledger_record = ledger
        .principals
        .iter()
        .find(|p| p.principal_id == principal_id)
        .with_context(|| format!("principal {principal_id} missing from custody ledger"))?;
    if !records_equal(ledger_record, &store_record) {
        bail!(
            "principal {principal_id} record mismatch between custody ledger and receipt store; signing refused"
        );
    }
    let path = secret_path(custody_dir, &store_record.key_id);
    if !path.exists() {
        bail!("secret key file {} is missing", path.display());
    }
    check_secret_file_permissions(&path)?;
    let mut bytes =
        std::fs::read(&path).with_context(|| format!("reading secret key {}", path.display()))?;
    if bytes.len() != 32 {
        bytes.fill(0);
        bail!(
            "secret key file {} has {} bytes, expected 32",
            path.display(),
            bytes.len()
        );
    }
    let mut secret = [0u8; 32];
    secret.copy_from_slice(&bytes);
    bytes.fill(0);
    let signing = SigningKey::from_bytes(&secret);
    let derived_pub = hex_encode(&signing.verifying_key().to_bytes());
    if derived_pub != store_record.public_key_hex {
        secret.fill(0);
        bail!(
            "secret key in {} does not match principal {principal_id} record (key mismatch); signing refused",
            path.display()
        );
    }
    let material = KeyMaterial {
        principal_id: principal_id.to_string(),
        key_id: store_record.key_id.clone(),
        public_key_hex: derived_pub,
        secret,
    };
    secret.fill(0);
    Ok(material)
}

/// Canonical bytes that are signed. Every envelope field and the payload
/// digest are covered; changing any of them invalidates the signature.
pub fn canonical_signing_payload(
    receipt: &Receipt,
    signer_principal_id: &str,
    key_id: &str,
    generation: i64,
    policy_digest: &str,
    payload_sha256: &str,
) -> Vec<u8> {
    // Length-prefixed fields: free-text fields (id/head/status) may carry
    // newlines, so a plain newline-delimited encoding would be ambiguous
    // by construction. Each field is `name=<byte-len>:<bytes>\n`.
    let mut out = format!("{SIGNING_DOMAIN}\n").into_bytes();
    let fields: [(&str, String); 9] = [
        ("receipt_id", receipt.id.clone()),
        ("head_sha", receipt.head_sha.clone()),
        ("status", receipt.status.clone()),
        ("created_at_unix", receipt.created_at_unix.to_string()),
        ("payload_sha256", payload_sha256.to_string()),
        ("signer", signer_principal_id.to_string()),
        ("key_id", key_id.to_string()),
        ("generation", generation.to_string()),
        ("policy_digest", policy_digest.to_string()),
    ];
    for (name, value) in fields {
        out.extend_from_slice(format!("{name}={}:\n", value.len()).as_bytes());
        out.extend_from_slice(value.as_bytes());
        out.push(b'\n');
    }
    out
}

/// Sign a receipt under the current published generation. Refuses when
/// the stores disagree, the principal is not active, or no policy was
/// ever published.
pub fn sign_receipt(
    index: &ReceiptIndex,
    custody_dir: &Path,
    worktree_root: Option<&Path>,
    principal_id: &str,
    receipt: &Receipt,
) -> Result<SignedReceipt> {
    let policy = index.published_policy()?.ok_or_else(|| {
        anyhow::anyhow!("no verifier policy has been published; enrollment required")
    })?;
    let key = load_signing_key(index, custody_dir, worktree_root, principal_id)?;
    let payload_sha256 = sha256_hex(receipt.payload_json.as_bytes());
    let payload = canonical_signing_payload(
        receipt,
        principal_id,
        &key.key_id,
        policy.generation,
        &policy.policy_digest,
        &payload_sha256,
    );
    let signing = SigningKey::from_bytes(&key.secret);
    let signature = signing.sign(&payload);
    Ok(SignedReceipt {
        receipt: receipt.clone(),
        signer_principal_id: principal_id.to_string(),
        key_id: key.key_id.clone(),
        generation: policy.generation,
        policy_digest: policy.policy_digest.clone(),
        payload_sha256,
        signature_hex: hex_encode(&signature.to_bytes()),
    })
}

fn verify_signature_with(public_key_hex: &str, signed: &SignedReceipt) -> Result<()> {
    let pub_bytes = hex_decode(public_key_hex, "public key")?;
    if pub_bytes.len() != 32 {
        bail!("public key has {} bytes, expected 32", pub_bytes.len());
    }
    let mut arr = [0u8; 32];
    arr.copy_from_slice(&pub_bytes);
    let verifying = VerifyingKey::from_bytes(&arr)
        .map_err(|e| anyhow::anyhow!("invalid Ed25519 public key: {e}"))?;
    let sig_bytes = hex_decode(&signed.signature_hex, "signature")
        .context("signed receipt has no valid signature (unsigned receipts are refused)")?;
    if sig_bytes.len() != 64 {
        bail!(
            "signature has {} bytes, expected 64; unsigned or truncated receipts are refused",
            sig_bytes.len()
        );
    }
    let payload_sha256 = sha256_hex(signed.receipt.payload_json.as_bytes());
    if payload_sha256 != signed.payload_sha256 {
        bail!("receipt payload digest mismatch: payload was tampered with after signing");
    }
    let payload = canonical_signing_payload(
        &signed.receipt,
        &signed.signer_principal_id,
        &signed.key_id,
        signed.generation,
        &signed.policy_digest,
        &signed.payload_sha256,
    );
    let signature = Signature::from_bytes(&<[u8; 64]>::try_from(sig_bytes.as_slice()).unwrap());
    verifying
        .verify(&payload, &signature)
        .map_err(|_| anyhow::anyhow!("Ed25519 signature verification failed: receipt was tampered with or signed by a different key"))?;
    Ok(())
}

/// Standalone verification against a trusted public key (no store access).
/// Still refuses tampered payloads and bad signatures.
pub fn verify_with_public_key(public_key_hex: &str, signed: &SignedReceipt) -> Result<()> {
    verify_signature_with(public_key_hex, signed)
}

/// Full verification: signature, active record, key/record match, policy
/// digest (at the current generation), and - when a custody dir is given -
/// cross-store generation/digest/record agreement. Unsigned, tampered,
/// revoked, mismatched, and future-generation receipts are `Err`.
/// A valid receipt from a superseded generation returns
/// [`VerificationStatus::StaleGeneration`] and stays readable.
pub fn verify_signed_receipt(
    index: &ReceiptIndex,
    custody_dir: Option<&Path>,
    worktree_root: Option<&Path>,
    signed: &SignedReceipt,
) -> Result<VerificationStatus> {
    if signed.signature_hex.trim().is_empty() {
        bail!("unsigned receipt refused: signature is empty");
    }
    let record = index
        .principal_record(&signed.signer_principal_id)?
        .with_context(|| format!("unknown signer principal {}", signed.signer_principal_id))?;
    if record.status != PrincipalStatus::Active {
        bail!(
            "signer principal {} is revoked; receipt refused",
            signed.signer_principal_id
        );
    }
    if record.key_id != signed.key_id {
        bail!(
            "key mismatch: receipt key_id {} != principal record key_id {}",
            signed.key_id,
            record.key_id
        );
    }
    let policy = index
        .published_policy()?
        .ok_or_else(|| anyhow::anyhow!("no verifier policy has been published"))?;
    if signed.generation > policy.generation {
        bail!(
            "receipt generation {} is ahead of the published generation {}; refusing",
            signed.generation,
            policy.generation
        );
    }
    if signed.generation == policy.generation && signed.policy_digest != policy.policy_digest {
        bail!(
            "policy digest mismatch at generation {}: receipt {:?} != published {:?}",
            signed.generation,
            signed.policy_digest,
            policy.policy_digest
        );
    }
    if let Some(dir) = custody_dir {
        let ledger = load_ledger(dir, worktree_root)?;
        cross_check(&ledger, index)?;
        let ledger_record = ledger
            .principals
            .iter()
            .find(|p| p.principal_id == signed.signer_principal_id)
            .with_context(|| {
                format!(
                    "signer principal {} missing from custody ledger",
                    signed.signer_principal_id
                )
            })?;
        if !records_equal(ledger_record, &record) {
            bail!(
                "principal {} record mismatch between custody ledger and receipt store; refusing",
                signed.signer_principal_id
            );
        }
    }
    verify_signature_with(&record.public_key_hex, signed)?;
    if signed.generation < policy.generation {
        Ok(VerificationStatus::StaleGeneration {
            signed_generation: signed.generation,
            current_generation: policy.generation,
        })
    } else {
        Ok(VerificationStatus::Current)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn receipt(payload: &str) -> Receipt {
        Receipt {
            id: "r1".into(),
            head_sha: "abc".into(),
            status: "pass".into(),
            created_at_unix: 7,
            payload_json: payload.into(),
        }
    }

    fn setup() -> (tempfile::TempDir, ReceiptIndex, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let worktree = dir.path().join("worktree");
        std::fs::create_dir_all(&worktree).unwrap();
        let custody = dir.path().join("custody-home");
        let idx = ReceiptIndex::open_in_memory().unwrap();
        (dir, idx, custody)
    }

    #[test]
    fn enroll_sign_verify_round_trip_and_tamper_refused() {
        let (_dir, idx, custody) = setup();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        let (rec, policy) = enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-a",
            "policy-digest-1",
            1,
            Some([3u8; 32]),
        )
        .unwrap();
        assert_eq!(policy.generation, 1);
        assert_eq!(rec.status, PrincipalStatus::Active);
        let signed =
            sign_receipt(&idx, &custody, None, "verifier-a", &receipt("{\"v\":1}")).unwrap();
        assert_eq!(
            verify_signed_receipt(&idx, Some(&custody), None, &signed).unwrap(),
            VerificationStatus::Current
        );
        verify_with_public_key(&rec.public_key_hex, &signed).unwrap();
        // Tamper payload.
        let mut tampered = signed.clone();
        tampered.receipt.payload_json = "{\"v\":2}".into();
        assert!(verify_signed_receipt(&idx, Some(&custody), None, &tampered).is_err());
        // Tamper status.
        let mut tampered = signed.clone();
        tampered.receipt.status = "fail".into();
        assert!(verify_signed_receipt(&idx, Some(&custody), None, &tampered).is_err());
        // Unsigned.
        let mut unsigned = signed.clone();
        unsigned.signature_hex = String::new();
        assert!(verify_signed_receipt(&idx, Some(&custody), None, &unsigned).is_err());
        // Wrong key standalone.
        assert!(verify_with_public_key(&"00".repeat(32), &signed).is_err());
    }

    #[test]
    fn custody_inside_worktree_or_brigade_is_refused() {
        let (dir, _idx, _custody) = setup();
        let worktree = dir.path().join("worktree");
        assert!(validate_custody_dir(&worktree.join("keys"), Some(&worktree)).is_err());
        assert!(
            validate_custody_dir(&dir.path().join("x/.brigade/keys"), Some(&worktree)).is_err()
        );
        assert!(validate_custody_dir(Path::new("relative/custody"), None).is_err());
        assert!(validate_custody_dir(&dir.path().join("outside"), Some(&worktree)).is_ok());
    }

    #[test]
    fn revoke_tombstones_and_blocks_signing_and_verification() {
        let (_dir, idx, custody) = setup();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-a",
            "pd",
            1,
            Some([5u8; 32]),
        )
        .unwrap();
        let signed = sign_receipt(&idx, &custody, None, "verifier-a", &receipt("{}")).unwrap();
        let (rec, policy) = revoke_principal(&idx, &custody, None, &att, "verifier-a", 2).unwrap();
        assert_eq!(rec.status, PrincipalStatus::Revoked);
        assert_eq!(policy.generation, 2);
        assert!(policy.active_principals.is_empty());
        // Tombstone row remains.
        assert_eq!(idx.list_principals().unwrap().len(), 1);
        assert_eq!(
            idx.principal_record("verifier-a").unwrap().unwrap().status,
            PrincipalStatus::Revoked
        );
        // Signing and verifying under the revoked principal both refuse.
        assert!(sign_receipt(&idx, &custody, None, "verifier-a", &receipt("{}")).is_err());
        assert!(verify_signed_receipt(&idx, Some(&custody), None, &signed).is_err());
        // Re-enrollment of the tombstoned id refuses.
        assert!(
            enroll_principal(
                &idx,
                &custody,
                None,
                &att,
                "verifier-a",
                "pd",
                3,
                Some([6u8; 32])
            )
            .is_err()
        );
    }

    #[test]
    fn generation_advance_flags_stale_and_refuses_stale_writes() {
        let (_dir, idx, custody) = setup();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-a",
            "pd1",
            1,
            Some([7u8; 32]),
        )
        .unwrap();
        let signed = sign_receipt(&idx, &custody, None, "verifier-a", &receipt("{}")).unwrap();
        // Stale expected generation holds the write.
        assert!(publish_policy(&idx, &custody, None, &att, "pd2", 99, 2).is_err());
        let policy = publish_policy(&idx, &custody, None, &att, "pd2", 1, 2).unwrap();
        assert_eq!(policy.generation, 2);
        // Old receipt verifies but is flagged stale.
        assert_eq!(
            verify_signed_receipt(&idx, Some(&custody), None, &signed).unwrap(),
            VerificationStatus::StaleGeneration {
                signed_generation: 1,
                current_generation: 2
            }
        );
        // Rollback attempt (re-publishing generation 1) refuses.
        assert!(publish_policy(&idx, &custody, None, &att, "pd1", 1, 3).is_err());
        assert_eq!(idx.current_generation().unwrap(), 2);
    }

    #[test]
    fn restoring_ledger_alone_cannot_resurrect_revoked() {
        let (_dir, idx, custody) = setup();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-a",
            "pd",
            1,
            Some([8u8; 32]),
        )
        .unwrap();
        let signed = sign_receipt(&idx, &custody, None, "verifier-a", &receipt("{}")).unwrap();
        let ledger_before = std::fs::read_to_string(ledger_path(&custody)).unwrap();
        revoke_principal(&idx, &custody, None, &att, "verifier-a", 2).unwrap();
        // Restore only the custody ledger to its pre-revocation bytes.
        std::fs::write(ledger_path(&custody), ledger_before).unwrap();
        // Cross-store check must hold: ledger generation 1 != store 2.
        assert!(verify_signed_receipt(&idx, Some(&custody), None, &signed).is_err());
        assert!(sign_receipt(&idx, &custody, None, "verifier-a", &receipt("{}")).is_err());
    }

    #[test]
    fn key_record_mismatch_is_refused() {
        let (_dir, idx, custody) = setup();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-a",
            "pd",
            1,
            Some([9u8; 32]),
        )
        .unwrap();
        // Overwrite the secret with a different key's bytes.
        let rec = idx.principal_record("verifier-a").unwrap().unwrap();
        let path = secret_path(&custody, &rec.key_id);
        write_secret_file(&path, &[42u8; 32]).unwrap();
        assert!(sign_receipt(&idx, &custody, None, "verifier-a", &receipt("{}")).is_err());
    }

    #[cfg(unix)]
    #[test]
    fn secret_file_is_0600_and_loose_permissions_refuse() {
        use std::os::unix::fs::PermissionsExt;
        let (_dir, idx, custody) = setup();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-a",
            "pd",
            1,
            Some([11u8; 32]),
        )
        .unwrap();
        let rec = idx.principal_record("verifier-a").unwrap().unwrap();
        let path = secret_path(&custody, &rec.key_id);
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(
            mode & 0o777,
            0o600,
            "secret must be 0600, got {:o}",
            mode & 0o777
        );
        std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(sign_receipt(&idx, &custody, None, "verifier-a", &receipt("{}")).is_err());
    }

    #[test]
    fn future_generation_and_envelope_field_tampering_refused() {
        let (_dir, idx, custody) = setup();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-a",
            "pd",
            1,
            Some([15u8; 32]),
        )
        .unwrap();
        let signed = sign_receipt(&idx, &custody, None, "verifier-a", &receipt("{}")).unwrap();
        // Future generation.
        let mut t = signed.clone();
        t.generation = 99;
        assert!(verify_signed_receipt(&idx, Some(&custody), None, &t).is_err());
        // key_id tamper.
        let mut t = signed.clone();
        t.key_id = "ed25519-00000000000000000000000000000000".into();
        assert!(verify_signed_receipt(&idx, Some(&custody), None, &t).is_err());
        // generation tamper (downward, still breaks the signature).
        let mut t = signed.clone();
        t.generation = 0;
        assert!(verify_signed_receipt(&idx, Some(&custody), None, &t).is_err());
        // policy_digest tamper.
        let mut t = signed.clone();
        t.policy_digest = "forged".into();
        assert!(verify_signed_receipt(&idx, Some(&custody), None, &t).is_err());
        // signer tamper.
        let mut t = signed.clone();
        t.signer_principal_id = "verifier-b".into();
        assert!(verify_signed_receipt(&idx, Some(&custody), None, &t).is_err());
    }

    #[test]
    fn newline_bearing_fields_round_trip_without_collision() {
        let (_dir, idx, custody) = setup();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-a",
            "pd\nwith-newlines",
            1,
            Some([16u8; 32]),
        )
        .unwrap();
        let mut r = receipt("{}");
        r.id = "r1\nstatus=pass".into();
        let signed = sign_receipt(&idx, &custody, None, "verifier-a", &r).unwrap();
        assert_eq!(
            verify_signed_receipt(&idx, Some(&custody), None, &signed).unwrap(),
            VerificationStatus::Current
        );
        // A field-shifted forgery must not verify.
        let mut t = signed.clone();
        t.receipt.id = "r1".into();
        t.receipt.status = "pass".into();
        assert!(verify_signed_receipt(&idx, Some(&custody), None, &t).is_err());
    }

    #[test]
    fn equal_generation_digest_mismatch_is_held() {
        let (_dir, idx, custody) = setup();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-a",
            "pd",
            1,
            Some([17u8; 32]),
        )
        .unwrap();
        let signed = sign_receipt(&idx, &custody, None, "verifier-a", &receipt("{}")).unwrap();
        // Tamper only the ledger publication digest (same generation).
        let mut ledger = load_ledger(&custody, None).unwrap();
        ledger.publication_digest = "0".repeat(64);
        save_ledger(&custody, &ledger).unwrap();
        assert!(verify_signed_receipt(&idx, Some(&custody), None, &signed).is_err());
        assert!(sign_receipt(&idx, &custody, None, "verifier-a", &receipt("{}")).is_err());
    }

    #[test]
    fn resync_refuses_rollback_unless_explicitly_accepted() {
        let (_dir, idx, custody) = setup();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-a",
            "pd",
            1,
            Some([18u8; 32]),
        )
        .unwrap();
        let ledger_gen1 = std::fs::read_to_string(ledger_path(&custody)).unwrap();
        revoke_principal(&idx, &custody, None, &att, "verifier-a", 2).unwrap();
        // Simulate a store restored to generation 1 by hand: a fresh
        // in-memory store is not used here; instead verify the guard by
        // pointing resync at a store whose generation is behind the
        // ledger. Build that state with a second in-memory index that
        // enrolls the same principal at generation 1.
        let idx_old = ReceiptIndex::open_in_memory().unwrap();
        let rec = idx_old.principal_record("verifier-a").unwrap();
        assert!(rec.is_none());
        let _ = ledger_gen1;
        // Ledger (gen 2, revoked) is ahead of idx_old (no policy): resync
        // refuses for missing policy, and with a gen-1 policy it refuses
        // rollback without the explicit flag.
        assert!(resync_ledger_from_store(&idx_old, &custody, None, &att, false).is_err());
        // Enroll in the old store at gen 1, then resync must refuse
        // (ledger gen 2 ahead) without accept_rollback.
        let store_rec = idx
            .principal_record("verifier-a")
            .unwrap()
            .expect("tombstone record");
        let mut active_rec = store_rec.clone();
        active_rec.status = PrincipalStatus::Active;
        idx_old.enroll_principal(&active_rec, "pd").unwrap();
        assert!(
            resync_ledger_from_store(&idx_old, &custody, None, &att, false).is_err(),
            "resync must not silently roll the ledger back to gen 1"
        );
        let ledger = resync_ledger_from_store(&idx_old, &custody, None, &att, true).unwrap();
        assert_eq!(
            ledger.generation, 1,
            "explicit accept_rollback performs the conscious rollback"
        );
    }

    #[test]
    fn resync_repairs_corrupt_or_missing_ledger_only_with_accept_rollback() {
        let (_dir, idx, custody) = setup();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-a",
            "pd",
            1,
            Some([19u8; 32]),
        )
        .unwrap();
        // Corrupt the ledger: normal ops refuse, resync without the flag
        // refuses, resync with the flag rebuilds and preserves the bad file.
        std::fs::write(ledger_path(&custody), b"{ not json").unwrap();
        assert!(sign_receipt(&idx, &custody, None, "verifier-a", &receipt("{}")).is_err());
        assert!(resync_ledger_from_store(&idx, &custody, None, &att, false).is_err());
        let repaired = resync_ledger_from_store(&idx, &custody, None, &att, true).unwrap();
        assert_eq!(repaired.generation, 1);
        assert_eq!(repaired.principals.len(), 1);
        assert!(
            ledger_path(&custody)
                .with_extension("json.corrupt")
                .exists()
        );
        // Now the repaired ledger signs again.
        assert!(sign_receipt(&idx, &custody, None, "verifier-a", &receipt("{}")).is_ok());
        // Removing the ledger while the store has a published policy is
        // also a rollback decision and needs the explicit flag.
        std::fs::remove_file(ledger_path(&custody)).unwrap();
        assert!(resync_ledger_from_store(&idx, &custody, None, &att, false).is_err());
        assert!(resync_ledger_from_store(&idx, &custody, None, &att, true).is_ok());
    }

    #[test]
    fn failed_enroll_does_not_delete_a_preexisting_key() {
        let (_dir, idx, custody) = setup();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-a",
            "pd",
            1,
            Some([20u8; 32]),
        )
        .unwrap();
        let rec = idx.principal_record("verifier-a").unwrap().unwrap();
        let path = secret_path(&custody, &rec.key_id);
        // Enrolling a second principal with the already-bound key refuses;
        // the rollback must leave principal A's key file intact.
        assert!(
            enroll_principal(
                &idx,
                &custody,
                None,
                &att,
                "verifier-b",
                "pd",
                2,
                Some([20u8; 32])
            )
            .is_err()
        );
        assert!(
            path.exists(),
            "pre-existing key must not be deleted by rollback"
        );
        let signed = sign_receipt(&idx, &custody, None, "verifier-a", &receipt("{}")).unwrap();
        assert_eq!(
            verify_signed_receipt(&idx, Some(&custody), None, &signed).unwrap(),
            VerificationStatus::Current
        );
    }

    #[test]
    fn worktree_resolution_walks_up_to_repo_root() {
        let dir = tempfile::tempdir().unwrap();
        let root = dir.path().join("repo");
        let sub = root.join("engines").join("verify");
        std::fs::create_dir_all(&sub).unwrap();
        std::fs::create_dir_all(root.join(".git")).unwrap();
        // Custody inside the repo but outside the subdir cwd must refuse.
        assert!(validate_custody_dir(&root.join("verifier-keys"), Some(&sub)).is_err());
        assert_eq!(resolve_repo_root(&sub), root);
    }

    #[cfg(windows)]
    #[test]
    fn brigade_case_variant_refused_on_windows() {
        let (dir, _idx, _custody) = setup();
        assert!(validate_custody_dir(&dir.path().join("x/.BRIGADE/keys"), None).is_err());
    }

    #[cfg(windows)]
    #[test]
    fn secret_file_is_readonly_on_windows() {
        let (_dir, idx, custody) = setup();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-a",
            "pd",
            1,
            Some([12u8; 32]),
        )
        .unwrap();
        let rec = idx.principal_record("verifier-a").unwrap().unwrap();
        let path = secret_path(&custody, &rec.key_id);
        assert!(
            std::fs::metadata(&path).unwrap().permissions().readonly(),
            "secret file must be readonly-protected on Windows"
        );
    }
}
