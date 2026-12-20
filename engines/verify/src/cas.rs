//! Phase 3A local per-nodeid content-addressed cache (CAS) core.
//!
//! Shadow/opt-in only: nothing in this module serves a cache hit to the
//! Python gate, CI, or the shadow verdict core. It is the local store and
//! pure key computation RFC section 3.5 describes, with the write policy
//! enforced up front.
//!
//! Key shape (RFC 3.5): `(nodeid, closure_hash, env_fingerprint,
//! engine_version, plugin_version)`. The closure hash covers the sorted
//! `(path, content_hash)` pairs of every file in the nodeid's observed
//! dynamic closure (`touched` plus covered paths) plus the nodeid's own
//! test file, so changing a touched file or the test invalidates the key
//! while an unrelated file does not. `env_fingerprint` is the Phase 2A
//! scrubbed-environment digest (`ScrubbedEnv::digest`), and engine and
//! plugin versions are explicit identifiers, not an opaque blob.
//!
//! Hermetic-only writes: `put` accepts a `HermeticManifest` and refuses
//! to store anything unless it proves `tree_kind == snapshot`,
//! base-pinned custody (`MergeBase` policy source, `BasePinned` class),
//! base-sourced control files with digests, and a scrubbed-environment
//! fingerprint matching the key's environment. A refused request writes
//! no entry.
//!
//! Custody metadata (RFC 3.5): an entry may carry a `CasCustodyStamp`
//! with the Verifier Principal id, signing key id, policy generation, and
//! policy digest. `CasStore::put_with_custody` requires that stamp and
//! validates it against the Phase 2B receipt index (active principal,
//! matching key id, current generation, matching policy digest), and
//! `validate_entry_custody` re-checks it on read. Without a stamp the
//! local shadow store still works, but no custody claim is made; signed
//! Hub-side CAS entries remain later Phase 3 work.

use std::collections::BTreeMap;
use std::fmt;
use std::path::Path;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, Result, bail};
use rusqlite::{Connection, OpenFlags, params};
use serde::{Deserialize, Serialize};

use crate::hermetic::{
    BaseSourceKind, ControlSource, CustodyClass, HermeticManifest, ScrubbedEnv, validate_repo_path,
};
use crate::protocol::{TerminalOutcome, parse_batch};
use crate::receipt_index::{PrincipalStatus, ReceiptIndex};
use crate::sha256::sha256_hex;

pub const CAS_SCHEMA_VERSION: i64 = 1;
/// Engine identifier recorded in cache keys and entries.
pub const CAS_ENGINE_VERSION: &str = env!("CARGO_PKG_VERSION");
/// Plugin protocol identifier; callers with a concrete runner version
/// (for example the pytest plugin's `runner_version` meta field) should
/// pass that explicit string instead.
pub const CAS_PLUGIN_PROTOCOL_VERSION: &str = "brigade-verify-plugin/1";

const BUSY_TIMEOUT: Duration = Duration::from_secs(5);

const CAS_SCHEMA_SQL: &str = "CREATE TABLE IF NOT EXISTS cas_meta (
                 key TEXT PRIMARY KEY,
                 value TEXT NOT NULL
             );
             CREATE TABLE IF NOT EXISTS cas_entries (
                 key_hex TEXT PRIMARY KEY,
                 nodeid TEXT NOT NULL,
                 closure_hash TEXT NOT NULL,
                 env_fingerprint TEXT NOT NULL,
                 engine_version TEXT NOT NULL,
                 plugin_version TEXT NOT NULL,
                 closure_files_json TEXT NOT NULL,
                 outcome TEXT NOT NULL,
                 events_jsonl TEXT NOT NULL,
                 log_digests_json TEXT NOT NULL,
                 hermetic_json TEXT NOT NULL,
                 custody_json TEXT,
                 created_at_unix INTEGER NOT NULL,
                 entry_digest TEXT NOT NULL
             );
             CREATE INDEX IF NOT EXISTS cas_entries_nodeid_idx
                 ON cas_entries (nodeid, created_at_unix, key_hex);
             CREATE TABLE IF NOT EXISTS cas_volatile_nodeids (
                 nodeid TEXT PRIMARY KEY,
                 reason TEXT NOT NULL,
                 marked_at_unix INTEGER NOT NULL
             );";

/// One file in a nodeid's observed dependency closure with its content
/// digest (SHA-256 hex, as produced for hermetic snapshot manifests).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClosureFile {
    pub path: String,
    pub content_hash: String,
}

/// Pure key inputs for one nodeid.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasKeyInput {
    pub nodeid: String,
    /// Observed closure paths from dynamic edges (`touched` plus covered
    /// paths). The nodeid's own test file is added automatically.
    #[serde(default)]
    pub observed_files: Vec<String>,
    /// Content hashes for the closure files and the test file. Extra
    /// unrelated entries are ignored and never enter the key.
    pub file_hashes: BTreeMap<String, String>,
    /// Scrubbed-environment fingerprint from Phase 2A (`ScrubbedEnv::digest`).
    pub env_fingerprint: String,
    /// Explicit engine version identifier.
    pub engine_version: String,
    /// Explicit plugin/runner version identifier.
    pub plugin_version: String,
}

impl CasKeyInput {
    /// Build key inputs using the Phase 2A scrubbed environment digest
    /// and this engine's explicit version identifiers.
    pub fn with_current_versions(
        nodeid: impl Into<String>,
        observed_files: Vec<String>,
        file_hashes: BTreeMap<String, String>,
        env: &ScrubbedEnv,
    ) -> Self {
        Self {
            nodeid: nodeid.into(),
            observed_files,
            file_hashes,
            env_fingerprint: env.digest.clone(),
            engine_version: CAS_ENGINE_VERSION.to_string(),
            plugin_version: CAS_PLUGIN_PROTOCOL_VERSION.to_string(),
        }
    }
}

/// The computed CAS key plus the normalized closure it was built from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasKey {
    pub key_hex: String,
    pub nodeid: String,
    pub closure_hash: String,
    pub env_fingerprint: String,
    pub engine_version: String,
    pub plugin_version: String,
    pub closure_files: Vec<ClosureFile>,
}

impl fmt::Display for CasKey {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.key_hex)
    }
}

fn validate_nodeid(nodeid: &str) -> Result<()> {
    if nodeid.trim().is_empty() {
        bail!("cas nodeid must not be empty");
    }
    if nodeid.trim() != nodeid {
        bail!("cas nodeid has leading or trailing whitespace: {nodeid:?}");
    }
    if nodeid.chars().any(|c| c.is_control()) {
        bail!("cas nodeid contains a control character: {nodeid:?}");
    }
    if nodeid.contains('\\') {
        bail!("cas nodeid contains a backslash: {nodeid:?}");
    }
    Ok(())
}

/// The test file part of a pytest-style `path::test` nodeid. Rejects a
/// nodeid without a `::` separator or with an invalid repo path.
pub fn test_file_for_nodeid(nodeid: &str) -> Result<String> {
    validate_nodeid(nodeid)?;
    let file = nodeid.split("::").next().unwrap_or_default().trim();
    if file.is_empty() || file == nodeid {
        bail!("nodeid {nodeid:?} has no ::test suffix to derive its test file from");
    }
    validate_repo_path(file)
}

fn validate_hex_digest(value: &str, what: &str) -> Result<String> {
    let trimmed = value.trim();
    if trimmed.len() != 64 || !trimmed.bytes().all(|b| b.is_ascii_hexdigit()) {
        bail!("{what} must be a 64-character hex SHA-256 digest: {value:?}");
    }
    Ok(trimmed.to_ascii_lowercase())
}

fn validate_version(value: &str, what: &str) -> Result<()> {
    if value.trim().is_empty() {
        bail!("{what} must not be empty");
    }
    if value.trim() != value || value.chars().any(|c| c.is_control()) {
        bail!("{what} has surrounding whitespace or a control character: {value:?}");
    }
    Ok(())
}

fn normalize_file_hashes(
    file_hashes: &BTreeMap<String, String>,
) -> Result<BTreeMap<String, String>> {
    let mut normalized = BTreeMap::new();
    for (raw_path, raw_hash) in file_hashes {
        let path = validate_repo_path(raw_path)
            .with_context(|| format!("normalizing CAS closure path {raw_path:?}"))?;
        if normalized.contains_key(&path) {
            bail!("duplicate normalized closure path {path:?}");
        }
        let hash = validate_hex_digest(raw_hash, &format!("content hash for {path}"))?;
        normalized.insert(path, hash);
    }
    Ok(normalized)
}

/// Compute the transitive dependency closure hash for one nodeid from
/// its observed files plus its own test file. Returns the hash and the
/// sorted closure file set used to build it.
pub fn compute_closure(
    nodeid: &str,
    observed_files: &[String],
    file_hashes: &BTreeMap<String, String>,
) -> Result<(String, Vec<ClosureFile>)> {
    validate_nodeid(nodeid)?;
    let test_file = test_file_for_nodeid(nodeid)?;
    let hashes = normalize_file_hashes(file_hashes)?;
    let mut paths = std::collections::BTreeSet::new();
    for raw in observed_files {
        paths.insert(
            validate_repo_path(raw)
                .with_context(|| format!("normalizing observed closure path {raw:?}"))?,
        );
    }
    paths.insert(test_file);
    let mut closure = Vec::with_capacity(paths.len());
    for path in paths {
        let hash = hashes.get(&path).with_context(|| {
            format!("missing content hash for closure file {path:?} of nodeid {nodeid:?}")
        })?;
        closure.push(ClosureFile {
            path,
            content_hash: hash.clone(),
        });
    }
    Ok((closure_hash_for_files(&closure)?, closure))
}

fn closure_hash_for_files(files: &[ClosureFile]) -> Result<String> {
    let mut sorted: BTreeMap<String, String> = BTreeMap::new();
    for file in files {
        let path = validate_repo_path(&file.path)
            .with_context(|| format!("normalizing closure path {:?}", file.path))?;
        let hash = validate_hex_digest(&file.content_hash, &format!("content hash for {path}"))?;
        if let Some(previous) = sorted.get(&path) {
            if previous != &hash {
                bail!("conflicting content hashes for closure path {path:?}");
            }
        } else {
            sorted.insert(path, hash);
        }
    }
    let mut canonical = String::from("brigade-verify-closure-v1\n");
    for (path, hash) in &sorted {
        canonical.push_str(&format!(
            "path={}:\n{}\ncontent_hash={}:\n{}\n",
            path.len(),
            path,
            hash.len(),
            hash
        ));
    }
    Ok(sha256_hex(canonical.as_bytes()))
}

fn key_hex_for(
    nodeid: &str,
    closure_hash: &str,
    env_fingerprint: &str,
    engine_version: &str,
    plugin_version: &str,
) -> String {
    let mut canonical = String::from("brigade-verify-cas-key-v1\n");
    let fields: [(&str, &str); 5] = [
        ("nodeid", nodeid),
        ("closure_hash", closure_hash),
        ("env_fingerprint", env_fingerprint),
        ("engine_version", engine_version),
        ("plugin_version", plugin_version),
    ];
    for (name, value) in &fields {
        canonical.push_str(&format!("{name}={}:\n{}\n", value.len(), value));
    }
    sha256_hex(canonical.as_bytes())
}

/// Pure per-nodeid CAS key computation. Deterministic and total over
/// valid inputs; the returned key covers every field of RFC 3.5's tuple.
pub fn cas_key(input: &CasKeyInput) -> Result<CasKey> {
    validate_nodeid(&input.nodeid)?;
    validate_version(&input.engine_version, "engine version")?;
    validate_version(&input.plugin_version, "plugin version")?;
    let env_fingerprint = validate_hex_digest(&input.env_fingerprint, "env fingerprint")?;
    let (closure_hash, closure_files) =
        compute_closure(&input.nodeid, &input.observed_files, &input.file_hashes)?;
    let key_hex = key_hex_for(
        &input.nodeid,
        &closure_hash,
        &env_fingerprint,
        &input.engine_version,
        &input.plugin_version,
    );
    Ok(CasKey {
        key_hex,
        nodeid: input.nodeid.clone(),
        closure_hash,
        env_fingerprint,
        engine_version: input.engine_version.clone(),
        plugin_version: input.plugin_version.clone(),
        closure_files,
    })
}

/// Terminal outcome stored with a cached per-nodeid result.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum CasOutcome {
    Pass,
    Fail,
    Error,
    Skip,
}

impl From<TerminalOutcome> for CasOutcome {
    fn from(value: TerminalOutcome) -> Self {
        match value {
            TerminalOutcome::Pass => Self::Pass,
            TerminalOutcome::Fail => Self::Fail,
            TerminalOutcome::Error => Self::Error,
            TerminalOutcome::Skip => Self::Skip,
        }
    }
}

/// One log artifact digest stored beside the result payload.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogDigest {
    pub label: String,
    pub sha256: String,
}

/// Per-nodeid cached result payload: canonical JSONL event stream,
/// final outcome, and log digests. Log contents are not stored; only
/// their digests.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasResult {
    pub events_jsonl: String,
    pub outcome: CasOutcome,
    #[serde(default)]
    pub log_digests: Vec<LogDigest>,
}

impl CasResult {
    fn validate(&self, nodeid: &str) -> Result<()> {
        if self.events_jsonl.trim().is_empty() {
            bail!("cas result events_jsonl must not be empty");
        }
        let mut event_count = 0usize;
        for (idx, line) in self.events_jsonl.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() {
                continue;
            }
            let value: serde_json::Value = serde_json::from_str(trimmed).with_context(|| {
                format!("cas result events_jsonl line {} is not valid JSON", idx + 1)
            })?;
            if !value.is_object() {
                bail!(
                    "cas result events_jsonl line {} is not a JSON object",
                    idx + 1
                );
            }
            if let Some(line_nodeid) = value.get("nodeid").and_then(|v| v.as_str()) {
                if line_nodeid != nodeid {
                    bail!(
                        "cas result events_jsonl line {} names nodeid {line_nodeid:?}, expected {nodeid:?}",
                        idx + 1
                    );
                }
            }
            event_count += 1;
        }
        if event_count == 0 {
            bail!("cas result events_jsonl has no event records");
        }
        let batch = parse_batch(&self.events_jsonl, "cas-result")?;
        let aggregated = batch.aggregate();
        let Some(outcome) = aggregated.get(nodeid) else {
            bail!("cas result events_jsonl has no terminal outcome for nodeid {nodeid:?}");
        };
        if outcome.conflict {
            bail!("cas result events_jsonl has conflicting outcomes for nodeid {nodeid:?}");
        }
        let expected = CasOutcome::from(outcome.outcome);
        if expected != self.outcome {
            bail!(
                "cas result outcome {:?} disagrees with the event stream outcome {:?}",
                self.outcome,
                expected
            );
        }
        for digest in &self.log_digests {
            if digest.label.trim().is_empty() {
                bail!("cas log digest label must not be empty");
            }
            validate_hex_digest(&digest.sha256, &format!("log digest {}", digest.label))?;
        }
        Ok(())
    }
}

/// One base-pinned control file proof captured from the hermetic manifest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ControlProof {
    pub path: String,
    pub sha256: String,
}

/// The hermetic proof a CAS write requires: snapshot tree kind,
/// base-pinned policy/control custody, and the scrubbed-env fingerprint.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct HermeticProof {
    pub tree_kind: String,
    pub custody_class: CustodyClass,
    pub base_source: BaseSourceKind,
    pub snapshot_digest: String,
    pub env_fingerprint: String,
    pub control_files: Vec<ControlProof>,
}

impl HermeticProof {
    /// Derive a proof from a Phase 2A hermetic manifest, refusing any
    /// fallback custody, non-snapshot tree kind, missing control file,
    /// or malformed digest.
    pub fn from_manifest(manifest: &HermeticManifest) -> Result<Self> {
        if manifest.tree_kind != "snapshot" {
            bail!(
                "non-hermetic CAS write refused: tree_kind {:?} is not snapshot",
                manifest.tree_kind
            );
        }
        if manifest.custody_class != CustodyClass::BasePinned || manifest.custody_downgraded {
            bail!(
                "non-hermetic CAS write refused: custody class {} is not base-pinned",
                manifest.custody_class.label()
            );
        }
        if manifest.base.source != BaseSourceKind::MergeBase {
            bail!(
                "non-hermetic CAS write refused: base source {} is not the merge base",
                manifest.base.source.label()
            );
        }
        let snapshot_digest = validate_hex_digest(&manifest.snapshot_digest, "snapshot digest")?;
        let env_fingerprint =
            validate_hex_digest(&manifest.env_fingerprint, "manifest env fingerprint")?;
        // The scrubbed-env digest is part of the Phase 2A manifest
        // contract; recompute it from the manifest's own env fields so a
        // self-asserted fingerprint is refused instead of trusted.
        let recomputed_env = sha256_hex(
            serde_json::json!({
                "vars": manifest.env,
                "path_pins": manifest.path_pins,
                "interpreter_pin": manifest.interpreter_pin,
            })
            .to_string()
            .as_bytes(),
        );
        if recomputed_env != env_fingerprint {
            bail!(
                "non-hermetic CAS write refused: manifest env fingerprint {} does not recompute from its env fields ({})",
                manifest.env_fingerprint,
                recomputed_env
            );
        }
        if manifest.control_files.is_empty() {
            bail!("non-hermetic CAS write refused: manifest has no control files");
        }
        let mut control_by_path: BTreeMap<String, String> = BTreeMap::new();
        for control in &manifest.control_files {
            if control.source != ControlSource::Base {
                bail!(
                    "non-hermetic CAS write refused: control file {} was not read from the base tree",
                    control.path
                );
            }
            let path = validate_repo_path(&control.path)
                .with_context(|| format!("normalizing control file path {:?}", control.path))?;
            let sha256 = control.sha256.as_deref().with_context(|| {
                format!(
                    "non-hermetic CAS write refused: control file {} has no digest",
                    control.path
                )
            })?;
            let sha256 = validate_hex_digest(sha256, &format!("control digest for {path}"))?;
            if let Some(previous) = control_by_path.get(&path) {
                if previous != &sha256 {
                    bail!(
                        "non-hermetic CAS write refused: conflicting digests for control file {path}"
                    );
                }
            } else {
                control_by_path.insert(path, sha256);
            }
        }
        let control_files = control_by_path
            .into_iter()
            .map(|(path, sha256)| ControlProof { path, sha256 })
            .collect();
        Ok(Self {
            tree_kind: manifest.tree_kind.clone(),
            custody_class: manifest.custody_class,
            base_source: manifest.base.source,
            snapshot_digest,
            env_fingerprint,
            control_files,
        })
    }

    fn validate_stored(&self) -> Result<()> {
        if self.tree_kind != "snapshot" {
            bail!("stored CAS entry is not hermetic: tree_kind is not snapshot");
        }
        if self.custody_class != CustodyClass::BasePinned {
            bail!("stored CAS entry is not hermetic: custody is not base-pinned");
        }
        if self.base_source != BaseSourceKind::MergeBase {
            bail!("stored CAS entry is not hermetic: base source is not merge_base");
        }
        validate_hex_digest(&self.snapshot_digest, "stored snapshot digest")?;
        validate_hex_digest(&self.env_fingerprint, "stored env fingerprint")?;
        if self.control_files.is_empty() {
            bail!("stored CAS entry is not hermetic: no control files");
        }
        Ok(())
    }
}

/// RFC 3.5 custody metadata carried with a cache entry: which Verifier
/// Principal signed the result, under which key id and policy generation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasCustodyStamp {
    pub principal_id: String,
    pub key_id: String,
    pub generation: i64,
    pub policy_digest: String,
}

impl CasCustodyStamp {
    fn validate_basic(&self) -> Result<()> {
        if self.principal_id.trim().is_empty() {
            bail!("cas custody stamp principal_id must not be empty");
        }
        if self.key_id.trim().is_empty() {
            bail!("cas custody stamp key_id must not be empty");
        }
        if self.generation < 0 {
            bail!("cas custody stamp generation must not be negative");
        }
        Ok(())
    }
}

/// A request to store one per-nodeid result. The entry's key and hermetic
/// proof are recomputed from the inputs, never trusted from the caller.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasPutRequest {
    pub key_input: CasKeyInput,
    pub result: CasResult,
    pub manifest: HermeticManifest,
    /// Optional Phase 2B custody stamp; required by `put_with_custody`.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody: Option<CasCustodyStamp>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub created_at_unix: Option<i64>,
}

/// One stored cache entry as returned by get/lookup.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasEntry {
    pub key: CasKey,
    pub result: CasResult,
    pub hermetic: HermeticProof,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custody: Option<CasCustodyStamp>,
    pub created_at_unix: i64,
}

/// One nodeid marked volatile (unservable) in the local CAS store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct VolatileNodeid {
    pub nodeid: String,
    pub reason: String,
    pub marked_at_unix: i64,
}

/// One entry removed by a purge or escape-audit sibling purge.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PurgedEntry {
    pub key_hex: String,
    pub nodeid: String,
    pub closure_hash: String,
    pub reason: String,
}

/// Aggregate counts for inspecting a local CAS store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasStats {
    pub schema_version: i64,
    pub entries: i64,
    pub distinct_nodeids: i64,
    pub distinct_env_fingerprints: i64,
    pub with_custody_stamp: i64,
    pub total_events_bytes: i64,
}

pub struct CasStore {
    conn: Connection,
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}

impl CasStore {
    /// Open (creating if needed) the dedicated local CAS store. Parent
    /// directories are created; WAL and schema versioning match the
    /// receipt index conventions. Existing unrelated tables (for example
    /// a receipt DB pointed at the same file) are left untouched.
    pub fn open(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        if let Some(parent) = path.parent() {
            if !parent.as_os_str().is_empty() {
                std::fs::create_dir_all(parent).with_context(|| {
                    format!("creating cas store directory {}", parent.display())
                })?;
            }
        }
        let conn = Connection::open(path)
            .with_context(|| format!("opening cas store {}", path.display()))?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.pragma_update(None, "journal_mode", "WAL")?;
        conn.execute_batch(CAS_SCHEMA_SQL)?;
        conn.execute(
            "INSERT INTO cas_meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO NOTHING",
            params![CAS_SCHEMA_VERSION.to_string()],
        )?;
        let store = Self { conn };
        store.check_schema_version()?;
        Ok(store)
    }

    /// Open an existing store strictly read-only: no creation, no DDL,
    /// no pragmas. The daemon never calls this; it is for inspect tools.
    pub fn open_read_only(path: impl AsRef<Path>) -> Result<Self> {
        let path = path.as_ref();
        let conn = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)
            .with_context(|| format!("opening cas store read-only {}", path.display()))?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        let store = Self { conn };
        store.check_schema_version()?;
        Ok(store)
    }

    pub fn open_in_memory() -> Result<Self> {
        let conn = Connection::open_in_memory()?;
        conn.busy_timeout(BUSY_TIMEOUT)?;
        conn.pragma_update(None, "journal_mode", "MEMORY")?;
        conn.execute_batch(CAS_SCHEMA_SQL)?;
        conn.execute(
            "INSERT INTO cas_meta (key, value) VALUES ('schema_version', ?1)
             ON CONFLICT(key) DO NOTHING",
            params![CAS_SCHEMA_VERSION.to_string()],
        )?;
        let store = Self { conn };
        store.check_schema_version()?;
        Ok(store)
    }

    fn check_schema_version(&self) -> Result<()> {
        let found = self.schema_version()?;
        if found != CAS_SCHEMA_VERSION {
            bail!(
                "cas store schema version {found} is not supported by this binary (expected {CAS_SCHEMA_VERSION})"
            );
        }
        Ok(())
    }

    pub fn schema_version(&self) -> Result<i64> {
        let v: String = self
            .conn
            .query_row(
                "SELECT value FROM cas_meta WHERE key = 'schema_version'",
                [],
                |r| r.get(0),
            )
            .context("reading cas_meta schema_version (not a CAS store?)")?;
        v.parse()
            .with_context(|| format!("cas schema_version {v:?} is not an integer"))
    }

    /// Validate `request` and construct the entry it would store without
    /// touching the store. Useful for callers that only want to validate a
    /// request or inspect the derived key/proof.
    pub fn prepare_entry(&self, request: &CasPutRequest) -> Result<CasEntry> {
        prepare_entry(request)
    }

    /// Store one cache entry, enforcing hermetic-only writes. A refused
    /// request leaves the store unchanged. Re-putting the same key
    /// replaces the row with the newest result, except that an unsigned
    /// request can never strip an existing custody stamp. A stamp on the
    /// request requires custody validation, so plain `put` refuses it;
    /// use `put_with_custody`.
    pub fn put(&self, request: &CasPutRequest) -> Result<CasEntry> {
        if request.custody.is_some() {
            bail!(
                "CAS custody stamp requires validation: use put_with_custody or the CLI --custody-db option"
            );
        }
        let entry = prepare_entry(request)?;
        self.replace_entry(&entry)?;
        Ok(entry)
    }

    /// Store one cache entry under custody validation: the request must
    /// carry a `CasCustodyStamp` naming an active Verifier Principal in
    /// the published active set, under the current generation and policy
    /// digest in `receipt_index`. A missing stamp, revoked principal, key
    /// mismatch, stale or future generation, inactive principal, or policy
    /// mismatch refuses the write and stores nothing.
    pub fn put_with_custody(
        &self,
        request: &CasPutRequest,
        receipt_index: &ReceiptIndex,
    ) -> Result<CasEntry> {
        let stamp = request.custody.as_ref().ok_or_else(|| {
            anyhow::anyhow!(
                "unsigned CAS write refused: custody validation requires a signing key id and generation stamp"
            )
        })?;
        validate_custody_stamp(receipt_index, stamp)?;
        let entry = prepare_entry(request)?;
        self.replace_entry(&entry)?;
        Ok(entry)
    }

    fn volatile_table_exists(&self) -> Result<bool> {
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name='cas_volatile_nodeids'",
            [],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    /// True when `nodeid` has been flagged volatile in this store. A
    /// pre-existing read-only store without the volatile table reads as false.
    pub fn is_volatile(&self, nodeid: &str) -> Result<bool> {
        if !self.volatile_table_exists()? {
            return Ok(false);
        }
        let count: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM cas_volatile_nodeids WHERE nodeid = ?1",
            params![nodeid],
            |r| r.get(0),
        )?;
        Ok(count > 0)
    }

    /// Mark a nodeid volatile (sticky until cleared by a nightly audit).
    pub fn mark_volatile(
        &self,
        nodeid: &str,
        reason: &str,
        marked_at_unix: i64,
    ) -> Result<VolatileNodeid> {
        validate_nodeid(nodeid)?;
        if reason.trim().is_empty() {
            bail!("volatile reason must not be empty");
        }
        self.conn.execute(
            "INSERT INTO cas_volatile_nodeids (nodeid, reason, marked_at_unix)
             VALUES (?1, ?2, ?3)
             ON CONFLICT(nodeid) DO UPDATE SET
                 reason = excluded.reason,
                 marked_at_unix = excluded.marked_at_unix",
            params![nodeid, reason, marked_at_unix],
        )?;
        Ok(VolatileNodeid {
            nodeid: nodeid.to_string(),
            reason: reason.to_string(),
            marked_at_unix,
        })
    }

    /// Clear a volatile flag on `nodeid`. Returns true if a flag existed.
    pub fn clear_volatile(&self, nodeid: &str) -> Result<bool> {
        if !self.volatile_table_exists()? {
            return Ok(false);
        }
        let changed = self.conn.execute(
            "DELETE FROM cas_volatile_nodeids WHERE nodeid = ?1",
            params![nodeid],
        )?;
        Ok(changed > 0)
    }

    /// All nodeids currently marked volatile, sorted by nodeid.
    pub fn list_volatile(&self) -> Result<Vec<VolatileNodeid>> {
        if !self.volatile_table_exists()? {
            return Ok(Vec::new());
        }
        let mut stmt = self.conn.prepare(
            "SELECT nodeid, reason, marked_at_unix
             FROM cas_volatile_nodeids ORDER BY nodeid ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            Ok(VolatileNodeid {
                nodeid: row.get(0)?,
                reason: row.get(1)?,
                marked_at_unix: row.get(2)?,
            })
        })?;
        let mut out = Vec::new();
        for row in rows {
            out.push(row?);
        }
        Ok(out)
    }

    /// Store a batch of verified, custody-stamped entries atomically in a single
    /// transaction. Fails closed and rolls back every write if any entry fails
    /// integrity, custody, or volatility checks.
    pub(crate) fn put_verified_entries_atomic(&self, entries: &[&CasEntry]) -> Result<()> {
        for entry in entries {
            validate_entry_integrity(entry)?;
            if entry.custody.is_none() {
                bail!("refusing to import unsigned CAS entry without a custody stamp");
            }
        }
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> Result<()> {
            for entry in entries {
                if self.is_volatile(&entry.key.nodeid)? {
                    bail!(
                        "refusing to import CAS entry for volatile nodeid {:?}",
                        entry.key.nodeid
                    );
                }
                self.store_entry(entry)?;
            }
            Ok(())
        })();
        match result {
            Ok(()) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(())
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    fn replace_entry(&self, entry: &CasEntry) -> Result<()> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> Result<()> {
            if self.is_volatile(&entry.key.nodeid)? {
                bail!(
                    "refusing CAS write for volatile nodeid {:?}; clear volatility only after a clean nightly audit",
                    entry.key.nodeid
                );
            }
            let existing_custody: Option<Option<String>> = match self.conn.query_row(
                "SELECT custody_json FROM cas_entries WHERE key_hex = ?1",
                params![entry.key.key_hex],
                |r| r.get(0),
            ) {
                Ok(value) => Some(value),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(e.into()),
            };
            if matches!(existing_custody, Some(Some(_))) && entry.custody.is_none() {
                bail!("refusing to replace a custody-stamped CAS entry with an unsigned write");
            }
            self.store_entry(entry)
        })();
        match result {
            Ok(()) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(())
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    fn store_entry(&self, entry: &CasEntry) -> Result<()> {
        let closure_json = serde_json::to_string(&entry.key.closure_files)?;
        let log_digests_json = serde_json::to_string(&entry.result.log_digests)?;
        let hermetic_json = serde_json::to_string(&entry.hermetic)?;
        let custody_json = match &entry.custody {
            Some(stamp) => Some(serde_json::to_string(stamp)?),
            None => None,
        };
        let outcome = serde_json::to_value(entry.result.outcome)?
            .as_str()
            .unwrap_or_default()
            .to_string();
        let entry_digest = entry_integrity_digest(entry)?;
        self.conn.execute(
            "INSERT INTO cas_entries (
                 key_hex, nodeid, closure_hash, env_fingerprint, engine_version, plugin_version,
                 closure_files_json, outcome, events_jsonl, log_digests_json, hermetic_json,
                 custody_json, created_at_unix, entry_digest
             ) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?8, ?9, ?10, ?11, ?12, ?13, ?14)
             ON CONFLICT(key_hex) DO UPDATE SET
                 nodeid = excluded.nodeid,
                 closure_hash = excluded.closure_hash,
                 env_fingerprint = excluded.env_fingerprint,
                 engine_version = excluded.engine_version,
                 plugin_version = excluded.plugin_version,
                 closure_files_json = excluded.closure_files_json,
                 outcome = excluded.outcome,
                 events_jsonl = excluded.events_jsonl,
                 log_digests_json = excluded.log_digests_json,
                 hermetic_json = excluded.hermetic_json,
                 custody_json = excluded.custody_json,
                 created_at_unix = excluded.created_at_unix,
                 entry_digest = excluded.entry_digest",
            params![
                entry.key.key_hex,
                entry.key.nodeid,
                entry.key.closure_hash,
                entry.key.env_fingerprint,
                entry.key.engine_version,
                entry.key.plugin_version,
                closure_json,
                outcome,
                entry.result.events_jsonl,
                log_digests_json,
                hermetic_json,
                custody_json,
                entry.created_at_unix,
                entry_digest
            ],
        )?;
        Ok(())
    }

    fn row_to_entry(row: &rusqlite::Row<'_>) -> rusqlite::Result<(CasEntry, String)> {
        let key_hex: String = row.get(0)?;
        let nodeid: String = row.get(1)?;
        let closure_hash: String = row.get(2)?;
        let env_fingerprint: String = row.get(3)?;
        let engine_version: String = row.get(4)?;
        let plugin_version: String = row.get(5)?;
        let closure_files_json: String = row.get(6)?;
        let outcome: String = row.get(7)?;
        let events_jsonl: String = row.get(8)?;
        let log_digests_json: String = row.get(9)?;
        let hermetic_json: String = row.get(10)?;
        let custody_json: Option<String> = row.get(11)?;
        let created_at_unix: i64 = row.get(12)?;
        let entry_digest: String = row.get(13)?;
        let closure_files: Vec<ClosureFile> =
            serde_json::from_str(&closure_files_json).map_err(|e| {
                rusqlite::Error::InvalidColumnType(
                    6,
                    format!("invalid closure_files_json: {e}"),
                    rusqlite::types::Type::Text,
                )
            })?;
        let log_digests: Vec<LogDigest> = serde_json::from_str(&log_digests_json).map_err(|e| {
            rusqlite::Error::InvalidColumnType(
                9,
                format!("invalid log_digests_json: {e}"),
                rusqlite::types::Type::Text,
            )
        })?;
        let hermetic: HermeticProof = serde_json::from_str(&hermetic_json).map_err(|e| {
            rusqlite::Error::InvalidColumnType(
                10,
                format!("invalid hermetic_json: {e}"),
                rusqlite::types::Type::Text,
            )
        })?;
        let custody: Option<CasCustodyStamp> = match custody_json {
            Some(json) => Some(serde_json::from_str(&json).map_err(|e| {
                rusqlite::Error::InvalidColumnType(
                    11,
                    format!("invalid custody_json: {e}"),
                    rusqlite::types::Type::Text,
                )
            })?),
            None => None,
        };
        let outcome: CasOutcome = serde_json::from_value(serde_json::Value::String(outcome))
            .map_err(|e| {
                rusqlite::Error::InvalidColumnType(
                    7,
                    format!("invalid stored outcome: {e}"),
                    rusqlite::types::Type::Text,
                )
            })?;
        Ok((
            CasEntry {
                key: CasKey {
                    key_hex,
                    nodeid,
                    closure_hash,
                    env_fingerprint,
                    engine_version,
                    plugin_version,
                    closure_files,
                },
                result: CasResult {
                    events_jsonl,
                    outcome,
                    log_digests,
                },
                hermetic,
                custody,
                created_at_unix,
            },
            entry_digest,
        ))
    }

    /// Fetch one stored entry by key hex (null/None if absent). The entry
    /// is checked for stored integrity before being returned: the key
    /// must recompute from its fields and closure, the hermetic proof and
    /// event stream must still validate, and the row's integrity digest
    /// must match. A corrupted or edited row is an error, not a hit.
    pub fn get(&self, key_hex: &str) -> Result<Option<CasEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT key_hex, nodeid, closure_hash, env_fingerprint, engine_version, plugin_version,
                    closure_files_json, outcome, events_jsonl, log_digests_json, hermetic_json,
                    custody_json, created_at_unix, entry_digest
             FROM cas_entries WHERE key_hex = ?1",
        )?;
        let mut rows = stmt.query(params![key_hex])?;
        match rows.next()? {
            Some(row) => {
                let (entry, stored_digest) = Self::row_to_entry(row)?;
                if self.is_volatile(&entry.key.nodeid)? {
                    bail!(
                        "refusing to serve CAS entry for volatile nodeid {:?}",
                        entry.key.nodeid
                    );
                }
                validate_entry_integrity(&entry)?;
                if entry_integrity_digest(&entry)? != stored_digest {
                    bail!(
                        "stored CAS entry integrity digest mismatch for key {}; refusing corrupted or edited row",
                        entry.key.key_hex
                    );
                }
                Ok(Some(entry))
            }
            None => Ok(None),
        }
    }

    /// List all stored entries sorted by `key_hex`, validating each row's
    /// integrity on read. Volatile nodeids are omitted when `skip_volatile`
    /// is true.
    pub fn list_entries(&self, skip_volatile: bool) -> Result<Vec<CasEntry>> {
        let mut stmt = self.conn.prepare(
            "SELECT key_hex, nodeid, closure_hash, env_fingerprint, engine_version, plugin_version,
                    closure_files_json, outcome, events_jsonl, log_digests_json, hermetic_json,
                    custody_json, created_at_unix, entry_digest
             FROM cas_entries ORDER BY key_hex ASC",
        )?;
        let rows = stmt.query_map([], Self::row_to_entry)?;
        let mut out = Vec::new();
        for row in rows {
            let (entry, stored_digest) = row?;
            if skip_volatile && self.is_volatile(&entry.key.nodeid)? {
                continue;
            }
            validate_entry_integrity(&entry)?;
            if entry_integrity_digest(&entry)? != stored_digest {
                bail!(
                    "stored CAS entry integrity digest mismatch for key {}; refusing corrupted or edited row",
                    entry.key.key_hex
                );
            }
            out.push(entry);
        }
        Ok(out)
    }

    /// Purge a single entry by key hex, returning metadata if it existed.
    pub fn purge_key(&self, key_hex: &str, reason: &str) -> Result<Option<PurgedEntry>> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> Result<Option<PurgedEntry>> {
            let found: Option<(String, String)> = match self.conn.query_row(
                "SELECT nodeid, closure_hash FROM cas_entries WHERE key_hex = ?1",
                params![key_hex],
                |r| Ok((r.get(0)?, r.get(1)?)),
            ) {
                Ok(v) => Some(v),
                Err(rusqlite::Error::QueryReturnedNoRows) => None,
                Err(e) => return Err(e.into()),
            };
            let Some((nodeid, closure_hash)) = found else {
                return Ok(None);
            };
            self.conn.execute(
                "DELETE FROM cas_entries WHERE key_hex = ?1",
                params![key_hex],
            )?;
            Ok(Some(PurgedEntry {
                key_hex: key_hex.to_string(),
                nodeid,
                closure_hash,
                reason: reason.to_string(),
            }))
        })();
        match result {
            Ok(v) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(v)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Purge an escaped entry along with its closure siblings (same
    /// `closure_hash`) and any other entries for the escaped `nodeid`,
    /// returning the deterministic sorted list of purged entries.
    pub fn purge_escape_siblings(
        &self,
        escape_key_hex: &str,
        closure_hash: &str,
        nodeid: &str,
    ) -> Result<Vec<PurgedEntry>> {
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> Result<Vec<PurgedEntry>> {
            let mut stmt = self.conn.prepare(
                "SELECT key_hex, nodeid, closure_hash FROM cas_entries
                 WHERE key_hex = ?1 OR closure_hash = ?2 OR nodeid = ?3
                 ORDER BY key_hex ASC",
            )?;
            let rows = stmt.query_map(params![escape_key_hex, closure_hash, nodeid], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            let mut purged = Vec::new();
            for row in rows {
                let (k, n, c) = row?;
                let reason = if k == escape_key_hex {
                    "escape_entry"
                } else if c == closure_hash {
                    "closure_sibling"
                } else {
                    "same_nodeid"
                };
                purged.push(PurgedEntry {
                    key_hex: k,
                    nodeid: n,
                    closure_hash: c,
                    reason: reason.to_string(),
                });
            }
            drop(stmt);
            self.conn.execute(
                "DELETE FROM cas_entries WHERE key_hex = ?1 OR closure_hash = ?2 OR nodeid = ?3",
                params![escape_key_hex, closure_hash, nodeid],
            )?;
            Ok(purged)
        })();
        match result {
            Ok(v) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(v)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Atomically purge the escaped entry, all sibling entries sharing its
    /// `closure_hash`, and any other entries for `nodeid`, AND mark `nodeid`
    /// volatile in the same SQLite transaction.
    pub fn purge_escape_siblings_and_mark_volatile(
        &self,
        escape_key_hex: &str,
        closure_hash: &str,
        nodeid: &str,
        reason: &str,
        marked_at_unix: i64,
    ) -> Result<Vec<PurgedEntry>> {
        validate_nodeid(nodeid)?;
        if reason.trim().is_empty() {
            bail!("volatile reason must not be empty");
        }
        self.conn.execute_batch("BEGIN IMMEDIATE")?;
        let result = (|| -> Result<Vec<PurgedEntry>> {
            let mut stmt = self.conn.prepare(
                "SELECT key_hex, nodeid, closure_hash FROM cas_entries
                 WHERE key_hex = ?1 OR closure_hash = ?2 OR nodeid = ?3
                 ORDER BY key_hex ASC",
            )?;
            let rows = stmt.query_map(params![escape_key_hex, closure_hash, nodeid], |r| {
                Ok((
                    r.get::<_, String>(0)?,
                    r.get::<_, String>(1)?,
                    r.get::<_, String>(2)?,
                ))
            })?;
            let mut purged = Vec::new();
            for row in rows {
                let (k, n, c) = row?;
                let purge_reason = if k == escape_key_hex {
                    "escape_entry"
                } else if c == closure_hash {
                    "closure_sibling"
                } else {
                    "same_nodeid"
                };
                purged.push(PurgedEntry {
                    key_hex: k,
                    nodeid: n,
                    closure_hash: c,
                    reason: purge_reason.to_string(),
                });
            }
            drop(stmt);
            self.conn.execute(
                "DELETE FROM cas_entries WHERE key_hex = ?1 OR closure_hash = ?2 OR nodeid = ?3",
                params![escape_key_hex, closure_hash, nodeid],
            )?;
            self.conn.execute(
                "INSERT INTO cas_volatile_nodeids (nodeid, reason, marked_at_unix)
                 VALUES (?1, ?2, ?3)
                 ON CONFLICT(nodeid) DO UPDATE SET
                     reason = excluded.reason,
                     marked_at_unix = excluded.marked_at_unix",
                params![nodeid, reason, marked_at_unix],
            )?;
            Ok(purged)
        })();
        match result {
            Ok(v) => {
                self.conn.execute_batch("COMMIT")?;
                Ok(v)
            }
            Err(e) => {
                let _ = self.conn.execute_batch("ROLLBACK");
                Err(e)
            }
        }
    }

    /// Compute the key for `input` and return the matching entry if stored.
    pub fn lookup(&self, input: &CasKeyInput) -> Result<Option<CasEntry>> {
        let key = cas_key(input)?;
        self.get(&key.key_hex)
    }

    pub fn stats(&self) -> Result<CasStats> {
        let entries: i64 = self
            .conn
            .query_row("SELECT COUNT(*) FROM cas_entries", [], |r| r.get(0))?;
        let distinct_nodeids: i64 =
            self.conn
                .query_row("SELECT COUNT(DISTINCT nodeid) FROM cas_entries", [], |r| {
                    r.get(0)
                })?;
        let distinct_env_fingerprints: i64 = self.conn.query_row(
            "SELECT COUNT(DISTINCT env_fingerprint) FROM cas_entries",
            [],
            |r| r.get(0),
        )?;
        let with_custody_stamp: i64 = self.conn.query_row(
            "SELECT COUNT(*) FROM cas_entries WHERE custody_json IS NOT NULL",
            [],
            |r| r.get(0),
        )?;
        let total_events_bytes: i64 = self.conn.query_row(
            "SELECT COALESCE(SUM(LENGTH(CAST(events_jsonl AS BLOB))), 0) FROM cas_entries",
            [],
            |r| r.get(0),
        )?;
        Ok(CasStats {
            schema_version: self.schema_version()?,
            entries,
            distinct_nodeids,
            distinct_env_fingerprints,
            with_custody_stamp,
            total_events_bytes,
        })
    }
}

pub fn entry_integrity_digest(entry: &CasEntry) -> Result<String> {
    Ok(sha256_hex(serde_json::to_string(entry)?.as_bytes()))
}

/// Validate a put request and construct the entry it would store without
/// touching any store. Enforces the hermetic proof and cross-checks every
/// closure file's content hash against the manifest's own file digests.
pub fn prepare_entry(request: &CasPutRequest) -> Result<CasEntry> {
    let key = cas_key(&request.key_input)?;
    let hermetic = HermeticProof::from_manifest(&request.manifest)?;
    if hermetic.env_fingerprint != key.env_fingerprint {
        bail!(
            "CAS key env fingerprint {} does not match hermetic manifest env fingerprint {}; refusing",
            key.env_fingerprint,
            hermetic.env_fingerprint
        );
    }
    let mut manifest_hashes: BTreeMap<String, String> = BTreeMap::new();
    for file in &request.manifest.files {
        let path = validate_repo_path(&file.path)
            .with_context(|| format!("normalizing manifest file path {:?}", file.path))?;
        let sha = validate_hex_digest(&file.sha256, &format!("manifest file digest for {path}"))?;
        if let Some(previous) = manifest_hashes.get(&path) {
            if previous != &sha {
                bail!("manifest has conflicting digests for file {path}");
            }
        } else {
            manifest_hashes.insert(path, sha);
        }
    }
    for closure in &key.closure_files {
        let manifest_sha = manifest_hashes.get(&closure.path).ok_or_else(|| {
            anyhow::anyhow!(
                "non-hermetic CAS write refused: closure file {} is not in the hermetic snapshot manifest",
                closure.path
            )
        })?;
        if manifest_sha != &closure.content_hash {
            bail!(
                "non-hermetic CAS write refused: closure file {} content hash {} does not match manifest hash {}",
                closure.path,
                closure.content_hash,
                manifest_sha
            );
        }
    }
    request
        .result
        .validate(&request.key_input.nodeid)
        .map_err(|e| e.context("non-hermetic or malformed CAS write refused"))?;
    if let Some(stamp) = &request.custody {
        stamp.validate_basic()?;
    }
    Ok(CasEntry {
        key,
        result: request.result.clone(),
        hermetic,
        custody: request.custody.clone(),
        created_at_unix: request.created_at_unix.unwrap_or_else(now_unix),
    })
}

/// Check a stored entry's internal consistency: key hex recomputes from
/// its fields and closure set, the hermetic proof is base-pinned and env
/// matching, the result event stream still folds to the stored outcome,
/// and any custody stamp is structurally valid. This catches corrupted
/// or edited rows on read; cryptographic authenticity still needs the
/// later signed-entry work.
pub fn validate_entry_integrity(entry: &CasEntry) -> Result<()> {
    validate_nodeid(&entry.key.nodeid)?;
    validate_version(&entry.key.engine_version, "stored engine version")?;
    validate_version(&entry.key.plugin_version, "stored plugin version")?;
    let env_fingerprint =
        validate_hex_digest(&entry.key.env_fingerprint, "stored env fingerprint")?;
    let closure_hash = closure_hash_for_files(&entry.key.closure_files)?;
    if closure_hash != entry.key.closure_hash {
        bail!(
            "stored CAS entry closure hash {} does not recompute from its closure files ({})",
            entry.key.closure_hash,
            closure_hash
        );
    }
    let recomputed_key = key_hex_for(
        &entry.key.nodeid,
        &closure_hash,
        &env_fingerprint,
        &entry.key.engine_version,
        &entry.key.plugin_version,
    );
    if recomputed_key != entry.key.key_hex {
        bail!(
            "stored CAS entry key {} does not recompute from its metadata ({})",
            entry.key.key_hex,
            recomputed_key
        );
    }
    entry.hermetic.validate_stored()?;
    if entry.hermetic.env_fingerprint != entry.key.env_fingerprint {
        bail!("stored CAS entry env fingerprint does not match its hermetic proof");
    }
    entry.result.validate(&entry.key.nodeid)?;
    if let Some(stamp) = &entry.custody {
        stamp.validate_basic()?;
    }
    Ok(())
}

/// Validate a custody stamp against the Phase 2B receipt index: active
/// principal in the published active set, matching signing key id,
/// current published generation, and matching policy digest. Refuses
/// revoked or unlisted principals, key mismatch, stale/future
/// generations, and missing policy.
pub fn validate_custody_stamp(receipt_index: &ReceiptIndex, stamp: &CasCustodyStamp) -> Result<()> {
    stamp.validate_basic()?;
    let record = receipt_index
        .principal_record(&stamp.principal_id)?
        .with_context(|| format!("unknown CAS custody principal {}", stamp.principal_id))?;
    if record.status != PrincipalStatus::Active {
        bail!(
            "CAS custody principal {} is revoked; entry refused",
            stamp.principal_id
        );
    }
    if record.key_id != stamp.key_id {
        bail!(
            "CAS custody key id mismatch: stamp {} != principal record {}",
            stamp.key_id,
            record.key_id
        );
    }
    let policy = receipt_index.published_policy()?.ok_or_else(|| {
        anyhow::anyhow!("no verifier policy has been published; CAS custody stamp refused")
    })?;
    if stamp.generation != policy.generation {
        bail!(
            "CAS custody generation {} does not match current published generation {}; entry refused",
            stamp.generation,
            policy.generation
        );
    }
    if stamp.policy_digest != policy.policy_digest {
        bail!(
            "CAS custody policy digest {:?} does not match published {:?}; entry refused",
            stamp.policy_digest,
            policy.policy_digest
        );
    }
    let listed = policy.active_principals.iter().any(|active| {
        active.principal_id == stamp.principal_id
            && active.key_id == stamp.key_id
            && active.public_key_hex == record.public_key_hex
    });
    if !listed {
        bail!(
            "CAS custody principal {} key {} is not in the published active verifier set at generation {}; entry refused",
            stamp.principal_id,
            stamp.key_id,
            policy.generation
        );
    }
    Ok(())
}

/// Validate a stored entry's internal integrity and custody stamp: key
/// and closure consistency, hermetic proof, event/outcome fold, and a
/// custody stamp matching the active published principal. A missing stamp
/// or tampered metadata is refused.
pub fn validate_entry_custody(receipt_index: &ReceiptIndex, entry: &CasEntry) -> Result<()> {
    validate_entry_integrity(entry)?;
    let stamp = entry
        .custody
        .as_ref()
        .ok_or_else(|| anyhow::anyhow!("unsigned CAS entry refused: no custody stamp"))?;
    validate_custody_stamp(receipt_index, stamp)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::custody::PrincipalSideAttestation;
    use crate::custody::enroll_principal;
    use crate::hermetic::{BaseResolution, ControlFileRecord, ManifestFile, SnapshotSource};

    fn hex(byte: u8) -> String {
        format!("{byte:02x}").repeat(32)
    }

    fn empty_env_digest() -> String {
        sha256_hex(
            serde_json::json!({
                "vars": BTreeMap::<String, String>::new(),
                "path_pins": Vec::<crate::hermetic::PathPin>::new(),
                "interpreter_pin": Option::<crate::hermetic::PathPin>::None,
            })
            .to_string()
            .as_bytes(),
        )
    }

    fn test_hashes() -> BTreeMap<String, String> {
        let mut map = BTreeMap::new();
        map.insert("tests/test_a.py".into(), hex(1));
        map.insert("src/a.py".into(), hex(2));
        map.insert("src/unrelated.py".into(), hex(3));
        map
    }

    fn key_input(nodeid: &str) -> CasKeyInput {
        CasKeyInput {
            nodeid: nodeid.into(),
            observed_files: vec!["src/a.py".into()],
            file_hashes: test_hashes(),
            env_fingerprint: empty_env_digest(),
            engine_version: "engine-1".into(),
            plugin_version: "plugin-1".into(),
        }
    }

    fn manifest() -> HermeticManifest {
        HermeticManifest {
            schema: "brigade.verify-hermetic.v1".into(),
            mode: "shadow".into(),
            tree_kind: "snapshot".into(),
            source: SnapshotSource {
                kind: "commit".into(),
                commit: Some("deadbeef".into()),
                git_tree: None,
                snapshot_id: Some(hex(0x44)),
                generation: Some(1),
            },
            base: BaseResolution {
                source: BaseSourceKind::MergeBase,
                commit: Some("base".into()),
                default_branch_tip: Some("tip".into()),
                reference: Some("refs/remotes/origin/main".into()),
                fallback_source: None,
                message: None,
            },
            custody_class: CustodyClass::BasePinned,
            custody_downgraded: false,
            control_files: vec![ControlFileRecord {
                path: "verify/required-check.json".into(),
                source: ControlSource::Base,
                sha256: Some(hex(0x55)),
                bytes: Some(12),
                mode: Some("100644".into()),
            }],
            files: vec![
                ManifestFile {
                    path: "tests/test_a.py".into(),
                    sha256: hex(1),
                    bytes: 1,
                    mode: "100644".into(),
                },
                ManifestFile {
                    path: "src/a.py".into(),
                    sha256: hex(2),
                    bytes: 1,
                    mode: "100644".into(),
                },
            ],
            links: Vec::new(),
            skipped: Vec::new(),
            snapshot_digest: hex(0x66),
            env_fingerprint: empty_env_digest(),
            env: BTreeMap::new(),
            interpreter_pin: None,
            path_pins: Vec::new(),
        }
    }

    fn request_with_manifest(manifest: HermeticManifest) -> CasPutRequest {
        CasPutRequest {
            key_input: key_input("tests/test_a.py::test_one"),
            result: CasResult {
                events_jsonl: "{\"event\":\"pass\",\"nodeid\":\"tests/test_a.py::test_one\",\"duration_s\":0.1,\"retry\":0}\n".into(),
                outcome: CasOutcome::Pass,
                log_digests: vec![LogDigest {
                    label: "stdout".into(),
                    sha256: hex(0x77),
                }],
            },
            manifest,
            custody: None,
            created_at_unix: Some(42),
        }
    }

    fn request() -> CasPutRequest {
        request_with_manifest(manifest())
    }

    fn receipt_index_with_principal(secret_byte: u8) -> (ReceiptIndex, String, tempfile::TempDir) {
        let idx = ReceiptIndex::open_in_memory().unwrap();
        let custody = tempfile::tempdir().unwrap();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        let (record, _) = enroll_principal(
            &idx,
            custody.path(),
            None,
            &att,
            "verifier-cas",
            "policy-cas",
            10,
            Some([secret_byte; 32]),
        )
        .unwrap();
        (idx, record.key_id, custody)
    }

    #[test]
    fn closure_invalidation_semantics() {
        let base = cas_key(&key_input("tests/test_a.py::test_one")).unwrap();
        // Reordering observed/file map entries is deterministic.
        let mut reordered = key_input("tests/test_a.py::test_one");
        reordered.observed_files = vec!["src/a.py".into(), "src/a.py".into()];
        assert_eq!(cas_key(&reordered).unwrap().key_hex, base.key_hex);
        // Unrelated file hash changes do not move the key.
        let mut unrelated = key_input("tests/test_a.py::test_one");
        unrelated
            .file_hashes
            .insert("src/unrelated.py".into(), hex(9));
        assert_eq!(cas_key(&unrelated).unwrap().key_hex, base.key_hex);
        // Touched file change invalidates.
        let mut touched = key_input("tests/test_a.py::test_one");
        touched.file_hashes.insert("src/a.py".into(), hex(8));
        assert_ne!(cas_key(&touched).unwrap().key_hex, base.key_hex);
        // Test file content change invalidates even though only observed
        // files were listed: the nodeid's own test file is auto-included.
        let mut test_changed = key_input("tests/test_a.py::test_one");
        test_changed
            .file_hashes
            .insert("tests/test_a.py".into(), hex(7));
        assert_ne!(cas_key(&test_changed).unwrap().key_hex, base.key_hex);
        // Covered-only path is included when listed in observed files.
        let mut covered = key_input("tests/test_a.py::test_one");
        covered.observed_files = vec!["src/a.py".into(), "src/covered.py".into()];
        covered.file_hashes.insert("src/covered.py".into(), hex(6));
        let covered_key = cas_key(&covered).unwrap();
        assert!(
            covered_key
                .closure_files
                .iter()
                .any(|f| f.path == "src/covered.py")
        );
        assert_ne!(covered_key.key_hex, base.key_hex);
        let mut covered_changed = covered.clone();
        covered_changed
            .file_hashes
            .insert("src/covered.py".into(), hex(5));
        assert_ne!(
            cas_key(&covered_changed).unwrap().key_hex,
            covered_key.key_hex
        );
    }

    #[test]
    fn env_and_version_changes_move_the_key() {
        let base = cas_key(&key_input("tests/test_a.py::test_one")).unwrap();
        let mut env = key_input("tests/test_a.py::test_one");
        env.env_fingerprint = hex(0xbb);
        assert_ne!(cas_key(&env).unwrap().key_hex, base.key_hex);
        let mut engine = key_input("tests/test_a.py::test_one");
        engine.engine_version = "engine-2".into();
        assert_ne!(cas_key(&engine).unwrap().key_hex, base.key_hex);
        let mut plugin = key_input("tests/test_a.py::test_one");
        plugin.plugin_version = "plugin-2".into();
        assert_ne!(cas_key(&plugin).unwrap().key_hex, base.key_hex);
        let mut node = key_input("tests/test_a.py::test_two");
        node.observed_files = vec!["src/a.py".into()];
        assert_ne!(cas_key(&node).unwrap().key_hex, base.key_hex);
    }

    #[test]
    fn invalid_inputs_are_refused() {
        assert!(test_file_for_nodeid("tests/test_a.py").is_err());
        assert!(test_file_for_nodeid("../escape.py::test").is_err());
        let mut missing = key_input("tests/test_a.py::test_one");
        missing.file_hashes.remove("src/a.py");
        let err = cas_key(&missing).unwrap_err().to_string();
        assert!(err.contains("missing content hash"), "{err}");
        let mut bad_fp = key_input("tests/test_a.py::test_one");
        bad_fp.env_fingerprint = "not-hex".into();
        assert!(cas_key(&bad_fp).is_err());
        let mut empty_engine = key_input("tests/test_a.py::test_one");
        empty_engine.engine_version = " ".into();
        assert!(cas_key(&empty_engine).is_err());
    }

    #[test]
    fn store_put_get_lookup_stats_and_payload_round_trip() {
        let store = CasStore::open_in_memory().unwrap();
        let req = request();
        let entry = store.put(&req).unwrap();
        assert_eq!(entry.key.key_hex.len(), 64);
        assert_eq!(entry.created_at_unix, 42);
        assert_eq!(entry.result.outcome, CasOutcome::Pass);
        assert_eq!(entry.result.log_digests.len(), 1);
        assert_eq!(entry.hermetic.tree_kind, "snapshot");
        assert!(entry.custody.is_none());
        let got = store.get(&entry.key.key_hex).unwrap().unwrap();
        assert_eq!(got, entry);
        let looked = store.lookup(&req.key_input).unwrap().unwrap();
        assert_eq!(looked, entry);
        assert!(store.get("00".repeat(32).as_str()).unwrap().is_none());
        let stats = store.stats().unwrap();
        assert_eq!(stats.schema_version, CAS_SCHEMA_VERSION);
        assert_eq!(stats.entries, 1);
        assert_eq!(stats.distinct_nodeids, 1);
        assert_eq!(stats.distinct_env_fingerprints, 1);
        assert_eq!(stats.with_custody_stamp, 0);
        assert!(stats.total_events_bytes > 0);
        // Re-putting the same key replaces, not duplicates.
        store.put(&req).unwrap();
        assert_eq!(store.stats().unwrap().entries, 1);
    }

    #[test]
    fn non_hermetic_requests_write_nothing() {
        let cases: Vec<(&str, HermeticManifest)> = vec![
            ("fallback custody", {
                let mut m = manifest();
                m.custody_class = CustodyClass::FallbackHead;
                m.custody_downgraded = true;
                m
            }),
            ("worktree tree kind", {
                let mut m = manifest();
                m.tree_kind = "worktree".into();
                m
            }),
            ("control from head", {
                let mut m = manifest();
                m.base.source = BaseSourceKind::Head;
                m
            }),
            ("missing control digest", {
                let mut m = manifest();
                m.control_files[0].sha256 = None;
                m
            }),
            ("control source worktree", {
                let mut m = manifest();
                m.control_files[0].source = ControlSource::Worktree;
                m
            }),
            ("env mismatch", {
                let mut m = manifest();
                m.env_fingerprint = hex(0xbb);
                m
            }),
        ];
        for (label, m) in cases {
            let store = CasStore::open_in_memory().unwrap();
            let req = request_with_manifest(m);
            assert!(store.put(&req).is_err(), "{label} must be refused");
            assert_eq!(
                store.stats().unwrap().entries,
                0,
                "{label} must write no entry"
            );
        }
        // Malformed result payload also refuses cleanly.
        let store = CasStore::open_in_memory().unwrap();
        let mut req = request();
        req.result.events_jsonl = "not json".into();
        assert!(store.put(&req).is_err());
        assert_eq!(store.stats().unwrap().entries, 0);
        let mut req = request();
        req.result
            .events_jsonl
            .replace_range(.., "{\"event\":\"pass\",\"nodeid\":\"tests/other.py::test_x\",\"duration_s\":1,\"retry\":0}\n");
        assert!(store.put(&req).is_err());
        assert_eq!(store.stats().unwrap().entries, 0);
    }

    #[test]
    fn closure_files_must_match_the_manifest_and_env_must_recompute() {
        let store = CasStore::open_in_memory().unwrap();
        // Closure hash differs from the manifest's own file digest.
        let mut req = request();
        req.key_input.file_hashes.insert("src/a.py".into(), hex(8));
        let err = store.put(&req).unwrap_err().to_string();
        assert!(err.contains("does not match manifest hash"), "{err}");
        assert_eq!(store.stats().unwrap().entries, 0);
        // Closure file absent from the manifest.
        let mut req = request();
        req.key_input.observed_files = vec!["src/a.py".into(), "src/absent.py".into()];
        req.key_input
            .file_hashes
            .insert("src/absent.py".into(), hex(4));
        let err = store.put(&req).unwrap_err().to_string();
        assert!(
            err.contains("not in the hermetic snapshot manifest"),
            "{err}"
        );
        assert_eq!(store.stats().unwrap().entries, 0);
        // Manifest env fields changed without changing the asserted digest.
        let mut req = request();
        req.manifest
            .env
            .insert("PYTHONHASHSEED".into(), "123".into());
        let err = store.put(&req).unwrap_err().to_string();
        assert!(err.contains("does not recompute"), "{err}");
        assert_eq!(store.stats().unwrap().entries, 0);
        // Duplicate control path with conflicting digests refuses.
        let mut req = request();
        let mut conflicting = req.manifest.control_files[0].clone();
        conflicting.sha256 = Some(hex(0x56));
        req.manifest.control_files.push(conflicting);
        let err = store.put(&req).unwrap_err().to_string();
        assert!(
            err.contains("conflicting digests for control file"),
            "{err}"
        );
        assert_eq!(store.stats().unwrap().entries, 0);
    }

    #[test]
    fn custody_stamp_requires_validation_and_unsigned_cannot_downgrade() {
        let store = CasStore::open_in_memory().unwrap();
        let (idx, key_id, custody_dir) = receipt_index_with_principal(21);
        let mut req = request();
        req.custody = Some(CasCustodyStamp {
            principal_id: "verifier-cas".into(),
            key_id: key_id.clone(),
            generation: 1,
            policy_digest: "policy-cas".into(),
        });
        // Plain put must not store an unvalidated stamp.
        assert!(store.put(&req).is_err());
        assert_eq!(store.stats().unwrap().entries, 0);
        // Validated stamp is accepted.
        let stamped = store.put_with_custody(&req, &idx).unwrap();
        assert_eq!(store.stats().unwrap().with_custody_stamp, 1);
        // An unsigned re-put of the same key refuses and preserves the stamp.
        let unsigned = request();
        let err = store.put(&unsigned).unwrap_err().to_string();
        assert!(err.contains("custody-stamped"), "{err}");
        assert_eq!(store.get(&stamped.key.key_hex).unwrap().unwrap(), stamped);
        // A fresh stamped put may replace the stamped entry.
        let mut restamped = req.clone();
        restamped.created_at_unix = Some(43);
        let replaced = store.put_with_custody(&restamped, &idx).unwrap();
        assert_eq!(replaced.created_at_unix, 43);
        assert_eq!(store.stats().unwrap().entries, 1);
        let _ = custody_dir;
    }

    #[test]
    fn tampered_rows_and_inconsistent_results_are_refused() {
        let store = CasStore::open_in_memory().unwrap();
        // Outcome disagreeing with the event stream is refused at put.
        let mut bad_req = request();
        bad_req.result.outcome = CasOutcome::Fail;
        let err = format!("{:#}", store.put(&bad_req).unwrap_err());
        assert!(err.contains("disagrees with the event stream"), "{err}");
        assert_eq!(store.stats().unwrap().entries, 0);
        // Conflicting events for the same nodeid are refused.
        let mut conflict_req = request();
        conflict_req.result.events_jsonl = "{\"event\":\"pass\",\"nodeid\":\"tests/test_a.py::test_one\",\"duration_s\":0.1,\"retry\":0}\n{\"event\":\"fail\",\"nodeid\":\"tests/test_a.py::test_one\",\"duration_s\":0.1,\"retry\":0}\n".into();
        assert!(store.put(&conflict_req).is_err());
        assert_eq!(store.stats().unwrap().entries, 0);

        let entry = store.put(&request()).unwrap();
        // Tampered in-memory metadata fails integrity validation.
        let mut tampered = entry.clone();
        tampered.key.key_hex = hex(0xee);
        assert!(validate_entry_integrity(&tampered).is_err());
        let mut tampered = entry.clone();
        tampered.key.closure_hash = hex(0xef);
        assert!(validate_entry_integrity(&tampered).is_err());
        let mut tampered = entry.clone();
        tampered.result.outcome = CasOutcome::Fail;
        assert!(validate_entry_integrity(&tampered).is_err());
        let mut tampered = entry.clone();
        tampered.hermetic.tree_kind = "worktree".into();
        assert!(validate_entry_integrity(&tampered).is_err());
        // Directly edited SQLite rows fail the integrity checks on read.
        store
            .conn
            .execute(
                "UPDATE cas_entries SET outcome = 'fail' WHERE key_hex = ?1",
                params![entry.key.key_hex],
            )
            .unwrap();
        let err = store.get(&entry.key.key_hex).unwrap_err().to_string();
        assert!(
            err.contains("outcome") || err.contains("integrity digest"),
            "{err}"
        );
        store
            .conn
            .execute(
                "UPDATE cas_entries SET closure_hash = ?2 WHERE key_hex = ?1",
                params![entry.key.key_hex, hex(0xee)],
            )
            .unwrap();
        assert!(store.get(&entry.key.key_hex).is_err());
    }

    #[test]
    fn custody_stamp_validation_hooks() {
        let store = CasStore::open_in_memory().unwrap();
        let (idx, key_id, custody_dir) = receipt_index_with_principal(7);
        let mut req = request();
        req.custody = Some(CasCustodyStamp {
            principal_id: "verifier-cas".into(),
            key_id: key_id.clone(),
            generation: 1,
            policy_digest: "policy-cas".into(),
        });
        // Valid stamp becomes a stored, validated entry.
        let entry = store.put_with_custody(&req, &idx).unwrap();
        assert_eq!(entry.custody.as_ref().unwrap().key_id, key_id);
        assert!(validate_entry_custody(&idx, &entry).is_ok());
        assert_eq!(store.stats().unwrap().with_custody_stamp, 1);
        // Tampered stored entry metadata is refused.
        let mut tampered = entry.clone();
        tampered.custody.as_mut().unwrap().generation = 9;
        assert!(validate_entry_custody(&idx, &tampered).is_err());
        let mut unsigned = entry.clone();
        unsigned.custody = None;
        assert!(validate_entry_custody(&idx, &unsigned).is_err());
        // Wrong key id, policy digest, generation, and unknown principal refuse.
        for bad in [
            CasCustodyStamp {
                principal_id: "verifier-cas".into(),
                key_id: "ed25519-wrong".into(),
                generation: 1,
                policy_digest: "policy-cas".into(),
            },
            CasCustodyStamp {
                principal_id: "verifier-cas".into(),
                key_id: key_id.clone(),
                generation: 2,
                policy_digest: "policy-cas".into(),
            },
            CasCustodyStamp {
                principal_id: "verifier-cas".into(),
                key_id: key_id.clone(),
                generation: 1,
                policy_digest: "other-policy".into(),
            },
            CasCustodyStamp {
                principal_id: "nobody".into(),
                key_id: key_id.clone(),
                generation: 1,
                policy_digest: "policy-cas".into(),
            },
        ] {
            let mut bad_req = request();
            bad_req.custody = Some(bad);
            let before = store.stats().unwrap().entries;
            assert!(store.put_with_custody(&bad_req, &idx).is_err());
            assert_eq!(store.stats().unwrap().entries, before);
        }
        // Missing custody stamp refuses when custody validation is required.
        let unsigned_req = request();
        let before = store.stats().unwrap().entries;
        assert!(store.put_with_custody(&unsigned_req, &idx).is_err());
        assert_eq!(store.stats().unwrap().entries, before);
        // Revoked principal refuses.
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        crate::custody::revoke_principal(&idx, custody_dir.path(), None, &att, "verifier-cas", 11)
            .unwrap();
        let mut after_revoke = request();
        after_revoke.custody = Some(CasCustodyStamp {
            principal_id: "verifier-cas".into(),
            key_id,
            generation: 2,
            policy_digest: "policy-cas".into(),
        });
        assert!(store.put_with_custody(&after_revoke, &idx).is_err());
    }

    #[test]
    fn reopening_preserves_entries_and_foreign_schema_is_refused() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("cas.db");
        let entry = {
            let store = CasStore::open(&path).unwrap();
            store.put(&request()).unwrap()
        };
        let reopened = CasStore::open(&path).unwrap();
        assert_eq!(reopened.get(&entry.key.key_hex).unwrap().unwrap(), entry);
        let read_only = CasStore::open_read_only(&path).unwrap();
        assert_eq!(read_only.stats().unwrap().entries, 1);

        let foreign = dir.path().join("foreign.db");
        {
            let store = CasStore::open(&foreign).unwrap();
            store
                .conn
                .execute(
                    "UPDATE cas_meta SET value = '999' WHERE key = 'schema_version'",
                    [],
                )
                .unwrap();
        }
        let err = CasStore::open(&foreign)
            .err()
            .expect("must reject schema 999");
        assert!(err.to_string().contains("999"), "{err}");
    }

    #[test]
    fn coexists_additively_with_existing_receipt_tables() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("shared.db");
        {
            let conn = Connection::open(&path).unwrap();
            conn.execute_batch(
                "CREATE TABLE meta (key TEXT PRIMARY KEY, value TEXT NOT NULL);
                 CREATE TABLE receipts (id TEXT PRIMARY KEY, head_sha TEXT NOT NULL, status TEXT NOT NULL, created_at_unix INTEGER NOT NULL, payload_json TEXT NOT NULL);
                 INSERT INTO meta (key, value) VALUES ('schema_version', '1');
                 INSERT INTO receipts VALUES ('old-1', 'abc', 'pass', 1, '{\"v\":1}');",
            )
            .unwrap();
        }
        // Opening the CAS store alongside receipt tables adds only CAS
        // objects and leaves the existing receipt row untouched.
        {
            let store = CasStore::open(&path).unwrap();
            store.put(&request()).unwrap();
            assert_eq!(store.stats().unwrap().entries, 1);
        }
        let conn = Connection::open(&path).unwrap();
        let payload: String = conn
            .query_row(
                "SELECT payload_json FROM receipts WHERE id = 'old-1'",
                [],
                |r| r.get(0),
            )
            .unwrap();
        assert_eq!(payload, "{\"v\":1}");
        // The Phase 1 receipt index still opens and reads its row on the
        // same file after CAS wrote to it.
        let idx = ReceiptIndex::open(&path).unwrap();
        assert_eq!(idx.get("old-1").unwrap().unwrap().status, "pass");
    }

    #[test]
    fn scrubbed_env_fingerprint_is_used_by_key_input() {
        let env = crate::hermetic::build_scrubbed_env(
            &crate::hermetic::EnvSpec::default(),
            &BTreeMap::new(),
        );
        let input = CasKeyInput::with_current_versions(
            "tests/test_a.py::test_one",
            vec!["src/a.py".into()],
            test_hashes(),
            &env,
        );
        let key = cas_key(&input).unwrap();
        assert_eq!(key.env_fingerprint, env.digest);
        assert_eq!(key.engine_version, CAS_ENGINE_VERSION);
        assert_eq!(key.plugin_version, CAS_PLUGIN_PROTOCOL_VERSION);
    }
}
