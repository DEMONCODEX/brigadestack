//! Signed portable CAS entry and bundle contract (RFC section 3.5).
//!
//! Shadow/opt-in only: builds on the Phase 3A `CasStore` and Phase 2B
//! Verifier Principal Ed25519 custody so a Hub-side reader or peer host
//! can verify a cached per-nodeid entry without trusting the submitting
//! host. Unsigned, tampered, wrong-generation, revoked-signer, or
//! non-hermetic entries are refused fail-closed.

use std::collections::{BTreeMap, BTreeSet};
use std::path::Path;

use anyhow::{Context, Result, bail};
use ed25519_dalek::{Signature, Verifier, VerifyingKey};
use serde::{Deserialize, Serialize};

use crate::cas::{
    CasCustodyStamp, CasEntry, CasStore, entry_integrity_digest, validate_custody_stamp,
    validate_entry_integrity,
};
use crate::custody::{
    hex_decode, hex_encode, key_id_for_public_key, load_ledger, load_signing_key, records_equal,
};
use crate::receipt_index::{PrincipalStatus, ReceiptIndex};

pub const SIGNED_CAS_ENTRY_SCHEMA: &str = "brigade.verify-cas-entry.v1";
pub const SIGNED_CAS_BUNDLE_SCHEMA: &str = "brigade.verify-cas-bundle.v1";
pub const CAS_SIGNING_DOMAIN: &str = "brigade-verify-cas-entry-v1";

/// One cryptographically signed, portable per-nodeid CAS entry.
///
/// The Ed25519 signature covers the entry key, entry SHA-256 digest (which
/// covers key, result, hermetic proof, custody stamp, and timestamp), signer
/// principal id, key id, policy generation, and policy digest.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCasEntry {
    pub schema: String,
    pub entry: CasEntry,
    pub signer_principal_id: String,
    pub key_id: String,
    pub generation: i64,
    pub policy_digest: String,
    pub entry_sha256: String,
    pub signature_hex: String,
}

/// Deterministic portable bundle of signed CAS entries for export/import
/// between a local `CasStore` and a Hub-shared CAS store.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedCasBundle {
    pub schema: String,
    pub exported_at_unix: i64,
    pub entries: Vec<SignedCasEntry>,
}

/// Active Verifier Principal identity for standalone/Hub verification
/// without a local `ReceiptIndex`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct TrustedVerifier {
    pub principal_id: String,
    pub key_id: String,
    pub public_key_hex: String,
}

/// Result of importing a verified bundle into a local `CasStore`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CasImportReport {
    pub entries_verified: usize,
    pub imported_keys: Vec<String>,
    pub bundle_exported_at_unix: i64,
}

/// Canonical length-prefixed bytes signed for a `SignedCasEntry`.
#[allow(clippy::too_many_arguments)]
pub fn canonical_cas_signing_payload(
    entry: &CasEntry,
    entry_sha256: &str,
    signer_principal_id: &str,
    key_id: &str,
    generation: i64,
    policy_digest: &str,
) -> Vec<u8> {
    let mut out = format!("{CAS_SIGNING_DOMAIN}\n").into_bytes();
    let fields: [(&str, String); 12] = [
        ("schema", SIGNED_CAS_ENTRY_SCHEMA.to_string()),
        ("key_hex", entry.key.key_hex.clone()),
        ("nodeid", entry.key.nodeid.clone()),
        ("closure_hash", entry.key.closure_hash.clone()),
        ("env_fingerprint", entry.key.env_fingerprint.clone()),
        ("engine_version", entry.key.engine_version.clone()),
        ("plugin_version", entry.key.plugin_version.clone()),
        ("created_at_unix", entry.created_at_unix.to_string()),
        ("entry_sha256", entry_sha256.to_string()),
        ("signer_principal_id", signer_principal_id.to_string()),
        ("key_id", key_id.to_string()),
        ("generation", generation.to_string()),
    ];
    for (name, value) in fields {
        out.extend_from_slice(format!("{name}={}:\n", value.len()).as_bytes());
        out.extend_from_slice(value.as_bytes());
        out.push(b'\n');
    }
    out.extend_from_slice(format!("policy_digest={}:\n", policy_digest.len()).as_bytes());
    out.extend_from_slice(policy_digest.as_bytes());
    out.push(b'\n');
    out
}

/// Sign one hermetic `CasEntry` with an active Verifier Principal's Ed25519
/// key under the current published generation. Refuses non-hermetic entries,
/// revoked principals, cross-store mismatches, or conflicting custody stamps.
pub fn sign_cas_entry(
    index: &ReceiptIndex,
    custody_dir: &Path,
    worktree_root: Option<&Path>,
    principal_id: &str,
    entry: &CasEntry,
) -> Result<SignedCasEntry> {
    validate_entry_integrity(entry)?;
    let policy = index.published_policy()?.ok_or_else(|| {
        anyhow::anyhow!("no verifier policy has been published; CAS signing refused")
    })?;
    let key = load_signing_key(index, custody_dir, worktree_root, principal_id)?;
    let stamp = CasCustodyStamp {
        principal_id: principal_id.to_string(),
        key_id: key.key_id.clone(),
        generation: policy.generation,
        policy_digest: policy.policy_digest.clone(),
    };
    validate_custody_stamp(index, &stamp)?;
    let mut stamped = entry.clone();
    if let Some(existing) = &stamped.custody {
        if existing != &stamp {
            bail!(
                "CAS entry custody stamp disagrees with signing principal {} key {} generation {}; refusing to relabel",
                stamp.principal_id,
                stamp.key_id,
                stamp.generation
            );
        }
    } else {
        stamped.custody = Some(stamp.clone());
    }
    let entry_sha256 = entry_integrity_digest(&stamped)?;
    let payload = canonical_cas_signing_payload(
        &stamped,
        &entry_sha256,
        &stamp.principal_id,
        &stamp.key_id,
        stamp.generation,
        &stamp.policy_digest,
    );
    let sig_bytes = key.sign_bytes(&payload);
    Ok(SignedCasEntry {
        schema: SIGNED_CAS_ENTRY_SCHEMA.to_string(),
        entry: stamped,
        signer_principal_id: stamp.principal_id,
        key_id: stamp.key_id,
        generation: stamp.generation,
        policy_digest: stamp.policy_digest,
        entry_sha256,
        signature_hex: hex_encode(&sig_bytes),
    })
}

/// Verify a `SignedCasEntry` against an explicit trusted public key and
/// optional expected generation / policy digest. Used by Hub-side readers
/// and standalone verification without trusting the submitting host.
pub fn verify_signed_cas_entry_with_key(
    public_key_hex: &str,
    signed: &SignedCasEntry,
    expected_generation: Option<i64>,
    expected_policy_digest: Option<&str>,
) -> Result<()> {
    if signed.schema != SIGNED_CAS_ENTRY_SCHEMA {
        bail!(
            "unsupported signed CAS entry schema {:?} (expected {SIGNED_CAS_ENTRY_SCHEMA})",
            signed.schema
        );
    }
    if signed.signature_hex.trim().is_empty() {
        bail!("unsigned CAS entry refused: signature is empty");
    }
    if signed.signer_principal_id.trim().is_empty() {
        bail!("signed CAS entry signer_principal_id must not be empty");
    }
    if signed.key_id.trim().is_empty() {
        bail!("signed CAS entry key_id must not be empty");
    }
    if signed.generation <= 0 {
        bail!(
            "signed CAS entry generation {} must be positive",
            signed.generation
        );
    }
    validate_entry_integrity(&signed.entry)?;
    let stamp = signed.entry.custody.as_ref().ok_or_else(|| {
        anyhow::anyhow!("unsigned CAS entry refused: inner entry has no custody stamp")
    })?;
    if stamp.principal_id != signed.signer_principal_id
        || stamp.key_id != signed.key_id
        || stamp.generation != signed.generation
        || stamp.policy_digest != signed.policy_digest
    {
        bail!("signed CAS entry envelope metadata disagrees with inner custody stamp");
    }
    if let Some(expected_gen) = expected_generation {
        if signed.generation != expected_gen {
            bail!(
                "wrong generation on signed CAS entry: got {}, expected {}",
                signed.generation,
                expected_gen
            );
        }
    }
    if let Some(expected_pd) = expected_policy_digest {
        if signed.policy_digest != expected_pd {
            bail!(
                "policy digest mismatch on signed CAS entry: got {:?}, expected {:?}",
                signed.policy_digest,
                expected_pd
            );
        }
    }
    let pub_bytes = hex_decode(public_key_hex, "public key")?;
    if pub_bytes.len() != 32 {
        bail!("public key has {} bytes, expected 32", pub_bytes.len());
    }
    let expected_key_id = key_id_for_public_key(&pub_bytes);
    if signed.key_id != expected_key_id {
        bail!(
            "key id mismatch: signed entry key_id {} does not match public key {}",
            signed.key_id,
            expected_key_id
        );
    }
    let mut pk_arr = [0u8; 32];
    pk_arr.copy_from_slice(&pub_bytes);
    let verifying = VerifyingKey::from_bytes(&pk_arr)
        .map_err(|e| anyhow::anyhow!("invalid Ed25519 public key: {e}"))?;
    let sig_bytes = hex_decode(&signed.signature_hex, "signature")
        .context("signed CAS entry has no valid signature (unsigned entries are refused)")?;
    if sig_bytes.len() != 64 {
        bail!(
            "signature has {} bytes, expected 64; unsigned or truncated CAS entries are refused",
            sig_bytes.len()
        );
    }
    let recomputed_sha = entry_integrity_digest(&signed.entry)?;
    if recomputed_sha != signed.entry_sha256 {
        bail!("signed CAS entry digest mismatch: entry payload was tampered with after signing");
    }
    let payload = canonical_cas_signing_payload(
        &signed.entry,
        &signed.entry_sha256,
        &signed.signer_principal_id,
        &signed.key_id,
        signed.generation,
        &signed.policy_digest,
    );
    let signature = Signature::from_bytes(&<[u8; 64]>::try_from(sig_bytes.as_slice()).unwrap());
    verifying.verify(&payload, &signature).map_err(|_| {
        anyhow::anyhow!(
            "Ed25519 signature verification failed: CAS entry was tampered with or signed by a different key"
        )
    })?;
    Ok(())
}

/// Full verification of a `SignedCasEntry` against the local `ReceiptIndex`
/// (and optional `custody_dir` cross-store check). Strictly requires an
/// active principal at the current published generation and policy digest.
pub fn verify_signed_cas_entry(
    index: &ReceiptIndex,
    custody_dir: Option<&Path>,
    worktree_root: Option<&Path>,
    signed: &SignedCasEntry,
) -> Result<()> {
    let record = index
        .principal_record(&signed.signer_principal_id)?
        .with_context(|| {
            format!(
                "unknown CAS signer principal {}",
                signed.signer_principal_id
            )
        })?;
    if record.status != PrincipalStatus::Active {
        bail!(
            "CAS signer principal {} is revoked; entry refused",
            signed.signer_principal_id
        );
    }
    if record.key_id != signed.key_id {
        bail!(
            "CAS key id mismatch: entry {} != principal record {}",
            signed.key_id,
            record.key_id
        );
    }
    let policy = index.published_policy()?.ok_or_else(|| {
        anyhow::anyhow!("no verifier policy has been published; CAS entry refused")
    })?;
    let listed = policy.active_principals.iter().any(|active| {
        active.principal_id == signed.signer_principal_id
            && active.key_id == signed.key_id
            && active.public_key_hex == record.public_key_hex
    });
    if !listed {
        bail!(
            "CAS signer principal {} key {} is not in the published active set at generation {}",
            signed.signer_principal_id,
            signed.key_id,
            policy.generation
        );
    }
    if let Some(dir) = custody_dir {
        let ledger = load_ledger(dir, worktree_root)?;
        if ledger.generation != policy.generation
            || ledger.publication_digest != policy.publication_digest
            || ledger.policy_digest != policy.policy_digest
        {
            bail!(
                "custody ledger disagrees with receipt store (ledger gen {} != store gen {}); CAS verification held",
                ledger.generation,
                policy.generation
            );
        }
        let ledger_record = ledger
            .principals
            .iter()
            .find(|p| p.principal_id == signed.signer_principal_id)
            .with_context(|| {
                format!(
                    "CAS signer principal {} missing from custody ledger",
                    signed.signer_principal_id
                )
            })?;
        if !records_equal(ledger_record, &record) {
            bail!(
                "CAS signer principal {} disagrees between custody ledger and receipt store",
                signed.signer_principal_id
            );
        }
    }
    verify_signed_cas_entry_with_key(
        &record.public_key_hex,
        signed,
        Some(policy.generation),
        Some(&policy.policy_digest),
    )
}

fn validate_bundle_structure(bundle: &SignedCasBundle) -> Result<()> {
    if bundle.schema != SIGNED_CAS_BUNDLE_SCHEMA {
        bail!(
            "unsupported signed CAS bundle schema {:?} (expected {SIGNED_CAS_BUNDLE_SCHEMA})",
            bundle.schema
        );
    }
    let mut seen = BTreeSet::new();
    for signed in &bundle.entries {
        if !seen.insert(signed.entry.key.key_hex.clone()) {
            bail!(
                "duplicate key_hex {} in signed CAS bundle",
                signed.entry.key.key_hex
            );
        }
    }
    Ok(())
}

/// Verify every entry in a bundle against a `ReceiptIndex` (fail-closed).
pub fn verify_signed_cas_bundle(
    index: &ReceiptIndex,
    custody_dir: Option<&Path>,
    worktree_root: Option<&Path>,
    bundle: &SignedCasBundle,
) -> Result<()> {
    validate_bundle_structure(bundle)?;
    for signed in &bundle.entries {
        verify_signed_cas_entry(index, custody_dir, worktree_root, signed)?;
    }
    Ok(())
}

/// Verify every entry in a bundle against an explicit active verifier keyring
/// (fail-closed). Useful for Hub-side or cross-host verification.
pub fn verify_signed_cas_bundle_with_keyring(
    keyring: &BTreeMap<String, TrustedVerifier>,
    expected_generation: i64,
    expected_policy_digest: Option<&str>,
    bundle: &SignedCasBundle,
) -> Result<()> {
    validate_bundle_structure(bundle)?;
    for signed in &bundle.entries {
        let verifier = keyring.get(&signed.signer_principal_id).with_context(|| {
            format!(
                "unknown or inactive verifier principal {}",
                signed.signer_principal_id
            )
        })?;
        if verifier.key_id != signed.key_id {
            bail!(
                "CAS key id mismatch for {}: entry {} != trusted {}",
                signed.signer_principal_id,
                signed.key_id,
                verifier.key_id
            );
        }
        verify_signed_cas_entry_with_key(
            &verifier.public_key_hex,
            signed,
            Some(expected_generation),
            expected_policy_digest,
        )?;
    }
    Ok(())
}

/// Author/principal-side helper: export hermetic entries from a local
/// `CasStore` as a deterministically ordered `SignedCasBundle`.
///
/// When `key_hexes` is `Some`, exports exactly those keys (refusing if any
/// key is missing or volatile). When `None`, exports all non-volatile entries.
pub fn export_cas_bundle(
    store: &CasStore,
    index: &ReceiptIndex,
    custody_dir: &Path,
    worktree_root: Option<&Path>,
    principal_id: &str,
    key_hexes: Option<&[String]>,
    exported_at_unix: i64,
) -> Result<SignedCasBundle> {
    let entries: Vec<CasEntry> = match key_hexes {
        Some(keys) => {
            let mut sorted_keys: Vec<String> = keys.to_vec();
            sorted_keys.sort();
            sorted_keys.dedup();
            let mut out = Vec::with_capacity(sorted_keys.len());
            for key_hex in &sorted_keys {
                let entry = store
                    .get(key_hex)?
                    .with_context(|| format!("CAS entry {key_hex} not found for export"))?;
                out.push(entry);
            }
            out
        }
        None => store.list_entries(true)?,
    };
    let mut signed_entries = Vec::with_capacity(entries.len());
    for entry in &entries {
        signed_entries.push(sign_cas_entry(
            index,
            custody_dir,
            worktree_root,
            principal_id,
            entry,
        )?);
    }
    signed_entries.sort_by(|a, b| a.entry.key.key_hex.cmp(&b.entry.key.key_hex));
    Ok(SignedCasBundle {
        schema: SIGNED_CAS_BUNDLE_SCHEMA.to_string(),
        exported_at_unix,
        entries: signed_entries,
    })
}

/// Author-side helper: verify a `SignedCasBundle` against a `ReceiptIndex`
/// (and optional custody dir) and import all entries into a local `CasStore`.
/// Fail-closed: if any entry fails signature, generation, custody, hermetic,
/// or volatility checks, zero entries are written.
pub fn import_cas_bundle(
    store: &CasStore,
    index: &ReceiptIndex,
    custody_dir: Option<&Path>,
    worktree_root: Option<&Path>,
    bundle: &SignedCasBundle,
) -> Result<CasImportReport> {
    verify_signed_cas_bundle(index, custody_dir, worktree_root, bundle)?;
    import_verified_entries(store, bundle)
}

/// Author-side helper: verify a `SignedCasBundle` against an explicit trusted
/// keyring (for example, fetched from Hub) and import into a local `CasStore`.
/// Fail-closed: if any entry fails verification or volatility checks, zero
/// entries are written.
pub fn import_cas_bundle_with_keyring(
    store: &CasStore,
    keyring: &BTreeMap<String, TrustedVerifier>,
    expected_generation: i64,
    expected_policy_digest: Option<&str>,
    bundle: &SignedCasBundle,
) -> Result<CasImportReport> {
    verify_signed_cas_bundle_with_keyring(
        keyring,
        expected_generation,
        expected_policy_digest,
        bundle,
    )?;
    import_verified_entries(store, bundle)
}

fn import_verified_entries(store: &CasStore, bundle: &SignedCasBundle) -> Result<CasImportReport> {
    for signed in &bundle.entries {
        if store.is_volatile(&signed.entry.key.nodeid)? {
            bail!(
                "refusing to import CAS entry for volatile nodeid {:?}",
                signed.entry.key.nodeid
            );
        }
    }
    let mut imported_keys = Vec::with_capacity(bundle.entries.len());
    for signed in &bundle.entries {
        store.put_verified_entry(&signed.entry)?;
        imported_keys.push(signed.entry.key.key_hex.clone());
    }
    imported_keys.sort();
    Ok(CasImportReport {
        entries_verified: bundle.entries.len(),
        imported_keys,
        bundle_exported_at_unix: bundle.exported_at_unix,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::cas::{CasKeyInput, CasOutcome, CasPutRequest, CasResult};
    use crate::custody::{
        PrincipalSideAttestation, enroll_principal, publish_policy, revoke_principal,
    };
    use crate::hermetic::{
        BaseResolution, BaseSourceKind, ControlFileRecord, ControlSource, CustodyClass,
        HermeticManifest, ManifestFile, SnapshotSource,
    };
    use crate::sha256::sha256_hex;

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

    fn sample_put_request(nodeid: &str) -> CasPutRequest {
        let mut hashes = BTreeMap::new();
        hashes.insert("tests/test_a.py".into(), hex(1));
        hashes.insert("src/a.py".into(), hex(2));
        let key_input = CasKeyInput {
            nodeid: nodeid.into(),
            observed_files: vec!["src/a.py".into()],
            file_hashes: hashes,
            env_fingerprint: empty_env_digest(),
            engine_version: "engine-1".into(),
            plugin_version: "plugin-1".into(),
        };
        let events = format!(
            "{{\"event\":\"pass\",\"nodeid\":\"{nodeid}\",\"duration_s\":0.01,\"retry\":0}}\n"
        );
        let manifest = HermeticManifest {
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
            links: vec![],
            skipped: vec![],
            env: BTreeMap::new(),
            path_pins: vec![],
            interpreter_pin: None,
            env_fingerprint: empty_env_digest(),
            snapshot_digest: hex(0x66),
        };
        CasPutRequest {
            key_input,
            result: CasResult {
                events_jsonl: events,
                outcome: CasOutcome::Pass,
                log_digests: vec![],
            },
            manifest,
            custody: None,
            created_at_unix: Some(100),
        }
    }

    #[test]
    fn sign_verify_export_import_round_trip() {
        let dir = tempfile::tempdir().unwrap();
        let custody = dir.path().join("custody");
        let idx = ReceiptIndex::open_in_memory().unwrap();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        let (rec, policy) = enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-1",
            "policy-v1",
            10,
            Some([9u8; 32]),
        )
        .unwrap();
        assert_eq!(policy.generation, 1);

        let src_store = CasStore::open_in_memory().unwrap();
        let entry = src_store
            .put(&sample_put_request("tests/test_a.py::test_one"))
            .unwrap();

        let bundle =
            export_cas_bundle(&src_store, &idx, &custody, None, "verifier-1", None, 200).unwrap();
        assert_eq!(bundle.entries.len(), 1);
        assert_eq!(bundle.entries[0].entry.key.key_hex, entry.key.key_hex);

        verify_signed_cas_bundle(&idx, Some(&custody), None, &bundle).unwrap();

        let dst_store = CasStore::open_in_memory().unwrap();
        let report = import_cas_bundle(&dst_store, &idx, Some(&custody), None, &bundle).unwrap();
        assert_eq!(report.entries_verified, 1);
        assert_eq!(report.imported_keys, vec![entry.key.key_hex.clone()]);

        let fetched = dst_store.get(&entry.key.key_hex).unwrap().unwrap();
        assert_eq!(
            fetched.custody.as_ref().unwrap().principal_id,
            rec.principal_id
        );
        assert_eq!(fetched.custody.as_ref().unwrap().key_id, rec.key_id);
        assert_eq!(fetched.custody.as_ref().unwrap().generation, 1);
    }

    #[test]
    fn refuses_unsigned_tampered_wrong_generation_and_revoked() {
        let dir = tempfile::tempdir().unwrap();
        let custody = dir.path().join("custody");
        let idx = ReceiptIndex::open_in_memory().unwrap();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        let (rec, _) = enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-1",
            "policy-v1",
            10,
            Some([11u8; 32]),
        )
        .unwrap();
        let store = CasStore::open_in_memory().unwrap();
        let entry = store
            .put(&sample_put_request("tests/test_a.py::test_one"))
            .unwrap();
        let signed = sign_cas_entry(&idx, &custody, None, "verifier-1", &entry).unwrap();

        // Unsigned refused.
        let mut unsigned = signed.clone();
        unsigned.signature_hex.clear();
        assert!(verify_signed_cas_entry(&idx, Some(&custody), None, &unsigned).is_err());

        // Tampered outcome / payload refused.
        let mut tampered = signed.clone();
        tampered.entry.result.events_jsonl =
            "{\"event\":\"fail\",\"nodeid\":\"tests/test_a.py::test_one\",\"duration_s\":0.01,\"retry\":0}\n"
                .into();
        tampered.entry.result.outcome = CasOutcome::Fail;
        assert!(verify_signed_cas_entry(&idx, Some(&custody), None, &tampered).is_err());

        // Tampered non-hermetic proof refused.
        let mut non_hermetic = signed.clone();
        non_hermetic.entry.hermetic.tree_kind = "worktree".into();
        assert!(
            verify_signed_cas_entry_with_key(&rec.public_key_hex, &non_hermetic, Some(1), None)
                .is_err()
        );

        // Wrong generation refused after policy advance.
        publish_policy(&idx, &custody, None, &att, "policy-v2", 1, 20).unwrap();
        assert!(verify_signed_cas_entry(&idx, Some(&custody), None, &signed).is_err());

        // Re-sign at generation 2, then revoke principal -> refused.
        let signed_gen2 = sign_cas_entry(&idx, &custody, None, "verifier-1", &entry).unwrap();
        assert_eq!(signed_gen2.generation, 2);
        verify_signed_cas_entry(&idx, Some(&custody), None, &signed_gen2).unwrap();
        revoke_principal(&idx, &custody, None, &att, "verifier-1", 30).unwrap();
        assert!(verify_signed_cas_entry(&idx, Some(&custody), None, &signed_gen2).is_err());
    }

    #[test]
    fn import_is_fail_closed_and_respects_volatility() {
        let dir = tempfile::tempdir().unwrap();
        let custody = dir.path().join("custody");
        let idx = ReceiptIndex::open_in_memory().unwrap();
        let att = PrincipalSideAttestation::attest("admin").unwrap();
        enroll_principal(
            &idx,
            &custody,
            None,
            &att,
            "verifier-1",
            "policy-v1",
            10,
            Some([13u8; 32]),
        )
        .unwrap();
        let src_store = CasStore::open_in_memory().unwrap();
        let e1 = src_store
            .put(&sample_put_request("tests/test_a.py::test_one"))
            .unwrap();
        let mut bundle =
            export_cas_bundle(&src_store, &idx, &custody, None, "verifier-1", None, 200).unwrap();

        // Mark volatile in destination -> import refused and writes nothing.
        let dst_store = CasStore::open_in_memory().unwrap();
        dst_store
            .mark_volatile("tests/test_a.py::test_one", "cache escape", 201)
            .unwrap();
        assert!(import_cas_bundle(&dst_store, &idx, Some(&custody), None, &bundle).is_err());
        assert_eq!(dst_store.stats().unwrap().entries, 0);

        // Tamper one entry in bundle -> zero entries imported.
        let clean_dst = CasStore::open_in_memory().unwrap();
        bundle.entries[0].signature_hex = "00".repeat(64);
        assert!(import_cas_bundle(&clean_dst, &idx, Some(&custody), None, &bundle).is_err());
        assert_eq!(clean_dst.stats().unwrap().entries, 0);
        let _ = e1;
    }
}
