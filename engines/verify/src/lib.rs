//! Brigade Verify Engine, Phase 1A-1E, Phase 2A hermetic substrate,
//! Phase 2B Verifier Principal custody, Phase 2C TIA canary guardrails,
//! Phase 3A local CAS core, and the Phase 3B changed-line coverage signal.
//!
//! Shadow-mode only: this crate computes an incremental test plan from the
//! union of dynamic coverage edges, static code-graph edges, explicit path
//! ownership, unobserved nodeids, and deterministic canary sampling; parses
//! the structured per-nodeid JSONL runner protocol (and the legacy CI
//! telemetry shape) into dynamic edges; and evaluates evidence against a
//! plan with one pure core. It does not run tests and does not replace any
//! legacy selector: the Python gate keeps deciding until the RFC Phase 1/2
//! exit gates pass. See `README.md` and
//! `docs/proposals/verify-engine-architecture.md` section 6, Phase 1/2.

pub mod cas;
pub mod cas_bundle;
pub mod changed_lines;
pub mod custody;
pub mod escape_audit;
pub mod evaluate;
pub mod gate;
pub mod held_out;
pub mod hermetic;
pub mod planner;
pub mod protocol;
pub mod quarantine;
pub mod receipt_index;
pub mod server;
pub mod sha256;
pub mod shadow;
pub mod snapshot;
pub mod work_gate;
pub mod work_plan;
pub mod work_push;

pub use cas::{
    CAS_ENGINE_VERSION, CAS_PLUGIN_PROTOCOL_VERSION, CAS_SCHEMA_VERSION, CasCustodyStamp, CasEntry,
    CasKey, CasKeyInput, CasOutcome, CasPutRequest, CasResult, CasStats, CasStore, ClosureFile,
    ControlProof, HermeticProof, LogDigest, PurgedEntry, VolatileNodeid, cas_key, compute_closure,
    entry_integrity_digest, prepare_entry, test_file_for_nodeid, validate_custody_stamp,
    validate_entry_custody, validate_entry_integrity,
};
pub use cas_bundle::{
    CAS_SIGNING_DOMAIN, CasImportReport, SIGNED_CAS_BUNDLE_SCHEMA, SIGNED_CAS_ENTRY_SCHEMA,
    SignedCasBundle, SignedCasEntry, TrustedVerifier, canonical_cas_signing_payload,
    export_cas_bundle, import_cas_bundle, import_cas_bundle_with_keyring, sign_cas_entry,
    verify_signed_cas_bundle, verify_signed_cas_bundle_with_keyring, verify_signed_cas_entry,
    verify_signed_cas_entry_with_key,
};
pub use changed_lines::{
    CHANGED_LINES_POLICY_SCHEMA, CHANGED_LINES_SCHEMA, ChangedLinesPolicy, ChangedLinesReport,
    ChangedLinesStatus, CoveredUnion, DEFAULT_THRESHOLD_BPS, ParsedDiff, changed_line_coverage,
    parse_policy, parse_unified_diff,
};
pub use custody::{
    CustodyLedger, KeyMaterial, PrincipalSideAttestation, SignedReceipt, VerificationStatus,
    default_custody_dir, enroll_principal, load_ledger, load_signing_key, publish_policy,
    resolve_repo_root, resync_ledger_from_store, revoke_principal, sign_receipt,
    validate_custody_dir, verify_signed_receipt, verify_with_public_key,
};
pub use escape_audit::{
    AuditEvent, CasHitRecord, ESCAPE_AUDIT_SCHEMA, EscapeAuditReport, EscapeAuditStatus,
    EscapeMismatch, MissingEvidence, NonEscapeDiscrepancy, RERUN_REPORT_SCHEMA, RerunOutcome,
    RerunReport, rerun_outcomes_from_batch, rerun_outcomes_from_report, run_escape_audit,
};
pub use evaluate::{Verdict, VerdictKind, evaluate};
pub use gate::{
    CommandReport, CommandSpec, CommandStatus, DEFAULT_COMMAND_TIMEOUT_SECS, GATE_MODE,
    GATE_PLAN_SCHEMA, GATE_REPORT_SCHEMA, GateOptions, GatePlan, GateReport, MAX_CAPTURE_BYTES,
    build_gate_plan, derive_python_import_edges, execute_gate, load_gate_plan, parse_command_json,
    parse_gate_plan, parse_gate_plan_with_options, store_gate_receipt,
};
pub use held_out::{
    AuthorHeldOutView, ExecutionContext, HELD_OUT_DETAIL_SCHEMA, HELD_OUT_FACT_KIND,
    HELD_OUT_FACT_SCHEMA, HELD_OUT_INJECTED_ROOT, HELD_OUT_REVIEW_SCHEMA, HELD_OUT_SET_SCHEMA,
    HeldOutCaseDetail, HeldOutCaseOutcome, HeldOutCloseoutFact, HeldOutCounts, HeldOutFileRecord,
    HeldOutOutcome, HeldOutPrincipalDetail, HeldOutReviewManifest, HeldOutReviewSummary,
    HeldOutRunInput, HeldOutSetManifest, HeldOutSetProvenance, HeldOutSetSummary,
    HeldOutStoreStatus, InjectOptions, InjectedFileRecord, PrincipalHeldOutAuditView,
    RecordOptions, SealOptions, SignedHeldOutRecord, audit_held_out_detail, compute_detail_digest,
    compute_review_snapshot_digest, compute_set_digest, default_held_out_store_dir,
    inject_into_snapshot, load_held_out_set, load_signed_held_out_from_index,
    record_held_out_result, seal_held_out_set, store_status, validate_held_out_store_dir,
    verify_held_out_record, verify_review_snapshot,
};
pub use hermetic::{
    BaseResolution, BaseSourceKind, ControlFileRecord, ControlSource, CustodyClass, EnvSpec,
    HermeticManifest, ManifestFile, ManifestLink, MaterializeOptions, PathPin, ScrubbedEnv,
    SkippedEntry, SnapshotSource, build_scrubbed_env, materialize, process_env, resolve_base,
    resolve_base_with_probe, seal_readonly, unseal_writable, validate_refspec, validate_repo_path,
};
pub use planner::{
    CANARY_SEED_DOMAIN, CanaryConfig, Edge, OwnershipRule, Plan, PlanInput, Selection,
    SelectionSource, canary_sampled, canary_seed, normalize_path, plan, plan_with_canary,
};
pub use protocol::{
    Batch, CoveredRange, EventKind, EventsSummary, Meta, NodeEvent, NodeOutcome, TerminalOutcome,
    parse_batch,
};
pub use quarantine::{
    DEFAULT_CLEAN_STREAK_TO_RELEASE, DEFAULT_INTERMITTENT_THRESHOLD, DEFAULT_MAX_QUARANTINED_BPS,
    DEFAULT_STALE_AFTER_DAYS, HistoryEntry, IngestRequest, NodeObservation, NodeRecord,
    ObservationOutcome, QUARANTINE_LIST_SCHEMA, QUARANTINE_POLICY_SCHEMA,
    QUARANTINE_SCHEMA_VERSION, QUARANTINE_STATUS_SCHEMA, QUARANTINE_UPDATE_SCHEMA,
    QuarantineListReport, QuarantineNodeView, QuarantinePolicy, QuarantineSlo, QuarantineState,
    QuarantineStatusReport, QuarantineStore, QuarantineTotals, StaleQuarantineEntry, UpdateReport,
    classify_batch, content_digest_for_streams, empty_status_report, parse_policy_json,
};
pub use receipt_index::{
    ActivePrincipal, PrincipalRecord, PrincipalStatus, PublishedPolicy, Receipt, ReceiptIndex,
    publication_digest,
};
pub use server::{ServeConfig, Transport, call, serve};
pub use sha256::sha256_hex;
pub use shadow::{ShadowReport, compare, compare_with_canary};
pub use snapshot::{Snapshot, scan as scan_snapshot};
pub use work_gate::{
    CloseoutDecision, GatePolicy, NO_DECLARATION_COMMAND, PYTEST_OPTION_GUIDANCE, PolicyMode,
    PolicyReport, REQUIRED_TEST_FILES_PLACEHOLDER, ReceiptCommand, ReceiptView, ReuseDecision,
    ReuseRequest, StopEvalReport, StopEvalRequest, StopIneligible, WORK_RUN_SCHEMA, WorkCommand,
    WorkRunReport, WorkRunRequest, evaluate_closeout, evaluate_receipt, evaluate_stop,
    inspect_policy, inspect_policy_with_display, load_policy, receipt_is_gating, reuse_gating,
    select_reuse_receipt, stamp_gating, tests_passed, work_run,
};
pub use work_plan::{
    CONFIG_PATH as REQUIRED_TESTS_CONFIG_PATH, PLAN_SCHEMA as REQUIRED_PLAN_SCHEMA, PlanFields,
    RequiredConfig, RequiredPlanOptions, RequiredPlanPayload, plan_required, worktree_tree,
};
pub use work_push::{
    InventoryRun, InventoryStray, PushCheckReport, PushCheckRequest, PushInventoryReport,
    PushRefResult, PushUpdate, evaluate_push_check, parse_branch_updates, push_inventory,
    terminal_text,
};
