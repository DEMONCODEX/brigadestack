//! Tracked workspace verify manifest discovery, validation, and receipt scoring fields.
//!
//! Parity subset of Python `src/brigade/verify_manifest.py`,
//! `src/brigade/verify_manifest_git.py`, `src/brigade/verify_trial.py`, and
//! `_apply_manifest_scoring_fields` / `_stamp_manifest_command_metadata` in
//! `src/brigade/work_cmd/verification.py`.

use std::ffi::OsString;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;

use brigade_memory::fsio::read_bounded;
use brigade_memory::pyjson::{self, Style};
use brigade_verify_engine::sha256_hex;
use serde_json::{Map as JsonMap, Value as JsonValue, json};

use crate::commands::work_verify_lifecycle::file_sha256;
use crate::commands::work_verify_run::{PlannedInput, run_git_bounded};

pub(super) const VERIFY_MANIFEST_SCHEMA: &str = "brigade.verify_manifest.v1";
pub(super) const VERIFY_MANIFEST_SCHEMA_VERSION: u64 = 1;
const MAX_MANIFEST_BYTES: usize = 1024 * 1024;
const WORKSPACE_MANIFESTS_REL: &str = "verify/manifests";
const GIT_TIMEOUT: Duration = Duration::from_secs(30);

const CHECK_ROLES: &[&str] = &["effectiveness", "utility_guardrail"];
const BINDING_MODES: &[&str] = &["fixture_eval", "patch_backed"];
const PATCH_SOURCES: &[&str] = &["generated", "worktree"];
const WHOLE_REPO_SCOPE_GLOBS: &[&str] = &["**", "**/*", "*", "/*"];
const ROUTER_PATHS: &[&str] = &["code", "docs", "system"];

#[derive(Debug, Clone)]
pub(super) struct VerifyCheckSpec {
    pub check_id: String,
    pub check_role: String,
    pub command: PlannedInput,
    pub obligation_id: Option<String>,
}

#[derive(Debug, Clone)]
#[allow(dead_code)]
pub(super) struct VerifyManifest {
    pub manifest_id: String,
    pub binding_mode: String,
    pub artifact_kind: String,
    pub artifact_id: String,
    pub verifier_id: String,
    pub checks: Vec<VerifyCheckSpec>,
    pub required_utility_check_ids: Vec<String>,
    pub scope_globs: Vec<String>,
    pub route_paths: Vec<String>,
    pub route_classes: Vec<String>,
    pub subject_path: Option<String>,
    pub content_fingerprint: Option<String>,
    pub fixture_manifest_id: Option<String>,
    pub fixture_case_id: Option<String>,
    pub fixture_check_id: Option<String>,
    pub patch_source: String,
    pub path: Option<PathBuf>,
    pub consequential: bool,
    pub manifest_worktree_modified: Option<bool>,
    pub manifest_base_commit: Option<String>,
    pub manifest_base_payload_sha256: Option<String>,
    pub manifest_worktree_missing: Option<bool>,
    pub manifest_base_source: Option<String>,
    pub manifest_base_reference: Option<String>,
}

impl VerifyManifest {
    pub(super) fn planned_commands(&self) -> Vec<PlannedInput> {
        self.checks.iter().map(|c| c.command.clone()).collect()
    }
}

#[derive(Debug, Clone)]
pub(super) struct BaseResolution {
    pub status: String,
    pub source: Option<String>,
    pub reference: Option<String>,
    pub commit: Option<String>,
    pub message: Option<String>,
    #[allow(dead_code)]
    pub default_branch_tip: Option<String>,
}

#[derive(Debug, Clone)]
pub(super) struct BaseManifestPayload {
    pub payload: JsonMap<String, JsonValue>,
    pub commit: String,
    pub payload_sha256: String,
    pub worktree_modified: bool,
    pub worktree_missing: bool,
    pub base_source: String,
    pub base_reference: String,
    #[allow(dead_code)]
    pub blob_oid: String,
}

#[derive(Debug, Clone)]
pub(super) struct ManifestGitError {
    pub reason: String,
    pub message: String,
}

impl ManifestGitError {
    fn new(reason: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            reason: reason.into(),
            message: message.into(),
        }
    }

    fn formatted(&self) -> String {
        format!("{}: {}", self.reason, self.message)
    }
}

fn git_args(args: &[&str]) -> Vec<OsString> {
    args.iter().map(OsString::from).collect()
}

pub(super) fn resolve_base(target: &Path, commit: &str) -> BaseResolution {
    let Some(remotes_out) = run_git_bounded(target, &git_args(&["remote"]), GIT_TIMEOUT) else {
        return BaseResolution {
            status: "unresolved_default_branch".into(),
            source: None,
            reference: None,
            commit: None,
            message: Some("Git could not list remotes for this target".into()),
            default_branch_tip: None,
        };
    };
    if !remotes_out.status.success() {
        return BaseResolution {
            status: "unresolved_default_branch".into(),
            source: None,
            reference: None,
            commit: None,
            message: Some("Git could not list remotes for this target".into()),
            default_branch_tip: None,
        };
    }

    if String::from_utf8_lossy(&remotes_out.stdout)
        .trim()
        .is_empty()
    {
        let spec = format!("{commit}^{{commit}}");
        let head_out = run_git_bounded(
            target,
            &git_args(&["rev-parse", "--verify", &spec]),
            GIT_TIMEOUT,
        );
        match head_out {
            Some(out) if out.status.success() => {
                let sha = String::from_utf8_lossy(&out.stdout).trim().to_string();
                return BaseResolution {
                    status: "resolved".into(),
                    source: Some("no_remote".into()),
                    reference: Some(commit.to_string()),
                    commit: Some(sha),
                    message: None,
                    default_branch_tip: None,
                };
            }
            _ => {
                return BaseResolution {
                    status: "no_merge_base".into(),
                    source: None,
                    reference: None,
                    commit: None,
                    message: Some(format!("verify manifest base has no commit at {commit}")),
                    default_branch_tip: None,
                };
            }
        }
    }

    let mut candidates: Vec<String> = Vec::new();
    if let Some(sym_out) = run_git_bounded(
        target,
        &git_args(&["symbolic-ref", "--quiet", "refs/remotes/origin/HEAD"]),
        GIT_TIMEOUT,
    ) {
        if sym_out.status.success() {
            let full = String::from_utf8_lossy(&sym_out.stdout).trim().to_string();
            if full.starts_with("refs/remotes/origin/") {
                candidates.push(full);
            }
        }
    }
    for fallback in ["refs/remotes/origin/main", "refs/remotes/origin/master"] {
        if !candidates.iter().any(|c| c == fallback) {
            candidates.push(fallback.to_string());
        }
    }

    let mut found: Option<(String, String)> = None;
    for reference in candidates {
        let spec = format!("{reference}^{{commit}}");
        if let Some(tip_out) = run_git_bounded(
            target,
            &git_args(&["rev-parse", "--verify", &spec]),
            GIT_TIMEOUT,
        ) {
            if tip_out.status.success() {
                let tip = String::from_utf8_lossy(&tip_out.stdout).trim().to_string();
                if !tip.is_empty() {
                    found = Some((reference, tip));
                    break;
                }
            }
        }
    }

    let Some((reference, tip_commit)) = found else {
        return BaseResolution {
            status: "unresolved_default_branch".into(),
            source: None,
            reference: None,
            commit: None,
            message: Some(
                "verify manifest default branch is unresolved; run git fetch origin <branch> or git remote set-head origin -a"
                    .into(),
            ),
            default_branch_tip: None,
        };
    };

    let merge_out = run_git_bounded(
        target,
        &git_args(&["merge-base", commit, &tip_commit]),
        GIT_TIMEOUT,
    );
    match merge_out {
        Some(out) if out.status.success() => {
            let merged = String::from_utf8_lossy(&out.stdout).trim().to_string();
            if merged.is_empty() {
                return BaseResolution {
                    status: "no_merge_base".into(),
                    source: None,
                    reference: Some(reference.clone()),
                    commit: None,
                    message: Some(format!(
                        "verify manifest default branch has no merge base with {commit}: {reference}"
                    )),
                    default_branch_tip: Some(tip_commit),
                };
            }
            BaseResolution {
                status: "resolved".into(),
                source: Some("default_branch".into()),
                reference: Some(reference),
                commit: Some(merged),
                message: None,
                default_branch_tip: Some(tip_commit),
            }
        }
        _ => BaseResolution {
            status: "no_merge_base".into(),
            source: None,
            reference: Some(reference.clone()),
            commit: None,
            message: Some(format!(
                "verify manifest default branch has no merge base with {commit}: {reference}"
            )),
            default_branch_tip: Some(tip_commit),
        },
    }
}

fn require_base(base: &BaseResolution) -> Result<(&str, &str, &str), ManifestGitError> {
    if base.status != "resolved" {
        return Err(ManifestGitError::new(
            base.status.clone(),
            base.message
                .clone()
                .unwrap_or_else(|| "verify manifest base is unresolved".into()),
        ));
    }
    let (Some(commit), Some(source), Some(reference)) = (
        base.commit.as_deref().filter(|s| !s.is_empty()),
        base.source.as_deref().filter(|s| !s.is_empty()),
        base.reference.as_deref().filter(|s| !s.is_empty()),
    ) else {
        return Err(ManifestGitError::new(
            base.status.clone(),
            base.message
                .clone()
                .unwrap_or_else(|| "verify manifest base is unresolved".into()),
        ));
    };
    Ok((commit, source, reference))
}

pub(super) fn list_base_manifests(
    target: &Path,
    base: &BaseResolution,
) -> Result<Vec<PathBuf>, ManifestGitError> {
    let (commit, _, _) = require_base(base)?;
    let Some(out) = run_git_bounded(
        target,
        &git_args(&["ls-tree", "-r", "-z", commit, "--", WORKSPACE_MANIFESTS_REL]),
        GIT_TIMEOUT,
    ) else {
        return Err(ManifestGitError::new(
            "manifest_base_unreadable",
            "verify manifest base tree is unreadable",
        ));
    };
    if !out.status.success() {
        return Err(ManifestGitError::new(
            "manifest_base_unreadable",
            "verify manifest base tree is unreadable",
        ));
    }
    let mut paths = Vec::new();
    for record in out.stdout.split(|&b| b == 0) {
        if record.is_empty() {
            continue;
        }
        let Some(tab) = record.iter().position(|&b| b == b'\t') else {
            continue;
        };
        let raw_path = &record[tab + 1..];
        let Ok(name) = std::str::from_utf8(raw_path) else {
            continue;
        };
        let parent = Path::new(name)
            .parent()
            .map(path_to_posix)
            .unwrap_or_default();
        if parent == WORKSPACE_MANIFESTS_REL && name.ends_with(".json") {
            paths.push(target.join(name));
        }
    }
    paths.sort();
    Ok(paths)
}

pub(super) fn load_base_manifest(
    target: &Path,
    path: &Path,
    base: &BaseResolution,
) -> Result<BaseManifestPayload, ManifestGitError> {
    let (commit, source, reference) = require_base(base)?;
    let relative = path.strip_prefix(target).map(path_to_posix).map_err(|_| {
        ManifestGitError::new(
            "manifest_path_invalid",
            "verify manifest path is outside the repository",
        )
    })?;
    let Some(entry_out) = run_git_bounded(
        target,
        &git_args(&["ls-tree", commit, "--", &relative]),
        GIT_TIMEOUT,
    ) else {
        return Err(ManifestGitError::new(
            "manifest_not_on_default_branch",
            format!(
                "verify manifest is not on the default branch yet: {relative}; a new manifest can be used once it is on the default branch"
            ),
        ));
    };
    let entry_stdout = String::from_utf8_lossy(&entry_out.stdout);
    if !entry_out.status.success() || entry_stdout.trim().is_empty() {
        return Err(ManifestGitError::new(
            "manifest_not_on_default_branch",
            format!(
                "verify manifest is not on the default branch yet: {relative}; a new manifest can be used once it is on the default branch"
            ),
        ));
    }
    let meta = entry_stdout.split('\t').next().unwrap_or("");
    let fields: Vec<&str> = meta.split_whitespace().collect();
    if fields.len() < 3 {
        return Err(ManifestGitError::new(
            "manifest_not_regular_file",
            format!("verify manifest is not a regular file: {relative}"),
        ));
    }
    let (mode, kind, oid) = (fields[0], fields[1], fields[2]);
    if !matches!(mode, "100644" | "100755") || kind != "blob" {
        return Err(ManifestGitError::new(
            "manifest_not_regular_file",
            format!("verify manifest is not a regular file: {relative}"),
        ));
    }
    let size = run_git_bounded(target, &git_args(&["cat-file", "-s", oid]), GIT_TIMEOUT)
        .filter(|o| o.status.success())
        .and_then(|o| {
            String::from_utf8_lossy(&o.stdout)
                .trim()
                .parse::<usize>()
                .ok()
        })
        .unwrap_or(MAX_MANIFEST_BYTES + 1);
    if size > MAX_MANIFEST_BYTES {
        return Err(ManifestGitError::new(
            "manifest_too_large",
            format!("verify manifest exceeds the {MAX_MANIFEST_BYTES}-byte size limit: {relative}"),
        ));
    }
    let Some(blob_out) =
        run_git_bounded(target, &git_args(&["cat-file", "blob", oid]), GIT_TIMEOUT)
    else {
        return Err(ManifestGitError::new(
            "manifest_blob_unreadable",
            format!("verify manifest blob is unreadable: {relative}"),
        ));
    };
    if !blob_out.status.success() {
        return Err(ManifestGitError::new(
            "manifest_blob_unreadable",
            format!("verify manifest blob is unreadable: {relative}"),
        ));
    }
    let raw = blob_out.stdout;
    let text = std::str::from_utf8(&raw).map_err(|_| {
        ManifestGitError::new(
            "manifest_invalid_utf8_json",
            format!("verify manifest is not valid UTF-8 JSON: {relative}"),
        )
    })?;
    let value: JsonValue = serde_json::from_str(text).map_err(|_| {
        ManifestGitError::new(
            "manifest_invalid_utf8_json",
            format!("verify manifest is not valid UTF-8 JSON: {relative}"),
        )
    })?;
    let JsonValue::Object(payload) = value else {
        return Err(ManifestGitError::new(
            "manifest_invalid_json",
            format!("verify manifest JSON must be an object: {relative}"),
        ));
    };

    let symlink_meta = fs::symlink_metadata(path);
    let is_symlink = symlink_meta
        .as_ref()
        .is_ok_and(|m| m.file_type().is_symlink());
    let missing = symlink_meta.is_err();
    let modified = if missing || is_symlink {
        true
    } else {
        run_git_bounded(
            target,
            &git_args(&["diff", "--quiet", commit, "--", &relative]),
            GIT_TIMEOUT,
        )
        .is_none_or(|o| !o.status.success())
    };

    Ok(BaseManifestPayload {
        payload,
        commit: commit.to_string(),
        payload_sha256: format!("sha256:{}", sha256_hex(&raw)),
        worktree_modified: modified,
        worktree_missing: missing,
        base_source: source.to_string(),
        base_reference: reference.to_string(),
        blob_oid: oid.to_string(),
    })
}

fn is_64_lower_hex(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

pub(super) fn validate_scope_globs(globs: &[String]) -> Option<&'static str> {
    if globs.is_empty() {
        return Some("missing_scope_globs");
    }
    for item in globs {
        let normalized = item.trim();
        if normalized.is_empty() {
            return Some("invalid_scope_glob");
        }
        if normalized.starts_with('/') || normalized.starts_with('\\') {
            return Some("invalid_scope_glob");
        }
        let replaced = normalized.replace('\\', "/");
        if replaced.split('/').any(|part| part == "..") {
            return Some("invalid_scope_glob");
        }
        if WHOLE_REPO_SCOPE_GLOBS.contains(&normalized) {
            return Some("invalid_scope_glob");
        }
    }
    None
}

fn parse_check(raw: &JsonValue, index: usize) -> Result<VerifyCheckSpec, String> {
    let Some(obj) = raw.as_object() else {
        return Err(format!("checks[{index}] must be an object"));
    };
    let check_id = match obj.get("check_id").and_then(JsonValue::as_str) {
        Some(s) if !s.trim().is_empty() => s.to_string(),
        _ => return Err(format!("checks[{index}].check_id is required")),
    };
    let check_role = match obj.get("check_role").and_then(JsonValue::as_str) {
        Some(s) if CHECK_ROLES.contains(&s) => s.to_string(),
        _ => {
            return Err(format!(
                "checks[{index}].check_role must be one of ['effectiveness', 'utility_guardrail']"
            ));
        }
    };
    let command = match obj.get("command") {
        Some(JsonValue::String(s)) => {
            if s.trim().is_empty() {
                return Err(format!("checks[{index}].command is required"));
            }
            PlannedInput::StringCommand(s.clone())
        }
        Some(JsonValue::Array(items)) => {
            if items.is_empty() || !items.iter().all(JsonValue::is_string) {
                return Err(format!(
                    "checks[{index}].command must be a non-empty string array"
                ));
            }
            let argv = items
                .iter()
                .filter_map(|v| v.as_str().map(str::to_string))
                .collect();
            PlannedInput::Argv(argv)
        }
        _ => return Err(format!("checks[{index}].command is required")),
    };
    let obligation_id = match obj.get("obligation_id") {
        None | Some(JsonValue::Null) => None,
        Some(JsonValue::String(s)) if !s.trim().is_empty() => Some(s.clone()),
        _ => {
            return Err(format!(
                "checks[{index}].obligation_id must be a non-empty string when set"
            ));
        }
    };
    Ok(VerifyCheckSpec {
        check_id,
        check_role,
        command,
        obligation_id,
    })
}

fn is_safe_subject_path(path: &str) -> bool {
    let trimmed = path.trim();
    if trimmed.is_empty() || trimmed.starts_with('/') || trimmed.starts_with('\\') {
        return false;
    }
    let replaced = trimmed.replace('\\', "/");
    if replaced.split('/').any(|part| part == "..") {
        return false;
    }
    if replaced.len() >= 2
        && replaced.as_bytes()[0].is_ascii_alphabetic()
        && replaced.as_bytes()[1] == b':'
    {
        return false;
    }
    true
}

pub(super) fn validate_manifest_payload(payload: &JsonMap<String, JsonValue>) -> Vec<String> {
    let mut errors = Vec::new();

    if payload.get("schema").and_then(JsonValue::as_str) != Some(VERIFY_MANIFEST_SCHEMA) {
        errors.push(format!("schema must be '{VERIFY_MANIFEST_SCHEMA}'"));
    }
    let version_ok = payload
        .get("schema_version")
        .is_some_and(|v| v.as_u64() == Some(VERIFY_MANIFEST_SCHEMA_VERSION));
    if !version_ok {
        errors.push(format!(
            "schema_version must be {VERIFY_MANIFEST_SCHEMA_VERSION}"
        ));
    }
    match payload.get("manifest_id").and_then(JsonValue::as_str) {
        Some(s) if !s.trim().is_empty() => {}
        _ => errors.push("manifest_id is required".into()),
    }
    let binding_mode = payload.get("binding_mode").and_then(JsonValue::as_str);
    if !binding_mode.is_some_and(|m| BINDING_MODES.contains(&m)) {
        errors.push("binding_mode must be one of ['fixture_eval', 'patch_backed']".into());
    }
    match payload.get("verifier_id").and_then(JsonValue::as_str) {
        Some(s) if !s.trim().is_empty() => {}
        _ => errors.push("verifier_id is required".into()),
    }

    let empty_obj = JsonMap::new();
    let subject = match payload.get("subject").and_then(JsonValue::as_object) {
        Some(obj) => obj,
        None => {
            errors.push("subject object is required".into());
            &empty_obj
        }
    };
    match subject.get("artifact_kind").and_then(JsonValue::as_str) {
        Some("skill" | "card") => {}
        _ => errors.push("subject.artifact_kind must be 'skill' or 'card'".into()),
    }
    match subject.get("artifact_id").and_then(JsonValue::as_str) {
        Some(s) if !s.trim().is_empty() => {}
        _ => errors.push("subject.artifact_id is required".into()),
    }
    if binding_mode == Some("patch_backed") {
        match subject.get("subject_path").and_then(JsonValue::as_str) {
            Some(s) if !s.trim().is_empty() => {
                if !is_safe_subject_path(s) {
                    errors.push(
                        "subject.subject_path must be a relative, non-traversing path".into(),
                    );
                }
            }
            _ => errors.push("subject.subject_path is required for patch_backed manifests".into()),
        }
    } else if let Some(s) = subject.get("subject_path").and_then(JsonValue::as_str) {
        if !s.trim().is_empty() && !is_safe_subject_path(s) {
            errors.push("subject.subject_path must be a relative, non-traversing path".into());
        }
    }
    if let Some(fp) = subject.get("content_fingerprint") {
        if !fp.is_null() {
            match fp.as_str() {
                Some(s) if !s.trim().is_empty() => {}
                _ => errors
                    .push("subject.content_fingerprint must be a non-empty string when set".into()),
            }
        }
    }

    match payload.get("patch_source") {
        None => {}
        Some(JsonValue::String(s)) if PATCH_SOURCES.contains(&s.as_str()) => {}
        _ => errors.push("patch_source must be one of ['generated', 'worktree']".into()),
    }

    let mut parsed_checks = Vec::new();
    match payload.get("checks").and_then(JsonValue::as_array) {
        Some(checks) if !checks.is_empty() => {
            for (index, item) in checks.iter().enumerate() {
                match parse_check(item, index) {
                    Ok(spec) => parsed_checks.push(spec),
                    Err(err) => errors.push(err),
                }
            }
        }
        _ => errors.push("checks must be a non-empty array".into()),
    }

    match payload.get("required_utility_check_ids") {
        None => {}
        Some(JsonValue::Array(items)) => {
            let utility_ids: std::collections::HashSet<&str> = parsed_checks
                .iter()
                .filter(|c| c.check_role == "utility_guardrail")
                .map(|c| c.check_id.as_str())
                .collect();
            for (index, item) in items.iter().enumerate() {
                match item.as_str() {
                    Some(id) if !id.trim().is_empty() => {
                        if !utility_ids.contains(id) {
                            errors.push(format!(
                                "required_utility_check_ids[{index}] must name a utility_guardrail check in checks"
                            ));
                        }
                    }
                    _ => errors.push(format!(
                        "required_utility_check_ids[{index}] must be a non-empty string"
                    )),
                }
            }
        }
        Some(_) => errors.push("required_utility_check_ids must be an array".into()),
    }

    if let Some(scope_globs) = payload.get("scope_globs") {
        if !scope_globs.is_null() {
            match scope_globs.as_array() {
                Some(items) => {
                    for (index, item) in items.iter().enumerate() {
                        match item.as_str() {
                            Some(s) if !s.trim().is_empty() => {
                                if validate_scope_globs(&[s.to_string()])
                                    == Some("invalid_scope_glob")
                                {
                                    errors.push(format!(
                                        "scope_globs[{index}] must be a relative, non-traversing glob"
                                    ));
                                }
                            }
                            _ => errors
                                .push(format!("scope_globs[{index}] must be a non-empty string")),
                        }
                    }
                }
                None => errors.push("scope_globs must be an array when set".into()),
            }
        }
    }

    if let Some(route_paths) = payload.get("route_paths") {
        if !route_paths.is_null() {
            match route_paths.as_array() {
                Some(items) => {
                    for (index, item) in items.iter().enumerate() {
                        match item.as_str() {
                            Some(s) if !s.trim().is_empty() => {
                                if !ROUTER_PATHS.contains(&s.trim()) {
                                    errors.push(format!(
                                        "route_paths[{index}] must be one of: {}",
                                        ROUTER_PATHS.join(", ")
                                    ));
                                }
                            }
                            _ => errors
                                .push(format!("route_paths[{index}] must be a non-empty string")),
                        }
                    }
                }
                None => errors.push("route_paths must be an array when set".into()),
            }
        }
    }

    if let Some(route_classes) = payload.get("route_classes") {
        if !route_classes.is_null() {
            match route_classes.as_array() {
                Some(items) => {
                    for (index, item) in items.iter().enumerate() {
                        match item.as_str() {
                            Some(s) if !s.trim().is_empty() => {
                                if !is_64_lower_hex(s.trim()) {
                                    errors.push(format!(
                                        "route_classes[{index}] must be a 64-character lowercase hex fingerprint"
                                    ));
                                }
                            }
                            _ => errors
                                .push(format!("route_classes[{index}] must be a non-empty string")),
                        }
                    }
                }
                None => errors.push("route_classes must be an array when set".into()),
            }
        }
    }

    if binding_mode == Some("fixture_eval") {
        match payload.get("fixture").and_then(JsonValue::as_object) {
            Some(fixture) => {
                for key in ["manifest_id", "case_id", "check_id"] {
                    match fixture.get(key).and_then(JsonValue::as_str) {
                        Some(s) if !s.trim().is_empty() => {}
                        _ => errors.push(format!(
                            "fixture.{key} is required for fixture_eval manifests"
                        )),
                    }
                }
            }
            None => errors.push("fixture object is required for fixture_eval manifests".into()),
        }
    }

    let consequential = match payload.get("consequential") {
        None => Some(false),
        Some(JsonValue::Bool(b)) => Some(*b),
        Some(_) => {
            errors.push("consequential must be a boolean when set".into());
            None
        }
    };

    match payload.get("verification_contract") {
        Some(v) if !v.is_null() => {
            if !v.is_object() {
                errors.push("verification_contract must be an object when set".into());
            }
        }
        _ => {
            if consequential == Some(true) {
                errors.push(
                    "consequential manifests require verification_contract (rollback and budget; verifier defaults to manifest checks)"
                        .into(),
                );
            }
        }
    }

    errors
}

pub(super) fn manifest_from_payload(
    payload: &JsonMap<String, JsonValue>,
    path: Option<PathBuf>,
    base: Option<&BaseManifestPayload>,
) -> Result<VerifyManifest, String> {
    let errors = validate_manifest_payload(payload);
    if !errors.is_empty() {
        return Err(errors.join("; "));
    }
    let subject = payload["subject"]
        .as_object()
        .ok_or_else(|| "subject object is required".to_string())?;
    let mut checks = Vec::new();
    for (index, item) in payload["checks"]
        .as_array()
        .ok_or_else(|| "checks must be a non-empty array".to_string())?
        .iter()
        .enumerate()
    {
        checks.push(parse_check(item, index)?);
    }
    let binding_mode = payload["binding_mode"]
        .as_str()
        .unwrap_or_default()
        .to_string();
    let fixture = if binding_mode == "fixture_eval" {
        payload.get("fixture").and_then(JsonValue::as_object)
    } else {
        None
    };

    let string_vec = |key: &str| -> Vec<String> {
        payload
            .get(key)
            .and_then(JsonValue::as_array)
            .map(|items| {
                items
                    .iter()
                    .filter_map(|v| v.as_str().map(str::to_string))
                    .collect()
            })
            .unwrap_or_default()
    };

    Ok(VerifyManifest {
        manifest_id: payload["manifest_id"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        binding_mode,
        artifact_kind: subject["artifact_kind"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        artifact_id: subject["artifact_id"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        verifier_id: payload["verifier_id"]
            .as_str()
            .unwrap_or_default()
            .to_string(),
        checks,
        required_utility_check_ids: string_vec("required_utility_check_ids"),
        scope_globs: string_vec("scope_globs"),
        route_paths: string_vec("route_paths"),
        route_classes: string_vec("route_classes"),
        subject_path: subject
            .get("subject_path")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        content_fingerprint: subject
            .get("content_fingerprint")
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        fixture_manifest_id: fixture
            .and_then(|f| f.get("manifest_id"))
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        fixture_case_id: fixture
            .and_then(|f| f.get("case_id"))
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        fixture_check_id: fixture
            .and_then(|f| f.get("check_id"))
            .and_then(JsonValue::as_str)
            .map(str::to_string),
        patch_source: payload
            .get("patch_source")
            .and_then(JsonValue::as_str)
            .unwrap_or("worktree")
            .to_string(),
        path,
        consequential: payload
            .get("consequential")
            .and_then(JsonValue::as_bool)
            .unwrap_or(false),
        manifest_worktree_modified: base.map(|b| b.worktree_modified),
        manifest_base_commit: base.map(|b| b.commit.clone()),
        manifest_base_payload_sha256: base.map(|b| b.payload_sha256.clone()),
        manifest_worktree_missing: base.map(|b| b.worktree_missing),
        manifest_base_source: base.map(|b| b.base_source.clone()),
        manifest_base_reference: base.map(|b| b.base_reference.clone()),
    })
}

fn normalize_repo_path(path: &str) -> String {
    let mut normalized = path.replace('\\', "/");
    while let Some(rest) = normalized.strip_prefix("./") {
        normalized = rest.to_string();
    }
    normalized.trim_start_matches('/').to_string()
}

fn workspace_selector_path(target: &Path, selector: &str) -> Option<PathBuf> {
    let raw = selector.trim().replace('\\', "/");
    let prefix = format!("{WORKSPACE_MANIFESTS_REL}/");
    let rest = raw.strip_prefix(&prefix)?;
    if rest.contains('/') || !raw.ends_with(".json") {
        return None;
    }
    Some(target.join(raw))
}

fn read_json_object_file(path: &Path) -> Option<JsonMap<String, JsonValue>> {
    let meta = fs::symlink_metadata(path).ok()?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return None;
    }
    let data = read_bounded(path, MAX_MANIFEST_BYTES as u64).ok()?;
    let raw = String::from_utf8(data).ok()?;
    let JsonValue::Object(map) = serde_json::from_str::<JsonValue>(&raw).ok()? else {
        return None;
    };
    Some(map)
}

pub(super) fn resolve_manifest(target: &Path, manifest_id: &str) -> Result<VerifyManifest, String> {
    let selector = manifest_id.trim();
    let base_resolution = resolve_base(target, "HEAD");
    let workspace_paths =
        list_base_manifests(target, &base_resolution).map_err(|e| e.formatted())?;
    let selector_path = normalize_repo_path(selector);

    let mut matches = Vec::new();
    for path in workspace_paths {
        let relative_path = path
            .strip_prefix(target)
            .map(path_to_posix)
            .unwrap_or_default();
        let base = match load_base_manifest(target, &path, &base_resolution) {
            Ok(base) => base,
            Err(err) => {
                if relative_path == selector_path {
                    return Err(err.formatted());
                }
                continue;
            }
        };
        let payload_id = base
            .payload
            .get("manifest_id")
            .and_then(JsonValue::as_str)
            .unwrap_or("");
        if payload_id != selector && relative_path != selector_path {
            continue;
        }
        matches.push(manifest_from_payload(
            &base.payload,
            Some(path),
            Some(&base),
        )?);
    }

    if !matches.is_empty() {
        if matches.len() > 1 {
            return Err(format!("verify manifest id is ambiguous: {selector}"));
        }
        return Ok(matches.remove(0));
    }

    if let Some(selected_path) = workspace_selector_path(target, selector) {
        if fs::symlink_metadata(&selected_path).is_ok_and(|m| m.file_type().is_symlink()) {
            return Err(format!(
                "manifest_not_regular_file: verify manifest is not a regular file: {selector}"
            ));
        }
        if selected_path.exists() {
            return Err(format!(
                "manifest_not_on_default_branch: verify manifest is not on the default branch yet: {selector}; a new manifest can be used once it is on the default branch"
            ));
        }
    }

    let root = target.join(WORKSPACE_MANIFESTS_REL);
    let root_is_real_dir = fs::symlink_metadata(&root)
        .is_ok_and(|meta| !meta.file_type().is_symlink() && meta.is_dir());
    if root_is_real_dir {
        if let Ok(entries) = fs::read_dir(&root) {
            for entry in entries.flatten() {
                let candidate = entry.path();
                if candidate.extension().and_then(|e| e.to_str()) != Some("json") {
                    continue;
                }
                if let Some(payload) = read_json_object_file(&candidate) {
                    if payload.get("manifest_id").and_then(JsonValue::as_str) == Some(selector) {
                        return Err(format!(
                            "manifest_not_on_default_branch: verify manifest is not on the default branch yet: {selector}; a new manifest can be used once it is on the default branch"
                        ));
                    }
                }
            }
        }
    }

    Err(format!("verify manifest not found: {selector}"))
}

fn path_to_posix(path: &Path) -> String {
    path.to_string_lossy().replace('\\', "/")
}

pub(super) fn manifest_source_path(target: &Path, manifest: &VerifyManifest) -> Option<String> {
    let path = manifest.path.as_ref()?;
    if let Ok(rel) = path.strip_prefix(target) {
        return Some(path_to_posix(rel));
    }
    if let (Ok(canon_path), Ok(canon_target)) = (fs::canonicalize(path), fs::canonicalize(target)) {
        if let Ok(rel) = canon_path.strip_prefix(&canon_target) {
            return Some(path_to_posix(rel));
        }
    }
    Some(path_to_posix(path))
}

pub(super) fn manifest_payload_sha256(manifest: &VerifyManifest) -> Option<String> {
    if let Some(sha) = &manifest.manifest_base_payload_sha256 {
        return Some(sha.clone());
    }
    let path = manifest.path.as_ref()?;
    if !path.is_file() {
        return None;
    }
    file_sha256(path).ok().map(|hex| format!("sha256:{hex}"))
}

pub(super) fn build_manifest_binding(
    target: &Path,
    manifest: &VerifyManifest,
) -> Option<JsonMap<String, JsonValue>> {
    let payload_sha256 = manifest_payload_sha256(manifest)?;
    let mut binding = JsonMap::new();
    binding.insert(
        "manifest_id".into(),
        JsonValue::String(manifest.manifest_id.clone()),
    );
    binding.insert("payload_sha256".into(), JsonValue::String(payload_sha256));
    if let Some(v) = manifest.manifest_worktree_modified {
        binding.insert("manifest_worktree_modified".into(), JsonValue::Bool(v));
    }
    if let Some(v) = manifest.manifest_worktree_missing {
        binding.insert("manifest_worktree_missing".into(), JsonValue::Bool(v));
    }
    if let Some(v) = &manifest.manifest_base_source {
        binding.insert("base_source".into(), JsonValue::String(v.clone()));
    }
    if let Some(v) = &manifest.manifest_base_reference {
        binding.insert("base_reference".into(), JsonValue::String(v.clone()));
    }
    if let Some(v) = &manifest.manifest_base_commit {
        binding.insert("base_commit".into(), JsonValue::String(v.clone()));
    }
    if let Some(v) = &manifest.manifest_base_payload_sha256 {
        binding.insert("base_payload_sha256".into(), JsonValue::String(v.clone()));
    }
    if let Some(source_path) = manifest_source_path(target, manifest) {
        if !source_path.is_empty() {
            binding.insert("source_path".into(), JsonValue::String(source_path));
        }
    }
    Some(binding)
}

pub(super) fn subject_hash_for_path(target: &Path, subject_path: &str) -> Option<String> {
    if !is_safe_subject_path(subject_path) {
        return None;
    }
    let canonical_target = fs::canonicalize(target).ok()?;
    let path = target.join(subject_path.trim());
    let canonical_path = fs::canonicalize(&path).ok()?;
    if !canonical_path.starts_with(&canonical_target) {
        return None;
    }
    let metadata = fs::metadata(&canonical_path).ok()?;
    if !metadata.is_file() {
        return None;
    }
    file_sha256(&canonical_path)
        .ok()
        .map(|hex| format!("sha256:{hex}"))
}

pub(super) fn resolve_subject_fingerprint(
    target: &Path,
    manifest: &VerifyManifest,
) -> Option<String> {
    if let Some(fp) = &manifest.content_fingerprint {
        return Some(fp.clone());
    }
    if let Some(subject_path) = &manifest.subject_path {
        return subject_hash_for_path(target, subject_path);
    }
    None
}

fn patch_delta_bytes_for_path(patch_bytes: &[u8], subject_path: &str) -> Option<Vec<u8>> {
    if patch_bytes.iter().all(u8::is_ascii_whitespace) {
        return None;
    }
    let text = String::from_utf8_lossy(patch_bytes);
    if text.trim().is_empty() {
        return None;
    }
    let mut chunks = String::new();
    let mut active = false;
    let suffix = format!("/{subject_path}");
    for line in text.split_inclusive('\n') {
        if line.starts_with("diff --git ") {
            active = false;
            let parts: Vec<&str> = line.split_whitespace().collect();
            if parts.len() >= 4 {
                for token in [parts[2], parts[3]] {
                    let candidate = token
                        .strip_prefix("a/")
                        .or_else(|| token.strip_prefix("b/"))
                        .unwrap_or(token);
                    if candidate == subject_path || candidate.ends_with(&suffix) {
                        active = true;
                        break;
                    }
                }
            }
            if active {
                chunks.push_str(line);
            }
            continue;
        }
        if active {
            chunks.push_str(line);
        }
    }
    if chunks.is_empty() {
        None
    } else {
        Some(chunks.into_bytes())
    }
}

pub(super) fn owned_delta_sha256(patch_bytes: &[u8], subject_path: &str) -> Option<String> {
    let delta = patch_delta_bytes_for_path(patch_bytes, subject_path)?;
    Some(sha256_hex(&delta))
}

fn active_work_session_id(target: &Path) -> Option<String> {
    let current = target.join(".brigade").join("work").join("current");
    if !current.is_file() {
        return None;
    }
    let raw = fs::read_to_string(current).ok()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        None
    } else {
        Some(trimmed.to_string())
    }
}

fn is_session_fingerprint(value: &str) -> bool {
    value.len() == 16
        && value
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

fn claude_session_fingerprint_from_env() -> Option<String> {
    let explicit = std::env::var("BRIGADE_CLAUDE_SESSION").unwrap_or_default();
    if !explicit.is_empty() {
        return None;
    }
    if !std::env::var("BRIGADE_RUN_ID")
        .unwrap_or_default()
        .is_empty()
    {
        return None;
    }
    let ambient_raw = std::env::var("BRIGADE_AGENT_SESSION").unwrap_or_default();
    let ambient = if is_session_fingerprint(&ambient_raw) {
        ambient_raw
    } else {
        String::new()
    };
    let native_id = std::env::var("CLAUDE_CODE_SESSION_ID").unwrap_or_default();
    let native = if !native_id.is_empty() && native_id.chars().count() <= 4096 {
        let mut payload = JsonMap::new();
        payload.insert("claude_session_id".into(), JsonValue::String(native_id));
        let rendered = pyjson::dumps(&JsonValue::Object(payload), Style::Compact);
        sha256_hex(rendered.as_bytes())[..16].to_string()
    } else {
        String::new()
    };
    if !ambient.is_empty() && !native.is_empty() && ambient != native {
        return None;
    }
    let fingerprint = if !ambient.is_empty() {
        ambient
    } else if !native.is_empty() {
        native
    } else {
        return None;
    };
    // Mirror agent_identity.claude_session_fingerprint: a bare ambient
    // BRIGADE_AGENT_SESSION without the native session id names nothing.
    if !std::env::var("CLAUDE_CODE_SESSION_ID")
        .map(|value| !value.is_empty())
        .unwrap_or(false)
    {
        return None;
    }
    Some(fingerprint)
}

fn verifier_session_id(run_id: &str) -> String {
    if let Ok(explicit) = std::env::var("BRIGADE_CLAUDE_SESSION") {
        if !explicit.is_empty() && is_session_fingerprint(&explicit) {
            return explicit;
        }
    }
    if let Ok(override_id) = std::env::var("BRIGADE_VERIFY_SESSION_ID") {
        let trimmed = override_id.trim();
        if !trimmed.is_empty() {
            return trimmed.to_string();
        }
    }
    if let Some(fingerprint) = claude_session_fingerprint_from_env() {
        return fingerprint;
    }
    format!("verify-{run_id}")
}

fn build_subject_binding(
    target: &Path,
    manifest: &VerifyManifest,
    receipt: &JsonMap<String, JsonValue>,
    run_dir: &Path,
) -> Option<JsonMap<String, JsonValue>> {
    let fingerprint = resolve_subject_fingerprint(target, manifest)?;
    let manifest_binding = build_manifest_binding(target, manifest)?;
    let run_id = receipt
        .get("run_id")
        .and_then(JsonValue::as_str)
        .unwrap_or("");
    let verifier_session = verifier_session_id(run_id);

    let mut binding = JsonMap::new();
    binding.insert(
        "binding_mode".into(),
        JsonValue::String(manifest.binding_mode.clone()),
    );
    binding.insert(
        "artifact_kind".into(),
        JsonValue::String(manifest.artifact_kind.clone()),
    );
    binding.insert(
        "artifact_id".into(),
        JsonValue::String(manifest.artifact_id.clone()),
    );
    binding.insert("content_fingerprint".into(), JsonValue::String(fingerprint));
    binding.insert(
        "manifest_binding".into(),
        JsonValue::Object(manifest_binding),
    );
    binding.insert(
        "verifier_identity".into(),
        json!({
            "verifier_id": manifest.verifier_id,
            "session_id": verifier_session,
        }),
    );

    if manifest.binding_mode == "fixture_eval" {
        binding.insert(
            "fixture_binding".into(),
            json!({
                "manifest_id": manifest.fixture_manifest_id,
                "case_id": manifest.fixture_case_id,
                "check_id": manifest.fixture_check_id,
            }),
        );
        return Some(binding);
    }

    let subject_path = manifest.subject_path.as_deref()?;
    let subject_hash = subject_hash_for_path(target, subject_path)?;
    let patch_bytes = fs::read(run_dir.join("changes.patch")).unwrap_or_default();
    let owned_delta = owned_delta_sha256(&patch_bytes, subject_path);
    let session_id = active_work_session_id(target);

    binding.insert(
        "patch_source".into(),
        JsonValue::String(manifest.patch_source.clone()),
    );
    binding.insert(
        "producer_binding".into(),
        json!({
            "work_session_id": session_id,
            "owned_delta_sha256": owned_delta,
            "subject_clean_at_start": false,
        }),
    );
    binding.insert(
        "patch_binding".into(),
        json!({
            "baseline_commit": receipt.get("baseline_commit").cloned().unwrap_or(JsonValue::Null),
            "tree_fingerprint": receipt.get("tree_fingerprint").cloned().unwrap_or(JsonValue::Null),
            "changes_patch_sha256": receipt.get("changes_patch_sha256").cloned().unwrap_or(JsonValue::Null),
            "subject_path": subject_path,
            "subject_hash": subject_hash,
        }),
    );
    Some(binding)
}

pub(super) fn classify_verify_failure(
    status: Option<&str>,
    exit_code: Option<i64>,
) -> (&'static str, &'static str) {
    match status.unwrap_or("") {
        "busy" => ("infrastructure", "busy"),
        "timed_out" => ("infrastructure", "timeout"),
        "interrupted" => ("infrastructure", "interrupted"),
        "rejected" => ("infrastructure", "rejected"),
        "failed" => {
            if exit_code == Some(127) {
                ("infrastructure", "command_not_found")
            } else {
                ("verification", "nonzero_exit")
            }
        }
        "completed" if !matches!(exit_code, None | Some(0)) => ("verification", "nonzero_exit"),
        _ => ("infrastructure", "unknown"),
    }
}

pub(super) fn stamp_verify_command_failure_taxonomy(command: &mut JsonMap<String, JsonValue>) {
    let status = command.get("status").and_then(JsonValue::as_str);
    let exit_code = command.get("exit_code").and_then(JsonValue::as_i64);
    if status == Some("completed") && exit_code == Some(0) {
        command.remove("failure_class");
        command.remove("failure_kind");
        return;
    }
    let (failure_class, failure_kind) = classify_verify_failure(status, exit_code);
    command.insert(
        "failure_class".into(),
        JsonValue::String(failure_class.into()),
    );
    command.insert(
        "failure_kind".into(),
        JsonValue::String(failure_kind.into()),
    );
}

pub(super) fn stamp_verify_receipt_failure_taxonomy(receipt: &mut JsonMap<String, JsonValue>) {
    let status = receipt
        .get("status")
        .and_then(JsonValue::as_str)
        .map(str::to_string);
    if matches!(status.as_deref(), Some("completed" | "running")) {
        receipt.remove("failure_class");
        receipt.remove("failure_kind");
        return;
    }
    if status.as_deref() == Some("canceled") {
        receipt.insert(
            "failure_class".into(),
            JsonValue::String("infrastructure".into()),
        );
        receipt.insert("failure_kind".into(), JsonValue::String("canceled".into()));
        return;
    }
    if status.as_deref() == Some("busy") {
        receipt.insert(
            "failure_class".into(),
            JsonValue::String("infrastructure".into()),
        );
        receipt.insert("failure_kind".into(), JsonValue::String("busy".into()));
        return;
    }
    if let Some(JsonValue::Array(commands)) = receipt.get_mut("commands") {
        for command in commands {
            if let Some(obj) = command.as_object_mut() {
                stamp_verify_command_failure_taxonomy(obj);
            }
        }
    }
    match status.as_deref() {
        Some("failed") => {
            let bookkeeping_error = receipt
                .get("bookkeeping_error")
                .and_then(JsonValue::as_bool)
                .unwrap_or(false);
            let counts_mismatch = match (
                receipt
                    .get("planned_commands")
                    .and_then(JsonValue::as_array),
                receipt.get("commands").and_then(JsonValue::as_array),
            ) {
                (Some(planned), Some(commands)) => planned.len() != commands.len(),
                _ => false,
            };
            if bookkeeping_error || counts_mismatch {
                receipt.insert(
                    "failure_class".into(),
                    JsonValue::String("infrastructure".into()),
                );
                receipt.insert(
                    "failure_kind".into(),
                    JsonValue::String("receipt_incomplete".into()),
                );
            } else {
                receipt.insert(
                    "failure_class".into(),
                    JsonValue::String("verification".into()),
                );
                receipt.insert(
                    "failure_kind".into(),
                    JsonValue::String("receipt_failed".into()),
                );
            }
        }
        Some("rejected") => {
            receipt.insert(
                "failure_class".into(),
                JsonValue::String("infrastructure".into()),
            );
            receipt.insert("failure_kind".into(), JsonValue::String("rejected".into()));
        }
        _ => {}
    }
}

pub(super) fn stamp_manifest_command_metadata(
    receipt: &mut JsonMap<String, JsonValue>,
    manifest: &VerifyManifest,
) {
    let Some(JsonValue::Array(commands)) = receipt.get_mut("commands") else {
        return;
    };
    for (index, command) in commands.iter_mut().enumerate() {
        let Some(obj) = command.as_object_mut() else {
            continue;
        };
        let Some(spec) = manifest.checks.get(index) else {
            continue;
        };
        obj.insert("check_id".into(), JsonValue::String(spec.check_id.clone()));
        obj.insert(
            "check_role".into(),
            JsonValue::String(spec.check_role.clone()),
        );
        if let Some(obligation_id) = &spec.obligation_id {
            obj.insert(
                "obligation_id".into(),
                JsonValue::String(obligation_id.clone()),
            );
        }
        stamp_verify_command_failure_taxonomy(obj);
    }
}

pub(super) fn apply_manifest_scoring_fields(
    target: &Path,
    receipt: &mut JsonMap<String, JsonValue>,
    manifest: &VerifyManifest,
    run_dir: &Path,
) {
    receipt.insert(
        "verify_manifest_id".into(),
        JsonValue::String(manifest.manifest_id.clone()),
    );
    if !manifest.required_utility_check_ids.is_empty() {
        receipt.insert(
            "required_utility_check_ids".into(),
            JsonValue::Array(
                manifest
                    .required_utility_check_ids
                    .iter()
                    .cloned()
                    .map(JsonValue::String)
                    .collect(),
            ),
        );
    }
    stamp_manifest_command_metadata(receipt, manifest);
    if let Some(subject_binding) = build_subject_binding(target, manifest, receipt, run_dir) {
        receipt.insert("subject_binding".into(), JsonValue::Object(subject_binding));
    }
    stamp_verify_receipt_failure_taxonomy(receipt);
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample_patch_manifest() -> JsonMap<String, JsonValue> {
        serde_json::from_value(json!({
            "schema": "brigade.verify_manifest.v1",
            "schema_version": 1,
            "manifest_id": "demo-manifest",
            "binding_mode": "patch_backed",
            "verifier_id": "brigade.verify.test",
            "subject": {
                "artifact_kind": "skill",
                "artifact_id": "demo",
                "subject_path": "skills/demo/SKILL.md"
            },
            "checks": [
                {
                    "check_id": "eff-1",
                    "check_role": "effectiveness",
                    "command": "python3 -c \"print('ok')\""
                },
                {
                    "check_id": "util-1",
                    "check_role": "utility_guardrail",
                    "command": ["python3", "-c", "print('guard')"],
                    "obligation_id": "ob-1"
                }
            ],
            "required_utility_check_ids": ["util-1"]
        }))
        .unwrap()
    }

    #[test]
    fn validate_accepts_valid_patch_manifest() {
        let payload = sample_patch_manifest();
        assert!(validate_manifest_payload(&payload).is_empty());
        let manifest = manifest_from_payload(&payload, None, None).unwrap();
        assert_eq!(manifest.manifest_id, "demo-manifest");
        assert_eq!(manifest.checks.len(), 2);
        assert_eq!(manifest.checks[1].obligation_id.as_deref(), Some("ob-1"));
        assert_eq!(manifest.required_utility_check_ids, vec!["util-1"]);
    }

    #[test]
    fn validate_rejects_bad_schema_and_utility_refs() {
        let mut payload = sample_patch_manifest();
        payload.insert("schema".into(), json!("wrong"));
        payload.insert("required_utility_check_ids".into(), json!(["eff-1"]));
        payload.insert("scope_globs".into(), json!(["../escape", "**"]));
        let errors = validate_manifest_payload(&payload);
        assert!(errors.iter().any(|e| e.contains("schema must be")));
        assert!(errors.iter().any(|e| e.contains("utility_guardrail")));
        assert!(errors.iter().any(|e| e.contains("non-traversing glob")));
    }

    #[test]
    fn validate_fixture_eval_and_consequential_contract_requirements() {
        let mut payload = sample_patch_manifest();
        payload.insert("binding_mode".into(), json!("fixture_eval"));
        payload.insert(
            "fixture".into(),
            json!({"manifest_id": "m", "case_id": "c", "check_id": "eff-1"}),
        );
        payload
            .get_mut("subject")
            .and_then(JsonValue::as_object_mut)
            .unwrap()
            .remove("subject_path");
        payload
            .get_mut("subject")
            .and_then(JsonValue::as_object_mut)
            .unwrap()
            .insert("content_fingerprint".into(), json!("sha256:demo"));
        assert!(validate_manifest_payload(&payload).is_empty());
        payload.insert("consequential".into(), json!(true));
        let errors = validate_manifest_payload(&payload);
        assert!(
            errors.iter().any(|e| e.contains("verification_contract")),
            "errors={errors:?}"
        );
    }

    #[test]
    fn validate_rejects_absolute_and_traversing_subject_paths() {
        for bad in [
            "/etc/passwd",
            "../secret",
            "skills/../../secret",
            "C:\\secret",
        ] {
            let mut payload = sample_patch_manifest();
            payload
                .get_mut("subject")
                .and_then(JsonValue::as_object_mut)
                .unwrap()
                .insert("subject_path".into(), json!(bad));
            let errors = validate_manifest_payload(&payload);
            assert!(
                errors.iter().any(|e| e.contains("non-traversing path")),
                "path={bad} errors={errors:?}"
            );
        }
    }

    #[test]
    fn owned_delta_extracts_matching_subject_diff() {
        let patch = b"diff --git a/other.py b/other.py\n--- a/other.py\n+++ b/other.py\n@@ -1 +1 @@\n-a\n+b\ndiff --git a/skills/demo/SKILL.md b/skills/demo/SKILL.md\n--- a/skills/demo/SKILL.md\n+++ b/skills/demo/SKILL.md\n@@ -1 +1 @@\n-old\n+new\n";
        let delta = owned_delta_sha256(patch, "skills/demo/SKILL.md");
        assert!(delta.is_some());
        assert!(owned_delta_sha256(patch, "missing.md").is_none());
    }
}
