//! Merge-safe installation, status, update, and uninstall for Brigade's Claude work-loop hooks.
//!
//! Mirrors `src/brigade/claude_hooks/install_cmd.py` and the uninstall Codex cleanup from
//! `src/brigade/codex_observe_hooks.py`.

use std::collections::{BTreeMap, HashSet};
use std::fs;
use std::io::{self, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::SystemTime;

use brigade_memory::fsio::expand_user;
use brigade_memory::pyjson::{self, Style};
use brigade_verify_engine::sha256_hex;
use brigade_work::json::shlex_quote;
use serde_json::{Map, Value, json};

use crate::CommandOutcome;
use crate::commands::work_verify_run::format_utc_iso;
use crate::hooks::package::{
    HOOK_SCRIPT_NAME, MANAGED_EVENTS, PACKAGE_ID, PACKAGE_VERSION, hook_script_text,
    is_legacy_handler, is_managed_handler, is_managed_user_handler, managed_groups,
    managed_user_groups, packaged_script_digest,
};
use crate::hooks::paths::{is_operator_home, resolve_claude_home, resolved_path};
use crate::hooks::recall_audience;

pub const SETTINGS_REL_PATH: &str = ".claude/settings.json";
pub const SIDECAR_REL_PATH: &str = ".brigade/claude-hooks.json";
pub const USER_SETTINGS_REL_PATH: &str = "settings.json";
pub const USER_SIDECAR_REL_PATH: &str = "brigade/claude-hooks.json";
pub const CODEX_HOOK_COMMAND: &str =
    "brigade work presence-hook --harness codex --stdin --context codex-observe";
pub const CODEX_POST_TOOL_MATCHER: &str = "^(Bash|apply_patch)$";

static ATOMIC_SEQ: AtomicU64 = AtomicU64::new(0);

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HooksScope {
    Project,
    User,
}

impl HooksScope {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Project => "project",
            Self::User => "user",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RecallAudienceChoice {
    Local,
    Connector,
}

#[derive(Debug, Clone)]
pub(crate) struct WorkspaceConfig {
    pub depth: String,
    pub harnesses: Vec<String>,
    pub work_mode: String,
    pub memory_recall_target: Option<String>,
}

#[derive(Debug, Clone)]
struct InstallLayout {
    scope: HooksScope,
    root: PathBuf,
    settings_path: PathBuf,
    sidecar_path: PathBuf,
    script_path: Option<PathBuf>,
    settings_rel: String,
    script_rel: Option<String>,
}

fn user_hook_script_rel() -> String {
    format!("hooks/{HOOK_SCRIPT_NAME}")
}

fn user_settings_path() -> PathBuf {
    resolve_claude_home().join(USER_SETTINGS_REL_PATH)
}

fn make_layout(scope: HooksScope, target: &Path) -> InstallLayout {
    match scope {
        HooksScope::User => {
            let root = resolve_claude_home();
            let script_rel = user_hook_script_rel();
            InstallLayout {
                scope,
                settings_path: root.join(USER_SETTINGS_REL_PATH),
                sidecar_path: root.join(USER_SIDECAR_REL_PATH),
                script_path: Some(root.join("hooks").join(HOOK_SCRIPT_NAME)),
                root,
                settings_rel: USER_SETTINGS_REL_PATH.to_string(),
                script_rel: Some(script_rel),
            }
        }
        HooksScope::Project => {
            let resolved = resolved_path(target).unwrap_or_else(|| expand_user(target));
            InstallLayout {
                scope,
                settings_path: resolved.join(".claude").join("settings.json"),
                sidecar_path: resolved.join(".brigade").join("claude-hooks.json"),
                script_path: None,
                root: resolved,
                settings_rel: SETTINGS_REL_PATH.to_string(),
                script_rel: None,
            }
        }
    }
}

fn project_collides_with_user_settings(layout: &InstallLayout) -> bool {
    if layout.scope != HooksScope::Project {
        return false;
    }
    let Some(proj) = resolved_path(&layout.settings_path) else {
        return false;
    };
    let Some(user) = resolved_path(&user_settings_path()) else {
        return false;
    };
    proj == user
}

fn project_scope_home_error(layout: &InstallLayout) -> Option<String> {
    if layout.scope != HooksScope::Project {
        return None;
    }
    if is_operator_home(&layout.root) || project_collides_with_user_settings(layout) {
        return Some(format!(
            "refusing project-scope hook install at {}: {} is Claude Code's user settings file. Use `brigade work hooks install --scope user`, or pass --target at a project directory.",
            layout.root.display(),
            layout.settings_rel
        ));
    }
    None
}

const KNOWN_HARNESSES: [&str; 20] = [
    "claude",
    "codex",
    "opencode",
    "antigravity",
    "pi",
    "cursor",
    "aider",
    "goose",
    "continue",
    "copilot",
    "qwen",
    "kimi",
    "adal",
    "openhands",
    "grok",
    "amp",
    "crush",
    "openclaw",
    "hermes",
    "devin",
];
const KNOWN_INCLUDES: [&str; 2] = ["publisher", "repo-extras"];

fn validate_string_list(obj: &Map<String, Value>, key: &str) -> Result<Vec<String>, String> {
    match obj.get(key) {
        None => Ok(Vec::new()),
        Some(Value::Array(items)) => {
            let mut out = Vec::with_capacity(items.len());
            for item in items {
                let Some(s) = item.as_str() else {
                    return Err(format!("ValueError: {key} must contain strings"));
                };
                out.push(s.to_string());
            }
            Ok(out)
        }
        Some(_) => Err(format!("ValueError: {key} must be a list")),
    }
}

fn validate_config_number(
    obj: &Map<String, Value>,
    key: &str,
    allow_zero: bool,
) -> Result<(), String> {
    let Some(value) = obj.get(key) else {
        return Ok(());
    };
    let Some(number) = value.as_f64() else {
        return Err(format!(
            "ValueError: {key} must be a {} number",
            if allow_zero {
                "non-negative"
            } else {
                "positive"
            }
        ));
    };
    if !number.is_finite() || number < 0.0 || (!allow_zero && number <= 0.0) {
        return Err(format!(
            "ValueError: {key} must be a {} number",
            if allow_zero {
                "non-negative"
            } else {
                "positive"
            }
        ));
    }
    Ok(())
}

fn validate_run_record(value: Option<&Value>) -> Result<(), String> {
    match value {
        None => Ok(()),
        Some(Value::String(mode)) if matches!(mode.as_str(), "auto" | "metadata-only" | "off") => {
            Ok(())
        }
        Some(_) => Err("ValueError: run.record must be auto, metadata-only, or off".to_string()),
    }
}

fn config_work_mode(obj: &Map<String, Value>) -> String {
    let raw = obj
        .get("work")
        .and_then(Value::as_object)
        .and_then(|w| w.get("mode"))
        .and_then(Value::as_str);
    match raw {
        None => "strict".to_string(),
        Some("strict" | "engineer" | "enforced") => "strict".to_string(),
        Some("observe") => "observe".to_string(),
        Some("off" | "yolo") => "off".to_string(),
        Some(_) => "strict".to_string(),
    }
}

/// Load `.brigade/config.json` (or legacy `.solo-mise/config.json`) with Python `load_config` parity.
pub(crate) fn load_workspace_config(target: &Path) -> Result<Option<WorkspaceConfig>, String> {
    let candidates = [
        target.join(".brigade").join("config.json"),
        target.join(".solo-mise").join("config.json"),
    ];
    let Some(path) = candidates.into_iter().find(|p| p.is_file()) else {
        return Ok(None);
    };
    let raw = fs::read_to_string(&path).map_err(|e| format!("OSError: {e}"))?;
    let text = raw.strip_prefix('\u{feff}').unwrap_or(&raw);
    let data: Value = serde_json::from_str(text).map_err(|e| format!("JSONDecodeError: {e}"))?;
    let Some(obj) = data.as_object() else {
        return Err("ValueError: config must be a JSON object".to_string());
    };
    let version = obj.get("version").and_then(Value::as_i64);
    if version != Some(1) {
        return Err(format!(
            "ValueError: unsupported config version: {:?} (supported: (1,))",
            obj.get("version")
        ));
    }
    let depth = match obj.get("depth") {
        None => "",
        Some(Value::String(s)) => s.as_str(),
        Some(other) => {
            return Err(format!(
                "ValueError: unknown depth: {other} (valid: ('repo', 'workspace'))"
            ));
        }
    };
    if !matches!(depth, "repo" | "workspace") {
        return Err(format!(
            "ValueError: unknown depth: {depth:?} (valid: ('repo', 'workspace'))"
        ));
    }
    let harnesses = validate_string_list(obj, "harnesses")?;
    for harness in &harnesses {
        if !KNOWN_HARNESSES.contains(&harness.as_str()) {
            return Err(format!(
                "ValueError: unknown harness: {harness:?} (valid: {:?})",
                KNOWN_HARNESSES
            ));
        }
    }
    let includes = validate_string_list(obj, "includes")?;
    for include in &includes {
        if !KNOWN_INCLUDES.contains(&include.as_str()) {
            return Err(format!(
                "ValueError: unknown include: {include:?} (valid: {:?})",
                KNOWN_INCLUDES
            ));
        }
    }
    match obj.get("owner") {
        None => {}
        Some(Value::String(owner)) => {
            if owner != "this-repo" && !harnesses.contains(owner) {
                return Err(format!(
                    "ValueError: owner {owner:?} not in selected harnesses {harnesses:?}"
                ));
            }
        }
        Some(other) => {
            return Err(format!(
                "ValueError: owner {other} not in selected harnesses {harnesses:?}"
            ));
        }
    }
    let run = match obj.get("run") {
        None => None,
        Some(Value::Object(run)) => Some(run),
        Some(_) => return Err("ValueError: run must be an object".to_string()),
    };
    if let Some(run) = run {
        validate_run_record(run.get("record"))?;
    }
    if obj.contains_key("code_graph_delta_timeout_seconds") {
        validate_config_number(obj, "code_graph_delta_timeout_seconds", false)?;
    }
    if let Some(value) = obj.get("capture_before_retry") {
        let valid = value
            .as_str()
            .map(|s| {
                matches!(
                    s.trim().to_ascii_lowercase().as_str(),
                    "warn" | "block" | "off"
                )
            })
            .unwrap_or(false);
        if !valid {
            return Err(
                "ValueError: capture_before_retry must be one of: warn, block, off".to_string(),
            );
        }
    }
    if let Some(value) = obj.get("verify_runs_keep") {
        let valid = value.as_i64().is_some_and(|n| n >= 1) && !value.is_boolean();
        if !valid {
            return Err("ValueError: verify_runs_keep must be a positive integer".to_string());
        }
    }
    if let Some(value) = obj.get("verify_archive_enabled") {
        if !value.is_boolean() {
            return Err("ValueError: verify_archive_enabled must be true or false".to_string());
        }
    }
    if let Some(value) = obj.get("verify_archive_dir") {
        let valid = value.as_str().is_some_and(|s| !s.trim().is_empty());
        if !valid {
            return Err("ValueError: verify_archive_dir must be a non-empty string".to_string());
        }
    }
    if obj.contains_key("run_lock_wait_seconds") {
        validate_config_number(obj, "run_lock_wait_seconds", true)?;
    }
    let mut memory_recall_target = None;
    if let Some(value) = obj.get("memory_recall_target") {
        if !value.is_null() {
            let valid = value.as_str().is_some_and(|s| !s.trim().is_empty());
            if !valid {
                return Err(
                    "ValueError: memory_recall_target must be a non-empty string when set"
                        .to_string(),
                );
            }
            memory_recall_target = value.as_str().map(|s| s.trim().to_string());
        }
    }
    Ok(Some(WorkspaceConfig {
        depth: depth.to_string(),
        harnesses,
        work_mode: config_work_mode(obj),
        memory_recall_target,
    }))
}

/// Fail-safe `work_mode.resolve_mode(target)` parity: defaults to `"strict"` on error or absence.
pub(crate) fn resolve_work_mode(target: &Path) -> String {
    match load_workspace_config(target) {
        Ok(Some(cfg)) => cfg.work_mode,
        _ => "strict".to_string(),
    }
}

fn resolve_user_scope_pin(target: &Path) -> Result<Option<PathBuf>, String> {
    if target == Path::new(".") {
        return Ok(None);
    }
    let resolved = resolved_path(target)
        .ok_or_else(|| format!("unable to resolve --target: {}", target.display()))?;
    if is_operator_home(&resolved) {
        return Err(format!(
            "refusing to pin user-scope hooks to the home directory ({}); pass --target at a wired workspace, or omit --target for multi-repo mode",
            resolved.display()
        ));
    }
    let config = load_workspace_config(&resolved)
        .map_err(|e| format!("unable to load Brigade config: {e}"))?;
    let has_claude = config
        .as_ref()
        .is_some_and(|c| c.harnesses.iter().any(|h| h == "claude"));
    if !has_claude {
        return Err(format!(
            "user-scope --target must be a Claude-wired Brigade workspace: {}; omit --target for multi-repo mode",
            resolved.display()
        ));
    }
    Ok(Some(resolved))
}

fn resolve_hooks_target(target: &Path) -> Result<PathBuf, String> {
    let resolved = resolved_path(target).unwrap_or_else(|| expand_user(target));
    let settings_path = resolved.join(".claude").join("settings.json");
    let config = load_workspace_config(&resolved)
        .map_err(|e| format!("unable to load Brigade config: {e}"))?;
    if config
        .as_ref()
        .is_some_and(|c| c.harnesses.iter().any(|h| h == "claude"))
    {
        return Ok(resolved);
    }
    if settings_path.exists() {
        return Ok(resolved);
    }
    Err(format!(
        "target is not wired for Claude and has no {SETTINGS_REL_PATH}: {}; run brigade init with the Claude harness, or point --target at a tree that already has {SETTINGS_REL_PATH}",
        resolved.display()
    ))
}

fn pin_from_sidecar(sidecar: Option<&Map<String, Value>>) -> Option<PathBuf> {
    let raw = sidecar?.get("pinned_target")?.as_str()?;
    let trimmed = raw.trim();
    if trimmed.is_empty() {
        return None;
    }
    resolved_path(Path::new(trimmed))
}

fn load_settings(path: &Path) -> Result<Map<String, Value>, String> {
    if !path.exists() {
        return Ok(Map::new());
    }
    let text = fs::read_to_string(path)
        .map_err(|e| format!("unable to read Claude settings: OSError: {e}"))?;
    let payload: Value = serde_json::from_str(&text)
        .map_err(|e| format!("unable to read Claude settings: JSONDecodeError: {e}"))?;
    let Some(obj) = payload.as_object() else {
        return Err("Claude settings must contain a JSON object".to_string());
    };
    if let Some(hooks_val) = obj.get("hooks") {
        if !hooks_val.is_null() {
            let Some(hooks) = hooks_val.as_object() else {
                return Err("Claude settings `hooks` must contain a JSON object".to_string());
            };
            for event in MANAGED_EVENTS {
                if let Some(groups) = hooks.get(event) {
                    if !groups.is_null() && !groups.is_array() {
                        return Err(format!(
                            "Claude settings `hooks.{event}` must contain a JSON array"
                        ));
                    }
                }
            }
        }
    }
    Ok(obj.clone())
}

fn is_managed_for_layout(value: &Value, layout: &InstallLayout, event: Option<&str>) -> bool {
    if layout.scope == HooksScope::User {
        if let Some(script_path) = &layout.script_path {
            return is_managed_user_handler(value, script_path, event)
                || is_managed_handler(value, event);
        }
    }
    is_managed_handler(value, event)
}

fn without_managed_or_legacy(groups: Option<&Value>, layout: &InstallLayout) -> Vec<Value> {
    let Some(Value::Array(items)) = groups else {
        return Vec::new();
    };
    let mut kept = Vec::new();
    for group in items {
        let Some(group_obj) = group.as_object() else {
            kept.push(group.clone());
            continue;
        };
        let Some(Value::Array(handlers)) = group_obj.get("hooks") else {
            kept.push(group.clone());
            continue;
        };
        let foreign: Vec<Value> = handlers
            .iter()
            .filter(|h| !is_managed_for_layout(h, layout, None) && !is_legacy_handler(h))
            .cloned()
            .collect();
        if !foreign.is_empty() {
            let mut updated = group_obj.clone();
            updated.insert("hooks".to_string(), Value::Array(foreign));
            kept.push(Value::Object(updated));
        } else if handlers.is_empty() {
            kept.push(group.clone());
        }
    }
    kept
}

fn expected_groups(layout: &InstallLayout) -> BTreeMap<&'static str, Vec<Value>> {
    match layout.scope {
        HooksScope::User => {
            let script_path = layout
                .script_path
                .as_ref()
                .expect("user layout always has script_path");
            managed_user_groups(script_path)
        }
        HooksScope::Project => managed_groups(),
    }
}

fn merge_settings(settings: &Map<String, Value>, layout: &InstallLayout) -> Map<String, Value> {
    let mut merged = settings.clone();
    let mut hooks = settings
        .get("hooks")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let specs = expected_groups(layout);
    for event in MANAGED_EVENTS {
        let mut combined = without_managed_or_legacy(hooks.get(event), layout);
        if let Some(spec_groups) = specs.get(event) {
            combined.extend(spec_groups.iter().cloned());
        }
        hooks.insert(event.to_string(), Value::Array(combined));
    }
    merged.insert("hooks".to_string(), Value::Object(hooks));
    merged
}

fn remove_settings(settings: &Map<String, Value>, layout: &InstallLayout) -> Map<String, Value> {
    let mut merged = settings.clone();
    let existing_hooks = settings
        .get("hooks")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut hooks = Map::new();
    for (event, groups) in existing_hooks {
        if !MANAGED_EVENTS.contains(&event.as_str()) || !groups.is_array() {
            hooks.insert(event, groups);
            continue;
        }
        let cleaned = without_managed_or_legacy(Some(&groups), layout);
        if !cleaned.is_empty() {
            hooks.insert(event, Value::Array(cleaned));
        }
    }
    if hooks.is_empty() {
        merged.remove("hooks");
    } else {
        merged.insert("hooks".to_string(), Value::Object(hooks));
    }
    merged
}

fn read_json_dict(path: &Path) -> Option<Map<String, Value>> {
    let text = fs::read_to_string(path).ok()?;
    let val: Value = serde_json::from_str(&text).ok()?;
    val.as_object().cloned()
}

fn write_text_atomic(path: &Path, data: &str) -> io::Result<()> {
    write_text_atomic_mode(path, data, false)
}

fn write_text_atomic_mode(path: &Path, data: &str, add_exec: bool) -> io::Result<()> {
    let parent = path
        .parent()
        .filter(|p| !p.as_os_str().is_empty())
        .unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)?;
    #[cfg(unix)]
    let desired_mode: u32 = {
        use std::os::unix::fs::PermissionsExt;
        let existing_mode = fs::symlink_metadata(path)
            .ok()
            .filter(|m| m.file_type().is_file())
            .map(|m| m.permissions().mode() & 0o777);
        let base = existing_mode.unwrap_or(0o600);
        if add_exec { base | 0o111 } else { base }
    };
    #[cfg(not(unix))]
    let _ = add_exec;
    let file_name = path
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_else(|| "tmp".to_string());
    let seq = ATOMIC_SEQ.fetch_add(1, Ordering::Relaxed);
    let tmp_path = parent.join(format!(".{file_name}.{}.{seq}.tmp", std::process::id()));
    let write_res = (|| -> io::Result<()> {
        #[cfg(unix)]
        let mut file = {
            use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
            let mut opts = fs::OpenOptions::new();
            opts.write(true).create_new(true).mode(desired_mode);
            let file = opts.open(&tmp_path)?;
            file.set_permissions(fs::Permissions::from_mode(desired_mode))?;
            file
        };
        #[cfg(not(unix))]
        let mut file = fs::File::create(&tmp_path)?;
        file.write_all(data.as_bytes())?;
        file.sync_all()?;
        Ok(())
    })();
    if let Err(err) = write_res {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    if let Err(err) = fs::rename(&tmp_path, path) {
        let _ = fs::remove_file(&tmp_path);
        return Err(err);
    }
    #[cfg(unix)]
    crate::hooks::unix_io::fsync_directory(parent)?;
    Ok(())
}

fn write_json_atomic(path: &Path, payload: &Map<String, Value>) -> io::Result<()> {
    let rendered = format!(
        "{}\n",
        pyjson::dumps(&Value::Object(payload.clone()), Style::Indent2)
    );
    write_text_atomic(path, &rendered)
}

fn file_sha256(path: &Path) -> Option<String> {
    let bytes = fs::read(path).ok()?;
    Some(sha256_hex(&bytes))
}

fn write_hook_script(path: &Path, pin: Option<&Path>) -> io::Result<String> {
    let text = hook_script_text(pin);
    write_text_atomic_mode(path, &text, true)?;
    let bytes = fs::read(path)?;
    Ok(sha256_hex(&bytes))
}

fn write_package(
    target: &Path,
    action: &str,
    scope: HooksScope,
) -> Result<Map<String, Value>, String> {
    let mut layout = make_layout(scope, target);
    let mut pin: Option<PathBuf> = None;
    if layout.scope == HooksScope::Project {
        if let Some(home_err) = project_scope_home_error(&layout) {
            return Err(home_err);
        }
        let resolved = resolve_hooks_target(target)?;
        layout = make_layout(scope, &resolved);
        if let Some(home_err) = project_scope_home_error(&layout) {
            return Err(home_err);
        }
    } else {
        pin = resolve_user_scope_pin(target)?;
    }

    let settings = load_settings(&layout.settings_path)?;
    let now = format_utc_iso(SystemTime::now());
    let previous = read_json_dict(&layout.sidecar_path).unwrap_or_default();
    let script_digest = match &layout.script_path {
        Some(script_path) => Some(
            write_hook_script(script_path, pin.as_deref())
                .map_err(|e| format!("unable to write hook script: {e}"))?,
        ),
        None => None,
    };

    let merged = merge_settings(&settings, &layout);
    write_json_atomic(&layout.settings_path, &merged)
        .map_err(|e| format!("unable to write Claude settings: {e}"))?;

    let installed_at = previous
        .get("installed_at")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(ToOwned::to_owned)
        .unwrap_or_else(|| now.clone());

    let mut sidecar = Map::new();
    sidecar.insert("version".to_string(), json!(1));
    sidecar.insert("package_id".to_string(), json!(PACKAGE_ID));
    sidecar.insert("package_version".to_string(), json!(PACKAGE_VERSION));
    sidecar.insert("settings_path".to_string(), json!(layout.settings_rel));
    sidecar.insert(
        "managed_events".to_string(),
        Value::Array(MANAGED_EVENTS.iter().map(|e| json!(e)).collect()),
    );
    sidecar.insert("installed_at".to_string(), json!(installed_at));
    sidecar.insert("updated_at".to_string(), json!(now));
    if layout.scope == HooksScope::User {
        sidecar.insert("scope".to_string(), json!(layout.scope.as_str()));
        if let Some(script_rel) = &layout.script_rel {
            sidecar.insert("script_path".to_string(), json!(script_rel));
        }
        if let Some(digest) = &script_digest {
            sidecar.insert("script_digest".to_string(), json!(digest));
        }
        if let Some(p) = &pin {
            sidecar.insert("pinned_target".to_string(), json!(p.to_string_lossy()));
        }
    }
    write_json_atomic(&layout.sidecar_path, &sidecar)
        .map_err(|e| format!("unable to write Claude hooks sidecar: {e}"))?;

    let mut result = sidecar;
    result.insert("action".to_string(), json!(action));
    result.insert("target".to_string(), json!(layout.root.to_string_lossy()));
    Ok(result)
}

fn apply_recall_audience(
    choice: Option<RecallAudienceChoice>,
    stdout_lines: &mut Vec<String>,
) -> Result<(), String> {
    let Some(choice) = choice else {
        return Ok(());
    };
    match choice {
        RecallAudienceChoice::Connector => {
            if let Some(refusal) = recall_audience::opt_out() {
                return Err(format!("error: {refusal}"));
            }
            stdout_lines.push(
                "claude hooks: recall audience -> connector (local recall disabled on this host)"
                    .to_string(),
            );
            Ok(())
        }
        RecallAudienceChoice::Local => {
            if let Some(refusal) = recall_audience::write_marker() {
                return Err(format!("error: local recall not enabled: {refusal}"));
            }
            stdout_lines.push(format!(
                "claude hooks: recall audience -> local ({})",
                recall_audience::marker_path().display()
            ));
            Ok(())
        }
    }
}

pub fn hooks_install(
    target: &Path,
    scope: HooksScope,
    recall_audience_choice: Option<RecallAudienceChoice>,
) -> CommandOutcome {
    let payload = match write_package(target, "install", scope) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let target_str = payload
        .get("target")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let location = match scope {
        HooksScope::Project => target_str.to_string(),
        HooksScope::User => format!("{target_str} ({})", scope.as_str()),
    };
    let suffix = payload
        .get("pinned_target")
        .and_then(Value::as_str)
        .filter(|s| !s.is_empty())
        .map(|p| format!(" pin={p}"))
        .unwrap_or_default();
    let mut lines = vec![format!(
        "claude hooks: installed {PACKAGE_ID}@{PACKAGE_VERSION} -> {location}{suffix}"
    )];
    if let Err(err) = apply_recall_audience(recall_audience_choice, &mut lines) {
        return CommandOutcome {
            exit_code: 2,
            stdout: Some(lines.join("\n")),
            stderr: Some(err),
        };
    }
    CommandOutcome::ok(lines.join("\n"))
}

pub fn hooks_update(
    target: &Path,
    scope: HooksScope,
    recall_audience_choice: Option<RecallAudienceChoice>,
) -> CommandOutcome {
    let payload = match write_package(target, "update", scope) {
        Ok(p) => p,
        Err(err) => return CommandOutcome::err(2, format!("error: {err}")),
    };
    let target_str = payload
        .get("target")
        .and_then(Value::as_str)
        .unwrap_or_default();
    let location = match scope {
        HooksScope::Project => target_str.to_string(),
        HooksScope::User => format!("{target_str} ({})", scope.as_str()),
    };
    let mut lines = vec![format!(
        "claude hooks: updated {PACKAGE_ID}@{PACKAGE_VERSION} -> {location}"
    )];
    if let Err(err) = apply_recall_audience(recall_audience_choice, &mut lines) {
        return CommandOutcome {
            exit_code: 2,
            stdout: Some(lines.join("\n")),
            stderr: Some(err),
        };
    }
    CommandOutcome::ok(lines.join("\n"))
}

fn managed_signature(group: &Map<String, Value>, handler: &Value) -> String {
    let matcher = json!([
        group.contains_key("matcher"),
        group.get("matcher").cloned().unwrap_or(Value::Null),
    ]);
    let obj = json!({
        "matcher": matcher,
        "handler": handler,
    });
    pyjson::dumps(&obj, Style::Compact)
}

pub fn status_payload(target: &Path, scope: HooksScope) -> Map<String, Value> {
    let layout = make_layout(scope, target);
    let settings_res = load_settings(&layout.settings_path);
    let sidecar = read_json_dict(&layout.sidecar_path);
    let pin = pin_from_sidecar(sidecar.as_ref());

    let mut script_digest: Option<String> = None;
    let mut script_current = true;
    if let Some(script_path) = &layout.script_path {
        if script_path.is_file() {
            script_digest = file_sha256(script_path);
            script_current =
                script_digest.as_deref() == Some(packaged_script_digest(pin.as_deref()).as_str());
        } else {
            script_current = false;
        }
    }

    let settings = match settings_res {
        Ok(s) => s,
        Err(error) => {
            let mut payload = Map::new();
            payload.insert("target".to_string(), json!(layout.root.to_string_lossy()));
            payload.insert("package_id".to_string(), json!(PACKAGE_ID));
            payload.insert("package_version".to_string(), json!(PACKAGE_VERSION));
            payload.insert("installed".to_string(), json!(false));
            payload.insert("current".to_string(), json!(false));
            payload.insert("managed_events".to_string(), json!([]));
            payload.insert("missing_events".to_string(), json!(MANAGED_EVENTS));
            payload.insert("error".to_string(), json!(error));
            payload.insert("duplicate_handler_count".to_string(), json!(0));
            payload.insert("scope_widened".to_string(), json!(false));
            if layout.scope == HooksScope::User {
                payload.insert("scope".to_string(), json!(layout.scope.as_str()));
                if let Some(sp) = &layout.script_path {
                    payload.insert("script_path".to_string(), json!(sp.to_string_lossy()));
                }
                payload.insert("script_installed".to_string(), json!(false));
                payload.insert("script_current".to_string(), json!(false));
            }
            return payload;
        }
    };

    let hooks = settings
        .get("hooks")
        .and_then(Value::as_object)
        .cloned()
        .unwrap_or_default();
    let mut present: HashSet<String> = HashSet::new();
    let mut current_events: HashSet<String> = HashSet::new();
    let mut foreign_count: usize = 0;
    let mut legacy_count: usize = 0;
    let mut legacy_events: HashSet<String> = HashSet::new();
    let mut duplicate_count: usize = 0;
    let expected = expected_groups(&layout);

    for (event, groups_val) in &hooks {
        let mut managed_signatures: Vec<String> = Vec::new();
        if let Some(groups) = groups_val.as_array() {
            for group in groups {
                let Some(group_obj) = group.as_object() else {
                    continue;
                };
                let Some(handlers) = group_obj.get("hooks").and_then(Value::as_array) else {
                    continue;
                };
                for handler in handlers {
                    if is_managed_for_layout(handler, &layout, Some(event.as_str())) {
                        if handler.is_object() {
                            managed_signatures.push(managed_signature(group_obj, handler));
                        }
                    } else if is_legacy_handler(handler) {
                        legacy_count += 1;
                        legacy_events.insert(event.clone());
                    } else {
                        foreign_count += 1;
                    }
                }
            }
        }
        let unique: HashSet<&str> = managed_signatures.iter().map(String::as_str).collect();
        duplicate_count += managed_signatures.len() - unique.len();

        if MANAGED_EVENTS.contains(&event.as_str()) && !managed_signatures.is_empty() {
            present.insert(event.clone());
            let mut expected_signatures: Vec<String> = Vec::new();
            if let Some(exp_groups) = expected.get(event.as_str()) {
                for g in exp_groups {
                    if let Some(g_obj) = g.as_object() {
                        if let Some(hs) = g_obj.get("hooks").and_then(Value::as_array) {
                            for h in hs {
                                expected_signatures.push(managed_signature(g_obj, h));
                            }
                        }
                    }
                }
            }
            let mut actual_sorted = managed_signatures;
            actual_sorted.sort();
            expected_signatures.sort();
            if actual_sorted == expected_signatures {
                current_events.insert(event.clone());
            }
        }
    }

    let current_sidecar = sidecar.as_ref().is_some_and(|sc| {
        sc.get("package_id").and_then(Value::as_str) == Some(PACKAGE_ID)
            && sc.get("package_version").and_then(Value::as_str) == Some(PACKAGE_VERSION)
            && (layout.scope == HooksScope::Project
                || sc.get("scope").and_then(Value::as_str) == Some("user"))
    });

    let ordered_present: Vec<&str> = MANAGED_EVENTS
        .iter()
        .copied()
        .filter(|e| present.contains(*e))
        .collect();
    let ordered_current: Vec<&str> = MANAGED_EVENTS
        .iter()
        .copied()
        .filter(|e| current_events.contains(*e))
        .collect();
    let missing: Vec<&str> = MANAGED_EVENTS
        .iter()
        .copied()
        .filter(|e| !present.contains(*e))
        .collect();
    let stale: Vec<&str> = ordered_present
        .iter()
        .copied()
        .filter(|e| !current_events.contains(*e))
        .collect();
    let ordered_legacy_events: Vec<&str> = MANAGED_EVENTS
        .iter()
        .copied()
        .filter(|e| legacy_events.contains(*e))
        .collect();

    let script_installed = layout.script_path.as_ref().is_none_or(|p| p.is_file());
    let installed = missing.is_empty() && sidecar.is_some() && script_installed;
    let scope_widened = project_collides_with_user_settings(&layout);
    let current = missing.is_empty()
        && stale.is_empty()
        && current_sidecar
        && script_current
        && script_installed
        && duplicate_count == 0
        && !scope_widened;

    let mut result = Map::new();
    result.insert("target".to_string(), json!(layout.root.to_string_lossy()));
    result.insert("package_id".to_string(), json!(PACKAGE_ID));
    result.insert("package_version".to_string(), json!(PACKAGE_VERSION));
    result.insert("installed".to_string(), json!(installed));
    result.insert("current".to_string(), json!(current));
    result.insert("managed_events".to_string(), json!(ordered_present));
    result.insert("current_events".to_string(), json!(ordered_current));
    result.insert("missing_events".to_string(), json!(missing));
    result.insert("stale_events".to_string(), json!(stale));
    result.insert("foreign_handler_count".to_string(), json!(foreign_count));
    result.insert("legacy_handler_count".to_string(), json!(legacy_count));
    result.insert("legacy_events".to_string(), json!(ordered_legacy_events));
    result.insert(
        "duplicate_handler_count".to_string(),
        json!(duplicate_count),
    );
    result.insert("scope_widened".to_string(), json!(scope_widened));
    result.insert(
        "sidecar".to_string(),
        sidecar.map(Value::Object).unwrap_or(Value::Null),
    );
    result.insert("error".to_string(), Value::Null);

    if layout.scope == HooksScope::Project {
        let mode = resolve_work_mode(&layout.root);
        if mode != "strict" {
            result.insert("work_mode".to_string(), json!(mode));
        }
    }
    if layout.scope == HooksScope::User {
        result.insert("scope".to_string(), json!(layout.scope.as_str()));
        if let Some(p) = &pin {
            result.insert("pinned_target".to_string(), json!(p.to_string_lossy()));
        }
    }
    if let Some(script_path) = &layout.script_path {
        result.insert(
            "script_path".to_string(),
            json!(script_path.to_string_lossy()),
        );
        result.insert("script_installed".to_string(), json!(script_installed));
        result.insert("script_current".to_string(), json!(script_current));
        if let Some(digest) = script_digest {
            result.insert("script_digest".to_string(), json!(digest));
        }
    }
    result
}

fn str_list(payload: &Map<String, Value>, key: &str) -> Vec<String> {
    payload
        .get(key)
        .and_then(Value::as_array)
        .map(|arr| {
            arr.iter()
                .filter_map(Value::as_str)
                .map(ToOwned::to_owned)
                .collect()
        })
        .unwrap_or_default()
}

pub fn hooks_status(target: &Path, scope: HooksScope, json_output: bool) -> CommandOutcome {
    let payload = status_payload(target, scope);
    let has_error = payload
        .get("error")
        .and_then(Value::as_str)
        .is_some_and(|s| !s.is_empty());
    let exit_code = if has_error { 2 } else { 0 };
    if json_output {
        return CommandOutcome {
            exit_code,
            stdout: Some(pyjson::dumps(&Value::Object(payload), Style::Default)),
            stderr: None,
        };
    }

    let is_current = payload
        .get("current")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let is_installed = payload
        .get("installed")
        .and_then(Value::as_bool)
        .unwrap_or(false);
    let state = if is_current {
        "current"
    } else if is_installed {
        "installed"
    } else {
        "not installed"
    };
    let mut lines = vec![format!("claude hooks: {state}")];
    if scope == HooksScope::User {
        if let Some(sc) = payload.get("scope").and_then(Value::as_str) {
            lines.push(format!("scope: {sc}"));
        }
    }
    let target_str = payload
        .get("target")
        .and_then(Value::as_str)
        .unwrap_or_default();
    lines.push(format!("target: {target_str}"));
    let managed = str_list(&payload, "managed_events");
    lines.push(format!(
        "events: {}",
        if managed.is_empty() {
            "(none)".to_string()
        } else {
            managed.join(", ")
        }
    ));
    let missing = str_list(&payload, "missing_events");
    if !missing.is_empty() {
        lines.push(format!("missing: {}", missing.join(", ")));
    }
    let stale = str_list(&payload, "stale_events");
    if !stale.is_empty() {
        lines.push(format!("stale: {}", stale.join(", ")));
    }
    if let Some(script_path) = payload.get("script_path").and_then(Value::as_str) {
        let script_current = payload
            .get("script_current")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let script_installed = payload
            .get("script_installed")
            .and_then(Value::as_bool)
            .unwrap_or(false);
        let script_state = if script_current {
            "current"
        } else if script_installed {
            "installed"
        } else {
            "missing"
        };
        lines.push(format!("script: {script_state} ({script_path})"));
    }
    let foreign = payload
        .get("foreign_handler_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    let legacy = payload
        .get("legacy_handler_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    lines.push(format!("foreign_handlers: {foreign}"));
    lines.push(format!("legacy_handlers: {legacy}"));
    let dup = payload
        .get("duplicate_handler_count")
        .and_then(Value::as_u64)
        .unwrap_or(0);
    if dup > 0 {
        lines.push(format!("duplicate_handlers: {dup}"));
    }
    if payload
        .get("scope_widened")
        .and_then(Value::as_bool)
        .unwrap_or(false)
    {
        lines.push(
            "warning: project settings path is Claude Code user settings; use --scope user"
                .to_string(),
        );
    }
    if let Some(pinned) = payload.get("pinned_target").and_then(Value::as_str) {
        lines.push(format!("pinned_target: {pinned}"));
    }
    if let Some(error) = payload.get("error").and_then(Value::as_str) {
        lines.push(format!("error: {error}"));
    }
    CommandOutcome {
        exit_code,
        stdout: Some(lines.join("\n")),
        stderr: None,
    }
}

const CODEX_RECONCILE_ERROR: &str =
    "unable to reconcile Codex observe hooks; check .codex/hooks.json";

fn codex_cleaned_document(
    text: &str,
    resolved: &Path,
) -> Result<Option<Map<String, Value>>, String> {
    let doc: Value = serde_json::from_str(text).map_err(|_| CODEX_RECONCILE_ERROR.to_string())?;
    let Some(doc_obj) = doc.as_object() else {
        return Err(CODEX_RECONCILE_ERROR.to_string());
    };
    let Some(hooks_obj) = doc_obj.get("hooks").and_then(Value::as_object) else {
        if doc_obj.contains_key("hooks") {
            return Err(CODEX_RECONCILE_ERROR.to_string());
        }
        return Ok(None);
    };
    for groups in hooks_obj.values() {
        let Some(arr) = groups.as_array() else {
            return Err(CODEX_RECONCILE_ERROR.to_string());
        };
        if arr.iter().any(|entry| !entry.is_object()) {
            return Err(CODEX_RECONCILE_ERROR.to_string());
        }
    }

    let pinned_cmd = format!(
        "{CODEX_HOOK_COMMAND} --target {}",
        shlex_quote(&resolved.to_string_lossy())
    );
    let owned_pinned = json!({"type": "command", "command": pinned_cmd, "async": true});
    let owned_legacy = json!({"type": "command", "command": CODEX_HOOK_COMMAND, "async": true});

    let mut updated_doc = doc_obj.clone();
    let mut updated_hooks = hooks_obj.clone();
    for event in ["PostToolUse", "Stop", "UserPromptSubmit"] {
        let Some(existing) = updated_hooks.get(event).and_then(Value::as_array) else {
            continue;
        };
        let mut cleaned = Vec::new();
        for entry in existing {
            let Some(entry_obj) = entry.as_object() else {
                cleaned.push(entry.clone());
                continue;
            };
            let Some(handlers) = entry_obj.get("hooks").and_then(Value::as_array) else {
                cleaned.push(entry.clone());
                continue;
            };
            let remaining: Vec<Value> = handlers
                .iter()
                .filter(|h| *h != &owned_pinned && *h != &owned_legacy)
                .cloned()
                .collect();
            if remaining.len() == handlers.len() {
                cleaned.push(entry.clone());
            } else if !remaining.is_empty() {
                let mut next = entry_obj.clone();
                next.insert("hooks".to_string(), Value::Array(remaining));
                cleaned.push(Value::Object(next));
            }
        }
        updated_hooks.insert(event.to_string(), Value::Array(cleaned));
    }
    updated_doc.insert("hooks".to_string(), Value::Object(updated_hooks));
    if updated_doc != *doc_obj {
        Ok(Some(updated_doc))
    } else {
        Ok(None)
    }
}

/// Remove Brigade-owned Codex observe hooks from `<target>/.codex/hooks.json` if present.
///
/// Mirrors `src/brigade/codex_observe_hooks.py:remove_codex_observe_hooks`. On Unix the
/// directory and file are opened through held no-follow descriptors, the read is bounded
/// to 1 MiB, and the replacement is published atomically through the held directory.
#[cfg(unix)]
pub fn remove_codex_observe_hooks(target: &Path) -> Option<String> {
    use crate::hooks::unix_io::{
        O_CLOEXEC, O_NOFOLLOW, O_NONBLOCK, O_RDONLY, open_child, open_directory_nofollow,
        replace_file_atomic,
    };
    use std::io::Read;
    use std::os::unix::fs::PermissionsExt;

    let resolved = resolved_path(target).unwrap_or_else(|| expand_user(target));
    let codex_dir = match open_directory_nofollow(&resolved.join(".codex")) {
        Ok(dir) => dir,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return None,
        Err(_) => return Some(CODEX_RECONCILE_ERROR.to_string()),
    };
    let mut file = match open_child(
        &codex_dir,
        "hooks.json",
        O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC,
        0,
    ) {
        Ok(file) => file,
        Err(err) if err.kind() == io::ErrorKind::NotFound => return None,
        Err(_) => return Some(CODEX_RECONCILE_ERROR.to_string()),
    };
    let meta = match file.metadata() {
        Ok(meta) => meta,
        Err(_) => return Some(CODEX_RECONCILE_ERROR.to_string()),
    };
    if !meta.is_file() || meta.len() > 1_048_576 {
        return Some(CODEX_RECONCILE_ERROR.to_string());
    }
    let mut bytes = Vec::new();
    if std::io::Read::take(&mut file, 1_048_577)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() > 1_048_576
    {
        return Some(CODEX_RECONCILE_ERROR.to_string());
    }
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => return Some(CODEX_RECONCILE_ERROR.to_string()),
    };
    let updated = match codex_cleaned_document(&text, &resolved) {
        Ok(Some(updated)) => updated,
        Ok(None) => return None,
        Err(_) => return Some(CODEX_RECONCILE_ERROR.to_string()),
    };
    let rendered = format!(
        "{}\n",
        pyjson::dumps(&Value::Object(updated), Style::Indent2)
    );
    let mode = meta.permissions().mode() & 0o777;
    if replace_file_atomic(&codex_dir, "hooks.json", rendered.as_bytes(), mode).is_err() {
        return Some(CODEX_RECONCILE_ERROR.to_string());
    }
    None
}

/// Non-Unix fallback preserving the pathname reconciliation behavior.
#[cfg(not(unix))]
pub fn remove_codex_observe_hooks(target: &Path) -> Option<String> {
    use std::io::Read;

    let resolved = resolved_path(target).unwrap_or_else(|| expand_user(target));
    let codex_dir = resolved.join(".codex");
    let hooks_path = codex_dir.join("hooks.json");
    let meta = match fs::symlink_metadata(&hooks_path) {
        Ok(m) => m,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return None,
        Err(_) => return Some(CODEX_RECONCILE_ERROR.to_string()),
    };
    if meta.file_type().is_symlink() || !meta.is_file() || meta.len() > 1_048_576 {
        return Some(CODEX_RECONCILE_ERROR.to_string());
    }
    if fs::symlink_metadata(&codex_dir)
        .map(|m| m.file_type().is_symlink())
        .unwrap_or(true)
    {
        return Some(CODEX_RECONCILE_ERROR.to_string());
    }
    let mut file = match fs::File::open(&hooks_path) {
        Ok(file) => file,
        Err(_) => return Some(CODEX_RECONCILE_ERROR.to_string()),
    };
    let opened = match file.metadata() {
        Ok(meta) if meta.is_file() && meta.len() <= 1_048_576 => meta,
        _ => return Some(CODEX_RECONCILE_ERROR.to_string()),
    };
    let _ = opened;
    let mut bytes = Vec::new();
    if std::io::Read::take(&mut file, 1_048_577)
        .read_to_end(&mut bytes)
        .is_err()
        || bytes.len() > 1_048_576
    {
        return Some(CODEX_RECONCILE_ERROR.to_string());
    }
    drop(file);
    let text = match String::from_utf8(bytes) {
        Ok(text) => text,
        Err(_) => return Some(CODEX_RECONCILE_ERROR.to_string()),
    };
    let updated = match codex_cleaned_document(&text, &resolved) {
        Ok(Some(updated)) => updated,
        Ok(None) => return None,
        Err(_) => return Some(CODEX_RECONCILE_ERROR.to_string()),
    };
    if write_json_atomic(&hooks_path, &updated).is_err() {
        return Some(CODEX_RECONCILE_ERROR.to_string());
    }
    None
}

pub fn hooks_uninstall(target: &Path, scope: HooksScope) -> CommandOutcome {
    let codex_error = if scope == HooksScope::Project {
        remove_codex_observe_hooks(target)
    } else {
        None
    };

    let layout = make_layout(scope, target);
    let settings = match load_settings(&layout.settings_path) {
        Ok(s) => s,
        Err(err) => {
            let mut stderr_lines = Vec::new();
            if let Some(ce) = codex_error {
                stderr_lines.push(format!("error: {ce}"));
            }
            stderr_lines.push(format!("error: {err}"));
            return CommandOutcome::err(2, stderr_lines.join("\n"));
        }
    };

    let cleaned = remove_settings(&settings, &layout);
    if layout.settings_path.exists() || !cleaned.is_empty() {
        if let Err(err) = write_json_atomic(&layout.settings_path, &cleaned) {
            let mut stderr_lines = Vec::new();
            if let Some(ce) = codex_error {
                stderr_lines.push(format!("error: {ce}"));
            }
            stderr_lines.push(format!("error: unable to write Claude settings: {err}"));
            return CommandOutcome::err(2, stderr_lines.join("\n"));
        }
    }

    if let Some(script_path) = &layout.script_path {
        if script_path.is_file() {
            let sidecar = read_json_dict(&layout.sidecar_path).unwrap_or_default();
            let recorded = sidecar.get("script_digest").and_then(Value::as_str);
            let should_remove = match recorded {
                None => true,
                Some(expected_digest) => {
                    file_sha256(script_path).as_deref() == Some(expected_digest)
                }
            };
            if should_remove {
                let _ = fs::remove_file(script_path);
            }
        }
    }

    let _ = fs::remove_file(&layout.sidecar_path);
    let location = match scope {
        HooksScope::Project => layout.root.to_string_lossy().into_owned(),
        HooksScope::User => format!("{} ({})", layout.root.display(), scope.as_str()),
    };
    let stdout = format!("claude hooks: uninstalled {PACKAGE_ID} -> {location}");
    match codex_error {
        Some(ce) => CommandOutcome {
            exit_code: 2,
            stdout: Some(stdout),
            stderr: Some(format!("error: {ce}")),
        },
        None => CommandOutcome::ok(stdout),
    }
}
