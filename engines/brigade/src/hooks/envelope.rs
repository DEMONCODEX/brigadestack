//! Versioned Claude hook output envelopes, bounded stdin parsing, and private hook logging.
//!
//! Mirrors the stdout schema, canonical compact JSON serialization, 1 MiB stdin
//! cap, anti-truncation injection rendering, and bounded `hook.log` contract of
//! `src/brigade/claude_hooks/envelope.py` and `runtime.py`.

#[cfg(not(unix))]
use std::fs;
use std::io::Read;
use std::path::Path;
#[cfg(not(unix))]
use std::path::PathBuf;

use brigade_memory::pyjson::{self, Style};
use brigade_verify_engine::sha256_hex;
use brigade_work::clock::Timestamp;
use serde_json::{Map, Value, json};

use crate::hooks::paths::{operator_home, resolved_path};
#[cfg(unix)]
use crate::hooks::unix_io::AnchoredDir;

pub const MAX_HOOK_STDIN_BYTES: usize = 1_048_576;
pub const MAX_HOOK_STDIN_STRING_CHARS: usize = 262_144;
pub const MAX_HOOK_STDIN_COLLECTION_ITEMS: usize = 4_096;
pub const MAX_HOOK_STDIN_NESTING_DEPTH: usize = 32;

pub const DEFAULT_MAX_CHARS: usize = 8_000;
pub const DEFAULT_MAX_ITEMS: usize = 32;
pub const MAX_INJECTION_FILES: usize = 64;
pub const MAX_LOG_BYTES: usize = 256_000;

pub const LOG_NAME: &str = "hook.log";
pub const DOCTOR_POINTER: &str =
    "Brigade hook degraded; run `brigade doctor --target .` for details.";
pub const LATCH_POINTER: &str = "Brigade work-loop hook disabled for this session after repeated timeouts. It will stay off until the session restarts.";

const HOOKS_ROOT_COMPONENTS: &[&str] = &[".brigade", "work", "claude-hooks"];
const INJECTIONS_COMPONENTS: &[&str] = &[".brigade", "work", "claude-hooks", "injections"];

/// Schema-valid empty envelope (`{}`) for every managed Claude hook event.
pub fn empty_envelope(_event: &str) -> Value {
    json!({})
}

/// One-line doctor pointer emitted when a hook degrades and fails open.
pub fn degraded_envelope(event: &str) -> Value {
    json!({
        "hookSpecificOutput": {
            "hookEventName": event,
            "additionalContext": DOCTOR_POINTER,
        }
    })
}

/// Integrity refusal matching Python `anchored_io.integrity_envelope`.
pub fn integrity_envelope(event: &str, stop_hook_active: bool) -> Value {
    let reason = "Brigade session state integrity check failed. Restore the session directory and run brigade doctor.";
    if event == "Stop" && !stop_hook_active {
        return json!({
            "decision": "block",
            "reason": reason,
        });
    }
    if event == "PreToolUse" {
        return json!({
            "hookSpecificOutput": {
                "hookEventName": event,
                "permissionDecision": "deny",
                "permissionDecisionReason": reason,
            }
        });
    }
    json!({
        "continue": false,
        "stopReason": reason,
    })
}

/// One-shot notice emitted when the session timeout circuit breaker is latched.
#[allow(dead_code)]
pub fn latched_envelope(event: &str) -> Value {
    json!({
        "hookSpecificOutput": {
            "hookEventName": event,
            "additionalContext": LATCH_POINTER,
        }
    })
}

/// Stop-gate block envelope matching Python `{"decision":"block","reason":...}`.
pub fn block_envelope(reason: &str) -> Value {
    json!({
        "decision": "block",
        "reason": reason,
    })
}

/// Additional-context envelope for a managed Claude hook event.
pub fn additional_context_value(event: &str, text: &str) -> Value {
    json!({
        "hookSpecificOutput": {
            "hookEventName": event,
            "additionalContext": text,
        }
    })
}

/// Canonical compact JSON line matching Python `json.dumps(..., separators=(",", ":"), sort_keys=True)`.
///
/// The CLI runner emits `CommandOutcome.stdout` with `println!`, so no trailing
/// newline is added here.
pub fn serialize_envelope(payload: &Value) -> String {
    pyjson::dumps(payload, Style::Compact)
}

/// Lowercase `value`, collapse runs outside `[a-z0-9._-]` to `-`, trim `-`, or return `fallback`.
pub fn slugify(value: &str, fallback: &str) -> String {
    let lower = value.trim().to_ascii_lowercase();
    let mut out = String::with_capacity(lower.len());
    let mut in_dash = false;
    for ch in lower.chars() {
        if ch.is_ascii_lowercase() || ch.is_ascii_digit() || matches!(ch, '.' | '_' | '-') {
            out.push(ch);
            in_dash = false;
        } else if !in_dash {
            out.push('-');
            in_dash = true;
        }
    }
    let trimmed = out.trim_matches('-');
    if trimmed.is_empty() {
        fallback.to_string()
    } else {
        trimmed.to_string()
    }
}

/// 16-char sha256 fingerprint of a JSON value's canonical compact rendering (`localio.stable_hash`).
pub fn stable_hash_json(value: &Value) -> String {
    let rendered = pyjson::dumps(value, Style::Compact);
    sha256_hex(rendered.as_bytes())[..16].to_string()
}

/// 16-char sha256 fingerprint of a string as canonical JSON (`localio.stable_hash(s)`).
pub fn stable_hash_str(value: &str) -> String {
    stable_hash_json(&Value::String(value.to_string()))
}

/// Read at most `MAX_HOOK_STDIN_BYTES` from `reader`, rejecting any overflow without buffering it.
pub fn read_bounded_stdin<R: Read>(reader: &mut R) -> Result<Vec<u8>, String> {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let remaining = MAX_HOOK_STDIN_BYTES.saturating_sub(buf.len());
        let want = chunk.len().min(remaining + 1);
        let n = reader
            .read(&mut chunk[..want])
            .map_err(|err| format!("hook stdin read failed: {err}"))?;
        if n == 0 {
            break;
        }
        if buf.len().saturating_add(n) > MAX_HOOK_STDIN_BYTES {
            return Err(format!("hook stdin exceeds {MAX_HOOK_STDIN_BYTES} bytes"));
        }
        buf.extend_from_slice(&chunk[..n]);
    }
    Ok(buf)
}

fn enforce_stdin_shape(value: &Value, depth: usize) -> Result<(), String> {
    if depth > MAX_HOOK_STDIN_NESTING_DEPTH {
        return Err(format!(
            "hook stdin nesting exceeds {MAX_HOOK_STDIN_NESTING_DEPTH}"
        ));
    }
    match value {
        Value::String(text) => {
            if text.chars().count() > MAX_HOOK_STDIN_STRING_CHARS {
                return Err(format!(
                    "hook stdin string exceeds {MAX_HOOK_STDIN_STRING_CHARS} characters"
                ));
            }
        }
        Value::Array(items) => {
            if items.len() > MAX_HOOK_STDIN_COLLECTION_ITEMS {
                return Err(format!(
                    "hook stdin array exceeds {MAX_HOOK_STDIN_COLLECTION_ITEMS} items"
                ));
            }
            for item in items {
                enforce_stdin_shape(item, depth + 1)?;
            }
        }
        Value::Object(map) => {
            if map.len() > MAX_HOOK_STDIN_COLLECTION_ITEMS {
                return Err(format!(
                    "hook stdin object exceeds {MAX_HOOK_STDIN_COLLECTION_ITEMS} items"
                ));
            }
            for (key, item) in map {
                if key.chars().count() > MAX_HOOK_STDIN_STRING_CHARS {
                    return Err("hook stdin object key is invalid".to_string());
                }
                enforce_stdin_shape(item, depth + 1)?;
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) => {}
    }
    Ok(())
}

/// Decode bounded hook stdin bytes into a JSON object, rejecting trailing data and oversized shapes.
pub fn parse_hook_stdin(raw: &[u8]) -> Result<Map<String, Value>, String> {
    if raw.len() > MAX_HOOK_STDIN_BYTES {
        return Err(format!("hook stdin exceeds {MAX_HOOK_STDIN_BYTES} bytes"));
    }
    let text =
        std::str::from_utf8(raw).map_err(|err| format!("hook stdin is not valid UTF-8: {err}"))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Ok(Map::new());
    }
    let parsed: Value =
        serde_json::from_str(trimmed).map_err(|err| format!("malformed hook stdin: {err}"))?;
    enforce_stdin_shape(&parsed, 0)?;
    match parsed {
        Value::Object(map) => Ok(map),
        _ => Err("hook stdin must be a JSON object".to_string()),
    }
}

/// Replace the operator home prefix in diagnostics so logs stay shareable.
pub fn redact_paths(text: &str) -> String {
    let Some(home) = operator_home() else {
        return text.to_string();
    };
    let mut out = text.to_string();
    if let Some(resolved) = resolved_path(&home) {
        let resolved_str = resolved.to_string_lossy();
        if !resolved_str.is_empty() {
            out = out.replace(resolved_str.as_ref(), "~");
        }
    }
    let home_str = home.to_string_lossy();
    if !home_str.is_empty() {
        out = out.replace(home_str.as_ref(), "~");
    }
    out
}

/// Append one redacted diagnostic line to `<target>/.brigade/work/claude-hooks/hook.log`.
///
/// Uses held no-follow I/O on Unix so symlinked state directories or log files are refused.
pub fn append_log(target: &Path, message: &str) {
    let line = format!(
        "{} {}\n",
        Timestamp::now().isoformat(),
        redact_paths(message.trim_end())
    );
    #[cfg(unix)]
    {
        if let Ok(dir) = AnchoredDir::ensure_chain(target, HOOKS_ROOT_COMPONENTS, Some(0o700)) {
            let _ = dir.append_bounded_log(LOG_NAME, line.as_bytes(), MAX_LOG_BYTES, 0o600);
        }
    }
    #[cfg(not(unix))]
    {
        use crate::hooks::state::non_unix_io;
        if let Ok(Some(root)) =
            non_unix_io::open_or_create_contained_dir(target, HOOKS_ROOT_COMPONENTS, true)
        {
            if let Ok(path) = non_unix_io::contained_leaf(&root, LOG_NAME) {
                let line_bytes = if line.len() > MAX_LOG_BYTES {
                    let mut cut: String = line
                        .chars()
                        .take_while({
                            let mut used = 0usize;
                            move |ch| {
                                let next = used + ch.len_utf8();
                                if next >= MAX_LOG_BYTES {
                                    false
                                } else {
                                    used = next;
                                    true
                                }
                            }
                        })
                        .collect();
                    cut.push('\n');
                    cut.into_bytes()
                } else {
                    line.into_bytes()
                };
                let keep_existing = MAX_LOG_BYTES.saturating_sub(line_bytes.len());
                let old =
                    non_unix_read_tail(&path, keep_existing.saturating_add(1)).unwrap_or_default();
                let old_slice = if old.len() > keep_existing {
                    &old[old.len() - keep_existing..]
                } else {
                    &old[..]
                };
                let old_trimmed = if old.len() > keep_existing {
                    match old_slice.iter().position(|&b| b == b'\n') {
                        Some(pos) => &old_slice[pos + 1..],
                        None => old_slice,
                    }
                } else {
                    old_slice
                };
                let mut combined = old_trimmed.to_vec();
                combined.extend_from_slice(&line_bytes);
                if combined.len() > MAX_LOG_BYTES {
                    combined.drain(..combined.len() - MAX_LOG_BYTES);
                }
                let _ = non_unix_io::write_atomic_contained(&root, LOG_NAME, &combined);
            }
        }
    }
}

#[cfg(not(unix))]
fn non_unix_read_tail(path: &Path, max_bytes: usize) -> std::io::Result<Vec<u8>> {
    use std::io::{Seek, SeekFrom};
    let meta = fs::symlink_metadata(path)?;
    if meta.file_type().is_symlink() || !meta.is_file() {
        return Ok(Vec::new());
    }
    let mut file = fs::File::open(path)?;
    let opened = file.metadata()?;
    if !opened.is_file() {
        return Ok(Vec::new());
    }
    let len = opened.len();
    let want = (max_bytes as u64).min(len);
    if want < len {
        file.seek(SeekFrom::End(-(want as i64)))?;
    }
    let mut out = Vec::new();
    Read::take(&mut file, want).read_to_end(&mut out)?;
    Ok(out)
}

fn anti_truncation_line(rel_path: &str) -> String {
    format!(
        "[Brigade] If this context appears truncated, read the full copy before continuing: cat {rel_path}"
    )
}

fn elision_banner(dropped: usize, total: usize, cap: &str, rel_path: &str) -> String {
    format!("[Brigade] Elided {dropped} of {total} records ({cap} cap); full copy: cat {rel_path}")
}

fn oversized_stub(code_points: usize, rel_path: &str) -> String {
    format!(
        "[Brigade] Record exceeds injection budget ({code_points} code points); full copy: cat {rel_path}"
    )
}

fn injection_filename(session_id: &str, event: &str) -> String {
    let slug: String = slugify(session_id, "session").chars().take(48).collect();
    let suffix = &stable_hash_str(session_id)[..8];
    let event_slug = slugify(event, "event");
    format!("{slug}-{suffix}-{event_slug}.txt")
}

fn cleanup_stale_injections(target: &Path) {
    #[cfg(unix)]
    {
        let Ok(Some(dir)) = AnchoredDir::open_chain(target, INJECTIONS_COMPONENTS) else {
            return;
        };
        let Ok(names) = dir.child_names(4_096) else {
            return;
        };
        let mut entries = Vec::new();
        for raw in names {
            let name = raw.to_string_lossy().into_owned();
            if !name.ends_with(".txt") {
                continue;
            }
            if let Ok(Some(mtime)) = dir.candidate_mtime(&name) {
                entries.push((mtime, name));
            }
        }
        entries.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, stale) in entries.into_iter().skip(MAX_INJECTION_FILES) {
            let _ = dir.unlink_file(&stale);
        }
    }
    #[cfg(not(unix))]
    {
        use crate::hooks::state::non_unix_io;
        let Ok(Some(root)) =
            non_unix_io::open_or_create_contained_dir(target, INJECTIONS_COMPONENTS, false)
        else {
            return;
        };
        let Ok(rd) = fs::read_dir(&root) else {
            return;
        };
        let mut entries: Vec<(std::time::SystemTime, PathBuf)> = rd
            .filter_map(Result::ok)
            .map(|e| e.path())
            .filter(|p| p.extension().and_then(|s| s.to_str()) == Some("txt"))
            .filter_map(|p| {
                let meta = fs::symlink_metadata(&p).ok()?;
                if meta.file_type().is_symlink() || !meta.is_file() {
                    return None;
                }
                meta.modified().ok().map(|m| (m, p))
            })
            .collect();
        entries.sort_by_key(|a| std::cmp::Reverse(a.0));
        for (_, stale) in entries.into_iter().skip(MAX_INJECTION_FILES) {
            let _ = fs::remove_file(stale);
        }
    }
}

fn persist_injection_text(
    target: &Path,
    filename: &str,
    full_text: &str,
) -> Result<String, String> {
    let payload = if full_text.is_empty() || full_text.ends_with('\n') {
        full_text.to_string()
    } else {
        format!("{full_text}\n")
    };
    #[cfg(unix)]
    {
        let dir = AnchoredDir::ensure_chain(target, INJECTIONS_COMPONENTS, Some(0o700))?;
        dir.write_file_atomic(filename, payload.as_bytes(), 0o600)?;
    }
    #[cfg(not(unix))]
    {
        use crate::hooks::state::non_unix_io;
        let root = non_unix_io::open_or_create_contained_dir(target, INJECTIONS_COMPONENTS, true)?
            .ok_or_else(|| "injections dir unavailable".to_string())?;
        non_unix_io::write_atomic_contained(&root, filename, payload.as_bytes())
            .map_err(|err| format!("write injection failed: {err}"))?;
    }
    cleanup_stale_injections(target);
    Ok(format!(".brigade/work/claude-hooks/injections/{filename}"))
}

fn select_records<'a>(
    candidates: &'a [String],
    preamble_chars: usize,
    reserved_extra: usize,
    max_chars: usize,
) -> (Vec<&'a str>, Option<&'static str>) {
    let overhead = preamble_chars + usize::from(preamble_chars > 0) + reserved_extra;
    let mut budget = max_chars.saturating_sub(overhead);
    let mut chosen: Vec<&'a str> = Vec::new();
    let mut fired = None;
    for record in candidates {
        let len = record.chars().count();
        let extra = if chosen.is_empty() { len } else { len + 1 };
        if chosen.is_empty() && len > budget {
            return (Vec::new(), Some("oversized"));
        }
        if extra > budget {
            fired = Some("chars");
            break;
        }
        chosen.push(record.as_str());
        budget -= extra;
    }
    (chosen, fired)
}

fn env_positive(name: &str, default: usize) -> usize {
    match std::env::var(name) {
        Ok(raw) => {
            let trimmed = raw.trim();
            if trimmed.is_empty() {
                return default;
            }
            match trimmed.parse::<i64>() {
                Ok(value) => usize::try_from(value)
                    .ok()
                    .filter(|&v| v > 0)
                    .unwrap_or(default),
                _ => default,
            }
        }
        Err(_) => default,
    }
}

fn resolve_caps() -> (usize, usize) {
    (
        env_positive("BRIGADE_HOOK_MAX_CHARS", DEFAULT_MAX_CHARS).max(1),
        env_positive("BRIGADE_HOOK_MAX_ITEMS", DEFAULT_MAX_ITEMS).max(1),
    )
}

fn oversized_body(preamble: &str, record: &str, rel_path: &str, max_chars: usize) -> String {
    let stub = oversized_stub(record.chars().count(), rel_path);
    let body = format!("{preamble}\n{stub}");
    if body.chars().count() > max_chars {
        let mut out: String = body.chars().take(max_chars.saturating_sub(1)).collect();
        out.push('…');
        out
    } else {
        body
    }
}

/// Render bounded whole-record `additionalContext` for a hook event.
///
/// When `target` is `Some`, persists the full copy privately under
/// `.brigade/work/claude-hooks/injections/` and prefixes the anti-truncation
/// pointer matching Python `envelope.additional_context_envelope`. When `target`
/// is `None` (unwired repo init hints), emits bounded text without creating
/// `.brigade/` inside the unwired directory.
pub fn render_additional_context(
    event: &str,
    records: &[String],
    target: Option<&Path>,
    session_id: &str,
) -> Result<Value, String> {
    let normalized: Vec<String> = records.iter().filter(|r| !r.is_empty()).cloned().collect();
    if let Some(target) = target {
        let filename = injection_filename(session_id, event);
        let full_text = normalized.join("\n");
        let rel = persist_injection_text(target, &filename, &full_text)?;
        let preamble = anti_truncation_line(&rel);
        let preamble_chars = preamble.chars().count();
        let (max_chars, max_items) = resolve_caps();

        if normalized.is_empty() {
            return Ok(additional_context_value(event, &preamble));
        }

        let total = normalized.len();
        let item_limited = &normalized[..total.min(max_items)];
        let item_dropped = total.saturating_sub(item_limited.len());

        let (mut selected, first_cap) = select_records(item_limited, preamble_chars, 0, max_chars);
        if first_cap == Some("oversized") {
            return Ok(additional_context_value(
                event,
                &oversized_body(&preamble, &normalized[0], &rel, max_chars),
            ));
        }

        if item_dropped == 0 && first_cap.is_none() {
            let mut parts = vec![preamble];
            parts.extend(selected.into_iter().map(str::to_string));
            return Ok(additional_context_value(event, &parts.join("\n")));
        }

        let mut fired = if item_dropped > 0 && selected.len() == item_limited.len() {
            "items"
        } else {
            "chars"
        };
        for _ in 0..5 {
            let dropped = total.saturating_sub(selected.len());
            let banner = elision_banner(dropped, total, fired, &rel);
            let mut parts = vec![preamble.clone(), banner.clone()];
            parts.extend(selected.iter().map(|s| (*s).to_string()));
            let body = parts.join("\n");
            if body.chars().count() <= max_chars {
                return Ok(additional_context_value(event, &body));
            }
            let (next_selected, again) = select_records(
                item_limited,
                preamble_chars,
                banner.chars().count() + 1,
                max_chars,
            );
            if next_selected.is_empty() || again == Some("oversized") {
                break;
            }
            selected = next_selected;
            fired = if item_dropped > 0 && selected.len() == item_limited.len() {
                "items"
            } else {
                "chars"
            };
        }
        Ok(additional_context_value(
            event,
            &oversized_body(&preamble, &normalized[0], &rel, max_chars),
        ))
    } else {
        let (max_chars, _) = resolve_caps();
        let mut joined = normalized.join("\n");
        if joined.chars().count() > max_chars {
            joined = joined.chars().take(max_chars.saturating_sub(1)).collect();
            joined.push('…');
        }
        Ok(additional_context_value(event, &joined))
    }
}
