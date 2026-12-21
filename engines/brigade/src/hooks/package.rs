//! Managed Claude hook package specification and identity helpers.
//!
//! Mirrors `src/brigade/claude_hooks/package.py`.

use std::collections::BTreeMap;
use std::ffi::OsStr;
use std::path::Path;

use brigade_verify_engine::sha256_hex;
use brigade_work::json::shlex_quote;
use serde_json::{Map, Value, json};

use crate::hooks::paths::resolved_path;

pub const PACKAGE_ID: &str = "brigade-claude-work-loop";
pub const PACKAGE_VERSION: &str = "1.5.0";
pub const PACKAGE_REF: &str = "brigade-claude-work-loop@1.5.0";
pub const COMMAND_PREFIX: &str = "brigade work hook-run";
pub const DIRECT_ENTRY_COMMAND: &str = "brigade-hook";

pub const MANAGED_EVENTS: [&str; 9] = [
    "SessionStart",
    "PostModelSwitch",
    "UserPromptSubmit",
    "PreToolUse",
    "PostToolUse",
    "PostToolUseFailure",
    "PreCompact",
    "Stop",
    "SessionEnd",
];

pub const LEGACY_SCRIPT_NAME: &str = "brigade-work-loop.py";
pub const MANAGED_MARKER_KEY: &str = "_brigade";
pub const HOOK_SCRIPT_NAME: &str = "brigade-claude-work-loop.sh";
pub const SESSION_START_TIMEOUT_SECONDS: u64 = 20;
pub const DEFAULT_HOOK_TIMEOUT_SECONDS: u64 = 15;

pub fn is_managed_event(event: &str) -> bool {
    MANAGED_EVENTS.contains(&event)
}

/// True when `marker` matches `<PACKAGE_ID>@<non-empty-version>`.
pub fn is_valid_package_marker(marker: &str) -> bool {
    marker
        .strip_prefix(PACKAGE_ID)
        .and_then(|rest| rest.strip_prefix('@'))
        .is_some_and(|version| !version.is_empty())
}

pub fn managed_command(event: &str) -> String {
    format!("{COMMAND_PREFIX} --event {event} --package {PACKAGE_REF}")
}

pub fn managed_handler(event: &str) -> Value {
    let timeout = if event == "SessionStart" {
        SESSION_START_TIMEOUT_SECONDS
    } else {
        DEFAULT_HOOK_TIMEOUT_SECONDS
    };
    json!({
        "type": "command",
        "command": managed_command(event),
        "timeout": timeout,
    })
}

fn build_group(handler: Value, matcher: Option<&str>) -> Value {
    let mut map = Map::new();
    map.insert("hooks".to_string(), Value::Array(vec![handler]));
    if let Some(m) = matcher {
        map.insert("matcher".to_string(), Value::String(m.to_string()));
    }
    Value::Object(map)
}

pub fn managed_groups() -> BTreeMap<&'static str, Vec<Value>> {
    let mut groups = BTreeMap::new();
    groups.insert(
        "SessionStart",
        vec![build_group(managed_handler("SessionStart"), None)],
    );
    groups.insert(
        "PostModelSwitch",
        vec![build_group(managed_handler("PostModelSwitch"), None)],
    );
    groups.insert(
        "UserPromptSubmit",
        vec![build_group(managed_handler("UserPromptSubmit"), None)],
    );
    groups.insert(
        "PreToolUse",
        vec![
            build_group(managed_handler("PreToolUse"), Some("Bash")),
            build_group(
                managed_handler("PreToolUse"),
                Some("Edit|Write|NotebookEdit"),
            ),
        ],
    );
    groups.insert(
        "PostToolUse",
        vec![build_group(
            managed_handler("PostToolUse"),
            Some("Bash|Read|Edit|Write|NotebookEdit|Skill"),
        )],
    );
    groups.insert(
        "PostToolUseFailure",
        vec![build_group(
            managed_handler("PostToolUseFailure"),
            Some("Bash"),
        )],
    );
    groups.insert(
        "PreCompact",
        vec![build_group(managed_handler("PreCompact"), None)],
    );
    groups.insert("Stop", vec![build_group(managed_handler("Stop"), None)]);
    groups.insert(
        "SessionEnd",
        vec![build_group(managed_handler("SessionEnd"), None)],
    );
    groups
}

/// Return the user-scope POSIX sh hook script, byte-identical to Python `hook_script_text`.
pub fn hook_script_text(pin: Option<&Path>) -> String {
    let pin_flag = match pin {
        Some(p) => format!(" --target {}", shlex_quote(&p.to_string_lossy())),
        None => String::new(),
    };
    let args = format!("--event \"$event\" --package \"{PACKAGE_REF}\"");
    let lines = [
        "#!/usr/bin/env sh".to_string(),
        format!("# Brigade-managed Claude Code work-loop hook ({PACKAGE_REF})."),
        "# Installed by `brigade work hooks install --scope user`; do not edit.".to_string(),
        "set -eu".to_string(),
        "event=\"\"".to_string(),
        "while [ \"$#\" -gt 0 ]; do".to_string(),
        "  case \"$1\" in".to_string(),
        "    --event)".to_string(),
        "      event=\"$2\"".to_string(),
        "      shift 2".to_string(),
        "      ;;".to_string(),
        "    *)".to_string(),
        "      shift".to_string(),
        "      ;;".to_string(),
        "  esac".to_string(),
        "done".to_string(),
        "if [ -z \"$event\" ]; then".to_string(),
        "  exit 0".to_string(),
        "fi".to_string(),
        "cli=\"$(command -v brigade 2>/dev/null || true)\"".to_string(),
        "status=0".to_string(),
        format!("if [ -n \"$cli\" ] && [ -x \"${{cli%/*}}/{DIRECT_ENTRY_COMMAND}\" ]; then"),
        format!("  \"${{cli%/*}}/{DIRECT_ENTRY_COMMAND}\" {args}{pin_flag} || status=$?"),
        "else".to_string(),
        format!("  {COMMAND_PREFIX} {args}{pin_flag} || status=$?"),
        "fi".to_string(),
        "if [ \"$status\" -ne 0 ]; then".to_string(),
        "  echo \"brigade hook: $event handler exited with status $status; failing open\" >&2"
            .to_string(),
        "  exit 1".to_string(),
        "fi".to_string(),
    ];
    format!("{}\n", lines.join("\n"))
}

pub fn packaged_script_digest(pin: Option<&Path>) -> String {
    sha256_hex(hook_script_text(pin).as_bytes())
}

pub fn managed_user_command(event: &str, script_path: &Path) -> String {
    format!(
        "{} --event {event}",
        shlex_quote(&script_path.to_string_lossy())
    )
}

pub fn managed_user_handler(event: &str, script_path: &Path) -> Value {
    let timeout = if event == "SessionStart" {
        SESSION_START_TIMEOUT_SECONDS
    } else {
        DEFAULT_HOOK_TIMEOUT_SECONDS
    };
    json!({
        "type": "command",
        "command": managed_user_command(event, script_path),
        "timeout": timeout,
        MANAGED_MARKER_KEY: PACKAGE_REF,
    })
}

pub fn managed_user_groups(script_path: &Path) -> BTreeMap<&'static str, Vec<Value>> {
    let mut groups = BTreeMap::new();
    groups.insert(
        "SessionStart",
        vec![build_group(
            managed_user_handler("SessionStart", script_path),
            None,
        )],
    );
    groups.insert(
        "PostModelSwitch",
        vec![build_group(
            managed_user_handler("PostModelSwitch", script_path),
            None,
        )],
    );
    groups.insert(
        "UserPromptSubmit",
        vec![build_group(
            managed_user_handler("UserPromptSubmit", script_path),
            None,
        )],
    );
    groups.insert(
        "PreToolUse",
        vec![
            build_group(
                managed_user_handler("PreToolUse", script_path),
                Some("Bash"),
            ),
            build_group(
                managed_user_handler("PreToolUse", script_path),
                Some("Edit|Write|NotebookEdit"),
            ),
        ],
    );
    groups.insert(
        "PostToolUse",
        vec![build_group(
            managed_user_handler("PostToolUse", script_path),
            Some("Bash|Read|Edit|Write|NotebookEdit|Skill"),
        )],
    );
    groups.insert(
        "PostToolUseFailure",
        vec![build_group(
            managed_user_handler("PostToolUseFailure", script_path),
            Some("Bash"),
        )],
    );
    groups.insert(
        "PreCompact",
        vec![build_group(
            managed_user_handler("PreCompact", script_path),
            None,
        )],
    );
    groups.insert(
        "Stop",
        vec![build_group(managed_user_handler("Stop", script_path), None)],
    );
    groups.insert(
        "SessionEnd",
        vec![build_group(
            managed_user_handler("SessionEnd", script_path),
            None,
        )],
    );
    groups
}

/// POSIX shell word splitting matching Python's `shlex.split(s, comments=False, posix=True)`.
pub fn shlex_split(input: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut in_token = false;
    let mut quote: Option<char> = None;
    let mut chars = input.chars().peekable();

    while let Some(ch) = chars.next() {
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    current.push(ch);
                }
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                } else if ch == '\\' {
                    match chars.peek().copied() {
                        Some('"') | Some('\\') => {
                            current.push(chars.next().unwrap());
                        }
                        Some(_) => {
                            current.push('\\');
                        }
                        None => return None,
                    }
                } else {
                    current.push(ch);
                }
            }
            Some(_) => unreachable!(),
            None => match ch {
                ' ' | '\t' | '\r' | '\n' => {
                    if in_token {
                        tokens.push(std::mem::take(&mut current));
                        in_token = false;
                    }
                }
                '\'' | '"' => {
                    quote = Some(ch);
                    in_token = true;
                }
                '\\' => {
                    let escaped = chars.next()?;
                    current.push(escaped);
                    in_token = true;
                }
                _ => {
                    current.push(ch);
                    in_token = true;
                }
            },
        }
    }

    if quote.is_some() {
        return None;
    }
    if in_token {
        tokens.push(current);
    }
    Some(tokens)
}

fn command_tokens(value: &Value) -> Option<Vec<String>> {
    let obj = value.as_object()?;
    if obj.get("type").and_then(Value::as_str) != Some("command") {
        return None;
    }
    let command = obj.get("command").and_then(Value::as_str)?;
    shlex_split(command)
}

pub fn is_managed_user_handler(value: &Value, script_path: &Path, event: Option<&str>) -> bool {
    let Some(obj) = value.as_object() else {
        return false;
    };
    let Some(marker) = obj.get(MANAGED_MARKER_KEY).and_then(Value::as_str) else {
        return false;
    };
    if !is_valid_package_marker(marker) {
        return false;
    }
    let Some(tokens) = command_tokens(value) else {
        return false;
    };
    let script = script_path.to_string_lossy();
    let script_resolved = resolved_path(script_path);
    let mut index = 0usize;
    if let Some(first) = tokens.first() {
        let first_matches_resolved =
            script_resolved.is_some() && resolved_path(Path::new(first)) == script_resolved;
        if first_matches_resolved || first == script.as_ref() {
            index = 1;
        }
    }
    let parsed_event =
        if index < tokens.len() && tokens[index] == "--event" && index + 1 < tokens.len() {
            Some(tokens[index + 1].as_str())
        } else {
            None
        };
    parsed_event.is_some_and(|ev| is_managed_event(ev) && event.is_none_or(|e| e == ev))
}

pub fn is_managed_handler(value: &Value, event: Option<&str>) -> bool {
    let Some(tokens) = command_tokens(value) else {
        return false;
    };
    if tokens.len() < 7 {
        return false;
    }
    let parsed_event = tokens[4].as_str();
    let exe_is_brigade = Path::new(&tokens[0]).file_name() == Some(OsStr::new("brigade"));
    if !(exe_is_brigade
        && tokens[1] == "work"
        && tokens[2] == "hook-run"
        && tokens[3] == "--event"
        && is_managed_event(parsed_event)
        && event.is_none_or(|e| e == parsed_event))
    {
        return false;
    }
    let mut package: Option<&str> = None;
    let mut index = 5usize;
    while index < tokens.len() {
        let flag = tokens[index].as_str();
        if (flag == "--package" || flag == "--target") && index + 1 < tokens.len() {
            if flag == "--package" {
                package = Some(tokens[index + 1].as_str());
            }
            index += 2;
            continue;
        }
        return false;
    }
    package.is_some_and(is_valid_package_marker)
}

fn is_python_interpreter(token: &str) -> bool {
    let Some(name) = Path::new(token).file_name().and_then(OsStr::to_str) else {
        return false;
    };
    if name == "python" || name == "python3" {
        return true;
    }
    name.strip_prefix("python3.")
        .is_some_and(|rest| !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit()))
}

pub fn is_legacy_handler(value: &Value) -> bool {
    let Some(tokens) = command_tokens(value) else {
        return false;
    };
    let Some(first) = tokens.first() else {
        return false;
    };
    if Path::new(first).file_name() == Some(OsStr::new(LEGACY_SCRIPT_NAME)) {
        return true;
    }
    if !is_python_interpreter(first) {
        return false;
    }
    for token in &tokens[1..] {
        if !token.starts_with('-') {
            return Path::new(token).file_name() == Some(OsStr::new(LEGACY_SCRIPT_NAME));
        }
    }
    false
}
