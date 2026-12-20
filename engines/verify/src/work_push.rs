//! Push-gate policy authority: bounded receipt scanning, required-check
//! identity and wrapper/env-prefix matching, planned-command confirmation,
//! and pre-push verdict evaluation.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::fs::{self, File};
use std::io::Read;
use std::path::{Path, PathBuf};
use std::time::{Duration, Instant};

use serde::{Deserialize, Serialize};
use serde_json::{Map, Value};

use crate::work_gate::{
    GatePolicy, NO_DECLARATION_COMMAND, PolicyMode, ReceiptCommand, ReceiptView, UtcTimestamp,
    WorkBaseResolver, committed_policy, evaluate_receipt, is_timeout_error, json_array_with_spaces,
    parse_iso_datetime, parse_run_name_second, plan_guidance, required_check_verdict, shell_quote,
    shlex_split, tests_passed,
};
use crate::work_plan::{Git, planner_env};

pub const DEFAULT_BUDGET_MS: u64 = 2_000;
pub const INPUT_BYTES: usize = 256 * 1024;
pub const RECEIPT_LIMIT: usize = 128;
const RECEIPT_BYTES: usize = 4 * 1024 * 1024;
const LEGACY_RECEIPT_BYTES: usize = 32 * 1024 * 1024;
const LEGACY_SCAN_BYTES: usize = 128 * 1024 * 1024;
const LEGACY_JSON_ITEMS: usize = 1024 * 1024;
const LEGACY_READ_CHUNK: usize = 1024 * 1024;
const TIMEOUT_MESSAGE: &str = "The push check reached its two-second time limit.";
const MASKED_PASS: &str = "newer_required_failure";
const UNCONFIRMED_PLAN: &str = "planned_command_unconfirmed";
const AMBIGUOUS_INVOCATION: &str = "required_check_invocation";
const OLDER_PLAN_BASE: &str = "older_plan_base";
const DIFFERENT_PLAN_BASE: &str = "different_plan_base";
const PLAN_COMMANDS: usize = 64;
const PLAN_CHARS: usize = 16 * 1024;
const PLAN_TOKENS: usize = 1024;
const WRAPPER_DEPTH: usize = 8;

const UNFINISHED_STATUSES: &[&str] = &["running", "busy", "canceled"];
const READ_ONLY_OPTIONS: &[&str] = &["--version", "--help", "-h", "--collect-only", "--co"];
const SCRIPT_SUFFIXES: &[&str] = &["py", "sh", "bash", "rb", "js", "pl", "exe", "bat", "cmd"];
const WINDOWS_EXECUTABLE_SUFFIXES: &[&str] = &[".exe", ".bat", ".cmd"];
const INTERPRETERS: &[&str] = &["node", "ruby", "perl", "php"];
const SHELL_LAUNCHERS: &[&str] = &["bash", "sh", "dash", "zsh", "ksh", "fish"];
const PYTHON_VALUE_OPTIONS: &[&str] = &["-W", "-X", "--check-hash-based-pycs"];

const OPAQUE_LAUNCHERS: &[&str] = &[
    // SCANNER_HIGH_RISK_COMMANDS
    "bash",
    "busybox",
    "cmd",
    "dash",
    "fish",
    "ksh",
    "powershell",
    "pwsh",
    "rsync",
    "scp",
    "sh",
    "ssh",
    "zsh",
    // _POLICY_LAUNCHERS
    "chroot",
    "chrt",
    "doas",
    "env",
    "flock",
    "ionice",
    "nice",
    "nohup",
    "npx",
    "nsenter",
    "runuser",
    "script",
    "setsid",
    "stdbuf",
    "sudo",
    "taskset",
    "time",
    "timeout",
    "unshare",
    "uvx",
    "xargs",
    // _POLICY_LAUNCHER_SUBCOMMANDS keys
    "conda",
    "direnv",
    "hatch",
    "mise",
    "npm",
    "pdm",
    "pipx",
    "pnpm",
    "poetry",
    "uv",
    "yarn",
    // Extra opaque launchers
    "eval",
    "just",
    "make",
    "tox",
];

fn wrapper_flags(launcher: &str) -> Option<&'static [&'static str]> {
    match launcher {
        "env" => Some(&["-", "-i", "--ignore-environment", "-v", "--debug"]),
        "command" => Some(&["-p"]),
        "nice" => Some(&[]),
        "nohup" => Some(&[]),
        "time" => Some(&[
            "-p",
            "--portability",
            "-a",
            "--append",
            "-v",
            "--verbose",
            "-q",
            "--quiet",
        ]),
        "timeout" => Some(&["--foreground", "--preserve-status", "-v", "--verbose"]),
        "stdbuf" => Some(&[]),
        _ => None,
    }
}

fn wrapper_values(launcher: &str) -> &'static [&'static str] {
    match launcher {
        "env" => &["-u", "--unset"],
        "nice" => &["-n", "--adjustment"],
        "time" => &["-f", "--format", "-o", "--output"],
        "timeout" => &["-k", "--kill-after", "-s", "--signal"],
        "stdbuf" => &["-i", "--input", "-o", "--output", "-e", "--error"],
        _ => &[],
    }
}

fn launcher_subcommands(launcher: &str) -> &'static [&'static str] {
    match launcher {
        "conda" | "hatch" | "pdm" | "pipx" | "poetry" | "uv" => &["run"],
        "direnv" => &["exec"],
        "mise" => &["exec", "x"],
        "npm" => &["exec", "x", "run"],
        "pnpm" | "yarn" => &["dlx", "exec"],
        _ => &[],
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PushUpdate {
    #[serde(rename = "ref")]
    pub ref_name: String,
    pub tip: String,
}

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct PushCheckRequest {
    pub target: PathBuf,
    #[serde(default)]
    pub updates: Vec<PushUpdate>,
    #[serde(default)]
    pub stdin_text: Option<String>,
    #[serde(default)]
    pub ref_name: Option<String>,
    #[serde(default)]
    pub details: bool,
    #[serde(default)]
    pub timeout_ms: Option<u64>,
    #[serde(default)]
    pub archive_path: Option<PathBuf>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushRefDetails {
    pub tip: Option<String>,
    pub tree: Option<String>,
    pub reason_code: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushRefResult {
    #[serde(rename = "ref")]
    pub ref_name: Option<String>,
    pub status: String,
    pub reason: Option<String>,
    pub remedy: Option<String>,
    #[serde(flatten, skip_serializing_if = "Option::is_none")]
    pub details: Option<PushRefDetails>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushCheckReport {
    pub refs: Vec<PushRefResult>,
    pub exit_code: i32,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub input_error: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub diagnostics: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InventoryRun {
    pub name: String,
    /// Exact UTC start time split into integer seconds and nanoseconds so
    /// pruning sorts without f64 precision loss.
    pub started_secs: i64,
    pub started_nanos: u32,
    pub running: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InventoryStray {
    pub name: String,
    pub message: String,
    pub remedy: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct PushInventoryReport {
    pub ok: bool,
    pub runs: Vec<InventoryRun>,
    pub stray: Vec<InventoryStray>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub remedy: Option<String>,
}

#[derive(Debug, Clone)]
struct Indeterminate {
    message: String,
    reason_code: Option<String>,
    remedy: Option<String>,
}

impl Indeterminate {
    fn new(message: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            reason_code: None,
            remedy: None,
        }
    }

    fn with_code(message: impl Into<String>, code: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            reason_code: Some(code.into()),
            remedy: None,
        }
    }

    fn with_remedy(message: impl Into<String>, remedy: impl Into<String>) -> Self {
        Self {
            message: message.into(),
            reason_code: None,
            remedy: Some(remedy.into()),
        }
    }

    fn with_code_and_remedy(
        message: impl Into<String>,
        code: impl Into<String>,
        remedy: impl Into<String>,
    ) -> Self {
        Self {
            message: message.into(),
            reason_code: Some(code.into()),
            remedy: Some(remedy.into()),
        }
    }
}

#[derive(Debug, Clone)]
struct Verdict {
    status: String,
    reason: Option<String>,
    remedy: Option<String>,
    reason_code: Option<String>,
    tree: Option<String>,
}

impl Verdict {
    fn new(status: impl Into<String>) -> Self {
        Self {
            status: status.into(),
            reason: None,
            remedy: None,
            reason_code: None,
            tree: None,
        }
    }

    fn to_result(
        &self,
        ref_name: Option<String>,
        details: bool,
        tip: Option<String>,
        fallback_tree: Option<String>,
    ) -> PushRefResult {
        PushRefResult {
            ref_name,
            status: self.status.clone(),
            reason: self.reason.clone(),
            remedy: self.remedy.clone(),
            details: details.then(|| PushRefDetails {
                tip,
                tree: self.tree.clone().or(fallback_tree),
                reason_code: self.reason_code.clone(),
            }),
        }
    }
}

/// Sanitize a string the same way as `push_gate_display.terminal_text`.
pub(crate) fn terminal_text(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        if is_python_printable(ch) {
            out.push(ch);
        } else {
            match ch {
                '\t' => out.push_str("\\t"),
                '\n' => out.push_str("\\n"),
                '\r' => out.push_str("\\r"),
                c if (c as u32) < 0x100 => out.push_str(&format!("\\x{:02x}", c as u32)),
                c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
                c => out.push_str(&format!("\\U{:08x}", c as u32)),
            }
        }
    }
    out
}

fn is_python_printable(ch: char) -> bool {
    if ch == ' ' {
        return true;
    }
    if ch.is_control() {
        return false;
    }
    // Python's str.isprintable() escapes UnicodeOther (Cc, Cf, Cs, Co, Cn) and
    // non-space separators (Zl, Zp, Zs). Rust's is_control covers Cc and
    // is_whitespace covers the separators; also reject Cf and private-use Co.
    let code = ch as u32;
    let format_char = matches!(
        code,
        0x00AD
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x180E
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0xFEFF
            | 0xFFF9..=0xFFFB
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
    );
    let private_use = matches!(code, 0xE000..=0xF8FF | 0xF0000..=0xFFFFD | 0x100000..=0x10FFFD);
    !(ch.is_whitespace() || format_char || private_use)
}

/// Render a copyable Bash argument, matching `push_gate_display.shell_arg`.
pub(crate) fn shell_arg(value: &str) -> String {
    if value == terminal_text(value) {
        return shell_quote(value);
    }
    let mut escaped = String::from("$'");
    for byte in value.as_bytes() {
        if (32..=126).contains(byte) && *byte != b'\'' && *byte != b'\\' {
            escaped.push(*byte as char);
        } else {
            escaped.push_str(&format!("\\x{byte:02x}"));
        }
    }
    escaped.push('\'');
    escaped
}

fn py_repr(value: &str) -> String {
    let use_double = value.contains('\'') && !value.contains('"');
    let quote = if use_double { '"' } else { '\'' };
    let mut out = String::with_capacity(value.len() + 2);
    out.push(quote);
    for ch in value.chars() {
        match ch {
            '\\' => out.push_str("\\\\"),
            '\'' if !use_double => out.push_str("\\'"),
            '"' if use_double => out.push_str("\\\""),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if is_python_printable(c) => out.push(c),
            c if (c as u32) < 0x100 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push(quote);
    out
}

fn move_out_command(path: &Path) -> String {
    let posix = path.to_string_lossy().replace('\\', "/");
    format!("mv -- {} \"$(mktemp -d)\"", shell_arg(&posix))
}

fn check_remaining(deadline: Option<Instant>) -> Result<(), Indeterminate> {
    if let Some(d) = deadline {
        if Instant::now() >= d {
            return Err(Indeterminate::with_code(TIMEOUT_MESSAGE, "check_timeout"));
        }
    }
    Ok(())
}

pub fn is_valid_oid(value: &str) -> bool {
    (value.len() == 40 || value.len() == 64)
        && value
            .as_bytes()
            .iter()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// Parse Git pre-push stdin lines into branch updates, matching `verify_push_input.branch_updates`.
pub fn parse_branch_updates(data: &str) -> Result<Vec<PushUpdate>, String> {
    if data.len() > INPUT_BYTES {
        return Err("Pre-push input exceeds the size limit.".into());
    }
    let mut updates = Vec::new();
    for line in data.lines() {
        let line = line.strip_suffix('\r').unwrap_or(line);
        let fields: Vec<&str> = line.split_whitespace().collect();
        if fields.len() != 4 {
            return Err("Expected four fields per pre-push line.".into());
        }
        let local = fields[1];
        let remote_ref = fields[2];
        let remote = fields[3];
        if !(is_valid_oid(local) && is_valid_oid(remote) && local.len() == remote.len()) {
            return Err("Expected full Git object IDs in pre-push input.".into());
        }
        if remote_ref.starts_with("refs/heads/")
            && local != remote
            && local.bytes().any(|b| b != b'0')
        {
            updates.push(PushUpdate {
                ref_name: remote_ref.to_string(),
                tip: local.to_string(),
            });
        }
    }
    Ok(updates)
}

fn is_env_name(name: &str) -> bool {
    let mut chars = name.chars();
    let Some(first) = chars.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == '_')
        && chars.all(|c| c.is_ascii_alphanumeric() || c == '_')
}

fn is_env_assignment(arg: &str) -> bool {
    let Some((name, _)) = arg.split_once('=') else {
        return false;
    };
    is_env_name(name)
}

fn is_python_launcher(name: &str) -> bool {
    if name == "py" {
        return true;
    }
    let Some(rest) = name.strip_prefix("python") else {
        return false;
    };
    rest.bytes().all(|b| b.is_ascii_digit() || b == b'.')
}

fn is_shell_command(arg: &str) -> bool {
    let Some(rest) = arg.strip_prefix('-') else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_alphabetic()) && rest.contains('c')
}

fn is_duration(arg: &str) -> bool {
    let s = arg
        .strip_suffix(|c| matches!(c, 's' | 'm' | 'h' | 'd'))
        .unwrap_or(arg);
    if s.is_empty() {
        return false;
    }
    if let Some((int_part, frac_part)) = s.split_once('.') {
        if int_part.is_empty() {
            !frac_part.is_empty() && frac_part.bytes().all(|b| b.is_ascii_digit())
        } else {
            int_part.bytes().all(|b| b.is_ascii_digit())
                && frac_part.bytes().all(|b| b.is_ascii_digit())
        }
    } else {
        s.bytes().all(|b| b.is_ascii_digit())
    }
}

fn is_nice_numeric_flag(arg: &str) -> bool {
    let Some(rest) = arg.strip_prefix('-') else {
        return false;
    };
    !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
}

fn first_script_word(source: &str) -> Option<String> {
    let mut s = source.trim_start();
    if let Some(after) = s.strip_prefix("exec") {
        if after.starts_with(char::is_whitespace) {
            s = after.trim_start();
        }
    }
    if s.is_empty() {
        return None;
    }
    if let Some(rest) = s.strip_prefix('"') {
        let end = rest.find('"')?;
        return (end > 0).then(|| rest[..end].to_string());
    }
    if let Some(rest) = s.strip_prefix('\'') {
        let end = rest.find('\'')?;
        return (end > 0).then(|| rest[..end].to_string());
    }
    let end = s
        .find(|c: char| c.is_whitespace() || matches!(c, ';' | '&' | '|'))
        .unwrap_or(s.len());
    (end > 0).then(|| s[..end].to_string())
}

fn script_suffix(name: &str) -> (&str, bool) {
    if let Some((stem, suffix)) = name.rsplit_once('.') {
        let lower = suffix.to_ascii_lowercase();
        if SCRIPT_SUFFIXES.contains(&lower.as_str()) {
            return (stem, true);
        }
    }
    (name, false)
}

fn runner_alias(program: &str) -> String {
    let (prefix, name) = match program.rfind('/') {
        Some(idx) => (&program[..=idx], &program[idx + 1..]),
        None => ("", program),
    };
    if let Some(rest) = name.strip_prefix("py.test") {
        if rest.is_empty() || matches!(rest, ".exe" | ".cmd" | ".bat") {
            return format!("{prefix}pytest{rest}");
        }
    }
    program.to_string()
}

fn normalize_policy_executable_windows(argv0: &str) -> String {
    let spelling = argv0.replace('\\', "/");
    let (dir, sep, base) = match spelling.rfind('/') {
        Some(idx) => (&spelling[..idx], "/", &spelling[idx + 1..]),
        None => ("", "", spelling.as_str()),
    };
    let dir_lower = dir.to_lowercase();
    let mut base_lower = base.to_lowercase();
    if let Some((stem, suffix)) = base_lower.rsplit_once('.') {
        let dotted = format!(".{suffix}");
        if WINDOWS_EXECUTABLE_SUFFIXES.contains(&dotted.as_str()) {
            base_lower = stem.to_string();
        }
    }
    let joined = format!("{dir_lower}{sep}{base_lower}");
    joined.strip_prefix("./").unwrap_or(&joined).to_string()
}

fn program_spelling(executable: &str, windows: bool) -> String {
    if windows {
        normalize_policy_executable_windows(executable)
    } else {
        executable.to_string()
    }
}

fn basename_for(path: &str, windows: bool) -> &str {
    if windows {
        path.rsplit(['/', '\\']).next().unwrap_or(path)
    } else {
        path.rsplit('/').next().unwrap_or(path)
    }
}

fn is_generic_launcher(name: &str) -> bool {
    OPAQUE_LAUNCHERS.contains(&name)
        || wrapper_flags(name).is_some()
        || INTERPRETERS.contains(&name)
        || is_python_launcher(name)
}

fn unwrap_wrapper(argv: &[String], launcher: &str) -> Option<(Vec<String>, Vec<String>)> {
    let flags = wrapper_flags(launcher)?;
    let values = wrapper_values(launcher);
    let mut index = 1usize;
    while index < argv.len() {
        let arg = &argv[index];
        if arg == "--" {
            index += 1;
            break;
        }
        if flags.contains(&arg.as_str()) || (launcher == "nice" && is_nice_numeric_flag(arg)) {
            index += 1;
        } else if values.contains(&arg.as_str()) {
            if index + 1 >= argv.len() {
                return None;
            }
            index += 2;
        } else if (arg.starts_with("--")
            && arg
                .split_once('=')
                .is_some_and(|(flag, _)| values.contains(&flag)))
            || (arg.len() > 2 && arg.is_char_boundary(2) && values.contains(&&arg[..2]))
        {
            index += 1;
        } else if arg.starts_with('-') {
            return None;
        } else {
            break;
        }
    }
    if launcher == "timeout" {
        if index >= argv.len() || !is_duration(&argv[index]) {
            return None;
        }
        index += 1;
    }
    let env_start = index;
    if launcher == "env" {
        while index < argv.len() && is_env_assignment(&argv[index]) {
            index += 1;
        }
    } else if index < argv.len() && is_env_assignment(&argv[index]) {
        return None;
    }
    let names = argv[env_start..index]
        .iter()
        .filter_map(|arg| arg.split_once('=').map(|(k, _)| k.to_string()))
        .collect();
    let rest = if index <= argv.len() {
        argv[index..].to_vec()
    } else {
        Vec::new()
    };
    Some((rest, names))
}

fn without_assignments(argv: &[String]) -> &[String] {
    let start = argv
        .iter()
        .position(|arg| !is_env_assignment(arg))
        .unwrap_or(argv.len());
    &argv[start..]
}

fn launcher_target(launcher: &str, args: &[String]) -> String {
    if wrapper_flags(launcher).is_some() {
        let mut full = Vec::with_capacity(args.len() + 1);
        full.push(launcher.to_string());
        full.extend(args.iter().cloned());
        if let Some((unwrapped, _)) = unwrap_wrapper(&full, launcher) {
            if let Some(first) = unwrapped.first() {
                return first.clone();
            }
        }
    }
    let subcommands = launcher_subcommands(launcher);
    let python = is_python_launcher(launcher);
    let mut i = 0usize;
    while i < args.len() {
        let arg = &args[i];
        i += 1;
        if python {
            if PYTHON_VALUE_OPTIONS.contains(&arg.as_str()) {
                i += 1;
                continue;
            }
            if arg.starts_with("-c") || arg == "-" {
                return String::new();
            }
            if let Some(mod_name) = arg.strip_prefix("-m") {
                if !mod_name.is_empty() {
                    return mod_name.to_string();
                }
            }
        }
        if SHELL_LAUNCHERS.contains(&launcher) && is_shell_command(arg) {
            return String::new();
        }
        if arg == "-m" || arg == "--" {
            return args.get(i).cloned().unwrap_or_default();
        }
        if !arg.is_empty() && !arg.starts_with('-') && !is_env_assignment(arg) {
            if subcommands.contains(&arg.as_str()) {
                continue;
            }
            return arg.clone();
        }
    }
    String::new()
}

fn is_mention_boundary_char(ch: char) -> bool {
    ch.is_alphanumeric() || ch == '_' || ch == '.' || ch == '-'
}

fn arg_mentions_term(arg: &str, term: &str, windows: bool) -> bool {
    let haystack = if windows {
        arg.to_lowercase()
    } else {
        arg.to_string()
    };
    let needle = if windows {
        term.to_lowercase()
    } else {
        term.to_string()
    };
    if needle.is_empty() {
        return false;
    }
    let mut search_from = 0usize;
    while let Some(rel) = haystack[search_from..].find(&needle) {
        let start = search_from + rel;
        let end = start + needle.len();
        let before_ok = haystack[..start]
            .chars()
            .next_back()
            .is_none_or(|c| !is_mention_boundary_char(c));
        if before_ok {
            let after = &haystack[end..];
            let after_ok = after
                .chars()
                .next()
                .is_none_or(|c| !is_mention_boundary_char(c));
            if after_ok {
                return true;
            }
            if let Some(after_dot) = after.strip_prefix('.') {
                for suffix in SCRIPT_SUFFIXES {
                    if let Some(tail) = after_dot.strip_prefix(suffix) {
                        if tail
                            .chars()
                            .next()
                            .is_none_or(|c| !is_mention_boundary_char(c))
                        {
                            return true;
                        }
                    }
                }
            }
        }
        search_from = start + 1;
        while search_from < haystack.len() && !haystack.is_char_boundary(search_from) {
            search_from += 1;
        }
        if search_from >= haystack.len() {
            break;
        }
    }
    false
}

fn stem_contains_segment(stem: &str, segment: &str, windows: bool) -> bool {
    let haystack = if windows {
        stem.to_lowercase()
    } else {
        stem.to_string()
    };
    let needle = if windows {
        segment.to_lowercase()
    } else {
        segment.to_string()
    };
    if needle.is_empty() {
        return false;
    }
    let mut search_from = 0usize;
    while let Some(rel) = haystack[search_from..].find(&needle) {
        let start = search_from + rel;
        let end = start + needle.len();
        let before_ok = start == 0
            || haystack[..start]
                .chars()
                .next_back()
                .is_some_and(|c| c == '-' || c == '_');
        let after_ok = end == haystack.len()
            || haystack[end..]
                .chars()
                .next()
                .is_some_and(|c| c == '-' || c == '_');
        if before_ok && after_ok {
            return true;
        }
        search_from = start + 1;
        while search_from < haystack.len() && !haystack.is_char_boundary(search_from) {
            search_from += 1;
        }
        if search_from >= haystack.len() {
            break;
        }
    }
    false
}

fn mentions_check(launcher: &str, args: &[String], name: &str, windows: bool) -> bool {
    if name.is_empty() {
        return false;
    }
    let terms: &[&str] = if name == "pytest" {
        &["pytest", "py.test"]
    } else {
        &[name]
    };
    if args.iter().any(|arg| {
        terms
            .iter()
            .any(|term| arg_mentions_term(arg, term, windows))
    }) {
        return true;
    }
    let mut target = launcher_target(launcher, args);
    if target.is_empty() && SHELL_LAUNCHERS.contains(&launcher) {
        let source = args
            .windows(2)
            .find_map(|pair| is_shell_command(&pair[0]).then_some(pair[1].as_str()))
            .unwrap_or("");
        if let Some(first) = first_script_word(source) {
            target = first;
        }
    }
    let path = target.replace('\\', "/");
    let parts: Vec<&str> = path.split('/').collect();
    let script = parts.last().copied().unwrap_or("");
    let (stem, is_script) = script_suffix(script);
    if !is_script
        || (script.starts_with("test_")
            && parts[..parts.len().saturating_sub(1)].contains(&"tests"))
    {
        return false;
    }
    terms
        .iter()
        .any(|term| stem_contains_segment(stem, script_suffix(term).0, windows))
}

#[derive(Debug, Clone, Default)]
struct Invocation {
    variables: BTreeSet<String>,
    wrapper: String,
    spelling: String,
}

impl Invocation {
    fn include(&mut self, other: &Invocation) {
        self.variables.extend(other.variables.iter().cloned());
        if self.wrapper.is_empty() {
            self.wrapper = other.wrapper.clone();
        }
        if self.spelling.is_empty() {
            self.spelling = other.spelling.clone();
        }
    }

    fn message(&self) -> Option<String> {
        if !self.variables.is_empty() {
            let names: Vec<String> = self.variables.iter().cloned().collect();
            return Some(env_prefix_message(&names));
        }
        if !self.wrapper.is_empty() {
            let name = terminal_text(&self.wrapper);
            return Some(format!(
                "A run of the required check through {name} does not count. Run the required check again as declared."
            ));
        }
        if !self.spelling.is_empty() {
            let name = terminal_text(&self.spelling);
            return Some(format!(
                "A run of the required check under the spelling {name} does not count. Run the required check again as declared."
            ));
        }
        None
    }
}

fn env_prefix_message(names: &[String]) -> String {
    let mut shown = names
        .iter()
        .take(4)
        .map(|name| terminal_text(name))
        .collect::<Vec<_>>()
        .join(", ");
    if names.len() > 4 {
        shown.push_str(&format!(" and {} more", names.len() - 4));
    }
    format!(
        "A run with {shown} set in front of the required check does not count. \
         Run the required check again without the environment prefix."
    )
}

#[derive(Debug, Clone, PartialEq, Eq, Hash)]
enum Identity {
    Exact(Vec<String>),
    Ambiguous,
    None,
}

fn required_identity(
    argv: &[String],
    prefix: &[String],
    windows: bool,
    env_names: &[String],
    invocation: Option<&mut Invocation>,
) -> Identity {
    if prefix.is_empty() || argv.is_empty() {
        return Identity::None;
    }
    let mut args: Vec<String> = without_assignments(argv).to_vec();
    let assign_count = argv.len() - args.len();
    let mut names: Vec<String> = env_names.to_vec();
    for arg in &argv[..assign_count] {
        if let Some((k, _)) = arg.split_once('=') {
            names.push(k.to_string());
        }
    }
    let exact = argv.len() >= prefix.len() && argv[..prefix.len()] == *prefix;
    let outer_wrapper = args
        .first()
        .filter(|first| {
            let norm = program_spelling(first, windows);
            wrapper_flags(basename_for(&norm, windows)).is_some()
        })
        .cloned()
        .unwrap_or_default();

    let record_ambiguous = |inv: Option<&mut Invocation>, names: &[String], spelling: &str| {
        if let Some(inv) = inv {
            for name in names {
                if is_env_name(name) {
                    inv.variables.insert(name.clone());
                }
            }
            if inv.wrapper.is_empty() {
                inv.wrapper = outer_wrapper.clone();
            }
            if inv.spelling.is_empty() && !spelling.is_empty() {
                inv.spelling = spelling.to_string();
            }
        }
        Identity::Ambiguous
    };

    if exact {
        if argv.len() == 2 && READ_ONLY_OPTIONS.contains(&argv[1].as_str()) {
            return Identity::None;
        }
        if !outer_wrapper.is_empty() {
            let norm = program_spelling(&outer_wrapper, windows);
            if basename_for(&norm, windows) == "env" {
                if let Some((_, wrapper_names)) = unwrap_wrapper(&args, "env") {
                    names.extend(wrapper_names);
                }
            }
            return record_ambiguous(invocation, &names, "");
        }
        return if !names.is_empty() {
            record_ambiguous(invocation, &names, "")
        } else {
            Identity::Exact(argv.to_vec())
        };
    }

    if is_env_assignment(&prefix[0]) {
        return Identity::None;
    }

    let policy_program = program_spelling(&prefix[0], windows);
    let policy_basename = runner_alias(basename_for(&policy_program, windows));
    let policy_launcher = policy_basename.clone();
    let target = if is_generic_launcher(&policy_launcher) {
        launcher_target(&policy_launcher, &prefix[1..])
    } else {
        String::new()
    };
    let name = if !target.is_empty() {
        let norm_t = program_spelling(&target, windows);
        runner_alias(basename_for(&norm_t, windows))
    } else {
        policy_launcher
    };

    let mut possible_match = false;
    for depth in 0..=WRAPPER_DEPTH {
        if args.is_empty() {
            break;
        }
        let program = program_spelling(&args[0], windows);
        let launcher = basename_for(&program, windows).to_string();
        let same_program = program == policy_program;
        if same_program && args.len() == 2 && READ_ONLY_OPTIONS.contains(&args[1].as_str()) {
            return Identity::None;
        }
        if same_program && args.len() >= prefix.len() && args[1..prefix.len()] == prefix[1..] {
            let spelling = if args[0] != prefix[0] {
                args[0].as_str()
            } else {
                ""
            };
            return record_ambiguous(invocation, &names, spelling);
        }
        if !same_program && runner_alias(&launcher) == policy_basename {
            return record_ambiguous(invocation, &names, &args[0]);
        }
        if program == launcher && wrapper_flags(&launcher).is_some() && depth < WRAPPER_DEPTH {
            if let Some((unwrapped, wrapper_names)) = unwrap_wrapper(&args, &launcher) {
                if same_program && mentions_check(&launcher, &args[1..], &name, windows) {
                    possible_match = true;
                }
                args = unwrapped;
                names.extend(wrapper_names);
                continue;
            }
        }
        if same_program && target.is_empty() {
            let spelling = if args[0] != prefix[0] {
                args[0].as_str()
            } else {
                ""
            };
            return record_ambiguous(invocation, &names, spelling);
        }
        if is_generic_launcher(&launcher) && mentions_check(&launcher, &args[1..], &name, windows) {
            return record_ambiguous(invocation, &names, "");
        }
        break;
    }

    if possible_match {
        record_ambiguous(invocation, &names, "")
    } else {
        Identity::None
    }
}

fn strip_outer_quotes(token: &str) -> String {
    let bytes = token.as_bytes();
    if bytes.len() >= 2 && bytes[0] == bytes[bytes.len() - 1] && matches!(bytes[0], b'"' | b'\'') {
        token[1..token.len() - 1].to_string()
    } else {
        token.to_string()
    }
}

fn shlex_split_windows(command: &str) -> Option<Vec<String>> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let mut quote: Option<char> = None;
    for ch in command.chars() {
        if let Some(q) = quote {
            current.push(ch);
            if ch == q {
                quote = None;
            }
        } else if ch == '\'' || ch == '"' {
            quote = Some(ch);
            current.push(ch);
        } else if ch.is_whitespace() {
            if !current.is_empty() {
                tokens.push(strip_outer_quotes(&current));
                current.clear();
            }
        } else {
            current.push(ch);
        }
    }
    if quote.is_some() {
        return None;
    }
    if !current.is_empty() {
        tokens.push(strip_outer_quotes(&current));
    }
    Some(tokens)
}

fn planned_argvs(command: &str) -> HashSet<Vec<String>> {
    if command.len() > PLAN_CHARS || command.contains('\0') {
        return HashSet::new();
    }
    let mut alternatives = HashSet::new();
    let parsed_list: Vec<Option<Vec<String>>> = if cfg!(windows) {
        vec![shlex_split(command), shlex_split_windows(command)]
    } else {
        vec![shlex_split(command)]
    };
    for argv in parsed_list.into_iter().flatten() {
        if argv.len() > PLAN_TOKENS {
            return HashSet::new();
        }
        if argv.first().is_some_and(|first| !first.is_empty()) {
            alternatives.insert(argv);
        }
    }
    alternatives
}

fn required_plan_unconfirmed(
    planned: &[String],
    commands: &[PushCommand],
    identities: &[(Identity, Invocation)],
    prefix: &[String],
    deadline: Option<Instant>,
    invocation: &mut Invocation,
) -> Result<bool, Indeterminate> {
    if planned.len() > PLAN_COMMANDS {
        return Ok(true);
    }
    let windows = cfg!(windows);
    let max_len = planned.len().max(commands.len()).max(identities.len());
    for i in 0..max_len {
        check_remaining(deadline)?;
        let command = planned.get(i);
        let record = commands.get(i);
        let (recorded_identity, recorded_invocation) = identities
            .get(i)
            .map(|(id, inv)| (id.clone(), inv.clone()))
            .unwrap_or((Identity::None, Invocation::default()));
        let Some(command) = command else {
            if recorded_identity != Identity::None {
                invocation.include(&recorded_invocation);
                return Ok(true);
            }
            continue;
        };
        let possible = planned_argvs(command);
        if possible.is_empty() {
            return Ok(true);
        }
        let mut planned_invocation = Invocation::default();
        let mut planned_identities: HashSet<Identity> = HashSet::new();
        for argv in &possible {
            let id = required_identity(argv, prefix, windows, &[], Some(&mut planned_invocation));
            planned_identities.insert(id);
        }
        match &recorded_identity {
            Identity::Exact(_) => {
                if !planned_identities.contains(&recorded_identity) {
                    invocation.include(&planned_invocation);
                    return Ok(true);
                }
            }
            _ if planned_identities
                .iter()
                .any(|id| matches!(id, Identity::Exact(_))) =>
            {
                invocation.include(&recorded_invocation);
                return Ok(true);
            }
            _ if planned_identities.contains(&Identity::Ambiguous)
                || recorded_identity == Identity::Ambiguous =>
            {
                let record_argv = record.and_then(|r| r.argv.as_deref()).unwrap_or(&[]);
                let record_stripped = without_assignments(record_argv);
                if record.is_none()
                    || !possible
                        .iter()
                        .any(|argv| record_stripped == without_assignments(argv))
                {
                    invocation.include(&planned_invocation);
                    invocation.include(&recorded_invocation);
                    return Ok(true);
                }
            }
            _ => {}
        }
    }
    Ok(false)
}

struct LegacyScanner<'a> {
    bytes: &'a [u8],
    pos: usize,
    depth: usize,
    deadline: Option<Instant>,
}

impl<'a> LegacyScanner<'a> {
    // serde_json allows at most 127 nested open containers by default.
    const MAX_DEPTH: usize = 127;

    fn new(bytes: &'a [u8], deadline: Option<Instant>) -> Self {
        Self {
            bytes,
            pos: 0,
            depth: 0,
            deadline,
        }
    }

    fn check_deadline(&self) -> Result<(), ()> {
        if self.deadline.is_some_and(|d| Instant::now() >= d) {
            Err(())
        } else {
            Ok(())
        }
    }

    fn skip_ws(&mut self) {
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b' ' | b'\t' | b'\r' | b'\n' => self.pos += 1,
                _ => break,
            }
        }
    }

    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn parse_hex4(&self, start: usize) -> Result<u16, ()> {
        if start + 4 > self.bytes.len() {
            return Err(());
        }
        let mut val: u16 = 0;
        for &b in &self.bytes[start..start + 4] {
            let digit = match b {
                b'0'..=b'9' => (b - b'0') as u16,
                b'a'..=b'f' => (b - b'a' + 10) as u16,
                b'A'..=b'F' => (b - b'A' + 10) as u16,
                _ => return Err(()),
            };
            val = (val << 4) | digit;
        }
        Ok(val)
    }

    fn scan_string_bounds(&mut self) -> Result<(usize, usize, bool), ()> {
        if self.peek() != Some(b'"') {
            return Err(());
        }
        let start = self.pos;
        let bytes = self.bytes;
        let len = bytes.len();
        let mut i = start + 1;
        let mut escaped = false;
        while i < len {
            let b = bytes[i];
            if b == b'"' {
                self.pos = i + 1;
                return Ok((start, self.pos, escaped));
            }
            if b == b'\\' {
                escaped = true;
                i += 1;
                if i >= len {
                    return Err(());
                }
                match bytes[i] {
                    b'"' | b'\\' | b'/' | b'b' | b'f' | b'n' | b'r' | b't' => i += 1,
                    b'u' => {
                        let code = self.parse_hex4(i + 1)?;
                        i += 5;
                        if (0xD800..=0xDBFF).contains(&code) {
                            if i + 2 > len || bytes[i] != b'\\' || bytes[i + 1] != b'u' {
                                return Err(());
                            }
                            let low = self.parse_hex4(i + 2)?;
                            if !(0xDC00..=0xDFFF).contains(&low) {
                                return Err(());
                            }
                            i += 6;
                        } else if (0xDC00..=0xDFFF).contains(&code) {
                            return Err(());
                        }
                    }
                    _ => return Err(()),
                }
            } else if !(0x20..0x80).contains(&b) {
                // Legacy receipts are strictly ASCII; reject raw control,
                // DEL, and non-ASCII bytes (escaped non-ASCII stays valid).
                return Err(());
            } else {
                i += 1;
            }
        }
        Err(())
    }

    fn scan_key(&mut self) -> Result<(String, usize, usize), ()> {
        let (start, end, escaped) = self.scan_string_bounds()?;
        let key: String = if escaped {
            serde_json::from_slice(&self.bytes[start..end]).map_err(|_| ())?
        } else {
            std::str::from_utf8(&self.bytes[start + 1..end - 1])
                .map_err(|_| ())?
                .to_string()
        };
        Ok((key, start, end))
    }

    fn scan_number(&mut self) -> Result<(), ()> {
        let bytes = self.bytes;
        let len = bytes.len();
        let start = self.pos;
        let mut i = start;
        let mut simple_integer = true;
        if i < len && bytes[i] == b'-' {
            i += 1;
        }
        if i >= len {
            return Err(());
        }
        match bytes[i] {
            b'0' => i += 1,
            b'1'..=b'9' => {
                i += 1;
                while i < len && bytes[i].is_ascii_digit() {
                    i += 1;
                }
            }
            _ => return Err(()),
        }
        if i < len && bytes[i] == b'.' {
            simple_integer = false;
            i += 1;
            if i >= len || !bytes[i].is_ascii_digit() {
                return Err(());
            }
            while i < len && bytes[i].is_ascii_digit() {
                i += 1;
            }
        }
        if i < len && matches!(bytes[i], b'e' | b'E') {
            simple_integer = false;
            i += 1;
            if i < len && matches!(bytes[i], b'+' | b'-') {
                i += 1;
            }
            if i >= len || !bytes[i].is_ascii_digit() {
                return Err(());
            }
            while i < len && bytes[i].is_ascii_digit() {
                i += 1;
            }
        }
        // Validate everything that is not a small integer through serde_json
        // so overflowing/non-finite numbers are rejected here too, not only
        // when the surviving fields are parsed after stripping.
        if !simple_integer || i - start > 19 {
            serde_json::from_slice::<serde_json::Number>(&bytes[start..i]).map_err(|_| ())?;
        }
        self.pos = i;
        Ok(())
    }

    fn scan_value(&mut self) -> Result<bool, ()> {
        self.check_deadline()?;
        self.skip_ws();
        match self.peek().ok_or(())? {
            b'"' => {
                self.scan_string_bounds()?;
                Ok(false)
            }
            b'{' => {
                if self.depth >= Self::MAX_DEPTH {
                    return Err(());
                }
                self.depth += 1;
                self.pos += 1;
                self.skip_ws();
                let mut seen = HashSet::new();
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(true);
                }
                loop {
                    self.skip_ws();
                    let (key, _, _) = self.scan_key()?;
                    if !seen.insert(key) {
                        return Err(());
                    }
                    self.skip_ws();
                    if self.peek() != Some(b':') {
                        return Err(());
                    }
                    self.pos += 1;
                    self.scan_value()?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b'}') => {
                            self.pos += 1;
                            self.depth -= 1;
                            return Ok(true);
                        }
                        _ => return Err(()),
                    }
                }
            }
            b'[' => {
                if self.depth >= Self::MAX_DEPTH {
                    return Err(());
                }
                self.depth += 1;
                self.pos += 1;
                self.skip_ws();
                if self.peek() == Some(b']') {
                    self.pos += 1;
                    self.depth -= 1;
                    return Ok(false);
                }
                loop {
                    self.scan_value()?;
                    self.skip_ws();
                    match self.peek() {
                        Some(b',') => self.pos += 1,
                        Some(b']') => {
                            self.pos += 1;
                            self.depth -= 1;
                            return Ok(false);
                        }
                        _ => return Err(()),
                    }
                }
            }
            b't' => {
                if self.bytes[self.pos..].starts_with(b"true") {
                    self.pos += 4;
                    Ok(false)
                } else {
                    Err(())
                }
            }
            b'f' => {
                if self.bytes[self.pos..].starts_with(b"false") {
                    self.pos += 5;
                    Ok(false)
                } else {
                    Err(())
                }
            }
            b'n' => {
                if self.bytes[self.pos..].starts_with(b"null") {
                    self.pos += 4;
                    Ok(false)
                } else {
                    Err(())
                }
            }
            b'-' | b'0'..=b'9' => {
                self.scan_number()?;
                Ok(false)
            }
            _ => Err(()),
        }
    }
}

/// Validate an ASCII legacy receipt JSON document (including duplicate-key
/// rejection at every nesting level) and return the document with the top-level
/// `code_graph_delta` object removed, or `Ok(None)` if the root is not an
/// object or has no `code_graph_delta` object.
#[cfg(test)]
fn strip_legacy_code_graph_delta(raw: &[u8]) -> Result<Option<Vec<u8>>, ()> {
    strip_legacy_code_graph_delta_before(raw, None)
}

fn strip_legacy_code_graph_delta_before(
    raw: &[u8],
    deadline: Option<Instant>,
) -> Result<Option<Vec<u8>>, ()> {
    let mut scanner = LegacyScanner::new(raw, deadline);
    scanner.skip_ws();
    if scanner.peek() != Some(b'{') {
        scanner.scan_value()?;
        scanner.skip_ws();
        if scanner.pos != raw.len() {
            return Err(());
        }
        return Ok(None);
    }
    scanner.pos += 1;
    scanner.depth = 1;
    scanner.skip_ws();
    let mut out = Vec::with_capacity(4096);
    out.push(b'{');
    let mut first = true;
    let mut seen = HashSet::new();
    let mut has_graph_delta = false;
    if scanner.peek() == Some(b'}') {
        scanner.pos += 1;
    } else {
        loop {
            scanner.check_deadline()?;
            scanner.skip_ws();
            let (key, key_start, key_end) = scanner.scan_key()?;
            if !seen.insert(key.clone()) {
                return Err(());
            }
            scanner.skip_ws();
            if scanner.peek() != Some(b':') {
                return Err(());
            }
            scanner.pos += 1;
            scanner.skip_ws();
            let val_start = scanner.pos;
            let is_object = scanner.scan_value()?;
            let val_end = scanner.pos;
            if key == "code_graph_delta" {
                has_graph_delta = is_object;
            } else {
                if !first {
                    out.push(b',');
                }
                first = false;
                out.extend_from_slice(&raw[key_start..key_end]);
                out.push(b':');
                out.extend_from_slice(&raw[val_start..val_end]);
            }
            scanner.skip_ws();
            match scanner.peek() {
                Some(b',') => scanner.pos += 1,
                Some(b'}') => {
                    scanner.pos += 1;
                    break;
                }
                _ => return Err(()),
            }
        }
    }
    scanner.skip_ws();
    if scanner.pos != raw.len() {
        return Err(());
    }
    if !has_graph_delta {
        return Ok(None);
    }
    out.push(b'}');
    Ok(Some(out))
}

#[derive(Debug, Clone)]
struct PushCommand {
    argv: Option<Vec<String>>,
    /// Whether the receipt object contained an `argv` key at all (even `null`).
    /// Intake refusals are ignored only when the writer emitted no `argv` key.
    argv_present: bool,
    status: Option<String>,
    exit_code: Option<i64>,
    test_outcomes: Option<Map<String, Value>>,
    event_outcomes: Option<Map<String, Value>>,
    env: Vec<String>,
}

impl PushCommand {
    fn to_receipt_command(&self) -> ReceiptCommand {
        ReceiptCommand {
            command: None,
            argv: self.argv.clone(),
            status: self.status.clone(),
            exit_code: self.exit_code,
            env: (!self.env.is_empty()).then(|| self.env.clone()),
            test_outcomes: self.test_outcomes.clone().map(Value::Object),
            event_outcomes: self.event_outcomes.clone().map(Value::Object),
            stdout_summary: None,
            stderr_summary: None,
        }
    }
}

#[derive(Debug, Clone)]
struct PushReceipt {
    status: String,
    tree_stable: Option<bool>,
    tree_fingerprint: Option<String>,
    started_at: Option<String>,
    gating: Option<Map<String, Value>>,
    planned_commands: Option<Vec<String>>,
    inherited_test_env: Option<Map<String, Value>>,
    commands: Vec<PushCommand>,
}

impl PushReceipt {
    fn snapshot_tree(&self) -> Option<&str> {
        self.gating
            .as_ref()?
            .get("plan")?
            .as_object()?
            .get("snapshot_tree")?
            .as_str()
    }

    fn to_receipt_view(&self) -> ReceiptView {
        ReceiptView {
            run_id: None,
            status: Some(self.status.clone()),
            tree_stable: self.tree_stable,
            tree_fingerprint: self.tree_fingerprint.clone(),
            reused_from: None,
            verify_manifest_id: None,
            inherited_test_env: self.inherited_test_env.clone().map(Value::Object),
            planned_commands: self.planned_commands.clone(),
            argv_file_hashes: None,
            started_at: self.started_at.clone(),
            completed_at: None,
            harness_session: None,
            gating: self.gating.clone(),
            commands: self
                .commands
                .iter()
                .map(PushCommand::to_receipt_command)
                .collect(),
        }
    }
}

fn valid_oid_value(value: Option<&Value>) -> bool {
    match value {
        None | Some(Value::Null) => true,
        Some(Value::String(s)) => is_valid_oid(s),
        _ => false,
    }
}

fn valid_outcomes_map(value: Option<&Value>) -> bool {
    let Some(val) = value else {
        return true;
    };
    if val.is_null() {
        return true;
    }
    let Some(obj) = val.as_object() else {
        return false;
    };
    obj.iter().all(|(k, v)| {
        if k == "no_tests_ran" {
            v.is_boolean()
        } else {
            v.as_i64().is_some_and(|n| n >= 0) && !v.is_boolean()
        }
    })
}

fn parse_valid_command(value: &Value) -> Option<PushCommand> {
    let obj = value.as_object()?;
    let argv_present = obj.contains_key("argv");
    let status = match obj.get("status") {
        None | Some(Value::Null) => None,
        Some(Value::String(s)) => Some(s.clone()),
        _ => return None,
    };
    let argv = match obj.get("argv") {
        None | Some(Value::Null) => {
            if status.as_deref() != Some("rejected") {
                return None;
            }
            None
        }
        Some(Value::Array(arr)) if !arr.is_empty() => {
            let strings = arr
                .iter()
                .map(|v| v.as_str().map(str::to_string))
                .collect::<Option<Vec<String>>>()?;
            Some(strings)
        }
        _ => return None,
    };
    let env = match obj.get("env") {
        None | Some(Value::Null) => Vec::new(),
        Some(Value::Array(arr)) => arr
            .iter()
            .map(|v| v.as_str().map(str::to_string))
            .collect::<Option<Vec<String>>>()?,
        _ => return None,
    };
    if !valid_outcomes_map(obj.get("test_outcomes")) {
        return None;
    }
    if !valid_outcomes_map(obj.get("event_outcomes")) {
        return None;
    }
    let test_outcomes = obj.get("test_outcomes").and_then(Value::as_object).cloned();
    let event_outcomes = obj
        .get("event_outcomes")
        .and_then(Value::as_object)
        .cloned();
    let exit_code = obj.get("exit_code").and_then(Value::as_i64);
    Some(PushCommand {
        argv,
        argv_present,
        status,
        exit_code,
        test_outcomes,
        event_outcomes,
        env,
    })
}

fn parse_valid_receipt(value: &Value) -> Option<PushReceipt> {
    let obj = value.as_object()?;
    let status = obj.get("status")?.as_str()?.to_string();
    let raw_commands = obj.get("commands")?.as_array()?;
    if !obj.contains_key("tree_fingerprint") {
        return None;
    }
    if !valid_oid_value(obj.get("tree_fingerprint")) {
        return None;
    }
    let tree_fingerprint = obj
        .get("tree_fingerprint")
        .and_then(Value::as_str)
        .map(str::to_string);
    let planned_commands = if let Some(planned_val) = obj.get("planned_commands") {
        let arr = planned_val.as_array()?;
        if arr.is_empty() {
            return None;
        }
        let strings = arr
            .iter()
            .map(|v| {
                let s = v.as_str()?;
                (!s.trim().is_empty()).then(|| s.to_string())
            })
            .collect::<Option<Vec<String>>>()?;
        Some(strings)
    } else {
        None
    };
    let inherited_test_env = match obj.get("inherited_test_env") {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => Some(m.clone()),
        _ => return None,
    };
    let gating = match obj.get("gating") {
        None | Some(Value::Null) => None,
        Some(Value::Object(m)) => {
            if let Some(plan_val) = m.get("plan") {
                if !plan_val.is_null() {
                    let plan_obj = plan_val.as_object()?;
                    if !valid_oid_value(plan_obj.get("snapshot_tree")) {
                        return None;
                    }
                }
            }
            Some(m.clone())
        }
        _ => return None,
    };
    let tree_stable = match obj.get("tree_stable") {
        None | Some(Value::Null) => None,
        Some(Value::Bool(b)) => Some(*b),
        _ => return None,
    };
    if !UNFINISHED_STATUSES.contains(&status.as_str()) && raw_commands.is_empty() {
        return None;
    }
    let commands = raw_commands
        .iter()
        .map(parse_valid_command)
        .collect::<Option<Vec<PushCommand>>>()?;
    let started_at = obj
        .get("started_at")
        .and_then(Value::as_str)
        .map(str::to_string);
    Some(PushReceipt {
        status,
        tree_stable,
        tree_fingerprint,
        started_at,
        gating,
        planned_commands,
        inherited_test_env,
        commands,
    })
}

#[derive(Debug, Clone)]
enum LoadedReceipt {
    Receipt(PushReceipt),
    Problem(Indeterminate),
    Ignored,
}

#[derive(Debug, Clone)]
struct ScannedEntry {
    name: String,
    second: Option<i64>,
    loaded: LoadedReceipt,
}

struct ReceiptStore {
    target: PathBuf,
    root: PathBuf,
    archive_path: PathBuf,
    deadline: Option<Instant>,
    legacy_bytes_left: usize,
    entries_cache: Option<Vec<ScannedEntry>>,
    cap_error: Option<Indeterminate>,
    diagnostics: Vec<String>,
}

type InventorySplit = (Vec<(String, i64)>, Vec<String>);

impl ReceiptStore {
    fn new(target: PathBuf, deadline: Option<Instant>, archive_path: Option<PathBuf>) -> Self {
        let root = target.join(".brigade").join("work").join("verify-runs");
        let archive = archive_path
            .unwrap_or_else(|| target.join(".brigade").join("archive").join("verify-runs"));
        Self {
            target,
            root,
            archive_path: archive,
            deadline,
            legacy_bytes_left: LEGACY_SCAN_BYTES,
            entries_cache: None,
            cap_error: None,
            diagnostics: Vec::new(),
        }
    }

    fn entry_problem(&self, name: &str, description: &str, receipt: bool) -> Indeterminate {
        let directory = self.root.join(name);
        let entry = if receipt {
            directory.join("receipt.json")
        } else {
            directory.clone()
        };
        Indeterminate::with_remedy(
            format!(
                "Verification entry {} {description}. Move the run out of the receipt store.",
                py_repr(&entry.to_string_lossy())
            ),
            move_out_command(&directory),
        )
    }

    fn scan_names(&self) -> Result<Vec<String>, Indeterminate> {
        let meta = match fs::symlink_metadata(&self.root) {
            Ok(meta) => meta,
            Err(err) if err.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
            Err(err) => {
                return Err(Indeterminate::new(format!(
                    "Could not inspect verification receipt store {}: {err}",
                    py_repr(&self.root.to_string_lossy())
                )));
            }
        };
        if !meta.file_type().is_dir() {
            return Err(Indeterminate::with_remedy(
                format!(
                    "Verification receipt store {} must be a directory. \
                     Move the symbolic link or other file and restore a real receipt directory.",
                    py_repr(&self.root.to_string_lossy())
                ),
                move_out_command(&self.root),
            ));
        }
        let read_dir = fs::read_dir(&self.root).map_err(|err| {
            Indeterminate::new(format!(
                "Could not read verification receipt store {}: {err}",
                py_repr(&self.root.to_string_lossy())
            ))
        })?;
        let mut names = Vec::new();
        for entry in read_dir {
            check_remaining(self.deadline)?;
            let entry = entry.map_err(|err| {
                Indeterminate::new(format!(
                    "Could not read an entry in verification receipt store {}: {err}",
                    py_repr(&self.root.to_string_lossy())
                ))
            })?;
            let name = entry.file_name().to_string_lossy().into_owned();
            let ft = entry.file_type().map_err(|err| {
                Indeterminate::new(format!(
                    "Could not inspect verification receipt entry {name}: {err}"
                ))
            })?;
            if ft.is_symlink() {
                return Err(self.entry_problem(&name, "is a symbolic link", false));
            }
            if ft.is_dir() {
                let receipt_path = self.root.join(&name).join("receipt.json");
                match fs::symlink_metadata(&receipt_path) {
                    Ok(_) => names.push(name),
                    Err(err) if err.kind() == std::io::ErrorKind::NotFound => continue,
                    Err(_) => return Err(self.entry_problem(&name, "could not be read", false)),
                }
            }
        }
        Ok(names)
    }

    fn inventory(&self, limit: Option<usize>) -> Result<InventorySplit, Indeterminate> {
        let mut named = Vec::new();
        let mut stray = Vec::new();
        for name in self.scan_names()? {
            if let Some(second) = parse_run_name_second(&name) {
                if limit.is_none_or(|max| named.len() < max) {
                    named.push((name, second));
                }
            } else {
                stray.push(name);
            }
        }
        Ok((named, stray))
    }

    fn load_receipt(
        &mut self,
        name: &str,
        ignore_intake_refusals: bool,
    ) -> Result<LoadedReceipt, Indeterminate> {
        check_remaining(self.deadline)?;
        let path = self.root.join(name).join("receipt.json");
        let lmeta = match fs::symlink_metadata(&path) {
            Ok(m) => m,
            Err(_) => {
                return Ok(LoadedReceipt::Problem(self.entry_problem(
                    name,
                    "could not be read",
                    true,
                )));
            }
        };
        if !lmeta.file_type().is_file() {
            return Ok(LoadedReceipt::Problem(self.entry_problem(
                name,
                "is not a regular file",
                true,
            )));
        }
        let mut file = match File::open(&path) {
            Ok(f) => f,
            Err(_) => {
                return Ok(LoadedReceipt::Problem(self.entry_problem(
                    name,
                    "could not be read",
                    true,
                )));
            }
        };
        let info = match file.metadata() {
            Ok(m) => m,
            Err(_) => {
                return Ok(LoadedReceipt::Problem(self.entry_problem(
                    name,
                    "could not be read",
                    true,
                )));
            }
        };
        if !info.file_type().is_file() {
            return Ok(LoadedReceipt::Problem(self.entry_problem(
                name,
                "is not a regular file",
                true,
            )));
        }
        check_remaining(self.deadline)?;
        let size = info.len() as usize;
        let before_mtime = info.modified().ok();
        let data: Value = if size > RECEIPT_BYTES {
            match self.load_legacy(name, &mut file, size)? {
                Ok(val) => val,
                Err(problem) => return Ok(LoadedReceipt::Problem(problem)),
            }
        } else {
            let mut raw = vec![0u8; size];
            let mut read_total = 0usize;
            while read_total < size {
                match file.read(&mut raw[read_total..]) {
                    Ok(0) => break,
                    Ok(n) => read_total += n,
                    Err(_) => {
                        return Ok(LoadedReceipt::Problem(self.entry_problem(
                            name,
                            "could not be read",
                            true,
                        )));
                    }
                }
            }
            check_remaining(self.deadline)?;
            if read_total != size {
                return Ok(LoadedReceipt::Problem(self.entry_problem(
                    name,
                    "changed during the read",
                    true,
                )));
            }
            match serde_json::from_slice::<Value>(&raw) {
                Ok(val) => val,
                Err(_) => {
                    check_remaining(self.deadline)?;
                    return Ok(LoadedReceipt::Problem(self.entry_problem(
                        name,
                        "is malformed",
                        true,
                    )));
                }
            }
        };
        let after = match file.metadata() {
            Ok(m) => m,
            Err(_) => {
                return Ok(LoadedReceipt::Problem(self.entry_problem(
                    name,
                    "could not be read",
                    true,
                )));
            }
        };
        if after.len() != info.len() || after.modified().ok() != before_mtime {
            return Ok(LoadedReceipt::Problem(self.entry_problem(
                name,
                "changed during the read",
                true,
            )));
        }
        let parsed = parse_valid_receipt(&data);
        check_remaining(self.deadline)?;
        let Some(receipt) = parsed else {
            return Ok(LoadedReceipt::Problem(self.entry_problem(
                name,
                "is malformed",
                true,
            )));
        };
        if ignore_intake_refusals {
            let second = parse_run_name_second(name);
            let started = receipt.started_at.as_deref().and_then(parse_iso_datetime);
            let planned_ok = receipt
                .planned_commands
                .as_ref()
                .is_none_or(|p| p.len() == receipt.commands.len());
            let all_intake_refused = receipt.commands.iter().all(|c| {
                c.status.as_deref() == Some("rejected") && c.exit_code == Some(2) && !c.argv_present
            });
            if receipt.status == "rejected"
                && planned_ok
                && all_intake_refused
                && second.is_some()
                && started.is_some_and(|s| {
                    s.trunc_to_second() == second.unwrap() && s <= UtcTimestamp::now()
                })
            {
                return Ok(LoadedReceipt::Ignored);
            }
        }
        Ok(LoadedReceipt::Receipt(receipt))
    }

    fn load_legacy(
        &mut self,
        name: &str,
        file: &mut File,
        size: usize,
    ) -> Result<Result<Value, Indeterminate>, Indeterminate> {
        let limit = LEGACY_RECEIPT_BYTES.min(self.legacy_bytes_left);
        if size > limit {
            return Ok(Err(self.entry_problem(
                name,
                "exceeds the size limit for legacy receipts",
                true,
            )));
        }
        self.legacy_bytes_left -= size;
        let mut raw = Vec::with_capacity(size);
        let mut buf = vec![0u8; LEGACY_READ_CHUNK.min(size)];
        while raw.len() < size {
            check_remaining(self.deadline)?;
            let to_read = buf.len().min(size - raw.len());
            match file.read(&mut buf[..to_read]) {
                Ok(0) => {
                    return Ok(Err(self.entry_problem(
                        name,
                        "changed during the read",
                        true,
                    )));
                }
                Ok(n) => raw.extend_from_slice(&buf[..n]),
                Err(_) => {
                    return Ok(Err(self.entry_problem(name, "could not be read", true)));
                }
            }
        }
        check_remaining(self.deadline)?;
        let mut structural_count = 0usize;
        let mut all_ascii = true;
        for &b in &raw {
            if b >= 0x80 {
                all_ascii = false;
                break;
            }
            if b == b',' || b == b'{' || b == b'[' {
                structural_count += 1;
            }
        }
        if !all_ascii || structural_count > LEGACY_JSON_ITEMS {
            return Ok(Err(self.entry_problem(
                name,
                "exceeds the decoding limits for legacy receipts",
                true,
            )));
        }
        check_remaining(self.deadline)?;
        let stripped = match strip_legacy_code_graph_delta_before(&raw, self.deadline) {
            Ok(Some(bytes)) => bytes,
            Ok(None) => {
                check_remaining(self.deadline)?;
                return Ok(Err(self.entry_problem(
                    name,
                    "exceeds the size limit without a graph delta",
                    true,
                )));
            }
            Err(()) => {
                check_remaining(self.deadline)?;
                return Ok(Err(self.entry_problem(name, "is malformed", true)));
            }
        };
        drop(raw);
        check_remaining(self.deadline)?;
        let data = match serde_json::from_slice::<Value>(&stripped) {
            Ok(val) => val,
            Err(_) => {
                check_remaining(self.deadline)?;
                return Ok(Err(self.entry_problem(name, "is malformed", true)));
            }
        };
        drop(stripped);
        let compact_len = serde_json::to_string(&data)
            .map(|s| s.len())
            .unwrap_or(usize::MAX);
        if compact_len > RECEIPT_BYTES {
            return Ok(Err(self.entry_problem(
                name,
                "exceeds the size limit outside the graph delta",
                true,
            )));
        }
        Ok(Ok(data))
    }

    fn entries(&mut self) -> Result<&[ScannedEntry], Indeterminate> {
        if let Some(err) = &self.cap_error {
            return Err(err.clone());
        }
        if self.entries_cache.is_none() {
            let (mut named, stray) = self.inventory(Some(RECEIPT_LIMIT + 1))?;
            let mut entries = Vec::new();
            let mut ignored = 0usize;
            let mut first_ignored = String::new();
            for name in stray {
                match self.load_receipt(&name, true)? {
                    LoadedReceipt::Problem(_) => {
                        ignored += 1;
                        if first_ignored.is_empty() {
                            first_ignored = name;
                        }
                    }
                    LoadedReceipt::Receipt(receipt) => {
                        let snap = receipt.snapshot_tree().map(str::to_string);
                        let mut plan_map = Map::new();
                        plan_map.insert(
                            "snapshot_tree".into(),
                            snap.map(Value::String).unwrap_or(Value::Null),
                        );
                        let mut gating_map = Map::new();
                        gating_map.insert("plan".into(), Value::Object(plan_map));
                        entries.push(ScannedEntry {
                            name,
                            second: None,
                            loaded: LoadedReceipt::Receipt(PushReceipt {
                                status: String::new(),
                                tree_stable: None,
                                tree_fingerprint: receipt.tree_fingerprint,
                                started_at: None,
                                gating: Some(gating_map),
                                planned_commands: None,
                                inherited_test_env: None,
                                commands: Vec::new(),
                            }),
                        });
                    }
                    LoadedReceipt::Ignored => {}
                }
            }
            if ignored > 0 {
                let first_path = self.root.join(&first_ignored);
                let noun = if ignored == 1 { "entry" } else { "entries" };
                self.diagnostics.push(format!(
                    "push gate: ignoring malformed receipt in a non-run directory {} ({ignored} {noun}).",
                    py_repr(&first_path.to_string_lossy())
                ));
            }
            if named.len() > RECEIPT_LIMIT {
                let config_path = self.target.join(".brigade").join("config.json");
                let err = Indeterminate::with_remedy(
                    format!(
                        "The local receipt scan reached its limit of {RECEIPT_LIMIT} in {}. \
                         Set verify_runs_keep in {} to at most {RECEIPT_LIMIT} \
                         and check that the verify archive {} is writable and has space.",
                        py_repr(&self.root.to_string_lossy()),
                        py_repr(&config_path.to_string_lossy()),
                        py_repr(&self.archive_path.to_string_lossy()),
                    ),
                    format!(
                        "brigade work verify push-gate prune --target {}",
                        shell_arg(&self.target.to_string_lossy())
                    ),
                );
                self.cap_error = Some(err.clone());
                return Err(err);
            }
            named.sort_by(|a, b| b.cmp(a));
            for (name, second) in named {
                let loaded = self.load_receipt(&name, true)?;
                entries.push(ScannedEntry {
                    name,
                    second: Some(second),
                    loaded,
                });
            }
            self.entries_cache = Some(entries);
        }
        Ok(self.entries_cache.as_deref().unwrap_or(&[]))
    }

    fn matching_groups(
        &mut self,
        tree: &str,
    ) -> Result<Vec<Vec<Result<PushReceipt, Indeterminate>>>, Indeterminate> {
        let entries = self.entries()?.to_vec();
        let now = UtcTimestamp::now();
        let mut ordered: Vec<(i64, Result<PushReceipt, Indeterminate>)> = Vec::new();
        for entry in entries {
            check_remaining(self.deadline)?;
            match entry.loaded {
                LoadedReceipt::Ignored => continue,
                LoadedReceipt::Problem(problem) => {
                    let Some(second) = entry.second else {
                        return Err(problem);
                    };
                    if second > now.trunc_to_second() {
                        return Err(problem);
                    }
                    ordered.push((second, Err(problem)));
                }
                LoadedReceipt::Receipt(receipt) => {
                    if receipt.tree_fingerprint.as_deref() != Some(tree) {
                        continue;
                    }
                    if let Some(snap) = receipt.snapshot_tree() {
                        if snap != tree {
                            continue;
                        }
                    }
                    let started = receipt.started_at.as_deref().and_then(parse_iso_datetime);
                    let Some(second) = entry.second else {
                        return Err(self.entry_problem(
                            &entry.name,
                            "has an invalid or mismatched start timestamp",
                            false,
                        ));
                    };
                    let Some(started_ts) = started else {
                        return Err(self.entry_problem(
                            &entry.name,
                            "has an invalid or mismatched start timestamp",
                            false,
                        ));
                    };
                    if started_ts.trunc_to_second() != second {
                        return Err(self.entry_problem(
                            &entry.name,
                            "has an invalid or mismatched start timestamp",
                            false,
                        ));
                    }
                    if started_ts > now {
                        return Err(self.entry_problem(
                            &entry.name,
                            "has a start timestamp in the future",
                            false,
                        ));
                    }
                    ordered.push((second, Ok(receipt)));
                }
            }
        }
        let mut groups: Vec<Vec<Result<PushReceipt, Indeterminate>>> = Vec::new();
        let mut current_sec: Option<i64> = None;
        for (sec, item) in ordered {
            if current_sec == Some(sec) {
                if let Some(last) = groups.last_mut() {
                    last.push(item);
                }
            } else {
                current_sec = Some(sec);
                groups.push(vec![item]);
            }
        }
        Ok(groups)
    }
}

fn command_status<'a>(receipt: &'a PushReceipt, command: &'a PushCommand) -> &'a str {
    command.status.as_deref().unwrap_or(receipt.status.as_str())
}

fn failed_required_check(receipt: &PushReceipt, commands: &[&PushCommand]) -> bool {
    for command in commands {
        if let Some(outcomes) = &command.test_outcomes {
            for key in ["failed", "errors"] {
                if outcomes
                    .get(key)
                    .and_then(Value::as_i64)
                    .is_some_and(|n| n > 0)
                {
                    return true;
                }
            }
        }
        if let Some(outcomes) = &command.event_outcomes {
            for key in ["failed", "errors"] {
                if outcomes
                    .get(key)
                    .and_then(Value::as_i64)
                    .is_some_and(|n| n > 0)
                {
                    return true;
                }
            }
        }
        if matches!(command_status(receipt, command), "failed" | "timed_out") {
            return true;
        }
    }
    false
}

fn remedy_for(
    target: &Path,
    policy: &GatePolicy,
    receipt: Option<&PushReceipt>,
    fresh: bool,
    explicit_argv: Option<&[String]>,
) -> String {
    let render = |argv: &[String]| {
        format!(
            "brigade work verify run --target {} --argv-json {}",
            shell_arg(&target.to_string_lossy()),
            shell_arg(&json_array_with_spaces(argv))
        )
    };
    let mut candidate_argv: Option<Vec<String>> = explicit_argv.map(|a| a.to_vec());
    if candidate_argv.is_none() {
        if let Some(plan) = receipt
            .and_then(|r| r.gating.as_ref())
            .and_then(|g| g.get("plan"))
            .and_then(Value::as_object)
        {
            if let Some(arr) = plan.get("run_argv").and_then(Value::as_array) {
                candidate_argv = arr
                    .iter()
                    .map(|v| v.as_str().map(str::to_string))
                    .collect::<Option<Vec<String>>>();
            }
        }
    }
    if let Some(argv) = candidate_argv {
        if argv.iter().all(|a| !a.is_empty())
            && argv.len() > policy.argv_prefix.len()
            && argv[..policy.argv_prefix.len()] == policy.argv_prefix
        {
            let mut cmd = render(&argv);
            if fresh {
                cmd.push_str(" --no-reuse");
            }
            return cmd;
        }
    }
    let mut command = if policy.mode != PolicyMode::RequiredCheck {
        format!(
            "brigade work verify run --target {} --command {}",
            shell_arg(&target.to_string_lossy()),
            shell_arg(NO_DECLARATION_COMMAND)
        )
    } else {
        render(&policy.suggested_argv())
    };
    if fresh {
        command.push_str(" --no-reuse");
    }
    if policy.needs_arguments {
        command.push_str(
            "\nFind the required test files with brigade work verify required --worktree.",
        );
    }
    command
}

fn offline_git_env() -> BTreeMap<String, String> {
    let mut env = planner_env();
    env.insert("GIT_NO_LAZY_FETCH".into(), "1".into());
    env.insert("GIT_ALLOW_PROTOCOL".into(), String::new());
    env.insert("GIT_NO_REPLACE_OBJECTS".into(), "1".into());
    env
}

fn plan_base_mismatch(
    target: &Path,
    policy: &GatePolicy,
    old_base: &str,
    receipt: &PushReceipt,
    required: &[&PushCommand],
    deadline: Option<Instant>,
) -> (String, Option<Vec<String>>) {
    let run_argv = receipt
        .gating
        .as_ref()
        .and_then(|g| g.get("plan"))
        .and_then(Value::as_object)
        .and_then(|p| p.get("run_argv"))
        .and_then(Value::as_array)
        .and_then(|arr| {
            arr.iter()
                .map(|v| v.as_str().map(str::to_string))
                .collect::<Option<Vec<String>>>()
        })
        .or_else(|| required.first().and_then(|c| c.argv.clone()));
    let Some(base) = policy.base_commit.as_deref() else {
        return (DIFFERENT_PLAN_BASE.into(), run_argv);
    };
    let git = Git::new(target, offline_git_env(), deadline);
    match git.run_output(&["merge-base", "--is-ancestor", old_base, base]) {
        Ok((status, _, _)) if status.success() => (OLDER_PLAN_BASE.into(), run_argv),
        _ => (DIFFERENT_PLAN_BASE.into(), run_argv),
    }
}

#[derive(Debug, Clone)]
struct Candidate {
    receipt: PushReceipt,
    started_at: Option<UtcTimestamp>,
    ran_required: bool,
    eligible: bool,
    failed: bool,
    reason: String,
    uncertain: bool,
    invocation_notice: Option<String>,
    rerun_argv: Option<Vec<String>>,
}

fn classify_receipt(
    policy: &GatePolicy,
    prefix: &[String],
    tree: &str,
    receipt: PushReceipt,
    deadline: Option<Instant>,
    target: &Path,
) -> Result<Candidate, Indeterminate> {
    let view = receipt.to_receipt_view();
    let (mut eligible, mut reason) = if deadline.is_some_and(|d| Instant::now() >= d) {
        (false, "policy_timeout".to_string())
    } else {
        evaluate_receipt(policy, &view, Some(tree))
    };
    if reason == "policy_timeout" {
        return Err(Indeterminate::with_code(TIMEOUT_MESSAGE, "check_timeout"));
    }
    let mut old_base: Option<String> = None;
    if reason == "policy_changed" && policy.needs_plan_coverage {
        if let Some(recorded) = receipt
            .gating
            .as_ref()
            .and_then(|g| g.get("plan"))
            .and_then(Value::as_object)
            .and_then(|p| p.get("base_commit"))
            .and_then(Value::as_str)
        {
            if is_valid_oid(recorded) && Some(recorded) != policy.base_commit.as_deref() {
                let mut prior_policy = policy.clone();
                prior_policy.base_commit = Some(recorded.to_string());
                if evaluate_receipt(&prior_policy, &view, Some(tree)).0 {
                    eligible = true;
                    old_base = Some(recorded.to_string());
                }
            }
        }
    }

    let windows = cfg!(windows);
    let mut identities: Vec<(Identity, Invocation)> = Vec::new();
    let mut required_indices: Vec<usize> = Vec::new();
    let mut ambiguous = false;
    let mut excluded = Invocation::default();
    let mut inconclusive = Invocation::default();
    let mut prefixed_coverage = false;

    for (idx, command) in receipt.commands.iter().enumerate() {
        check_remaining(deadline)?;
        let argv = command.argv.as_deref().unwrap_or(&[]);
        let mut invocation = Invocation::default();
        let identity =
            required_identity(argv, prefix, windows, &command.env, Some(&mut invocation));
        match &identity {
            Identity::Exact(_) => required_indices.push(idx),
            Identity::Ambiguous => {
                excluded.include(&invocation);
                if policy.needs_plan_coverage
                    && !command.env.is_empty()
                    && argv.len() >= prefix.len()
                    && argv[..prefix.len()] == *prefix
                {
                    prefixed_coverage = true;
                }
                if command_status(&receipt, command) != "completed"
                    || failed_required_check(&receipt, &[command])
                {
                    ambiguous = true;
                    inconclusive.include(&invocation);
                }
            }
            Identity::None => {}
        }
        identities.push((identity, invocation));
    }

    let required: Vec<&PushCommand> = required_indices
        .iter()
        .map(|&idx| &receipt.commands[idx])
        .collect();
    let statuses: HashSet<&str> = required
        .iter()
        .map(|c| command_status(&receipt, c))
        .collect();
    let failed = failed_required_check(&receipt, &required);
    let mut plan_invocation = Invocation::default();
    let plan_unconfirmed = if !prefix.is_empty() {
        if let Some(planned) = &receipt.planned_commands {
            required_plan_unconfirmed(
                planned,
                &receipt.commands,
                &identities,
                prefix,
                deadline,
                &mut plan_invocation,
            )?
        } else {
            false
        }
    } else {
        false
    };

    let uncertain = plan_unconfirmed
        || (!prefix.is_empty()
            && !failed
            && (ambiguous
                || (receipt.planned_commands.is_none()
                    && !matches!(
                        receipt.status.as_str(),
                        "completed" | "failed" | "rejected" | "timed_out"
                    ))
                || receipt.commands.iter().any(|c| c.argv.is_none())
                || statuses
                    .iter()
                    .any(|s| !matches!(*s, "completed" | "rejected"))));

    if plan_unconfirmed {
        eligible = false;
        reason = UNCONFIRMED_PLAN.into();
    } else if statuses.contains("timed_out") {
        eligible = false;
        reason = "required_check_timed_out".into();
    } else if failed || uncertain || statuses.contains("rejected") {
        if eligible {
            eligible = false;
            reason = "not_completed".into();
        }
    } else if !prefix.is_empty() && eligible {
        let (ok, why) = required_check_verdict(&view, policy);
        eligible = ok;
        reason = why;
        if eligible {
            let any_required_ok = required.iter().any(|c| {
                let rc = c.to_receipt_command();
                let args_ok = !policy.needs_arguments
                    || rc
                        .argv
                        .as_ref()
                        .is_some_and(|argv| argv.len() > prefix.len());
                let tests_ok = !policy.needs_passed_tests || tests_passed(&rc);
                args_ok && tests_ok
            });
            if prefixed_coverage || !any_required_ok {
                eligible = false;
                reason = "not_the_required_check".into();
            }
        }
    }

    let mut rerun_argv = None;
    if eligible {
        if let Some(old_base) = old_base.as_deref() {
            eligible = false;
            let (mismatch_reason, argv) =
                plan_base_mismatch(target, policy, old_base, &receipt, &required, deadline);
            reason = mismatch_reason;
            rerun_argv = argv;
        }
    }

    inconclusive.include(&plan_invocation);
    let notice = if uncertain {
        inconclusive.message()
    } else if required.is_empty() || prefixed_coverage {
        excluded.message()
    } else {
        None
    };

    let ran_required = !required.is_empty();
    let started_at = receipt.started_at.as_deref().and_then(parse_iso_datetime);
    Ok(Candidate {
        receipt,
        started_at,
        ran_required,
        eligible: eligible && !uncertain && !failed,
        failed: failed || (ran_required && !eligible && !uncertain && !prefixed_coverage),
        reason,
        uncertain,
        invocation_notice: notice,
        rerun_argv,
    })
}

fn order_candidates(mut group: Vec<Candidate>) -> Result<Vec<Candidate>, Indeterminate> {
    let passes: HashSet<Option<UtcTimestamp>> = group
        .iter()
        .filter(|c| c.eligible)
        .map(|c| c.started_at)
        .collect();
    let failures: HashSet<Option<UtcTimestamp>> = group
        .iter()
        .filter(|c| c.failed || c.uncertain)
        .map(|c| c.started_at)
        .collect();
    if !passes.is_empty()
        && !failures.is_empty()
        && (passes.contains(&None)
            || failures.contains(&None)
            || passes.iter().any(|p| failures.contains(p)))
    {
        return Err(Indeterminate::new(
            "The push check could not order a pass and failure in the same second. \
             Run verification for the pushed tree again.",
        ));
    }
    group.sort_by(|a, b| {
        let ka = a.started_at.unwrap_or(UtcTimestamp {
            secs: i64::MIN,
            nanos: 0,
        });
        let kb = b.started_at.unwrap_or(UtcTimestamp {
            secs: i64::MIN,
            nanos: 0,
        });
        kb.cmp(&ka)
    });
    Ok(group)
}

fn rejected_verdict(
    target: &Path,
    policy: &GatePolicy,
    candidate: &Candidate,
    run_label: &str,
) -> Verdict {
    let (plan_expl, _) = plan_guidance(candidate.receipt.gating.as_ref(), &candidate.reason);
    let mut explanation = if candidate.reason == "required_check_timed_out" {
        "The last run timed out.".to_string()
    } else if candidate.reason == OLDER_PLAN_BASE || candidate.reason == DIFFERENT_PLAN_BASE {
        let base = if candidate.reason == OLDER_PLAN_BASE {
            "an older base"
        } else {
            "a different base"
        };
        format!("The required check was run against {base}. Run it again after the merge.")
    } else {
        plan_expl.unwrap_or_else(|| {
            format!(
                "The last run has an ineligible verdict ({}).",
                candidate.reason.replace('_', " ")
            )
        })
    };
    if let Some(rest) = explanation.strip_prefix("The last run") {
        explanation = format!("{run_label}{rest}");
    }
    Verdict {
        status: "rejected".into(),
        reason: Some(explanation),
        remedy: Some(remedy_for(
            target,
            policy,
            Some(&candidate.receipt),
            false,
            candidate.rerun_argv.as_deref(),
        )),
        reason_code: None,
        tree: None,
    }
}

fn tree_verdict(
    target: &Path,
    policy: &GatePolicy,
    tree: &str,
    receipts: &mut ReceiptStore,
    deadline: Option<Instant>,
) -> Result<Verdict, Indeterminate> {
    let prefix = &policy.argv_prefix;
    let mut rejection: Option<((bool, UtcTimestamp), Candidate)> = None;
    let mut failure: Option<Verdict> = None;

    let invocation_rejection = |rejection: &Option<((bool, UtcTimestamp), Candidate)>| {
        let (_, candidate) = rejection.as_ref()?;
        let notice = candidate.invocation_notice.as_ref()?;
        Some(Verdict {
            status: "rejected".into(),
            reason: Some(notice.clone()),
            remedy: Some(remedy_for(
                target,
                policy,
                Some(&candidate.receipt),
                true,
                None,
            )),
            reason_code: Some(AMBIGUOUS_INVOCATION.into()),
            tree: None,
        })
    };

    let scan_result: Result<Option<Verdict>, Indeterminate> = (|| {
        for group in receipts.matching_groups(tree)? {
            let mut candidates = Vec::new();
            for item in group {
                let receipt = item?;
                candidates.push(classify_receipt(
                    policy, prefix, tree, receipt, deadline, target,
                )?);
            }
            let ordered = if !prefix.is_empty() {
                order_candidates(candidates)?
            } else {
                candidates
            };
            for candidate in ordered {
                if prefix.is_empty()
                    && UNFINISHED_STATUSES.contains(&candidate.receipt.status.as_str())
                {
                    continue;
                }
                if candidate.uncertain {
                    if let Some(notice) = &candidate.invocation_notice {
                        return Err(Indeterminate::with_code_and_remedy(
                            notice.clone(),
                            AMBIGUOUS_INVOCATION,
                            remedy_for(target, policy, Some(&candidate.receipt), true, None),
                        ));
                    }
                    if candidate.reason == UNCONFIRMED_PLAN {
                        return Err(Indeterminate::new(
                            "The planned commands and recorded results do not establish \
                             an outcome for the required check.",
                        ));
                    }
                    return Err(Indeterminate::new(
                        "The most recent possible run of the required check has an inconclusive status.",
                    ));
                }
                if candidate.eligible {
                    if let Some(mut fail) = failure.take() {
                        if let Some(inv_rej) = invocation_rejection(&rejection) {
                            return Ok(Some(inv_rej));
                        }
                        fail.reason = Some(format!(
                            "{} An earlier run had passed.",
                            fail.reason.unwrap_or_default()
                        ));
                        fail.reason_code = Some(MASKED_PASS.into());
                        return Ok(Some(fail));
                    }
                    return Ok(Some(Verdict::new("ok")));
                }
                if failure.is_none() {
                    if candidate.failed {
                        failure = Some(rejected_verdict(
                            target,
                            policy,
                            &candidate,
                            "The most recent run of the required check",
                        ));
                    }
                    let rank = (
                        candidate.ran_required || candidate.invocation_notice.is_some(),
                        candidate.started_at.unwrap_or(UtcTimestamp {
                            secs: i64::MIN,
                            nanos: 0,
                        }),
                    );
                    if rejection.as_ref().is_none_or(|(prev, _)| rank > *prev) {
                        rejection = Some((rank, candidate));
                    }
                }
            }
        }
        Ok(None)
    })();

    match scan_result {
        Ok(Some(verdict)) => return Ok(verdict),
        Ok(None) => {}
        Err(err) => {
            if failure.is_none() {
                return Err(err);
            }
        }
    }

    if let Some(fail) = failure {
        return Ok(invocation_rejection(&rejection).unwrap_or(fail));
    }
    check_remaining(deadline)?;
    let Some((_, candidate)) = rejection else {
        return Ok(Verdict {
            status: "missing_receipt".into(),
            reason: Some("No local verification receipt matches this tree.".into()),
            remedy: Some(remedy_for(target, policy, None, false, None)),
            reason_code: None,
            tree: None,
        });
    };
    if let Some(notice) = invocation_rejection(&Some((
        (false, UtcTimestamp { secs: 0, nanos: 0 }),
        candidate.clone(),
    ))) {
        return Ok(notice);
    }
    let run_label = if candidate.ran_required {
        "The most recent run of the required check"
    } else {
        "The last run"
    };
    Ok(rejected_verdict(target, policy, &candidate, run_label))
}

/// Evaluate pre-push updates or a single `--ref` commit against saved receipts.
pub fn evaluate_push_check(request: &PushCheckRequest) -> PushCheckReport {
    let deadline = Some(
        Instant::now() + Duration::from_millis(request.timeout_ms.unwrap_or(DEFAULT_BUDGET_MS)),
    );
    let mut updates = request.updates.clone();
    if request.ref_name.is_none() {
        if let Some(stdin_text) = &request.stdin_text {
            match parse_branch_updates(stdin_text) {
                Ok(parsed) => updates = parsed,
                Err(msg) => {
                    return PushCheckReport {
                        refs: Vec::new(),
                        exit_code: 2,
                        input_error: Some(msg),
                        diagnostics: Vec::new(),
                    };
                }
            }
        }
    }
    if updates.is_empty() && request.ref_name.is_none() {
        return PushCheckReport {
            refs: Vec::new(),
            exit_code: 0,
            input_error: None,
            diagnostics: Vec::new(),
        };
    }

    let git_env = offline_git_env();
    let probe_git = Git::new(&request.target, git_env.clone(), deadline);
    let target = match probe_git.run_output(&["rev-parse", "--show-toplevel"]) {
        Ok((status, stdout, _)) if status.success() => {
            let trimmed = String::from_utf8_lossy(&stdout)
                .trim_end_matches(&['\r', '\n'][..])
                .to_string();
            let normalized = if cfg!(windows) {
                trimmed.replace('/', "\\")
            } else {
                trimmed
            };
            PathBuf::from(normalized)
        }
        Ok(_) => {
            return indeterminate_all(
                &updates,
                request.ref_name.as_deref(),
                request.details,
                Indeterminate::new("Git could not locate the worktree."),
            );
        }
        Err(err) if is_timeout_error(&err) => {
            return indeterminate_all(
                &updates,
                request.ref_name.as_deref(),
                request.details,
                Indeterminate::with_code(TIMEOUT_MESSAGE, "check_timeout"),
            );
        }
        Err(err) => {
            return indeterminate_all(
                &updates,
                request.ref_name.as_deref(),
                request.details,
                Indeterminate::with_code(err.to_string(), "check_failed"),
            );
        }
    };

    if let Some(ref_name) = &request.ref_name {
        let root_git = Git::new(&target, git_env.clone(), deadline);
        let spec = format!("{ref_name}^{{commit}}");
        match root_git.run_output(&["rev-parse", "--verify", "--end-of-options", &spec]) {
            Ok((status, stdout, _)) if status.success() => {
                let commit = String::from_utf8_lossy(&stdout).trim().to_string();
                updates = vec![PushUpdate {
                    ref_name: ref_name.clone(),
                    tip: commit,
                }];
            }
            Ok(_) => {
                return PushCheckReport {
                    refs: Vec::new(),
                    exit_code: 2,
                    input_error: Some(
                        "The supplied ref does not resolve to a local commit.".into(),
                    ),
                    diagnostics: Vec::new(),
                };
            }
            Err(err) if is_timeout_error(&err) => {
                return indeterminate_all(
                    &updates,
                    request.ref_name.as_deref(),
                    request.details,
                    Indeterminate::with_code(TIMEOUT_MESSAGE, "check_timeout"),
                );
            }
            Err(err) => {
                return indeterminate_all(
                    &updates,
                    request.ref_name.as_deref(),
                    request.details,
                    Indeterminate::with_code(err.to_string(), "check_failed"),
                );
            }
        }
    }

    let mut receipts = ReceiptStore::new(target.clone(), deadline, request.archive_path.clone());
    let mut bases = WorkBaseResolver::new(&target, git_env.clone(), deadline);
    let root_git = Git::new(&target, git_env.clone(), deadline);

    let mut by_commit: HashMap<String, Verdict> = HashMap::new();
    let mut by_tree: HashMap<(GatePolicy, String), Verdict> = HashMap::new();
    let mut policy_cache: HashMap<String, Option<GatePolicy>> = HashMap::new();
    let mut tree_cache: HashMap<String, String> = HashMap::new();
    let mut observed_trees: HashMap<String, String> = HashMap::new();

    let mut read_tree = |commit: &str| -> Result<String, Indeterminate> {
        if let Some(tree) = tree_cache.get(commit) {
            return Ok(tree.clone());
        }
        let spec = format!("{commit}^{{commit}}^{{tree}}");
        match root_git.run_output(&["rev-parse", "--verify", &spec]) {
            Ok((status, stdout, _)) if status.success() => {
                let tree = String::from_utf8_lossy(&stdout).trim().to_string();
                tree_cache.insert(commit.to_string(), tree.clone());
                Ok(tree)
            }
            Ok(_) => Err(Indeterminate::new(
                "Git could not read the pushed commit's tree.",
            )),
            Err(err) if is_timeout_error(&err) => {
                Err(Indeterminate::with_code(TIMEOUT_MESSAGE, "check_timeout"))
            }
            Err(err) => Err(Indeterminate::with_code(err.to_string(), "check_failed")),
        }
    };

    let mut read_committed_policy = |commit: &str| -> Result<Option<GatePolicy>, Indeterminate> {
        if let Some(cached) = policy_cache.get(commit) {
            return Ok(cached.clone());
        }
        match committed_policy(&root_git, commit) {
            Ok(policy) => {
                policy_cache.insert(commit.to_string(), policy.clone());
                Ok(policy)
            }
            Err(err) if is_timeout_error(&err) => {
                Err(Indeterminate::with_code(TIMEOUT_MESSAGE, "check_timeout"))
            }
            Err(err) => Err(Indeterminate::with_code(err.to_string(), "check_failed")),
        }
    };

    let mut results = Vec::new();
    for update in &updates {
        if !by_commit.contains_key(&update.tip) {
            let verdict = (|| -> Result<Verdict, Indeterminate> {
                check_remaining(deadline)?;
                let tree = read_tree(&update.tip)?;
                observed_trees.insert(update.tip.clone(), tree.clone());
                let base = match bases.resolve(&update.tip) {
                    Ok(b) => b,
                    Err(err) if is_timeout_error(&err) => {
                        return Err(Indeterminate::with_code(TIMEOUT_MESSAGE, "check_timeout"));
                    }
                    Err(err) => {
                        return Err(Indeterminate::with_code(err.to_string(), "check_failed"));
                    }
                };
                if base.timed_out {
                    return Err(Indeterminate::with_code(
                        base.message.unwrap_or_else(|| TIMEOUT_MESSAGE.into()),
                        "check_timeout",
                    ));
                }
                if base.status != "resolved" || base.commit.is_none() {
                    return Err(Indeterminate::new(
                        base.message
                            .unwrap_or_else(|| "The trusted Git base is unresolved.".into()),
                    ));
                }
                let Some(default_tip) = base.default_branch_tip else {
                    return Err(Indeterminate::new(
                        "Git could not find a fetched default branch tip.",
                    ));
                };
                let base_commit = base.commit.unwrap();
                let policy = read_committed_policy(&base_commit)?;
                let Some(policy) = policy else {
                    let tip_policy = if default_tip != base_commit {
                        read_committed_policy(&default_tip)?
                    } else {
                        None
                    };
                    let Some(tip_policy) = tip_policy else {
                        return Ok(Verdict {
                            status: "not_applicable".into(),
                            reason: None,
                            remedy: None,
                            reason_code: None,
                            tree: Some(tree),
                        });
                    };
                    if tip_policy.mode == PolicyMode::Unresolved {
                        return Err(Indeterminate::new(tip_policy.policy_error()));
                    }
                    return Ok(Verdict {
                        status: "base_predates_policy".into(),
                        reason: Some(format!(
                            "Update the branch from {} to pick up the required check.",
                            base.reference.unwrap_or_default()
                        )),
                        remedy: None,
                        reason_code: None,
                        tree: Some(tree),
                    });
                };
                if policy.mode == PolicyMode::Unresolved {
                    return Err(Indeterminate::new(policy.policy_error()));
                }
                let key = (policy.clone(), tree.clone());
                if !by_tree.contains_key(&key) {
                    match tree_verdict(&target, &policy, &tree, &mut receipts, deadline) {
                        Ok(v) => {
                            by_tree.insert(key.clone(), v);
                        }
                        Err(exc) => {
                            return Ok(Verdict {
                                status: "indeterminate".into(),
                                reason: Some(exc.message),
                                remedy: Some(exc.remedy.unwrap_or_else(|| {
                                    remedy_for(&target, &policy, None, true, None)
                                })),
                                reason_code: exc.reason_code,
                                tree: Some(tree),
                            });
                        }
                    }
                }
                let mut v = by_tree.get(&key).cloned().unwrap();
                v.tree = Some(tree);
                Ok(v)
            })();
            let resolved = match verdict {
                Ok(v) => v,
                Err(exc) => Verdict {
                    status: "indeterminate".into(),
                    reason: Some(exc.message),
                    remedy: None,
                    reason_code: exc.reason_code,
                    tree: None,
                },
            };
            by_commit.insert(update.tip.clone(), resolved);
        }
        let verdict = &by_commit[&update.tip];
        results.push(verdict.to_result(
            Some(update.ref_name.clone()),
            request.details,
            Some(update.tip.clone()),
            observed_trees.get(&update.tip).cloned(),
        ));
    }

    let exit_code = push_exit_code(&results);
    PushCheckReport {
        refs: results,
        exit_code,
        input_error: None,
        diagnostics: receipts.diagnostics,
    }
}

fn indeterminate_all(
    updates: &[PushUpdate],
    ref_name: Option<&str>,
    details: bool,
    exc: Indeterminate,
) -> PushCheckReport {
    let verdict = Verdict {
        status: "indeterminate".into(),
        reason: Some(exc.message),
        remedy: None,
        reason_code: exc.reason_code,
        tree: None,
    };
    let refs = if !updates.is_empty() {
        updates
            .iter()
            .map(|u| {
                verdict.to_result(
                    Some(u.ref_name.clone()),
                    details,
                    details.then(|| u.tip.clone()),
                    None,
                )
            })
            .collect()
    } else {
        vec![verdict.to_result(ref_name.map(str::to_string), details, None, None)]
    };
    let exit_code = push_exit_code(&refs);
    PushCheckReport {
        refs,
        exit_code,
        input_error: None,
        diagnostics: Vec::new(),
    }
}

fn push_exit_code(results: &[PushRefResult]) -> i32 {
    if results
        .iter()
        .any(|r| matches!(r.status.as_str(), "missing_receipt" | "rejected"))
    {
        return 1;
    }
    if results
        .iter()
        .any(|r| matches!(r.status.as_str(), "base_predates_policy" | "indeterminate"))
    {
        return 3;
    }
    0
}

/// Inventory local verification receipts for `brigade work verify push-gate prune`.
pub fn push_inventory(target: &Path) -> PushInventoryReport {
    let mut store = ReceiptStore::new(target.to_path_buf(), None, None);
    let (named, mut stray_names) = match store.inventory(None) {
        Ok(pair) => pair,
        Err(exc) => {
            return PushInventoryReport {
                ok: false,
                runs: Vec::new(),
                stray: Vec::new(),
                error: Some(exc.message),
                remedy: exc.remedy,
            };
        }
    };
    stray_names.sort();
    let stray = stray_names
        .into_iter()
        .map(|name| {
            let problem = store.entry_problem(&name, "has a non-writer directory name", false);
            InventoryStray {
                name,
                message: problem.message,
                remedy: problem.remedy.unwrap_or_default(),
            }
        })
        .collect();
    let now = UtcTimestamp::now();
    let mut runs = Vec::new();
    for (name, second) in named {
        match store.load_receipt(&name, false) {
            Ok(LoadedReceipt::Ignored) => continue,
            Ok(LoadedReceipt::Problem(exc)) | Err(exc) => {
                return PushInventoryReport {
                    ok: false,
                    runs: Vec::new(),
                    stray,
                    error: Some(exc.message),
                    remedy: exc.remedy,
                };
            }
            Ok(LoadedReceipt::Receipt(receipt)) => {
                let started = receipt.started_at.as_deref().and_then(parse_iso_datetime);
                let Some(ts) = started else {
                    let exc = store.entry_problem(
                        &name,
                        "has an invalid, mismatched, or future start timestamp",
                        false,
                    );
                    return PushInventoryReport {
                        ok: false,
                        runs: Vec::new(),
                        stray,
                        error: Some(exc.message),
                        remedy: exc.remedy,
                    };
                };
                if ts.trunc_to_second() != second || ts > now {
                    let exc = store.entry_problem(
                        &name,
                        "has an invalid, mismatched, or future start timestamp",
                        false,
                    );
                    return PushInventoryReport {
                        ok: false,
                        runs: Vec::new(),
                        stray,
                        error: Some(exc.message),
                        remedy: exc.remedy,
                    };
                }
                runs.push(InventoryRun {
                    name,
                    started_secs: ts.secs,
                    started_nanos: ts.nanos,
                    running: receipt.status == "running",
                });
            }
        }
    }
    PushInventoryReport {
        ok: true,
        runs,
        stray,
        error: None,
        remedy: None,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(items: &[&str]) -> Vec<String> {
        items.iter().map(|v| (*v).to_string()).collect()
    }

    #[test]
    fn parses_pre_push_branch_updates_and_rejects_bad_input() {
        let a = "a".repeat(40);
        let b = "b".repeat(40);
        let z = "0".repeat(40);
        let raw = format!(
            "refs/heads/feat {a} refs/heads/feat {b}\nrefs/tags/v1 {a} refs/tags/v1 {z}\nrefs/heads/del {z} refs/heads/del {a}\n"
        );
        let updates = parse_branch_updates(&raw).unwrap();
        assert_eq!(
            updates,
            vec![PushUpdate {
                ref_name: "refs/heads/feat".into(),
                tip: a,
            }]
        );
        assert!(parse_branch_updates("too few fields\n").is_err());
        assert!(parse_branch_updates(&format!("a short refs/heads/x {b}\n")).is_err());
        assert!(parse_branch_updates(&"x".repeat(INPUT_BYTES + 1)).is_err());
    }

    #[test]
    fn required_identity_handles_exact_env_wrappers_and_aliases() {
        let prefix = s(&["pytest"]);
        assert_eq!(
            required_identity(&s(&["pytest", "tests/a.py"]), &prefix, false, &[], None),
            Identity::Exact(s(&["pytest", "tests/a.py"]))
        );
        assert_eq!(
            required_identity(&s(&["pytest", "--version"]), &prefix, false, &[], None),
            Identity::None
        );

        let mut inv = Invocation::default();
        assert_eq!(
            required_identity(
                &s(&["FOO=1", "pytest", "tests/a.py"]),
                &prefix,
                false,
                &[],
                Some(&mut inv)
            ),
            Identity::Ambiguous
        );
        assert!(inv.variables.contains("FOO"));

        let mut inv2 = Invocation::default();
        assert_eq!(
            required_identity(
                &s(&["env", "BAR=2", "pytest", "tests/a.py"]),
                &prefix,
                false,
                &[],
                Some(&mut inv2)
            ),
            Identity::Ambiguous
        );
        assert!(inv2.variables.contains("BAR"));
        assert_eq!(inv2.wrapper, "env");

        let mut inv3 = Invocation::default();
        assert_eq!(
            required_identity(
                &s(&["py.test", "tests/a.py"]),
                &prefix,
                false,
                &[],
                Some(&mut inv3)
            ),
            Identity::Ambiguous
        );
        assert_eq!(inv3.spelling, "py.test");

        let mut inv4 = Invocation::default();
        assert_eq!(
            required_identity(
                &s(&["python3", "-m", "pytest", "tests/a.py"]),
                &prefix,
                false,
                &[],
                Some(&mut inv4)
            ),
            Identity::Ambiguous
        );
    }

    #[test]
    fn unique_json_rejects_duplicate_keys() {
        assert!(
            strip_legacy_code_graph_delta(br#"{"a": 1, "a": 2, "code_graph_delta": {}}"#).is_err()
        );
        assert!(
            strip_legacy_code_graph_delta(br#"{"a": 1, "code_graph_delta": {"x": 1, "x": 2}}"#)
                .is_err()
        );
        assert!(
            strip_legacy_code_graph_delta(br#"{"code_graph_delta": {}, "code_graph_delta": {}}"#)
                .is_err()
        );
        assert!(
            strip_legacy_code_graph_delta(br#"{"a": 1, "code_graph_delta": {}} trailing"#).is_err()
        );
        assert!(
            strip_legacy_code_graph_delta(br#"{"a": 1, "code_graph_delta": {"s": "\uD800"}}"#)
                .is_err()
        );
        assert_eq!(
            strip_legacy_code_graph_delta(br#"{"a": 1, "code_graph_delta": []}"#),
            Ok(None)
        );
        assert!(
            strip_legacy_code_graph_delta(br#"{"a": 1, "code_graph_delta": {"x": 1e309, "y": 2}}"#)
                .is_err()
        );
        assert!(
            strip_legacy_code_graph_delta(
                br#"{"a": 1, "code_graph_delta": {"x": -1e309, "y": 2}}"#
            )
            .is_err()
        );
        assert!(
            strip_legacy_code_graph_delta(br#"{"a": 1, "\u0061": 2, "code_graph_delta": {}}"#)
                .is_err()
        );
        assert!(
            strip_legacy_code_graph_delta(
                "{\"code_graph_delta\": {\"s\": \"raw \u{e9}\"}}".as_bytes()
            )
            .is_err()
        );
        let stripped = strip_legacy_code_graph_delta(
            br#"{"a": 1, "code_graph_delta": {"ok": true, "s": "a\"b\\c\u00e9"}, "b": {"c": 2}}"#,
        )
        .unwrap()
        .unwrap();
        let val: Value = serde_json::from_slice(&stripped).unwrap();
        assert_eq!(val, serde_json::json!({"a": 1, "b": {"c": 2}}));
    }

    #[test]
    fn windows_shlex_preserves_backslashes_and_strips_outer_quotes() {
        assert_eq!(
            shlex_split_windows(r#"pytest "C:\work\repo\tests\test_a.py" tests\test_b.py"#),
            Some(vec![
                "pytest".to_string(),
                r"C:\work\repo\tests\test_a.py".to_string(),
                r"tests\test_b.py".to_string(),
            ])
        );
        assert_eq!(shlex_split_windows(r#"pytest "unterminated"#), None);
    }

    #[test]
    fn unwrap_wrapper_handles_incomplete_value_flags_without_panicking() {
        let s = |items: &[&str]| items.iter().map(|v| (*v).to_string()).collect::<Vec<_>>();
        assert_eq!(unwrap_wrapper(&s(&["env", "-u"]), "env"), None);
        assert_eq!(unwrap_wrapper(&s(&["timeout", "-k"]), "timeout"), None);
    }

    #[test]
    fn python_printable_rejects_format_and_private_use_characters() {
        assert_eq!(terminal_text("plain"), "plain");
        assert_eq!(terminal_text("\u{202e}"), "\\u202e");
        assert_eq!(terminal_text("\u{2066}"), "\\u2066");
        assert_eq!(terminal_text("\u{200b}"), "\\u200b");
        assert_eq!(terminal_text("\u{e000}"), "\\ue000");
        assert_eq!(terminal_text("a\u{00ad}b"), "a\\xadb");
    }

    #[test]
    fn command_validation_rejects_malformed_event_outcomes_and_tracks_null_argv() {
        for outcomes in [
            serde_json::json!("corrupt"),
            serde_json::json!({"failed": "1"}),
            serde_json::json!({"passed": -1}),
        ] {
            assert!(
                parse_valid_command(&serde_json::json!({
                    "argv": ["pytest", "tests/test_a.py"],
                    "status": "completed",
                    "exit_code": 0,
                    "event_outcomes": outcomes,
                }))
                .is_none()
            );
        }
        let refusal = parse_valid_command(&serde_json::json!({
            "argv": null,
            "status": "rejected",
            "exit_code": 2,
        }))
        .expect("rejected command with explicit null argv is structurally valid");
        assert!(refusal.argv_present);
        assert!(refusal.argv.is_none());

        let omitted = parse_valid_command(&serde_json::json!({
            "status": "rejected",
            "exit_code": 2,
        }))
        .expect("rejected command with omitted argv is structurally valid");
        assert!(!omitted.argv_present);
    }

    #[cfg(unix)]
    #[test]
    fn receipt_store_scan_error_is_not_treated_as_empty() {
        use std::os::unix::fs::PermissionsExt;
        let root = tempfile::tempdir().unwrap();
        let store_dir = root.path().join(".brigade/work/verify-runs");
        std::fs::create_dir_all(&store_dir).unwrap();
        let store = ReceiptStore::new(root.path().to_path_buf(), None, None);
        std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o000)).unwrap();
        let result = store.scan_names();
        // Restore permissions before assertions so TempDir cleanup can succeed.
        std::fs::set_permissions(&store_dir, std::fs::Permissions::from_mode(0o755)).unwrap();
        let err = result.expect_err("unreadable receipt store must be indeterminate, not empty");
        assert!(
            err.message
                .contains("Could not read verification receipt store"),
            "{}",
            err.message
        );
        assert!(err.remedy.is_none());
    }
}
