//! Direct entry point (`brigade-hook`) and fast-path parser for `brigade work hook-run`.
//!
//! Mirrors `src/brigade/claude_hooks/entry.py` without building the full clap command tree.

use std::ffi::{OsStr, OsString};
use std::path::PathBuf;
use std::process::ExitCode;

use crate::CommandOutcome;
use crate::hooks::package::{MANAGED_EVENTS, is_managed_event};
use crate::hooks::runtime;

const USAGE: &str = "usage: brigade work hook-run [-h] --event\n                             {SessionStart,PostModelSwitch,UserPromptSubmit,PreToolUse,PostToolUse,PostToolUseFailure,PreCompact,Stop,SessionEnd}\n                             --package PACKAGE [--target TARGET]";

const ROOT_USAGE: &str = "usage: brigade [-h] [--version] <command> ...";

const HELP_TEXT: &str = "\
usage: brigade work hook-run [-h] --event
                             {SessionStart,PostModelSwitch,UserPromptSubmit,PreToolUse,PostToolUse,PostToolUseFailure,PreCompact,Stop,SessionEnd}
                             --package PACKAGE [--target TARGET]

options:
  -h, --help            show this help message and exit
  --event {SessionStart,PostModelSwitch,UserPromptSubmit,PreToolUse,PostToolUse,PostToolUseFailure,PreCompact,Stop,SessionEnd}
                        Claude hook event to handle.
  --package PACKAGE     Managed hook package id and version.
  --target TARGET, -t TARGET
                        Pin hook work to this wired workspace. Sessions
                        outside it no-op.";

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ParsedHookArgs {
    pub event: String,
    pub package: String,
    pub target: Option<PathBuf>,
}

fn argparse_err(message: &str) -> CommandOutcome {
    CommandOutcome::err(
        2,
        format!("{USAGE}\nbrigade work hook-run: error: {message}"),
    )
}

/// Strip an ASCII option prefix from an `OsStr` without lossy UTF-8 conversion.
fn strip_os_prefix(value: &OsStr, prefix: &[u8]) -> Option<OsString> {
    let bytes = value.as_encoded_bytes();
    let rest = bytes.strip_prefix(prefix)?;
    // SAFETY: `prefix` is ASCII, so `rest` starts at a valid encoded-byte boundary.
    Some(unsafe { OsString::from_encoded_bytes_unchecked(rest.to_vec()) })
}

/// Match Python `argparse`'s option-vs-value heuristic for a parser with no numeric flags:
/// `"-"` alone and negative numbers (`-1`, `-1.5`, `-.5`) are treated as values, not options.
fn looks_like_option(token: &str) -> bool {
    let Some(rest) = token.strip_prefix('-') else {
        return false;
    };
    if rest.is_empty() {
        return false;
    }
    let bytes = rest.as_bytes();
    if bytes.iter().all(|b| b.is_ascii_digit()) {
        return false;
    }
    if let Some(dot) = bytes.iter().position(|&b| b == b'.') {
        let before = &bytes[..dot];
        let after = &bytes[dot + 1..];
        if !after.is_empty()
            && before.iter().all(|b| b.is_ascii_digit())
            && after.iter().all(|b| b.is_ascii_digit())
        {
            return false;
        }
    }
    true
}

fn invalid_event_choices() -> String {
    MANAGED_EVENTS
        .iter()
        .map(|ev| format!("'{ev}'"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// Parse `brigade-hook` / `brigade work hook-run` arguments (excluding the program name).
///
/// Returns `Ok(None)` when `-h`/`--help` was requested, `Ok(Some(args))` on valid flags,
/// or `Err(CommandOutcome)` with exit code 2 and argparse-compatible stderr on usage errors.
pub fn parse_args(args: &[OsString]) -> Result<Option<ParsedHookArgs>, CommandOutcome> {
    let mut event: Option<String> = None;
    let mut package: Option<String> = None;
    let mut target: Option<PathBuf> = None;
    let mut extra: Vec<String> = Vec::new();
    let mut after_double_dash = false;

    let mut i = 0usize;
    while i < args.len() {
        let raw = args[i].to_string_lossy();
        if after_double_dash {
            extra.push(raw.into_owned());
            i += 1;
            continue;
        }
        if raw == "--" {
            after_double_dash = true;
            i += 1;
            continue;
        }
        if raw == "-h" || raw == "--help" {
            return Ok(None);
        }
        if raw == "--event" {
            let Some(next) = args.get(i + 1) else {
                return Err(argparse_err("argument --event: expected one argument"));
            };
            let val = next.to_string_lossy().into_owned();
            if looks_like_option(&val) {
                return Err(argparse_err("argument --event: expected one argument"));
            }
            if !is_managed_event(&val) {
                return Err(argparse_err(&format!(
                    "argument --event: invalid choice: '{val}' (choose from {})",
                    invalid_event_choices()
                )));
            }
            event = Some(val);
            i += 2;
            continue;
        }
        if let Some(val) = raw.strip_prefix("--event=") {
            if !is_managed_event(val) {
                return Err(argparse_err(&format!(
                    "argument --event: invalid choice: '{val}' (choose from {})",
                    invalid_event_choices()
                )));
            }
            event = Some(val.to_string());
            i += 1;
            continue;
        }
        if raw == "--package" {
            let Some(next) = args.get(i + 1) else {
                return Err(argparse_err("argument --package: expected one argument"));
            };
            let val = next.to_string_lossy().into_owned();
            if looks_like_option(&val) {
                return Err(argparse_err("argument --package: expected one argument"));
            }
            package = Some(val);
            i += 2;
            continue;
        }
        if let Some(val) = raw.strip_prefix("--package=") {
            package = Some(val.to_string());
            i += 1;
            continue;
        }
        if raw == "--target" || raw == "-t" {
            let Some(next) = args.get(i + 1) else {
                return Err(argparse_err("argument --target/-t: expected one argument"));
            };
            if looks_like_option(&next.to_string_lossy()) {
                return Err(argparse_err("argument --target/-t: expected one argument"));
            }
            target = Some(PathBuf::from(next));
            i += 2;
            continue;
        }
        if let Some(val) = strip_os_prefix(&args[i], b"--target=") {
            target = Some(PathBuf::from(val));
            i += 1;
            continue;
        }
        if let Some(val) = strip_os_prefix(&args[i], b"-t") {
            if !val.is_empty() {
                target = Some(PathBuf::from(val));
                i += 1;
                continue;
            }
        }
        extra.push(raw.into_owned());
        i += 1;
    }

    let mut missing = Vec::new();
    if event.is_none() {
        missing.push("--event");
    }
    if package.is_none() {
        missing.push("--package");
    }
    if !missing.is_empty() {
        return Err(argparse_err(&format!(
            "the following arguments are required: {}",
            missing.join(", ")
        )));
    }

    if !extra.is_empty() {
        return Err(CommandOutcome::err(
            2,
            format!(
                "{ROOT_USAGE}\nbrigade: error: unrecognized arguments: {}",
                extra.join(" ")
            ),
        ));
    }

    Ok(Some(ParsedHookArgs {
        event: event.expect("checked above"),
        package: package.expect("checked above"),
        target,
    }))
}

/// Run `brigade-hook` / `brigade work hook-run` from argument slice (excluding program name).
pub fn run_argv(args: &[OsString]) -> CommandOutcome {
    match parse_args(args) {
        Ok(None) => CommandOutcome::ok(HELP_TEXT),
        Ok(Some(parsed)) => {
            runtime::hook_run(&parsed.event, &parsed.package, parsed.target.as_deref())
        }
        Err(outcome) => outcome,
    }
}

/// Entry point for the `brigade-hook` binary.
pub fn main_from_env() -> ExitCode {
    let argv: Vec<OsString> = std::env::args_os().skip(1).collect();
    let outcome = run_argv(&argv);
    if let Some(out) = outcome.stdout {
        println!("{out}");
    }
    if let Some(err) = outcome.stderr {
        eprintln!("{err}");
    }
    ExitCode::from(outcome.exit_code)
}
