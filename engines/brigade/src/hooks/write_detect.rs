//! Write-tool and confident Bash write detection for Claude work-loop hooks.
//!
//! Recognizes direct write tools (`Edit`, `Write`, `NotebookEdit`) and common
//! confident shell writes (output redirections, `tee`, `cp`, `mv`, `rm`,
//! `touch`, `mkdir`, `install`, `patch`, `apply_patch`, and mutating `git`
//! subcommands) with target/repository containment checks.
//!
//! Full shell recursion, heredocs, dynamic variable expansion, and arbitrary
//! script-runner attribution remain documented residuals.

use std::path::{Path, PathBuf};

use brigade_memory::fsio::expand_user;
use serde_json::{Map, Value};

use crate::hooks::paths::{operator_home, resolved_path};

pub const WRITE_TOOLS: &[&str] = &["Edit", "Write", "NotebookEdit"];
const MAX_BASH_COMMAND_BYTES: usize = 65_536;

/// True when `tool_name` is a direct Claude Code file-editing tool.
pub fn is_write_tool(tool_name: &str) -> bool {
    WRITE_TOOLS.contains(&tool_name)
}

/// Extract the non-empty `tool_input.command` string from a hook payload.
pub fn bash_command(payload: &Map<String, Value>) -> Option<&str> {
    payload
        .get("tool_input")
        .and_then(Value::as_object)
        .and_then(|input| input.get("command"))
        .and_then(Value::as_str)
        .filter(|cmd| !cmd.trim().is_empty())
}

/// Extract optional `tool_use_id` from a hook payload.
pub fn payload_tool_use_id(payload: &Map<String, Value>) -> Option<&str> {
    payload
        .get("tool_use_id")
        .and_then(Value::as_str)
        .filter(|id| !id.is_empty())
}

fn path_is_within(path: &Path, root: &Path) -> bool {
    path == root || path.starts_with(root)
}

fn is_ignored_device(raw: &str) -> bool {
    raw == "/dev/null"
        || raw == "/dev/stdout"
        || raw == "/dev/stderr"
        || raw.starts_with("/dev/fd/")
}

fn resolve_against(raw: &str, base: &Path) -> Option<PathBuf> {
    if raw.is_empty() || raw.contains('\0') {
        return None;
    }
    let expanded = expand_user(Path::new(raw));
    let candidate = if expanded.is_absolute() {
        expanded
    } else {
        base.join(expanded)
    };
    resolved_path(&candidate)
}

fn operand_within_target(raw: &str, base: &Path, target: &Path) -> bool {
    if raw.is_empty() || is_ignored_device(raw) {
        return false;
    }
    resolve_against(raw, base).is_some_and(|resolved| path_is_within(&resolved, target))
}

#[derive(Debug, Default)]
struct Segment {
    words: Vec<String>,
    output_redirs: Vec<String>,
    starts_pipeline: bool,
    followed_by_pipe: bool,
    subshell_closes_before: usize,
    subshell_opens_before: usize,
}

/// Split a POSIX shell command string into sequential/piped segments,
/// extracting words and output redirection targets while respecting quotes.
fn parse_segments(command: &str) -> Vec<Segment> {
    let mut segments: Vec<Segment> = Vec::new();
    let mut current = Segment::default();
    let mut word = String::new();
    let mut in_word = false;
    let mut expect_redir_target = false;
    let mut quote: Option<char> = None;
    let mut next_pipeline = false;
    let mut pending_closes = 0usize;
    let mut pending_opens = 0usize;

    let chars: Vec<char> = command.chars().collect();
    let mut i = 0usize;

    let flush_word =
        |word: &mut String, in_word: &mut bool, expect_redir: &mut bool, seg: &mut Segment| {
            if *in_word {
                let taken = std::mem::take(word);
                *in_word = false;
                if *expect_redir {
                    seg.output_redirs.push(taken);
                    *expect_redir = false;
                } else {
                    seg.words.push(taken);
                }
            }
        };

    let push_seg = |segments: &mut Vec<Segment>,
                    current: &mut Segment,
                    starts_pipeline: bool,
                    followed_by_pipe: bool,
                    pending_closes: &mut usize,
                    pending_opens: &mut usize| {
        if !current.words.is_empty() || !current.output_redirs.is_empty() {
            current.starts_pipeline = starts_pipeline;
            current.followed_by_pipe = followed_by_pipe;
            current.subshell_closes_before = std::mem::take(pending_closes);
            current.subshell_opens_before = std::mem::take(pending_opens);
            segments.push(std::mem::take(current));
        }
    };

    while i < chars.len() {
        let ch = chars[i];
        match quote {
            Some('\'') => {
                if ch == '\'' {
                    quote = None;
                } else {
                    word.push(ch);
                }
                i += 1;
            }
            Some('"') => {
                if ch == '"' {
                    quote = None;
                    i += 1;
                } else if ch == '\\' && i + 1 < chars.len() {
                    let next = chars[i + 1];
                    if matches!(next, '"' | '\\' | '$' | '`' | '\n') {
                        word.push(next);
                        i += 2;
                    } else {
                        word.push(ch);
                        i += 1;
                    }
                } else {
                    word.push(ch);
                    i += 1;
                }
            }
            Some(_) => unreachable!(),
            None => match ch {
                ' ' | '\t' | '\r' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut expect_redir_target,
                        &mut current,
                    );
                    i += 1;
                }
                '\n' | ';' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut expect_redir_target,
                        &mut current,
                    );
                    expect_redir_target = false;
                    push_seg(
                        &mut segments,
                        &mut current,
                        next_pipeline,
                        false,
                        &mut pending_closes,
                        &mut pending_opens,
                    );
                    next_pipeline = false;
                    i += 1;
                }
                '#' if !in_word => {
                    // Comment runs until newline.
                    while i < chars.len() && chars[i] != '\n' {
                        i += 1;
                    }
                }
                '|' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut expect_redir_target,
                        &mut current,
                    );
                    expect_redir_target = false;
                    let is_or = i + 1 < chars.len() && chars[i + 1] == '|';
                    push_seg(
                        &mut segments,
                        &mut current,
                        next_pipeline,
                        !is_or,
                        &mut pending_closes,
                        &mut pending_opens,
                    );
                    if is_or {
                        next_pipeline = false;
                        i += 2;
                    } else {
                        next_pipeline = true;
                        i += 1;
                    }
                }
                '&' => {
                    if i + 1 < chars.len() && chars[i + 1] == '>' {
                        // `&>` or `&>>` combined output redirection.
                        flush_word(
                            &mut word,
                            &mut in_word,
                            &mut expect_redir_target,
                            &mut current,
                        );
                        i += 2;
                        if i < chars.len() && chars[i] == '>' {
                            i += 1;
                        }
                        expect_redir_target = true;
                    } else {
                        flush_word(
                            &mut word,
                            &mut in_word,
                            &mut expect_redir_target,
                            &mut current,
                        );
                        expect_redir_target = false;
                        push_seg(
                            &mut segments,
                            &mut current,
                            next_pipeline,
                            false,
                            &mut pending_closes,
                            &mut pending_opens,
                        );
                        next_pipeline = false;
                        if i + 1 < chars.len() && chars[i + 1] == '&' {
                            i += 2;
                        } else {
                            i += 1;
                        }
                    }
                }
                '>' => {
                    // If `word` is pure digits (e.g. `1>` or `2>`), treat it as fd prefix.
                    let had_fd_prefix =
                        in_word && !word.is_empty() && word.bytes().all(|b| b.is_ascii_digit());
                    if had_fd_prefix {
                        word.clear();
                        in_word = false;
                    } else {
                        flush_word(
                            &mut word,
                            &mut in_word,
                            &mut expect_redir_target,
                            &mut current,
                        );
                    }
                    if i + 1 < chars.len() && chars[i + 1] == '&' {
                        i += 2;
                        let mut j = i;
                        while j < chars.len() && matches!(chars[j], ' ' | '\t') {
                            j += 1;
                        }
                        let mut end = j;
                        while end < chars.len()
                            && !matches!(
                                chars[end],
                                ' ' | '\t' | '\n' | '\r' | '|' | '&' | ';' | '<' | '>' | '(' | ')'
                            )
                        {
                            end += 1;
                        }
                        let tok = &chars[j..end];
                        let is_fd_dup = !tok.is_empty()
                            && (tok == ['-']
                                || tok.iter().all(|c| c.is_ascii_digit())
                                || (tok.len() > 1
                                    && tok[tok.len() - 1] == '-'
                                    && tok[..tok.len() - 1].iter().all(|c| c.is_ascii_digit())));
                        if had_fd_prefix || is_fd_dup {
                            i = end;
                        } else {
                            // Bash combined stdout+stderr redirect (`>&file`).
                            expect_redir_target = true;
                        }
                    } else if i + 1 < chars.len() && matches!(chars[i + 1], '>' | '|') {
                        i += 2;
                        expect_redir_target = true;
                    } else {
                        i += 1;
                        expect_redir_target = true;
                    }
                }
                '(' | ')' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut expect_redir_target,
                        &mut current,
                    );
                    expect_redir_target = false;
                    push_seg(
                        &mut segments,
                        &mut current,
                        next_pipeline,
                        false,
                        &mut pending_closes,
                        &mut pending_opens,
                    );
                    next_pipeline = false;
                    if ch == '(' {
                        pending_opens += 1;
                    } else if pending_opens > 0 {
                        pending_opens -= 1;
                    } else {
                        pending_closes += 1;
                    }
                    i += 1;
                }
                '<' if i + 1 < chars.len() && chars[i + 1] == '>' => {
                    flush_word(
                        &mut word,
                        &mut in_word,
                        &mut expect_redir_target,
                        &mut current,
                    );
                    i += 2;
                    expect_redir_target = true;
                }
                '\'' | '"' => {
                    quote = Some(ch);
                    in_word = true;
                    i += 1;
                }
                '\\' if i + 1 < chars.len() => {
                    word.push(chars[i + 1]);
                    in_word = true;
                    i += 2;
                }
                _ => {
                    word.push(ch);
                    in_word = true;
                    i += 1;
                }
            },
        }
    }

    flush_word(
        &mut word,
        &mut in_word,
        &mut expect_redir_target,
        &mut current,
    );
    push_seg(
        &mut segments,
        &mut current,
        next_pipeline,
        false,
        &mut pending_closes,
        &mut pending_opens,
    );
    segments
}

fn is_env_assignment(word: &str) -> bool {
    let Some((name, _)) = word.split_once('=') else {
        return false;
    };
    let mut bytes = name.bytes();
    let Some(first) = bytes.next() else {
        return false;
    };
    (first.is_ascii_alphabetic() || first == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

fn command_basename(word: &str) -> &str {
    Path::new(word)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or(word)
}

/// Strip leading env assignments and common command wrappers (`env`, `command`,
/// `nohup`, `nice`, `sudo`, `time`, `timeout`), returning the remaining argv
/// slice or `None` if the wrapper itself is read-only (e.g. `command -v`).
fn unwrap_command(words: &[String]) -> Option<&[String]> {
    let mut idx = 0usize;
    loop {
        while idx < words.len()
            && (is_env_assignment(&words[idx])
                || matches!(
                    words[idx].as_str(),
                    "if" | "then" | "else" | "elif" | "do" | "!" | "{" | "}" | "fi" | "done"
                ))
        {
            idx += 1;
        }
        if idx >= words.len() {
            return None;
        }
        match command_basename(&words[idx]) {
            "env" => {
                idx += 1;
                while idx < words.len() {
                    let w = words[idx].as_str();
                    if w == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(w, "-u" | "-C") {
                        idx += 2;
                        continue;
                    }
                    if w.starts_with('-') || is_env_assignment(w) {
                        idx += 1;
                        continue;
                    }
                    break;
                }
            }
            "command" => {
                idx += 1;
                while idx < words.len() && words[idx].starts_with('-') {
                    let w = words[idx].as_str();
                    if w == "--" {
                        idx += 1;
                        break;
                    }
                    if w.contains('v') || w.contains('V') {
                        return None;
                    }
                    idx += 1;
                }
            }
            "nohup" => {
                idx += 1;
            }
            "time" => {
                idx += 1;
                while idx < words.len() && words[idx].starts_with('-') {
                    let w = words[idx].as_str();
                    idx += 1;
                    if w == "--" {
                        break;
                    }
                }
            }
            "nice" => {
                idx += 1;
                if idx < words.len() && words[idx] == "-n" {
                    idx += 2;
                } else if idx < words.len() && words[idx].starts_with('-') {
                    idx += 1;
                }
            }
            "sudo" => {
                idx += 1;
                while idx < words.len() && words[idx].starts_with('-') {
                    let w = words[idx].as_str();
                    if w == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(w, "-u" | "-g" | "-C" | "-p" | "-h") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
            }
            "timeout" => {
                idx += 1;
                while idx < words.len() && words[idx].starts_with('-') {
                    let w = words[idx].as_str();
                    if w == "--" {
                        idx += 1;
                        break;
                    }
                    if matches!(w, "-k" | "-s" | "--kill-after" | "--signal") {
                        idx += 2;
                    } else {
                        idx += 1;
                    }
                }
                // Skip duration argument.
                if idx < words.len() {
                    idx += 1;
                }
            }
            _ => return Some(&words[idx..]),
        }
    }
}

fn env_chdir(words: &[String], base: &Path) -> Option<PathBuf> {
    let mut i = 0usize;
    while i < words.len() && is_env_assignment(&words[i]) {
        i += 1;
    }
    while i < words.len() && command_basename(&words[i]) == "env" {
        i += 1;
        while i < words.len() {
            let w = words[i].as_str();
            if w == "--" {
                break;
            }
            if w == "-C" || w == "--chdir" {
                let dir = words.get(i + 1)?;
                return resolve_against(dir, base);
            }
            if let Some(dir) = w.strip_prefix("--chdir=") {
                return resolve_against(dir, base);
            }
            if let Some(rest) = w.strip_prefix("-C") {
                if !rest.is_empty() {
                    return resolve_against(rest, base);
                }
            }
            if w.starts_with('-') || is_env_assignment(w) {
                if matches!(w, "-u") {
                    i += 1;
                }
                i += 1;
                continue;
            }
            break;
        }
    }
    None
}

fn env_split_string<'a>(words: &'a [String], base: &Path) -> Option<(&'a str, PathBuf)> {
    let mut i = 0usize;
    while i < words.len() && is_env_assignment(&words[i]) {
        i += 1;
    }
    if i >= words.len() || command_basename(&words[i]) != "env" {
        return None;
    }
    let cwd = env_chdir(words, base).unwrap_or_else(|| base.to_path_buf());
    i += 1;
    while i < words.len() {
        let w = words[i].as_str();
        if w == "--" {
            break;
        }
        if w == "-S" || w == "--split-string" {
            return words.get(i + 1).map(|s| (s.as_str(), cwd));
        }
        if let Some(rest) = w.strip_prefix("--split-string=") {
            return Some((rest, cwd));
        }
        if let Some(rest) = w.strip_prefix("-S") {
            if !rest.is_empty() {
                return Some((rest, cwd));
            }
        }
        i += 1;
    }
    None
}

fn collect_operands<'a>(
    args: &'a [String],
    value_flags: &[&str],
) -> (Vec<&'a str>, Option<&'a str>) {
    let mut operands = Vec::new();
    let mut target_dir: Option<&'a str> = None;
    let mut after_dd = false;
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if after_dd {
            operands.push(arg);
            i += 1;
            continue;
        }
        if arg == "--" {
            after_dd = true;
            i += 1;
            continue;
        }
        if arg == "-t" || arg == "--target-directory" {
            if let Some(dir) = args.get(i + 1) {
                target_dir = Some(dir.as_str());
            }
            i += 2;
            continue;
        }
        if let Some(dir) = arg.strip_prefix("--target-directory=") {
            target_dir = Some(dir);
            i += 1;
            continue;
        }
        if value_flags.contains(&arg) {
            i += 2;
            continue;
        }
        if arg.starts_with('-') && arg != "-" {
            if !arg.starts_with("--") && arg.len() > 1 {
                let letters = &arg[1..];
                let mut consumed_next = false;
                for (pos, ch) in letters.char_indices() {
                    let rest = &letters[pos + ch.len_utf8()..];
                    if ch == 't' {
                        if !rest.is_empty() {
                            target_dir = Some(rest);
                        } else if let Some(dir) = args.get(i + 1) {
                            target_dir = Some(dir.as_str());
                            consumed_next = true;
                        }
                        break;
                    }
                    let is_value_flag = value_flags
                        .iter()
                        .any(|flag| flag.len() == 2 && flag.ends_with(ch));
                    if is_value_flag {
                        if rest.is_empty() {
                            consumed_next = true;
                        }
                        break;
                    }
                }
                i += if consumed_next { 2 } else { 1 };
                continue;
            }
            i += 1;
            continue;
        }
        operands.push(arg);
        i += 1;
    }
    (operands, target_dir)
}

fn has_install_directory_flag(args: &[String]) -> bool {
    for arg in args {
        let arg = arg.as_str();
        if arg == "--" {
            break;
        }
        if arg == "--directory" {
            return true;
        }
        if arg.starts_with('-') && !arg.starts_with("--") && arg[1..].contains('d') {
            return true;
        }
    }
    false
}

fn git_flag_before_dd(rest: &[String], flags: &[&str]) -> bool {
    let mut i = 0usize;
    while i < rest.len() {
        let arg = rest[i].as_str();
        if arg == "--" {
            break;
        }
        if matches!(
            arg,
            "-m" | "--message" | "-F" | "--file" | "--author" | "--date" | "--pathspec-from-file"
        ) {
            i += 2;
            continue;
        }
        if flags.contains(&arg) {
            return true;
        }
        i += 1;
    }
    false
}

fn is_git_write(args: &[String], cwd: &Path, target: &Path) -> bool {
    let mut git_cwd = cwd.to_path_buf();
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "-C" {
            if let Some(dir) = args.get(i + 1) {
                if let Some(resolved) = resolve_against(dir, &git_cwd) {
                    git_cwd = resolved;
                }
            }
            i += 2;
            continue;
        }
        if let Some(dir) = arg.strip_prefix("-C") {
            if !dir.is_empty() {
                if let Some(resolved) = resolve_against(dir, &git_cwd) {
                    git_cwd = resolved;
                }
                i += 1;
                continue;
            }
        }
        if arg == "--work-tree" {
            if let Some(dir) = args.get(i + 1) {
                if let Some(resolved) = resolve_against(dir, &git_cwd) {
                    git_cwd = resolved;
                }
            }
            i += 2;
            continue;
        }
        if let Some(dir) = arg.strip_prefix("--work-tree=") {
            if let Some(resolved) = resolve_against(dir, &git_cwd) {
                git_cwd = resolved;
            }
            i += 1;
            continue;
        }
        if matches!(arg, "-c" | "--git-dir" | "--namespace" | "--config-env") {
            i += 2;
            continue;
        }
        if arg.starts_with('-') {
            i += 1;
            continue;
        }
        break;
    }

    let Some(subcmd) = args.get(i).map(String::as_str) else {
        return false;
    };
    let rest = &args[i + 1..];
    if git_flag_before_dd(rest, &["--help", "-h", "--dry-run"]) {
        return false;
    }

    let is_mutating = match subcmd {
        "add" | "commit" | "checkout" | "switch" | "merge" | "rebase" | "reset" | "restore"
        | "revert" | "rm" | "mv" | "cherry-pick" | "am" | "pull" => true,
        "apply" => {
            git_flag_before_dd(rest, &["--apply"])
                || !git_flag_before_dd(rest, &["--check", "--stat", "--numstat", "--summary"])
        }
        "clean" => !git_clean_is_dry_run(rest),
        "stash" => {
            let first_non_flag = rest
                .iter()
                .find(|a| !a.starts_with('-'))
                .map(String::as_str);
            !matches!(first_non_flag, Some("list" | "show"))
        }
        _ => false,
    };

    is_mutating && path_is_within(&git_cwd, target)
}

fn git_clean_is_dry_run(args: &[String]) -> bool {
    let mut i = 0usize;
    while i < args.len() {
        let arg = args[i].as_str();
        if arg == "--" {
            break;
        }
        if arg == "-e" || arg == "--exclude" {
            i += 2;
            continue;
        }
        if arg == "--dry-run" {
            return true;
        }
        if arg.starts_with('-') && !arg.starts_with("--") {
            for ch in arg[1..].chars() {
                if ch == 'e' {
                    break;
                }
                if ch == 'n' {
                    return true;
                }
            }
        }
        i += 1;
    }
    false
}

fn is_patch_write(cmd: &str, args: &[String], cwd: &Path, target: &Path) -> bool {
    if args
        .iter()
        .any(|a| a == "--dry-run" || a == "--help" || a == "-h")
    {
        return false;
    }
    let mut patch_cwd = cwd.to_path_buf();
    if cmd == "patch" {
        let mut i = 0usize;
        while i < args.len() {
            let arg = args[i].as_str();
            if arg == "-d" || arg == "--directory" {
                if let Some(dir) = args.get(i + 1) {
                    if let Some(resolved) = resolve_against(dir, cwd) {
                        patch_cwd = resolved;
                    }
                }
                i += 2;
                continue;
            }
            if let Some(dir) = arg.strip_prefix("--directory=") {
                if let Some(resolved) = resolve_against(dir, cwd) {
                    patch_cwd = resolved;
                }
            }
            i += 1;
        }
    }
    path_is_within(&patch_cwd, target)
}

/// Return `true` when `command` contains a confident write targeting `target`.
pub fn is_confident_bash_write(command: &str, cwd: &Path, target: &Path) -> bool {
    is_confident_bash_write_depth(command, cwd, target, 0)
}

fn is_confident_bash_write_depth(command: &str, cwd: &Path, target: &Path, depth: usize) -> bool {
    if depth > 4 || command.is_empty() || command.len() > MAX_BASH_COMMAND_BYTES {
        return false;
    }
    let Some(resolved_target) = resolved_path(target) else {
        return false;
    };
    let mut cwd_stack = vec![resolved_path(cwd).unwrap_or_else(|| resolved_target.clone())];

    for seg in parse_segments(command) {
        for _ in 0..seg.subshell_closes_before {
            if cwd_stack.len() > 1 {
                cwd_stack.pop();
            }
        }
        for _ in 0..seg.subshell_opens_before {
            let parent = cwd_stack
                .last()
                .cloned()
                .unwrap_or_else(|| resolved_target.clone());
            cwd_stack.push(parent);
        }
        let current_cwd = cwd_stack
            .last()
            .cloned()
            .unwrap_or_else(|| resolved_target.clone());
        let seg_cwd = env_chdir(&seg.words, &current_cwd).unwrap_or_else(|| current_cwd.clone());
        if let Some((split, split_cwd)) = env_split_string(&seg.words, &current_cwd) {
            if is_confident_bash_write_depth(split, &split_cwd, &resolved_target, depth + 1) {
                return true;
            }
        }
        // Shell output redirections are opened by the parent shell before `env -C`
        // changes directories for the child command.
        if seg
            .output_redirs
            .iter()
            .any(|dest| operand_within_target(dest, &current_cwd, &resolved_target))
        {
            return true;
        }
        let Some(argv) = unwrap_command(&seg.words) else {
            continue;
        };
        let cmd = command_basename(&argv[0]);
        let args = &argv[1..];

        if cmd == "cd" {
            let mut after_dd = false;
            let mut dest: Option<&str> = None;
            for arg in args {
                let arg = arg.as_str();
                if !after_dd && arg == "--" {
                    after_dd = true;
                    continue;
                }
                if !after_dd && arg.starts_with('-') && arg != "-" {
                    continue;
                }
                dest = Some(arg);
                break;
            }
            let resolved = match dest {
                None => operator_home().and_then(|h| resolved_path(&h)),
                Some("-") => None,
                Some(dir) => resolve_against(dir, &seg_cwd),
            };
            if let Some(resolved) = resolved {
                if !seg.starts_pipeline && !seg.followed_by_pipe {
                    if let Some(top) = cwd_stack.last_mut() {
                        *top = resolved;
                    }
                }
            }
            continue;
        }

        let write = match cmd {
            "tee" => {
                let (operands, _) = collect_operands(args, &[]);
                operands
                    .into_iter()
                    .filter(|op| *op != "-")
                    .any(|op| operand_within_target(op, &seg_cwd, &resolved_target))
            }
            "cp" => {
                let (operands, target_dir) = collect_operands(args, &["-S", "--suffix"]);
                if let Some(dir) = target_dir {
                    operand_within_target(dir, &seg_cwd, &resolved_target)
                } else if let Some(dest) = operands.last() {
                    operands.len() >= 2 && operand_within_target(dest, &seg_cwd, &resolved_target)
                } else {
                    false
                }
            }
            "install" => {
                let dir_mode = has_install_directory_flag(args);
                let (operands, target_dir) =
                    collect_operands(args, &["-m", "-o", "-g", "-S", "--suffix"]);
                if let Some(dir) = target_dir {
                    operand_within_target(dir, &seg_cwd, &resolved_target)
                } else if dir_mode {
                    operands
                        .into_iter()
                        .any(|op| operand_within_target(op, &seg_cwd, &resolved_target))
                } else if let Some(dest) = operands.last() {
                    operands.len() >= 2 && operand_within_target(dest, &seg_cwd, &resolved_target)
                } else {
                    false
                }
            }
            "mv" => {
                let (operands, target_dir) = collect_operands(args, &["-S", "--suffix"]);
                let target_dir_match = target_dir
                    .is_some_and(|dir| operand_within_target(dir, &seg_cwd, &resolved_target));
                target_dir_match
                    || operands
                        .into_iter()
                        .any(|op| operand_within_target(op, &seg_cwd, &resolved_target))
            }
            "rm" => {
                let (operands, _) = collect_operands(args, &[]);
                operands
                    .into_iter()
                    .any(|op| operand_within_target(op, &seg_cwd, &resolved_target))
            }
            "rmdir" => {
                let (operands, _) = collect_operands(args, &[]);
                operands
                    .into_iter()
                    .any(|op| operand_within_target(op, &seg_cwd, &resolved_target))
            }
            "truncate" => {
                let (operands, _) = collect_operands(args, &["-s", "--size", "-r", "--reference"]);
                operands
                    .into_iter()
                    .any(|op| operand_within_target(op, &seg_cwd, &resolved_target))
            }
            "mkdir" => {
                let (operands, _) = collect_operands(args, &["-m", "--mode", "-Z"]);
                operands
                    .into_iter()
                    .any(|op| operand_within_target(op, &seg_cwd, &resolved_target))
            }
            "mktemp" => {
                // Extract `-u`/`--dry-run`, `-p <dir>` (including grouped flags like `-dp .`),
                // `--tmpdir[=<dir>]`, and `-t`. Bare `mktemp`/`mktemp -d` uses `$TMPDIR` or `/tmp`.
                let mut explicit_dir: Option<&str> = None;
                let mut has_tmpdir_flag = false;
                let mut dry_run = false;
                let mut i = 0usize;
                while i < args.len() {
                    let arg = args[i].as_str();
                    if arg == "--" {
                        break;
                    }
                    if arg == "--dry-run" {
                        dry_run = true;
                    } else if arg == "--suffix" {
                        i += 2;
                        continue;
                    } else if let Some(dir) = arg.strip_prefix("--tmpdir=") {
                        has_tmpdir_flag = true;
                        if !dir.is_empty() {
                            explicit_dir = Some(dir);
                        }
                    } else if arg == "--tmpdir" {
                        has_tmpdir_flag = true;
                    } else if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
                        let letters = &arg[1..];
                        let mut consumed_next = false;
                        for (pos, ch) in letters.char_indices() {
                            let rest = &letters[pos + ch.len_utf8()..];
                            match ch {
                                'u' => dry_run = true,
                                't' => has_tmpdir_flag = true,
                                'p' => {
                                    has_tmpdir_flag = true;
                                    if !rest.is_empty() {
                                        explicit_dir = Some(rest);
                                    } else if let Some(dir) = args.get(i + 1) {
                                        explicit_dir = Some(dir.as_str());
                                        consumed_next = true;
                                    }
                                    break;
                                }
                                _ => {}
                            }
                        }
                        i += if consumed_next { 2 } else { 1 };
                        continue;
                    }
                    i += 1;
                }
                if dry_run {
                    false
                } else {
                    let (operands, _) = collect_operands(args, &["-p", "--suffix"]);
                    if let Some(dir) = explicit_dir {
                        if operands.is_empty() {
                            operand_within_target(dir, &seg_cwd, &resolved_target)
                        } else if let Some(dir_path) = resolve_against(dir, &seg_cwd) {
                            operands
                                .iter()
                                .any(|op| operand_within_target(op, &dir_path, &resolved_target))
                        } else {
                            false
                        }
                    } else if !has_tmpdir_flag {
                        operands
                            .iter()
                            .any(|op| operand_within_target(op, &seg_cwd, &resolved_target))
                    } else {
                        false
                    }
                }
            }
            "touch" => {
                let (operands, _) =
                    collect_operands(args, &["-d", "--date", "-r", "--reference", "-t"]);
                operands
                    .into_iter()
                    .any(|op| operand_within_target(op, &seg_cwd, &resolved_target))
            }
            "sed" => {
                let mut has_inplace = false;
                let mut has_script_flag = false;
                let mut i = 0usize;
                while i < args.len() {
                    let arg = args[i].as_str();
                    if arg == "--" {
                        break;
                    }
                    if arg == "--in-place" || arg.starts_with("--in-place=") {
                        has_inplace = true;
                    } else if arg == "--expression" || arg == "--file" {
                        has_script_flag = true;
                        i += 2;
                        continue;
                    } else if arg.starts_with("--expression=") || arg.starts_with("--file=") {
                        has_script_flag = true;
                    } else if arg.starts_with('-') && !arg.starts_with("--") && arg.len() > 1 {
                        let letters = &arg[1..];
                        let mut consumed_next = false;
                        for (pos, ch) in letters.char_indices() {
                            let rest = &letters[pos + ch.len_utf8()..];
                            match ch {
                                'i' => {
                                    has_inplace = true;
                                    break;
                                }
                                'e' | 'f' => {
                                    has_script_flag = true;
                                    if rest.is_empty() {
                                        consumed_next = true;
                                    }
                                    break;
                                }
                                _ => {}
                            }
                        }
                        i += if consumed_next { 2 } else { 1 };
                        continue;
                    }
                    i += 1;
                }
                if !has_inplace {
                    false
                } else {
                    let (operands, _) =
                        collect_operands(args, &["-e", "-f", "--expression", "--file"]);
                    let files = if has_script_flag {
                        operands.as_slice()
                    } else if operands.len() > 1 {
                        &operands[1..]
                    } else {
                        &[]
                    };
                    files
                        .iter()
                        .any(|op| operand_within_target(op, &seg_cwd, &resolved_target))
                }
            }
            "ruff" => {
                let format = args.first().is_some_and(|a| a == "format");
                let dry = args.iter().any(|a| a == "--check" || a == "--diff");
                if !format || dry {
                    false
                } else {
                    let (operands, _) = collect_operands(
                        &args[1..],
                        &[
                            "--config",
                            "--line-length",
                            "--target-version",
                            "--stdin-filename",
                            "--range",
                            "--cache-dir",
                            "--exclude",
                            "--extension",
                        ],
                    );
                    if operands.is_empty() {
                        path_is_within(&seg_cwd, &resolved_target)
                    } else {
                        operands
                            .into_iter()
                            .filter(|op| *op != "-")
                            .any(|op| operand_within_target(op, &seg_cwd, &resolved_target))
                    }
                }
            }
            "patch" | "apply_patch" => is_patch_write(cmd, args, &seg_cwd, &resolved_target),
            "git" if is_git_write(args, &seg_cwd, &resolved_target) => true,
            _ => false,
        };
        if write {
            return true;
        }
    }

    false
}
