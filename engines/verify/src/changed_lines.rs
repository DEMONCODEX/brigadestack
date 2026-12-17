//! Changed-line coverage signal (RFC 3.6 item 1, Phase 3B).
//!
//! Shadow/opt-in only: this module turns a `git diff --unified=0` between a
//! resolved base and head plus the RFC 3.3 `covered` ranges into a
//! deterministic report. It enforces nothing; the Python gate and CI keep
//! deciding.
//!
//! Pipeline:
//!
//! 1. [`parse_unified_diff`] collects the added/modified lines on the
//!    new-file side of every hunk. Hunk counts are validated exactly: a
//!    hunk that ends early, runs long, overlaps the previous hunk, or has
//!    a malformed header is an error, never a guess. Deleted files and
//!    removed lines are ignored, binary files are listed separately, and
//!    pure renames/copies (no hunks) contribute no changed lines.
//! 2. [`CoveredUnion`] unions `NodeEvent.covered` ranges per path across
//!    every event stream, shard, and retry, deduplicated and merged.
//! 3. [`changed_line_coverage`] classifies each changed line with the
//!    executable-line rule below, intersects it with the covered union,
//!    applies optional per-path waivers from a strictly validated policy,
//!    and evaluates the threshold as data.
//!
//! Executable-line rule (`EXECUTABLE_RULE`, v1): only files with a
//! measured extension count (`.py`, `.rs`, `.go`); every other changed
//! file is reported under `unmeasured_files` with its line numbers. In a
//! measured file a changed line is non-executable when, after trimming
//! whitespace, it is empty, it is a line comment for that language (`#`
//! for Python, `//` for Rust and Go, including doc comments), or it
//! consists only of the punctuation characters `{}()[],;:`. Every other
//! changed line is executable. Block comments, docstrings, and keyword-only
//! lines such as `else:` stay executable, so the rule can under-report
//! coverage but never over-reports it.
//!
//! Waivers exempt a path from the gated totals only: a waived file keeps
//! its changed, covered, and uncovered lines in the report and in the
//! `all_measured` totals.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, Result, anyhow, bail};
use serde::{Deserialize, Serialize};

use crate::planner::normalize_path;
use crate::protocol::Batch;

/// Report schema identifier.
pub const CHANGED_LINES_SCHEMA: &str = "brigade.verify-changed-lines.v1";
/// Waiver policy schema identifier (the only accepted `schema` value).
pub const CHANGED_LINES_POLICY_SCHEMA: &str = "brigade.verify-changed-lines-policy.v1";
/// RFC 3.6 proposed floor: 80% of changed executable lines, in basis points.
pub const DEFAULT_THRESHOLD_BPS: u32 = 8000;
/// Identifier of the executable-line rule documented in the module docs.
pub const EXECUTABLE_RULE: &str =
    "v1: measured .py/.rs/.go; excludes blank, line-comment, and punctuation-only lines";

const PUNCTUATION_ONLY: &str = "{}()[],;:";

/// How a changed file relates to the base side.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum FileChange {
    Added,
    Modified,
    Renamed,
    Copied,
}

/// One added or modified line on the new-file side.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AddedLine {
    pub line: u64,
    pub text: String,
}

/// One file with at least one added/modified line.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DiffFile {
    pub path: String,
    pub old_path: Option<String>,
    pub change: FileChange,
    pub added: Vec<AddedLine>,
}

/// Parsed new-side view of a unified diff. All lists are sorted by path.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ParsedDiff {
    pub files: Vec<DiffFile>,
    pub binary_files: Vec<String>,
    pub deleted_files: Vec<String>,
}

#[derive(Default)]
struct Section {
    start_line: usize,
    git_new: Option<String>,
    git_old: Option<String>,
    minus_seen: bool,
    plus_seen: bool,
    old_path: Option<String>,
    new_path: Option<String>,
    old_is_null: bool,
    new_is_null: bool,
    rename_from: Option<String>,
    rename_to: Option<String>,
    copy_from: Option<String>,
    copy_to: Option<String>,
    new_file: bool,
    deleted: bool,
    binary: bool,
    hunks: usize,
    last_new_end: u64,
    last_old_end: u64,
    added: Vec<AddedLine>,
}

enum State {
    Outside,
    Header,
    ExpectPlus,
    InHunk {
        old_left: u64,
        new_left: u64,
        new_line: u64,
    },
    AfterHunk,
    BinaryPatch,
}

/// Parse `git diff --unified=0` output (default `a/` and `b/` prefixes)
/// into the added/modified lines of each new-side file. Strict: any line
/// the parser cannot account for is an error naming its 1-based line.
pub fn parse_unified_diff(text: &str) -> Result<ParsedDiff> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let mut lines: Vec<&str> = text.split('\n').collect();
    if lines.last() == Some(&"") {
        lines.pop();
    }
    let mut out = ParsedDiff::default();
    let mut seen_paths = BTreeSet::new();
    let mut section: Option<Section> = None;
    let mut state = State::Outside;
    for (idx, raw) in lines.iter().enumerate() {
        let n = idx + 1;
        let line = raw.strip_suffix('\r').unwrap_or(raw);
        if let State::InHunk {
            old_left,
            new_left,
            new_line,
        } = &mut state
        {
            let sec = section.as_mut().expect("hunk inside a section");
            match line.as_bytes().first() {
                Some(b'+') => {
                    if *new_left == 0 {
                        bail!("diff line {n}: more added lines than the hunk header new count");
                    }
                    sec.added.push(AddedLine {
                        line: *new_line,
                        text: line[1..].to_string(),
                    });
                    *new_line += 1;
                    *new_left -= 1;
                }
                Some(b'-') => {
                    if *old_left == 0 {
                        bail!("diff line {n}: more removed lines than the hunk header old count");
                    }
                    *old_left -= 1;
                }
                Some(b' ') => {
                    if *old_left == 0 || *new_left == 0 {
                        bail!("diff line {n}: context line exceeds the hunk header counts");
                    }
                    *old_left -= 1;
                    *new_left -= 1;
                    *new_line += 1;
                }
                Some(b'\\') => {}
                _ => bail!(
                    "diff line {n}: hunk ended early ({old_left} old and {new_left} new lines still expected)"
                ),
            }
            if *old_left == 0 && *new_left == 0 {
                state = State::AfterHunk;
            }
            continue;
        }
        if let Some(rest) = line.strip_prefix("diff --git ") {
            if let Some(sec) = section.take() {
                finish_section(sec, &mut out, &mut seen_paths)?;
            }
            let (git_old, git_new) = match parse_git_header_paths(rest) {
                Some((o, nw)) => (Some(o), Some(nw)),
                None => {
                    // Ambiguous unquoted paths (spaces in a rename) still
                    // need the default a/ and b/ prefixes.
                    let prefixed = (rest.starts_with("a/") || rest.starts_with("\"a/"))
                        && (rest.contains(" b/") || rest.contains(" \"b/"));
                    if !prefixed {
                        bail!("diff line {n}: \"diff --git\" header lacks a/ and b/ prefixes");
                    }
                    (None, None)
                }
            };
            section = Some(Section {
                start_line: n,
                git_old,
                git_new,
                ..Section::default()
            });
            state = State::Header;
            continue;
        }
        if line.starts_with("diff --cc ") || line.starts_with("diff --combined ") {
            bail!("diff line {n}: combined (merge) diffs are not supported");
        }
        match state {
            State::InHunk { .. } => unreachable!("handled above"),
            State::Outside => {
                if !line.trim().is_empty() {
                    bail!("diff line {n}: expected a \"diff --git\" header, got {line:?}");
                }
            }
            State::BinaryPatch => {}
            State::ExpectPlus => {
                let Some(rest) = line.strip_prefix("+++ ") else {
                    bail!("diff line {n}: \"---\" header must be followed by \"+++\"");
                };
                let sec = section.as_mut().expect("section");
                let path = parse_side_path(rest, "b/", n)?;
                sec.plus_seen = true;
                sec.new_is_null = path.is_none();
                sec.new_path = path;
                state = State::Header;
            }
            State::AfterHunk | State::Header => {
                let sec = section.as_mut().expect("section");
                if line.starts_with("@@") {
                    if line.starts_with("@@@") {
                        bail!("diff line {n}: combined (merge) hunks are not supported");
                    }
                    if !sec.plus_seen {
                        bail!("diff line {n}: hunk before the \"---\"/\"+++\" headers");
                    }
                    let (old_start, old_count, new_start, new_count) = parse_hunk_header(line, n)?;
                    if old_count == 0 && new_count == 0 {
                        bail!("diff line {n}: empty hunk");
                    }
                    if new_count > 0 && new_start == 0 {
                        bail!("diff line {n}: hunk new start 0 with a non-zero count");
                    }
                    if old_count > 0 && old_start == 0 {
                        bail!("diff line {n}: hunk old start 0 with a non-zero count");
                    }
                    if sec.new_is_null && new_count > 0 {
                        bail!("diff line {n}: added lines in a file deleted on the new side");
                    }
                    if sec.old_is_null && old_count > 0 {
                        bail!("diff line {n}: removed lines in a file absent on the old side");
                    }
                    let in_order = if new_count > 0 {
                        sec.hunks == 0 || new_start > sec.last_new_end
                    } else {
                        new_start >= sec.last_new_end
                    };
                    let old_in_order = if old_count > 0 {
                        sec.hunks == 0 || old_start > sec.last_old_end
                    } else {
                        old_start >= sec.last_old_end
                    };
                    if !in_order || !old_in_order {
                        bail!("diff line {n}: hunk overlaps or precedes the previous hunk");
                    }
                    sec.last_old_end = if old_count > 0 {
                        old_start
                            .checked_add(old_count - 1)
                            .ok_or_else(|| anyhow!("diff line {n}: hunk range overflows"))?
                    } else {
                        old_start
                    };
                    sec.last_new_end = if new_count > 0 {
                        new_start
                            .checked_add(new_count - 1)
                            .ok_or_else(|| anyhow!("diff line {n}: hunk range overflows"))?
                    } else {
                        new_start
                    };
                    sec.hunks += 1;
                    state = State::InHunk {
                        old_left: old_count,
                        new_left: new_count,
                        new_line: new_start,
                    };
                    continue;
                }
                if matches!(state, State::AfterHunk) {
                    if line.starts_with('\\') {
                        continue;
                    }
                    bail!(
                        "diff line {n}: unexpected line after a complete hunk (hunk counts exhausted): {line:?}"
                    );
                }
                parse_extended_header(sec, line, n, &mut state)?;
            }
        }
    }
    match state {
        State::InHunk {
            old_left, new_left, ..
        } => bail!(
            "diff ended inside a hunk ({old_left} old and {new_left} new lines still expected)"
        ),
        State::ExpectPlus => bail!("diff ended after \"---\" without \"+++\""),
        _ => {}
    }
    if let Some(sec) = section.take() {
        finish_section(sec, &mut out, &mut seen_paths)?;
    }
    out.files.sort_by(|a, b| a.path.cmp(&b.path));
    out.binary_files.sort();
    out.deleted_files.sort();
    Ok(out)
}

fn parse_extended_header(sec: &mut Section, line: &str, n: usize, state: &mut State) -> Result<()> {
    const IGNORED: [&str; 5] = [
        "old mode ",
        "new mode ",
        "index ",
        "similarity index ",
        "dissimilarity index ",
    ];
    if IGNORED.iter().any(|p| line.starts_with(p)) {
        return Ok(());
    }
    if sec.minus_seen {
        bail!("diff line {n}: unexpected header after \"---\"/\"+++\": {line:?}");
    }
    if line.starts_with("new file mode ") {
        sec.new_file = true;
    } else if line.starts_with("deleted file mode ") {
        sec.deleted = true;
    } else if let Some(rest) = line.strip_prefix("rename from ") {
        sec.rename_from = Some(parse_bare_path(rest, n)?);
    } else if let Some(rest) = line.strip_prefix("rename to ") {
        sec.rename_to = Some(parse_bare_path(rest, n)?);
    } else if let Some(rest) = line.strip_prefix("copy from ") {
        sec.copy_from = Some(parse_bare_path(rest, n)?);
    } else if let Some(rest) = line.strip_prefix("copy to ") {
        sec.copy_to = Some(parse_bare_path(rest, n)?);
    } else if let Some(rest) = line.strip_prefix("--- ") {
        let path = parse_side_path(rest, "a/", n)?;
        sec.minus_seen = true;
        sec.old_is_null = path.is_none();
        sec.old_path = path;
        *state = State::ExpectPlus;
    } else if line.starts_with("Binary files ") && line.ends_with(" differ") {
        sec.binary = true;
    } else if line == "GIT binary patch" {
        sec.binary = true;
        *state = State::BinaryPatch;
    } else {
        bail!("diff line {n}: unknown diff header line {line:?}");
    }
    Ok(())
}

fn finish_section(sec: Section, out: &mut ParsedDiff, seen: &mut BTreeSet<String>) -> Result<()> {
    let at = sec.start_line;
    if sec.plus_seen && sec.hunks == 0 {
        bail!("diff line {at}: \"---\"/\"+++\" headers without any hunk (truncated diff?)");
    }
    if sec.deleted || sec.new_is_null {
        let old = sec
            .old_path
            .or(sec.git_old)
            .ok_or_else(|| anyhow!("diff line {at}: cannot determine the deleted file path"))?;
        out.deleted_files.push(old);
        return Ok(());
    }
    let to = sec.rename_to.clone().or(sec.copy_to.clone());
    if let (Some(plus), Some(to)) = (&sec.new_path, &to) {
        if plus != to {
            bail!("diff line {at}: \"+++\" path {plus:?} disagrees with rename/copy target {to:?}");
        }
    }
    let path = sec
        .new_path
        .or(to)
        .or(sec.git_new)
        .ok_or_else(|| anyhow!("diff line {at}: cannot determine the new-side file path"))?;
    if !seen.insert(path.clone()) {
        bail!("diff line {at}: file {path:?} appears in more than one diff section");
    }
    if sec.binary {
        out.binary_files.push(path);
        return Ok(());
    }
    if sec.added.is_empty() {
        return Ok(());
    }
    let (change, old_path) = if sec.new_file || sec.old_is_null {
        (FileChange::Added, None)
    } else if let Some(from) = sec.rename_from {
        (FileChange::Renamed, Some(from))
    } else if let Some(from) = sec.copy_from {
        (FileChange::Copied, Some(from))
    } else {
        (FileChange::Modified, None)
    };
    out.files.push(DiffFile {
        path,
        old_path,
        change,
        added: sec.added,
    });
    Ok(())
}

fn parse_hunk_header(line: &str, n: usize) -> Result<(u64, u64, u64, u64)> {
    let bad = || anyhow!("diff line {n}: malformed hunk header {line:?}");
    let body = line.strip_prefix("@@ ").ok_or_else(bad)?;
    let close = body.find(" @@").ok_or_else(bad)?;
    let tail = &body[close + 3..];
    if !(tail.is_empty() || tail.starts_with(' ')) {
        return Err(bad());
    }
    let mut parts = body[..close].split(' ');
    let (Some(old), Some(new), None) = (parts.next(), parts.next(), parts.next()) else {
        return Err(bad());
    };
    let (os, oc) = parse_hunk_range(old.strip_prefix('-').ok_or_else(bad)?).ok_or_else(bad)?;
    let (ns, nc) = parse_hunk_range(new.strip_prefix('+').ok_or_else(bad)?).ok_or_else(bad)?;
    Ok((os, oc, ns, nc))
}

fn parse_hunk_range(s: &str) -> Option<(u64, u64)> {
    let digits = |t: &str| -> Option<u64> {
        if t.is_empty() || !t.bytes().all(|b| b.is_ascii_digit()) {
            return None;
        }
        t.parse().ok()
    };
    match s.split_once(',') {
        Some((start, count)) => Some((digits(start)?, digits(count)?)),
        None => Some((digits(s)?, 1)),
    }
}

/// `---`/`+++` path: `/dev/null`, or the expected `a/`/`b/` prefix plus a
/// path, optionally C-quoted. Git appends a tab after unquoted paths that
/// contain a space; one trailing tab is stripped.
fn parse_side_path(rest: &str, prefix: &str, n: usize) -> Result<Option<String>> {
    if rest == "/dev/null" {
        return Ok(None);
    }
    let raw = if rest.starts_with('"') {
        let (s, tail) = unquote(rest, n)?;
        if !tail.is_empty() {
            bail!("diff line {n}: trailing text after a quoted path");
        }
        s
    } else {
        let s = rest.strip_suffix('\t').unwrap_or(rest);
        if s.contains('\t') {
            bail!("diff line {n}: unsupported tab in path header {rest:?}");
        }
        s.to_string()
    };
    let Some(path) = raw.strip_prefix(prefix) else {
        bail!(
            "diff line {n}: path {raw:?} lacks the {prefix:?} prefix (generate the diff with git's default prefixes; diff.noprefix and diff.mnemonicPrefix are not supported)"
        );
    };
    Ok(Some(repo_path(path, n)?))
}

fn parse_bare_path(rest: &str, n: usize) -> Result<String> {
    let raw = if rest.starts_with('"') {
        let (s, tail) = unquote(rest, n)?;
        if !tail.is_empty() {
            bail!("diff line {n}: trailing text after a quoted path");
        }
        s
    } else {
        rest.to_string()
    };
    repo_path(&raw, n)
}

fn parse_git_header_paths(rest: &str) -> Option<(String, String)> {
    let (a, b) = if rest.starts_with('"') {
        let (a, tail) = unquote(rest, 0).ok()?;
        let tail = tail.strip_prefix(' ')?;
        let b = if tail.starts_with('"') {
            let (b, t) = unquote(tail, 0).ok()?;
            if !t.is_empty() {
                return None;
            }
            b
        } else {
            tail.to_string()
        };
        (a, b)
    } else if rest.ends_with('"') {
        let start = rest.find(" \"")?;
        let (b, t) = unquote(&rest[start + 1..], 0).ok()?;
        if !t.is_empty() {
            return None;
        }
        (rest[..start].to_string(), b)
    } else {
        // Unquoted and ambiguous when paths contain spaces: accept only
        // the symmetric "a/P b/P" form (rename/copy headers cover the rest).
        let len = rest.len();
        if len < 5 || (len - 5) % 2 != 0 {
            return None;
        }
        let plen = (len - 5) / 2;
        let a = rest.get(..plen + 2)?;
        let b = rest.get(plen + 3..)?;
        if rest.as_bytes()[plen + 2] != b' ' || a.get(2..) != b.get(2..) {
            return None;
        }
        (a.to_string(), b.to_string())
    };
    let a = repo_path(a.strip_prefix("a/")?, 0).ok()?;
    let b = repo_path(b.strip_prefix("b/")?, 0).ok()?;
    Some((a, b))
}

/// Decode a git C-quoted path starting at `s[0] == '"'`. Returns the
/// decoded string and the text after the closing quote.
fn unquote(s: &str, n: usize) -> Result<(String, &str)> {
    let bytes = s.as_bytes();
    let mut out = Vec::new();
    let mut i = 1;
    while i < bytes.len() {
        match bytes[i] {
            b'"' => {
                let decoded = String::from_utf8(out)
                    .map_err(|_| anyhow!("diff line {n}: quoted path is not valid UTF-8"))?;
                return Ok((decoded, &s[i + 1..]));
            }
            b'\\' => {
                let esc = *bytes
                    .get(i + 1)
                    .ok_or_else(|| anyhow!("diff line {n}: dangling escape in quoted path"))?;
                let simple = match esc {
                    b'a' => Some(0x07),
                    b'b' => Some(0x08),
                    b't' => Some(b'\t'),
                    b'n' => Some(b'\n'),
                    b'v' => Some(0x0b),
                    b'f' => Some(0x0c),
                    b'r' => Some(b'\r'),
                    b'"' => Some(b'"'),
                    b'\\' => Some(b'\\'),
                    _ => None,
                };
                if let Some(b) = simple {
                    out.push(b);
                    i += 2;
                } else {
                    let oct = bytes
                        .get(i + 1..i + 4)
                        .filter(|d| d.iter().all(|c| (b'0'..=b'7').contains(c)))
                        .ok_or_else(|| anyhow!("diff line {n}: invalid escape in quoted path"))?;
                    let v = u32::from(oct[0] - b'0') * 64
                        + u32::from(oct[1] - b'0') * 8
                        + u32::from(oct[2] - b'0');
                    out.push(
                        u8::try_from(v)
                            .map_err(|_| anyhow!("diff line {n}: octal escape out of range"))?,
                    );
                    i += 4;
                }
            }
            b => {
                out.push(b);
                i += 1;
            }
        }
    }
    bail!("diff line {n}: unterminated quoted path")
}

fn repo_path(raw: &str, n: usize) -> Result<String> {
    let p = normalize_path(raw);
    let b = p.as_bytes();
    let drive = b.len() >= 2 && b[1] == b':' && b[0].is_ascii_alphabetic();
    if p.is_empty() || p.starts_with('/') || p == ".." || p.starts_with("../") || drive {
        bail!("diff line {n}: path {raw:?} is not repo-relative");
    }
    Ok(p)
}

/// Covered line ranges unioned per path across every event stream,
/// shard, and retry. Duplicate and overlapping ranges collapse.
#[derive(Debug, Clone, Default)]
pub struct CoveredUnion {
    ranges: BTreeMap<String, BTreeSet<(u64, u64)>>,
    streams: usize,
    raw_ranges: usize,
}

/// Counts describing the coverage evidence behind a report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoverageInputs {
    pub event_streams: usize,
    pub covered_ranges: usize,
    pub merged_ranges: usize,
    pub covered_paths: usize,
}

impl CoveredUnion {
    pub fn new() -> Self {
        Self::default()
    }

    /// Add every `covered` range of one parsed event stream.
    pub fn add_batch(&mut self, batch: &Batch) {
        self.streams += 1;
        for ev in &batch.events {
            for c in &ev.covered {
                self.add_range(&c.path, c.start_line, c.end_line);
            }
        }
    }

    /// Add one inclusive range. Invalid ranges (start 0 or end < start)
    /// are ignored; the protocol parser already rejects them.
    pub fn add_range(&mut self, path: &str, start: u64, end: u64) {
        if start == 0 || end < start {
            return;
        }
        self.raw_ranges += 1;
        self.ranges
            .entry(normalize_path(path))
            .or_default()
            .insert((start, end));
    }

    /// Sorted, merged (overlapping and adjacent) ranges per path.
    pub fn merged(&self) -> BTreeMap<String, Vec<(u64, u64)>> {
        let mut out = BTreeMap::new();
        for (path, set) in &self.ranges {
            let mut merged: Vec<(u64, u64)> = Vec::new();
            for &(s, e) in set {
                match merged.last_mut() {
                    Some(last) if s <= last.1.saturating_add(1) => last.1 = last.1.max(e),
                    _ => merged.push((s, e)),
                }
            }
            out.insert(path.clone(), merged);
        }
        out
    }

    pub fn inputs(&self) -> CoverageInputs {
        let merged = self.merged();
        CoverageInputs {
            event_streams: self.streams,
            covered_ranges: self.raw_ranges,
            merged_ranges: merged.values().map(Vec::len).sum(),
            covered_paths: merged.len(),
        }
    }
}

fn range_contains(ranges: &[(u64, u64)], line: u64) -> bool {
    let idx = ranges.partition_point(|&(s, _)| s <= line);
    idx > 0 && ranges[idx - 1].1 >= line
}

/// Whether a waiver names one exact file or a directory prefix.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WaiverKind {
    Path,
    Prefix,
}

/// One validated per-path waiver.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Waiver {
    pub kind: WaiverKind,
    pub pattern: String,
    pub reason: String,
}

/// A strictly validated changed-line policy.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ChangedLinesPolicy {
    pub threshold_bps: Option<u32>,
    pub waivers: Vec<Waiver>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawPolicy {
    schema: String,
    #[serde(default)]
    threshold_bps: Option<u32>,
    #[serde(default)]
    waivers: Vec<RawWaiver>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct RawWaiver {
    #[serde(default)]
    path: Option<String>,
    #[serde(default)]
    prefix: Option<String>,
    reason: String,
}

/// Parse and validate a policy document. Unknown fields, a foreign
/// schema, an out-of-range threshold, a waiver naming both or neither of
/// `path`/`prefix`, an empty reason, a non-canonical or non-repo-relative
/// pattern, a glob character, or a duplicate pattern is refused.
pub fn parse_policy(text: &str, source: &str) -> Result<ChangedLinesPolicy> {
    let text = text.strip_prefix('\u{feff}').unwrap_or(text);
    let raw: RawPolicy =
        serde_json::from_str(text).with_context(|| format!("{source}: invalid policy JSON"))?;
    if raw.schema != CHANGED_LINES_POLICY_SCHEMA {
        bail!(
            "{source}: policy schema must be {CHANGED_LINES_POLICY_SCHEMA:?}, got {:?}",
            raw.schema
        );
    }
    if let Some(t) = raw.threshold_bps {
        validate_threshold(t).with_context(|| format!("{source}: threshold_bps"))?;
    }
    let mut seen = BTreeSet::new();
    let mut waivers = Vec::new();
    for (i, w) in raw.waivers.into_iter().enumerate() {
        let at = format!("{source}: waivers[{i}]");
        let (kind, pattern) = match (w.path, w.prefix) {
            (Some(p), None) => (WaiverKind::Path, p),
            (None, Some(p)) => (WaiverKind::Prefix, p),
            _ => bail!("{at}: set exactly one of \"path\" or \"prefix\""),
        };
        if w.reason.trim().is_empty() {
            bail!("{at}: \"reason\" must not be empty");
        }
        if pattern.contains(['*', '?', '[', ']']) {
            bail!("{at}: globs are not supported in {pattern:?}");
        }
        let stem = match kind {
            WaiverKind::Path => pattern.as_str(),
            WaiverKind::Prefix => pattern
                .strip_suffix('/')
                .with_context(|| format!("{at}: prefix {pattern:?} must end with '/'"))?,
        };
        let canonical = repo_path(stem, 0)
            .map_err(|_| anyhow!("{at}: pattern {pattern:?} is not a repo-relative path"))?;
        if canonical != stem {
            bail!("{at}: pattern {pattern:?} is not in canonical form ({canonical:?})");
        }
        if !seen.insert(pattern.clone()) {
            bail!("{at}: duplicate waiver pattern {pattern:?}");
        }
        waivers.push(Waiver {
            kind,
            pattern,
            reason: w.reason.trim().to_string(),
        });
    }
    waivers.sort_by(|a, b| a.pattern.cmp(&b.pattern));
    Ok(ChangedLinesPolicy {
        threshold_bps: raw.threshold_bps,
        waivers,
    })
}

/// Threshold must be between 0 and 10000 basis points.
pub fn validate_threshold(bps: u32) -> Result<()> {
    if bps > 10_000 {
        bail!("threshold must be between 0 and 10000 basis points (got {bps})");
    }
    Ok(())
}

impl ChangedLinesPolicy {
    /// Exact path waiver first, otherwise the longest matching prefix.
    pub fn waiver_for(&self, path: &str) -> Option<&Waiver> {
        self.waivers
            .iter()
            .find(|w| w.kind == WaiverKind::Path && w.pattern == path)
            .or_else(|| {
                self.waivers
                    .iter()
                    .filter(|w| w.kind == WaiverKind::Prefix && path.starts_with(&w.pattern))
                    .max_by_key(|w| w.pattern.len())
            })
    }
}

/// Language of a measured file, chosen by extension.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Language {
    Python,
    Rust,
    Go,
}

/// Measured language for `path`, or `None` when changed lines in it are
/// reported as unmeasured.
pub fn language_for(path: &str) -> Option<Language> {
    let name = path.rsplit('/').next().unwrap_or(path);
    let ext = name.rsplit_once('.')?.1.to_ascii_lowercase();
    match ext.as_str() {
        "py" => Some(Language::Python),
        "rs" => Some(Language::Rust),
        "go" => Some(Language::Go),
        _ => None,
    }
}

/// The executable-line rule (see module docs).
pub fn is_executable(lang: Language, text: &str) -> bool {
    let t = text.trim();
    if t.is_empty() {
        return false;
    }
    let comment = match lang {
        Language::Python => t.starts_with('#'),
        Language::Rust | Language::Go => t.starts_with("//"),
    };
    if comment {
        return false;
    }
    !t.chars().all(|c| PUNCTUATION_ONLY.contains(c))
}

/// Threshold evaluation, reported as data and never enforced here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangedLinesStatus {
    /// Gated executable changed lines meet the threshold.
    Pass,
    /// Gated executable changed lines fall below the threshold.
    BelowThreshold,
    /// No executable changed line exists in any measured file.
    NoChangedLines,
    /// Executable changed lines exist, but every one is in a waived file.
    AllWaived,
}

impl ChangedLinesStatus {
    pub fn label(self) -> &'static str {
        match self {
            Self::Pass => "pass",
            Self::BelowThreshold => "below_threshold",
            Self::NoChangedLines => "no_changed_lines",
            Self::AllWaived => "all_waived",
        }
    }
}

/// Where the effective threshold came from.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ThresholdSource {
    Default,
    Policy,
    Cli,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct CoverageTotals {
    pub files: usize,
    pub executable_lines: u64,
    pub covered_lines: u64,
    pub uncovered_lines: u64,
    /// Floor of covered * 10000 / executable; null when nothing counts.
    pub rate_bps: Option<u32>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct FileCoverage {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    pub change: FileChange,
    pub language: Language,
    pub changed_lines: u64,
    pub executable_lines: u64,
    pub covered_lines: u64,
    pub rate_bps: Option<u32>,
    /// Whether any covered range exists for this path at all.
    pub coverage_observed: bool,
    pub uncovered_lines: Vec<u64>,
    pub non_executable_lines: Vec<u64>,
    /// Waiver that exempts this file from the gated totals only.
    pub waiver: Option<Waiver>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct UnmeasuredFile {
    pub path: String,
    pub change: FileChange,
    pub changed_lines: Vec<u64>,
}

/// Provenance of the waiver policy. The engine never treats a policy as
/// base-pinned on its own: `authority` is `caller_supplied`, and a caller
/// that reads it from a Phase 2A snapshot `control/` directory can match
/// `sha256` against that manifest's control file record.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyProvenance {
    pub path: String,
    pub sha256: String,
    pub authority: &'static str,
    pub waivers: usize,
}

/// Provenance of the diff input.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct DiffProvenance {
    pub sha256: String,
    pub base: Option<String>,
    pub head: Option<String>,
}

/// Deterministic changed-line coverage report.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ChangedLinesReport {
    pub schema: &'static str,
    pub mode: &'static str,
    pub status: ChangedLinesStatus,
    pub threshold_bps: u32,
    pub threshold_source: ThresholdSource,
    pub executable_rule: &'static str,
    /// Totals excluding waived files; the threshold applies to these.
    pub gated: CoverageTotals,
    /// Totals over every measured file, waived or not.
    pub all_measured: CoverageTotals,
    pub files: Vec<FileCoverage>,
    pub unmeasured_files: Vec<UnmeasuredFile>,
    pub binary_files: Vec<String>,
    pub deleted_files: Vec<String>,
    pub unused_waivers: Vec<String>,
    pub coverage: CoverageInputs,
    pub diff: Option<DiffProvenance>,
    pub policy: Option<PolicyProvenance>,
}

fn rate_bps(covered: u64, executable: u64) -> Option<u32> {
    if executable == 0 {
        return None;
    }
    Some((u128::from(covered) * 10_000 / u128::from(executable)) as u32)
}

fn totals(files: &[&FileCoverage]) -> CoverageTotals {
    let executable: u64 = files.iter().map(|f| f.executable_lines).sum();
    let covered: u64 = files.iter().map(|f| f.covered_lines).sum();
    CoverageTotals {
        files: files.iter().filter(|f| f.executable_lines > 0).count(),
        executable_lines: executable,
        covered_lines: covered,
        uncovered_lines: executable - covered,
        rate_bps: rate_bps(covered, executable),
    }
}

/// Compute the changed-line coverage report. Threshold precedence:
/// `threshold_override` (CLI), then the policy, then
/// [`DEFAULT_THRESHOLD_BPS`]. Pass means covered * 10000 >= threshold *
/// executable over the gated (non-waived) lines, computed exactly.
pub fn changed_line_coverage(
    diff: &ParsedDiff,
    coverage: &CoveredUnion,
    policy: Option<&ChangedLinesPolicy>,
    threshold_override: Option<u32>,
) -> Result<ChangedLinesReport> {
    let (threshold_bps, threshold_source) =
        match (threshold_override, policy.and_then(|p| p.threshold_bps)) {
            (Some(t), _) => (t, ThresholdSource::Cli),
            (None, Some(t)) => (t, ThresholdSource::Policy),
            (None, None) => (DEFAULT_THRESHOLD_BPS, ThresholdSource::Default),
        };
    validate_threshold(threshold_bps)?;
    let merged = coverage.merged();
    let mut files = Vec::new();
    let mut unmeasured_files = Vec::new();
    let mut used_waivers = BTreeSet::new();
    for f in &diff.files {
        let waiver = policy.and_then(|p| p.waiver_for(&f.path)).cloned();
        if let Some(w) = &waiver {
            used_waivers.insert(w.pattern.clone());
        }
        let Some(language) = language_for(&f.path) else {
            unmeasured_files.push(UnmeasuredFile {
                path: f.path.clone(),
                change: f.change,
                changed_lines: f.added.iter().map(|l| l.line).collect(),
            });
            continue;
        };
        let ranges = merged.get(&f.path).map(Vec::as_slice).unwrap_or(&[]);
        let mut uncovered = Vec::new();
        let mut non_executable = Vec::new();
        let mut executable = 0u64;
        for l in &f.added {
            if !is_executable(language, &l.text) {
                non_executable.push(l.line);
                continue;
            }
            executable += 1;
            if !range_contains(ranges, l.line) {
                uncovered.push(l.line);
            }
        }
        let covered = executable - uncovered.len() as u64;
        files.push(FileCoverage {
            path: f.path.clone(),
            old_path: f.old_path.clone(),
            change: f.change,
            language,
            changed_lines: f.added.len() as u64,
            executable_lines: executable,
            covered_lines: covered,
            rate_bps: rate_bps(covered, executable),
            coverage_observed: !ranges.is_empty(),
            uncovered_lines: uncovered,
            non_executable_lines: non_executable,
            waiver,
        });
    }
    let all: Vec<&FileCoverage> = files.iter().collect();
    let gated_files: Vec<&FileCoverage> = files.iter().filter(|f| f.waiver.is_none()).collect();
    let all_measured = totals(&all);
    let gated = totals(&gated_files);
    let status = if all_measured.executable_lines == 0 {
        ChangedLinesStatus::NoChangedLines
    } else if gated.executable_lines == 0 {
        ChangedLinesStatus::AllWaived
    } else if u128::from(gated.covered_lines) * 10_000
        >= u128::from(threshold_bps) * u128::from(gated.executable_lines)
    {
        ChangedLinesStatus::Pass
    } else {
        ChangedLinesStatus::BelowThreshold
    };
    let unused_waivers = policy
        .map(|p| {
            p.waivers
                .iter()
                .filter(|w| !used_waivers.contains(&w.pattern))
                .map(|w| w.pattern.clone())
                .collect()
        })
        .unwrap_or_default();
    Ok(ChangedLinesReport {
        schema: CHANGED_LINES_SCHEMA,
        mode: "shadow",
        status,
        threshold_bps,
        threshold_source,
        executable_rule: EXECUTABLE_RULE,
        gated,
        all_measured,
        files,
        unmeasured_files,
        binary_files: diff.binary_files.clone(),
        deleted_files: diff.deleted_files.clone(),
        unused_waivers,
        coverage: coverage.inputs(),
        diff: None,
        policy: None,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::protocol::parse_batch;

    fn lines(d: &ParsedDiff, path: &str) -> Vec<u64> {
        d.files
            .iter()
            .find(|f| f.path == path)
            .map(|f| f.added.iter().map(|l| l.line).collect())
            .unwrap_or_default()
    }

    fn union(ranges: &[(&str, u64, u64)]) -> CoveredUnion {
        let mut u = CoveredUnion::new();
        for (p, s, e) in ranges {
            u.add_range(p, *s, *e);
        }
        u
    }

    const MULTI: &str = concat!(
        "diff --git a/src/a.py b/src/a.py\n",
        "index 1111111..2222222 100644\n",
        "--- a/src/a.py\n",
        "+++ b/src/a.py\n",
        "@@ -2 +2 @@ def f():\n",
        "-    return 1\n",
        "+    return 2\n",
        "@@ -5,0 +6,3 @@ def g():\n",
        "+\n",
        "+# comment\n",
        "+x = 1\n",
        "@@ -9,2 +12,0 @@\n",
        "-old1\n",
        "-old2\n",
        "@@ -20 +20,2 @@\n",
        "-y = 0\n",
        "+y = 1\n",
        "+z = 2\n",
        "\\ No newline at end of file\n",
    );

    #[test]
    fn multi_hunk_zero_context_collects_new_side_lines() {
        let d = parse_unified_diff(MULTI).unwrap();
        assert_eq!(d.files.len(), 1);
        assert_eq!(d.files[0].change, FileChange::Modified);
        assert_eq!(lines(&d, "src/a.py"), vec![2, 6, 7, 8, 20, 21]);
    }

    #[test]
    fn crlf_and_bom_input_parse_identically() {
        let crlf = format!("\u{feff}{}", MULTI.replace('\n', "\r\n"));
        let a = parse_unified_diff(MULTI).unwrap();
        let b = parse_unified_diff(&crlf).unwrap();
        assert_eq!(a, b);
        assert_eq!(b.files[0].added[0].text, "    return 2");
    }

    #[test]
    fn hunk_with_context_lines_counts_both_sides() {
        let text = concat!(
            "diff --git a/m.rs b/m.rs\n",
            "--- a/m.rs\n",
            "+++ b/m.rs\n",
            "@@ -1,3 +1,4 @@\n",
            " fn a() {\n",
            "-    old();\n",
            "+    new();\n",
            "+    more();\n",
            " }\n",
        );
        let d = parse_unified_diff(text).unwrap();
        assert_eq!(lines(&d, "m.rs"), vec![2, 3]);
    }

    #[test]
    fn renames_copies_deletions_binary_and_quoted_paths() {
        let text = concat!(
            "diff --git a/bin.dat b/bin.dat\n",
            "index bdc955b..8835708 100644\n",
            "Binary files a/bin.dat and b/bin.dat differ\n",
            "diff --git a/gone.py b/gone.py\n",
            "deleted file mode 100644\n",
            "index 1..0\n",
            "--- a/gone.py\n",
            "+++ /dev/null\n",
            "@@ -1,2 +0,0 @@\n",
            "-a\n",
            "-b\n",
            "diff --git a/old.py b/new.py\n",
            "similarity index 50%\n",
            "rename from old.py\n",
            "rename to new.py\n",
            "--- a/old.py\n",
            "+++ b/new.py\n",
            "@@ -1,0 +2 @@ k\n",
            "+z = 1\n",
            "diff --git a/src/base.py b/src/copy.py\n",
            "similarity index 90%\n",
            "copy from src/base.py\n",
            "copy to src/copy.py\n",
            "--- a/src/base.py\n",
            "+++ b/src/copy.py\n",
            "@@ -3 +3 @@\n",
            "-q = 0\n",
            "+q = 1\n",
            "diff --git a/pure_old.py b/pure_new.py\n",
            "similarity index 100%\n",
            "rename from pure_old.py\n",
            "rename to pure_new.py\n",
            "diff --git \"a/t\\tab.py\" \"b/t\\tab.py\"\n",
            "new file mode 100644\n",
            "--- /dev/null\n",
            "+++ \"b/t\\tab.py\"\n",
            "@@ -0,0 +1 @@\n",
            "+tab = 1\n",
            "diff --git a/x y.py b/x y.py\n",
            "old mode 100644\n",
            "new mode 100755\n",
            "--- a/x y.py\t\n",
            "+++ b/x y.py\t\n",
            "@@ -2 +2 @@\n",
            "-b\n",
            "+B = 1\n",
            "diff --git a/img.png b/img.png\n",
            "new file mode 100644\n",
            "GIT binary patch\n",
            "literal 3\n",
            "KcmZ>Y%m4rY2LJ#7\n",
            "\n",
            "literal 0\n",
            "HcmV?d00001\n",
            "\n",
        );
        let d = parse_unified_diff(text).unwrap();
        assert_eq!(d.binary_files, vec!["bin.dat", "img.png"]);
        assert_eq!(d.deleted_files, vec!["gone.py"]);
        let paths: Vec<&str> = d.files.iter().map(|f| f.path.as_str()).collect();
        assert_eq!(paths, vec!["new.py", "src/copy.py", "t\tab.py", "x y.py"]);
        assert_eq!(d.files[0].change, FileChange::Renamed);
        assert_eq!(d.files[0].old_path.as_deref(), Some("old.py"));
        assert_eq!(d.files[1].change, FileChange::Copied);
        assert_eq!(d.files[2].change, FileChange::Added);
        assert_eq!(lines(&d, "new.py"), vec![2]);
        assert_eq!(lines(&d, "x y.py"), vec![2]);
    }

    #[test]
    fn malformed_diffs_are_refused_loudly() {
        let head = "diff --git a/a.py b/a.py\n--- a/a.py\n+++ b/a.py\n";
        let cases = [
            // hunk ends early (count says 2 added, only 1 present)
            format!("{head}@@ -1 +1,2 @@\n-a\n+b\n"),
            // too many added lines for the header count
            format!("{head}@@ -1 +1 @@\n-a\n+b\n+c\n"),
            // too many removed lines
            format!("{head}@@ -1 +1 @@\n-a\n-x\n+b\n"),
            // malformed header numbers
            format!("{head}@@ -1 +x,2 @@\n+b\n"),
            format!("{head}@@ -1 +1,-2 @@\n"),
            format!("{head}@@ -1 +1\n+b\n"),
            format!("{head}@@ -1 +1 @@x\n-a\n+b\n"),
            // empty hunk
            format!("{head}@@ -1,0 +1,0 @@\n"),
            // overlapping / out-of-order hunks
            format!("{head}@@ -5 +5 @@\n-a\n+b\n@@ -1 +1 @@\n-a\n+b\n"),
            // unprefixed lines inside a hunk
            format!("{head}@@ -1,2 +1,2 @@\n-a\n\n+b\n"),
            // garbage after a complete hunk
            format!("{head}@@ -1 +1 @@\n-a\n+b\n+c\n"),
            // hunk before ---/+++
            "diff --git a/a.py b/a.py\n@@ -1 +1 @@\n-a\n+b\n".to_string(),
            // missing +++
            "diff --git a/a.py b/a.py\n--- a/a.py\n@@ -1 +1 @@\n".to_string(),
            // noprefix diff
            "diff --git a.py a.py\n--- a.py\n+++ a.py\n@@ -1 +1 @@\n-a\n+b\n".to_string(),
            // absolute / escaping paths
            "diff --git a/../x.py b/../x.py\n--- a/../x.py\n+++ b/../x.py\n@@ -1 +1 @@\n-a\n+b\n"
                .to_string(),
            // added lines on a deleted file
            "diff --git a/a.py b/a.py\n--- a/a.py\n+++ /dev/null\n@@ -1 +1 @@\n-a\n+b\n"
                .to_string(),
            // combined diff
            "diff --cc a.py\n".to_string(),
            format!("{head}@@@ -1 -1 +1 @@@\n"),
            // unknown header and non-diff preamble
            "diff --git a/a.py b/a.py\nmystery header\n".to_string(),
            "From abc Mon Sep 17 00:00:00 2001\n".to_string(),
            // duplicate file sections
            format!("{head}@@ -1 +1 @@\n-a\n+b\n{head}@@ -3 +3 @@\n-a\n+b\n"),
            // truncated at EOF
            format!("{head}@@ -1,3 +1,3 @@\n-a\n"),
            // truncated after +++ (also before a following section)
            head.to_string(),
            format!("{head}diff --git a/b.py b/b.py\n--- a/b.py\n+++ b/b.py\n@@ -1 +1 @@\n-a\n+b\n"),
            // hunks overlapping on the old side only
            format!("{head}@@ -1,3 +1 @@\n-a\n-b\n-c\n+d\n@@ -2 +5 @@\n-e\n+f\n"),
            // noprefix rename-only section
            "diff --git old.py new.py\nsimilarity index 100%\nrename from old.py\nrename to new.py\n"
                .to_string(),
        ];
        for (i, text) in cases.iter().enumerate() {
            assert!(
                parse_unified_diff(text).is_err(),
                "case {i} must be refused: {text:?}"
            );
        }
    }

    #[test]
    fn rename_with_spaces_keeps_ambiguous_header() {
        let text = concat!(
            "diff --git a/x y.py b/z w.py\n",
            "similarity index 90%\n",
            "rename from x y.py\n",
            "rename to z w.py\n",
            "--- a/x y.py\n",
            "+++ b/z w.py\n",
            "@@ -1,0 +2 @@\n",
            "+k = 1\n",
            "@@ -3 +3,0 @@\n",
            "-gone\n",
        );
        let d = parse_unified_diff(text).unwrap();
        assert_eq!(d.files[0].old_path.as_deref(), Some("x y.py"));
        assert_eq!(lines(&d, "z w.py"), vec![2]);
    }

    #[test]
    fn empty_diff_is_valid_and_reports_no_changed_lines() {
        for text in ["", "\n", "\u{feff}"] {
            let d = parse_unified_diff(text).unwrap();
            assert!(d.files.is_empty());
            let r = changed_line_coverage(&d, &CoveredUnion::new(), None, None).unwrap();
            assert_eq!(r.status, ChangedLinesStatus::NoChangedLines);
            assert_eq!(r.gated.rate_bps, None);
        }
    }

    #[test]
    fn covered_union_merges_across_streams_shards_and_retries() {
        let shard0 = parse_batch(
            concat!(
                "{\"event\":\"fail\",\"nodeid\":\"t.py::a\",\"duration_s\":1,\"retry\":0,\"covered\":[[\"src/a.py\",1,3]]}\n",
                "{\"event\":\"pass\",\"nodeid\":\"t.py::a\",\"duration_s\":1,\"retry\":1,\"covered\":[[\"src/a.py\",1,3],[\"src/a.py\",4,5]]}\n",
            ),
            "shard0.jsonl",
        )
        .unwrap();
        let shard1 = parse_batch(
            "{\"event\":\"pass\",\"nodeid\":\"t.py::b\",\"duration_s\":1,\"retry\":0,\"covered\":[[\"./src//a.py\",2,8],[\"src/b.py\",10,10]]}\n",
            "shard1.jsonl",
        )
        .unwrap();
        let mut u = CoveredUnion::new();
        u.add_batch(&shard0);
        u.add_batch(&shard1);
        u.add_batch(&shard1);
        let m = u.merged();
        assert_eq!(m["src/a.py"], vec![(1, 8)]);
        assert_eq!(m["src/b.py"], vec![(10, 10)]);
        let inputs = u.inputs();
        assert_eq!(inputs.event_streams, 3);
        assert_eq!(inputs.covered_paths, 2);
        assert_eq!(inputs.merged_ranges, 2);
        assert_eq!(inputs.covered_ranges, 7);
        let disjoint = union(&[("a", 1, 2), ("a", 5, 6), ("a", 3, 3)]);
        assert_eq!(disjoint.merged()["a"], vec![(1, 3), (5, 6)]);
        assert!(range_contains(&[(1, 3), (5, 6)], 5));
        assert!(!range_contains(&[(1, 3), (5, 6)], 4));
        assert!(!range_contains(&[(1, 3), (5, 6)], 7));
    }

    #[test]
    fn executable_rule_and_unmeasured_files() {
        assert!(!is_executable(Language::Python, "   "));
        assert!(!is_executable(Language::Python, "  # note"));
        assert!(!is_executable(Language::Python, "    ):"));
        assert!(is_executable(Language::Python, "else:"));
        assert!(is_executable(Language::Rust, "#[derive(Debug)]"));
        assert!(!is_executable(Language::Rust, "/// doc"));
        assert!(!is_executable(Language::Go, "});"));
        assert!(is_executable(Language::Go, "x := 1"));
        assert_eq!(language_for("a/B.PY"), Some(Language::Python));
        assert_eq!(language_for("README.md"), None);
        assert_eq!(language_for("Makefile"), None);
        let text = concat!(
            "diff --git a/README.md b/README.md\n--- a/README.md\n+++ b/README.md\n",
            "@@ -1 +1,2 @@\n-a\n+b\n+c\n",
        );
        let d = parse_unified_diff(text).unwrap();
        let r = changed_line_coverage(&d, &CoveredUnion::new(), None, None).unwrap();
        assert_eq!(r.status, ChangedLinesStatus::NoChangedLines);
        assert_eq!(r.unmeasured_files[0].changed_lines, vec![1, 2]);
    }

    fn report_for(covered: &[(&str, u64, u64)], threshold: Option<u32>) -> ChangedLinesReport {
        let d = parse_unified_diff(MULTI).unwrap();
        changed_line_coverage(&d, &union(covered), None, threshold).unwrap()
    }

    #[test]
    fn report_counts_rates_and_sorted_uncovered_lines() {
        // Executable changed lines: 2, 8, 20, 21 (6 blank, 7 comment).
        let r = report_for(&[("src/a.py", 2, 2), ("src/a.py", 20, 30)], None);
        let f = &r.files[0];
        assert_eq!(f.changed_lines, 6);
        assert_eq!(f.executable_lines, 4);
        assert_eq!(f.covered_lines, 3);
        assert_eq!(f.uncovered_lines, vec![8]);
        assert_eq!(f.non_executable_lines, vec![6, 7]);
        assert!(f.coverage_observed);
        assert_eq!(r.gated.rate_bps, Some(7500));
        assert_eq!(r.status, ChangedLinesStatus::BelowThreshold);
        assert_eq!(r.threshold_bps, DEFAULT_THRESHOLD_BPS);
        assert_eq!(r.threshold_source, ThresholdSource::Default);
    }

    #[test]
    fn threshold_boundary_is_exact() {
        // 3 of 4 covered = exactly 7500 bps.
        let covered = [("src/a.py", 2, 2), ("src/a.py", 20, 30)];
        assert_eq!(
            report_for(&covered, Some(7500)).status,
            ChangedLinesStatus::Pass
        );
        assert_eq!(
            report_for(&covered, Some(7501)).status,
            ChangedLinesStatus::BelowThreshold
        );
        assert_eq!(
            report_for(&covered, Some(0)).status,
            ChangedLinesStatus::Pass
        );
        let all = [("src/a.py", 1, 100)];
        let r = report_for(&all, Some(10_000));
        assert_eq!(r.status, ChangedLinesStatus::Pass);
        assert_eq!(r.gated.rate_bps, Some(10_000));
        assert_eq!(report_for(&[], Some(0)).status, ChangedLinesStatus::Pass);
        let d = parse_unified_diff(MULTI).unwrap();
        assert!(changed_line_coverage(&d, &CoveredUnion::new(), None, Some(10_001)).is_err());
    }

    fn policy(json: &str) -> Result<ChangedLinesPolicy> {
        parse_policy(json, "policy.json")
    }

    #[test]
    fn waivers_exempt_threshold_but_keep_lines_visible() {
        let text = format!(
            "{MULTI}{}",
            concat!(
                "diff --git a/engines/x/lib.rs b/engines/x/lib.rs\n",
                "--- a/engines/x/lib.rs\n+++ b/engines/x/lib.rs\n",
                "@@ -1 +1,2 @@\n-a\n+let a = 1;\n+let b = 2;\n",
            )
        );
        let d = parse_unified_diff(&text).unwrap();
        let p = policy(&format!(
            "{{\"schema\":\"{CHANGED_LINES_POLICY_SCHEMA}\",\"threshold_bps\":5000,\"waivers\":[{{\"prefix\":\"engines/x/\",\"reason\":\"generated\"}},{{\"path\":\"docs/unused.py\",\"reason\":\"later\"}}]}}"
        ))
        .unwrap();
        let cov = union(&[("src/a.py", 1, 100)]);
        let r = changed_line_coverage(&d, &cov, Some(&p), None).unwrap();
        assert_eq!(r.threshold_bps, 5000);
        assert_eq!(r.threshold_source, ThresholdSource::Policy);
        let waived = r
            .files
            .iter()
            .find(|f| f.path == "engines/x/lib.rs")
            .unwrap();
        assert_eq!(waived.waiver.as_ref().unwrap().pattern, "engines/x/");
        assert_eq!(waived.uncovered_lines, vec![1, 2]);
        assert_eq!(r.gated.executable_lines, 4);
        assert_eq!(r.gated.covered_lines, 4);
        assert_eq!(r.all_measured.executable_lines, 6);
        assert_eq!(r.all_measured.uncovered_lines, 2);
        assert_eq!(r.status, ChangedLinesStatus::Pass);
        assert_eq!(r.unused_waivers, vec!["docs/unused.py"]);
        // CLI override beats policy.
        let r = changed_line_coverage(&d, &cov, Some(&p), Some(9000)).unwrap();
        assert_eq!(r.threshold_source, ThresholdSource::Cli);
        // Every gated line waived: explicit all_waived, never a pass.
        let all = policy(&format!(
            "{{\"schema\":\"{CHANGED_LINES_POLICY_SCHEMA}\",\"waivers\":[{{\"prefix\":\"engines/x/\",\"reason\":\"r\"}},{{\"path\":\"src/a.py\",\"reason\":\"r\"}}]}}"
        ))
        .unwrap();
        let r = changed_line_coverage(&d, &CoveredUnion::new(), Some(&all), None).unwrap();
        assert_eq!(r.status, ChangedLinesStatus::AllWaived);
        assert_eq!(r.gated.rate_bps, None);
        assert_eq!(r.all_measured.uncovered_lines, 6);
        // Exact path beats prefix; longest prefix wins.
        let p = policy(&format!(
            "{{\"schema\":\"{CHANGED_LINES_POLICY_SCHEMA}\",\"waivers\":[{{\"prefix\":\"a/\",\"reason\":\"short\"}},{{\"prefix\":\"a/b/\",\"reason\":\"long\"}},{{\"path\":\"a/b/c.py\",\"reason\":\"exact\"}}]}}"
        ))
        .unwrap();
        assert_eq!(p.waiver_for("a/b/c.py").unwrap().reason, "exact");
        assert_eq!(p.waiver_for("a/b/d.py").unwrap().reason, "long");
        assert_eq!(p.waiver_for("a/z.py").unwrap().reason, "short");
        assert!(p.waiver_for("ab/z.py").is_none());
    }

    #[test]
    fn invalid_policies_are_refused() {
        let s = CHANGED_LINES_POLICY_SCHEMA;
        let cases = [
            "not json".to_string(),
            "{}".to_string(),
            "{\"schema\":\"other.v1\"}".to_string(),
            format!("{{\"schema\":\"{s}\",\"extra\":1}}"),
            format!("{{\"schema\":\"{s}\",\"threshold_bps\":10001}}"),
            format!("{{\"schema\":\"{s}\",\"threshold_bps\":-1}}"),
            format!("{{\"schema\":\"{s}\",\"threshold_bps\":80.5}}"),
            format!("{{\"schema\":\"{s}\",\"waivers\":[{{\"reason\":\"r\"}}]}}"),
            format!(
                "{{\"schema\":\"{s}\",\"waivers\":[{{\"path\":\"a.py\",\"prefix\":\"a/\",\"reason\":\"r\"}}]}}"
            ),
            format!("{{\"schema\":\"{s}\",\"waivers\":[{{\"path\":\"a.py\",\"reason\":\"  \"}}]}}"),
            format!("{{\"schema\":\"{s}\",\"waivers\":[{{\"path\":\"a.py\"}}]}}"),
            format!(
                "{{\"schema\":\"{s}\",\"waivers\":[{{\"path\":\"a.py\",\"reason\":\"r\",\"until\":\"x\"}}]}}"
            ),
            format!(
                "{{\"schema\":\"{s}\",\"waivers\":[{{\"path\":\"/abs.py\",\"reason\":\"r\"}}]}}"
            ),
            format!(
                "{{\"schema\":\"{s}\",\"waivers\":[{{\"path\":\"../x.py\",\"reason\":\"r\"}}]}}"
            ),
            format!(
                "{{\"schema\":\"{s}\",\"waivers\":[{{\"path\":\"./a.py\",\"reason\":\"r\"}}]}}"
            ),
            format!(
                "{{\"schema\":\"{s}\",\"waivers\":[{{\"path\":\"src/*.py\",\"reason\":\"r\"}}]}}"
            ),
            format!("{{\"schema\":\"{s}\",\"waivers\":[{{\"prefix\":\"src\",\"reason\":\"r\"}}]}}"),
            format!("{{\"schema\":\"{s}\",\"waivers\":[{{\"prefix\":\"/\",\"reason\":\"r\"}}]}}"),
            format!(
                "{{\"schema\":\"{s}\",\"waivers\":[{{\"path\":\"a.py\",\"reason\":\"r\"}},{{\"path\":\"a.py\",\"reason\":\"s\"}}]}}"
            ),
            format!("{{\"schema\":\"{s}\",\"schema\":\"{s}\"}}"),
        ];
        for (i, text) in cases.iter().enumerate() {
            assert!(policy(text).is_err(), "case {i} must be refused: {text}");
        }
        let ok = policy(&format!("\u{feff}{{\"schema\":\"{s}\"}}")).unwrap();
        assert_eq!(ok, ChangedLinesPolicy::default());
    }

    #[test]
    fn report_json_is_deterministic() {
        let covered = [("src/a.py", 2, 2), ("src/a.py", 20, 30)];
        let a = serde_json::to_string(&report_for(&covered, None)).unwrap();
        let rev = [("src/a.py", 20, 30), ("src/a.py", 2, 2)];
        let b = serde_json::to_string(&report_for(&rev, None)).unwrap();
        assert_eq!(a, b);
    }
}
