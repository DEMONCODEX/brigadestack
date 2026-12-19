//! Bounded recall over card search (`memory_hooks.py`, the local path).
//!
//! Recall returns at most five cards as title, tags and path. It never
//! returns a body or a summary, and it is fail-open: a missing workspace or
//! a failed search is an empty payload with a status, never an error.
use crate::pyjson::{self, Style};
use crate::pytext::{is_printable, py_lower, py_split, py_trim};
use crate::search::search_cards;
use crate::search_log::{self, LoggedMatch};
use crate::{Error, fsio};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

pub const DEFAULT_RECALL_LIMIT: usize = 5;
pub const RECALL_MAX_LINES: usize = 10;
pub const RECALL_QUERY_MAX_CHARS: usize = 256;
/// The most card ids a caller may ask recall to skip.
pub const EXCLUDE_MAX: usize = 200;
/// The widest search recall runs before dropping excluded ids.
pub const SEARCH_WIDE_MAX: usize = 20;
pub const GENERIC_WORKSPACE_QUERY: &str = "workspace";
const GIT_TIMEOUT: Duration = Duration::from_millis(500);

/// Where the recall query came from.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum QuerySource {
    /// `memory recall --query`.
    Explicit,
    /// A person's prompt. The rendered header never echoes it.
    Prompt,
    Push,
    /// The session directory's name.
    Cwd,
    /// The session started in the memory workspace itself.
    Workspace,
}
impl QuerySource {
    pub fn as_str(self) -> &'static str {
        match self {
            QuerySource::Explicit => "explicit",
            QuerySource::Prompt => "prompt",
            QuerySource::Push => "push",
            QuerySource::Cwd => "cwd",
            QuerySource::Workspace => "workspace",
        }
    }
    /// Whether the query is a person's text, which is logged only as a digest.
    pub fn is_query_text(self) -> bool {
        matches!(
            self,
            QuerySource::Explicit | QuerySource::Prompt | QuerySource::Push
        )
    }
}

/// How a recall ended.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecallStatus {
    Ok,
    Error,
    MissingTarget,
}
impl RecallStatus {
    pub fn as_str(self) -> &'static str {
        match self {
            RecallStatus::Ok => "ok",
            RecallStatus::Error => "error",
            RecallStatus::MissingTarget => "missing-target",
        }
    }
}

/// One recalled card: no body and no summary.
#[derive(Clone, Debug, PartialEq)]
pub struct RecallMatch {
    pub path: String,
    pub card_id: String,
    pub card_aliases: Vec<String>,
    pub title: String,
    pub tags: Vec<String>,
    pub score: f64,
}
impl LoggedMatch for RecallMatch {
    fn card_id(&self) -> &str {
        &self.card_id
    }
    fn path(&self) -> &str {
        &self.path
    }
    fn card_aliases(&self) -> &[String] {
        &self.card_aliases
    }
}

#[derive(Clone, Debug, PartialEq)]
pub struct RecallPayload {
    pub target: String,
    pub cwd: String,
    pub query: String,
    pub query_source: QuerySource,
    pub matches: Vec<RecallMatch>,
    /// The clamped limit, 1 to 5.
    pub limit: usize,
    pub status: RecallStatus,
}
impl RecallPayload {
    pub fn to_json(&self) -> Value {
        let matches: Vec<Value> = self
            .matches
            .iter()
            .map(|m| {
                json!({
                    "path": m.path,
                    "card_id": m.card_id,
                    "card_aliases": m.card_aliases,
                    "title": m.title,
                    "tags": m.tags,
                    "score": m.score,
                })
            })
            .collect();
        json!({
            "target": self.target,
            "cwd": self.cwd,
            "query": self.query,
            "query_source": self.query_source.as_str(),
            "match_count": self.matches.len(),
            "matches": matches,
            "limit": self.limit,
            "status": self.status.as_str(),
        })
    }
    /// `json.dumps(payload, indent=2, sort_keys=True)`, as `memory recall --json` prints.
    pub fn to_json_text(&self) -> String {
        pyjson::dumps(&self.to_json(), Style::Indent2)
    }
    /// `format_recall_text`: a header and one line per card, at most ten
    /// lines, empty when nothing matched. A prompt is never echoed.
    pub fn to_text(&self) -> String {
        if self.matches.is_empty() {
            return String::new();
        }
        let mut lines = vec![if self.query_source == QuerySource::Prompt {
            "memory recall (from your prompt):".to_string()
        } else {
            format!("memory recall: {}", normalize_query(&self.query))
        }];
        for item in self.matches.iter().take(DEFAULT_RECALL_LIMIT) {
            lines.push(format_match_line(item));
            if lines.len() >= RECALL_MAX_LINES {
                break;
            }
        }
        lines.truncate(RECALL_MAX_LINES);
        lines.join("\n")
    }
}

/// `memory_hooks._single_line`: drop U+034F and U+200C, turn non-printable
/// characters into spaces, collapse whitespace.
pub fn single_line(text: &str) -> String {
    let cleaned: String = text
        .chars()
        .filter(|c| !matches!(c, '\u{34f}' | '\u{200c}'))
        .map(|c| if is_printable(c) { c } else { ' ' })
        .collect();
    py_split(&cleaned).join(" ")
}

/// One line and at most 256 characters, cut at a word boundary when possible.
pub fn normalize_query(query: &str) -> String {
    let normalized = single_line(query);
    let chars: Vec<char> = normalized.chars().collect();
    if chars.len() <= RECALL_QUERY_MAX_CHARS {
        return normalized;
    }
    let mut bounded: String = chars[..RECALL_QUERY_MAX_CHARS].iter().collect();
    if chars[RECALL_QUERY_MAX_CHARS] != ' ' {
        if let Some(cut) = bounded.rfind(' ') {
            bounded.truncate(cut);
        }
    }
    py_trim(&bounded).to_string()
}

/// Split a directory name on hyphens and underscores into lowercase terms.
pub fn split_cwd_terms(basename: &str) -> Vec<String> {
    py_trim(basename)
        .split(['-', '_'])
        .filter(|part| !part.is_empty())
        .map(py_lower)
        .collect()
}

fn resolved(path: &Path) -> PathBuf {
    fsio::resolve(&fsio::expand_user(path))
}

/// The recall query for a session directory: its name's terms, or
/// `workspace` when the session starts in the memory workspace itself.
pub fn query_from_cwd(cwd: &Path, memory_root: Option<&Path>) -> String {
    let cwd = resolved(cwd);
    if memory_root.is_some_and(|root| resolved(root) == cwd) {
        return GENERIC_WORKSPACE_QUERY.into();
    }
    let name = cwd
        .file_name()
        .map(|n| n.to_string_lossy().into_owned())
        .unwrap_or_default();
    let terms = split_cwd_terms(&name);
    if terms.is_empty() {
        GENERIC_WORKSPACE_QUERY.into()
    } else {
        terms.join(" ")
    }
}

fn base_query(
    cwd: &Path,
    memory_root: &Path,
    query: Option<&str>,
    source: QuerySource,
) -> (String, QuerySource) {
    let explicit = normalize_query(query.unwrap_or(""));
    if !explicit.is_empty() {
        let source = if source.is_query_text() {
            source
        } else {
            QuerySource::Explicit
        };
        return (explicit, source);
    }
    let source = if resolved(cwd) == resolved(memory_root) {
        QuerySource::Workspace
    } else {
        QuerySource::Cwd
    };
    (
        normalize_query(&query_from_cwd(cwd, Some(memory_root))),
        source,
    )
}

/// Run `git` with a deadline and return its stdout. `None` on a non-zero
/// exit, a timeout or any error.
fn git_output(checkout: &Path, args: &[&str]) -> Option<Vec<u8>> {
    let mut command = Command::new("git");
    command.arg("-C").arg(checkout).args(args);
    for (key, _) in std::env::vars_os() {
        if key.to_string_lossy().starts_with("GIT_") {
            command.env_remove(key);
        }
    }
    let null = if cfg!(windows) { "nul" } else { "/dev/null" };
    command
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_GLOBAL", null)
        .env("GIT_CONFIG_SYSTEM", null)
        .env("GIT_NO_REPLACE_OBJECTS", "1")
        .env("GIT_TERMINAL_PROMPT", "0")
        .env("GIT_OPTIONAL_LOCKS", "0")
        .stdin(Stdio::null())
        .stderr(Stdio::null())
        .stdout(Stdio::piped());
    let mut child = command.spawn().ok()?;
    let deadline = Instant::now() + GIT_TIMEOUT;
    loop {
        match child.try_wait() {
            Ok(Some(status)) => {
                // Two short path records: far below the pipe buffer, so the child never blocks.
                let mut out = Vec::new();
                std::io::Read::read_to_end(&mut child.stdout.take()?, &mut out).ok()?;
                return status.success().then_some(out);
            }
            Ok(None) if Instant::now() < deadline => std::thread::sleep(Duration::from_millis(5)),
            _ => {
                let _ = child.kill();
                let _ = child.wait();
                return None;
            }
        }
    }
}

/// `memory_hooks._query_from_repo`: when `cwd` is a checkout root, the terms
/// of the main repository's directory name, so a linked worktree recalls
/// under its repository's name. Empty when `cwd` is not a checkout root.
pub fn query_from_repo(cwd: &Path) -> String {
    (|| -> Option<String> {
        let checkout = resolved(cwd);
        let marker = checkout.join(".git");
        let metadata = std::fs::metadata(&marker).ok()?;
        let mut gitdir = None;
        if metadata.is_file() {
            let raw = fsio::read_bounded(&marker, 4096).ok()?;
            let text = String::from_utf8(raw).ok()?;
            let text = text.strip_suffix('\n').unwrap_or(&text);
            let target = text.strip_prefix("gitdir: ")?;
            if !text.chars().all(is_printable) || py_trim(target).is_empty() {
                return None;
            }
            gitdir = Some(fsio::resolve(&checkout.join(target)));
        } else if !metadata.is_dir() {
            return None;
        }
        let out = git_output(
            &checkout,
            &[
                "--no-replace-objects",
                "rev-parse",
                "--show-toplevel",
                "--git-common-dir",
            ],
        )?;
        let out = String::from_utf8(out).ok()?;
        let records: Vec<&str> = out.strip_suffix('\n').unwrap_or(&out).split('\n').collect();
        if records.len() != 2
            || records
                .iter()
                .any(|r| py_trim(r).is_empty() || !r.chars().all(is_printable))
        {
            return None;
        }
        let toplevel = fsio::resolve(Path::new(records[0]));
        let common = fsio::resolve(&checkout.join(records[1]));
        if toplevel != checkout || common.file_name()? != ".git" {
            return None;
        }
        match gitdir {
            None if fsio::resolve(&marker) != common => return None,
            Some(dir) if dir.parent()? != common.join("worktrees") => return None,
            _ => {}
        }
        let name = common.parent()?.file_name()?.to_string_lossy().into_owned();
        Some(normalize_query(&split_cwd_terms(&name).join(" ")))
    })()
    .unwrap_or_default()
}

/// The file stem of a `.md` path, one of the ids a brief may name a card by.
fn path_stem(path: &str) -> Option<&str> {
    path.ends_with(".md")
        .then(|| crate::identity::posix_stem(path))
}

/// Clamp a requested limit to 1..=5.
pub fn clamp_limit(limit: usize) -> usize {
    limit.clamp(1, DEFAULT_RECALL_LIMIT)
}

/// `- <title> | tags: <a, b> | <path>`.
pub fn format_match_line(item: &RecallMatch) -> String {
    let tags: Vec<String> = item.tags.iter().map(|t| single_line(t)).collect();
    let tags = if tags.is_empty() {
        "-".to_string()
    } else {
        tags.join(", ")
    };
    format!(
        "- {} | tags: {} | {}",
        single_line(&item.title),
        tags,
        single_line(&item.path)
    )
}

/// What to recall.
#[derive(Clone, Debug)]
pub struct RecallRequest<'a> {
    /// The memory workspace.
    pub target: &'a Path,
    /// The session directory the fallback query comes from.
    pub cwd: &'a Path,
    pub limit: usize,
    pub query: Option<&'a str>,
    /// The source to record when `query` is set.
    pub query_source: QuerySource,
    /// Card ids or aliases to leave out, for example ones a brief already named.
    pub exclude: &'a [String],
}
impl<'a> RecallRequest<'a> {
    pub fn new(target: &'a Path, cwd: &'a Path) -> Self {
        RecallRequest {
            target,
            cwd,
            limit: DEFAULT_RECALL_LIMIT,
            query: None,
            query_source: QuerySource::Explicit,
            exclude: &[],
        }
    }
}

/// `memory_hooks._recall_cards_payload_impl`, local cards only. A person's
/// query is logged as a digest; a folder-derived query is not logged.
pub fn recall_cards(request: &RecallRequest) -> RecallPayload {
    let limit = clamp_limit(request.limit);
    let memory_root = resolved(request.target);
    let (mut query, source) = base_query(
        request.cwd,
        &memory_root,
        request.query,
        request.query_source,
    );
    if source == QuerySource::Cwd {
        let from_repo = query_from_repo(request.cwd);
        if !from_repo.is_empty() {
            query = from_repo;
        }
    }
    let mut payload = RecallPayload {
        target: request.target.to_string_lossy().into_owned(),
        cwd: request.cwd.to_string_lossy().into_owned(),
        query: query.clone(),
        query_source: source,
        matches: Vec::new(),
        limit,
        status: RecallStatus::Ok,
    };
    let excluded: Vec<&String> = request
        .exclude
        .iter()
        .take(EXCLUDE_MAX)
        .filter(|id| !id.is_empty())
        .collect();
    let wide = (limit + request.exclude.len().min(EXCLUDE_MAX)).min(SEARCH_WIDE_MAX);
    let found = match search_cards(&memory_root, &query, wide, None) {
        Ok(found) => found,
        Err(Error::Invalid(_) | Error::Io(_)) | Err(_) => {
            payload.status = RecallStatus::Error;
            return payload;
        }
    };
    payload.target = found.target;
    payload.matches = found
        .matches
        .into_iter()
        .filter(|m| {
            !excluded.iter().any(|id| {
                **id == m.card_id
                    || m.card_aliases.contains(id)
                    || path_stem(&m.path) == Some(id.as_str())
            })
        })
        .take(limit)
        .map(|m| RecallMatch {
            path: m.path,
            card_id: m.card_id,
            card_aliases: m.card_aliases,
            title: m.title,
            tags: m.tags,
            score: m.score,
        })
        .collect();
    if source.is_query_text() {
        search_log::record_recall(
            &memory_root,
            &query,
            source.as_str(),
            &payload.matches,
            None,
        );
    }
    payload
}

/// `memory recall`: fail-open recall. A workspace that does not exist is an
/// empty payload with status `missing-target`.
pub fn recall(target: &Path, cwd: &Path, limit: usize, query: Option<&str>) -> RecallPayload {
    let explicit = normalize_query(query.unwrap_or(""));
    if !resolved(target).exists() {
        let (query, source) = if explicit.is_empty() {
            (
                normalize_query(&query_from_cwd(cwd, None)),
                QuerySource::Cwd,
            )
        } else {
            (explicit, QuerySource::Explicit)
        };
        return RecallPayload {
            target: target.to_string_lossy().into_owned(),
            cwd: cwd.to_string_lossy().into_owned(),
            query,
            query_source: source,
            matches: Vec::new(),
            limit: clamp_limit(limit),
            status: RecallStatus::MissingTarget,
        };
    }
    let mut request = RecallRequest::new(target, cwd);
    request.limit = limit;
    request.query = (!explicit.is_empty()).then_some(explicit.as_str());
    recall_cards(&request)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_normalization_bounds_and_cleans() {
        assert_eq!(normalize_query("  a\tb\u{200c}c\n d\u{7}e "), "a bc d e");
        let long = format!("{} tail", "word ".repeat(60));
        let bounded = normalize_query(&long);
        assert!(bounded.chars().count() <= RECALL_QUERY_MAX_CHARS);
        assert!(bounded.ends_with("word"));
        assert_eq!(normalize_query(&"x".repeat(300)).chars().count(), 256);
    }

    #[test]
    fn cwd_terms_and_fallback() {
        assert_eq!(split_cwd_terms(" My-Repo__name "), ["my", "repo", "name"]);
        let dir = tempfile::tempdir().unwrap();
        let project = dir.path().join("Brigade-Stack_core");
        std::fs::create_dir(&project).unwrap();
        assert_eq!(query_from_cwd(&project, None), "brigade stack core");
        assert_eq!(query_from_cwd(&project, Some(&project)), "workspace");
        let odd = dir.path().join("---");
        std::fs::create_dir(&odd).unwrap();
        assert_eq!(query_from_cwd(&odd, None), "workspace");
        assert_eq!(query_from_repo(&project), "");
    }

    #[test]
    fn missing_target_fails_open() {
        let dir = tempfile::tempdir().unwrap();
        let cwd = dir.path().join("my-project");
        std::fs::create_dir(&cwd).unwrap();
        let payload = recall(&dir.path().join("absent"), &cwd, 9, None);
        assert_eq!(payload.status, RecallStatus::MissingTarget);
        assert_eq!((payload.query.as_str(), payload.limit), ("my project", 5));
        assert_eq!(payload.to_text(), "");
    }

    #[test]
    fn text_never_echoes_a_prompt() {
        let item = RecallMatch {
            path: "memory/cards/a.md".into(),
            card_id: "a".into(),
            card_aliases: vec![],
            title: "Title\nline".into(),
            tags: vec!["x".into(), "y".into()],
            score: 1.0,
        };
        let mut payload = RecallPayload {
            target: "/t".into(),
            cwd: "/c".into(),
            query: "secret words".into(),
            query_source: QuerySource::Prompt,
            matches: vec![item],
            limit: 5,
            status: RecallStatus::Ok,
        };
        assert_eq!(
            payload.to_text(),
            "memory recall (from your prompt):\n- Title line | tags: x, y | memory/cards/a.md"
        );
        payload.query_source = QuerySource::Explicit;
        payload.matches[0].tags.clear();
        assert_eq!(
            payload.to_text(),
            "memory recall: secret words\n- Title line | tags: - | memory/cards/a.md"
        );
    }
}
