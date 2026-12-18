//! `brigade handoff draft` (`handoff_cmd/drafts.py::build_draft`).
use super::lint::{LintContext, LintResult, lint_file, lint_text};
use super::rules::{CARDS_RELATIVE, cards_dir, read_card_bytes, safe_card_name, sha256_hex};
use super::sections::strip_section_blank_lines;
use super::{
    CARD_ACTIONS, DEFAULT_DRAFT_DOCUMENT, DEFAULT_DRAFT_INBOX, HANDOFF_ACTIONS, NO_CARD_ACTION,
    WRITER_INBOXES,
};
use crate::pyjson::{self, Style};
use crate::pytext::{py_lower, py_trim};
use crate::{Error, Result, fsio, pytime};
use serde_json::{Value, json};
use std::path::{Path, PathBuf};

pub const CARD_SHAPE_LINE: &str =
    "card content needs YAML frontmatter with `title` (or `topic`), `category` and `tags`";
pub const ORIGIN_SCHEMA: &str = "brigade.handoff-origin.v1";

/// What to draft. `DraftRequest::new` fills the defaults `brigade handoff
/// draft` uses.
#[derive(Clone, Debug)]
pub struct DraftRequest<'a> {
    /// The repository whose inbox receives the draft.
    pub target: &'a Path,
    pub title: &'a str,
    pub summary: &'a str,
    /// The suggested card or document content. Exactly one of `content` and
    /// `content_file`.
    pub content: Option<&'a str>,
    pub content_file: Option<&'a Path>,
    pub handoff_type: &'a str,
    /// `create-card`, `update-card` or `no-card`.
    pub action: &'a str,
    pub target_card: Option<&'a str>,
    pub target_document: Option<&'a str>,
    pub facts: &'a [String],
    pub evidence: &'a [String],
    /// A harness id such as `codex`, or an inbox path.
    pub inbox: &'a str,
    /// The slug source for the file name; the title when `None`.
    pub draft_id: Option<&'a str>,
    /// Replace a draft that already has this file name.
    pub force: bool,
    /// Where cards and documents live; `target` when `None`.
    pub workspace: Option<&'a Path>,
    /// The update-card SHA; read from the live card when `None`.
    pub expected_sha: Option<&'a str>,
    /// The `USER.md` line a preference handoff replaces.
    pub superseded_preference: Option<&'a str>,
    /// Seconds since the epoch for the file name and `created_at`; the
    /// current time when `None`.
    pub now: Option<f64>,
}
impl<'a> DraftRequest<'a> {
    pub fn new(target: &'a Path, title: &'a str, summary: &'a str) -> Self {
        DraftRequest {
            target,
            title,
            summary,
            content: None,
            content_file: None,
            handoff_type: "workflow",
            action: NO_CARD_ACTION,
            target_card: None,
            target_document: Some(DEFAULT_DRAFT_DOCUMENT),
            facts: &[],
            evidence: &[],
            inbox: DEFAULT_DRAFT_INBOX,
            draft_id: None,
            force: false,
            workspace: None,
            expected_sha: None,
            superseded_preference: None,
            now: None,
        }
    }
}

/// A written draft.
#[derive(Clone, Debug, PartialEq)]
pub struct DraftPayload {
    pub target: String,
    pub created_at: String,
    pub path: PathBuf,
    /// The file stem.
    pub id: String,
    pub inbox: String,
    pub action: String,
    pub target_card: Option<String>,
    pub target_document: Option<String>,
    pub expected_sha: Option<String>,
    /// The lint of the written file.
    pub lint: LintResult,
    pub valid: bool,
}
impl DraftPayload {
    /// The Python payload. `content_guard` is `null`: the guard is not ported.
    pub fn to_json(&self) -> Value {
        json!({
            "target": self.target,
            "created_at": self.created_at,
            "path": self.path.to_string_lossy(),
            "id": self.id,
            "inbox": self.inbox,
            "action": self.action,
            "target_card": self.target_card,
            "target_document": self.target_document,
            "expected_sha": self.expected_sha,
            "lint": self.lint.to_json(),
            "content_guard": null,
            "valid": self.valid,
        })
    }
    pub fn to_json_text(&self) -> String {
        pyjson::dumps(&self.to_json(), Style::Indent2)
    }
    pub fn to_text(&self) -> String {
        let path = self.path.to_string_lossy();
        let mut lines = vec![
            format!("handoff draft: {path}"),
            format!("id: {}", self.id),
            format!("inbox: {}", self.inbox),
            format!("action: {}", self.action),
        ];
        if let Some(card) = self.target_card.as_deref().filter(|c| !c.is_empty()) {
            lines.push(format!("target_card: {card}"));
        }
        if let Some(document) = self.target_document.as_deref().filter(|d| !d.is_empty()) {
            lines.push(format!("target_document: {document}"));
        }
        lines.push(format!(
            "lint: {}",
            if self.lint.valid { "ok" } else { "fail" }
        ));
        lines.extend(
            self.lint
                .errors
                .iter()
                .map(|error| format!("error: {error}")),
        );
        if !self.lint.valid {
            lines.push(format!(
                "note: invalid draft kept at {path}; repair or delete it, then rerun `brigade handoff lint`."
            ));
        }
        lines.join("\n")
    }
}

/// `_slugify`: at most 48 characters of `[a-z0-9-]`, or `handoff`.
pub fn slugify(value: &str) -> String {
    let lowered = py_lower(py_trim(value));
    let mut slug = String::new();
    for c in lowered.chars() {
        if c.is_ascii_alphanumeric() {
            slug.push(c);
        } else if !slug.ends_with('-') {
            slug.push('-');
        }
    }
    let slug = slug.trim_matches('-');
    let slug = slug[..slug.len().min(48)].trim_matches('-');
    if slug.is_empty() {
        "handoff".into()
    } else {
        slug.into()
    }
}

fn bullets(items: &[String]) -> String {
    items
        .iter()
        .map(|item| py_trim(item))
        .filter(|item| !item.is_empty())
        .map(|item| format!("- {item}"))
        .collect::<Vec<_>>()
        .join("\n")
}

/// The parts of a rendered draft.
#[derive(Clone, Debug)]
pub struct DraftText<'a> {
    pub handoff_type: &'a str,
    pub title: &'a str,
    pub summary: &'a str,
    pub facts: &'a [String],
    pub evidence: &'a [String],
    pub action: &'a str,
    pub target_card: Option<&'a str>,
    pub target_document: Option<&'a str>,
    pub suggested_content: &'a str,
    pub expected_sha: &'a str,
    pub superseded_preference: Option<&'a str>,
}

/// `_render_handoff_draft`: the Markdown of one draft, byte for byte.
pub fn render_handoff_draft(draft: &DraftText) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut section = |name: &str, body: &str| {
        parts.extend([
            String::new(),
            format!("## {name}"),
            String::new(),
            body.to_string(),
        ]);
    };
    section("Type", py_trim(draft.handoff_type));
    section("Title", py_trim(draft.title));
    section("Summary", py_trim(draft.summary));
    if draft.facts.iter().any(|item| !py_trim(item).is_empty()) {
        section("Durable facts", &bullets(draft.facts));
    }
    if draft.evidence.iter().any(|item| !py_trim(item).is_empty()) {
        section("Evidence", &bullets(draft.evidence));
    }
    section("Recommended memory action", draft.action);
    if CARD_ACTIONS.contains(&draft.action) {
        section("Target card", py_trim(draft.target_card.unwrap_or("")));
        if draft.action == "update-card" {
            section("Expected card SHA256", draft.expected_sha);
        }
        section("Suggested card content", py_trim(draft.suggested_content));
    } else {
        section(
            "Target document",
            py_trim(draft.target_document.unwrap_or("")),
        );
        let content = if draft.superseded_preference.is_some() {
            draft.suggested_content
        } else {
            py_trim(draft.suggested_content)
        };
        section("Suggested document content", content);
    }
    if let Some(old) = draft.superseded_preference {
        section("Superseded preference", old);
    }
    let text = format!("# Memory Handoff\n{}", parts.join("\n"));
    format!("{}\n", text.trim_end_matches(['\r', '\n']))
}

/// `_draft_inbox_path`: the inbox directory and its label.
pub fn draft_inbox_path(target: &Path, inbox: &str) -> (PathBuf, String) {
    let inbox = py_trim(inbox);
    let inbox = if inbox.is_empty() {
        DEFAULT_DRAFT_INBOX
    } else {
        inbox
    };
    let inbox = WRITER_INBOXES
        .iter()
        .find(|(id, _)| *id == inbox)
        .map_or(inbox, |(_, rel)| rel);
    let path = fsio::expand_user(Path::new(inbox));
    let path = if path.is_absolute() {
        path
    } else {
        target.join(path)
    };
    (fsio::resolve(&path), inbox.to_string())
}

/// `handoff_origin.stamp_path`: the origin sidecar of a handoff, keyed by the
/// SHA-256 of its full path.
pub fn origin_stamp_path(target: &Path, handoff: &Path) -> PathBuf {
    let resolved = fsio::resolve(&fsio::expand_user(handoff));
    let identity = sha256_hex(resolved.to_string_lossy().as_bytes());
    fsio::resolve(&fsio::expand_user(target))
        .join(".brigade/handoffs/origins")
        .join(format!("{identity}.json"))
}

/// `handoff_origin.publish_unverified_stamp`: the MAC-less sidecar that keeps
/// a draft in review. Rust never signs an origin, so every Rust draft waits
/// for review the way an unsigned Python draft does.
fn publish_unverified_stamp(target: &Path, handoff: &Path) -> std::io::Result<()> {
    let sidecar = origin_stamp_path(target, handoff);
    let parent = sidecar.parent().expect("sidecar has a parent");
    create_private_dirs(parent)?;
    let name = handoff.file_name().unwrap_or_default().to_string_lossy();
    let stem = sidecar.file_stem().unwrap_or_default().to_string_lossy();
    // `json.dumps(payload)`: insertion order, default separators.
    let text = format!(
        "{{\"schema\": {}, \"unstamped\": true, \"handoff_name\": {}, \"path_digest\": {}}}\n",
        pyjson::quote(ORIGIN_SCHEMA),
        pyjson::quote(&name),
        pyjson::quote(&stem),
    );
    let file = sidecar.file_name().unwrap_or_default().to_string_lossy();
    fsio::publish_file(parent, &file, &text, true).map(|_| ())
}

fn create_private_dirs(path: &Path) -> std::io::Result<()> {
    let mut builder = std::fs::DirBuilder::new();
    builder.recursive(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::DirBuilderExt;
        builder.mode(0o700);
    }
    builder.create(path)
}

fn expected_sha(workspace: &Path, target_card: &str, explicit: Option<&str>) -> Result<String> {
    if let Some(explicit) = explicit.map(py_trim).filter(|sha| !sha.is_empty()) {
        return Ok(py_lower(explicit));
    }
    if !safe_card_name(target_card) {
        return Ok(String::new());
    }
    if cards_dir(workspace).is_none() {
        return Err(Error::DraftRefused(vec![format!(
            "cannot fill the expected SHA: no {CARDS_RELATIVE} directory under {}. \
             Pass --workspace <memory workspace> or --expected-sha <sha256 of the current card>",
            workspace.display()
        )]));
    }
    match read_card_bytes(workspace, target_card) {
        Some(current) => Ok(sha256_hex(&current)),
        None => Err(Error::DraftRefused(vec![format!(
            "update-card target card does not exist under {}. Use --action create-card or fix --target-card",
            workspace.join(CARDS_RELATIVE).display()
        )])),
    }
}

/// `build_draft`: lint the draft with the ingester's rules, then publish it
/// atomically with its origin sidecar. A draft that would fail ingest is
/// [`Error::DraftRefused`] and leaves no file; bad arguments are
/// [`Error::Invalid`].
pub fn build_draft(request: &DraftRequest) -> Result<DraftPayload> {
    let target = fsio::resolve(&fsio::expand_user(request.target));
    if !target.is_dir() {
        return Err(Error::Invalid(format!(
            "--target is not a directory: {}",
            target.display()
        )));
    }
    let action = py_lower(py_trim(request.action));
    let mut problems: Vec<String> = Vec::new();
    let valid_action = HANDOFF_ACTIONS.contains(&action.as_str());
    let card_action = CARD_ACTIONS.contains(&action.as_str());
    if !valid_action {
        problems.push(format!(
            "--action must be one of: {}",
            HANDOFF_ACTIONS.join(", ")
        ));
    }
    if py_trim(request.title).is_empty() {
        problems.push("--title is required".into());
    }
    if py_trim(request.summary).is_empty() {
        problems.push("--summary is required".into());
    }
    let given = |value: Option<&str>| value.is_some_and(|v| !v.is_empty());
    if valid_action {
        if card_action {
            if !given(request.target_card) {
                problems.push("--target-card is required for card handoffs".into());
            }
        } else if !given(request.target_document) {
            problems.push("--target-document is required for no-card handoffs".into());
        }
    }
    if given(request.content) && request.content_file.is_some() {
        problems.push("pass --content or --content-file, not both".into());
    } else if request.content.is_none() && request.content_file.is_none() {
        problems.push("--content or --content-file is required".into());
        if card_action {
            problems.push(CARD_SHAPE_LINE.into());
        }
    }
    if !problems.is_empty() {
        return Err(Error::Invalid(problems.join("; ")));
    }
    let (target_card, target_document) = if card_action {
        (request.target_card, None)
    } else {
        (None, request.target_document)
    };
    let raw = match (request.content, request.content_file) {
        (Some(content), _) => content.to_string(),
        (None, Some(file)) => {
            match fsio::read_bounded(&fsio::expand_user(file), fsio::MAX_HANDOFF_BYTES) {
                Ok(data) => fsio::decode_replace(&data),
                Err(fsio::ReadError::TooLarge) => {
                    return Err(Error::Invalid(format!(
                        "cannot read --content-file: larger than {} bytes",
                        fsio::MAX_HANDOFF_BYTES
                    )));
                }
                Err(fsio::ReadError::Io(error)) => {
                    return Err(Error::Invalid(format!(
                        "cannot read --content-file: {error}"
                    )));
                }
            }
        }
        (None, None) => unreachable!("checked above"),
    };
    let suggested = if request.superseded_preference.is_some() {
        strip_section_blank_lines(&raw)
    } else {
        py_trim(&raw).to_string()
    };
    if suggested.is_empty() {
        return Err(Error::Invalid("suggested content is empty".into()));
    }
    let workspace = fsio::resolve(&fsio::expand_user(request.workspace.unwrap_or(&target)));
    let sha = if action == "update-card" {
        expected_sha(&workspace, target_card.unwrap_or(""), request.expected_sha)?
    } else {
        String::new()
    };
    let (inbox_path, inbox_label) = draft_inbox_path(&target, request.inbox);
    let now = request.now.unwrap_or_else(pytime::now_seconds);
    let created_at = pytime::iso_offset_from_seconds(now);
    let name = format!(
        "{}-{}.md",
        pytime::compact_stamp_from_seconds(now),
        slugify(
            request
                .draft_id
                .filter(|id| !id.is_empty())
                .unwrap_or(request.title)
        )
    );
    let path = inbox_path.join(&name);
    let text = render_handoff_draft(&DraftText {
        handoff_type: request.handoff_type,
        title: request.title,
        summary: request.summary,
        facts: request.facts,
        evidence: request.evidence,
        action: &action,
        target_card,
        target_document,
        suggested_content: &suggested,
        expected_sha: &sha,
        superseded_preference: request.superseded_preference,
    });
    // Readers stop at this size, so a larger draft could never be linted or ingested.
    if text.len() as u64 > fsio::MAX_HANDOFF_BYTES {
        return Err(Error::DraftRefused(vec![format!(
            "handoff draft is larger than {} bytes",
            fsio::MAX_HANDOFF_BYTES
        )]));
    }
    let mut context = LintContext {
        workspace: Some(&workspace),
        ..Default::default()
    };
    let preflight = lint_text(&text, Some(&path), &mut context);
    if !preflight.valid {
        let mut errors = preflight.errors;
        if errors.iter().any(|error| {
            error == "Suggested card content must start with YAML frontmatter"
                || error.starts_with("card content missing YAML frontmatter")
        }) {
            errors.push(CARD_SHAPE_LINE.into());
        }
        return Err(Error::DraftRefused(errors));
    }
    std::fs::create_dir_all(&inbox_path)?;
    if request.force && fsio::is_symlink(&path) {
        return Err(Error::Invalid(format!(
            "handoff draft path is a symlink: {}",
            path.display()
        )));
    }
    if !request.force && (path.exists() || fsio::is_symlink(&path)) {
        return Err(Error::Invalid(format!(
            "handoff draft already exists: {}",
            path.display()
        )));
    }
    // Sidecar first, draft second: a reader that lists the draft always finds its sidecar.
    publish_unverified_stamp(&target, &path).map_err(|error| {
        Error::Invalid(format!(
            "cannot publish the origin sidecar for {}: {error}",
            path.display()
        ))
    })?;
    if let Err(error) = fsio::publish_file(&inbox_path, &name, &text, request.force) {
        if !path.exists() {
            let _ = std::fs::remove_file(origin_stamp_path(&target, &path));
        }
        return Err(if error.kind() == std::io::ErrorKind::AlreadyExists {
            Error::Invalid(format!("handoff draft already exists: {}", path.display()))
        } else {
            Error::Io(error)
        });
    }
    let lint = lint_file(
        &path,
        &mut LintContext {
            workspace: Some(&workspace),
            ..Default::default()
        },
    );
    Ok(DraftPayload {
        target: target.to_string_lossy().into_owned(),
        created_at,
        id: name.strip_suffix(".md").unwrap_or(&name).to_string(),
        path,
        inbox: inbox_label,
        action,
        target_card: target_card.map(str::to_string),
        target_document: target_document.map(str::to_string),
        expected_sha: (!sha.is_empty()).then_some(sha),
        valid: lint.valid,
        lint,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const CARD: &str =
        "---\ntitle: Backups\ncategory: ops\ntags: [backup]\n---\n\nRestic runs nightly.\n";

    #[test]
    fn slugs() {
        assert_eq!(slugify("  Hello, World!  "), "hello-world");
        assert_eq!(slugify("---"), "handoff");
        assert_eq!(slugify(&"ab ".repeat(40)).len(), 47);
    }

    #[test]
    fn renders_the_python_layout() {
        let facts = vec![" one ".to_string(), "".to_string()];
        let text = render_handoff_draft(&DraftText {
            handoff_type: "workflow",
            title: " T ",
            summary: "S",
            facts: &facts,
            evidence: &[],
            action: "no-card",
            target_card: None,
            target_document: Some(".learnings/LEARNINGS.md"),
            suggested_content: "body\n",
            expected_sha: "",
            superseded_preference: None,
        });
        assert_eq!(
            text,
            "# Memory Handoff\n\n## Type\n\nworkflow\n\n## Title\n\nT\n\n## Summary\n\nS\n\n## Durable facts\n\n- one\n\n## Recommended memory action\n\nno-card\n\n## Target document\n\n.learnings/LEARNINGS.md\n\n## Suggested document content\n\nbody\n"
        );
    }

    #[test]
    fn writes_a_draft_and_its_sidecar() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = DraftRequest::new(dir.path(), "Backups", "Nightly restic backups.");
        request.action = "create-card";
        request.target_card = Some("backups.md");
        request.content = Some(CARD);
        request.now = Some(1_767_225_600.0);
        let payload = build_draft(&request).unwrap();
        assert!(payload.valid);
        assert_eq!(payload.id, "20260101-000000-backups");
        assert_eq!(payload.inbox, ".codex/memory-handoffs");
        assert!(
            payload
                .path
                .ends_with(".codex/memory-handoffs/20260101-000000-backups.md")
        );
        let sidecar = origin_stamp_path(dir.path(), &payload.path);
        let stamp: Value =
            serde_json::from_str(&std::fs::read_to_string(&sidecar).unwrap()).unwrap();
        assert_eq!(stamp["unstamped"], true);
        assert_eq!(stamp["handoff_name"], "20260101-000000-backups.md");
        // The same name again is refused and the first draft is untouched.
        let before = std::fs::read(&payload.path).unwrap();
        assert!(
            matches!(build_draft(&request), Err(Error::Invalid(m)) if m.starts_with("handoff draft already exists"))
        );
        assert_eq!(std::fs::read(&payload.path).unwrap(), before);
        request.force = true;
        assert!(build_draft(&request).is_ok());
    }

    #[test]
    fn refuses_before_writing() {
        let dir = tempfile::tempdir().unwrap();
        let mut request = DraftRequest::new(dir.path(), "T", "S");
        request.action = "create-card";
        request.target_card = Some("a.md");
        request.content = Some("no front matter");
        match build_draft(&request) {
            Err(Error::DraftRefused(problems)) => assert_eq!(
                problems,
                [
                    "Suggested card content must start with YAML frontmatter",
                    CARD_SHAPE_LINE
                ]
            ),
            other => panic!("{other:?}"),
        }
        assert!(!dir.path().join(".codex").exists());
        assert!(!dir.path().join(".brigade").exists());
        request.action = "bogus";
        request.content = None;
        assert!(matches!(
            build_draft(&request),
            Err(Error::Invalid(m)) if m == "--action must be one of: create-card, update-card, no-card; --content or --content-file is required"
        ));
    }

    #[test]
    fn refuses_a_draft_no_reader_could_load() {
        let dir = tempfile::tempdir().unwrap();
        let big = "x".repeat(fsio::MAX_HANDOFF_BYTES as usize);
        let mut request = DraftRequest::new(dir.path(), "T", "S");
        request.content = Some(&big);
        assert!(matches!(
            build_draft(&request),
            Err(Error::DraftRefused(p)) if p == ["handoff draft is larger than 1048576 bytes"]
        ));
        assert!(!dir.path().join(".codex").exists());
    }

    #[test]
    fn update_card_fills_the_live_sha() {
        let dir = tempfile::tempdir().unwrap();
        let cards = dir.path().join(CARDS_RELATIVE);
        std::fs::create_dir_all(&cards).unwrap();
        std::fs::write(cards.join("backups.md"), CARD).unwrap();
        let mut request = DraftRequest::new(dir.path(), "Backups", "S");
        request.action = "update-card";
        request.target_card = Some("backups.md");
        request.content = Some(CARD);
        let payload = build_draft(&request).unwrap();
        assert_eq!(
            payload.expected_sha.as_deref(),
            Some(sha256_hex(CARD.as_bytes()).as_str())
        );
        request.target_card = Some("missing.md");
        assert!(matches!(build_draft(&request), Err(Error::DraftRefused(_))));
    }
}
