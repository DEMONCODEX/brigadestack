//! Handoff lint (`handoff_cmd/linting.py`, `handoff_card_overlap.py`): the
//! ingester's content rules, run before a draft is written and on every
//! pending draft.
use super::readability::{ReadabilityFinding, scan_standalone_readability};
use super::rules::{
    CARDS_RELATIVE, CardIdIndex, EXPECTED_SHA_SECTION, SAFE_SPECIAL_TARGETS,
    card_frontmatter_problems, card_state_problems, document_destination_problem, field,
    frontmatter_lines, read_card_bytes, safe_card_name, safe_document_target,
};
use super::sections::{
    Sections, canonicalize, casefold, expected_order, noncanonical_messages,
    normalize_suggested_card_content, order_messages, parse_sections,
};
use super::{CARD_ACTIONS, HANDOFF_ACTIONS, NO_CARD_ACTION};
use crate::pyjson::{self, Style};
use crate::pytext::{
    Value as FmValue, is_word, py_lower, py_splitlines, py_trim, ranking_text, tokenize,
};
use crate::{bm25, fsio};
use regex::Regex;
use serde_json::{Value, json};
use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::LazyLock;

pub const SUPERSEDES_VERBS: [&str; 6] = [
    "supersedes",
    "replaces",
    "corrects",
    "superseded",
    "replaced",
    "corrected",
];
pub const MIN_TITLE_COVERAGE: f64 = 0.60;
pub const MIN_DISTINCTIVE_TERMS: usize = 3;
const STOPWORDS: &str = "a an and are as at be been but by for from had has have in into is it its of on or that the \
their this to was were which will with";
const NOTE_PREFIX: &str = "# Freshness flagged by handoff ";

/// The result of linting one handoff (`HandoffLintResult`).
#[derive(Clone, Debug, PartialEq)]
pub struct LintResult {
    pub path: String,
    /// The recommended memory action, lowercased, when the handoff names one.
    pub action: Option<String>,
    pub valid: bool,
    pub errors: Vec<String>,
    pub warnings: Vec<String>,
    pub hints: Vec<String>,
    pub readability: Vec<ReadabilityFinding>,
    /// Whether the note has enough Markdown structure for manual recovery.
    pub salvageable: bool,
}
impl LintResult {
    pub fn to_json(&self) -> Value {
        json!({
            "path": self.path,
            "action": self.action,
            "valid": self.valid,
            "errors": self.errors,
            "warnings": self.warnings,
            "hints": self.hints,
            "salvageable": self.salvageable,
            "readability": self.readability.iter().map(ReadabilityFinding::to_json).collect::<Vec<_>>(),
        })
    }
    pub fn to_json_text(&self) -> String {
        pyjson::dumps(&self.to_json(), Style::Indent2)
    }
}

/// What a lint run checks against.
#[derive(Debug, Default)]
pub struct LintContext<'a> {
    /// The memory workspace whose cards and documents ingest will read. With
    /// it, lint also checks the expected SHA, file-name and card-id
    /// collisions and the document destination.
    pub workspace: Option<&'a Path>,
    /// One card id index shared across handoffs.
    pub card_ids: Option<&'a mut CardIdIndex>,
    /// Cards another handoff in the same inbox updates.
    pub inbox_updates: Option<&'a BTreeSet<String>>,
}

static CARD_REFERENCE: LazyLock<Regex> = LazyLock::new(|| {
    Regex::new(&format!(
        r"(?i)\b(?:{})[ \t]+(?:[^.!?\r\n]{{1,120}}?\b(?:in|of|from)[ \t]+)?(?:the[ \t]+)?(?:card[ \t]+)?`?([a-z0-9][a-z0-9._-]*\.md)",
        SUPERSEDES_VERBS.join("|")
    ))
    .expect("static pattern")
});

/// Python's `(?![\w/\\-]|\.[\w.])` after an optional closing backtick.
fn reference_ends(rest: &str) -> bool {
    let mut chars = rest.chars();
    match chars.next() {
        // The backtick is optional, so the lookahead may stand right before it.
        None | Some('`') => true,
        Some(c) if is_word(c) || matches!(c, '/' | '\\' | '-') => false,
        Some('.') => !chars.next().is_some_and(|c| is_word(c) || c == '.'),
        Some(_) => true,
    }
}

/// `superseded_cards`: card file names the text says it supersedes, replaces
/// or corrects, in first-seen order.
pub fn superseded_cards(body: &str) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    let mut at = 0;
    while at <= body.len() {
        let Some(found) = CARD_REFERENCE.captures_at(body, at) else {
            break;
        };
        let name = found.get(1).expect("group 1");
        // The name is greedy; on a failed lookahead Python backs off to each
        // earlier `.md` inside it.
        let mut end = name.end();
        let accepted = loop {
            if reference_ends(&body[end..]) {
                break Some(end);
            }
            match body[name.start()..end - 1].rfind(".md") {
                Some(cut) if cut > 0 => end = name.start() + cut + 3,
                _ => break None,
            }
        };
        match accepted {
            Some(end) => {
                let text = body[name.start()..end].to_string();
                if !names.contains(&text) {
                    names.push(text);
                }
                at = end + usize::from(body[end..].starts_with('`'));
            }
            None => {
                let whole = found.get(0).expect("group 0").start();
                at = whole + body[whole..].chars().next().map_or(1, char::len_utf8);
            }
        }
    }
    names
}

/// `existing_superseded_cards`: superseded names that are regular card files
/// in the workspace. Without a workspace every name counts.
pub fn existing_superseded_cards(body: &str, workspace: Option<&Path>) -> Vec<String> {
    let names = superseded_cards(body);
    match workspace {
        None => names,
        Some(workspace) => names
            .into_iter()
            .filter(|name| read_card_bytes(workspace, name).is_some())
            .collect(),
    }
}

/// `update_target`: the card an update-card handoff rewrites.
fn update_target(sections: &Sections) -> Option<String> {
    let name = sections.value("Target card");
    (py_lower(&sections.value("Recommended memory action")) == "update-card"
        && safe_card_name(&name))
    .then_some(name)
}

/// `_inbox_update_targets`: the cards the handoffs in `inbox` update.
pub fn inbox_update_targets(inbox: &Path) -> BTreeSet<String> {
    let mut targets = BTreeSet::new();
    let Ok(entries) = std::fs::read_dir(inbox) else {
        return targets;
    };
    for entry in entries.flatten() {
        let name = entry.file_name().to_string_lossy().into_owned();
        let path = entry.path();
        if !super::is_handoff_filename(&name) || fsio::is_symlink(&path) || !path.is_file() {
            continue;
        }
        let Ok(text) = fsio::read_bounded(&path, fsio::MAX_HANDOFF_BYTES)
            .map_err(|_| ())
            .and_then(|data| String::from_utf8(data).map_err(|_| ()))
        else {
            continue;
        };
        let canonical = canonicalize(&parse_sections(&text));
        if canonical.errors.is_empty() {
            if let Some(name) = update_target(&canonical.sections) {
                targets.insert(name);
            }
        }
    }
    targets
}

/// A card under `memory/cards` as `card_fingerprint.index_cards` lists it.
struct IndexedCard {
    rel: String,
    text: String,
}

fn index_cards(cards_root: &Path) -> Vec<IndexedCard> {
    fn walk(dir: &Path, rel: &str, depth: usize, out: &mut Vec<IndexedCard>) {
        if depth > crate::cards::MAX_WALK_DEPTH {
            return;
        }
        let Ok(entries) = std::fs::read_dir(dir) else {
            return;
        };
        let mut names: Vec<String> = entries
            .flatten()
            .map(|e| e.file_name().to_string_lossy().into_owned())
            .collect();
        names.sort();
        for name in names {
            let path = dir.join(&name);
            let child = if rel.is_empty() {
                name.clone()
            } else {
                format!("{rel}/{name}")
            };
            if name == "decay" {
                continue;
            }
            if fsio::is_symlink(&path) {
                continue;
            }
            if path.is_dir() {
                walk(&path, &child, depth + 1, out);
            } else if name.ends_with(".md") && path.is_file() {
                if let Ok(data) = fsio::read_bounded(&path, fsio::MAX_CARD_BYTES) {
                    out.push(IndexedCard {
                        rel: child,
                        text: fsio::decode_replace(&data),
                    });
                }
            }
        }
    }
    let mut out = Vec::new();
    if cards_root.is_dir() {
        walk(cards_root, "", 0, &mut out);
    }
    // `sorted(rglob)` orders paths part by part.
    out.sort_by(|a, b| a.rel.split('/').cmp(b.rel.split('/')));
    out
}

/// Drop each `# Freshness flagged by handoff ...` line with its line ending.
fn without_freshness_notes(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for line in text.split_inclusive('\n') {
        if !line.starts_with(NOTE_PREFIX) {
            out.push_str(line);
        }
    }
    out
}

/// `overlap_card`: the existing card a no-card handoff's title and facts
/// already describe, as a path relative to `memory/cards`.
fn overlap_card(title: &str, facts: &str, cards: &[IndexedCard]) -> Option<String> {
    let stop: BTreeSet<&str> = STOPWORDS.split(' ').collect();
    let terms = |text: &str| -> BTreeSet<String> {
        tokenize(text)
            .into_iter()
            .filter(|term| !stop.contains(term.as_str()))
            .collect()
    };
    let title_terms = terms(title);
    if title_terms.is_empty() {
        return None;
    }
    let (mut subjects, mut texts) = (Vec::new(), Vec::new());
    for card in cards {
        let meta = frontmatter_lines(&card.text).unwrap_or_default();
        let superseded = field(&meta, "superseded_by").is_some_and(FmValue::truthy)
            || matches!(field(&meta, "status"), Some(FmValue::Str(s)) if s == "superseded");
        if superseded {
            continue;
        }
        subjects.push(card);
        texts.push(ranking_text(&without_freshness_notes(&card.text)));
    }
    let ranked = bm25::rank(&texts, &format!("{title}\n{facts}"));
    let (index, _) = *ranked.first()?;
    let shared: BTreeSet<String> = tokenize(&texts[index]).into_iter().collect();
    let coverage = title_terms.intersection(&shared).count() as f64 / title_terms.len() as f64;
    let mut query = title_terms.clone();
    query.extend(terms(facts));
    let distinctive = query
        .intersection(&shared)
        .filter(|term| term.chars().count() >= 3 && term.chars().any(char::is_alphabetic))
        .count();
    (coverage >= MIN_TITLE_COVERAGE && distinctive >= MIN_DISTINCTIVE_TERMS)
        .then(|| subjects[index].rel.clone())
}

/// `preference_replace.replacement_lines`: the old and new preference line of
/// a replacement handoff. The Python injection scan is not ported.
pub fn replacement_lines(sections: &Sections) -> Result<(String, String), String> {
    let get = |name: &str| sections.get(name).unwrap_or("");
    if py_lower(py_trim(get("Type"))) != "preference"
        || py_lower(py_trim(get("Recommended memory action"))) != "no-card"
        || py_trim(get("Target document")) != "USER.md"
    {
        return Err(
            "preference replacement requires type preference, action no-card and USER.md".into(),
        );
    }
    let (old, new) = (
        get("Superseded preference"),
        get("Suggested document content"),
    );
    for line in [old, new] {
        if py_trim(line).is_empty()
            || py_splitlines(line).len() != 1
            || line
                .trim_start_matches(crate::pytext::py_space)
                .starts_with('#')
        {
            return Err(
                "old and new preferences must each be one nonempty non-heading line".into(),
            );
        }
    }
    if old == new {
        return Err("old and new preferences are identical".into());
    }
    Ok((old.to_string(), new.to_string()))
}

fn level2(text: &str) -> bool {
    py_splitlines(text)
        .iter()
        .any(|line| line.starts_with("## "))
}

fn lint_card_action(
    sections: &Sections,
    errors: &mut Vec<String>,
    warnings: &mut Vec<String>,
    action: &str,
    context: &mut LintContext,
) {
    let target_card = sections.first_line("Target card");
    match &target_card {
        None => errors.push("card handoffs require Target card".into()),
        Some(name) if !safe_card_name(name) => errors.push(
            "Target card must be a filename like project-context.md with no path separators".into(),
        ),
        Some(_) => {}
    }
    let raw = sections.get("Suggested card content").unwrap_or("");
    let normalized = normalize_suggested_card_content(raw);
    let suggested = normalized.clone().unwrap_or_else(|_| raw.to_string());
    match &normalized {
        Err(problem) => errors.push((*problem).to_string()),
        Ok(content) if content.is_empty() => {
            errors.push("card handoffs require Suggested card content".into())
        }
        Ok(content) if !content.starts_with("---") => {
            errors.push("Suggested card content must start with YAML frontmatter".into());
        }
        Ok(content) => errors.extend(card_frontmatter_problems(content)),
    }
    let (state_errors, state_warnings) = card_state_problems(
        action,
        target_card.as_deref().unwrap_or(""),
        py_splitlines(&sections.value(EXPECTED_SHA_SECTION))
            .first()
            .copied()
            .unwrap_or(""),
        context.workspace,
        normalized
            .as_deref()
            .ok()
            .filter(|content| content.starts_with("---")),
        context.card_ids.as_deref_mut(),
    );
    errors.extend(state_errors);
    warnings.extend(state_warnings);
    for prohibited in [
        "Target document",
        "Suggested document content",
        "Superseded preference",
    ] {
        if sections.contains(prohibited) {
            errors.push(format!(
                "card handoffs must omit the {prohibited} section entirely"
            ));
        }
    }
    if level2(&suggested) {
        warnings.push(
            "Suggested card content contains level-2 markdown headings, which may be parsed as handoff sections"
                .into(),
        );
    }
}

fn lint_no_card_action(
    sections: &Sections,
    errors: &mut Vec<String>,
    workspace: Option<&Path>,
    routes: bool,
) {
    let document = sections.first_line("Target document");
    match &document {
        None => errors.push("no-card handoffs require Target document".into()),
        Some(document) if routes && !safe_document_target(document) => errors.push(format!(
            "unsafe target document: use one of {}, or rules/<name>.md",
            SAFE_SPECIAL_TARGETS.join(", ")
        )),
        Some(_) => {}
    }
    let suggested = sections.value("Suggested document content");
    if suggested.is_empty() {
        errors.push("no-card handoffs require Suggested document content".into());
    } else if level2(&suggested) {
        errors.push("Suggested document content must not contain level-2 markdown headings".into());
    } else if sections.contains("Superseded preference") {
        errors.extend(replacement_lines(sections).err());
    } else if routes {
        if let Some(document) = document.filter(|document| safe_document_target(document)) {
            errors.extend(document_destination_problem(&document, workspace));
        }
    }
    for prohibited in [
        "Target card",
        EXPECTED_SHA_SECTION,
        "Suggested card content",
    ] {
        if sections.contains(prohibited) {
            errors.push(format!(
                "no-card handoffs must omit the {prohibited} section entirely"
            ));
        }
    }
}

/// `_loose_field`: `- Name: value` or `Name: value` metadata in a freeform note.
fn loose_field(text: &str, name: &str) -> Option<String> {
    let pattern = format!(
        r"(?im)^\s*[-*]?\s*\*{{0,2}}{}\*{{0,2}}\s*:\s*(.+)$",
        regex::escape(name)
    );
    let found = Regex::new(&pattern).ok()?.captures(text)?;
    Some(py_trim(&found[1]).to_string())
}

/// `_migrate_extract`: the fields a freeform note still lacks.
fn migration_gaps(text: &str, sections: &Sections) -> Vec<&'static str> {
    let field = |name: &str| -> String {
        let value = sections.value(name);
        if value.is_empty() {
            loose_field(text, name).unwrap_or_default()
        } else {
            value
        }
    };
    let action = casefold(py_trim(
        py_splitlines(&field("Recommended memory action"))
            .first()
            .unwrap_or(&""),
    ));
    let mut missing = Vec::new();
    for (key, name) in [("type", "Type"), ("title", "Title"), ("summary", "Summary")] {
        if field(name).is_empty() {
            missing.push(key);
        }
    }
    if !HANDOFF_ACTIONS.contains(&action.as_str()) {
        missing.push("recommended memory action");
    } else if CARD_ACTIONS.contains(&action.as_str()) {
        if field("Target card").is_empty() {
            missing.push("target card");
        }
        if sections.value("Suggested card content").is_empty() {
            missing.push("suggested card content");
        }
    } else {
        if field("Target document").is_empty() {
            missing.push("target document");
        }
        if sections.value("Suggested document content").is_empty() {
            missing.push("suggested document content");
        }
    }
    missing
}

/// `lint_text`: lint an in-memory handoff. `path` only labels the result.
pub fn lint_text(text: &str, path: Option<&Path>, context: &mut LintContext) -> LintResult {
    let (mut errors, mut warnings, mut hints) = (Vec::new(), Vec::new(), Vec::new());
    let raw = parse_sections(text);
    let salvageable = raw
        .0
        .iter()
        .filter(|(_, body)| !py_trim(body).is_empty())
        .count()
        >= 2;
    let canonical = canonicalize(&raw);
    let sections = &canonical.sections;
    errors.extend(canonical.errors.iter().cloned());
    let (heading_warnings, heading_hints) = noncanonical_messages(&canonical.noncanonical);
    warnings.extend(heading_warnings);
    hints.extend(heading_hints);
    let (order_warnings, order_hints) = order_messages(&raw);
    warnings.extend(order_warnings);
    hints.extend(order_hints);
    let mut missing = false;
    for required in ["Type", "Title", "Summary", "Recommended memory action"] {
        if sections.value(required).is_empty() {
            errors.push(format!("missing required section: {required}"));
            missing = true;
        }
    }
    if missing {
        if migration_gaps(text, sections).is_empty() {
            hints.push(
                "this looks like a freeform note; try `brigade handoff migrate --target .`".into(),
            );
        } else if salvageable {
            hints.push(format!(
                "structured note detected; use Brigade handoff sections: {}",
                expected_order()
            ));
        }
    }
    let action = sections
        .first_line("Recommended memory action")
        .map(|line| casefold(&line));
    if let Some(action) = &action {
        if !HANDOFF_ACTIONS.contains(&action.as_str()) {
            errors.push(format!(
                "Recommended memory action must be one of: {}",
                HANDOFF_ACTIONS.join(", ")
            ));
        }
    }
    match action.as_deref() {
        Some(card) if CARD_ACTIONS.contains(&card) => {
            lint_card_action(sections, &mut errors, &mut warnings, card, context);
        }
        Some(NO_CARD_ACTION) => {
            // A memory proposal notification is advisory: ingest never routes its document.
            let notification = raw
                .0
                .iter()
                .any(|(name, _)| casefold(name) == "memory proposal notification");
            lint_no_card_action(sections, &mut errors, context.workspace, !notification);
        }
        _ => {}
    }
    let self_update = update_target(sections);
    for name in existing_superseded_cards(text, context.workspace) {
        if Some(&name) != self_update.as_ref()
            && !context.inbox_updates.is_some_and(|set| set.contains(&name))
        {
            errors.push(format!(
                "supersedes a claim in {name}; add an update-card for {name} in this inbox"
            ));
        }
    }
    if let Some(workspace) = context.workspace {
        if action.as_deref() == Some(NO_CARD_ACTION) {
            let title = sections.value("Title");
            if !title.is_empty() {
                if let Some(rel) = overlap_card(
                    &title,
                    &sections.value("Durable facts"),
                    &index_cards(&workspace.join(CARDS_RELATIVE)),
                ) {
                    warnings.push(format!("matches existing card {rel}; consider update-card"));
                }
            }
        }
    }
    let readability = scan_standalone_readability(text);
    warnings.extend(readability.iter().map(ReadabilityFinding::warning));
    LintResult {
        path: path.map_or_else(
            || "<memory-handoff>".to_string(),
            |p| p.to_string_lossy().into_owned(),
        ),
        action,
        valid: errors.is_empty(),
        errors,
        warnings,
        hints,
        readability,
        salvageable,
    }
}

/// `lint_file`: read one handoff, bounded, and lint it.
pub fn lint_file(path: &Path, context: &mut LintContext) -> LintResult {
    let path = fsio::resolve(&fsio::expand_user(path));
    match fsio::read_bounded(&path, fsio::MAX_HANDOFF_BYTES) {
        Ok(data) => lint_text(&fsio::decode_replace(&data), Some(&path), context),
        Err(error) => {
            let reason = match error {
                fsio::ReadError::TooLarge => {
                    format!("larger than {} bytes", fsio::MAX_HANDOFF_BYTES)
                }
                fsio::ReadError::Io(error) => error.to_string(),
            };
            LintResult {
                path: path.to_string_lossy().into_owned(),
                action: None,
                valid: false,
                errors: vec![format!("cannot read handoff file: {reason}")],
                warnings: Vec::new(),
                hints: Vec::new(),
                readability: Vec::new(),
                salvageable: false,
            }
        }
    }
}

/// `lint_targets` for explicit paths: one card id index and one
/// update-target scan per inbox for the whole run. A relative path is under
/// `target`. `workspace` defaults to `target`.
pub fn lint_paths(target: &Path, paths: &[PathBuf], workspace: Option<&Path>) -> Vec<LintResult> {
    let target = fsio::resolve(&fsio::expand_user(target));
    let workspace = workspace.map_or_else(|| target.clone(), Path::to_path_buf);
    let mut card_ids = CardIdIndex::new(&workspace);
    let mut updates: Vec<(PathBuf, BTreeSet<String>)> = Vec::new();
    let mut results = Vec::new();
    for path in paths {
        let path = fsio::expand_user(path);
        let path = fsio::resolve(&if path.is_absolute() {
            path
        } else {
            target.join(path)
        });
        let parent = path.parent().map(Path::to_path_buf).unwrap_or_default();
        let at = match updates.iter().position(|(dir, _)| *dir == parent) {
            Some(at) => at,
            None => {
                updates.push((parent.clone(), inbox_update_targets(&parent)));
                updates.len() - 1
            }
        };
        let mut context = LintContext {
            workspace: Some(&workspace),
            card_ids: Some(&mut card_ids),
            inbox_updates: Some(&updates[at].1),
        };
        results.push(lint_file(&path, &mut context));
    }
    results
}

#[cfg(test)]
mod tests {
    use super::*;

    const CARD: &str = "# Memory Handoff\n\n## Type\n\nworkflow\n\n## Title\n\nBackups\n\n## Summary\n\nNightly restic backups.\n\n## Recommended memory action\n\ncreate-card\n\n## Target card\n\nbackups.md\n\n## Suggested card content\n\n---\ntitle: Backups\ncategory: ops\ntags: [backup]\n---\n\nRestic runs nightly.\n";

    fn lint(text: &str) -> LintResult {
        lint_text(text, None, &mut LintContext::default())
    }

    #[test]
    fn valid_card_handoff() {
        let result = lint(CARD);
        assert!(result.valid, "{:?}", result.errors);
        assert_eq!(result.action.as_deref(), Some("create-card"));
        assert_eq!(result.path, "<memory-handoff>");
    }

    #[test]
    fn missing_sections_and_bad_action() {
        let result = lint("## Title\n\nT\n\n## Recommended memory action\n\nmaybe\n");
        assert_eq!(
            result.errors,
            [
                "missing required section: Type",
                "missing required section: Summary",
                "Recommended memory action must be one of: create-card, update-card, no-card",
            ]
        );
        assert!(result.salvageable);
    }

    #[test]
    fn card_and_document_branches_exclude_each_other() {
        let text = CARD.replace("create-card", "no-card");
        assert_eq!(
            lint(&text).errors,
            [
                "no-card handoffs require Target document",
                "no-card handoffs require Suggested document content",
                "no-card handoffs must omit the Target card section entirely",
                "no-card handoffs must omit the Suggested card content section entirely",
            ]
        );
        let update = CARD.replace("create-card", "update-card");
        assert_eq!(
            lint(&update).errors,
            [
                "update-card requires an `## Expected card SHA256` section holding the current card's SHA-256"
            ]
        );
    }

    #[test]
    fn supersession_needs_an_update_card() {
        assert_eq!(
            superseded_cards(
                "This replaces the claim in `old-card.md`. Corrects b.md, a.mdx and c.md."
            ),
            ["old-card.md", "b.md"]
        );
        assert_eq!(
            superseded_cards("supersedes notes/x.md and replaces y.md.bak"),
            Vec::<String>::new()
        );
        let text = CARD.replace("Nightly restic backups.", "Supersedes old.md.");
        assert_eq!(
            lint(&text).errors,
            ["supersedes a claim in old.md; add an update-card for old.md in this inbox"]
        );
        let updates = BTreeSet::from(["old.md".to_string()]);
        let mut context = LintContext {
            inbox_updates: Some(&updates),
            ..Default::default()
        };
        assert!(lint_text(&text, None, &mut context).valid);
    }

    #[test]
    fn no_card_overlap_warns() {
        let dir = tempfile::tempdir().unwrap();
        let cards = dir.path().join(CARDS_RELATIVE);
        std::fs::create_dir_all(&cards).unwrap();
        std::fs::write(
            cards.join("backups.md"),
            "---\ntitle: Restic backup schedule\ncategory: ops\ntags: [backup]\n---\nRestic backup runs nightly to the NAS.\n",
        )
        .unwrap();
        let text = "## Type\n\nworkflow\n\n## Title\n\nRestic backup schedule\n\n## Summary\n\ns\n\n## Durable facts\n\n- Restic backup runs nightly.\n\n## Recommended memory action\n\nno-card\n\n## Target document\n\n.learnings/LEARNINGS.md\n\n## Suggested document content\n\nRestic backup runs nightly.\n";
        let mut context = LintContext {
            workspace: Some(dir.path()),
            ..Default::default()
        };
        let result = lint_text(text, None, &mut context);
        assert!(result.valid, "{:?}", result.errors);
        assert_eq!(
            result.warnings,
            ["matches existing card backups.md; consider update-card"]
        );
    }

    #[test]
    fn preference_replacement_rules() {
        let text = "## Type\n\npreference\n\n## Title\n\nT\n\n## Summary\n\ns\n\n## Recommended memory action\n\nno-card\n\n## Target document\n\nUSER.md\n\n## Suggested document content\n\n- Prefers tabs\n\n## Superseded preference\n\n- Prefers tabs\n";
        assert_eq!(lint(text).errors, ["old and new preferences are identical"]);
        assert!(
            lint(&text.replace(
                "- Prefers tabs\n\n## Superseded",
                "- Prefers spaces\n\n## Superseded"
            ))
            .valid
        );
    }
}
