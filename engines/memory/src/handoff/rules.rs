//! The ingester's card and document rules (`handoff_ingest_rules.py`), which
//! lint and draft apply before anything is written.
use crate::config::config_or_default;
use crate::frontmatter::Frontmatter;
use crate::fsio;
use crate::identity::{card_identity, valid_card_id};
use crate::pytext::{
    Lit, Value, literal_eval, literal_within_bounds, py_lower, py_splitlines, py_trim,
};
use crate::pytime::parse_card_date;
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::path::{Path, PathBuf};
use unicode_normalization::UnicodeNormalization;

pub const CARDS_RELATIVE: &str = "memory/cards";
pub const EXPECTED_SHA_SECTION: &str = "Expected card SHA256";
/// Documents a no-card handoff may append to, besides `rules/<name>.md`.
pub const SAFE_SPECIAL_TARGETS: [&str; 5] = [
    ".learnings/ERRORS.md",
    ".learnings/FEATURE_REQUESTS.md",
    ".learnings/LEARNINGS.md",
    "TOOLS.md",
    "USER.md",
];
const DATE_KEYS: [&str; 7] = [
    "created",
    "updated",
    "last_verified",
    "last_reviewed",
    "review_after",
    "expires",
    "fresh_until",
];
const SLUG_LIMIT: usize = 100;

pub fn sha256_hex(data: &[u8]) -> String {
    Sha256::digest(data)
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

fn name_chars(text: &str) -> bool {
    text.bytes()
        .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'_' | b'-'))
}

/// `[A-Za-z0-9][A-Za-z0-9._-]*\.md`: a card file name with no directory part.
pub fn safe_card_name(name: &str) -> bool {
    name.as_bytes()
        .first()
        .is_some_and(u8::is_ascii_alphanumeric)
        && name.ends_with(".md")
        && name_chars(name)
}

/// One of the special documents, or `rules/<name>.md`.
pub fn safe_document_target(document: &str) -> bool {
    SAFE_SPECIAL_TARGETS.contains(&document)
        || document
            .strip_prefix("rules/")
            .and_then(|rest| rest.strip_suffix(".md"))
            .is_some_and(|stem| !stem.is_empty() && name_chars(stem))
}

/// The workspace card directory, or `None` when it is missing or a symlink.
pub fn cards_dir(workspace: &Path) -> Option<PathBuf> {
    let path = workspace.join(CARDS_RELATIVE);
    (path.is_dir() && !fsio::is_symlink(&path)).then_some(path)
}

/// The bytes of `<workspace>/memory/cards/<name>`, or `None` when the card is
/// absent, unreadable, a symlink, not a regular file or over the card limit.
pub fn read_card_bytes(workspace: &Path, name: &str) -> Option<Vec<u8>> {
    let directory = cards_dir(workspace)?;
    if !safe_card_name(name) {
        return None;
    }
    let path = directory.join(name);
    if fsio::is_symlink(&path) || !path.is_file() {
        return None;
    }
    fsio::read_bounded(&path, fsio::MAX_CARD_BYTES).ok()
}

/// `card_fingerprint._parse_frontmatter_lines`: the grammar ingest reads
/// cards with. `None` when the text has no closed front matter.
pub fn frontmatter_lines(text: &str) -> Option<Vec<(String, Value)>> {
    if !text.starts_with("---\n") && text != "---" && !text.starts_with("---\r\n") {
        return None;
    }
    let lines = py_splitlines(text);
    if lines.first().is_none_or(|first| py_trim(first) != "---") {
        return None;
    }
    let end = (1..lines.len()).find(|i| py_trim(lines[*i]) == "---")?;
    let mut data: Vec<(String, Value)> = Vec::new();
    for raw in &lines[1..end] {
        let Some((key, value)) = raw.split_once(':') else {
            continue;
        };
        let (key, value) = (py_trim(key), py_trim(value));
        if key.is_empty() {
            continue;
        }
        let parsed = if value.starts_with('[') && value.ends_with(']') {
            match literal_within_bounds(value)
                .then(|| literal_eval(value))
                .flatten()
            {
                Some(lit @ (Lit::List(_) | Lit::Tuple(_))) => Value::Lit(lit),
                _ => Value::Str(value.into()),
            }
        } else if matches!(py_lower(value).as_str(), "true" | "false") {
            Value::Bool(py_lower(value) == "true")
        } else {
            Value::Str(value.trim_matches(['\'', '"']).into())
        };
        match data.iter_mut().find(|(held, _)| held == key) {
            Some(slot) => slot.1 = parsed,
            None => data.push((key.into(), parsed)),
        }
    }
    Some(data)
}

pub(crate) fn field<'a>(fields: &'a [(String, Value)], key: &str) -> Option<&'a Value> {
    fields
        .iter()
        .find(|(held, _)| held == key)
        .map(|(_, value)| value)
}

/// `card_fingerprint.strip_frontmatter`: the body after a leading front matter.
pub fn strip_frontmatter(text: &str) -> String {
    if !text.starts_with("---") {
        return text.to_string();
    }
    let lines = py_splitlines(text);
    if lines.first().is_none_or(|first| py_trim(first) != "---") {
        return text.to_string();
    }
    match (1..lines.len()).find(|i| py_trim(lines[*i]) == "---") {
        Some(end) => lines[end + 1..].join("\n"),
        None => text.to_string(),
    }
}

fn py_lstrip(text: &str) -> &str {
    text.trim_start_matches(crate::pytext::py_space)
}

/// `card_frontmatter_structure_problems`.
pub fn card_frontmatter_structure_problems(content: &str) -> Vec<String> {
    let text = py_lstrip(content);
    if frontmatter_lines(text).is_none() {
        return vec![
            "card content missing YAML frontmatter (it must open and close with `---`)".into(),
        ];
    }
    if py_trim(&strip_frontmatter(text)).is_empty() {
        return vec!["card body is empty after the frontmatter".into()];
    }
    Vec::new()
}

fn nonempty_str(value: Option<&Value>) -> bool {
    matches!(value, Some(Value::Str(text)) if !py_trim(text).is_empty())
}

/// `card_frontmatter_problems`: structure, then a `title` or `topic`, a
/// `category`, a `tags` key and ISO dates.
pub fn card_frontmatter_problems(content: &str) -> Vec<String> {
    let mut problems = card_frontmatter_structure_problems(content);
    if problems
        .first()
        .is_some_and(|p| p.starts_with("card content missing"))
    {
        return problems;
    }
    let fields = frontmatter_lines(py_lstrip(content)).unwrap_or_default();
    if !["title", "topic"]
        .iter()
        .any(|key| nonempty_str(field(&fields, key)))
    {
        problems.push("card frontmatter needs a nonempty `title` or `topic`".into());
    }
    if !nonempty_str(field(&fields, "category")) {
        problems.push(
            "card frontmatter needs a nonempty `category` (for example `category: foundation`)"
                .into(),
        );
    }
    if field(&fields, "tags").is_none() {
        problems
            .push("card frontmatter needs `tags` (for example `tags: [memory, handoff]`)".into());
    }
    for key in DATE_KEYS {
        let ok = match field(&fields, key) {
            None => true,
            Some(Value::Str(text)) => py_trim(text).is_empty() || parse_card_date(text).is_some(),
            Some(_) => false,
        };
        if !ok {
            problems.push(format!(
                "card frontmatter `{key}` must be an ISO date like 2026-11-08"
            ));
        }
    }
    problems
}

fn is_sha256(value: &str) -> bool {
    value.len() == 64
        && value
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}

/// `expected_sha_format_problem`.
pub fn expected_sha_format_problem(value: &str) -> Option<String> {
    if value.is_empty() {
        return Some(format!(
            "update-card requires an `## {EXPECTED_SHA_SECTION}` section holding the current card's SHA-256"
        ));
    }
    (!is_sha256(&py_lower(py_trim(value))))
        .then(|| format!("`{EXPECTED_SHA_SECTION}` must be 64 lowercase hex characters"))
}

pub fn sha_matches(existing: &[u8], expected: &str) -> bool {
    sha256_hex(existing) == py_lower(py_trim(expected))
}

/// The hub's card id shape: `[a-z0-9][a-z0-9._-]{0,127}`.
pub fn hub_valid_card_id(card_id: &str) -> bool {
    let bytes = card_id.as_bytes();
    (1..=128).contains(&bytes.len())
        && (bytes[0].is_ascii_lowercase() || bytes[0].is_ascii_digit())
        && bytes.iter().all(|b| {
            b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
        })
}

/// `memory_hub_import.derive_card_id`: `<slug>-<10 hex>` from the
/// root-relative path.
pub fn derive_card_id(rel: &str) -> String {
    let path: String = rel.nfc().collect();
    let stem = if py_lower(&path).ends_with(".md") {
        let cut = path.char_indices().rev().nth(2).map_or(0, |(i, _)| i);
        &path[..cut]
    } else {
        path.as_str()
    };
    let ascii: String = stem
        .nfkd()
        .filter(char::is_ascii)
        .collect::<String>()
        .to_ascii_lowercase();
    let mut slug = String::new();
    let mut gap = false;
    for c in ascii.chars() {
        if c.is_ascii_lowercase() || c.is_ascii_digit() || matches!(c, '.' | '_' | '-') {
            if gap {
                slug.push('-');
                gap = false;
            }
            slug.push(c);
        } else {
            gap = true;
        }
    }
    if gap {
        slug.push('-');
    }
    let edge = ['-', '.', '_'];
    let slug = slug.trim_matches(edge);
    let slug = slug[..slug.len().min(SLUG_LIMIT)].trim_end_matches(edge);
    let slug = if slug.is_empty() { "note" } else { slug };
    format!("{slug}-{}", &sha256_hex(path.as_bytes())[..10])
}

/// `memory_hub_import.frontmatter_card_id`: the front-matter id the hub
/// accepts as written.
pub fn frontmatter_card_id(text: &str) -> Option<String> {
    let text = text
        .strip_prefix('\u{feff}')
        .unwrap_or(text)
        .replace("\r\n", "\n");
    let meta = Frontmatter::parse(&text);
    for key in ["id", "card_id"] {
        if let Some(value) = meta.str(key) {
            let candidate = py_trim(value);
            if hub_valid_card_id(candidate) {
                return Some(candidate.to_string());
            }
            if let Some(minted) = valid_card_id(candidate) {
                if hub_valid_card_id(&minted) {
                    return Some(minted);
                }
            }
        }
    }
    None
}

/// `memory_hub_sync.publication_identity`: the card id `memory hub push`
/// gives a card with `text` at root-relative `rel`.
pub fn publication_card_id(text: &str, rel: &str) -> String {
    let legacy = card_identity(&Frontmatter::parse(text), rel).card_id;
    if hub_valid_card_id(&legacy) {
        return legacy;
    }
    frontmatter_card_id(text).unwrap_or_else(|| derive_card_id(rel))
}

/// Card text as push reads it from disk: no BOM or leading blanks, `\n` newlines.
fn normalized_card_text(content: &str) -> String {
    py_lstrip(content.strip_prefix('\u{feff}').unwrap_or(content)).replace("\r\n", "\n")
}

/// Card ids held by the workspace's cards, read once and shared across a run
/// (`CardIdIndex`).
#[derive(Debug)]
pub struct CardIdIndex {
    workspace: PathBuf,
    holders: Option<BTreeMap<String, BTreeSet<String>>>,
}
impl CardIdIndex {
    pub fn new(workspace: &Path) -> Self {
        CardIdIndex {
            workspace: fsio::resolve(&fsio::expand_user(workspace)),
            holders: None,
        }
    }
    fn load(&mut self) -> &mut BTreeMap<String, BTreeSet<String>> {
        let workspace = &self.workspace;
        self.holders.get_or_insert_with(|| {
            let mut holders: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
            // Python raises on an unreadable config; an index with no cards
            // reports no collision, which keeps lint usable.
            let loaded = config_or_default(workspace)
                .and_then(|config| crate::cards::load_search_fields(workspace, &config));
            if let Ok(loaded) = loaded {
                for card in loaded.cards {
                    holders
                        .entry(publication_card_id(&card.body, &card.rel))
                        .or_default()
                        .insert(card.rel);
                }
            }
            holders
        })
    }
    /// Sorted root-relative paths of the cards that hold `card_id`, leaving out `excluding`.
    pub fn holders(&mut self, card_id: &str, excluding: &str) -> Vec<String> {
        self.load()
            .get(card_id)
            .map(|paths| {
                paths
                    .iter()
                    .filter(|rel| *rel != excluding)
                    .cloned()
                    .collect()
            })
            .unwrap_or_default()
    }
    /// Record the card at `rel` with `text`, replacing any id it held before.
    pub fn register(&mut self, rel: &str, text: &str) {
        let holders = self.load();
        for paths in holders.values_mut() {
            paths.remove(rel);
        }
        holders
            .entry(publication_card_id(&normalized_card_text(text), rel))
            .or_default()
            .insert(rel.to_string());
    }
}

/// `card_id_collision_problem`: why a new card would share an id with another card.
pub fn card_id_collision_problem(
    index: &mut CardIdIndex,
    content: &str,
    target_card: &str,
) -> Option<String> {
    let rel = format!("{CARDS_RELATIVE}/{target_card}");
    let card_id = publication_card_id(&normalized_card_text(content), &rel);
    let holders = index.holders(&card_id, &rel);
    let holder = holders.first()?;
    Some(format!(
        "card-id-collision: create-card derives the card id `{card_id}`, which {holder} already holds \
         (an id-less card takes its `topic` as its id). Add an explicit minted `id: card-<uuid4>` or change the topic"
    ))
}

/// `card_state_problems`: `(errors, warnings)` for the expected SHA and the live card.
pub fn card_state_problems(
    action: &str,
    target_card: &str,
    expected_sha: &str,
    workspace: Option<&Path>,
    suggested_content: Option<&str>,
    card_ids: Option<&mut CardIdIndex>,
) -> (Vec<String>, Vec<String>) {
    let (mut errors, mut warnings) = (Vec::new(), Vec::new());
    let sha = py_lower(py_trim(expected_sha));
    if action == "update-card" {
        if let Some(problem) = expected_sha_format_problem(&sha) {
            errors.push(problem);
        }
    }
    if !safe_card_name(target_card) {
        return (errors, warnings);
    }
    let reachable = workspace.is_some_and(|w| cards_dir(w).is_some());
    let existing = workspace.and_then(|w| read_card_bytes(w, target_card));
    if action == "update-card" {
        if !reachable {
            warnings.push(
                "expected SHA not checked against the live card: no memory/cards directory under the \
                 workspace (pass --workspace <memory workspace> to check it)"
                    .into(),
            );
        } else if let Some(existing) = existing {
            if is_sha256(&sha) && !sha_matches(&existing, &sha) {
                errors.push(format!(
                    "update-card {EXPECTED_SHA_SECTION} does not match the current card \
                     (the card changed after the SHA was read, re-read it)"
                ));
            }
        } else {
            errors.push(
                "update-card target card does not exist in the workspace cards (use create-card)"
                    .into(),
            );
        }
    } else if action == "create-card" && reachable {
        if existing.is_some() {
            errors.push(
                "create-card target card already exists in the workspace cards (use update-card)"
                    .into(),
            );
        } else if let (Some(content), Some(workspace)) = (suggested_content, workspace) {
            let mut own;
            let index = match card_ids {
                Some(index) => index,
                None => {
                    own = CardIdIndex::new(workspace);
                    &mut own
                }
            };
            errors.extend(card_id_collision_problem(index, content, target_card));
        }
    }
    (errors, warnings)
}

/// `document_destination_problem`: every component below the workspace must
/// be a real directory or file, never a link.
pub fn document_destination_problem(document: &str, workspace: Option<&Path>) -> Option<String> {
    let mut path = workspace?.to_path_buf();
    for part in document
        .split('/')
        .filter(|part| !part.is_empty() && *part != ".")
    {
        path.push(part);
        if fsio::is_symlink(&path) {
            return Some(
                "target document path contains a symlink; the ingester will not write through it"
                    .into(),
            );
        }
    }
    (path.exists() && !path.is_file()).then(|| "target document is not a regular file".into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_and_targets() {
        assert!(safe_card_name("project-context.md"));
        for bad in ["", ".md", "-a.md", "a/b.md", "a.txt", "a b.md", "é.md"] {
            assert!(!safe_card_name(bad), "{bad}");
        }
        assert!(safe_document_target("USER.md"));
        assert!(safe_document_target("rules/git-flow.md"));
        for bad in ["rules/.md", "rules/a/b.md", "README.md", "rules/a.txt"] {
            assert!(!safe_document_target(bad), "{bad}");
        }
    }

    #[test]
    fn frontmatter_policy() {
        assert_eq!(
            card_frontmatter_problems("no fence"),
            ["card content missing YAML frontmatter (it must open and close with `---`)"]
        );
        assert_eq!(
            card_frontmatter_problems("---\ntitle: T\ncategory: c\ntags: [a]\n---\n"),
            ["card body is empty after the frontmatter"]
        );
        assert!(
            card_frontmatter_problems(
                "\n---\r\ntopic: t\r\ncategory: c\r\ntags: [a]\r\n---\r\nbody\r\n"
            )
            .is_empty()
        );
        assert_eq!(
            card_frontmatter_problems(
                "---\ncreated: tomorrow\nupdated: 2026-01-02T03:04:05\n---\nbody"
            ),
            [
                "card frontmatter needs a nonempty `title` or `topic`",
                "card frontmatter needs a nonempty `category` (for example `category: foundation`)",
                "card frontmatter needs `tags` (for example `tags: [memory, handoff]`)",
                "card frontmatter `created` must be an ISO date like 2026-11-08",
            ]
        );
    }

    #[test]
    fn derived_ids_match_python() {
        // Values printed by `memory_hub_import.derive_card_id`.
        assert_eq!(
            derive_card_id("memory/cards/Project Context.md"),
            "memory-cards-project-context-694ba8c76d"
        );
        assert_eq!(
            derive_card_id("memory/cards/café_été.MD"),
            "memory-cards-cafe_ete-cdd59edbc0"
        );
        assert_eq!(derive_card_id("!!!.md"), "note-55e73c0d98");
    }

    #[test]
    fn state_checks_use_the_live_card() {
        let dir = tempfile::tempdir().unwrap();
        let (errors, warnings) =
            card_state_problems("update-card", "a.md", "", Some(dir.path()), None, None);
        assert_eq!(errors.len(), 1);
        assert!(warnings[0].starts_with("expected SHA not checked"));
        let cards = dir.path().join(CARDS_RELATIVE);
        std::fs::create_dir_all(&cards).unwrap();
        std::fs::write(cards.join("a.md"), "---\ntopic: alpha\n---\nbody\n").unwrap();
        let sha = sha256_hex(b"---\ntopic: alpha\n---\nbody\n");
        let check = |action: &str, name: &str, sha: &str, content: Option<&str>| {
            card_state_problems(action, name, sha, Some(dir.path()), content, None).0
        };
        assert!(check("update-card", "a.md", &sha.to_uppercase(), None).is_empty());
        assert!(check("update-card", "a.md", &"0".repeat(64), None)[0].contains("does not match"));
        assert!(check("update-card", "b.md", &sha, None)[0].contains("does not exist"));
        assert!(check("create-card", "a.md", "", None)[0].contains("already exists"));
        let clash = check(
            "create-card",
            "b.md",
            "",
            Some("---\ntopic: alpha\n---\nother\n"),
        );
        assert!(clash[0].starts_with(
            "card-id-collision: create-card derives the card id `alpha`, which memory/cards/a.md"
        ));
        assert!(
            check(
                "create-card",
                "b.md",
                "",
                Some("---\ntopic: beta\n---\nother\n")
            )
            .is_empty()
        );
    }
}
