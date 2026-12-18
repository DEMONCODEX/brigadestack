//! Card discovery and the per-card search fields (`memory_cmd._card_paths`,
//! `card_fields_from_text`).
use crate::config::MemoryCareConfig;
use crate::frontmatter::Frontmatter;
use crate::fsio;
use crate::identity::{card_identity, card_identity_from_text};
use crate::{Error, Result};
use std::path::{Path, PathBuf};

/// The deepest directory nesting discovery walks below a card root.
pub const MAX_WALK_DEPTH: usize = 64;

/// One discovered card file.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardPath {
    pub path: PathBuf,
    /// The path relative to the workspace, with `/` separators.
    pub rel: String,
}

/// The search fields of one card (`card_fields_from_text`).
#[derive(Clone, Debug, PartialEq)]
pub struct CardFields {
    pub rel: String,
    pub card_id: String,
    pub card_aliases: Vec<String>,
    pub title: String,
    pub tags: Vec<String>,
    pub summary: String,
    /// The whole card text, front matter included.
    pub body: String,
}

/// `memory_cmd._path_matches`: `path` is one of `patterns` or lies under one.
pub fn path_matches(path: &str, patterns: &[String]) -> bool {
    let normalized = path.replace('\\', "/");
    patterns.iter().any(|pattern| {
        let clean = pattern.replace('\\', "/");
        let clean = clean.trim_matches('/');
        normalized == clean || normalized.starts_with(&format!("{clean}/"))
    })
}

fn walk(dir: &Path, depth: usize, out: &mut Vec<PathBuf>) {
    let Ok(entries) = std::fs::read_dir(dir) else {
        return;
    };
    for entry in entries.flatten() {
        let Ok(kind) = entry.file_type() else {
            continue;
        };
        // Symlinks are never followed: not into a directory, not to a file.
        if kind.is_symlink() {
            continue;
        }
        let path = entry.path();
        if kind.is_dir() {
            if depth < MAX_WALK_DEPTH {
                walk(&path, depth + 1, out);
            }
        } else if kind.is_file() && entry.file_name().to_string_lossy().ends_with(".md") {
            out.push(path);
        }
    }
}

/// Every card file under the configured roots, sorted as Python sorts paths.
///
/// Symlinks, `memory/archive/`, paths outside `include_paths` and paths
/// under `exclude_paths` are skipped. `target` must already be resolved.
pub fn discover(target: &Path, config: &MemoryCareConfig) -> Result<Vec<CardPath>> {
    let mut found: Vec<CardPath> = Vec::new();
    for root_text in &config.card_roots {
        let parts: Vec<&str> = root_text
            .split('/')
            .filter(|p| !p.is_empty() && *p != ".")
            .collect();
        if parts.is_empty() && !root_text.starts_with('/') {
            return Err(Error::Invalid(
                "card_roots cannot include the repository root".into(),
            ));
        }
        let root = parts
            .iter()
            .fold(target.to_path_buf(), |p, part| p.join(part));
        if !root.is_dir() {
            continue;
        }
        let mut paths = Vec::new();
        walk(&root, 0, &mut paths);
        for path in paths {
            let Some(rel) = fsio::posix_relative(&path, target) else {
                continue;
            };
            if rel.starts_with("memory/archive/")
                || (!config.include_paths.is_empty() && !path_matches(&rel, &config.include_paths))
                || (!config.exclude_paths.is_empty() && path_matches(&rel, &config.exclude_paths))
                || found.iter().any(|card| card.path == path)
            {
                continue;
            }
            found.push(CardPath { path, rel });
        }
    }
    // Python orders `Path` objects part by part, not by the joined string.
    found.sort_by(|a, b| a.path.components().cmp(b.path.components()));
    Ok(found)
}

/// Search fields for one card's text. `text` is decoded with errors replaced
/// and newlines universal, as `Path.read_text` gives it.
pub fn card_fields_from_text(text: &str, rel: &str, stem: &str) -> CardFields {
    let frontmatter = Frontmatter::parse(text);
    let identity = card_identity(&frontmatter, rel);
    // The primary id comes from the bounded scalar scan the recall path shares.
    let card_id = card_identity_from_text(text, rel);
    let mut aliases: Vec<String> = Vec::new();
    for alias in identity.aliases.into_iter().chain([identity.card_id]) {
        if alias != card_id && !aliases.contains(&alias) {
            aliases.push(alias);
        }
    }
    let fields = crate::pytext::fields(text, stem);
    CardFields {
        rel: rel.to_string(),
        card_id,
        card_aliases: aliases,
        title: fields.title,
        tags: fields.tags,
        summary: fields.summary,
        body: text.to_string(),
    }
}

/// What a search-field load found.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct LoadedCards {
    pub cards: Vec<CardFields>,
    /// Cards left out because they are larger than `fsio::MAX_CARD_BYTES`.
    pub oversized: Vec<String>,
}

/// `memory_cmd.search_card_fields`: the fields of every discovered card. A
/// card that cannot be read is left out, as in Python.
pub fn load_search_fields(target: &Path, config: &MemoryCareConfig) -> Result<LoadedCards> {
    let mut loaded = LoadedCards::default();
    for card in discover(target, config)? {
        match fsio::read_bounded(&card.path, fsio::MAX_CARD_BYTES) {
            Ok(data) => {
                let text = fsio::decode_replace(&data);
                let stem = card.path.file_stem().unwrap_or_default().to_string_lossy();
                loaded
                    .cards
                    .push(card_fields_from_text(&text, &card.rel, &stem));
            }
            Err(fsio::ReadError::TooLarge) => loaded.oversized.push(card.rel),
            Err(fsio::ReadError::Io(_)) => {}
        }
    }
    Ok(loaded)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn workspace() -> (tempfile::TempDir, PathBuf) {
        let dir = tempfile::tempdir().unwrap();
        let root = fs::canonicalize(dir.path()).unwrap();
        (dir, root)
    }
    fn write(root: &Path, rel: &str, text: &str) {
        let path = root.join(rel);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, text).unwrap();
    }

    #[test]
    fn discovers_cards_and_skips_what_python_skips() {
        let (_dir, root) = workspace();
        write(&root, "memory/cards/b.md", "b");
        write(&root, "memory/cards/a/x.md", "x");
        write(&root, "memory/cards/a-b/y.md", "y");
        write(&root, "memory/cards/decay/old.md", "old");
        write(&root, "memory/cards/notes.txt", "no");
        write(&root, "memory/archive/gone.md", "gone");
        #[cfg(unix)]
        {
            std::os::unix::fs::symlink(
                root.join("memory/cards/b.md"),
                root.join("memory/cards/link.md"),
            )
            .unwrap();
            std::os::unix::fs::symlink(
                root.join("memory/archive"),
                root.join("memory/cards/linked"),
            )
            .unwrap();
        }
        let rels: Vec<String> = discover(&root, &MemoryCareConfig::default())
            .unwrap()
            .into_iter()
            .map(|c| c.rel)
            .collect();
        // `a` sorts before `a-b` part by part, though "a-b/" < "a/" as strings.
        assert_eq!(
            rels,
            [
                "memory/cards/a/x.md",
                "memory/cards/a-b/y.md",
                "memory/cards/b.md"
            ]
        );
    }

    #[test]
    fn include_paths_and_overlapping_roots() {
        let (_dir, root) = workspace();
        write(&root, "memory/cards/keep/a.md", "a");
        write(&root, "memory/cards/drop/b.md", "b");
        let config = MemoryCareConfig {
            card_roots: vec!["memory/cards".into(), "./memory/cards/keep".into()],
            include_paths: vec!["memory/cards/keep/".into()],
            ..MemoryCareConfig::default()
        };
        let cards = discover(&root, &config).unwrap();
        assert_eq!(cards.len(), 1);
        assert_eq!(cards[0].rel, "memory/cards/keep/a.md");
    }

    #[test]
    fn fields_follow_the_python_shape() {
        let text = "---\ntopic: restic\ntags: ['backup', 'nas']\ndescription: Nightly\n---\nBody\n";
        let fields = card_fields_from_text(text, "memory/cards/restic-backup.md", "restic-backup");
        assert_eq!(fields.card_id, "restic");
        assert_eq!(
            fields.card_aliases,
            ["memory/cards/restic-backup.md", "restic-backup"]
        );
        assert_eq!(fields.title, "restic-backup");
        assert_eq!(fields.tags, ["backup", "nas"]);
        assert_eq!(fields.summary, "Nightly");
        assert_eq!(fields.body, text);
    }
}
