//! Stable card identities with legacy aliases (`card_identity.py`).
use crate::frontmatter::{Frontmatter, Lit, Value};
use crate::pytext::{py_lower, py_splitlines, py_trim};

/// `IDENTITY_SCAN_MAX_LINES`: front matter lines the identity scan looks at.
pub const IDENTITY_SCAN_MAX_LINES: usize = 4096;
/// `IDENTITY_LINE_MAX_CHARS`: the longest line the identity scan parses.
pub const IDENTITY_LINE_MAX_CHARS: usize = 4096;
const MAX_EXPLICIT_ALIASES: usize = 64;
const MAX_ALIAS_LENGTH: usize = 1024;
const IDENTITY_KEYS: [&str; 3] = ["id", "card_id", "topic"];

/// A card's primary id plus the keys older state may still name it by.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct CardIdentity {
    pub card_id: String,
    pub aliases: Vec<String>,
    /// Whether `card_id` is a valid explicit `card-<uuid4>` id.
    pub explicit: bool,
}

/// A normalized `card-<uuid4>` id, or `None` when `value` is not one.
pub fn valid_card_id(value: &str) -> Option<String> {
    let candidate = py_lower(py_trim(value));
    let b = candidate.as_bytes();
    let hex = |range: std::ops::Range<usize>| {
        b[range]
            .iter()
            .all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
    };
    let ok = b.len() == 41
        && b.starts_with(b"card-")
        && [13, 18, 23, 28].iter().all(|i| b[*i] == b'-')
        && hex(5..13)
        && hex(14..18)
        && b[19] == b'4'
        && hex(19..23)
        && matches!(b[24], b'8' | b'9' | b'a' | b'b')
        && hex(24..28)
        && hex(29..41);
    ok.then_some(candidate)
}

/// `PurePosixPath(value.replace("\\", "/")).as_posix()`.
pub fn normalized_relative_path(value: &str) -> String {
    let value = value.replace('\\', "/");
    let parts: Vec<&str> = value
        .split('/')
        .filter(|p| !p.is_empty() && *p != ".")
        .collect();
    let joined = parts.join("/");
    if value.starts_with('/') {
        // POSIX keeps exactly two leading slashes distinct from one.
        let root = if value.starts_with("//") && !value.starts_with("///") {
            "//"
        } else {
            "/"
        };
        return format!("{root}{joined}");
    }
    if joined.is_empty() {
        ".".into()
    } else {
        joined
    }
}

/// `PurePosixPath(path).stem`.
pub fn posix_stem(path: &str) -> &str {
    let name = path.rsplit('/').next().unwrap_or(path);
    if name == "." {
        return "";
    }
    match name.rfind('.') {
        Some(i) if i > 0 && i < name.len() - 1 => &name[..i],
        _ => name,
    }
}

fn dedup(items: impl IntoIterator<Item = String>) -> Vec<String> {
    let mut out: Vec<String> = Vec::new();
    for item in items {
        if !out.contains(&item) {
            out.push(item);
        }
    }
    out
}

fn stripped_str(frontmatter: &Frontmatter, key: &str) -> Option<String> {
    let value = py_trim(frontmatter.str(key)?);
    (!value.is_empty()).then(|| value.to_string())
}

fn explicit_aliases(value: Option<&Value>) -> Vec<String> {
    let Some(Value::Lit(Lit::List(items))) = value else {
        return Vec::new();
    };
    if items.len() > MAX_EXPLICIT_ALIASES {
        return Vec::new();
    }
    let mut aliases = Vec::new();
    for item in items {
        let Lit::Str(item) = item else {
            return Vec::new();
        };
        if item.text.chars().count() > MAX_ALIAS_LENGTH {
            return Vec::new();
        }
        let alias = py_trim(&item.text);
        if alias.is_empty() || alias.chars().any(|c| (c as u32) < 32 || c as u32 == 127) {
            return Vec::new();
        }
        aliases.push(valid_card_id(alias).unwrap_or_else(|| alias.to_string()));
    }
    dedup(aliases)
}

/// Prefer a valid explicit id and keep the historical keys as aliases.
pub fn card_identity(frontmatter: &Frontmatter, relative_path: &str) -> CardIdentity {
    let rel = normalized_relative_path(relative_path);
    let explicit = ["id", "card_id"]
        .iter()
        .find_map(|key| frontmatter.str(key).and_then(valid_card_id));
    let mut aliases = vec![rel.clone(), posix_stem(&rel).to_string()];
    aliases.extend(
        IDENTITY_KEYS
            .iter()
            .filter_map(|key| stripped_str(frontmatter, key)),
    );
    let aliases = dedup(aliases);
    if let Some(card_id) = explicit {
        let all = dedup(
            aliases
                .into_iter()
                .chain(explicit_aliases(frontmatter.get("aliases"))),
        );
        return CardIdentity {
            aliases: all.into_iter().filter(|a| *a != card_id).collect(),
            card_id,
            explicit: true,
        };
    }
    let legacy = IDENTITY_KEYS
        .iter()
        .find_map(|key| stripped_str(frontmatter, key))
        .unwrap_or_else(|| posix_stem(&rel).to_string());
    CardIdentity {
        aliases: aliases.into_iter().filter(|a| *a != legacy).collect(),
        card_id: legacy,
        explicit: false,
    }
}

/// `memory_cmd.card_identity_from_text`: the primary id from the scalar
/// `id`, `card_id` and `topic` fields only, under the scan bounds. Search and
/// recall both use this, so they cannot disagree.
pub fn card_identity_from_text(text: &str, rel: &str) -> String {
    let mut scalars = Frontmatter::default();
    if text.starts_with("---\n") {
        let lines = py_splitlines(text);
        let mut closed = false;
        for raw in lines.iter().skip(1).take(IDENTITY_SCAN_MAX_LINES) {
            if py_trim(raw) == "---" {
                closed = true;
                break;
            }
            // `len(raw)` counts code points; the byte length is a cheap upper bound.
            if raw.len() > IDENTITY_LINE_MAX_CHARS && raw.chars().count() > IDENTITY_LINE_MAX_CHARS
            {
                continue;
            }
            let Some((key, value)) = raw.split_once(':') else {
                continue;
            };
            let (key, value) = (py_trim(key), py_trim(value));
            if !IDENTITY_KEYS.contains(&key) {
                continue;
            }
            scalars.entries.retain(|(k, _)| k != key);
            if (value.starts_with('[') && value.ends_with(']'))
                || matches!(py_lower(value).as_str(), "true" | "false")
            {
                continue;
            }
            scalars.entries.push((
                key.into(),
                Value::Str(value.trim_matches(['\'', '"']).into()),
            ));
        }
        if !closed {
            scalars.entries.clear();
        }
    }
    card_identity(&scalars, rel).card_id
}

#[cfg(test)]
mod tests {
    use super::*;

    const ID: &str = "card-0123abcd-0123-4abc-8def-0123456789ab";

    #[test]
    fn valid_ids_are_normalized() {
        assert_eq!(
            valid_card_id(&format!("  {} ", ID.to_uppercase())).as_deref(),
            Some(ID)
        );
        assert_eq!(
            valid_card_id("card-0123abcd-0123-1abc-8def-0123456789ab"),
            None
        );
        assert_eq!(
            valid_card_id("card-0123abcd-0123-4abc-7def-0123456789ab"),
            None
        );
        assert_eq!(valid_card_id("restic"), None);
    }

    #[test]
    fn explicit_id_keeps_legacy_keys_as_aliases() {
        let text = format!("---\nid: {ID}\ntopic: restic\naliases: ['old-key', 'restic']\n---\n");
        let fm = Frontmatter::parse(&text);
        let identity = card_identity(&fm, "memory/cards/restic-backup.md");
        assert!(identity.explicit);
        assert_eq!(identity.card_id, ID);
        assert_eq!(
            identity.aliases,
            [
                "memory/cards/restic-backup.md",
                "restic-backup",
                "restic",
                "old-key"
            ]
        );
        assert_eq!(
            card_identity_from_text(&text, "memory/cards/restic-backup.md"),
            ID
        );
    }

    #[test]
    fn legacy_id_falls_back_to_topic_then_stem() {
        let fm = Frontmatter::parse("---\ntopic: restic\n---\n");
        let identity = card_identity(&fm, "memory\\cards\\a.b.md");
        assert_eq!(identity.card_id, "restic");
        assert_eq!(identity.aliases, ["memory/cards/a.b.md", "a.b"]);
        let none = card_identity(&Frontmatter::default(), "memory/cards/a.md");
        assert_eq!((none.card_id.as_str(), none.explicit), ("a", false));
        assert_eq!(none.aliases, ["memory/cards/a.md"]);
    }

    #[test]
    fn scan_skips_non_scalars_and_unclosed_blocks() {
        assert_eq!(
            card_identity_from_text("---\nid: [x]\ntopic: t\n---\n", "c/a.md"),
            "t"
        );
        assert_eq!(
            card_identity_from_text("---\nid: x\nid: true\n---\n", "c/a.md"),
            "a"
        );
        assert_eq!(card_identity_from_text("---\nid: x\n", "c/a.md"), "a");
        let long = format!("---\nid: {}\n---\n", "x".repeat(5000));
        assert_eq!(card_identity_from_text(&long, "c/a.md"), "a");
    }

    #[test]
    fn malformed_alias_lists_grant_nothing() {
        let text = format!("---\nid: {ID}\naliases: ['ok', 3]\n---\n");
        let identity = card_identity(&Frontmatter::parse(&text), "c/a.md");
        assert_eq!(identity.aliases, ["c/a.md", "a"]);
    }
}
