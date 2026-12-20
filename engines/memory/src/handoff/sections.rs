//! Handoff section parsing (`handoff_cmd/issue_ops.py`, `handoff_content.py`).
use crate::pytext::{is_printable, py_lower, py_split, py_splitlines, py_trim};

/// The handoff sections in the order a draft writes them.
pub const CANONICAL_HEADINGS: [&str; 12] = [
    "Type",
    "Title",
    "Summary",
    "Durable facts",
    "Evidence",
    "Recommended memory action",
    "Target card",
    "Expected card SHA256",
    "Suggested card content",
    "Target document",
    "Suggested document content",
    "Superseded preference",
];

const SYNONYMS: [(&str, &str); 31] = [
    ("type", "Type"),
    ("handoff type", "Type"),
    ("kind", "Type"),
    ("category", "Type"),
    ("title", "Title"),
    ("name", "Title"),
    ("subject", "Title"),
    ("summary", "Summary"),
    ("tldr", "Summary"),
    ("tl;dr", "Summary"),
    ("overview", "Summary"),
    ("what changed", "Summary"),
    ("durable facts", "Durable facts"),
    ("facts", "Durable facts"),
    ("evidence", "Evidence"),
    ("recommended memory action", "Recommended memory action"),
    ("memory action", "Recommended memory action"),
    ("recommended action", "Recommended memory action"),
    ("target card", "Target card"),
    ("card", "Target card"),
    ("card target", "Target card"),
    ("expected card sha256", "Expected card SHA256"),
    ("expected card sha", "Expected card SHA256"),
    ("expected sha256", "Expected card SHA256"),
    ("expected sha", "Expected card SHA256"),
    ("suggested card content", "Suggested card content"),
    ("card content", "Suggested card content"),
    ("target document", "Target document"),
    ("document", "Target document"),
    ("document target", "Target document"),
    ("suggested document content", "Suggested document content"),
];
const MORE_SYNONYMS: [(&str, &str); 1] = [("document content", "Suggested document content")];

/// Sections keyed by heading, in first-seen order, as Python's dict keeps them.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Sections(pub Vec<(String, String)>);
impl Sections {
    pub fn get(&self, name: &str) -> Option<&str> {
        self.0
            .iter()
            .find(|(key, _)| key == name)
            .map(|(_, body)| body.as_str())
    }
    pub fn contains(&self, name: &str) -> bool {
        self.get(name).is_some()
    }
    fn set(&mut self, name: &str, body: &str) {
        match self.0.iter_mut().find(|(key, _)| key == name) {
            Some(slot) => slot.1 = body.to_string(),
            None => self.0.push((name.to_string(), body.to_string())),
        }
    }
    /// `_section_value`: the section without blank lines and HTML comments.
    pub fn value(&self, name: &str) -> String {
        section_value(self.get(name).unwrap_or(""))
    }
    /// The first line of [`Sections::value`], trimmed, or `None` when empty.
    pub fn first_line(&self, name: &str) -> Option<String> {
        let value = self.value(name);
        py_splitlines(&value)
            .first()
            .map(|line| py_trim(line).to_string())
    }
}

/// `str.casefold()` for headings. Python folds a few letters further than
/// lowercase (`ß` to `ss`); no handoff heading holds one.
pub(crate) fn casefold(text: &str) -> String {
    py_lower(text)
}

/// `ingest.strip_section_blank_lines`: drop leading and trailing blank lines only.
pub fn strip_section_blank_lines(text: &str) -> String {
    let lines = py_splitlines(text);
    let (mut start, mut end) = (0, lines.len());
    while start < end && py_trim(lines[start]).is_empty() {
        start += 1;
    }
    while end > start && py_trim(lines[end - 1]).is_empty() {
        end -= 1;
    }
    lines[start..end].join("\n")
}

/// `_parse_markdown_sections`: split on `## ` headings. A repeated heading
/// continues its first section.
pub fn parse_sections(text: &str) -> Sections {
    let mut sections: Vec<(String, Vec<&str>)> = Vec::new();
    let mut current: Option<usize> = None;
    for line in py_splitlines(text) {
        if let Some(name) = line.strip_prefix("## ") {
            let name = py_trim(name);
            current = Some(match sections.iter().position(|(key, _)| key == name) {
                Some(at) => at,
                None => {
                    sections.push((name.to_string(), Vec::new()));
                    sections.len() - 1
                }
            });
        } else if let Some(at) = current {
            sections[at].1.push(line);
        }
    }
    let preference = sections
        .iter()
        .any(|(name, _)| casefold(name) == "superseded preference");
    Sections(
        sections
            .into_iter()
            .map(|(name, lines)| {
                let body = lines.join("\n");
                let exact = preference
                    && matches!(
                        casefold(&name).as_str(),
                        "superseded preference" | "suggested document content"
                    );
                let body = if exact {
                    strip_section_blank_lines(&body)
                } else {
                    py_trim(&body).to_string()
                };
                (name, body)
            })
            .collect(),
    )
}

/// `_normalize_section_heading`.
pub fn normalize_heading(name: &str) -> String {
    let folded = casefold(py_trim(name));
    let joined = py_split(&folded).join(" ");
    py_trim(joined.trim_end_matches(':')).to_string()
}

fn synonym(key: &str) -> Option<&'static str> {
    SYNONYMS
        .iter()
        .chain(MORE_SYNONYMS.iter())
        .find(|(from, _)| *from == key)
        .map(|(_, to)| *to)
}

fn exact_canonical(raw: &str) -> Option<&'static str> {
    let normalized = normalize_heading(raw);
    CANONICAL_HEADINGS
        .iter()
        .copied()
        .find(|name| normalize_heading(name) == normalized)
}

/// `_resolve_section_canonical`: the canonical heading a raw heading means.
pub fn resolve_canonical(raw: &str) -> Option<&'static str> {
    synonym(&normalize_heading(raw)).or_else(|| exact_canonical(raw))
}

/// `repr(str)` for a heading in a message.
pub(crate) fn py_repr(text: &str) -> String {
    let quote = if text.contains('\'') && !text.contains('"') {
        '"'
    } else {
        '\''
    };
    let mut out = String::from(quote);
    for c in text.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '\t' => out.push_str("\\t"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            c if c == quote => {
                out.push('\\');
                out.push(c);
            }
            c if is_printable(c) => out.push(c),
            c if (c as u32) < 0x100 => out.push_str(&format!("\\x{:02x}", c as u32)),
            c if (c as u32) < 0x10000 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push_str(&format!("\\U{:08x}", c as u32)),
        }
    }
    out.push(quote);
    out
}

/// What [`canonicalize`] found.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Canonical {
    /// Sections under their canonical headings; unknown headings keep their name.
    pub sections: Sections,
    /// Two different headings that mean one section.
    pub errors: Vec<String>,
    /// `(raw heading, canonical heading)` for each accepted synonym.
    pub noncanonical: Vec<(String, String)>,
}

/// `_canonicalize_sections`.
pub fn canonicalize(sections: &Sections) -> Canonical {
    let mut out = Canonical::default();
    let mut owners: Vec<(&'static str, &str)> = Vec::new();
    for (raw, body) in &sections.0 {
        let Some(canonical) = resolve_canonical(raw) else {
            out.sections.set(raw, body);
            continue;
        };
        if let Some((_, prior)) = owners.iter().find(|(name, _)| *name == canonical) {
            if prior != raw {
                out.errors.push(format!(
                    "ambiguous section headings for {canonical}: {}, {}",
                    py_repr(prior),
                    py_repr(raw)
                ));
                continue;
            }
        }
        owners.retain(|(name, _)| *name != canonical);
        owners.push((canonical, raw));
        if out
            .sections
            .get(canonical)
            .is_none_or(|held| !body.is_empty() && held.is_empty())
        {
            out.sections.set(canonical, body);
        }
        if raw != canonical {
            out.noncanonical.push((raw.clone(), canonical.to_string()));
        }
    }
    out
}

/// `_lint_noncanonical_heading_messages`: `(warnings, hints)`.
pub fn noncanonical_messages(noncanonical: &[(String, String)]) -> (Vec<String>, Vec<String>) {
    (
        noncanonical
            .iter()
            .map(|(raw, canonical)| {
                format!(
                    "noncanonical section heading {}; use ## {canonical}",
                    py_repr(raw)
                )
            })
            .collect(),
        noncanonical
            .iter()
            .map(|(raw, canonical)| format!("use ## {canonical} instead of ## {raw}"))
            .collect(),
    )
}

/// `Expected section order: ## Type, ## Title, ...`.
pub fn expected_order() -> String {
    CANONICAL_HEADINGS
        .iter()
        .map(|name| format!("## {name}"))
        .collect::<Vec<_>>()
        .join(", ")
}

/// `_lint_section_order_messages`: `(warnings, hints)`.
pub fn order_messages(sections: &Sections) -> (Vec<String>, Vec<String>) {
    let mut indices: Vec<usize> = Vec::new();
    for (raw, _) in &sections.0 {
        if let Some(canonical) = resolve_canonical(raw) {
            if let Some(index) = CANONICAL_HEADINGS
                .iter()
                .position(|name| *name == canonical)
            {
                if !indices.contains(&index) {
                    indices.push(index);
                }
            }
        }
    }
    if indices.len() < 2 || indices.is_sorted() {
        return (Vec::new(), Vec::new());
    }
    (
        vec!["sections are out of canonical order".into()],
        vec![format!("Expected section order: {}", expected_order())],
    )
}

/// `_section_value` on one raw section body.
pub fn section_value(raw: &str) -> String {
    let mut lines: Vec<&str> = Vec::new();
    let mut in_comment = false;
    for line in py_splitlines(raw) {
        let stripped = py_trim(line);
        if stripped.is_empty() {
            continue;
        }
        if stripped.starts_with("<!--") {
            in_comment = !stripped.ends_with("-->");
            continue;
        }
        if in_comment {
            if stripped.ends_with("-->") {
                in_comment = false;
            }
            continue;
        }
        lines.push(line.trim_end_matches(crate::pytext::py_space));
    }
    py_trim(&lines.join("\n")).to_string()
}

fn without_leading_comments<'a>(lines: &'a [&'a str]) -> &'a [&'a str] {
    let blank = |i: usize| py_trim(lines[i]).is_empty();
    let mut start = 0;
    while start < lines.len() {
        while start < lines.len() && blank(start) {
            start += 1;
        }
        if start >= lines.len() || !py_trim(lines[start]).starts_with("<!--") {
            break;
        }
        let mut end = start;
        while end < lines.len() && !py_trim(lines[end]).ends_with("-->") {
            end += 1;
        }
        if end >= lines.len() {
            return lines;
        }
        start = end + 1;
    }
    while start < lines.len() && blank(start) {
        start += 1;
    }
    if start < lines.len() && py_trim(lines[start]).starts_with("```") {
        &lines[start..]
    } else {
        lines
    }
}

fn without_trailing_comments<'a>(lines: &'a [&'a str]) -> &'a [&'a str] {
    let mut end = lines.len();
    while end > 0 {
        while end > 0 && py_trim(lines[end - 1]).is_empty() {
            end -= 1;
        }
        if end == 0 || !py_trim(lines[end - 1]).ends_with("-->") {
            break;
        }
        let Some(start) = (0..end)
            .rev()
            .find(|i| py_trim(lines[*i]).starts_with("<!--"))
        else {
            break;
        };
        end = start;
    }
    &lines[..end]
}

/// `normalize_suggested_card_content`: the content without a supported outer
/// Markdown fence, or the reason the fence is malformed.
pub fn normalize_suggested_card_content(value: &str) -> Result<String, &'static str> {
    let all = py_splitlines(value);
    let lines = without_leading_comments(&all);
    let Some(first) = lines.first() else {
        return Ok(value.to_string());
    };
    let Some(language) = py_trim(first).strip_prefix("```") else {
        return Ok(value.to_string());
    };
    let language = py_trim(language);
    if !language.is_empty() && py_lower(language) != "markdown" {
        return Err("Suggested card content uses an unsupported Markdown fence language");
    }
    let fenced = without_trailing_comments(&lines[1..]);
    if fenced.last().is_none_or(|last| py_trim(last) != "```") {
        return Err("Suggested card content Markdown fence is missing a closing fence");
    }
    Ok(py_trim(&fenced[..fenced.len() - 1].join("\n")).to_string())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_and_canonicalizes() {
        let text = "# Memory Handoff\n\n## Kind\n\nworkflow\n\n## Title:\n\nT\n\n## Notes\nx\n## Kind\nmore\n";
        let raw = parse_sections(text);
        assert_eq!(raw.get("Kind"), Some("workflow\n\nmore"));
        let canonical = canonicalize(&raw);
        assert_eq!(canonical.sections.get("Type"), Some("workflow\n\nmore"));
        assert_eq!(canonical.sections.get("Title"), Some("T"));
        assert_eq!(canonical.sections.get("Notes"), Some("x"));
        assert_eq!(
            noncanonical_messages(&canonical.noncanonical).0,
            [
                "noncanonical section heading 'Kind'; use ## Type",
                "noncanonical section heading 'Title:'; use ## Title"
            ]
        );
    }

    #[test]
    fn ambiguous_and_out_of_order() {
        let raw = parse_sections("## Title\na\n## Name\nb\n## Type\nc\n");
        let canonical = canonicalize(&raw);
        assert_eq!(
            canonical.errors,
            ["ambiguous section headings for Title: 'Title', 'Name'"]
        );
        assert_eq!(
            order_messages(&raw).0,
            ["sections are out of canonical order"]
        );
        assert!(
            order_messages(&parse_sections("## Type\na\n## Title\nb\n"))
                .0
                .is_empty()
        );
    }

    #[test]
    fn values_skip_comments_and_fences_unwrap() {
        assert_eq!(
            section_value("<!-- a\nb -->\n\n x  \n<!-- c -->\ny"),
            "x\ny"
        );
        assert_eq!(
            normalize_suggested_card_content(
                "<!-- note -->\n```markdown\n---\na: b\n---\nbody\n```\n<!-- end -->"
            ),
            Ok("---\na: b\n---\nbody".to_string())
        );
        assert!(normalize_suggested_card_content("```yaml\nx\n```").is_err());
        assert!(normalize_suggested_card_content("```\nx").is_err());
        assert_eq!(
            normalize_suggested_card_content("plain"),
            Ok("plain".into())
        );
    }

    #[test]
    fn preference_sections_keep_line_whitespace() {
        let raw = parse_sections(
            "## Suggested document content\n\n  new \n\n## Superseded preference\n\n  old \n",
        );
        assert_eq!(raw.get("Suggested document content"), Some("  new "));
        assert_eq!(raw.get("Superseded preference"), Some("  old "));
    }
}
