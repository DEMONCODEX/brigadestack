//! Standalone-readability heuristics (`handoff_cmd/readability.py`).
//!
//! Only `Durable facts` and `Suggested card content` are scanned. Fenced code
//! and HTML comments are skipped, except that a fence opening a scanned
//! section is a content wrapper whose body is still scanned.
use super::sections::normalize_heading;
use crate::pytext::{py_lower, py_splitlines, py_trim};
use regex::Regex;
use serde_json::{Value, json};
use std::sync::LazyLock;

pub const READABILITY_CATEGORIES: [&str; 3] = ["bare-pronoun", "deictic", "relative-date"];
const EXCERPT_LIMIT: usize = 160;

const DEICTIC_NOUNS: &str = "file|files|repo|repos|repository|script|scripts|commit|commits|test|tests|\
function|functions|method|module|class|error|errors|issue|bug|fix|change|patch|branch|directory|folder|\
command|line|config|setting|value|step|run|job|workflow|one|thing";

fn compile(patterns: &[String]) -> Vec<Regex> {
    patterns
        .iter()
        .map(|pattern| Regex::new(&format!("(?i){pattern}")).expect("static pattern"))
        .collect()
}

static DEICTIC: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        format!(r"\b(?:this|that)\s+(?:{DEICTIC_NOUNS})\b"),
        r"\bthe\s+(?:above|below|aforementioned|former|latter)\b".into(),
        r"\bthe\s+(?:earlier|previous|prior|last)\s+\w+\b".into(),
        r"\bthe\s+same\s+\w+\b".into(),
        r"\bas\s+(?:before|above|previously|mentioned|described|noted)\b".into(),
        r"\bsaid\s+(?:file|script|command|error|fix|change)\b".into(),
    ])
});
static RELATIVE_DATE: LazyLock<Vec<Regex>> = LazyLock::new(|| {
    compile(&[
        r"\bthis\s+morning\b".into(),
        r"\bthis\s+afternoon\b".into(),
        r"\bthis\s+evening\b".into(),
        r"\bearlier\s+today\b".into(),
        r"\bjust\s+now\b".into(),
        r"\bright\s+now\b".into(),
        r"\bat\s+the\s+moment\b".into(),
        r"\bthe\s+other\s+day\b".into(),
        r"\bthese\s+days\b".into(),
        r"\ba\s+(?:few|couple\s+of)\s+(?:days|weeks|months|years)\s+ago\b".into(),
        r"\b\d+\s+(?:day|days|week|weeks|month|months|year|years)\s+ago\b".into(),
        r"\b(?:last|this|next)\s+(?:week|month|year|night|time|quarter|sprint)\b".into(),
        r"\b(?:yesterday|today|tomorrow|tonight|currently|recently|lately|nowadays)\b".into(),
    ])
});
static BARE_PRONOUN: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"(?i)^(it|its|this|that|they|them|their|these|those)\b").unwrap());
static LIST_MARKER: LazyLock<Regex> =
    LazyLock::new(|| Regex::new(r"^[\s*_]*(?:[-*+]|\d+[.)])\s+").unwrap());
static INLINE_CODE: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"`[^`]*`").unwrap());
static LINK_URL: LazyLock<Regex> = LazyLock::new(|| Regex::new(r"\[([^\]]*)\]\([^)]*\)").unwrap());

/// One phrase that depends on context the reader will not have.
#[derive(Clone, Debug, PartialEq)]
pub struct ReadabilityFinding {
    /// 1-based line in the handoff.
    pub line: usize,
    pub section: &'static str,
    /// One of [`READABILITY_CATEGORIES`].
    pub category: &'static str,
    /// The matched phrase, lowercased.
    pub matched: String,
    pub excerpt: String,
    pub suggestion: &'static str,
}
impl ReadabilityFinding {
    pub fn to_json(&self) -> Value {
        json!({
            "line": self.line,
            "section": self.section,
            "category": self.category,
            "match": self.matched,
            "excerpt": self.excerpt,
            "suggestion": self.suggestion,
        })
    }
    fn kind(&self) -> &'static str {
        if self.category == "relative-date" {
            "relative date"
        } else {
            "unresolved reference"
        }
    }
    /// The lint warning line for this finding.
    pub fn warning(&self) -> String {
        format!(
            "line {}: warning: [readability/{}] {}: {} (\"{}\"): {}",
            self.line,
            self.category,
            self.section,
            self.kind(),
            self.matched,
            self.suggestion
        )
    }
}

fn suggestion(category: &str) -> &'static str {
    match category {
        "bare-pronoun" => {
            "name the subject explicitly; a bullet that opens with a pronoun has no antecedent once the session is gone"
        }
        "deictic" => "name the path, symbol, or identifier instead of pointing at it",
        _ => {
            "use an absolute date (YYYY-MM-DD); relative time is meaningless when the card is read later"
        }
    }
}

fn scanned_section(raw: &str) -> Option<&'static str> {
    match normalize_heading(raw).as_str() {
        "durable facts" | "facts" => Some("Durable facts"),
        "suggested card content" | "card content" => Some("Suggested card content"),
        _ => None,
    }
}

/// The earliest match over `patterns`; the first pattern wins a tie.
fn earliest<'a>(patterns: &[Regex], text: &'a str, at_start: bool) -> Option<&'a str> {
    let mut best: Option<(usize, &str)> = None;
    for pattern in patterns {
        let Some(found) = pattern.find(text) else {
            continue;
        };
        if at_start && found.start() != 0 {
            continue;
        }
        if best.is_none_or(|(at, _)| found.start() < at) {
            best = Some((found.start(), found.as_str()));
        }
    }
    best.map(|(_, text)| text)
}

/// `scan_standalone_readability`: findings sorted by line, category and match.
pub fn scan_standalone_readability(text: &str) -> Vec<ReadabilityFinding> {
    let mut findings: Vec<ReadabilityFinding> = Vec::new();
    let mut section: Option<&'static str> = None;
    let (mut in_fence, mut in_comment, mut seen_nonblank) = (false, false, false);
    for (index, line) in py_splitlines(text).into_iter().enumerate() {
        let stripped = py_trim(line);
        if let Some(heading) = stripped.strip_prefix("## ") {
            section = scanned_section(heading);
            (in_fence, in_comment, seen_nonblank) = (false, false, false);
            continue;
        }
        let Some(current) = section else {
            continue;
        };
        if stripped.starts_with("```") {
            if seen_nonblank {
                in_fence = !in_fence;
            }
            seen_nonblank = true;
            continue;
        }
        if in_fence {
            continue;
        }
        if in_comment {
            if stripped.contains("-->") {
                in_comment = false;
            }
            continue;
        }
        if let Some((_, rest)) = stripped.split_once("<!--") {
            seen_nonblank = true;
            in_comment = !rest.contains("-->");
            continue;
        }
        if stripped.is_empty() {
            continue;
        }
        seen_nonblank = true;
        if stripped.starts_with('#') {
            continue;
        }
        let without_code = INLINE_CODE.replace_all(line, "");
        let scan = LINK_URL.replace_all(&without_code, "[$1]");
        let excerpt: String = stripped.chars().take(EXCERPT_LIMIT).collect();
        let mut push = |category: &'static str, matched: &str| {
            findings.push(ReadabilityFinding {
                line: index + 1,
                section: current,
                category,
                matched: py_lower(matched),
                excerpt: excerpt.clone(),
                suggestion: suggestion(category),
            });
        };
        let unmarked = LIST_MARKER.replace(&scan, "");
        let opening = unmarked.trim_start_matches(crate::pytext::py_space);
        if earliest(&DEICTIC, opening, true).is_none() {
            if let Some(found) = BARE_PRONOUN.captures(opening) {
                push("bare-pronoun", &found[1]);
            }
        }
        if let Some(found) = earliest(&DEICTIC, &scan, false) {
            push("deictic", found);
        }
        if let Some(found) = earliest(&RELATIVE_DATE, &scan, false) {
            push("relative-date", found);
        }
    }
    let order = |category: &str| READABILITY_CATEGORIES.iter().position(|c| *c == category);
    findings.sort_by(|a, b| {
        (a.line, order(a.category), &a.matched).cmp(&(b.line, order(b.category), &b.matched))
    });
    findings
}

#[cfg(test)]
mod tests {
    use super::*;

    fn found(text: &str) -> Vec<(usize, &'static str, String)> {
        scan_standalone_readability(text)
            .into_iter()
            .map(|f| (f.line, f.category, f.matched))
            .collect()
    }

    #[test]
    fn flags_pronouns_deictics_and_relative_dates() {
        let text = "## Durable facts\n\n- It broke yesterday.\n- That file needs the guard.\n- Use `this file` in [the above](http://x/last week).\n";
        assert_eq!(
            found(text),
            [
                (3, "bare-pronoun", "it".to_string()),
                (3, "relative-date", "yesterday".to_string()),
                (4, "deictic", "that file".to_string()),
                (5, "deictic", "the above".to_string()),
            ]
        );
    }

    #[test]
    fn skips_other_sections_fences_and_comments() {
        let text = "## Summary\nIt broke today.\n## Card content\n```markdown\n---\ntitle: x\n---\n# This heading\nThey ship 3 days ago.\n```\nIt is fenced.\n```\n<!-- it\nthis file -->\nIts own line.\n";
        assert_eq!(
            found(text),
            [
                (9, "bare-pronoun", "they".to_string()),
                (9, "relative-date", "3 days ago".to_string()),
                (15, "bare-pronoun", "its".to_string()),
            ]
        );
        let first = &scan_standalone_readability(text)[0];
        assert_eq!(
            first.warning(),
            "line 9: warning: [readability/bare-pronoun] Suggested card content: unresolved reference (\"they\"): name the subject explicitly; a bullet that opens with a pronoun has no antecedent once the session is gone"
        );
    }
}
