//! Card front matter as `memory_cmd._parse_frontmatter` reads it.
//!
//! The format is the line-oriented subset the Python package has always
//! read, not full YAML: a leading `---` line, `key: value` lines, and the
//! first later line that is `---` once trimmed. A bracketed value is a
//! bounded Python literal list, `true` and `false` are booleans, anything
//! else is a string with surrounding quotes removed. The last value of a
//! repeated key wins.
pub use crate::pytext::{
    LITERAL_MAX_CHARS, LITERAL_MAX_DEPTH, Lit, PyStr, Value, front_matter_body,
};

/// Parsed front matter: the keys in first-seen order.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Frontmatter {
    pub entries: Vec<(String, Value)>,
    /// Whether the text had a closed front matter block at all.
    pub present: bool,
}
impl Frontmatter {
    /// Parse the front matter of one card or of suggested card content.
    pub fn parse(text: &str) -> Frontmatter {
        Frontmatter {
            entries: crate::pytext::front_matter(text),
            present: front_matter_body(text).is_some(),
        }
    }
    pub fn get(&self, key: &str) -> Option<&Value> {
        self.entries.iter().find(|(k, _)| k == key).map(|(_, v)| v)
    }
    /// The value when it is a string, as `isinstance(value, str)`.
    pub fn str(&self, key: &str) -> Option<&str> {
        match self.get(key) {
            Some(Value::Str(s)) => Some(s),
            _ => None,
        }
    }
    /// `str(frontmatter.get(key) or "")`.
    pub fn text_or_empty(&self, key: &str) -> String {
        match self.get(key) {
            Some(v) if v.truthy() => v.py_str(),
            _ => String::new(),
        }
    }
    pub fn contains(&self, key: &str) -> bool {
        self.get(key).is_some()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parses_the_python_subset() {
        let fm = Frontmatter::parse(
            "---\ntitle: \"Quoted\"\ntags: [a, 'b c']\nok: True\ntags: ['x', 'y']\nbad: [unclosed\n---\nbody\n",
        );
        assert!(fm.present);
        assert_eq!(fm.str("title"), Some("Quoted"));
        assert_eq!(fm.get("ok"), Some(&Value::Bool(true)));
        assert_eq!(fm.text_or_empty("tags"), "['x', 'y']");
        assert_eq!(fm.str("bad"), Some("[unclosed"));
        assert_eq!(fm.entries[1].0, "tags");
    }

    #[test]
    fn unclosed_or_missing_front_matter_is_empty() {
        assert!(!Frontmatter::parse("title: x\n").present);
        let open = Frontmatter::parse("---\ntitle: x\n");
        assert!(!open.present && open.entries.is_empty());
    }
}
