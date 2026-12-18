//! `json.dumps` as Python writes it, so files Rust writes are byte-identical
//! to the ones Python writes: sorted keys, `ensure_ascii`, Python separators
//! and Python float text.
use serde_json::Value;

/// How to separate items: `json.dumps(..., indent=2)` or the default one-line form.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Style {
    /// `json.dumps(value, sort_keys=True)`: `", "` and `": "`.
    Default,
    /// `json.dumps(value, sort_keys=True, separators=(",", ":"))`.
    Compact,
    /// `json.dumps(value, indent=2, sort_keys=True)`.
    Indent2,
}

/// `json.dumps(value, sort_keys=True, ...)` in the given style.
pub fn dumps(value: &Value, style: Style) -> String {
    let mut out = String::new();
    write(value, style, 0, &mut out);
    out
}

/// A string as `json.dumps` writes it with `ensure_ascii=True`.
pub fn quote(s: &str) -> String {
    let mut out = String::with_capacity(s.len() + 2);
    out.push('"');
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            '\r' => out.push_str("\\r"),
            '\t' => out.push_str("\\t"),
            '\u{8}' => out.push_str("\\b"),
            '\u{c}' => out.push_str("\\f"),
            ' '..='~' => out.push(c),
            _ => {
                let mut buf = [0; 2];
                for unit in c.encode_utf16(&mut buf) {
                    out.push_str(&format!("\\u{unit:04x}"));
                }
            }
        }
    }
    out.push('"');
    out
}

fn number(n: &serde_json::Number) -> String {
    if n.is_f64() {
        return crate::pytext::py_float_repr(n.as_f64().unwrap_or(0.0));
    }
    n.to_string()
}

fn newline(style: Style, depth: usize, out: &mut String) {
    if style == Style::Indent2 {
        out.push('\n');
        for _ in 0..depth {
            out.push_str("  ");
        }
    }
}

fn write(value: &Value, style: Style, depth: usize, out: &mut String) {
    let (item_sep, key_sep) = match style {
        Style::Default => (", ", ": "),
        Style::Compact => (",", ":"),
        Style::Indent2 => (",", ": "),
    };
    match value {
        Value::Null => out.push_str("null"),
        Value::Bool(b) => out.push_str(if *b { "true" } else { "false" }),
        Value::Number(n) => out.push_str(&number(n)),
        Value::String(s) => out.push_str(&quote(s)),
        Value::Array(items) => {
            if items.is_empty() {
                out.push_str("[]");
                return;
            }
            out.push('[');
            for (i, item) in items.iter().enumerate() {
                if i > 0 {
                    out.push_str(item_sep);
                }
                newline(style, depth + 1, out);
                write(item, style, depth + 1, out);
            }
            newline(style, depth, out);
            out.push(']');
        }
        Value::Object(map) => {
            if map.is_empty() {
                out.push_str("{}");
                return;
            }
            let mut keys: Vec<&String> = map.keys().collect();
            // Python sorts `str` keys by code point, which is UTF-8 byte order.
            keys.sort();
            out.push('{');
            for (i, key) in keys.into_iter().enumerate() {
                if i > 0 {
                    out.push_str(item_sep);
                }
                newline(style, depth + 1, out);
                out.push_str(&quote(key));
                out.push_str(key_sep);
                write(&map[key], style, depth + 1, out);
            }
            newline(style, depth, out);
            out.push('}');
        }
    }
}

/// `localio.read_jsonl_dicts` over already-read text: the lines that parse to a JSON object.
pub fn jsonl_objects(text: &str) -> Vec<serde_json::Map<String, Value>> {
    crate::pytext::py_splitlines(text)
        .into_iter()
        .filter(|line| !crate::pytext::py_trim(line).is_empty())
        .filter_map(|line| match serde_json::from_str::<Value>(line) {
            Ok(Value::Object(map)) => Some(map),
            _ => None,
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    #[test]
    fn matches_python_dumps() {
        let value = json!({"b": [1, 2.5, "é\n"], "a": {"z": null, "y": true}, "e": [], "o": {}});
        assert_eq!(
            dumps(&value, Style::Compact),
            r#"{"a":{"y":true,"z":null},"b":[1,2.5,"\u00e9\n"],"e":[],"o":{}}"#
        );
        assert_eq!(
            dumps(&value, Style::Default),
            r#"{"a": {"y": true, "z": null}, "b": [1, 2.5, "\u00e9\n"], "e": [], "o": {}}"#
        );
        assert_eq!(
            dumps(&json!({"a": [1], "b": {}}), Style::Indent2),
            "{\n  \"a\": [\n    1\n  ],\n  \"b\": {}\n}"
        );
        assert_eq!(dumps(&json!(1.0), Style::Compact), "1.0");
        assert_eq!(dumps(&json!(0.00001), Style::Compact), "1e-05");
        assert_eq!(quote("\u{1f600}"), "\"\\ud83d\\ude00\"");
    }
}
