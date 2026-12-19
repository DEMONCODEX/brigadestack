//! Search-result citations (`memory_citations.py`).
//!
//! A citation names where a card's subject is declared in source:
//! `{revision, path, symbol, line}`. This module holds the type and the
//! bounded manifest loader. Resolving a hint to a line needs a Python parser
//! over a Git blob, so `repair` itself is not ported: a match carries a
//! citation only when the caller supplies one.
use crate::pytext::is_printable;
use serde_json::Value;
use std::collections::BTreeMap;
use std::path::Path;

pub const MAX_MANIFEST_BYTES: u64 = 32 * 1024;
pub const MAX_ENTRIES: usize = 32;

/// Where a card's subject is declared, attached to a search match.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Citation {
    pub revision: String,
    pub path: String,
    pub symbol: String,
    pub line: u64,
}
impl Citation {
    pub fn to_json(&self) -> Value {
        serde_json::json!({
            "revision": self.revision,
            "path": self.path,
            "symbol": self.symbol,
            "line": self.line,
        })
    }
}

/// A validated citation manifest: one `(path, symbol)` hint per card id.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub revision: String,
    pub hints: BTreeMap<String, (String, String)>,
}

fn is_oid(s: &str) -> bool {
    matches!(s.len(), 40 | 64) && s.bytes().all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `(?:[A-Za-z0-9_][A-Za-z0-9_.-]*/)*[A-Za-z0-9_][A-Za-z0-9_.-]*\.py`
fn is_source_path(path: &str) -> bool {
    let segment = |s: &str| {
        let mut bytes = s.bytes();
        bytes
            .next()
            .is_some_and(|b| b.is_ascii_alphanumeric() || b == b'_')
            && bytes.all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'.' | b'-'))
    };
    path.len() <= 240 && path.ends_with(".py") && path.len() > 3 && path.split('/').all(segment)
}

/// `str.isidentifier()` for the ASCII names the manifest may carry. A
/// non-ASCII identifier is refused here, which only drops the hint.
fn is_identifier(s: &str) -> bool {
    let mut bytes = s.bytes();
    bytes
        .next()
        .is_some_and(|b| b.is_ascii_alphabetic() || b == b'_')
        && bytes.all(|b| b.is_ascii_alphanumeric() || b == b'_')
}

/// Object keys of a JSON document, to refuse a duplicate field as Python does.
fn has_duplicate_keys(raw: &str) -> bool {
    struct Dup(bool);
    impl<'de> serde::de::DeserializeSeed<'de> for &mut Dup {
        type Value = ();
        fn deserialize<D: serde::Deserializer<'de>>(self, d: D) -> Result<(), D::Error> {
            d.deserialize_any(self)
        }
    }
    impl<'de> serde::de::Visitor<'de> for &mut Dup {
        type Value = ();
        fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
            f.write_str("any JSON value")
        }
        fn visit_bool<E>(self, _: bool) -> Result<(), E> {
            Ok(())
        }
        fn visit_i64<E>(self, _: i64) -> Result<(), E> {
            Ok(())
        }
        fn visit_u64<E>(self, _: u64) -> Result<(), E> {
            Ok(())
        }
        fn visit_f64<E>(self, _: f64) -> Result<(), E> {
            Ok(())
        }
        fn visit_str<E>(self, _: &str) -> Result<(), E> {
            Ok(())
        }
        fn visit_unit<E>(self) -> Result<(), E> {
            Ok(())
        }
        fn visit_seq<A: serde::de::SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
            while seq.next_element_seed(&mut *self)?.is_some() {}
            Ok(())
        }
        fn visit_map<A: serde::de::MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
            let mut seen = std::collections::HashSet::new();
            while let Some(key) = map.next_key::<String>()? {
                if !seen.insert(key) {
                    self.0 = true;
                }
                map.next_value_seed(&mut *self)?;
            }
            Ok(())
        }
    }
    let mut dup = Dup(false);
    let mut de = serde_json::Deserializer::from_str(raw);
    serde::de::DeserializeSeed::deserialize(&mut dup, &mut de).is_err() || dup.0
}

/// Validate manifest text (`memory_citations._load_manifest` after the read).
pub fn parse_manifest(raw: &str) -> Option<Manifest> {
    if has_duplicate_keys(raw) {
        return None;
    }
    let data: Value = serde_json::from_str(raw).ok()?;
    let object = data.as_object()?;
    if object.len() != 3 {
        return None;
    }
    let revision = object.get("revision")?.as_str().filter(|r| is_oid(r))?;
    let paths = object.get("paths")?.as_array()?;
    let rows = object.get("hints")?.as_array()?;
    if paths.len().max(rows.len()) > MAX_ENTRIES {
        return None;
    }
    let allowed: Vec<&str> = paths
        .iter()
        .filter_map(Value::as_str)
        .filter(|p| is_source_path(p))
        .collect();
    let id_of = |row: &Value| {
        row.as_object()?
            .get("card_id")?
            .as_str()
            .map(str::to_string)
    };
    let ids: Vec<String> = rows.iter().filter_map(id_of).collect();
    let mut hints = BTreeMap::new();
    for row in rows {
        let Some(row) = row.as_object() else {
            continue;
        };
        let (Some(card_id), Some(path), Some(symbol)) =
            (row.get("card_id"), row.get("path"), row.get("symbol"))
        else {
            continue;
        };
        if row.len() != 3 {
            continue;
        }
        let Some(card_id) = card_id.as_str() else {
            continue;
        };
        let length = card_id.chars().count();
        if length == 0
            || length > 128
            || !card_id.chars().all(is_printable)
            || ids.iter().filter(|id| *id == card_id).count() != 1
        {
            continue;
        }
        let Some(path) = path.as_str().filter(|p| allowed.contains(p)) else {
            continue;
        };
        if let Some(symbol) = symbol.as_str() {
            if symbol.chars().count() <= 128 && symbol.split('.').all(is_identifier) {
                hints.insert(card_id.to_string(), (path.to_string(), symbol.to_string()));
            }
        }
    }
    Some(Manifest {
        revision: revision.to_string(),
        hints,
    })
}

/// Read and validate a citation manifest. `None` for a missing, oversized or malformed file.
pub fn load_manifest(path: &Path) -> Option<Manifest> {
    let data = crate::fsio::read_bounded(path, MAX_MANIFEST_BYTES).ok()?;
    parse_manifest(std::str::from_utf8(&data).ok()?)
}

#[cfg(test)]
mod tests {
    use super::*;

    const REV: &str = "0123456789abcdef0123456789abcdef01234567";

    #[test]
    fn accepts_a_well_formed_manifest() {
        let raw = format!(
            r#"{{"revision":"{REV}","paths":["src/brigade/memory_cmd.py","../x.py"],
            "hints":[{{"card_id":"a","path":"src/brigade/memory_cmd.py","symbol":"Cls.method"}},
                     {{"card_id":"b","path":"../x.py","symbol":"f"}},
                     {{"card_id":"c","path":"src/brigade/memory_cmd.py","symbol":"1bad"}}]}}"#
        );
        let manifest = parse_manifest(&raw).unwrap();
        assert_eq!(manifest.revision, REV);
        assert_eq!(manifest.hints.len(), 1);
        assert_eq!(manifest.hints["a"].1, "Cls.method");
    }

    #[test]
    fn refuses_bad_shapes() {
        assert!(parse_manifest(r#"{"revision":"abc","paths":[],"hints":[]}"#).is_none());
        let extra = format!(r#"{{"revision":"{REV}","paths":[],"hints":[],"x":1}}"#);
        assert!(parse_manifest(&extra).is_none());
        let dup = format!(r#"{{"revision":"{REV}","paths":[],"hints":[],"hints":[]}}"#);
        assert!(parse_manifest(&dup).is_none());
        let repeated = format!(
            r#"{{"revision":"{REV}","paths":["a.py"],"hints":[
            {{"card_id":"a","path":"a.py","symbol":"f"}},{{"card_id":"a","path":"a.py","symbol":"g"}}]}}"#
        );
        assert!(parse_manifest(&repeated).unwrap().hints.is_empty());
    }
}
