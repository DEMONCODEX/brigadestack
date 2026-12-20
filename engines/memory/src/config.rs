//! `.brigade/memory-care.toml`, validated as `memory_cmd.config_from_mapping` does.
//!
//! Search reads only the card roots and the include and exclude paths, but
//! the whole file is validated, so a config Python refuses is refused here
//! with the same message.
use crate::fsio;
use crate::{Error, Result};
use std::path::Path;

pub const CONFIG_REL_PATH: &str = ".brigade/memory-care.toml";
pub const DEFAULT_OUTPUT_PATH: &str = ".brigade/memory-care/decay";
/// `budgets.MEMORY_CARD_BUDGET_BYTES`.
pub const MEMORY_CARD_BUDGET_BYTES: i64 = 12_000;
pub const CHECKS: [&str; 12] = [
    "stale",
    "unconsolidated-evidence",
    "expired",
    "undersourced",
    "contradictory",
    "missing-index-link",
    "orphaned-card",
    "oversized-card",
    "missing-frontmatter",
    "missing-reviewed",
    "missing-freshness",
    "missing-evidence-ref",
];
const CONFIDENCE: [&str; 4] = ["unknown", "low", "medium", "high"];
const MAX_CONFIG_BYTES: u64 = 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MemoryCareConfig {
    pub card_roots: Vec<String>,
    pub index_paths: Vec<String>,
    pub stale_after_days: i64,
    pub created_only_fresh_days: i64,
    pub expiry_warning_days: i64,
    pub minimum_confidence: String,
    pub require_evidence: bool,
    pub include_paths: Vec<String>,
    pub exclude_paths: Vec<String>,
    pub output_path: String,
    pub enabled_checks: Vec<String>,
    pub max_card_bytes: i64,
    pub read_only_paths: Vec<String>,
}
impl Default for MemoryCareConfig {
    fn default() -> Self {
        MemoryCareConfig {
            card_roots: vec!["memory/cards".into()],
            index_paths: vec!["MEMORY.md".into()],
            stale_after_days: 90,
            created_only_fresh_days: 30,
            expiry_warning_days: 0,
            minimum_confidence: "medium".into(),
            require_evidence: true,
            include_paths: Vec::new(),
            exclude_paths: vec!["memory/cards/decay".into()],
            output_path: DEFAULT_OUTPUT_PATH.into(),
            enabled_checks: CHECKS.iter().map(|s| s.to_string()).collect(),
            max_card_bytes: MEMORY_CARD_BUDGET_BYTES,
            read_only_paths: Vec::new(),
        }
    }
}

fn invalid(message: String) -> Error {
    Error::Invalid(message)
}

/// `memory_paths.relative_path`: non-empty, no drive or root anchor, no `..`.
pub fn relative_path(value: &str, field: &str) -> Result<String> {
    let clean = crate::pytext::py_trim(value);
    let anchored = clean.starts_with(['/', '\\']) || clean.chars().nth(1) == Some(':');
    if clean.is_empty() || anchored || clean.split(['/', '\\']).any(|part| part == "..") {
        return Err(invalid(format!(
            "{field} must be a non-empty relative path without '..'"
        )));
    }
    Ok(clean.to_string())
}

fn string_list(
    table: &toml::Table,
    field: &str,
    default: &[&str],
    allowed: Option<&[&str]>,
) -> Result<Vec<String>> {
    let Some(raw) = table.get(field) else {
        return Ok(default.iter().map(|s| s.to_string()).collect());
    };
    let items = raw
        .as_array()
        .and_then(|a| {
            a.iter()
                .map(toml::Value::as_str)
                .collect::<Option<Vec<_>>>()
        })
        .ok_or_else(|| invalid(format!("{field} must be a list of strings")))?;
    let values: Vec<String> = items
        .into_iter()
        .map(crate::pytext::py_trim)
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect();
    if let Some(allowed) = allowed {
        if values.iter().any(|v| !allowed.contains(&v.as_str())) {
            return Err(invalid(format!(
                "{field} entries must be one of: {}",
                allowed.join(", ")
            )));
        }
    }
    Ok(values)
}

fn integer(table: &toml::Table, field: &str, default: i64, minimum: i64) -> Result<i64> {
    match table.get(field) {
        None => Ok(default),
        Some(toml::Value::Integer(n)) if *n >= minimum => Ok(*n),
        Some(_) => Err(invalid(format!("{field} must be an integer >= {minimum}"))),
    }
}

/// Whether `Path(root).as_posix() == "."`.
fn is_root(root: &str) -> bool {
    root.split('/').all(|part| part.is_empty() || part == ".") && !root.starts_with('/')
}

/// Validate parsed memory-care TOML. Pure: it reads no file.
pub fn config_from_table(table: &toml::Table) -> Result<MemoryCareConfig> {
    let card_roots = string_list(table, "card_roots", &["memory/cards"], None)?;
    let index_paths = string_list(table, "index_paths", &["MEMORY.md"], None)?;
    let include_paths = string_list(table, "include_paths", &[], None)?;
    let exclude_paths = string_list(table, "exclude_paths", &["memory/cards/decay"], None)?;
    let read_only_paths = string_list(table, "read_only_paths", &[], None)?;
    let enabled_checks = string_list(table, "enabled_checks", &CHECKS, Some(&CHECKS))?;
    let minimum_confidence = match table.get("minimum_confidence") {
        None => "medium".to_string(),
        Some(toml::Value::String(s)) if CONFIDENCE.contains(&s.as_str()) => s.clone(),
        Some(_) => {
            return Err(invalid(
                "minimum_confidence must be one of: unknown, low, medium, high".into(),
            ));
        }
    };
    let require_evidence = match table.get("require_evidence") {
        None => true,
        Some(toml::Value::Boolean(b)) => *b,
        Some(_) => return Err(invalid("require_evidence must be true or false".into())),
    };
    let output_path = match table.get("output_path") {
        None => DEFAULT_OUTPUT_PATH.to_string(),
        Some(toml::Value::String(s)) => s.clone(),
        Some(_) => return Err(invalid("output_path must be a string".into())),
    };
    for (field, paths) in [
        ("card_roots", &card_roots),
        ("index_paths", &index_paths),
        ("include_paths", &include_paths),
        ("exclude_paths", &exclude_paths),
        ("read_only_paths", &read_only_paths),
    ] {
        for item in paths {
            relative_path(item, field)?;
        }
    }
    if card_roots.iter().any(|root| is_root(root)) {
        return Err(invalid(
            "card_roots cannot include the repository root".into(),
        ));
    }
    Ok(MemoryCareConfig {
        card_roots,
        index_paths,
        stale_after_days: integer(table, "stale_after_days", 90, 0)?,
        created_only_fresh_days: integer(table, "created_only_fresh_days", 30, 1)?,
        expiry_warning_days: integer(table, "expiry_warning_days", 0, 0)?,
        minimum_confidence,
        require_evidence,
        include_paths,
        exclude_paths,
        output_path: relative_path(&output_path, "output_path")?,
        enabled_checks,
        max_card_bytes: integer(table, "max_card_bytes", MEMORY_CARD_BUDGET_BYTES, 1)?,
        read_only_paths,
    })
}

/// `memory_cmd.load_config`: `None` when the workspace has no config file.
pub fn load_config(target: &Path) -> Result<Option<MemoryCareConfig>> {
    let path = target.join(CONFIG_REL_PATH);
    if !path.is_file() {
        return Ok(None);
    }
    let data = match fsio::read_bounded(&path, MAX_CONFIG_BYTES) {
        Ok(data) => data,
        Err(fsio::ReadError::TooLarge) => {
            return Err(invalid(
                "invalid memory-care config: file is too large".into(),
            ));
        }
        Err(fsio::ReadError::Io(error)) => return Err(Error::Io(error)),
    };
    let text =
        String::from_utf8(data).map_err(|e| invalid(format!("invalid memory-care config: {e}")))?;
    // utf-8-sig: a leading byte-order mark is dropped.
    let text = text.strip_prefix('\u{feff}').unwrap_or(&text);
    let table: toml::Table =
        toml::from_str(text).map_err(|e| invalid(format!("invalid memory-care config: {e}")))?;
    config_from_table(&table).map(Some)
}

/// The workspace config, or the defaults when there is no file.
pub fn config_or_default(target: &Path) -> Result<MemoryCareConfig> {
    Ok(load_config(target)?.unwrap_or_default())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(text: &str) -> Result<MemoryCareConfig> {
        config_from_table(&toml::from_str(text).unwrap())
    }

    #[test]
    fn defaults_match_python() {
        assert_eq!(parse("").unwrap(), MemoryCareConfig::default());
    }

    #[test]
    fn refuses_what_python_refuses() {
        for (text, message) in [
            (
                "card_roots = ['.']",
                "card_roots cannot include the repository root",
            ),
            (
                "card_roots = ['../x']",
                "card_roots must be a non-empty relative path without '..'",
            ),
            (
                "exclude_paths = ['/abs']",
                "exclude_paths must be a non-empty relative path without '..'",
            ),
            ("card_roots = 'x'", "card_roots must be a list of strings"),
            (
                "stale_after_days = -1",
                "stale_after_days must be an integer >= 0",
            ),
            (
                "created_only_fresh_days = 0",
                "created_only_fresh_days must be an integer >= 1",
            ),
            (
                "require_evidence = 1",
                "require_evidence must be true or false",
            ),
            (
                "minimum_confidence = 'top'",
                "minimum_confidence must be one of: unknown, low, medium, high",
            ),
        ] {
            assert_eq!(parse(text).unwrap_err().to_string(), message, "{text}");
        }
    }

    #[test]
    fn reads_roots_and_excludes() {
        let config = parse("card_roots = ['notes', ' memory/cards ']\nexclude_paths = []").unwrap();
        assert_eq!(config.card_roots, ["notes", "memory/cards"]);
        assert!(config.exclude_paths.is_empty());
    }
}
