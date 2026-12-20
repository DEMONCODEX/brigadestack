//! The rolling search log and its recall key, at the Python paths and in the
//! Python line format (`memory_cmd` search-log functions, `memory_recall_log.py`,
//! `memory_search_diagnostics.py`).
//!
//! `.brigade/memory/search-log.jsonl` holds one compact, key-sorted JSON
//! object per line, capped at 500 lines. `memory search` logs the normalized
//! query. Recall that searched with a person's text logs an HMAC-SHA256 of
//! the normalized query under `.brigade/memory/search-log-key` instead, so
//! the text never reaches disk. Every write is fail-open.
use crate::fsio::{self, FileLock};
use crate::pyjson::{self, Style};
use crate::pytext::{py_lower, py_split, py_trim};
use crate::pytime;
use serde_json::{Map, Value, json};
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::time::Duration;

pub const SEARCH_LOG_REL: &str = ".brigade/memory/search-log.jsonl";
pub const KEY_REL: &str = ".brigade/memory/search-log-key";
/// A follow-up within this many seconds with disjoint results counts as a miss.
pub const SEARCH_FOLLOWUP_WINDOW_S: i64 = 45;
pub const SEARCH_LOG_TOP_K: usize = 5;
pub const SEARCH_LOG_MAX_ENTRIES: usize = 500;
const KEY_BYTES: usize = 32;

/// What the log needs from a search or recall match.
pub trait LoggedMatch {
    fn card_id(&self) -> &str;
    fn path(&self) -> &str;
    fn card_aliases(&self) -> &[String];
}
impl LoggedMatch for crate::search::SearchMatch {
    fn card_id(&self) -> &str {
        &self.card_id
    }
    fn path(&self) -> &str {
        &self.path
    }
    fn card_aliases(&self) -> &[String] {
        &self.card_aliases
    }
}

pub fn search_log_path(target: &Path) -> PathBuf {
    fsio::resolve(&fsio::expand_user(target)).join(SEARCH_LOG_REL)
}
pub fn key_path(target: &Path) -> PathBuf {
    fsio::resolve(&fsio::expand_user(target)).join(KEY_REL)
}

/// Lowercase and collapse whitespace, the form the log stores and hashes.
pub fn normalize_search_query(query: &str) -> String {
    py_split(&py_lower(query)).join(" ")
}

/// Whether a query is logged: not blank, and not the list-all query `:`.
pub fn should_log_search(query: &str) -> bool {
    let normalized = normalize_search_query(query);
    !normalized.is_empty() && normalized != ":"
}

fn top_card_ids<M: LoggedMatch>(matches: &[M]) -> Vec<String> {
    let mut ids: Vec<String> = Vec::new();
    for item in matches.iter().take(SEARCH_LOG_TOP_K) {
        let id = if item.card_id().is_empty() {
            item.path()
        } else {
            item.card_id()
        };
        if !id.is_empty() && !ids.iter().any(|seen| seen == id) {
            ids.push(id.to_string());
        }
    }
    ids
}
fn top_aliases<M: LoggedMatch>(matches: &[M]) -> Vec<String> {
    let mut aliases: Vec<String> = Vec::new();
    for item in matches.iter().take(SEARCH_LOG_TOP_K) {
        for alias in item.card_aliases() {
            if !alias.is_empty() && !aliases.contains(alias) {
                aliases.push(alias.clone());
            }
        }
    }
    aliases
}

/// Read the log's entries: every line that is a JSON object.
pub fn read_entries(target: &Path) -> Vec<Map<String, Value>> {
    read_entries_at(&search_log_path(target))
}
/// A log over the state cap keeps its newest entries: the tail is read and
/// the line the cut falls in is dropped.
fn read_entries_at(path: &Path) -> Vec<Map<String, Value>> {
    let Ok((data, cut)) = fsio::read_tail(path, fsio::MAX_STATE_BYTES) else {
        return Vec::new();
    };
    let start = match (cut, data.iter().position(|byte| *byte == b'\n')) {
        (false, _) => 0,
        (true, Some(newline)) => newline + 1,
        (true, None) => data.len(),
    };
    pyjson::jsonl_objects(&String::from_utf8_lossy(&data[start..]))
}

/// Append one entry to the capped log under the shared lock; fail-open.
pub fn append_entry(target: &Path, entry: Map<String, Value>) {
    let path = search_log_path(target);
    let _ = (|| -> std::io::Result<()> {
        let parent = path.parent().unwrap_or(Path::new("."));
        std::fs::create_dir_all(parent)?;
        // The same lock file Python takes, so the two writers never drop entries.
        let _lock = FileLock::acquire(&path.with_extension("lock"), Duration::from_secs(1))?;
        let mut existing = read_entries_at(&path);
        existing.push(entry);
        let skip = existing.len().saturating_sub(SEARCH_LOG_MAX_ENTRIES);
        let rendered: String = existing
            .into_iter()
            .skip(skip)
            .map(|item| pyjson::dumps(&Value::Object(item), Style::Compact) + "\n")
            .collect();
        fsio::write_text_atomic(&path, &rendered)
    })();
}

/// `memory search` logging: the normalized query and the top card ids.
pub fn record_search<M: LoggedMatch>(target: &Path, query: &str, matches: &[M], ts: Option<&str>) {
    if !should_log_search(query) {
        return;
    }
    let entry = json!({
        "ts": ts.map_or_else(pytime::utc_now_iso_z, str::to_string),
        "query": normalize_search_query(query),
        "card_ids": top_card_ids(matches),
        "card_aliases": top_aliases(matches),
    });
    if let Value::Object(entry) = entry {
        append_entry(target, entry);
    }
}

/// HMAC-SHA256 (RFC 2104).
fn hmac_sha256(key: &[u8], message: &[u8]) -> [u8; 32] {
    let mut block = [0u8; 64];
    if key.len() > 64 {
        block[..32].copy_from_slice(&Sha256::digest(key));
    } else {
        block[..key.len()].copy_from_slice(key);
    }
    let mut inner = Sha256::new();
    inner.update(block.map(|b| b ^ 0x36));
    inner.update(message);
    let mut outer = Sha256::new();
    outer.update(block.map(|b| b ^ 0x5c));
    outer.update(inner.finalize());
    outer.finalize().into()
}
fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

/// HMAC-SHA256 of the normalized query, as lowercase hex.
pub fn query_digest(key: &[u8], query: &str) -> String {
    hex(&hmac_sha256(key, normalize_search_query(query).as_bytes()))
}

/// Why an existing key was not used.
#[derive(Debug, PartialEq, Eq)]
pub enum KeyError {
    Missing,
    /// The key failed its type, owner, mode or format check.
    Refused(String),
}

fn read_key(path: &Path) -> Result<Vec<u8>, KeyError> {
    let metadata = match std::fs::symlink_metadata(path) {
        Ok(metadata) => metadata,
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Err(KeyError::Missing),
        Err(e) => {
            return Err(KeyError::Refused(format!(
                "search-log key cannot be inspected: {e}"
            )));
        }
    };
    if !metadata.file_type().is_file() {
        return Err(KeyError::Refused(
            "search-log key must be a regular file".into(),
        ));
    }
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        // SAFETY: `getuid` has no preconditions and cannot fail.
        if metadata.uid() != unsafe { libc::getuid() } {
            return Err(KeyError::Refused(
                "search-log key must be owned by the current user".into(),
            ));
        }
        if metadata.mode() & 0o7777 != 0o600 {
            return Err(KeyError::Refused(
                "search-log key must have mode 0600".into(),
            ));
        }
    }
    let data = match fsio::read_bounded(path, 4096) {
        Ok(data) => data,
        Err(fsio::ReadError::Io(e)) if e.kind() == std::io::ErrorKind::NotFound => {
            return Err(KeyError::Missing);
        }
        Err(_) => return Err(KeyError::Refused("search-log key cannot be read".into())),
    };
    let text = std::str::from_utf8(&data)
        .ok()
        .filter(|t| t.is_ascii())
        .ok_or_else(|| KeyError::Refused("search-log key cannot be read".into()))?;
    let text = py_trim(text);
    let invalid = || KeyError::Refused("search-log key is not valid hex".into());
    if text.len() % 2 != 0 {
        return Err(invalid());
    }
    let key = (0..text.len())
        .step_by(2)
        .map(|i| u8::from_str_radix(&text[i..i + 2], 16).map_err(|_| invalid()))
        .collect::<Result<Vec<u8>, KeyError>>()?;
    if key.len() != KEY_BYTES {
        return Err(KeyError::Refused(format!(
            "search-log key must be {KEY_BYTES} bytes"
        )));
    }
    Ok(key)
}

/// The per-workspace key, created (0600) on first use. `None` when the key
/// is refused or cannot be made; the caller then logs nothing.
pub fn load_or_create_key(target: &Path) -> Option<Vec<u8>> {
    let path = key_path(target);
    match read_key(&path) {
        Ok(key) => return Some(key),
        Err(KeyError::Refused(_)) => return None,
        Err(KeyError::Missing) => {}
    }
    let parent = path.parent()?;
    std::fs::create_dir_all(parent).ok()?;
    let tmp = parent.join(format!(
        ".search-log-key.{}.{}.tmp",
        std::process::id(),
        fsio::random_hex(4).ok()?
    ));
    let created = (|| -> std::io::Result<()> {
        let mut options = std::fs::OpenOptions::new();
        options.write(true).create_new(true);
        #[cfg(unix)]
        {
            use std::os::unix::fs::OpenOptionsExt;
            options.mode(0o600);
        }
        let mut file = options.open(&tmp)?;
        std::io::Write::write_all(&mut file, (fsio::random_hex(KEY_BYTES)? + "\n").as_bytes())?;
        drop(file);
        // Keep the key out of Git even where `.brigade/` is not ignored.
        let ignore = parent.join(".gitignore");
        if !ignore.exists() {
            std::fs::write(&ignore, "/search-log-key\n")?;
        }
        // A hard link never replaces a key a concurrent writer already made.
        match std::fs::hard_link(&tmp, &path) {
            Ok(()) => Ok(()),
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => Ok(()),
            Err(_) if !path.exists() => std::fs::rename(&tmp, &path),
            Err(_) => Ok(()),
        }
    })();
    let _ = std::fs::remove_file(&tmp);
    created.ok()?;
    read_key(&path).ok()
}

/// Append one hashed recall entry: the query digest and source, never the text.
pub fn record_recall<M: LoggedMatch>(
    target: &Path,
    query: &str,
    query_source: &str,
    matches: &[M],
    ts: Option<&str>,
) {
    if normalize_search_query(query).is_empty() {
        return;
    }
    let Some(key) = load_or_create_key(target) else {
        return;
    };
    let entry = json!({
        "ts": ts.map_or_else(pytime::utc_now_iso_z, str::to_string),
        "query_hmac": query_digest(&key, query),
        "query_source": query_source,
        "card_ids": top_card_ids(matches),
        "card_aliases": top_aliases(matches),
    });
    if let Value::Object(entry) = entry {
        append_entry(target, entry);
    }
}

/// The rolling follow-up and redundancy numbers (`search_recall_status`).
#[derive(Clone, Debug, PartialEq)]
pub struct RecallStatus {
    pub searches: u64,
    /// Follow-ups whose results shared nothing with the search before them.
    pub followups: u64,
    pub followup_rate: f64,
    pub window_s: i64,
    pub top_k: usize,
    pub compared_pairs: u64,
    pub repeat_queries: u64,
    pub repeat_results: u64,
    pub repeat_query_results: u64,
}
impl RecallStatus {
    pub fn to_json(&self) -> Value {
        json!({
            "searches": self.searches,
            "followups": self.followups,
            "followup_rate": self.followup_rate,
            "window_s": self.window_s,
            "top_k": self.top_k,
            "compared_pairs": self.compared_pairs,
            "repeat_queries": self.repeat_queries,
            "repeat_results": self.repeat_results,
            "repeat_query_results": self.repeat_query_results,
            "evidence_class": "second_class",
        })
    }
}

fn entry_ts(entry: &Map<String, Value>) -> Option<i64> {
    pytime::parse_timestamp_micros(entry.get("ts")?.as_str()?)
}
/// Python truthiness of a JSON value, and its `str()` for the scalar kinds ids take.
fn truthy_text(value: &Value) -> Option<String> {
    match value {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(n) if n.as_f64() != Some(0.0) => Some(n.to_string()),
        Value::Bool(true) => Some("True".into()),
        Value::Array(a) if !a.is_empty() => Some(pyjson::dumps(value, Style::Default)),
        Value::Object(o) if !o.is_empty() => Some(pyjson::dumps(value, Style::Default)),
        _ => None,
    }
}
fn identity_keys(entry: &Map<String, Value>) -> Vec<String> {
    ["card_ids", "card_aliases"]
        .iter()
        .filter_map(|key| entry.get(*key)?.as_array())
        .flatten()
        .filter_map(truthy_text)
        .collect()
}
fn query_key(entry: &Map<String, Value>) -> Option<(&'static str, String)> {
    if let Some(Value::String(query)) = entry.get("query") {
        return Some(("text", normalize_search_query(query)));
    }
    match entry.get("query_hmac") {
        Some(Value::String(digest)) => Some(("hmac", digest.clone())),
        _ => None,
    }
}

/// Compute the follow-up rate and the adjacent-repeat counts from log entries.
pub fn status_from_entries(entries: &[Map<String, Value>]) -> RecallStatus {
    let window = SEARCH_FOLLOWUP_WINDOW_S * 1_000_000;
    let (mut searches, mut misses) = (0u64, 0u64);
    for (index, entry) in entries.iter().enumerate() {
        let Some(ts) = entry_ts(entry) else {
            continue;
        };
        if !entry.get("card_ids").is_some_and(Value::is_array) {
            continue;
        }
        searches += 1;
        let Some(next) = entries.get(index + 1) else {
            continue;
        };
        if !entry_ts(next).is_some_and(|next_ts| next_ts - ts <= window)
            || !next.get("card_ids").is_some_and(Value::is_array)
        {
            continue;
        }
        let prior = identity_keys(entry);
        if !identity_keys(next).iter().any(|key| prior.contains(key)) {
            misses += 1;
        }
    }
    let mut status = RecallStatus {
        searches,
        followups: misses,
        followup_rate: if searches == 0 {
            0.0
        } else {
            crate::pytext::round4(misses as f64 / searches as f64)
        },
        window_s: SEARCH_FOLLOWUP_WINDOW_S,
        top_k: SEARCH_LOG_TOP_K,
        compared_pairs: 0,
        repeat_queries: 0,
        repeat_results: 0,
        repeat_query_results: 0,
    };
    for pair in entries.windows(2) {
        let (prior, current) = (&pair[0], &pair[1]);
        let (Some(prior_ts), Some(current_ts)) = (entry_ts(prior), entry_ts(current)) else {
            continue;
        };
        if !(0..=window).contains(&(current_ts - prior_ts)) {
            continue;
        }
        let strings = |entry: &Map<String, Value>| -> Option<Vec<String>> {
            entry
                .get("card_ids")?
                .as_array()?
                .iter()
                .map(|v| v.as_str().map(str::to_string))
                .collect()
        };
        let (Some(prior_ids), Some(current_ids)) = (strings(prior), strings(current)) else {
            continue;
        };
        let (Some(prior_key), Some(current_key)) = (query_key(prior), query_key(current)) else {
            continue;
        };
        status.compared_pairs += 1;
        let same_query = !prior_key.1.is_empty() && prior_key == current_key;
        let set = |ids: Vec<String>| -> std::collections::BTreeSet<String> {
            ids.into_iter().filter(|id| !id.is_empty()).collect()
        };
        let (prior_set, current_set) = (set(prior_ids), set(current_ids));
        let same_results = !prior_set.is_empty() && prior_set == current_set;
        status.repeat_queries += u64::from(same_query);
        status.repeat_results += u64::from(same_results);
        status.repeat_query_results += u64::from(same_query && same_results);
    }
    status
}

/// Read the workspace's search log and return the rolling numbers.
pub fn search_recall_status(target: &Path) -> RecallStatus {
    status_from_entries(&read_entries(target))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::search::SearchMatch;

    #[test]
    fn an_oversized_log_keeps_its_newest_entries() {
        let dir = tempfile::tempdir().unwrap();
        let path = search_log_path(dir.path());
        std::fs::create_dir_all(path.parent().unwrap()).unwrap();
        let pad = "x".repeat(1024 * 1024);
        let lines: String = (0..18)
            .map(|n| format!("{{\"n\":{n},\"pad\":\"{pad}\"}}\n"))
            .collect();
        std::fs::write(&path, lines).unwrap();
        let mut entry = Map::new();
        entry.insert("n".into(), Value::from(99));
        append_entry(dir.path(), entry);
        let kept: Vec<i64> = read_entries(dir.path())
            .iter()
            .filter_map(|e| e["n"].as_i64())
            .collect();
        assert_eq!(
            kept,
            [3, 4, 5, 6, 7, 8, 9, 10, 11, 12, 13, 14, 15, 16, 17, 99]
        );
    }

    fn hit(card_id: &str, aliases: &[&str]) -> SearchMatch {
        SearchMatch {
            path: format!("memory/cards/{card_id}.md"),
            card_id: card_id.into(),
            card_aliases: aliases.iter().map(|s| s.to_string()).collect(),
            title: card_id.into(),
            tags: vec![],
            summary: String::new(),
            score: 1.0,
            citation: None,
        }
    }

    #[test]
    fn hmac_matches_the_rfc_4231_vector() {
        let mac = hmac_sha256(b"Jefe", b"what do ya want for nothing?");
        assert_eq!(
            hex(&mac),
            "5bdcc146bf60754e6a042426089575c75a003f089d2739839dec58b964ec3843"
        );
    }

    #[test]
    fn search_entries_are_compact_sorted_and_capped() {
        let dir = tempfile::tempdir().unwrap();
        record_search(
            dir.path(),
            "  Restic   BACKUP ",
            &[hit("a", &["x"]), hit("a", &["x", "y"])],
            Some("2026-01-01T00:00:00Z"),
        );
        record_search(dir.path(), ":", &[hit("a", &[])], None);
        let text = std::fs::read_to_string(search_log_path(dir.path())).unwrap();
        assert_eq!(
            text,
            "{\"card_aliases\":[\"x\",\"y\"],\"card_ids\":[\"a\"],\"query\":\"restic backup\",\"ts\":\"2026-01-01T00:00:00Z\"}\n"
        );
        for i in 0..SEARCH_LOG_MAX_ENTRIES + 3 {
            record_search(
                dir.path(),
                &format!("q{i}"),
                &[hit("a", &[])],
                Some("2026-01-01T00:00:00Z"),
            );
        }
        let entries = read_entries(dir.path());
        assert_eq!(entries.len(), SEARCH_LOG_MAX_ENTRIES);
        assert_eq!(entries.last().unwrap()["query"], "q502");
    }

    #[cfg(unix)]
    #[test]
    fn recall_entries_store_a_digest_not_the_query() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().unwrap();
        record_recall(
            dir.path(),
            "Secret Prompt",
            "prompt",
            &[hit("a", &[])],
            None,
        );
        let key_file = key_path(dir.path());
        assert_eq!(
            std::fs::metadata(&key_file).unwrap().permissions().mode() & 0o777,
            0o600
        );
        let key = load_or_create_key(dir.path()).unwrap();
        let entries = read_entries(dir.path());
        assert_eq!(entries.len(), 1);
        assert_eq!(
            entries[0]["query_hmac"],
            query_digest(&key, " secret   prompt ")
        );
        assert_eq!(entries[0]["query_source"], "prompt");
        assert!(!entries[0].contains_key("query"));
        let log = std::fs::read_to_string(search_log_path(dir.path())).unwrap();
        assert!(!log.to_lowercase().contains("secret"));
        assert_eq!(
            std::fs::read_to_string(key_file.parent().unwrap().join(".gitignore")).unwrap(),
            "/search-log-key\n"
        );
        // A key with a looser mode is refused, and nothing more is logged.
        std::fs::set_permissions(&key_file, std::fs::Permissions::from_mode(0o644)).unwrap();
        assert!(load_or_create_key(dir.path()).is_none());
        record_recall(dir.path(), "again", "prompt", &[hit("a", &[])], None);
        assert_eq!(read_entries(dir.path()).len(), 1);
    }

    #[test]
    fn followup_rate_counts_disjoint_followups() {
        let entry = |ts: &str, query: &str, ids: &[&str]| -> Map<String, Value> {
            json!({"ts": ts, "query": query, "card_ids": ids, "card_aliases": []})
                .as_object()
                .unwrap()
                .clone()
        };
        let entries = vec![
            entry("2026-01-01T00:00:00Z", "a", &["x"]),
            entry("2026-01-01T00:00:10Z", "b", &["y"]),
            entry("2026-01-01T00:00:20Z", "b", &["y"]),
            entry("2026-01-01T00:05:00Z", "c", &["z"]),
        ];
        let status = status_from_entries(&entries);
        assert_eq!((status.searches, status.followups), (4, 1));
        assert_eq!(status.followup_rate, 0.25);
        assert_eq!(status.compared_pairs, 2);
        assert_eq!(status.repeat_queries, 1);
        assert_eq!(status.repeat_results, 1);
        assert_eq!(status.repeat_query_results, 1);
    }
}
