//! Local card search (`memory_cmd.search_cards_payload` and `memory search`).
use crate::bm25;
use crate::cards::{self, CardFields};
use crate::citations::Citation;
use crate::config::{self, MemoryCareConfig};
use crate::fsio;
use crate::pyjson::{self, Style};
use crate::{Result, search_log};
use serde_json::{Value, json};
use std::path::Path;

/// `memory search --limit` default.
pub const DEFAULT_LIMIT: usize = 20;

/// One search result, in the shape every card search caller returns.
#[derive(Clone, Debug, PartialEq)]
pub struct SearchMatch {
    pub path: String,
    pub card_id: String,
    pub card_aliases: Vec<String>,
    pub title: String,
    pub tags: Vec<String>,
    pub summary: String,
    pub score: f64,
    /// Set only by a caller that resolved one; see `citations`.
    pub citation: Option<Citation>,
}
impl SearchMatch {
    /// `card_search_match`.
    pub fn from_fields(fields: &CardFields, score: f64) -> SearchMatch {
        SearchMatch {
            path: fields.rel.clone(),
            card_id: fields.card_id.clone(),
            card_aliases: fields.card_aliases.clone(),
            title: fields.title.clone(),
            tags: fields.tags.clone(),
            summary: fields.summary.clone(),
            score,
            citation: None,
        }
    }
    pub fn to_json(&self) -> Value {
        let mut value = json!({
            "path": self.path,
            "card_id": self.card_id,
            "card_aliases": self.card_aliases,
            "title": self.title,
            "tags": self.tags,
            "summary": self.summary,
            "score": self.score,
        });
        if let Some(citation) = &self.citation {
            value["citation"] = citation.to_json();
        }
        value
    }
}

/// What a search returns (`search_cards_payload`).
#[derive(Clone, Debug, PartialEq)]
pub struct SearchPayload {
    /// The resolved workspace.
    pub target: String,
    pub query: String,
    /// Every matching card, before `limit`.
    pub match_count: usize,
    pub matches: Vec<SearchMatch>,
    /// Cards skipped because they exceed `fsio::MAX_CARD_BYTES`. Not part of
    /// the Python payload and not written by `to_json`.
    pub oversized: Vec<String>,
}
impl SearchPayload {
    pub fn to_json(&self) -> Value {
        json!({
            "target": self.target,
            "query": self.query,
            "match_count": self.match_count,
            "matches": self.matches.iter().map(SearchMatch::to_json).collect::<Vec<_>>(),
        })
    }
    /// `json.dumps(payload, indent=2, sort_keys=True)`, as `memory search --json` prints.
    pub fn to_json_text(&self) -> String {
        pyjson::dumps(&self.to_json(), Style::Indent2)
    }
    /// The plain text `memory search` prints.
    pub fn to_text(&self) -> String {
        let mut lines = vec![format!(
            "memory search: {} ({} match(es))",
            self.query, self.match_count
        )];
        for item in &self.matches {
            lines.push(format!(
                "- {}  [{:.2}]  {}",
                item.path, item.score, item.title
            ));
            if let Some(c) = &item.citation {
                lines.push(format!(
                    "  {}:{}:{} ({})",
                    c.revision, c.path, c.line, c.symbol
                ));
            }
        }
        lines.join("\n")
    }
}

/// Rank already-loaded cards: BM25, then score descending and path ascending.
pub fn rank_cards(cards: &[CardFields], query: &str) -> Vec<SearchMatch> {
    let texts: Vec<String> = cards.iter().map(bm25::card_text).collect();
    let mut matches: Vec<SearchMatch> = bm25::rank(&texts, query)
        .into_iter()
        .map(|(index, score)| SearchMatch::from_fields(&cards[index], score))
        .collect();
    matches.sort_by(|a, b| {
        b.score
            .total_cmp(&a.score)
            .then_with(|| a.path.cmp(&b.path))
    });
    matches
}

/// Search the workspace's cards. Pure: it writes nothing.
///
/// `config` overrides `.brigade/memory-care.toml`. An invalid config file is
/// `Error::Invalid`, which `memory search` reports as exit code 2.
pub fn search_cards(
    target: &Path,
    query: &str,
    limit: usize,
    config: Option<&MemoryCareConfig>,
) -> Result<SearchPayload> {
    let target = fsio::resolve(&fsio::expand_user(target));
    let loaded;
    let config = match config {
        Some(config) => config,
        None => {
            loaded = config::config_or_default(&target)?;
            &loaded
        }
    };
    let found = cards::load_search_fields(&target, config)?;
    let mut matches = rank_cards(&found.cards, query);
    let match_count = matches.len();
    matches.truncate(limit);
    Ok(SearchPayload {
        target: target.to_string_lossy().into_owned(),
        query: query.to_string(),
        match_count,
        matches,
        oversized: found.oversized,
    })
}

/// `memory search`: search, then append the event to the search log. The
/// log write is fail-open and never changes the result.
pub fn search(target: &Path, query: &str, limit: usize) -> Result<SearchPayload> {
    let payload = search_cards(target, query, limit, None)?;
    search_log::record_search(Path::new(&payload.target), query, &payload.matches, None);
    Ok(payload)
}
