//! Plain BM25 ranking for card search (`memory_bm25.py`).
//!
//! The index is built in memory for each call and dropped. There is no cache
//! and no index file. Each card is one field: title, tags, summary and the
//! card text. Query terms are deduplicated, and scores are rounded to four
//! decimals so near-identical cards tie and the caller breaks ties by path.
use crate::cards::CardFields;
use crate::pytext::{self, py_lower, py_split, round4};
use std::collections::HashMap;

pub const K1: f64 = 1.2;
pub const B: f64 = 0.75;
pub const SCORE_DIGITS: u32 = 4;

pub use crate::pytext::{ranking_text, tokenize};

/// The single BM25 field for one card (`memory_bm25.card_text`).
pub fn card_text(fields: &CardFields) -> String {
    format!(
        "{}\n{}\n{}\n{}",
        fields.title,
        fields.tags.join(" "),
        fields.summary,
        pytext::ranking_text(&fields.body)
    )
}

/// `(doc_index, rounded_score)` for every matching document, best first.
///
/// A query with no word characters (for example `:`) keeps the literal
/// substring match, scored `0.0`, in document order.
pub fn rank<S: AsRef<str>>(texts: &[S], query: &str) -> Vec<(usize, f64)> {
    let mut terms: Vec<String> = Vec::new();
    for term in tokenize(query) {
        if !terms.contains(&term) {
            terms.push(term);
        }
    }
    if terms.is_empty() {
        let lowered = py_lower(query);
        let needles = py_split(&lowered);
        if needles.is_empty() {
            return Vec::new();
        }
        return texts
            .iter()
            .enumerate()
            .filter(|(_, text)| {
                let text = py_lower(text.as_ref());
                needles.iter().any(|needle| text.contains(needle))
            })
            .map(|(doc, _)| (doc, 0.0))
            .collect();
    }
    let slot: HashMap<&str, usize> = terms
        .iter()
        .enumerate()
        .map(|(i, t)| (t.as_str(), i))
        .collect();
    // Per query term: the documents holding it and its frequency in each.
    let mut postings: Vec<Vec<(usize, u32)>> = vec![Vec::new(); terms.len()];
    let mut lengths: Vec<usize> = Vec::with_capacity(texts.len());
    for (doc, text) in texts.iter().enumerate() {
        let tokens = tokenize(text.as_ref());
        lengths.push(tokens.len());
        let mut counts = vec![0u32; terms.len()];
        for token in &tokens {
            if let Some(&i) = slot.get(token.as_str()) {
                counts[i] += 1;
            }
        }
        for (i, count) in counts.into_iter().enumerate() {
            if count > 0 {
                postings[i].push((doc, count));
            }
        }
    }
    let n = lengths.len() as f64;
    let total: usize = lengths.iter().sum();
    let avg = if lengths.is_empty() {
        0.0
    } else {
        total as f64 / n
    };
    let avg = if avg == 0.0 { 1.0 } else { avg };
    let mut scores: Vec<Option<f64>> = vec![None; lengths.len()];
    // Terms are added in query order, so each sum rounds as Python's does.
    for docs in &postings {
        if docs.is_empty() {
            continue;
        }
        let df = docs.len() as f64;
        let idf = (1.0 + (n - df + 0.5) / (df + 0.5)).ln();
        for &(doc, freq) in docs {
            let freq = f64::from(freq);
            let norm = K1 * (1.0 - B + B * lengths[doc] as f64 / avg);
            *scores[doc].get_or_insert(0.0) += idf * freq * (K1 + 1.0) / (freq + norm);
        }
    }
    let mut ranked: Vec<(usize, f64)> = scores
        .into_iter()
        .enumerate()
        .filter_map(|(doc, score)| score.map(|s| (doc, round4(s))))
        .collect();
    ranked.sort_by(|a, b| b.1.total_cmp(&a.1).then(a.0.cmp(&b.0)));
    ranked
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ranks_by_score_then_document() {
        let texts = [
            "restic backup nightly",
            "backup backup plan",
            "unrelated words here",
        ];
        let ranked = rank(&texts, "backup restic");
        assert_eq!(ranked.iter().map(|r| r.0).collect::<Vec<_>>(), [0, 1]);
        assert!(ranked[0].1 > ranked[1].1);
        // Repeated query terms count once.
        assert_eq!(rank(&texts, "backup backup restic restic"), ranked);
    }

    #[test]
    fn scores_match_python() {
        // python -c "from brigade import memory_bm25 as m; print(m.rank([...], 'backup restic'))"
        let texts = [
            "restic backup nightly",
            "backup backup plan",
            "unrelated words here",
        ];
        assert_eq!(rank(&texts, "backup restic"), [(0, 1.4508), (1, 0.6463)]);
    }

    #[test]
    fn wordless_query_is_a_literal_match() {
        let texts = ["title: A", "plain", "x:y"];
        assert_eq!(rank(&texts, ":"), [(0, 0.0), (2, 0.0)]);
        assert!(rank(&texts, "   ").is_empty());
        assert!(rank(&texts, "missing").is_empty());
    }

    #[test]
    fn identical_documents_tie() {
        let ranked = rank(&["same text", "same text"], "same");
        assert_eq!(ranked[0].1, ranked[1].1);
        assert_eq!((ranked[0].0, ranked[1].0), (0, 1));
    }
}
