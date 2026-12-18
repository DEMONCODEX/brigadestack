//! Search-text rules copied from the hub's `proposal_metadata` and
//! `proposal_blocks` (the Rust mirrors of `memory_bm25._without_keys` and
//! `memory_claim_blocks.strip_hub_anchors`): the `evidence` and
//! `claim_anchor_ids` front-matter lines and the ` ^c-xxxxxx` anchor suffixes
//! are stored and shown but never searched.
use crate::pytext as text;
use std::ops::Range;

const OWNED_OPEN: &str = "<!-- brigade:human-owned -->";
const OWNED_CLOSE: &str = "<!-- /brigade:human-owned -->";
const OWNED_MARKERS_INVALID: &str = "memory_human_owned_markers_require_manual_edit";

fn front(text: &str) -> Result<(Vec<&str>, &str), &'static str> {
    if let Some(rest) = text.strip_prefix("---\n") {
        let (meta, body) = rest
            .split_once("\n---\n")
            .ok_or("unterminated card metadata")?;
        Ok((meta.lines().collect(), body))
    } else {
        Ok((Vec::new(), text))
    }
}
fn is_key(line: &str, key: &str) -> bool {
    line.split_once(':').is_some_and(|(k, _)| k == key)
}
/// The most ids the anchoring transform reserves for one card.
const MAX_ANCHORS: usize = 4096;
/// A `claim_anchor_ids` line holding only ids the writer mints: the exact key,
/// one space, a bounded JSON list of anchor ids and nothing after it. Any
/// other value, such as a comment or a non-id string, stays searchable.
fn anchor_id_line(line: &str) -> bool {
    let Some(value) = line.strip_prefix("claim_anchor_ids: ") else {
        return false;
    };
    let Ok(ids) = serde_json::from_str::<Vec<String>>(value) else {
        return false;
    };
    ids.len() <= MAX_ANCHORS && ids.iter().all(|id| anchor(id))
}
/// The card without the front-matter lines [`set`] would treat as any of
/// `keys`, and without blank front-matter lines. Search reads it, because the
/// writer inserts a field at the closing fence, after a trailing blank line,
/// and the blank must not change the text a card reads before and after that.
/// A `claim_anchor_ids` line is dropped only while it holds nothing but ids,
/// so a comment someone adds to it is still searched and digest-relevant.
/// Nothing is dropped when the writer's closing fence and the search parser's
/// differ.
pub fn without_keys(text: &str, keys: &[&str]) -> String {
    let Ok((meta, body)) = front(text) else {
        return text.to_string();
    };
    if text::front_matter_body(text) != Some(body) {
        return text.to_string();
    }
    let kept: Vec<&str> = meta
        .into_iter()
        .filter(|line| {
            if line.trim().is_empty() {
                return false;
            }
            !keys.iter().any(|key| {
                is_key(line, key) && (*key != "claim_anchor_ids" || anchor_id_line(line))
            })
        })
        .collect();
    if kept.is_empty() {
        return body.to_string();
    }
    format!("---\n{}\n---\n{body}", kept.join("\n"))
}
/// One front-matter fence line: three dashes, then only spaces or tabs.
fn fence(line: &str) -> bool {
    let line = line.strip_suffix('\n').unwrap_or(line);
    let line = line.strip_suffix('\r').unwrap_or(line);
    line.strip_prefix("---")
        .is_some_and(|rest| rest.chars().all(|c| c == ' ' || c == '\t'))
}
/// Python `memory_proposals._body_offset`: the byte extent of the leading front
/// matter, fence included, or `None` when the card has no front matter. A card
/// that opens a fence without closing it is left to the caller to refuse.
fn body_offset(text: &str) -> Option<usize> {
    let first = text.split_inclusive('\n').next()?;
    if !first.ends_with('\n') || !fence(first) {
        return None;
    }
    let mut offset = first.len();
    for line in text[offset..].split_inclusive('\n') {
        offset += line.len();
        if fence(line) {
            return Some(offset);
        }
    }
    None
}
/// The local proposal path's reservation list rendering, exactly
/// `json.dumps(sorted(ids))`: quoted ids with a comma and a space between them.
/// The raw front matter, fences included, and the body. `None` when the card
/// has no front matter. A card that opens a fence without closing it reads as
/// an error, so a proof refuses it.
fn front_bytes(text: &str) -> Result<Option<(&str, &str)>, &'static str> {
    if let Some(offset) = body_offset(text) {
        return Ok(Some((&text[..offset], &text[offset..])));
    }
    let first = text.split_inclusive('\n').next().unwrap_or("");
    if first.ends_with('\n') && fence(first) {
        return Err("unsupported card front matter");
    }
    Ok(None)
}
pub fn anchor(id: &str) -> bool {
    id.len() == 8
        && id.starts_with("c-")
        && id[2..]
            .bytes()
            .all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b))
}
fn bullet(line: &str) -> bool {
    ["- ", "+ ", "* "].iter().any(|s| line.starts_with(s))
}

fn marker_line(line: &str) -> &str {
    line.strip_suffix("\r\n")
        .or_else(|| line.strip_suffix('\n'))
        .unwrap_or(line)
        .trim_end_matches([' ', '\t'])
}

fn code_fence(line: &str, fence: &mut Option<(char, usize)>) -> bool {
    let trimmed = line.trim_start();
    let marker = trimmed.chars().next().filter(|c| *c == '`' || *c == '~');
    let width = marker
        .map(|m| trimmed.chars().take_while(|c| *c == m).count())
        .unwrap_or(0);
    if let Some((m, n)) = *fence {
        if marker == Some(m) && width >= n && trimmed[width..].trim().is_empty() {
            *fence = None;
        }
        return true;
    }
    if width >= 3 {
        *fence = Some((marker.unwrap(), width));
        return true;
    }
    false
}

/// Fence lines and their terminators belong to the protected byte range.
fn owned_ranges(text: &str) -> Result<Vec<Range<usize>>, &'static str> {
    if !text.contains("brigade:human-owned") {
        return Ok(Vec::new());
    }
    let header_len = front_bytes(text)
        .map_err(|_| OWNED_MARKERS_INVALID)?
        .map_or(0, |(header, _)| header.len());
    let mut ranges = Vec::new();
    let mut open = None;
    let mut fence = None;
    let mut offset = 0;
    for line in text.split_inclusive('\n') {
        let end = offset + line.len();
        let in_code = offset >= header_len && code_fence(line, &mut fence);
        if line.contains("<!--") && line.contains("brigade:human-owned") {
            if offset < header_len || in_code {
                return Err(OWNED_MARKERS_INVALID);
            }
            match (marker_line(line), open) {
                (OWNED_OPEN, None) => open = Some(offset),
                (OWNED_CLOSE, Some(start)) => {
                    ranges.push(start..end);
                    open = None;
                }
                _ => return Err(OWNED_MARKERS_INVALID),
            }
        }
        offset = end;
    }
    if open.is_some() {
        return Err(OWNED_MARKERS_INVALID);
    }
    Ok(ranges)
}

/// Keep the normal write format for ordinary cards. Text transforms on marked
/// Exact byte ranges, excluding the final newline. Unknown containers, tables,
/// HTML, references and code are deliberately refused rather than re-addressed.
fn spans(text: &str) -> Vec<(usize, usize)> {
    owned_ranges(text).map_or_else(|_| Vec::new(), |owned| addressable_spans(text, &owned))
}

fn addressable_spans(text: &str, owned: &[Range<usize>]) -> Vec<(usize, usize)> {
    // Raw HTML can span blank lines and nested containers. Until this bounded
    // classifier can prove its extent, only ownership markers are exempt.
    if text.contains('<')
        && (owned.is_empty()
            || text.split_inclusive('\n').any(|line| {
                line.contains('<') && !matches!(marker_line(line), OWNED_OPEN | OWNED_CLOSE)
            }))
    {
        return Vec::new();
    }

    let mut result = Vec::new();
    let mut owned = owned.iter().peekable();
    let mut offset = 0;
    let mut front = text.starts_with("---\n") || text.starts_with("---\r\n");
    let mut fence: Option<(char, usize)> = None;
    let mut start = None;
    let mut end = 0;
    let mut opaque = false;
    for line in text.split_inclusive('\n') {
        let raw = line.strip_suffix('\n').unwrap_or(line);
        let raw = raw.strip_suffix('\r').unwrap_or(raw);
        let trimmed = raw.trim_start();
        if front {
            if offset > 0 && raw == "---" {
                front = false;
            }
            offset += line.len();
            continue;
        }
        if owned.peek().is_some_and(|range| range.contains(&offset)) {
            if let Some(s) = start.take() {
                if !opaque {
                    result.push((s, end));
                }
            }
            opaque = false;
            offset += line.len();
            if owned.peek().is_some_and(|range| range.end == offset) {
                owned.next();
            }
            continue;
        }
        let inside_code = fence.is_some();
        let code = code_fence(raw, &mut fence);
        if inside_code {
            offset += line.len();
            continue;
        }
        if raw.is_empty() || bullet(raw) || code {
            if let Some(s) = start.take() {
                if !opaque {
                    result.push((s, end));
                }
            }
            opaque = false;
        }
        if !code && !raw.is_empty() {
            if start.is_none() {
                start = Some(offset);
            }
            // Refuse structural ambiguity, including lazy quote continuations,
            // nested lists and suffixes inside inline HTML or code.
            opaque |= raw.starts_with(char::is_whitespace)
                || trimmed.starts_with(['#', '>', '<', '['])
                || trimmed.starts_with("previously")
                || raw.contains(['|', '`', '<', '>'])
                || raw
                    .chars()
                    .all(|c| matches!(c, '-' | '=' | '*' | '_' | ' '));
            end = offset + raw.len();
        }
        offset += line.len();
    }
    if let Some(s) = start {
        if !opaque {
            result.push((s, end));
        }
    }
    result
}

/// One suffix parser for addressing, anchoring and removal. Horizontal
/// whitespace belongs to the original block and is retained verbatim.
fn suffix(block: &str) -> Option<(usize, usize, &str)> {
    let trimmed = block.trim_end_matches([' ', '\t']);
    let (prefix, id) = trimmed.rsplit_once(" ^")?;
    anchor(id).then_some((prefix.len(), trimmed.len(), id))
}

/// Strip suffixes by exact structural ranges, preserving opaque block bytes.
pub fn strip_anchors(text: &str) -> String {
    let mut result = text.to_string();
    for (start, end) in spans(text).into_iter().rev() {
        if let Some((s, e, _)) = suffix(&text[start..end]) {
            result.replace_range(start + s..start + e, "");
        }
    }
    result
}
