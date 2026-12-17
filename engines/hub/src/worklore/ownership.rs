//! Ownership and campaign-authority reads used by burn, ready and campaign
//! member rollups, matching `worklore_ownership` and
//! `worklore_campaigns.CandidateAuthority`.

use super::campaigns::{
    self, item_acceptance, item_attempt_count, item_blocker_truthy, item_description,
    item_review_after, item_status_text, member_fingerprint, spec_fingerprint,
};
use super::liveness;
use super::store::{get_item, query, sql_text};
use super::{
    WErr, WResult, parse_datetime_with_tz, parse_iso_us, parse_stored, py_int, py_object, py_str,
    py_text, status_for, utc_now,
};
use crate::policy::PyValue;
use base64::Engine as _;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rusqlite::Connection;
use std::collections::HashMap;
use subtle::ConstantTimeEq;

const EVENT_TYPES: [&str; 9] = [
    "ownership-offered",
    "ownership-offer-withdrawn",
    "ownership-accepted",
    "ownership-taken",
    "ownership-checkpoint",
    "ownership-reported",
    "ownership-handoff-offered",
    "ownership-released",
    "ownership-recovered",
];
const HELD_STATES: [&str; 2] = ["owned", "handoff-pending"];
const ATTEMPT_LIMIT: i64 = 2;
const OFFER_MAX_PRIOR_EVENTS: i64 = 197;
const ITEM_MAX_OWNERSHIP_EVENTS: i64 = 200;
const ITEM_MAX_OWNERSHIP_TOTAL: i64 = 201;

fn initial() -> PyValue {
    py_object(vec![
        ("state", PyValue::s("unowned")),
        ("generation", PyValue::Int(0)),
        ("revision", PyValue::Int(0)),
        ("owner_node", PyValue::Null),
        ("offered_to", PyValue::Null),
        ("holder_hash", PyValue::Null),
        ("granted_by", PyValue::Null),
        ("authorization_ref", PyValue::Null),
        ("exclusions", PyValue::Array(Vec::new())),
        ("attempt_budget", PyValue::Null),
        ("repo_identity", PyValue::Null),
        ("write_scope", PyValue::Array(Vec::new())),
        ("source_revision", PyValue::Null),
        ("next_action", PyValue::Null),
        ("evidence_refs", PyValue::Array(Vec::new())),
        ("last_report", PyValue::Null),
        ("last_seq", PyValue::Null),
        ("updated_at", PyValue::Null),
        ("liveness", PyValue::s("unknown")),
        ("conflict_check", PyValue::s("not-performed")),
    ])
}

fn external_history_exists(c: &Connection, work_id: &str) -> WResult<bool> {
    let sql = "SELECT 1 FROM work_events WHERE work_id=? AND typeof(event_type)='text' AND event_type COLLATE BINARY >= 'external-ownership-' AND event_type COLLATE BINARY < 'external-ownership.' UNION ALL SELECT 1 FROM work_events WHERE work_id=? AND typeof(event_type)='blob' AND event_type >= X'65787465726e616c2d6f776e6572736869702d' AND event_type < X'65787465726e616c2d6f776e6572736869702e' LIMIT 1";
    let rows = query(c, sql, &[sql_text(work_id), sql_text(work_id)])?;
    Ok(!rows.is_empty())
}

/// `worklore_ownership._current`: latest ownership event snapshot or initial.
pub fn current(c: &Connection, work_id: &str) -> WResult<PyValue> {
    if external_history_exists(c, work_id)? {
        return Err(WErr::new(
            "ownership-conflict",
            "unsupported external ownership version; ownership unchanged",
        ));
    }
    let placeholders = vec!["?"; EVENT_TYPES.len()].join(",");
    let sql = format!(
        "SELECT detail_json FROM work_events WHERE work_id=? AND event_type IN ({placeholders}) ORDER BY seq DESC LIMIT 1"
    );
    let mut params = vec![sql_text(work_id)];
    for event_type in EVENT_TYPES {
        params.push(sql_text(event_type));
    }
    let rows = query(c, &sql, &params)?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(initial());
    };
    let parsed = parse_stored(&py_str(&row[0]))?;
    let value = parsed.get("ownership").cloned().unwrap_or(PyValue::Null);
    if matches!(value, PyValue::Object(_)) {
        Ok(value)
    } else {
        Err(WErr::field_bound("request field is out of bounds"))
    }
}

pub fn strip_holder_hash(snapshot: PyValue) -> PyValue {
    match snapshot {
        PyValue::Object(fields) => PyValue::Object(
            fields
                .into_iter()
                .filter(|(key, _)| key != "holder_hash")
                .collect(),
        ),
        other => other,
    }
}

pub fn current_public(c: &Connection, work_id: &str) -> WResult<PyValue> {
    Ok(strip_holder_hash(current(c, work_id)?))
}

/// `worklore_prepared_handoff._current_ownership`: require the stored
/// ownership snapshot to carry every field the handoff projection reads.
pub fn prepared_current(c: &Connection, work_id: &str) -> WResult<PyValue> {
    if external_history_exists(c, work_id)? {
        return Err(WErr::new(
            "ownership-conflict",
            "unsupported external ownership version; ownership unchanged",
        ));
    }
    let placeholders = vec!["?"; EVENT_TYPES.len()].join(",");
    let sql = format!(
        "SELECT detail_json FROM work_events WHERE work_id=? AND event_type IN ({placeholders}) ORDER BY seq DESC LIMIT 1"
    );
    let mut params = vec![sql_text(work_id)];
    for event_type in EVENT_TYPES {
        params.push(sql_text(event_type));
    }
    let rows = query(c, &sql, &params)?;
    let Some(row) = rows.into_iter().next() else {
        return Ok(strip_holder_hash(initial()));
    };
    let internal = || WErr::new("internal-error", "internal error");
    let parsed = parse_stored(&py_str(&row[0])).map_err(|_| internal())?;
    let Some(snapshot) = parsed
        .get("ownership")
        .filter(|v| matches!(v, PyValue::Object(_)))
    else {
        return Err(internal());
    };
    let required = [
        "state",
        "revision",
        "generation",
        "owner_node",
        "offered_to",
        "last_seq",
        "updated_at",
        "liveness",
        "repo_identity",
        "write_scope",
        "source_revision",
        "next_action",
        "evidence_refs",
        "last_report",
        "conflict_check",
    ];
    if required.iter().any(|key| snapshot.get(key).is_none()) {
        return Err(internal());
    }
    Ok(strip_holder_hash(snapshot.clone()))
}

fn sha256_bytes_hex(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut output = String::with_capacity(64);
    const HEX: &[u8] = b"0123456789abcdef";
    for byte in Sha256::digest(bytes) {
        output.push(HEX[(byte >> 4) as usize] as char);
        output.push(HEX[(byte & 15) as usize] as char);
    }
    output
}

/// `worklore_ownership.nonce_hash`: validate the canonical 32-byte base64url
/// holder capability and return only its SHA-256 digest.
pub fn nonce_hash(raw: &str) -> WResult<String> {
    let bytes = raw.as_bytes();
    let syntax_ok = bytes.len() == 43
        && bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_'));
    if !syntax_ok {
        return Err(WErr::field_bound(
            "holder header must contain a canonical 32-byte base64url nonce",
        ));
    }
    let decoded = URL_SAFE_NO_PAD
        .decode(raw)
        .map_err(|_| WErr::field_bound("holder header is invalid"))?;
    if decoded.len() != 32 || URL_SAFE_NO_PAD.encode(&decoded) != raw {
        return Err(WErr::field_bound("holder header is invalid"));
    }
    Ok(sha256_bytes_hex(&decoded))
}

/// `worklore_ownership.generation_start_seq`.
pub fn generation_start_seq(
    c: &Connection,
    work_id: &str,
    snapshot: &PyValue,
) -> WResult<Option<i64>> {
    let Some(generation) = snapshot.get("generation") else {
        return Ok(None);
    };
    let bound = match generation {
        PyValue::Bool(_)
        | PyValue::Float(_)
        | PyValue::Str(_)
        | PyValue::Null
        | PyValue::Array(_)
        | PyValue::Object(_) => return Ok(None),
        PyValue::Int(value) => {
            if *value < 1 {
                return Ok(None);
            }
            *value
        }
        PyValue::UInt(value) => {
            if *value == 0 {
                return Ok(None);
            }
            i64::try_from(*value)
                .map_err(|_| WErr::field_bound("request field is out of bounds"))?
        }
        PyValue::BigInt(text) => match text.parse::<i64>() {
            Ok(value) if value >= 1 => value,
            Ok(_) => return Ok(None),
            Err(_) => return Err(WErr::field_bound("request field is out of bounds")),
        },
    };
    let placeholders = vec!["?"; EVENT_TYPES.len()].join(",");
    let sql = format!(
        "SELECT MIN(seq) FROM work_events WHERE work_id=? AND event_type IN ({placeholders}) \
         AND json_extract(detail_json, '$.ownership.generation') = ?"
    );
    let mut params = vec![sql_text(work_id)];
    for event_type in EVENT_TYPES {
        params.push(super::store::sql_text(event_type));
    }
    params.push(rusqlite::types::Value::Integer(bound));
    let row = match query(c, &sql, &params) {
        Ok(rows) => rows.into_iter().next(),
        Err(_) => None,
    };
    if let Some(row) = row {
        if let Some(value) = row.first().and_then(|value| match value {
            PyValue::Int(v) => Some(*v),
            _ => None,
        }) {
            return Ok(Some(value));
        }
    }
    match snapshot.get("last_seq") {
        Some(PyValue::Int(value)) => Ok(Some(*value)),
        Some(PyValue::UInt(value)) => {
            Ok(Some(i64::try_from(*value).map_err(|_| {
                WErr::field_bound("request field is out of bounds")
            })?))
        }
        Some(PyValue::BigInt(text)) => {
            Ok(Some(text.parse::<i64>().map_err(|_| {
                WErr::field_bound("request field is out of bounds")
            })?))
        }
        _ => Ok(None),
    }
}

fn checkpoint_authorize(
    authority: &PyValue,
    actor_id: &str,
    is_admin: bool,
    digest: &str,
) -> WResult<()> {
    if is_admin {
        return Err(WErr::forbidden(
            "node holder authority required",
            "holder-mismatch",
        ));
    }
    // The call always passes the snapshot's own generation, matching Python.
    let expected_node = authority.get("owner_node").and_then(py_text);
    if expected_node != Some(actor_id) {
        return Err(WErr::forbidden(
            "ownership holder does not match",
            "holder-mismatch",
        ));
    }
    let stored_hash = match authority.get("holder_hash") {
        Some(value) if value.truthy() => py_str(value),
        _ => String::new(),
    };
    if !bool::from(stored_hash.as_bytes().ct_eq(digest.as_bytes())) {
        return Err(WErr::forbidden(
            "ownership holder does not match",
            "holder-mismatch",
        ));
    }
    Ok(())
}

/// `worklore_ownership.get_ownership`: ownership projection plus derived
/// liveness, with optional holder capability verification.
pub fn get_ownership(
    c: &Connection,
    work_id: &str,
    actor_id: &str,
    is_admin: bool,
    holder_nonce: Option<&str>,
    clock: Option<&str>,
) -> WResult<PyValue> {
    super::store::get_item(c, work_id)?;
    let snapshot = current(c, work_id)?;
    let observed_at = utc_now(clock);
    if let Some(nonce) = holder_nonce {
        let digest = nonce_hash(nonce)?;
        checkpoint_authorize(&snapshot, actor_id, is_admin, &digest)?;
        if expired(&snapshot, &utc_now(clock)) {
            return Err(WErr::new(
                "stale-generation",
                "campaign ownership lease expired",
            ));
        }
    }
    let generation_start = generation_start_seq(c, work_id, &snapshot)?;
    let facts = liveness::owner_facts(c, &snapshot, work_id, &observed_at, generation_start);
    let mut projection = strip_holder_hash(snapshot);
    projection.set(
        "liveness",
        PyValue::s(liveness::derive_owner_liveness(&facts)),
    );
    projection.set(
        "liveness_basis",
        PyValue::s(liveness::derive_owner_liveness_basis(&facts)),
    );
    let newest = facts.newest_fact_at.clone().map(PyValue::Str);
    projection.set(
        "liveness_freshness",
        PyValue::s(liveness::freshness_for(newest.as_ref(), &observed_at)),
    );
    Ok(projection)
}

fn parse_with_tz(raw: &str) -> Option<(i64, bool)> {
    parse_datetime_with_tz(raw)
}

/// `worklore_ownership.expired`: only a valid explicit campaign deadline expires.
pub fn expired(snapshot: &PyValue, now: &str) -> bool {
    let Some(deadline) = snapshot.get("expires_at").and_then(py_text) else {
        return false;
    };
    let Some((stamp, stamp_tz)) = parse_with_tz(deadline) else {
        return false;
    };
    let Some((current, current_tz)) = parse_with_tz(now) else {
        return false;
    };
    stamp_tz && current_tz && stamp <= current
}

pub fn enrolled(c: &Connection, node: &str) -> WResult<()> {
    let rows = query(
        c,
        "SELECT 1 FROM nodes WHERE node_id=? AND revoked_at IS NULL",
        &[sql_text(node)],
    )?;
    if rows.is_empty() {
        return Err(WErr::forbidden(
            "ownership requires an enrolled nonrevoked node",
            "holder-mismatch",
        ));
    }
    Ok(())
}

pub fn assert_event_capacity(c: &Connection, work_id: &str, action: &str) -> WResult<()> {
    let placeholders = vec!["?"; EVENT_TYPES.len()].join(",");
    let mut params = vec![sql_text(work_id)];
    for event_type in EVENT_TYPES {
        params.push(sql_text(event_type));
    }
    let rows = query(
        c,
        &format!(
            "SELECT COUNT(*) FROM work_events WHERE work_id=? AND event_type IN ({placeholders})"
        ),
        &params,
    )?;
    let count = rows
        .first()
        .and_then(|row| row.first())
        .and_then(py_int)
        .unwrap_or(0);
    let maximum = if matches!(action, "offer" | "handoff" | "take") {
        OFFER_MAX_PRIOR_EVENTS
    } else if matches!(action, "release" | "withdraw" | "recover") {
        ITEM_MAX_OWNERSHIP_TOTAL - 1
    } else {
        ITEM_MAX_OWNERSHIP_EVENTS - 1
    };
    if count > maximum {
        return Err(WErr::new(
            "ownership-capacity-exhausted",
            "ownership event capacity exhausted; successor item required",
        ));
    }
    Ok(())
}

pub(super) fn review_after_future(value: &PyValue, now: &str) -> bool {
    match value {
        PyValue::Null => false,
        PyValue::Str(text) if text.is_empty() => false,
        PyValue::Str(text) => {
            let Some(parsed) = parse_iso_us(text) else {
                return true;
            };
            let Some((current, _)) = parse_with_tz(now) else {
                return true;
            };
            parsed > current
        }
        _ => true,
    }
}

fn member_admission(
    c: &Connection,
    work_id: &str,
    item: &PyValue,
    current_snapshot: &PyValue,
    member: &campaigns::CampaignMemberRef,
    node: Option<&str>,
    now: &str,
) -> WResult<campaigns::CampaignGrant> {
    let grant = campaigns::eligible_campaign(c, member)?;
    let offer = &grant.offer;
    if let Some(node) = node {
        if !offer.allowed_nodes.iter().any(|allowed| allowed == node) {
            return Err(WErr::forbidden(
                "node is outside campaign authorization",
                "campaign-not-authorized",
            ));
        }
    }
    if offer.exclusions.iter().any(|repo| repo == &member.repo) {
        return Err(WErr::new(
            "campaign-ineligible",
            "repository is excluded from campaign assignment",
        ));
    }
    let state = current_snapshot
        .get("state")
        .and_then(py_text)
        .unwrap_or("");
    let same_offer = current_snapshot.get("campaign_offer_event") == Some(&grant.event_id);
    let reclaim = HELD_STATES.contains(&state) && same_offer && expired(current_snapshot, now);
    let allowed_statuses: &[&str] = if reclaim {
        &["captured", "ready", "claimed", "running"]
    } else {
        &["captured", "ready"]
    };
    let status = item_status_text(item).unwrap_or_default();
    let attempts = item_attempt_count(item);
    let limit = ATTEMPT_LIMIT.min(offer.attempt_budget_cap);
    if !allowed_statuses.contains(&status.as_str())
        || item_blocker_truthy(item)
        || review_after_future(item_review_after(item), now)
        || attempts >= limit
    {
        return Err(WErr::new(
            "campaign-ineligible",
            "member is not eligible for assignment",
        ));
    }
    let spec_item = get_item(c, &member.campaign_work_id)?;
    let spec_fp = spec_fingerprint(item_description(&spec_item), item_acceptance(&spec_item));
    let (override_text, stored) = campaigns::member_spec_and_override(c, work_id)?;
    let expected = member_fingerprint(&spec_fp, &override_text);
    let description_matches =
        matches!(item_description(item), PyValue::Str(value) if *value == override_text);
    let acceptance_matches = item_acceptance(item) == item_acceptance(&spec_item);
    if stored != expected || !description_matches || !acceptance_matches {
        return Err(WErr::new(
            "campaign-ineligible",
            "member specification has drifted",
        ));
    }
    if state != "unowned" && !expired(current_snapshot, now) {
        return Err(WErr::new(
            "ownership-conflict",
            "member ownership is already reserved",
        ));
    }
    Ok(grant)
}

pub struct CandidateAuthority {
    pub node: Option<String>,
    pub now: String,
    full: HashMap<String, bool>,
}

fn classify_error(error: WErr) -> WResult<Option<&'static str>> {
    if error.code == "internal-error" {
        return Err(error);
    }
    if matches!(status_for(error.code), Some(403 | 409)) {
        Ok(Some(error.code))
    } else {
        Ok(Some("unreadable"))
    }
}

impl CandidateAuthority {
    pub fn new(node: Option<&str>, now: String) -> Self {
        Self {
            node: node.map(str::to_string),
            now,
            full: HashMap::new(),
        }
    }

    /// `CandidateAuthority.refusal`: `Ok(None)` admits, `Ok(Some(code))` is an
    /// exclusion bucket or refusal code.
    pub fn refusal(
        &mut self,
        c: &Connection,
        work_id: &str,
        provided_item: Option<&PyValue>,
    ) -> WResult<Option<&'static str>> {
        let member = match campaigns::member_campaign_ref(c, work_id) {
            Ok(value) => value,
            Err(error) if error.code == "internal-error" => {
                let members_missing = campaigns::table_missing(c, "work_campaign_members");
                let campaigns_missing = campaigns::table_missing(c, "work_campaigns");
                if members_missing || campaigns_missing {
                    if self.node.is_some() && !(members_missing && campaigns_missing) {
                        return Ok(Some("unreadable"));
                    }
                    None
                } else {
                    return Err(error);
                }
            }
            Err(error) => return Err(error),
        };
        let node = self.node.clone();
        if member.is_none() {
            let Some(node) = node else {
                return Ok(None);
            };
            let snapshot = match current(c, work_id) {
                Ok(value) => value,
                Err(error) => return classify_error(error),
            };
            let Some(state) = snapshot.get("state").and_then(py_text) else {
                return Ok(Some("unreadable"));
            };
            if state == "unowned" {
                return Ok(None);
            }
            let offered_to = snapshot.get("offered_to").and_then(py_text);
            if !matches!(state, "offered" | "handoff-pending") || offered_to != Some(node.as_str())
            {
                return Ok(Some("ownership-conflict"));
            }
            if let Err(error) = enrolled(c, &node) {
                return classify_error(error);
            }
            if let Err(error) = assert_event_capacity(c, work_id, "accept") {
                return classify_error(error);
            }
            return Ok(None);
        }
        let member = member.unwrap();
        if let Some(node) = node.as_deref() {
            if let Err(error) = enrolled(c, node) {
                return classify_error(error);
            }
        }
        let loaded;
        let item = match provided_item {
            Some(item) => item,
            None => {
                loaded = match get_item(c, work_id) {
                    Ok(value) => value,
                    Err(error) => return classify_error(error),
                };
                &loaded
            }
        };
        let snapshot = match current(c, work_id) {
            Ok(value) => value,
            Err(error) => return classify_error(error),
        };
        let grant = match member_admission(
            c,
            work_id,
            item,
            &snapshot,
            &member,
            node.as_deref(),
            &self.now,
        ) {
            Ok(grant) => grant,
            Err(error) => return classify_error(error),
        };
        if let Err(error) = assert_event_capacity(c, work_id, "take") {
            return classify_error(error);
        }
        if let Some(node) = node.as_deref() {
            let key = member.campaign_key.clone();
            if !self.full.contains_key(&key) {
                match at_capacity(c, &key, node, &self.now, grant.offer.per_node_concurrency) {
                    Ok(value) => {
                        self.full.insert(key.clone(), value);
                    }
                    Err(error) => return classify_error(error),
                }
            }
            if self.full.get(&key).copied().unwrap_or(false) {
                return Ok(Some("campaign-concurrency-limit"));
            }
        }
        Ok(None)
    }
}

fn at_capacity(
    c: &Connection,
    campaign_key: &str,
    node: &str,
    now: &str,
    cap: i64,
) -> WResult<bool> {
    let rows = query(
        c,
        "SELECT work_id FROM work_campaign_members WHERE campaign_key=?",
        &[sql_text(campaign_key)],
    )?;
    let mut active = 0i64;
    for row in rows {
        let identifier = py_str(&row[0]);
        let held = current(c, &identifier)?;
        let state = held.get("state").and_then(py_text).unwrap_or("");
        let owner = held.get("owner_node");
        if HELD_STATES.contains(&state)
            && matches!(owner, Some(PyValue::Str(value)) if value == node)
            && !expired(&held, now)
        {
            active += 1;
        }
    }
    Ok(active >= cap)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot(expires_at: &str) -> PyValue {
        py_object(vec![("expires_at", PyValue::s(expires_at))])
    }

    #[test]
    fn expired_follows_python_fromisoformat_and_timezone_rules() {
        let now = "2026-01-01T00:00:00+00:00";
        for expired_value in [
            "20250101T120000+0000",
            "2025-01-01T12+00",
            "2025-W01-3T12:00:00Z",
            "2025-01-01T12:00:00+00:00",
            "2025-01-01T12:00:00 Z",
            "2025-01-01T12 Z",
            "2025-01-01T12 +00:00",
            "20250101T120Z",
            "2025-01-01T120Z",
            "2025-01-01T12:34:56:123456+00:00",
            "2025-01-01T12:00:00.123456.789Z",
        ] {
            assert!(expired(&snapshot(expired_value), now), "{expired_value}");
        }
        for not_expired in [
            "20260102T000000+0000",
            "20260102T120Z",
            "2026-01-02T12:00:00 Z",
            "2026-01-02T12:34:56:123456+00:00",
            "20250101",
            "2025-01-01T12:00:00",
            "2025-01-01T12:34:56:123456",
            "2025-02-30T00:00:00+00:00",
            "2025-01-01T12:00:00.123456.789",
            "2025-01-01T12:00:00z",
            "",
        ] {
            assert!(!expired(&snapshot(not_expired), now), "{not_expired}");
        }
        assert!(!expired(&PyValue::Null, now));
    }

    #[test]
    fn checkpoint_authorize_matches_holder_hash_in_constant_time() {
        let digest = "a".repeat(64);
        let matching = py_object(vec![
            ("owner_node", PyValue::s("node-a")),
            ("holder_hash", PyValue::s(&digest)),
        ]);
        assert!(checkpoint_authorize(&matching, "node-a", false, &digest).is_ok());
        for wrong in [
            "b".repeat(64),
            "a".repeat(63),
            format!("{digest}a"),
            String::new(),
        ] {
            let snapshot = py_object(vec![
                ("owner_node", PyValue::s("node-a")),
                ("holder_hash", PyValue::s(&wrong)),
            ]);
            assert_eq!(
                checkpoint_authorize(&snapshot, "node-a", false, &digest)
                    .unwrap_err()
                    .code,
                "holder-mismatch"
            );
        }
        assert!(checkpoint_authorize(&matching, "node-a", true, &digest).is_err());
        assert!(checkpoint_authorize(&matching, "node-b", false, &digest).is_err());
    }

    #[test]
    fn ownership_review_after_follows_python_fromisoformat_forms() {
        let now = "2026-01-01T00:00:00+00:00";
        assert!(!review_after_future(&PyValue::s("20250101"), now));
        assert!(!review_after_future(&PyValue::s("2025-W01-3"), now));
        assert!(!review_after_future(&PyValue::s("2025-01-01T12"), now));
        assert!(!review_after_future(&PyValue::s("20250101T120000"), now));
        assert!(!review_after_future(
            &PyValue::s("2025-01-01T12:00:00 Z"),
            now
        ));
        assert!(!review_after_future(&PyValue::s("2025-01-01T120Z"), now));
        assert!(!review_after_future(
            &PyValue::s("2025-01-01T12:34:56:123456+02:30"),
            now
        ));
        assert!(!review_after_future(
            &PyValue::s("2025-01-01T12:00:00.123456.789Z"),
            now
        ));
        assert!(review_after_future(&PyValue::s("2026-W01-5"), now));
        assert!(review_after_future(&PyValue::s("2025-02-30"), now));
        assert!(review_after_future(
            &PyValue::s("2025-01-01T12:00:00z"),
            now
        ));
    }
}
