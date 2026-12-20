//! Native ownership actions matching `worklore_ownership.ownership_action`.

use super::campaigns::{self, CampaignMemberRef, Offer};
use super::ownership::{expired, review_after_future};
use super::scope;
use super::write::{
    RequestHeaders, assert_claimable, enrolled_tx, loaded_item, member_campaign_ref_tx, nonce_hash,
    ownership_current_tx, ownership_initial_full, parse_if_match, py_values_equal, query_rows,
    reject_nonce_echo,
};
use super::{
    WErr, compact_json, parse_datetime_with_tz, parse_stored, py_int, py_str, py_text, sha256_hex,
    utc_now,
};
use crate::policy::PyValue;
use crate::wire::iso_us;
use crate::writer::WriteTx;
use rusqlite::types::Value as Sql;
use subtle::ConstantTimeEq;

const ITEM_MAX_OWNERSHIP_EVENTS: i64 = 200;
const ITEM_MAX_OWNERSHIP_TOTAL: i64 = 201;
const OFFER_MAX_PRIOR_EVENTS: i64 = 197;
const OWNERSHIP_EVENT_MAX_BYTES: usize = 65536;
const ACTION_MAX: usize = 128;
const IDEMPOTENCY_KEY_MAX: usize = 128;
const NODE_ID_MAX: usize = 128;
const REPO_IDENTITY_MAX: usize = 255;
const SCOPE_MAX_ITEMS: usize = 32;
const SCOPE_PATH_MAX: usize = 256;
const EXCLUSIONS_MAX_ITEMS: usize = 32;
const EXCLUSION_MAX: usize = 256;
const REFERENCE_MAX: usize = 128;
const BUDGET_CAP_MAX: i64 = 100000;
const RESUME_CONDITION_MAX: usize = 512;
const EVIDENCE_MAX_ITEMS: usize = 20;
const SOURCE_REVISION_LENGTH: usize = 40;
const COUNTER_MAX: i64 = 9_999_999_999;
const ATTEMPT_LIMIT: i64 = 2;
const TERMINAL_STATUSES: [&str; 3] = ["completed", "canceled", "archived"];
const NEXT_ACTION_KINDS: [&str; 6] = [
    "implement",
    "verify",
    "await-review",
    "await-checks",
    "await-merge",
    "blocked",
];
const EVIDENCE_KINDS: [&str; 4] = ["receipt", "github-pr", "github-check-run", "worklore-event"];

const ACTION_OFFER: &str = "offer";
const ACTION_WITHDRAW: &str = "withdraw";
const ACTION_ACCEPT: &str = "accept";
const ACTION_TAKE: &str = "take";
const ACTION_CHECKPOINT: &str = "checkpoint";
const ACTION_REPORT: &str = "report";
const ACTION_HANDOFF: &str = "handoff";
const ACTION_RELEASE: &str = "release";
const ACTION_RECOVER: &str = "recover";

fn invalid(message: impl Into<String>) -> WErr {
    WErr::field_bound(&message.into())
}

fn invalid_code(message: impl Into<String>, code: &'static str) -> WErr {
    WErr::new(code, message)
}

fn action_fields(action: &str) -> Option<&'static [&'static str]> {
    Some(match action {
        ACTION_OFFER => &[
            "action",
            "target_node",
            "exclusions",
            "authorization_ref",
            "attempt_budget",
        ],
        ACTION_WITHDRAW => &["action"],
        ACTION_ACCEPT => &["action", "generation"],
        ACTION_TAKE => &["action", "generation"],
        ACTION_CHECKPOINT => &[
            "action",
            "generation",
            "repo_identity",
            "write_scope",
            "source_revision",
            "next_action",
            "evidence_refs",
        ],
        ACTION_REPORT => &["action", "generation", "report"],
        ACTION_HANDOFF => &["action", "generation", "target_node"],
        ACTION_RELEASE => &["action", "generation"],
        ACTION_RECOVER => &["action", "generation", "holder_quiesced", "evidence_ref"],
        _ => return None,
    })
}

fn event_type(action: &str) -> Option<&'static str> {
    Some(match action {
        ACTION_OFFER => "ownership-offered",
        ACTION_WITHDRAW => "ownership-offer-withdrawn",
        ACTION_ACCEPT => "ownership-accepted",
        ACTION_TAKE => "ownership-taken",
        ACTION_CHECKPOINT => "ownership-checkpoint",
        ACTION_REPORT => "ownership-reported",
        ACTION_HANDOFF => "ownership-handoff-offered",
        ACTION_RELEASE => "ownership-released",
        ACTION_RECOVER => "ownership-recovered",
        _ => return None,
    })
}

/// `worklore_ownership._text` with an explicit minimum length.
fn ownership_text(
    value: &PyValue,
    field: &str,
    maximum: usize,
    minimum: usize,
) -> Result<String, WErr> {
    let text = campaigns::safe_text_value(value, field, maximum, minimum)?;
    if super::query::contains_absolute_path(&text) {
        return Err(WErr::new(
            "private-data",
            "ownership metadata must not contain absolute paths",
        ));
    }
    if text.contains('\u{2028}') || text.contains('\u{2029}') {
        return Err(invalid("ownership text must be a single line"));
    }
    if minimum > 0 && crate::wire::py_trim(&text).is_empty() {
        return Err(invalid("ownership text must not be blank"));
    }
    Ok(text)
}

fn ownership_integer(value: &PyValue, minimum: i64, maximum: i64) -> Result<i64, WErr> {
    let parsed = match value {
        PyValue::Int(v) => *v,
        PyValue::UInt(v) => {
            i64::try_from(*v).map_err(|_| invalid("ownership integer is out of bounds"))?
        }
        PyValue::BigInt(v) => v
            .parse::<i64>()
            .map_err(|_| invalid("ownership integer is out of bounds"))?,
        PyValue::Bool(_)
        | PyValue::Float(_)
        | PyValue::Str(_)
        | PyValue::Null
        | PyValue::Array(_)
        | PyValue::Object(_) => return Err(invalid("ownership integer is out of bounds")),
    };
    if parsed < minimum || parsed > maximum {
        return Err(invalid("ownership integer is out of bounds"));
    }
    Ok(parsed)
}

fn ownership_object(raw: &PyValue, allowed: &[&str]) -> Result<Vec<(String, PyValue)>, WErr> {
    let Some(entries) = raw.as_object() else {
        return Err(invalid("ownership field must be an object"));
    };
    if entries
        .iter()
        .any(|(key, _)| !allowed.contains(&key.as_str()))
    {
        return Err(invalid_code("unknown ownership field", "unknown-field"));
    }
    if entries.len() != allowed.len() {
        return Err(invalid("required ownership field is missing"));
    }
    Ok(entries.to_vec())
}

fn ownership_array(value: &PyValue, maximum: usize) -> Result<&[PyValue], WErr> {
    let PyValue::Array(items) = value else {
        return Err(invalid("ownership array is out of bounds"));
    };
    if items.len() > maximum {
        return Err(invalid("ownership array is out of bounds"));
    }
    Ok(items)
}

fn ownership_reference(value: &PyValue) -> Result<String, WErr> {
    let text = ownership_text(value, "reference", REFERENCE_MAX, 1)?;
    let valid = !text.is_empty()
        && text.len() <= REFERENCE_MAX
        && text
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'));
    if !valid {
        return Err(invalid("ownership reference is invalid"));
    }
    Ok(text)
}

fn ownership_node(value: &PyValue) -> Result<String, WErr> {
    let text = ownership_text(value, "node", NODE_ID_MAX, 1)?;
    let bytes = text.as_bytes();
    if text == "admin"
        || text == "unknown"
        || bytes.is_empty()
        || bytes.len() > NODE_ID_MAX
        || !bytes[0].is_ascii_alphanumeric()
        || !bytes
            .iter()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return Err(invalid("ownership node is invalid"));
    }
    Ok(text)
}

fn ownership_path(value: &PyValue, field: &str, maximum: usize) -> Result<String, WErr> {
    let text = ownership_text(value, field, maximum, 1)?;
    if text
        .chars()
        .any(|ch| matches!(ch, '\\' | ':' | '*' | '?' | '[' | ']'))
        || text.split('/').any(|part| matches!(part, "" | "." | ".."))
    {
        return Err(invalid("ownership path must be canonical and relative"));
    }
    Ok(text)
}

fn source_revision(value: &PyValue) -> Result<String, WErr> {
    let text = ownership_text(value, "source_revision", SOURCE_REVISION_LENGTH, 1)?;
    if text.len() != SOURCE_REVISION_LENGTH
        || !text
            .bytes()
            .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte))
    {
        return Err(invalid(
            "source_revision must be a lowercase 40-character hex revision",
        ));
    }
    Ok(text)
}

fn repo_identity_pattern(text: &str) -> bool {
    let mut parts = text.split('/');
    let Some(first) = parts.next() else {
        return false;
    };
    if first.is_empty()
        || !first
            .bytes()
            .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    {
        return false;
    }
    parts.all(|part| {
        !part.is_empty()
            && part
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || matches!(byte, b'.' | b'_' | b'-'))
    })
}

fn get<'a>(fields: &'a [(String, PyValue)], key: &str) -> Option<&'a PyValue> {
    fields
        .iter()
        .find(|(name, _)| name == key)
        .map(|(_, value)| value)
}

fn set(fields: &mut Vec<(String, PyValue)>, key: &str, value: PyValue) {
    if let Some((_, existing)) = fields.iter_mut().find(|(name, _)| name == key) {
        *existing = value;
    } else {
        fields.push((key.to_string(), value));
    }
}

fn parse_ownership(raw: &PyValue) -> Result<PyValue, WErr> {
    let Some(raw_entries) = raw.as_object() else {
        return Err(invalid("ownership body must be an object"));
    };
    let action = ownership_text(
        raw_entries
            .iter()
            .find(|(name, _)| name == "action")
            .map_or(&PyValue::Null, |(_, value)| value),
        "action",
        ACTION_MAX,
        1,
    )?;
    let Some(allowed) = action_fields(&action) else {
        return Err(invalid("ownership action is invalid"));
    };
    let mut body = ownership_object(raw, allowed)?;
    if get(&body, "generation").is_some() {
        let parsed = ownership_integer(get(&body, "generation").unwrap(), 0, COUNTER_MAX)?;
        set(&mut body, "generation", PyValue::Int(parsed));
    }
    if get(&body, "target_node").is_some() {
        let node = ownership_node(get(&body, "target_node").unwrap())?;
        set(&mut body, "target_node", PyValue::Str(node));
    }
    if action == ACTION_OFFER {
        let exclusions: Vec<PyValue> =
            ownership_array(get(&body, "exclusions").unwrap(), EXCLUSIONS_MAX_ITEMS)?
                .iter()
                .map(|value| {
                    ownership_text(value, "exclusions", EXCLUSION_MAX, 1).map(PyValue::Str)
                })
                .collect::<Result<_, _>>()?;
        set(&mut body, "exclusions", PyValue::Array(exclusions));
        let authorization_ref = ownership_reference(get(&body, "authorization_ref").unwrap())?;
        set(
            &mut body,
            "authorization_ref",
            PyValue::Str(authorization_ref),
        );
        let budget = ownership_object(
            get(&body, "attempt_budget").unwrap(),
            &["cap", "source_ref"],
        )?;
        let cap = ownership_integer(get(&budget, "cap").unwrap(), 1, BUDGET_CAP_MAX)?;
        let source_ref = ownership_reference(get(&budget, "source_ref").unwrap())?;
        set(
            &mut body,
            "attempt_budget",
            PyValue::Object(vec![
                ("cap".into(), PyValue::Int(cap)),
                ("source_ref".into(), PyValue::Str(source_ref)),
            ]),
        );
    }
    if action == ACTION_RECOVER {
        if !matches!(get(&body, "holder_quiesced"), Some(PyValue::Bool(true))) {
            return Err(invalid(
                "recovery requires explicit holder quiescence acknowledgement",
            ));
        }
        let evidence_ref = ownership_reference(get(&body, "evidence_ref").unwrap())?;
        set(&mut body, "evidence_ref", PyValue::Str(evidence_ref));
    }
    if action == ACTION_REPORT {
        let report = super::report::validate_ownership_report(get(&body, "report").unwrap())
            .map_err(|_| invalid("invalid bounded ownership report"))?;
        set(&mut body, "report", report);
    }
    if action == ACTION_CHECKPOINT {
        let repo = ownership_path(
            get(&body, "repo_identity").unwrap(),
            "repo_identity",
            REPO_IDENTITY_MAX,
        )?;
        if !repo_identity_pattern(&repo) {
            return Err(invalid(
                "repository identity must be a canonical relative identifier",
            ));
        }
        set(&mut body, "repo_identity", PyValue::Str(repo));
        let mut scopes = Vec::new();
        for value in ownership_array(get(&body, "write_scope").unwrap(), SCOPE_MAX_ITEMS)? {
            let path = ownership_path(value, "write_scope", SCOPE_PATH_MAX)?;
            scopes.push(path);
        }
        let distinct: std::collections::HashSet<&str> = scopes.iter().map(String::as_str).collect();
        if distinct.len() != scopes.len() {
            return Err(invalid("write_scope must contain distinct paths"));
        }
        set(
            &mut body,
            "write_scope",
            PyValue::Array(scopes.into_iter().map(PyValue::Str).collect()),
        );
        let revision = source_revision(get(&body, "source_revision").unwrap())?;
        set(&mut body, "source_revision", PyValue::Str(revision));
        let next = ownership_object(
            get(&body, "next_action").unwrap(),
            &["kind", "resume_condition"],
        )?;
        let kind = ownership_text(
            get(&next, "kind").unwrap(),
            "next_action.kind",
            ACTION_MAX,
            1,
        )?;
        if !NEXT_ACTION_KINDS.contains(&kind.as_str()) {
            return Err(invalid("next_action kind is invalid"));
        }
        let condition = ownership_text(
            get(&next, "resume_condition").unwrap(),
            "resume_condition",
            RESUME_CONDITION_MAX,
            0,
        )?;
        set(
            &mut body,
            "next_action",
            PyValue::Object(vec![
                ("kind".into(), PyValue::Str(kind)),
                ("resume_condition".into(), PyValue::Str(condition)),
            ]),
        );
        let mut evidence = Vec::new();
        for value in ownership_array(get(&body, "evidence_refs").unwrap(), EVIDENCE_MAX_ITEMS)? {
            let record = ownership_object(value, &["kind", "ref", "source_revision"])?;
            let kind = ownership_text(
                get(&record, "kind").unwrap(),
                "evidence.kind",
                ACTION_MAX,
                1,
            )?;
            if !EVIDENCE_KINDS.contains(&kind.as_str()) {
                return Err(invalid("evidence kind is invalid"));
            }
            let reference = ownership_reference(get(&record, "ref").unwrap())?;
            let rev = source_revision(get(&record, "source_revision").unwrap())?;
            evidence.push(PyValue::Object(vec![
                ("kind".into(), PyValue::Str(kind)),
                ("ref".into(), PyValue::Str(reference)),
                ("source_revision".into(), PyValue::Str(rev)),
            ]));
        }
        set(&mut body, "evidence_refs", PyValue::Array(evidence));
    }
    Ok(PyValue::Object(body))
}

fn constant_time_eq(left: &str, right: &str) -> bool {
    bool::from(left.as_bytes().ct_eq(right.as_bytes()))
}

fn authorize(
    action: &str,
    authority: &PyValue,
    actor_id: &str,
    is_admin: bool,
    is_operator: bool,
    generation: Option<i64>,
    digest: Option<&str>,
) -> Result<(), WErr> {
    if matches!(action, ACTION_OFFER | ACTION_WITHDRAW | ACTION_RECOVER) {
        if !(is_admin || is_operator) {
            return Err(WErr::forbidden("operator token required", "forbidden"));
        }
        if action == ACTION_RECOVER && generation != authority.get("generation").and_then(py_int) {
            return Err(WErr::new(
                "stale-generation",
                "ownership generation does not match",
            ));
        }
        return Ok(());
    }
    if is_admin {
        return Err(WErr::forbidden(
            "node holder authority required",
            "holder-mismatch",
        ));
    }
    if generation != authority.get("generation").and_then(py_int) {
        return Err(WErr::new(
            "stale-generation",
            "ownership generation does not match",
        ));
    }
    if action == ACTION_TAKE {
        return Ok(());
    }
    let expected_field = if action == ACTION_ACCEPT {
        "offered_to"
    } else {
        "owner_node"
    };
    let matches_node =
        matches!(authority.get(expected_field), Some(PyValue::Str(node)) if node == actor_id);
    if !matches_node {
        return Err(WErr::forbidden(
            "ownership holder does not match",
            "holder-mismatch",
        ));
    }
    if action != ACTION_ACCEPT {
        let stored_hash = match authority.get("holder_hash") {
            Some(value) if value.truthy() => py_str(value),
            _ => String::new(),
        };
        if !constant_time_eq(&stored_hash, digest.unwrap_or("")) {
            return Err(WErr::forbidden(
                "ownership holder does not match",
                "holder-mismatch",
            ));
        }
    }
    Ok(())
}

fn external_history(tx: &dyn WriteTx, work_id: &str) -> Result<bool, WErr> {
    scope::external_history_exists(tx, work_id)
}

fn assert_event_capacity(tx: &dyn WriteTx, work_id: &str, action: &str) -> Result<(), WErr> {
    const EVENTS: [&str; 9] = [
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
    let mut params = vec![Sql::Text(work_id.to_string())];
    for name in EVENTS {
        params.push(Sql::Text(name.to_string()));
    }
    let rows = query_rows(
        tx,
        "SELECT COUNT(*) FROM work_events WHERE work_id=? AND event_type IN (?,?,?,?,?,?,?,?,?)",
        &params,
    )
    .map_err(WErr::from)?;
    let count = rows
        .first()
        .and_then(|row| row.first())
        .and_then(py_int)
        .unwrap_or(0);
    let maximum = if matches!(action, ACTION_OFFER | ACTION_HANDOFF | ACTION_TAKE) {
        OFFER_MAX_PRIOR_EVENTS
    } else if matches!(action, ACTION_RELEASE | ACTION_WITHDRAW | ACTION_RECOVER) {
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

fn is_terminal(item: &PyValue) -> bool {
    item.get("status")
        .and_then(py_text)
        .is_some_and(|status| TERMINAL_STATUSES.contains(&status))
}

struct OfferGrant {
    event_id: PyValue,
    actor_id: PyValue,
    actor_type: PyValue,
    offer: Offer,
}

fn campaign_offer_tx(tx: &dyn WriteTx, work_id: &str) -> Result<Option<OfferGrant>, WErr> {
    let rows = query_rows(
        tx,
        "SELECT event_id, actor_id, actor_type, detail_json FROM work_events WHERE work_id=? AND event_type='campaign-offered' ORDER BY seq DESC LIMIT 1",
        &[Sql::Text(work_id.to_string())],
    )
    .map_err(WErr::from)?;
    let Some(row) = rows.first() else {
        return Ok(None);
    };
    let stored_invalid = || WErr::field_bound("stored campaign offer is invalid");
    let detail = parse_stored(&py_str(&row[3])).map_err(|_| stored_invalid())?;
    if !matches!(detail, PyValue::Object(_)) {
        return Err(stored_invalid());
    }
    let offer_value = detail.get("offer").cloned().unwrap_or(PyValue::Null);
    let offer = campaigns::parse_offer(&offer_value).map_err(|_| stored_invalid())?;
    Ok(Some(OfferGrant {
        event_id: row[0].clone(),
        actor_id: row[1].clone(),
        actor_type: row[2].clone(),
        offer,
    }))
}

fn eligible_campaign_tx(tx: &dyn WriteTx, member: &CampaignMemberRef) -> Result<OfferGrant, WErr> {
    let campaign = loaded_item(tx, &member.campaign_work_id).map_err(write_error)?;
    let status = campaign.get("status").and_then(py_text).unwrap_or("");
    let blocker = campaign.get("blocker").is_some_and(PyValue::truthy);
    if TERMINAL_STATUSES.contains(&status) || matches!(status, "blocked" | "deferred") || blocker {
        return Err(WErr::new(
            "campaign-ineligible",
            "campaign is not eligible for assignment",
        ));
    }
    let Some(grant) = campaign_offer_tx(tx, &member.campaign_work_id)? else {
        return Err(WErr::forbidden(
            "campaign has no authorization offer",
            "campaign-not-authorized",
        ));
    };
    Ok(grant)
}

fn write_error(error: super::write::WriteErr) -> WErr {
    match error {
        super::write::WriteErr::Domain(error) => error,
        super::write::WriteErr::Sql(error) => WErr::from(error),
        super::write::WriteErr::Schema => WErr::new("internal-error", "internal error"),
    }
}

fn member_admission_tx(
    tx: &dyn WriteTx,
    work_id: &str,
    item: &PyValue,
    current: &PyValue,
    member: &CampaignMemberRef,
    node: Option<&str>,
    now: &str,
) -> Result<OfferGrant, WErr> {
    let grant = eligible_campaign_tx(tx, member)?;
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
    let state = current.get("state").and_then(py_text).unwrap_or("");
    let same_offer = current
        .get("campaign_offer_event")
        .is_some_and(|value| py_values_equal(value, &grant.event_id));
    let expired_current = expired(current, now);
    let reclaim = matches!(state, "owned" | "handoff-pending") && same_offer && expired_current;
    let allowed_statuses: &[&str] = if reclaim {
        &["captured", "ready", "claimed", "running"]
    } else {
        &["captured", "ready"]
    };
    let status = item.get("status").and_then(py_text).unwrap_or("");
    let attempts = item.get("attempt_count").and_then(py_int).unwrap_or(0);
    if !allowed_statuses.contains(&status)
        || item.get("blocker").is_some_and(PyValue::truthy)
        || review_after_future(item.get("review_after").unwrap_or(&PyValue::Null), now)
        || attempts >= ATTEMPT_LIMIT.min(offer.attempt_budget_cap)
    {
        return Err(WErr::new(
            "campaign-ineligible",
            "member is not eligible for assignment",
        ));
    }
    let spec = loaded_item(tx, &member.campaign_work_id).map_err(write_error)?;
    let spec_description = spec.get("description").cloned().unwrap_or(PyValue::Null);
    let spec_acceptance = spec
        .get("acceptance")
        .cloned()
        .unwrap_or_else(|| PyValue::Array(Vec::new()));
    let spec_fp = campaigns::spec_fingerprint(&spec_description, &spec_acceptance);
    let rows = query_rows(
        tx,
        "SELECT override, spec_fingerprint FROM work_campaign_members WHERE work_id=?",
        &[Sql::Text(work_id.to_string())],
    )
    .map_err(WErr::from)?;
    let Some(row) = rows.first() else {
        return Err(WErr::new("internal-error", "internal error"));
    };
    let override_text = py_str(&row[0]);
    let stored = py_str(&row[1]);
    let expected = campaigns::member_fingerprint(&spec_fp, &override_text);
    let description_matches =
        matches!(item.get("description"), Some(PyValue::Str(value)) if *value == override_text);
    let acceptance_matches = item
        .get("acceptance")
        .is_some_and(|value| py_values_equal(value, &spec_acceptance));
    if stored != expected || !description_matches || !acceptance_matches {
        return Err(WErr::new(
            "campaign-ineligible",
            "member specification has drifted",
        ));
    }
    if state != "unowned" && !expired_current {
        return Err(WErr::new(
            "ownership-conflict",
            "member ownership is already reserved",
        ));
    }
    Ok(grant)
}

fn at_capacity(
    tx: &dyn WriteTx,
    campaign_key: &str,
    node: &str,
    now: &str,
    cap: i64,
) -> Result<bool, WErr> {
    let rows = query_rows(
        tx,
        "SELECT work_id FROM work_campaign_members WHERE campaign_key=?",
        &[Sql::Text(campaign_key.to_string())],
    )
    .map_err(WErr::from)?;
    let mut active = 0i64;
    for row in rows {
        let identifier = py_str(&row[0]);
        let held = ownership_current_tx(tx, &identifier).map_err(write_error)?;
        let state = held.get("state").and_then(py_text).unwrap_or("");
        let owner = held.get("owner_node");
        if matches!(state, "owned" | "handoff-pending")
            && matches!(owner, Some(PyValue::Str(value)) if value == node)
            && !expired(&held, now)
        {
            active += 1;
        }
    }
    Ok(active >= cap)
}

fn take_authority(
    tx: &dyn WriteTx,
    work_id: &str,
    item: &PyValue,
    current: &PyValue,
    node: &str,
    now: &str,
) -> Result<Vec<(String, PyValue)>, WErr> {
    let Some(member) = member_campaign_ref_tx(tx, work_id).map_err(write_error)? else {
        return Err(WErr::forbidden(
            "take requires campaign membership",
            "campaign-not-authorized",
        ));
    };
    let grant = member_admission_tx(tx, work_id, item, current, &member, Some(node), now)?;
    let offer = &grant.offer;
    if at_capacity(
        tx,
        &member.campaign_key,
        node,
        now,
        offer.per_node_concurrency,
    )? {
        return Err(WErr::new(
            "campaign-concurrency-limit",
            "campaign per-node concurrency limit reached",
        ));
    }
    let Some((micros, has_tz)) = parse_datetime_with_tz(now) else {
        return Err(WErr::new("internal-error", "internal error"));
    };
    if !has_tz {
        return Err(WErr::new("internal-error", "internal error"));
    }
    let expires_at = micros
        .checked_add(offer.lease_seconds * 1_000_000)
        .map(iso_us)
        .unwrap_or_default();
    Ok(vec![
        (
            "granted_by".into(),
            PyValue::Object(vec![
                ("actor_id".into(), grant.actor_id.clone()),
                ("actor_type".into(), grant.actor_type.clone()),
            ]),
        ),
        (
            "authorization_ref".into(),
            PyValue::Str(offer.authorization_ref.clone()),
        ),
        (
            "attempt_budget".into(),
            PyValue::Object(vec![
                ("cap".into(), PyValue::Int(offer.attempt_budget_cap)),
                (
                    "source_ref".into(),
                    PyValue::Str(offer.attempt_budget_source_ref.clone()),
                ),
            ]),
        ),
        (
            "exclusions".into(),
            PyValue::Array(
                offer
                    .exclusions
                    .iter()
                    .map(|value| PyValue::Str(value.clone()))
                    .collect(),
            ),
        ),
        (
            "campaign_key".into(),
            PyValue::Str(member.campaign_key.clone()),
        ),
        ("campaign_repo".into(), PyValue::Str(member.repo.clone())),
        ("campaign_offer_event".into(), grant.event_id.clone()),
        ("expires_at".into(), PyValue::Str(expires_at)),
    ])
}

fn validate_report_history(
    tx: &dyn WriteTx,
    work_id: &str,
    incoming: &PyValue,
    reporter_node: &str,
) -> Result<(), WErr> {
    let rows = query_rows(
        tx,
        "SELECT detail_json FROM work_events WHERE work_id=? AND event_type='ownership-reported' AND node_id=? ORDER BY seq DESC LIMIT ?",
        &[
            Sql::Text(work_id.to_string()),
            Sql::Text(reporter_node.to_string()),
            Sql::Integer(ITEM_MAX_OWNERSHIP_TOTAL),
        ],
    )
    .map_err(WErr::from)?;
    for row in rows {
        let detail = parse_stored(&py_str(&row[0]))
            .map_err(|_| WErr::field_bound("request field is out of bounds"))?;
        let Some(prior) = detail
            .get("ownership")
            .and_then(|value| value.get("last_report"))
        else {
            continue;
        };
        if prior.get("session_id") != incoming.get("session_id") {
            continue;
        }
        let linkage = [
            "version",
            "provider",
            "agent_label",
            "parent_session_id",
            "repo_identity",
            "source",
            "source_scope",
            "coverage",
        ];
        let incoming_sequence = incoming.get("sequence").and_then(py_int).unwrap_or(0);
        let prior_sequence = prior.get("sequence").and_then(py_int).unwrap_or(0);
        let incoming_observed = incoming.get("observed_at").and_then(py_text).unwrap_or("");
        let prior_observed = prior.get("observed_at").and_then(py_text).unwrap_or("");
        let linked_differs = linkage.iter().any(|field| {
            !py_values_equal(
                prior.get(field).unwrap_or(&PyValue::Null),
                incoming.get(field).unwrap_or(&PyValue::Null),
            )
        });
        if incoming_sequence <= prior_sequence
            || incoming_observed < prior_observed
            || linked_differs
        {
            return Err(WErr::new(
                "ownership-conflict",
                "report observation conflicts; ownership unchanged",
            ));
        }
        return Ok(());
    }
    Ok(())
}

fn transition(
    snapshot: &PyValue,
    body: &[(String, PyValue)],
    actor_id: &str,
    actor_type: &str,
    digest: Option<&str>,
) -> Result<Vec<(String, PyValue)>, WErr> {
    let action = get(body, "action").and_then(py_text).unwrap_or("");
    let allowed: &[&str] = match action {
        ACTION_OFFER => &["unowned"],
        ACTION_WITHDRAW => &["offered"],
        ACTION_ACCEPT => &["offered", "handoff-pending"],
        ACTION_CHECKPOINT => &["owned"],
        ACTION_REPORT => &["owned"],
        ACTION_HANDOFF => &["owned"],
        ACTION_RELEASE => &["owned", "handoff-pending"],
        ACTION_RECOVER => &["owned", "handoff-pending"],
        _ => &[],
    };
    let state = snapshot.get("state").and_then(py_text).unwrap_or("");
    if !allowed.contains(&state) {
        return Err(WErr::new(
            "ownership-conflict",
            "ownership state does not permit action",
        ));
    }
    let mut result: Vec<(String, PyValue)> = snapshot
        .as_object()
        .map(|fields| fields.to_vec())
        .unwrap_or_default();
    match action {
        ACTION_OFFER => {
            set(&mut result, "state", PyValue::s("offered"));
            set(
                &mut result,
                "offered_to",
                get(body, "target_node").cloned().unwrap_or(PyValue::Null),
            );
            set(
                &mut result,
                "granted_by",
                PyValue::Object(vec![
                    ("actor_id".into(), PyValue::Str(actor_id.to_string())),
                    ("actor_type".into(), PyValue::Str(actor_type.to_string())),
                ]),
            );
            set(
                &mut result,
                "exclusions",
                get(body, "exclusions").cloned().unwrap_or(PyValue::Null),
            );
            set(
                &mut result,
                "authorization_ref",
                get(body, "authorization_ref")
                    .cloned()
                    .unwrap_or(PyValue::Null),
            );
            set(
                &mut result,
                "attempt_budget",
                get(body, "attempt_budget")
                    .cloned()
                    .unwrap_or(PyValue::Null),
            );
        }
        ACTION_ACCEPT => {
            set(&mut result, "state", PyValue::s("owned"));
            set(
                &mut result,
                "owner_node",
                PyValue::Str(actor_id.to_string()),
            );
            set(&mut result, "offered_to", PyValue::Null);
            set(
                &mut result,
                "holder_hash",
                digest.map_or(PyValue::Null, PyValue::s),
            );
            let generation = snapshot.get("generation").and_then(py_int).unwrap_or(0) + 1;
            set(&mut result, "generation", PyValue::Int(generation));
        }
        ACTION_HANDOFF => {
            set(&mut result, "state", PyValue::s("handoff-pending"));
            set(
                &mut result,
                "offered_to",
                get(body, "target_node").cloned().unwrap_or(PyValue::Null),
            );
        }
        ACTION_REPORT => {
            let incoming = get(body, "report").cloned().unwrap_or(PyValue::Null);
            let mut report = match incoming {
                PyValue::Object(fields) => fields,
                other => vec![("value".into(), other)],
            };
            set(
                &mut report,
                "reporter_node",
                PyValue::Str(actor_id.to_string()),
            );
            set(&mut result, "last_report", PyValue::Object(report));
        }
        ACTION_CHECKPOINT => {
            for (key, value) in body {
                if key != "action" && key != "generation" {
                    set(&mut result, key, value.clone());
                }
            }
            set(&mut result, "conflict_check", PyValue::s("path-admission"));
        }
        _ => {
            result = match ownership_initial_full() {
                PyValue::Object(fields) => fields,
                _ => Vec::new(),
            };
            let generation = snapshot.get("generation").and_then(py_int).unwrap_or(0)
                + i64::from(action == ACTION_RECOVER);
            set(&mut result, "generation", PyValue::Int(generation));
        }
    }
    let revision = snapshot.get("revision").and_then(py_int).unwrap_or(0) + 1;
    set(&mut result, "revision", PyValue::Int(revision));
    Ok(result)
}

fn strip_holder_hash(value: PyValue) -> PyValue {
    match value {
        PyValue::Object(fields) => PyValue::Object(
            fields
                .into_iter()
                .filter(|(key, _)| key != "holder_hash")
                .collect(),
        ),
        other => other,
    }
}

#[allow(clippy::too_many_arguments)]
pub(super) fn ownership_action(
    tx: &dyn WriteTx,
    work_id: &str,
    raw: &PyValue,
    headers: &RequestHeaders,
    actor_id_arg: &str,
    is_admin: bool,
    is_operator: bool,
    clock: Option<&str>,
) -> super::write::TResult<(u16, PyValue)> {
    let as_domain = |error: WErr| super::write::WriteErr::Domain(error);
    let expected_revision = parse_if_match(headers.if_match.as_deref())?;
    let holder_nonce = headers.holder.as_deref();
    let supplied_digest = match holder_nonce {
        Some(nonce) => Some(nonce_hash(nonce)?),
        None => None,
    };
    let key_value = headers
        .idempotency_key
        .as_deref()
        .filter(|value| !value.is_empty())
        .map(PyValue::s);
    if let Some(nonce) = holder_nonce {
        reject_nonce_echo(raw, key_value.as_ref(), nonce)?;
    }
    let expected_revision =
        ownership_integer(&PyValue::Int(expected_revision), 0, COUNTER_MAX).map_err(as_domain)?;
    let Some(key_value) = key_value else {
        return Err(as_domain(invalid_code(
            "Idempotency-Key is required",
            "idempotency-key-required",
        )));
    };
    let key =
        ownership_text(&key_value, "idempotency_key", IDEMPOTENCY_KEY_MAX, 1).map_err(as_domain)?;
    let body_value = parse_ownership(raw).map_err(as_domain)?;
    let body = body_value
        .as_object()
        .map(|entries| entries.to_vec())
        .unwrap_or_default();
    let action = get(&body, "action")
        .and_then(py_text)
        .unwrap_or("")
        .to_string();
    let digest: Option<String> = if matches!(action.as_str(), "offer" | "withdraw" | "recover") {
        None
    } else if let Some(digest) = supplied_digest {
        Some(digest)
    } else {
        Some(nonce_hash("")?)
    };
    let actor_id = if is_admin {
        "admin".to_string()
    } else {
        ownership_node(&PyValue::s(actor_id_arg)).map_err(as_domain)?
    };
    let actor_type_local = if is_admin { "admin" } else { "node" };
    let event_id = format!(
        "own-{}",
        &sha256_hex(&format!("{actor_type_local}\0{actor_id}\0{key}"))[..32]
    );
    let fingerprint_payload = crate::worklore::py_object(vec![
        ("body", body_value.clone()),
        ("expected_revision", PyValue::Int(expected_revision)),
        (
            "holder_hash",
            digest
                .as_ref()
                .map_or(PyValue::Null, |value| PyValue::s(value)),
        ),
    ]);
    let fingerprint = sha256_hex(&compact_json(&fingerprint_payload, true, true));

    let result: Result<PyValue, WErr> = (|| {
        loaded_item(tx, work_id).map_err(write_error)?;
        if !is_admin {
            enrolled_tx(tx, &actor_id).map_err(write_error)?;
        }
        if matches!(action.as_str(), "offer" | "withdraw" | "recover") && !(is_admin || is_operator)
        {
            return Err(WErr::forbidden("operator token required", "forbidden"));
        }
        if action == ACTION_TAKE && is_admin {
            return Err(WErr::forbidden(
                "node holder authority required",
                "holder-mismatch",
            ));
        }
        let member = member_campaign_ref_tx(tx, work_id).map_err(write_error)?;
        if action == ACTION_RECOVER && member.is_none() {
            return Err(WErr::forbidden(
                "recovery requires campaign membership",
                "campaign-not-authorized",
            ));
        }
        if member.is_some() && matches!(action.as_str(), "offer" | "accept" | "handoff") {
            return Err(WErr::forbidden(
                "campaign members require policy-bounded take",
                "campaign-not-authorized",
            ));
        }
        if external_history(tx, work_id)? {
            return Err(WErr::new(
                "ownership-conflict",
                "unsupported external ownership version; ownership unchanged",
            ));
        }
        let replay = query_rows(
            tx,
            "SELECT actor_type, actor_id, detail_json FROM work_events WHERE work_id=? AND event_id=?",
            &[
                Sql::Text(work_id.to_string()),
                Sql::Text(event_id.clone()),
            ],
        )
        .map_err(WErr::from)?;
        if let Some(row) = replay.first() {
            let detail = parse_stored(&py_str(&row[2]))
                .map_err(|_| WErr::field_bound("request field is out of bounds"))?;
            let recorded_action = detail.get("action").and_then(py_text);
            if py_text(&row[1]) != Some(actor_id.as_str())
                || py_text(&row[0]) != Some(actor_type_local)
                || recorded_action != Some(action.as_str())
            {
                return Err(WErr::new(
                    "idempotency-conflict",
                    "idempotency key conflicts with recorded action",
                ));
            }
            let authority = detail
                .get("authority")
                .ok_or_else(|| WErr::new("internal-error", "internal error"))?;
            authorize(
                &action,
                authority,
                &actor_id,
                is_admin,
                is_operator,
                get(&body, "generation").and_then(py_int),
                digest.as_deref(),
            )?;
            if action == ACTION_ACCEPT {
                let stored = detail
                    .get("ownership")
                    .and_then(|value| value.get("holder_hash"))
                    .and_then(py_text)
                    .unwrap_or("");
                if !constant_time_eq(stored, digest.as_deref().unwrap_or("")) {
                    return Err(WErr::forbidden(
                        "ownership holder does not match",
                        "holder-mismatch",
                    ));
                }
            }
            let stored_fingerprint = detail.get("fingerprint").and_then(py_text).unwrap_or("");
            if !constant_time_eq(stored_fingerprint, &fingerprint) {
                return Err(WErr::new(
                    "idempotency-conflict",
                    "idempotency key conflicts with recorded request",
                ));
            }
            let ownership = detail
                .get("ownership")
                .cloned()
                .ok_or_else(|| WErr::new("internal-error", "internal error"))?;
            return Ok(strip_holder_hash(ownership));
        }
        if action == ACTION_TAKE {
            let reused = query_rows(
                tx,
                "SELECT 1 FROM work_events WHERE event_id=? AND work_id!=? LIMIT 1",
                &[Sql::Text(event_id.clone()), Sql::Text(work_id.to_string())],
            )
            .map_err(WErr::from)?;
            if !reused.is_empty() {
                return Err(WErr::new(
                    "idempotency-conflict",
                    "take key is bound to another work item",
                ));
            }
        }
        let current = ownership_current_tx(tx, work_id).map_err(write_error)?;
        let current_revision = current.get("revision").and_then(py_int).unwrap_or(0);
        if current_revision != expected_revision {
            return Err(WErr::new(
                "version-conflict",
                "ownership revision does not match",
            ));
        }
        authorize(
            &action,
            &current,
            &actor_id,
            is_admin,
            is_operator,
            get(&body, "generation").and_then(py_int),
            digest.as_deref(),
        )?;
        let now = utc_now(clock);
        let mut campaign_authority: Option<Vec<(String, PyValue)>> = None;
        if action == ACTION_TAKE {
            let item = loaded_item(tx, work_id).map_err(write_error)?;
            campaign_authority = Some(take_authority(
                tx, work_id, &item, &current, &actor_id, &now,
            )?);
        } else if let Some(member) = &member {
            if !matches!(action.as_str(), "release" | "withdraw" | "recover") {
                if expired(&current, &now) {
                    return Err(WErr::new(
                        "stale-generation",
                        "campaign ownership lease expired",
                    ));
                }
                eligible_campaign_tx(tx, member)?;
                if matches!(
                    current.get("campaign_offer_event"),
                    None | Some(PyValue::Null)
                ) {
                    return Err(WErr::forbidden(
                        "campaign ownership has no authorization",
                        "campaign-not-authorized",
                    ));
                }
                if action == ACTION_CHECKPOINT
                    && get(&body, "repo_identity").and_then(py_text) != Some(member.repo.as_str())
                {
                    return Err(WErr::forbidden(
                        "checkpoint repository differs from member",
                        "campaign-not-authorized",
                    ));
                }
            }
        }
        let item = loaded_item(tx, work_id).map_err(write_error)?;
        if is_terminal(&item) && !matches!(action.as_str(), "release" | "withdraw" | "recover") {
            return Err(WErr::new(
                "ownership-conflict",
                "terminal work item refuses ownership progress",
            ));
        }
        if let Some(target_node) = get(&body, "target_node").and_then(py_text) {
            enrolled_tx(tx, target_node).map_err(write_error)?;
        }
        assert_event_capacity(tx, work_id, &action)?;
        if matches!(action.as_str(), "accept" | "take") {
            assert_claimable(tx, work_id).map_err(write_error)?;
            let accepted = query_rows(
                tx,
                "SELECT detail_json FROM work_events WHERE work_id=? AND event_type IN ('ownership-accepted','ownership-taken') ORDER BY seq LIMIT ?",
                &[
                    Sql::Text(work_id.to_string()),
                    Sql::Integer(ITEM_MAX_OWNERSHIP_TOTAL),
                ],
            )
            .map_err(WErr::from)?;
            for row in accepted {
                let detail = parse_stored(&py_str(&row[0]))
                    .map_err(|_| WErr::field_bound("request field is out of bounds"))?;
                let stored = detail
                    .get("ownership")
                    .and_then(|value| value.get("holder_hash"))
                    .and_then(py_text)
                    .unwrap_or("");
                if constant_time_eq(stored, digest.as_deref().unwrap_or("")) {
                    return Err(WErr::new(
                        "ownership-conflict",
                        "new acceptance requires a fresh holder nonce; ownership unchanged",
                    ));
                }
            }
        }
        if action == ACTION_REPORT {
            let report = get(&body, "report")
                .ok_or_else(|| WErr::new("internal-error", "internal error"))?;
            validate_report_history(tx, work_id, report, &actor_id)?;
        }
        let mut result = if let Some(authority) = campaign_authority {
            let mut result = match ownership_initial_full() {
                PyValue::Object(fields) => fields,
                _ => Vec::new(),
            };
            for (key, value) in authority {
                set(&mut result, &key, value);
            }
            set(&mut result, "state", PyValue::s("owned"));
            set(&mut result, "owner_node", PyValue::Str(actor_id.clone()));
            set(
                &mut result,
                "holder_hash",
                digest
                    .as_ref()
                    .map_or(PyValue::Null, |value| PyValue::s(value)),
            );
            let generation = current.get("generation").and_then(py_int).unwrap_or(0) + 1;
            set(&mut result, "generation", PyValue::Int(generation));
            let revision = current_revision + 1;
            set(&mut result, "revision", PyValue::Int(revision));
            result
        } else {
            let transition_actor_type = if action == ACTION_OFFER {
                "operator"
            } else {
                actor_type_local
            };
            transition(
                &current,
                &body,
                &actor_id,
                transition_actor_type,
                digest.as_deref(),
            )?
        };
        let last_seq = query_rows(
            tx,
            "SELECT (SELECT COALESCE(MAX(seq), 0) + 1 FROM work_events)",
            &[],
        )
        .map_err(WErr::from)?
        .first()
        .and_then(|row| row.first())
        .cloned()
        .unwrap_or(PyValue::Int(1));
        set(&mut result, "last_seq", last_seq);
        set(&mut result, "updated_at", PyValue::Str(now.clone()));
        let authority = PyValue::Object(vec![
            (
                "generation".into(),
                current.get("generation").cloned().unwrap_or(PyValue::Null),
            ),
            (
                "owner_node".into(),
                current.get("owner_node").cloned().unwrap_or(PyValue::Null),
            ),
            (
                "offered_to".into(),
                current.get("offered_to").cloned().unwrap_or(PyValue::Null),
            ),
            (
                "holder_hash".into(),
                current.get("holder_hash").cloned().unwrap_or(PyValue::Null),
            ),
        ]);
        let mut detail_fields = vec![
            ("action".into(), PyValue::Str(action.clone())),
            ("fingerprint".into(), PyValue::Str(fingerprint.clone())),
            ("authority".into(), authority),
            ("ownership".into(), PyValue::Object(result.clone())),
        ];
        if action == ACTION_RECOVER {
            detail_fields.push((
                "recovery".into(),
                PyValue::Object(vec![
                    ("holder_quiesced".into(), PyValue::Bool(true)),
                    (
                        "evidence_ref".into(),
                        get(&body, "evidence_ref").cloned().unwrap_or(PyValue::Null),
                    ),
                    (
                        "verification".into(),
                        PyValue::s("operator-reported-unverified"),
                    ),
                ]),
            ));
        }
        let detail = PyValue::Object(detail_fields);
        let serialized = detail.to_json();
        if serialized.len() > OWNERSHIP_EVENT_MAX_BYTES {
            return Err(invalid(
                "ownership event exceeds serialized byte bound; ownership unchanged",
            ));
        }
        if action == ACTION_CHECKPOINT {
            let current_holder = result
                .iter()
                .find(|(key, _)| key == "holder_hash")
                .and_then(|(_, value)| py_text(value))
                .unwrap_or("");
            scope::admit_checkpoint(tx, work_id, &body_value, current_holder)?;
        }
        let Some(event_name) = event_type(&action) else {
            return Err(WErr::new("internal-error", "internal error"));
        };
        let updated_at = result
            .iter()
            .find(|(key, _)| key == "updated_at")
            .and_then(|(_, value)| py_text(value))
            .unwrap_or("")
            .to_string();
        tx.execute(
            "INSERT INTO work_events (work_id, event_id, event_type, from_status, to_status, actor_type, actor_id, node_id, run_id, detail_json, occurred_at, received_at, seq) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, (SELECT COALESCE(MAX(seq), 0) + 1 FROM work_events))",
            &[
                Sql::Text(work_id.to_string()),
                Sql::Text(event_id.clone()),
                Sql::Text(event_name.to_string()),
                Sql::Null,
                Sql::Null,
                Sql::Text(actor_type_local.to_string()),
                Sql::Text(actor_id.clone()),
                if is_admin {
                    Sql::Null
                } else {
                    Sql::Text(actor_id.clone())
                },
                Sql::Null,
                Sql::Text(serialized),
                Sql::Text(updated_at.clone()),
                Sql::Text(updated_at),
            ],
        )
        .map_err(WErr::from)?;
        Ok(strip_holder_hash(PyValue::Object(result)))
    })();
    result
        .map(|body| (200, super::py_object(vec![("ownership", body)])))
        .map_err(as_domain)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse(raw: &str) -> PyValue {
        crate::policy_write::parse_body(raw.as_bytes()).unwrap()
    }

    #[test]
    fn parses_ownership_actions_and_reports_field_order() {
        let offer = parse_ownership(&parse(
            r#"{"action":"offer","target_node":"node-a","exclusions":["a"],"authorization_ref":"ref-1","attempt_budget":{"source_ref":"b-1","cap":2}}"#,
        ))
        .unwrap();
        assert_eq!(offer.get("action").and_then(py_text), Some("offer"));
        let budget = offer.get("attempt_budget").unwrap();
        assert_eq!(budget.as_object().unwrap()[0].0, "cap");
        assert_eq!(budget.as_object().unwrap()[1].0, "source_ref");

        let checkpoint = parse_ownership(&parse(&format!(
            r#"{{"action":"checkpoint","generation":1,"repo_identity":"{}","write_scope":["src"],"source_revision":"{}","next_action":{{"kind":"verify","resume_condition":""}},"evidence_refs":[]}}"#,
            "r".repeat(255),
            "a".repeat(40)
        )));
        assert!(checkpoint.is_ok());
        for (raw, code, message) in [
            (
                r#"{"action":"nope"}"#,
                "field-bound",
                "ownership action is invalid",
            ),
            (
                r#"{"action":"offer","target_node":"node-a","extra":1}"#,
                "unknown-field",
                "unknown ownership field",
            ),
            (
                r#"{"action":"accept","generation":true}"#,
                "field-bound",
                "ownership integer is out of bounds",
            ),
            (
                r#"{"action":"offer","target_node":"admin","exclusions":[],"authorization_ref":"r","attempt_budget":{"cap":1,"source_ref":"b"}}"#,
                "field-bound",
                "ownership node is invalid",
            ),
        ] {
            let error = parse_ownership(&parse(raw)).unwrap_err();
            assert_eq!(error.code, code, "{raw}");
            assert_eq!(error.message, message, "{raw}");
        }
    }

    #[test]
    fn authorizes_actions_with_holder_and_generation_rules() {
        let authority = parse(
            r#"{"generation":1,"owner_node":"node-a","offered_to":"node-b","holder_hash":"aa"}"#,
        );
        assert!(authorize("offer", &authority, "admin", true, false, None, None).is_ok());
        assert_eq!(
            authorize("withdraw", &authority, "node-b", false, false, None, None)
                .unwrap_err()
                .code,
            "forbidden"
        );
        assert_eq!(
            authorize("recover", &authority, "node-a", false, true, Some(0), None)
                .unwrap_err()
                .code,
            "stale-generation"
        );
        assert!(authorize("take", &authority, "node-b", false, false, Some(1), None).is_ok());
        assert!(authorize("accept", &authority, "node-b", false, false, Some(1), None).is_ok());
        assert_eq!(
            authorize("accept", &authority, "node-a", false, false, Some(1), None)
                .unwrap_err()
                .code,
            "holder-mismatch"
        );
        assert!(
            authorize(
                "checkpoint",
                &authority,
                "node-a",
                false,
                false,
                Some(1),
                Some("aa")
            )
            .is_ok()
        );
        assert_eq!(
            authorize(
                "checkpoint",
                &authority,
                "node-a",
                false,
                false,
                Some(1),
                Some("bb")
            )
            .unwrap_err()
            .code,
            "holder-mismatch"
        );
        assert!(constant_time_eq("same", "same"));
        assert!(!constant_time_eq("same", "samf"));
    }
}
