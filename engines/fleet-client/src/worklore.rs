//! The authenticated `/work` client. Ports the request core of
//! `brigade.worklore_client` and its item, queue, event and ownership
//! operations. Campaigns, imports and execution links are not ported; see
//! [`FleetClient::work_request`] for the generic entry.
use crate::{
    client::{Credential, FleetClient, JsonObject, safe_text},
    error::{FleetError, Result},
    node,
    transport::{HubRequest, join, query, quote, require_encrypted_or_loopback},
};
use hyper::Method;
use serde_json::{Value, json};
use std::{collections::HashSet, time::Duration};

pub const REQUEST_TIMEOUT: Duration = Duration::from_secs(5);
pub const LIST_PAGE_SIZE: usize = 100;
pub const LIST_MAX_PAGES: usize = 200;
pub const LIST_MAX_ITEMS: usize = 20_000;
pub const MAX_RESPONSE_BYTES: usize = 8 * 1024 * 1024;
pub const MAX_ERROR_RESPONSE_BYTES: usize = 64 * 1024;
const NONCE_BYTES: usize = 32;
const BASE64URL: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";

/// Which credential a `/work` request presents (`_token`).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum WorkAuth {
    /// The node token, with the admin token only when nothing else is
    /// configured. Reads use this: the least authority that works.
    NodeFirst,
    /// The node token only. Every mutation uses this.
    Node,
    /// The admin token, when a caller asks for it explicitly.
    Admin,
}

/// One `/work` request.
#[derive(Clone, Debug)]
pub struct WorkRequest<'a> {
    pub method: Method,
    /// The path under the hub, already quoted (see [`item_path`]).
    pub path: String,
    pub auth: WorkAuth,
    pub query: Vec<(&'a str, String)>,
    pub body: Option<&'a Value>,
    /// The item revision the caller last read. Sent as `If-Match`.
    pub if_match: Option<String>,
    /// Sent as `Idempotency-Key`. The hub replays the first answer for a
    /// repeated key, so a retry after a lost response is safe.
    pub idempotency_key: Option<String>,
    /// The ownership generation. Sent as `X-Worklore-Generation`.
    pub generation: Option<u64>,
    /// The holder capability. Sent as `X-Worklore-Holder` and nowhere else.
    pub holder_nonce: Option<&'a str>,
    pub timeout: Duration,
}

impl<'a> WorkRequest<'a> {
    pub fn new(method: Method, path: String, auth: WorkAuth) -> Self {
        Self {
            method,
            path,
            auth,
            query: Vec::new(),
            body: None,
            if_match: None,
            idempotency_key: None,
            generation: None,
            holder_nonce: None,
            timeout: REQUEST_TIMEOUT,
        }
    }
    fn get(path: String) -> Self {
        Self::new(Method::GET, path, WorkAuth::NodeFirst)
    }
    fn write(method: Method, path: String, body: &'a Value) -> Self {
        Self {
            body: Some(body),
            ..Self::new(method, path, WorkAuth::Node)
        }
    }
    fn param(mut self, name: &'a str, value: Option<String>) -> Self {
        if let Some(value) = value {
            self.query.push((name, value));
        }
        self
    }
}

/// `_item_path`: `/work/items/<id>[/<part>...]`, each segment quoted.
pub fn item_path(work_id: &str, parts: &[&str]) -> String {
    let mut path = format!("/work/items/{}", quote(work_id));
    for part in parts {
        path.push('/');
        path.push_str(&quote(part));
    }
    path
}

/// `_new_idempotency_key`: 32 hex digits.
pub fn new_idempotency_key() -> Result<String> {
    node::new_token_hex()
}

/// `new_ownership_nonce`: a fresh 32-byte capability as unpadded base64url.
/// The caller keeps it private and never persists it.
pub fn new_ownership_nonce() -> Result<String> {
    let mut bytes = [0u8; NONCE_BYTES];
    getrandom::fill(&mut bytes)
        .map_err(|_| FleetError::Config("no operating system random source".into()))?;
    let mut out = String::with_capacity(43);
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |n, b| (n << 8) | u32::from(*b)) << (8 * (3 - chunk.len()));
        for index in 0..=chunk.len() {
            out.push(BASE64URL[((n >> (18 - 6 * index)) & 63) as usize] as char);
        }
    }
    Ok(out)
}

/// `nonce_hash`'s validation: exactly 43 unpadded base64url characters that
/// decode to 32 bytes in canonical form.
pub fn valid_holder_nonce(nonce: &str) -> bool {
    let bytes = nonce.as_bytes();
    let index = |b: &u8| BASE64URL.iter().position(|c| c == b);
    bytes.len() == 43
        && bytes.iter().all(|b| index(b).is_some())
        // 43 characters carry 258 bits: the last two must be zero.
        && index(&bytes[42]).is_some_and(|last| last & 3 == 0)
}

fn work_error(status: u16, body: &[u8]) -> FleetError {
    let refusal = if body.len() <= MAX_ERROR_RESPONSE_BYTES {
        serde_json::from_slice::<Value>(body).unwrap_or_else(|_| json!({}))
    } else {
        json!({})
    };
    let default = match status {
        401 => Some("unauthorized"),
        403 => Some("forbidden"),
        _ => None,
    };
    let code = refusal
        .get("code")
        .and_then(Value::as_str)
        .filter(|c| valid_work_code(c))
        .or(default)
        .map(String::from);
    let message = refusal
        .get("error")
        .and_then(Value::as_str)
        .filter(|m| !m.is_empty())
        .map(safe_text);
    FleetError::Http {
        status,
        code,
        message,
    }
}

/// `^[a-z][a-z0-9-]{0,127}$`.
fn valid_work_code(code: &str) -> bool {
    crate::client::well_formed_code(code) && !code.contains('_')
}

impl FleetClient {
    /// `_request`: one `/work` request. A 2xx with an empty body or a body
    /// that is not an object is an empty object. A refusal is
    /// [`FleetError::Http`] with the hub's `code`.
    pub async fn work_request(&self, request: WorkRequest<'_>) -> Result<JsonObject> {
        let hub = self.hub()?.trim_end_matches('/');
        require_encrypted_or_loopback(hub)?;
        let token = self.credential(match request.auth {
            WorkAuth::NodeFirst => Credential::NodeOrAdmin,
            WorkAuth::Node => Credential::Node,
            WorkAuth::Admin => Credential::Admin,
        })?;
        let mut url = join(hub, &request.path);
        if !request.query.is_empty() {
            let pairs: Vec<(&str, &str)> = request
                .query
                .iter()
                .map(|(k, v)| (*k, v.as_str()))
                .collect();
            url = format!("{url}?{}", query(&pairs));
        }
        let mut outgoing =
            HubRequest::new(request.method, url, token, request.timeout).limit(MAX_RESPONSE_BYTES);
        if let Some(body) = request.body {
            outgoing = outgoing.json(body)?;
        }
        if let Some(revision) = request.if_match.filter(|v| !v.is_empty()) {
            outgoing = outgoing.header("if-match", revision);
        }
        if let Some(key) = request.idempotency_key.filter(|v| !v.is_empty()) {
            outgoing = outgoing.header("idempotency-key", key);
        }
        if let Some(generation) = request.generation {
            outgoing = outgoing.header("x-worklore-generation", generation.to_string());
        }
        if let Some(nonce) = request.holder_nonce {
            if !valid_holder_nonce(nonce) {
                return Err(FleetError::InvalidArgument(
                    "invalid ownership holder nonce".into(),
                ));
            }
            outgoing = outgoing.header("x-worklore-holder", nonce.to_string());
        }
        let response = self.send(outgoing).await?;
        if !response.is_success() {
            return Err(work_error(response.status, &response.body));
        }
        if response.body.is_empty() {
            return Ok(JsonObject::new());
        }
        match response.json() {
            Some(Value::Object(payload)) => Ok(payload),
            Some(_) => Ok(JsonObject::new()),
            None => Err(FleetError::InvalidResponse(
                "fleet hub work failed: invalid JSON".into(),
            )),
        }
    }

    /// `get_item`: one item, optionally with a page of its links.
    pub async fn get_work_item(
        &self,
        work_id: &str,
        links_limit: Option<usize>,
        links_cursor: Option<&str>,
    ) -> Result<JsonObject> {
        let request = WorkRequest::get(item_path(work_id, &[]))
            .param("links_limit", links_limit.map(|l| l.to_string()))
            .param(
                "links_cursor",
                links_cursor.filter(|c| !c.is_empty()).map(String::from),
            );
        self.work_request(request).await
    }

    /// `list_items`: one page of items.
    pub async fn list_work_items(
        &self,
        source: Option<&str>,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<JsonObject> {
        let text = |v: Option<&str>| v.filter(|v| !v.is_empty()).map(String::from);
        let request = WorkRequest::get("/work/items".into())
            .param("source", text(source))
            .param("limit", limit.map(|l| l.to_string()))
            .param("cursor", text(cursor));
        self.work_request(request).await
    }

    /// `list_items_all`: follow `next_cursor` to the end, at most 200 pages
    /// and 20 000 items, refusing a cursor that repeats.
    pub async fn list_work_items_all(&self, source: Option<&str>) -> Result<Vec<Value>> {
        let listing =
            |m: String| FleetError::InvalidResponse(format!("fleet hub work failed: {m}"));
        let mut items = Vec::new();
        let mut cursor: Option<String> = None;
        let mut seen = HashSet::new();
        for _ in 0..LIST_MAX_PAGES {
            let mut payload = self
                .list_work_items(source, Some(LIST_PAGE_SIZE), cursor.as_deref())
                .await?;
            let Some(Value::Array(page)) = payload.get_mut("items").map(Value::take) else {
                return Err(listing("items must be an array".into()));
            };
            items.extend(page);
            if items.len() > LIST_MAX_ITEMS {
                return Err(listing(format!("listing exceeded {LIST_MAX_ITEMS} items")));
            }
            let next = match payload.get("next_cursor") {
                None | Some(Value::Null) => return Ok(items),
                Some(Value::String(next)) if next.is_empty() => return Ok(items),
                Some(Value::String(next)) => next.clone(),
                Some(Value::Bool(false)) => return Ok(items),
                Some(_) => return Err(listing("next_cursor must be a string".into())),
            };
            if !seen.insert(next.clone()) {
                return Err(listing("listing cursor did not advance".into()));
            }
            cursor = Some(next);
        }
        Err(listing(format!("listing exceeded {LIST_MAX_PAGES} pages")))
    }

    /// `list_events`: one page of an item's history, oldest first.
    pub async fn list_work_item_events(
        &self,
        work_id: &str,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<JsonObject> {
        let request = WorkRequest::get(item_path(work_id, &["events"]))
            .param("limit", limit.map(|l| l.to_string()))
            .param("cursor", cursor.map(String::from));
        self.work_request(request).await
    }

    /// `list_all_events`: one filtered page of global history, newest first.
    pub async fn list_work_events(
        &self,
        work_id: Option<&str>,
        event_type: Option<&str>,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<JsonObject> {
        let request = WorkRequest::get("/work/events".into())
            .param("work_id", work_id.map(String::from))
            .param("event_type", event_type.map(String::from))
            .param("limit", limit.map(|l| l.to_string()))
            .param("cursor", cursor.map(String::from));
        self.work_request(request).await
    }

    /// `burn_queue`: one page of the burn queue.
    pub async fn work_burn_queue(
        &self,
        limit: Option<usize>,
        cursor: Option<&str>,
    ) -> Result<JsonObject> {
        let request = WorkRequest::get("/work/queue/burn".into())
            .param("limit", limit.map(|l| l.to_string()))
            .param("cursor", cursor.filter(|c| !c.is_empty()).map(String::from));
        self.work_request(request).await
    }

    /// `ready_queue`: a bounded list of claimable items.
    pub async fn work_ready_queue(&self, limit: Option<usize>) -> Result<JsonObject> {
        let request = WorkRequest::get("/work/queue/ready".into())
            .param("limit", limit.map(|l| l.to_string()));
        self.work_request(request).await
    }

    /// `get_ownership`: ownership metadata. Presenting `holder_nonce` asks
    /// the hub to confirm the caller is the current holder; that needs the
    /// node token, so the capability is never sent under an admin token.
    pub async fn get_work_ownership(
        &self,
        work_id: &str,
        holder_nonce: Option<&str>,
    ) -> Result<JsonObject> {
        let mut request = WorkRequest::get(item_path(work_id, &["ownership"]));
        if holder_nonce.is_some() {
            request.auth = WorkAuth::Node;
            request.holder_nonce = holder_nonce;
        }
        self.work_request(request).await
    }

    /// `get_prepared_handoff`, `get_required_checks` and
    /// `get_merge_completion`: one read-only item subresource
    /// (`prepared-handoff`, `required-checks` or `merge-completion`).
    pub async fn get_work_subresource(&self, work_id: &str, name: &str) -> Result<JsonObject> {
        self.work_request(WorkRequest::get(item_path(work_id, &[name])))
            .await
    }

    /// `create_item`: `POST /work/items`. An idempotency key is always
    /// sent. Pass the same key to retry a lost response.
    pub async fn create_work_item(
        &self,
        body: &Value,
        idempotency_key: Option<&str>,
    ) -> Result<JsonObject> {
        let key = match idempotency_key.filter(|k| !k.is_empty()) {
            Some(key) => key.to_string(),
            None => new_idempotency_key()?,
        };
        let mut request = WorkRequest::write(Method::POST, "/work/items".into(), body);
        request.idempotency_key = Some(key);
        self.work_request(request).await
    }

    /// `patch_item`: `PATCH /work/items/<id>`, fenced by `if_match`.
    pub async fn patch_work_item(
        &self,
        work_id: &str,
        body: &Value,
        if_match: Option<&str>,
    ) -> Result<JsonObject> {
        let mut request = WorkRequest::write(Method::PATCH, item_path(work_id, &[]), body);
        request.if_match = if_match.map(String::from);
        self.work_request(request).await
    }

    /// `transition`: `POST /work/items/<id>/transitions`.
    pub async fn transition_work_item(
        &self,
        work_id: &str,
        body: &Value,
        if_match: Option<&str>,
    ) -> Result<JsonObject> {
        let mut request =
            WorkRequest::write(Method::POST, item_path(work_id, &["transitions"]), body);
        request.if_match = if_match.map(String::from);
        self.work_request(request).await
    }

    /// `complete_item`: the hub's operator-only completion route.
    pub async fn complete_work_item(
        &self,
        work_id: &str,
        evidence_refs: &[String],
        if_match: Option<&str>,
    ) -> Result<JsonObject> {
        let body = if evidence_refs.is_empty() {
            json!({})
        } else {
            json!({"evidence_refs": evidence_refs})
        };
        let mut request =
            WorkRequest::write(Method::POST, item_path(work_id, &["completions"]), &body);
        request.if_match = if_match.map(String::from);
        self.work_request(request).await
    }

    /// `record_attempt`: `POST /work/items/<id>/attempts`, fenced by the
    /// ownership generation and holder capability when given.
    pub async fn record_work_attempt(
        &self,
        work_id: &str,
        body: &Value,
        if_match: Option<&str>,
        generation: Option<u64>,
        holder_nonce: Option<&str>,
    ) -> Result<JsonObject> {
        let mut request = WorkRequest::write(Method::POST, item_path(work_id, &["attempts"]), body);
        request.if_match = if_match.map(String::from);
        request.generation = generation;
        request.holder_nonce = holder_nonce;
        self.work_request(request).await
    }

    /// `ownership_action`: an explicit node-authenticated ownership action
    /// (claim, renew, release, handoff, report). The nonce travels only in
    /// its header.
    pub async fn work_ownership_action(
        &self,
        work_id: &str,
        body: &Value,
        if_match: &str,
        idempotency_key: &str,
        holder_nonce: Option<&str>,
    ) -> Result<JsonObject> {
        let mut request =
            WorkRequest::write(Method::POST, item_path(work_id, &["ownership"]), body);
        request.if_match = Some(if_match.into());
        request.idempotency_key = Some(idempotency_key.into());
        request.holder_nonce = holder_nonce;
        self.work_request(request).await
    }

    /// `add_link`: `POST /work/items/<id>/links`.
    pub async fn add_work_link(&self, work_id: &str, body: &Value) -> Result<JsonObject> {
        self.work_request(WorkRequest::write(
            Method::POST,
            item_path(work_id, &["links"]),
            body,
        ))
        .await
    }

    /// `add_edge`: one dependency edge on `POST /work/edges`.
    pub async fn add_work_edge(
        &self,
        source: &str,
        target: &str,
        edge_type: &str,
    ) -> Result<JsonObject> {
        let body = json!({"source": source, "target": target, "type": edge_type});
        self.work_request(WorkRequest::write(
            Method::POST,
            "/work/edges".into(),
            &body,
        ))
        .await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn item_paths_quote_every_segment() {
        assert_eq!(item_path("wl-1", &[]), "/work/items/wl-1");
        assert_eq!(
            item_path("a/b c", &["links", "x?y"]),
            "/work/items/a%2Fb%20c/links/x%3Fy"
        );
    }

    #[test]
    fn holder_nonces_are_canonical_32_byte_base64url() {
        let nonce = new_ownership_nonce().unwrap();
        assert_eq!(nonce.len(), 43);
        assert!(valid_holder_nonce(&nonce));
        assert_ne!(nonce, new_ownership_nonce().unwrap());
        // secrets.token_bytes(32) == b"\x00" * 32 and b"\xff" * 32 in Python.
        assert!(valid_holder_nonce(&"A".repeat(43)));
        assert!(valid_holder_nonce(&format!("{}8", "_".repeat(42))));
        for bad in [
            "A".repeat(42),
            "A".repeat(44),
            format!("{}B", "A".repeat(42)), // non-canonical trailing bits
            format!("{}=", "A".repeat(42)),
            format!("{}+", "A".repeat(42)),
        ] {
            assert!(!valid_holder_nonce(&bad), "{bad}");
        }
        assert_eq!(new_idempotency_key().unwrap().len(), 32);
    }

    #[test]
    fn refusals_keep_a_well_formed_code_and_safe_text() {
        let error = work_error(
            409,
            br#"{"error": "revision\u0007 moved", "code": "revision-conflict"}"#,
        );
        assert_eq!(error.code(), Some("revision-conflict"));
        assert_eq!(
            error.to_string(),
            "fleet hub returned HTTP 409: revision moved"
        );
        assert_eq!(work_error(401, b"").code(), Some("unauthorized"));
        assert_eq!(work_error(403, b"not json").code(), Some("forbidden"));
        assert_eq!(
            work_error(403, br#"{"code": "path-scope-conflict"}"#).code(),
            Some("path-scope-conflict")
        );
        assert_eq!(work_error(400, br#"{"code": "Bad Code"}"#).code(), None);
        assert_eq!(work_error(400, br#"{"code": "snake_case"}"#).code(), None);
        assert_eq!(
            work_error(503, br#"{"code": "hub-unavailable"}"#).code(),
            Some("hub-unavailable")
        );
        assert!(work_error(503, b"").is_retryable());
        assert!(!work_error(409, b"").is_retryable());
    }
}
