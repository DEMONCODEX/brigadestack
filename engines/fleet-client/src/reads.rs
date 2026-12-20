//! Paged hub reads and the small single-request routes. Ports
//! `brigade.fleet_client_read_pages` and `fetch_status`, `fetch_sessions`,
//! `fetch_claims`, the `/nodes` control plane, `/preference` and `/events`.
use crate::{
    client::{Credential, FleetClient, JsonObject, http_error, object, safe_text},
    error::{FleetError, Result},
    home::Secret,
    transport::{HubRequest, join, query, require_encrypted_or_loopback},
};
use hyper::Method;
use serde_json::{Value, json};
use std::{
    collections::HashSet,
    time::{Duration, Instant},
};

pub const PAGE_SIZE: usize = 100;
pub const MAX_PAGES: usize = 1000;
/// The aggregate deadline for one paged read.
pub const DEFAULT_TOTAL_TIMEOUT: Duration = Duration::from_secs(30);
/// `REPORT_TIMEOUT_SECONDS`: every single-request route in this module.
pub const REPORT_TIMEOUT: Duration = Duration::from_secs(2);
pub const MAX_ACTIVE_SESSIONS_RESPONSE_BYTES: usize = 20 * 1024 * 1024;
pub const MAX_SESSION_HISTORY_RESPONSE_BYTES: usize = 40 * 1024 * 1024;

/// One paged collection read.
#[derive(Clone, Debug)]
pub struct PagedRead<'a> {
    pub path: &'a str,
    /// The key of the row list in each page.
    pub collection: &'a str,
    /// The noun used in errors (`status`, `sessions`, `claims`).
    pub what: &'a str,
    /// Send `all=1` for history rather than the active set.
    pub include_all: bool,
    pub total_timeout: Duration,
    /// A byte ceiling across all pages.
    pub response_limit: Option<usize>,
}

/// Every row, plus the first page for callers that read its other fields.
#[derive(Clone, Debug, PartialEq)]
pub struct Pages {
    pub rows: Vec<Value>,
    pub first_page: JsonObject,
}

impl FleetClient {
    /// `fetch_hub_read_pages`: follow `next_cursor` to the end under one
    /// deadline, at most [`MAX_PAGES`] pages of [`PAGE_SIZE`] rows.
    pub async fn read_pages(&self, read: PagedRead<'_>, token: &Secret) -> Result<Pages> {
        let hub = self.hub()?;
        let what = read.what;
        let late = || FleetError::Timeout {
            seconds_millis: read.total_timeout.as_millis() as u64,
        };
        if read.total_timeout.is_zero() {
            return Err(FleetError::InvalidArgument(
                "fleet read total timeout must be a finite positive number".into(),
            ));
        }
        let deadline = Instant::now() + read.total_timeout;
        let mut rows = Vec::new();
        let mut seen = HashSet::new();
        let mut total_bytes = 0usize;
        let mut cursor: Option<String> = None;
        let mut first_page = JsonObject::new();
        for page_number in 0..MAX_PAGES {
            let size = PAGE_SIZE.to_string();
            let mut params = vec![("limit", size.as_str())];
            if read.include_all {
                params.push(("all", "1"));
            }
            if let Some(cursor) = &cursor {
                params.push(("cursor", cursor));
            }
            let url = format!("{}?{}", join(hub, read.path), query(&params));
            let remaining = deadline.saturating_duration_since(Instant::now());
            if remaining.is_zero() {
                return Err(late());
            }
            let mut request = HubRequest::new(Method::GET, url, token, remaining);
            if let Some(limit) = read.response_limit {
                request = request.limit(limit.saturating_sub(total_bytes));
            }
            let response = match self.send(request).await {
                Err(FleetError::Timeout { .. }) => return Err(late()),
                other => other?,
            };
            if !response.is_success() {
                return Err(http_error(&response));
            }
            total_bytes += response.body.len();
            let mut payload = object(&response, what)?;
            let Some(Value::Array(page)) = payload.get_mut(read.collection).map(Value::take) else {
                return Err(FleetError::InvalidResponse(format!(
                    "fleet hub {what} response did not contain a {} list",
                    read.collection
                )));
            };
            rows.extend(page);
            let next = payload.get("next_cursor").cloned();
            if page_number == 0 {
                first_page = payload;
            }
            let next = match next {
                None | Some(Value::Null) => {
                    if Instant::now() >= deadline {
                        return Err(late());
                    }
                    return Ok(Pages { rows, first_page });
                }
                Some(Value::String(next)) if !next.is_empty() => next,
                Some(_) => {
                    return Err(FleetError::InvalidResponse(format!(
                        "fleet hub {what} returned an invalid pagination cursor"
                    )));
                }
            };
            if !seen.insert(next.clone()) {
                return Err(FleetError::InvalidResponse(format!(
                    "fleet hub {what} pagination cursor repeated"
                )));
            }
            cursor = Some(next);
        }
        Err(FleetError::InvalidResponse(format!(
            "fleet hub {what} exceeded the {MAX_PAGES}-page limit"
        )))
    }

    async fn collection(
        &self,
        path: &str,
        collection: &str,
        include_all: bool,
        response_limit: Option<usize>,
    ) -> Result<Pages> {
        let read = PagedRead {
            path,
            collection,
            what: collection_noun(collection),
            include_all,
            total_timeout: DEFAULT_TOTAL_TIMEOUT,
            response_limit,
        };
        // Python sends whatever `load_fleet_config` resolved, even nothing.
        self.read_pages(read, self.settings.token()).await
    }

    /// `fetch_status`: `GET /status`, the hub's run rows.
    pub async fn fetch_status(&self, include_all: bool) -> Result<Vec<Value>> {
        Ok(self
            .collection("/status", "runs", include_all, None)
            .await?
            .rows)
    }

    /// `fetch_claims`: `GET /claims`, live claims or, with `include_all`,
    /// expired ones too.
    pub async fn fetch_claims(&self, include_all: bool) -> Result<Vec<Value>> {
        Ok(self
            .collection("/claims", "claims", include_all, None)
            .await?
            .rows)
    }

    /// `fetch_sessions`: `GET /sessions`. The first page also carries
    /// `nodes_unknown` and `nodes_unknown_error` when the hub reports them.
    pub async fn fetch_sessions(&self, include_all: bool) -> Result<Pages> {
        let limit = if include_all {
            MAX_SESSION_HISTORY_RESPONSE_BYTES
        } else {
            MAX_ACTIVE_SESSIONS_RESPONSE_BYTES
        };
        self.collection("/sessions", "sessions", include_all, Some(limit))
            .await
    }

    async fn simple(
        &self,
        method: Method,
        path: &str,
        which: Credential,
        body: Option<&Value>,
        what: &str,
    ) -> Result<JsonObject> {
        let hub = self.hub()?;
        let token = self.credential(which)?;
        let mut request = HubRequest::new(method, join(hub, path), token, REPORT_TIMEOUT);
        if let Some(body) = body {
            request = request.json(body)?;
        }
        let response = self.send(request).await?;
        if !response.is_success() {
            return Err(http_error(&response));
        }
        // A 2xx that is not an object is an empty answer, as in Python.
        Ok(object(&response, what).unwrap_or_default())
    }

    /// `add_node`: enroll `node_id` with the admin token. The answer carries
    /// the node's token exactly once. The hub never returns it again, so the
    /// caller must store it and must not log it.
    pub async fn add_node(&self, node_id: &str, label: Option<&str>) -> Result<JsonObject> {
        let mut body = json!({"action": "add", "node_id": node_id});
        if let Some(label) = label.filter(|l| !l.is_empty()) {
            body["label"] = json!(label);
        }
        self.simple(
            Method::POST,
            "/nodes",
            Credential::Admin,
            Some(&body),
            "node enroll",
        )
        .await
    }

    /// `revoke_node`: revoke `node_id`'s token with the admin token.
    pub async fn revoke_node(&self, node_id: &str) -> Result<JsonObject> {
        let body = json!({"action": "revoke", "node_id": node_id});
        self.simple(
            Method::POST,
            "/nodes",
            Credential::Admin,
            Some(&body),
            "node revoke",
        )
        .await
    }

    /// `fetch_nodes`: `GET /nodes` with the admin token.
    pub async fn fetch_nodes(&self) -> Result<Vec<Value>> {
        let mut payload = self
            .simple(Method::GET, "/nodes", Credential::Admin, None, "nodes")
            .await?;
        Ok(match payload.get_mut("nodes").map(Value::take) {
            Some(Value::Array(nodes)) => nodes,
            _ => Vec::new(),
        })
    }

    /// `fetch_run_preference`: `GET /preference`. Empty when the hub has none.
    pub async fn fetch_run_preference(&self) -> Result<JsonObject> {
        require_encrypted_or_loopback(self.hub()?)?;
        let payload = self
            .simple(
                Method::GET,
                "/preference",
                Credential::NodeOrAdmin,
                None,
                "preference",
            )
            .await?;
        Ok(preference(payload))
    }

    /// `put_run_preference`: `PUT /preference` with the admin token.
    pub async fn put_run_preference(&self, value: &JsonObject) -> Result<JsonObject> {
        require_encrypted_or_loopback(self.hub()?)?;
        let body = json!({"preference": value});
        let payload = self
            .simple(
                Method::PUT,
                "/preference",
                Credential::Admin,
                Some(&body),
                "preference",
            )
            .await?;
        Ok(preference(payload))
    }

    /// One `POST /events` batch (`_post_events`), with no local spool: the
    /// caller owns durability. `body` is one event object or a list of them;
    /// each must already carry this machine's `node_id`.
    ///
    /// The hub answers 200 for an accepted batch. A 4xx other than 401, 403,
    /// 408 and 429 means the batch itself is refused and resending it cannot
    /// succeed ([`FleetError::is_retryable`] is false).
    pub async fn post_events(&self, body: &Value) -> Result<()> {
        let hub = self.hub()?;
        let token = self.credential(Credential::NodeOrAdmin)?;
        let request = HubRequest::new(Method::POST, join(hub, "/events"), token, REPORT_TIMEOUT)
            .json(body)?;
        let response = self.send(request).await?;
        match response.status {
            200 => Ok(()),
            status => Err(FleetError::Http {
                status,
                code: None,
                message: response
                    .json()
                    .as_ref()
                    .and_then(|p| p.get("error"))
                    .and_then(Value::as_str)
                    .map(safe_text),
            }),
        }
    }
}

fn collection_noun(collection: &str) -> &str {
    if collection == "runs" {
        "status"
    } else {
        collection
    }
}

fn preference(mut payload: JsonObject) -> JsonObject {
    match payload.get_mut("preference").map(Value::take) {
        Some(Value::Object(preference)) => preference,
        _ => JsonObject::new(),
    }
}

/// Whether a refused `/events` batch is poison (`_PoisonResponse`): the hub
/// rejected its content, so it must be isolated rather than retried.
pub fn events_batch_is_poison(error: &FleetError) -> bool {
    matches!(error, FleetError::Http { status, .. }
        if (400..500).contains(status) && !matches!(status, 401 | 403 | 408 | 429))
}
