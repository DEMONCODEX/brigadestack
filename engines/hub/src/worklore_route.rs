//! Native Worklore seam. Selected by `--route-mode work=native`; the default
//! stays proxy. Ported GET reads and phase-1 mutations run natively; every
//! unported subroute, method or mutation returns `Proxy` before any write so
//! the request stays on the Python upstream.
use crate::registration::{Reply, digest, quote};
use axum::{
    body::Body,
    http::{Response, request::Parts},
};
use brigade_hub::{
    claims,
    policy::PyValue,
    policy_write::{self, BodyFailure},
    read::ReaderPool,
    telemetry::{Stage, mark},
    worklore::{self, MutationRoute, Outcome, write},
    writer,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

const WORKLORE_BODY_BYTES: i64 = 262144;
const WORKLORE_IMPORT_BODY_BYTES: i64 = 5242880;

#[derive(Clone)]
pub struct Worklore {
    pub readers: Arc<ReaderPool>,
    /// Credential reads only: token validation shares the lookup pool.
    pub lookups: Arc<ReaderPool>,
    /// Admin token digest.
    pub admin: String,
    /// Acceptance clock shared with the managed upstream.
    pub clock: Option<String>,
    /// Native Worklore writes share the hub writer.
    pub writer: Option<writer::Writer>,
}

fn key(parts: &Parts) -> Option<String> {
    parts
        .headers
        .get("authorization")
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.strip_prefix("Bearer "))
        .filter(|s| !s.is_empty())
        .map(digest)
}

fn header(parts: &Parts, name: &str) -> Option<String> {
    parts.headers.get(name).map(|value| {
        value
            .as_bytes()
            .iter()
            .map(|byte| char::from(*byte))
            .collect()
    })
}

enum BodyDecision {
    Object(PyValue),
    Plain(u16, String),
    Proxy,
}

fn plain(status: u16, message: &str) -> Response<Body> {
    Reply::error(status, message).response()
}

fn outcome_response(outcome: Outcome) -> Option<Response<Body>> {
    match outcome {
        Outcome::Json(status, body) => Some(
            Reply {
                status,
                body: body.to_json(),
            }
            .response(),
        ),
        Outcome::Proxy => None,
    }
}

fn parse_mutation_body(parts: &Parts, raw: &[u8], limit: i64) -> BodyDecision {
    let method = parts.method.as_str();
    let empty_delete = method == "DELETE";
    let has_transfer_encoding = parts
        .headers
        .get_all("transfer-encoding")
        .iter()
        .next()
        .is_some();
    let content_lengths: Vec<_> = parts.headers.get_all("content-length").iter().collect();
    if has_transfer_encoding || content_lengths.len() != 1 {
        if empty_delete && content_lengths.is_empty() && !has_transfer_encoding {
            return BodyDecision::Object(PyValue::Object(Vec::new()));
        }
        return BodyDecision::Plain(400, "bad Content-Length or Transfer-Encoding".into());
    }
    let content_length = content_lengths[0];
    let Ok(raw_length) = content_length.to_str() else {
        return BodyDecision::Plain(400, "bad Content-Length".into());
    };
    let Ok(length) = raw_length.trim().parse::<i64>() else {
        return BodyDecision::Plain(400, "bad Content-Length".into());
    };
    if length > limit {
        return BodyDecision::Plain(413, format!("request body exceeds {limit} bytes"));
    }
    if length == 0 && empty_delete {
        return BodyDecision::Object(PyValue::Object(Vec::new()));
    }
    if length <= 0 {
        return BodyDecision::Plain(400, "missing body".into());
    }
    if raw.len() as i64 != length {
        return BodyDecision::Plain(400, "incomplete body".into());
    }
    match policy_write::parse_body(raw) {
        Ok(value) if matches!(value, PyValue::Object(_)) => BodyDecision::Object(value),
        Ok(_) => BodyDecision::Plain(400, "body is not valid JSON".into()),
        Err(BodyFailure::Plain(status, message)) => BodyDecision::Plain(status, message),
        Err(BodyFailure::Proxy) => BodyDecision::Proxy,
    }
}

impl Worklore {
    pub fn route(method: &str, path: &str) -> bool {
        (method == "GET" && (path == "/work" || path.starts_with("/work/")))
            || (matches!(method, "POST" | "PATCH" | "DELETE") && path.starts_with("/work/"))
    }
    /// Python checks the Worklore feature gate before `_caller`; a disabled
    /// gate answers `404 {"error": "not found"}` for every `/work` request.
    pub async fn auth(&self, parts: &Parts) -> Result<Option<String>, Box<Response<Body>>> {
        if !worklore::enabled() {
            return Err(Box::new(plain(404, "not found")));
        }
        let Some(key) = key(parts) else {
            return Err(Box::new(plain(401, "unauthorized")));
        };
        let admin = self.admin.clone();
        match self
            .lookups
            .submit(move |c| claims::caller(&claims::ReadConnection(c), &key, &admin, false, false))
            .await
        {
            Ok(Ok(caller)) => Ok(caller),
            Ok(Err(refusal)) => Err(Box::new(
                Reply {
                    status: refusal.0,
                    body: refusal.1,
                }
                .response(),
            )),
            Err(_) => Err(Box::new(crate::busy("credential-lookup"))),
        }
    }
    /// `None` leaves the request to the Python upstream with the request
    /// intact (unported `/work` GETs and mutations, unknown `/work` paths).
    pub async fn handle(
        &self,
        parts: &Parts,
        caller: Option<String>,
        body: &[u8],
    ) -> Option<Response<Body>> {
        if parts.method.as_str() == "GET" {
            return self.handle_read(parts, caller).await;
        }
        self.handle_mutation(parts, caller, body).await
    }

    async fn handle_read(&self, parts: &Parts, caller: Option<String>) -> Option<Response<Body>> {
        let path = parts.uri.path().to_owned();
        let query = parts.uri.query().map(str::to_owned);
        let clock = self.clock.clone();
        let holder = header(parts, "x-worklore-holder");
        let result = self
            .readers
            .submit(move |c| {
                Ok(worklore::handle_get_with_holder(
                    c,
                    &path,
                    query.as_deref(),
                    caller.as_deref(),
                    clock.as_deref(),
                    holder.as_deref(),
                ))
            })
            .await;
        match result {
            Ok(Outcome::Json(status, body)) => Some(
                Reply {
                    status,
                    body: body.to_json(),
                }
                .response(),
            ),
            Ok(Outcome::Proxy) => None,
            Err(_) => Some(crate::busy("reader-timeout")),
        }
    }

    async fn handle_mutation(
        &self,
        parts: &Parts,
        caller: Option<String>,
        body: &[u8],
    ) -> Option<Response<Body>> {
        let method = parts.method.as_str();
        let route = write::classify(method, parts.uri.path());
        if route == MutationRoute::Proxy {
            return None;
        }
        let operator_nodes = worklore::operator_nodes();
        let auth_caller = write::Caller::from_node(caller, &operator_nodes);
        let skip_body =
            route.is_import_batch() && !(auth_caller.is_admin || auth_caller.is_operator);
        let parsed = if skip_body {
            PyValue::Object(Vec::new())
        } else {
            let limit = if parts.uri.path() == "/work/imports" {
                WORKLORE_IMPORT_BODY_BYTES
            } else {
                WORKLORE_BODY_BYTES
            };
            match parse_mutation_body(parts, body, limit) {
                BodyDecision::Object(value) => value,
                BodyDecision::Plain(status, message) => {
                    return Some(plain(status, &message));
                }
                BodyDecision::Proxy => return None,
            }
        };
        if let Err(error) = write::base_guard(&auth_caller) {
            return outcome_response(error.outcome());
        }
        if let Err(error) = route.validate_query(parts.uri.query()) {
            return outcome_response(error.outcome());
        }
        if route.requires_operator() {
            if let Err(error) = write::guard(&auth_caller) {
                return outcome_response(error.outcome());
            }
        }
        if let MutationRoute::RequiredChecksCompare(work_id) = &route {
            let work_id = work_id.clone();
            let is_admin = auth_caller.is_admin;
            let actor_id = if is_admin {
                "admin".to_string()
            } else {
                auth_caller.node_id.clone().unwrap_or_default()
            };
            let clock = self.clock.clone();
            let result = self
                .readers
                .submit(move |c| {
                    Ok(worklore::verification_compare(
                        c,
                        &work_id,
                        &parsed,
                        &actor_id,
                        is_admin,
                        clock.as_deref(),
                    ))
                })
                .await;
            return match result {
                Ok(Ok(value)) => Some(
                    Reply {
                        status: 200,
                        body: value.to_json(),
                    }
                    .response(),
                ),
                Ok(Err(error)) => outcome_response(error.outcome()),
                Err(_) => Some(crate::busy("reader-timeout")),
            };
        }
        let writer = self.writer.clone()?;
        let key = key(parts)?;
        let command = write::WriteCommand {
            route,
            body: parsed,
            headers: write::RequestHeaders {
                if_match: header(parts, "if-match"),
                idempotency_key: header(parts, "idempotency-key"),
                generation: header(parts, "x-worklore-generation"),
                holder: header(parts, "x-worklore-holder"),
            },
            key,
            admin: self.admin.clone(),
            operator_nodes,
            clock: self.clock.clone(),
            seeds: Box::new(write::OsSeeds),
        };
        let budget = writer::Budget {
            events: 1,
            bytes: (body.len() + 512 * 1024).min(8 * 1024 * 1024),
            durable: true,
            deadline: Instant::now() + Duration::from_secs(10),
        };
        mark(parts, Stage::Writer);
        let result = match writer.submit(command, budget).await {
            Ok(rx) => rx.await.unwrap_or(Err(writer::Failure {
                status: 503,
                reason: "writer-stopped",
            })),
            Err(error) => Err(error),
        };
        Some(match result {
            Ok(value) => Reply {
                status: value["status"].as_u64().unwrap() as u16,
                body: value["body"].as_str().unwrap().into(),
            }
            .response(),
            Err(error) => Reply::new(
                error.status,
                &[
                    ("error", quote("hub busy")),
                    ("reason", quote(error.reason)),
                ],
            )
            .response(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::Request;

    #[test]
    fn route_matches_get_and_mutation_work_paths() {
        assert!(Worklore::route("GET", "/work"));
        assert!(Worklore::route("GET", "/work/items"));
        assert!(Worklore::route("GET", "/work/queue/ready"));
        assert!(Worklore::route("POST", "/work/items"));
        assert!(Worklore::route("PATCH", "/work/items/x"));
        assert!(Worklore::route("DELETE", "/work/edges/x"));
        assert!(Worklore::route("POST", "/work/campaigns"));
        assert!(!Worklore::route("POST", "/work"));
        assert!(!Worklore::route("PUT", "/work/items"));
        assert!(!Worklore::route("GET", "/workx"));
        assert!(!Worklore::route("GET", "/deck/work"));
    }

    #[test]
    fn bearer_key_partitions_like_python() {
        let make = |header: Option<&str>| {
            let mut builder = Request::builder().method("GET").uri("/work/items");
            if let Some(header) = header {
                builder = builder.header("authorization", header);
            }
            builder.body(Body::empty()).unwrap().into_parts().0
        };
        assert!(key(&make(None)).is_none());
        assert!(key(&make(Some("Bearer "))).is_none());
        assert!(key(&make(Some("bearer token"))).is_none());
        assert!(key(&make(Some("Bearer  token"))).is_some());
        assert!(key(&make(Some("Bearer token"))).is_some());
    }

    #[test]
    fn mutation_body_framing_and_empty_delete_match_python() {
        let make = |method: &str, header: Option<&str>| {
            let mut builder = Request::builder().method(method).uri("/work/items");
            if let Some(value) = header {
                builder = builder.header("content-length", value);
            }
            builder.body(Body::empty()).unwrap().into_parts().0
        };
        match parse_mutation_body(&make("POST", None), b"", WORKLORE_BODY_BYTES) {
            BodyDecision::Plain(status, message) => {
                assert_eq!(status, 400);
                assert_eq!(message, "bad Content-Length or Transfer-Encoding");
            }
            _ => panic!("expected framing refusal"),
        }
        match parse_mutation_body(&make("DELETE", None), b"", WORKLORE_BODY_BYTES) {
            BodyDecision::Object(value) => assert!(value.as_object().is_some()),
            _ => panic!("expected empty delete object"),
        }
        match parse_mutation_body(&make("POST", Some("0")), b"", WORKLORE_BODY_BYTES) {
            BodyDecision::Plain(status, message) => {
                assert_eq!(status, 400);
                assert_eq!(message, "missing body");
            }
            _ => panic!("expected missing body"),
        }
        match parse_mutation_body(&make("POST", Some("262145")), b"", WORKLORE_BODY_BYTES) {
            BodyDecision::Plain(status, message) => {
                assert_eq!(status, 413);
                assert_eq!(message, "request body exceeds 262144 bytes");
            }
            _ => panic!("expected size refusal"),
        }
        match parse_mutation_body(&make("POST", Some("2")), b"hi", WORKLORE_BODY_BYTES) {
            BodyDecision::Plain(status, message) => {
                assert_eq!(status, 400);
                assert_eq!(message, "body is not valid JSON");
            }
            _ => panic!("expected json refusal"),
        }
        match parse_mutation_body(&make("POST", Some("2")), b"[]", WORKLORE_BODY_BYTES) {
            BodyDecision::Plain(status, message) => {
                assert_eq!(status, 400);
                assert_eq!(message, "body is not valid JSON");
            }
            _ => panic!("expected non-object refusal"),
        }
    }
}
