//! Native route seam for the policy family (`GET /policy`, `/policy/status`,
//! `/policy/inventory`, and `POST /policy`). Selected by
//! `--route-mode policy=native`; the default stays proxy. Admin POST actions
//! `preview`, `save` and `rollback` run natively; every other action returns
//! `Proxy` to the Python upstream before any write.
use crate::registration::{Reply, digest, quote};
use axum::{
    body::Body,
    http::{Response, request::Parts},
};
use brigade_hub::{
    claims::{self, ReadConnection},
    policy::{self, Outcome},
    policy_write::{self, BodyFailure, PolicyWriteCommand, PostDecision, WriteAction},
    read::ReaderPool,
    telemetry::{Stage, mark},
    writer,
};
use std::sync::Arc;
use std::time::{Duration, Instant};

pub const MISSING_BEARER_BODY: &str =
    r#"{"error": {"code": "auth-failed", "message": "unauthorized"}}"#;

#[derive(Clone)]
pub struct Policy {
    pub readers: Arc<ReaderPool>,
    /// Credential reads only: token validation shares the lookup pool.
    pub lookups: Arc<ReaderPool>,
    /// Admin token digest.
    pub admin: String,
    pub clock: Option<String>,
    /// Native POST `/policy` writes share the hub writer.
    pub writer: Option<writer::Writer>,
    pub allow_admin_writes: bool,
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

fn missing_bearer() -> Response<Body> {
    Reply {
        status: 401,
        body: MISSING_BEARER_BODY.into(),
    }
    .response()
}

fn plain_error(status: u16, message: &str) -> Response<Body> {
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

struct EnsureLazyFamily {
    family: &'static str,
}

impl writer::Command for EnsureLazyFamily {
    fn apply(&self, tx: &dyn writer::WriteTx) -> Result<serde_json::Value, writer::ApplyError> {
        if brigade_hub::schema::newer_than_supported(tx)? {
            return Err(writer::ApplyError::Rejected(writer::Failure {
                status: 503,
                reason: "schema-changed",
            }));
        }
        match brigade_hub::schema::lazy::ensure(tx, self.family) {
            Ok(_) => Ok(serde_json::json!({"ok": true})),
            Err(brigade_hub::schema::lazy::EnsureError::Sqlite(error)) => Err(error.into()),
            Err(_) => Err(writer::ApplyError::Rejected(writer::Failure {
                status: 503,
                reason: "schema-changed",
            })),
        }
    }
}

fn writer_failure(error: writer::Failure) -> Response<Body> {
    Reply::new(
        error.status,
        &[
            ("error", quote("hub busy")),
            ("reason", quote(error.reason)),
        ],
    )
    .response()
}

impl Policy {
    pub fn route(method: &str, path: &str) -> bool {
        (method == "GET" && matches!(path, "/policy" | "/policy/status" | "/policy/inventory"))
            || (method == "POST" && path == "/policy")
    }
    /// `refuse_missing_bearer` then `_caller`: a missing bearer gets the
    /// policy-shaped 401, any presented token is checked against admin/node
    /// rows on the lookup pool and gets the generic `_caller` refusal.
    /// `Ok(None)` is the admin token, `Ok(Some(node))` a live node.
    pub async fn auth(&self, parts: &Parts) -> Result<Option<String>, Box<Response<Body>>> {
        let Some(key) = key(parts) else {
            return Err(Box::new(missing_bearer()));
        };
        let admin = self.admin.clone();
        match self
            .lookups
            .submit(move |c| claims::caller(&ReadConnection(c), &key, &admin, false, false))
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
    async fn read_policy(
        &self,
        path: String,
        query: Option<String>,
        clock: Option<String>,
    ) -> Result<Outcome, String> {
        self.readers
            .submit(move |c| {
                Ok(policy::handle_get(
                    c,
                    &path,
                    query.as_deref(),
                    clock.as_deref(),
                ))
            })
            .await
    }
    /// `None` leaves the request to the Python upstream (the Python-only
    /// fallbacks inside the policy read itself, or the handler disabled).
    pub async fn handle(&self, parts: &Parts) -> Option<Response<Body>> {
        let path = parts.uri.path().to_owned();
        let query = parts.uri.query().map(str::to_owned);
        let clock = self.clock.clone();
        let mut result = self
            .read_policy(path.clone(), query.clone(), clock.clone())
            .await;
        // A read-only reader cannot create the optional model inventory
        // tables. When the native route owns a writer, create the family on
        // first use in the audited writer transaction and retry the read.
        // Without a writer (tests, disabled storage) preserve the proxy path.
        if path == "/policy/inventory" && matches!(result, Ok(Outcome::Proxy)) {
            if let Some(writer) = self.writer.clone() {
                let budget = writer::Budget {
                    events: 0,
                    bytes: 64 * 1024,
                    durable: true,
                    deadline: Instant::now() + Duration::from_secs(10),
                };
                let outcome = match writer
                    .submit(
                        EnsureLazyFamily {
                            family: "fleet_model_inventory",
                        },
                        budget,
                    )
                    .await
                {
                    Ok(rx) => rx.await.unwrap_or(Err(writer::Failure {
                        status: 503,
                        reason: "writer-stopped",
                    })),
                    Err(error) => Err(error),
                };
                if let Err(error) = outcome {
                    return Some(writer_failure(error));
                }
                result = self
                    .read_policy(path.clone(), query.clone(), clock.clone())
                    .await;
                if matches!(result, Ok(Outcome::Proxy)) {
                    return Some(crate::busy("schema-changed"));
                }
            }
        }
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
    /// Native `POST /policy` dispatch. `None` leaves the request to Python
    /// (unported actions and serde-exotic bodies) with the buffered body intact.
    pub async fn handle_post(
        &self,
        parts: &Parts,
        caller: Option<String>,
        body: &[u8],
    ) -> Option<Response<Body>> {
        let Some(content_length) = parts.headers.get("content-length") else {
            return Some(plain_error(400, "bad Content-Length or Transfer-Encoding"));
        };
        let raw_length = content_length.to_str().ok().map(str::trim).unwrap_or("");
        let length = match raw_length.parse::<i64>() {
            Ok(length) => length,
            Err(_) => return Some(plain_error(400, "bad Content-Length")),
        };
        if length <= 0 {
            return Some(plain_error(400, "missing body"));
        }
        let parsed = match policy_write::parse_body(body) {
            Ok(parsed) => parsed,
            Err(BodyFailure::Plain(status, message)) => {
                return Some(plain_error(status, &message));
            }
            Err(BodyFailure::Proxy) => return None,
        };
        let decision = policy_write::classify_post(&parsed, &caller, self.allow_admin_writes);
        match decision {
            PostDecision::Reject(outcome) => outcome_response(outcome),
            PostDecision::Proxy => None,
            PostDecision::Preview => {
                let result = self
                    .readers
                    .submit(move |c| Ok(policy_write::preview(c, &parsed)))
                    .await;
                match result {
                    Ok(outcome) => outcome_response(outcome),
                    Err(_) => Some(crate::busy("reader-timeout")),
                }
            }
            PostDecision::Save | PostDecision::Rollback => {
                let Some(writer) = self.writer.clone() else {
                    // Native startup always wires the writer; tests without one
                    // preserve proxy behavior instead of writing unsafely.
                    return None;
                };
                let key = key(parts).expect("authorized before the body was read");
                let action = if matches!(decision, PostDecision::Save) {
                    WriteAction::Save
                } else {
                    WriteAction::Rollback
                };
                let command = PolicyWriteCommand {
                    action,
                    body: parsed,
                    key,
                    admin: self.admin.clone(),
                    allow_admin_writes: self.allow_admin_writes,
                    clock: self.clock.clone(),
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
                    Err(e) => Err(e),
                };
                Some(match result {
                    Ok(v) => Reply {
                        status: v["status"].as_u64().unwrap() as u16,
                        body: v["body"].as_str().unwrap().into(),
                    }
                    .response(),
                    Err(e) => Reply::new(
                        e.status,
                        &[("error", quote("hub busy")), ("reason", quote(e.reason))],
                    )
                    .response(),
                })
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use std::time::Duration;

    fn auth_parts(method: &str, token: Option<&str>) -> Parts {
        let mut builder = Request::builder().method(method).uri("/policy");
        if let Some(token) = token {
            builder = builder.header("authorization", format!("Bearer {token}"));
        }
        builder.body(Body::empty()).unwrap().into_parts().0
    }

    async fn body_text(response: Response<Body>) -> String {
        let bytes = axum::body::to_bytes(response.into_body(), usize::MAX)
            .await
            .unwrap();
        String::from_utf8(bytes.to_vec()).unwrap()
    }

    fn read_parts() -> Parts {
        Request::builder()
            .method("GET")
            .uri("/policy")
            .body(Body::empty())
            .unwrap()
            .into_parts()
            .0
    }

    fn inventory_parts() -> Parts {
        Request::builder()
            .method("GET")
            .uri("/policy/inventory")
            .body(Body::empty())
            .unwrap()
            .into_parts()
            .0
    }

    fn temp_db() -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "brigade-policy-route-{}-{}.db",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        let c = rusqlite::Connection::open(&path).unwrap();
        c.execute_batch(
            "CREATE TABLE nodes (node_id TEXT PRIMARY KEY, token_sha256 TEXT NOT NULL, label TEXT, created_at TEXT NOT NULL, revoked_at TEXT);
             CREATE TABLE fleet_policy_meta (singleton INTEGER PRIMARY KEY, current_revision INTEGER NOT NULL, updated_at TEXT NOT NULL, updated_by TEXT);
             CREATE TABLE fleet_policy_revisions (revision INTEGER PRIMARY KEY, schema TEXT NOT NULL, digest TEXT NOT NULL, document TEXT NOT NULL, actor TEXT NOT NULL, reason TEXT NOT NULL, created_at TEXT NOT NULL, parent_revision INTEGER);
             INSERT INTO nodes (node_id, token_sha256, created_at, revoked_at) VALUES ('node-a', 'NODE_HASH', '2026-01-01T00:00:00+00:00', NULL);
             INSERT INTO nodes (node_id, token_sha256, created_at, revoked_at) VALUES ('node-revoked', 'REVOKED_HASH', '2026-01-01T00:00:00+00:00', '2026-01-01T00:00:01+00:00');
             INSERT INTO fleet_policy_revisions VALUES (1, 'brigade.fleet_policy.v1', 'sha256:aaa', '{\"machines\": {}, \"seats\": {}, \"consumers\": {}, \"routing\": {}}', 'fixture', 'install', '2026-01-01T00:00:00+00:00', NULL);
             INSERT INTO fleet_policy_meta VALUES (1, 1, '2026-01-01T00:00:00+00:00', 'fixture');",
        )
        .unwrap();
        c.execute(
            "UPDATE nodes SET token_sha256=?1 WHERE node_id='node-a'",
            [digest("node-token")],
        )
        .unwrap();
        c.execute(
            "UPDATE nodes SET token_sha256=?1 WHERE node_id='node-revoked'",
            [digest("revoked-token")],
        )
        .unwrap();
        drop(c);
        path
    }

    #[test]
    fn route_names_the_policy_reads_and_post() {
        assert!(Policy::route("GET", "/policy"));
        assert!(Policy::route("GET", "/policy/status"));
        assert!(Policy::route("GET", "/policy/inventory"));
        assert!(Policy::route("POST", "/policy"));
        assert!(!Policy::route("PUT", "/policy"));
        assert!(!Policy::route("POST", "/policy/status"));
        assert!(!Policy::route("GET", "/policy/other"));
        assert!(!Policy::route("GET", "/policyX"));
    }

    #[tokio::test]
    async fn auth_distinguishes_missing_invalid_revoked_admin_and_node() {
        let path = temp_db();
        let pool =
            Arc::new(ReaderPool::open_unchecked(&path, 1, 8, Duration::from_secs(2)).unwrap());
        let policy = Policy {
            readers: pool.clone(),
            lookups: pool,
            admin: digest("admin-token"),
            clock: None,
            writer: None,
            allow_admin_writes: false,
        };

        let missing = policy.auth(&auth_parts("POST", None)).await.err().unwrap();
        assert_eq!(missing.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            missing.headers().get("content-type").unwrap(),
            "application/json"
        );
        assert_eq!(missing.headers().get("cache-control").unwrap(), "no-store");
        assert_eq!(
            missing.headers().get("referrer-policy").unwrap(),
            "no-referrer"
        );
        assert_eq!(body_text(*missing).await, MISSING_BEARER_BODY);

        let invalid = policy
            .auth(&auth_parts("GET", Some("bogus-token")))
            .await
            .err()
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(body_text(*invalid).await, r#"{"error": "unauthorized"}"#);

        let revoked = policy
            .auth(&auth_parts("GET", Some("revoked-token")))
            .await
            .err()
            .unwrap();
        assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            body_text(*revoked).await,
            r#"{"error": "unauthorized: node token revoked"}"#
        );

        // Admin and node tokens both read the same policy document.
        assert!(
            policy
                .auth(&auth_parts("GET", Some("admin-token")))
                .await
                .unwrap()
                .is_none()
        );
        assert_eq!(
            policy
                .auth(&auth_parts("POST", Some("node-token")))
                .await
                .unwrap()
                .as_deref(),
            Some("node-a")
        );
        let admin = policy.handle(&read_parts()).await.unwrap();
        let node = policy.handle(&read_parts()).await.unwrap();
        assert_eq!(admin.status(), StatusCode::OK);
        assert_eq!(node.status(), StatusCode::OK);
        assert_eq!(body_text(admin).await, body_text(node).await);
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn inventory_read_creates_lazy_family_through_writer() {
        let dir = std::env::temp_dir().join(format!(
            "brigade-policy-inventory-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("hub.db");
        brigade_hub::schema::ownership::ensure(&path, None).unwrap();
        let pool = Arc::new(ReaderPool::open(&path, 1, 8).unwrap());
        let reader_only = Policy {
            readers: pool.clone(),
            lookups: pool.clone(),
            admin: digest("admin-token"),
            clock: None,
            writer: None,
            allow_admin_writes: false,
        };
        // Without a writer (for example a route test or disabled storage),
        // the read-only path keeps its existing proxy fallback.
        assert!(reader_only.handle(&inventory_parts()).await.is_none());
        let hub_writer = writer::Writer::start(
            writer::Config::new(path.clone()),
            Arc::new(writer::Arbiter::default()),
        )
        .unwrap();
        let policy = Policy {
            readers: pool,
            lookups: reader_only.lookups.clone(),
            admin: digest("admin-token"),
            clock: None,
            writer: Some(hub_writer),
            allow_admin_writes: false,
        };
        let response = policy.handle(&inventory_parts()).await.unwrap();
        assert_eq!(response.status(), StatusCode::OK);
        let body = body_text(response).await;
        assert!(
            body.contains(r#""schema": "brigade.fleet_model_inventory.snapshot.v1""#),
            "{body}"
        );
        let conn = rusqlite::Connection::open(&path).unwrap();
        brigade_hub::schema::check(&conn).unwrap();
        let tables: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM sqlite_schema WHERE type='table' AND name IN \
                 ('fleet_model_inventory_observations','fleet_model_inventory_projections', \
                  'fleet_model_inventory_aliases')",
                [],
                |row| row.get(0),
            )
            .unwrap();
        assert_eq!(tables, 3);
        let schema_version: i64 = conn
            .pragma_query_value(None, "schema_version", |row| row.get(0))
            .unwrap();
        drop(conn);
        let again = policy.handle(&inventory_parts()).await.unwrap();
        assert_eq!(again.status(), StatusCode::OK);
        let conn = rusqlite::Connection::open(&path).unwrap();
        assert_eq!(
            conn.pragma_query_value(None, "schema_version", |row| row.get::<_, i64>(0))
                .unwrap(),
            schema_version,
            "second inventory read changed schema"
        );
        drop(conn);
        drop(policy);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[tokio::test]
    async fn post_body_framing_and_proxy_decisions() {
        let path = temp_db();
        let pool =
            Arc::new(ReaderPool::open_unchecked(&path, 1, 8, Duration::from_secs(2)).unwrap());
        let policy = Policy {
            readers: pool.clone(),
            lookups: pool,
            admin: digest("admin-token"),
            clock: None,
            writer: None,
            allow_admin_writes: false,
        };
        let make = |body: &'static str, length: Option<&'static str>, token: Option<&str>| {
            let mut builder = Request::builder().method("POST").uri("/policy");
            if let Some(length) = length {
                builder = builder.header("content-length", length);
            }
            if let Some(token) = token {
                builder = builder.header("authorization", format!("Bearer {token}"));
            }
            builder.body(Body::from(body)).unwrap().into_parts().0
        };
        // Missing content-length and malformed JSON are plain refusals.
        let response = policy
            .handle_post(&make("{}", None, Some("admin-token")), None, b"{}")
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            body_text(response).await,
            r#"{"error": "bad Content-Length or Transfer-Encoding"}"#
        );
        let response = policy
            .handle_post(&make("{", Some("1"), Some("admin-token")), None, b"{")
            .await
            .unwrap();
        assert_eq!(response.status(), StatusCode::BAD_REQUEST);
        assert_eq!(
            body_text(response).await,
            r#"{"error": "body is not valid JSON"}"#
        );
        // An unported action returns None so main proxies it.
        let body = br#"{"action":"refresh"}"#;
        let response = policy
            .handle_post(
                &make(r#"{"action":"refresh"}"#, Some("21"), Some("admin-token")),
                None,
                body,
            )
            .await;
        assert!(response.is_none());
        let _ = std::fs::remove_file(path);
    }
}
