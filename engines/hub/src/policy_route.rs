//! Native route seam for the policy reads (`GET /policy`, `/policy/status`,
//! `/policy/inventory`). Selected by `--route-mode policy=native`; the default
//! stays proxy. `POST /policy` and the browser routes stay on Python.
use crate::registration::{Reply, digest};
use axum::{
    body::Body,
    http::{Response, request::Parts},
};
use brigade_hub::{
    claims::{self, ReadConnection},
    policy::{self, Outcome},
    read::ReaderPool,
};
use std::sync::Arc;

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

impl Policy {
    pub fn route(method: &str, path: &str) -> bool {
        method == "GET" && matches!(path, "/policy" | "/policy/status" | "/policy/inventory")
    }
    /// `refuse_missing_bearer` then `_caller`: a missing bearer gets the
    /// policy-shaped 401, any presented token is checked against admin/node
    /// rows on the lookup pool and gets the generic `_caller` refusal.
    pub async fn auth(&self, parts: &Parts) -> Result<(), Box<Response<Body>>> {
        let Some(key) = key(parts) else {
            return Err(Box::new(missing_bearer()));
        };
        let admin = self.admin.clone();
        match self
            .lookups
            .submit(move |c| claims::caller(&ReadConnection(c), &key, &admin, false, false))
            .await
        {
            Ok(Ok(_)) => Ok(()),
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
    /// `None` leaves the request to the Python upstream (the Python-only
    /// fallbacks inside the policy read itself, or the handler disabled).
    pub async fn handle(&self, parts: &Parts) -> Option<Response<Body>> {
        let path = parts.uri.path().to_owned();
        let query = parts.uri.query().map(str::to_owned);
        let clock = self.clock.clone();
        let result = self
            .readers
            .submit(move |c| {
                Ok(policy::handle_get(
                    c,
                    &path,
                    query.as_deref(),
                    clock.as_deref(),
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
}

#[cfg(test)]
mod tests {
    use super::*;
    use axum::body::Body;
    use axum::http::{Request, StatusCode};
    use std::time::Duration;

    fn auth_parts(token: Option<&str>) -> Parts {
        let mut builder = Request::builder().method("GET").uri("/policy");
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
    fn route_names_only_the_three_policy_reads() {
        assert!(Policy::route("GET", "/policy"));
        assert!(Policy::route("GET", "/policy/status"));
        assert!(Policy::route("GET", "/policy/inventory"));
        assert!(!Policy::route("POST", "/policy"));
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
        };

        let missing = policy.auth(&auth_parts(None)).await.err().unwrap();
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
            .auth(&auth_parts(Some("bogus-token")))
            .await
            .err()
            .unwrap();
        assert_eq!(invalid.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(body_text(*invalid).await, r#"{"error": "unauthorized"}"#);

        let revoked = policy
            .auth(&auth_parts(Some("revoked-token")))
            .await
            .err()
            .unwrap();
        assert_eq!(revoked.status(), StatusCode::UNAUTHORIZED);
        assert_eq!(
            body_text(*revoked).await,
            r#"{"error": "unauthorized: node token revoked"}"#
        );

        // Admin and node tokens both read the same policy document.
        assert!(policy.auth(&auth_parts(Some("admin-token"))).await.is_ok());
        assert!(policy.auth(&auth_parts(Some("node-token"))).await.is_ok());
        let admin = policy.handle(&read_parts()).await.unwrap();
        let node = policy.handle(&read_parts()).await.unwrap();
        assert_eq!(admin.status(), StatusCode::OK);
        assert_eq!(node.status(), StatusCode::OK);
        assert_eq!(body_text(admin).await, body_text(node).await);
        let _ = std::fs::remove_file(path);
    }
}
