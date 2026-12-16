//! Native Worklore read seam. Selected by `--route-mode work=native`; the
//! default stays proxy. Only the ported GET reads run natively; mutations and
//! unported subroutes return `Proxy` to the Python upstream.
use crate::registration::{Reply, digest};
use axum::{
    body::Body,
    http::{Response, request::Parts},
};
use brigade_hub::{
    claims,
    read::ReaderPool,
    worklore::{self, Outcome},
};
use std::sync::Arc;

#[derive(Clone)]
pub struct Worklore {
    pub readers: Arc<ReaderPool>,
    /// Credential reads only: token validation shares the lookup pool.
    pub lookups: Arc<ReaderPool>,
    /// Admin token digest.
    pub admin: String,
    /// Acceptance clock shared with the managed upstream.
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

impl Worklore {
    pub fn route(method: &str, path: &str) -> bool {
        method == "GET" && (path == "/work" || path.starts_with("/work/"))
    }
    /// Python checks the Worklore feature gate before `_caller`; a disabled
    /// gate answers `404 {"error": "not found"}` for every `/work` request.
    pub async fn auth(&self, parts: &Parts) -> Result<Option<String>, Box<Response<Body>>> {
        if !worklore::enabled() {
            return Err(Box::new(Reply::error(404, "not found").response()));
        }
        let Some(key) = key(parts) else {
            return Err(Box::new(Reply::error(401, "unauthorized").response()));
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
    /// intact (unported GET subroutes and unknown `/work` paths).
    pub async fn handle(&self, parts: &Parts, caller: Option<String>) -> Option<Response<Body>> {
        let path = parts.uri.path().to_owned();
        let query = parts.uri.query().map(str::to_owned);
        let clock = self.clock.clone();
        let result = self
            .readers
            .submit(move |c| {
                Ok(worklore::handle_get(
                    c,
                    &path,
                    query.as_deref(),
                    caller.as_deref(),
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
    use axum::http::Request;

    #[test]
    fn route_matches_only_get_work_paths() {
        assert!(Worklore::route("GET", "/work"));
        assert!(Worklore::route("GET", "/work/items"));
        assert!(Worklore::route("GET", "/work/queue/ready"));
        assert!(!Worklore::route("POST", "/work/items"));
        assert!(!Worklore::route("PATCH", "/work/items/x"));
        assert!(!Worklore::route("DELETE", "/work/items/x"));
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
}
