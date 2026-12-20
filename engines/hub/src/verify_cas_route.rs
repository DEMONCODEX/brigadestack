//! Authenticated `/verify-cas` HTTP route for Hub-shared per-nodeid CAS.
//!
//! Shadow/opt-in only: active only when `--verify-cas-config` (or
//! `BRIGADE_VERIFY_CAS_CONFIG`) is configured. Absent configuration leaves
//! default Hub behavior completely unchanged.
//!
//! Auth happens before any body byte is read. Only `CallerRole::VerifierPrincipal`
//! may write entries/bundles, purge escape siblings, or clear volatile flags;
//! `CallerRole::Reader` is strictly read-only.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use axum::http::request::Parts;
use axum::http::{HeaderValue, Method, StatusCode, header};
use axum::response::{IntoResponse, Response};
use brigade_verify_engine::{SignedCasBundle, SignedCasEntry};
use serde::Deserialize;

use crate::verify_cas::{CallerRole, HubCasError, HubCasStore};

/// Maximum accepted request body size for `/verify-cas` (8 MiB, matching Hub BODY_LIMIT).
pub const VERIFY_CAS_BODY_LIMIT: usize = 8 * 1024 * 1024;

#[derive(Clone)]
pub struct VerifyCasRoute {
    store: Arc<HubCasStore>,
}

#[derive(Debug, Deserialize)]
#[serde(tag = "action", rename_all = "snake_case")]
enum VerifyCasRequest {
    PutEntry {
        entry: Box<SignedCasEntry>,
    },
    PutBundle {
        bundle: SignedCasBundle,
    },
    Get {
        key_hex: String,
    },
    ExportBundle {
        #[serde(default)]
        key_hexes: Option<Vec<String>>,
    },
    Stats,
    PurgeEscape {
        key_hex: String,
        closure_hash: String,
        nodeid: String,
        reason: String,
    },
    VolatileList,
    VolatileClear {
        nodeid: String,
    },
    AuditLog {
        #[serde(default)]
        limit: Option<usize>,
    },
}

impl VerifyCasRoute {
    pub fn new(store: Arc<HubCasStore>) -> Self {
        Self { store }
    }

    pub fn route(path: &str) -> bool {
        path == "/verify-cas"
    }

    /// Authenticate and validate method/headers before any body byte is read.
    pub fn admit(&self, parts: &Parts) -> Result<CallerRole, Box<Response>> {
        if parts.method != Method::POST {
            return Err(Box::new(json_response(
                StatusCode::METHOD_NOT_ALLOWED,
                serde_json::json!({ "error": "method not allowed; use POST /verify-cas" }),
            )));
        }
        if let Some(q) = parts.uri.query() {
            if q.split('&').any(|pair| {
                pair.split('=').next().is_some_and(|k| {
                    k.eq_ignore_ascii_case("token") || k.eq_ignore_ascii_case("access_token")
                })
            }) {
                return Err(Box::new(json_response(
                    StatusCode::UNAUTHORIZED,
                    serde_json::json!({ "error": "query tokens are refused; use Authorization: Bearer" }),
                )));
            }
        }
        let token = parts
            .headers
            .get(header::AUTHORIZATION)
            .and_then(|v| v.to_str().ok())
            .and_then(|v| v.strip_prefix("Bearer "))
            .map(str::trim)
            .filter(|t| !t.is_empty());
        let Some(token) = token else {
            return Err(Box::new(json_response(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({ "error": "missing or invalid Authorization: Bearer token" }),
            )));
        };
        let Some(role) = self.store.authenticate(token) else {
            return Err(Box::new(json_response(
                StatusCode::UNAUTHORIZED,
                serde_json::json!({ "error": "unauthorized verify-cas token" }),
            )));
        };
        if let Some(len) = parts
            .headers
            .get(header::CONTENT_LENGTH)
            .and_then(|v| v.to_str().ok())
            .and_then(|s| s.parse::<usize>().ok())
        {
            if len > VERIFY_CAS_BODY_LIMIT {
                return Err(Box::new(json_response(
                    StatusCode::PAYLOAD_TOO_LARGE,
                    serde_json::json!({ "error": "verify-cas request body too large" }),
                )));
            }
        }
        Ok(role)
    }

    pub fn handle(&self, role: CallerRole, body: &[u8]) -> Response {
        let req: VerifyCasRequest = match serde_json::from_slice(body) {
            Ok(req) => req,
            Err(e) => {
                return json_response(
                    StatusCode::BAD_REQUEST,
                    serde_json::json!({ "error": format!("invalid verify-cas request JSON: {e}") }),
                );
            }
        };
        let now = now_unix();
        match req {
            VerifyCasRequest::PutEntry { entry } => {
                if role != CallerRole::VerifierPrincipal {
                    return forbidden_verifier_only();
                }
                let actor = entry.signer_principal_id.clone();
                let key_hex = entry.entry.key.key_hex.clone();
                match self.store.put_signed_entry(&entry, &actor, now) {
                    Ok(()) => json_response(
                        StatusCode::OK,
                        serde_json::json!({ "stored": true, "key_hex": key_hex }),
                    ),
                    Err(e) => map_store_err(e),
                }
            }
            VerifyCasRequest::PutBundle { bundle } => {
                if role != CallerRole::VerifierPrincipal {
                    return forbidden_verifier_only();
                }
                match self
                    .store
                    .put_signed_bundle(&bundle, "verifier-principal", now)
                {
                    Ok(report) => json_response(StatusCode::OK, serde_json::json!(report)),
                    Err(e) => map_store_err(e),
                }
            }
            VerifyCasRequest::Get { key_hex } => match self.store.get_verified(&key_hex) {
                Ok(entry) => json_response(StatusCode::OK, serde_json::json!({ "entry": entry })),
                Err(e) => map_store_err(e),
            },
            VerifyCasRequest::ExportBundle { key_hexes } => {
                match self.store.export_verified_bundle(key_hexes.as_deref(), now) {
                    Ok(bundle) => json_response(StatusCode::OK, serde_json::json!(bundle)),
                    Err(e) => map_store_err(e),
                }
            }
            VerifyCasRequest::Stats => match self.store.stats() {
                Ok(stats) => json_response(StatusCode::OK, serde_json::json!(stats)),
                Err(e) => map_store_err(e),
            },
            VerifyCasRequest::PurgeEscape {
                key_hex,
                closure_hash,
                nodeid,
                reason,
            } => {
                if role != CallerRole::VerifierPrincipal {
                    return forbidden_verifier_only();
                }
                match self.store.purge_escape_siblings(
                    &key_hex,
                    &closure_hash,
                    &nodeid,
                    &reason,
                    "verifier-principal",
                    now,
                ) {
                    Ok(report) => json_response(StatusCode::OK, serde_json::json!(report)),
                    Err(e) => map_store_err(e),
                }
            }
            VerifyCasRequest::VolatileList => match self.store.list_volatile() {
                Ok(list) => json_response(StatusCode::OK, serde_json::json!({ "volatile": list })),
                Err(e) => map_store_err(e),
            },
            VerifyCasRequest::VolatileClear { nodeid } => {
                if role != CallerRole::VerifierPrincipal {
                    return forbidden_verifier_only();
                }
                match self
                    .store
                    .clear_volatile(&nodeid, "verifier-principal", now)
                {
                    Ok(cleared) => json_response(
                        StatusCode::OK,
                        serde_json::json!({ "nodeid": nodeid, "cleared": cleared }),
                    ),
                    Err(e) => map_store_err(e),
                }
            }
            VerifyCasRequest::AuditLog { limit } => {
                match self.store.list_audit_log(limit.unwrap_or(100)) {
                    Ok(events) => {
                        json_response(StatusCode::OK, serde_json::json!({ "events": events }))
                    }
                    Err(e) => map_store_err(e),
                }
            }
        }
    }
}

fn forbidden_verifier_only() -> Response {
    json_response(
        StatusCode::FORBIDDEN,
        serde_json::json!({ "error": "verifier principal authorization required for write/purge actions" }),
    )
}

fn map_store_err(err: HubCasError) -> Response {
    let status = match &err {
        HubCasError::Verification(_) => StatusCode::UNPROCESSABLE_ENTITY,
        HubCasError::Config(_) => StatusCode::BAD_REQUEST,
        HubCasError::Storage(_) => StatusCode::INTERNAL_SERVER_ERROR,
    };
    json_response(status, serde_json::json!({ "error": err.to_string() }))
}

fn json_response(status: StatusCode, body: serde_json::Value) -> Response {
    let mut response = (status, body.to_string()).into_response();
    response.headers_mut().insert(
        header::CONTENT_TYPE,
        HeaderValue::from_static("application/json"),
    );
    response
}

fn now_unix() -> i64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs() as i64)
        .unwrap_or(0)
}
