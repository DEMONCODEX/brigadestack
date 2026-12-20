//! Fleet policy reads and the read-only policy actions. Ports the request
//! core of `brigade.fleet_client_policy` with `show_policy`,
//! `read_seat_usage`, `show_owners`, `history_policy`, `status_policy`,
//! `status_inventory`, `resolve_policy`, `work_next` and `place`.
use crate::{
    client::{Credential, FleetClient, JsonObject, safe_text},
    error::FleetError,
    home,
    transport::{HubRequest, join, require_encrypted_or_loopback},
};
use hyper::Method;
use serde_json::{Value, json};
use std::time::Duration;

pub const POLICY_TIMEOUT: Duration = Duration::from_millis(2500);
pub const MAX_POLICY_RESPONSE_BYTES: usize = 512 * 1024;

/// `CLIENT_ERROR_CODES`: the closed set a policy failure can carry.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum PolicyCode {
    AuthFailed,
    PolicyUnsupported,
    RevisionConflict,
    Network,
    InvalidRequest,
    EnrollmentRequired,
    SeatUnresolved,
    SeatDisabled,
    TrainingDisallowed,
    AmbiguousSeat,
    Retired,
    PolicyBlocked,
    QuotaForbidden,
}

impl PolicyCode {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::AuthFailed => "auth-failed",
            Self::PolicyUnsupported => "policy-unsupported",
            Self::RevisionConflict => "revision-conflict",
            Self::Network => "network",
            Self::InvalidRequest => "invalid-request",
            Self::EnrollmentRequired => "enrollment-required",
            Self::SeatUnresolved => "seat-unresolved",
            Self::SeatDisabled => "seat-disabled",
            Self::TrainingDisallowed => "training-disallowed",
            Self::AmbiguousSeat => "ambiguous-seat",
            Self::Retired => "retired",
            Self::PolicyBlocked => "policy-blocked",
            Self::QuotaForbidden => "quota-forbidden",
        }
    }

    fn from_wire(code: &str) -> Option<Self> {
        const ALL: [PolicyCode; 13] = [
            PolicyCode::AuthFailed,
            PolicyCode::PolicyUnsupported,
            PolicyCode::RevisionConflict,
            PolicyCode::Network,
            PolicyCode::InvalidRequest,
            PolicyCode::EnrollmentRequired,
            PolicyCode::SeatUnresolved,
            PolicyCode::SeatDisabled,
            PolicyCode::TrainingDisallowed,
            PolicyCode::AmbiguousSeat,
            PolicyCode::Retired,
            PolicyCode::PolicyBlocked,
            PolicyCode::QuotaForbidden,
        ];
        ALL.into_iter().find(|c| c.as_str() == code)
    }

    /// Only `network` can succeed on a retry of the same request.
    pub fn is_retryable(self) -> bool {
        self == Self::Network
    }
}

/// `FleetPolicyClientError`.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PolicyError {
    pub code: PolicyCode,
    pub message: String,
    /// The HTTP status, when the hub answered.
    pub status: Option<u16>,
}

impl std::fmt::Display for PolicyError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}: {}", self.code.as_str(), self.message)
    }
}
impl std::error::Error for PolicyError {}

impl PolicyError {
    fn new(code: PolicyCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            status: None,
        }
    }
}

/// `_classify`: prefer the hub's `error.code` when it is a known one, else
/// derive the class from the status and drop the hub's text.
pub fn classify(status: u16, payload: &Value) -> PolicyError {
    let fallback = format!("hub returned HTTP {status}");
    let error = payload.get("error").filter(|e| e.is_object());
    let known = error
        .and_then(|e| e.get("code"))
        .and_then(Value::as_str)
        .and_then(PolicyCode::from_wire);
    let (code, message) = match known {
        Some(code) => {
            let message = error
                .and_then(|e| e.get("message"))
                .and_then(Value::as_str)
                .filter(|m| !m.is_empty())
                .map_or(fallback, safe_text);
            (code, message)
        }
        None => {
            let code = match status {
                401 | 403 => PolicyCode::AuthFailed,
                409 => PolicyCode::RevisionConflict,
                404 => PolicyCode::PolicyUnsupported,
                408 | 429 => PolicyCode::Network,
                s if s >= 500 => PolicyCode::Network,
                _ => PolicyCode::InvalidRequest,
            };
            (code, fallback)
        }
    };
    PolicyError {
        code,
        message,
        status: Some(status),
    }
}

pub type PolicyResult = Result<JsonObject, PolicyError>;

impl FleetClient {
    /// One policy request (`_request` then `_checked`). Only a 200 with a
    /// JSON object is a success.
    pub async fn policy_request(
        &self,
        method: Method,
        path: &str,
        admin: bool,
        body: Option<&Value>,
    ) -> PolicyResult {
        let network = |message: String| PolicyError::new(PolicyCode::Network, message);
        if self.settings.hub_url.is_empty() {
            return Err(network(home::NO_HUB.into()));
        }
        let which = if admin {
            Credential::Admin
        } else {
            Credential::NodeOrAdmin
        };
        let token = self.credential(which).map_err(|_| {
            let message = if admin {
                home::NO_ADMIN_TOKEN
            } else {
                "no fleet node or admin token configured"
            };
            PolicyError::new(PolicyCode::AuthFailed, message)
        })?;
        let hub = &self.settings.hub_url;
        require_encrypted_or_loopback(hub).map_err(|e| network(e.to_string()))?;
        let mut request = HubRequest::new(method, join(hub, path), token, POLICY_TIMEOUT)
            .limit(MAX_POLICY_RESPONSE_BYTES);
        if let Some(body) = body {
            request = request
                .json(body)
                .map_err(|e| PolicyError::new(PolicyCode::InvalidRequest, e.to_string()))?;
        }
        let response = match self.send(request).await {
            Ok(response) => response,
            Err(FleetError::ResponseTooLarge { .. }) => {
                return Err(network(
                    "fleet hub policy response exceeded the size limit".into(),
                ));
            }
            Err(error @ FleetError::Timeout { .. }) => return Err(network(error.to_string())),
            Err(error) => return Err(network(format!("fleet hub policy request failed: {error}"))),
        };
        match (response.status, response.json()) {
            (200, Some(Value::Object(payload))) => Ok(payload),
            (200, None) => Err(PolicyError {
                status: Some(200),
                ..network("fleet hub policy response was not valid JSON".into())
            }),
            (status, payload) => Err(classify(status, &payload.unwrap_or(Value::Null))),
        }
    }

    async fn policy_get(&self, path: &str) -> PolicyResult {
        self.policy_request(Method::GET, path, false, None).await
    }

    /// `show_policy`: `GET /policy`.
    pub async fn show_policy(&self) -> PolicyResult {
        self.policy_get("/policy").await
    }
    /// `read_seat_usage`: `GET /models/usage`. Never touches a lease.
    pub async fn read_seat_usage(&self) -> PolicyResult {
        self.policy_get("/models/usage").await
    }
    /// `show_owners`: `GET /owners`.
    pub async fn show_owners(&self) -> PolicyResult {
        self.policy_get("/owners").await
    }
    /// `history_policy`: `GET /policy?history=1&limit=<n>`. Python's default
    /// limit is 50.
    pub async fn history_policy(&self, limit: u32) -> PolicyResult {
        self.policy_get(&format!("/policy?history=1&limit={limit}"))
            .await
    }
    /// `status_policy`: `GET /policy/status`.
    pub async fn status_policy(&self) -> PolicyResult {
        self.policy_get("/policy/status").await
    }
    /// `status_inventory`: `GET /policy/inventory`.
    pub async fn status_inventory(&self) -> PolicyResult {
        self.policy_get("/policy/inventory").await
    }

    /// `post_policy`: `POST /policy` with an action body. The typed helpers
    /// below cover the read-only actions; any other action goes through
    /// here with the body the Python client documents.
    pub async fn post_policy(&self, body: &Value, admin: bool) -> PolicyResult {
        self.policy_request(Method::POST, "/policy", admin, Some(body))
            .await
    }

    /// `resolve_policy`: the route a session should use. Read-only unless
    /// the hub's policy records the decision.
    pub async fn resolve_policy(&self, request: &ResolveRequest) -> PolicyResult {
        let mut body = json!({
            "action": "resolve",
            "consumer": request.consumer,
            "repo_identity": request.repo,
            "session_id": request.session_id,
            "origin": request.origin,
        });
        if let Some(overrides) = request.overrides.as_ref().filter(|o| !o.is_empty()) {
            body["overrides"] = json!(overrides);
        }
        let text = |value: &Option<String>| value.clone().filter(|v| !v.is_empty());
        if let Some(reason) = text(&request.override_reason) {
            body["override_reason"] = json!(reason);
        }
        if let Some(decision) = text(&request.decision_id) {
            body["decision_id"] = json!(decision);
        }
        self.post_policy(&body, false).await
    }

    /// `work_next`: the next eligible burn item with a dry-run route. Never
    /// reserves or dispatches. Python's defaults are `brigade-run` and
    /// `general`.
    pub async fn work_next(&self, consumer: &str, workload: &str) -> PolicyResult {
        let body = json!({"action": "work-next", "consumer": consumer, "workload": workload});
        self.post_policy(&body, false).await
    }

    /// `place`: advisory and read-only. Which machine should run a new
    /// child agent for `repo`.
    pub async fn place(&self, repo: &str, threshold: Option<f64>) -> PolicyResult {
        let mut body = json!({"action": "place", "repo": repo});
        if let Some(threshold) = threshold {
            body["threshold"] = json!(threshold);
        }
        self.post_policy(&body, false).await
    }
}

/// The arguments of [`FleetClient::resolve_policy`].
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ResolveRequest {
    pub consumer: String,
    pub repo: Option<String>,
    pub session_id: String,
    pub origin: String,
    pub overrides: Option<JsonObject>,
    pub override_reason: Option<String>,
    pub decision_id: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_known_hub_code_wins_and_an_unknown_one_falls_back_to_the_status() {
        let known = classify(
            409,
            &json!({"error": {"code": "seat-disabled", "message": "seat\u{7} off"}}),
        );
        assert_eq!(known.code, PolicyCode::SeatDisabled);
        assert_eq!(known.message, "seat off");
        assert_eq!(known.status, Some(409));
        let blank = classify(403, &json!({"error": {"code": "retired", "message": ""}}));
        assert_eq!(
            (blank.code, blank.message.as_str()),
            (PolicyCode::Retired, "hub returned HTTP 403")
        );
        // An unknown code never lends its message.
        let unknown = classify(
            409,
            &json!({"error": {"code": "made-up", "message": "leak"}}),
        );
        assert_eq!(unknown.code, PolicyCode::RevisionConflict);
        assert_eq!(unknown.message, "hub returned HTTP 409");
        for (status, code) in [
            (401, PolicyCode::AuthFailed),
            (403, PolicyCode::AuthFailed),
            (404, PolicyCode::PolicyUnsupported),
            (409, PolicyCode::RevisionConflict),
            (408, PolicyCode::Network),
            (429, PolicyCode::Network),
            (500, PolicyCode::Network),
            (503, PolicyCode::Network),
            (400, PolicyCode::InvalidRequest),
            (422, PolicyCode::InvalidRequest),
            (200, PolicyCode::InvalidRequest),
        ] {
            assert_eq!(
                classify(status, &json!({"error": "text"})).code,
                code,
                "{status}"
            );
        }
        assert!(PolicyCode::Network.is_retryable());
        assert!(!PolicyCode::AuthFailed.is_retryable());
        assert_eq!(
            PolicyCode::from_wire("quota-forbidden"),
            Some(PolicyCode::QuotaForbidden)
        );
    }
}
