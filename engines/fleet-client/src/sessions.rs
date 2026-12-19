//! Interactive session presence on `POST /sessions`. Ports `_post_session`,
//! `upsert_session` and `end_session`.
//!
//! A session write never fails loudly and never spools. Every ordinary
//! failure is a bounded, non-secret reason.
use crate::{
    client::{FleetClient, JsonObject},
    error::FleetError,
    node,
    reads::REPORT_TIMEOUT,
    transport::{HubRequest, join, require_encrypted_or_loopback},
};
use hyper::Method;
use serde_json::{Value, json};

/// `fleet_session_presence.DEFAULT_TTL_SECONDS`.
pub const DEFAULT_SESSION_TTL_SECONDS: u64 = 900;

/// One interactive session, as the Python `SessionSnapshot` publishes it.
#[derive(Clone, Debug, PartialEq)]
pub struct SessionSnapshot {
    pub harness: String,
    pub session_id: String,
    pub repo_identity: String,
    pub identity_scope: String,
    pub repo_label: String,
    /// `None` sends `null`, which the hub accepts only with a
    /// `cloud_context`.
    pub checkout_path: Option<String>,
    pub branch: Option<String>,
    pub dirty_paths: Vec<String>,
    pub dirty_truncated: bool,
    /// Defaults to [`DEFAULT_SESSION_TTL_SECONDS`].
    pub ttl_seconds: u64,
    /// Version 1 cloud context. Requires the node token. Version 2 task
    /// reports need a stored readback and are not ported; they are refused.
    pub cloud_context: Option<JsonObject>,
    /// For the `t3` harness: `Some(None)` sends an explicit `null`.
    pub provider_link: Option<Option<JsonObject>>,
    /// REX presence fields, already filtered to the hub's allowed keys.
    pub rex_metadata: Option<JsonObject>,
}

impl Default for SessionSnapshot {
    fn default() -> Self {
        Self {
            harness: String::new(),
            session_id: String::new(),
            repo_identity: String::new(),
            identity_scope: String::new(),
            repo_label: String::new(),
            checkout_path: None,
            branch: None,
            dirty_paths: Vec::new(),
            dirty_truncated: false,
            ttl_seconds: DEFAULT_SESSION_TTL_SECONDS,
            cloud_context: None,
            provider_link: None,
            rex_metadata: None,
        }
    }
}

/// The outcome of one session write.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SessionWriteResult {
    pub ok: bool,
    /// `timeout`, `connection_error`, `http_status:<n>`, `hub_unconfigured`,
    /// `node_auth_required`, `unknown_node_identity`, `token-file-refused`,
    /// `task_report_unported`, or another bounded label. `None` when `ok`.
    pub reason: Option<String>,
}

impl SessionWriteResult {
    fn ok() -> Self {
        Self {
            ok: true,
            reason: None,
        }
    }
    fn failed(reason: impl Into<String>) -> Self {
        Self {
            ok: false,
            reason: Some(reason.into()),
        }
    }
    /// The result for a failure before the request, such as a refused token
    /// file while loading settings.
    pub fn from_error(error: &FleetError) -> Self {
        Self::failed(match error {
            FleetError::Timeout { .. } => "timeout".to_string(),
            FleetError::Connect(_) | FleetError::Transport(_) => "connection_error".into(),
            FleetError::Http { status, .. } => format!("http_status:{status}"),
            FleetError::TokenFile(_) => "token-file-refused".into(),
            FleetError::RelativeBrigadeHome => "RelativeBrigadeHomeError".into(),
            _ => "FleetClientError".into(),
        })
    }
}

/// `_session_request_body`: the exact wire fields.
pub fn session_request_body(
    snapshot: &SessionSnapshot,
    action: &str,
    node_id: Option<&str>,
) -> Value {
    let mut body = JsonObject::new();
    body.insert("action".into(), json!(action));
    body.insert("harness".into(), json!(snapshot.harness));
    body.insert("session_id".into(), json!(snapshot.session_id));
    body.insert("repo_identity".into(), json!(snapshot.repo_identity));
    if let Some(node_id) = node_id {
        body.insert("node_id".into(), json!(node_id));
    }
    if action == "end" {
        return Value::Object(body);
    }
    if let Some(context) = &snapshot.cloud_context {
        body.insert("cloud_context".into(), json!(context));
    }
    if snapshot.harness == "t3" {
        if let Some(link) = &snapshot.provider_link {
            body.insert("provider_link".into(), json!(link));
        }
    }
    if let Some(rex) = &snapshot.rex_metadata {
        body.extend(rex.clone());
    }
    body.insert("identity_scope".into(), json!(snapshot.identity_scope));
    body.insert("repo_label".into(), json!(snapshot.repo_label));
    body.insert("checkout_path".into(), json!(snapshot.checkout_path));
    body.insert("branch".into(), json!(snapshot.branch));
    body.insert("dirty_paths".into(), json!(snapshot.dirty_paths));
    body.insert("dirty_truncated".into(), json!(snapshot.dirty_truncated));
    body.insert("ttl_seconds".into(), json!(snapshot.ttl_seconds));
    Value::Object(body)
}

impl FleetClient {
    async fn post_session(&self, snapshot: &SessionSnapshot, action: &str) -> SessionWriteResult {
        let cloud = snapshot.cloud_context.is_some();
        let token = if cloud {
            if self.settings.node_token.is_empty() {
                return SessionWriteResult::failed("node_auth_required");
            }
            &self.settings.node_token
        } else {
            self.settings.token()
        };
        let hub = &self.settings.hub_url;
        if hub.is_empty() {
            return SessionWriteResult::failed("hub_unconfigured");
        }
        if cloud && require_encrypted_or_loopback(hub).is_err() {
            return SessionWriteResult::failed("FleetClientError");
        }
        // A shared admin token names no node, so the body must.
        let node_id = if !cloud && self.settings.uses_shared_token() {
            if !node::node_id_is_claimable(&self.node_id) {
                return SessionWriteResult::failed("unknown_node_identity");
            }
            Some(self.node_id.as_str())
        } else {
            None
        };
        let body = session_request_body(snapshot, action, node_id);
        let request = HubRequest::new(Method::POST, join(hub, "/sessions"), token, REPORT_TIMEOUT)
            .json(&body);
        let response = match request {
            Ok(request) => self.send(request).await,
            Err(error) => Err(error),
        };
        match response {
            Ok(response) if response.status == 200 => SessionWriteResult::ok(),
            Ok(response) => SessionWriteResult::failed(format!("http_status:{}", response.status)),
            Err(error) => SessionWriteResult::from_error(&error),
        }
    }

    /// `publish_session` / `upsert_session`: refresh one interactive session.
    pub async fn publish_session(&self, snapshot: &SessionSnapshot) -> SessionWriteResult {
        let version = snapshot
            .cloud_context
            .as_ref()
            .and_then(|c| c.get("version"));
        if version.and_then(Value::as_i64) == Some(2) {
            return SessionWriteResult::failed("task_report_unported");
        }
        self.post_session(snapshot, "upsert").await
    }

    /// `end_session`: end one interactive session.
    pub async fn end_session(&self, snapshot: &SessionSnapshot) -> SessionWriteResult {
        self.post_session(snapshot, "end").await
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn snapshot() -> SessionSnapshot {
        SessionSnapshot {
            harness: "claude".into(),
            session_id: "s-1".into(),
            repo_identity: "github.com/o/r".into(),
            identity_scope: "remote".into(),
            repo_label: "r".into(),
            checkout_path: Some("/w/r".into()),
            branch: None,
            dirty_paths: vec!["a.py".into()],
            dirty_truncated: false,
            ttl_seconds: 120,
            ..SessionSnapshot::default()
        }
    }

    #[test]
    fn the_upsert_body_has_exactly_the_python_fields() {
        assert_eq!(
            session_request_body(&snapshot(), "upsert", Some("node-a")),
            serde_json::from_str::<Value>(r#"{"action":"upsert","harness":"claude","session_id":"s-1","repo_identity":"github.com/o/r","node_id":"node-a","identity_scope":"remote","repo_label":"r","checkout_path":"/w/r","branch":null,"dirty_paths":["a.py"],"dirty_truncated":false,"ttl_seconds":120}"#).unwrap()
        );
    }

    #[test]
    fn an_end_body_carries_only_the_identity() {
        let mut snapshot = snapshot();
        snapshot.cloud_context = Some(JsonObject::new());
        assert_eq!(
            session_request_body(&snapshot, "end", None),
            json!({"action":"end","harness":"claude","session_id":"s-1","repo_identity":"github.com/o/r"})
        );
    }

    #[test]
    fn provider_link_is_sent_only_for_t3_and_may_be_null() {
        let mut snapshot = snapshot();
        snapshot.provider_link = Some(None);
        assert!(
            session_request_body(&snapshot, "upsert", None)
                .get("provider_link")
                .is_none()
        );
        snapshot.harness = "t3".into();
        assert_eq!(
            session_request_body(&snapshot, "upsert", None).get("provider_link"),
            Some(&Value::Null)
        );
    }
}
