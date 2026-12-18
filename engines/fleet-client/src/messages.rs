//! Fleet message read paths on `POST /messages`, and the credential that
//! authorizes them. Ports `brigade.fleet_client_message_credentials` and the
//! online operations of `brigade.fleet_client_messages`: `list`, `sent`,
//! `count`, `identity` and `ack`.
//!
//! Sending, replying and the offline spool are not ported.
use crate::{
    client::{FleetClient, JsonObject, object},
    error::{FleetError, Result},
    home::{self, Env, Secret, SettingsRequest, open_nonblocking},
    node,
    transport::{HubRequest, join, require_encrypted_or_loopback},
};
use hyper::Method;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::{io::Read, path::Path, time::Duration};
use subtle::ConstantTimeEq;

pub const MESSAGE_RESPONSE_LIMIT: usize = 8 * 1024 * 1024;
/// `FLUSH_TIMEOUT_SECONDS`: the default for one message request.
pub const MESSAGE_TIMEOUT: Duration = Duration::from_secs(5);
pub const MAX_WAIT_MS: u64 = 20_000;
pub const MAX_PAGE_MESSAGES: usize = 100;

/// The closed set of codes a message failure can carry (`MESSAGE_CODES`,
/// without the MCP event codes, which no ported operation produces).
pub const MESSAGE_CODES: &[&str] = &[
    "message_recipient_not_permitted",
    "message_sender_recipient_quota",
    "message_recipient_quota",
    "message_sender_quota",
    "message_wait_capped",
    "paging_snapshot_capacity",
    "paging_continuation_unsupported",
    "paging_cursor_expired",
    "question_station_busy",
    "question_operator_invalid",
    "question_request_conflict",
    "question_not_owned",
    "message_recipient_inactive",
    "message_recipient_unknown",
    "message_sender_inactive",
    "message_identity_peers_unsupported",
    "message_unread_count_unsupported",
    "message_authorization_unavailable",
    "message_not_found",
    "message_timestamp_future",
    "token_file_invalid",
    "admin_token_refused",
    "token_scope_changed",
    "spool_conflict",
    "client_id_invalid",
    "invalid_argument",
    "hub_unavailable",
    "principal_enrollment_changed",
    "principal_enrollment_revoked",
    "principal_enrollment_grants_changed",
    "relative_brigade_home",
];

fn credential(code: &'static str, message: &str) -> FleetError {
    FleetError::Credential {
        code,
        message: message.into(),
    }
}

fn token_file_invalid() -> FleetError {
    credential(
        "token_file_invalid",
        "message token file must be a private, owned regular file containing a valid token",
    )
}

/// `read_message_token_file`: a private regular file of at most 4096 bytes
/// holding exactly `[A-Za-z0-9_-]{32,512}`. The final path component is
/// never followed, and the content is not trimmed.
pub fn read_message_token_file(path: &Path) -> Result<Secret> {
    read_token(path).ok_or_else(token_file_invalid)
}

fn read_token(path: &Path) -> Option<Secret> {
    if std::fs::symlink_metadata(path)
        .ok()?
        .file_type()
        .is_symlink()
    {
        return None;
    }
    let file = open_nonblocking(path, true).ok()?;
    let meta = file.metadata().ok()?;
    if !meta.is_file() || meta.len() > 4096 || !private(&meta) {
        return None;
    }
    let mut raw = Vec::new();
    file.take(4097).read_to_end(&mut raw).ok()?;
    let valid = (32..=512).contains(&raw.len())
        && raw
            .iter()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'));
    valid.then(|| Secret::new(String::from_utf8(raw).expect("checked ASCII")))
}

#[cfg(unix)]
fn private(meta: &std::fs::Metadata) -> bool {
    use std::os::unix::fs::MetadataExt;
    meta.uid() == home::effective_uid() && meta.mode() & 0o077 == 0
}
#[cfg(not(unix))]
fn private(_meta: &std::fs::Metadata) -> bool {
    true
}

/// `message_scope`: the opaque identity of a (hub, credential) pair.
/// SHA-256 over `brigade-message-scope-v1` and each part with a four-byte
/// big-endian length, so no two pairs collide.
pub fn message_scope(hub: &str, token: &Secret) -> String {
    let mut hasher = Sha256::new();
    hasher.update(b"brigade-message-scope-v1");
    for part in [hub.trim_end_matches('/'), token.expose()] {
        hasher.update((part.len() as u32).to_be_bytes());
        hasher.update(part.as_bytes());
    }
    hasher
        .finalize()
        .iter()
        .map(|b| format!("{b:02x}"))
        .collect()
}

/// Where a message operation's credential comes from.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub enum MessageCredential {
    /// The explicit file, else `BRIGADE_FLEET_MESSAGE_TOKEN_FILE`, else the
    /// node token.
    #[default]
    Default,
    /// This token file.
    File(String),
    /// The node token, ignoring any message token file.
    Node,
    /// The node token, and refuse to run at all while
    /// `BRIGADE_FLEET_MESSAGE_TOKEN_FILE` is set (`node_only`).
    NodeOnly,
}

/// One operation's immutable transport authority (`MessageAuthority`).
///
/// It is captured once and never re-read to choose a credential. It is
/// re-read only to compare, so a credential that changes mid-operation ends
/// the operation with `token_scope_changed`. `Debug` prints nothing secret.
/// Never persist it.
#[derive(Clone, PartialEq, Eq)]
pub struct MessageAuthority {
    hub: String,
    token: Secret,
    node_id: String,
    source: MessageCredential,
}

impl std::fmt::Debug for MessageAuthority {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("MessageAuthority(<redacted>)")
    }
}

/// `message_settings`: hub, token and the node id that scopes local state.
fn message_settings(env: &Env, source: &MessageCredential) -> Result<(String, Secret, String)> {
    // A relative home would let the working directory choose the hub and
    // the node credential, so it is refused before anything is read.
    env.fleet_config_path(true)?;
    let path = match source {
        MessageCredential::Node | MessageCredential::NodeOnly => None,
        MessageCredential::File(file) => Some(std::ffi::OsString::from(file)),
        MessageCredential::Default => env.message_token_file.clone(),
    };
    let request = SettingsRequest {
        include_node: path.is_none(),
        optional_admin: true,
        ..SettingsRequest::default()
    };
    let settings = home::load_fleet_settings(env, request)?;
    if settings.hub_url.is_empty() {
        return Err(FleetError::Config(home::NO_HUB.into()));
    }
    let token = match &path {
        Some(path) => read_message_token_file(Path::new(path))?,
        None if settings.node_token.is_empty() => {
            return Err(FleetError::Config("no fleet node token configured".into()));
        }
        None => settings.node_token.clone(),
    };
    let admin = &settings.admin_token;
    if !admin.is_empty() && bool::from(token.expose().as_bytes().ct_eq(admin.expose().as_bytes())) {
        return Err(credential(
            "admin_token_refused",
            "admin credentials cannot be used for message operations",
        ));
    }
    let mut scope = node::resolve_node_id(env);
    if path.is_some() && scope == node::UNKNOWN_NODE_ID {
        scope = "message-principal".into();
    }
    Ok((settings.hub_url, token, scope))
}

impl MessageAuthority {
    /// `MessageAuthority.capture`. An unconfigured hub or node token stays a
    /// [`FleetError::Config`]; a relative home stays
    /// [`FleetError::RelativeBrigadeHome`]; a refused token file becomes
    /// `token_file_invalid`.
    pub fn capture(env: &Env, source: MessageCredential) -> Result<Self> {
        if source == MessageCredential::NodeOnly && env.message_token_file.is_some() {
            return Err(credential(
                "token_file_invalid",
                "message credential invalid",
            ));
        }
        let (hub, token, node_id) = message_settings(env, &source).map_err(closed)?;
        Ok(Self {
            hub,
            token,
            node_id,
            source,
        })
    }

    /// `MessageAuthority.validate`: read the current credentials only to
    /// compare them with the captured ones.
    pub fn validate(&self, env: &Env) -> Result<()> {
        if self.source == MessageCredential::NodeOnly && env.message_token_file.is_some() {
            return Err(credential(
                "token_file_invalid",
                "message credential invalid",
            ));
        }
        let (hub, token, node_id) =
            message_settings(env, &self.source).map_err(|error| match error {
                FleetError::Config(_) => {
                    credential("token_file_invalid", "message credential invalid")
                }
                other => closed(other),
            })?;
        let same = message_scope(&hub, &token)
            .as_bytes()
            .ct_eq(self.scope().as_bytes());
        if !bool::from(same) || node_id != self.node_id {
            return Err(credential(
                "token_scope_changed",
                "message credential changed",
            ));
        }
        Ok(())
    }

    /// The opaque scope of this hub and credential. Safe to store and log.
    pub fn scope(&self) -> String {
        message_scope(&self.hub, &self.token)
    }
    pub fn hub(&self) -> &str {
        &self.hub
    }
    pub fn node_id(&self) -> &str {
        &self.node_id
    }

    /// Fail with `token_scope_changed` unless this authority still has the
    /// scope a caller recorded earlier.
    pub fn expect_scope(&self, expected: &str) -> Result<()> {
        if bool::from(self.scope().as_bytes().ct_eq(expected.as_bytes())) {
            Ok(())
        } else {
            Err(credential(
                "token_scope_changed",
                "message credential changed",
            ))
        }
    }
}

fn closed(error: FleetError) -> FleetError {
    match error {
        FleetError::TokenFile(message) => FleetError::Credential {
            code: "token_file_invalid",
            message,
        },
        other => other,
    }
}

/// `_rejection`: a closed protocol description, never upstream error text.
pub fn rejection(status: u16, payload: &JsonObject) -> &'static str {
    match payload.get("code").and_then(Value::as_str) {
        Some("message_sender_inactive") => return "sender is not an active hub principal",
        Some("message_not_found") => return "message not found",
        Some("principal_enrollment_changed" | "principal_enrollment_revoked") => {
            return "principal generation changed";
        }
        Some("paging_cursor_expired") => {
            return "paging cursor expired; restart from the first page";
        }
        _ => {}
    }
    // Older hubs omit codes for these fixed protocol errors.
    match payload.get("error").and_then(Value::as_str) {
        Some("message principal already exists") => return "message principal already exists",
        Some("invalid label") => return "invalid label",
        Some("principal generation changed") => return "principal generation changed",
        _ => {}
    }
    match status {
        401 => "unauthorized",
        404 => "message not found",
        409 => "message request conflict",
        300..=399 => "fleet hub request redirected",
        _ => "fleet hub message rejected",
    }
}

fn message_error(status: u16, payload: &JsonObject) -> FleetError {
    FleetError::Http {
        status,
        code: payload
            .get("code")
            .and_then(Value::as_str)
            .filter(|code| MESSAGE_CODES.contains(code))
            .map(String::from),
        message: Some(rejection(status, payload).into()),
    }
}

fn invalid_page() -> FleetError {
    FleetError::InvalidResponse("fleet hub returned an invalid message page".into())
}

/// One validated page of messages.
#[derive(Clone, Debug, PartialEq)]
pub struct MessagePage {
    /// At most 100 messages with strictly increasing ids.
    pub messages: Vec<JsonObject>,
    /// Pass as `after` to read the next page. Equals the last message id, or
    /// the request's `after` when the page is empty.
    pub next_cursor: i64,
    /// The whole response, for fields this type does not name.
    pub payload: JsonObject,
}

/// `_validate_page`: ids strictly increase from `after`, the page holds at
/// most 100 messages, and `next_cursor` is the last id.
pub fn validate_page(payload: JsonObject, after: i64) -> Result<MessagePage> {
    let Some(Value::Array(rows)) = payload.get("messages") else {
        return Err(invalid_page());
    };
    if rows.len() > MAX_PAGE_MESSAGES {
        return Err(invalid_page());
    }
    let mut previous = after;
    let mut messages = Vec::with_capacity(rows.len());
    for row in rows {
        let message = row.as_object().ok_or_else(invalid_page)?;
        let id = message
            .get("id")
            .and_then(integer)
            .ok_or_else(invalid_page)?;
        if id <= previous {
            return Err(invalid_page());
        }
        previous = id;
        messages.push(message.clone());
    }
    let next_cursor = payload
        .get("next_cursor")
        .and_then(integer)
        .ok_or_else(invalid_page)?;
    if next_cursor != previous {
        return Err(invalid_page());
    }
    Ok(MessagePage {
        messages,
        next_cursor,
        payload,
    })
}

/// A JSON integer, never a float or a boolean, inside SQLite's range
/// (`i64`).
fn integer(value: &Value) -> Option<i64> {
    value
        .as_number()
        .filter(|n| !n.is_f64())
        .and_then(|n| n.as_i64())
}

fn sqlite_integer(value: i64, field: &str, allow_zero: bool) -> Result<()> {
    if value < i64::from(!allow_zero) {
        let qualifier = if allow_zero {
            "a non-negative"
        } else {
            "a positive"
        };
        return Err(FleetError::InvalidArgument(format!(
            "{field} must be {qualifier} integer within SQLite's range"
        )));
    }
    Ok(())
}

/// The `sent` selector: everything after a cursor, or specific ids.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum SentQuery {
    After(i64),
    /// 1 to 100 message ids.
    Ids(Vec<i64>),
}

impl FleetClient {
    /// One `POST /messages` request under a captured authority. `env` is the
    /// current environment, read only to confirm the credential has not
    /// changed before the request and after the answer.
    pub async fn message_request(
        &self,
        authority: &MessageAuthority,
        env: &Env,
        body: &Value,
        timeout: Option<Duration>,
    ) -> Result<JsonObject> {
        authority.validate(env)?;
        require_encrypted_or_loopback(&authority.hub)?;
        let request = HubRequest::new(
            Method::POST,
            join(&authority.hub, "/messages"),
            &authority.token,
            timeout.unwrap_or(MESSAGE_TIMEOUT),
        )
        .limit(MESSAGE_RESPONSE_LIMIT)
        .json(body)?;
        let response = self.send(request).await;
        authority.validate(env)?;
        let response = response?;
        let payload = match (response.is_success(), object(&response, "messages")) {
            (_, Ok(payload)) => payload,
            (true, Err(error)) => return Err(error),
            (false, Err(_)) => JsonObject::new(),
        };
        if body == &json!({"action": "count"})
            && response.status == 400
            && payload.get("code").is_none()
            && payload.get("error").and_then(Value::as_str)
                == Some("action must be send, list, sent, ack, reply, who, or claims")
        {
            return Err(FleetError::Http {
                status: 400,
                code: Some("message_unread_count_unsupported".into()),
                message: Some("Fleet hub does not support unread counts; upgrade the Hub.".into()),
            });
        }
        if !response.is_success() {
            return Err(message_error(response.status, &payload));
        }
        Ok(payload)
    }

    /// `list_messages`: one inbox page after `after`. With `wait_ms` the hub
    /// long-polls up to that long (at most 20 000), and the request timeout
    /// is raised to cover the wait plus five seconds.
    pub async fn list_messages(
        &self,
        authority: &MessageAuthority,
        env: &Env,
        after: i64,
        unacked: bool,
        wait_ms: u64,
        timeout: Option<Duration>,
    ) -> Result<MessagePage> {
        sqlite_integer(after, "after cursor", true)?;
        if wait_ms > MAX_WAIT_MS {
            return Err(FleetError::InvalidArgument(format!(
                "wait_ms must be an integer between 0 and {MAX_WAIT_MS}"
            )));
        }
        let mut body = json!({"action": "list", "after": after, "unacked": unacked});
        let mut timeout = timeout;
        if wait_ms > 0 {
            body["wait_ms"] = json!(wait_ms);
            let floor = Duration::from_millis(wait_ms) + MESSAGE_TIMEOUT;
            timeout = Some(timeout.map_or(floor, |t| t.max(floor)));
        }
        let payload = self.message_request(authority, env, &body, timeout).await?;
        validate_page(payload, after)
    }

    /// `sent`: one page of this principal's sent messages with their
    /// acknowledgement state.
    pub async fn sent_messages(
        &self,
        authority: &MessageAuthority,
        env: &Env,
        query: &SentQuery,
    ) -> Result<MessagePage> {
        let (body, after) = match query {
            SentQuery::After(after) => {
                sqlite_integer(*after, "after cursor", true)?;
                (json!({"action": "sent", "after": after}), *after)
            }
            SentQuery::Ids(ids) => {
                if !(1..=100).contains(&ids.len()) {
                    return Err(FleetError::InvalidArgument(
                        "sent accepts either after or 1 to 100 ids".into(),
                    ));
                }
                for id in ids {
                    sqlite_integer(*id, "message id", false)?;
                }
                (json!({"action": "sent", "ids": ids}), 0)
            }
        };
        let payload = self.message_request(authority, env, &body, None).await?;
        let page = validate_page(payload, after)?;
        if let SentQuery::Ids(ids) = query {
            let asked = |m: &JsonObject| {
                m.get("id")
                    .and_then(integer)
                    .is_some_and(|id| ids.contains(&id))
            };
            if !page.messages.iter().all(asked) {
                return Err(invalid_page());
            }
        }
        Ok(page)
    }

    /// `unread_count`: this credential's unacknowledged inbox depth.
    pub async fn unread_count(
        &self,
        authority: &MessageAuthority,
        env: &Env,
        timeout: Option<Duration>,
    ) -> Result<i64> {
        let body = json!({"action": "count"});
        let payload = self.message_request(authority, env, &body, timeout).await?;
        payload
            .get("unread_count")
            .and_then(integer)
            .filter(|count| *count >= 0)
            .ok_or_else(|| {
                FleetError::InvalidResponse("fleet hub returned an invalid unread count".into())
            })
    }

    /// `identity` without peers: the hub-authenticated principal, either
    /// `agent:<name>` or a node UUID. Sends and flushes nothing.
    pub async fn message_identity(
        &self,
        authority: &MessageAuthority,
        env: &Env,
        timeout: Option<Duration>,
    ) -> Result<String> {
        let body = json!({"action": "identity"});
        let payload = self.message_request(authority, env, &body, timeout).await?;
        match payload.get("principal").and_then(Value::as_str) {
            Some(principal) if payload.len() == 1 && valid_principal(principal) => {
                Ok(principal.into())
            }
            _ => Err(FleetError::InvalidResponse(
                "fleet hub returned an invalid message identity".into(),
            )),
        }
    }

    /// `ack`: acknowledge one received message. The answer must confirm the
    /// same id.
    pub async fn ack_message(
        &self,
        authority: &MessageAuthority,
        env: &Env,
        message_id: i64,
        timeout: Option<Duration>,
    ) -> Result<JsonObject> {
        sqlite_integer(message_id, "message id", false)?;
        let body = json!({"action": "ack", "id": message_id});
        let payload = self.message_request(authority, env, &body, timeout).await?;
        let confirmed = payload
            .get("message")
            .and_then(|m| m.get("id"))
            .and_then(integer);
        if confirmed != Some(message_id) {
            return Err(FleetError::InvalidResponse(
                "fleet hub acknowledgement response did not confirm the requested message".into(),
            ));
        }
        Ok(payload)
    }
}

/// `agent:[a-z][a-z0-9._-]{0,62}` or a hyphenated UUID.
fn valid_principal(value: &str) -> bool {
    if let Some(name) = value.strip_prefix("agent:") {
        let bytes = name.as_bytes();
        return (1..=63).contains(&bytes.len())
            && bytes[0].is_ascii_lowercase()
            && bytes.iter().all(|b| {
                b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'.' | b'_' | b'-')
            });
    }
    let bytes = value.as_bytes();
    bytes.len() == 36
        && bytes.iter().enumerate().all(|(index, byte)| match index {
            8 | 13 | 18 | 23 => *byte == b'-',
            _ => byte.is_ascii_hexdigit(),
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn page(value: Value) -> JsonObject {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn the_scope_matches_the_python_digest() {
        // hashlib.sha256(b"brigade-message-scope-v1" + len+hub + len+token)
        let token = Secret::new("t".repeat(32));
        let scope = message_scope("https://hub.example/", &token);
        assert_eq!(scope, message_scope("https://hub.example", &token));
        assert_eq!(
            scope,
            "e607b15e43f9bade200732f7afef70b950e8df895083b82741b9ac9f6c8bcf96"
        );
        assert_ne!(
            scope,
            message_scope("https://hub.example", &Secret::new("u".repeat(32)))
        );
    }

    #[test]
    fn pages_must_advance_and_name_their_cursor() {
        let ok = validate_page(
            page(json!({"messages": [{"id": 3}, {"id": 9}], "next_cursor": 9})),
            2,
        )
        .unwrap();
        assert_eq!(ok.next_cursor, 9);
        assert_eq!(ok.messages.len(), 2);
        assert_eq!(
            validate_page(page(json!({"messages": [], "next_cursor": 5})), 5)
                .unwrap()
                .next_cursor,
            5
        );
        let many: Vec<Value> = (1..=101).map(|id| json!({"id": id})).collect();
        for bad in [
            json!({"messages": [{"id": 2}], "next_cursor": 2}),
            json!({"messages": [{"id": 4}, {"id": 4}], "next_cursor": 4}),
            json!({"messages": [{"id": 4}], "next_cursor": 5}),
            json!({"messages": [{"id": 4.0}], "next_cursor": 4}),
            json!({"messages": [{"id": true}], "next_cursor": 1}),
            json!({"messages": ["x"], "next_cursor": 2}),
            json!({"messages": [], "next_cursor": true}),
            json!({"messages": []}),
            json!({"next_cursor": 2}),
            json!({"messages": many, "next_cursor": 101}),
        ] {
            assert_eq!(
                validate_page(page(bad.clone()), 2),
                Err(invalid_page()),
                "{bad}"
            );
        }
    }

    #[test]
    fn rejections_never_echo_hub_text() {
        let case = |status, body: Value| rejection(status, &page(body));
        assert_eq!(
            case(400, json!({"code": "message_not_found"})),
            "message not found"
        );
        assert_eq!(
            case(409, json!({"code": "principal_enrollment_revoked"})),
            "principal generation changed"
        );
        assert_eq!(
            case(400, json!({"error": "invalid label"})),
            "invalid label"
        );
        assert_eq!(
            case(401, json!({"error": "token abc leaked"})),
            "unauthorized"
        );
        assert_eq!(case(404, json!({})), "message not found");
        assert_eq!(case(409, json!({})), "message request conflict");
        assert_eq!(case(302, json!({})), "fleet hub request redirected");
        assert_eq!(
            case(500, json!({"error": "stack trace"})),
            "fleet hub message rejected"
        );
        let error = message_error(
            429,
            &page(json!({"code": "message_sender_quota", "error": "x"})),
        );
        assert_eq!(error.code(), Some("message_sender_quota"));
        assert_eq!(
            message_error(400, &page(json!({"code": "made_up"}))).code(),
            None
        );
    }

    #[test]
    fn principals_are_agents_or_uuids() {
        assert!(valid_principal("agent:chef.de-partie_1"));
        assert!(valid_principal("3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1b"));
        for bad in [
            "agent:",
            "agent:Chef",
            "agent:1a",
            "3f2b8c1e9a4d4e7f8b216c5d4e3f2a1b",
            "node",
        ] {
            assert!(!valid_principal(bad), "{bad}");
        }
    }

    #[cfg(unix)]
    mod credentials {
        use super::*;
        use std::os::unix::fs::PermissionsExt;

        fn write(path: &Path, text: &str, mode: u32) {
            std::fs::write(path, text).unwrap();
            std::fs::set_permissions(path, std::fs::Permissions::from_mode(mode)).unwrap();
        }

        fn home() -> (tempfile::TempDir, Env) {
            let dir = tempfile::tempdir().unwrap();
            write(
                &dir.path().join("fleet.toml"),
                "[fleet]\nhub_url = \"https://hub.example\"\ntoken_file = \"admin.token\"\nnode_token_file = \"node.token\"\n",
                0o600,
            );
            write(&dir.path().join("admin.token"), &"a".repeat(40), 0o600);
            write(&dir.path().join("node.token"), &"n".repeat(40), 0o600);
            let env = Env::with_brigade_home(dir.path());
            (dir, env)
        }

        #[test]
        fn a_message_token_file_is_exact_private_and_never_a_symlink() {
            let dir = tempfile::tempdir().unwrap();
            let path = dir.path().join("m.token");
            write(&path, &"m".repeat(32), 0o600);
            assert_eq!(
                read_message_token_file(&path).unwrap().expose(),
                "m".repeat(32)
            );
            std::os::unix::fs::symlink(&path, dir.path().join("link")).unwrap();
            let refused = [
                ("short", "m".repeat(31), 0o600),
                ("newline", format!("{}\n", "m".repeat(32)), 0o600),
                ("charset", format!("{}!", "m".repeat(32)), 0o600),
                ("long", "m".repeat(513), 0o600),
                ("group", "m".repeat(32), 0o640),
                ("other", "m".repeat(32), 0o604),
            ];
            for (name, text, mode) in refused {
                let path = dir.path().join(name);
                write(&path, &text, mode);
                let error = read_message_token_file(&path).unwrap_err();
                assert_eq!(error.code(), Some("token_file_invalid"), "{name}");
                assert!(!error.to_string().contains("mmmm"));
            }
            for path in ["link", "absent"] {
                assert_eq!(
                    read_message_token_file(&dir.path().join(path))
                        .unwrap_err()
                        .code(),
                    Some("token_file_invalid")
                );
            }
        }

        #[test]
        fn the_node_token_is_the_default_and_the_admin_token_is_refused() {
            let (dir, mut env) = home();
            let authority = MessageAuthority::capture(&env, MessageCredential::Default).unwrap();
            assert_eq!(authority.hub(), "https://hub.example");
            assert_eq!(authority.node_id(), "unknown");
            assert_eq!(
                authority.scope(),
                message_scope("https://hub.example", &Secret::new("n".repeat(40)))
            );
            assert_eq!(format!("{authority:?}"), "MessageAuthority(<redacted>)");
            authority.validate(&env).unwrap();

            let admin = dir.path().join("admin.token").display().to_string();
            let error =
                MessageAuthority::capture(&env, MessageCredential::File(admin)).unwrap_err();
            assert_eq!(error.code(), Some("admin_token_refused"));

            // An explicit principal file wins, and scopes an unknown node.
            write(&dir.path().join("agent.token"), &"p".repeat(40), 0o600);
            env.message_token_file = Some(dir.path().join("agent.token").into_os_string());
            let agent = MessageAuthority::capture(&env, MessageCredential::Default).unwrap();
            assert_eq!(agent.node_id(), "message-principal");
            assert_ne!(agent.scope(), authority.scope());
            assert_eq!(
                MessageAuthority::capture(&env, MessageCredential::NodeOnly)
                    .unwrap_err()
                    .code(),
                Some("token_file_invalid")
            );
            let node = MessageAuthority::capture(&env, MessageCredential::Node).unwrap();
            assert_eq!(node.scope(), authority.scope());
        }

        #[test]
        fn a_rotated_credential_ends_the_operation() {
            let (dir, env) = home();
            let authority = MessageAuthority::capture(&env, MessageCredential::Default).unwrap();
            let scope = authority.scope();
            authority.expect_scope(&scope).unwrap();
            write(&dir.path().join("node.token"), &"r".repeat(40), 0o600);
            assert_eq!(
                authority.validate(&env).unwrap_err().code(),
                Some("token_scope_changed")
            );
            let rotated = MessageAuthority::capture(&env, MessageCredential::Default).unwrap();
            assert_eq!(
                rotated.expect_scope(&scope).unwrap_err().code(),
                Some("token_scope_changed")
            );
            // A new node identity changes the local scope too.
            node::ensure_identity(dir.path()).unwrap();
            assert_eq!(
                rotated.validate(&env).unwrap_err().code(),
                Some("token_scope_changed")
            );
            std::fs::remove_file(dir.path().join("node.token")).unwrap();
            assert_eq!(
                rotated.validate(&env).unwrap_err().code(),
                Some("token_file_invalid")
            );
            assert!(matches!(
                MessageAuthority::capture(&env, MessageCredential::Default),
                Err(FleetError::Config(_))
            ));
            assert_eq!(
                MessageAuthority::capture(
                    &Env::with_brigade_home("rel"),
                    MessageCredential::Default
                ),
                Err(FleetError::RelativeBrigadeHome)
            );
        }
    }
}
