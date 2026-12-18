//! The hub connection every operation shares: one endpoint, the credentials
//! this machine holds and its node identity.
use crate::{
    error::{FleetError, Result},
    home::{self, Env, FleetSettings, Secret, SettingsRequest},
    node,
    transport::{HubRequest, HubResponse, Transport},
};
use serde_json::{Map, Value};

/// A JSON object as the hub sent it.
pub type JsonObject = Map<String, Value>;

/// Which credential an operation presents.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Credential {
    /// The node token, else the shared admin token (`load_fleet_config`).
    NodeOrAdmin,
    /// The node token only.
    Node,
    /// The admin token only.
    Admin,
}

/// A typed client for one Fleet Hub. Cheap to clone.
///
/// Credentials are captured when the client is built, so one operation never
/// mixes two configurations. Build a new client to pick up a rotated token.
#[derive(Clone, Debug)]
pub struct FleetClient {
    pub(crate) transport: Transport,
    pub(crate) settings: FleetSettings,
    pub(crate) node_id: String,
    pub(crate) relative_home: bool,
}

impl FleetClient {
    /// A client for explicit settings. `node_id` is this machine's
    /// hub-facing identity (`node::resolve_node_id`).
    ///
    /// Must be called inside a Tokio runtime.
    pub fn new(settings: FleetSettings, node_id: impl Into<String>) -> Self {
        Self {
            transport: Transport::new(),
            settings,
            node_id: node_id.into(),
            relative_home: false,
        }
    }

    /// The client the Python CLI would build: settings from the environment
    /// and `~/.brigade/fleet.toml`, identity from the per-user home.
    ///
    /// A relative `BRIGADE_HOME` is not an error here. It leaves the file
    /// settings empty, and claim operations then answer
    /// `relative-brigade-home` without sending anything.
    pub fn from_env(env: &Env) -> Result<Self> {
        let settings = home::load_fleet_settings(env, SettingsRequest::default())?;
        let mut client = Self::new(settings, node::resolve_node_id(env));
        client.relative_home = env.absolute_brigade_home().is_none();
        Ok(client)
    }

    /// As [`FleetClient::from_env`], but a relative home or an unreadable
    /// `fleet.toml` is an error (`load_fleet_config(strict=True)`).
    pub fn from_env_strict(env: &Env) -> Result<Self> {
        let request = SettingsRequest {
            strict: true,
            ..SettingsRequest::default()
        };
        let settings = home::load_fleet_settings(env, request)?;
        Ok(Self::new(settings, node::resolve_node_id(env)))
    }

    pub fn hub_url(&self) -> &str {
        &self.settings.hub_url
    }
    pub fn node_id(&self) -> &str {
        &self.node_id
    }
    pub fn settings(&self) -> &FleetSettings {
        &self.settings
    }

    pub(crate) fn hub(&self) -> Result<&str> {
        if self.settings.hub_url.is_empty() {
            return Err(FleetError::Config(home::NO_HUB.into()));
        }
        Ok(&self.settings.hub_url)
    }

    pub(crate) fn credential(&self, which: Credential) -> Result<&Secret> {
        let (token, missing) = match which {
            Credential::NodeOrAdmin => (self.settings.token(), "no fleet token configured"),
            Credential::Node => (&self.settings.node_token, home::NO_NODE_TOKEN),
            Credential::Admin => (&self.settings.admin_token, home::NO_ADMIN_TOKEN),
        };
        if token.is_empty() {
            return Err(FleetError::Config(missing.into()));
        }
        Ok(token)
    }

    pub(crate) async fn send(&self, request: HubRequest<'_>) -> Result<HubResponse> {
        self.transport.send(request).await
    }
}

/// Remove C0 and C1 controls so hub text is safe to print, and bound it.
pub(crate) fn safe_text(value: &str) -> String {
    let cleaned: String = value
        .chars()
        .map(|c| if c.is_control() { ' ' } else { c })
        .take(512)
        .collect();
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// An `Http` error from a refusal body: `{"error": "...", "code": "..."}`.
pub(crate) fn http_error(response: &HubResponse) -> FleetError {
    let payload = response.json();
    let field = |key: &str| {
        payload
            .as_ref()
            .and_then(|p| p.get(key))
            .and_then(Value::as_str)
            .filter(|s| !s.is_empty())
    };
    FleetError::Http {
        status: response.status,
        code: field("code")
            .filter(|c| well_formed_code(c))
            .map(String::from),
        message: field("error").map(safe_text),
    }
}

/// `^[a-z][a-z0-9_-]{0,127}$`: a code is a closed token, never free text.
pub(crate) fn well_formed_code(code: &str) -> bool {
    let bytes = code.as_bytes();
    (1..=128).contains(&bytes.len())
        && bytes[0].is_ascii_lowercase()
        && bytes
            .iter()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || matches!(b, b'-' | b'_'))
}

/// The body as a JSON object, or an `InvalidResponse`.
pub(crate) fn object(response: &HubResponse, what: &str) -> Result<JsonObject> {
    match response.json() {
        Some(Value::Object(map)) => Ok(map),
        Some(_) => Err(FleetError::InvalidResponse(format!(
            "fleet hub {what} response was not an object"
        ))),
        None => Err(FleetError::InvalidResponse(format!(
            "fleet hub {what} response was not valid JSON"
        ))),
    }
}
