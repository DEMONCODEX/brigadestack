//! The HTTP boundary every fleet operation uses. Ports the transport half of
//! `brigade.fleet_client` (`_hub_open`, `_run_with_deadline`, the redirect
//! handler and `_require_encrypted_or_loopback_hub`).
//!
//! * No proxy is ever consulted, so a bearer token is never handed to
//!   `HTTP_PROXY`/`HTTPS_PROXY`.
//! * Only a GET is redirected, and only to the origin it already targets, so
//!   the token is never replayed elsewhere.
//! * One wall-clock deadline covers DNS, connect, send and the whole body.
//! * Every body is read under a byte limit.
use crate::{
    error::{FleetError, Result},
    home::Secret,
};
use http_body_util::{BodyExt, Full, Limited};
use hyper::{
    Method, Request,
    body::Bytes,
    header::{AUTHORIZATION, CONTENT_TYPE, HeaderName, HeaderValue, LOCATION},
};
use hyper_rustls::{HttpsConnector, HttpsConnectorBuilder};
use hyper_util::{
    client::legacy::{Client, connect::HttpConnector},
    rt::TokioExecutor,
};
use std::time::Duration;
use url::{Host, Url};

/// The ceiling for a body whose Python reader had no limit of its own.
pub const DEFAULT_MAX_RESPONSE_BYTES: usize = 64 * 1024 * 1024;
/// `urllib`'s redirect ceiling.
const MAX_REDIRECTS: usize = 10;

/// One request to the hub.
#[derive(Clone, Debug)]
pub struct HubRequest<'a> {
    pub method: Method,
    /// The absolute URL, already joined and encoded.
    pub url: String,
    pub token: &'a Secret,
    /// A JSON body. Sets `Content-Type: application/json`.
    pub body: Option<Vec<u8>>,
    pub headers: Vec<(&'static str, String)>,
    pub timeout: Duration,
    pub limit: usize,
}

impl<'a> HubRequest<'a> {
    pub fn new(method: Method, url: String, token: &'a Secret, timeout: Duration) -> Self {
        Self {
            method,
            url,
            token,
            body: None,
            headers: Vec::new(),
            timeout,
            limit: DEFAULT_MAX_RESPONSE_BYTES,
        }
    }
    pub fn json(mut self, body: &impl serde::Serialize) -> Result<Self> {
        self.body = Some(serde_json::to_vec(body).map_err(|_| {
            FleetError::InvalidArgument("request body is not JSON serializable".into())
        })?);
        Ok(self)
    }
    pub fn limit(mut self, limit: usize) -> Self {
        self.limit = limit;
        self
    }
    pub fn header(mut self, name: &'static str, value: String) -> Self {
        self.headers.push((name, value));
        self
    }
}

/// A complete answer from the hub, whatever its status.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HubResponse {
    pub status: u16,
    pub body: Vec<u8>,
}

impl HubResponse {
    pub fn is_success(&self) -> bool {
        (200..300).contains(&self.status)
    }
    /// The body as JSON, or `None` when it is not valid UTF-8 JSON.
    pub fn json(&self) -> Option<serde_json::Value> {
        serde_json::from_slice(&self.body).ok()
    }
}

/// `hub.rstrip("/") + path`.
pub fn join(hub: &str, path: &str) -> String {
    format!("{}{path}", hub.trim_end_matches('/'))
}

/// `urllib.parse.urlencode` for a query string.
pub fn query(pairs: &[(&str, &str)]) -> String {
    url::form_urlencoded::Serializer::new(String::new())
        .extend_pairs(pairs)
        .finish()
}

/// `urllib.parse.quote(segment, safe="")` for one path segment.
pub fn quote(segment: &str) -> String {
    let mut out = String::with_capacity(segment.len());
    for byte in segment.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'_' | b'.' | b'-' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

fn is_loopback(host: &Host<&str>) -> bool {
    match host {
        Host::Domain(name) => matches!(
            name.to_ascii_lowercase().as_str(),
            "localhost" | "localhost." // <!-- content-guard: allow localhost-bare -->
        ),
        Host::Ipv4(ip) => ip.is_loopback(),
        Host::Ipv6(ip) => ip.is_loopback(),
    }
}

/// Refuse a cleartext remote URL before a bearer token is attached. This is the
/// one guard every request passes through, so no route can send credentials
/// over non-loopback HTTP.
fn require_encrypted_or_loopback_url(url: &Url) -> Result<()> {
    match (url.scheme(), url.host()) {
        ("https", _) => Ok(()),
        ("http", Some(host)) if is_loopback(&host) => Ok(()),
        _ => Err(FleetError::InsecureHub),
    }
}

/// `_require_encrypted_or_loopback_hub`: refuse a cleartext remote hub before
/// a bearer token is attached.
pub fn require_encrypted_or_loopback(hub: &str) -> Result<()> {
    let url = Url::parse(hub).map_err(|_| FleetError::InsecureHub)?;
    require_encrypted_or_loopback_url(&url)
}

/// `_same_origin`: scheme, host and effective port, with default ports
/// normalized so `http://hub` and `http://hub:80` are one origin.
pub fn same_origin(first: &Url, second: &Url) -> bool {
    first.scheme() == second.scheme()
        && first.host() == second.host()
        && first.port_or_known_default() == second.port_or_known_default()
}

/// The connection pool. Cheap to clone. Build one per process.
#[derive(Clone)]
pub struct Transport {
    client: Client<HttpsConnector<HttpConnector>, Full<Bytes>>,
}

impl std::fmt::Debug for Transport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Transport")
    }
}

impl Default for Transport {
    fn default() -> Self {
        Self::new()
    }
}

impl Transport {
    /// Must be called inside a Tokio runtime with time and IO enabled.
    pub fn new() -> Self {
        let https = HttpsConnectorBuilder::new()
            .with_provider_and_webpki_roots(rustls::crypto::ring::default_provider())
            .expect("ring crypto provider supports safe default TLS versions")
            .https_or_http()
            .enable_http1()
            .build();
        // No idle pool: the Python client opens one connection per request,
        // and a pooled connection the hub already closed would turn a clean
        // request into an ambiguous failure.
        let client = Client::builder(TokioExecutor::new())
            .pool_max_idle_per_host(0)
            .build(https);
        Self { client }
    }

    /// Send one request under its deadline. Any status is an `Ok`; an `Err`
    /// means no complete answer arrived.
    pub async fn send(&self, request: HubRequest<'_>) -> Result<HubResponse> {
        let timeout = request.timeout;
        match tokio::time::timeout(timeout, self.exchange(request)).await {
            Ok(result) => result,
            Err(_) => Err(FleetError::Timeout {
                seconds_millis: timeout.as_millis() as u64,
            }),
        }
    }

    async fn exchange(&self, request: HubRequest<'_>) -> Result<HubResponse> {
        let mut url = Url::parse(&request.url)
            .ok()
            .filter(|u| matches!(u.scheme(), "http" | "https") && u.host().is_some())
            .ok_or_else(|| FleetError::Config("fleet hub URL is not a valid http(s) URL".into()))?;
        // Every route reaches the hub through here, so this is the last line
        // of defence for a bearer token: refuse a cleartext remote origin
        // before the Authorization header is built.
        require_encrypted_or_loopback_url(&url)?;
        let mut authorization =
            HeaderValue::from_str(&format!("Bearer {}", request.token.expose())).map_err(|_| {
                FleetError::Config("fleet token contains characters a header cannot carry".into())
            })?;
        authorization.set_sensitive(true);
        for hop in 0..=MAX_REDIRECTS {
            let mut builder = Request::builder()
                .method(request.method.clone())
                .uri(url.as_str())
                .header(AUTHORIZATION, authorization.clone());
            if request.body.is_some() {
                builder = builder.header(CONTENT_TYPE, "application/json");
            }
            for (name, value) in &request.headers {
                let value = HeaderValue::from_str(value).map_err(|_| {
                    FleetError::InvalidArgument(format!("invalid {name} header value"))
                })?;
                builder = builder.header(HeaderName::from_static(name), value);
            }
            let body = Full::new(Bytes::from(request.body.clone().unwrap_or_default()));
            let outgoing = builder.body(body).map_err(|_| {
                FleetError::Config("fleet hub URL is not a valid request target".into())
            })?;
            let response = self.client.request(outgoing).await.map_err(|e| {
                if e.is_connect() {
                    FleetError::Connect("connection refused or unreachable".into())
                } else {
                    FleetError::Transport("connection closed before a complete response".into())
                }
            })?;
            let status = response.status().as_u16();
            let location = response
                .headers()
                .get(LOCATION)
                .and_then(|v| v.to_str().ok())
                .and_then(|v| url.join(v).ok());
            if request.method == Method::GET
                && matches!(status, 301 | 302 | 303 | 307 | 308)
                && hop < MAX_REDIRECTS
            {
                if let Some(next) = location {
                    if same_origin(&url, &next) {
                        url = next;
                        continue;
                    }
                }
            }
            let body = Limited::new(response.into_body(), request.limit)
                .collect()
                .await
                .map_err(|e| {
                    if e.downcast_ref::<http_body_util::LengthLimitError>()
                        .is_some()
                    {
                        FleetError::ResponseTooLarge {
                            limit: request.limit,
                        }
                    } else {
                        FleetError::Transport("response body ended early".into())
                    }
                })?
                .to_bytes()
                .to_vec();
            return Ok(HubResponse { status, body });
        }
        unreachable!("the last hop always returns")
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cleartext_is_allowed_only_for_loopback() {
        for accepted in [
            "https://hub.example",
            "https://10.0.0.5:8443/base", // <!-- content-guard: allow private-ipv4 -->
            "http://localhost:8765",      // <!-- content-guard: allow localhost-port -->
            "http://LOCALHOST.:8765",
            "http://127.0.0.1:8765", // <!-- content-guard: allow loopback-ipv4 -->
            "http://127.9.9.9",      // <!-- content-guard: allow loopback-ipv4 -->
            "http://[::1]:8765",
        ] {
            assert_eq!(
                require_encrypted_or_loopback(accepted),
                Ok(()),
                "{accepted}"
            );
        }
        for refused in [
            "http://hub.example",
            "http://10.0.0.5:8765", // <!-- content-guard: allow private-ipv4 -->
            "http://localhost.example",
            "ftp://127.0.0.1", // <!-- content-guard: allow loopback-ipv4 -->
            "127.0.0.1:8765",  // <!-- content-guard: allow loopback-ipv4 -->
            "",
        ] {
            assert_eq!(
                require_encrypted_or_loopback(refused),
                Err(FleetError::InsecureHub),
                "{refused}"
            );
        }
    }

    #[tokio::test]
    async fn transport_refuses_remote_cleartext_before_connecting() {
        let transport = Transport::new();
        let token = crate::home::Secret::new("test-token");
        for url in [
            "http://hub.example/status",
            "http://10.0.0.5:8765/nodes", // <!-- content-guard: allow private-ipv4 -->
        ] {
            let request = HubRequest::new(Method::GET, url.into(), &token, Duration::from_secs(1));
            assert_eq!(
                transport.send(request).await,
                Err(FleetError::InsecureHub),
                "{url}"
            );
        }
    }

    #[test]
    fn origins_compare_with_default_ports() {
        let origin =
            |a: &str, b: &str| same_origin(&Url::parse(a).unwrap(), &Url::parse(b).unwrap());
        assert!(origin("http://hub/a", "http://hub:80/b"));
        assert!(origin("https://hub", "https://HUB:443/x"));
        assert!(!origin("http://hub", "https://hub"));
        assert!(!origin("http://hub", "http://hub:8080"));
        assert!(!origin("http://hub", "http://other"));
    }

    #[test]
    fn urls_are_built_like_urllib() {
        assert_eq!(join("http://h:1//", "/claims"), "http://h:1/claims");
        assert_eq!(query(&[("limit", "100"), ("all", "1")]), "limit=100&all=1");
        assert_eq!(query(&[("cursor", "a b/c+d")]), "cursor=a+b%2Fc%2Bd");
        assert_eq!(quote("wl-1/../x y~_.-"), "wl-1%2F..%2Fx%20y~_.-");
        assert_eq!(quote("caf\u{e9}"), "caf%C3%A9");
    }
}
