//! Hub-arbitrated claims: acquire, renew, release and inspect on
//! `POST /claims`. Ports the claim half of `brigade.fleet_client` and the
//! retry rules of `brigade.fleet_claim_lifecycle`.
//!
//! A claim operation never returns an error. Every outcome, including a
//! timeout, is a [`ClaimDecision`] with a closed [`ClaimReason`], because the
//! caller's next step (run, refuse, fall back to the local lock, clean up)
//! depends on which one it is.
use crate::{
    client::{FleetClient, JsonObject},
    error::FleetError,
    home, node,
    transport::{HubRequest, join},
};
use hyper::Method;
use serde::Serialize;
use serde_json::Value;
use std::time::{Duration, Instant};

pub const DEFAULT_CLAIM_TTL_SECONDS: u64 = 900;
/// One acquire is retried once, so a blackholed hub costs at most twice this.
pub const CLAIM_TIMEOUT: Duration = Duration::from_millis(2500);
pub const ORPHAN_RELEASE_RETRY: Duration = Duration::from_secs(30);
pub const EXIT_ORPHAN_RELEASE_RETRIES: usize = 2;
/// A timed-out acquire can still be in flight when cleanup starts, so a
/// `missing` answer inside this window is not yet definitive.
pub const ORPHAN_RELEASE_UNCERTAINTY: Duration = Duration::from_millis(6000);
pub const OPAQUE_LABEL_MAX_CHARS: usize = 128;

/// Why a claim operation ended as it did. The wire spelling is
/// [`ClaimReason::as_str`], identical to the Python `ClaimDecision.reason`.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub enum ClaimReason {
    /// The operation succeeded.
    Ok,
    /// Another owner holds the target. See [`ClaimDecision::owner`].
    Held,
    /// No live claim to renew or release, or a refusal that named no owner.
    Missing,
    /// No hub is configured. Nothing was sent.
    NoHub,
    /// This node has no usable identity to claim with. Nothing was sent.
    NoIdentity,
    /// `BRIGADE_HOME` is relative. Nothing was sent.
    RelativeBrigadeHome,
    /// A label failed validation. Nothing was sent.
    Invalid,
    /// A configured token file was refused. Nothing was sent.
    TokenFileRefused,
    /// HTTP 401 or 403. Stable: never retried, never a reason to fall back
    /// to the local lock.
    AuthFailed,
    /// The hub refused another active claim for this node (409
    /// `claim-cardinality-exceeded`).
    Quota,
    /// Timeout, connection failure, 5xx or a malformed answer. The hub may
    /// have committed the request.
    HubUnavailable,
    /// A granted response arrived after its local deadline.
    LeaseExpired,
    /// The hub could not prove its fence state and refused to mutate.
    ClaimFenceRefused,
    /// The target is past the hub's byte limit.
    ClaimTargetTooLong,
    /// This holder token was retired for the target.
    StaleHolder,
    /// The presented generation is older than the target's current one.
    StaleGeneration,
}

impl ClaimReason {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Ok => "ok",
            Self::Held => "held",
            Self::Missing => "missing",
            Self::NoHub => "no-hub",
            Self::NoIdentity => "no-identity",
            Self::RelativeBrigadeHome => "relative-brigade-home",
            Self::Invalid => "invalid",
            Self::TokenFileRefused => "token-file-refused",
            Self::AuthFailed => "auth-failed",
            Self::Quota => "quota",
            Self::HubUnavailable => "hub-unavailable",
            Self::LeaseExpired => "lease-expired",
            Self::ClaimFenceRefused => "claim-fence-refused",
            Self::ClaimTargetTooLong => "claim-target-too-long",
            Self::StaleHolder => "stale-holder",
            Self::StaleGeneration => "stale-generation",
        }
    }

    fn from_wire(reason: Option<&str>) -> Option<Self> {
        match reason? {
            "claim-fence-refused" => Some(Self::ClaimFenceRefused),
            "claim-target-too-long" => Some(Self::ClaimTargetTooLong),
            "stale-holder" => Some(Self::StaleHolder),
            "stale-generation" => Some(Self::StaleGeneration),
            _ => None,
        }
    }

    /// `CLAIM_FENCE_REFUSALS`.
    pub fn is_fence_refusal(self) -> bool {
        matches!(self, Self::ClaimFenceRefused | Self::ClaimTargetTooLong)
    }
    /// `STALE_CLAIM_REFUSALS`: the holder or generation is obsolete.
    pub fn is_stale(self) -> bool {
        matches!(self, Self::StaleHolder | Self::StaleGeneration)
    }
    /// `TERMINAL_CLAIM_REFUSALS`: retrying the same request cannot succeed.
    pub fn is_terminal_refusal(self) -> bool {
        self.is_stale() || self.is_fence_refusal()
    }
    /// `CLEANUP_RETRY_REASONS`: a release that ended this way is retried.
    pub fn retries_cleanup(self) -> bool {
        matches!(
            self,
            Self::HubUnavailable | Self::ClaimFenceRefused | Self::TokenFileRefused
        )
    }
    /// `UNCERTAIN_CLEANUP_REASONS`: the row may still exist or still appear.
    pub fn cleanup_uncertain(self) -> bool {
        self.retries_cleanup() || self == Self::Missing
    }
}

impl std::fmt::Display for ClaimReason {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.as_str())
    }
}

/// The outcome of one claim operation.
#[derive(Clone, Debug, PartialEq)]
pub struct ClaimDecision {
    /// The operation succeeded (acquired, renewed, released or inspected).
    pub granted: bool,
    pub reason: ClaimReason,
    /// The claim row. For an inspect of a free target this is `None`. A
    /// token-less release reports the deleted row here.
    pub claim: Option<JsonObject>,
    /// The current owner's row when the target is held by someone else.
    pub owner: Option<JsonObject>,
    /// The hub's `error` text, or a local explanation.
    pub detail: Option<String>,
    /// The fencing token this operation used. Renew and release must present
    /// the same token.
    pub holder: Option<String>,
    /// The unexpired same-node claim a supersede acquire replaced.
    pub superseded: Option<JsonObject>,
    /// The run directory recorded at acquire, when this node owns the claim.
    pub lock_run_dir: Option<String>,
    /// The target's generation, when the hub reports one.
    pub generation: Option<i64>,
}

impl ClaimDecision {
    fn refused(reason: ClaimReason, detail: Option<String>, holder: Option<&str>) -> Self {
        Self {
            granted: false,
            reason,
            claim: None,
            owner: None,
            detail,
            holder: holder.map(String::from),
            superseded: None,
            lock_run_dir: None,
            generation: None,
        }
    }

    /// The decision for a failure before any request, such as a refused
    /// token file while loading settings. Mirrors the `except` arms of
    /// `_claim_op`.
    pub fn from_error(error: &FleetError, holder: Option<&str>) -> Self {
        let reason = match error {
            FleetError::RelativeBrigadeHome => ClaimReason::RelativeBrigadeHome,
            FleetError::TokenFile(_) => ClaimReason::TokenFileRefused,
            _ => ClaimReason::HubUnavailable,
        };
        Self::refused(reason, Some(error.to_string()), holder)
    }

    /// The `owner_node` of the owner or claim row.
    pub fn owner_node(&self) -> Option<&str> {
        self.owner
            .as_ref()
            .or(self.claim.as_ref())
            .and_then(|row| row.get("owner_node"))
            .and_then(Value::as_str)
    }
}

/// The hub's request scope.
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub enum ClaimScope {
    /// Fenced to the holder token.
    #[default]
    Holder,
    /// Any claim this node owns (operator release, dead-lease supersede).
    Node,
    /// Whoever owns it (operator force release).
    Force,
}

impl ClaimScope {
    fn wire(self) -> Option<&'static str> {
        match self {
            Self::Holder => None,
            Self::Node => Some("node"),
            Self::Force => Some("force"),
        }
    }
}

/// The hub-facing lease of a `run.lock` owner payload
/// (`lease_from_lock_owner`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize)]
pub struct Lease {
    pub token: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub acquired_at: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub run_dir: Option<String>,
}

impl Lease {
    /// `lease_from_lock_owner`: `None` when the payload carries no owner
    /// token, because an unattributable lock proves nothing.
    pub fn from_lock_owner(owner: &JsonObject) -> Option<Self> {
        let text = |key: &str| {
            owner
                .get(key)
                .and_then(Value::as_str)
                .map(str::trim)
                .filter(|s| !s.is_empty())
                .map(String::from)
        };
        Some(Self {
            token: text("owner_token")?,
            acquired_at: text("acquired_at"),
            run_dir: text("run_dir"),
        })
    }
}

/// The acquire-only opaque identity labels.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimLabels {
    pub harness: Option<String>,
    pub role: Option<String>,
    pub job: Option<String>,
    pub session: Option<String>,
}

/// `validate_opaque_label`: a stripped label, at most 128 characters and
/// free of control characters.
pub fn validate_opaque_label(field: &str, value: Option<&str>) -> Result<Option<String>, String> {
    let Some(value) = value else { return Ok(None) };
    if value.trim().is_empty() || value.chars().count() > OPAQUE_LABEL_MAX_CHARS {
        return Err(format!(
            "claim field '{field}' must be a non-empty string at most {OPAQUE_LABEL_MAX_CHARS} characters"
        ));
    }
    if value
        .chars()
        .any(|c| (c as u32) < 0x20 || (0x7f..=0x9f).contains(&(c as u32)))
    {
        return Err(format!(
            "claim field '{field}' must not contain control characters"
        ));
    }
    Ok(Some(value.trim().to_string()))
}

/// Everything one claim request can carry. Field order is the Python body's.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct ClaimOptions {
    /// The owning node. `None` uses the client's identity.
    pub node_id: Option<String>,
    pub conductor: Option<String>,
    /// `None` uses [`DEFAULT_CLAIM_TTL_SECONDS`].
    pub ttl_seconds: Option<u64>,
    /// This run's local lease, recorded on the row at acquire.
    pub lock: Option<Lease>,
    /// The dead lease a node-scoped acquire replaces.
    pub supersede: Option<Lease>,
    /// The `acquired_at` of the inspected row, for an operator release.
    pub acquired_at: Option<String>,
    /// The generation the caller last observed. The hub answers
    /// `stale-generation` when the target has moved on.
    pub generation: Option<u64>,
    pub labels: ClaimLabels,
}

#[derive(Serialize)]
struct ClaimBody<'a> {
    action: &'static str,
    target: &'a str,
    node_id: &'a str,
    ttl_seconds: u64,
    #[serde(skip_serializing_if = "Option::is_none")]
    holder: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    scope: Option<&'static str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    lock: Option<&'a Lease>,
    #[serde(skip_serializing_if = "Option::is_none")]
    supersede: Option<&'a Lease>,
    #[serde(skip_serializing_if = "Option::is_none")]
    acquired_at: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    generation: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    conductor: Option<&'a str>,
    #[serde(skip_serializing_if = "Option::is_none")]
    harness: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    role: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    job: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    session: Option<String>,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum ClaimAction {
    Acquire,
    Renew,
    Release,
    Inspect,
}

impl ClaimAction {
    fn wire(self) -> (&'static str, &'static str) {
        match self {
            Self::Acquire => ("acquire", "granted"),
            Self::Renew => ("renew", "renewed"),
            Self::Release => ("release", "released"),
            Self::Inspect => ("inspect", "inspected"),
        }
    }
}

fn object(payload: &JsonObject, key: &str) -> Option<JsonObject> {
    payload.get(key).and_then(Value::as_object).cloned()
}

/// `_claim_op` after the response: map a status and body to a decision.
pub fn classify(
    action: ClaimAction,
    status: u16,
    payload: &JsonObject,
    holder: Option<&str>,
) -> ClaimDecision {
    let detail = payload
        .get("error")
        .and_then(Value::as_str)
        .map(String::from);
    let owner = object(payload, "owner");
    let reason = payload.get("reason").and_then(Value::as_str);
    let refuse = |reason, detail| ClaimDecision::refused(reason, detail, holder);
    if status == 409 && reason == Some("claim-cardinality-exceeded") {
        return refuse(ClaimReason::Quota, detail);
    }
    if matches!(status, 401 | 403) {
        let detail = detail.unwrap_or_else(|| format!("hub returned HTTP {status}"));
        return refuse(ClaimReason::AuthFailed, Some(detail));
    }
    let wire_reason = ClaimReason::from_wire(reason);
    if let Some(fence) = wire_reason.filter(|r| r.is_fence_refusal()) {
        return refuse(fence, detail);
    }
    if status == 200 && payload.get(action.wire().1) == Some(&Value::Bool(true)) {
        if action == ClaimAction::Inspect {
            let well_formed = match payload.get("claim") {
                None => false,
                Some(Value::Null) => true,
                Some(held) => held
                    .get("owner_node")
                    .and_then(Value::as_str)
                    .is_some_and(node::node_id_is_claimable),
            };
            if !well_formed {
                return refuse(
                    ClaimReason::HubUnavailable,
                    Some("hub returned a malformed inspect response".into()),
                );
            }
        }
        let claim = object(payload, "claim");
        let generation = match payload.get("generation") {
            Some(value) => value.as_i64(),
            None => claim
                .as_ref()
                .and_then(|c| c.get("generation"))
                .and_then(Value::as_i64),
        };
        return ClaimDecision {
            granted: true,
            reason: ClaimReason::Ok,
            claim,
            owner: None,
            detail: None,
            holder: holder.map(String::from),
            superseded: object(payload, "superseded"),
            lock_run_dir: payload
                .get("lock_run_dir")
                .and_then(Value::as_str)
                .map(String::from),
            generation,
        };
    }
    if matches!(status, 200 | 409) {
        let reason = wire_reason.unwrap_or(if owner.is_some() {
            ClaimReason::Held
        } else {
            ClaimReason::Missing
        });
        return ClaimDecision {
            owner,
            ..refuse(reason, detail)
        };
    }
    let detail = detail.unwrap_or_else(|| format!("hub returned HTTP {status}"));
    refuse(ClaimReason::HubUnavailable, Some(detail))
}

/// What [`FleetClient::admit_claim`] learned while acquiring.
#[derive(Clone, Debug, PartialEq)]
pub struct ClaimAdmission {
    pub decision: ClaimDecision,
    /// The fencing token both attempts used.
    pub holder: String,
    /// When the deciding request started. A lease runs from here, never from
    /// the moment the response arrived.
    pub request_start: Instant,
    /// The first attempt's outcome was unknown, so a row for this holder may
    /// appear later even though the retry answered.
    pub initial_acquire_uncertain: bool,
    /// The caller must run [`FleetClient::release_orphan_claim`] for this
    /// holder: a request that may have committed was never confirmed.
    pub orphan_release_needed: bool,
}

/// Local authority over one confirmed claim (`_ConfirmedClaimLease`).
///
/// The deadline is the last confirmed request start plus the exact TTL.
/// Losing it is sticky: a late success never restores authority.
#[derive(Clone, Debug)]
pub struct ClaimLease {
    ttl: Duration,
    deadline: Instant,
    lost: Option<ClaimReason>,
}

impl ClaimLease {
    pub fn new(request_start: Instant, ttl_seconds: u64) -> Self {
        let ttl = Duration::from_secs(ttl_seconds);
        Self {
            ttl,
            deadline: request_start + ttl,
            lost: None,
        }
    }
    /// `_claim_renew_interval`: a third of the TTL.
    pub fn renew_interval(&self) -> Duration {
        self.ttl / 3
    }
    pub fn deadline(&self) -> Instant {
        self.deadline
    }
    /// Whether this process may still act as the owner at `now`.
    pub fn is_active(&self, now: Instant) -> bool {
        self.lost.is_none() && now < self.deadline
    }
    pub fn loss(&self) -> Option<ClaimReason> {
        self.lost
    }
    /// Record a renew or re-acquire answer for a request that started at
    /// `request_start`. Returns whether authority is still held at `now`.
    pub fn record(
        &mut self,
        decision: &ClaimDecision,
        request_start: Instant,
        now: Instant,
    ) -> bool {
        if self.lost.is_some() {
            return false;
        }
        if now >= self.deadline {
            self.lost = Some(ClaimReason::LeaseExpired);
            return false;
        }
        if decision.granted {
            self.deadline = request_start + self.ttl;
            if now >= self.deadline {
                self.lost = Some(ClaimReason::LeaseExpired);
            }
        } else if matches!(decision.reason, ClaimReason::Held | ClaimReason::AuthFailed)
            || decision.reason.is_terminal_refusal()
        {
            self.lost = Some(decision.reason);
        }
        self.lost.is_none()
    }
    /// Mark the lease expired when its deadline has passed.
    pub fn expire_if_due(&mut self, now: Instant) -> bool {
        if self.lost.is_none() && now >= self.deadline {
            self.lost = Some(ClaimReason::LeaseExpired);
        }
        self.lost.is_some()
    }
}

impl FleetClient {
    /// `_claim_op`: one claim request. Never fails; see [`ClaimDecision`].
    pub async fn claim_op(
        &self,
        action: ClaimAction,
        target: &str,
        holder: Option<&str>,
        scope: ClaimScope,
        options: &ClaimOptions,
    ) -> ClaimDecision {
        let refuse =
            |reason, detail: Option<String>| ClaimDecision::refused(reason, detail, holder);
        if self.relative_home {
            return refuse(
                ClaimReason::RelativeBrigadeHome,
                Some(home::RELATIVE_HOME_REFUSAL.into()),
            );
        }
        if self.settings.hub_url.is_empty() {
            return refuse(ClaimReason::NoHub, None);
        }
        let node_id = options
            .node_id
            .as_deref()
            .filter(|n| !n.is_empty())
            .unwrap_or(&self.node_id);
        if !node::node_id_is_claimable(node_id) {
            return refuse(ClaimReason::NoIdentity, Some(node_id.to_string()));
        }
        let labels = &options.labels;
        let label = |field, value: &Option<String>| validate_opaque_label(field, value.as_deref());
        let labels = (|| {
            Ok::<_, String>((
                label("harness", &labels.harness)?,
                label("role", &labels.role)?,
                label("job", &labels.job)?,
                label("session", &labels.session)?,
            ))
        })();
        let (harness, role, job, session) = match labels {
            Ok(labels) => labels,
            Err(message) => return refuse(ClaimReason::Invalid, Some(message)),
        };
        // The hub accepts `lock`, `supersede` and the labels only on an
        // acquire and `acquired_at` only on a release, so one options value
        // can serve a claim's whole life.
        let acquiring = matches!(action, ClaimAction::Acquire);
        let releasing = matches!(action, ClaimAction::Release);
        let body = ClaimBody {
            action: action.wire().0,
            target,
            node_id,
            ttl_seconds: options.ttl_seconds.unwrap_or(DEFAULT_CLAIM_TTL_SECONDS),
            holder,
            scope: scope.wire(),
            lock: options.lock.as_ref().filter(|_| acquiring),
            supersede: options.supersede.as_ref().filter(|_| acquiring),
            acquired_at: options.acquired_at.as_deref().filter(|_| releasing),
            generation: options.generation,
            conductor: options.conductor.as_deref().filter(|c| !c.is_empty()),
            harness: harness.filter(|_| acquiring),
            role: role.filter(|_| acquiring),
            job: job.filter(|_| acquiring),
            session: session.filter(|_| acquiring),
        };
        let request = HubRequest::new(
            Method::POST,
            join(&self.settings.hub_url, "/claims"),
            self.settings.token(),
            CLAIM_TIMEOUT,
        )
        .json(&body);
        let response = match request {
            Ok(request) => self.send(request).await,
            Err(error) => Err(error),
        };
        let response = match response {
            Ok(response) => response,
            Err(error) => return refuse(ClaimReason::HubUnavailable, Some(error.to_string())),
        };
        // 400, 401, 403, 409 and 503 are protocol answers whose body is read.
        // A 200 with a body that is not JSON, and any other status, is a
        // transport failure.
        let payload = match response.status {
            200 => match response.json() {
                Some(value) => value,
                None => {
                    return refuse(
                        ClaimReason::HubUnavailable,
                        Some("hub returned a response that is not JSON".into()),
                    );
                }
            },
            400 | 401 | 403 | 409 | 503 => response
                .json()
                .unwrap_or_else(|| Value::Object(JsonObject::new())),
            status => {
                return refuse(
                    ClaimReason::HubUnavailable,
                    Some(format!("hub returned HTTP {status}")),
                );
            }
        };
        let payload = match &payload {
            Value::Object(payload) => payload,
            _ => {
                return refuse(
                    ClaimReason::HubUnavailable,
                    Some("hub returned a response that is not an object".into()),
                );
            }
        };
        classify(action, response.status, payload, holder)
    }

    /// `acquire_claim`: acquire `target`. A fresh fencing token is minted
    /// unless `holder` is passed. Pass the same token to retry a lost
    /// response idempotently. A `supersede` lease makes the acquire
    /// node-scoped.
    pub async fn acquire_claim(
        &self,
        target: &str,
        holder: Option<&str>,
        options: &ClaimOptions,
    ) -> ClaimDecision {
        let minted;
        let holder = match holder.filter(|h| !h.is_empty()) {
            Some(holder) => holder,
            None => match node::new_token_hex() {
                Ok(token) => {
                    minted = token;
                    &minted
                }
                Err(error) => return ClaimDecision::from_error(&error, None),
            },
        };
        let scope = if options.supersede.is_some() {
            ClaimScope::Node
        } else {
            ClaimScope::Holder
        };
        self.claim_op(ClaimAction::Acquire, target, Some(holder), scope, options)
            .await
    }

    /// `renew_claim`: extend the claim this holder owns.
    pub async fn renew_claim(
        &self,
        target: &str,
        holder: &str,
        options: &ClaimOptions,
    ) -> ClaimDecision {
        self.claim_op(
            ClaimAction::Renew,
            target,
            Some(holder),
            ClaimScope::Holder,
            options,
        )
        .await
    }

    /// `release_claim`. With `holder` the release is fenced to that token.
    /// Without one it is an operator release of a row this node owns, which
    /// must pass the inspected row's `acquired_at`. With `force` it releases
    /// whoever owns it: the target is inspected first and the release is
    /// fenced to that generation (0 when the hub reports none), so a claim
    /// taken since is answered `stale-generation` and left alone.
    pub async fn release_claim(
        &self,
        target: &str,
        holder: Option<&str>,
        force: bool,
        options: &ClaimOptions,
    ) -> ClaimDecision {
        let mut options = ClaimOptions {
            ttl_seconds: None,
            ..options.clone()
        };
        if force && options.generation.is_none() {
            let inspected = self.inspect_claim(target, &options).await;
            if !inspected.granted {
                return inspected;
            }
            options.generation = Some(
                inspected
                    .generation
                    .and_then(|g| u64::try_from(g).ok())
                    .unwrap_or(0),
            );
        }
        let scope = match (force, holder) {
            (true, _) => ClaimScope::Force,
            (false, Some(_)) => ClaimScope::Holder,
            (false, None) => ClaimScope::Node,
        };
        self.claim_op(ClaimAction::Release, target, holder, scope, &options)
            .await
    }

    /// `inspect_claim`: the current claim on `target`. `claim` is `None`
    /// when the target is free.
    pub async fn inspect_claim(&self, target: &str, options: &ClaimOptions) -> ClaimDecision {
        let options = ClaimOptions {
            ttl_seconds: None,
            ..options.clone()
        };
        self.claim_op(
            ClaimAction::Inspect,
            target,
            None,
            ClaimScope::Holder,
            &options,
        )
        .await
    }

    /// The admission rule of `repo_claim`: acquire with a fresh holder and
    /// retry once, with the same holder, when the first answer was
    /// `hub-unavailable` (the hub may have committed it, and the retry is
    /// idempotent) or `missing` (the target freed mid-request).
    ///
    /// `auth-failed`, `held`, `quota` and the terminal refusals are never
    /// retried. A grant that arrives after `request_start + ttl` is released
    /// and reported as `lease-expired`.
    pub async fn admit_claim(&self, target: &str, options: &ClaimOptions) -> ClaimAdmission {
        let holder = match node::new_token_hex() {
            Ok(holder) => holder,
            Err(error) => {
                return ClaimAdmission {
                    decision: ClaimDecision::from_error(&error, None),
                    holder: String::new(),
                    request_start: Instant::now(),
                    initial_acquire_uncertain: false,
                    orphan_release_needed: false,
                };
            }
        };
        let ttl = Duration::from_secs(options.ttl_seconds.unwrap_or(DEFAULT_CLAIM_TTL_SECONDS));
        let mut request_start = Instant::now();
        let mut decision = self.acquire_claim(target, Some(&holder), options).await;
        let uncertain = !decision.granted && decision.reason == ClaimReason::HubUnavailable;
        if !decision.granted
            && matches!(
                decision.reason,
                ClaimReason::HubUnavailable | ClaimReason::Missing
            )
        {
            // The retry never supersedes again with a different holder: the
            // same token keeps it idempotent on the hub.
            request_start = Instant::now();
            decision = self.acquire_claim(target, Some(&holder), options).await;
        }
        let mut orphan_release_needed = !decision.granted
            && (decision.reason == ClaimReason::HubUnavailable
                || (uncertain
                    && matches!(
                        decision.reason,
                        ClaimReason::TokenFileRefused
                            | ClaimReason::Quota
                            | ClaimReason::Missing
                            | ClaimReason::ClaimFenceRefused
                    )));
        if decision.granted && Instant::now() >= request_start + ttl {
            // Admission never lends authority from a response-receipt clock.
            let release = self
                .release_confirmed_claim(target, &holder, options, uncertain, false)
                .await;
            orphan_release_needed = release.reason.retries_cleanup();
            decision = ClaimDecision {
                granted: false,
                reason: ClaimReason::LeaseExpired,
                ..decision
            };
        }
        ClaimAdmission {
            decision,
            holder,
            request_start,
            initial_acquire_uncertain: uncertain,
            orphan_release_needed,
        }
    }

    /// `release_confirmed_claim`: release the exact holder on exit, and keep
    /// two bounded retries (one claim timeout apart) while a late acquire
    /// could still land. Returns the last answer. When it
    /// [`ClaimReason::retries_cleanup`], the caller should run
    /// [`FleetClient::release_orphan_claim`].
    pub async fn release_confirmed_claim(
        &self,
        target: &str,
        holder: &str,
        options: &ClaimOptions,
        initial_acquire_uncertain: bool,
        reacquire_uncertain: bool,
    ) -> ClaimDecision {
        let options = cleanup_options(options);
        let mut outcome = self
            .release_claim(target, Some(holder), false, &options)
            .await;
        if initial_acquire_uncertain || (reacquire_uncertain && outcome.reason.cleanup_uncertain())
        {
            for _ in 0..EXIT_ORPHAN_RELEASE_RETRIES {
                tokio::time::sleep(CLAIM_TIMEOUT).await;
                outcome = self
                    .release_claim(target, Some(holder), false, &options)
                    .await;
                if !initial_acquire_uncertain && !outcome.reason.cleanup_uncertain() {
                    break;
                }
            }
        }
        outcome
    }

    /// `_schedule_orphan_release`, as a future the caller spawns or awaits:
    /// retry `release` for this holder until the hub gives a definitive
    /// answer or the TTL window passes and expiry makes the point moot.
    ///
    /// The first attempt is immediate. A retryable answer waits 30 seconds.
    /// A `missing` inside the uncertainty window waits half a second,
    /// because the lost acquire may still commit. Returns the last answer,
    /// or `None` when the window closed first.
    pub async fn release_orphan_claim(
        &self,
        target: &str,
        holder: &str,
        options: &ClaimOptions,
    ) -> Option<ClaimDecision> {
        let ttl = Duration::from_secs(options.ttl_seconds.unwrap_or(DEFAULT_CLAIM_TTL_SECONDS));
        let options = cleanup_options(options);
        let started = Instant::now();
        let deadline = started + ttl;
        while Instant::now() < deadline {
            let outcome = self
                .release_claim(target, Some(holder), false, &options)
                .await;
            let remaining = deadline.saturating_duration_since(Instant::now());
            if outcome.reason.retries_cleanup() {
                tokio::time::sleep(ORPHAN_RELEASE_RETRY.min(remaining)).await;
            } else if outcome.reason == ClaimReason::Missing
                && started.elapsed() < ORPHAN_RELEASE_UNCERTAINTY
            {
                tokio::time::sleep(Duration::from_millis(500).min(remaining)).await;
            } else {
                return Some(outcome);
            }
        }
        None
    }
}

/// A cleanup release carries only the row's identity, as Python's does.
fn cleanup_options(options: &ClaimOptions) -> ClaimOptions {
    ClaimOptions {
        node_id: options.node_id.clone(),
        conductor: options.conductor.clone(),
        ..ClaimOptions::default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn payload(value: Value) -> JsonObject {
        value.as_object().unwrap().clone()
    }

    #[test]
    fn the_request_body_keeps_python_fields_and_omits_defaults() {
        let body = ClaimBody {
            action: "acquire",
            target: "repo",
            node_id: "n",
            ttl_seconds: 900,
            holder: Some("h"),
            scope: ClaimScope::Holder.wire(),
            lock: None,
            supersede: None,
            acquired_at: None,
            generation: None,
            conductor: None,
            harness: None,
            role: None,
            job: None,
            session: None,
        };
        assert_eq!(
            serde_json::to_string(&body).unwrap(),
            r#"{"action":"acquire","target":"repo","node_id":"n","ttl_seconds":900,"holder":"h"}"#
        );
    }

    #[test]
    fn responses_map_to_the_python_reasons() {
        let h = Some("holder");
        let case = |action, status, body: Value| classify(action, status, &payload(body), h);
        let granted = case(
            ClaimAction::Acquire,
            200,
            json!({"granted": true, "claim": {"owner_node": "n", "generation": 7}, "superseded": {"conductor": "c"}}),
        );
        assert!(granted.granted);
        assert_eq!(granted.reason, ClaimReason::Ok);
        assert_eq!(granted.generation, Some(7));
        assert_eq!(granted.holder.as_deref(), h);
        assert!(granted.superseded.is_some());
        // A top-level generation wins over the row's.
        let top = case(
            ClaimAction::Renew,
            200,
            json!({"renewed": true, "generation": 9, "claim": {"generation": 7}}),
        );
        assert_eq!(top.generation, Some(9));

        let held = case(
            ClaimAction::Acquire,
            409,
            json!({"granted": false, "owner": {"owner_node": "other", "expires_at": "t"}}),
        );
        assert_eq!((held.granted, held.reason), (false, ClaimReason::Held));
        assert_eq!(held.owner_node(), Some("other"));

        let missing = case(ClaimAction::Renew, 409, json!({"renewed": false}));
        assert_eq!(missing.reason, ClaimReason::Missing);
        // A 200 that does not confirm the action is a refusal, not a grant.
        assert_eq!(
            case(ClaimAction::Release, 200, json!({"released": false})).reason,
            ClaimReason::Missing
        );
        assert_eq!(
            case(ClaimAction::Acquire, 200, json!({"granted": "yes"})).reason,
            ClaimReason::Missing
        );

        for (reason, expected) in [
            ("stale-generation", ClaimReason::StaleGeneration),
            ("stale-holder", ClaimReason::StaleHolder),
        ] {
            let stale = case(
                ClaimAction::Release,
                409,
                json!({"released": false, "reason": reason, "owner": {"owner_node": "n"}}),
            );
            assert_eq!(stale.reason, expected);
            assert!(stale.reason.is_terminal_refusal());
            assert!(!stale.reason.retries_cleanup());
            assert!(stale.owner.is_some());
        }
        for status in [409, 503] {
            let fence = case(
                ClaimAction::Acquire,
                status,
                json!({"error": "claim storage refused", "reason": "claim-fence-refused"}),
            );
            assert_eq!(fence.reason, ClaimReason::ClaimFenceRefused);
            assert!(fence.reason.retries_cleanup());
        }
        assert_eq!(
            case(
                ClaimAction::Acquire,
                400,
                json!({"reason": "claim-target-too-long"})
            )
            .reason,
            ClaimReason::ClaimTargetTooLong
        );
        let quota = case(
            ClaimAction::Acquire,
            409,
            json!({"error": "too many claims", "reason": "claim-cardinality-exceeded"}),
        );
        assert_eq!(quota.reason, ClaimReason::Quota);
        assert_eq!(quota.detail.as_deref(), Some("too many claims"));

        for status in [401, 403] {
            let auth = case(ClaimAction::Acquire, status, json!({}));
            assert_eq!(auth.reason, ClaimReason::AuthFailed);
            assert_eq!(auth.detail, Some(format!("hub returned HTTP {status}")));
        }
        // Credentials win over a fence reason on the same answer.
        assert_eq!(
            case(
                ClaimAction::Acquire,
                403,
                json!({"error": "node mismatch", "reason": "claim-fence-refused"})
            )
            .detail
            .as_deref(),
            Some("node mismatch")
        );
        let invalid = case(ClaimAction::Acquire, 400, json!({"error": "unknown field"}));
        assert_eq!(invalid.reason, ClaimReason::HubUnavailable);
        assert_eq!(invalid.detail.as_deref(), Some("unknown field"));
        assert_eq!(
            case(ClaimAction::Acquire, 503, json!({})).detail.as_deref(),
            Some("hub returned HTTP 503")
        );
    }

    #[test]
    fn a_malformed_inspect_is_never_trusted() {
        let case = |body: Value| classify(ClaimAction::Inspect, 200, &payload(body), None);
        let free = case(json!({"inspected": true, "claim": null, "generation": 3}));
        assert!(free.granted && free.claim.is_none());
        assert_eq!(free.generation, Some(3));
        let held = case(
            json!({"inspected": true, "claim": {"owner_node": "node-a"}, "lock_run_dir": "/r"}),
        );
        assert_eq!(held.owner_node(), Some("node-a"));
        assert_eq!(held.lock_run_dir.as_deref(), Some("/r"));
        for body in [
            json!({"inspected": true}),
            json!({"inspected": true, "claim": {}}),
            json!({"inspected": true, "claim": {"owner_node": "unknown"}}),
            json!({"inspected": true, "claim": {"owner_node": "bad node"}}),
            json!({"inspected": true, "claim": "row"}),
        ] {
            let decision = case(body.clone());
            assert_eq!(decision.reason, ClaimReason::HubUnavailable, "{body}");
            assert_eq!(
                decision.detail.as_deref(),
                Some("hub returned a malformed inspect response")
            );
        }
    }

    #[test]
    fn labels_are_validated_like_python() {
        assert_eq!(validate_opaque_label("role", None), Ok(None));
        assert_eq!(
            validate_opaque_label("role", Some(" chef ")),
            Ok(Some("chef".into()))
        );
        assert!(validate_opaque_label("role", Some("  ")).is_err());
        assert!(validate_opaque_label("role", Some(&"x".repeat(129))).is_err());
        assert!(validate_opaque_label("role", Some(&"x".repeat(128))).is_ok());
        for control in ["a\nb", "a\u{7f}b", "a\u{85}b"] {
            assert_eq!(
                validate_opaque_label("job", Some(control)),
                Err("claim field 'job' must not contain control characters".into())
            );
        }
    }

    #[test]
    fn a_lease_needs_an_owner_token() {
        let owner =
            payload(json!({"owner_token": " t ", "acquired_at": "a", "run_dir": " ", "pid": 4}));
        assert_eq!(
            Lease::from_lock_owner(&owner),
            Some(Lease {
                token: "t".into(),
                acquired_at: Some("a".into()),
                run_dir: None
            })
        );
        assert_eq!(
            Lease::from_lock_owner(&payload(json!({"owner_token": " "}))),
            None
        );
        assert_eq!(
            Lease::from_lock_owner(&payload(json!({"owner_token": 3}))),
            None
        );
    }

    #[test]
    fn a_lease_deadline_runs_from_request_start_and_loss_is_sticky() {
        let start = Instant::now();
        let second = Duration::from_secs(1);
        let ok = ClaimDecision {
            granted: true,
            reason: ClaimReason::Ok,
            ..ClaimDecision::refused(ClaimReason::Ok, None, None)
        };
        let refused = |reason| ClaimDecision::refused(reason, None, None);
        let mut lease = ClaimLease::new(start, 900);
        assert_eq!(lease.renew_interval(), Duration::from_secs(300));
        assert!(lease.is_active(start + 899 * second));
        assert!(!lease.is_active(start + 900 * second));
        // A renew that started at +300s moves the deadline to +1200s.
        assert!(lease.record(&ok, start + 300 * second, start + 301 * second));
        assert_eq!(lease.deadline(), start + 1200 * second);
        // An outage does not end authority before the deadline.
        assert!(lease.record(
            &refused(ClaimReason::HubUnavailable),
            start + 600 * second,
            start + 603 * second
        ));
        // A success that arrives after the deadline cannot revive it.
        assert!(!lease.record(&ok, start + 1100 * second, start + 1200 * second));
        assert_eq!(lease.loss(), Some(ClaimReason::LeaseExpired));
        assert!(!lease.record(&ok, start + 1201 * second, start + 1202 * second));

        for reason in [
            ClaimReason::Held,
            ClaimReason::AuthFailed,
            ClaimReason::StaleGeneration,
        ] {
            let mut lease = ClaimLease::new(start, 900);
            assert!(!lease.record(&refused(reason), start, start + second));
            assert_eq!(lease.loss(), Some(reason));
            assert!(!lease.is_active(start + second));
        }
        let mut lease = ClaimLease::new(start, 1);
        assert!(!lease.expire_if_due(start));
        assert!(lease.expire_if_due(start + second));
    }

    #[test]
    fn local_failures_map_to_stable_reasons() {
        let token = ClaimDecision::from_error(
            &FleetError::TokenFile("t: too permissive".into()),
            Some("h"),
        );
        assert_eq!(token.reason.as_str(), "token-file-refused");
        assert_eq!(
            ClaimDecision::from_error(&FleetError::RelativeBrigadeHome, None)
                .reason
                .as_str(),
            "relative-brigade-home"
        );
        assert_eq!(
            ClaimDecision::from_error(&FleetError::Config("x".into()), None).reason,
            ClaimReason::HubUnavailable
        );
    }
}
