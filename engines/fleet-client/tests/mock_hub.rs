//! The wire contract against a scripted local hub: methods, paths, headers,
//! bodies, status handling, retry and idempotency. Nothing here leaves
//! loopback, and every credential is a test literal.
mod support;

use brigade_fleet_client::{
    ClaimOptions, ClaimReason, ErrorKind, FleetClient, FleetError, FleetSettings, PolicyCode,
    Secret, SessionSnapshot,
    claims::{CLAIM_TIMEOUT, Lease},
    reads::{PagedRead, events_batch_is_poison},
    worklore::{WorkAuth, WorkRequest, item_path, new_ownership_nonce},
};
use hyper::Method;
use serde_json::{Value, json};
use std::time::{Duration, Instant};
use support::{MockHub, Recorded, Reply};

const NODE: &str = "3f2b8c1e-9a4d-4e7f-8b21-6c5d4e3f2a1b";
const NODE_TOKEN: &str = "node-token-for-tests";
const ADMIN_TOKEN: &str = "admin-token-for-tests";

fn client(hub: &str) -> FleetClient {
    FleetClient::new(
        FleetSettings {
            hub_url: hub.to_string(),
            admin_token: Secret::new(ADMIN_TOKEN),
            node_token: Secret::new(NODE_TOKEN),
        },
        NODE,
    )
}

fn shared_token_client(hub: &str) -> FleetClient {
    FleetClient::new(
        FleetSettings {
            hub_url: hub.to_string(),
            admin_token: Secret::new(ADMIN_TOKEN),
            node_token: Secret::default(),
        },
        NODE,
    )
}

fn bearer(request: &Recorded) -> &str {
    request.header("authorization").unwrap()
}

fn granted(body: &Value) -> Reply {
    Reply::Json(
        200,
        json!({"granted": true, "generation": 4, "claim": {
            "target": body["target"], "owner_node": body["node_id"], "generation": 4
        }}),
    )
}

// --- claims ---------------------------------------------------------------

#[tokio::test]
async fn acquire_sends_the_python_request_and_reads_the_grant() {
    let hub = MockHub::start(|_, request| granted(&request.json())).await;
    // A trailing slash on the hub URL never doubles the path separator.
    let client = client(&format!("{}/", hub.url()));
    let options = ClaimOptions {
        conductor: Some("run-1".into()),
        lock: Some(Lease {
            token: "lock-token".into(),
            acquired_at: Some("2026-01-01T00:00:00+00:00".into()),
            run_dir: Some("/runs/1".into()),
        }),
        ..ClaimOptions::default()
    };
    let decision = client.acquire_claim("github.com/o/r", None, &options).await;
    assert!(decision.granted);
    assert_eq!(decision.reason, ClaimReason::Ok);
    assert_eq!(decision.generation, Some(4));
    let holder = decision.holder.clone().unwrap();
    assert_eq!(holder.len(), 32, "a minted holder is uuid4().hex");

    let requests = hub.requests();
    assert_eq!(requests.len(), 1);
    let request = &requests[0];
    assert_eq!(
        (request.method.as_str(), request.target.as_str()),
        ("POST", "/claims")
    );
    assert_eq!(bearer(request), format!("Bearer {NODE_TOKEN}"));
    assert_eq!(request.header("content-type"), Some("application/json"));
    assert_eq!(
        request.json(),
        json!({
            "action": "acquire",
            "target": "github.com/o/r",
            "node_id": NODE,
            "ttl_seconds": 900,
            "holder": holder,
            "lock": {"token": "lock-token", "acquired_at": "2026-01-01T00:00:00+00:00", "run_dir": "/runs/1"},
            "conductor": "run-1",
        })
    );
}

#[tokio::test]
async fn a_held_target_is_a_refusal_that_names_the_owner() {
    let hub = MockHub::start(|_, _| {
        Reply::Json(
            409,
            json!({"granted": false, "owner": {"owner_node": "other-node", "expires_at": "2026-01-01T00:15:00+00:00"}}),
        )
    })
    .await;
    let decision = client(&hub.url())
        .acquire_claim("repo", Some("my-holder"), &ClaimOptions::default())
        .await;
    assert!(!decision.granted);
    assert_eq!(decision.reason, ClaimReason::Held);
    assert_eq!(decision.owner_node(), Some("other-node"));
    assert_eq!(decision.holder.as_deref(), Some("my-holder"));
    assert_eq!(hub.requests()[0].json()["holder"], "my-holder");
}

#[tokio::test]
async fn a_node_cardinality_refusal_is_quota_and_is_not_retried() {
    let hub = MockHub::start(|_, _| {
        Reply::Json(
            409,
            json!({"error": "node holds too many claims", "reason": "claim-cardinality-exceeded"}),
        )
    })
    .await;
    let admission = client(&hub.url())
        .admit_claim("repo", &ClaimOptions::default())
        .await;
    assert_eq!(admission.decision.reason, ClaimReason::Quota);
    assert!(!admission.orphan_release_needed);
    assert_eq!(hub.count(), 1);
}

#[tokio::test]
async fn renew_and_release_present_the_holder_and_report_a_missing_claim() {
    let hub = MockHub::start(|_, request| {
        let body = request.json();
        match body["action"].as_str().unwrap() {
            "renew" => Reply::Json(
                200,
                json!({"renewed": true, "claim": {"owner_node": NODE, "generation": 2}}),
            ),
            "release" if body["holder"] == "h-1" => Reply::Json(200, json!({"released": true})),
            _ => Reply::Json(409, json!({"released": false})),
        }
    })
    .await;
    let client = client(&hub.url());
    let options = ClaimOptions::default();
    let renewed = client.renew_claim("repo", "h-1", &options).await;
    assert!(renewed.granted);
    assert_eq!(renewed.generation, Some(2));
    assert!(
        client
            .release_claim("repo", Some("h-1"), false, &options)
            .await
            .granted
    );
    let missing = client
        .release_claim("repo", Some("h-2"), false, &options)
        .await;
    assert_eq!(
        (missing.granted, missing.reason),
        (false, ClaimReason::Missing)
    );

    let bodies: Vec<Value> = hub.requests().iter().map(Recorded::json).collect();
    assert_eq!(
        bodies[0],
        json!({"action": "renew", "target": "repo", "node_id": NODE, "ttl_seconds": 900, "holder": "h-1"})
    );
    // A holder release is fenced to the token and carries no scope.
    assert_eq!(
        bodies[1],
        json!({"action": "release", "target": "repo", "node_id": NODE, "ttl_seconds": 900, "holder": "h-1"})
    );
}

#[tokio::test]
async fn an_operator_release_is_node_scoped_and_fenced_by_acquired_at() {
    let hub = MockHub::start(|_, _| {
        Reply::Json(
            200,
            json!({"released": true, "claim": {"owner_node": NODE, "conductor": "dead-run"}}),
        )
    })
    .await;
    let options = ClaimOptions {
        acquired_at: Some("2026-01-01T00:00:00+00:00".into()),
        ..ClaimOptions::default()
    };
    let decision = client(&hub.url())
        .release_claim("repo", None, false, &options)
        .await;
    assert!(decision.granted);
    assert_eq!(decision.claim.unwrap()["conductor"], "dead-run");
    assert_eq!(
        hub.requests()[0].json(),
        json!({
            "action": "release", "target": "repo", "node_id": NODE, "ttl_seconds": 900,
            "scope": "node", "acquired_at": "2026-01-01T00:00:00+00:00",
        })
    );
}

#[tokio::test]
async fn a_force_release_inspects_first_and_sends_the_observed_generation() {
    let hub = MockHub::start(|_, request| {
        let body = request.json();
        match (body["action"].as_str().unwrap(), body["generation"].as_u64()) {
            ("inspect", _) => Reply::Json(
                200,
                json!({"inspected": true, "generation": 7, "claim": {"owner_node": "other-node", "generation": 7}}),
            ),
            ("release", Some(7)) => Reply::Json(200, json!({"released": true, "generation": 7})),
            _ => Reply::Json(400, json!({"error": "unexpected"})),
        }
    })
    .await;
    let decision = client(&hub.url())
        .release_claim("repo", None, true, &ClaimOptions::default())
        .await;
    assert!(decision.granted, "{decision:?}");
    let bodies: Vec<Value> = hub.requests().iter().map(Recorded::json).collect();
    assert_eq!(bodies.len(), 2);
    assert_eq!(
        bodies[0],
        json!({"action": "inspect", "target": "repo", "node_id": NODE, "ttl_seconds": 900})
    );
    assert_eq!(
        bodies[1],
        json!({
            "action": "release", "target": "repo", "node_id": NODE, "ttl_seconds": 900,
            "scope": "force", "generation": 7,
        })
    );
}

#[tokio::test]
async fn a_force_release_against_an_old_hub_fences_at_generation_zero() {
    let hub = MockHub::start(
        |_, request| match request.json()["action"].as_str().unwrap() {
            "inspect" => Reply::Json(200, json!({"inspected": true, "claim": null})),
            _ => Reply::Json(409, json!({"released": false})),
        },
    )
    .await;
    let decision = client(&hub.url())
        .release_claim("repo", None, true, &ClaimOptions::default())
        .await;
    assert_eq!(decision.reason, ClaimReason::Missing);
    assert_eq!(hub.requests()[1].json()["generation"], 0);
}

#[tokio::test]
async fn a_force_release_stops_when_the_inspect_fails() {
    let hub = MockHub::start(|_, _| Reply::Json(503, json!({"error": "claims busy"}))).await;
    let decision = client(&hub.url())
        .release_claim("repo", None, true, &ClaimOptions::default())
        .await;
    assert_eq!(decision.reason, ClaimReason::HubUnavailable);
    assert_eq!(decision.detail.as_deref(), Some("claims busy"));
    assert_eq!(
        hub.count(),
        1,
        "no release is sent without an inspected generation"
    );
}

#[tokio::test]
async fn an_obsolete_generation_is_refused_and_never_retried() {
    let hub = MockHub::start(|_, request| {
        let body = request.json();
        if body["generation"].as_u64() < Some(9) {
            Reply::Json(
                409,
                json!({"released": false, "reason": "stale-generation", "generation": 9,
                       "owner": {"owner_node": "other-node", "generation": 9}}),
            )
        } else {
            Reply::Json(200, json!({"released": true}))
        }
    })
    .await;
    let client = client(&hub.url());
    let stale = ClaimOptions {
        generation: Some(8),
        ..ClaimOptions::default()
    };
    let decision = client.release_claim("repo", None, true, &stale).await;
    assert!(!decision.granted);
    assert_eq!(decision.reason, ClaimReason::StaleGeneration);
    assert!(decision.reason.is_stale() && decision.reason.is_terminal_refusal());
    assert!(!decision.reason.retries_cleanup());
    assert_eq!(decision.owner_node(), Some("other-node"));
    // The caller supplied the generation, so nothing was inspected.
    assert_eq!(hub.count(), 1);
    assert_eq!(hub.requests()[0].json()["generation"], 8);

    // The same refusal on an acquire ends admission after one request.
    let hub = MockHub::start(|_, _| {
        Reply::Json(409, json!({"granted": false, "reason": "stale-holder"}))
    })
    .await;
    let admission = self::client(&hub.url())
        .admit_claim("repo", &ClaimOptions::default())
        .await;
    assert_eq!(admission.decision.reason, ClaimReason::StaleHolder);
    assert!(!admission.orphan_release_needed);
    assert_eq!(hub.count(), 1);
}

#[tokio::test]
async fn a_lost_acquire_response_is_retried_once_with_the_same_holder() {
    let hub = MockHub::start(|number, request| {
        if number == 0 {
            Reply::Drop
        } else {
            granted(&request.json())
        }
    })
    .await;
    let before = Instant::now();
    let admission = client(&hub.url())
        .admit_claim("repo", &ClaimOptions::default())
        .await;
    assert!(admission.decision.granted);
    assert!(admission.initial_acquire_uncertain);
    assert!(!admission.orphan_release_needed);
    assert!(admission.request_start >= before);
    let requests = hub.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[0].json(),
        requests[1].json(),
        "the retry is byte-for-byte the same request"
    );
    assert_eq!(requests[0].json()["holder"], admission.holder.as_str());
    assert_eq!(
        admission.decision.holder.as_deref(),
        Some(admission.holder.as_str())
    );
}

#[tokio::test]
async fn a_target_freed_mid_request_is_retried_once() {
    let hub = MockHub::start(|number, request| {
        if number == 0 {
            Reply::Json(409, json!({"granted": false}))
        } else {
            granted(&request.json())
        }
    })
    .await;
    let admission = client(&hub.url())
        .admit_claim("repo", &ClaimOptions::default())
        .await;
    assert!(admission.decision.granted);
    assert!(
        !admission.initial_acquire_uncertain,
        "a clean refusal is not ambiguous"
    );
    assert_eq!(hub.count(), 2);
}

#[tokio::test]
async fn an_unreachable_hub_ends_admission_after_two_attempts_and_asks_for_cleanup() {
    let hub = MockHub::start(|_, _| Reply::Json(500, json!({"error": "boom"}))).await;
    let admission = client(&hub.url())
        .admit_claim("repo", &ClaimOptions::default())
        .await;
    assert_eq!(admission.decision.reason, ClaimReason::HubUnavailable);
    assert!(admission.initial_acquire_uncertain);
    assert!(
        admission.orphan_release_needed,
        "either attempt may have committed a row"
    );
    assert_eq!(hub.count(), 2);
    let holders: Vec<Value> = hub
        .requests()
        .iter()
        .map(|r| r.json()["holder"].clone())
        .collect();
    assert_eq!(holders[0], holders[1]);
}

#[tokio::test]
async fn refused_credentials_are_stable_and_never_retried() {
    for (status, error) in [
        (401, "unknown or revoked token"),
        (403, "token is bound to another node"),
    ] {
        let hub = MockHub::start(move |_, _| Reply::Json(status, json!({"error": error}))).await;
        let admission = client(&hub.url())
            .admit_claim("repo", &ClaimOptions::default())
            .await;
        assert_eq!(admission.decision.reason, ClaimReason::AuthFailed);
        assert_eq!(admission.decision.detail.as_deref(), Some(error));
        assert!(!admission.orphan_release_needed);
        assert_eq!(hub.count(), 1, "HTTP {status} must not be retried");
    }
}

#[tokio::test]
async fn claim_status_and_body_shapes_map_to_python_reasons() {
    let cases: Vec<(Reply, ClaimReason, Option<&str>)> = vec![
        (
            Reply::Json(400, json!({"error": "unknown field"})),
            ClaimReason::HubUnavailable,
            Some("unknown field"),
        ),
        (
            Reply::Raw(409, b"<html>".to_vec()),
            ClaimReason::Missing,
            None,
        ),
        (
            Reply::Raw(503, Vec::new()),
            ClaimReason::HubUnavailable,
            Some("hub returned HTTP 503"),
        ),
        (
            Reply::Json(
                503,
                json!({"error": "fence unknown", "reason": "claim-fence-refused"}),
            ),
            ClaimReason::ClaimFenceRefused,
            Some("fence unknown"),
        ),
        (
            Reply::Json(404, json!({"error": "no route"})),
            ClaimReason::HubUnavailable,
            Some("hub returned HTTP 404"),
        ),
        (
            Reply::Json(502, json!({})),
            ClaimReason::HubUnavailable,
            Some("hub returned HTTP 502"),
        ),
        (
            Reply::Raw(200, b"not json".to_vec()),
            ClaimReason::HubUnavailable,
            Some("hub returned a response that is not JSON"),
        ),
        (
            Reply::Json(200, json!(["granted"])),
            ClaimReason::HubUnavailable,
            Some("hub returned a response that is not an object"),
        ),
        (
            Reply::Json(302, json!({})),
            ClaimReason::HubUnavailable,
            Some("hub returned HTTP 302"),
        ),
    ];
    for (reply, reason, detail) in cases {
        let reply = std::sync::Mutex::new(Some(reply));
        let hub = MockHub::start(move |_, _| reply.lock().unwrap().take().unwrap()).await;
        let decision = client(&hub.url())
            .acquire_claim("repo", Some("h"), &ClaimOptions::default())
            .await;
        assert!(!decision.granted);
        assert_eq!(decision.reason, reason, "{detail:?}");
        assert_eq!(decision.detail.as_deref(), detail);
    }
}

#[tokio::test]
async fn nothing_is_sent_without_a_hub_an_identity_or_valid_labels() {
    let hub = MockHub::start(|_, _| Reply::Json(200, json!({"granted": true}))).await;
    let options = ClaimOptions::default();
    let no_hub = client("").acquire_claim("repo", Some("h"), &options).await;
    assert_eq!(no_hub.reason, ClaimReason::NoHub);

    let settings = client(&hub.url()).settings().clone();
    for node_id in ["unknown", "bad node"] {
        let decision = FleetClient::new(settings.clone(), node_id)
            .acquire_claim("repo", Some("h"), &options)
            .await;
        assert_eq!(decision.reason, ClaimReason::NoIdentity);
        assert_eq!(decision.detail.as_deref(), Some(node_id));
    }
    let mut labelled = ClaimOptions::default();
    labelled.labels.role = Some("line\ncook".into());
    let invalid = client(&hub.url())
        .acquire_claim("repo", Some("h"), &labelled)
        .await;
    assert_eq!(invalid.reason, ClaimReason::Invalid);
    assert_eq!(hub.count(), 0);

    // A valid label is stripped and sent, and the explicit node id wins.
    labelled.labels.role = Some(" line-cook ".into());
    labelled.node_id = Some("node-b".into());
    client(&hub.url())
        .acquire_claim("repo", Some("h"), &labelled)
        .await;
    let body = hub.requests()[0].json();
    assert_eq!(body["role"], "line-cook");
    assert_eq!(body["node_id"], "node-b");
}

#[tokio::test]
async fn a_supersede_acquire_is_node_scoped() {
    let hub = MockHub::start(|_, request| {
        let mut reply = json!({"granted": true, "claim": {"owner_node": NODE}});
        reply["superseded"] = json!({"conductor": "dead-run", "acquired_at": request.json()["supersede"]["acquired_at"]});
        Reply::Json(200, reply)
    })
    .await;
    let options = ClaimOptions {
        supersede: Some(Lease {
            token: "dead-token".into(),
            acquired_at: Some("2026-01-01T00:00:00+00:00".into()),
            run_dir: None,
        }),
        ..ClaimOptions::default()
    };
    let decision = client(&hub.url())
        .acquire_claim("repo", Some("h"), &options)
        .await;
    assert_eq!(decision.superseded.unwrap()["conductor"], "dead-run");
    let body = hub.requests()[0].json();
    assert_eq!(body["scope"], "node");
    assert_eq!(
        body["supersede"],
        json!({"token": "dead-token", "acquired_at": "2026-01-01T00:00:00+00:00"})
    );
}

#[tokio::test]
async fn a_silent_hub_times_out_at_the_claim_deadline() {
    let hub = MockHub::start(|_, _| Reply::Hang).await;
    let started = Instant::now();
    let decision = client(&hub.url())
        .acquire_claim("repo", Some("h"), &ClaimOptions::default())
        .await;
    let elapsed = started.elapsed();
    assert_eq!(decision.reason, ClaimReason::HubUnavailable);
    assert_eq!(
        decision.detail.as_deref(),
        Some("fleet hub request exceeded 2.5s")
    );
    assert!(
        elapsed >= CLAIM_TIMEOUT && elapsed < CLAIM_TIMEOUT + Duration::from_secs(2),
        "{elapsed:?}"
    );
}

#[tokio::test]
async fn a_closed_port_is_a_connection_failure() {
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap(); // <!-- content-guard: allow loopback-ipv4 -->
    let url = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let client = client(&url);
    let decision = client
        .acquire_claim("repo", Some("h"), &ClaimOptions::default())
        .await;
    assert_eq!(decision.reason, ClaimReason::HubUnavailable);
    let error = client.fetch_claims(false).await.unwrap_err();
    assert!(matches!(error, FleetError::Connect(_)), "{error:?}");
    assert_eq!(error.kind(), ErrorKind::Connection);
    assert!(error.is_retryable());
    assert!(!error.outcome_unknown(), "nothing reached the hub");
}

#[tokio::test]
async fn orphan_cleanup_releases_the_exact_holder_until_a_definitive_answer() {
    // `missing` right after a lost acquire is not definitive: the lost
    // request may still commit. `held` by someone else is.
    let hub = MockHub::start(|number, _| match number {
        0 => Reply::Json(409, json!({"released": false})),
        _ => Reply::Json(
            409,
            json!({"released": false, "owner": {"owner_node": "other-node"}}),
        ),
    })
    .await;
    let options = ClaimOptions {
        conductor: Some("run-1".into()),
        generation: Some(3),
        ..ClaimOptions::default()
    };
    let outcome = client(&hub.url())
        .release_orphan_claim("repo", "h-lost", &options)
        .await
        .unwrap();
    assert_eq!(outcome.reason, ClaimReason::Held);
    let requests = hub.requests();
    assert_eq!(requests.len(), 2);
    assert_eq!(
        requests[1].json(),
        json!({
            "action": "release", "target": "repo", "node_id": NODE, "ttl_seconds": 900,
            "holder": "h-lost", "conductor": "run-1",
        })
    );
}

// --- transport --------------------------------------------------------------

#[tokio::test]
async fn a_get_follows_a_same_origin_redirect_and_keeps_its_token() {
    let hub = MockHub::start(|_, request| {
        if request.target.starts_with("/claims") {
            Reply::Redirect(307, "/v2/claims?limit=100".into())
        } else {
            Reply::Json(200, json!({"claims": [{"target": "repo"}]}))
        }
    })
    .await;
    let claims = client(&hub.url()).fetch_claims(false).await.unwrap();
    assert_eq!(claims, [json!({"target": "repo"})]);
    let requests = hub.requests();
    assert_eq!(requests[1].target, "/v2/claims?limit=100");
    assert_eq!(bearer(&requests[1]), format!("Bearer {NODE_TOKEN}"));
}

#[tokio::test]
async fn a_cross_origin_redirect_is_refused_and_the_token_goes_nowhere() {
    let other = MockHub::start(|_, _| Reply::Json(200, json!({"claims": []}))).await;
    let location = format!("{}/claims", other.url());
    let hub = MockHub::start(move |_, _| Reply::Redirect(302, location.clone())).await;
    let error = client(&hub.url()).fetch_claims(false).await.unwrap_err();
    assert_eq!(error.status(), Some(302));
    assert_eq!(hub.count(), 1);
    assert_eq!(
        other.count(),
        0,
        "the bearer token was replayed to another origin"
    );
}

#[tokio::test]
async fn a_post_is_never_redirected() {
    let hub = MockHub::start(|number, _| {
        if number == 0 {
            Reply::Redirect(307, "/elsewhere".into())
        } else {
            Reply::Json(200, json!({"ok": true}))
        }
    })
    .await;
    let error = client(&hub.url())
        .post_events(&json!({"type": "x"}))
        .await
        .unwrap_err();
    assert_eq!(error.status(), Some(307));
    assert_eq!(hub.count(), 1);
}

#[tokio::test]
async fn remote_cleartext_hubs_are_refused_on_every_route() {
    let client = client("http://hub.example");
    let empty_preference = serde_json::Map::new();

    // Reads, including node administration with the admin token.
    for error in [
        client.fetch_status(false).await.unwrap_err(),
        client.fetch_claims(false).await.unwrap_err(),
        client.fetch_sessions(false).await.unwrap_err(),
        client.fetch_nodes().await.unwrap_err(),
        client.add_node("n-1", None).await.unwrap_err(),
        client.revoke_node("n-1").await.unwrap_err(),
        client.fetch_run_preference().await.unwrap_err(),
        client
            .put_run_preference(&empty_preference)
            .await
            .unwrap_err(),
        client
            .post_events(&json!({"type": "x", "node_id": NODE}))
            .await
            .unwrap_err(),
    ] {
        assert_eq!(error, FleetError::InsecureHub);
    }

    // Claims and non-cloud session writes travel through the same guard.
    let decision = client
        .acquire_claim("repo", Some("h"), &ClaimOptions::default())
        .await;
    assert_eq!(decision.reason, ClaimReason::HubUnavailable);
    assert_eq!(
        decision.detail.as_deref(),
        Some("fleet hub URL must use https (http is allowed only for loopback)")
    );
    assert_eq!(
        client.publish_session(&snapshot()).await.reason.as_deref(),
        Some("FleetClientError")
    );
}

#[tokio::test]
async fn errors_and_debug_output_never_carry_a_credential() {
    let hub = MockHub::start(|_, request| {
        // A hostile hub echoes the credential it was sent.
        let echoed = request.header("authorization").unwrap().to_string();
        Reply::Json(500, json!({"error": echoed.replace("Bearer ", "seen ")}))
    })
    .await;
    let client = client(&hub.url());
    assert!(!format!("{client:?}").contains(NODE_TOKEN));
    assert!(!format!("{client:?}").contains(ADMIN_TOKEN));
    // Policy drops unclassified hub text entirely.
    let error = client.show_policy().await.unwrap_err();
    assert!(!error.to_string().contains(NODE_TOKEN), "{error}");
    let error = client
        .post_policy(&json!({"action": "x"}), true)
        .await
        .unwrap_err();
    assert!(!error.to_string().contains(ADMIN_TOKEN), "{error}");
}

// --- reads ------------------------------------------------------------------

#[tokio::test]
async fn paged_reads_follow_cursors_and_ask_for_history_with_all() {
    let hub = MockHub::start(|_, request| {
        if request.target.contains("cursor=p+2%2Fx") {
            Reply::Json(200, json!({"runs": [{"id": 3}]}))
        } else {
            Reply::Json(
                200,
                json!({"runs": [{"id": 1}, {"id": 2}], "next_cursor": "p 2/x"}),
            )
        }
    })
    .await;
    let runs = client(&hub.url()).fetch_status(true).await.unwrap();
    assert_eq!(runs, [json!({"id": 1}), json!({"id": 2}), json!({"id": 3})]);
    let requests = hub.requests();
    assert_eq!(requests[0].method, "GET");
    assert_eq!(requests[0].target, "/status?limit=100&all=1");
    assert_eq!(requests[1].target, "/status?limit=100&all=1&cursor=p+2%2Fx");
    assert_eq!(requests[0].header("content-type"), None);
    assert_eq!(bearer(&requests[1]), format!("Bearer {NODE_TOKEN}"));
}

#[tokio::test]
async fn a_shared_token_node_reads_with_the_admin_token() {
    let hub = MockHub::start(|_, _| Reply::Json(200, json!({"claims": []}))).await;
    shared_token_client(&hub.url())
        .fetch_claims(false)
        .await
        .unwrap();
    let request = &hub.requests()[0];
    assert_eq!(request.target, "/claims?limit=100");
    assert_eq!(bearer(request), format!("Bearer {ADMIN_TOKEN}"));
}

#[tokio::test]
async fn a_misbehaving_pager_is_refused() {
    let cases: Vec<(Value, &str)> = vec![
        (
            json!({"claims": [], "next_cursor": "same"}),
            "fleet hub claims pagination cursor repeated",
        ),
        (
            json!({"claims": [], "next_cursor": ""}),
            "fleet hub claims returned an invalid pagination cursor",
        ),
        (
            json!({"claims": [], "next_cursor": 7}),
            "fleet hub claims returned an invalid pagination cursor",
        ),
        (
            json!({"rows": []}),
            "fleet hub claims response did not contain a claims list",
        ),
        (json!([1]), "fleet hub claims response was not an object"),
    ];
    for (body, message) in cases {
        let hub = MockHub::start(move |_, _| Reply::Json(200, body.clone())).await;
        let error = client(&hub.url()).fetch_claims(false).await.unwrap_err();
        assert_eq!(error, FleetError::InvalidResponse(message.into()));
        assert_eq!(error.kind(), ErrorKind::Protocol);
        assert!(!error.is_retryable());
    }
}

#[tokio::test]
async fn sessions_reads_are_bounded_in_bytes_and_keep_first_page_extras() {
    let hub = MockHub::start(|_, _| {
        Reply::Json(
            200,
            json!({"sessions": [{"session_id": "s"}], "nodes_unknown": true}),
        )
    })
    .await;
    let client = client(&hub.url());
    let pages = client.fetch_sessions(false).await.unwrap();
    assert_eq!(pages.rows.len(), 1);
    assert_eq!(pages.first_page["nodes_unknown"], true);

    let read = PagedRead {
        path: "/sessions",
        collection: "sessions",
        what: "sessions",
        include_all: false,
        total_timeout: Duration::from_secs(5),
        response_limit: Some(16),
    };
    let token = client.settings().node_token.clone();
    let error = client.read_pages(read, &token).await.unwrap_err();
    assert_eq!(error, FleetError::ResponseTooLarge { limit: 16 });
}

#[tokio::test]
async fn a_paged_read_shares_one_deadline() {
    let hub = MockHub::start(|number, _| {
        if number == 0 {
            Reply::Json(200, json!({"runs": [], "next_cursor": "next"}))
        } else {
            Reply::Hang
        }
    })
    .await;
    let client = client(&hub.url());
    let read = PagedRead {
        path: "/status",
        collection: "runs",
        what: "status",
        include_all: false,
        total_timeout: Duration::from_millis(300),
        response_limit: None,
    };
    let token = client.settings().node_token.clone();
    let started = Instant::now();
    let error = client.read_pages(read, &token).await.unwrap_err();
    assert_eq!(
        error,
        FleetError::Timeout {
            seconds_millis: 300
        }
    );
    assert!(error.is_retryable() && error.outcome_unknown());
    assert!(started.elapsed() < Duration::from_secs(2));
}

#[tokio::test]
async fn http_errors_separate_auth_client_and_server_failures() {
    let cases = [
        (401, ErrorKind::Auth, false),
        (403, ErrorKind::Auth, false),
        (400, ErrorKind::Client, false),
        (404, ErrorKind::Client, false),
        (408, ErrorKind::Client, true),
        (429, ErrorKind::Client, true),
        (500, ErrorKind::Server, true),
        (503, ErrorKind::Server, true),
    ];
    for (status, kind, retryable) in cases {
        let hub = MockHub::start(move |_, _| {
            Reply::Json(
                status,
                json!({"error": "refused\u{7}\nhere", "code": "some-code"}),
            )
        })
        .await;
        let error = client(&hub.url()).fetch_claims(false).await.unwrap_err();
        assert_eq!(error.status(), Some(status));
        assert_eq!(error.kind(), kind, "{status}");
        assert_eq!(error.is_retryable(), retryable, "{status}");
        assert_eq!(error.code(), Some("some-code"));
        assert_eq!(
            error.to_string(),
            format!("fleet hub returned HTTP {status}: refused here")
        );
    }
}

#[tokio::test]
async fn node_enrollment_uses_the_admin_token_and_never_falls_back() {
    let hub = MockHub::start(|_, request| match request.method.as_str() {
        "GET" => Reply::Json(200, json!({"nodes": [{"node_id": "n-1"}]})),
        _ => Reply::Json(200, json!({"node_id": "n-1", "token": "issued-once"})),
    })
    .await;
    let client = client(&hub.url());
    let enrolled = client.add_node("n-1", Some("laptop")).await.unwrap();
    assert_eq!(enrolled["token"], "issued-once");
    client.revoke_node("n-1").await.unwrap();
    assert_eq!(
        client.fetch_nodes().await.unwrap(),
        [json!({"node_id": "n-1"})]
    );
    let requests = hub.requests();
    assert!(
        requests
            .iter()
            .all(|r| bearer(r) == format!("Bearer {ADMIN_TOKEN}"))
    );
    assert!(requests.iter().all(|r| r.target == "/nodes"));
    assert_eq!(
        requests[0].json(),
        json!({"action": "add", "node_id": "n-1", "label": "laptop"})
    );
    assert_eq!(
        requests[1].json(),
        json!({"action": "revoke", "node_id": "n-1"})
    );
    assert_eq!(
        (requests[2].method.as_str(), requests[2].body.len()),
        ("GET", 0)
    );

    // A node without an admin token sends nothing.
    let node_only = FleetClient::new(
        FleetSettings {
            hub_url: hub.url(),
            admin_token: Secret::default(),
            node_token: Secret::new(NODE_TOKEN),
        },
        NODE,
    );
    assert!(matches!(
        node_only.fetch_nodes().await,
        Err(FleetError::Config(_))
    ));
    assert_eq!(hub.count(), 3);
}

#[tokio::test]
async fn an_events_batch_is_delivered_rejected_or_retryable() {
    let hub = MockHub::start(|number, _| match number {
        0 => Reply::Json(200, json!({"accepted": 1})),
        1 => Reply::Json(400, json!({"error": "bad event"})),
        2 => Reply::Json(401, json!({"error": "revoked"})),
        _ => Reply::Json(503, json!({})),
    })
    .await;
    let client = client(&hub.url());
    let event = json!({"type": "run.started", "node_id": NODE});
    client.post_events(&event).await.unwrap();
    let request = &hub.requests()[0];
    assert_eq!(
        (request.method.as_str(), request.target.as_str()),
        ("POST", "/events")
    );
    assert_eq!(request.json(), event);
    let poison = client.post_events(&event).await.unwrap_err();
    assert!(events_batch_is_poison(&poison) && !poison.is_retryable());
    // A credential refusal is not the batch's fault, so it is kept.
    let auth = client.post_events(&event).await.unwrap_err();
    assert!(!events_batch_is_poison(&auth));
    let outage = client.post_events(&event).await.unwrap_err();
    assert!(!events_batch_is_poison(&outage) && outage.is_retryable());
}

#[tokio::test]
async fn the_run_preference_is_read_with_the_node_token_and_written_with_the_admin_token() {
    let hub =
        MockHub::start(|_, _| Reply::Json(200, json!({"preference": {"order": ["a"]}}))).await;
    let client = client(&hub.url());
    assert_eq!(
        client.fetch_run_preference().await.unwrap()["order"],
        json!(["a"])
    );
    let value = json!({"order": ["b"]});
    client
        .put_run_preference(value.as_object().unwrap())
        .await
        .unwrap();
    let requests = hub.requests();
    assert_eq!(
        (requests[0].method.as_str(), bearer(&requests[0])),
        ("GET", "Bearer node-token-for-tests") // <!-- content-guard: allow bearer-token -->
    );
    assert_eq!(
        (requests[1].method.as_str(), bearer(&requests[1])),
        ("PUT", "Bearer admin-token-for-tests") // <!-- content-guard: allow bearer-token -->
    );
    assert_eq!(requests[1].json(), json!({"preference": {"order": ["b"]}}));
}

// --- sessions ---------------------------------------------------------------

fn snapshot() -> SessionSnapshot {
    SessionSnapshot {
        harness: "claude".into(),
        session_id: "s-1".into(),
        repo_identity: "github.com/o/r".into(),
        identity_scope: "remote".into(),
        repo_label: "r".into(),
        checkout_path: Some("/w/r".into()),
        branch: Some("main".into()),
        ttl_seconds: 120,
        ..SessionSnapshot::default()
    }
}

#[tokio::test]
async fn a_session_write_names_the_node_only_under_the_shared_token() {
    let hub = MockHub::start(|_, _| Reply::Json(200, json!({"ok": true}))).await;
    assert!(client(&hub.url()).publish_session(&snapshot()).await.ok);
    assert!(
        shared_token_client(&hub.url())
            .publish_session(&snapshot())
            .await
            .ok
    );
    assert!(client(&hub.url()).end_session(&snapshot()).await.ok);
    let requests = hub.requests();
    assert!(
        requests
            .iter()
            .all(|r| r.method == "POST" && r.target == "/sessions")
    );
    assert_eq!(bearer(&requests[0]), format!("Bearer {NODE_TOKEN}"));
    assert!(requests[0].json().get("node_id").is_none());
    assert_eq!(requests[0].json()["action"], "upsert");
    assert_eq!(bearer(&requests[1]), format!("Bearer {ADMIN_TOKEN}"));
    assert_eq!(requests[1].json()["node_id"], NODE);
    assert_eq!(
        requests[2].json(),
        json!({"action": "end", "harness": "claude", "session_id": "s-1", "repo_identity": "github.com/o/r"})
    );
}

#[tokio::test]
async fn session_failures_are_bounded_reasons() {
    let hub = MockHub::start(|number, _| match number {
        0 => Reply::Json(409, json!({"error": "conflict"})),
        _ => Reply::Drop,
    })
    .await;
    let client = client(&hub.url());
    let reason = |result: brigade_fleet_client::SessionWriteResult| result.reason.unwrap();
    assert_eq!(
        reason(client.publish_session(&snapshot()).await),
        "http_status:409"
    );
    assert_eq!(
        reason(client.publish_session(&snapshot()).await),
        "connection_error"
    );
    assert_eq!(
        reason(self::client("").publish_session(&snapshot()).await),
        "hub_unconfigured"
    );
    let unknown = FleetClient::new(
        shared_token_client(&hub.url()).settings().clone(),
        "unknown",
    );
    assert_eq!(
        reason(unknown.publish_session(&snapshot()).await),
        "unknown_node_identity"
    );

    let mut cloud = snapshot();
    cloud.cloud_context = Some(json!({"version": 1}).as_object().unwrap().clone());
    assert_eq!(
        reason(
            shared_token_client(&hub.url())
                .publish_session(&cloud)
                .await
        ),
        "node_auth_required"
    );
    cloud.cloud_context = Some(json!({"version": 2}).as_object().unwrap().clone());
    assert_eq!(
        reason(client.publish_session(&cloud).await),
        "task_report_unported"
    );
    assert_eq!(hub.count(), 2);
}

// --- policy -----------------------------------------------------------------

#[tokio::test]
async fn policy_reads_use_their_python_paths() {
    let hub = MockHub::start(|_, _| Reply::Json(200, json!({"version": 3}))).await;
    let client = client(&hub.url());
    client.show_policy().await.unwrap();
    client.read_seat_usage().await.unwrap();
    client.show_owners().await.unwrap();
    client.history_policy(50).await.unwrap();
    client.status_policy().await.unwrap();
    client.status_inventory().await.unwrap();
    client.work_next("brigade-run", "general").await.unwrap();
    client.place("github.com/o/r", Some(0.5)).await.unwrap();
    client
        .post_policy(&json!({"action": "save"}), true)
        .await
        .unwrap();
    let requests = hub.requests();
    let targets: Vec<(&str, &str)> = requests
        .iter()
        .map(|r| (r.method.as_str(), r.target.as_str()))
        .collect();
    assert_eq!(
        targets,
        [
            ("GET", "/policy"),
            ("GET", "/models/usage"),
            ("GET", "/owners"),
            ("GET", "/policy?history=1&limit=50"),
            ("GET", "/policy/status"),
            ("GET", "/policy/inventory"),
            ("POST", "/policy"),
            ("POST", "/policy"),
            ("POST", "/policy"),
        ]
    );
    assert_eq!(
        requests[6].json(),
        json!({"action": "work-next", "consumer": "brigade-run", "workload": "general"})
    );
    assert_eq!(
        requests[7].json(),
        json!({"action": "place", "repo": "github.com/o/r", "threshold": 0.5})
    );
    assert!(
        requests[..8]
            .iter()
            .all(|r| bearer(r) == format!("Bearer {NODE_TOKEN}"))
    );
    assert_eq!(bearer(&requests[8]), format!("Bearer {ADMIN_TOKEN}"));
}

#[tokio::test]
async fn policy_failures_carry_a_closed_code() {
    let cases: Vec<(Reply, PolicyCode)> = vec![
        (
            Reply::Json(404, json!({"error": "not found"})),
            PolicyCode::PolicyUnsupported,
        ),
        (Reply::Json(401, json!({})), PolicyCode::AuthFailed),
        (
            Reply::Json(
                409,
                json!({"error": {"code": "revision-conflict", "message": "stale"}}),
            ),
            PolicyCode::RevisionConflict,
        ),
        (
            Reply::Json(
                403,
                json!({"error": {"code": "enrollment-required", "message": "enroll"}}),
            ),
            PolicyCode::EnrollmentRequired,
        ),
        (Reply::Json(500, json!({})), PolicyCode::Network),
        (Reply::Raw(200, b"not json".to_vec()), PolicyCode::Network),
        (Reply::Json(200, json!([1])), PolicyCode::InvalidRequest),
        (
            Reply::Raw(200, vec![b' '; 512 * 1024 + 1]),
            PolicyCode::Network,
        ),
        (Reply::Drop, PolicyCode::Network),
    ];
    for (reply, code) in cases {
        let reply = std::sync::Mutex::new(Some(reply));
        let hub = MockHub::start(move |_, _| reply.lock().unwrap().take().unwrap()).await;
        let error = client(&hub.url()).show_policy().await.unwrap_err();
        assert_eq!(error.code, code, "{error}");
    }
    // A cleartext remote hub is refused before a token is attached.
    let error = client("http://hub.example")
        .show_policy()
        .await
        .unwrap_err();
    assert_eq!(error.code, PolicyCode::Network);
    assert!(error.message.contains("must use https"));
}

// --- worklore ---------------------------------------------------------------

#[tokio::test]
async fn work_requests_carry_the_fencing_and_idempotency_headers() {
    let hub =
        MockHub::start(|_, _| Reply::Json(200, json!({"work_id": "wl-1", "revision": 5}))).await;
    let client = client(&hub.url());
    let nonce = new_ownership_nonce().unwrap();

    let created = client
        .create_work_item(&json!({"title": "t"}), None)
        .await
        .unwrap();
    assert_eq!(created["work_id"], "wl-1");
    client
        .create_work_item(&json!({"title": "t"}), Some("retry-key"))
        .await
        .unwrap();
    client
        .work_ownership_action(
            "wl-1",
            &json!({"action": "renew", "generation": 2}),
            "5",
            "own-key",
            Some(&nonce),
        )
        .await
        .unwrap();
    client
        .record_work_attempt(
            "wl 1/x",
            &json!({"outcome": "pass"}),
            Some("5"),
            Some(2),
            Some(&nonce),
        )
        .await
        .unwrap();
    client
        .patch_work_item("wl-1", &json!({"title": "u"}), Some("5"))
        .await
        .unwrap();
    client.complete_work_item("wl-1", &[], None).await.unwrap();

    let requests = hub.requests();
    let minted = requests[0].header("idempotency-key").unwrap();
    assert_eq!(minted.len(), 32);
    assert!(minted.bytes().all(|b| b.is_ascii_hexdigit()));
    assert_eq!(requests[1].header("idempotency-key"), Some("retry-key"));

    let ownership = &requests[2];
    assert_eq!(
        (ownership.method.as_str(), ownership.target.as_str()),
        ("POST", "/work/items/wl-1/ownership")
    );
    assert_eq!(ownership.header("if-match"), Some("5"));
    assert_eq!(ownership.header("idempotency-key"), Some("own-key"));
    assert_eq!(ownership.header("x-worklore-holder"), Some(nonce.as_str()));
    assert!(
        !String::from_utf8_lossy(&ownership.body).contains(&nonce),
        "the nonce travels only in its header"
    );

    let attempt = &requests[3];
    assert_eq!(attempt.target, "/work/items/wl%201%2Fx/attempts");
    assert_eq!(attempt.header("x-worklore-generation"), Some("2"));
    assert_eq!(attempt.header("x-worklore-holder"), Some(nonce.as_str()));
    assert_eq!(attempt.header("if-match"), Some("5"));

    assert_eq!(
        (requests[4].method.as_str(), requests[4].header("if-match")),
        ("PATCH", Some("5"))
    );
    assert_eq!(requests[5].target, "/work/items/wl-1/completions");
    assert_eq!(requests[5].json(), json!({}));
    assert_eq!(requests[5].header("if-match"), None);
    assert_eq!(requests[5].header("idempotency-key"), None);
    assert!(
        requests
            .iter()
            .all(|r| bearer(r) == format!("Bearer {NODE_TOKEN}"))
    );
}

#[tokio::test]
async fn work_reads_prefer_the_node_token_and_writes_require_it() {
    let hub = MockHub::start(|_, _| Reply::Json(200, json!({"items": []}))).await;
    let shared = shared_token_client(&hub.url());
    shared
        .list_work_items(Some("github"), Some(10), None)
        .await
        .unwrap();
    assert_eq!(
        hub.requests()[0].target,
        "/work/items?source=github&limit=10"
    );
    assert_eq!(bearer(&hub.requests()[0]), format!("Bearer {ADMIN_TOKEN}"));
    // A mutation never falls back to the admin token.
    let error = shared.add_work_edge("a", "b", "blocks").await.unwrap_err();
    assert!(matches!(error, FleetError::Config(_)));
    // The holder capability is never sent under an admin token either.
    let nonce = new_ownership_nonce().unwrap();
    assert!(
        shared
            .get_work_ownership("wl-1", Some(&nonce))
            .await
            .is_err()
    );
    assert_eq!(hub.count(), 1);

    let client = client(&hub.url());
    client
        .get_work_ownership("wl-1", Some(&nonce))
        .await
        .unwrap();
    client.get_work_ownership("wl-1", None).await.unwrap();
    client
        .get_work_subresource("wl-1", "required-checks")
        .await
        .unwrap();
    client.work_ready_queue(Some(5)).await.unwrap();
    client.work_burn_queue(None, Some("c1")).await.unwrap();
    client
        .list_work_events(Some("wl-1"), Some("claimed"), Some(20), None)
        .await
        .unwrap();
    let request = WorkRequest::new(Method::GET, item_path("wl-1", &[]), WorkAuth::Admin);
    client.work_request(request).await.unwrap();
    let requests = hub.requests();
    assert_eq!(
        requests[1].header("x-worklore-holder"),
        Some(nonce.as_str())
    );
    assert_eq!(requests[2].header("x-worklore-holder"), None);
    let targets: Vec<&str> = requests[3..].iter().map(|r| r.target.as_str()).collect();
    assert_eq!(
        targets,
        [
            "/work/items/wl-1/required-checks",
            "/work/queue/ready?limit=5",
            "/work/queue/burn?cursor=c1",
            "/work/events?work_id=wl-1&event_type=claimed&limit=20",
            "/work/items/wl-1",
        ]
    );
    assert_eq!(bearer(&requests[7]), format!("Bearer {ADMIN_TOKEN}"));

    let invalid = client
        .get_work_ownership("wl-1", Some("short"))
        .await
        .unwrap_err();
    assert_eq!(
        invalid,
        FleetError::InvalidArgument("invalid ownership holder nonce".into())
    );
}

#[tokio::test]
async fn a_work_refusal_keeps_the_hub_code() {
    let hub = MockHub::start(|number, _| match number {
        0 => Reply::Json(
            409,
            json!({"error": "revision moved", "code": "revision-conflict"}),
        ),
        1 => Reply::Json(
            412,
            json!({"error": "generation moved", "code": "stale-generation"}),
        ),
        2 => Reply::Json(403, json!({})),
        3 => Reply::Raw(204, Vec::new()),
        _ => Reply::Raw(200, b"not json".to_vec()),
    })
    .await;
    let client = client(&hub.url());
    let conflict = client
        .patch_work_item("wl-1", &json!({}), Some("4"))
        .await
        .unwrap_err();
    assert_eq!(
        (conflict.status(), conflict.code()),
        (Some(409), Some("revision-conflict"))
    );
    assert_eq!(conflict.kind(), ErrorKind::Client);
    let stale = client
        .record_work_attempt("wl-1", &json!({}), None, Some(1), None)
        .await
        .unwrap_err();
    assert_eq!(
        (stale.status(), stale.code()),
        (Some(412), Some("stale-generation"))
    );
    assert!(!stale.is_retryable());
    let forbidden = client.get_work_item("wl-1", None, None).await.unwrap_err();
    assert_eq!(
        (forbidden.kind(), forbidden.code()),
        (ErrorKind::Auth, Some("forbidden"))
    );
    assert!(
        client
            .get_work_item("wl-1", None, None)
            .await
            .unwrap()
            .is_empty()
    );
    let invalid = client.get_work_item("wl-1", None, None).await.unwrap_err();
    assert_eq!(
        invalid,
        FleetError::InvalidResponse("fleet hub work failed: invalid JSON".into())
    );
    // Cleartext to a remote hub is refused before a token is attached.
    let remote = self::client("http://hub.example")
        .get_work_item("wl-1", None, None)
        .await;
    assert_eq!(remote, Err(FleetError::InsecureHub));
}

#[tokio::test]
async fn a_work_listing_follows_cursors_and_refuses_a_cycle() {
    let hub = MockHub::start(|_, request| {
        if request.target.contains("cursor=c2") {
            Reply::Json(
                200,
                json!({"items": [{"work_id": "b"}], "next_cursor": null}),
            )
        } else {
            Reply::Json(
                200,
                json!({"items": [{"work_id": "a"}], "next_cursor": "c2"}),
            )
        }
    })
    .await;
    let items = client(&hub.url()).list_work_items_all(None).await.unwrap();
    assert_eq!(items, [json!({"work_id": "a"}), json!({"work_id": "b"})]);
    assert_eq!(hub.requests()[1].target, "/work/items?limit=100&cursor=c2");

    let hub =
        MockHub::start(|_, _| Reply::Json(200, json!({"items": [], "next_cursor": "loop"}))).await;
    let error = client(&hub.url())
        .list_work_items_all(None)
        .await
        .unwrap_err();
    assert_eq!(
        error,
        FleetError::InvalidResponse("fleet hub work failed: listing cursor did not advance".into())
    );
    assert_eq!(hub.count(), 2);
}

// --- messages ---------------------------------------------------------------

#[cfg(unix)]
mod messages {
    use super::*;
    use brigade_fleet_client::{Env, MessageAuthority, MessageCredential, SentQuery};
    use std::os::unix::fs::PermissionsExt;

    const MESSAGE_TOKEN: &str = "message-token-0123456789abcdefghij";

    fn write(path: &std::path::Path, text: &str) {
        std::fs::write(path, text).unwrap();
        std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o600)).unwrap();
    }

    /// A temporary Brigade home whose `fleet.toml` points at `hub`.
    fn home(hub: &str) -> (tempfile::TempDir, Env, MessageAuthority) {
        let dir = tempfile::tempdir().unwrap();
        write(
            &dir.path().join("fleet.toml"),
            &format!("[fleet]\nhub_url = \"{hub}\"\nnode_token_file = \"node.token\"\n"),
        );
        write(&dir.path().join("node.token"), MESSAGE_TOKEN);
        let env = Env::with_brigade_home(dir.path());
        let authority = MessageAuthority::capture(&env, MessageCredential::Default).unwrap();
        (dir, env, authority)
    }

    #[tokio::test]
    async fn message_reads_send_their_python_bodies_under_the_captured_credential() {
        let hub = MockHub::start(|_, request| {
            let body = request.json();
            match body["action"].as_str().unwrap() {
                "list" | "sent" => Reply::Json(
                    200,
                    json!({"messages": [{"id": 6, "subject": "s"}, {"id": 8, "subject": "t"}], "next_cursor": 8}),
                ),
                "count" => Reply::Json(200, json!({"unread_count": 2})),
                "identity" => Reply::Json(200, json!({"principal": "agent:chef"})),
                _ => Reply::Json(200, json!({"message": {"id": body["id"], "acked_at": "now"}})),
            }
        })
        .await;
        let (_dir, env, authority) = home(&hub.url());
        // The client's own settings are not what authorizes a message.
        let client = client("http://127.0.0.1:1"); // <!-- content-guard: allow loopback-ipv4 -->
        let page = client
            .list_messages(&authority, &env, 5, true, 0, None)
            .await
            .unwrap();
        assert_eq!(page.next_cursor, 8);
        assert_eq!(page.messages[1]["subject"], "t");
        client
            .sent_messages(&authority, &env, &SentQuery::After(5))
            .await
            .unwrap();
        client
            .sent_messages(&authority, &env, &SentQuery::Ids(vec![6, 8]))
            .await
            .unwrap();
        assert_eq!(
            client.unread_count(&authority, &env, None).await.unwrap(),
            2
        );
        assert_eq!(
            client
                .message_identity(&authority, &env, None)
                .await
                .unwrap(),
            "agent:chef"
        );
        client.ack_message(&authority, &env, 8, None).await.unwrap();

        let requests = hub.requests();
        assert!(
            requests
                .iter()
                .all(|r| r.method == "POST" && r.target == "/messages")
        );
        assert!(
            requests
                .iter()
                .all(|r| bearer(r) == format!("Bearer {MESSAGE_TOKEN}"))
        );
        let bodies: Vec<Value> = requests.iter().map(Recorded::json).collect();
        assert_eq!(
            bodies,
            [
                json!({"action": "list", "after": 5, "unacked": true}),
                json!({"action": "sent", "after": 5}),
                json!({"action": "sent", "ids": [6, 8]}),
                json!({"action": "count"}),
                json!({"action": "identity"}),
                json!({"action": "ack", "id": 8}),
            ]
        );
    }

    #[tokio::test]
    async fn a_remote_cleartext_message_hub_is_refused() {
        let (_dir, env, authority) = home("http://hub.example");
        let client = client("https://unused.example");
        let error = client
            .list_messages(&authority, &env, 0, false, 0, None)
            .await
            .unwrap_err();
        assert_eq!(error, FleetError::InsecureHub);
        let error = client
            .unread_count(&authority, &env, None)
            .await
            .unwrap_err();
        assert_eq!(error, FleetError::InsecureHub);
    }

    #[tokio::test]
    async fn message_refusals_are_closed_descriptions_with_known_codes() {
        let hub = MockHub::start(|number, _| match number {
            0 => Reply::Json(401, json!({"error": "token x is revoked"})),
            1 => Reply::Json(
                409,
                json!({"error": "x", "code": "principal_enrollment_changed"}),
            ),
            2 => Reply::Json(
                400,
                json!({"error": "action must be send, list, sent, ack, reply, who, or claims"}),
            ),
            3 => Reply::Json(200, json!({"messages": [{"id": 1}], "next_cursor": 1})),
            4 => Reply::Json(200, json!({"message": {"id": 9}})),
            5 => Reply::Json(200, json!({"principal": "agent:chef", "extra": 1})),
            6 => Reply::Json(200, json!({"messages": [{"id": 7}], "next_cursor": 7})),
            _ => Reply::Raw(502, b"<html>".to_vec()),
        })
        .await;
        let (_dir, env, authority) = home(&hub.url());
        let client = client(&hub.url());
        let unauthorized = client
            .unread_count(&authority, &env, None)
            .await
            .unwrap_err();
        assert_eq!(
            unauthorized.to_string(),
            "fleet hub returned HTTP 401: unauthorized"
        );
        assert_eq!(unauthorized.kind(), ErrorKind::Auth);
        let changed = client
            .unread_count(&authority, &env, None)
            .await
            .unwrap_err();
        assert_eq!(changed.code(), Some("principal_enrollment_changed"));
        assert!(
            changed
                .to_string()
                .ends_with("principal generation changed")
        );
        let old_hub = client
            .unread_count(&authority, &env, None)
            .await
            .unwrap_err();
        assert_eq!(old_hub.code(), Some("message_unread_count_unsupported"));
        // A page that does not advance past the cursor is refused.
        let stale = client
            .list_messages(&authority, &env, 5, false, 0, None)
            .await
            .unwrap_err();
        assert!(matches!(stale, FleetError::InvalidResponse(_)));
        let unconfirmed = client
            .ack_message(&authority, &env, 8, None)
            .await
            .unwrap_err();
        assert!(unconfirmed.to_string().contains("did not confirm"));
        assert!(
            client
                .message_identity(&authority, &env, None)
                .await
                .is_err()
        );
        // The hub must not answer an ids query with other messages.
        let foreign = client
            .sent_messages(&authority, &env, &SentQuery::Ids(vec![6]))
            .await;
        assert!(matches!(foreign, Err(FleetError::InvalidResponse(_))));
        let outage = client
            .unread_count(&authority, &env, None)
            .await
            .unwrap_err();
        assert_eq!((outage.status(), outage.is_retryable()), (Some(502), true));
    }

    #[tokio::test]
    async fn invalid_arguments_and_a_changed_credential_send_nothing() {
        let hub = MockHub::start(|_, _| Reply::Json(200, json!({"unread_count": 0}))).await;
        let (dir, env, authority) = home(&hub.url());
        let client = client(&hub.url());
        for result in [
            client
                .list_messages(&authority, &env, -1, false, 0, None)
                .await
                .err(),
            client
                .list_messages(&authority, &env, 0, false, 20_001, None)
                .await
                .err(),
            client
                .sent_messages(&authority, &env, &SentQuery::Ids(Vec::new()))
                .await
                .err(),
            client
                .sent_messages(&authority, &env, &SentQuery::Ids(vec![0]))
                .await
                .err(),
            client.ack_message(&authority, &env, 0, None).await.err(),
        ] {
            assert!(
                matches!(result, Some(FleetError::InvalidArgument(_))),
                "{result:?}"
            );
        }
        write(
            &dir.path().join("node.token"),
            "rotated-token-0123456789abcdefghij",
        );
        let error = client
            .unread_count(&authority, &env, None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), Some("token_scope_changed"));
        assert_eq!(error.kind(), ErrorKind::Credential);
        assert_eq!(hub.count(), 0);
    }

    #[tokio::test]
    async fn a_credential_rotated_during_the_request_discards_the_answer() {
        let dir = tempfile::tempdir().unwrap();
        let token_path = dir.path().join("node.token");
        let rotate = token_path.clone();
        let hub = MockHub::start(move |_, _| {
            write(&rotate, "rotated-token-0123456789abcdefghij");
            Reply::Json(200, json!({"unread_count": 4}))
        })
        .await;
        write(
            &dir.path().join("fleet.toml"),
            &format!(
                "[fleet]\nhub_url = \"{}\"\nnode_token_file = \"node.token\"\n",
                hub.url()
            ),
        );
        write(&token_path, MESSAGE_TOKEN);
        let env = Env::with_brigade_home(dir.path());
        let authority = MessageAuthority::capture(&env, MessageCredential::Default).unwrap();
        let error = client(&hub.url())
            .unread_count(&authority, &env, None)
            .await
            .unwrap_err();
        assert_eq!(error.code(), Some("token_scope_changed"));
        assert_eq!(hub.count(), 1);
    }

    #[tokio::test]
    async fn a_long_poll_sends_wait_ms_and_outlives_the_default_timeout() {
        let hub =
            MockHub::start(|_, _| Reply::Json(200, json!({"messages": [], "next_cursor": 0})))
                .await;
        let (_dir, env, authority) = home(&hub.url());
        let short = Some(Duration::from_millis(1));
        // A caller timeout below the wait is raised to wait + 5 s, so the
        // request is not cut off while the hub is still holding it.
        let page = client(&hub.url())
            .list_messages(&authority, &env, 0, false, 20_000, short)
            .await
            .unwrap();
        assert!(page.messages.is_empty());
        assert_eq!(
            hub.requests()[0].json(),
            json!({"action": "list", "after": 0, "unacked": false, "wait_ms": 20_000})
        );
    }
}

#[tokio::test]
async fn one_options_value_serves_acquire_renew_inspect_and_release() {
    let hub = MockHub::start(|_, request| {
        let body = request.json();
        match body["action"].as_str().unwrap() {
            "acquire" => granted(&body),
            "renew" => Reply::Json(200, json!({"renewed": true})),
            "inspect" => Reply::Json(200, json!({"inspected": true, "claim": null})),
            _ => Reply::Json(200, json!({"released": true})),
        }
    })
    .await;
    let client = client(&hub.url());
    let mut options = ClaimOptions {
        acquired_at: Some("2026-01-01T00:00:00+00:00".into()),
        lock: Some(Lease {
            token: "lock-token".into(),
            acquired_at: None,
            run_dir: None,
        }),
        ..ClaimOptions::default()
    };
    options.labels.role = Some("line-cook".into());
    assert!(
        client
            .acquire_claim("repo", Some("h"), &options)
            .await
            .granted
    );
    assert!(client.renew_claim("repo", "h", &options).await.granted);
    assert!(client.inspect_claim("repo", &options).await.granted);
    assert!(
        client
            .release_claim("repo", Some("h"), false, &options)
            .await
            .granted
    );
    let bodies: Vec<Value> = hub.requests().iter().map(Recorded::json).collect();
    // The hub refuses these fields on any other action.
    assert_eq!(bodies[0]["lock"]["token"], "lock-token");
    assert_eq!(bodies[0]["role"], "line-cook");
    assert!(bodies[0].get("acquired_at").is_none());
    assert_eq!(
        bodies[1],
        json!({"action": "renew", "target": "repo", "node_id": NODE, "ttl_seconds": 900, "holder": "h"})
    );
    assert_eq!(
        bodies[2],
        json!({"action": "inspect", "target": "repo", "node_id": NODE, "ttl_seconds": 900})
    );
    assert_eq!(
        bodies[3],
        json!({
            "action": "release", "target": "repo", "node_id": NODE, "ttl_seconds": 900,
            "holder": "h", "acquired_at": "2026-01-01T00:00:00+00:00",
        })
    );
}

#[tokio::test]
async fn cloud_presence_sends_a_null_checkout_and_the_default_lifetime() {
    let hub = MockHub::start(|_, _| Reply::Json(200, json!({"ok": true}))).await;
    let cloud = SessionSnapshot {
        harness: "codex-cloud".into(),
        session_id: "s-1".into(),
        repo_identity: "github.com/o/r".into(),
        identity_scope: "remote".into(),
        cloud_context: Some(json!({"version": 1}).as_object().unwrap().clone()),
        ..SessionSnapshot::default()
    };
    assert!(client(&hub.url()).publish_session(&cloud).await.ok);
    let body = hub.requests()[0].json();
    assert_eq!(body["checkout_path"], Value::Null);
    assert_eq!(body["repo_label"], "");
    assert_eq!(body["ttl_seconds"], 900);
}
