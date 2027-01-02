#[allow(dead_code)]
mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use common::ensure_agent_key;
use mandatepay::{
    app::AppState,
    gateway::{FailureMode, Gateway},
    mandates::Authority,
    store::Db,
};
use serde_json::Value;
use std::sync::Arc;
use tower::util::ServiceExt;

fn failing_app(mode: FailureMode) -> (axum::Router, Arc<AppState>, String) {
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).expect("os randomness unavailable");
    let api_key = B64.encode(raw);
    let authority = Authority::from_seed([7u8; 32]);
    let db = Db::open(":memory:")
        .expect("in-memory db")
        .with_fixed_velocity_time(common::VELOCITY_TIME);
    let state = Arc::new(AppState {
        authority,
        db,
        gateway: Gateway::failing_for_tests(mode),
        api_key: api_key.clone(),
        max_mandate_cap: 100_000,
    });
    (common::fixture_router(state.clone()), state, api_key)
}

async fn checkout_once(app: &axum::Router, agent_key: &str, payload: Value) -> Value {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/checkout")
                .header("content-type", "application/json")
                .header("x-api-key", agent_key)
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap()
}

async fn gateway_failure_mode_leaves_no_trace(mode: FailureMode, agent: &str) {
    let (app, state, master) = failing_app(mode);
    let agent_key = ensure_agent_key(&app, &master, agent).await;
    assert_eq!(state.db.velocity_count(agent).unwrap(), 0);
    let intent = common::passkey::approve(&state.db, agent, 50000);
    let mandate_id = format!("c_{}", intent.nonce);
    let nonce = format!("cart_nonce_{}", intent.nonce);
    let original = common::passkey::checkout(&intent, 50000);
    let body = checkout_once(&app, &agent_key, original.clone()).await;
    assert_eq!(body["decision"], "REJECT");
    assert!(
        body["reason"].as_str().unwrap().contains("gateway"),
        "failure reason must name the gateway: {}",
        body["reason"]
    );
    assert!(body["order_id"].is_null());

    assert_eq!(
        state.db.get_order_status(&mandate_id).unwrap().unwrap().1,
        "failed"
    );
    assert!(state.db.get_cached_order(&mandate_id).unwrap().is_none());
    assert!(!state.db.try_claim_nonce(&nonce).unwrap());
    assert_eq!(state.db.velocity_count(agent).unwrap(), 0);
    let stats = state.db.stats().unwrap();
    assert_eq!(stats.total, 1); // Only checkout writes a decision now.
    assert_eq!(stats.reject, 1);
    assert!(state.db.verify_chain().unwrap());

    let replay = checkout_once(&app, &agent_key, original).await;
    assert_eq!(replay["decision"], "REJECT");
    assert!(replay["reason"].as_str().unwrap().contains("nonce"));
    let fresh = common::passkey::cart(&intent, 50000, "retry");
    let retry = checkout_once(&app, &agent_key, common::passkey::signed(&intent, &fresh)).await;
    assert_eq!(retry["decision"], "REJECT");
    assert!(
        retry["reason"].as_str().unwrap().contains("gateway"),
        "fresh cart must reach gateway after budget release: {}",
        retry["reason"]
    );
    assert!(retry["order_id"].is_null());
    assert_eq!(
        state.db.get_order_status(&mandate_id).unwrap().unwrap().1,
        "failed"
    );
    assert_eq!(state.db.velocity_count(agent).unwrap(), 0);
}

#[tokio::test]
async fn injected_gateway_error_leaves_no_trace() {
    gateway_failure_mode_leaves_no_trace(FailureMode::Error, "fail-err").await;
}

#[tokio::test]
async fn injected_gateway_timeout_leaves_no_trace() {
    uncertain_order(FailureMode::Timeout, None).await;
}

#[tokio::test]
async fn injected_malformed_body_leaves_no_trace() {
    uncertain_order(FailureMode::MalformedBody, Some("order_remote")).await;
}

// No completed order is reported on an ambiguous reply. Keep the original
// test names for CI continuity, but retain the reservation for reconciliation.
async fn uncertain_order(mode: FailureMode, remote: Option<&str>) {
    let (app, state, master) = failing_app(mode);
    let agent = "uncertain";
    let key = ensure_agent_key(&app, &master, agent).await;
    let db = &state.db;
    let intent = common::passkey::approve(db, agent, 50000);
    let cart = common::passkey::cart(&intent, 50000, "first");
    let payload = common::passkey::signed(&intent, &cart);
    let reply = checkout_once(&app, &key, payload.clone()).await;
    assert_eq!(reply["decision"], "PENDING");
    assert!(reply["order_id"].is_null());
    assert_eq!(
        db.get_order_status(&cart.cart_id).unwrap().unwrap().1,
        "unknown"
    );
    assert!(db.get_cached_order(&cart.cart_id).unwrap().is_none());
    assert_eq!(db.velocity_count(agent).unwrap(), 1);
    assert!(!db.try_claim_nonce(&cart.nonce).unwrap());
    let fresh = common::passkey::cart(&intent, 1, "fresh");
    let request = Request::post("/v1/checkout")
        .header("x-api-key", &key)
        .header("content-type", "application/json")
        .body(Body::from(
            common::passkey::signed(&intent, &fresh).to_string(),
        ))
        .unwrap();
    assert_eq!(app.clone().oneshot(request).await.unwrap().status(), 400);
    assert!(db.get_order_status(&fresh.cart_id).unwrap().is_none());
    assert!(db.reconcile_order(&cart.cart_id, 49999, remote).is_err());
    assert!(db.reconcile_order(&cart.cart_id, 50000, Some("")).is_err());
    db.reconcile_order(&cart.cart_id, 50000, remote).unwrap();
    assert!(db.reconcile_order(&cart.cart_id, 50000, None).is_err());
    assert_eq!(
        db.get_cached_order(&cart.cart_id).unwrap().as_deref(),
        remote
    );
    assert_eq!(
        db.velocity_count(agent).unwrap(),
        i64::from(remote.is_some())
    );
    assert!(db.verify_chain().unwrap());
    assert_eq!(db.stats().unwrap().total, 2);
    if remote.is_none() {
        assert_eq!(
            checkout_once(&app, &key, payload).await["decision"],
            "REJECT"
        );
        let retry = common::passkey::signed(&intent, &fresh);
        assert_eq!(
            checkout_once(&app, &key, retry).await["decision"],
            "PENDING"
        );
    }
}

#[tokio::test]
async fn late_refund_preserves_replacement_agent_usage() {
    let (app, state, master) = failing_app(FailureMode::MalformedBody);
    let agent = "replacement";
    let key = ensure_agent_key(&app, &master, agent).await;
    let db = &state.db;
    let intent = common::passkey::approve(db, agent, 50000);
    let cart = common::passkey::cart(&intent, 900, "old");
    assert_eq!(
        checkout_once(&app, &key, common::passkey::signed(&intent, &cart)).await["decision"],
        "PENDING"
    );
    assert!(db.delete_agent(agent).unwrap());
    assert!(db.intent_agent(&key).is_none());
    let _new = ensure_agent_key(&app, &master, agent).await;
    assert!(db.check_velocity(agent).unwrap().allowed);
    assert_eq!(db.velocity_count(agent).unwrap(), 2);
    db.reconcile_order(&cart.cart_id, 900, None).unwrap();
    assert_eq!(db.velocity_count(agent).unwrap(), 1);
}

#[tokio::test]
async fn restart_recovery_requires_stale_hold_and_can_only_commit_once() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("mandatepay.db");
    let file = path.to_str().unwrap();
    {
        let db = Db::open(file).unwrap();
        let master = common::random_test_key();
        let app = common::fixture_router(Arc::new(AppState {
            db: db.clone(),
            authority: Authority::from_seed([7; 32]),
            gateway: Gateway::failing_for_tests(FailureMode::Pending),
            api_key: master.clone(),
            max_mandate_cap: 100000,
        }));
        let key = ensure_agent_key(&app, &master, "crash").await;
        let i = common::passkey::approve(&db, "crash", 50000);
        let c = common::passkey::cart(&i, 1000, "crash");
        let payload = common::passkey::signed(&i, &c);
        // Cancel while the gateway future is pending, after reservation committed.
        let request = checkout_once(&app, &key, payload);
        tokio::pin!(request);
        let mut context = std::task::Context::from_waker(std::task::Waker::noop());
        assert!(request.as_mut().poll(&mut context).is_pending());
        assert_eq!(
            db.get_order_status("c_crash").unwrap().unwrap().1,
            "pending"
        );
    }
    let db = Db::open(file).unwrap();
    assert!(db.reconcile_order("c_crash", 1000, None).is_err());
    rusqlite::Connection::open(file)
        .unwrap()
        .execute(
            "UPDATE orders SET created_at=1 WHERE mandate_id='c_crash'",
            [],
        )
        .unwrap();
    let barrier = Arc::new(std::sync::Barrier::new(2));
    let handles = [Some("order_verified"), None].map(|outcome| {
        let db = Db::open(file).unwrap();
        let start = barrier.clone();
        std::thread::spawn(move || {
            start.wait();
            db.reconcile_order("c_crash", 1000, outcome)
        })
    });
    assert_eq!(
        handles
            .into_iter()
            .map(|h| h.join().unwrap())
            .filter(Result::is_ok)
            .count(),
        1
    );
    assert_eq!(db.stats().unwrap().total, 1);
    assert!(db.verify_chain().unwrap());
}
