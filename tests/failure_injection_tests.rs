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
    gateway_failure_mode_leaves_no_trace(FailureMode::Timeout, "fail-timeout").await;
}

#[tokio::test]
async fn injected_malformed_body_leaves_no_trace() {
    gateway_failure_mode_leaves_no_trace(FailureMode::MalformedBody, "fail-malformed").await;
}
