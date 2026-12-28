#[allow(dead_code)]
mod common;
use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use mandatepay::{app::AppState, gateway::Gateway, mandates::Authority, store::Db};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::util::ServiceExt;

fn random_key() -> String {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).expect("os randomness");
    B64.encode(raw)
}

#[tokio::test]
async fn fresh_clone_no_env_still_builds_and_tests() {
    // Simulate a fresh clone with no .env — no env vars set, in-memory DB, Mock gateway
    let api_key = random_key();
    let authority = Authority::from_seed([42u8; 32]);
    let db = Db::open(":memory:").expect("in-memory db must open without any env");
    let gateway = Gateway::Mock;
    let state = Arc::new(AppState {
        authority,
        db,
        gateway,
        api_key: api_key.clone(),
        max_mandate_cap: 100_000,
    });
    let db = state.db.clone();
    let app = common::fixture_router(state);

    // health should be public, no key needed, no env needed
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/health")
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);

    // C1: create the agent with the master key, then mint with its per-agent key.
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/agents")
                .header("content-type", "application/json")
                .header("x-api-key", &api_key)
                .body(Body::from(
                    json!({"agent_id": "fresh-agent","agent_pubkey":common::passkey::public_key()})
                        .to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    let agent_key = body["api_key"].as_str().unwrap().to_string();

    let id = common::passkey::approve(&db, "fresh-agent", 10000);
    let resp = app
        .oneshot(
            Request::post("/v1/checkout")
                .header("content-type", "application/json")
                .header("x-api-key", &agent_key)
                .body(Body::from(common::passkey::checkout(&id, 100).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["decision"], "ALLOW");
    assert!(body["order_id"].is_string());
}

#[tokio::test]
async fn fresh_clone_chain_verify_without_env() {
    let api_key = random_key();
    let authority = Authority::from_seed([99u8; 32]);
    let db = Db::open(":memory:").unwrap();
    let state = Arc::new(AppState {
        authority,
        db,
        gateway: Gateway::Mock,
        api_key: api_key.clone(),
        max_mandate_cap: 100_000,
    });
    let app = mandatepay::app::build_router(state);
    let resp = app
        .oneshot(
            Request::builder()
                .uri("/v1/chain/verify")
                .header("x-api-key", &api_key)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(body["chain_valid"], true);
}
