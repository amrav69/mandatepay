#[allow(dead_code)]
#[path = "support/passkey.rs"]
pub mod passkey;

use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use mandatepay::{
    app::{AppState, EnrollmentConfig, build_router_with_enrollment},
    gateway::Gateway,
    mandates::Authority,
    store::Db,
};
use std::sync::Arc;

pub fn random_test_key() -> String {
    let mut raw = [0u8; 16];
    getrandom::fill(&mut raw).expect("os randomness unavailable");
    B64.encode(raw)
}

pub fn test_app() -> (axum::Router, String) {
    let (app, key, _) = approval_app();
    (app, key)
}

/// Last second of a 60-second window. Only the rate limiter uses this time.
pub const VELOCITY_TIME: u64 = 179;

pub fn fixture_router(state: Arc<AppState>) -> axum::Router {
    passkey::register(&state.db);
    enrolled_router(state)
}

/// Build another router for a ledger that already has a registered passkey.
pub fn enrolled_router(state: Arc<AppState>) -> axum::Router {
    build_router_with_enrollment(
        state,
        EnrollmentConfig {
            rp_id: "localhost".into(),
            origin: "http://localhost:8080".into(),
            enroll_key: String::new(),
        },
    )
}

pub fn approval_app() -> (axum::Router, String, Db) {
    // Returns (router, master_key). Per-agent keys must be minted via
    // ensure_agent_key() below; master does NOT authorize mandates/checkout.
    let api_key = random_test_key();
    let authority = Authority::from_seed([7u8; 32]);
    let db = Db::open(":memory:")
        .expect("in-memory db")
        .with_fixed_velocity_time(VELOCITY_TIME);
    let gateway = Gateway::Mock;
    let state = Arc::new(AppState {
        authority,
        db,
        gateway,
        api_key: api_key.clone(),
        max_mandate_cap: 100_000,
    });
    let db = state.db.clone();
    (fixture_router(state), api_key, db)
}

/// Create `agent_id` via master-key POST /v1/agents and return its
/// per-agent key (shown once). If the agent already exists, rotates to obtain
/// a fresh usable key.
pub async fn ensure_agent_key(app: &axum::Router, master: &str, agent_id: &str) -> String {
    ensure_key_with_pubkey(app, master, agent_id, &passkey::public_key()).await
}
#[allow(dead_code)]
pub async fn ensure_key_with_pubkey(
    app: &axum::Router,
    master: &str,
    agent_id: &str,
    pubkey: &str,
) -> String {
    use axum::{body::Body, http::Request};
    use tower::util::ServiceExt;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/agents")
                .header("content-type", "application/json")
                .header("x-api-key", master)
                .body(Body::from(
                    serde_json::json!({"agent_id": agent_id,"agent_pubkey":pubkey}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    if let Some(k) = body["api_key"].as_str() {
        return k.to_string();
    }
    let bound = app
        .clone()
        .oneshot(
            Request::put(format!("/v1/agents/{agent_id}/signing-key"))
                .header("content-type", "application/json")
                .header("x-api-key", master)
                .body(Body::from(
                    serde_json::json!({"agent_pubkey":pubkey}).to_string(),
                ))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(bound.status(), 204);
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri(format!("/v1/agents/{agent_id}/rotate"))
                .header("x-api-key", master)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body: serde_json::Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    body["api_key"].as_str().unwrap().to_string()
}
