//! Private dashboard endpoints must authenticate before looking up records.
#[allow(dead_code)]
mod common;
use axum::{
    body::{Body, to_bytes},
    http::Request,
};
use tower::ServiceExt;

async fn protected(path: &str) {
    let (app, master, db) = common::approval_app();
    db.record_decision("/v1/checkout", "ALLOW", "private", "{}")
        .unwrap();
    let agent = common::ensure_agent_key(&app, &master, "buyer").await;
    for key in [
        None,
        Some(""),
        Some("invalid"),
        Some(agent.as_str()),
        Some(master.as_str()),
    ] {
        let mut req = Request::get(path);
        if let Some(k) = key {
            req = req.header("x-api-key", k);
        }
        let resp = app
            .clone()
            .oneshot(req.body(Body::empty()).unwrap())
            .await
            .unwrap();
        if key == Some(master.as_str()) {
            assert_eq!(resp.status(), 200);
            assert_eq!(resp.headers()["cache-control"], "private, no-store");
        } else {
            assert_eq!(resp.status(), 401);
            let body: serde_json::Value =
                serde_json::from_slice(&to_bytes(resp.into_body(), 4096).await.unwrap()).unwrap();
            assert_eq!(
                body,
                serde_json::json!({"error":"unauthorized: invalid or missing API key"})
            );
        }
    }
}
#[tokio::test]
async fn decisions_requires_master() {
    protected("/v1/decisions").await;
}
#[tokio::test]
async fn decision_requires_master() {
    protected("/v1/decisions/1").await;
}
#[tokio::test]
async fn verify_decision_requires_master() {
    protected("/v1/decisions/1/verify").await;
}
#[tokio::test]
async fn agents_requires_master() {
    protected("/v1/agents").await;
}
#[tokio::test]
async fn agent_requires_master() {
    protected("/v1/agents/buyer").await;
}
#[tokio::test]
async fn stats_requires_master() {
    protected("/v1/stats").await;
}
#[tokio::test]
async fn metrics_requires_master() {
    protected("/v1/metrics").await;
}
#[tokio::test]
async fn chain_requires_master() {
    protected("/v1/chain/verify").await;
}

#[tokio::test]
async fn health_and_shell_stay_public_without_admin_data() {
    let (app, master) = common::test_app();
    for path in ["/health", "/"] {
        let resp = app
            .clone()
            .oneshot(Request::get(path).body(Body::empty()).unwrap())
            .await
            .unwrap();
        assert_eq!(resp.status(), 200);
        let body = to_bytes(resp.into_body(), 100000).await.unwrap();
        assert!(!String::from_utf8_lossy(&body).contains(&master));
    }
}
