//! Authorization boundaries exercised through the checkout router.
#[allow(dead_code)]
mod common;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use common::passkey::{approve, cart, signed};
use mandatepay::{app::AppState, gateway::Gateway, mandates::Authority, store::Db};
use rusqlite::{Connection, OpenFlags};
use serde_json::Value;
use std::sync::Arc;
use tower::ServiceExt;

async fn checkout(app: &Router, key: &str, payload: &Value) -> (u16, Value) {
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/checkout")
                .header("content-type", "application/json")
                .header("x-api-key", key)
                .body(Body::from(payload.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let code = response.status().as_u16();
    let body = to_bytes(response.into_body(), 65536).await.unwrap();
    (code, serde_json::from_slice(&body).unwrap())
}

// Give the caller a valid signed cart to isolate the API credential check.
async fn verify_credentials(app: &Router, db: &Db, invalid: &str, current: &str) {
    let intent = approve(db, "buyer", 5000);
    let order = cart(&intent, 2499, "book");
    let payload = signed(&intent, &order);
    assert_eq!(checkout(app, invalid, &payload).await.0, 401);
    assert!(db.get_order_status(&order.cart_id).unwrap().is_none());
    assert_eq!(db.velocity_count("buyer").unwrap(), 0);
    let (code, body) = checkout(app, current, &payload).await;
    assert_eq!(code, 200);
    assert_eq!(body["decision"], "ALLOW");
    assert_eq!(db.velocity_count("buyer").unwrap(), 1);
}

#[tokio::test]
async fn rotation_revokes_stolen_agent_key() {
    let (app, master, db) = common::approval_app();
    let stolen = common::ensure_agent_key(&app, &master, "buyer").await;
    let replacement = common::ensure_agent_key(&app, &master, "buyer").await;
    assert_ne!(stolen, replacement);
    verify_credentials(&app, &db, &stolen, &replacement).await;
}

#[tokio::test]
async fn read_only_database_digest_cannot_authorize_checkout() {
    let folder = tempfile::tempdir().unwrap();
    let path = folder.path().join("orders.sqlite");
    let db = Db::open(path.to_str().unwrap())
        .unwrap()
        .with_fixed_velocity_time(common::VELOCITY_TIME);
    let master = common::random_test_key();
    let app = common::fixture_router(Arc::new(AppState {
        db: db.clone(),
        authority: Authority::from_seed([7; 32]),
        gateway: Gateway::Mock,
        api_key: master.clone(),
        max_mandate_cap: 100_000,
    }));
    let key = common::ensure_agent_key(&app, &master, "buyer").await;
    let reader = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY).unwrap();
    let digest: String = reader
        .query_row(
            "SELECT api_key_hash FROM agents WHERE agent_id='buyer'",
            [],
            |row| row.get(0),
        )
        .unwrap();
    assert_ne!(digest, key);
    assert_eq!(digest.len(), 64);
    verify_credentials(&app, &db, &digest, &key).await;
}
