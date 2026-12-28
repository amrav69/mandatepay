//! Phase 2.4 pending intents and user decisions.
#[allow(dead_code)]
mod common;
use axum::{Router, body::Body, http::Request};
use mandate_core::{IntentMandate, PasskeyPrincipal};
use mandatepay::{
    app::{AppState, EnrollmentConfig, build_router_with_enrollment},
    gateway::Gateway,
    mandates::{Authority, unix_now},
    store::Db,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

fn terms() -> IntentMandate {
    serde_json::from_value(json!({"version":2,"intent_id":"int_test","principal_id":"human","agent_pubkey":"WGZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmZmY=","merchants":["Books"],"currency":"INR","per_order_cap_minor":12500,"total_budget_minor":50000,"issued_at":1,"expires_at":4102444800u64,"nonce":"nonce-test"})).unwrap()
}

// Fixed test-only WebAuthn assertion over the canonical terms, signed with
// a disposable P-256 key. Only the corresponding public key is retained.
fn assertion() -> Value {
    json!({"credential_id":"Y3JlZA","signature":"MEQCIFrc0Sa2W0A1_KZCTl3RZq4lCRNz6oNHFeSDppseaY0WAiBvop42mVuRyyLminm8-2mwWUpsvOZDSqDgKUQKY-dIDw","authenticator_data":"SZYN5YgOjGh0NBcPZHZgW4_krrmihjLHmVzzuoMdl2MFAAAAAQ","client_data_json":"eyJ0eXBlIjogIndlYmF1dGhuLmdldCIsICJjaGFsbGVuZ2UiOiAiMmk3T2pnc3pzck9lMlpLbHBuTlJJMGtvVDlZMjRGelBNeGRjaXdTblloYyIsICJvcmlnaW4iOiAiaHR0cDovL2xvY2FsaG9zdDo4MDgwIiwgImNyb3NzT3JpZ2luIjogZmFsc2V9"})
}

async fn setup() -> (Router, Db, String, String) {
    let db = Db::open(":memory:").unwrap();
    let master = common::random_test_key();
    let app = build_router_with_enrollment(
        Arc::new(AppState {
            db: db.clone(),
            api_key: master.clone(),
            authority: Authority::from_seed([7; 32]),
            gateway: Gateway::Mock,
            max_mandate_cap: 100000,
        }),
        EnrollmentConfig {
            rp_id: "localhost".into(),
            origin: "http://localhost:8080".into(),
            enroll_key: String::new(),
        },
    );
    let agent = common::ensure_agent_key(&app, &master, "buyer").await;
    db.insert_passkey(&PasskeyPrincipal{principal_id:"human".into(),credential_id:"Y3JlZA".into(),public_key_spki:hex::decode("3059301306072a8648ce3d020106082a8648ce3d03010703420004c51e781b50299bb86bb8e0046b2ead8c31ab52ae88f1b15ca3bba24207a4c6d9e192bb3eaa0153fc55d7652ea7473fa38f2ea29965abf7cf779d312a7b1ff93a").unwrap(),rp_id:"localhost".into(),origin:"http://localhost:8080".into()}).unwrap();
    (app, db, agent, master)
}

async fn call(app: &Router, path: &str, key: &str, body: Option<Value>) -> (u16, Value) {
    let req = Request::builder()
        .method(if body.is_some() { "POST" } else { "GET" })
        .uri(path)
        .header("content-type", "application/json")
        .header("x-api-key", key)
        .body(Body::from(body.map(|b| b.to_string()).unwrap_or_default()))
        .unwrap();
    let res = app.clone().oneshot(req).await.unwrap();
    let status = res.status().as_u16();
    let b = axum::body::to_bytes(res.into_body(), 100000).await.unwrap();
    (
        status,
        serde_json::from_slice(&b)
            .unwrap_or_else(|_| Value::String(String::from_utf8_lossy(&b).into())),
    )
}

async fn pending() -> (Router, Db, String) {
    let (app, db, key, _) = setup().await;
    db.create_intent("buyer", &terms(), unix_now()).unwrap();
    (app, db, key)
}
async fn post(app: &Router, body: Value) -> u16 {
    call(app, "/approve/int_test", "", Some(body)).await.0
}

#[tokio::test]
async fn creation_uses_agent_auth_and_generated_id() {
    let (app, _, key, master) = setup().await;
    for bad in ["", master.as_str()] {
        assert_eq!(
            call(&app, "/v1/intents", bad, Some(json!(terms()))).await.0,
            401
        );
    }
    let (status, created) = call(&app, "/v1/intents", &key, Some(json!(terms()))).await;
    assert_eq!(status, 201);
    let id = created["intent_id"].as_str().unwrap();
    assert_ne!(id, "int_test");
    assert_eq!(
        created["approve_url"],
        format!("http://localhost:8080/approve/{id}")
    );
    let (_, body) = call(&app, &format!("/v1/intents/{id}"), &key, None).await;
    assert_eq!(body["status"], "pending");
}

#[tokio::test]
async fn approval_is_verified_and_private() {
    let (app, _, key) = pending().await;
    assert_eq!(post(&app, assertion()).await, 200);
    let (status, body) = call(&app, "/v1/intents/int_test", &key, None).await;
    assert_eq!(status, 200);
    assert_eq!(
        body,
        json!({"status":"approved","intent_hash":hex::encode(mandate_core::intent_hash(&terms()).unwrap())})
    );
}

#[tokio::test]
async fn replay_and_late_rejection_fail() {
    let (app, _, _) = pending().await;
    assert_eq!(post(&app, assertion()).await, 200);
    assert_eq!(post(&app, assertion()).await, 400);
    assert_eq!(post(&app, json!({"reject":true})).await, 400);
}

#[tokio::test]
async fn wrong_credential_or_signature_fails() {
    let (app, _, _) = pending().await;
    for field in ["credential_id", "signature"] {
        let mut a = assertion();
        a[field] = json!("AAAA");
        assert_eq!(post(&app, a).await, 400);
    }
}

#[tokio::test]
async fn expired_request_fails() {
    let (app, db, _, _) = setup().await;
    db.create_intent("buyer", &terms(), unix_now() - 901)
        .unwrap();
    assert_eq!(post(&app, assertion()).await, 400);
    assert_eq!(
        db.get_intent("int_test", unix_now()).unwrap().status,
        "expired"
    );
}

#[tokio::test]
async fn changed_terms_fail() {
    let (app, db, _, _) = setup().await;
    let mut t = terms();
    t.total_budget_minor += 1;
    db.create_intent("buyer", &t, unix_now()).unwrap();
    assert_eq!(post(&app, assertion()).await, 400);
}

#[tokio::test]
async fn other_agent_cannot_read() {
    let (app, db, _, master) = setup().await;
    db.create_intent("buyer", &terms(), unix_now()).unwrap();
    let other = common::ensure_agent_key(&app, &master, "other").await;
    assert_eq!(
        call(&app, "/v1/intents/int_test", &other, None).await.0,
        404
    );
}

#[tokio::test]
async fn rejected_intent_cannot_be_approved() {
    let (app, _, _) = pending().await;
    assert_eq!(post(&app, json!({"reject":true})).await, 200);
    assert_eq!(post(&app, assertion()).await, 400);
}

#[tokio::test]
async fn approval_page_is_available_only_while_pending() {
    let (app, _, _) = pending().await;
    let (status, page) = call(&app, "/approve/int_test", "", None).await;
    assert_eq!(status, 200);
    assert!(page.as_str().unwrap().contains("navigator.credentials.get"));
    assert_eq!(post(&app, assertion()).await, 200);
    assert_eq!(call(&app, "/approve/int_test", "", None).await.0, 400);
}
