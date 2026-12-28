//! Phase 3 signed cart, durable budget and rollback regressions.
#[allow(dead_code)]
mod common;

use axum::{
    Router,
    body::{Body, to_bytes},
    http::Request,
};
use common::passkey::{approve_terms, cart, public_key, signed, terms};
use mandate_core::IntentMandate;
use mandatepay::{
    app::{AppState, EnrollmentConfig, build_router_with_enrollment},
    gateway::Gateway,
    mandates::Authority,
    store::Db,
};
use serde_json::{Value, json};
use std::sync::Arc;
use tower::ServiceExt;

async fn send(app: &Router, key: &str, body: Value) -> (u16, Value) {
    let resp = app
        .clone()
        .oneshot(
            Request::post("/v1/checkout")
                .header("content-type", "application/json")
                .header("x-api-key", key)
                .body(Body::from(body.to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let code = resp.status().as_u16();
    let data = to_bytes(resp.into_body(), 65536).await.unwrap();
    (code, serde_json::from_slice(&data).unwrap())
}

fn approved(db: &Db) -> IntentMandate {
    let mut i = terms("budget", 600);
    i.total_budget_minor = 1000;
    approve_terms(db, "buyer", i)
}

async fn setup() -> (Router, String, Db, IntentMandate) {
    let (app, master, db) = common::approval_app();
    let key = common::ensure_agent_key(&app, &master, "buyer").await;
    let i = approved(&db);
    (app, key, db, i)
}

#[tokio::test]
async fn exact_budget_passes_one_paisa_over_fails_without_consuming_the_nonce() {
    let (app, key, db, i) = setup().await;
    let check = |amount, tag| send(&app, &key, signed(&i, &cart(&i, amount, tag)));
    assert_eq!(check(601, "cap").await.0, 400);
    assert_eq!(check(600, "cap").await.1["decision"], "ALLOW");
    assert_eq!(check(401, "rest").await.0, 400);
    assert_eq!(check(400, "rest").await.1["decision"], "ALLOW");
    assert_eq!(check(1, "exhausted").await.0, 400);
    assert_eq!(db.velocity_count("buyer").unwrap(), 2);
    assert!(db.get_order_status("c_exhausted").unwrap().is_none());
}

#[tokio::test]
async fn different_intent_merchant_key_and_modified_items_fail() {
    let (app, key, db, i) = setup().await;
    let original = cart(&i, 200, "test");
    let mut wrong = original.clone();
    wrong.intent_hash = "aa".repeat(32);
    assert_eq!(send(&app, &key, signed(&i, &wrong)).await.0, 400);
    let mut merchant = original.clone();
    merchant.merchant_id = "other".into();
    assert_eq!(send(&app, &key, signed(&i, &merchant)).await.0, 400);
    let mut changed = signed(&i, &original);
    changed["cart"]["items"][0]["name"] = json!("substituted");
    assert_eq!(send(&app, &key, changed).await.0, 400);
    let mut forged = signed(&i, &original);
    use base64::Engine;
    use ed25519_dalek::Signer;
    let other = ed25519_dalek::SigningKey::from_bytes(&[13; 32]);
    forged["cart_signature"] = json!(
        base64::engine::general_purpose::STANDARD.encode(
            other
                .sign(&mandate_core::cart_bytes(&original).unwrap())
                .to_bytes()
        )
    );
    assert_eq!(send(&app, &key, forged).await.0, 400);
    assert!(db.get_order_status(&original.cart_id).unwrap().is_none());
    assert_eq!(
        send(&app, &key, signed(&i, &original)).await.1["decision"],
        "ALLOW"
    );
}

#[tokio::test]
async fn nonce_reuse_and_cart_id_collision_never_reserve_a_second_order() {
    let (app, key, db, i) = setup().await;
    let first = cart(&i, 200, "first");
    assert_eq!(
        send(&app, &key, signed(&i, &first)).await.1["decision"],
        "ALLOW"
    );
    let mut replay = cart(&i, 200, "second");
    replay.nonce = first.nonce;
    assert_eq!(
        send(&app, &key, signed(&i, &replay)).await.1["decision"],
        "REJECT"
    );
    let fresh = cart(&i, 200, "third");
    let mut collision = fresh.clone();
    collision.cart_id = first.cart_id;
    assert_eq!(
        send(&app, &key, signed(&i, &collision)).await.1["decision"],
        "REJECT"
    );
    assert_eq!(
        send(&app, &key, signed(&i, &fresh)).await.1["decision"],
        "ALLOW"
    );
    assert_eq!(db.velocity_count("buyer").unwrap(), 2);
}

#[tokio::test]
async fn only_admin_can_bind_a_key_and_it_cannot_be_replaced() {
    let (app, master, _) = common::approval_app();
    let response = app
        .clone()
        .oneshot(
            Request::post("/v1/agents")
                .header("x-api-key", &master)
                .header("content-type", "application/json")
                .body(Body::from(json!({"agent_id":"existing"}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    let data: Value =
        serde_json::from_slice(&to_bytes(response.into_body(), 65536).await.unwrap()).unwrap();
    let key = data["api_key"].as_str().unwrap();
    let bind = |caller: &str, public: String| {
        app.clone().oneshot(
            Request::put("/v1/agents/existing/signing-key")
                .header("x-api-key", caller)
                .header("content-type", "application/json")
                .body(Body::from(json!({"agent_pubkey":public}).to_string()))
                .unwrap(),
        )
    };
    assert!(matches!(
        bind(key, public_key()).await.unwrap().status().as_u16(),
        401 | 403
    ));
    assert_eq!(bind(&master, "broken".into()).await.unwrap().status(), 400);
    assert_eq!(bind(&master, public_key()).await.unwrap().status(), 204);
    use base64::Engine;
    let other = base64::engine::general_purpose::STANDARD.encode(
        ed25519_dalek::SigningKey::from_bytes(&[13; 32])
            .verifying_key()
            .to_bytes(),
    );
    assert_eq!(bind(&master, other.clone()).await.unwrap().status(), 400);
    let mut i = terms("ignored", 100);
    i.agent_pubkey = other;
    let resp = app
        .oneshot(
            Request::post("/v1/intents")
                .header("x-api-key", key)
                .header("content-type", "application/json")
                .body(Body::from(json!(i).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), 400);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn twenty_independent_connections_cannot_overspend_one_intent() {
    let dir = tempfile::tempdir().unwrap();
    let path = dir.path().join("ledger.db");
    let db = Db::open(path.to_str().unwrap()).unwrap();
    let master = common::random_test_key();
    let state = |db| {
        Arc::new(AppState {
            authority: Authority::from_seed([7; 32]),
            db,
            gateway: Gateway::Mock,
            api_key: master.clone(),
            max_mandate_cap: 100000,
        })
    };
    let app = common::fixture_router(state(db.clone()));
    let key = common::ensure_agent_key(&app, &master, "buyer").await;
    let i = approved(&db);
    let barrier = Arc::new(tokio::sync::Barrier::new(20));
    let mut tasks = vec![];
    for n in 0..20 {
        let app = build_router_with_enrollment(
            state(Db::open(path.to_str().unwrap()).unwrap()),
            EnrollmentConfig {
                rp_id: "localhost".into(),
                origin: "http://localhost:8080".into(),
                enroll_key: String::new(),
            },
        );
        let (b, k, body) = (
            barrier.clone(),
            key.clone(),
            signed(&i, &cart(&i, 100, &n.to_string())),
        );
        tasks.push(tokio::spawn(async move {
            b.wait().await;
            send(&app, &k, body).await
        }));
    }
    let mut orders = std::collections::HashSet::new();
    for task in tasks {
        let (code, body) = task.await.unwrap();
        match code {
            200 => {
                assert_eq!(body["decision"], "ALLOW");
                assert!(orders.insert(body["order_id"].as_str().unwrap().to_owned()));
            }
            400 => assert_eq!(body["error"], "approval rejected"),
            _ => panic!("unexpected checkout {code} {body}"),
        }
    }
    assert_eq!(orders.len(), 10);
    let conn = rusqlite::Connection::open(&path).unwrap();
    let counts:(i64,i64,i64,i64)=conn.query_row("SELECT SUM(amount_paise),COUNT(*),(SELECT COUNT(*) FROM nonces),(SELECT COUNT(*) FROM orders WHERE status='completed') FROM spend WHERE released=0",[],|r|Ok((r.get(0)?,r.get(1)?,r.get(2)?,r.get(3)?))).unwrap();
    assert_eq!(counts, (1000, 10, 10, 10));
    assert!(db.verify_chain().unwrap());
}

#[tokio::test]
async fn last_step_collision_rolls_back_spend_nonce_and_velocity() {
    let (app, key, db, i) = setup().await;
    let mut c = cart(&i, 600, "collision");
    assert!(db.try_reserve_order(&c.cart_id, 1).unwrap());
    assert_eq!(
        send(&app, &key, signed(&i, &c)).await.1["decision"],
        "REJECT"
    );
    assert_eq!(db.velocity_count("buyer").unwrap(), 0);
    c.cart_id = "fresh".into();
    assert_eq!(
        send(&app, &key, signed(&i, &c)).await.1["decision"],
        "ALLOW"
    );
    assert_eq!(db.velocity_count("buyer").unwrap(), 1);
}

#[tokio::test]
async fn legacy_pending_order_counts_toward_the_same_budget() {
    let (app, key, db, i) = setup().await;
    assert!(
        db.try_reserve_order(&format!("{}:merchant-001", i.intent_id), 600)
            .unwrap()
    );
    assert_eq!(
        send(&app, &key, signed(&i, &cart(&i, 401, "over"))).await.0,
        400
    );
    assert_eq!(
        send(&app, &key, signed(&i, &cart(&i, 400, "exact")))
            .await
            .1["decision"],
        "ALLOW"
    );
}

#[tokio::test]
async fn checkout_rejects_signed_intent_bound_to_an_unregistered_agent_key() {
    use base64::Engine;
    use ed25519_dalek::Signer;
    let (app, key, db, _) = setup().await;
    let other = ed25519_dalek::SigningKey::from_bytes(&[31; 32]);
    let mut terms = terms("unregistered", 1000);
    terms.agent_pubkey =
        base64::engine::general_purpose::STANDARD.encode(other.verifying_key().to_bytes());
    let i = approve_terms(&db, "buyer", terms);
    let c = cart(&i, 200, "mismatch");
    let sig = other.sign(&mandate_core::cart_bytes(&c).unwrap());
    let request = json!({"intent_id":i.intent_id,"cart":c,"cart_signature":base64::engine::general_purpose::STANDARD.encode(sig.to_bytes())});
    assert_eq!(send(&app, &key, request).await.0, 400);
    assert_eq!(db.velocity_count("buyer").unwrap(), 0);
    assert!(db.get_order_status(&c.cart_id).unwrap().is_none());
}
