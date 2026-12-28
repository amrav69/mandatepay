#[allow(dead_code)]
mod common;

use axum::{
    body::Body,
    http::{Request, StatusCode},
};
use common::ensure_agent_key;

use serde_json::{Value, json};
use std::collections::HashSet;
use tower::util::ServiceExt;

async fn post_checkout(app: &axum::Router, agent_key: &str, id: &str) -> Value {
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("POST")
                .uri("/v1/checkout")
                .header("content-type", "application/json")
                .header("x-api-key", agent_key)
                .body(Body::from(
                    json!({
                        "intent_id":id,
                        "amount_minor": 1000
                    })
                    .to_string(),
                ))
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

async fn same_mandate_barrage_once(round: usize) {
    let (app, master, db) = common::approval_app();
    let agent = format!("conc-b2-{round}");
    let agent_key = ensure_agent_key(&app, &master, &agent).await;
    let id = common::passkey::approve(&db, &agent, 50000).intent_id;
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(10));
    let mut handles = Vec::new();
    for _ in 0..10 {
        let (a, k, m, b) = (app.clone(), agent_key.clone(), id.clone(), barrier.clone());
        handles.push(tokio::spawn(async move {
            b.wait().await;
            post_checkout(&a, &k, &m).await
        }));
    }
    let mut allow = 0;
    let mut reject = 0;
    let mut orders = HashSet::new();
    for h in handles {
        let body = h.await.unwrap();
        match body["decision"].as_str().unwrap() {
            "ALLOW" => {
                allow += 1;
                orders.insert(body["order_id"].as_str().unwrap().to_string());
            }
            "REJECT" => reject += 1,
            d => panic!("round {round}: unexpected decision {d}"),
        }
    }
    assert_eq!(allow + reject, 10, "round {round}: every task must answer");
    assert!(allow >= 1, "round {round}: at least the winner must ALLOW");
    assert_eq!(orders.len(), 1, "round {round}: duplicate gateway orders!");
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .uri("/v1/chain/verify")
                .header("x-api-key", &master)
                .body(Body::empty())
                .unwrap(),
        )
        .await
        .unwrap();
    let body: Value = serde_json::from_slice(
        &axum::body::to_bytes(resp.into_body(), 1024 * 1024)
            .await
            .unwrap(),
    )
    .unwrap();
    assert_eq!(
        body["chain_valid"], true,
        "round {round}: chain must verify"
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_same_mandate_nonce_agent_single_order() {
    for round in 0..5 {
        same_mandate_barrage_once(round).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 8)]
async fn concurrent_same_agent_velocity_never_exceeded() {
    let (app, master, db) = common::approval_app();
    let agent_key = ensure_agent_key(&app, &master, "conc-vel").await;
    let resp = app
        .clone()
        .oneshot(
            Request::builder()
                .method("PATCH")
                .uri("/v1/agents/conc-vel")
                .header("content-type", "application/json")
                .header("x-api-key", &master)
                .body(Body::from(json!({"velocity_limit": 5}).to_string()))
                .unwrap(),
        )
        .await
        .unwrap();
    assert_eq!(resp.status(), StatusCode::OK);
    let bodies = (0..20)
        .map(|_| common::passkey::approve(&db, "conc-vel", 50000).intent_id)
        .collect::<Vec<_>>();
    let barrier = std::sync::Arc::new(tokio::sync::Barrier::new(20));
    let mut handles = Vec::new();
    for id in bodies {
        let (a, k, b) = (app.clone(), agent_key.clone(), barrier.clone());
        handles.push(tokio::spawn(async move {
            b.wait().await;
            post_checkout(&a, &k, &id).await
        }));
    }
    let mut allow = 0;
    let mut velocity_reject = 0;
    let mut orders = HashSet::new();
    for h in handles {
        let body = h.await.unwrap();
        match body["decision"].as_str().unwrap() {
            "ALLOW" => {
                allow += 1;
                orders.insert(body["order_id"].as_str().unwrap().to_string());
            }
            "REJECT" => {
                let reason = body["reason"].as_str().unwrap();
                assert!(
                    reason.contains("velocity limit exceeded"),
                    "non-velocity reject under barrage: {reason}"
                );
                velocity_reject += 1;
            }
            d => panic!("unexpected decision {d}"),
        }
    }
    assert_eq!(allow, 5, "velocity limit 5 must admit exactly 5");
    assert_eq!(velocity_reject, 15);
    assert_eq!(orders.len(), 5);
}

#[test]
fn concurrent_same_nonce_single_claim_at_db_level() {
    use mandatepay::store::Db;
    use std::sync::Arc;
    let db = Arc::new(Db::open(":memory:").unwrap());
    let mut handles = Vec::new();
    for _ in 0..20 {
        let d = db.clone();
        handles.push(std::thread::spawn(move || {
            d.try_claim_nonce("n_race").unwrap()
        }));
    }
    let trues = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|&b| b)
        .count();
    assert_eq!(trues, 1, "exactly one thread must claim the nonce");
    let mut handles = Vec::new();
    for _ in 0..20 {
        let d = db.clone();
        handles.push(std::thread::spawn(move || {
            d.try_reserve_order("mnd_race", 100).unwrap()
        }));
    }
    let trues = handles
        .into_iter()
        .map(|h| h.join().unwrap())
        .filter(|&b| b)
        .count();
    assert_eq!(trues, 1, "exactly one thread must reserve the mandate");
}
