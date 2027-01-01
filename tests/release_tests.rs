//! Release regressions for credential separation and client-visible errors.
#[allow(dead_code)]
mod common;

use axum::{
    body::{Body, to_bytes},
    http::Request,
    response::IntoResponse,
};
use mandatepay::error::AppError;
use std::process::Command;
use tower::ServiceExt;

#[tokio::test]
async fn internal_errors_and_malformed_input_do_not_echo_details() {
    let response = AppError::Internal("private sqlite path".into()).into_response();
    assert_eq!(response.status(), 500);
    assert_eq!(
        to_bytes(response.into_body(), 1024).await.unwrap(),
        r#"{"error":"internal error"}"#
    );
    let (app, master) = common::test_app();
    let request = Request::post("/v1/agents")
        .header("x-api-key", master)
        .header("content-type", "application/json")
        .body(Body::from(
            r#"{"agent_id":"demo","max_cap":"private value"}"#,
        ))
        .unwrap();
    let response = app.oneshot(request).await.unwrap();
    assert!(response.status().is_client_error());
    assert_eq!(
        to_bytes(response.into_body(), 1024).await.unwrap(),
        r#"{"error":"request rejected"}"#
    );
}

#[test]
fn agent_refuses_admin_secrets_and_never_reads_server_dotenv() {
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let dir = tempfile::tempdir().unwrap();
    std::fs::write(
        dir.path().join(".env"),
        "MANDATEPAY_API_KEY=admin-test-only",
    )
    .unwrap();
    let mut cmd = Command::new(env!("CARGO_BIN_EXE_agent"));
    cmd.current_dir(dir.path())
        .env_clear()
        .env("MANDATEPAY_AGENT_SEED", STANDARD.encode([19; 32]));
    let missing = cmd.output().unwrap();
    assert!(!missing.status.success());
    assert!(String::from_utf8_lossy(&missing.stderr).contains("MANDATEPAY_AGENT_API_KEY"));
    cmd.arg("public-key");
    let output = cmd.output().unwrap();
    assert!(output.status.success());
    assert_eq!(
        String::from_utf8(output.stdout).unwrap().trim(),
        common::passkey::public_key()
    );
    let refused = cmd
        .env("MANDATEPAY_API_KEY", "secret-master")
        .output()
        .unwrap();
    assert!(!refused.status.success());
    assert!(refused.stdout.is_empty());
    assert!(!String::from_utf8_lossy(&refused.stderr).contains("secret-master"));
}

#[test]
fn order_ids_must_be_valid_and_unique() {
    let db = mandatepay::store::Db::open(":memory:").unwrap();
    assert!(db.try_reserve_order("first", 500).unwrap());
    for bad in [
        "order_",
        "order_ abc",
        "order_x\n",
        "garbage",
        &"order_x".repeat(20),
    ] {
        assert!(db.finalize_reserved_order("first", bad).is_err());
    }
    db.finalize_reserved_order("first", "order_1").unwrap();
    assert!(db.try_reserve_order("second", 500).unwrap());
    assert!(db.finalize_reserved_order("second", "order_1").is_err());
    assert!(db.get_cached_order("second").unwrap().is_none());
}

#[test]
fn missing_master_key_does_not_create_a_plaintext_secret() {
    let dir = tempfile::tempdir().unwrap();
    let output = Command::new(env!("CARGO_BIN_EXE_mandatepay"))
        .current_dir(dir.path())
        .env_clear()
        .output()
        .unwrap();
    assert!(!output.status.success());
    assert!(String::from_utf8_lossy(&output.stderr).contains("MANDATEPAY_API_KEY is required"));
    assert!(!dir.path().join(".ephemeral_key").exists());
}

#[tokio::test]
async fn agent_poll_failure_keeps_the_approval_link_private() {
    use axum::{
        Json, Router,
        http::StatusCode,
        routing::{get, post},
    };
    use base64::{Engine as _, engine::general_purpose::STANDARD};
    let app=Router::new().route("/v1/intents",post(||async{
        Json(serde_json::json!({"intent_id":"int_private_demo","approve_url":"http://localhost/approve/int_private_demo"}))
    })).route("/v1/intents/{id}",get(||async{StatusCode::SERVICE_UNAVAILABLE}));
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let server = tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    let output = tokio::task::spawn_blocking(move || {
        let mut agent = Command::new(env!("CARGO_BIN_EXE_agent"));
        agent.env_clear();
        #[cfg(windows)]
        agent.env("SystemRoot", std::env::var_os("SystemRoot").unwrap());
        agent
            .env("MANDATEPAY_URL", format!("http://{addr}"))
            .env("MANDATEPAY_PRINCIPAL_ID", "demo")
            .env("MANDATEPAY_AGENT_API_KEY", "test-only")
            .env("MANDATEPAY_AGENT_SEED", STANDARD.encode([19; 32]))
            .output()
            .unwrap()
    })
    .await
    .unwrap();
    server.abort();
    assert!(!output.status.success());
    assert!(
        String::from_utf8_lossy(&output.stderr).contains("intent status rejected"),
        "{output:?}"
    );
    for stream in [&output.stdout, &output.stderr] {
        assert!(!String::from_utf8_lossy(stream).contains("int_private_demo"));
    }
}

#[test]
fn canonical_cart_bytes_preserve_the_signed_wire_format() {
    let i = common::passkey::terms("vector", 500);
    let mut cart = common::passkey::cart(&i, 120, "vector");
    cart.intent_hash = "ab".into();
    cart.created_at = 42;
    cart.items[0].name = "Book ₹".into();
    let expected = r#"mandate-core.cart.v2.{"cart_id":"c_vector","created_at":42,"currency":"INR","intent_hash":"ab","items":[{"name":"Book ₹","qty":1,"sku":"book","unit_price_minor":120}],"merchant_id":"merchant-001","nonce":"cart_nonce_vector","total_minor":120,"version":2}"#;
    assert_eq!(
        mandate_core::cart_bytes(&cart).unwrap(),
        expected.as_bytes()
    );
}
