//! Phase 2.3 server-side passkey registration: the happy path stores the
//! credential; every attacker variation (reused, expired or wrong-purpose
//! challenge, wrong origin, garbage body) is refused without leaking why.

// This binary uses only the helpers it needs; the agent-key helper stays for
// the other integration tests that share this module.
#[allow(dead_code)]
mod common;

use axum::{Router, body::Body, http::Request};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use mandate_core::RegistrationInput;
use mandatepay::{
    app::{AppState, EnrollmentConfig, build_router_with_enrollment, enroll_key_is_distinct},
    gateway::Gateway,
    mandates::Authority,
    store::Db,
};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tower::util::ServiceExt;

const PRINCIPAL_ID: &str = "passkey-ram";
const CRED_ID: &str = "Q1JFRC0wMDE"; // base64url of b"CRED-001"
const RP_ID: &str = "localhost";
const ORIGIN: &str = "http://localhost:8080";
/// Human-only enrollment key; deliberately different from the master key.
const ENROLL_KEY: &str = "test-enroll-key";
const UP: u8 = 0x01;
const UV: u8 = 0x04;
const AT: u8 = 0x40;

/// The 26-byte SPKI DER prefix for an uncompressed P-256 EC public key.
const SPKI_P256_PREFIX: [u8; 26] = [
    0x30, 0x59, 0x30, 0x13, 0x06, 0x07, 0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x02, 0x01, 0x06, 0x08, 0x2A,
    0x86, 0x48, 0xCE, 0x3D, 0x03, 0x01, 0x07, 0x03, 0x42, 0x00,
];

/// A router plus the Db handle it serves, so tests can seed rows directly.
/// Returns `(router, db, master_key, enroll_key)`; the two keys differ on
/// purpose, exactly like production.
fn app_with_db() -> (Router, Db, String, String) {
    let master_key = common::random_test_key();
    let (app, db) = enrollment_app(&master_key, ENROLL_KEY);
    (app, db, master_key, ENROLL_KEY.to_string())
}

fn enrollment_app(master_key: &str, enroll_key: &str) -> (Router, Db) {
    let db = Db::open(":memory:").expect("in-memory db");
    let state = Arc::new(AppState {
        authority: Authority::from_seed([7u8; 32]),
        db: db.clone(),
        gateway: Gateway::Mock,
        api_key: master_key.to_string(),
        max_mandate_cap: 100_000,
    });
    let config = EnrollmentConfig {
        enroll_key: enroll_key.to_string(),
        rp_id: RP_ID.to_string(),
        origin: ORIGIN.to_string(),
    };
    (build_router_with_enrollment(state, config), db)
}

/// POST JSON (or a raw body) with an optional x-api-key; returns (status, body).
async fn send(app: &Router, uri: &str, key: Option<&str>, body: Body) -> (u16, Value) {
    let builder = Request::builder()
        .method("POST")
        .uri(uri)
        .header("content-type", "application/json");
    let request = match key {
        Some(k) => builder.header("x-api-key", k),
        None => builder,
    }
    .body(body)
    .expect("valid request");
    let resp = app.clone().oneshot(request).await.expect("infallible");
    let status = resp.status().as_u16();
    let bytes = axum::body::to_bytes(resp.into_body(), 1024 * 1024)
        .await
        .expect("body bytes");
    let value = serde_json::from_slice(&bytes).unwrap_or(Value::Null);
    (status, value)
}

/// POST a JSON value with an optional x-api-key.
async fn post_json(app: &Router, uri: &str, key: Option<&str>, body: Value) -> (u16, Value) {
    send(app, uri, key, Body::from(body.to_string())).await
}

/// Uncompressed SEC1 public point from the original P-256 test signing key
/// (32 bytes of 0x07). Registration sends only public bytes. The signing
/// and assertion round trip is exercised in mandate-core's registration tests.
fn passkey() -> [u8; 65] {
    [
        0x04, 0x1e, 0x18, 0x53, 0x2f, 0xd4, 0x75, 0x4c, 0x02, 0xf3, 0x04, 0x1d, 0x9c, 0x75, 0xce,
        0xb3, 0x3b, 0x83, 0xff, 0xd8, 0x1a, 0xc7, 0xce, 0x4f, 0xe8, 0x82, 0xcc, 0xb1, 0xc9, 0x8b,
        0xc5, 0x89, 0x6e, 0xa4, 0x6c, 0x31, 0x1c, 0x4e, 0x2f, 0xf4, 0x0d, 0xd9, 0x6a, 0x36, 0x53,
        0xe6, 0xe4, 0x54, 0x45, 0xd3, 0x2d, 0xfe, 0x48, 0x6e, 0xce, 0xd7, 0x5c, 0x7a, 0x90, 0xc6,
        0xa1, 0x88, 0x81, 0xc0, 0xa3,
    ]
}

/// The fake authenticator's public key as SPKI DER, as getPublicKey() returns.
fn spki(point: &[u8; 65]) -> Vec<u8> {
    let mut out = SPKI_P256_PREFIX.to_vec();
    out.extend_from_slice(point);
    out
}

/// Base64url, no padding.
fn b64u(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// Registration auth data: rpIdHash || flags || counter || aaguid || cred.
fn registration_auth(rp: &str, flags: u8, credential: &[u8]) -> Vec<u8> {
    let rp_hash: [u8; 32] = Sha256::digest(rp.as_bytes()).into();
    let mut data = rp_hash.to_vec();
    data.push(flags);
    data.extend_from_slice(&1u32.to_be_bytes());
    data.extend_from_slice(&[0u8; 16]);
    data.extend_from_slice(&(credential.len() as u16).to_be_bytes());
    data.extend_from_slice(credential);
    let point = passkey();
    data.extend_from_slice(&hex::decode("a5010203262001215820").unwrap());
    data.extend_from_slice(&point[1..33]);
    data.extend_from_slice(&[0x22, 0x58, 32]);
    data.extend_from_slice(&point[33..]);
    data
}

/// Client data JSON the browser would produce.
fn client_data(challenge: &[u8], typ: &str, origin: &str) -> String {
    json!({
        "type": typ,
        "challenge": b64u(challenge),
        "origin": origin,
    })
    .to_string()
}

/// The server's 32-byte challenge, decoded from the options response.
fn decode_challenge(value: &Value) -> [u8; 32] {
    let bytes = URL_SAFE_NO_PAD
        .decode(value.as_str().expect("challenge is a string"))
        .expect("challenge decodes");
    <[u8; 32]>::try_from(bytes.as_slice()).expect("challenge is exactly 32 bytes")
}

/// A valid browser registration response for `principal` at `origin`.
fn build_registration_for(
    challenge: &[u8],
    origin: &str,
    credential: &[u8],
    principal: &str,
) -> RegistrationInput {
    RegistrationInput {
        principal_id: principal.into(),
        credential_id: b64u(credential),
        client_data_json: b64u(client_data(challenge, "webauthn.create", origin).as_bytes()),
        authenticator_data: b64u(&registration_auth(RP_ID, UP | UV | AT, credential)),
        public_key_spki: b64u(&spki(&passkey())),
    }
}

/// A valid browser registration response for the default test principal.
fn build_registration(challenge: &[u8], origin: &str, credential: &[u8]) -> RegistrationInput {
    build_registration_for(challenge, origin, credential, PRINCIPAL_ID)
}

/// RegistrationInput is not Serialize; this is the exact JSON the browser sends.
fn input_json(reg: &RegistrationInput) -> Value {
    json!({
        "principal_id": reg.principal_id,
        "credential_id": reg.credential_id,
        "client_data_json": reg.client_data_json,
        "authenticator_data": reg.authenticator_data,
        "public_key_spki": reg.public_key_spki,
    })
}

/// The full register request body.
fn register_body(challenge_id: &str, reg: &RegistrationInput) -> Value {
    json!({ "challenge_id": challenge_id, "input": input_json(reg) })
}

/// Run the options endpoint and return (challenge_id, challenge bytes).
async fn get_options(app: &Router, key: &str) -> (String, [u8; 32]) {
    let (status, options) = post_json(
        app,
        "/v1/passkeys/register/options",
        Some(key),
        json!({ "principal_id": PRINCIPAL_ID }),
    )
    .await;
    assert_eq!(status, 200, "options failed: {options}");
    let challenge_id = options["challenge_id"]
        .as_str()
        .expect("challenge_id is a string")
        .to_string();
    (challenge_id, decode_challenge(&options["challenge"]))
}

/// Every field of the uniform 400 failure body.
fn assert_rejected(status: u16, body: &Value) {
    assert_eq!(status, 400, "body: {body}");
    assert_eq!(body, &json!({ "error": "registration rejected" }));
}

#[tokio::test]
async fn registration_page_is_public_but_never_includes_server_keys() {
    let (app, _, master, enrollment) = app_with_db();
    let response = app
        .oneshot(Request::get("/register").body(Body::empty()).unwrap())
        .await
        .unwrap();
    assert_eq!(response.status(), 200);
    assert_eq!(response.headers()["cache-control"], "no-store");
    assert_eq!(response.headers()["x-frame-options"], "DENY");
    let bytes = axum::body::to_bytes(response.into_body(), 64 * 1024)
        .await
        .unwrap();
    let page = std::str::from_utf8(&bytes).unwrap();
    assert!(page.contains("navigator.credentials.create"));
    assert!(!page.contains(&master));
    assert!(!page.contains(&enrollment));
}

#[tokio::test]
async fn shared_key_disables_both_routes_even_when_router_is_built_directly() {
    let (app, _) = enrollment_app(ENROLL_KEY, ENROLL_KEY);
    for route in ["/v1/passkeys/register/options", "/v1/passkeys/register"] {
        let (status, _) = post_json(&app, route, Some(ENROLL_KEY), json!({})).await;
        assert_eq!(status, 403);
    }
}

#[tokio::test]
async fn options_returns_32_byte_challenge_and_user_handle() {
    let (app, _, _, key) = app_with_db();
    let (status, options) = post_json(
        &app,
        "/v1/passkeys/register/options",
        Some(&key),
        json!({ "principal_id": PRINCIPAL_ID }),
    )
    .await;
    assert_eq!(status, 200, "body: {options}");
    assert_eq!(options["rp_id"], RP_ID);
    // The challenge decodes to exactly 32 bytes (asserted inside the helper).
    let challenge = decode_challenge(&options["challenge"]);
    assert_eq!(challenge.len(), 32);
    // The user handle is base64url of the principal id.
    let user_id = URL_SAFE_NO_PAD
        .decode(options["user_id"].as_str().expect("user_id is a string"))
        .expect("user_id decodes");
    assert_eq!(user_id, PRINCIPAL_ID.as_bytes());
    // A challenge id is present for the follow-up call.
    assert!(
        !options["challenge_id"]
            .as_str()
            .expect("challenge_id is a string")
            .is_empty()
    );
}

#[tokio::test]
async fn happy_path_registers_and_stores_the_passkey() {
    let (app, db, _, key) = app_with_db();
    let (challenge_id, challenge) = get_options(&app, &key).await;
    let reg = build_registration(&challenge, ORIGIN, b"CRED-001");
    let (status, body) = post_json(
        &app,
        "/v1/passkeys/register",
        Some(&key),
        register_body(&challenge_id, &reg),
    )
    .await;
    assert_eq!(status, 201, "body: {body}");
    assert_eq!(body["status"], "registered");
    assert_eq!(body["credential_id"], CRED_ID);

    let principal = db
        .get_passkey(CRED_ID)
        .expect("query works")
        .expect("stored");
    assert_eq!(principal.principal_id, PRINCIPAL_ID);
    assert_eq!(principal.credential_id, CRED_ID);
    assert_eq!(principal.rp_id, RP_ID);
    assert_eq!(principal.origin, ORIGIN);
    assert_eq!(principal.public_key_spki, spki(&passkey()));
}

#[tokio::test]
async fn missing_or_wrong_enrollment_key_is_401() {
    let (app, _, _, _) = app_with_db();
    let (options_none, _) = post_json(
        &app,
        "/v1/passkeys/register/options",
        None,
        json!({ "principal_id": PRINCIPAL_ID }),
    )
    .await;
    assert_eq!(options_none, 401);
    let (options_wrong, _) = post_json(
        &app,
        "/v1/passkeys/register/options",
        Some("not-the-enrollment-key"),
        json!({ "principal_id": PRINCIPAL_ID }),
    )
    .await;
    assert_eq!(options_wrong, 401);
    let (register_none, _) = post_json(&app, "/v1/passkeys/register", None, json!({})).await;
    assert_eq!(register_none, 401);
    let (register_wrong, _) = post_json(
        &app,
        "/v1/passkeys/register",
        Some("not-the-enrollment-key"),
        json!({}),
    )
    .await;
    assert_eq!(register_wrong, 401);
}

#[tokio::test]
async fn master_key_cannot_enroll_a_passkey() {
    // Agent processes bootstrap with the master key. If it could enroll, a
    // compromised agent could register its own passkey and forge approval.
    let (app, _, master_key, _) = app_with_db();
    let (status, _) = post_json(
        &app,
        "/v1/passkeys/register/options",
        Some(&master_key),
        json!({ "principal_id": PRINCIPAL_ID }),
    )
    .await;
    assert_eq!(status, 401, "master key must not authorize enrollment");
    let (register_status, _) =
        post_json(&app, "/v1/passkeys/register", Some(&master_key), json!({})).await;
    assert_eq!(
        register_status, 401,
        "master key must not authorize registration"
    );
}

#[test]
fn enrollment_key_must_differ_from_master_key() {
    assert!(enroll_key_is_distinct("master", ""));
    assert!(enroll_key_is_distinct("master", "enroll"));
    assert!(!enroll_key_is_distinct("same", "same"));
}

#[tokio::test]
async fn unset_enrollment_key_disables_enrollment() {
    let (app, _) = common::test_app();
    let (status, body) = post_json(
        &app,
        "/v1/passkeys/register/options",
        Some("anything"),
        json!({ "principal_id": PRINCIPAL_ID }),
    )
    .await;
    assert_eq!(status, 403, "body: {body}");
}

#[tokio::test]
async fn reused_challenge_is_rejected() {
    let (app, _, _, key) = app_with_db();
    let (challenge_id, challenge) = get_options(&app, &key).await;
    let first = build_registration(&challenge, ORIGIN, b"CRED-001");
    let (status, _) = post_json(
        &app,
        "/v1/passkeys/register",
        Some(&key),
        register_body(&challenge_id, &first),
    )
    .await;
    assert_eq!(status, 201);

    // Same challenge, different credential: only the first may use it.
    let second = build_registration(&challenge, ORIGIN, b"CRED-002");
    let (status, body) = post_json(
        &app,
        "/v1/passkeys/register",
        Some(&key),
        register_body(&challenge_id, &second),
    )
    .await;
    assert_rejected(status, &body);
}

#[tokio::test]
async fn expired_challenge_is_rejected() {
    let (app, db, _, key) = app_with_db();
    // TTL zero means expires_at == now; take_challenge requires expires_at > now.
    let (challenge_id, challenge) = db
        .create_challenge("register", PRINCIPAL_ID, 0)
        .expect("seed challenge");
    let reg = build_registration(&challenge, ORIGIN, b"CRED-003");
    let (status, body) = post_json(
        &app,
        "/v1/passkeys/register",
        Some(&key),
        register_body(&challenge_id, &reg),
    )
    .await;
    assert_rejected(status, &body);
}

#[tokio::test]
async fn wrong_purpose_challenge_is_rejected() {
    let (app, db, _, key) = app_with_db();
    // Unexpired and unused, but minted for a different ceremony.
    let (challenge_id, challenge) = db
        .create_challenge("login", PRINCIPAL_ID, 300)
        .expect("seed challenge");
    let reg = build_registration(&challenge, ORIGIN, b"CRED-004");
    let (status, body) = post_json(
        &app,
        "/v1/passkeys/register",
        Some(&key),
        register_body(&challenge_id, &reg),
    )
    .await;
    assert_rejected(status, &body);
}

#[tokio::test]
async fn challenge_for_one_principal_cannot_register_another() {
    let (app, _, _, key) = app_with_db();
    let (challenge_id, challenge) = get_options(&app, &key).await;
    // The challenge was minted for PRINCIPAL_ID; registration claims another.
    let reg = build_registration_for(&challenge, ORIGIN, b"CRED-006", "someone-else");
    let (status, body) = post_json(
        &app,
        "/v1/passkeys/register",
        Some(&key),
        register_body(&challenge_id, &reg),
    )
    .await;
    assert_rejected(status, &body);
}

#[tokio::test]
async fn wrong_origin_is_rejected() {
    let (app, _, _, key) = app_with_db();
    let (challenge_id, challenge) = get_options(&app, &key).await;
    let reg = build_registration(&challenge, "https://evil.example", b"CRED-005");
    let (status, body) = post_json(
        &app,
        "/v1/passkeys/register",
        Some(&key),
        register_body(&challenge_id, &reg),
    )
    .await;
    assert_rejected(status, &body);
}

#[tokio::test]
async fn duplicate_credential_is_409() {
    let (app, db, _, key) = app_with_db();
    let (first_id, first_challenge) = get_options(&app, &key).await;
    let first = build_registration(&first_challenge, ORIGIN, b"CRED-001");
    let (status, _) = post_json(
        &app,
        "/v1/passkeys/register",
        Some(&key),
        register_body(&first_id, &first),
    )
    .await;
    assert_eq!(status, 201);

    // Fresh challenge, same credential id: a second registration must 409.
    let (second_id, second_challenge) = get_options(&app, &key).await;
    let second = build_registration(&second_challenge, ORIGIN, b"CRED-001");
    let (status, body) = post_json(
        &app,
        "/v1/passkeys/register",
        Some(&key),
        register_body(&second_id, &second),
    )
    .await;
    assert_eq!(status, 409, "body: {body}");
    assert_eq!(body, json!({ "error": "credential already registered" }));
    // The stored row is still the first registration's principal.
    let principal = db
        .get_passkey(CRED_ID)
        .expect("query works")
        .expect("stored");
    assert_eq!(principal.principal_id, PRINCIPAL_ID);
}

#[tokio::test]
async fn credential_id_is_canonicalized_before_storage_and_duplicate_check() {
    let (app, db, _, key) = app_with_db();
    let (first_id, first_challenge) = get_options(&app, &key).await;
    // Same credential, spelled with surrounding whitespace: the verifier
    // decodes it, so it must be stored under the canonical spelling and be
    // recognised as the same credential on the next attempt.
    let mut first = build_registration(&first_challenge, ORIGIN, b"CRED-001");
    first.credential_id = format!("  {CRED_ID}  ");
    let (status, body) = post_json(
        &app,
        "/v1/passkeys/register",
        Some(&key),
        register_body(&first_id, &first),
    )
    .await;
    assert_eq!(status, 201, "body: {body}");
    assert_eq!(body["credential_id"], CRED_ID);
    assert!(
        db.get_passkey(CRED_ID).expect("query works").is_some(),
        "stored under the canonical spelling"
    );

    let (second_id, second_challenge) = get_options(&app, &key).await;
    let second = build_registration(&second_challenge, ORIGIN, b"CRED-001");
    let (status, body) = post_json(
        &app,
        "/v1/passkeys/register",
        Some(&key),
        register_body(&second_id, &second),
    )
    .await;
    assert_eq!(status, 409, "body: {body}");
}

#[tokio::test]
async fn garbage_body_is_400() {
    let (app, _, _, key) = app_with_db();
    // Not JSON at all.
    let (status, body) = send(
        &app,
        "/v1/passkeys/register",
        Some(&key),
        Body::from("not json"),
    )
    .await;
    assert_rejected(status, &body);
    // JSON but missing the input field.
    let (status, body) = post_json(
        &app,
        "/v1/passkeys/register",
        Some(&key),
        json!({ "challenge_id": "nope" }),
    )
    .await;
    assert_rejected(status, &body);
    // Wrong types everywhere.
    let (status, body) = post_json(
        &app,
        "/v1/passkeys/register",
        Some(&key),
        json!({ "challenge_id": 5, "input": null }),
    )
    .await;
    assert_rejected(status, &body);
}
