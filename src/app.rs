use std::sync::Arc;

use axum::{
    Extension, Json, Router,
    body::Bytes,
    extract::{Path, Query, Request, State},
    http::{HeaderValue, Method, StatusCode, header},
    middleware::Next,
    response::{Html, IntoResponse},
    routing::{get, post},
};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use mandate_core::{RegistrationInput, verify_registration};
use serde::{Deserialize, Serialize};
use serde_json::json;

use crate::{
    auth::{extract_api_key, verify_api_key},
    error::AppError,
    gateway::{Gateway, GatewayError},
    mandates::{self, Authority, Mandate},
    store::Db,
};

/// Four different caps — similar names, different owners:
/// - `Mandate.max_amount_minor`: per-mandate spend ceiling, derived from signed intent terms.
/// - `AgentPolicy.max_cap`: per-agent ceiling, set by the admin; checkout enforces
///   `amount <= mandate cap <= agent cap`.
/// - `AppState.max_mandate_cap` (`MANDATEPAY_MAX_CAP`): server-wide checkout ceiling.
/// - `AGENT_BUDGET_MINOR`: the buyer agent's own wallet env var (client-side only).
pub struct AppState {
    pub authority: Authority,
    pub db: Db,
    pub gateway: Gateway,
    /// Master/admin key for `/v1/agents*` management and private reads; never valid for checkout.
    pub api_key: String,
    pub max_mandate_cap: u64,
}

/// Configuration scoped to the registration routes. The default disables enrollment.
#[derive(Default)]
pub struct EnrollmentConfig {
    /// Human-only key that gates passkey enrollment. Deliberately separate from
    /// `api_key`: agent processes bootstrap with the master key, so enrollment
    /// must not accept it. Empty disables enrollment (fail closed).
    pub enroll_key: String,
    /// WebAuthn relying-party id (`RP_ID`, default "localhost"); hashed into
    /// authenticator data and checked on every ceremony.
    pub rp_id: String,
    /// Browser origin the register page must match (`ORIGIN`, default
    /// "http://localhost:8080"); verified against client data exactly.
    pub origin: String,
}

/// Only a stored human approval can authorize checkout.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckoutRequest {
    /// Server-generated intent identifier.
    pub intent_id: String,
    /// Exact contents and price, bound to the approved intent hash.
    pub cart: mandate_core::CartMandate,
    /// Base64 Ed25519 signature over mandate-core cart bytes.
    pub cart_signature: String,
}

#[derive(Serialize)]
pub struct DecisionResponse {
    pub decision: String,
    pub reason: String,
    pub order_id: Option<String>,
    pub gateway: String,
}

pub fn parse_allowlist() -> Vec<String> {
    std::env::var("ALLOWED_MERCHANTS")
        .unwrap_or_else(|_| "merchant-001".to_string())
        .split(',')
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect()
}

pub fn parse_max_cap() -> u64 {
    // Warn on garbage instead of silently falling back to 100000.
    match std::env::var("MANDATEPAY_MAX_CAP") {
        Ok(v) if !v.trim().is_empty() => match v.trim().parse::<u64>() {
            Ok(n) => n,
            Err(_) => {
                tracing::warn!(value = %v, "MANDATEPAY_MAX_CAP invalid, falling back to 100000");
                100_000
            }
        },
        _ => 100_000,
    }
}

/// WebAuthn relying-party id (`RP_ID`, default "localhost"). A blank value
/// falls back to the default; there is no meaningful garbage check for text.
pub fn parse_rp_id() -> String {
    match std::env::var("RP_ID") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        Ok(_) => {
            tracing::warn!("RP_ID is blank, falling back to localhost");
            "localhost".to_string()
        }
        Err(_) => "localhost".to_string(),
    }
}

/// Browser origin the register page must match (`ORIGIN`, default
/// "http://localhost:8080"). A blank value falls back with a warning.
pub fn parse_origin() -> String {
    match std::env::var("ORIGIN") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        Ok(_) => {
            tracing::warn!("ORIGIN is blank, falling back to http://localhost:8080");
            "http://localhost:8080".to_string()
        }
        Err(_) => "http://localhost:8080".to_string(),
    }
}

/// Human-only passkey enrollment key (`MANDATEPAY_ENROLL_KEY`). Not the master
/// key: agents bootstrap with `MANDATEPAY_API_KEY`, so enrollment must use a
/// secret the agent process never receives. Unset means enrollment is disabled.
pub fn parse_enroll_key() -> String {
    match std::env::var("MANDATEPAY_ENROLL_KEY") {
        Ok(v) if !v.trim().is_empty() => v.trim().to_string(),
        _ => String::new(),
    }
}

/// A usable enrollment key is either unset (enrollment disabled) or distinct
/// from the master key. Sharing them would hand enrollment to every master-key
/// holder, including agent bootstrap processes, which defeats the boundary.
pub fn enroll_key_is_distinct(api_key: &str, enroll_key: &str) -> bool {
    enroll_key.trim().is_empty() || enroll_key.trim() != api_key.trim()
}

/// Background prune cadence (`MANDATEPAY_PRUNE_INTERVAL_SECS`, default hourly).
/// Garbage or zero falls back to `DEFAULT_PRUNE_INTERVAL_SECS` with a warning.
pub fn parse_prune_interval_secs() -> u64 {
    match std::env::var("MANDATEPAY_PRUNE_INTERVAL_SECS") {
        Ok(v) if !v.trim().is_empty() => match v.trim().parse::<u64>() {
            Ok(n) if n > 0 => n,
            _ => {
                tracing::warn!(value = %v, "MANDATEPAY_PRUNE_INTERVAL_SECS invalid, falling back to 3600");
                crate::store::DEFAULT_PRUNE_INTERVAL_SECS
            }
        },
        _ => crate::store::DEFAULT_PRUNE_INTERVAL_SECS,
    }
}

/// Master key (admin): gates `/v1/agents*` management and dashboard data.
/// Agent routes resolve ownership from the presented key.
pub async fn require_api_key(
    State(state): State<Arc<AppState>>,
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, AppError> {
    let provided = extract_api_key(req.headers());
    match provided {
        Some(k) if verify_api_key(&k, &state.api_key) => {
            let mut response = next.run(req).await;
            response.headers_mut().insert(
                header::CACHE_CONTROL,
                HeaderValue::from_static("private, no-store"),
            );
            Ok(response)
        }
        _ => Err(AppError::Unauthorized("invalid or missing API key".into())),
    }
}

/// Human-only gate for passkey enrollment. Uses a key separate from the master
/// key because agent processes bootstrap with the master key; if enrollment
/// accepted that key, a compromised agent could enroll a passkey for a human
/// and later forge approval. Unset key disables enrollment entirely.
async fn require_enroll_key(
    State(state): State<Arc<AppState>>,
    Extension(config): Extension<Arc<EnrollmentConfig>>,
    req: axum::http::Request<axum::body::Body>,
    next: axum::middleware::Next,
) -> Result<axum::response::Response, AppError> {
    if config.enroll_key.trim().is_empty()
        || !enroll_key_is_distinct(&state.api_key, &config.enroll_key)
        || config.rp_id.trim().is_empty()
        || config.origin.trim().is_empty()
    {
        return Err(AppError::Forbidden("passkey enrollment is disabled".into()));
    }
    let provided = extract_api_key(req.headers());
    match provided {
        Some(k) if verify_api_key(&k, &config.enroll_key) => Ok(next.run(req).await),
        _ => Err(AppError::Unauthorized(
            "invalid or missing enrollment key".into(),
        )),
    }
}

fn mandate_payload_json(mandate: &Mandate) -> Result<String, AppError> {
    // Audit payloads must never silently become "" on serialization failure.
    serde_json::to_string(mandate)
        .map_err(|e| AppError::Internal(format!("mandate serialization failed: {e}")))
}

/// Verify the approved intent and signed cart, reserve funds, then call the gateway.
pub async fn checkout(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Extension(config): Extension<Arc<EnrollmentConfig>>,
    Json(req): Json<CheckoutRequest>,
) -> Result<Json<DecisionResponse>, AppError> {
    use mandate_core::{PasskeyAssertion, PrincipalApproval};
    let owner = intent_owner(&state, &headers)?;
    let api_key = extract_api_key(&headers).ok_or_else(rejected_approval)?;
    let now = mandates::unix_now();
    let row = state
        .db
        .get_intent(&req.intent_id, now)
        .filter(|r| r.agent_id == owner)
        .ok_or_else(|| AppError::Forbidden("rejected".into()))?;
    if row.status != "approved" {
        return Err(rejected_approval());
    }
    let i = &row.intent;
    if i.expires_at <= now
        || i.issued_at > now
        || i.version != mandate_core::VERSION
        || i.currency != mandate_core::CURRENCY
        || i.per_order_cap_minor > i.total_budget_minor
        || i.expires_at.saturating_sub(i.issued_at) > crate::store::MAX_MANDATE_TTL_SECS
        || i.per_order_cap_minor > state.max_mandate_cap
    {
        return Err(rejected_approval());
    }
    let approval: PrincipalApproval =
        serde_json::from_str(row.assertion.as_deref().ok_or_else(rejected_approval)?)
            .map_err(|_| rejected_approval())?;
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(&approval.signature)
        .map_err(|_| rejected_approval())?;
    let assertion: PasskeyAssertion =
        serde_json::from_slice(&bytes).map_err(|_| rejected_approval())?;
    let principal = state
        .db
        .get_passkey(&assertion.credential_id)
        .ok()
        .flatten()
        .filter(|p| {
            p.principal_id == i.principal_id && p.origin == config.origin && p.rp_id == config.rp_id
        })
        .ok_or_else(rejected_approval)?;
    let cart = &req.cart;
    if i.total_budget_minor > i64::MAX as u64
        || cart.cart_id.is_empty()
        || cart.cart_id.len() > 40
        || !cart
            .cart_id
            .bytes()
            .all(|c| c.is_ascii_alphanumeric() || matches!(c, b'_' | b'-'))
        || cart.nonce.trim().is_empty()
        || cart.nonce.trim() != cart.nonce
        || cart.created_at < i.issued_at
        || cart.created_at > now
        || cart
            .items
            .iter()
            .any(|item| item.sku.trim().is_empty() || item.name.trim().is_empty())
        || !valid_signing_key(&i.agent_pubkey)
    {
        return Err(rejected_approval());
    }
    let mandate = Mandate {
        version: cart.version,
        mandate_id: cart.cart_id.clone(),
        agent_id: owner,
        merchant_id: cart.merchant_id.clone(),
        action: "create_order".into(),
        currency: i.currency.clone(),
        max_amount_minor: i.per_order_cap_minor,
        issued_at: i.issued_at,
        expires_at: i.expires_at,
        nonce: cart.nonce.clone(),
    };
    let rejection = state.db.reserve_cart(
        &row,
        &api_key,
        &principal,
        &approval,
        cart,
        &req.cart_signature,
    )?;
    // No database lock or open transaction crosses this await.
    let (label, reason, order_id) = if let Some(reason) = rejection {
        ("REJECT", reason, None)
    } else {
        match state.gateway.create_order(&mandate, cart.total_minor).await {
            Ok(order)
                if crate::gateway::valid_order_id(&order.id)
                    && order.entity == "order"
                    && order.status == "created"
                    && order.amount == cart.total_minor
                    && order.currency == cart.currency =>
            {
                match state.db.finalize_reserved_order(&cart.cart_id, &order.id) {
                    Ok(()) => (
                        "ALLOW",
                        "cart checks passed and order created",
                        Some(order.id),
                    ),
                    Err(rusqlite::Error::QueryReturnedNoRows) => {
                        state.db.mark_unknown(&cart.cart_id)?;
                        ("PENDING", "gateway outcome unknown", None)
                    }
                    Err(e) => return Err(e.into()),
                }
            }
            Err(
                GatewayError::Declined | GatewayError::NotConfigured | GatewayError::Internal(_),
            ) => {
                state.db.fail_cart(&cart.cart_id, &row.agent_id)?;
                ("REJECT", "gateway rejected", None)
            }
            _ => {
                // Never return spend to the agent while a remote order may exist.
                state.db.mark_unknown(&cart.cart_id)?;
                ("PENDING", "gateway outcome unknown", None)
            }
        }
    };
    state.db.record_decision(
        "/v1/checkout",
        label,
        reason,
        &mandate_payload_json(&mandate)?,
    )?;
    Ok(Json(DecisionResponse {
        decision: label.into(),
        reason: reason.into(),
        order_id,
        gateway: state.gateway.label().into(),
    }))
}

/// Public liveness probe for orchestrators/CI. The `gateway` label (`mock` vs
/// `razorpay-test`) is operational, not secret: it reveals only whether live
/// keys are configured, never key material. Intentionally unauthenticated.
pub async fn health(State(state): State<Arc<AppState>>) -> Json<serde_json::Value> {
    Json(json!({ "status": "ok", "gateway": state.gateway.label() }))
}

/// Defense in depth for decision payloads outside the master scope.
fn redact_payload(payload: &str, authed: bool) -> String {
    if authed {
        return payload.to_string();
    }
    match serde_json::from_str::<serde_json::Value>(payload) {
        Ok(mut v) => {
            if let Some(obj) = v.as_object_mut()
                && let Some(nonce) = obj
                    .get("nonce")
                    .and_then(|n| n.as_str())
                    .map(|s| s.to_string())
            {
                let prefix: String = nonce.chars().take(4).collect();
                obj.insert(
                    "nonce".to_string(),
                    serde_json::Value::String(format!("{prefix}…(redacted)")),
                );
                return serde_json::to_string(&v).unwrap_or_else(|_| payload.to_string());
            }
            payload.to_string()
        }
        Err(_) => payload.to_string(),
    }
}

fn is_master(state: &AppState, headers: &axum::http::HeaderMap) -> bool {
    extract_api_key(headers)
        .map(|k| verify_api_key(&k, &state.api_key))
        .unwrap_or(false)
}

#[derive(Deserialize)]
pub struct ListParams {
    pub limit: Option<i64>,
}

pub async fn list_decisions(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Query(params): Query<ListParams>,
) -> Result<Json<serde_json::Value>, AppError> {
    let limit = params.limit.unwrap_or(50).clamp(1, 200);
    let authed = is_master(&state, &headers);
    let rows = state
        .db
        .list_recent(limit)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let redacted: Vec<serde_json::Value> = rows
        .into_iter()
        .map(|mut r| {
            r.payload = redact_payload(&r.payload, authed);
            serde_json::to_value(&r).unwrap_or(serde_json::Value::Null)
        })
        .collect();
    Ok(Json(json!({ "decisions": redacted })))
}

/// Backwards-compat alias `/v1/metrics` serves this same handler; both require the master key.
pub async fn ledger_stats(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let stats = state
        .db
        .stats()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(json!(stats)))
}

pub async fn get_decision(
    State(state): State<Arc<AppState>>,
    headers: axum::http::HeaderMap,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, AppError> {
    let authed = is_master(&state, &headers);
    let row = state
        .db
        .get_decision(id)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    match row {
        Some(mut r) => {
            r.payload = redact_payload(&r.payload, authed);
            Ok(Json(json!(r)))
        }
        None => Err(AppError::NotFound(format!("decision {id} not found"))),
    }
}

pub async fn verify_decision(
    State(state): State<Arc<AppState>>,
    Path(id): Path<i64>,
) -> Result<Json<serde_json::Value>, AppError> {
    let row = state
        .db
        .get_decision(id)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::NotFound(format!("decision {id} not found")))?;
    let chain_ok = state
        .db
        .verify_chain()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(json!({
        "id": row.id,
        "audit_hash": row.audit_hash,
        "prev_hash": row.prev_hash,
        "chain_valid": chain_ok,
        "decision": row.decision,
    })))
}

#[derive(Deserialize)]
pub struct VerifyRequest {
    pub mandate: Mandate,
    pub signature: String,
}

/// Intentionally public and keyless: pure signature check over caller-supplied
/// bytes, no state access, no key oracle beyond what checkout already reveals
/// (a forged mandate fails checkout identically with or without this endpoint).
pub async fn verify_mandate(
    State(state): State<Arc<AppState>>,
    Json(req): Json<VerifyRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    match state.authority.verify(&req.mandate, &req.signature) {
        Ok(()) => Ok(Json(
            json!({"valid": true, "reason": "signature verifies against mandate authority"}),
        )),
        Err(_) => Ok(Json(json!({"valid": false, "reason": "rejected"}))),
    }
}

pub async fn chain_verify(
    State(state): State<Arc<AppState>>,
) -> Result<Json<serde_json::Value>, AppError> {
    let ok = state
        .db
        .verify_chain()
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(json!({"chain_valid": ok})))
}

/// Returns flat policy; includes `api_key` plaintext only when newly minted
/// (first touch or legacy migration). Existing keyed agents omit it (unrecoverable).
pub async fn get_agent(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("agent_id required".into()));
    }
    let (policy, new_key) = state
        .db
        .get_or_create_agent(trimmed)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    let mut v = serde_json::to_value(&policy).map_err(|e| AppError::Internal(e.to_string()))?;
    if let Some(k) = new_key {
        v["api_key"] = serde_json::Value::String(k);
        v["api_key_warning"] = serde_json::Value::String("store this key; it is shown once".into());
    }
    Ok(Json(v))
}

#[derive(Deserialize)]
pub struct AgentListParams {
    pub limit: Option<i64>,
    pub offset: Option<i64>,
    pub q: Option<String>,
    pub sort: Option<String>,
    pub order: Option<String>,
}

pub async fn list_agents(
    State(state): State<Arc<AppState>>,
    Query(params): Query<AgentListParams>,
) -> Result<Json<serde_json::Value>, AppError> {
    // Defaults differ deliberately: decisions default 50 (high-volume ledger),
    // agents default 100 (low-cardinality registry). Both clamp to 1..=200.
    let limit = params.limit.unwrap_or(100).clamp(1, 200);
    let offset = params.offset.unwrap_or(0).max(0);
    // Filter AND sort in SQL before LIMIT/OFFSET so pages reflect the
    // globally-sorted filtered set (sort-after-paginate returned wrong pages).
    // Unknown sort/order are 400, not silent defaults (typos must not look fine).
    let sort = params.sort.as_deref().unwrap_or("agent_id");
    if !matches!(sort, "agent_id" | "max_cap" | "velocity_limit") {
        return Err(AppError::BadRequest(format!("unknown sort field '{sort}'")));
    }
    let order_raw = params.order.as_deref().unwrap_or("asc");
    let desc = if order_raw.eq_ignore_ascii_case("desc") {
        true
    } else if order_raw.eq_ignore_ascii_case("asc") {
        false
    } else {
        return Err(AppError::BadRequest(format!("unknown order '{order_raw}'")));
    };
    let agents = state
        .db
        .list_agents_paginated_filtered(limit, offset, params.q.as_deref(), sort, desc)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    Ok(Json(json!({ "agents": agents })))
}

#[derive(Deserialize)]
pub struct UpdateAgentRequest {
    pub max_cap: Option<u64>,
    pub velocity_limit: Option<u32>,
    pub velocity_window_secs: Option<u64>,
    pub allowed_merchants: Option<Vec<String>>,
}

pub async fn update_agent(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<UpdateAgentRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    // Normalize like create/get so " foo " and "foo" address one agent.
    let id = id.trim().to_string();
    if id.is_empty() {
        return Err(AppError::BadRequest("agent_id required".into()));
    }
    if let Some(v) = req.max_cap {
        if v == 0 {
            return Err(AppError::BadRequest("max_cap must be positive".into()));
        }
        if v > i64::MAX as u64 {
            return Err(AppError::BadRequest("agent cap exceeds maximum".into()));
        }
    }
    if let Some(v) = req.velocity_limit
        && v == 0
    {
        return Err(AppError::BadRequest(
            "velocity_limit must be positive".into(),
        ));
    }
    if let Some(v) = req.velocity_window_secs
        && v == 0
    {
        return Err(AppError::BadRequest(
            "velocity_window_secs must be positive".into(),
        ));
    }
    // Reject wrap-around values at the HTTP layer too (store re-checks).
    if let Some(v) = req.velocity_window_secs
        && v > i64::MAX as u64
    {
        return Err(AppError::BadRequest(
            "velocity window exceeds maximum".into(),
        ));
    }
    // Absurd windows would never reset; store re-checks (InvalidParameterName -> 400).
    if let Some(v) = req.velocity_window_secs
        && v > crate::store::MAX_VELOCITY_WINDOW_SECS
    {
        return Err(AppError::BadRequest(format!(
            "velocity_window_secs must be 1..={}",
            crate::store::MAX_VELOCITY_WINDOW_SECS
        )));
    }
    let policy = state
        .db
        .update_agent(
            &id,
            req.max_cap,
            req.velocity_limit,
            req.velocity_window_secs,
            req.allowed_merchants,
        )
        .map_err(|e| {
            let s = e.to_string();
            if s.contains("must be") || s.contains("exceeds") {
                AppError::BadRequest(s)
            } else {
                AppError::Internal(s)
            }
        })?;
    Ok(Json(json!(policy)))
}

pub async fn delete_agent(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    // Normalize like create/get so " foo " and "foo" address one agent.
    let id = id.trim().to_string();
    if id.is_empty() {
        return Err(AppError::BadRequest("agent_id required".into()));
    }
    let deleted = state
        .db
        .delete_agent(&id)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    if !deleted {
        return Err(AppError::NotFound(format!("agent {id} not found")));
    }
    Ok(Json(json!({"deleted": id})))
}

#[derive(Deserialize)]
pub struct CreateAgentRequest {
    /// Administrator-enrolled Ed25519 verification key, standard base64.
    pub agent_pubkey: Option<String>,
    pub agent_id: String,
    pub max_cap: Option<u64>,
    pub velocity_limit: Option<u32>,
    pub velocity_window_secs: Option<u64>,
    pub allowed_merchants: Option<Vec<String>>,
}

fn valid_signing_key(encoded: &str) -> bool {
    base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()
        .and_then(|bytes| <[u8; 32]>::try_from(bytes).ok())
        .and_then(|bytes| ed25519_dalek::VerifyingKey::from_bytes(&bytes).ok())
        .is_some_and(|key| !key.is_weak())
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SigningKeyRequest {
    agent_pubkey: String,
}

async fn bind_signing_key(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    Json(req): Json<SigningKeyRequest>,
) -> Result<StatusCode, AppError> {
    if !valid_signing_key(&req.agent_pubkey) || !state.db.bind_key(&id, &req.agent_pubkey)? {
        return Err(rejected_approval());
    }
    Ok(StatusCode::NO_CONTENT)
}

/// Create an agent and optionally register its checkout key.
pub async fn create_agent(
    State(state): State<Arc<AppState>>,
    Json(req): Json<CreateAgentRequest>,
) -> Result<Json<serde_json::Value>, AppError> {
    let id = req.agent_id.trim();
    if id.is_empty() {
        return Err(AppError::BadRequest("agent_id required".into()));
    }
    if let Some(v) = req.max_cap {
        if v == 0 {
            return Err(AppError::BadRequest("max_cap must be positive".into()));
        }
        if v > i64::MAX as u64 {
            return Err(AppError::BadRequest("agent cap exceeds maximum".into()));
        }
    }
    if let Some(v) = req.velocity_limit
        && v == 0
    {
        return Err(AppError::BadRequest(
            "velocity_limit must be positive".into(),
        ));
    }
    if let Some(v) = req.velocity_window_secs
        && v == 0
    {
        return Err(AppError::BadRequest(
            "velocity_window_secs must be positive".into(),
        ));
    }
    // Reject wrap-around values at the HTTP layer too (store re-checks).
    if let Some(v) = req.velocity_window_secs
        && v > i64::MAX as u64
    {
        return Err(AppError::BadRequest(
            "velocity window exceeds maximum".into(),
        ));
    }
    // Absurd windows would never reset; store re-checks (InvalidParameterName -> 400).
    if let Some(v) = req.velocity_window_secs
        && v > crate::store::MAX_VELOCITY_WINDOW_SECS
    {
        return Err(AppError::BadRequest(format!(
            "velocity_window_secs must be 1..={}",
            crate::store::MAX_VELOCITY_WINDOW_SECS
        )));
    }
    if req
        .agent_pubkey
        .as_deref()
        .is_some_and(|k| !valid_signing_key(k))
    {
        return Err(rejected_approval());
    }
    // Atomic: INSERT OR IGNORE returns 0 if already exists — no separate existence check (avoids TOCTOU).
    let (inserted, new_key) = state
        .db
        .create_agent_with_key(
            id,
            req.max_cap,
            req.velocity_limit,
            req.velocity_window_secs,
            req.allowed_merchants,
            req.agent_pubkey.as_deref(),
        )
        .map_err(|e| {
            let s = e.to_string();
            if s.contains("must be") || s.contains("exceeds") {
                AppError::BadRequest(s)
            } else {
                AppError::Internal(s)
            }
        })?;
    if !inserted {
        return Err(AppError::BadRequest(format!("agent {id} already exists")));
    }
    let policy = state
        .db
        .get_agent_policy(id)
        .map_err(|e| AppError::Internal(e.to_string()))?
        .ok_or_else(|| AppError::Internal("just inserted agent not found".into()))?;
    let mut v = serde_json::to_value(&policy).map_err(|e| AppError::Internal(e.to_string()))?;
    // Return per-agent key once. Admin must distribute it to the agent.
    if let Some(k) = new_key {
        v["api_key"] = serde_json::Value::String(k);
        v["api_key_warning"] = serde_json::Value::String("store this key; it is shown once".into());
    }
    Ok(Json(v))
}

/// Rotate an agent's key (master-gated). Returns new plaintext once.
pub async fn rotate_agent_key(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
) -> Result<Json<serde_json::Value>, AppError> {
    let trimmed = id.trim();
    if trimmed.is_empty() {
        return Err(AppError::BadRequest("agent_id required".into()));
    }
    let key = state
        .db
        .rotate_agent_key(trimmed)
        .map_err(|e| AppError::Internal(e.to_string()))?;
    match key {
        Some(k) => Ok(Json(json!({
            "agent_id": trimmed,
            "api_key": k,
            "warning": "store this key; it is shown once",
        }))),
        None => Err(AppError::NotFound(format!("agent {trimmed} not found"))),
    }
}

pub async fn dashboard() -> impl IntoResponse {
    let html = include_str!("../dashboard/index.html");
    Html(html)
}

/// Registration challenges live 5 minutes: enough to reach for a passkey.
const REGISTER_CHALLENGE_TTL_SECS: u64 = 300;

/// Purpose tag distinguishing registration challenges from other ceremonies.
const REGISTER_PURPOSE: &str = "register";

/// Base64url with no padding: the exact encoding WebAuthn clients produce.
fn b64url_encode(bytes: &[u8]) -> String {
    URL_SAFE_NO_PAD.encode(bytes)
}

/// One canonical spelling for a credential id. Decoding tolerates whitespace
/// and padding, but the stored primary key must not: two encodings of the same
/// credential could otherwise enroll twice and dodge the duplicate check.
fn canonical_credential_id(raw: &str) -> Result<String, AppError> {
    URL_SAFE_NO_PAD
        .decode(raw.trim().trim_end_matches('='))
        .map(|bytes| URL_SAFE_NO_PAD.encode(bytes))
        .map_err(|_| AppError::BadRequest("registration rejected".into()))
}

/// Body of POST /v1/passkeys/register/options.
#[derive(Deserialize)]
pub struct PasskeyOptionsRequest {
    /// Human account that will own the credential.
    pub principal_id: String,
}

/// Reply to POST /v1/passkeys/register/options.
#[derive(Serialize)]
pub struct PasskeyOptions {
    /// Opaque id the client must echo back on the register call.
    pub challenge_id: String,
    /// The 32-byte challenge, base64url without padding.
    pub challenge: String,
    /// WebAuthn relying-party id the browser must scope the credential to.
    pub rp_id: String,
    /// The user handle the browser stores: base64url of the principal id.
    pub user_id: String,
}

/// Body of POST /v1/passkeys/register: which challenge is being consumed and
/// the raw browser registration response.
#[derive(Deserialize)]
pub struct PasskeyRegisterRequest {
    /// Single-use id returned by the options endpoint.
    pub challenge_id: String,
    /// Browser response and the principal who requested registration.
    pub input: RegistrationInput,
}

/// Issue a single-use registration challenge (enrollment-key-gated), bound to
/// the principal it was minted for. Return the challenge as unpadded base64url.
pub async fn passkey_register_options(
    State(state): State<Arc<AppState>>,
    Extension(config): Extension<Arc<EnrollmentConfig>>,
    Json(body): Json<PasskeyOptionsRequest>,
) -> Result<Json<PasskeyOptions>, AppError> {
    let principal_id = body.principal_id.trim().to_string();
    if principal_id.is_empty() {
        return Err(AppError::BadRequest("principal_id required".into()));
    }
    let (challenge_id, challenge) = state
        .db
        .create_challenge(REGISTER_PURPOSE, &principal_id, REGISTER_CHALLENGE_TTL_SECS)
        .map_err(|_| AppError::Internal("passkey challenge store failed".into()))?;
    Ok(Json(PasskeyOptions {
        challenge_id,
        challenge: b64url_encode(&challenge),
        rp_id: config.rp_id.clone(),
        user_id: b64url_encode(principal_id.as_bytes()),
    }))
}

/// Verify and store a passkey registration (enrollment-key-gated). Steps, in
/// order: consume the single-use challenge bound to this principal, verify the
/// browser response purely in mandate-core, insert the canonical principal.
/// Every verification failure is a uniform 400 with no detail (nothing leaks
/// about why); a duplicate credential is 409.
pub async fn passkey_register(
    State(state): State<Arc<AppState>>,
    Extension(config): Extension<Arc<EnrollmentConfig>>,
    body: Bytes,
) -> Result<(StatusCode, Json<serde_json::Value>), AppError> {
    let parsed: PasskeyRegisterRequest = serde_json::from_slice(&body)
        .map_err(|_| AppError::BadRequest("registration rejected".into()))?;
    let principal_id = parsed.input.principal_id.trim().to_string();
    if principal_id.is_empty() {
        return Err(AppError::BadRequest("registration rejected".into()));
    }
    let now = mandates::unix_now();
    let Some(challenge) = state.db.take_challenge(
        parsed.challenge_id.trim(),
        REGISTER_PURPOSE,
        &principal_id,
        now,
    ) else {
        return Err(AppError::BadRequest("registration rejected".into()));
    };
    let mut principal =
        verify_registration(&parsed.input, &challenge, &config.rp_id, &config.origin)
            .map_err(|_| AppError::BadRequest("registration rejected".into()))?;
    // Bind the stored row to the same canonical values used by the challenge.
    principal.principal_id = principal_id;
    principal.credential_id = canonical_credential_id(&parsed.input.credential_id)?;
    let inserted = state
        .db
        .insert_passkey(&principal)
        .map_err(|_| AppError::Internal("passkey registration store failed".into()))?;
    if !inserted {
        return Ok((
            StatusCode::CONFLICT,
            Json(json!({ "error": "credential already registered" })),
        ));
    }
    tracing::info!("passkey registered");
    Ok((
        StatusCode::CREATED,
        Json(json!({
            "status": "registered",
            "credential_id": principal.credential_id,
        })),
    ))
}

/// The inline registration page served at GET /register. Plain HTML and JS:
/// no framework, no CDN. The human-only enrollment key lives only in this
/// tab's memory and is sent as the x-api-key header; it is never stored or
/// placed in a URL. The master key is deliberately not accepted here.
const REGISTRATION_PAGE: &str = r#"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>MandatePay passkey registration</title>
<style>
  body { font-family: system-ui, sans-serif; max-width: 32rem; margin: 3rem auto; padding: 0 1rem; }
  label { display: block; margin: 0.75rem 0; font-weight: 600; }
  input { display: block; width: 100%; margin-top: 0.25rem; padding: 0.5rem; box-sizing: border-box; }
  button { margin-top: 1rem; padding: 0.6rem 1.2rem; }
  pre { background: #f4f4f4; padding: 0.75rem; white-space: pre-wrap; word-break: break-all; min-height: 2rem; }
</style>
</head>
<body>
<h1>Register a passkey</h1>
<p>Creates a passkey bound to a principal id. The enrollment key is kept in
this tab only and sent as the x-api-key header; it is never stored or sent in a
URL. The server master key is not accepted here.</p>
<label>Enrollment key
  <input id="key" type="password" autocomplete="off">
</label>
<label>Principal id
  <input id="principal" type="text" autocomplete="off">
</label>
<button id="go">Register passkey</button>
<pre id="out">idle</pre>
<script>
"use strict";
const out = document.getElementById("out");

function log(message) {
  out.textContent = message;
}

// Base64url without padding: what the server expects for every field.
function b64url(bytes) {
  let binary = "";
  for (const byte of bytes) binary += String.fromCharCode(byte);
  return btoa(binary).replaceAll("+", "-").replaceAll("/", "_").replaceAll("=", "");
}

// Decode the server's base64url challenge into bytes the browser can use.
function bytesFromB64url(text) {
  let padded = text.replaceAll("-", "+").replaceAll("_", "/");
  while (padded.length % 4 !== 0) padded += "=";
  const raw = atob(padded);
  const bytes = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) bytes[i] = raw.charCodeAt(i);
  return bytes;
}

document.getElementById("go").addEventListener("click", async () => {
  const key = document.getElementById("key").value;
  const principalId = document.getElementById("principal").value.trim();
  if (!key || !principalId) {
    log("enrollment key and principal id are both required");
    return;
  }
  try {
    const optionsRes = await fetch("/v1/passkeys/register/options", {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": key },
      body: JSON.stringify({ principal_id: principalId })
    });
    if (!optionsRes.ok) {
      log("options request failed: HTTP " + optionsRes.status);
      return;
    }
    const options = await optionsRes.json();

    const credential = await navigator.credentials.create({
      publicKey: {
        challenge: bytesFromB64url(options.challenge),
        rp: { id: options.rp_id, name: "MandatePay" },
        user: {
          id: bytesFromB64url(options.user_id),
          name: principalId,
          displayName: principalId
        },
        pubKeyCredParams: [{ type: "public-key", alg: -7 }],
        authenticatorSelection: { userVerification: "required", residentKey: "preferred" },
        attestation: "none"
      }
    });

    const publicKey = credential.response.getPublicKey();
    if (!publicKey) {
      log("browser did not expose a public key (getPublicKey returned null)");
      return;
    }

    const input = {
      principal_id: principalId,
      credential_id: b64url(new Uint8Array(credential.rawId)),
      client_data_json: b64url(new Uint8Array(credential.response.clientDataJSON)),
      authenticator_data: b64url(new Uint8Array(credential.response.getAuthenticatorData())),
      public_key_spki: b64url(new Uint8Array(publicKey))
    };
    const registerRes = await fetch("/v1/passkeys/register", {
      method: "POST",
      headers: { "content-type": "application/json", "x-api-key": key },
      body: JSON.stringify({ challenge_id: options.challenge_id, input })
    });
    const text = await registerRes.text();
    log("HTTP " + registerRes.status + "\n" + text);
  } catch (error) {
    log("registration failed: " + error);
  }
});
</script>
</body>
</html>
"#;

/// Public registration page. The page itself holds no secrets: the enrollment
/// key is typed per registration and never leaves the tab except in the header.
/// It is never framed (clickjacking) and never cached (it handles a key).
pub async fn register_page() -> impl IntoResponse {
    (
        [
            (header::X_FRAME_OPTIONS, "DENY"),
            (
                header::CONTENT_SECURITY_POLICY,
                "frame-ancestors 'none'; base-uri 'none'",
            ),
            (header::CACHE_CONTROL, "no-store"),
        ],
        Html(REGISTRATION_PAGE),
    )
}

fn rejected_approval() -> AppError {
    AppError::BadRequest("approval rejected".into())
}

fn intent_owner(state: &AppState, headers: &axum::http::HeaderMap) -> Result<String, AppError> {
    extract_api_key(headers)
        .and_then(|key| state.db.intent_agent(&key))
        .ok_or_else(|| AppError::Unauthorized("agent key required".into()))
}

async fn request_intent(
    State(state): State<Arc<AppState>>,
    Extension(config): Extension<Arc<EnrollmentConfig>>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    let agent = intent_owner(&state, &headers)?;
    let mut intent: mandate_core::IntentMandate =
        serde_json::from_slice(&body).map_err(|_| rejected_approval())?;
    let now = mandates::unix_now();
    let valid_text = |s: &str| !s.is_empty() && s.trim() == s && !s.chars().any(char::is_control);
    if intent.version != mandate_core::VERSION
        || intent.currency != mandate_core::CURRENCY
        || intent.per_order_cap_minor == 0
        || intent.total_budget_minor < intent.per_order_cap_minor
        || intent.merchants.is_empty()
        || !intent.merchants.iter().all(|m| valid_text(m))
        || !valid_text(&intent.principal_id)
        || !valid_text(&intent.nonce)
        || intent.issued_at > now
        || intent.expires_at <= now
        || intent.expires_at > 253402300799
        || !valid_signing_key(&intent.agent_pubkey)
        || intent.total_budget_minor > i64::MAX as u64
        || !state.db.key_matches(&agent, &intent.agent_pubkey)?
        || config.origin.is_empty()
        || config.rp_id.is_empty()
    {
        return Err(rejected_approval());
    }
    // The link grants access to review and reject. Always generate the id server-side.
    intent.intent_id = mandates::try_new_token("int_", 32).map_err(|_| rejected_approval())?;
    state
        .db
        .create_intent(&agent, &intent, now)
        .ok_or_else(rejected_approval)?;
    let url = format!("{}/approve/{}", config.origin, intent.intent_id);
    if let (Ok(token), Ok(chat)) = (
        std::env::var("TELEGRAM_BOT_TOKEN"),
        std::env::var("TELEGRAM_CHAT_ID"),
    ) && !token.trim().is_empty()
        && !chat.trim().is_empty()
    {
        let text = url.clone();
        tokio::spawn(async move {
            if !notify_approval(&token, &chat, &text).await {
                tracing::warn!("approval notification failed");
            }
        });
    }
    Ok((
        StatusCode::CREATED,
        Json(json!({"intent_id":intent.intent_id,"approve_url":url})),
    ))
}

async fn notify_approval(token: &str, chat: &str, url: &str) -> bool {
    send_notification("https://api.telegram.org", token, chat, url).await
}

async fn send_notification(base: &str, token: &str, chat: &str, url: &str) -> bool {
    let Ok(client) = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(5))
        .build()
    else {
        return false;
    };
    client
        .post(format!("{base}/bot{token}/sendMessage"))
        .json(&json!({"chat_id":chat,"text":url}))
        .send()
        .await
        .is_ok_and(|r| r.status().is_success())
}

async fn intent_status(
    State(state): State<Arc<AppState>>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
) -> Result<impl IntoResponse, AppError> {
    let agent = intent_owner(&state, &headers)?;
    let row = state
        .db
        .get_intent(&id, mandates::unix_now())
        .filter(|r| r.agent_id == agent)
        .ok_or_else(|| AppError::NotFound("intent".into()))?;
    Ok((
        [(header::CACHE_CONTROL, "no-store")],
        Json(json!({"status":row.status,"intent_hash":hex::encode(row.hash)})),
    ))
}

async fn decide(
    State(state): State<Arc<AppState>>,
    Extension(config): Extension<Arc<EnrollmentConfig>>,
    Path(id): Path<String>,
    headers: axum::http::HeaderMap,
    body: Bytes,
) -> Result<impl IntoResponse, AppError> {
    use mandate_core::{ApprovalVerifier, PasskeyAssertion, PrincipalApproval};
    if !headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .is_some_and(|t| t == "application/json")
        || headers
            .get(header::ORIGIN)
            .is_some_and(|o| o != config.origin.as_str())
    {
        return Err(rejected_approval());
    }
    let row = state
        .db
        .get_intent(&id, mandates::unix_now())
        .filter(|r| r.status == "pending")
        .ok_or_else(rejected_approval)?;
    let data: serde_json::Value = serde_json::from_slice(&body).map_err(|_| rejected_approval())?;
    let assertion = if data == json!({"reject":true}) {
        None
    } else {
        let input: PasskeyAssertion =
            serde_json::from_slice(&body).map_err(|_| rejected_approval())?;
        let principal = state
            .db
            .get_passkey(&input.credential_id)
            .ok()
            .flatten()
            .filter(|p| {
                p.principal_id == row.intent.principal_id
                    && p.rp_id == config.rp_id
                    && p.origin == config.origin
            })
            .ok_or_else(rejected_approval)?;
        let approval = PrincipalApproval {
            principal_id: row.intent.principal_id.clone(),
            signature: base64::engine::general_purpose::STANDARD.encode(&body),
        };
        principal
            .verify(&row.hash, &approval)
            .map_err(|_| rejected_approval())?;
        Some(serde_json::to_string(&approval).map_err(|_| rejected_approval())?)
    };
    if !state
        .db
        .decide_intent(&row, assertion.as_deref(), mandates::unix_now())
    {
        return Err(rejected_approval());
    }
    Ok(Json(
        json!({"status":if assertion.is_some(){"approved"}else{"rejected"}}),
    ))
}

async fn approval_page(
    State(state): State<Arc<AppState>>,
    Extension(config): Extension<Arc<EnrollmentConfig>>,
    Path(id): Path<String>,
) -> Result<impl IntoResponse, AppError> {
    let row = state
        .db
        .get_intent(&id, mandates::unix_now())
        .filter(|r| r.status == "pending")
        .ok_or_else(rejected_approval)?;
    let i = &row.intent;
    let credentials = state
        .db
        .approval_credentials(&i.principal_id, &config.rp_id, &config.origin)
        .ok_or_else(rejected_approval)?;
    let money = |v: u64| format!("₹{}.{:02}", v / 100, v % 100);
    let payload = json!({"agent":row.agent_id,"key":i.agent_pubkey,"principal":i.principal_id,"merchants":i.merchants,
        "limit":money(i.per_order_cap_minor),"budget":money(i.total_budget_minor),"expiry":i.expires_at,"deadline":row.deadline,
        "challenge":b64url_encode(&row.hash),"rp":config.rp_id,"ids":credentials});
    let html = APPROVAL_PAGE.replace("__DATA__", &b64url_encode(payload.to_string().as_bytes()));
    Ok((
        [
            (header::CACHE_CONTROL, "no-store"),
            (header::REFERRER_POLICY, "no-referrer"),
            (
                header::CONTENT_SECURITY_POLICY,
                "default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'",
            ),
        ],
        Html(html),
    ))
}

const APPROVAL_PAGE: &str = r#"<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>Review intent · MandatePay</title>
<style>
body{font:17px/1.45 system-ui;margin:2rem auto;max-width:29rem;padding:0 1.2rem;color:#172b36}
h1{font-size:1.65rem}dt{font-size:.84rem;color:#526270;margin-top:.9rem}
dd{margin:0;font-weight:600;overflow-wrap:anywhere;unicode-bidi:plaintext}
button{font:inherit;padding:.8rem;border:1px solid #12624f;border-radius:.5rem;background:white;color:#12624f}
#approve{background:#12624f;color:white}button:disabled{opacity:.55}
</style>
<body><strong>MandatePay</strong><h1>Review spending request</h1>
<dl id="terms"></dl>
<button id="approve">Approve with passkey</button> <button id="reject">Reject</button>
<p role="status" id="result"></p>
<script>
const decode=s=>Uint8Array.from(atob(s.replaceAll('-','+').replaceAll('_','/')),c=>c.charCodeAt(0));
const encode=b=>btoa(String.fromCharCode(...new Uint8Array(b))).replaceAll('+','-').replaceAll('/','_').replaceAll('=','');
const data=JSON.parse(new TextDecoder().decode(decode('__DATA__')));
const date=t=>new Date(t*1000).toLocaleString('en-IN',{timeZone:'Asia/Kolkata'})+' IST';
function show(name,value){
 const dt=document.createElement('dt'),dd=document.createElement('dd');
 dt.textContent=name;dd.textContent=value;document.querySelector('#terms').append(dt,dd);
}
show('Agent',data.agent);show('Principal',data.principal);
for(const m of data.merchants)show('Merchant',m);
show('Per order',data.limit);show('Total budget',data.budget);
show('Mandate expires',date(data.expiry));show('Respond by',date(data.deadline));show('Agent public key',data.key);
const yes=document.querySelector('#approve'),no=document.querySelector('#reject'),msg=document.querySelector('#result');
if(!data.ids.length){yes.disabled=true;msg.textContent='No registered passkey for this account.'}
async function submit(approve){
 yes.disabled=no.disabled=true;
 try{
 let body={reject:true};
 if(approve){
 const c=await navigator.credentials.get({publicKey:{rpId:data.rp,challenge:decode(data.challenge),userVerification:'required',
 allowCredentials:data.ids.map(id=>({type:'public-key',id:decode(id)}))}});
 body={credential_id:encode(c.rawId),client_data_json:encode(c.response.clientDataJSON),
 authenticator_data:encode(c.response.authenticatorData),signature:encode(c.response.signature)};
 }
 const r=await fetch(location.pathname,{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify(body)});
 if(!r.ok)throw Error();
 msg.textContent=approve?'Approved':'Rejected';
 }catch{msg.textContent='Decision failed. Reload to check the request.'}
}
yes.onclick=()=>submit(true);no.onclick=()=>submit(false);
</script></body></html>"#;

// Allow https://*.vercel.app frontend to call this API when deployed separately.
// Permissive * is intentional for Buildathon demo; tighten to exact origin in prod.
async fn cors_middleware(req: Request, next: Next) -> impl IntoResponse {
    if req.method() == Method::OPTIONS {
        return (
            [
                ("access-control-allow-origin", "*"),
                (
                    "access-control-allow-methods",
                    "GET,POST,PATCH,DELETE,OPTIONS",
                ),
                (
                    "access-control-allow-headers",
                    "content-type,authorization,x-api-key",
                ),
                ("access-control-max-age", "86400"),
            ],
            "",
        )
            .into_response();
    }
    let mut res = next.run(req).await.into_response();
    let h = res.headers_mut();
    h.insert("access-control-allow-origin", HeaderValue::from_static("*"));
    h.insert(
        "access-control-allow-methods",
        HeaderValue::from_static("GET,POST,PATCH,DELETE,OPTIONS"),
    );
    h.insert(
        "access-control-allow-headers",
        HeaderValue::from_static("content-type,authorization,x-api-key"),
    );
    res
}

/// Build the API with passkey enrollment disabled.
pub fn build_router(state: Arc<AppState>) -> Router {
    build_router_with_enrollment(state, EnrollmentConfig::default())
}

/// Build the API with explicit, server-only WebAuthn registration settings.
pub fn build_router_with_enrollment(state: Arc<AppState>, config: EnrollmentConfig) -> Router {
    // Agent routes resolve the owner from the key inside each handler.
    // Agent list requires the master key, matching single-agent reads.
    let master_protected = Router::new()
        .route("/v1/decisions", get(list_decisions))
        .route("/v1/decisions/{id}", get(get_decision))
        .route("/v1/decisions/{id}/verify", get(verify_decision))
        .route("/v1/chain/verify", get(chain_verify))
        .route("/v1/stats", get(ledger_stats))
        .route("/v1/metrics", get(ledger_stats))
        .route("/v1/agents", post(create_agent).get(list_agents))
        .route(
            "/v1/agents/{id}",
            get(get_agent).patch(update_agent).delete(delete_agent),
        )
        .route(
            "/v1/agents/{id}/signing-key",
            axum::routing::put(bind_signing_key),
        )
        .route("/v1/agents/{id}/rotate", post(rotate_agent_key))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_api_key,
        ));

    // Human-only passkey enrollment. Separate from the master key on purpose:
    // agent processes hold the master key for bootstrap, never this one.
    let enroll_protected = Router::new()
        .route(
            "/v1/passkeys/register/options",
            post(passkey_register_options),
        )
        .route("/v1/passkeys/register", post(passkey_register))
        .route_layer(axum::middleware::from_fn_with_state(
            state.clone(),
            require_enroll_key,
        ))
        .route("/v1/checkout", post(checkout))
        .route("/v1/intents", post(request_intent))
        .route("/v1/intents/{id}", get(intent_status))
        .route("/approve/{id}", get(approval_page).post(decide))
        .layer(Extension(Arc::new(config)));

    // Public dashboard shell. Ledger and agent data require the master key.
    Router::new()
        .route("/", get(dashboard))
        .route("/register", get(register_page))
        .route("/health", get(health))
        .route("/v1/verify", post(verify_mandate))
        .merge(master_protected)
        .merge(enroll_protected)
        .layer(axum::middleware::map_response(redact_extractor_error))
        .layer(axum::middleware::from_fn(cors_middleware))
        .with_state(state)
}

// Axum's default extractor errors may echo user-supplied JSON or query values.
async fn redact_extractor_error(response: axum::response::Response) -> axum::response::Response {
    if response.status().is_client_error()
        && response
            .headers()
            .get(header::CONTENT_TYPE)
            .is_some_and(|v| v.as_bytes().starts_with(b"text/plain"))
    {
        return (response.status(), Json(json!({"error":"request rejected"}))).into_response();
    }
    response
}

#[cfg(test)]
mod telegram_tests {
    use super::*;

    async fn deliver(status: StatusCode) -> std::io::Result<bool> {
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await?;
        let base = format!("http://{}", listener.local_addr()?);
        let (tx, mut rx) = tokio::sync::mpsc::channel(1);
        let router = axum::Router::new().route(
            "/botdummy/sendMessage",
            post(move |Json(payload): Json<serde_json::Value>| async move {
                let _ = tx.send(payload).await;
                (status, Json(json!({"ok": status.is_success()})))
            }),
        );
        let server = tokio::spawn(async move { axum::serve(listener, router).await });
        let link = "https://example.invalid/approve/int_demo";
        let sent = send_notification(&base, "dummy", "123", link).await;
        server.abort();
        assert_eq!(
            rx.try_recv().ok(),
            Some(json!({"chat_id":"123","text":link}))
        );
        Ok(sent)
    }

    #[tokio::test]
    async fn sends_only_approval_link_to_configured_chat() -> std::io::Result<()> {
        assert!(deliver(StatusCode::OK).await?);
        Ok(())
    }

    #[tokio::test]
    async fn reports_rejected_and_rate_limited_requests() -> std::io::Result<()> {
        for status in [StatusCode::FORBIDDEN, StatusCode::TOO_MANY_REQUESTS] {
            assert!(!deliver(status).await?);
        }
        Ok(())
    }
}
