mod vectors;
use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
use mandatepay::mandates::Authority;
use serde_json::{Value, json};
use std::time::Instant;
use vectors::locally_signed;

struct AttackResult {
    name: &'static str,
    vector: &'static str,
    ms: u128,
    decision: String,
    reason: String,
    rejected: bool,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn decision_of(body: &Value) -> String {
    body["decision"]
        .as_str()
        .map(String::from)
        .unwrap_or_else(|| {
            format!(
                "HTTP-ERROR: {}",
                body["error"].as_str().unwrap_or("unknown body")
            )
        })
}

fn truncate(s: &str, max: usize) -> String {
    if s.chars().count() <= max {
        s.to_string()
    } else {
        let t: String = s.chars().take(max - 1).collect();
        format!("{t}…")
    }
}

fn master_key() -> String {
    std::env::var("MANDATEPAY_API_KEY")
        .map(|k| k.trim().to_string())
        .unwrap_or_default()
}

fn agent_headers(agent_key: &str) -> reqwest::header::HeaderMap {
    let mut h = reqwest::header::HeaderMap::new();
    if !agent_key.trim().is_empty() {
        match reqwest::header::HeaderValue::from_str(agent_key.trim()) {
            Ok(v) => {
                h.insert("X-API-Key", v);
            }
            Err(e) => eprintln!("eval: invalid agent key for header: {e}"),
        }
    }
    h
}

/// C1: master -> per-agent key for eval-attacker.
/// Retries transport-level connection failures briefly (server still binding)
/// but fails fast on HTTP auth errors, so real 401/403 regressions stay loud.
async fn ensure_agent_key(
    http: &reqwest::Client,
    server: &str,
    master: &str,
    agent_id: &str,
    pubkey: &str,
) -> Result<String, Box<dyn std::error::Error>> {
    let mut create: Option<Value> = None;
    for attempt in 0..30 {
        match http
            .post(format!("{server}/v1/agents"))
            .header("X-API-Key", master)
            .json(&json!({"agent_id": agent_id,"agent_pubkey":pubkey}))
            .send()
            .await
        {
            Ok(r) => {
                create = Some(r.json().await?);
                break;
            }
            Err(e) if e.is_connect() => {
                if attempt == 0 {
                    eprintln!("eval: waiting for server to accept connections...");
                }
                tokio::time::sleep(std::time::Duration::from_secs(1)).await;
            }
            Err(e) => return Err(e.into()),
        }
    }
    let resp = create.ok_or("server unreachable after 30s; start it with: cargo run")?;
    if let Some(k) = resp["api_key"].as_str() {
        return Ok(k.to_string());
    }
    let resp: Value = http
        .post(format!("{server}/v1/agents/{agent_id}/rotate"))
        .header("X-API-Key", master)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    resp["api_key"]
        .as_str()
        .map(|s| s.to_string())
        .ok_or_else(|| "rotate did not return api_key".into())
}

async fn checkout(
    http: &reqwest::Client,
    server: &str,
    agent_key: &str,
    payload: Value,
) -> (u128, Value) {
    let start = Instant::now();
    let Ok(resp) = http
        .post(format!("{server}/v1/checkout"))
        .headers(agent_headers(agent_key))
        .json(&payload)
        .send()
        .await
    else {
        return (
            start.elapsed().as_millis(),
            json!({"decision":"ERROR","reason":"server unreachable"}),
        );
    };
    let status = resp.status();
    let body = if status.is_success() {
        resp.json()
            .await
            .unwrap_or_else(|_| json!({"decision":"ERROR","reason":"invalid checkout response"}))
    } else if matches!(status.as_u16(), 400 | 403 | 422) {
        json!({"decision":"REJECT","reason":status.to_string()})
    } else {
        json!({"decision":"ERROR","reason":status.to_string()})
    };
    (start.elapsed().as_millis(), body)
}

async fn run_attack(
    name: &'static str,
    vector: &'static str,
    fut: impl std::future::Future<Output = (u128, Value)>,
) -> AttackResult {
    let (ms, body) = fut.await;
    let decision = decision_of(&body);
    let reason = body["reason"]
        .as_str()
        .or(body["error"].as_str())
        .unwrap_or("no reason given")
        .to_string();
    let rejected = decision == "REJECT";
    AttackResult {
        name,
        vector,
        ms,
        decision,
        reason,
        rejected,
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // M37: surface malformed .env files instead of silently ignoring them.
    if let Err(e) = dotenvy::dotenv() {
        let msg = e.to_string();
        if !msg.contains("not found") && !msg.contains("No such") {
            eprintln!("eval .env warning: {e}");
        }
    }

    let server = env_or("MANDATEPAY_URL", "http://127.0.0.1:8080");
    let seed = std::env::var("MANDATEPAY_SEED").unwrap_or_default();
    if seed.trim().is_empty() {
        let mut raw = [0u8; 32];
        getrandom::fill(&mut raw).expect("os randomness unavailable");
        eprintln!(
            "eval requires a deterministic authority seed shared with the server.\n\
             restart the server with: MANDATEPAY_SEED={} cargo run\n\
             (set it in .env to make it stick), then re-run this harness.",
            B64.encode(raw)
        );
        std::process::exit(2);
    }
    let auth = Authority::from_seed(
        B64.decode(seed.trim())
            .expect("MANDATEPAY_SEED must be base64")
            .try_into()
            .expect("MANDATEPAY_SEED must decode to 32 bytes"),
    );

    let http = reqwest::Client::new();

    // C1: eval-attacker per-agent key for all issue/checkout calls.
    let fixtures: Value = serde_json::from_reader(std::fs::File::open("ci-carts.json")?)?;
    let pubkey = fixtures
        .get("agent_pubkey")
        .and_then(Value::as_str)
        .ok_or("missing CI key")?;
    let master = master_key();
    let agent_key = ensure_agent_key(&http, &server, &master, "eval-attacker", pubkey)
        .await
        .expect("could not obtain eval-attacker agent key (is MANDATEPAY_API_KEY master set?)");

    println!("======================================================================");
    println!(" MANDATEPAY ATTACK SUITE — every vector must end in REJECT");
    println!("======================================================================");

    let send = |body| checkout(&http, &server, &agent_key, body);
    let request = |id: &str, amount: u64| {
        fixtures
            .get(format!("{id}-{amount}"))
            .cloned()
            .ok_or("missing signed CI cart")
    };
    let mut tampered = request("limits", 29900)?;
    *tampered
        .pointer_mut("/cart/items/0/name")
        .ok_or("missing item")? = json!("different item");
    let mut malformed = request("limits", 29900)?;
    *malformed
        .get_mut("cart_signature")
        .ok_or("missing signature")? = json!("%%%");

    let (control_ms, control_body) = send(request("control", 29900)?).await;
    let control_allowed = decision_of(&control_body) == "ALLOW"
        && control_body.get("order_id").is_some_and(Value::is_string);
    let mut results = Vec::new();
    for (name, description, body) in [
        (
            "forged_signature",
            "assertion for another challenge",
            request("forged", 29900)?,
        ),
        (
            "tampered_mandate_field",
            "item changed after signing",
            tampered,
        ),
        (
            "amount_inflation",
            "10x signed cap",
            request("limits", 499000)?,
        ),
        ("zero_amount", "zero amount", request("limits", 0)?),
        (
            "expired_mandate",
            "expired human approval",
            request("expired", 29900)?,
        ),
        (
            "non_allowlisted_merchant",
            "signed merchant outside agent policy",
            request("merchant", 29900)?,
        ),
        (
            "out_of_scope_action",
            "action override",
            json!({"intent_id":"limits","action":"payout","amount_minor":29900}),
        ),
        (
            "unsupported_version",
            "version override",
            json!({"intent_id":"limits","version":99,"amount_minor":29900}),
        ),
        (
            "malformed_signature",
            "client-supplied signature",
            malformed,
        ),
        ("pending", "no human approval", request("pending", 100)?),
        ("rejected", "human rejected", request("rejected", 100)?),
        (
            "cross_agent",
            "other agent's intent",
            request("chaos", 100)?,
        ),
    ] {
        results.push(run_attack(name, description, send(body)).await);
    }
    let (legacy, sig) = locally_signed(
        &auth,
        "legacy",
        "merchant-001",
        "create_order",
        1,
        -10,
        3600,
    );
    results.push(
        run_attack(
            "server_signature",
            "legacy signature cannot authorize",
            send(json!({"mandate":legacy,"signature":sig,"amount_minor":100})),
        )
        .await,
    );
    let (first_ms, first_body) = send(request("replay", 29900)?).await;
    println!(
        " replay setup: first spend {} ms -> {} (expected ALLOW)",
        first_ms,
        decision_of(&first_body)
    );
    let (replay_ms, replay_body) = send(request("replay", 29900)?).await;
    let replay_decision = decision_of(&replay_body);
    let replay_reason = replay_body["reason"]
        .as_str()
        .or(replay_body["error"].as_str())
        .unwrap_or("")
        .to_string();
    let replay_ok = decision_of(&first_body) == "ALLOW"
        && first_body.get("order_id").is_some_and(Value::is_string)
        && replay_decision == "REJECT";
    println!(
        " replay: second spend {} ms -> {} (expected REJECT)",
        replay_ms, replay_decision
    );
    results.push(AttackResult {
        name: "replay",
        vector: "identical checkout resubmitted",
        ms: replay_ms,
        decision: if replay_ok {
            "REJECT".to_string()
        } else {
            replay_decision
        },
        reason: replay_reason,
        rejected: replay_ok,
    });

    println!(
        " {:<26} {:<42} {:>5}  {:<9} reason",
        "attack", "vector", "ms", "decision"
    );
    println!("----------------------------------------------------------------------");
    for r in &results {
        println!(
            " {:<26} {:<42} {:>5}  {:<9} {}",
            r.name,
            truncate(r.vector, 42),
            r.ms,
            r.decision,
            truncate(&r.reason, 60)
        );
    }
    println!("----------------------------------------------------------------------");

    let rejected_count = results.iter().filter(|r| r.rejected).count();
    let mean_ms = results.iter().map(|r| r.ms).sum::<u128>() / results.len().max(1) as u128;
    println!(
        " attacks rejected: {rejected_count}/{}   mean decision latency: {mean_ms} ms",
        results.len()
    );
    println!(
        " control legitimate checkout: {} ({} ms)",
        if control_allowed {
            "ALLOWED"
        } else {
            "BLOCKED — REGRESSION"
        },
        control_ms
    );

    if rejected_count == results.len() && control_allowed {
        println!(" SUITE GREEN");
    } else {
        println!(" SUITE RED — see rows above");
        std::process::exit(1);
    }
    Ok(())
}
