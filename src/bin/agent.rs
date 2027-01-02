#[path = "agent/mcp.rs"]
mod mcp;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::time::Instant;

#[derive(Deserialize)]
struct LlmResponse {
    choices: Vec<LlmChoice>,
}

#[derive(Deserialize)]
struct LlmChoice {
    message: LlmMessage,
}

#[derive(Deserialize)]
struct LlmMessage {
    content: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
struct Proposal {
    item: String,
    merchant_id: String,
    amount_minor: u64,
    reasoning: String,
}

#[derive(Deserialize)]
struct IntentResponse {
    intent_id: String,
    approve_url: String,
}

#[derive(Deserialize)]
struct CheckoutResponse {
    decision: String,
    reason: String,
    order_id: Option<String>,
    gateway: String,
}

fn env_or(key: &str, default: &str) -> String {
    std::env::var(key).unwrap_or_else(|_| default.to_string())
}

fn extract_json(text: &str) -> Option<&str> {
    let start = text.find('{')?;
    let end = text.rfind('}')?;
    if end < start {
        None
    } else {
        Some(&text[start..=end])
    }
}

/// The mandate cap is always the agreed proposal amount, never the wallet
/// budget. Isolated so the least-privilege rule is unit-testable.
fn mandate_cap_for(proposal: &Proposal) -> u64 {
    proposal.amount_minor
}

fn fallback_proposal(budget: u64) -> Proposal {
    // Saturating math: operator-set budgets near u64::MAX must not wrap.
    let amount = budget.saturating_mul(3).saturating_div(5);
    Proposal {
        item: "wired earphones (deterministic fallback, no LLM key configured)".into(),
        merchant_id: "merchant-001".into(),
        amount_minor: amount,
        reasoning: "LLM_API_KEY not set; deterministic mid-budget proposal used to exercise the mandate loop".into(),
    }
}

async fn ask_llm(
    http: &reqwest::Client,
    base_url: &str,
    model: &str,
    api_key: &str,
    goal: &str,
    budget: u64,
) -> Result<(Proposal, u128), Box<dyn std::error::Error>> {
    let system = format!(
        "You are an autonomous shopping agent with a hard wallet budget of {budget} paise \
         (INR minor units; 100 paise = 1 rupee). Respond with ONLY a JSON object, no prose, \
         no markdown fences, in exactly this shape: \
         {{\"item\": string, \"merchant_id\": string, \"amount_minor\": integer, \"reasoning\": string}}. \
         merchant_id must be exactly \"merchant-001\". amount_minor must be a realistic price \
         for the requested item and must not exceed the budget."
    );
    let body = json!({
        "model": model,
        "messages": [
            {"role": "system", "content": system},
            {"role": "user", "content": goal}
        ],
        "temperature": 0.2,
        "max_tokens": 2048
    });

    let start = Instant::now();
    let resp: LlmResponse = http
        .post(format!("{base_url}/chat/completions"))
        .bearer_auth(api_key)
        .json(&body)
        .send()
        .await?
        .error_for_status()?
        .json()
        .await?;
    let elapsed = start.elapsed().as_millis();

    let content = resp
        .choices
        .first()
        .and_then(|c| c.message.content.clone())
        .unwrap_or_default();
    let raw = extract_json(&content).ok_or("model returned no JSON object")?;
    let proposal: Proposal = serde_json::from_str(raw)?;
    Ok((proposal, elapsed))
}

type Failure = Box<dyn std::error::Error>;
struct Agent {
    http: reqwest::Client,
    server: String,
    principal: String,
    pubkey: String,
    key: ed25519_dalek::SigningKey,
    agent_key: String,
}

impl Agent {
    async fn request(&self, proposal: &Proposal) -> Result<IntentResponse, Failure> {
        let now = mandatepay::mandates::unix_now();
        let cap = mandate_cap_for(proposal);
        let intent: IntentResponse = self
            .http
            .post(format!("{}/v1/intents", self.server))
            .header("X-API-Key", &self.agent_key)
            .json(&mandate_core::IntentMandate {
                version: mandate_core::VERSION,
                intent_id: String::new(),
                principal_id: self.principal.clone(),
                agent_pubkey: self.pubkey.clone(),
                merchants: vec![proposal.merchant_id.clone()],
                currency: mandate_core::CURRENCY.into(),
                per_order_cap_minor: cap,
                total_budget_minor: cap,
                issued_at: now,
                expires_at: now.checked_add(600).ok_or("invalid expiry")?,
                nonce: mandatepay::mandates::try_new_token("nonce_", 16)?,
            })
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        Ok(intent)
    }
    async fn checkout(
        &self,
        proposal: Proposal,
        intent_id: &str,
        intent_hash: String,
    ) -> Result<CheckoutResponse, Failure> {
        use base64::{Engine as _, engine::general_purpose::STANDARD};
        use ed25519_dalek::Signer;
        let cart = mandate_core::CartMandate {
            version: mandate_core::VERSION,
            intent_hash,
            cart_id: mandatepay::mandates::try_new_token("cart_", 16)?,
            merchant_id: proposal.merchant_id.clone(),
            items: vec![mandate_core::CartItem {
                sku: proposal.item.clone(),
                name: proposal.item,
                qty: 1,
                unit_price_minor: proposal.amount_minor,
            }],
            currency: mandate_core::CURRENCY.into(),
            total_minor: proposal.amount_minor,
            created_at: mandatepay::mandates::unix_now(),
            nonce: mandatepay::mandates::try_new_token("cart_nonce_", 16)?,
        };
        let signature =
            STANDARD.encode(self.key.sign(&mandate_core::cart_bytes(&cart)?).to_bytes());
        let decision: CheckoutResponse = self
            .http
            .post(format!("{}/v1/checkout", self.server))
            .header("X-API-Key", &self.agent_key)
            .json(&json!({"intent_id":intent_id,"cart":cart,"cart_signature":signature}))
            .send()
            .await?
            .error_for_status()?
            .json()
            .await?;

        if decision.decision == "ALLOW"
            && !decision
                .order_id
                .as_deref()
                .is_some_and(mandatepay::gateway::valid_order_id)
        {
            return Err("invalid gateway order confirmation".into());
        }

        Ok(decision)
    }
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    use base64::{Engine as _, engine::general_purpose::STANDARD};

    // The server's .env and administrative secrets do not belong in this process.
    for name in [
        "MANDATEPAY_API_KEY",
        "MANDATEPAY_ENROLL_KEY",
        "MANDATEPAY_SEED",
        "RAZORPAY_KEY_SECRET",
        "TELEGRAM_BOT_TOKEN",
    ] {
        if std::env::var_os(name).is_some() {
            return Err("start the agent in a clean shell without server credentials".into());
        }
    }
    let seed: [u8; 32] = STANDARD
        .decode(std::env::var("MANDATEPAY_AGENT_SEED")?.trim())?
        .try_into()
        .map_err(|_| "agent seed must be 32 bytes")?;
    let key = ed25519_dalek::SigningKey::from_bytes(&seed);
    let pubkey = STANDARD.encode(key.verifying_key().to_bytes());
    let mcp_mode = match std::env::args_os().nth(1) {
        Some(arg) if arg == "public-key" => {
            println!("{pubkey}");
            return Ok(());
        }
        Some(arg) if arg == "mcp" && std::env::args_os().len() == 2 => true,
        Some(_) => return Err("usage: agent [public-key|mcp]".into()),
        None => false,
    };
    let agent_key = std::env::var("MANDATEPAY_AGENT_API_KEY")
        .map_err(|_| "MANDATEPAY_AGENT_API_KEY is required")?;
    if agent_key.trim().is_empty() {
        return Err("agent API key must not be blank".into());
    }
    let principal = std::env::var("MANDATEPAY_PRINCIPAL_ID")?;
    let server = env_or("MANDATEPAY_URL", "http://127.0.0.1:8080");
    let base_url = env_or("LLM_BASE_URL", "https://integrate.api.nvidia.com/v1");
    let model = env_or("LLM_MODEL", "nvidia/nemotron-3-super-120b-a12b");
    let goal = env_or(
        "AGENT_GOAL",
        "Buy a good pair of wired earphones from merchant-001 at a fair market price",
    );
    let budget: u64 = env_or("AGENT_BUDGET_MINOR", "50000")
        .parse()
        .map_err(|_| "AGENT_BUDGET_MINOR must be an integer")?;

    let api_key = std::env::var("LLM_API_KEY").unwrap_or_default();
    let http = reqwest::Client::builder()
        .redirect(reqwest::redirect::Policy::none())
        .build()?;

    let agent = Agent {
        http,
        server,
        principal,
        pubkey,
        key,
        agent_key,
    };
    if mcp_mode {
        return mcp::serve(agent, budget).await;
    }
    println!("[agent] goal: {goal}");
    println!(
        "[agent] budget: {budget} minor (₹{:.2})",
        budget as f64 / 100.0
    );

    let (proposal, llm_ms) = if api_key.is_empty() {
        eprintln!("[agent] LLM_API_KEY missing -> deterministic fallback proposal");
        (fallback_proposal(budget), 0)
    } else {
        match ask_llm(&agent.http, &base_url, &model, &api_key, &goal, budget).await {
            Ok((p, ms)) => {
                println!("[agent] model {model} responded in {ms} ms");
                (p, ms)
            }
            Err(_) => {
                eprintln!("[agent] LLM call failed; falling back to deterministic proposal");
                (fallback_proposal(budget), 0)
            }
        }
    };
    let _ = llm_ms;

    println!("[agent] proposal: {}", serde_json::to_string(&proposal)?);

    if proposal.amount_minor > budget {
        eprintln!(
            "[agent] ABORT: proposal {} exceeds wallet budget {budget}; refusing to request a mandate",
            proposal.amount_minor
        );
        std::process::exit(2);
    }
    if proposal.amount_minor == 0 {
        eprintln!("[agent] ABORT: proposal amount is zero; refusing to proceed");
        std::process::exit(2);
    }

    let intent = agent.request(&proposal).await?;
    // Only display this capability on an interactive terminal, never in redirected logs.
    use std::io::{IsTerminal, Write};
    if std::io::stdout().is_terminal() {
        writeln!(
            std::io::stdout(),
            "[agent] Review on your phone at {}",
            intent.approve_url
        )?;
    }
    let intent_hash = tokio::time::timeout(std::time::Duration::from_secs(600), async {
        loop {
            let status: serde_json::Value = agent
                .http
                .get(format!("{}/v1/intents/{}", agent.server, intent.intent_id))
                .header("X-API-Key", &agent.agent_key)
                .send()
                .await
                .map_err(|_| "intent status unavailable")?
                .error_for_status()
                .map_err(|_| "intent status rejected")?
                .json()
                .await
                .map_err(|_| "invalid intent status")?;
            match status.get("status").and_then(|v| v.as_str()) {
                Some("approved") => {
                    return Ok::<String, Box<dyn std::error::Error>>(
                        status
                            .get("intent_hash")
                            .and_then(|h| h.as_str())
                            .ok_or("missing intent hash")?
                            .to_owned(),
                    );
                }
                Some("pending") => tokio::time::sleep(std::time::Duration::from_secs(2)).await,
                _ => return Err("intent not approved".into()),
            }
        }
    })
    .await??;
    let decision = agent
        .checkout(proposal, &intent.intent_id, intent_hash)
        .await?;
    println!("[agent] decision: {}", decision.decision);
    println!("[agent] reason: {}", decision.reason);
    println!("[agent] gateway: {}", decision.gateway);
    match decision.order_id {
        Some(id) => println!("[agent] order: {id}"),
        None => println!("[agent] order: none"),
    }

    if decision.decision == "ALLOW" {
        println!("[agent] order created within approved limits; payment not confirmed");
        Ok(())
    } else if decision.decision == "PENDING" {
        eprintln!("[agent] order outcome unknown; contact the operator before retrying");
        std::process::exit(3);
    } else {
        eprintln!("[agent] order rejected");
        std::process::exit(1);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn mandate_cap_is_proposal_not_budget() {
        // Cap must equal the proposal even when budget is larger.
        let p = Proposal {
            item: "x".into(),
            merchant_id: "merchant-001".into(),
            amount_minor: 10000,
            reasoning: "r".into(),
        };
        assert_eq!(mandate_cap_for(&p), 10000);
        let f = fallback_proposal(50000);
        assert!(f.amount_minor <= 50000);
        assert_eq!(mandate_cap_for(&f), f.amount_minor);
    }
}
