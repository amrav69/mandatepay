//! Stdio-only MCP adapter. One immutable purchase per child process.
use super::{Agent, Failure, Proposal};
use serde::Deserialize;
use serde_json::{Value, json};
use std::io::{BufRead, Read, Write};

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Purchase {
    merchant_id: String,
    item: String,
    amount_minor: u64,
}

struct Order {
    proposal: Proposal,
    intent_id: String,
    handle: String,
    submitted: bool,
}

struct Session {
    agent: Agent,
    budget: u64,
    order: Option<Order>,
}

fn tools(budget: u64) -> Value {
    let lookup = json!({"type":"object","properties":{"handle":{"type":"string"}},
        "required":["handle"],"additionalProperties":false});
    json!({"tools":[
        {"name":"request_approval","description":"Request one INR order. Amount in paise. Human approves separately. One request per session.",
         "inputSchema":{"type":"object","properties":{
            "merchant_id":{"type":"string","minLength":1,"maxLength":128},
            "item":{"type":"string","minLength":1,"maxLength":128},
            "amount_minor":{"type":"integer","minimum":1,"maximum":budget}},
            "required":["merchant_id","item","amount_minor"],"additionalProperties":false}},
        {"name":"approval_status","description":"Check human approval for the returned handle.", "inputSchema":lookup},
        {"name":"checkout","description":"Submit the unchanged approved order once. Does not confirm payment. Never retry an uncertain outcome.","inputSchema":lookup}
    ]})
}

impl Session {
    async fn call(&mut self, name: &str, args: &Value) -> Result<Value, &'static str> {
        if name == "request_approval" {
            if self.order.is_some() {
                return Err("One request per session");
            }
            let p: Purchase =
                serde_json::from_value(args.clone()).map_err(|_| "Invalid purchase")?;
            let valid = |s: &str| {
                !s.is_empty()
                    && s.trim() == s
                    && s.chars().count() <= 128
                    && !s.chars().any(char::is_control)
            };
            if !valid(&p.item)
                || !valid(&p.merchant_id)
                || p.amount_minor == 0
                || p.amount_minor > self.budget
            {
                return Err("Invalid item, merchant or amount outside the configured limit");
            }
            let proposal = Proposal {
                item: p.item,
                merchant_id: p.merchant_id,
                amount_minor: p.amount_minor,
                reasoning: String::new(),
            };
            let handle = mandatepay::mandates::try_new_token("request_", 16)
                .map_err(|_| "Handle unavailable")?;
            let intent = self
                .agent
                .request(&proposal)
                .await
                .map_err(|_| "Approval request unavailable")?;
            if !intent.intent_id.starts_with("int_")
                || intent.intent_id.len() != 47
                || !intent
                    .intent_id
                    .bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_'))
            {
                return Err("Invalid approval response");
            }
            // The intent ID itself is a review capability. Only return a local handle.
            self.order = Some(Order {
                proposal,
                intent_id: intent.intent_id,
                handle: handle.clone(),
                submitted: false,
            });
            return Ok(json!({"handle":handle,"status":"pending"}));
        }
        let o = self.order.as_mut().ok_or("No request")?;
        if args != &json!({"handle":o.handle}) {
            return Err("Invalid handle or extra fields");
        }
        if o.submitted {
            return Err("Already submitted. Check with the operator; do not retry");
        }
        let a = &self.agent;
        let status: Value = a
            .http
            .get(format!("{}/v1/intents/{}", a.server, o.intent_id))
            .header("X-API-Key", &a.agent_key)
            .send()
            .await
            .and_then(|r| r.error_for_status())
            .map_err(|_| "Status unavailable")?
            .json()
            .await
            .map_err(|_| "Invalid status")?;
        let state = status
            .get("status")
            .and_then(Value::as_str)
            .filter(|s| matches!(*s, "approved" | "pending" | "rejected" | "expired"))
            .ok_or("Unknown status")?;
        if name == "approval_status" {
            return Ok(json!({"status":state}));
        }
        if name != "checkout" || state != "approved" {
            return Err("Checkout requires approval");
        }
        let hash = status
            .get("intent_hash")
            .and_then(Value::as_str)
            .filter(|s| s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or("Invalid intent hash")?;
        // Never sign a second cart after an ambiguous network failure.
        o.submitted = true;
        let unknown = "Outcome unknown. Contact the operator; do not retry";
        let result = a
            .checkout(o.proposal.clone(), &o.intent_id, hash.to_owned())
            .await
            .map_err(|_| unknown)?;
        match result.decision.as_str() {
            "ALLOW" => Ok(
                json!({"status":"order_created","order_id":result.order_id,"payment_confirmed":false}),
            ),
            "REJECT" => Err("Order rejected"),
            _ => Err(unknown),
        }
    }
}

async fn dispatch(session: &mut Session, phase: &mut u8, msg: Value) -> Option<Value> {
    let id = msg.get("id");
    let error = |code, message: &str| {
        Some(json!({"jsonrpc":"2.0","id":id,"error":{"code":code,"message":message}}))
    };
    let Some(method) = msg.get("method").and_then(Value::as_str) else {
        return error(-32600, "Invalid request");
    };
    if msg.get("jsonrpc") != Some(&json!("2.0"))
        || id.is_some_and(|v| !(v.is_string() || v.is_i64()))
    {
        return error(-32600, "Invalid request");
    }
    if id.is_none() {
        if method == "notifications/initialized" && *phase == 1 {
            *phase = 2;
        }
        return None;
    }
    let params = msg.get("params");
    let result = match method {
        "initialize" if *phase == 0 => {
            if !params
                .and_then(|p| p.get("protocolVersion"))
                .is_some_and(Value::is_string)
                || !params
                    .and_then(|p| p.get("capabilities"))
                    .is_some_and(Value::is_object)
                || !params
                    .and_then(|p| p.get("clientInfo"))
                    .is_some_and(Value::is_object)
            {
                return error(-32602, "Invalid initialization");
            }
            *phase = 1;
            json!({"protocolVersion":"2025-06-18","capabilities":{"tools":{}},"serverInfo":{"name":"mandatepay","version":env!("CARGO_PKG_VERSION")}})
        }
        "ping" => json!({}),
        _ if *phase != 2 => return error(-32002, "Not initialized"),
        "tools/list" => tools(session.budget),
        "tools/call" => {
            let Some(name) = params.and_then(|p| p.get("name")).and_then(Value::as_str) else {
                return error(-32602, "Missing tool");
            };
            if !matches!(name, "request_approval" | "approval_status" | "checkout") {
                return error(-32602, "Unknown tool");
            }
            let Some(args) = params
                .and_then(|p| p.get("arguments"))
                .filter(|v| v.is_object())
            else {
                return error(-32602, "Invalid arguments");
            };
            let (failed, text) = match session.call(name, args).await {
                Ok(v) => (false, v.to_string()),
                Err(e) => (true, e.to_owned()),
            };
            json!({"content":[{"type":"text","text":text}],"isError":failed})
        }
        _ => return error(-32601, "Method not found"),
    };
    Some(json!({"jsonrpc":"2.0","id":id,"result":result}))
}

pub(super) async fn serve(mut agent: Agent, budget: u64) -> Result<(), Failure> {
    let url = reqwest::Url::parse(&agent.server)?;
    if !(url.scheme() == "https"
        || (url.scheme() == "http"
            && matches!(url.host_str(), Some("127.0.0.1" | "localhost" | "[::1]"))))
        || url.path() != "/"
        || url.query().is_some()
        || url.fragment().is_some()
        || !url.username().is_empty()
        || url.password().is_some()
        || budget == 0
        || budget > 9007199254740991
    {
        return Err("Use HTTPS or loopback HTTP and a positive safe integer budget".into());
    }
    agent.server = url.origin().ascii_serialization();
    agent.http = reqwest::Client::builder()
        .no_proxy()
        .redirect(reqwest::redirect::Policy::none())
        .timeout(std::time::Duration::from_secs(20))
        .build()?;
    let mut session = Session {
        agent,
        budget,
        order: None,
    };
    let mut phase = 0;
    let mut input = std::io::stdin().lock();
    loop {
        let mut line = Vec::new();
        if input.by_ref().take(65537).read_until(b'\n', &mut line)? == 0 {
            return Ok(());
        }
        if line.len() > 65536 || !line.ends_with(b"\n") {
            return Err("Invalid MCP frame".into());
        }
        let reply = match serde_json::from_slice(&line) {
            Ok(msg) => dispatch(&mut session, &mut phase, msg).await,
            Err(_) => Some(
                json!({"jsonrpc":"2.0","id":null,"error":{"code":-32700,"message":"Parse error"}}),
            ),
        };
        if let Some(value) = reply {
            let mut out = std::io::stdout().lock();
            writeln!(out, "{value}")?;
            out.flush()?;
        }
    }
}
