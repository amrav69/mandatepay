//! Real stdio process, disposable HTTP server and simulated human passkey.
#[allow(dead_code)]
mod common;
use axum::{
    body::{Body, to_bytes},
    middleware::map_response,
    response::Response,
};
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mandatepay::{
    app::AppState,
    gateway::{FailureMode, Gateway},
    mandates::{Authority, unix_now},
    store::Db,
};
use serde_json::{Value, json};
use std::{
    io::{BufRead, BufReader, Write},
    process::{Child, ChildStdout, Command, Stdio},
    sync::Arc,
};

struct Fixture {
    db: Db,
    url: String,
    key: String,
    notices: tokio::sync::mpsc::UnboundedReceiver<String>,
}
impl Fixture {
    async fn new(gateway: Gateway) -> Self {
        // The server must never deliver test capabilities to a real chat.
        assert!(std::env::var_os("TELEGRAM_BOT_TOKEN").is_none());
        let db = Db::open(":memory:").unwrap();
        let master = mandatepay::mandates::try_new_token("test_", 32).unwrap();
        let app = common::fixture_router(Arc::new(AppState {
            authority: Authority::from_seed([7; 32]),
            db: db.clone(),
            gateway,
            api_key: master.clone(),
            max_mandate_cap: 100000,
        }));
        let key = common::ensure_agent_key(&app, &master, "buyer").await;
        let (tx, notices) = tokio::sync::mpsc::unbounded_channel();
        let app = app.layer(map_response(move |resp: Response| {
            let tx = tx.clone();
            async move {
                if resp.status() != 201 {
                    return resp;
                }
                let (parts, body) = resp.into_parts();
                let bytes = to_bytes(body, 65536).await.unwrap();
                let data: Value = serde_json::from_slice(&bytes).unwrap();
                tx.send(data["intent_id"].as_str().unwrap().to_owned())
                    .unwrap();
                Response::from_parts(parts, Body::from(bytes))
            }
        }));
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let url = format!("http://{}", listener.local_addr().unwrap());
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        Self {
            db,
            url,
            key,
            notices,
        }
    }
    async fn decide(&mut self, approve: bool) {
        let id = tokio::time::timeout(std::time::Duration::from_secs(10), self.notices.recv())
            .await
            .unwrap()
            .unwrap();
        let row = self.db.get_intent(&id, unix_now()).unwrap();
        assert_eq!(row.intent.merchants, ["merchant-001"]);
        assert_eq!(row.intent.total_budget_minor, 30000);
        assert_eq!(row.intent.per_order_cap_minor, 30000);
        let proof = if approve {
            common::passkey::assertion(&row.hash)
        } else {
            json!({"reject":true})
        };
        let response = reqwest::Client::builder()
            .no_proxy()
            .build()
            .unwrap()
            .post(format!("{}/approve/{id}", self.url))
            .json(&proof)
            .send()
            .await
            .unwrap();
        assert_eq!(response.status(), 200);
    }
}

struct Client {
    child: Child,
    out: BufReader<ChildStdout>,
    key: String,
    id: u32,
}
impl Client {
    fn start(f: &Fixture) -> Self {
        let mut child = Command::new(env!("CARGO_BIN_EXE_agent"))
            .arg("mcp")
            .env_clear()
            .envs(std::env::vars_os().filter(|(k, _)| k.eq_ignore_ascii_case("SystemRoot")))
            .env("MANDATEPAY_URL", &f.url)
            .env("MANDATEPAY_AGENT_API_KEY", &f.key)
            .env("MANDATEPAY_PRINCIPAL_ID", "human")
            .env("MANDATEPAY_AGENT_SEED", STANDARD.encode([19; 32]))
            .env("AGENT_BUDGET_MINOR", "50000")
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .spawn()
            .unwrap();
        let out = BufReader::new(child.stdout.take().unwrap());
        Self {
            child,
            out,
            key: f.key.clone(),
            id: 0,
        }
    }
    fn rpc(&mut self, method: &str, params: Value) -> Value {
        self.id += 1;
        writeln!(
            self.child.stdin.as_mut().unwrap(),
            "{}",
            json!({"jsonrpc":"2.0","id":self.id,"method":method,"params":params})
        )
        .unwrap();
        let mut line = String::new();
        self.out.read_line(&mut line).unwrap();
        for secret in [
            &self.key,
            &STANDARD.encode([19; 32]),
            "\"int_",
            "/approve/",
            "intent_hash",
            "cart_signature",
        ] {
            assert!(!line.contains(secret));
        }
        let reply: Value = serde_json::from_str(&line).unwrap();
        assert_eq!(reply["id"], self.id);
        reply
    }
    fn initialize(&mut self) {
        assert_eq!(self.rpc("tools/list", json!({}))["error"]["code"], -32002);
        let init=self.rpc("initialize",json!({"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"test","version":"1"}}));
        assert_eq!(init["result"]["protocolVersion"], "2025-06-18");
        writeln!(
            self.child.stdin.as_mut().unwrap(),
            "{}",
            json!({"jsonrpc":"2.0","method":"notifications/initialized"})
        )
        .unwrap();
        assert_eq!(
            self.rpc("tools/list", json!({}))["result"]["tools"]
                .as_array()
                .unwrap()
                .len(),
            3
        );
    }
    fn call(&mut self, name: &str, args: Value, failed: bool) -> String {
        let reply = self.rpc("tools/call", json!({"name":name,"arguments":args}));
        let result = &reply["result"];
        assert_eq!(result["isError"], failed, "{reply}");
        result["content"][0]["text"].as_str().unwrap().to_owned()
    }
    fn request(&mut self) -> Value {
        self.initialize();
        let text = self.call("request_approval", purchase(30000), false);
        let status: Value = serde_json::from_str(&text).unwrap();
        assert_eq!(status["status"], "pending");
        json!({"handle":status["handle"]})
    }
}
impl Drop for Client {
    fn drop(&mut self) {
        drop(self.child.stdin.take());
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}
fn purchase(amount: u64) -> Value {
    json!({"merchant_id":"merchant-001","item":"earphones","amount_minor":amount})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn approved_cart_can_only_be_submitted_once() {
    let mut f = Fixture::new(Gateway::Mock).await;
    let mut client = Client::start(&f);
    let args = client.request();
    client.call("request_approval", purchase(1), true);
    assert!(
        client
            .call("approval_status", args.clone(), false)
            .contains("pending")
    );
    client.call("checkout", args.clone(), true);
    f.decide(true).await;
    assert!(
        client
            .call("approval_status", args.clone(), false)
            .contains("approved")
    );
    client.call("checkout", json!({"handle":"another"}), true);
    let mut modified = args.clone();
    modified["amount_minor"] = json!(30001);
    client.call("checkout", modified, true);
    let order: Value = serde_json::from_str(&client.call("checkout", args.clone(), false)).unwrap();
    assert_eq!(order["status"], "order_created");
    assert_eq!(order["payment_confirmed"], false);
    client.call("checkout", args, true);
    assert_eq!(f.db.velocity_count("buyer").unwrap(), 1);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn human_rejection_blocks_checkout() {
    let mut f = Fixture::new(Gateway::Mock).await;
    let mut client = Client::start(&f);
    let args = client.request();
    f.decide(false).await;
    assert!(
        client
            .call("approval_status", args.clone(), false)
            .contains("rejected")
    );
    client.call("checkout", args, true);
    assert_eq!(f.db.velocity_count("buyer").unwrap(), 0);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn uncertain_order_holds_budget_and_blocks_another_submission() {
    let mut f = Fixture::new(Gateway::failing_for_tests(FailureMode::MalformedBody)).await;
    let mut client = Client::start(&f);
    let args = client.request();
    f.decide(true).await;
    assert!(
        client
            .call("checkout", args.clone(), true)
            .contains("unknown")
    );
    assert!(
        client
            .call("checkout", args, true)
            .contains("Already submitted")
    );
    assert_eq!(f.db.velocity_count("buyer").unwrap(), 1);
}
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn malicious_inputs_cannot_create_an_approval() {
    let mut f = Fixture::new(Gateway::Mock).await;
    let mut client = Client::start(&f);
    client.initialize();
    let mut injected = purchase(30000);
    injected["server"] = json!("https://example.invalid");
    for bad in [injected, purchase(0), purchase(50001), json!({})] {
        client.call("request_approval", bad, true);
    }
    assert_eq!(
        client.rpc("tools/call", json!({"name":"approve","arguments":{}}))["error"]["code"],
        -32602
    );
    assert!(f.notices.try_recv().is_err());
}

#[test]
fn adapter_refuses_plaintext_remote_servers_and_admin_secrets() {
    for (name, value) in [
        ("MANDATEPAY_URL", "http://example.invalid"),
        ("MANDATEPAY_API_KEY", "must-not-leak"),
        (
            "MANDATEPAY_URL",
            "https://user:must-not-leak@example.invalid",
        ),
    ] {
        let reply = Command::new(env!("CARGO_BIN_EXE_agent"))
            .arg("mcp")
            .env_clear()
            .envs(std::env::vars_os().filter(|(k, _)| k.eq_ignore_ascii_case("SystemRoot")))
            .env("MANDATEPAY_AGENT_API_KEY", "test")
            .env("MANDATEPAY_PRINCIPAL_ID", "human")
            .env("MANDATEPAY_AGENT_SEED", STANDARD.encode([19; 32]))
            .env(name, value)
            .output()
            .unwrap();
        assert!(!reply.status.success());
        assert!(reply.stdout.is_empty());
        assert!(!String::from_utf8_lossy(&reply.stderr).contains("must-not-leak"));
    }
}
