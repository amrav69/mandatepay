# MandatePay

**MandatePay approves order creation. Razorpay moves the money.**

A human approves a spending limit with a passkey. The agent signs each cart with its registered Ed25519 key. An approved checkout creates an order. It does not confirm payment or settlement.

[![CI](https://github.com/amrav69/mandatepay/actions/workflows/ci.yml/badge.svg)](https://github.com/amrav69/mandatepay/actions/workflows/ci.yml) [![Rust](https://img.shields.io/badge/rust-stable-CE422B?style=flat&logo=rust&logoColor=white)](https://www.rust-lang.org) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) ![Ed25519](https://img.shields.io/badge/crypto-Ed25519-00D9FF?style=flat) ![SQLite](https://img.shields.io/badge/store-SQLite-003B57?style=flat&logo=sqlite&logoColor=white) ![Razorpay](https://img.shields.io/badge/gateway-Razorpay-02042B?style=flat)

**[Watch the two-minute v0.2.0 demo](https://github.com/amrav69/mandatepay/releases/download/v0.2.0/MandatePay-v0.2.0-demo.mp4)** (MP4)
Chrome mobile simulation with a virtual passkey and mock orders.

## Quick start

Use Rust stable and three independent PowerShell 7 terminals in a clean checkout. Leave
Razorpay, Telegram and LLM credentials unset, including in `.env`. The demo
will propose wired earphones for INR 300 and create a mock order.

### 1. Start the server

Save two distinct random secrets in a password manager for administration
and enrollment. Enter them at the masked prompts in the server terminal.
The master key is required at startup. Keep the enrollment key out of `.env` and the agent process.

```powershell
$env:MANDATEPAY_API_KEY = Read-Host -MaskInput "Master key"
$env:MANDATEPAY_ENROLL_KEY = Read-Host -MaskInput "Enrollment key"
cargo run --bin mandatepay
```

For a **phone**, first route a trusted HTTPS hostname to the server on
`127.0.0.1:8080` through a reverse proxy. Set `RP_ID` to that hostname and
`ORIGIN` to its exact HTTPS origin without a trailing slash in the server
terminal before starting it. Use that same site for registration and approval.
For a **single computer**, use the defaults and open both pages on
`http://localhost:8080`. A phone's localhost points to the phone itself.

### 2. Register a passkey

Open `/register` on the phone at your HTTPS origin or use the
[local registration page](http://localhost:8080/register) on the computer.
Enter the enrollment key and principal ID `demo-buyer`. Select **Register
passkey**, confirm on the device and check for HTTP 201. A blank enrollment
key disables registration. The server refuses matching master and enrollment keys.

### 3. Provision the agent once

Use a fresh **agent terminal** without server secrets. The agent reads its
environment only and refuses inherited administrative credentials. Generate
the seed once, store it in your secret manager and share only the public key
printed by this command with the administrator.

```powershell
$env:MANDATEPAY_AGENT_SEED = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
cargo run --quiet --bin agent -- public-key
```

In a separate **admin terminal**, register that public key with the server.
The response contains a one-time agent API key. Transfer only that key
through a secure channel, then close the admin terminal. Keep the server
master key and enrollment key out of the agent's environment.

```powershell
$headers = @{ "X-API-Key" = Read-Host -MaskInput "Master key" }
$body = @{ agent_id = "demo-earphones"; agent_pubkey = Read-Host "Agent public key" } | ConvertTo-Json
$created = Invoke-RestMethod -Method Post -Uri http://127.0.0.1:8080/v1/agents -Headers $headers -ContentType application/json -Body $body
# Transfer $created.api_key privately. Do not print it in recorded sessions.
```

Back in the **agent terminal**, request an intent. Reuse the agent's seed
and key for future runs. For an existing v0.2.0 agent with a lost API key,
an administrator can rotate it once via `POST /v1/agents/{id}/rotate`.
Rotation invalidates the previous API key and preserves the signing key.

```powershell
$env:MANDATEPAY_PRINCIPAL_ID = "demo-buyer"
$env:MANDATEPAY_AGENT_API_KEY = Read-Host -MaskInput "Agent API key"
cargo run --bin agent
```

### 4. Approve and check out

Keep the agent terminal interactive. It displays a private approval link
only on a terminal. Open it on the registered device within ten minutes.
Check `merchant-001`, the INR 300 per-order and total limits, and expiry.
Choose **Approve with passkey** and confirm. The agent polls for approval,
signs the cart and submits checkout automatically. Look for `ALLOW`, the
mock gateway and an order ID. Choosing **Reject** stops the agent before
checkout. An order ID confirms order creation only.

## Use an MCP agent (Codex or another stdio client)

Follow steps 1–3 above with the mock gateway. Skip the final interactive
`cargo run --bin agent` command. Build with `cargo build --locked --bin agent`.
The MCP server is the same executable with one argument, `mcp`. It speaks
newline-delimited JSON-RPC over stdio (MCP 2025-06-18).

**Set up private approval delivery first.** The MCP client never receives
the approval URL or intent ID. Configure the server's optional
`TELEGRAM_BOT_TOKEN` and `TELEGRAM_CHAT_ID` for a private test chat on
the human's device. Use a registered passkey and a reachable HTTPS origin.
If delivery fails, the request stays pending until it expires after ten
minutes. Use the interactive agent above for terminal-only approval.

Example Codex config in your personal config.toml (replace the path):

```toml
[mcp_servers.mandatepay]
command = 'C:\Projects\mandatepay\target\debug\agent.exe'
args = ["mcp"]
env_vars = ["MANDATEPAY_AGENT_SEED", "MANDATEPAY_AGENT_API_KEY", "MANDATEPAY_PRINCIPAL_ID", "MANDATEPAY_URL", "AGENT_BUDGET_MINOR"]
```

Use an isolated environment and a trusted client. Keep secrets out of
prompts, version control and client logs. Only the adapter needs the agent
credentials. Prefer a dedicated launcher that injects them into the child
process when the client can run shell commands. Never give it server
credentials. Use a trusted HTTPS origin or loopback HTTP (default
`http://127.0.0.1:8080`). The default per-request ceiling is 50000 paise.

Try asking the agent:

> Request approval for one pair of wired earphones at merchant-001 for
> 30000 paise. Tell me when the request is pending. After I confirm on
> my phone, check its status and submit once if approved.

1. `request_approval` takes `item`, `merchant_id` and positive integer
   `amount_minor` (INR paise). It returns a session-local handle.
2. `approval_status` takes only `handle`. The human approves the merchant,
   spending cap and expiry independently. The model cannot sign that approval.
3. `checkout` takes only `handle`. The adapter signs the original single-item
   cart. Order creation does **not** confirm payment, shipping or settlement.

Each child process supports one purchase. Keep it running through approval.
Restart only for a deliberately new purchase. A restart loses the handle
and does not cancel an existing intent or release reserved spend. If
checkout is uncertain, stop and reconcile the order before trying again.
The adapter does not search a product catalog or verify merchant prices.

Run `cargo test --locked --test mcp_agent` with Telegram credentials unset.
These tests use an in-memory ledger, a simulated passkey and an isolated
HTTP server. They require neither a model subscription nor external delivery.

## Dashboard access

Open [the local dashboard](http://localhost:8080/) or your HTTPS origin.
Enter the master key and select **Unlock**. **Lock** clears the key and
displayed data. Reloading locks the page. Keep keys out of URLs.

Supply the master key in `X-API-Key` for decision reads and verification,
agent list and detail reads, `/v1/stats`, `/v1/metrics` and `/v1/chain/verify`.
Missing, invalid and per-agent keys receive HTTP 401. `/health` and the
dashboard shell remain public.

## Repo layout

```
mandatepay/
├── src/
│   ├── mandates.rs        # Mandate schema, canonical bytes, Ed25519 sign/verify
│   ├── policy.rs          # 13-gate evaluation: version/action/currency/max>0/expires>issued/ids/issued-leeway/expiry/sig/allowlist/amount>0/amount<=cap/nonce
│   ├── store.rs           # SQLite ledger: decisions + nonces + orders + agents + velocity
│   ├── gateway.rs         # Gateway seam: Mock ↔ Razorpay test-mode (basic auth /v1/orders)
│   ├── auth.rs            # Master key + per-agent key extraction/verification
│   ├── error.rs           # Typed HTTP errors (400/401/403/404/500)
│   ├── app.rs             # Axum handlers + router (agent-key + master-key zones)
│   ├── lib.rs             # Crate root
│   ├── main.rs            # Boot: seed, gateway, ledger, master key, bind
│   └── bin/
│       ├── agent.rs       # Nemotron buyer: proposals, wallet guard, least-privilege mandate
│       ├── chaos.rs       # 10-task concurrent replay harness
│       └── eval/          # 14-vector HTTP attack suite (main.rs + vectors.rs)
├── dashboard/index.html   # Live decision stream, polling every 2s, audit viewer
├── gen_card.py            # Generates mandate_card.svg (ILLUSTRATIVE diagram, not eval output)
├── tests/                 # mandates/store/common/eval_issue/eval_checkout/logging/fresh_clone
└── .github/workflows/ci.yml  # Pinned SHAs: fmt → clippy → tests → coverage → audit → live suite
```

## Checkout and verification

The human signs the intent hash. Each cart references that hash and contains the merchant, items, prices and a fresh nonce. The server verifies both signatures and reserves the order, nonce, velocity and spend in one SQLite transaction. A confirmed gateway rejection releases the spend and rate-limit slot. Retries require a fresh signed cart. An uncertain result keeps the reservation.

Mock orders stay local. To create Razorpay test orders, configure `RAZORPAY_KEY_ID` and `RAZORPAY_KEY_SECRET` with test credentials only. Neither mode transfers funds.

Run `cargo fmt --check`, `cargo clippy --workspace --all-targets -- -D warnings` and `cargo test --workspace`. The CI workflow runs `ci_approvals`, `eval` and `chaos` against a disposable database with simulated approvals. Never run these fixtures against a real ledger.

## Recover an uncertain order

`PENDING` means the gateway may have created an order. The agent exits
with code 3. A lost response or server crash can also leave a reservation.
Do not retry or release the budget until the outcome is verified.

1. Stop all server instances using this ledger. Back up the SQLite database.
   Run `cargo run --bin reconcile -- list` in its directory. The command lists
   unresolved receipts, amounts in paise, creation times and status.
2. Check the **same Razorpay test account**, receipt (cart ID), amount,
   currency (INR) and order ID. If the outcome is uncertain, leave it held.
   A missing search result alone is insufficient evidence of failure.
3. With verified evidence, run **one** command below. Replace the examples
   with the actual receipt, exact paise amount and confirmed order ID.
   Crash reservations marked `pending` must be at least five minutes old.
   Age never releases a hold automatically.

```text
cargo run --bin reconcile -- confirmed cart_example 30000 order_example
cargo run --bin reconcile -- confirmed-absent cart_example 30000
```

The first records an existing order and keeps its spend. The second releases
the spend and original rate-limit slot only after confirmed absence. Both
retain the nonce and append an audit decision. The offline tool trusts the
operator's evidence and database access. It makes no gateway requests.
Restart the server after verification.

## Known limitations

The dashboard uses the same administrative key for reading data and managing agents. The demo uses fixed velocity windows. Order reconciliation is manual. The demo uses a single enrollment secret across principals.

## License

MIT
