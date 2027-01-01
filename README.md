# MandatePay

**MandatePay approves order creation. Razorpay moves the money.**

A human approves a spending limit with a passkey. The agent signs each cart with its registered Ed25519 key. An approved checkout creates an order. It does not confirm payment or settlement.

[![CI](https://github.com/amrav69/mandatepay/actions/workflows/ci.yml/badge.svg)](https://github.com/amrav69/mandatepay/actions/workflows/ci.yml) [![Rust](https://img.shields.io/badge/rust-stable-CE422B?style=flat&logo=rust&logoColor=white)](https://www.rust-lang.org) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) ![Ed25519](https://img.shields.io/badge/crypto-Ed25519-00D9FF?style=flat) ![SQLite](https://img.shields.io/badge/store-SQLite-003B57?style=flat&logo=sqlite&logoColor=white) ![Razorpay](https://img.shields.io/badge/gateway-Razorpay-02042B?style=flat)

**[Watch the two-minute v0.2.0 demo](https://github.com/amrav69/mandatepay/releases/download/v0.2.0/MandatePay-v0.2.0-demo.mp4)** (MP4)
Chrome mobile simulation with a virtual passkey and mock orders.

## Quick start

Use Rust stable and two PowerShell 7 terminals in a clean checkout. Leave
Razorpay, Telegram and LLM credentials unset, including in `.env`. The demo
will propose wired earphones for INR 300 and create a mock order.

### 1. Start the server

Save two distinct random secrets in a password manager for administration
and enrollment. Enter them at the masked prompts in the server terminal.
Keep the enrollment key out of `.env` and the agent process.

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

### 3. Ask the agent to create an intent

In the second terminal, generate a signing seed **once** for this demo agent.
Save it privately for reuse with the same agent ID. The demo CLI uses the
master key to provision the agent and can rotate its API key. Run it only
on a trusted machine with a dedicated demo agent.

```powershell
$env:AGENT_ID = "demo-earphones"
$env:MANDATEPAY_PRINCIPAL_ID = "demo-buyer"
$env:MANDATEPAY_API_KEY = Read-Host -MaskInput "Master key"
$env:MANDATEPAY_AGENT_SEED = [Convert]::ToBase64String([Security.Cryptography.RandomNumberGenerator]::GetBytes(32))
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

The human signs the intent hash. Each cart references that hash and contains the merchant, items, prices and a fresh nonce. The server verifies both signatures and reserves the order, nonce, velocity and spend in one SQLite transaction. A gateway failure releases the spend and velocity slot. Retries require a fresh signed cart.

Mock orders stay local. To create Razorpay test orders, configure `RAZORPAY_KEY_ID` and `RAZORPAY_KEY_SECRET` with test credentials only. Neither mode transfers funds.

Run `cargo fmt --check`, `cargo clippy --all-targets -- -D warnings` and `cargo test --workspace`. The CI workflow runs `ci_approvals`, `eval` and `chaos` against a disposable database with simulated approvals. Never run these fixtures against a real ledger.

## Known limitations

The dashboard uses the same administrative key for reading data and managing agents. The demo uses fixed velocity windows. A server crash after a reservation commits can leave a pending order that needs reconciliation.

## License

MIT
