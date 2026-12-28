# MandatePay

**MandatePay approves order creation. Razorpay moves the money.**

A human approves a spending limit with a passkey. The agent signs each cart with its registered Ed25519 key. An approved checkout creates an order. It does not confirm payment or settlement.

[![CI](https://github.com/amrav69/mandatepay/actions/workflows/ci.yml/badge.svg)](https://github.com/amrav69/mandatepay/actions/workflows/ci.yml) [![Rust](https://img.shields.io/badge/rust-stable-CE422B?style=flat&logo=rust&logoColor=white)](https://www.rust-lang.org) [![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE) ![Ed25519](https://img.shields.io/badge/crypto-Ed25519-00D9FF?style=flat) ![SQLite](https://img.shields.io/badge/store-SQLite-003B57?style=flat&logo=sqlite&logoColor=white) ![Razorpay](https://img.shields.io/badge/gateway-Razorpay-02042B?style=flat)

## Quick start

1. Set `MANDATEPAY_API_KEY` to a private random master key in the server environment. Run `cargo run --bin mandatepay`. Leave Razorpay credentials unset for mock orders.
2. Open [the dashboard](http://localhost:8080/) on the server origin. Enter the master key and select **Unlock**. Select **Lock** to clear the key and dashboard data. Reloading locks the page. Never paste the key into a third-party site or a URL.
3. Register a passkey as described below. For the demo agent, set `MANDATEPAY_PRINCIPAL_ID` and an agent-only `MANDATEPAY_AGENT_SEED` (32 random bytes encoded as standard base64). Keep the same signing seed for that agent. The demo CLI also uses the master key for agent setup, so run it only in a trusted environment.
4. Run `cargo run --bin agent` in an interactive terminal. Open the approval link and check the merchant, limits and expiry. The demo uses a fallback proposal without `LLM_API_KEY`.

## Dashboard access

Supply the master key in the `X-API-Key` header for `GET /v1/decisions`, individual decision reads and verification, `/v1/agents`, individual agent reads, `/v1/stats`, `/v1/metrics` and `/v1/chain/verify`. Missing, invalid and per-agent keys receive HTTP 401. `/health` and the dashboard shell remain public. Serve the dashboard and API together over HTTPS outside localhost.

### Register a passkey

1. Generate a separate random enrollment key in a password manager. In a dedicated PowerShell 7 server window, run the following and paste it at the masked prompt.

   ```powershell
   $env:MANDATEPAY_ENROLL_KEY = Read-Host -MaskInput "Enrollment key"
   try { cargo run --bin mandatepay } finally { Remove-Item Env:MANDATEPAY_ENROLL_KEY }
   ```

2. Open [the registration page](http://localhost:8080/register) in Chrome. Use `localhost` with the default `RP_ID=localhost` and `ORIGIN=http://localhost:8080`. For a deployed site, configure the hostname and exact HTTPS origin.
3. Enter the enrollment key and your principal ID. Select **Register passkey** and confirm on your device. HTTP 201 means the server stored the public key.

`GET /register` serves a public form. Both registration POSTs require the enrollment key in a header. An unset or blank key disables enrollment (403). A missing or wrong request key returns 401 when enabled. The server refuses to start if the enrollment and master keys match.

Keep this key out of `.env` and agent processes. The server reads it before loading `.env`. Docker Compose can also interpolate values from `.env`, so supply the key only in the shell that starts the server.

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
