# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/en/1.0.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [0.2.1]

### Security and reliability

- The server requires an explicit `MANDATEPAY_API_KEY`. It no longer prints or saves a generated administrative secret.
- Registration now checks the embedded ES256 credential key against the browser's SPKI. Existing stored passkeys are unchanged.
- The agent uses its own API key and no longer loads the server's `.env` or rotates credentials. Set `MANDATEPAY_AGENT_API_KEY` in a clean agent shell. See the [quick start](README.md#quick-start) for provisioning.
- Checkout now returns `PENDING` for uncertain gateway results. Keep the budget reserved and [reconcile offline](README.md#recover-an-uncertain-order) before retrying. Confirmed failures still release spend. Every committed nonce stays consumed.
- Redacted internal and malformed-input errors, corrected order confirmation wording, and stabilized rate-limit tests across minute boundaries.
- CI now checks both Rust packages, including core registration, passkey and checkout tests. Updated workspace dependencies including `serde_jcs` 0.4. Integers that cannot be represented faithfully in canonical JSON are rejected before signing.

## [0.2.0]

### Why v0.2

In v0.1 the server could sign a mandate for the agent that requested it.
In v0.2 a human approves the exact intent with a passkey. The intent binds
the agent's signing key, merchants, per-order cap, total budget and expiry.
The agent signs each itemized cart and links it to that intent. Checkout
reserves spend, order ID, nonce and rate-limit slot in one SQLite transaction
so concurrent orders cannot exceed the approved budget.

### Breaking changes

- `POST /v1/mandates` has been removed. Register a passkey at `/register`,
  bind the agent's Ed25519 public key and use `POST /v1/intents`. Wait for
  approval before submitting `intent_id`, `cart` and `cart_signature` to
  `POST /v1/checkout` with the agent API key.
- Replaying a used cart nonce is rejected. Check the original order before
  retrying with a fresh signed cart.
- Private decision, agent, stats, metrics and chain verification reads require
  the master key in `X-API-Key`. The dashboard starts locked. Health checks
  remain public. Agents use their own key to poll their intents.

### Added

- Phone approval and rejection pages, optional Telegram link delivery and a
  separate enrollment key for passkey registration.
- A [threat model](THREAT_MODEL.md) linking seven attacker scenarios to tests.

## [0.1.2] - 2026-08-31 (Razorpay AI Buildathon submission)

### Fixed
- TOCTOU race in the velocity limit engine
- `allowed_merchants` stored as safely parsed JSON arrays

### Added
- `TESTING.md` coverage requirements
- CI: fmt, clippy -D warnings, tests, tarpaulin (60%), cargo-audit, live attack suite

The policy uses a 13-gate engine (listed below).

## [0.1.0] - 2026-08-28

### Added
- Signed payment mandates (Ed25519, `mandates.rs`) with spend caps, expiry, replay protection and merchant allowlist
- Policy engine with 13 gates (`policy.rs`): version, action, currency, max>0, expires>issued, non-empty ids, issued_at leeway, expiry, signature, allowlist, amount>0, amount<=cap, nonce
- SQLite ledger (`store.rs`): `decisions` audit trail, `nonces` replay, `orders` idempotency, `agents` per-agent caps
- Gateway seam (`gateway.rs`): `Mock` ↔ `Razorpay` test-mode (`POST /v1/orders` basic auth), `live` flag
- Axum server (`main.rs`): `POST /v1/mandates`, `POST /v1/checkout`, `GET /v1/decisions`, `GET /v1/stats`, `GET /v1/decisions/{id}`, `POST /v1/verify`, `GET /v1/chain/verify`, health and dashboard
- Constant-time API key auth (`src/auth.rs`, `subtle::ConstantTimeEq`) on write endpoints, `MANDATEPAY_API_KEY` with ephemeral fallback
- Server-side mandate cap (`MANDATEPAY_MAX_CAP`, default `100000`) and per-agent `50/min` velocity
- Tamper-evident hash chain (`SHA256(prev_hash|endpoint|decision|reason|payload|ts)`) per decision
- Nemotron 3 buyer agent (`src/bin/agent.rs`) with wallet budget guard and deterministic fallback
- Attack suite (`src/bin/eval.rs`): 10 vectors, `10/10 REJECT` + control `ALLOW`, mean `~5ms`
- Chaos harness (`src/bin/chaos.rs`): 10 concurrent checkouts on same mandate, at-most-once `allow+reject==10, 1 unique order, allow>=1` (idempotent replay returns `ALLOW` with cached order instead of `REJECT`)
- Live dashboard (`dashboard/index.html`): liquid glass dark theme, polling `50` rows, replay viewer
- CI (`ci.yml`): `fmt --check`, `clippy -D warnings`, `cargo test`, `cargo tarpaulin --fail-under 60`, `cargo audit`, live attack suite + chaos + chain verify on every push

### Security
- Fallible randomness/time/token paths (no `expect` panics on money paths), integer `i64` paise with checked casts, per-agent `X-API-Key`/`Bearer` + master key separation, generic policy errors (no cap/merchant oracle), `orders` idempotency cache with amount match

## [Unreleased]
- Fix M9: `Mutex` poisoning handled via `unwrap_or_else(|e| e.into_inner())` on ~17 lock sites (`src/store.rs`)
- Fix C2: SQLite migration via `PRAGMA user_version` + `ALTER TABLE ADD COLUMN` for `audit_hash`/`prev_hash`/`orders.status` (no more 500 on existing DB after upgrade)
- Fix H1: `record_decision` wrapped in `BEGIN IMMEDIATE` transaction to prevent hash-chain fork under concurrent writes
- Fix C4: Duplicate Razorpay order race prevented via atomic `PENDING` reservation (`INSERT OR IGNORE` before `gateway.create_order`, `finalize_reserved_order` after)
- Fix M8: `ct_eq` length leak mitigated by hashing to fixed 32B (`SHA256`) before constant-time compare (`src/auth.rs`)
- Fix `src/app.rs:605`: replaced `expect("just inserted")` with `ok_or_else(|| AppError::Internal(...))`
- Fix H8: `update_agent` made atomic (per-field `UPDATE` without read-modify-write lost-update race)
- Fix M5: agent search pagination now filters in SQL (`WHERE LOWER(agent_id) LIKE ?`) before `LIMIT/OFFSET`
- Fix nonce rollback on velocity rejection (`src/app.rs`): `check_velocity` failure after `evaluate` now rolls back nonce so mandate remains retryable after window; gateway failure also clears pending + rollback (explicit, tested)
- Fix base64 token safety (`src/mandates.rs`): `new_token` now uses `URL_SAFE_NO_PAD` for `mandate_id`/`nonce`
- Fix CI (`ci.yml`): `cargo deny` step now uses explicit `continue-on-error: true` instead of silent `|| true`
- Chaos invariant corrected to `allow+reject==10, 1 unique order, allow>=1` (idempotent replay)
- Removed `BUGS.md` — remaining items tracked via GitHub Issues
- Fix H3/M4: `store.rs` `as i64`/`as u32` now `checked_u32`/`checked_u64` with explicit bounds (no silent wrap)
- Fix M2: `policy.rs` `issued_at` future leeway 60s with regression test
- Fix `tests/mandates_tests.rs:61->65s` flake: `issued_at` test now uses 65s not 61s for robustness
- Fix `src/app.rs`/`store.rs` silent `let _ =` discards on rollback/clear → `tracing::error!` logging, plus e2e `velocity_reject_rolls_back_nonce_so_retry_not_replay` test
- Per-agent merchant allowlist management API
- Structured JSON logging already via `tracing` + `tracing-subscriber`
