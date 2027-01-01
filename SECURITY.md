# Security Policy

## Supported Versions

| Version | Supported |
|---------|-----------|
| 0.2.x   | Yes        |
| 0.1.x   | ✅ Yes    |

## Reporting a Vulnerability

**Please do not open a public GitHub issue for security vulnerabilities.**

If you discover a security vulnerability in MandatePay, please report it responsibly:

1. **Private report**: Open a [GitHub Security Advisory](https://github.com/amrav69/mandatepay/security/advisories/new) (private disclosure).
2. **Include**:
   - A description of the vulnerability
   - Steps to reproduce
   - Potential impact
   - Any suggested fix (optional)

You will receive an acknowledgment within **48 hours** and a resolution timeline within **7 days** for critical issues.

## Security Design

MandatePay is designed with the following security properties:

- The master key protects dashboard data and agent administration. Per-agent API keys authorize intent requests and checkout for the owning agent.
- **Human-only passkey enrollment** — `GET /register` is a public form served with `Cache-Control: no-store`. Both `POST /v1/passkeys/register/options` and `POST /v1/passkeys/register` require `MANDATEPAY_ENROLL_KEY`. Anyone who holds it can enroll credentials for a principal. Keep it in the server's environment only, outside the shared `.env` and agent processes. The server refuses to start if the key matches the master key. An absent or blank key disables both POSTs. Challenges are single-use, last five minutes and bind to one purpose and principal. Credential IDs are canonicalized before storage.
- A human approves the intent by passkey. The agent signs the exact cart with its registered Ed25519 key.
- SQLite reserves spend and the order together. Every committed cart nonce is single-use, even after a gateway failure.
- **Constant-time API key comparison** — uses `subtle::ConstantTimeEq` to prevent timing attacks (master comparison hashes both sides first; per-agent verification compares hex digests in constant time)
- **Tamper-evident audit chain** — every decision is chained via `SHA256(prev_hash | fields | ts)`; chain integrity is verifiable at `/v1/chain/verify`
- Signed per-order and cumulative limits apply alongside administrator policy.
- **Merchant allowlist** — per-agent allowlists enforce that mandates can only be used with pre-approved merchants
- **TTL expiry** — mandates expire at a signed `expires_at` timestamp; expired mandates are rejected

## Scope

The following are **in scope** for security reports:
- Signature bypass or forgery
- Replay attack bypasses
- Authorization/authentication bypasses on protected endpoints
- SQL injection via any input field
- Timing side-channels in key comparison

The following are **out of scope**:
- Razorpay platform vulnerabilities (report to Razorpay directly)
- Denial of service via resource exhaustion (SQLite single-file limitations are a known, documented constraint)
- Social engineering
