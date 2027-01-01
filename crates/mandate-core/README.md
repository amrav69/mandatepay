# mandate-core

**A human signs a bounded, cart-bound mandate that their AI agent can carry but never forge.**

Two documents, each with its own signer:

| Document | Who writes it | Who signs it | What it says |
|---|---|---|---|
| `IntentMandate` | the agent drafts it | **the human** (WebAuthn passkey) | "Agent X may spend ₹500 per order, ₹2,000 in total, at these merchants, until tomorrow" |
| `CartMandate` | the agent | **the agent's own key** | "These exact items, for this total, under that intent" |

`verify_checkout()` is one pure function with no HTTP, no database, and no clock of its own. It refuses the request if any of these is true:

- The human did not approve this exact intent. Changing the cap or adding a merchant afterwards breaks the approval.
- The cart points to a different intent, or was signed by anyone other than that intent's agent.
- The merchant is not in the approved list.
- The cart total does not add up from its items, or the arithmetic overflows.
- The total is over the per-order cap.
- `spent + total` is over the **rupee budget**. The budget counts money, not requests.
- The intent has expired or is not yet valid, or the version or currency is wrong.

Error messages are generic, so a caller can't use them to probe caps, budgets or merchant lists.

## The caller's job
After an `Ok`, claim `cart_nonce` and add the amount to the intent's spent total **in one transaction** (for example, SQLite with a `PRIMARY KEY` on the nonce). That gives replay protection and at-most-once charging.

## Threat model (short)
- **Stolen API key:** checkout also requires the bound signing key and human approval.
- **Prompt-injected agent:** same limit. It can't raise the cap, add a merchant, or overspend the budget.
- **Trust boundary:** the server stores public keys. A compromised server or database writer is outside this model.
- **Replay:** blocked by the caller's nonce claim.

## Verification

Registration checks that the embedded canonical ES256 COSE key matches the
P-256 public key supplied by the browser. Approval uses the intent hash as
the WebAuthn challenge. Run `cargo test -p mandate-core` for the core tests
or `cargo test --workspace --locked` to include server integration tests.
