# MandatePay threat model

## Assets and trust boundaries

Protect the human's spending limits, the exact order, remaining budget,
approval records, credentials and private transaction history.

- The human reviews terms on a trusted origin. The authenticator holds the
  passkey. The server verifies the WebAuthn assertion against the intent hash.
- The agent holds an API key and a separate cart signing key. Treat model
  output, merchant responses and all request fields as untrusted.
- Administrators manage agents and read private records. Passkey enrollment
  uses a separate secret. Keep both secrets away from the agent.
- The service and SQLite writer enforce authorization and reserve spend
  before the external gateway call. Trust the server process, clock, TLS
  termination and database integrity. A compromised host or database writer
  is outside this model. Local tests use a mock gateway.

## Attackers and evidence

Test names below refer to integration tests under [tests](tests/).

### Stolen agent key

An API key identifies one agent. It cannot sign a new cart. Rotation
invalidates the old key, even with an otherwise valid signed cart. Until
rotation, a thief with both keys can use the remaining approved allowance.

- [eval_integration_issue](tests/eval_integration_issue.rs) — agent_key_for_wrong_agent_rejected
- [cart_budget_tests](tests/cart_budget_tests.rs) — different_intent_merchant_key_and_modified_items_fail
- [threat_model_tests](tests/threat_model_tests.rs) — rotation_revokes_stolen_agent_key

### Prompt-injected agent

Assume the agent can sign anything. Checkout enforces the human's cap and
remaining budget even across simultaneous requests. A misleading purchase
within the approved terms can still succeed. Keep allowances narrow.

- [cart_budget_tests](tests/cart_budget_tests.rs) — exact_budget_passes_one_paisa_over_fails_without_consuming_the_nonce
- [cart_budget_tests](tests/cart_budget_tests.rs) — twenty_independent_connections_cannot_overspend_one_intent

### Replayed cart

A used nonce or duplicate cart ID cannot reserve a second order.
A retry needs a fresh signed cart. Check the first order before retrying
when the gateway outcome is uncertain.

- [cart_budget_tests](tests/cart_budget_tests.rs) — nonce_reuse_and_cart_id_collision_never_reserve_a_second_order
- [adversarial_tests](tests/adversarial_tests.rs) — replayed_checkout_rejected_without_duplicate_order

### Replayed approval

Only a pending request can transition to approved. Checkout verifies the
stored proof against the exact intent. An approved intent may legitimately
cover multiple distinct carts within its limits.

- [intent_approval_tests](tests/intent_approval_tests.rs) — replay_and_late_rejection_fail
- [intent_approval_tests](tests/intent_approval_tests.rs) — cached_checkout_reverifies_proof_and_rejects_missing_or_swapped_assertions

### Malicious merchant

Checkout checks the merchant against the approved terms and verifies the
agent signature over the cart. Substituting items after signing fails.
Dishonest descriptions before signing and non-delivery remain possible.

- [cart_budget_tests](tests/cart_budget_tests.rs) — different_intent_merchant_key_and_modified_items_fail

### Stolen master key

An intruder can read private records, change policy, create agents and
rotate API keys. The master key alone cannot enroll a passkey, approve
an intent or directly check out. Treat disclosure as an administrative
compromise and review agent changes after rotating secrets.

- [eval_integration_issue](tests/eval_integration_issue.rs) — master_key_cannot_create_intent_or_checkout
- [passkey_register_tests](tests/passkey_register_tests.rs) — master_key_cannot_enroll_a_passkey
- [intent_approval_tests](tests/intent_approval_tests.rs) — wrong_credential_or_signature_fails

### Server database read access

A reader can see sensitive order data, identifiers and stored proofs.
Protect backups as carefully as the live database. Knowing a pending
approval link can allow rejection. The stored agent API key digest cannot
authenticate as the agent. Public verification keys do not sign new carts.

- [threat_model_tests](tests/threat_model_tests.rs) — read_only_database_digest_cannot_authorize_checkout
- [intent_approval_tests](tests/intent_approval_tests.rs) — changed_terms_fail
