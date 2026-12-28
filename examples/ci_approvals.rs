//! Prepare disposable signed fixtures only in a new CI database.
#[allow(dead_code)]
#[path = "../tests/support/passkey.rs"]
mod passkey;
use base64::{Engine as _, engine::general_purpose::STANDARD};
use mandate_core::PrincipalApproval;
use mandatepay::{mandates::unix_now, store::Db};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let path = "mandatepay.db";
    std::fs::File::create_new(path)?;
    let db = Db::open(path)?;
    passkey::register(&db);
    let mut requests = serde_json::json!({"agent_pubkey":passkey::public_key()});
    for id in [
        "control", "replay", "limits", "forged", "expired", "merchant", "pending", "rejected",
        "chaos",
    ] {
        let agent = if id == "chaos" {
            "chaos-agent"
        } else {
            "eval-attacker"
        };
        let mut terms = passkey::terms(id, 49900);
        let now = if id == "expired" {
            unix_now().checked_sub(120).ok_or("clock")?
        } else {
            unix_now()
        };
        if id == "expired" {
            terms.issued_at = now;
            terms.expires_at = now.checked_add(60).ok_or("clock")?;
        }
        if id == "merchant" {
            terms.merchants = vec!["merchant-999".into()];
        }
        for amount in [0, 100, 10000, 29900, 499000] {
            let cart = passkey::cart(&terms, amount, id);
            requests[format!("{id}-{amount}")] = passkey::signed(&terms, &cart);
        }
        db.create_intent(agent, &terms, now)
            .ok_or("fixture creation failed")?;
        let row = db.get_intent(id, now).ok_or("missing fixture")?;
        if id == "pending" {
            continue;
        }
        let challenge = if id == "forged" { [0; 32] } else { row.hash };
        let proof = PrincipalApproval {
            principal_id: terms.principal_id,
            signature: STANDARD.encode(passkey::assertion(&challenge).to_string()),
        };
        let encoded = serde_json::to_string(&proof)?;
        assert!(db.decide_intent(&row, (id != "rejected").then_some(encoded.as_str()), now));
    }
    serde_json::to_writer(std::fs::File::create_new("ci-carts.json")?, &requests)?;
    Ok(())
}
