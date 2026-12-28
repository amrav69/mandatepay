//! Test-only WebAuthn fixtures. No production signing path.
use base64::{
    Engine as _,
    engine::general_purpose::{STANDARD, URL_SAFE_NO_PAD as URL},
};
use mandate_core::{IntentMandate, PasskeyPrincipal, PrincipalApproval};
use mandatepay::{
    mandates::{try_new_token, unix_now},
    store::Db,
};
use p256::ecdsa::{Signature, SigningKey, signature::Signer};
use serde_json::json;
use sha2::{Digest, Sha256};

pub fn register(db: &Db) {
    let key = SigningKey::from_bytes(&[7; 32].into()).unwrap();
    let mut spki = hex::decode("3059301306072a8648ce3d020106082a8648ce3d030107034200").unwrap();
    spki.extend_from_slice(key.verifying_key().to_sec1_point(false).as_bytes());
    assert!(
        db.insert_passkey(&PasskeyPrincipal {
            principal_id: "human".into(),
            credential_id: "Y3JlZA".into(),
            public_key_spki: spki,
            rp_id: "localhost".into(),
            origin: "http://localhost:8080".into()
        })
        .unwrap()
    );
}

pub fn terms(id: &str, cap: u64) -> IntentMandate {
    let now = unix_now();
    IntentMandate {
        version: 2,
        intent_id: id.into(),
        principal_id: "human".into(),
        agent_pubkey: public_key(),
        merchants: vec!["merchant-001".into()],
        currency: "INR".into(),
        per_order_cap_minor: cap,
        total_budget_minor: cap,
        issued_at: now,
        expires_at: now + 3600,
        nonce: try_new_token("nonce_", 16).unwrap(),
    }
}
pub fn assertion(hash: &[u8]) -> serde_json::Value {
    let key = SigningKey::from_bytes(&[7; 32].into()).unwrap();
    let client=json!({"type":"webauthn.get","challenge":URL.encode(hash),"origin":"http://localhost:8080","crossOrigin":false}).to_string();
    let mut auth = Sha256::digest(b"localhost").to_vec();
    auth.extend_from_slice(&[5, 0, 0, 0, 1]);
    let mut msg = auth.clone();
    msg.extend_from_slice(&Sha256::digest(client.as_bytes()));
    let sig: Signature = key.sign(&msg);
    json!({"credential_id":"Y3JlZA","authenticator_data":URL.encode(auth),"client_data_json":URL.encode(client),"signature":URL.encode(sig.to_der().as_bytes())})
}
pub fn approve(db: &Db, agent: &str, cap: u64) -> IntentMandate {
    approve_terms(db, agent, terms(&try_new_token("int_", 16).unwrap(), cap))
}
pub fn approve_terms(db: &Db, agent: &str, i: IntentMandate) -> IntentMandate {
    let now = unix_now();
    db.create_intent(agent, &i, now).unwrap();
    let row = db.get_intent(&i.intent_id, now).unwrap();
    let proof = PrincipalApproval {
        principal_id: i.principal_id.clone(),
        signature: STANDARD.encode(assertion(&row.hash).to_string()),
    };
    assert!(db.decide_intent(&row, Some(&serde_json::to_string(&proof).unwrap()), now));
    i
}

pub fn public_key() -> String {
    STANDARD.encode(
        ed25519_dalek::SigningKey::from_bytes(&[19; 32])
            .verifying_key()
            .to_bytes(),
    )
}

pub fn cart(i: &IntentMandate, amount: u64, tag: &str) -> mandate_core::CartMandate {
    mandate_core::CartMandate {
        version: 2,
        intent_hash: hex::encode(mandate_core::intent_hash(i).unwrap()),
        cart_id: format!("c_{tag}"),
        merchant_id: i.merchants[0].clone(),
        items: vec![mandate_core::CartItem {
            sku: "book".into(),
            name: "Book".into(),
            qty: 1,
            unit_price_minor: amount,
        }],
        currency: "INR".into(),
        total_minor: amount,
        created_at: i.issued_at,
        nonce: format!("cart_nonce_{tag}"),
    }
}

pub fn signed(i: &IntentMandate, c: &mandate_core::CartMandate) -> serde_json::Value {
    use ed25519_dalek::Signer;
    let sig = ed25519_dalek::SigningKey::from_bytes(&[19; 32])
        .sign(&mandate_core::cart_bytes(c).unwrap());
    json!({"intent_id":i.intent_id,"cart":c,"cart_signature":STANDARD.encode(sig.to_bytes())})
}

pub fn checkout(i: &IntentMandate, amount: u64) -> serde_json::Value {
    signed(i, &cart(i, amount, &i.nonce))
}
