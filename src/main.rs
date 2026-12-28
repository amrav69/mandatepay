use std::{net::SocketAddr, sync::Arc};

use mandatepay::{
    app::{
        EnrollmentConfig, build_router_with_enrollment, enroll_key_is_distinct, parse_enroll_key,
        parse_max_cap, parse_origin, parse_prune_interval_secs, parse_rp_id,
    },
    auth::resolve_api_key,
    gateway::Gateway,
    mandates::{self, Authority},
    store::Db,
};

#[tokio::main]
async fn main() {
    // The agent loads the same .env file. Accept enrollment only from the server environment.
    let enroll_key = parse_enroll_key();
    // M37: malformed .env files were silently swallowed; surface parse errors.
    // A missing file is fine (fresh clone / Docker), a malformed one is not.
    if let Err(e) = dotenvy::dotenv() {
        let msg = e.to_string();
        if !msg.contains("not found") && !msg.contains("No such") {
            eprintln!(".env parse warning: {e}");
        }
    }
    tracing_subscriber::fmt()
        .json()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .init();

    let authority = Authority::from_seed(mandates::load_seed());
    tracing::info!(authority_key = %authority.public_key_b64(), "authority public key");

    let gateway = Gateway::from_env();
    let db = match Db::open("mandatepay.db") {
        Ok(d) => d,
        Err(e) => {
            eprintln!("failed to open sqlite ledger mandatepay.db: {e}");
            std::process::exit(1);
        }
    };
    let api_key = resolve_api_key();
    if enroll_key.is_empty() {
        tracing::warn!("MANDATEPAY_ENROLL_KEY is not set; passkey registration is disabled");
    }
    if !enroll_key_is_distinct(&api_key, &enroll_key) {
        eprintln!("MANDATEPAY_ENROLL_KEY must differ from MANDATEPAY_API_KEY; refusing to start");
        std::process::exit(1);
    }
    let max_mandate_cap = parse_max_cap();
    tracing::info!(
        mandate_cap = max_mandate_cap,
        rupees = max_mandate_cap as f64 / 100.0,
        "mandate cap"
    );
    // PORT 3: prune expired nonces + stale velocity windows at startup.
    // Synchronous DELETEs; the DB mutex is released before any `.await` below.
    match db.prune_expired() {
        Ok((nonces, velocity)) => {
            tracing::info!(
                nonces_pruned = nonces,
                velocity_pruned = velocity,
                "startup prune complete"
            );
        }
        Err(e) => {
            tracing::warn!(error = %e, "startup prune failed");
        }
    }
    let state = Arc::new(mandatepay::app::AppState {
        authority,
        db,
        gateway,
        api_key: api_key.clone(),
        max_mandate_cap,
    });

    // PORT 3: hourly background prune (interval via MANDATEPAY_PRUNE_INTERVAL_SECS).
    // Each tick does a short synchronous prune then awaits the next tick;
    // the mutex is never held across `.await`.
    {
        let prune_state = Arc::clone(&state);
        let interval_secs = parse_prune_interval_secs();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(interval_secs));
            loop {
                interval.tick().await;
                match prune_state.db.prune_expired() {
                    Ok((nonces, velocity)) => {
                        tracing::info!(
                            nonces_pruned = nonces,
                            velocity_pruned = velocity,
                            "background prune complete"
                        );
                    }
                    Err(e) => {
                        tracing::warn!(error = %e, "background prune failed");
                    }
                }
            }
        });
    }

    let app = build_router_with_enrollment(
        state,
        EnrollmentConfig {
            enroll_key,
            rp_id: parse_rp_id(),
            origin: parse_origin(),
        },
    );

    let host = std::env::var("BIND_HOST").unwrap_or_else(|_| "127.0.0.1".into());
    let addr: SocketAddr = match format!("{host}:8080").parse() {
        Ok(a) => a,
        Err(e) => {
            eprintln!("invalid BIND_HOST '{host}': {e}");
            std::process::exit(1);
        }
    };
    let listener = match tokio::net::TcpListener::bind(addr).await {
        Ok(l) => l,
        Err(e) => {
            eprintln!("failed to bind {addr} (port 8080 already in use?): {e}");
            std::process::exit(1);
        }
    };
    tracing::info!(%addr, "listening");
    if let Err(e) = axum::serve(listener, app).await {
        eprintln!("server error: {e}");
        std::process::exit(1);
    }
}
