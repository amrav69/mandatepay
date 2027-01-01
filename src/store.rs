use crate::mandates::unix_now;
use mandate_core::PasskeyPrincipal;
use rusqlite::{Connection, params};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::sync::{Arc, Mutex};

#[derive(Debug, Clone, Serialize)]
pub struct DecisionRow {
    pub id: i64,
    pub ts: i64,
    pub endpoint: String,
    pub decision: String,
    pub reason: String,
    pub payload: String,
    pub audit_hash: String,
    pub prev_hash: String,
}

#[derive(Debug, Clone, Serialize)]
pub struct LedgerStats {
    pub total: i64,
    pub allow: i64,
    pub reject: i64,
    pub issued: i64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AgentPolicy {
    pub agent_id: String,
    pub max_cap: u64,
    pub velocity_limit: u32,
    pub velocity_window_secs: u64,
    pub allowed_merchants: Vec<String>,
}

/// Single source of truth for new-agent defaults. The checkout fallback
/// for unknown agents uses these too (previously the looser server cap, 2x looser).
pub const DEFAULT_AGENT_MAX_CAP: u64 = 50_000;
pub const DEFAULT_VELOCITY_LIMIT: u32 = 50;
pub const DEFAULT_VELOCITY_WINDOW_SECS: u64 = 60;
/// Upper bound for velocity windows. Larger windows collapse the aligned window
/// computation toward window_start 0 and never reset in practice; beyond a week
/// is a caller bug, rejected at both layers (including values above i64::MAX).
pub const MAX_VELOCITY_WINDOW_SECS: u64 = 604_800;
/// Longest mandate lifetime issuable (`ttl_secs` validator is 60..=86400).
pub const MAX_MANDATE_TTL_SECS: u64 = 86_400;
/// Clock-skew leeway in `policy::validate_stateless` (future `issued_at`).
pub const CLOCK_SKEW_SECS: u64 = 60;
/// Safety margin for prune cutoffs (covers restart gaps and boundary races).
pub const PRUNE_MARGIN_SECS: u64 = 3_600;
/// Nonces older than this are guaranteed expired: max TTL + skew + margin.
pub const NONCE_RETENTION_SECS: u64 = MAX_MANDATE_TTL_SECS + CLOCK_SKEW_SECS + PRUNE_MARGIN_SECS;
/// Velocity windows older than this can never be current: max window + margin.
pub const VELOCITY_RETENTION_SECS: u64 = MAX_VELOCITY_WINDOW_SECS + PRUNE_MARGIN_SECS;
/// Default background prune cadence when `MANDATEPAY_PRUNE_INTERVAL_SECS` is unset.
pub const DEFAULT_PRUNE_INTERVAL_SECS: u64 = 3_600;

/// Result of charging one velocity slot: admission plus the exact window row
/// that was incremented. Persist `window_start` and hand it to
/// `refund_velocity` on failure paths.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct VelocityOutcome {
    pub allowed: bool,
    pub window_start: u64,
}

/// The SQLite store. Cloning shares one connection behind a mutex, so a test
/// can seed rows directly while the router serves the same database.
#[derive(Clone)]
pub struct Db(Arc<Mutex<Connection>>, Option<u64>);

// Helpers for safe i64 -> u32/u64 conversion with explicit bounds check (no silent wrap)
fn checked_u32(v: i64, col: usize, field: &str) -> rusqlite::Result<u32> {
    u32::try_from(v).map_err(|_| {
        rusqlite::Error::InvalidColumnType(col, field.into(), rusqlite::types::Type::Integer)
    })
}
fn checked_u64(v: i64, col: usize, field: &str) -> rusqlite::Result<u64> {
    if v < 0 {
        return Err(rusqlite::Error::InvalidColumnType(
            col,
            field.into(),
            rusqlite::types::Type::Integer,
        ));
    }
    Ok(v as u64)
}

/// Checked u64 -> i64 for DB writes. Rejects values that would wrap negative
/// instead of silently storing them (stored DoS via `as i64` wrap).
fn checked_i64(v: u64, field: &str) -> rusqlite::Result<i64> {
    i64::try_from(v)
        .map_err(|_| rusqlite::Error::InvalidParameterName(format!("{field} exceeds i64::MAX")))
}

/// Default allowlist for brand-new agents (per-agent value is authoritative after creation).
pub const DEFAULT_ALLOWLIST_JSON: &str = r#"["merchant-001"]"#;

/// Generate a fresh per-agent API key (32B base64) and its SHA256 hex hash.
/// Plaintext is returned once to the admin caller; only the hash is stored.
pub fn generate_agent_key() -> (String, String) {
    use base64::{Engine as _, engine::general_purpose::STANDARD as B64};
    let mut raw = [0u8; 32];
    getrandom::fill(&mut raw).expect("os randomness unavailable");
    let plaintext = B64.encode(raw);
    let hash = hex::encode(Sha256::digest(plaintext.as_bytes()));
    (plaintext, hash)
}

/// Hash a candidate plaintext the same way for constant-time comparison.
fn hash_candidate(provided: &str) -> String {
    hex::encode(Sha256::digest(provided.as_bytes()))
}

impl Db {
    /// Parse the stored allowlist JSON, falling back to legacy CSV split with a
    /// warning so corrupt rows are visible instead of silently reinterpreted.
    fn parse_merchants(raw: &str) -> Vec<String> {
        match serde_json::from_str::<Vec<String>>(raw) {
            Ok(v) => v,
            Err(e) => {
                tracing::warn!(error = %e, "agents.allowed_merchants is not JSON, falling back to CSV split");
                raw.split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }
        }
    }
}

const SCHEMA: &str = "
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts INTEGER NOT NULL,
    endpoint TEXT NOT NULL,
    decision TEXT NOT NULL,
    reason TEXT NOT NULL,
    payload TEXT NOT NULL,
    audit_hash TEXT NOT NULL DEFAULT '',
    prev_hash TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS nonces (
    nonce TEXT PRIMARY KEY,
    claimed_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS orders (
    mandate_id TEXT PRIMARY KEY,
    order_id TEXT NOT NULL,
    amount INTEGER NOT NULL,
    created_at INTEGER NOT NULL,
    status TEXT NOT NULL DEFAULT 'completed'
);
CREATE TABLE IF NOT EXISTS spend (
    cart_id TEXT PRIMARY KEY NOT NULL,
    intent_id TEXT NOT NULL,
    nonce TEXT NOT NULL UNIQUE,
    cart_hash BLOB NOT NULL CHECK(length(cart_hash)=32),
    amount_paise INTEGER NOT NULL CHECK(amount_paise>0),
    window_start INTEGER NOT NULL,
    released INTEGER NOT NULL DEFAULT 0 CHECK(released IN (0,1))
);
CREATE INDEX IF NOT EXISTS spend_by_intent ON spend(intent_id, released);
CREATE TABLE IF NOT EXISTS agents (
    agent_pubkey TEXT,
    agent_id TEXT PRIMARY KEY,
    max_cap INTEGER NOT NULL DEFAULT 50000,
    velocity_limit INTEGER NOT NULL DEFAULT 50,
    velocity_window_secs INTEGER NOT NULL DEFAULT 60,
    allowed_merchants TEXT NOT NULL DEFAULT '[\"merchant-001\"]',
    api_key_hash TEXT NOT NULL DEFAULT '',
    created_at INTEGER NOT NULL,
    updated_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS agent_velocity (
    agent_id TEXT NOT NULL,
    window_start INTEGER NOT NULL,
    count INTEGER NOT NULL DEFAULT 1,
    PRIMARY KEY (agent_id, window_start)
);
CREATE TABLE IF NOT EXISTS passkeys (
    principal_id TEXT NOT NULL,
    credential_id TEXT PRIMARY KEY,
    public_key_spki BLOB NOT NULL,
    rp_id TEXT NOT NULL,
    origin TEXT NOT NULL,
    created_at INTEGER NOT NULL
);
CREATE TABLE IF NOT EXISTS challenges (
    id TEXT PRIMARY KEY,
    challenge BLOB NOT NULL,
    purpose TEXT NOT NULL,
    principal_id TEXT NOT NULL,
    expires_at INTEGER NOT NULL,
    used INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS intents (
    id TEXT PRIMARY KEY NOT NULL,
    agent_id TEXT NOT NULL,
    intent_json TEXT NOT NULL,
    intent_hash BLOB NOT NULL UNIQUE CHECK(length(intent_hash)=32),
    status TEXT NOT NULL CHECK(status IN ('pending','approved','rejected','expired')),
    assertion_json TEXT,
    created_at INTEGER NOT NULL,
    expires_at INTEGER NOT NULL
);
";

/// Stored intent and the canonical hash the authenticator must sign.
pub struct StoredIntent {
    /// Agent that created the request.
    pub agent_id: String,
    /// Exact proposed terms.
    pub intent: mandate_core::IntentMandate,
    /// Original challenge.
    pub hash: [u8; 32],
    /// Current lifecycle state, including expiration.
    pub status: String,
    /// Latest time for the human to respond.
    pub deadline: u64,
    /// Server-only WebAuthn approval bundle.
    pub(crate) assertion: Option<String>,
}

impl Db {
    /// Bind a previously unregistered key. Repeating an identical binding is safe.
    pub(crate) fn bind_key(&self, id: &str, key: &str) -> rusqlite::Result<bool> {
        let conn = self.0.lock().map_err(|_| rusqlite::Error::InvalidQuery)?;
        let changed = conn.execute(
            "UPDATE agents SET agent_pubkey=?2 WHERE agent_id=?1
             AND (agent_pubkey IS NULL OR agent_pubkey=?2)",
            params![id, key],
        )?;
        Ok(changed == 1)
    }

    /// Verify the intent key is the one enrolled by the administrator.
    pub(crate) fn key_matches(&self, id: &str, key: &str) -> rusqlite::Result<bool> {
        let conn = self.0.lock().map_err(|_| rusqlite::Error::InvalidQuery)?;
        conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM agents WHERE agent_id=?1 AND agent_pubkey=?2)",
            params![id, key],
            |r| r.get(0),
        )
    }

    /// Reserve nonce, velocity, budget and order together, before any network I/O.
    pub(crate) fn reserve_cart(
        &self,
        row: &StoredIntent,
        api_key: &str,
        principal: &PasskeyPrincipal,
        approval: &mandate_core::PrincipalApproval,
        cart: &mandate_core::CartMandate,
        signature: &str,
    ) -> Result<Option<&'static str>, crate::error::AppError> {
        use crate::error::AppError;
        let invalid = || AppError::BadRequest("approval rejected".into());
        let mut conn = self.0.lock().map_err(|_| invalid())?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let now = unix_now();
        let i = &row.intent;
        // Recheck the policy, credential and approval snapshot under the write lock.
        let (cap, allowed): (i64, String) = tx
            .query_row(
                "SELECT a.max_cap, a.allowed_merchants
             FROM agents a JOIN intents i ON i.agent_id=a.agent_id
             JOIN passkeys p ON p.principal_id=?1 AND p.credential_id=?2
                AND p.public_key_spki=?3 AND p.rp_id=?4 AND p.origin=?5
             WHERE a.agent_id=?6 AND a.api_key_hash=?7 AND a.agent_pubkey=?8
                AND i.id=?9 AND i.intent_hash=?10 AND i.status='approved'
                AND i.assertion_json=?11 AND i.intent_json=?12",
                params![
                    principal.principal_id,
                    principal.credential_id,
                    principal.public_key_spki,
                    principal.rp_id,
                    principal.origin,
                    row.agent_id,
                    hash_candidate(api_key.trim()),
                    i.agent_pubkey,
                    i.intent_id,
                    row.hash,
                    row.assertion,
                    serde_json::to_string(i).map_err(|_| invalid())?
                ],
                |r| Ok((r.get(0)?, r.get(1)?)),
            )
            .map_err(|_| invalid())?;
        let merchants: Vec<String> = serde_json::from_str(&allowed).map_err(|_| invalid())?;
        // Phase 2.5 used the intent id or intent_id:merchant as the order key.
        let prior: i64 = tx.query_row(
            "SELECT COALESCE(SUM(amount),0) FROM orders
             WHERE (mandate_id=?1 OR (mandate_id>=?1||':' AND mandate_id<?1||';'))
             AND status IN ('pending','completed')
             AND NOT EXISTS (SELECT 1 FROM spend WHERE cart_id=orders.mandate_id)",
            [&i.intent_id],
            |r| r.get(0),
        )?;
        let spent: i64 = tx.query_row(
            "SELECT COALESCE(SUM(amount_paise),0) FROM spend WHERE intent_id=?1 AND released=0",
            [&i.intent_id],
            |r| r.get(0),
        )?;
        let approved = mandate_core::verify_checkout(
            i,
            approval,
            principal,
            cart,
            signature,
            u64::try_from(spent.checked_add(prior).ok_or_else(invalid)?).map_err(|_| invalid())?,
            now,
        )
        .map_err(|_| invalid())?;
        if i.per_order_cap_minor > u64::try_from(cap).map_err(|_| invalid())?
            || !merchants.contains(&approved.merchant_id)
        {
            return Ok(Some("amount or merchant exceeds agent policy"));
        }
        if tx.execute(
            "INSERT OR IGNORE INTO nonces(nonce,claimed_at) VALUES(?1,?2)",
            params![approved.cart_nonce, checked_i64(now, "now")?],
        )? != 1
        {
            return Ok(Some("nonce already consumed"));
        }
        let velocity = Self::charge_velocity(&tx, &row.agent_id, self.1.unwrap_or(now))?;
        if !velocity.allowed {
            return Ok(Some("velocity limit exceeded"));
        }
        let hash = mandate_core::cart_hash(cart).map_err(|_| invalid())?;
        let amount = checked_i64(approved.amount_minor, "paise")?;
        let window = checked_i64(velocity.window_start, "window")?;
        let recorded = tx.execute(
            "INSERT OR IGNORE INTO spend
             (cart_id,intent_id,nonce,cart_hash,amount_paise,window_start)
             VALUES(?1,?2,?3,?4,?5,?6)",
            params![
                cart.cart_id,
                i.intent_id,
                approved.cart_nonce,
                hash,
                amount,
                window
            ],
        )?;
        if recorded != 1 {
            return Ok(Some("duplicate cart or nonce already consumed"));
        }
        let reserved = tx.execute(
            "INSERT OR IGNORE INTO orders (mandate_id,order_id,amount,created_at,status)
             VALUES(?1,'__PENDING__',?2,?3,'pending')",
            params![cart.cart_id, amount, checked_i64(now, "now")?],
        )?;
        if reserved != 1 {
            return Ok(Some("duplicate cart"));
        }
        tx.commit()?;
        Ok(None)
    }

    /// A failed gateway call restores the exact budget and velocity charge, never the nonce.
    pub(crate) fn fail_cart(&self, id: &str, agent: &str) -> rusqlite::Result<()> {
        let mut conn = self.0.lock().map_err(|_| rusqlite::Error::InvalidQuery)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let failed = tx.execute(
            "UPDATE orders SET status='failed',order_id='__FAILED__'
             WHERE mandate_id=?1 AND status='pending'",
            [id],
        )?;
        if failed != 1 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        Self::release_spend(&tx, id, agent)?;
        tx.commit()
    }

    fn release_spend(tx: &Connection, id: &str, agent: &str) -> rusqlite::Result<()> {
        let released = tx.execute(
            "UPDATE spend SET released=1 WHERE cart_id=?1 AND released=0",
            [id],
        )?;
        if released != 1 {
            return Err(rusqlite::Error::InvalidQuery);
        }
        tx.execute(
            "UPDATE agent_velocity SET count=count-1 WHERE count>0 AND agent_id=?1
             AND window_start=(SELECT window_start FROM spend WHERE cart_id=?2)",
            params![agent, id],
        )?;
        Ok(())
    }

    /// Keep spend charged when the network cannot confirm the order outcome.
    pub(crate) fn mark_unknown(&self, cart: &str) -> rusqlite::Result<()> {
        let conn = self.0.lock().map_err(|_| rusqlite::Error::InvalidQuery)?;
        if conn.execute(
            "UPDATE orders SET status='unknown' WHERE mandate_id=?1 AND status='pending'",
            [cart],
        )? != 1
        {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        Ok(())
    }

    /// Resolve an uncertain order offline after checking the gateway receipt.
    /// None means the operator confirmed no order exists. A crashed pending
    /// request must be at least five minutes old and the server stopped.
    pub fn reconcile_order(
        &self,
        cart: &str,
        amount: u64,
        confirmed_order: Option<&str>,
    ) -> rusqlite::Result<()> {
        let mut conn = self.0.lock().map_err(|_| rusqlite::Error::InvalidQuery)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let cutoff = unix_now()
            .checked_sub(300)
            .ok_or(rusqlite::Error::InvalidQuery)?;
        let agent: String = tx.query_row(
            "SELECT i.agent_id FROM orders o JOIN spend s ON s.cart_id=o.mandate_id
             JOIN intents i ON i.id=s.intent_id
             WHERE o.mandate_id=?1 AND o.amount=?2 AND s.amount_paise=?2 AND s.released=0
             AND (o.status='unknown' OR (o.status='pending' AND o.created_at<=?3))",
            params![
                cart,
                checked_i64(amount, "amount")?,
                checked_i64(cutoff, "cutoff")?
            ],
            |row| row.get(0),
        )?;
        let (status, order) = match confirmed_order {
            Some(id) if crate::gateway::valid_order_id(id) => ("completed", id),
            Some(_) => return Err(rusqlite::Error::InvalidQuery),
            None => {
                Self::release_spend(&tx, cart, &agent)?;
                ("failed", "__FAILED__")
            }
        };
        if tx.execute(
            "UPDATE orders SET status=?1, order_id=?2 WHERE mandate_id=?3
             AND (?1='failed' OR NOT EXISTS (SELECT 1 FROM orders WHERE order_id=?2))",
            params![status, order, cart],
        )? != 1
        {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let payload =
            serde_json::json!({"cart_id":cart,"amount_minor":amount,"order_id":confirmed_order});
        Self::append_decision(
            &tx,
            "offline/reconcile",
            "RECONCILED",
            status,
            &payload.to_string(),
        )?;
        tx.commit()
    }

    /// Resolve a unique agent from a presented key, never a caller-supplied identity.
    pub fn intent_agent(&self, key: &str) -> Option<String> {
        if key.trim().is_empty() {
            return None;
        }
        self.0
            .lock()
            .ok()?
            .query_row(
                "SELECT min(agent_id) FROM agents WHERE api_key_hash=?1 HAVING count(*)=1",
                [hash_candidate(key.trim())],
                |r| r.get(0),
            )
            .ok()
    }

    /// Persist an intent once. Reusing the same signed challenge is forbidden.
    pub fn create_intent(
        &self,
        agent: &str,
        intent: &mandate_core::IntentMandate,
        now: u64,
    ) -> Option<()> {
        let hash = mandate_core::intent_hash(intent).ok()?;
        let deadline = intent.expires_at.min(now.checked_add(900)?);
        if deadline <= now {
            return None;
        }
        let now = i64::try_from(now).ok()?;
        let deadline = i64::try_from(deadline).ok()?;
        self.0.lock().ok()?.execute(
            "INSERT INTO intents(id,agent_id,intent_json,intent_hash,status,created_at,expires_at)
             VALUES (?1,?2,?3,?4,'pending',?5,?6)",
            params![intent.intent_id,agent,serde_json::to_string(intent).ok()?,hash.as_slice(),now,deadline]).ok()?;
        Some(())
    }

    /// Read stored terms only if their canonical hash and id still match.
    pub fn get_intent(&self, id: &str, now: u64) -> Option<StoredIntent> {
        let now = i64::try_from(now).ok()?;
        let db = self.0.lock().ok()?;
        db.execute("UPDATE intents SET status='expired' WHERE id=?1 AND status='pending' AND expires_at<=?2",params![id,now]).ok()?;
        let (agent_id, raw, hash, status, deadline, assertion) = db
            .query_row(
                "SELECT agent_id, intent_json, intent_hash, status, expires_at, assertion_json
             FROM intents WHERE id=?1",
                [id],
                |r| {
                    Ok((
                        r.get::<_, String>(0)?,
                        r.get::<_, String>(1)?,
                        r.get::<_, [u8; 32]>(2)?,
                        r.get::<_, String>(3)?,
                        r.get::<_, i64>(4)?,
                        r.get::<_, Option<String>>(5)?,
                    ))
                },
            )
            .ok()?;
        let intent: mandate_core::IntentMandate = serde_json::from_str(&raw).ok()?;
        if intent.intent_id != id || mandate_core::intent_hash(&intent).ok()? != hash {
            return None;
        }
        Some(StoredIntent {
            agent_id,
            intent,
            hash,
            status,
            deadline: u64::try_from(deadline).ok()?,
            assertion,
        })
    }

    /// Only one decision can win, and only for the unchanged pending proposal.
    pub fn decide_intent(&self, row: &StoredIntent, assertion: Option<&str>, now: u64) -> bool {
        let (Ok(now), Ok(deadline)) = (i64::try_from(now), i64::try_from(row.deadline)) else {
            return false;
        };
        let Ok(db) = self.0.lock() else { return false };
        let Ok(raw) = serde_json::to_string(&row.intent) else {
            return false;
        };
        let status = if assertion.is_some() {
            "approved"
        } else {
            "rejected"
        };
        matches!(db.execute(
            "UPDATE intents SET status=?1, assertion_json=?2 WHERE id=?3 AND status='pending'
             AND expires_at>?4 AND intent_hash=?5 AND intent_json=?6 AND agent_id=?7 AND expires_at=?8",
            params![status,assertion,row.intent.intent_id,now,row.hash.as_slice(),raw,row.agent_id,deadline]),Ok(1))
    }

    /// List only credentials scoped to this principal and deployment.
    pub fn approval_credentials(
        &self,
        principal: &str,
        rp: &str,
        origin: &str,
    ) -> Option<Vec<String>> {
        let db = self.0.lock().ok()?;
        let mut stmt=db.prepare("SELECT credential_id FROM passkeys WHERE principal_id=?1 AND rp_id=?2 AND origin=?3").ok()?;
        stmt.query_map(params![principal, rp, origin], |r| r.get(0))
            .ok()?
            .collect::<rusqlite::Result<_>>()
            .ok()
    }
}

impl Db {
    fn column_exists(conn: &Connection, table: &str, column: &str) -> rusqlite::Result<bool> {
        // PRAGMA table_info cannot take a bound parameter; table/column are
        // internal constants only, allowlisted so a future caller cannot inject.
        const ALLOWED_TABLES: &[&str] = &["decisions", "orders", "agents", "nonces", "challenges"];
        if !ALLOWED_TABLES.contains(&table) {
            return Err(rusqlite::Error::InvalidParameterName(format!(
                "unexpected table {table}"
            )));
        }
        let sql = format!("PRAGMA table_info(\"{table}\")");
        let mut stmt = conn.prepare(&sql)?;
        let rows = stmt.query_map([], |row| {
            let name: String = row.get(1)?;
            Ok(name)
        })?;
        for name in rows {
            if name? == column {
                return Ok(true);
            }
        }
        Ok(false)
    }

    /// Pin only the rate-limit clock on this handle and its future clones.
    /// Tests can share a ledger across windows without changing approval expiry,
    /// nonce timestamps or the clock on other handles to the same database.
    #[must_use]
    pub fn with_fixed_velocity_time(self, seconds: u64) -> Self {
        Self(self.0, Some(seconds))
    }

    pub fn open(path: &str) -> rusqlite::Result<Self> {
        let conn = Connection::open(path)?;
        conn.execute_batch(SCHEMA)?;
        // Handle DBs created before audit_hash/prev_hash and before orders.status
        // Use both user_version and column existence for idempotency across upgrades.
        let version: i64 = conn
            .query_row("PRAGMA user_version", [], |r| r.get(0))
            .unwrap_or(0);
        // Migration v1: audit_hash / prev_hash columns (pre-0.1.0 DBs)
        let has_audit = Self::column_exists(&conn, "decisions", "audit_hash")?;
        if !has_audit {
            conn.execute(
                "ALTER TABLE decisions ADD COLUMN audit_hash TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        let has_prev = Self::column_exists(&conn, "decisions", "prev_hash")?;
        if !has_prev {
            conn.execute(
                "ALTER TABLE decisions ADD COLUMN prev_hash TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        // Migration v2: orders.status for pending reservation
        let has_status = Self::column_exists(&conn, "orders", "status")?;
        if !has_status {
            conn.execute(
                "ALTER TABLE orders ADD COLUMN status TEXT NOT NULL DEFAULT 'completed'",
                [],
            )?;
        }
        // Migration v3: agents.api_key_hash for per-agent keys.
        // Existing rows keep '' until rotated; operator must call
        // POST /v1/agents/:id/rotate with the master key to issue a usable key.
        let has_key_hash = Self::column_exists(&conn, "agents", "api_key_hash")?;
        if !has_key_hash {
            conn.execute(
                "ALTER TABLE agents ADD COLUMN api_key_hash TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        if !Self::column_exists(&conn, "agents", "agent_pubkey")? {
            conn.execute("ALTER TABLE agents ADD COLUMN agent_pubkey TEXT", [])?;
        }
        // Migration v4 (2.3): bind each challenge to the principal it was
        // minted for, so a challenge for A cannot enroll B.
        let has_challenge_principal = Self::column_exists(&conn, "challenges", "principal_id")?;
        if !has_challenge_principal {
            conn.execute(
                "ALTER TABLE challenges ADD COLUMN principal_id TEXT NOT NULL DEFAULT ''",
                [],
            )?;
        }
        let legacy_unkeyed: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM agents WHERE api_key_hash = ''",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if legacy_unkeyed > 0 {
            tracing::warn!(
                count = legacy_unkeyed,
                "agents table has rows without api_key_hash; rotate to issue keys"
            );
        }
        // Backfill legacy audit_hash chain if any row still has empty hash (DB upgraded from pre-chain version)
        let empty_count: i64 = conn
            .query_row(
                "SELECT COUNT(*) FROM decisions WHERE audit_hash = ''",
                [],
                |r| r.get(0),
            )
            .unwrap_or(0);
        if empty_count > 0 {
            let mut stmt = conn.prepare(
                "SELECT id, ts, endpoint, decision, reason, payload FROM decisions ORDER BY id ASC",
            )?;
            let rows = stmt.query_map([], |row| {
                Ok((
                    row.get::<_, i64>(0)?,
                    row.get::<_, i64>(1)?,
                    row.get::<_, String>(2)?,
                    row.get::<_, String>(3)?,
                    row.get::<_, String>(4)?,
                    row.get::<_, String>(5)?,
                ))
            })?;
            let collected: Vec<(i64, i64, String, String, String, String)> =
                rows.collect::<Result<Vec<_>, _>>()?;
            drop(stmt);
            let mut prev = String::new();
            for (id, ts, endpoint, decision, reason, payload) in collected {
                let mut hasher = Sha256::new();
                hasher.update(prev.as_bytes());
                hasher.update(b"|");
                hasher.update(endpoint.as_bytes());
                hasher.update(b"|");
                hasher.update(decision.as_bytes());
                hasher.update(b"|");
                hasher.update(reason.as_bytes());
                hasher.update(b"|");
                hasher.update(payload.as_bytes());
                hasher.update(b"|");
                hasher.update(ts.to_be_bytes());
                let hash = hex::encode(hasher.finalize());
                conn.execute(
                    "UPDATE decisions SET audit_hash = ?1, prev_hash = ?2 WHERE id = ?3",
                    params![hash, prev, id],
                )?;
                prev = hash;
            }
        }
        if version < 3 {
            conn.execute_batch("PRAGMA user_version = 3")?;
        }
        Ok(Db(Arc::new(Mutex::new(conn)), None))
    }

    pub fn record_decision(
        &self,
        endpoint: &str,
        decision: &str,
        reason: &str,
        payload: &str,
    ) -> rusqlite::Result<()> {
        // rusqlite Transaction API (IMMEDIATE) instead of manual BEGIN/COMMIT
        // strings, so a COMMIT failure also rolls back and cannot leave the
        // connection stuck inside a transaction. The Mutex still serializes
        // threads; the transaction serializes at SQLite level (no chain fork).
        let mut conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        Self::append_decision(&tx, endpoint, decision, reason, payload)?;
        tx.commit()
    }

    fn append_decision(
        tx: &Connection,
        endpoint: &str,
        decision: &str,
        reason: &str,
        payload: &str,
    ) -> rusqlite::Result<()> {
        let ts = unix_now() as i64;
        // Empty table (genesis) -> ""; real DB errors propagate (M-prev_hash).
        let prev_hash: String = match tx.query_row(
            "SELECT audit_hash FROM decisions ORDER BY id DESC LIMIT 1",
            [],
            |r| r.get(0),
        ) {
            Ok(h) => h,
            Err(rusqlite::Error::QueryReturnedNoRows) => String::new(),
            Err(e) => return Err(e),
        };
        let mut hasher = Sha256::new();
        hasher.update(prev_hash.as_bytes());
        hasher.update(b"|");
        hasher.update(endpoint.as_bytes());
        hasher.update(b"|");
        hasher.update(decision.as_bytes());
        hasher.update(b"|");
        hasher.update(reason.as_bytes());
        hasher.update(b"|");
        hasher.update(payload.as_bytes());
        hasher.update(b"|");
        hasher.update(ts.to_be_bytes());
        let audit_hash = hex::encode(hasher.finalize());
        tx.execute(
            "INSERT INTO decisions (ts, endpoint, decision, reason, payload, audit_hash, prev_hash)
                 VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7)",
            params![
                ts, endpoint, decision, reason, payload, audit_hash, prev_hash
            ],
        )?;
        Ok(())
    }

    pub fn try_claim_nonce(&self, nonce: &str) -> rusqlite::Result<bool> {
        self.try_claim_nonce_at(nonce, unix_now())
    }

    /// Clock-injection variant for tests: claim `nonce` with an explicit
    /// `claimed_at` so prune tests can simulate expired vs live nonces.
    pub fn try_claim_nonce_at(&self, nonce: &str, claimed_at: u64) -> rusqlite::Result<bool> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let changed = conn.execute(
            "INSERT OR IGNORE INTO nonces (nonce, claimed_at) VALUES (?1, ?2)",
            params![nonce, claimed_at as i64],
        )?;
        Ok(changed > 0)
    }

    /// Delete expired nonces, stale velocity windows and spent registration
    /// challenges. Returns `(nonces_deleted, velocity_rows_deleted)`. Never
    /// touches `decisions` (hash chain) or `orders` (idempotency). Short
    /// synchronous DELETEs; the mutex is released before returning so callers
    /// never hold it across `.await`.
    pub fn prune_expired(&self) -> rusqlite::Result<(usize, usize)> {
        self.prune_expired_at(unix_now())
    }

    /// Clock-injection variant for tests.
    pub fn prune_expired_at(&self, now: u64) -> rusqlite::Result<(usize, usize)> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let nonce_cutoff = now.saturating_sub(NONCE_RETENTION_SECS) as i64;
        let velocity_cutoff = now.saturating_sub(VELOCITY_RETENTION_SECS) as i64;
        let nonces_deleted = conn.execute(
            "DELETE FROM nonces WHERE claimed_at < ?1",
            params![nonce_cutoff],
        )?;
        let velocity_deleted = conn.execute(
            "DELETE FROM agent_velocity WHERE window_start < ?1",
            params![velocity_cutoff],
        )?;
        // Challenges are single-use rows; once spent or expired they are
        // garbage. Their count is deliberately not in the returned tuple.
        conn.execute(
            "DELETE FROM challenges WHERE expires_at < ?1 OR used = 1",
            params![checked_i64(now, "now")?],
        )?;
        Ok((nonces_deleted, velocity_deleted))
    }

    pub fn rollback_nonce(&self, nonce: &str) -> rusqlite::Result<()> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute("DELETE FROM nonces WHERE nonce = ?1", params![nonce])?;
        Ok(())
    }

    pub fn list_recent(&self, limit: i64) -> rusqlite::Result<Vec<DecisionRow>> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, ts, endpoint, decision, reason, payload, audit_hash, prev_hash FROM decisions ORDER BY id DESC LIMIT ?1",
        )?;
        let rows = stmt
            .query_map(params![limit], |row| {
                Ok(DecisionRow {
                    id: row.get(0)?,
                    ts: row.get(1)?,
                    endpoint: row.get(2)?,
                    decision: row.get(3)?,
                    reason: row.get(4)?,
                    payload: row.get(5)?,
                    audit_hash: row.get(6)?,
                    prev_hash: row.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?;
        Ok(rows)
    }

    pub fn get_decision(&self, id: i64) -> rusqlite::Result<Option<DecisionRow>> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT id, ts, endpoint, decision, reason, payload, audit_hash, prev_hash FROM decisions WHERE id = ?1",
        )?;
        let mut rows = stmt.query(params![id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(DecisionRow {
                id: row.get(0)?,
                ts: row.get(1)?,
                endpoint: row.get(2)?,
                decision: row.get(3)?,
                reason: row.get(4)?,
                payload: row.get(5)?,
                audit_hash: row.get(6)?,
                prev_hash: row.get(7)?,
            }))
        } else {
            Ok(None)
        }
    }

    pub fn verify_chain(&self) -> rusqlite::Result<bool> {
        // Snapshot rows under the lock, then hash outside it so writers
        // are not blocked for the whole walk. A concurrent write may land
        // after the snapshot (verified on next call) but can never corrupt
        // this verification pass.
        let snapshot: Vec<DecisionRow> = {
            let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
            let mut stmt = conn.prepare(
                "SELECT id, ts, endpoint, decision, reason, payload, audit_hash, prev_hash FROM decisions ORDER BY id ASC",
            )?;
            stmt.query_map([], |row| {
                Ok(DecisionRow {
                    id: row.get(0)?,
                    ts: row.get(1)?,
                    endpoint: row.get(2)?,
                    decision: row.get(3)?,
                    reason: row.get(4)?,
                    payload: row.get(5)?,
                    audit_hash: row.get(6)?,
                    prev_hash: row.get(7)?,
                })
            })?
            .collect::<Result<Vec<_>, _>>()?
        };
        let mut expected_prev = String::new();
        for r in &snapshot {
            if r.prev_hash != expected_prev {
                return Ok(false);
            }
            let mut hasher = Sha256::new();
            hasher.update(r.prev_hash.as_bytes());
            hasher.update(b"|");
            hasher.update(r.endpoint.as_bytes());
            hasher.update(b"|");
            hasher.update(r.decision.as_bytes());
            hasher.update(b"|");
            hasher.update(r.reason.as_bytes());
            hasher.update(b"|");
            hasher.update(r.payload.as_bytes());
            hasher.update(b"|");
            hasher.update(r.ts.to_be_bytes());
            let calc = hex::encode(hasher.finalize());
            if calc != r.audit_hash {
                return Ok(false);
            }
            expected_prev = r.audit_hash.clone();
        }
        Ok(true)
    }

    pub fn stats(&self) -> rusqlite::Result<LedgerStats> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let total: i64 = conn.query_row("SELECT COUNT(*) FROM decisions", [], |r| r.get(0))?;
        let allow: i64 = conn.query_row(
            "SELECT COUNT(*) FROM decisions WHERE decision='ALLOW'",
            [],
            |r| r.get(0),
        )?;
        let reject: i64 = conn.query_row(
            "SELECT COUNT(*) FROM decisions WHERE decision='REJECT'",
            [],
            |r| r.get(0),
        )?;
        let issued: i64 = conn.query_row(
            "SELECT COUNT(*) FROM decisions WHERE decision='ISSUED'",
            [],
            |r| r.get(0),
        )?;
        Ok(LedgerStats {
            total,
            allow,
            reject,
            issued,
        })
    }

    pub fn get_cached_order(&self, mandate_id: &str) -> rusqlite::Result<Option<String>> {
        Ok(self
            .get_cached_order_with_amount(mandate_id)?
            .map(|(oid, _)| oid))
    }

    pub fn get_cached_order_with_amount(
        &self,
        mandate_id: &str,
    ) -> rusqlite::Result<Option<(String, u64)>> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT order_id, amount FROM orders WHERE mandate_id = ?1 AND status = 'completed'",
        )?;
        let mut rows = stmt.query(params![mandate_id])?;
        if let Some(row) = rows.next()? {
            let oid: String = row.get(0)?;
            let amt: i64 = row.get(1)?;
            // amount was validated <= i64::MAX on insert, but be defensive on read
            if amt < 0 {
                return Err(rusqlite::Error::InvalidColumnType(
                    1,
                    "amount".into(),
                    rusqlite::types::Type::Integer,
                ));
            }
            Ok(Some((oid, amt as u64)))
        } else {
            Ok(None)
        }
    }

    pub fn cache_order(
        &self,
        mandate_id: &str,
        order_id: &str,
        amount: u64,
    ) -> rusqlite::Result<()> {
        // Defense in depth — even though app.rs validates amount <= i64::MAX, also guard here
        if amount > i64::MAX as u64 {
            return Err(rusqlite::Error::InvalidParameterName(
                "amount exceeds i64::MAX".into(),
            ));
        }
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT OR IGNORE INTO orders (mandate_id, order_id, amount, created_at, status) VALUES (?1, ?2, ?3, ?4, 'completed')",
            params![mandate_id, order_id, amount as i64, unix_now() as i64],
        )?;
        Ok(())
    }

    /// Atomic pending reservation claimed *before* gateway call.
    /// Returns true if reservation succeeded (we own the mandate), false if another request already holds it.
    // Legacy reservations without a spend record require manual verification.
    // The offline reconciliation command handles signed carts only.
    pub fn try_reserve_order(&self, mandate_id: &str, amount: u64) -> rusqlite::Result<bool> {
        if amount > i64::MAX as u64 {
            return Err(rusqlite::Error::InvalidParameterName(
                "amount exceeds i64::MAX".into(),
            ));
        }
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let changed = conn.execute(
            "INSERT OR IGNORE INTO orders (mandate_id, order_id, amount, created_at, status) VALUES (?1, '__PENDING__', ?2, ?3, 'pending')",
            params![mandate_id, amount as i64, unix_now() as i64],
        )?;
        Ok(changed > 0)
    }

    pub fn finalize_reserved_order(
        &self,
        mandate_id: &str,
        order_id: &str,
    ) -> rusqlite::Result<()> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        if !crate::gateway::valid_order_id(order_id) {
            return Err(rusqlite::Error::InvalidQuery);
        }
        let changed=conn.execute(
            "UPDATE orders SET order_id = ?1, status = 'completed' WHERE mandate_id = ?2 AND status = 'pending'
             AND NOT EXISTS (SELECT 1 FROM orders WHERE order_id=?1)",
            params![order_id, mandate_id],
        )?;
        if changed != 1 {
            return Err(rusqlite::Error::QueryReturnedNoRows);
        }
        Ok(())
    }

    pub fn clear_pending_order(&self, mandate_id: &str) -> rusqlite::Result<()> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "DELETE FROM orders WHERE mandate_id = ?1 AND status = 'pending'",
            params![mandate_id],
        )?;
        Ok(())
    }

    /// Returns order status for debugging; None if no row. Used in tests.
    pub fn get_order_status(&self, mandate_id: &str) -> rusqlite::Result<Option<(String, String)>> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare("SELECT order_id, status FROM orders WHERE mandate_id = ?1")?;
        let mut rows = stmt.query(params![mandate_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some((row.get(0)?, row.get(1)?)))
        } else {
            Ok(None)
        }
    }

    /// First-touch create. Returns (policy, Some(plaintext_key)) only when the
    /// row was newly created or a legacy row without a key was migrated; otherwise
    /// (existing keyed row) returns (policy, None) since plaintext is unrecoverable.
    pub fn get_or_create_agent(
        &self,
        agent_id: &str,
    ) -> rusqlite::Result<(AgentPolicy, Option<String>)> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT agent_id, max_cap, velocity_limit, velocity_window_secs, allowed_merchants, api_key_hash FROM agents WHERE agent_id = ?1"
        )?;
        let mut rows = stmt.query(params![agent_id])?;
        if let Some(row) = rows.next()? {
            let merchants: String = row.get(4)?;
            let existing_hash: String = row.get(5)?;
            let policy = AgentPolicy {
                agent_id: row.get(0)?,
                max_cap: checked_u64(row.get::<_, i64>(1)?, 1, "max_cap")?,
                velocity_limit: checked_u32(row.get::<_, i64>(2)?, 2, "velocity_limit")?,
                velocity_window_secs: checked_u64(
                    row.get::<_, i64>(3)?,
                    3,
                    "velocity_window_secs",
                )?,
                allowed_merchants: Self::parse_merchants(&merchants),
            };
            drop(rows);
            drop(stmt);
            if existing_hash.is_empty() {
                let (plaintext, hash) = generate_agent_key();
                conn.execute(
                    "UPDATE agents SET api_key_hash = ?1, updated_at = ?2 WHERE agent_id = ?3",
                    params![hash, unix_now() as i64, agent_id],
                )?;
                tracing::warn!(agent_id = %agent_id, "migrated legacy agent without key; new key issued once");
                return Ok((policy, Some(plaintext)));
            }
            return Ok((policy, None));
        }
        drop(rows);
        drop(stmt);
        let now = unix_now();
        let (plaintext, hash) = generate_agent_key();
        conn.execute(
            "INSERT INTO agents (agent_id, max_cap, velocity_limit, velocity_window_secs, allowed_merchants, api_key_hash, created_at, updated_at)
             VALUES (?1, 50000, 50, 60, ?2, ?3, ?4, ?4)",
            params![agent_id, DEFAULT_ALLOWLIST_JSON, hash, now as i64],
        )?;
        Ok((
            AgentPolicy {
                agent_id: agent_id.to_string(),
                max_cap: 50000,
                velocity_limit: 50,
                velocity_window_secs: 60,
                allowed_merchants: vec!["merchant-001".to_string()],
            },
            Some(plaintext),
        ))
    }

    /// Verify a presented per-agent key against the stored SHA256 hash.
    /// Unknown agents and empty hashes fail closed.
    pub fn verify_agent_key(&self, agent_id: &str, provided: &str) -> rusqlite::Result<bool> {
        if provided.trim().is_empty() || agent_id.trim().is_empty() {
            return Ok(false);
        }
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let stored: Option<String> = match conn.query_row(
            "SELECT api_key_hash FROM agents WHERE agent_id = ?1",
            params![agent_id.trim()],
            |r| r.get(0),
        ) {
            Ok(h) => Some(h),
            Err(rusqlite::Error::QueryReturnedNoRows) => None,
            Err(e) => return Err(e),
        };
        let Some(hash) = stored else {
            return Ok(false);
        };
        if hash.is_empty() {
            return Ok(false);
        }
        let candidate = hash_candidate(provided.trim());
        use subtle::ConstantTimeEq;
        Ok(candidate.as_bytes().ct_eq(hash.as_bytes()).into())
    }

    /// Rotate an agent key (master-gated at HTTP layer). Returns new plaintext once.
    pub fn rotate_agent_key(&self, agent_id: &str) -> rusqlite::Result<Option<String>> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let exists: bool = conn.query_row(
            "SELECT EXISTS(SELECT 1 FROM agents WHERE agent_id = ?1)",
            params![agent_id],
            |r| r.get(0),
        )?;
        if !exists {
            return Ok(None);
        }
        let (plaintext, hash) = generate_agent_key();
        conn.execute(
            "UPDATE agents SET api_key_hash = ?1, updated_at = ?2 WHERE agent_id = ?3",
            params![hash, unix_now() as i64, agent_id],
        )?;
        Ok(Some(plaintext))
    }

    /// Outcome of a velocity charge: whether the request is admitted plus the
    /// exact aligned window that was charged. Callers must keep `window_start`
    /// and pass it back to `refund_velocity` so a rollover between charge and
    /// refund cannot refund the wrong window.
    pub fn check_velocity(&self, agent_id: &str) -> rusqlite::Result<VelocityOutcome> {
        self.check_velocity_at(agent_id, self.1.unwrap_or_else(unix_now))
    }

    /// Test/clock-injection variant: charge `agent_id` at `now` instead of
    /// `unix_now()`. Production calls `check_velocity`; tests use this to
    /// simulate a window rollover deterministically.
    pub fn check_velocity_at(&self, agent_id: &str, now: u64) -> rusqlite::Result<VelocityOutcome> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT OR IGNORE INTO agents (agent_id, max_cap, velocity_limit, velocity_window_secs, allowed_merchants, created_at, updated_at)
             VALUES (?1, 50000, 50, 60, '[\"merchant-001\"]', ?2, ?2)",
            params![agent_id, now as i64],
        )?;
        Self::charge_velocity(&conn, agent_id, now)
    }

    fn charge_velocity(
        conn: &Connection,
        agent_id: &str,
        now: u64,
    ) -> rusqlite::Result<VelocityOutcome> {
        let (velocity_limit, velocity_window_secs): (i64, i64) = conn.query_row(
            "SELECT velocity_limit, velocity_window_secs FROM agents WHERE agent_id = ?1",
            params![agent_id],
            |r| Ok((r.get(0)?, r.get(1)?)),
        )?;
        if velocity_window_secs <= 0 {
            return Err(rusqlite::Error::InvalidParameterName(
                "velocity_window_secs must be positive".to_string(),
            ));
        }
        if velocity_window_secs as u64 > MAX_VELOCITY_WINDOW_SECS {
            return Err(rusqlite::Error::InvalidParameterName(format!(
                "velocity_window_secs exceeds max {MAX_VELOCITY_WINDOW_SECS}"
            )));
        }
        // Documented tradeoff: fixed windows aligned to epoch multiples, not a
        // sliding log. All checkouts in [window_start, window_start+window) share
        // one budget, and budgets reset on window boundaries. Simple and cheap;
        // a sliding window would need per-checkout timestamps and pruning.
        let window_start = now
            .checked_sub(now % velocity_window_secs as u64)
            .ok_or(rusqlite::Error::InvalidQuery)?;
        conn.execute(
            "INSERT INTO agent_velocity (agent_id, window_start, count) VALUES (?1, ?2, 1)
             ON CONFLICT(agent_id, window_start) DO UPDATE SET count = count + 1",
            params![agent_id, window_start as i64],
        )?;
        let count: i64 = conn.query_row(
            "SELECT count FROM agent_velocity WHERE agent_id = ?1 AND window_start = ?2",
            params![agent_id, window_start as i64],
            |r| r.get(0),
        )?;
        Ok(VelocityOutcome {
            allowed: count <= velocity_limit,
            window_start,
        })
    }

    /// Current velocity count for the agent's active window (0 if none).
    /// Read-only: never creates agent or window rows.
    pub fn velocity_count(&self, agent_id: &str) -> rusqlite::Result<i64> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let window_secs: i64 = match conn.query_row(
            "SELECT velocity_window_secs FROM agents WHERE agent_id = ?1",
            params![agent_id],
            |r| r.get(0),
        ) {
            Ok(v) => v,
            Err(rusqlite::Error::QueryReturnedNoRows) => return Ok(0),
            Err(e) => return Err(e),
        };
        if window_secs <= 0 {
            return Ok(0);
        }
        let window_secs_u64 = window_secs as u64;
        if window_secs_u64 > MAX_VELOCITY_WINDOW_SECS {
            return Ok(0);
        }
        let now = self.1.unwrap_or_else(unix_now);
        let window_start = now - (now % window_secs_u64);
        drop(conn);
        self.velocity_count_at(agent_id, window_start)
    }

    /// Read a specific aligned window (0 if no row). Read-only.
    pub fn velocity_count_at(&self, agent_id: &str, window_start: u64) -> rusqlite::Result<i64> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let count: i64 = conn
            .query_row(
                "SELECT count FROM agent_velocity WHERE agent_id = ?1 AND window_start = ?2",
                params![agent_id, window_start as i64],
                |r| r.get(0),
            )
            .unwrap_or(0);
        Ok(count.max(0))
    }

    /// Compensating decrement for the exact window charged to a request that
    /// ultimately did not place an order (gateway failure, duplicate loser).
    /// Saturates at zero and only ever lowers the count, so it cannot let
    /// concurrent requests exceed the limit: admission in `check_velocity`
    /// still increments-then-compares atomically under the mutex. Unknown
    /// agents are silent no-ops. Callers must pass the `window_start` returned
    /// by `check_velocity`; recomputing from the current time would refund the
    /// wrong window after a rollover.
    pub fn refund_velocity(&self, agent_id: &str, window_start: u64) -> rusqlite::Result<()> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "UPDATE agent_velocity SET count = CASE WHEN count > 0 THEN count - 1 ELSE 0 END WHERE agent_id = ?1 AND window_start = ?2",
            params![agent_id, window_start as i64],
        )?;
        Ok(())
    }

    pub fn get_agent_policy(&self, agent_id: &str) -> rusqlite::Result<Option<AgentPolicy>> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT agent_id, max_cap, velocity_limit, velocity_window_secs, allowed_merchants FROM agents WHERE agent_id = ?1"
        )?;
        let mut rows = stmt.query(params![agent_id])?;
        if let Some(row) = rows.next()? {
            let merchants: String = row.get(4)?;
            Ok(Some(AgentPolicy {
                agent_id: row.get(0)?,
                max_cap: checked_u64(row.get::<_, i64>(1)?, 1, "max_cap")?,
                velocity_limit: checked_u32(row.get::<_, i64>(2)?, 2, "velocity_limit")?,
                velocity_window_secs: checked_u64(
                    row.get::<_, i64>(3)?,
                    3,
                    "velocity_window_secs",
                )?,
                allowed_merchants: Self::parse_merchants(&merchants),
            }))
        } else {
            Ok(None)
        }
    }

    /// Atomic UPDATE without read-modify-write race. Only supplied fields are updated.
    pub fn update_agent(
        &self,
        agent_id: &str,
        max_cap: Option<u64>,
        velocity_limit: Option<u32>,
        velocity_window_secs: Option<u64>,
        allowed_merchants: Option<Vec<String>>,
    ) -> rusqlite::Result<AgentPolicy> {
        if let Some(v) = max_cap {
            checked_i64(v, "max_cap")?;
        }
        if let Some(v) = velocity_window_secs
            && (v == 0 || v > MAX_VELOCITY_WINDOW_SECS)
        {
            return Err(rusqlite::Error::InvalidParameterName(format!(
                "velocity_window_secs must be 1..={MAX_VELOCITY_WINDOW_SECS}"
            )));
        }
        if let Some(v) = velocity_window_secs {
            checked_i64(v, "velocity_window_secs")?;
        }
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        // Ensure row exists first (atomic insert) then update only provided columns.
        let now = unix_now() as i64;
        conn.execute(
            "INSERT OR IGNORE INTO agents (agent_id, max_cap, velocity_limit, velocity_window_secs, allowed_merchants, created_at, updated_at) VALUES (?1, 50000, 50, 60, '[\"merchant-001\"]', ?2, ?2)",
            params![agent_id, now],
        )?;
        // Build dynamic UPDATE with COALESCE-like behavior: update only Some values.
        // Use separate executes to keep it single atomic transaction per caller lock.
        // Each field is updated atomically inside the mutex, no read-modify-write across threads losing updates.
        // Single timestamp for the whole call so updated_at is consistent.
        if let Some(v) = max_cap {
            conn.execute(
                "UPDATE agents SET max_cap = ?1, updated_at = ?2 WHERE agent_id = ?3",
                params![checked_i64(v, "max_cap")?, now, agent_id],
            )?;
        }
        if let Some(v) = velocity_limit {
            conn.execute(
                "UPDATE agents SET velocity_limit = ?1, updated_at = ?2 WHERE agent_id = ?3",
                params![v as i64, now, agent_id],
            )?;
        }
        if let Some(v) = velocity_window_secs {
            conn.execute(
                "UPDATE agents SET velocity_window_secs = ?1, updated_at = ?2 WHERE agent_id = ?3",
                params![checked_i64(v, "velocity_window_secs")?, now, agent_id],
            )?;
        }
        if let Some(v) = allowed_merchants {
            let merchants = serde_json::to_string(&v).unwrap_or_else(|_| "[]".to_string());
            conn.execute(
                "UPDATE agents SET allowed_merchants = ?1, updated_at = ?2 WHERE agent_id = ?3",
                params![merchants, now, agent_id],
            )?;
        } else if max_cap.is_none() && velocity_limit.is_none() && velocity_window_secs.is_none() {
            // Touch updated_at even if no field changed? Not needed, but keep idempotency.
        }
        // Fetch updated row
        let mut stmt = conn.prepare(
            "SELECT agent_id, max_cap, velocity_limit, velocity_window_secs, allowed_merchants FROM agents WHERE agent_id = ?1",
        )?;
        let mut rows = stmt.query(params![agent_id])?;
        let row = rows.next()?.ok_or(rusqlite::Error::QueryReturnedNoRows)?;
        let merchants: String = row.get(4)?;
        Ok(AgentPolicy {
            agent_id: row.get(0)?,
            max_cap: checked_u64(row.get::<_, i64>(1)?, 1, "max_cap")?,
            velocity_limit: checked_u32(row.get::<_, i64>(2)?, 2, "velocity_limit")?,
            velocity_window_secs: checked_u64(row.get::<_, i64>(3)?, 3, "velocity_window_secs")?,
            allowed_merchants: serde_json::from_str(&merchants).unwrap_or_else(|_| {
                merchants
                    .split(',')
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty())
                    .collect()
            }),
        })
    }

    /// Atomic insert for `POST /v1/agents` — returns `(inserted, plaintext_key)`.
    /// `plaintext_key` is `Some` only on insert (returned once to admin caller).
    /// Caller must map `false` to `400 already exists` without a prior `SELECT`
    /// to avoid TOCTOU.
    pub fn try_create_agent(
        &self,
        agent_id: &str,
        max_cap: Option<u64>,
        velocity_limit: Option<u32>,
        velocity_window_secs: Option<u64>,
        allowed_merchants: Option<Vec<String>>,
    ) -> rusqlite::Result<(bool, Option<String>)> {
        self.create_agent_with_key(
            agent_id,
            max_cap,
            velocity_limit,
            velocity_window_secs,
            allowed_merchants,
            None,
        )
    }

    /// Atomically create an agent with an optional administrator-supplied signing key.
    pub(crate) fn create_agent_with_key(
        &self,
        agent_id: &str,
        max_cap: Option<u64>,
        velocity_limit: Option<u32>,
        velocity_window_secs: Option<u64>,
        allowed_merchants: Option<Vec<String>>,
        pubkey: Option<&str>,
    ) -> rusqlite::Result<(bool, Option<String>)> {
        let max_cap_val = checked_i64(max_cap.unwrap_or(50000), "max_cap")?;
        let velocity_limit_val = velocity_limit.unwrap_or(50) as i64;
        let win_v = velocity_window_secs.unwrap_or(60);
        if win_v == 0 || win_v > MAX_VELOCITY_WINDOW_SECS {
            return Err(rusqlite::Error::InvalidParameterName(format!(
                "velocity_window_secs must be 1..={MAX_VELOCITY_WINDOW_SECS}"
            )));
        }
        let velocity_window_secs_val = checked_i64(win_v, "velocity_window_secs")?;
        let merchants = match allowed_merchants {
            Some(v) => serde_json::to_string(&v).unwrap_or_else(|_| "[]".to_string()),
            None => DEFAULT_ALLOWLIST_JSON.to_string(),
        };
        let (plaintext, hash) = generate_agent_key();
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let now = unix_now() as i64;
        let changed = conn.execute(
            "INSERT OR IGNORE INTO agents (agent_id, max_cap, velocity_limit, velocity_window_secs, allowed_merchants, api_key_hash, created_at, updated_at, agent_pubkey) VALUES (?1, ?2, ?3, ?4, ?5, ?6, ?7, ?7, ?8)",
            params![
                agent_id,
                max_cap_val,
                velocity_limit_val,
                velocity_window_secs_val,
                merchants,
                hash,
                now,
                pubkey
            ],
        )?;
        Ok((
            changed > 0,
            if changed > 0 { Some(plaintext) } else { None },
        ))
    }

    pub fn list_agents(&self) -> rusqlite::Result<Vec<AgentPolicy>> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT agent_id, max_cap, velocity_limit, velocity_window_secs, allowed_merchants FROM agents ORDER BY agent_id ASC",
        )?;
        let rows = stmt.query_map([], |row| {
            let merchants: String = row.get(4)?;
            Ok(AgentPolicy {
                agent_id: row.get(0)?,
                max_cap: checked_u64(row.get::<_, i64>(1)?, 1, "max_cap")?,
                velocity_limit: checked_u32(row.get::<_, i64>(2)?, 2, "velocity_limit")?,
                velocity_window_secs: checked_u64(
                    row.get::<_, i64>(3)?,
                    3,
                    "velocity_window_secs",
                )?,
                allowed_merchants: Self::parse_merchants(&merchants),
            })
        })?;
        rows.collect()
    }

    /// Deleting an agent removes its policy + velocity window but intentionally
    /// retains decisions/nonces/orders as an immutable audit trail. A recreated agent
    /// with the same id inherits old nonce/order blocks (replay-safe) but gets a fresh
    /// velocity window and must rotate to obtain a new key.
    pub fn delete_agent(&self, agent_id: &str) -> rusqlite::Result<bool> {
        // Revoke credentials immediately. Keep any window with outstanding
        // spend so a late refund cannot subtract from a replacement's usage.
        let mut conn = self.0.lock().map_err(|_| rusqlite::Error::InvalidQuery)?;
        let tx = conn.transaction_with_behavior(rusqlite::TransactionBehavior::Immediate)?;
        let changed = tx.execute("DELETE FROM agents WHERE agent_id = ?1", params![agent_id])?;
        tx.execute(
            "DELETE FROM agent_velocity WHERE agent_id = ?1 AND NOT EXISTS (
              SELECT 1 FROM spend s JOIN intents i ON i.id=s.intent_id
              JOIN orders o ON o.mandate_id=s.cart_id
              WHERE i.agent_id=?1 AND s.window_start=agent_velocity.window_start
              AND s.released=0 AND o.status IN ('pending','unknown'))",
            params![agent_id],
        )?;
        tx.commit()?;
        Ok(changed > 0)
    }

    /// Filter AND sort in SQL so LIMIT/OFFSET applies to the filtered,
    /// globally-sorted set. `sort`/`desc` are allowlisted (no user input is
    /// interpolated beyond validated identifiers).
    pub fn list_agents_paginated_filtered(
        &self,
        limit: i64,
        offset: i64,
        q: Option<&str>,
        sort: &str,
        desc: bool,
    ) -> rusqlite::Result<Vec<AgentPolicy>> {
        let order_col = match sort {
            "max_cap" => "max_cap",
            "velocity_limit" => "velocity_limit",
            _ => "agent_id",
        };
        let dir = if desc { "DESC" } else { "ASC" };
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let filtered = q
            .map(|s| s.trim())
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let map_row = |row: &rusqlite::Row<'_>| {
            let merchants: String = row.get(4)?;
            Ok(AgentPolicy {
                agent_id: row.get(0)?,
                max_cap: checked_u64(row.get::<_, i64>(1)?, 1, "max_cap")?,
                velocity_limit: checked_u32(row.get::<_, i64>(2)?, 2, "velocity_limit")?,
                velocity_window_secs: checked_u64(
                    row.get::<_, i64>(3)?,
                    3,
                    "velocity_window_secs",
                )?,
                allowed_merchants: Self::parse_merchants(&merchants),
            })
        };
        if let Some(needle) = filtered {
            // Use LIKE with ESCAPE to handle % and _ safely; lowercase comparison
            // for case-insensitive. Escape backslash FIRST so \% / \_ / \\
            // round-trip correctly (a bare backslash query previously matched '%').
            let pattern = format!(
                "%{}%",
                needle
                    .to_lowercase()
                    .replace('\\', "\\\\")
                    .replace('%', "\\%")
                    .replace('_', "\\_")
            );
            // order_col/dir are allowlisted above; pattern/limit/offset are bound params.
            let sql = format!(
                "SELECT agent_id, max_cap, velocity_limit, velocity_window_secs, allowed_merchants FROM agents WHERE LOWER(agent_id) LIKE ?1 ESCAPE '\\' ORDER BY {order_col} {dir} LIMIT ?2 OFFSET ?3"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params![pattern, limit, offset], map_row)?;
            rows.collect()
        } else {
            let sql = format!(
                "SELECT agent_id, max_cap, velocity_limit, velocity_window_secs, allowed_merchants FROM agents ORDER BY {order_col} {dir} LIMIT ?1 OFFSET ?2"
            );
            let mut stmt = conn.prepare(&sql)?;
            let rows = stmt.query_map(params![limit, offset], map_row)?;
            rows.collect()
        }
    }

    /// Create a single-use challenge bound to one principal: 32 random bytes
    /// plus a hex id derived from the same entropy. Returns `(id, challenge)`.
    /// The row expires after `ttl_secs` and is consumed by
    /// [`Db::take_challenge`].
    pub fn create_challenge(
        &self,
        purpose: &str,
        principal_id: &str,
        ttl_secs: u64,
    ) -> rusqlite::Result<(String, [u8; 32])> {
        let mut raw = [0u8; 48];
        getrandom::fill(&mut raw).map_err(|_| {
            rusqlite::Error::InvalidParameterName("os randomness unavailable".into())
        })?;
        let (challenge_bytes, id_seed) = raw.split_at(32);
        let id = hex::encode(id_seed);
        let expires_at = unix_now().checked_add(ttl_secs).ok_or_else(|| {
            rusqlite::Error::InvalidParameterName("ttl overflows the clock".into())
        })?;
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        conn.execute(
            "INSERT INTO challenges (id, challenge, purpose, principal_id, expires_at, used) VALUES (?1, ?2, ?3, ?4, ?5, 0)",
            params![
                id,
                challenge_bytes,
                purpose,
                principal_id,
                checked_i64(expires_at, "expires_at")?
            ],
        )?;
        let challenge: [u8; 32] = challenge_bytes
            .try_into()
            .map_err(|_| rusqlite::Error::InvalidParameterName("challenge length".into()))?;
        Ok((id, challenge))
    }

    /// Consume a challenge in ONE statement: the row is marked used and its
    /// bytes returned only when the id is known, the row is fresh, unexpired,
    /// was created for `purpose`, and belongs to `principal_id`. Every other
    /// outcome is `None`, so reuse, expiry, purpose and principal mismatch all
    /// fail closed.
    pub fn take_challenge(
        &self,
        id: &str,
        purpose: &str,
        principal_id: &str,
        now: u64,
    ) -> Option<[u8; 32]> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn
            .prepare(
                "UPDATE challenges SET used=1 WHERE id=?1 AND used=0 AND expires_at>?2 AND purpose=?3 AND principal_id=?4 RETURNING challenge",
            )
            .ok()?;
        let now_i64 = checked_i64(now, "now").ok()?;
        let mut rows = stmt
            .query(params![id, now_i64, purpose, principal_id])
            .ok()?;
        let challenge: Vec<u8> = match rows.next() {
            Ok(Some(row)) => row.get(0).ok()?,
            _ => return None,
        };
        <[u8; 32]>::try_from(challenge.as_slice()).ok()
    }

    /// Store a verified passkey. Returns `false` when the credential id is
    /// already registered, `true` (with the row inserted) otherwise.
    pub fn insert_passkey(&self, passkey: &PasskeyPrincipal) -> rusqlite::Result<bool> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let inserted = conn.execute(
            "INSERT OR IGNORE INTO passkeys (principal_id, credential_id, public_key_spki, rp_id, origin, created_at) VALUES (?1, ?2, ?3, ?4, ?5, ?6)",
            params![
                passkey.principal_id,
                passkey.credential_id,
                passkey.public_key_spki.as_slice(),
                passkey.rp_id,
                passkey.origin,
                checked_i64(unix_now(), "created_at")?
            ],
        )?;
        Ok(inserted == 1)
    }

    /// Load a registered passkey by credential id (base64url, no padding).
    pub fn get_passkey(&self, credential_id: &str) -> rusqlite::Result<Option<PasskeyPrincipal>> {
        let conn = self.0.lock().unwrap_or_else(|e| e.into_inner());
        let mut stmt = conn.prepare(
            "SELECT principal_id, credential_id, public_key_spki, rp_id, origin FROM passkeys WHERE credential_id = ?1",
        )?;
        let mut rows = stmt.query(params![credential_id])?;
        if let Some(row) = rows.next()? {
            Ok(Some(PasskeyPrincipal {
                principal_id: row.get(0)?,
                credential_id: row.get(1)?,
                public_key_spki: row.get(2)?,
                rp_id: row.get(3)?,
                origin: row.get(4)?,
            }))
        } else {
            Ok(None)
        }
    }
}
