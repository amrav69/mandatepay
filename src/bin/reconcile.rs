//! Offline recovery for uncertain cart reservations. Stop the service first.
use mandatepay::store::Db;
use rusqlite::{Connection, OpenFlags};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let args = std::env::args().skip(1).collect::<Vec<_>>();
    let path = "mandatepay.db";
    if !std::path::Path::new(path).is_file() {
        return Err("missing mandatepay.db in current directory".into());
    }
    match args.as_slice() {
        [action] if action == "list" => {
            let db = Connection::open_with_flags(path, OpenFlags::SQLITE_OPEN_READ_ONLY)?;
            let mut statement = db.prepare(
                "SELECT mandate_id, amount, created_at, status FROM orders
                 WHERE status IN ('pending','unknown') ORDER BY created_at",
            )?;
            let mut rows = statement.query([])?;
            while let Some(row) = rows.next()? {
                println!(
                    "{}",
                    serde_json::json!({"receipt":row.get::<_,String>(0)?,
                    "paise":row.get::<_,i64>(1)?, "created_at":row.get::<_,i64>(2)?,
                    "status":row.get::<_,String>(3)?})
                );
            }
        }
        [action, cart, amount, order] if action == "confirmed" => {
            Db::open(path)?.reconcile_order(cart, amount.parse()?, Some(order))?;
        }
        [action, cart, amount] if action == "confirmed-absent" => {
            Db::open(path)?.reconcile_order(cart, amount.parse()?, None)?;
        }
        _ => return Err(
            "usage: reconcile list | confirmed CART PAISE ORDER_ID | confirmed-absent CART PAISE"
                .into(),
        ),
    }
    Ok(())
}
