//! A time limit on each SQL statement, from Ferrofluid.
//!
//! sqlx runs each SQLite connection on its own thread, and dropping a query's
//! future (a browser that gave up on a request) does not stop the statement:
//! a few slow ones could hold every connection. SQLite's progress handler
//! aborts a statement that runs past the limit with SQLITE_INTERRUPT, which
//! reaches the caller as an ordinary database error.
//!
//! The limit is per statement, not per transaction. The handler tells
//! statements apart by the prepared statements that are running and how many
//! times each has been run (`SQLITE_STMTSTATUS_RUN`), so a cached statement
//! run again starts a new clock.

use std::ffi::CStr;
use std::ptr::{NonNull, null_mut};
use std::time::{Duration, Instant};

use libsqlite3_sys::{
    SQLITE_STMTSTATUS_RUN, sqlite3, sqlite3_next_stmt, sqlite3_sql, sqlite3_stmt_busy,
    sqlite3_stmt_status,
};
use sqlx::sqlite::{SqliteConnection, SqlitePoolOptions};

/// The longest any statement may run.
pub const LIMIT: Duration = Duration::from_secs(15);

/// VM instructions between checks: a few milliseconds on a Pi 4, so the
/// check itself costs nothing measurable.
const CHECK_EVERY: i32 = 100_000;

/// The connection handle, moved into the handler. SQLite calls the handler
/// only on the connection's own thread, while the connection is open: sqlx
/// removes the handler before it closes the connection.
struct Db(NonNull<sqlite3>);
// SAFETY: see above; the pointer is only used on the connection's thread.
unsafe impl Send for Db {}

/// Installs the limit on every connection the pool opens.
pub fn on_connect(opts: SqlitePoolOptions, limit: Duration) -> SqlitePoolOptions {
    opts.after_connect(move |conn, _| Box::pin(install(conn, limit)))
}

async fn install(conn: &mut SqliteConnection, limit: Duration) -> Result<(), sqlx::Error> {
    let mut handle = conn.lock_handle().await?;
    let db = Db(handle.as_raw_handle());
    let mut current = 0u64;
    let mut started = Instant::now();
    let mut reported = false;
    handle.set_progress_handler(CHECK_EVERY, move || {
        let (key, running) = running_statements(&db);
        if key != current {
            current = key;
            started = Instant::now();
            reported = false;
            return true;
        }
        if started.elapsed() <= limit {
            return true;
        }
        if !reported {
            reported = true;
            // The SQL as written, with `?` placeholders: never bound values.
            let sql = sql_text(running);
            tracing::warn!(
                limit_secs = limit.as_secs_f32(),
                sql = %sql,
                "aborted an SQL statement that ran past the time limit"
            );
        }
        false
    });
    Ok(())
}

/// A key for the set of statements running now (each statement's address
/// and run count), and one of them for the log.
fn running_statements(db: &Db) -> (u64, *mut libsqlite3_sys::sqlite3_stmt) {
    let mut key = 0u64;
    let mut running = null_mut();
    // SAFETY: called from the progress handler, on the connection's thread;
    // these calls only read the connection's statement list.
    unsafe {
        let mut stmt = sqlite3_next_stmt(db.0.as_ptr(), null_mut());
        while !stmt.is_null() {
            if sqlite3_stmt_busy(stmt) != 0 {
                let runs = sqlite3_stmt_status(stmt, SQLITE_STMTSTATUS_RUN, 0) as u64;
                key = key
                    .wrapping_mul(0x9E37_79B9_7F4A_7C15)
                    .wrapping_add(stmt as u64 ^ runs.rotate_left(40));
                running = stmt;
            }
            stmt = sqlite3_next_stmt(db.0.as_ptr(), stmt);
        }
    }
    (key, running)
}

fn sql_text(stmt: *mut libsqlite3_sys::sqlite3_stmt) -> String {
    if stmt.is_null() {
        return String::new();
    }
    // SAFETY: a live statement of this connection; SQLite owns the text.
    let text = unsafe { sqlite3_sql(stmt) };
    if text.is_null() {
        return String::new();
    }
    let sql = unsafe { CStr::from_ptr(text) }.to_string_lossy();
    let sql = sql.split_whitespace().collect::<Vec<_>>().join(" ");
    match sql.char_indices().nth(400) {
        Some((i, _)) => format!("{}…", &sql[..i]),
        None => sql,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sqlx::sqlite::SqliteConnectOptions;
    use std::str::FromStr;

    async fn pool(limit: Duration) -> sqlx::SqlitePool {
        let opts = SqliteConnectOptions::from_str("sqlite::memory:").unwrap();
        on_connect(SqlitePoolOptions::new().max_connections(1), limit)
            .connect_with(opts)
            .await
            .unwrap()
    }

    /// A statement that would run forever is aborted, and the connection
    /// still works afterwards.
    #[tokio::test]
    async fn aborts_a_runaway_statement() {
        let pool = pool(Duration::from_millis(200)).await;
        let t = Instant::now();
        let err = sqlx::query_scalar::<_, i64>(
            "WITH RECURSIVE c(x) AS (SELECT 1 UNION ALL SELECT x + 1 FROM c) \
             SELECT count(*) FROM c",
        )
        .fetch_one(&pool)
        .await
        .unwrap_err();
        assert!(t.elapsed() < Duration::from_secs(5), "{:?}", t.elapsed());
        let code = err
            .as_database_error()
            .and_then(|e| e.code().map(|c| c.into_owned()));
        assert_eq!(code.as_deref(), Some("9"), "SQLITE_INTERRUPT, got {err}");
        let one: i64 = sqlx::query_scalar("SELECT 1")
            .fetch_one(&pool)
            .await
            .unwrap();
        assert_eq!(one, 1);
    }

    /// Many short statements in one transaction, longer than the limit
    /// together, are not cut off; neither is the same cached statement run
    /// again and again.
    #[tokio::test]
    async fn the_limit_is_per_statement() {
        let limit = Duration::from_millis(300);
        let pool = pool(limit).await;
        let mut tx = pool.begin().await.unwrap();
        sqlx::query("CREATE TABLE t (x INTEGER)")
            .execute(&mut *tx)
            .await
            .unwrap();
        let t = Instant::now();
        let mut i = 0i64;
        let mut longest = Duration::ZERO;
        while t.elapsed() < limit * 4 {
            // A few milliseconds of work each, enough for the progress
            // handler to run during every statement.
            let s = Instant::now();
            let r = sqlx::query(
                "INSERT INTO t SELECT ? + (SELECT count(*) FROM (WITH RECURSIVE c(x) AS \
                 (SELECT 1 UNION ALL SELECT x + 1 FROM c LIMIT 30000) SELECT x FROM c))",
            )
            .bind(i)
            .execute(&mut *tx)
            .await;
            longest = longest.max(s.elapsed());
            // A statement that alone ran past the limit (a loaded test
            // machine) may be aborted; one that didn't must not be.
            if let Err(e) = r {
                assert!(longest > limit, "aborted after {longest:?}: {e}");
                return;
            }
            i += 1;
        }
        tx.commit().await.unwrap();
        assert!(i > 1);
    }
}
