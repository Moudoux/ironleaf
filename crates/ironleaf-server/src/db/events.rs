//! Queries for the audit log. What an event says is sealed by
//! [`crate::secrets::audit`], which is the only place that writes one.

use sqlx::FromRow;
use sqlx::sqlite::{SqliteConnection, SqlitePool};

use super::Sql;

#[derive(Debug, Clone, Copy, PartialEq, Eq, sqlx::Type)]
#[sqlx(rename_all = "lowercase")]
pub enum SealedBy {
    Owner,
    Server,
}

#[derive(Debug, FromRow)]
pub struct EventRow {
    pub id: i64,
    pub secret_id: i64,
    pub at: i64,
    pub sealed_by: SealedBy,
    pub details: Vec<u8>,
}

/// Makes an empty event; its ID is needed to seal what it says.
pub async fn insert(tx: &mut SqliteConnection, secret_id: i64, at: i64, noise: bool) -> Sql<i64> {
    sqlx::query_scalar(
        "INSERT INTO events (secret_id, at, noise, sealed_by, details)
         VALUES (?, ?, ?, 'server', x'') RETURNING id",
    )
    .bind(secret_id)
    .bind(at)
    .bind(noise)
    .fetch_one(tx)
    .await
}

/// False if there is no such event (any more).
pub async fn set_details(
    tx: &mut SqliteConnection,
    id: i64,
    by: SealedBy,
    details: &[u8],
) -> Sql<bool> {
    let r = sqlx::query("UPDATE events SET sealed_by = ?, details = ? WHERE id = ?")
        .bind(by)
        .bind(details)
        .bind(id)
        .execute(tx)
        .await?;
    Ok(r.rows_affected() > 0)
}

/// Drops the oldest noise of a log with more than `most` events, but never
/// `newest`, so that a log full of other events still shows the last of it.
pub async fn make_room(
    tx: &mut SqliteConnection,
    secret_id: i64,
    newest: i64,
    most: i64,
) -> Sql<()> {
    let total: i64 = sqlx::query_scalar("SELECT count(*) FROM events WHERE secret_id = ?")
        .bind(secret_id)
        .fetch_one(&mut *tx)
        .await?;
    if total > most {
        sqlx::query(
            "DELETE FROM events WHERE id IN
                 (SELECT id FROM events WHERE secret_id = ? AND noise = 1 AND id != ?
                  ORDER BY id LIMIT ?)",
        )
        .bind(secret_id)
        .bind(newest)
        .bind(total - most)
        .execute(tx)
        .await?;
    }
    Ok(())
}

/// A secret's newest events, or the newest before `before`. Only for callers that
/// checked whose secret it is.
pub async fn page(
    db: &SqlitePool,
    secret_id: i64,
    before: Option<i64>,
    limit: i64,
) -> Sql<Vec<EventRow>> {
    sqlx::query_as(
        "SELECT id, secret_id, at, sealed_by, details FROM events
         WHERE secret_id = ? AND id < ? ORDER BY id DESC LIMIT ?",
    )
    .bind(secret_id)
    .bind(before.unwrap_or(i64::MAX))
    .bind(limit)
    .fetch_all(db)
    .await
}

/// Some of the owner's events that the server key opens.
pub async fn under_server_key(
    tx: &mut SqliteConnection,
    owner_id: i64,
    limit: i64,
) -> Sql<Vec<EventRow>> {
    sqlx::query_as(
        "SELECT e.id, e.secret_id, e.at, e.sealed_by, e.details
         FROM events e JOIN secrets s ON s.id = e.secret_id
         WHERE e.sealed_by = 'server' AND s.owner_id = ? LIMIT ?",
    )
    .bind(owner_id)
    .bind(limit)
    .fetch_all(tx)
    .await
}

/// Who has events that the server key opens.
pub async fn owners_under_server_key(db: &SqlitePool) -> Sql<Vec<i64>> {
    sqlx::query_scalar(
        "SELECT DISTINCT s.owner_id FROM events e JOIN secrets s ON s.id = e.secret_id
         WHERE e.sealed_by = 'server'",
    )
    .fetch_all(db)
    .await
}
