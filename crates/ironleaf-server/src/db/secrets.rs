//! Queries for secrets, their chosen viewers and their blobs.
//!
//! Functions that destroy something return the names of the blob files it
//! owned, for the caller to delete once the keys are gone.

use serde::Serialize;
use sqlx::FromRow;
use sqlx::sqlite::{SqliteConnection, SqlitePool};

use super::{Sql, empty_wal, now};

/// How long what's left of a destroyed secret (its label, dates and counts)
/// stays in its owner's list.
const KEEP_DESTROYED: i64 = 90 * 24 * 3600;
/// A draft that isn't published by then is deleted.
pub const DRAFT_TTL: i64 = 3600;

// --- Creating --------------------------------------------------------------

pub struct NewSecret<'a> {
    pub owner_id: i64,
    pub access: &'a str,
    pub has_password: bool,
    pub view_limit: Option<i64>,
    pub size: i64,
    pub lifetime: i64,
}

/// The owner's secrets that aren't destroyed yet, drafts included.
pub async fn count_open(tx: &mut SqliteConnection, owner_id: i64) -> Sql<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM secrets
         WHERE owner_id = ? AND (state = 'draft' OR (state != 'destroyed' AND expires_at > ?))",
    )
    .bind(owner_id)
    .bind(now())
    .fetch_one(tx)
    .await
}

/// Makes an empty draft; its ID is needed to seal what goes in it.
pub async fn insert_draft(tx: &mut SqliteConnection, s: &NewSecret<'_>) -> Sql<i64> {
    sqlx::query_scalar(
        "INSERT INTO secrets (owner_id, state, access, has_password, view_limit, size, lifetime,
                              created_at)
         VALUES (?, 'draft', ?, ?, ?, ?, ?, ?) RETURNING id",
    )
    .bind(s.owner_id)
    .bind(s.access)
    .bind(s.has_password)
    .bind(s.view_limit)
    .bind(s.size)
    .bind(s.lifetime)
    .bind(now())
    .fetch_one(tx)
    .await
}

/// What is sealed with the owner's data key.
pub struct SealedFields {
    pub cek: Vec<u8>,
    pub password: Option<Vec<u8>>,
    pub label: Option<Vec<u8>>,
}

pub async fn fill_draft(tx: &mut SqliteConnection, id: i64, f: &SealedFields) -> Sql<()> {
    sqlx::query("UPDATE secrets SET cek = ?, password = ?, label = ? WHERE id = ?")
        .bind(&f.cek)
        .bind(&f.password)
        .bind(&f.label)
        .bind(id)
        .execute(tx)
        .await?;
    Ok(())
}

/// Lets someone view a draft's secret; false if there is no such user.
pub async fn add_viewer(tx: &mut SqliteConnection, secret_id: i64, user_id: i64) -> Sql<bool> {
    let r = sqlx::query(
        "INSERT INTO secret_viewers (secret_id, user_id) SELECT ?, id FROM users WHERE id = ?",
    )
    .bind(secret_id)
    .bind(user_id)
    .execute(tx)
    .await?;
    Ok(r.rows_affected() > 0)
}

pub async fn insert_text_blob(
    tx: &mut SqliteConnection,
    secret_id: i64,
    file: &str,
    size: i64,
) -> Sql<i64> {
    sqlx::query_scalar(
        "INSERT INTO blobs (secret_id, kind, file, size) VALUES (?, 'text', ?, ?) RETURNING id",
    )
    .bind(secret_id)
    .bind(file)
    .bind(size)
    .fetch_one(tx)
    .await
}

pub async fn mark_stored(db: &SqlitePool, blob_id: i64) -> Sql<()> {
    sqlx::query("UPDATE blobs SET stored = 1 WHERE id = ?")
        .bind(blob_id)
        .execute(db)
        .await?;
    Ok(())
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Published {
    Yes,
    /// Something in it hasn't been stored yet.
    Incomplete,
    NotFound,
}

/// Starts a draft's lifetime and gives it its link.
pub async fn publish(
    db: &SqlitePool,
    owner_id: i64,
    id: i64,
    token_hash: &[u8],
    token: &[u8],
) -> Sql<Published> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let draft: Option<(bool,)> = sqlx::query_as(
        "SELECT EXISTS (SELECT 1 FROM blobs WHERE secret_id = s.id)
                AND NOT EXISTS (SELECT 1 FROM blobs WHERE secret_id = s.id AND NOT stored)
         FROM secrets s WHERE id = ? AND owner_id = ? AND state = 'draft'",
    )
    .bind(id)
    .bind(owner_id)
    .fetch_optional(&mut *tx)
    .await?;
    match draft {
        None => return Ok(Published::NotFound),
        Some((false,)) => return Ok(Published::Incomplete),
        Some((true,)) => {}
    }
    let t = now();
    sqlx::query(
        "UPDATE secrets SET state = 'live', token_hash = ?, token = ?, published_at = ?,
                            expires_at = ? + lifetime
         WHERE id = ?",
    )
    .bind(token_hash)
    .bind(token)
    .bind(t)
    .bind(t)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Published::Yes)
}

// --- The owner's view ------------------------------------------------------

/// A published secret as its owner sees it. One whose time is up but which the
/// sweeper hasn't reached is already shown as destroyed.
#[derive(Debug, FromRow)]
pub struct Owned {
    pub id: i64,
    pub state: String,
    pub cek: Option<Vec<u8>>,
    pub token: Option<Vec<u8>>,
    pub label: Option<Vec<u8>>,
    pub access: String,
    pub has_password: bool,
    pub view_limit: Option<i64>,
    pub views: i64,
    pub size: i64,
    pub published_at: i64,
    pub expires_at: i64,
    pub destroyed_at: Option<i64>,
    pub reason: Option<String>,
}

impl Owned {
    fn at(mut self, t: i64) -> Self {
        if self.state != "destroyed" && self.expires_at <= t {
            self.state = "destroyed".into();
            self.destroyed_at = Some(self.expires_at);
            self.reason = Some("expired".into());
            self.cek = None;
            self.token = None;
        }
        self
    }
}

const OWNED: &str = "SELECT id, state, cek, token, label, access, has_password, view_limit, views,
                            size, published_at, expires_at, destroyed_at, reason
                     FROM secrets WHERE state != 'draft' AND owner_id = ?";

/// The owner's published secrets, newest first.
pub async fn list(db: &SqlitePool, owner_id: i64) -> Sql<Vec<Owned>> {
    let rows: Vec<Owned> = sqlx::query_as(sqlx::AssertSqlSafe(format!("{OWNED} ORDER BY id DESC")))
        .bind(owner_id)
        .fetch_all(db)
        .await?;
    let t = now();
    Ok(rows.into_iter().map(|r| r.at(t)).collect())
}

pub async fn owned(db: &SqlitePool, owner_id: i64, id: i64) -> Sql<Option<Owned>> {
    let row: Option<Owned> = sqlx::query_as(sqlx::AssertSqlSafe(format!("{OWNED} AND id = ?")))
        .bind(owner_id)
        .bind(id)
        .fetch_optional(db)
        .await?;
    Ok(row.map(|r| r.at(now())))
}

/// Someone who has signed in here, as everyone else who has may see them.
#[derive(Debug, Serialize, FromRow)]
pub struct Person {
    pub id: i64,
    pub name: Option<String>,
    pub email: Option<String>,
}

/// Everyone but `user_id`.
pub async fn people(db: &SqlitePool, user_id: i64) -> Sql<Vec<Person>> {
    sqlx::query_as(
        "SELECT id, name, email FROM users WHERE id != ?
         ORDER BY coalesce(name, email) COLLATE NOCASE, id",
    )
    .bind(user_id)
    .fetch_all(db)
    .await
}

pub async fn viewers(db: &SqlitePool, secret_id: i64) -> Sql<Vec<Person>> {
    sqlx::query_as(
        "SELECT u.id, u.name, u.email FROM secret_viewers v JOIN users u ON u.id = v.user_id
         WHERE v.secret_id = ? ORDER BY coalesce(u.name, u.email) COLLATE NOCASE, u.id",
    )
    .bind(secret_id)
    .fetch_all(db)
    .await
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tightened {
    Yes,
    NotFound,
    /// Not sooner than it is now, or already past.
    BadExpiry,
    /// Not lower than it is now.
    LimitNotLower,
    /// Not above the views already used.
    LimitUsed,
}

/// Shortens a live secret's life, lowers its view limit, or both.
pub async fn tighten(
    db: &SqlitePool,
    owner_id: i64,
    id: i64,
    expires_at: Option<i64>,
    view_limit: Option<i64>,
) -> Sql<Tightened> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let t = now();
    let row: Option<(i64, Option<i64>, i64)> = sqlx::query_as(
        "SELECT expires_at, view_limit, views FROM secrets
         WHERE id = ? AND owner_id = ? AND state = 'live' AND expires_at > ?",
    )
    .bind(id)
    .bind(owner_id)
    .bind(t)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((old_expiry, old_limit, views)) = row else {
        return Ok(Tightened::NotFound);
    };
    if expires_at.is_some_and(|e| e >= old_expiry || e <= t) {
        return Ok(Tightened::BadExpiry);
    }
    if let Some(limit) = view_limit {
        if old_limit.is_some_and(|old| limit >= old) {
            return Ok(Tightened::LimitNotLower);
        }
        if limit <= views {
            return Ok(Tightened::LimitUsed);
        }
    }
    sqlx::query(
        "UPDATE secrets SET expires_at = coalesce(?, expires_at),
                            view_limit = coalesce(?, view_limit)
         WHERE id = ?",
    )
    .bind(expires_at)
    .bind(view_limit)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    tx.commit().await?;
    Ok(Tightened::Yes)
}

// --- Links -----------------------------------------------------------------

/// A live secret, as found from its link.
#[derive(Debug, FromRow)]
pub struct Linked {
    pub id: i64,
    pub owner_id: i64,
    pub access: String,
    pub cek: Vec<u8>,
    pub password: Option<Vec<u8>>,
    pub view_limit: Option<i64>,
    pub views: i64,
    pub expires_at: i64,
}

/// Every kind of dead link is the same `None`.
pub async fn by_token(db: &SqlitePool, token_hash: &[u8]) -> Sql<Option<Linked>> {
    sqlx::query_as(
        "SELECT id, owner_id, access, cek, password, view_limit, views, expires_at FROM secrets
         WHERE token_hash = ? AND state = 'live' AND expires_at > ?",
    )
    .bind(token_hash)
    .bind(now())
    .fetch_optional(db)
    .await
}

pub async fn is_viewer(db: &SqlitePool, secret_id: i64, user_id: i64) -> Sql<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM secret_viewers WHERE secret_id = ? AND user_id = ?)",
    )
    .bind(secret_id)
    .bind(user_id)
    .fetch_one(db)
    .await
}

/// The text's blob: its row ID, file name and size.
pub async fn text_blob(db: &SqlitePool, secret_id: i64) -> Sql<Option<(i64, String, i64)>> {
    sqlx::query_as("SELECT id, file, size FROM blobs WHERE secret_id = ? AND kind = 'text'")
        .bind(secret_id)
        .fetch_optional(db)
        .await
}

pub struct Counted {
    /// This was the last view: the secret is destroyed.
    pub last: bool,
    pub files: Vec<String>,
}

/// Counts a view, if the secret still has one to give: the one place that
/// decides it. `None` if it expired, ran out or was destroyed meanwhile, however
/// long ago it was looked up.
pub async fn count_view(db: &SqlitePool, id: i64) -> Sql<Option<Counted>> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    // Read after the write lock, which can take seconds to get.
    let t = now();
    let left: Option<(Option<i64>,)> = sqlx::query_as(
        "UPDATE secrets SET views = views + 1
         WHERE id = ? AND state = 'live' AND expires_at > ?
               AND (view_limit IS NULL OR views < view_limit)
         RETURNING view_limit - views",
    )
    .bind(id)
    .bind(t)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((left,)) = left else {
        return Ok(None);
    };
    let last = left == Some(0);
    let files = if last {
        destroy(&mut tx, id, "views").await?
    } else {
        Vec::new()
    };
    tx.commit().await?;
    if last {
        empty_wal(db).await;
    }
    Ok(Some(Counted { last, files }))
}

// --- Destroying ------------------------------------------------------------

/// Clears every key a published secret has. One whose time was up already went
/// by that, whatever came first to notice.
async fn destroy(tx: &mut SqliteConnection, id: i64, reason: &str) -> Sql<Vec<String>> {
    let t = now();
    sqlx::query(
        "UPDATE secrets SET state = 'destroyed', cek = NULL, token_hash = NULL, token = NULL,
                            password = NULL, destroyed_at = ?,
                            reason = CASE WHEN expires_at <= ? THEN 'expired' ELSE ? END
         WHERE id = ? AND state IN ('live', 'closing')",
    )
    .bind(t)
    .bind(t)
    .bind(reason)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    sqlx::query_scalar("DELETE FROM blobs WHERE secret_id = ? RETURNING file")
        .bind(id)
        .fetch_all(tx)
        .await
}

/// Destroys one of the owner's secrets now, or deletes a draft. `None` if there
/// was nothing to destroy.
pub async fn revoke(db: &SqlitePool, owner_id: i64, id: i64) -> Sql<Option<Vec<String>>> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let state: Option<String> = sqlx::query_scalar(
        "SELECT state FROM secrets WHERE id = ? AND owner_id = ? AND state != 'destroyed'",
    )
    .bind(id)
    .bind(owner_id)
    .fetch_optional(&mut *tx)
    .await?;
    let files = match state.as_deref() {
        None => return Ok(None),
        Some("draft") => delete(&mut tx, id).await?,
        Some(_) => destroy(&mut tx, id, "revoked").await?,
    };
    tx.commit().await?;
    empty_wal(db).await;
    Ok(Some(files))
}

async fn delete(tx: &mut SqliteConnection, id: i64) -> Sql<Vec<String>> {
    let files = sqlx::query_scalar("DELETE FROM blobs WHERE secret_id = ? RETURNING file")
        .bind(id)
        .fetch_all(&mut *tx)
        .await?;
    sqlx::query("DELETE FROM secrets WHERE id = ?")
        .bind(id)
        .execute(tx)
        .await?;
    Ok(files)
}

/// Removes every trace of the user's secrets, for a vault reset.
pub(super) async fn delete_all(tx: &mut SqliteConnection, owner_id: i64) -> Sql<Vec<String>> {
    let files = sqlx::query_scalar(
        "DELETE FROM blobs WHERE secret_id IN (SELECT id FROM secrets WHERE owner_id = ?)
         RETURNING file",
    )
    .bind(owner_id)
    .fetch_all(&mut *tx)
    .await?;
    sqlx::query("DELETE FROM secrets WHERE owner_id = ?")
        .bind(owner_id)
        .execute(tx)
        .await?;
    Ok(files)
}

/// Destroys what expired or is on its last view, and deletes drafts older than
/// `draft_ttl` and what was destroyed 90 days ago. Returns the IDs destroyed or
/// deleted.
pub async fn sweep(db: &SqlitePool, draft_ttl: i64) -> Sql<Vec<i64>> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let t = now();
    let over: Vec<(i64, String)> = sqlx::query_as(
        "SELECT id, state FROM secrets
         WHERE state = 'closing' OR (state = 'live' AND expires_at <= ?)
               OR (state = 'draft' AND created_at <= ?)
               OR (state = 'destroyed' AND destroyed_at <= ?)",
    )
    .bind(t)
    .bind(t - draft_ttl)
    .bind(t - KEEP_DESTROYED)
    .fetch_all(&mut *tx)
    .await?;
    for (id, state) in &over {
        // Their files are deleted with the others that no row names.
        match state.as_str() {
            "draft" | "destroyed" => delete(&mut tx, *id).await?,
            _ => destroy(&mut tx, *id, "views").await?,
        };
    }
    tx.commit().await?;
    // Also when nothing was: an earlier call may have left some behind.
    empty_wal(db).await;
    Ok(over.into_iter().map(|(id, _)| id).collect())
}

pub async fn blob_files(db: &SqlitePool) -> Sql<Vec<String>> {
    sqlx::query_scalar("SELECT file FROM blobs")
        .fetch_all(db)
        .await
}
