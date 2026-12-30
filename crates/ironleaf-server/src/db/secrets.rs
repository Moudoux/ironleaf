//! Queries for secrets, their chosen viewers and their blobs.
//!
//! What changes a published secret records its event in the same transaction.
//! Functions that destroy something return the names of the blob files it
//! owned, for the caller to delete once the keys are gone.

use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use sqlx::sqlite::{SqliteConnection, SqliteExecutor, SqlitePool};

use super::{Sql, empty_wal, now};
use crate::error::AppResult;
use crate::secrets::audit::{Audit, Kind, Who};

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

/// What the owner's secrets and clipboard take up, with what is still on its way,
/// in bytes. Those that have expired count until they are swept up, as their files
/// are still there.
pub async fn stored(db: impl SqliteExecutor<'_>, owner_id: i64) -> Sql<i64> {
    sqlx::query_scalar(
        "SELECT (SELECT coalesce(sum(size), 0) FROM secrets
                 WHERE owner_id = ?1 AND state != 'destroyed')
              + (SELECT coalesce(sum(size), 0) FROM clips WHERE owner_id = ?1)",
    )
    .bind(owner_id)
    .fetch_one(db)
    .await
}

/// What everyone's drafts and clipboards are still to put on the disk, in bytes.
pub async fn awaited(tx: &mut SqliteConnection) -> Sql<i64> {
    sqlx::query_scalar(
        "SELECT (SELECT coalesce(sum(size), 0) FROM blobs WHERE NOT stored)
              + (SELECT coalesce(sum(size), 0) FROM clips WHERE added_at IS NULL)",
    )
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

/// A file that is still to come. Its ID is needed to seal what it's called.
pub async fn insert_file_blob(
    tx: &mut SqliteConnection,
    secret_id: i64,
    file: &str,
    size: i64,
) -> Sql<i64> {
    sqlx::query_scalar(
        "INSERT INTO blobs (secret_id, kind, file, size, meta) VALUES (?, 'file', ?, ?, x'')
         RETURNING id",
    )
    .bind(secret_id)
    .bind(file)
    .bind(size)
    .fetch_one(tx)
    .await
}

pub async fn set_meta(tx: &mut SqliteConnection, blob_id: i64, meta: &[u8]) -> Sql<()> {
    sqlx::query("UPDATE blobs SET meta = ? WHERE id = ?")
        .bind(meta)
        .bind(blob_id)
        .execute(tx)
        .await?;
    Ok(())
}

/// False if the draft it belongs to is gone.
pub async fn mark_stored(db: &SqlitePool, blob_id: i64) -> Sql<bool> {
    let r = sqlx::query("UPDATE blobs SET stored = 1 WHERE id = ?")
        .bind(blob_id)
        .execute(db)
        .await?;
    Ok(r.rows_affected() > 0)
}

#[derive(Debug, FromRow)]
pub struct FileRow {
    pub blob_id: i64,
    pub file: String,
    pub size: i64,
    pub stored: bool,
    /// Its name and type, sealed.
    pub meta: Vec<u8>,
}

const FILES: &str = "SELECT id AS blob_id, file, size, stored, meta FROM blobs
                     WHERE kind = 'file' AND secret_id = ? ORDER BY id";

/// A secret's files, in the order they were given.
pub async fn files(db: &SqlitePool, secret_id: i64) -> Sql<Vec<FileRow>> {
    sqlx::query_as(FILES).bind(secret_id).fetch_all(db).await
}

/// File number `n`, from 0, of a secret whose sealed content key is `cek`.
async fn nth(
    db: &SqlitePool,
    secret_id: i64,
    n: i64,
    cek: Option<Vec<u8>>,
) -> Sql<Option<(Vec<u8>, FileRow)>> {
    let Some(cek) = cek.filter(|_| n >= 0) else {
        return Ok(None);
    };
    let sql = sqlx::AssertSqlSafe(format!("{FILES} LIMIT 1 OFFSET ?"));
    let row = sqlx::query_as(sql)
        .bind(secret_id)
        .bind(n)
        .fetch_optional(db)
        .await?;
    Ok(row.map(|f| (cek, f)))
}

/// A file of one of the owner's drafts, with the sealed content key.
pub async fn draft_file(
    db: &SqlitePool,
    owner_id: i64,
    id: i64,
    n: i64,
) -> Sql<Option<(Vec<u8>, FileRow)>> {
    let cek = sqlx::query_scalar(
        "SELECT cek FROM secrets WHERE id = ? AND owner_id = ? AND state = 'draft'",
    )
    .bind(id)
    .bind(owner_id)
    .fetch_optional(db)
    .await?;
    nth(db, id, n, cek).await
}

/// A file of a published secret whose files can still be fetched, with the
/// sealed content key.
pub async fn file(db: &SqlitePool, id: i64, n: i64) -> Sql<Option<(Vec<u8>, FileRow)>> {
    let cek = sqlx::query_scalar(
        "SELECT cek FROM secrets
         WHERE id = ? AND state IN ('live', 'closing') AND expires_at > ?",
    )
    .bind(id)
    .bind(now())
    .fetch_optional(db)
    .await?;
    nth(db, id, n, cek).await
}

/// Whether a published secret's files can still be fetched: neither destroyed
/// nor expired.
pub async fn still_there(db: &SqlitePool, id: i64) -> Sql<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM secrets
                        WHERE id = ? AND state IN ('live', 'closing') AND expires_at > ?)",
    )
    .bind(id)
    .bind(now())
    .fetch_one(db)
    .await
}

/// [`still_there`], within a transaction that goes on to rely on it. One whose
/// last view is used only counts if `closing`.
pub async fn is_there(tx: &mut SqliteConnection, id: i64, t: i64, closing: bool) -> Sql<bool> {
    sqlx::query_scalar(
        "SELECT EXISTS (SELECT 1 FROM secrets
                        WHERE id = ? AND (state = 'live' OR (? AND state = 'closing'))
                              AND expires_at > ?)",
    )
    .bind(id)
    .bind(closing)
    .bind(t)
    .fetch_one(tx)
    .await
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
    (audit, who): (&Audit, &Who),
) -> AppResult<Published> {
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
    audit
        .record(&mut tx, owner_id, id, t, Kind::Created, Some(who))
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
    /// How many files it has; none once it's destroyed.
    pub files: i64,
    pub published_at: i64,
    pub expires_at: i64,
    pub destroyed_at: Option<i64>,
    pub reason: Option<String>,
}

impl Owned {
    fn at(mut self, t: i64) -> Self {
        if self.state != "destroyed" && self.expires_at <= t {
            let used_up = self.state == "closing";
            self.state = "destroyed".into();
            self.destroyed_at = Some(self.expires_at);
            self.reason = Some(if used_up { "views" } else { "expired" }.into());
            self.files = 0;
        }
        // One whose last view is used is over for its owner too, though that
        // view's downloads still need the key.
        if self.state != "live" {
            self.cek = None;
            self.token = None;
        }
        self
    }
}

const OWNED: &str = "SELECT id, state, cek, token, label, access, has_password, view_limit, views,
                            size, published_at, expires_at, destroyed_at, reason,
                            (SELECT count(*) FROM blobs
                             WHERE secret_id = secrets.id AND kind = 'file') AS files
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
#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize, FromRow)]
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
    (audit, who): (&Audit, &Who),
) -> AppResult<Tightened> {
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
    if expires_at.is_some() || view_limit.is_some() {
        let kind = Kind::Changed {
            expires_at,
            view_limit,
        };
        audit
            .record(&mut tx, owner_id, id, t, kind, Some(who))
            .await?;
    }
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
    pub size: i64,
    pub expires_at: i64,
}

/// Every kind of dead link is the same `None`.
pub async fn by_token(db: &SqlitePool, token_hash: &[u8]) -> Sql<Option<Linked>> {
    sqlx::query_as(
        "SELECT id, owner_id, access, cek, password, view_limit, views, size, expires_at FROM secrets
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

/// A published secret's label, sealed, if it has one. It outlives the secret.
pub async fn label(db: &SqlitePool, owner_id: i64, id: i64) -> Sql<Option<Vec<u8>>> {
    let label: Option<Option<Vec<u8>>> =
        sqlx::query_scalar("SELECT label FROM secrets WHERE id = ? AND owner_id = ?")
            .bind(id)
            .bind(owner_id)
            .fetch_optional(db)
            .await?;
    Ok(label.flatten())
}

/// The text's blob, if it has a text: its row ID, file name and size.
pub async fn text_blob(db: &SqlitePool, secret_id: i64) -> Sql<Option<(i64, String, i64)>> {
    sqlx::query_as("SELECT id, file, size FROM blobs WHERE secret_id = ? AND kind = 'text'")
        .bind(secret_id)
        .fetch_optional(db)
        .await
}

pub struct Counted {
    /// This was the last view. The secret is destroyed, or `closing` if it has
    /// files, which stay until the sweeper finds that nobody may fetch them.
    pub last: bool,
    /// Blobs to delete now.
    pub gone: Vec<String>,
}

/// Counts a view, if the secret still has one to give: the one place that
/// decides it, and records it. `None` if it expired, ran out or was destroyed
/// meanwhile, however long ago it was looked up.
pub async fn count_view(
    db: &SqlitePool,
    id: i64,
    audit: &Audit,
    who: &Who,
) -> AppResult<Option<Counted>> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    // Read after the write lock, which can take seconds to get.
    let t = now();
    let left: Option<(Option<i64>, i64)> = sqlx::query_as(
        "UPDATE secrets SET views = views + 1
         WHERE id = ? AND state = 'live' AND expires_at > ?
               AND (view_limit IS NULL OR views < view_limit)
         RETURNING view_limit - views, owner_id",
    )
    .bind(id)
    .bind(t)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((left, owner_id)) = left else {
        return Ok(None);
    };
    let last = left == Some(0);
    let kind = Kind::Revealed { last_view: last };
    audit
        .record(&mut tx, owner_id, id, t, kind, Some(who))
        .await?;
    let gone = if last {
        use_up(&mut tx, id, audit).await?
    } else {
        Vec::new()
    };
    tx.commit().await?;
    if last {
        empty_wal(db).await;
    }
    Ok(Some(Counted { last, gone }))
}

/// After the last view. The text, which was just shown, goes at once either way.
async fn use_up(tx: &mut SqliteConnection, id: i64, audit: &Audit) -> AppResult<Vec<String>> {
    let closing = sqlx::query(
        "UPDATE secrets SET state = 'closing'
         WHERE id = ? AND EXISTS (SELECT 1 FROM blobs WHERE secret_id = ? AND kind = 'file')",
    )
    .bind(id)
    .bind(id)
    .execute(&mut *tx)
    .await?;
    if closing.rows_affected() == 0 {
        return destroy(tx, id, "views", audit).await;
    }
    let files = sqlx::query_scalar(
        "DELETE FROM blobs WHERE secret_id = ? AND kind = 'text' RETURNING file",
    )
    .bind(id)
    .fetch_all(tx)
    .await?;
    Ok(files)
}

// --- Destroying ------------------------------------------------------------

/// Clears every key a published secret has. One whose views or time were up
/// already went by that, whatever came first to notice, and when its time was up
/// rather than when that was noticed.
async fn destroy(
    tx: &mut SqliteConnection,
    id: i64,
    reason: &str,
    audit: &Audit,
) -> AppResult<Vec<String>> {
    let t = now();
    let destroyed: Option<(i64, i64, String)> = sqlx::query_as(
        "UPDATE secrets SET state = 'destroyed', cek = NULL, token_hash = NULL, token = NULL,
                            password = NULL, destroyed_at = min(?, expires_at),
                            reason = CASE WHEN state = 'closing' THEN 'views'
                                          WHEN expires_at <= ? THEN 'expired' ELSE ? END
         WHERE id = ? AND state IN ('live', 'closing')
         RETURNING owner_id, destroyed_at, reason",
    )
    .bind(t)
    .bind(t)
    .bind(reason)
    .bind(id)
    .fetch_optional(&mut *tx)
    .await?;
    if let Some((owner_id, at, reason)) = destroyed {
        let kind = Kind::Destroyed { reason };
        audit.record(tx, owner_id, id, at, kind, None).await?;
    }
    let files = sqlx::query_scalar("DELETE FROM blobs WHERE secret_id = ? RETURNING file")
        .bind(id)
        .fetch_all(tx)
        .await?;
    Ok(files)
}

/// Destroys one of the owner's secrets now, or deletes a draft. `None` if there
/// was nothing to destroy.
pub async fn revoke(
    db: &SqlitePool,
    owner_id: i64,
    id: i64,
    audit: &Audit,
    who: &Who,
) -> AppResult<Option<Vec<String>>> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let found: Option<(String, Option<i64>)> = sqlx::query_as(
        "SELECT state, expires_at FROM secrets WHERE id = ? AND owner_id = ? AND state != 'destroyed'",
    )
    .bind(id)
    .bind(owner_id)
    .fetch_optional(&mut *tx)
    .await?;
    let Some((state, expires_at)) = found else {
        return Ok(None);
    };
    let files = if state == "draft" {
        delete(&mut tx, id).await?
    } else {
        let t = now();
        // Otherwise its time was up before its owner came.
        if expires_at > Some(t) {
            audit
                .record(&mut tx, owner_id, id, t, Kind::Revoked, Some(who))
                .await?;
        }
        destroy(&mut tx, id, "revoked", audit).await?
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

/// What [`sweep`] destroyed or deleted.
pub struct Swept {
    pub id: i64,
    pub owner_id: i64,
    /// Its time was up. Not for a draft, for what had its last view, or for what
    /// was destroyed long ago.
    pub expired: bool,
}

/// Destroys what expired, and what had its last view unless `busy` says that its
/// files may still be fetched. Deletes drafts older than `draft_ttl` and what was
/// destroyed 90 days ago.
pub async fn sweep(
    db: &SqlitePool,
    draft_ttl: i64,
    audit: &Audit,
    busy: impl Fn(i64) -> bool,
) -> AppResult<Vec<Swept>> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let t = now();
    let mut over: Vec<(i64, String, Option<i64>, i64)> = sqlx::query_as(
        "SELECT id, state, expires_at, owner_id FROM secrets
         WHERE state = 'closing' OR (state = 'live' AND expires_at <= ?)
               OR (state = 'draft' AND created_at <= ?)
               OR (state = 'destroyed' AND destroyed_at <= ?)",
    )
    .bind(t)
    .bind(t - draft_ttl)
    .bind(t - KEEP_DESTROYED)
    .fetch_all(&mut *tx)
    .await?;
    // Asked under the write lock: a grant is there before the view that makes its
    // secret `closing` is committed.
    over.retain(|(id, state, end, _)| state != "closing" || *end <= Some(t) || !busy(*id));
    for (id, state, ..) in &over {
        // Their files are deleted with the others that no row names.
        match state.as_str() {
            "draft" | "destroyed" => delete(&mut tx, *id).await?,
            _ => destroy(&mut tx, *id, "expired", audit).await?,
        };
    }
    tx.commit().await?;
    // Also when nothing was: an earlier call may have left some behind.
    empty_wal(db).await;
    let swept = |(id, state, _, owner_id)| Swept {
        id,
        owner_id,
        expired: state == "live",
    };
    Ok(over.into_iter().map(swept).collect())
}

/// Every blob file that belongs to something, the clipboard's too: the sweeper
/// deletes all others.
pub async fn blob_files(db: &SqlitePool) -> Sql<Vec<String>> {
    sqlx::query_scalar("SELECT file FROM blobs UNION ALL SELECT file FROM clips")
        .fetch_all(db)
        .await
}
