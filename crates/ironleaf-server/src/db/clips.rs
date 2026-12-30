//! Queries for the clipboard. Every one that is for a user names them as the
//! owner, and none finds a clip whose time is up.

use sqlx::FromRow;
use sqlx::sqlite::{SqliteConnection, SqlitePool};

use super::secrets::FileRow;
use super::{Sql, empty_wal, now};

pub struct NewClip<'a> {
    pub owner_id: i64,
    /// `text` or `file`.
    pub kind: &'a str,
    pub file: &'a str,
    pub size: i64,
    pub lifetime: i64,
}

/// How many the owner has, with those still on their way.
pub async fn count(tx: &mut SqliteConnection, owner_id: i64) -> Sql<i64> {
    sqlx::query_scalar(
        "SELECT count(*) FROM clips WHERE owner_id = ? AND (added_at IS NULL OR expires_at > ?)",
    )
    .bind(owner_id)
    .bind(now())
    .fetch_one(tx)
    .await
}

/// Makes room for a clip; its ID is needed to seal what goes in it.
pub async fn insert(tx: &mut SqliteConnection, c: &NewClip<'_>) -> Sql<i64> {
    sqlx::query_scalar(
        "INSERT INTO clips (owner_id, kind, cek, file, size, meta, lifetime, created_at)
         VALUES (?1, ?2, x'', ?3, ?4, CASE ?2 WHEN 'file' THEN x'' END, ?5, ?6) RETURNING id",
    )
    .bind(c.owner_id)
    .bind(c.kind)
    .bind(c.file)
    .bind(c.size)
    .bind(c.lifetime)
    .bind(now())
    .fetch_one(tx)
    .await
}

pub async fn fill(tx: &mut SqliteConnection, id: i64, cek: &[u8], meta: Option<&[u8]>) -> Sql<()> {
    sqlx::query("UPDATE clips SET cek = ?, meta = ? WHERE id = ?")
        .bind(cek)
        .bind(meta)
        .bind(id)
        .execute(tx)
        .await?;
    Ok(())
}

/// Starts its lifetime, once all of it is on disk. False if it's gone.
pub async fn mark_stored(db: &SqlitePool, id: i64) -> Sql<bool> {
    let r = sqlx::query(
        "UPDATE clips SET added_at = ?1, expires_at = ?1 + lifetime
         WHERE id = ?2 AND added_at IS NULL",
    )
    .bind(now())
    .bind(id)
    .execute(db)
    .await?;
    Ok(r.rows_affected() > 0)
}

#[derive(FromRow)]
pub struct Clip {
    pub id: i64,
    pub cek: Vec<u8>,
    pub size: i64,
    /// Only a file has one.
    pub meta: Option<Vec<u8>>,
    pub added_at: i64,
    pub expires_at: i64,
}

/// Newest first.
pub async fn list(db: &SqlitePool, owner_id: i64) -> Sql<Vec<Clip>> {
    sqlx::query_as(
        "SELECT id, cek, size, meta, added_at, expires_at FROM clips
         WHERE owner_id = ? AND expires_at > ? ORDER BY added_at DESC, id DESC",
    )
    .bind(owner_id)
    .bind(now())
    .fetch_all(db)
    .await
}

#[derive(FromRow)]
struct Found {
    cek: Vec<u8>,
    #[sqlx(flatten)]
    row: FileRow,
}

/// The sealed content key and the contents of a clip of `kind`. `stored`: one
/// that is all there, or else one still to come.
pub async fn contents(
    db: &SqlitePool,
    owner_id: i64,
    id: i64,
    kind: &str,
    stored: bool,
) -> Sql<Option<(Vec<u8>, FileRow)>> {
    let found: Option<Found> = sqlx::query_as(
        "SELECT cek, id AS blob_id, file, size, added_at IS NOT NULL AS stored,
                coalesce(meta, x'') AS meta
         FROM clips
         WHERE id = ?1 AND owner_id = ?2 AND kind = ?3
               AND CASE WHEN ?4 THEN expires_at > ?5 ELSE added_at IS NULL END",
    )
    .bind(id)
    .bind(owner_id)
    .bind(kind)
    .bind(stored)
    .bind(now())
    .fetch_optional(db)
    .await?;
    Ok(found.map(|f| (f.cek, f.row)))
}

/// Whether it can still be fetched: neither cleared nor expired.
pub async fn still_there(db: &SqlitePool, id: i64) -> Sql<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM clips WHERE id = ? AND expires_at > ?)")
        .bind(id)
        .bind(now())
        .fetch_one(db)
        .await
}

/// Erases one of the owner's clips, or all of them. Returns the names of their
/// blob files, for the caller to delete.
pub async fn clear(db: &SqlitePool, owner_id: i64, id: Option<i64>) -> Sql<Vec<String>> {
    let files = sqlx::query_scalar(
        "DELETE FROM clips WHERE owner_id = ?1 AND (?2 IS NULL OR id = ?2) RETURNING file",
    )
    .bind(owner_id)
    .bind(id)
    .fetch_all(db)
    .await?;
    empty_wal(db).await;
    Ok(files)
}

/// All of the user's, for a vault reset.
pub(super) async fn delete_all(tx: &mut SqliteConnection, owner_id: i64) -> Sql<Vec<String>> {
    sqlx::query_scalar("DELETE FROM clips WHERE owner_id = ? RETURNING file")
        .bind(owner_id)
        .fetch_all(tx)
        .await
}

/// Erases what expired, and what didn't arrive within `draft_ttl`. The files go
/// with the others that no row names.
pub async fn sweep(db: &SqlitePool, draft_ttl: i64) -> Sql<u64> {
    let t = now();
    let r = sqlx::query(
        "DELETE FROM clips WHERE expires_at <= ? OR (added_at IS NULL AND created_at <= ?)",
    )
    .bind(t)
    .bind(t - draft_ttl)
    .execute(db)
    .await?;
    // Also when nothing was: an earlier call may have left some behind.
    empty_wal(db).await;
    Ok(r.rows_affected())
}
