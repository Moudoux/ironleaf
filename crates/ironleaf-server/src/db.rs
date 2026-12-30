//! SQLite: connection setup, migrations, the server key check, and the queries
//! for users, sessions and vaults. Those for secrets are in [`secrets`], and for
//! their log in [`events`]. The clipboard's are in [`clips`], and notification
//! settings in [`notify`].

pub mod clips;
pub mod events;
pub mod notify;
pub mod secrets;

use std::path::Path;
use std::time::Duration;

use serde::Serialize;
use sqlx::FromRow;
use sqlx::sqlite::{
    SqliteConnectOptions, SqliteJournalMode, SqlitePool, SqlitePoolOptions, SqliteSynchronous,
};

use crate::crypto::{CryptoError, MasterKey};
use crate::sql_limit;

/// Embedded migrations: (version, SQL). Append only.
const MIGRATIONS: &[(i64, &str)] = &[
    (1, include_str!("../migrations/0001_init.sql")),
    (2, include_str!("../migrations/0002_sign_in_and_vault.sql")),
    (3, include_str!("../migrations/0003_secrets.sql")),
    (4, include_str!("../migrations/0004_events.sql")),
    (5, include_str!("../migrations/0005_notify_settings.sql")),
    (6, include_str!("../migrations/0006_clips.sql")),
];

#[derive(Debug, thiserror::Error)]
pub enum DbError {
    #[error(
        "the server key doesn't match this database. Point IRONLEAF_MASTER_KEY_FILE at the key \
         it was made with. A lost key can't be replaced: start again with an empty data directory"
    )]
    WrongKey,
    #[error("the database was made by a newer version (schema {0}, this build knows {1})")]
    Newer(i64, i64),
    #[error(transparent)]
    Crypto(#[from] CryptoError),
    #[error("database: {0}")]
    Sql(#[from] sqlx::Error),
}

/// Unix seconds.
pub fn now() -> i64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map_or(0, |d| d.as_secs() as i64)
}

/// Opens the database, brings its schema up to date and checks the key.
///
/// Write transactions start with `BEGIN IMMEDIATE`: in WAL mode a deferred
/// transaction that reads and then writes fails with SQLITE_BUSY at once when
/// another writer got in first, and `busy_timeout` can't retry that.
pub async fn open(path: &Path, key: &MasterKey) -> Result<SqlitePool, DbError> {
    let opts = SqliteConnectOptions::new()
        .filename(path)
        .create_if_missing(true)
        .journal_mode(SqliteJournalMode::Wal)
        .synchronous(SqliteSynchronous::Normal)
        .foreign_keys(true)
        .busy_timeout(Duration::from_secs(5))
        // ~8 MB page cache per connection, no memory-mapped I/O.
        .pragma("cache_size", "-8000")
        .pragma("mmap_size", "0")
        // Deleted data is overwritten, not left in free pages, and temporary
        // tables stay in memory instead of temp files.
        .pragma("secure_delete", "on")
        .pragma("temp_store", "memory");
    let pool = sql_limit::on_connect(SqlitePoolOptions::new(), sql_limit::LIMIT)
        .max_connections(4)
        .connect_with(opts)
        .await?;
    migrate(&pool).await?;
    check_server_key(&pool, key).await?;
    Ok(pool)
}

async fn migrate(pool: &SqlitePool) -> Result<(), DbError> {
    sqlx::raw_sql(
        "CREATE TABLE IF NOT EXISTS schema_migrations (
            version INTEGER PRIMARY KEY, applied_at INTEGER NOT NULL)",
    )
    .execute(pool)
    .await?;
    let current: i64 =
        sqlx::query_scalar("SELECT COALESCE(MAX(version), 0) FROM schema_migrations")
            .fetch_one(pool)
            .await?;
    let latest = MIGRATIONS.last().map_or(0, |m| m.0);
    if current > latest {
        return Err(DbError::Newer(current, latest));
    }
    for (version, sql) in MIGRATIONS.iter().filter(|(v, _)| *v > current) {
        let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
        sqlx::raw_sql(*sql).execute(&mut *tx).await?;
        sqlx::query("INSERT INTO schema_migrations (version, applied_at) VALUES (?, ?)")
            .bind(version)
            .bind(now())
            .execute(&mut *tx)
            .await?;
        tx.commit().await?;
        tracing::info!(version, "applied database migration");
    }
    Ok(())
}

const CANARY_AAD: &[u8] = b"ironleaf/v1/server_meta/key_canary";
const CANARY: &[u8] = b"ironleaf server key canary v1";

/// The first start stores a canary sealed with the server key; later starts
/// must open it, so nothing is ever sealed with the wrong key.
async fn check_server_key(pool: &SqlitePool, key: &MasterKey) -> Result<(), DbError> {
    let mut tx = pool.begin_with("BEGIN IMMEDIATE").await?;
    let stored: Option<Vec<u8>> =
        sqlx::query_scalar("SELECT value FROM server_meta WHERE name = 'key_canary'")
            .fetch_optional(&mut *tx)
            .await?;
    if let Some(blob) = stored {
        return match key.open(CANARY_AAD, &blob) {
            Ok(p) if p.as_slice() == CANARY => Ok(()),
            _ => Err(DbError::WrongKey),
        };
    }
    sqlx::query("INSERT INTO server_meta (name, value) VALUES ('key_canary', ?)")
        .bind(key.seal(CANARY_AAD, CANARY)?)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    Ok(())
}

// --- Users and sessions ----------------------------------------------------

type Sql<T> = Result<T, sqlx::Error>;

/// The account for `(issuer, sub)`, made on first sign-in. Email and name are
/// only for display, and follow the provider.
pub async fn upsert_user(
    db: &SqlitePool,
    issuer: &str,
    sub: &str,
    email: Option<&str>,
    name: Option<&str>,
) -> Sql<i64> {
    sqlx::query_scalar(
        "INSERT INTO users (issuer, sub, email, name, created_at) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT (issuer, sub) DO UPDATE SET email = excluded.email, name = excluded.name
         RETURNING id",
    )
    .bind(issuer)
    .bind(sub)
    .bind(email)
    .bind(name)
    .bind(now())
    .fetch_one(db)
    .await
}

#[derive(Debug, FromRow)]
pub struct User {
    pub email: Option<String>,
    pub name: Option<String>,
}

/// The account for `(issuer, sub)`, if there is one. Never makes one.
pub async fn user_id(db: &SqlitePool, issuer: &str, sub: &str) -> Sql<Option<i64>> {
    sqlx::query_scalar("SELECT id FROM users WHERE issuer = ? AND sub = ?")
        .bind(issuer)
        .bind(sub)
        .fetch_optional(db)
        .await
}

pub async fn user(db: &SqlitePool, id: i64) -> Sql<Option<User>> {
    sqlx::query_as("SELECT email, name FROM users WHERE id = ?")
        .bind(id)
        .fetch_optional(db)
        .await
}

pub async fn create_session(
    db: &SqlitePool,
    token_hash: &[u8],
    user_id: i64,
    device_name: Option<&str>,
    ttl: i64,
) -> Sql<()> {
    let t = now();
    sqlx::query(
        "INSERT INTO sessions (token_hash, user_id, device_name, created_at, expires_at,
                               last_used_at)
         VALUES (?, ?, ?, ?, ?, ?)",
    )
    .bind(token_hash)
    .bind(user_id)
    .bind(device_name)
    .bind(t)
    .bind(t + ttl)
    .bind(t)
    .execute(db)
    .await?;
    Ok(())
}

/// A live session, as found from its cookie.
#[derive(Debug, Clone, Copy)]
pub struct Session {
    pub id: i64,
    pub user_id: i64,
}

/// `last_used_at` is written at most this often per session.
const SESSION_TOUCH_EVERY: i64 = 3600;

/// Finds an unexpired session. Using it never extends it.
pub async fn session(db: &SqlitePool, token_hash: &[u8]) -> Sql<Option<Session>> {
    let t = now();
    let row: Option<(i64, i64, i64)> = sqlx::query_as(
        "SELECT id, user_id, last_used_at FROM sessions WHERE token_hash = ? AND expires_at > ?",
    )
    .bind(token_hash)
    .bind(t)
    .fetch_optional(db)
    .await?;
    let Some((id, user_id, last_used)) = row else {
        return Ok(None);
    };
    if t - last_used >= SESSION_TOUCH_EVERY {
        sqlx::query("UPDATE sessions SET last_used_at = ? WHERE id = ?")
            .bind(t)
            .bind(id)
            .execute(db)
            .await?;
    }
    Ok(Some(Session { id, user_id }))
}

#[derive(Debug, Serialize, FromRow)]
pub struct SessionInfo {
    pub id: i64,
    pub device_name: Option<String>,
    pub created_at: i64,
    pub last_used_at: i64,
    pub expires_at: i64,
}

/// The user's unexpired sessions, most recently used first.
pub async fn list_sessions(db: &SqlitePool, user_id: i64) -> Sql<Vec<SessionInfo>> {
    sqlx::query_as(
        "SELECT id, device_name, created_at, last_used_at, expires_at FROM sessions
         WHERE user_id = ? AND expires_at > ?
         ORDER BY last_used_at DESC, id DESC",
    )
    .bind(user_id)
    .bind(now())
    .fetch_all(db)
    .await
}

/// Ends one of the user's sessions; false when there was none.
pub async fn delete_session(db: &SqlitePool, user_id: i64, id: i64) -> Sql<bool> {
    let r = sqlx::query("DELETE FROM sessions WHERE id = ? AND user_id = ?")
        .bind(id)
        .bind(user_id)
        .execute(db)
        .await?;
    Ok(r.rows_affected() > 0)
}

/// A sign-in under way at the provider.
#[derive(Debug, FromRow)]
pub struct Pending {
    pub nonce: String,
    pub pkce_verifier: String,
    pub return_to: String,
}

pub async fn insert_pending(db: &SqlitePool, state: &str, p: &Pending) -> Sql<()> {
    sqlx::query(
        "INSERT INTO oidc_pending (state, nonce, pkce_verifier, return_to, created_at)
         VALUES (?, ?, ?, ?, ?)",
    )
    .bind(state)
    .bind(&p.nonce)
    .bind(&p.pkce_verifier)
    .bind(&p.return_to)
    .bind(now())
    .execute(db)
    .await?;
    Ok(())
}

/// Takes (and deletes) a pending sign-in younger than `ttl` seconds.
pub async fn take_pending(db: &SqlitePool, state: &str, ttl: i64) -> Sql<Option<Pending>> {
    sqlx::query_as(
        "DELETE FROM oidc_pending WHERE state = ? AND created_at > ?
         RETURNING nonce, pkce_verifier, return_to",
    )
    .bind(state)
    .bind(now() - ttl)
    .fetch_optional(db)
    .await
}

/// Removes expired sessions and sign-ins that were never finished.
pub async fn cleanup(db: &SqlitePool, pending_ttl: i64) -> Sql<()> {
    let t = now();
    sqlx::query("DELETE FROM sessions WHERE expires_at <= ?")
        .bind(t)
        .execute(db)
        .await?;
    sqlx::query("DELETE FROM oidc_pending WHERE created_at <= ?")
        .bind(t - pending_ttl)
        .execute(db)
        .await?;
    Ok(())
}

// --- Vaults, unlockers and passkeys ------------------------------------------

/// Empties the write-ahead log, which otherwise keeps old copies of deleted
/// rows: `secure_delete` only overwrites the database file. Best effort: a
/// reader can hold part of the log back until a later call.
pub async fn empty_wal(db: &SqlitePool) {
    if let Err(e) = sqlx::query("PRAGMA wal_checkpoint(TRUNCATE)")
        .execute(db)
        .await
    {
        tracing::warn!(error = %e, "could not empty the write-ahead log");
    }
}

pub async fn has_vault(db: &SqlitePool, user_id: i64) -> Sql<bool> {
    sqlx::query_scalar("SELECT EXISTS (SELECT 1 FROM vaults WHERE user_id = ?)")
        .bind(user_id)
        .fetch_one(db)
        .await
}

pub struct NewUnlocker {
    pub id: String,
    pub kind: &'static str,
    pub passkey_id: Option<String>,
    pub salt: Vec<u8>,
    pub params: Option<String>,
    pub wrapped: Vec<u8>,
}

#[derive(Debug, Clone, FromRow)]
pub struct Unlocker {
    pub id: String,
    pub user_id: i64,
    pub kind: String,
    pub passkey_id: Option<String>,
    pub salt: Vec<u8>,
    pub params: Option<String>,
    pub wrapped: Vec<u8>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

async fn insert_unlocker_tx(
    tx: &mut sqlx::SqliteConnection,
    user_id: i64,
    u: &NewUnlocker,
) -> Sql<()> {
    sqlx::query(
        "INSERT INTO unlockers (id, user_id, kind, passkey_id, salt, params, wrapped, created_at)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?)",
    )
    .bind(&u.id)
    .bind(user_id)
    .bind(u.kind)
    .bind(&u.passkey_id)
    .bind(&u.salt)
    .bind(&u.params)
    .bind(&u.wrapped)
    .bind(now())
    .execute(tx)
    .await?;
    Ok(())
}

/// Creates a user's vault with its first unlockers. False, changing nothing,
/// if they already have one (two setups at once).
pub async fn create_vault(db: &SqlitePool, user_id: i64, unlockers: &[NewUnlocker]) -> Sql<bool> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let r = sqlx::query(
        "INSERT INTO vaults (user_id, created_at) VALUES (?, ?) ON CONFLICT (user_id) DO NOTHING",
    )
    .bind(user_id)
    .bind(now())
    .execute(&mut *tx)
    .await?;
    if r.rows_affected() == 0 {
        return Ok(false);
    }
    for u in unlockers {
        insert_unlocker_tx(&mut tx, user_id, u).await?;
    }
    tx.commit().await?;
    Ok(true)
}

/// Oldest first, but the recovery code last: it is made in the same second as
/// the first of the others, and IDs are random.
pub async fn list_unlockers(db: &SqlitePool, user_id: i64) -> Sql<Vec<Unlocker>> {
    sqlx::query_as(
        "SELECT id, user_id, kind, passkey_id, salt, params, wrapped, created_at, last_used_at
         FROM unlockers WHERE user_id = ? ORDER BY kind = 'recovery', created_at, id",
    )
    .bind(user_id)
    .fetch_all(db)
    .await
}

pub async fn insert_unlocker(db: &SqlitePool, user_id: i64, u: &NewUnlocker) -> Sql<()> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    insert_unlocker_tx(&mut tx, user_id, u).await?;
    tx.commit().await
}

/// Swaps the user's unlocker of `u.kind` (passphrase or recovery code) for `u`.
pub async fn replace_unlocker(db: &SqlitePool, user_id: i64, u: &NewUnlocker) -> Sql<()> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query("DELETE FROM unlockers WHERE user_id = ? AND kind = ?")
        .bind(user_id)
        .bind(u.kind)
        .execute(&mut *tx)
        .await?;
    insert_unlocker_tx(&mut tx, user_id, u).await?;
    tx.commit().await?;
    empty_wal(db).await;
    Ok(())
}

/// Records a use. False if the unlocker is gone: removed, replaced or erased
/// while it was being opened.
pub async fn touch_unlocker(db: &SqlitePool, user_id: i64, id: &str) -> Sql<bool> {
    let r = sqlx::query("UPDATE unlockers SET last_used_at = ? WHERE user_id = ? AND id = ?")
        .bind(now())
        .bind(user_id)
        .bind(id)
        .execute(db)
        .await?;
    Ok(r.rows_affected() > 0)
}

/// What [`remove_unlocker`] takes away: an unlocker by its ID (with its
/// passkey, if it has one), or a passkey by its ID (with its unlocker).
#[derive(Debug, Clone, Copy)]
pub enum Removing<'a> {
    Unlocker(&'a str),
    Passkey(&'a str),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Removal {
    Removed,
    NotFound,
    /// The user's last passkey or passphrase: kept.
    Last,
    /// The recovery code: only ever replaced.
    Recovery,
}

/// Removes an unlocker or a passkey, but never the user's last passkey or
/// passphrase (the recovery code alone isn't enough). The check and the delete
/// share one transaction, so two removals sent at once can't both pass.
pub async fn remove_unlocker(db: &SqlitePool, user_id: i64, what: Removing<'_>) -> Sql<Removal> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let (sql, id) = match what {
        Removing::Unlocker(id) => (
            "SELECT id, kind, passkey_id FROM unlockers WHERE user_id = ? AND id = ?",
            id,
        ),
        Removing::Passkey(id) => (
            "SELECT id, kind, passkey_id FROM unlockers WHERE user_id = ? AND passkey_id = ?",
            id,
        ),
    };
    let unlocker: Option<(String, String, Option<String>)> = sqlx::query_as(sql)
        .bind(user_id)
        .bind(id)
        .fetch_optional(&mut *tx)
        .await?;
    if let Some((id, kind, _)) = &unlocker {
        if kind == "recovery" {
            return Ok(Removal::Recovery);
        }
        let others: i64 = sqlx::query_scalar(
            "SELECT count(*) FROM unlockers WHERE user_id = ? AND kind != 'recovery' AND id != ?",
        )
        .bind(user_id)
        .bind(id)
        .fetch_one(&mut *tx)
        .await?;
        if others == 0 {
            return Ok(Removal::Last);
        }
    }
    // A passkey's unlocker goes with it (ON DELETE CASCADE).
    let passkey = match what {
        Removing::Passkey(id) => Some(id.to_owned()),
        Removing::Unlocker(_) => unlocker.as_ref().and_then(|u| u.2.clone()),
    };
    let (sql, id) = match (passkey, unlocker) {
        (Some(id), _) => ("DELETE FROM passkeys WHERE user_id = ? AND id = ?", id),
        (None, Some((id, _, _))) => ("DELETE FROM unlockers WHERE user_id = ? AND id = ?", id),
        (None, None) => return Ok(Removal::NotFound),
    };
    let r = sqlx::query(sql)
        .bind(user_id)
        .bind(id)
        .execute(&mut *tx)
        .await?;
    tx.commit().await?;
    if r.rows_affected() == 0 {
        return Ok(Removal::NotFound);
    }
    empty_wal(db).await;
    Ok(Removal::Removed)
}

/// Erases the user's vault, everything its key protects and, as it's a fresh start,
/// the Switchboard token and the choices of notifications. Returns the files of
/// the blobs that went with it, for the caller to delete.
pub async fn reset_vault(db: &SqlitePool, user_id: i64) -> Sql<Vec<String>> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    let mut files = secrets::delete_all(&mut tx, user_id).await?;
    files.extend(clips::delete_all(&mut tx, user_id).await?);
    for sql in [
        "DELETE FROM unlockers WHERE user_id = ?",
        "DELETE FROM passkeys WHERE user_id = ?",
        "DELETE FROM vaults WHERE user_id = ?",
        "DELETE FROM notify_settings WHERE user_id = ?",
    ] {
        sqlx::query(sql).bind(user_id).execute(&mut *tx).await?;
    }
    tx.commit().await?;
    empty_wal(db).await;
    Ok(files)
}

#[derive(Debug, Clone, FromRow)]
pub struct PasskeyRow {
    pub id: String,
    pub name: String,
    pub data: Vec<u8>,
    pub created_at: i64,
    pub last_used_at: Option<i64>,
}

/// False if the passkey is already stored, for this user or another.
pub async fn insert_passkey(
    db: &SqlitePool,
    user_id: i64,
    id: &str,
    name: &str,
    data: &[u8],
) -> Sql<bool> {
    let r = sqlx::query(
        "INSERT INTO passkeys (id, user_id, name, data, created_at) VALUES (?, ?, ?, ?, ?)
         ON CONFLICT (id) DO NOTHING",
    )
    .bind(id)
    .bind(user_id)
    .bind(name)
    .bind(data)
    .bind(now())
    .execute(db)
    .await?;
    Ok(r.rows_affected() > 0)
}

pub async fn list_passkeys(db: &SqlitePool, user_id: i64) -> Sql<Vec<PasskeyRow>> {
    sqlx::query_as(
        "SELECT id, name, data, created_at, last_used_at FROM passkeys
         WHERE user_id = ? ORDER BY created_at, id",
    )
    .bind(user_id)
    .fetch_all(db)
    .await
}

/// After a use: the time, and the new sealed data when the counter or backup
/// state changed.
pub async fn update_passkey(
    db: &SqlitePool,
    user_id: i64,
    id: &str,
    data: Option<&[u8]>,
) -> Sql<()> {
    sqlx::query(
        "UPDATE passkeys SET data = coalesce(?, data), last_used_at = ?
         WHERE user_id = ? AND id = ?",
    )
    .bind(data)
    .bind(now())
    .bind(user_id)
    .bind(id)
    .execute(db)
    .await?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn reopens_with_its_key_and_refuses_another() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        for _ in 0..2 {
            open(&path, &MasterKey::for_tests(1))
                .await
                .unwrap()
                .close()
                .await;
        }
        let e = open(&path, &MasterKey::for_tests(2)).await.unwrap_err();
        assert!(matches!(e, DbError::WrongKey), "{e}");
    }

    #[tokio::test]
    async fn refuses_a_newer_schema() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("t.db");
        let key = MasterKey::for_tests(1);
        let pool = open(&path, &key).await.unwrap();
        sqlx::query("INSERT INTO schema_migrations (version, applied_at) VALUES (9999, 0)")
            .execute(&pool)
            .await
            .unwrap();
        pool.close().await;
        let e = open(&path, &key).await.unwrap_err();
        assert!(matches!(e, DbError::Newer(9999, _)), "{e}");
    }

    /// Destroying secrets relies on these.
    #[tokio::test]
    async fn every_connection_has_the_safety_settings() {
        let dir = tempfile::tempdir().unwrap();
        let pool = open(&dir.path().join("t.db"), &MasterKey::for_tests(1))
            .await
            .unwrap();
        let mut held = Vec::new();
        for _ in 0..4 {
            let mut c = pool.acquire().await.unwrap();
            for (pragma, want) in [
                ("PRAGMA secure_delete", 1),
                ("PRAGMA foreign_keys", 1),
                ("PRAGMA temp_store", 2),
            ] {
                let got: i64 = sqlx::query_scalar(pragma).fetch_one(&mut *c).await.unwrap();
                assert_eq!(got, want, "{pragma}");
            }
            held.push(c);
        }
    }

    async fn test_db(dir: &tempfile::TempDir) -> SqlitePool {
        open(&dir.path().join("t.db"), &MasterKey::for_tests(1))
            .await
            .unwrap()
    }

    #[tokio::test]
    async fn a_person_is_their_issuer_and_sub_never_their_email() {
        let dir = tempfile::tempdir().unwrap();
        let db = test_db(&dir).await;
        let mail = Some("same@example.test");
        let a = upsert_user(&db, "https://id", "a", mail, None)
            .await
            .unwrap();
        for (issuer, sub) in [("https://id", "b"), ("https://other", "a")] {
            let other = upsert_user(&db, issuer, sub, mail, None).await.unwrap();
            assert_ne!(a, other, "{issuer} {sub}");
        }
        let again = upsert_user(&db, "https://id", "a", None, Some("New"))
            .await
            .unwrap();
        assert_eq!(a, again);
        let u = user(&db, a).await.unwrap().unwrap();
        assert_eq!((u.email, u.name.as_deref()), (None, Some("New")));
    }

    #[tokio::test]
    async fn sessions_end_on_time_and_using_them_does_not_extend_them() {
        let dir = tempfile::tempdir().unwrap();
        let db = test_db(&dir).await;
        let uid = upsert_user(&db, "i", "a", None, None).await.unwrap();
        create_session(&db, b"live", uid, None, 60).await.unwrap();
        create_session(&db, b"over", uid, None, 0).await.unwrap();
        assert!(session(&db, b"over").await.unwrap().is_none());
        assert_eq!(list_sessions(&db, uid).await.unwrap().len(), 1);

        sqlx::query("UPDATE sessions SET last_used_at = 0")
            .execute(&db)
            .await
            .unwrap();
        let before = list_sessions(&db, uid).await.unwrap().remove(0);
        assert!(session(&db, b"live").await.unwrap().is_some());
        let after = list_sessions(&db, uid).await.unwrap().remove(0);
        assert!(after.last_used_at > before.last_used_at);
        assert_eq!(after.expires_at, before.expires_at);

        cleanup(&db, 600).await.unwrap();
        let left: i64 = sqlx::query_scalar("SELECT count(*) FROM sessions")
            .fetch_one(&db)
            .await
            .unwrap();
        assert_eq!(left, 1);
    }

    #[tokio::test]
    async fn a_pending_sign_in_works_once_and_not_for_long() {
        let dir = tempfile::tempdir().unwrap();
        let db = test_db(&dir).await;
        let p = Pending {
            nonce: "n".into(),
            pkce_verifier: "v".into(),
            return_to: "/s".into(),
        };
        insert_pending(&db, "one", &p).await.unwrap();
        insert_pending(&db, "two", &p).await.unwrap();
        let got = take_pending(&db, "one", 600).await.unwrap().unwrap();
        assert_eq!(got.return_to, "/s");
        assert!(take_pending(&db, "one", 600).await.unwrap().is_none());
        assert!(take_pending(&db, "two", 0).await.unwrap().is_none());
    }

    /// An unlocker that was replaced or erased must be gone from the files,
    /// the write-ahead log included.
    #[tokio::test]
    async fn erased_keys_leave_the_disk() {
        let dir = tempfile::tempdir().unwrap();
        let db = test_db(&dir).await;
        let uid = upsert_user(&db, "i", "a", None, None).await.unwrap();
        let recovery = |id: &str, wrapped: &[u8]| NewUnlocker {
            id: id.into(),
            kind: "recovery",
            passkey_id: None,
            salt: vec![0; 16],
            params: None,
            wrapped: wrapped.to_vec(),
        };
        let on_disk = |marker: &[u8]| {
            ["t.db", "t.db-wal"].iter().any(|f| {
                std::fs::read(dir.path().join(f))
                    .unwrap_or_default()
                    .windows(marker.len())
                    .any(|w| w == marker)
            })
        };
        let first = b"the-first-wrapped-key";
        let second = b"the-second-wrapped-key";
        create_vault(&db, uid, &[recovery("1", first)])
            .await
            .unwrap();
        assert!(on_disk(first), "the search finds what is there");
        replace_unlocker(&db, uid, &recovery("2", second))
            .await
            .unwrap();
        assert!(!on_disk(first));
        assert!(on_disk(second));
        reset_vault(&db, uid).await.unwrap();
        assert!(!on_disk(second));
    }

    #[test]
    fn migrations_are_in_order() {
        assert!(MIGRATIONS.windows(2).all(|w| w[0].0 < w[1].0));
    }
}
