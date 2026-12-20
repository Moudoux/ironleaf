//! Queries for who wants which notifications.

use serde::{Deserialize, Serialize};
use sqlx::FromRow;
use sqlx::sqlite::SqlitePool;

use super::{Sql, empty_wal};

/// One switch per notification, and one for what they say.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, FromRow)]
pub struct Switches {
    pub waiting: bool,
    pub viewed: bool,
    pub last_view: bool,
    pub wrong_passwords: bool,
    pub expired: bool,
    pub recovery: bool,
    /// Include a secret's label, while the vault is open.
    pub label: bool,
}

/// As in the table, for someone who never changed any.
impl Default for Switches {
    fn default() -> Self {
        Self {
            waiting: true,
            viewed: true,
            last_view: true,
            wrong_passwords: true,
            expired: false,
            recovery: true,
            label: false,
        }
    }
}

#[derive(Debug, Clone, Default, PartialEq, Eq, FromRow)]
pub struct Settings {
    /// Sealed with the server key.
    pub token: Option<Vec<u8>>,
    #[sqlx(flatten)]
    pub switches: Switches,
}

pub async fn settings(db: &SqlitePool, user_id: i64) -> Sql<Settings> {
    let row = sqlx::query_as(
        "SELECT token, waiting, viewed, last_view, wrong_passwords, expired, recovery, label
         FROM notify_settings WHERE user_id = ?",
    )
    .bind(user_id)
    .fetch_optional(db)
    .await?;
    Ok(row.unwrap_or_default())
}

/// What to change; the rest stays.
#[derive(Debug, Default, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Change {
    pub waiting: Option<bool>,
    pub viewed: Option<bool>,
    pub last_view: Option<bool>,
    pub wrong_passwords: Option<bool>,
    pub expired: Option<bool>,
    pub recovery: Option<bool>,
    pub label: Option<bool>,
}

/// `token`: a new one, sealed, or `Some(None)` to forget it. The one before is gone
/// from the disk afterwards.
pub async fn change(
    db: &SqlitePool,
    user_id: i64,
    token: Option<Option<&[u8]>>,
    c: &Change,
) -> Sql<()> {
    let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
    sqlx::query("INSERT INTO notify_settings (user_id) VALUES (?) ON CONFLICT DO NOTHING")
        .bind(user_id)
        .execute(&mut *tx)
        .await?;
    sqlx::query(
        "UPDATE notify_settings SET
             waiting = coalesce(?, waiting), viewed = coalesce(?, viewed),
             last_view = coalesce(?, last_view),
             wrong_passwords = coalesce(?, wrong_passwords),
             expired = coalesce(?, expired), recovery = coalesce(?, recovery),
             label = coalesce(?, label)
         WHERE user_id = ?",
    )
    .bind(c.waiting)
    .bind(c.viewed)
    .bind(c.last_view)
    .bind(c.wrong_passwords)
    .bind(c.expired)
    .bind(c.recovery)
    .bind(c.label)
    .bind(user_id)
    .execute(&mut *tx)
    .await?;
    if let Some(token) = token {
        sqlx::query("UPDATE notify_settings SET token = ? WHERE user_id = ?")
            .bind(token)
            .bind(user_id)
            .execute(&mut *tx)
            .await?;
    }
    tx.commit().await?;
    if token.is_some() {
        empty_wal(db).await;
    }
    Ok(())
}
