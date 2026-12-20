//! The audit log (docs/PLAN.md §9): what happened to each secret, for its owner
//! only.
//!
//! An event is sealed with its owner's data key or, while their vault is locked,
//! with the server key until the next unlock ([`Audit::reseal`]). Which of them is
//! decided inside the write transaction that stores the event, and an unlock puts
//! the key in memory before the transaction that reseals. So an event is either
//! there to be resealed, or finds the key.
//!
//! Everything goes through [`Audit::record`]: in the transaction of what it's
//! about if that changes something, or else from [`Audit::note`].

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::Arc;

use axum::extract::FromRequestParts;
use axum::http::request::Parts;
use serde::{Deserialize, Serialize};
use sqlx::sqlite::{SqliteConnection, SqlitePool};
use zeroize::Zeroizing;

use crate::auth::{Visitor, device_name};
use crate::crypto::{self, MasterKey, event_aad};
use crate::db::events::{self, EventRow, SealedBy};
use crate::db::secrets::{self as rows, Person};
use crate::db::{self, now};
use crate::error::{AppError, AppResult};
use crate::vault::{Transition, Vaults};
use crate::{AppState, throttle};

/// Noise goes, oldest first, when a log has more events than this.
pub const MAX_EVENTS: i64 = 500;
/// Noise from one visitor within this many seconds of the first is one event.
const MERGE_FOR: i64 = 600;
/// Visitors whose noise can be merged at once. Past it, each is its own event.
const MAX_RECENT: usize = 4096;
/// Resealed per transaction, so that others get a turn.
const RESEAL_AT_ONCE: i64 = 500;
/// Events are padded to a multiple of this, so that their length on the disk
/// doesn't tell what they are.
const PAD: usize = 256;

#[derive(Debug, Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
#[serde(tag = "event", rename_all = "snake_case")]
pub enum Kind {
    Created,
    /// The link's page was opened, perhaps by someone who has yet to sign in.
    Opened,
    /// Tried while the owner's vault was locked.
    Locked,
    /// Signed in, but not one of the chosen people.
    Refused,
    WrongPassword,
    Revealed {
        last_view: bool,
    },
    /// A download began. Not the file's name, which is erased with the secret.
    Downloaded {
        file: i64,
    },
    /// To these, where given.
    Changed {
        expires_at: Option<i64>,
        view_limit: Option<i64>,
    },
    /// The owner's own look at the text, or at a file. Not a view.
    OwnerOpened {
        file: Option<i64>,
    },
    Revoked,
    Destroyed {
        reason: String,
    },
    /// What's left of an event that no key opens.
    Unreadable,
}

impl Kind {
    /// Anyone with the link can cause any number of these, without getting
    /// anything: repeats are merged, and they make room for the others.
    fn is_noise(&self) -> bool {
        matches!(
            self,
            Self::Opened | Self::Locked | Self::Refused | Self::WrongPassword
        )
    }
}

/// Who did something, as far as the server can tell.
#[derive(Clone, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub struct Who {
    /// Only if signed in.
    pub person: Option<Person>,
    pub address: Option<IpAddr>,
    /// "Firefox on Linux"
    pub device: Option<String>,
}

impl Who {
    pub fn user_id(&self) -> Option<i64> {
        self.person.as_ref().map(|p| p.id)
    }
}

impl FromRequestParts<AppState> for Who {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> AppResult<Self> {
        let Visitor(id) = Visitor::from_request_parts(parts, st).await?;
        let person = match id {
            Some(id) => db::user(&st.db, id).await?.map(|u| Person {
                id,
                name: u.name,
                email: u.email,
            }),
            None => None,
        };
        Ok(Self {
            person,
            address: throttle::address(st, &parts.extensions, &parts.headers),
            device: device_name(&parts.headers),
        })
    }
}

/// What is sealed in an event's row.
#[derive(Clone, Serialize, Deserialize)]
pub struct Details {
    #[serde(flatten)]
    pub kind: Kind,
    /// None for what nobody did, such as expiring.
    pub who: Option<Who>,
    /// More than 1 for repeats merged into one.
    pub count: u32,
    /// When the last of them was.
    pub last: i64,
}

#[derive(Clone, Copy)]
struct Merged {
    id: i64,
    first: i64,
    count: u32,
}

pub struct Audit {
    key: Arc<MasterKey>,
    vaults: Arc<Vaults>,
    /// The noise that repeats are still merged into. Events are sealed, so the
    /// database can't tell which are from one visitor. Held throughout
    /// [`Self::note`], and only ever names events that were committed.
    recent: tokio::sync::Mutex<HashMap<(i64, Kind, Who), Merged>>,
}

impl Audit {
    pub fn new(key: Arc<MasterKey>, vaults: Arc<Vaults>) -> Self {
        Self {
            key,
            vaults,
            recent: Default::default(),
        }
    }

    /// Adds an event in the caller's transaction, which must be a write
    /// transaction already: both happen or neither does.
    pub async fn record(
        &self,
        tx: &mut SqliteConnection,
        owner_id: i64,
        secret_id: i64,
        at: i64,
        kind: Kind,
        who: Option<&Who>,
    ) -> AppResult<i64> {
        let id = events::insert(tx, secret_id, at, kind.is_noise()).await?;
        let details = Details {
            kind,
            who: who.cloned(),
            count: 1,
            last: at,
        };
        self.write(tx, owner_id, secret_id, id, &details).await?;
        events::make_room(tx, secret_id, id, MAX_EVENTS).await?;
        Ok(id)
    }

    /// Seals an event into its row. False if that is gone.
    async fn write(
        &self,
        tx: &mut SqliteConnection,
        owner_id: i64,
        secret_id: i64,
        id: i64,
        details: &Details,
    ) -> AppResult<bool> {
        let mut json = Zeroizing::new(serde_json::to_vec(details)?);
        let padded = json.len().next_multiple_of(PAD);
        // JSON may end in spaces.
        json.resize(padded, b' ');
        let aad = event_aad(secret_id, id);
        let (by, sealed) = match self.vaults.get(owner_id) {
            Some(key) => (SealedBy::Owner, crypto::seal_with(key.dek(), &aad, &json)?),
            None => (SealedBy::Server, self.key.seal(&aad, &json)?),
        };
        Ok(events::set_details(tx, id, by, &sealed).await?)
    }

    /// Records something that changes nothing else. False, recording nothing, if
    /// the secret is gone or its link is dead by now; only a download may come
    /// after the last view.
    pub async fn note(
        &self,
        db: &SqlitePool,
        owner_id: i64,
        secret_id: i64,
        kind: Kind,
        who: &Who,
    ) -> AppResult<bool> {
        let mut recent = self.recent.lock().await;
        let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
        let t = now();
        let closing = matches!(kind, Kind::Downloaded { .. });
        if !rows::is_there(&mut tx, secret_id, t, closing).await? {
            return Ok(false);
        }
        if !kind.is_noise() {
            self.record(&mut tx, owner_id, secret_id, t, kind, Some(who))
                .await?;
            tx.commit().await?;
            return Ok(true);
        }

        recent.retain(|_, m| (0..MERGE_FOR).contains(&(t - m.first)));
        let key = (secret_id, kind.clone(), who.clone());
        let mut merged = None;
        if let Some(m) = recent.get(&key) {
            let count = m.count.saturating_add(1);
            let details = Details {
                kind: kind.clone(),
                who: Some(who.clone()),
                count,
                last: t,
            };
            // Not if it was dropped to make room.
            if self
                .write(&mut tx, owner_id, secret_id, m.id, &details)
                .await?
            {
                merged = Some(Merged { count, ..*m });
            }
        }
        let merged = match merged {
            Some(m) => m,
            None => Merged {
                id: self
                    .record(&mut tx, owner_id, secret_id, t, kind, Some(who))
                    .await?,
                first: t,
                count: 1,
            },
        };
        tx.commit().await?;
        if recent.len() < MAX_RECENT || recent.contains_key(&key) {
            recent.insert(key, merged);
        }
        Ok(true)
    }

    /// Seals with the owner's key what was sealed with the server key while their
    /// vault was locked, and takes the old copies off the disk. Call it once the
    /// key is back in memory.
    pub(crate) async fn reseal(
        &self,
        db: &SqlitePool,
        owner_id: i64,
        _held: &Transition,
    ) -> AppResult<()> {
        let Some(key) = self.vaults.get(owner_id) else {
            return Ok(());
        };
        loop {
            let mut tx = db.begin_with("BEGIN IMMEDIATE").await?;
            let batch = events::under_server_key(&mut tx, owner_id, RESEAL_AT_ONCE).await?;
            if batch.is_empty() {
                break;
            }
            for e in batch {
                let aad = event_aad(e.secret_id, e.id);
                let sealed = match self.key.open(&aad, &e.details) {
                    Ok(json) => crypto::seal_with(key.dek(), &aad, &json)?,
                    // Damaged. It mustn't keep anyone from unlocking, nor come up
                    // again each time.
                    Err(_) => {
                        tracing::warn!(event_id = e.id, "an event can't be opened");
                        let json = serde_json::to_vec(&unreadable(e.at))?;
                        crypto::seal_with(key.dek(), &aad, &json)?
                    }
                };
                events::set_details(&mut tx, e.id, SealedBy::Owner, &sealed).await?;
            }
            tx.commit().await?;
        }
        // Also when there was nothing: it may hold events that were dropped or
        // written again since.
        db::empty_wal(db).await;
        Ok(())
    }

    /// What an event says, for its secret's owner, whose key this is.
    pub fn read(&self, key: &crypto::UserKey, e: &EventRow) -> Details {
        let aad = event_aad(e.secret_id, e.id);
        let json = match e.sealed_by {
            SealedBy::Owner => crypto::open_with(key.dek(), &aad, &e.details),
            // Resealing didn't get to it yet.
            SealedBy::Server => self.key.open(&aad, &e.details),
        };
        json.ok()
            .and_then(|json| serde_json::from_slice(&json).ok())
            .unwrap_or_else(|| unreadable(e.at))
    }

    /// As if all noise so far had been `by` seconds earlier.
    #[cfg(test)]
    pub async fn age(&self, by: i64) {
        for m in self.recent.lock().await.values_mut() {
            m.first -= by;
        }
    }
}

fn unreadable(at: i64) -> Details {
    Details {
        kind: Kind::Unreadable,
        who: None,
        count: 1,
        last: at,
    }
}

/// Reseals what an unlock didn't get to, because it was cut short or the database
/// was busy.
pub async fn reseal_leftovers(st: &AppState) -> AppResult<()> {
    for owner_id in events::owners_under_server_key(&st.db).await? {
        let held = st.vaults.transition(owner_id).await;
        if st.vaults.get(owner_id).is_some() {
            st.audit.reseal(&st.db, owner_id, &held).await?;
        }
    }
    Ok(())
}
