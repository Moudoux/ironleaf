//! Download grants (docs/PLAN.md §6): for 15 minutes after a view, whoever made
//! it can fetch that secret's files without using another one.
//!
//! Only in memory: a restart ends them all, as it locks every vault anyway.

use std::collections::HashMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use crate::auth;
use crate::error::{AppError, AppResult};
use crate::vault::b64;

/// How long a view's files can be asked for.
pub const GRANT: Duration = Duration::from_secs(15 * 60);
/// The most one download may take, which can outlast the grant it started under.
pub const MAX_DOWNLOAD: Duration = Duration::from_secs(3600);
/// Downloads at once under one grant, each of which takes some memory.
const MAX_RUNNING: usize = 20;

struct Grant {
    secret_id: i64,
    owner_id: i64,
    /// Of the token in the visitor's cookie.
    token_hash: Vec<u8>,
    ends: Instant,
    /// When each download under way has to be done.
    running: Vec<(u64, Instant)>,
    next: u64,
}

impl Grant {
    /// Goes by the time each download has, not by whether it's over: someone who
    /// stops reading can't hold on to the files.
    fn over(&self, now: Instant) -> bool {
        self.ends <= now && self.running.iter().all(|(_, until)| *until <= now)
    }
}

/// By the view's ID, which is in the address of its files and isn't secret.
#[derive(Default)]
pub struct Grants(Mutex<HashMap<String, Grant>>);

/// A new grant: the view's ID and the token for the visitor's cookie.
pub struct NewGrant {
    pub view: String,
    pub token: String,
}

impl Grants {
    pub fn add(&self, secret_id: i64, owner_id: i64) -> AppResult<NewGrant> {
        let view = b64(crate::crypto::random_secret::<12>()?.as_ref());
        let token = auth::random_token()?;
        let grant = Grant {
            secret_id,
            owner_id,
            token_hash: auth::hash(&token),
            ends: Instant::now() + GRANT,
            running: Vec::new(),
            next: 0,
        };
        self.0.lock().unwrap().insert(view.clone(), grant);
        Ok(NewGrant { view, token })
    }

    /// Takes back a grant whose view wasn't counted after all.
    pub fn cancel(&self, view: &str) {
        self.0.lock().unwrap().remove(view);
    }

    /// Starts a download. The same answer whatever is wrong with the grant.
    pub fn begin(self: &Arc<Self>, view: &str, token: &str) -> AppResult<Running> {
        let now = Instant::now();
        let mut map = self.0.lock().unwrap();
        let g = map
            .get_mut(view)
            .filter(|g| now < g.ends && g.token_hash == auth::hash(token))
            .ok_or(AppError::NotFound)?;
        g.running.retain(|(_, until)| now < *until);
        if g.running.len() >= MAX_RUNNING {
            return Err(AppError::TooManyRequests(
                "Too many downloads at once. Wait for one to finish.".into(),
            ));
        }
        let id = g.next;
        g.next += 1;
        g.running.push((id, now + MAX_DOWNLOAD));
        Ok(Running {
            grants: self.clone(),
            view: view.to_owned(),
            id,
            secret_id: g.secret_id,
            owner_id: g.owner_id,
        })
    }

    /// Whether someone may still be downloading this secret's files.
    pub fn busy(&self, secret_id: i64) -> bool {
        let now = Instant::now();
        let map = self.0.lock().unwrap();
        map.values()
            .any(|g| g.secret_id == secret_id && !g.over(now))
    }

    /// For a vault that was locked.
    pub fn end_owner(&self, owner_id: i64) {
        self.0.lock().unwrap().retain(|_, g| g.owner_id != owner_id);
    }

    /// For a secret that was destroyed.
    pub fn end_secret(&self, secret_id: i64) {
        let mut map = self.0.lock().unwrap();
        map.retain(|_, g| g.secret_id != secret_id);
    }

    /// Forgets those that are over.
    pub fn sweep(&self) {
        let now = Instant::now();
        self.0.lock().unwrap().retain(|_, g| !g.over(now));
    }

    /// As if every grant and download had begun `by` earlier.
    #[cfg(test)]
    pub fn age(&self, by: Duration) {
        for g in self.0.lock().unwrap().values_mut() {
            g.ends -= by;
            for (_, until) in &mut g.running {
                *until -= by;
            }
        }
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.0.lock().unwrap().len()
    }
}

/// A download under way, until this is dropped.
pub struct Running {
    grants: Arc<Grants>,
    view: String,
    id: u64,
    pub secret_id: i64,
    pub owner_id: i64,
}

impl Running {
    /// Whether it still has time, under a grant that still stands.
    pub fn in_time(&self) -> bool {
        let map = self.grants.0.lock().unwrap();
        map.get(&self.view).is_some_and(|g| {
            let mut mine = g.running.iter().filter(|(id, _)| *id == self.id);
            mine.any(|(_, until)| Instant::now() < *until)
        })
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Some(g) = self.grants.0.lock().unwrap().get_mut(&self.view) {
            g.running.retain(|(id, _)| *id != self.id);
        }
    }
}
