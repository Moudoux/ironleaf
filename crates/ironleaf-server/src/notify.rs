//! Switchboard notifications (docs/PLAN.md §10). The client is from Ferrofluid.
//!
//! `IRONLEAF_SWITCHBOARD_URL` says where Switchboard is. Each user saves their own
//! source token, sealed with the server key: "someone is waiting" is sent while
//! their vault is locked.
//!
//! [`Notifier::tell`] is called once what happened is committed, and returns at
//! once. Everything else happens in a task of its own, so a Switchboard that is
//! slow or gone never holds up or fails what a notification is about.
//!
//! A notification never holds contents, file names, links, passwords or visitors.
//! It may hold a secret's label, if its owner wants that and while their vault is
//! open. The server's log gets neither the label nor the token.

#[cfg(test)]
pub mod fake;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::{Arc, Mutex, Weak};
use std::time::{Duration, Instant};

use axum::extract::State;
use axum::routing::{get, post};
use axum::{Json, Router};
use reqwest::StatusCode;
use serde::{Deserialize, Deserializer, Serialize};
use serde_json::{Value, json};
use sqlx::SqlitePool;
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

use crate::AppState;
use crate::auth::CurrentUser;
use crate::config::Config;
use crate::crypto::{self, MasterKey, UserKey, notify_token_aad, secret_aad};
use crate::db::notify::{self as rows, Change, Settings, Switches};
use crate::db::{self, now};
use crate::error::{AppError, AppResult};
use crate::vault::Vaults;

/// The most one attempt may take. Switchboard only stores a notification before it
/// answers.
pub const TIMEOUT: Duration = Duration::from_secs(10);
/// The waits before the second and third attempt.
const RETRIES: [Duration; 2] = [Duration::from_secs(2), Duration::from_secs(8)];
/// Notifications on their way at once. More are dropped: that many only pile up
/// while Switchboard doesn't answer.
const MAX_PENDING: usize = 128;
/// "Someone is waiting" and "wrong passwords" are sent this often per secret.
const QUIET_FOR: Duration = Duration::from_secs(3600);
/// And tried again this soon if one couldn't be sent.
const QUIET_AFTER_FAILURE: Duration = Duration::from_secs(300);
/// Secrets that such a notification is remembered for.
const MAX_QUIET: usize = 4096;
/// Labels in a notification about several secrets.
const MAX_LABELS: usize = 5;
/// Tokens have 67 characters.
const MAX_TOKEN: usize = 256;

/// What an owner can be told of, about their secrets by ID.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// Someone who may view it tried its link while the owner's vault was locked.
    Waiting(i64),
    Viewed {
        secret: i64,
        last: bool,
        /// After the last view, files stay a while longer.
        files: bool,
    },
    /// Several, since the last right one.
    WrongPasswords(i64),
    /// All that did at once.
    Expired(Vec<i64>),
    /// The vault was opened with the recovery code.
    Recovery,
}

impl Event {
    /// As what it is sent, if at all. Someone who doesn't want to hear of last views
    /// still hears of a view.
    fn wanted(self, s: &Switches) -> Option<Self> {
        let on = match self {
            Self::Waiting(_) => s.waiting,
            Self::Viewed { last: true, .. } if s.last_view => true,
            Self::Viewed { secret, .. } => {
                return s.viewed.then_some(Self::Viewed {
                    secret,
                    last: false,
                    files: false,
                });
            }
            Self::WrongPasswords(_) => s.wrong_passwords,
            Self::Expired(_) => s.expired,
            Self::Recovery => s.recovery,
        };
        on.then_some(self)
    }

    fn secrets(&self) -> &[i64] {
        match self {
            Self::Waiting(id) | Self::Viewed { secret: id, .. } | Self::WrongPasswords(id) => {
                std::slice::from_ref(id)
            }
            Self::Expired(ids) => ids,
            Self::Recovery => &[],
        }
    }

    /// What is sent only now and then, however often it happens.
    fn quiet_key(&self) -> Option<QuietKey> {
        match self {
            Self::Waiting(id) => Some(("waiting", *id)),
            Self::WrongPasswords(id) => Some(("wrong passwords", *id)),
            _ => None,
        }
    }
}

type QuietKey = (&'static str, i64);

/// The body of `POST /api/v1/notify`, which refuses fields it doesn't know. A repeat
/// has the same title and text, for Switchboard to recognise it by.
#[derive(Debug, Serialize)]
struct Message {
    title: String,
    body: String,
    priority: u8,
    tags: Vec<&'static str>,
    /// A page of the owner's. Never a link to share.
    url: String,
    data: Value,
}

fn message(event: &Event, labels: &[&str], public_url: &str) -> Message {
    let one = |label: &str| format!("“{label}”");
    let yours = labels
        .first()
        .map_or("one of your secrets".into(), |l| one(l));
    let capital = labels
        .first()
        .map_or("One of your secrets".into(), |l| one(l));
    let (name, title, body, priority) = match event {
        Event::Waiting(_) => (
            "waiting",
            format!("Someone is waiting for {yours}"),
            "They tried its link while your vault was locked. It works once you unlock Ironleaf."
                .into(),
            4,
        ),
        Event::Viewed { last: false, .. } => (
            "viewed",
            format!("{capital} was viewed"),
            "Its log in Ironleaf says who it was, as far as it can tell.".into(),
            3,
        ),
        Event::Viewed { files: false, .. } => (
            "last-view",
            format!("{capital} was viewed for the last time"),
            "That was its last view, so it's destroyed.".into(),
            3,
        ),
        Event::Viewed { .. } => (
            "last-view",
            format!("{capital} was viewed for the last time"),
            "Its link doesn't work any more. Its files are destroyed once that viewer has had time \
             to download them."
                .into(),
            3,
        ),
        Event::WrongPasswords(_) => (
            "wrong-passwords",
            format!("Wrong passwords for {yours}"),
            "Someone with its link keeps trying passwords. If you don't expect that, destroy the \
             secret."
                .into(),
            4,
        ),
        Event::Expired(ids) if ids.len() > 1 => {
            let mut lines: Vec<String> = labels.iter().take(MAX_LABELS).map(|l| one(l)).collect();
            if !lines.is_empty() && ids.len() > lines.len() {
                lines.push(format!("and {} more", ids.len() - lines.len()));
            }
            lines.push("Their time was up, so they're destroyed.".into());
            (
                "expired",
                format!("{} of your secrets expired", ids.len()),
                lines.join("\n"),
                2,
            )
        }
        Event::Expired(_) => (
            "expired",
            format!("{capital} expired"),
            "Its time was up, so it's destroyed.".into(),
            2,
        ),
        Event::Recovery => (
            "recovery",
            "Your vault was opened with the recovery code".into(),
            "If that wasn't you, make a new recovery code in Ironleaf's settings and sign out the \
             devices you don't know."
                .into(),
            4,
        ),
    };
    let url = match event {
        Event::Recovery => format!("{public_url}/settings"),
        _ => match event.secrets() {
            [id] => format!("{public_url}/secrets/{id}"),
            _ => format!("{public_url}/"),
        },
    };
    Message {
        title,
        body,
        priority,
        tags: vec![name],
        url,
        data: json!({ "event": name }),
    }
}

/// How the last notification went, for its owner.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct Outcome {
    at: i64,
    /// Why it wasn't sent.
    error: Option<String>,
}

struct Failure {
    /// For the owner, with what they can do.
    why: String,
    /// For the server's log: nothing that came from elsewhere.
    log: String,
    again: bool,
}

/// Labels, for as long as this key is the one in use.
struct Labels {
    key: Weak<UserKey>,
    labels: Vec<Zeroizing<String>>,
}

pub struct Notifier {
    db: SqlitePool,
    key: Arc<MasterKey>,
    vaults: Arc<Vaults>,
    http: reqwest::Client,
    /// Switchboard's address; `None`: no notifications.
    base: Option<String>,
    public_url: String,
    retries: Vec<Duration>,
    pending: Arc<Semaphore>,
    /// When each may be sent again. Only secrets, never visitors.
    quiet: Mutex<HashMap<QuietKey, Instant>>,
    /// By user, with the sealed token it was sent with: with another, or none, it
    /// says nothing any more.
    last: Mutex<HashMap<i64, (Vec<u8>, Outcome)>>,
}

impl Notifier {
    /// `http` must not follow redirects: the token is for the configured address only.
    pub fn new(
        db: SqlitePool,
        key: Arc<MasterKey>,
        vaults: Arc<Vaults>,
        http: reqwest::Client,
        cfg: &Config,
    ) -> Self {
        Self {
            db,
            key,
            vaults,
            http,
            base: cfg.switchboard_url.clone(),
            public_url: cfg.public_url.clone(),
            retries: RETRIES.to_vec(),
            pending: Arc::new(Semaphore::new(MAX_PENDING)),
            quiet: Mutex::default(),
            last: Mutex::default(),
        }
    }

    /// Tells `owner_id` of something, if they want that. Call it once what happened is
    /// committed. It only starts a task, so it can't wait or fail.
    pub fn tell(self: &Arc<Self>, owner_id: i64, event: Event) {
        if self.base.is_none() {
            return;
        }
        let Ok(permit) = self.pending.clone().try_acquire_owned() else {
            tracing::warn!(
                user_id = owner_id,
                "dropped a notification: too many are waiting"
            );
            return;
        };
        let me = self.clone();
        tokio::spawn(async move {
            if let Err(e) = me.send(owner_id, event).await {
                tracing::warn!(user_id = owner_id, error = ?e, "could not prepare a notification");
            }
            drop(permit);
        });
    }

    async fn send(&self, owner_id: i64, event: Event) -> AppResult<()> {
        let s = rows::settings(&self.db, owner_id).await?;
        let Some(sealed) = &s.token else {
            return Ok(());
        };
        let Some(event) = event.wanted(&s.switches) else {
            return Ok(());
        };
        let labels = match s.switches.label {
            true => self.labels(owner_id, event.secrets()).await?,
            false => None,
        };
        // Last, so that only what is really sent makes the next ones wait.
        let quiet = event.quiet_key();
        if quiet.is_some_and(|k| !self.claim(k)) {
            return Ok(());
        }
        // Again for each attempt: the vault may have been locked since the last.
        let compose = || {
            let labels = labels
                .as_ref()
                .filter(|l| self.vaults.still(owner_id, &l.key));
            let labels: Vec<&str> = labels
                .iter()
                .flat_map(|l| l.labels.iter().map(|l| l.as_str()))
                .collect();
            message(&event, &labels, &self.public_url)
        };
        let sent = self.deliver(owner_id, sealed, compose, &self.retries).await;
        if let (Err(_), Some(key)) = (sent, quiet) {
            let again = Instant::now() + QUIET_AFTER_FAILURE;
            self.quiet.lock().unwrap().insert(key, again);
        }
        Ok(())
    }

    /// Whether one may be sent now, which makes the next ones wait. Checked and set
    /// under one lock, so of several at once only one is sent.
    fn claim(&self, key: QuietKey) -> bool {
        let now = Instant::now();
        let mut quiet = self.quiet.lock().unwrap();
        quiet.retain(|_, until| *until > now);
        if quiet.contains_key(&key) || quiet.len() >= MAX_QUIET {
            return false;
        }
        quiet.insert(key, now + QUIET_FOR);
        true
    }

    /// `None` while the vault is locked.
    async fn labels(&self, owner_id: i64, secrets: &[i64]) -> AppResult<Option<Labels>> {
        let Some(key) = self.vaults.get(owner_id) else {
            return Ok(None);
        };
        let mut labels = Vec::new();
        for &id in secrets {
            if labels.len() == MAX_LABELS {
                break;
            }
            if let Some(sealed) = db::secrets::label(&self.db, owner_id, id).await? {
                let plain = crypto::open_with(key.dek(), &secret_aad(id, "label"), &sealed)?;
                labels.push(Zeroizing::new(one_line(&String::from_utf8_lossy(&plain))));
            }
        }
        let key = Arc::downgrade(&key);
        Ok(Some(Labels { key, labels }))
    }

    /// Sends one, trying again after each of `retries`, and remembers how it went.
    async fn deliver(
        &self,
        user_id: i64,
        sealed: &[u8],
        compose: impl Fn() -> Message,
        retries: &[Duration],
    ) -> Result<(), String> {
        let mut waits = retries.iter();
        let result = loop {
            let Err(f) = self.attempt(user_id, sealed, &compose()).await else {
                break Ok(());
            };
            match waits.next().filter(|_| f.again) {
                Some(wait) => tokio::time::sleep(*wait).await,
                None => break Err(f),
            }
        };
        if let Err(f) = &result {
            tracing::warn!(user_id, why = f.log, "a notification was not sent");
        }
        let result = result.map_err(|f| f.why);
        let outcome = Outcome {
            at: now(),
            error: result.clone().err(),
        };
        let mut last = self.last.lock().unwrap();
        last.insert(user_id, (sealed.to_vec(), outcome));
        result
    }

    async fn attempt(&self, user_id: i64, sealed: &[u8], m: &Message) -> Result<(), Failure> {
        let broken = |log: &str| Failure {
            why: "Your token can't be read. Please save it again.".into(),
            log: log.into(),
            again: false,
        };
        let base = self.base.as_ref().ok_or_else(|| broken("not set up"))?;
        let token = self
            .key
            .open(&notify_token_aad(user_id), sealed)
            .map_err(|_| broken("the token doesn't open"))?;
        let token = std::str::from_utf8(&token).map_err(|_| broken("a bad token"))?;
        let request = self
            .http
            .post(format!("{base}/api/v1/notify"))
            .bearer_auth(token)
            .json(m);
        match request.send().await {
            // What Switchboard says once it has stored one. Anything else that
            // sounds like success is some other server.
            Ok(r) if r.status() == StatusCode::ACCEPTED => Ok(()),
            Ok(r) => Err(refused(r, token).await),
            Err(e) => Err(unreachable(&e)),
        }
    }

    /// How the last one went with the token they have now, since the server started.
    fn last(&self, user_id: i64, s: &Settings) -> Option<Outcome> {
        let last = self.last.lock().unwrap();
        let (with, outcome) = last.get(&user_id)?;
        (Some(with) == s.token.as_ref()).then(|| outcome.clone())
    }

    /// As if the last of each kind had been sent `by` earlier.
    #[cfg(test)]
    pub fn age(&self, by: Duration) {
        for until in self.quiet.lock().unwrap().values_mut() {
            *until -= by;
        }
    }
}

async fn refused(mut r: reqwest::Response, token: &str) -> Failure {
    let status = r.status();
    let code = status.as_u16();
    let why = match code {
        401 => {
            "Switchboard doesn't know this token. Make a new one for your source there, and save \
                it here."
                .into()
        }
        400 => {
            let mut body = Vec::new();
            while body.len() < 4096
                && let Ok(Some(more)) = r.chunk().await
            {
                body.extend_from_slice(&more);
            }
            let said = serde_json::from_slice::<Value>(&body).unwrap_or_default();
            let said = said["error"].as_str().unwrap_or_default();
            // It has no reason to repeat the token, but then it would be shown.
            match one_line(said) {
                s if s.is_empty() || s.contains(token) => {
                    "Switchboard refused the notification.".into()
                }
                s => format!("Switchboard refused the notification: {s}"),
            }
        }
        _ => format!("Switchboard answered with HTTP {code}."),
    };
    Failure {
        why,
        log: format!("HTTP {code}"),
        again: status.is_server_error() || matches!(code, 408 | 425 | 429),
    }
}

fn unreachable(e: &reqwest::Error) -> Failure {
    let why = if e.is_timeout() {
        "it didn't answer in time"
    } else if e.is_connect() {
        "couldn't connect"
    } else {
        "the request failed"
    };
    Failure {
        why: format!("Can't reach Switchboard: {why}."),
        log: why.into(),
        again: true,
    }
}

/// At most 200 characters, on one line.
fn one_line(s: &str) -> String {
    let words: Vec<&str> = s.split_whitespace().collect();
    words.join(" ").chars().take(200).collect()
}

// --- Settings ----------------------------------------------------------------

/// The token itself is never sent back.
#[derive(Serialize)]
struct View {
    /// Where Switchboard is, which only the server's configuration can change. Null:
    /// there are no notifications.
    url: Option<String>,
    /// One is saved.
    token: bool,
    switches: Switches,
    last: Option<Outcome>,
}

async fn view(st: &AppState, uid: i64) -> AppResult<Json<View>> {
    let s = rows::settings(&st.db, uid).await?;
    Ok(Json(View {
        url: st.notify.base.clone(),
        token: s.token.is_some(),
        last: st.notify.last(uid, &s),
        switches: s.switches,
    }))
}

/// Tells `null` from a field that isn't there.
fn present<'de, D: Deserializer<'de>>(d: D) -> Result<Option<Option<String>>, D::Error> {
    Option::deserialize(d).map(Some)
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Patch {
    /// A new one, or null to forget it.
    #[serde(default, deserialize_with = "present")]
    token: Option<Option<String>>,
    #[serde(default)]
    switches: Change,
}

fn not_set_up() -> AppError {
    AppError::BadRequest("This server isn't connected to Switchboard.".into())
}

fn clean_token(token: &str) -> AppResult<&str> {
    let t = token.trim();
    if t.is_empty() || t.len() > MAX_TOKEN || !t.bytes().all(|b| b.is_ascii_graphic()) {
        return Err(AppError::BadRequest(
            "That doesn't look like a Switchboard token.".into(),
        ));
    }
    Ok(t)
}

/// `GET /api/settings/notifications`. Like the others here it needs no open vault,
/// nor any vault.
async fn get_settings(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
) -> AppResult<Json<View>> {
    view(&st, uid).await
}

/// `PATCH /api/settings/notifications`: changes only what is given.
async fn change_settings(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Json(body): Json<Patch>,
) -> AppResult<Json<View>> {
    let sealed = match body.token.map(|t| t.map(Zeroizing::new)) {
        Some(Some(_)) if st.notify.base.is_none() => return Err(not_set_up()),
        Some(Some(t)) => {
            let token = clean_token(&t)?.as_bytes();
            Some(Some(st.key.seal(&notify_token_aad(uid), token)?))
        }
        Some(None) => Some(None),
        None => None,
    };
    let token = sealed.as_ref().map(Option::as_deref);
    rows::change(&st.db, uid, token, &body.switches).await?;
    if token.is_some() {
        tracing::info!(user_id = uid, "changed a notification token");
    }
    view(&st, uid).await
}

/// `POST /api/settings/notifications/test`: sends one now, once, and waits for it.
async fn test(State(st): State<AppState>, CurrentUser(uid): CurrentUser) -> AppResult<Json<View>> {
    let n = &st.notify;
    if n.base.is_none() {
        return Err(not_set_up());
    }
    let s = rows::settings(&st.db, uid).await?;
    let Some(sealed) = &s.token else {
        return Err(AppError::BadRequest("Save a token first.".into()));
    };
    let Ok(_permit) = n.pending.try_acquire() else {
        return Err(AppError::TooManyRequests(
            "Too many notifications are waiting for Switchboard. Try again in a minute.".into(),
        ));
    };
    let compose = || Message {
        title: "Test from Ironleaf".into(),
        body: "Notifications from Ironleaf reach Switchboard.".into(),
        priority: 3,
        tags: vec!["test"],
        url: format!("{}/settings", n.public_url),
        data: json!({ "event": "test" }),
    };
    n.deliver(uid, sealed, compose, &[])
        .await
        .map_err(AppError::Upstream)?;
    view(&st, uid).await
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route(
            "/api/settings/notifications",
            get(get_settings).patch(change_settings),
        )
        .route("/api/settings/notifications/test", post(test))
}
