//! `/api/secrets`: an owner's secrets. Every query names the owner, so another
//! user's secret is a plain 404. `/api/people`: who can be chosen as a viewer.
//!
//! Request bodies here hold secrets and are never logged.

use axum::body::Body;
use std::net::IpAddr;

use axum::extract::{DefaultBodyLimit, Path, Query, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{get, post, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use super::audit::{Details as Event, Kind, MAX_EVENTS, Who};
use super::files::{self, Meta};
use super::{Draft, FileInfo, NewFile, list_files, open_cek, open_field, read_text};
use crate::AppState;
use crate::auth::{self, CurrentUser};
use crate::config::MB;
use crate::crypto::{self, UserKey, secret_aad};
use crate::db::events;
use crate::db::secrets::{self as rows, Owned, Person, Published, Tightened};
use crate::error::{AppError, AppResult};
use crate::vault;

const MAX_TEXT: usize = 1024 * 1024;
/// JSON escapes can take six bytes for one of text.
const MAX_BODY: usize = 7 * MAX_TEXT;
const MAX_LABEL_CHARS: usize = 100;
const MIN_PASSWORD_CHARS: usize = 8;
const MAX_PASSWORD_BYTES: usize = 1024;
const MIN_LIFETIME: i64 = 5 * 60;
const MAX_LIFETIME: i64 = 30 * 24 * 3600;
const MAX_VIEWS: i64 = 1000;
const MAX_VIEWERS: usize = 100;
const MAX_FILES: usize = 20;
const MAX_NAME_BYTES: usize = 255;
const MAX_TYPE_BYTES: usize = 127;

#[derive(Deserialize)]
struct CreateBody {
    #[serde(default)]
    text: String,
    /// Uploaded after this, each to its place in the list.
    #[serde(default)]
    files: Vec<FileBody>,
    label: Option<String>,
    /// Seconds from publishing.
    lifetime: i64,
    /// `link` (anyone who has it), `users` (anyone signed in) or `chosen`.
    access: String,
    #[serde(default)]
    viewers: Vec<i64>,
    password: Option<String>,
    view_limit: Option<i64>,
}

#[derive(Deserialize)]
struct FileBody {
    name: String,
    #[serde(rename = "type", default)]
    kind: String,
    size: u64,
}

fn bad<T>(message: impl Into<String>) -> AppResult<T> {
    Err(AppError::BadRequest(message.into()))
}

fn check(uid: i64, b: CreateBody, max_size: u64) -> AppResult<Draft> {
    // First, so that each is wiped however this ends.
    let text = Zeroizing::new(b.text);
    let password = b.password.map(Zeroizing::new);
    let label = b.label.map(Zeroizing::new);

    let text = (!text.trim().is_empty()).then_some(text);
    if text.is_none() && b.files.is_empty() {
        return bad("Write something to share, or add a file.");
    }
    let text_len = text.as_ref().map_or(0, |t| t.len());
    if text_len > MAX_TEXT {
        return bad("That text is too long: the most is 1 MB.");
    }
    if b.files.len() > MAX_FILES {
        return bad(format!("Add at most {MAX_FILES} files."));
    }
    let sizes = b.files.iter().map(|f| f.size);
    let size = sizes.fold(text_len as u64, u64::saturating_add);
    if size > max_size {
        let most = max_size / MB;
        return bad(format!("That's too much: the most is {most} MB in all."));
    }
    let mut files = Vec::with_capacity(b.files.len());
    for f in b.files {
        let name = files::clean_name(&f.name);
        if name.len() > MAX_NAME_BYTES {
            return bad("One of the files has too long a name.");
        }
        // Only for show, so anything odd is left out rather than refused.
        let fine = f.kind.len() <= MAX_TYPE_BYTES && f.kind.bytes().all(|b| b.is_ascii_graphic());
        let kind = if fine { f.kind } else { String::new() };
        files.push(NewFile {
            meta: Meta { name, kind },
            size: f.size,
        });
    }
    if let Some(p) = &password {
        if p.chars().count() < MIN_PASSWORD_CHARS {
            return bad(format!(
                "Use at least {MIN_PASSWORD_CHARS} characters for the password."
            ));
        }
        if p.len() > MAX_PASSWORD_BYTES {
            return bad("That password is too long.");
        }
    }
    let label = label
        .map(|l| {
            let mut clean = Zeroizing::new(String::with_capacity(l.len()));
            clean.extend(l.trim().chars().filter(|c| !c.is_control()));
            clean
        })
        .filter(|l| !l.is_empty());
    if label
        .as_ref()
        .is_some_and(|l| l.chars().count() > MAX_LABEL_CHARS)
    {
        return bad(format!(
            "That label is too long: the most is {MAX_LABEL_CHARS} characters."
        ));
    }
    if !(MIN_LIFETIME..=MAX_LIFETIME).contains(&b.lifetime) {
        return bad("Choose a lifetime from 5 minutes to 30 days.");
    }
    if b.view_limit.is_some_and(|n| !(1..=MAX_VIEWS).contains(&n)) {
        return bad(format!("Choose a view limit from 1 to {MAX_VIEWS}."));
    }
    let mut viewers = b.viewers;
    viewers.retain(|id| *id != uid);
    viewers.sort_unstable();
    viewers.dedup();
    let access = match b.access.as_str() {
        "link" => "link",
        "users" => "users",
        "chosen" if viewers.is_empty() => return bad("Choose at least one person."),
        "chosen" if viewers.len() > MAX_VIEWERS => {
            return bad(format!("Choose at most {MAX_VIEWERS} people."));
        }
        "chosen" => "chosen",
        _ => return bad("Choose who can view it."),
    };
    if access != "chosen" {
        viewers.clear();
    }
    Ok(Draft {
        text,
        files,
        label,
        password,
        access,
        viewers,
        view_limit: b.view_limit,
        lifetime: b.lifetime,
    })
}

/// `POST /api/secrets`: a draft, which has no link until it is published.
async fn create(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Json(body): Json<CreateBody>,
) -> AppResult<Json<Value>> {
    let id = super::create(&st, uid, check(uid, body, st.cfg.max_secret)?).await?;
    Ok(Json(json!({ "id": id })))
}

/// `PUT /api/secrets/{id}/files/{n}`: the draft's file number `n`, as the raw
/// body.
async fn upload(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Path((id, n)): Path<(i64, i64)>,
    body: Body,
) -> AppResult<StatusCode> {
    files::store(&st, uid, id, n, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/secrets/{id}/files/{n}`: the owner's own copy of a file, which isn't
/// a view.
async fn download(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    who: Who,
    Path((id, n)): Path<(i64, i64)>,
) -> AppResult<Response> {
    vault::require(&st, uid).await?;
    let s = rows::owned(&st.db, uid, id).await?;
    s.and_then(|s| s.cek).ok_or(AppError::NotFound)?;
    files::send(&st, uid, id, n, None, &who).await
}

/// `GET /api/limits`: for the web app to say what fits before anything is sent.
async fn limits(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
) -> AppResult<Json<Value>> {
    let used = rows::stored(&st.db, uid).await? as u64;
    Ok(Json(json!({
        "text": MAX_TEXT,
        "files": MAX_FILES,
        "secret": st.cfg.max_secret,
        "left": st.cfg.max_user.saturating_sub(used),
    })))
}

/// `POST /api/secrets/{id}/publish`: starts its lifetime and returns the link.
async fn publish(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    who: Who,
    Path(id): Path<i64>,
) -> AppResult<Json<Value>> {
    let _held = st.vaults.transition(uid).await;
    let key = vault::require(&st, uid).await?;
    let token = Zeroizing::new(auth::random_token()?);
    let sealed = crypto::seal_with(key.dek(), &secret_aad(id, "token"), token.as_bytes())?;
    let log = (&*st.audit, &who);
    match rows::publish(&st.db, uid, id, &auth::hash(&token), &sealed, log).await? {
        Published::Yes => {}
        Published::Incomplete => {
            return Err(AppError::Conflict(
                "Not everything in it has been saved. Please create it again.".into(),
            ));
        }
        Published::NotFound => return Err(AppError::NotFound),
    }
    tracing::info!(user_id = uid, secret_id = id, "published a secret");
    Ok(Json(json!({ "link": link(&st, &token) })))
}

/// The token goes after `#`, which browsers never send.
fn link(st: &AppState, token: &str) -> String {
    format!("{}/s#{token}", st.cfg.public_url)
}

#[derive(Serialize)]
struct Info {
    id: i64,
    /// `live` or `destroyed`; `closing` while its last view's downloads finish.
    state: String,
    label: Option<String>,
    access: String,
    has_password: bool,
    views: i64,
    view_limit: Option<i64>,
    /// Of its text and files together.
    size: i64,
    /// How many, while they're there.
    files: i64,
    published_at: i64,
    expires_at: i64,
    destroyed_at: Option<i64>,
    reason: Option<String>,
}

fn info(key: &UserKey, s: Owned) -> AppResult<Info> {
    let label = match &s.label {
        Some(l) => Some(open_field(key, s.id, "label", l)?.to_string()),
        None => None,
    };
    Ok(Info {
        id: s.id,
        state: s.state,
        label,
        access: s.access,
        has_password: s.has_password,
        views: s.views,
        view_limit: s.view_limit,
        size: s.size,
        files: s.files,
        published_at: s.published_at,
        expires_at: s.expires_at,
        destroyed_at: s.destroyed_at,
        reason: s.reason,
    })
}

/// `GET /api/secrets`: newest first, with those destroyed in the last 90 days.
async fn list(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
) -> AppResult<Json<Vec<Info>>> {
    let key = vault::require(&st, uid).await?;
    let all = rows::list(&st.db, uid).await?;
    let all: AppResult<Vec<Info>> = all.into_iter().map(|s| info(&key, s)).collect();
    Ok(Json(all?))
}

#[derive(Serialize)]
struct Details {
    #[serde(flatten)]
    info: Info,
    /// Only while it's live.
    link: Option<String>,
    /// Only while it's live, as its names are erased with it.
    contents: Vec<FileInfo>,
    viewers: Vec<Person>,
}

async fn details_of(st: &AppState, uid: i64, id: i64) -> AppResult<Json<Details>> {
    let key = vault::require(st, uid).await?;
    let s = rows::owned(&st.db, uid, id)
        .await?
        .ok_or(AppError::NotFound)?;
    let link = match &s.token {
        Some(t) => Some(link(st, &open_field(&key, id, "token", t)?)),
        None => None,
    };
    let contents = match &s.cek {
        Some(cek) => list_files(st, &*open_cek(&key, id, cek)?, id).await?,
        None => Vec::new(),
    };
    Ok(Json(Details {
        info: info(&key, s)?,
        link,
        contents,
        viewers: rows::viewers(&st.db, id).await?,
    }))
}

/// `GET /api/secrets/{id}`
async fn details(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Path(id): Path<i64>,
) -> AppResult<Json<Details>> {
    details_of(&st, uid, id).await
}

#[derive(Deserialize)]
struct TightenBody {
    /// Unix seconds, sooner than now set.
    expires_at: Option<i64>,
    view_limit: Option<i64>,
}

/// `PATCH /api/secrets/{id}`: a shorter life or a lower view limit, never more.
async fn tighten(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    who: Who,
    Path(id): Path<i64>,
    Json(b): Json<TightenBody>,
) -> AppResult<Json<Details>> {
    if b.view_limit.is_some_and(|n| !(1..=MAX_VIEWS).contains(&n)) {
        return bad(format!("Choose a view limit from 1 to {MAX_VIEWS}."));
    }
    // Before anything changes, as the answer needs the key.
    vault::require(&st, uid).await?;
    let log = (&*st.audit, &who);
    match rows::tighten(&st.db, uid, id, b.expires_at, b.view_limit, log).await? {
        Tightened::Yes => {}
        Tightened::NotFound => return Err(AppError::NotFound),
        Tightened::BadExpiry => return bad("Choose a time sooner than it expires now."),
        Tightened::LimitNotLower => return bad("The view limit can only be lowered."),
        Tightened::LimitUsed => {
            return bad("It has been viewed that often already. Revoke it to end it now.");
        }
    }
    tracing::info!(user_id = uid, secret_id = id, "tightened a secret");
    details_of(&st, uid, id).await
}

/// `DELETE /api/secrets/{id}`: destroys it now. Works while the vault is locked,
/// as it takes no key.
async fn revoke(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    who: Who,
    Path(id): Path<i64>,
) -> AppResult<StatusCode> {
    let files = rows::revoke(&st.db, uid, id, &st.audit, &who)
        .await?
        .ok_or(AppError::NotFound)?;
    st.blobs.remove(files).await;
    st.link_passwords.attempts.clear(id);
    st.grants.end_secret(id);
    tracing::info!(user_id = uid, secret_id = id, "revoked a secret");
    Ok(StatusCode::NO_CONTENT)
}

/// `POST /api/secrets/{id}/open`: the owner's own look at its text, which isn't a
/// view.
async fn open(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    who: Who,
    Path(id): Path<i64>,
) -> AppResult<Json<Value>> {
    let key = vault::require(&st, uid).await?;
    let s = rows::owned(&st.db, uid, id)
        .await?
        .ok_or(AppError::NotFound)?;
    let cek = s.cek.ok_or(AppError::NotFound)?;
    let text = read_text(&st, &*open_cek(&key, id, &cek)?, id).await?;
    // It may have been locked while this was reading.
    vault::require(&st, uid).await?;
    let kind = Kind::OwnerOpened { file: None };
    if !st.audit.note(&st.db, uid, id, kind, &who).await? {
        return Err(AppError::NotFound);
    }
    Ok(Json(json!({ "text": text.as_ref().map(|t| t.as_str()) })))
}

#[derive(Deserialize)]
struct LogQuery {
    /// Only events before this one.
    before: Option<i64>,
}

#[derive(Serialize)]
struct Log {
    /// Newest first.
    events: Vec<LogEntry>,
    /// There are older ones.
    more: bool,
    /// The most a log holds before the oldest noise is dropped.
    most: i64,
}

#[derive(Serialize)]
struct LogEntry {
    id: i64,
    at: i64,
    #[serde(flatten)]
    kind: Kind,
    count: u32,
    last: i64,
    /// None for what nobody did.
    who: Option<LogWho>,
}

#[derive(Serialize)]
struct LogWho {
    /// The owner themselves.
    you: bool,
    person: Option<Person>,
    /// An IP address, or "Tailnet" for the one its devices share.
    address: Option<String>,
    device: Option<String>,
}

const LOG_PAGE: usize = 50;

/// `GET /api/secrets/{id}/log`: what happened to it, also after it was destroyed.
async fn log(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Path(id): Path<i64>,
    Query(q): Query<LogQuery>,
) -> AppResult<Json<Log>> {
    let key = vault::require(&st, uid).await?;
    rows::owned(&st.db, uid, id)
        .await?
        .ok_or(AppError::NotFound)?;
    // One more than is shown, to know whether there are more.
    let mut found = events::page(&st.db, id, q.before, LOG_PAGE as i64 + 1).await?;
    let more = found.len() > LOG_PAGE;
    found.truncate(LOG_PAGE);
    let address = |ip: IpAddr| match st.cfg.tailnet_address {
        Some(tailnet) if tailnet == ip => "Tailnet".to_owned(),
        _ => ip.to_string(),
    };
    let entry = |e: events::EventRow| {
        let Event {
            kind,
            who,
            count,
            last,
        } = st.audit.read(&key, &e);
        LogEntry {
            id: e.id,
            at: e.at,
            kind,
            count,
            last,
            who: who.map(|w| LogWho {
                you: w.user_id() == Some(uid),
                address: w.address.map(address),
                person: w.person,
                device: w.device,
            }),
        }
    };
    Ok(Json(Log {
        events: found.into_iter().map(entry).collect(),
        more,
        most: MAX_EVENTS,
    }))
}

/// `GET /api/people`: everyone else who has signed in here, with their email, so
/// that two people with one name can be told apart.
async fn people(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
) -> AppResult<Json<Vec<Person>>> {
    Ok(Json(rows::people(&st.db, uid).await?))
}

pub fn routes() -> Router<AppState> {
    let body_limit = DefaultBodyLimit::max(MAX_BODY);
    Router::new()
        .route("/api/secrets", get(list).post(create).layer(body_limit))
        .route(
            "/api/secrets/{id}",
            get(details).patch(tighten).delete(revoke),
        )
        .route("/api/secrets/{id}/publish", post(publish))
        .route("/api/secrets/{id}/open", post(open))
        .route("/api/secrets/{id}/log", get(log))
        .route("/api/secrets/{id}/files/{n}", put(upload).get(download))
        .route("/api/limits", get(limits))
        .route("/api/people", get(people))
}
