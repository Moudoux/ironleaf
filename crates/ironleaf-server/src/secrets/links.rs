//! `/api/link`: what someone with a link can do (docs/PLAN.md §6). The token
//! comes in the body, so it is never in a URL the server sees, and it is never
//! logged. Every kind of dead link gets the same 404.

use axum::extract::{Path, State};
use axum::http::{HeaderMap, HeaderValue, header};
use axum::middleware;
use axum::response::{IntoResponse, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::audit::{Kind, Who};
use super::grants::{GRANT, NewGrant};
use super::{FileInfo, Guess, files, list_files, open_cek, open_field_bytes, read_text};
use crate::AppState;
use crate::auth;
use crate::crypto::secret_aad;
use crate::db::secrets::{self as rows, Linked};
use crate::error::{AppError, AppResult};
use crate::notify::Event;
use crate::throttle::{self, FREE_ATTEMPTS};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
enum Status {
    /// It can be revealed, with the password if it has one.
    Ready,
    SignIn,
    /// Signed in, but not one of the chosen people.
    Refused,
    /// Its owner's vault is locked.
    Locked,
}

async fn find(st: &AppState, token: &str) -> AppResult<Linked> {
    rows::by_token(&st.db, &auth::hash(token))
        .await?
        .ok_or(AppError::NotFound)
}

/// Records noise, and tells the owner if it's someone else whom their locked vault
/// keeps waiting.
async fn note(st: &AppState, s: &Linked, kind: Kind, who: &Who) -> AppResult<()> {
    let waiting = kind == Kind::Locked && !is_owner(s, who);
    let recorded = st.audit.note(&st.db, s.owner_id, s.id, kind, who).await?;
    // Not if the secret ended meanwhile.
    if recorded && waiting {
        st.notify.tell(s.owner_id, Event::Waiting(s.id));
    }
    Ok(())
}

/// Owners aren't told of what they do themselves.
fn is_owner(s: &Linked, who: &Who) -> bool {
    who.user_id() == Some(s.owner_id)
}

/// Who may view, and then whether anything can be opened at all.
async fn status(st: &AppState, s: &Linked, visitor: Option<i64>) -> AppResult<Status> {
    let allowed = match (s.access.as_str(), visitor) {
        ("link", _) => true,
        (_, None) => return Ok(Status::SignIn),
        ("users", Some(_)) => true,
        (_, Some(uid)) => uid == s.owner_id || rows::is_viewer(&st.db, s.id, uid).await?,
    };
    Ok(if !allowed {
        Status::Refused
    } else if st.vaults.get(s.owner_id).is_none() {
        Status::Locked
    } else {
        Status::Ready
    })
}

#[derive(Deserialize)]
struct OpenBody {
    token: String,
}

#[derive(Serialize)]
struct Opened {
    status: Status,
    /// The rest is only for those who may view it.
    #[serde(skip_serializing_if = "Option::is_none")]
    facts: Option<Facts>,
}

#[derive(Serialize)]
struct Facts {
    expires_at: i64,
    password: bool,
    /// Revealing it destroys it.
    last_view: bool,
    files: usize,
    /// Of its text and files together, in bytes.
    size: i64,
    /// The visitor shared it themselves.
    own: bool,
}

/// `POST /api/link/open`: what revealing it takes. Counts nothing, so previews
/// and reloads are harmless, but the owner can see that the link was opened.
async fn open(
    State(st): State<AppState>,
    who: Who,
    Json(body): Json<OpenBody>,
) -> AppResult<Json<Opened>> {
    let token = Zeroizing::new(body.token);
    let s = find(&st, &token).await?;
    let status = status(&st, &s, who.user_id()).await?;
    let kind = match status {
        Status::Ready | Status::SignIn => Kind::Opened,
        Status::Refused => Kind::Refused,
        Status::Locked => Kind::Locked,
    };
    note(&st, &s, kind, &who).await?;
    let files = rows::files(&st.db, s.id).await?.len();
    let facts = matches!(status, Status::Ready | Status::Locked).then(|| Facts {
        expires_at: s.expires_at,
        password: s.password.is_some(),
        last_view: s.view_limit.is_some_and(|n| n - s.views <= 1),
        files,
        size: s.size,
        own: is_owner(&s, &who),
    });
    Ok(Json(Opened { status, facts }))
}

#[derive(Deserialize)]
struct RevealBody {
    token: String,
    password: Option<String>,
}

#[derive(Serialize)]
struct Revealed {
    /// None if it only has files.
    text: Option<String>,
    files: Vec<FileInfo>,
    /// That was the last view.
    last_view: bool,
    /// Where its files are, if it has any: `/api/link/views/{view}/files/{n}`.
    #[serde(skip_serializing_if = "Option::is_none")]
    view: Option<String>,
    /// For how many seconds downloads can be started.
    #[serde(skip_serializing_if = "Option::is_none")]
    download_for: Option<u64>,
}

const GRANT_COOKIE: &str = "ironleaf_view";

fn grant_cookie_name(st: &AppState) -> String {
    // Not `__Host-`, which would send it to every path.
    let prefix = if st.cfg.https() { "__Secure-" } else { "" };
    format!("{prefix}{GRANT_COOKIE}")
}

/// Sent back only for this view's own files.
fn grant_cookie(st: &AppState, g: &NewGrant) -> HeaderValue {
    let name = grant_cookie_name(st);
    let secure = if st.cfg.https() { "; Secure" } else { "" };
    let (view, token, max_age) = (&g.view, &g.token, GRANT.as_secs());
    HeaderValue::from_str(&format!(
        "{name}={token}; Path=/api/link/views/{view}; HttpOnly; SameSite=Strict; \
         Max-Age={max_age}{secure}"
    ))
    .expect("cookie values are base64url")
}

/// `POST /api/link/reveal`: one view, and a grant to download its files.
async fn reveal(
    State(st): State<AppState>,
    who: Who,
    Json(body): Json<RevealBody>,
) -> AppResult<Response> {
    let token = Zeroizing::new(body.token);
    let password = body.password.map(Zeroizing::new);
    let s = find(&st, &token).await?;
    let shown = show(&st, &s, &token, password, &who).await;
    let kind = match &shown {
        Err(AppError::Unauthorized) => Kind::Opened,
        Err(AppError::Forbidden) => Kind::Refused,
        // Whenever it was locked: before this, or on the way.
        Err(AppError::OwnerLocked) => Kind::Locked,
        _ => return shown,
    };
    note(&st, &s, kind, &who).await?;
    shown
}

async fn show(
    st: &AppState,
    s: &Linked,
    token: &str,
    password: Option<Zeroizing<String>>,
    who: &Who,
) -> AppResult<Response> {
    match status(st, s, who.user_id()).await? {
        Status::Ready => {}
        Status::SignIn => return Err(AppError::Unauthorized),
        Status::Refused => return Err(AppError::Forbidden),
        Status::Locked => return Err(AppError::OwnerLocked),
    }
    let key = st.vaults.get(s.owner_id).ok_or(AppError::OwnerLocked)?;

    if let Some(sealed) = &s.password {
        let verifier = open_field_bytes(&key, s.id, "password", sealed)?;
        let guess = password
            .filter(|p| !p.is_empty() && p.len() <= 1024)
            .ok_or_else(|| AppError::BadRequest("Type the password.".into()))?;
        if let Guess::Wrong(n) = st.link_passwords.check(s.id, guess, &verifier).await? {
            tracing::info!(secret_id = s.id, "wrong password for a link");
            let recorded = st
                .audit
                .note(&st.db, s.owner_id, s.id, Kind::WrongPassword, who)
                .await?;
            // From where on they are spaced out.
            if recorded && n >= FREE_ATTEMPTS && !is_owner(s, who) {
                st.notify.tell(s.owner_id, Event::WrongPasswords(s.id));
            }
            return Err(AppError::BadRequest("That password isn't right.".into()));
        }
    }

    let read = async {
        let cek = open_cek(&key, &secret_aad(s.id, "cek"), &s.cek)?;
        let text = read_text(st, &cek, s.id).await?;
        for f in rows::files(&st.db, s.id).await? {
            files::check_whole(st, &f).await?;
        }
        let files = list_files(st, &cek, s.id).await?;
        // It had something when it was published.
        if text.is_none() && files.is_empty() {
            return Err(AppError::NotFound);
        }
        Ok((text, files))
    };
    let (text, files) = match read.await {
        Ok(read) => read,
        // Someone else took the last view, and its blobs, since it was looked up.
        Err(_) if rows::by_token(&st.db, &auth::hash(token)).await?.is_none() => {
            return Err(AppError::NotFound);
        }
        Err(e) => return Err(e),
    };
    drop(key);
    let (last_view, grant) = count(st, s, !files.is_empty(), who).await?;
    let mut headers = HeaderMap::new();
    if let Some(g) = &grant {
        headers.insert(header::SET_COOKIE, grant_cookie(st, g));
    }
    let body = Revealed {
        text: text.map(|t| t.to_string()),
        files,
        last_view,
        download_for: grant.as_ref().map(|_| GRANT.as_secs()),
        view: grant.map(|g| g.view),
    };
    Ok((headers, Json(body)).into_response())
}

/// Counts the view and, if it was the last, destroys the secret, or leaves that
/// to the sweeper if it has files: they stay until the grant made here is over.
/// Nothing may be shown unless this succeeds.
///
/// Under the owner's transition lock: a lock or reset of their vault either came
/// first, and then this refuses without using a view, or waits until the view
/// is counted. It runs to its end even if the visitor goes away.
async fn count(
    st: &AppState,
    s: &Linked,
    has_files: bool,
    who: &Who,
) -> AppResult<(bool, Option<NewGrant>)> {
    let (st, id, owner_id, who) = (st.clone(), s.id, s.owner_id, who.clone());
    let own = is_owner(s, &who);
    let task = tokio::spawn(async move {
        let _held = st.vaults.transition(owner_id).await;
        if st.vaults.get(owner_id).is_none() {
            return Err(AppError::OwnerLocked);
        }
        // Before the view is counted, or the sweeper could come in between and
        // find a secret on its last view that nobody is downloading.
        let grant = has_files.then(|| st.grants.add(id, owner_id)).transpose()?;
        let counted = match rows::count_view(&st.db, id, &st.audit, &who).await {
            Ok(Some(counted)) => counted,
            not => {
                if let Some(g) = &grant {
                    st.grants.cancel(&g.view);
                }
                not?;
                return Err(AppError::NotFound);
            }
        };
        tracing::info!(secret_id = id, last = counted.last, "revealed a secret");
        if !own {
            let viewed = Event::Viewed {
                secret: id,
                last: counted.last,
                files: has_files,
            };
            st.notify.tell(owner_id, viewed);
        }
        if counted.last {
            st.blobs.remove(counted.gone).await;
            st.link_passwords.forget(id);
        }
        Ok((counted.last, grant))
    });
    task.await
        .unwrap_or_else(|e| Err(AppError::Internal(format!("counting a view: {e}"))))
}

/// `GET /api/link/views/{view}/files/{n}`: one of a view's files, for whoever
/// made that view. A plain link in the page, so the browser saves it as it comes.
async fn download(
    State(st): State<AppState>,
    who: Who,
    Path((view, n)): Path<(String, i64)>,
    headers: HeaderMap,
) -> AppResult<Response> {
    let token = auth::cookie_value(&headers, &grant_cookie_name(&st)).ok_or(AppError::NotFound)?;
    let running = st.grants.begin(&view, token)?;
    let (owner_id, id) = (running.owner_id, running.secret_id);
    files::send(&st, owner_id, id, n, Some(running), &who).await
}

pub fn routes(st: &AppState) -> Router<AppState> {
    Router::new()
        .route("/api/link/open", post(open))
        .route("/api/link/reveal", post(reveal))
        .route("/api/link/views/{view}/files/{n}", get(download))
        .route_layer(middleware::from_fn_with_state(st.clone(), throttle::links))
}
