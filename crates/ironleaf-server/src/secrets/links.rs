//! `/api/link`: what someone with a link can do (docs/PLAN.md §6). The token
//! comes in the body, so it is never in a URL the server sees, and it is never
//! logged. Every kind of dead link gets the same 404.

use axum::extract::State;
use axum::middleware;
use axum::routing::post;
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use super::{open_field_bytes, read_text};
use crate::auth::{self, Visitor};
use crate::db::secrets::{self as rows, Linked};
use crate::error::{AppError, AppResult};
use crate::{AppState, throttle};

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
    /// The visitor shared it themselves.
    own: bool,
}

/// `POST /api/link/open`: what revealing it takes. Counts nothing, so previews
/// and reloads are harmless.
async fn open(
    State(st): State<AppState>,
    Visitor(visitor): Visitor,
    Json(body): Json<OpenBody>,
) -> AppResult<Json<Opened>> {
    let token = Zeroizing::new(body.token);
    let s = find(&st, &token).await?;
    let status = status(&st, &s, visitor).await?;
    let facts = matches!(status, Status::Ready | Status::Locked).then(|| Facts {
        expires_at: s.expires_at,
        password: s.password.is_some(),
        last_view: s.view_limit.is_some_and(|n| n - s.views <= 1),
        own: visitor == Some(s.owner_id),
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
    text: String,
    /// That was the last view.
    destroyed: bool,
}

/// `POST /api/link/reveal`: one view.
async fn reveal(
    State(st): State<AppState>,
    Visitor(visitor): Visitor,
    Json(body): Json<RevealBody>,
) -> AppResult<Json<Revealed>> {
    let token = Zeroizing::new(body.token);
    let password = body.password.map(Zeroizing::new);
    let s = find(&st, &token).await?;
    match status(&st, &s, visitor).await? {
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
        if !st.link_passwords.check(s.id, guess, &verifier).await? {
            tracing::info!(secret_id = s.id, "wrong password for a link");
            return Err(AppError::BadRequest("That password isn't right.".into()));
        }
    }

    let text = match read_text(&st, &key, s.id, &s.cek).await {
        Ok(text) => text,
        // Someone else took the last view, and its file, since it was looked up.
        Err(_) if rows::by_token(&st.db, &auth::hash(&token)).await?.is_none() => {
            return Err(AppError::NotFound);
        }
        Err(e) => return Err(e),
    };
    drop(key);
    let destroyed = count(&st, &s).await?;
    Ok(Json(Revealed {
        text: text.to_string(),
        destroyed,
    }))
}

/// Counts the view and, if it was the last, destroys the secret. Nothing may be
/// shown unless this succeeds.
///
/// Under the owner's transition lock: a lock or reset of their vault either came
/// first, and then this refuses without using a view, or waits until the view
/// is counted. It runs to its end even if the visitor goes away.
async fn count(st: &AppState, s: &Linked) -> AppResult<bool> {
    let (st, id, owner_id) = (st.clone(), s.id, s.owner_id);
    let task = tokio::spawn(async move {
        let _held = st.vaults.transition(owner_id).await;
        if st.vaults.get(owner_id).is_none() {
            return Err(AppError::OwnerLocked);
        }
        let counted = rows::count_view(&st.db, id)
            .await?
            .ok_or(AppError::NotFound)?;
        tracing::info!(secret_id = id, last = counted.last, "revealed a secret");
        if counted.last {
            st.blobs.remove(counted.files).await;
            st.link_passwords.attempts.clear(id);
        }
        Ok(counted.last)
    });
    task.await
        .unwrap_or_else(|e| Err(AppError::Internal(format!("counting a view: {e}"))))
}

pub fn routes(st: &AppState) -> Router<AppState> {
    Router::new()
        .route("/api/link/open", post(open))
        .route("/api/link/reveal", post(reveal))
        .route_layer(middleware::from_fn_with_state(st.clone(), throttle::links))
}
