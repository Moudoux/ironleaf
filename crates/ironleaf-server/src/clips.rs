//! `/api/clips`: the clipboard, for moving texts and files between one's own
//! devices (docs/PLAN.md §17). Only their owner can get at them: there is no
//! link, and every query names the owner, so another user's is a plain 404.
//!
//! Request bodies here are private and never logged.

#[cfg(test)]
mod tests;

use axum::body::Body;
use axum::extract::{DefaultBodyLimit, Path, State};
use axum::http::StatusCode;
use axum::response::Response;
use axum::routing::{delete, get, put};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use zeroize::Zeroizing;

use crate::AppState;
use crate::auth::{self, CurrentUser};
use crate::config::MB;
use crate::crypto::{self, blob_key, clip_aad};
use crate::db::clips::{self as rows, NewClip};
use crate::error::{AppError, AppResult};
use crate::secrets::files::{self, FileBody, Item, Meta};
use crate::secrets::{self, MAX_BODY, MAX_TEXT, open_cek};
use crate::vault;

/// Per user, with those on their way.
const MAX_CLIPS: i64 = 200;
const MIN_LIFETIME: i64 = 5 * 60;
const MAX_LIFETIME: i64 = 7 * 24 * 3600;

/// A text, or a file to upload after this.
#[derive(Deserialize)]
struct AddBody {
    text: Option<String>,
    file: Option<FileBody>,
    /// Seconds from when all of it is there.
    lifetime: i64,
}

enum New {
    Text(Zeroizing<String>),
    File(Meta, u64),
}

fn bad<T>(message: impl Into<String>) -> AppResult<T> {
    Err(AppError::BadRequest(message.into()))
}

fn check(b: AddBody, max_size: u64) -> AppResult<New> {
    // First, so that it's wiped however this ends.
    let text = b.text.map(Zeroizing::new);
    if !(MIN_LIFETIME..=MAX_LIFETIME).contains(&b.lifetime) {
        return bad("Choose a lifetime from 5 minutes to 7 days.");
    }
    let (new, size) = match (text, b.file) {
        (Some(t), None) if t.trim().is_empty() => return bad("There's nothing in that text."),
        (Some(t), None) if t.len() > MAX_TEXT => {
            return bad("That text is too long: the most is 1 MB.");
        }
        (Some(t), None) => {
            let size = t.len() as u64;
            (New::Text(t), size)
        }
        (None, Some(f)) => {
            let size = f.size;
            (New::File(f.meta()?, size), size)
        }
        _ => return bad("Add a text or a file."),
    };
    if size > max_size {
        return bad(format!(
            "That's too much: the most is {} MB.",
            max_size / MB
        ));
    }
    Ok(new)
}

/// `POST /api/clips`: a text is there at once, a file once it's uploaded.
async fn add(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Json(body): Json<AddBody>,
) -> AppResult<Json<Value>> {
    let lifetime = body.lifetime;
    let new = check(body, st.cfg.max_secret)?;

    // A vault reset can't come between reading the key and storing what it
    // sealed, which would outlive its vault.
    let _held = st.vaults.transition(uid).await;
    let key = vault::require(&st, uid).await?;
    let cek = crypto::random_secret::<32>()?;
    let file = auth::random_token()?;
    let (kind, size) = match &new {
        New::Text(t) => ("text", t.len() as u64),
        New::File(_, size) => ("file", *size),
    };

    let mut tx = st.db.begin_with("BEGIN IMMEDIATE").await?;
    if rows::count(&mut tx, uid).await? >= MAX_CLIPS {
        return bad(format!(
            "Your clipboard has {MAX_CLIPS} entries, the most allowed. Delete some first."
        ));
    }
    secrets::check_room(&st, &mut tx, uid, size).await?;
    let clip = NewClip {
        owner_id: uid,
        kind,
        file: &file,
        size: size as i64,
        lifetime,
    };
    let id = rows::insert(&mut tx, &clip).await?;
    let sealed_cek = crypto::seal_with(key.dek(), &clip_aad(id, "cek"), cek.as_ref())?;
    let meta = match &new {
        New::Text(_) => None,
        New::File(meta, _) => Some(files::seal_meta(&cek, id, &clip_aad(id, "meta"), meta)?),
    };
    rows::fill(&mut tx, id, &sealed_cek, meta.as_deref()).await?;
    tx.commit().await?;

    // After the row that names it, so the sweeper never takes it for a
    // leftover. If this fails, the row is never shown and is swept up.
    if let New::Text(text) = new {
        let sealed = crypto::seal_blob(
            &blob_key(cek.as_ref(), id),
            clip_aad(id, "contents"),
            text.as_bytes(),
        )?;
        st.blobs.write(&file, sealed).await?;
        rows::mark_stored(&st.db, id).await?;
    }
    Ok(Json(json!({ "id": id })))
}

/// `PUT /api/clips/{id}/file`: the file itself, as the raw body.
async fn upload(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Path(id): Path<i64>,
    body: Body,
) -> AppResult<StatusCode> {
    let key = vault::require(&st, uid).await?;
    let (cek, f) = rows::contents(&st.db, uid, id, "file", false)
        .await?
        .ok_or(AppError::NotFound)?;
    let cek = open_cek(&key, &clip_aad(id, "cek"), &cek)?;
    files::receive(&st, uid, Item::Clip(id), &key, &cek, f, body).await?;
    Ok(StatusCode::NO_CONTENT)
}

/// `GET /api/clips/{id}/file`
async fn download(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Path(id): Path<i64>,
) -> AppResult<Response> {
    let key = vault::require(&st, uid).await?;
    let (cek, f) = rows::contents(&st.db, uid, id, "file", true)
        .await?
        .ok_or(AppError::NotFound)?;
    let cek = open_cek(&key, &clip_aad(id, "cek"), &cek)?;
    let ready = files::prepare(&st, uid, Item::Clip(id), &key, &cek, f).await?;
    Ok(ready.send(None))
}

/// `GET /api/clips/{id}/text`
async fn text(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Path(id): Path<i64>,
) -> AppResult<Json<Value>> {
    let key = vault::require(&st, uid).await?;
    let (cek, f) = rows::contents(&st.db, uid, id, "text", true)
        .await?
        .ok_or(AppError::NotFound)?;
    let cek = open_cek(&key, &clip_aad(id, "cek"), &cek)?;
    let len = crypto::sealed_len(f.size as u64);
    let sealed = st.blobs.read(&f.file, len).await?;
    let plain = crypto::open_blob(
        &blob_key(cek.as_ref(), id),
        clip_aad(id, "contents"),
        &sealed,
    )?;
    let text = secrets::text(&plain)?;
    // It may have been locked or cleared while this was reading.
    vault::require(&st, uid).await?;
    if !rows::still_there(&st.db, id).await? {
        return Err(AppError::NotFound);
    }
    Ok(Json(json!({ "text": text.as_str() })))
}

#[derive(Serialize)]
struct Info {
    id: i64,
    /// What a file is called. None for a text, which is asked for by itself.
    file: Option<Meta>,
    size: i64,
    added_at: i64,
    expires_at: i64,
}

/// `GET /api/clips`: newest first, without what's in them.
async fn list(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
) -> AppResult<Json<Vec<Info>>> {
    let key = vault::require(&st, uid).await?;
    let mut out = Vec::new();
    for c in rows::list(&st.db, uid).await? {
        let file = match &c.meta {
            Some(meta) => {
                let cek = open_cek(&key, &clip_aad(c.id, "cek"), &c.cek)?;
                Some(files::open_meta(&cek, c.id, &clip_aad(c.id, "meta"), meta)?)
            }
            None => None,
        };
        out.push(Info {
            id: c.id,
            file,
            size: c.size,
            added_at: c.added_at,
            expires_at: c.expires_at,
        });
    }
    Ok(Json(out))
}

/// `DELETE /api/clips/{id}`. Works while the vault is locked, as it takes no key.
async fn remove(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Path(id): Path<i64>,
) -> AppResult<StatusCode> {
    let files = rows::clear(&st.db, uid, Some(id)).await?;
    if files.is_empty() {
        return Err(AppError::NotFound);
    }
    st.blobs.remove(files).await;
    Ok(StatusCode::NO_CONTENT)
}

/// `DELETE /api/clips`: all of them, also those on their way.
async fn clear(State(st): State<AppState>, CurrentUser(uid): CurrentUser) -> AppResult<StatusCode> {
    st.blobs.remove(rows::clear(&st.db, uid, None).await?).await;
    Ok(StatusCode::NO_CONTENT)
}

pub fn routes() -> Router<AppState> {
    let body_limit = DefaultBodyLimit::max(MAX_BODY);
    Router::new()
        .route(
            "/api/clips",
            get(list).post(add).delete(clear).layer(body_limit),
        )
        .route("/api/clips/{id}", delete(remove))
        .route("/api/clips/{id}/text", get(text))
        .route("/api/clips/{id}/file", put(upload).get(download))
}
