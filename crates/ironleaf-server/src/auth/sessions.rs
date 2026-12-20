//! Signed-in devices, listed and signed out from Settings. This works while the
//! vault is locked, so a lost laptop can be signed out before anyone unlocks.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get};
use axum::{Json, Router};
use serde::Serialize;

use super::CurrentSession;
use crate::AppState;
use crate::db::{self, SessionInfo};
use crate::error::{AppError, AppResult};

#[derive(Serialize)]
struct SessionOut {
    #[serde(flatten)]
    info: SessionInfo,
    /// The session this request came with.
    current: bool,
}

async fn list(
    State(st): State<AppState>,
    CurrentSession(s): CurrentSession,
) -> AppResult<Json<Vec<SessionOut>>> {
    let out = db::list_sessions(&st.db, s.user_id)
        .await?
        .into_iter()
        .map(|info| SessionOut {
            current: info.id == s.id,
            info,
        })
        .collect();
    Ok(Json(out))
}

/// Ends one of the user's sessions, the current one included (that's a
/// sign-out). Another user's session looks like a missing one.
async fn revoke(
    State(st): State<AppState>,
    CurrentSession(s): CurrentSession,
    Path(id): Path<i64>,
) -> AppResult<StatusCode> {
    if db::delete_session(&st.db, s.user_id, id).await? {
        tracing::info!(user_id = s.user_id, session = id, "session revoked");
        Ok(StatusCode::NO_CONTENT)
    } else {
        Err(AppError::NotFound)
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/sessions", get(list))
        .route("/api/sessions/{id}", delete(revoke))
}
