//! `GET /api/attention`: whether the landing page at the configured origin
//! should tell someone to unlock their vault. The contract is the same in
//! Tidemark, Ferrofluid, CashPulse and Ironleaf.
//!
//! - Only a Bearer access token from the sign-in provider (RFC 9068), for the
//!   configured audience with the `attention.read` scope, is read here. The
//!   session cookie is never looked at, and no other route reads the
//!   `Authorization` header, so the token is good for nothing else.
//! - It changes nothing: no session is touched, no account is made, and the
//!   token is never logged.
//! - CORS for the configured origin only, on this route only, errors included.

#[cfg(test)]
mod tests;

use axum::extract::{Request, State};
use axum::http::{HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Response};
use axum::routing::{any, get};
use axum::{Json, Router};
use serde_json::{Value, json};

use crate::AppState;
use crate::db;
use crate::error::{AppError, AppResult};
use crate::vault::{self, VaultState};

pub const PATH: &str = "/api/attention";
const SCOPE: &str = "attention.read";

pub fn routes(st: &AppState) -> Router<AppState> {
    if st.cfg.attention.is_none() {
        // Every method, so a preflight gets the same 404 as a GET.
        return Router::new().route(PATH, any(|| async { AppError::NotFound }));
    }
    Router::new()
        .route(PATH, get(attention).options(preflight))
        .layer(middleware::from_fn_with_state(st.clone(), cors))
}

/// On every answer of the route, errors included.
async fn cors(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let origin = st
        .cfg
        .attention
        .as_ref()
        .map(|a| a.origin.as_str())
        .filter(|o| {
            let sent = req.headers().get(header::ORIGIN);
            sent.is_some_and(|v| v.as_bytes() == o.as_bytes())
        })
        .and_then(|o| HeaderValue::from_str(o).ok());
    let mut resp = next.run(req).await;
    let h = resp.headers_mut();
    h.append(header::VARY, HeaderValue::from_static("Origin"));
    if let Some(origin) = origin {
        h.insert(header::ACCESS_CONTROL_ALLOW_ORIGIN, origin);
    }
    resp
}

/// Needs no token: browsers send none with a preflight.
async fn preflight() -> Response {
    (
        StatusCode::NO_CONTENT,
        [
            (header::ACCESS_CONTROL_ALLOW_METHODS, "GET"),
            (header::ACCESS_CONTROL_ALLOW_HEADERS, "authorization"),
        ],
    )
        .into_response()
}

/// The token of `Authorization: Bearer <token>`, if that is the one header.
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let mut all = headers.get_all(header::AUTHORIZATION).iter();
    let (value, None) = (all.next()?, all.next()) else {
        return None;
    };
    let (scheme, token) = value.to_str().ok()?.split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !token.is_empty() && !token.contains(' '))
        .then_some(token)
}

/// `GET /api/attention`
async fn attention(State(st): State<AppState>, headers: HeaderMap) -> AppResult<Json<Value>> {
    let (Some(cfg), Some(oidc)) = (&st.cfg.attention, &st.oidc) else {
        // The configuration doesn't allow this.
        return Err(AppError::ProviderDown);
    };
    let token = bearer(&headers).ok_or(AppError::Unauthorized)?;
    let claims = match oidc.validate_access(token, &cfg.audience, SCOPE).await {
        Ok(c) => c,
        Err(e) if e.provider_down() => {
            tracing::warn!(error = %e, "attention: cannot check tokens");
            return Err(AppError::ProviderDown);
        }
        // Which check failed is only for the log.
        Err(e) => {
            tracing::debug!(error = %e, "attention: token refused");
            return Err(AppError::Unauthorized);
        }
    };
    let mut actions = Vec::new();
    if let Some(uid) = db::user_id(&st.db, &claims.iss, &claims.sub).await?
        && vault::state_of(&st, uid).await? == VaultState::Locked
    {
        // Someone who only views secrets has no vault (`setup`): nothing to do.
        actions.push(json!({
            "id": "vault_locked",
            "title": "Unlock your secrets",
            "detail": "Your links are offline until you do",
            "path": "/",
        }));
    }
    Ok(Json(json!({ "actions": actions })))
}
