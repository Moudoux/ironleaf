//! API errors: a status and `{"error": "..."}`.

use axum::Json;
use axum::http::StatusCode;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::vault::VaultState;

/// Messages are shown to the person using the app, so they never hold secrets.
/// What went wrong inside is logged, not returned.
#[derive(Debug, thiserror::Error)]
pub enum AppError {
    #[error("not signed in")]
    Unauthorized,
    #[error("forbidden")]
    Forbidden,
    #[error("not found")]
    NotFound,
    #[error("{0}")]
    BadRequest(String),
    #[error("{0}")]
    Conflict(String),
    #[error("{0}")]
    TooManyRequests(String),
    /// The server's disk is too full to take more (507).
    #[error("{0}")]
    DiskFull(String),
    /// Another server failed or refused, and why (502).
    #[error("{0}")]
    Upstream(String),
    /// The user's vault is locked or not set up yet (423).
    #[error("{}", match .0 {
        VaultState::Setup => "Set up your vault first.",
        _ => "Your vault is locked. Unlock it to continue.",
    })]
    Locked(VaultState),
    /// The vault of the person who shared a secret is locked (423).
    #[error("This secret is locked right now.")]
    OwnerLocked,
    /// The sign-in provider's keys can't be had, so no token can be checked (503).
    #[error("the sign-in provider can't be reached")]
    ProviderDown,
    #[error("internal error")]
    Internal(String),
}

pub type AppResult<T> = Result<T, AppError>;

impl IntoResponse for AppError {
    fn into_response(self) -> Response {
        let mut body = json!({ "error": self.to_string() });
        let status = match &self {
            Self::Unauthorized => StatusCode::UNAUTHORIZED,
            Self::Forbidden => StatusCode::FORBIDDEN,
            Self::NotFound => StatusCode::NOT_FOUND,
            Self::BadRequest(_) => StatusCode::BAD_REQUEST,
            Self::Conflict(_) => StatusCode::CONFLICT,
            Self::TooManyRequests(_) => StatusCode::TOO_MANY_REQUESTS,
            Self::DiskFull(_) => StatusCode::INSUFFICIENT_STORAGE,
            Self::Upstream(_) => StatusCode::BAD_GATEWAY,
            Self::Locked(state) => {
                body["code"] = match state {
                    VaultState::Setup => "vault_setup".into(),
                    _ => "vault_locked".into(),
                };
                StatusCode::LOCKED
            }
            Self::OwnerLocked => {
                body["code"] = "owner_locked".into();
                StatusCode::LOCKED
            }
            Self::ProviderDown => StatusCode::SERVICE_UNAVAILABLE,
            Self::Internal(detail) => {
                tracing::error!(%detail, "internal error");
                StatusCode::INTERNAL_SERVER_ERROR
            }
        };
        (status, Json(body)).into_response()
    }
}

impl From<sqlx::Error> for AppError {
    fn from(e: sqlx::Error) -> Self {
        Self::Internal(format!("database: {e}"))
    }
}

impl From<crate::crypto::CryptoError> for AppError {
    fn from(e: crate::crypto::CryptoError) -> Self {
        Self::Internal(format!("crypto: {e}"))
    }
}

impl From<serde_json::Error> for AppError {
    /// Without serde's message, which can quote the data.
    fn from(e: serde_json::Error) -> Self {
        Self::Internal(format!("JSON: {:?} error", e.classify()))
    }
}
