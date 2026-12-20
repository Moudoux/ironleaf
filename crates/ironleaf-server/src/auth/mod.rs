//! Sign-in with OIDC and cookie sessions, from Ferrofluid.
//!
//! The browser holds a random session token in an `HttpOnly` cookie; the database
//! stores only its SHA-256. Every request that changes something also needs
//! [`CSRF_HEADER`], which cross-site forms can't send ([`require_csrf_header`]).

pub mod oidc;
mod sessions;

use axum::extract::{FromRequestParts, Query, Request, State};
use axum::http::{HeaderMap, HeaderValue, Method, StatusCode, header, request::Parts};
use axum::middleware::{self, Next};
use axum::response::{IntoResponse, Redirect, Response};
use axum::routing::{get, post};
use axum::{Json, Router};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde::Deserialize;
use serde_json::{Value, json};
use sha2::{Digest, Sha256};

use crate::AppState;
use crate::db::{self, Pending, Session};
use crate::error::{AppError, AppResult};
use crate::{throttle, vault};

pub const CSRF_HEADER: &str = "x-ironleaf-csrf";
const SESSION_TTL: i64 = 7 * 24 * 3600;
pub const PENDING_TTL: i64 = 600;
const MAX_RETURN_TO: usize = 1024;
/// The issuer of the dev-mode user; never a real issuer, which is a URL.
const DEV_ISSUER: &str = "ironleaf-dev";

/// The session cookie.
const SESSION: &str = "ironleaf";
/// Holds a sign-in's `state` in the browser that started it, so a callback link
/// from someone else's sign-in (login CSRF) is refused.
const FLOW: &str = "ironleaf_sign_in";

/// A cookie's full name. `__Host-` ties it to exactly this host over https, so
/// another app on a sibling subdomain can't set it. Browsers only accept the
/// prefix on secure cookies, which plain http on localhost doesn't have.
fn cookie_name(st: &AppState, name: &str) -> String {
    let prefix = if st.cfg.https() { "__Host-" } else { "" };
    format!("{prefix}{name}")
}

/// A `Set-Cookie` value. Lax, so the redirect back from the provider carries it.
fn set_cookie(st: &AppState, name: &str, value: &str, max_age: i64) -> HeaderValue {
    let name = cookie_name(st, name);
    let secure = if st.cfg.https() { "; Secure" } else { "" };
    HeaderValue::from_str(&format!(
        "{name}={value}; Path=/; HttpOnly; SameSite=Lax; Max-Age={max_age}{secure}"
    ))
    .expect("cookie values are base64url")
}

pub(crate) fn random_token() -> AppResult<String> {
    Ok(URL_SAFE_NO_PAD.encode(crate::crypto::random_secret::<32>()?.as_ref()))
}

pub(crate) fn hash(token: &str) -> Vec<u8> {
    Sha256::digest(token.as_bytes()).to_vec()
}

fn pkce_challenge(verifier: &str) -> String {
    URL_SAFE_NO_PAD.encode(Sha256::digest(verifier.as_bytes()))
}

pub(crate) fn cookie_value<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v)
}

/// Middleware on every route: only reads work without the header, with or
/// without a session.
pub async fn require_csrf_header(req: Request, next: Next) -> Response {
    let reads = matches!(*req.method(), Method::GET | Method::HEAD);
    let has = req
        .headers()
        .get(CSRF_HEADER)
        .is_some_and(|v| v.as_bytes() == b"1");
    if reads || has {
        next.run(req).await
    } else {
        AppError::Forbidden.into_response()
    }
}

/// The signed-in session; 401 without one.
pub struct CurrentSession(pub Session);

impl FromRequestParts<AppState> for CurrentSession {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> AppResult<Self> {
        let token = cookie_value(&parts.headers, &cookie_name(st, SESSION))
            .ok_or(AppError::Unauthorized)?;
        db::session(&st.db, &hash(token))
            .await?
            .map(Self)
            .ok_or(AppError::Unauthorized)
    }
}

/// The signed-in user's ID; 401 without a session.
pub struct CurrentUser(pub i64);

impl FromRequestParts<AppState> for CurrentUser {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> AppResult<Self> {
        let CurrentSession(s) = CurrentSession::from_request_parts(parts, st).await?;
        Ok(Self(s.user_id))
    }
}

/// The signed-in user's ID, or `None`: some links can be opened by anyone.
pub struct Visitor(pub Option<i64>);

impl FromRequestParts<AppState> for Visitor {
    type Rejection = AppError;

    async fn from_request_parts(parts: &mut Parts, st: &AppState) -> AppResult<Self> {
        match CurrentUser::from_request_parts(parts, st).await {
            Ok(CurrentUser(id)) => Ok(Self(Some(id))),
            Err(AppError::Unauthorized) => Ok(Self(None)),
            Err(e) => Err(e),
        }
    }
}

/// Only paths on this site, so signing in can't be used as an open redirect.
/// Browsers drop tabs and line breaks from URLs and read `\\` as `/`, so
/// `/<tab>/evil.example` would leave the site as surely as `//evil.example`.
fn safe_return_to(r: Option<String>) -> String {
    r.filter(|p| {
        p.len() <= MAX_RETURN_TO
            && p.starts_with('/')
            && !p.starts_with("//")
            && p.bytes().all(|b| b.is_ascii_graphic() && b != b'\\')
    })
    .unwrap_or_else(|| "/".into())
}

/// "Firefox on Linux" and the like, from a browser's user agent, so the list
/// of signed-in devices says something. Unknown parts are left out.
fn browser_name(ua: &str) -> Option<String> {
    // Order matters: Edge and Opera say Chrome too, and Chrome says Safari.
    let browser = [
        ("Firefox/", "Firefox"),
        ("Edg/", "Edge"),
        ("OPR/", "Opera"),
        ("Chrome/", "Chrome"),
        ("Chromium/", "Chromium"),
        ("Safari/", "Safari"),
    ]
    .into_iter()
    .find(|(needle, _)| ua.contains(needle))
    .map(|(_, name)| name);
    let os = [
        ("Android", "Android"),
        ("iPhone", "iOS"),
        ("iPad", "iPadOS"),
        ("Windows", "Windows"),
        ("Mac OS X", "macOS"),
        ("CrOS", "ChromeOS"),
        ("Linux", "Linux"),
    ]
    .into_iter()
    .find(|(needle, _)| ua.contains(needle))
    .map(|(_, name)| name);
    match (browser, os) {
        (Some(b), Some(o)) => Some(format!("{b} on {o}")),
        (Some(b), None) => Some(b.to_string()),
        (None, Some(o)) => Some(format!("Browser on {o}")),
        (None, None) => None,
    }
}

pub(crate) fn device_name(headers: &HeaderMap) -> Option<String> {
    browser_name(headers.get(header::USER_AGENT)?.to_str().ok()?)
}

/// Why a sign-in ended without a session. The browser is on one of our
/// addresses then, not in the app, so it goes back there with one of these
/// words for the sign-in screen to explain.
#[derive(Debug, Clone, Copy)]
enum SignInError {
    /// Cancelled, or the provider refused.
    Denied,
    /// Too old, used already, or started in another browser.
    Expired,
    /// The provider can't be reached, or its answer was wrong.
    Failed,
}

impl From<AppError> for SignInError {
    fn from(e: AppError) -> Self {
        tracing::error!(error = ?e, "sign-in failed");
        Self::Failed
    }
}

impl From<sqlx::Error> for SignInError {
    fn from(e: sqlx::Error) -> Self {
        AppError::from(e).into()
    }
}

impl From<oidc::OidcError> for SignInError {
    fn from(e: oidc::OidcError) -> Self {
        tracing::warn!(error = %e, "sign-in failed");
        Self::Failed
    }
}

impl IntoResponse for SignInError {
    fn into_response(self) -> Response {
        Redirect::to(match self {
            Self::Denied => "/?sign_in=denied",
            Self::Expired => "/?sign_in=expired",
            Self::Failed => "/?sign_in=failed",
        })
        .into_response()
    }
}

#[derive(Deserialize)]
struct LoginQuery {
    return_to: Option<String>,
}

/// `GET /auth/login`: off to the provider.
async fn login(
    State(st): State<AppState>,
    Query(q): Query<LoginQuery>,
) -> Result<Response, SignInError> {
    let Some(oidc) = &st.oidc else {
        tracing::warn!("no sign-in provider is configured; use the dev sign-in");
        return Err(SignInError::Failed);
    };
    // Each is 43 characters of [A-Za-z0-9_-]: also a valid PKCE verifier.
    let (state, nonce, pkce_verifier) = (random_token()?, random_token()?, random_token()?);
    let url = oidc
        .authorize_url(&state, &nonce, &pkce_challenge(&pkce_verifier))
        .await?;
    let pending = Pending {
        nonce,
        pkce_verifier,
        return_to: safe_return_to(q.return_to),
    };
    db::insert_pending(&st.db, &state, &pending).await?;
    let cookie = set_cookie(&st, FLOW, &state, PENDING_TTL);
    Ok(([(header::SET_COOKIE, cookie)], Redirect::to(&url)).into_response())
}

#[derive(Deserialize)]
struct CallbackQuery {
    code: Option<String>,
    state: Option<String>,
    error: Option<String>,
}

/// `GET /auth/callback`: back from the provider.
async fn callback(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<CallbackQuery>,
) -> Response {
    let mut resp = finish_sign_in(&st, &headers, q).await.into_response();
    // The flow is over either way.
    resp.headers_mut()
        .append(header::SET_COOKIE, set_cookie(&st, FLOW, "", 0));
    resp
}

async fn finish_sign_in(
    st: &AppState,
    headers: &HeaderMap,
    q: CallbackQuery,
) -> Result<Response, SignInError> {
    // Only the browser that started this flow holds its state.
    let state = q
        .state
        .filter(|s| cookie_value(headers, &cookie_name(st, FLOW)) == Some(s))
        .ok_or(SignInError::Expired)?;
    let pending = db::take_pending(&st.db, &state, PENDING_TTL)
        .await?
        .ok_or(SignInError::Expired)?;
    if let Some(error) = q.error {
        let error: String = error.chars().take(64).collect();
        tracing::info!(?error, "the provider ended a sign-in");
        return Err(SignInError::Denied);
    }
    let (Some(code), Some(oidc)) = (q.code, &st.oidc) else {
        return Err(SignInError::Failed);
    };
    let claims = oidc
        .exchange(&code, &pending.pkce_verifier, &pending.nonce)
        .await?;
    let name = claims.name.or(claims.preferred_username);
    let user_id = db::upsert_user(
        &st.db,
        &claims.iss,
        &claims.sub,
        claims.email.as_deref(),
        name.as_deref(),
    )
    .await?;
    tracing::info!(user_id, "signed in");
    let cookie = start_session(st, user_id, headers).await?;
    Ok((
        [(header::SET_COOKIE, cookie)],
        Redirect::to(&pending.return_to),
    )
        .into_response())
}

/// Creates a session and returns its cookie.
async fn start_session(st: &AppState, user_id: i64, headers: &HeaderMap) -> AppResult<HeaderValue> {
    let token = random_token()?;
    let device = device_name(headers);
    db::create_session(
        &st.db,
        &hash(&token),
        user_id,
        device.as_deref(),
        SESSION_TTL,
    )
    .await?;
    Ok(set_cookie(st, SESSION, &token, SESSION_TTL))
}

#[derive(Deserialize)]
struct DevLogin {
    /// So that sharing can be tried with more than one user.
    user: Option<String>,
}

/// `POST /auth/dev-login?user=NAME`, in dev mode only: signs in as a local user
/// without a provider.
async fn dev_login(
    State(st): State<AppState>,
    headers: HeaderMap,
    Query(q): Query<DevLogin>,
) -> AppResult<Response> {
    let sub = q.user.unwrap_or_else(|| "dev".into());
    let email = format!("{sub}@localhost");
    let user_id = db::upsert_user(&st.db, DEV_ISSUER, &sub, Some(&email), Some(&sub)).await?;
    tracing::warn!(user_id, "dev sign-in (IRONLEAF_DEV=1)");
    let cookie = start_session(&st, user_id, &headers).await?;
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, cookie)]).into_response())
}

/// `POST /auth/logout`. The vault stays as it is (docs/PLAN.md §4).
async fn logout(
    State(st): State<AppState>,
    CurrentSession(s): CurrentSession,
) -> AppResult<Response> {
    db::delete_session(&st.db, s.user_id, s.id).await?;
    let gone = set_cookie(&st, SESSION, "", 0);
    Ok((StatusCode::NO_CONTENT, [(header::SET_COOKIE, gone)]).into_response())
}

/// `GET /api/me`
async fn me(State(st): State<AppState>, CurrentUser(uid): CurrentUser) -> AppResult<Json<Value>> {
    let u = db::user(&st.db, uid).await?.ok_or(AppError::Unauthorized)?;
    Ok(Json(json!({
        "email": u.email,
        "name": u.name,
        "vault": vault::state_of(&st, uid).await?,
    })))
}

pub fn routes(st: &AppState) -> Router<AppState> {
    let mut r = Router::new()
        .route("/auth/login", get(login))
        .route("/auth/callback", get(callback))
        .route_layer(middleware::from_fn_with_state(
            st.clone(),
            throttle::sign_in,
        ))
        .route("/auth/logout", post(logout))
        .route("/api/me", get(me))
        .merge(sessions::routes());
    if st.cfg.dev {
        r = r.route("/auth/dev-login", post(dev_login));
    }
    r
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn return_to_stays_on_this_site() {
        for ok in ["/", "/s", "/secrets/4?x=1&y=%2F"] {
            assert_eq!(safe_return_to(Some(ok.into())), ok);
        }
        for bad in [
            "",
            "evil",
            "//evil.test",
            "https://evil.test",
            "/\\evil.test",
            "/\t/evil.test",
            "/\n/evil.test",
            "/\r\n/evil.test",
            "/ü",
        ] {
            assert_eq!(safe_return_to(Some(bad.into())), "/", "{bad:?}");
        }
        let long = format!("/{}", "a".repeat(MAX_RETURN_TO));
        assert_eq!(safe_return_to(Some(long)), "/");
        assert_eq!(safe_return_to(None), "/");
    }

    #[test]
    fn finds_a_cookie_by_its_exact_name() {
        let mut h = HeaderMap::new();
        h.insert(
            header::COOKIE,
            HeaderValue::from_static("a=1; __Host-ironleaf=abc; b=2"),
        );
        assert_eq!(cookie_value(&h, "__Host-ironleaf"), Some("abc"));
        assert_eq!(cookie_value(&h, "ironleaf"), None);
    }

    /// RFC 7636, appendix B.
    #[test]
    fn pkce_matches_the_spec() {
        assert_eq!(
            pkce_challenge("dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"),
            "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM"
        );
    }

    #[test]
    fn device_names() {
        for (ua, name) in [
            (
                "Mozilla/5.0 (X11; Linux x86_64; rv:140.0) Gecko/20100101 Firefox/140.0",
                Some("Firefox on Linux"),
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0) AppleWebKit/537.36 Chrome/140.0 Safari/537.36",
                Some("Chrome on Windows"),
            ),
            (
                "Mozilla/5.0 (Windows NT 10.0) Chrome/140.0 Safari/537.36 Edg/140.0",
                Some("Edge on Windows"),
            ),
            (
                "Mozilla/5.0 (iPhone; CPU iPhone OS 18_0 like Mac OS X) Version/18.0 Safari/604.1",
                Some("Safari on iOS"),
            ),
            ("curl/8.0", None),
        ] {
            assert_eq!(browser_name(ua).as_deref(), name, "{ua}");
        }
    }
}
