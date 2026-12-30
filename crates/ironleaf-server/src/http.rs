//! The router: the API, the built web app, and headers on every answer.

use std::path::Path;

use axum::Router;
use axum::extract::Request;
use axum::http::{HeaderValue, StatusCode, header};
use axum::middleware::{self, Next};
use axum::response::Response;
use axum::routing::{any, get};
use tower_http::services::{ServeDir, ServeFile};

use crate::error::AppError;
use crate::{AppState, attention, auth, clips, notify, secrets, vault};

/// Inline styles stay allowed because Radix inserts `<style>` elements.
/// Nothing may be framed, and nothing frames us.
const CSP: &str = "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; \
     img-src 'self' data:; font-src 'self'; connect-src 'self'; frame-src 'none'; \
     object-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors 'none'";

pub fn app(st: AppState) -> Router {
    let web = &st.cfg.web_dir;
    let files = |dir: &Path| ServeDir::new(dir).precompressed_br().precompressed_gzip();
    Router::new()
        .route("/healthz", get(|| async { "ok" }))
        .merge(auth::routes(&st))
        .merge(vault::routes::routes())
        .merge(secrets::routes::routes())
        .merge(secrets::links::routes(&st))
        .merge(clips::routes())
        .merge(notify::routes())
        // Unknown API paths must not answer with the web app.
        .route("/api/{*rest}", any(not_found))
        .route("/auth/{*rest}", any(not_found))
        // Hashed build files: a miss is a 404, never index.html, which would
        // then be cached for a year.
        .nest_service("/assets", files(&web.join("assets")))
        .fallback_service(files(web).fallback(ServeFile::new(web.join("index.html"))))
        .layer(middleware::from_fn(auth::require_csrf_header))
        // Outside the CSRF check: it only reads, and its CORS preflight can't
        // carry the header. Inside the security headers (no-store and the rest).
        .merge(attention::routes(&st))
        .layer(middleware::from_fn(headers))
        .with_state(st)
}

async fn not_found() -> AppError {
    AppError::NotFound
}

async fn headers(req: Request, next: Next) -> Response {
    let path = req.uri().path();
    let private = path.starts_with("/api/") || path.starts_with("/auth/");
    let asset = path.starts_with("/assets/");
    let mut resp = next.run(req).await;
    let cache = if private {
        "no-store"
    } else if asset && (resp.status().is_success() || resp.status() == StatusCode::NOT_MODIFIED) {
        // Vite puts a content hash in every file name under /assets/.
        "public, max-age=31536000, immutable"
    } else {
        // Always revalidate the page, so a new build loads on the first reload.
        "no-cache"
    };
    let h = resp.headers_mut();
    for (name, value) in [
        (header::CACHE_CONTROL, cache),
        (header::CONTENT_SECURITY_POLICY, CSP),
        (header::REFERRER_POLICY, "no-referrer"),
        (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
    ] {
        h.insert(name, HeaderValue::from_static(value));
    }
    resp
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::tests::{Harness, harness};
    use axum::body::{Body, to_bytes};
    use tower::ServiceExt;

    async fn web() -> Harness {
        let h = harness().await;
        let dir = &h.state.cfg.web_dir;
        std::fs::create_dir(dir.join("assets")).unwrap();
        for (file, text) in [
            ("index.html", "the app"),
            ("assets/app-abc.js", "plain"),
            ("assets/app-abc.js.br", "brotli"),
        ] {
            std::fs::write(dir.join(file), text).unwrap();
        }
        h
    }

    async fn get(web: &Harness, path: &str) -> (StatusCode, String, String) {
        let req = Request::get(path)
            .header(header::ACCEPT_ENCODING, "br")
            .body(Body::empty())
            .unwrap();
        let resp = web.app.clone().oneshot(req).await.unwrap();
        let h = resp.headers();
        assert_eq!(h[header::CONTENT_SECURITY_POLICY], CSP, "{path}");
        assert_eq!(h[header::REFERRER_POLICY], "no-referrer", "{path}");
        assert_eq!(h[header::X_CONTENT_TYPE_OPTIONS], "nosniff", "{path}");
        let cache = h[header::CACHE_CONTROL].to_str().unwrap().to_owned();
        let status = resp.status();
        let body = to_bytes(resp.into_body(), 1 << 16).await.unwrap();
        (status, cache, String::from_utf8(body.to_vec()).unwrap())
    }

    #[tokio::test]
    async fn pages_get_the_app_and_are_revalidated() {
        let web = web().await;
        for path in ["/", "/s", "/secrets/12"] {
            let (status, cache, body) = get(&web, path).await;
            assert_eq!((status, cache.as_str()), (StatusCode::OK, "no-cache"));
            assert_eq!(body, "the app", "{path}");
        }
    }

    #[tokio::test]
    async fn assets_are_cached_for_good_but_a_missing_one_is_not() {
        let web = web().await;
        let (status, cache, body) = get(&web, "/assets/app-abc.js").await;
        assert_eq!(status, StatusCode::OK);
        assert!(cache.contains("immutable"));
        assert_eq!(body, "brotli");

        let (status, cache, body) = get(&web, "/assets/gone-123.js").await;
        assert_eq!(status, StatusCode::NOT_FOUND);
        assert_eq!(cache, "no-cache");
        assert_ne!(body, "the app");
    }

    #[tokio::test]
    async fn unknown_api_paths_are_json_404s_and_never_stored() {
        let web = web().await;
        for path in ["/api/nope", "/auth/nope"] {
            let (status, cache, body) = get(&web, path).await;
            assert_eq!(status, StatusCode::NOT_FOUND);
            assert_eq!(cache, "no-store");
            assert_eq!(body, r#"{"error":"not found"}"#);
        }
    }

    #[tokio::test]
    async fn health() {
        let (status, _, body) = get(&web().await, "/healthz").await;
        assert_eq!((status, body.as_str()), (StatusCode::OK, "ok"));
    }
}
