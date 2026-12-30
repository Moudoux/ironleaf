//! End-to-end API tests on the real router and database, with helpers for the
//! tests of other modules.

use std::sync::{Arc, Mutex};

use axum::Router;
use axum::body::Body;
use axum::http::{HeaderMap, Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;

use crate::auth::CSRF_HEADER;
use crate::auth::oidc::tests::{Fake, TestKey, claims, live, serve};
use crate::blobs::Blobs;
use crate::config::{Config, MB};
use crate::crypto::MasterKey;
use crate::notify::Notifier;
use crate::secrets::audit::Audit;
use crate::throttle::{Limit, RateLimiter};
use crate::vault::Vaults;
use crate::{AppState, db, http};

pub const PUBLIC_URL: &str = "https://ironleaf.test";
pub const PASSPHRASE: &str = "correct horse battery staple";
const COOKIE: &str = "__Host-ironleaf";
const FLOW_COOKIE: &str = "__Host-ironleaf_sign_in";

pub struct Harness {
    pub app: Router,
    pub state: AppState,
    _dir: tempfile::TempDir,
}

pub async fn harness() -> Harness {
    harness_with(|_| ()).await
}

pub async fn harness_with(change: impl FnOnce(&mut AppState)) -> Harness {
    let dir = tempfile::tempdir().unwrap();
    let cfg = Config {
        listen: "127.0.0.1:0".parse().unwrap(),
        public_url: PUBLIC_URL.into(),
        data_dir: dir.path().into(),
        web_dir: dir.path().into(),
        master_key_file: dir.path().join("unused"),
        oidc: None,
        ca_file: None,
        switchboard_url: None,
        trusted_proxies: Default::default(),
        tailnet_address: None,
        max_secret: 100 * MB,
        max_user: 1024 * MB,
        min_free: 0,
        dev: false,
        attention: None,
    };
    let key = MasterKey::for_tests(3);
    let db = db::open(&cfg.db_path(), &key).await.unwrap();
    let (key, vaults) = (Arc::new(key), Arc::new(Vaults::new(&cfg).unwrap()));
    let http = crate::http_client(&[], crate::notify::TIMEOUT).unwrap();
    let notify = Notifier::new(db.clone(), key.clone(), vaults.clone(), http, &cfg);
    let mut state = AppState {
        db,
        notify: Arc::new(notify),
        audit: Arc::new(Audit::new(key.clone(), vaults.clone())),
        key,
        vaults,
        oidc: None,
        sign_ins: Arc::new(RateLimiter::new(crate::throttle::SIGN_IN_LIMIT, 100)),
        link_requests: Arc::new(RateLimiter::new(crate::throttle::LINK_LIMIT, 100)),
        link_passwords: Arc::default(),
        grants: Arc::default(),
        blobs: Blobs::open(cfg.data_dir.join("blobs")).unwrap(),
        cfg: Arc::new(cfg),
    };
    change(&mut state);
    Harness {
        app: http::app(state.clone()),
        state,
        _dir: dir,
    }
}

/// One request, with only the headers given.
pub async fn send(
    h: &Harness,
    method: &str,
    uri: &str,
    headers: &[(&str, &str)],
    body: Body,
) -> (StatusCode, HeaderMap, Vec<u8>) {
    let mut req = Request::builder().method(method).uri(uri);
    for (k, v) in headers {
        req = req.header(*k, *v);
    }
    let resp = h
        .app
        .clone()
        .oneshot(req.body(body).unwrap())
        .await
        .unwrap();
    let (parts, body) = resp.into_parts();
    let body = axum::body::to_bytes(body, 1 << 23).await.unwrap();
    (parts.status, parts.headers, body.to_vec())
}

/// As the web app calls the API; the answer's JSON, or null.
pub async fn call(h: &Harness, method: &str, uri: &str, cookie: &str) -> (StatusCode, Value) {
    let headers = [("cookie", cookie), (CSRF_HEADER, "1")];
    let (s, _, b) = send(h, method, uri, &headers, Body::empty()).await;
    (s, serde_json::from_slice(&b).unwrap_or_default())
}

pub async fn post_json(h: &Harness, uri: &str, cookie: &str, body: Value) -> (StatusCode, Value) {
    send_json(h, "POST", uri, cookie, body).await
}

pub async fn send_json(
    h: &Harness,
    method: &str,
    uri: &str,
    cookie: &str,
    body: Value,
) -> (StatusCode, Value) {
    let headers = [
        ("cookie", cookie),
        (CSRF_HEADER, "1"),
        ("content-type", "application/json"),
    ];
    let body = Body::from(body.to_string());
    let (s, _, b) = send(h, method, uri, &headers, body).await;
    (s, serde_json::from_slice(&b).unwrap_or_default())
}

/// Signs `sub` in without a vault; returns the cookie.
pub async fn sign_in(h: &Harness, sub: &str) -> String {
    let email = format!("{sub}@example.test");
    let uid = db::upsert_user(&h.state.db, "https://id.test", sub, Some(&email), None)
        .await
        .unwrap();
    let token = format!("token-of-{sub}");
    db::create_session(&h.state.db, &crate::auth::hash(&token), uid, None, 3600)
        .await
        .unwrap();
    format!("{COOKIE}={token}")
}

/// Signs `sub` in and sets up their vault with [`PASSPHRASE`].
pub async fn sign_in_unlocked(h: &Harness, sub: &str) -> String {
    let cookie = sign_in(h, sub).await;
    let body = json!({ "passphrase": PASSPHRASE });
    let (s, b) = post_json(h, "/api/vault/passphrase", &cookie, body).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    cookie
}

pub async fn user_id(h: &Harness, sub: &str) -> i64 {
    sqlx::query_scalar("SELECT id FROM users WHERE sub = ?")
        .bind(sub)
        .fetch_one(&h.state.db)
        .await
        .unwrap()
}

pub async fn unlock(h: &Harness, cookie: &str, how: &str, with: &str) -> (StatusCode, Value) {
    let body = match how {
        "passphrase" => json!({ "passphrase": with }),
        _ => json!({ "code": with }),
    };
    post_json(h, &format!("/api/vault/unlock/{how}"), cookie, body).await
}

#[tokio::test]
async fn changes_need_the_csrf_header_signed_in_or_not() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    for (method, path) in [
        ("POST", "/api/vault/lock"),
        ("POST", "/auth/logout"),
        ("DELETE", "/api/sessions/1"),
        ("POST", "/api/nope"),
    ] {
        for headers in [&[("cookie", me.as_str())][..], &[], &[(CSRF_HEADER, "0")]] {
            let (s, _, _) = send(&h, method, path, headers, Body::empty()).await;
            assert_eq!(s, StatusCode::FORBIDDEN, "{method} {path} {headers:?}");
        }
    }
    let (_, b) = call(&h, "GET", "/api/me", &me).await;
    assert_eq!(b["vault"], "unlocked", "nothing happened");
}

#[tokio::test]
async fn the_api_needs_a_session() {
    let h = harness().await;
    for cookie in ["", "__Host-ironleaf=made-up", "ironleaf=token-of-alice"] {
        for (method, path) in [
            ("GET", "/api/me"),
            ("GET", "/api/vault"),
            ("GET", "/api/sessions"),
            ("GET", "/api/secrets"),
            ("POST", "/api/secrets/1/open"),
            ("GET", "/api/secrets/1/log"),
            ("PUT", "/api/secrets/1/files/0"),
            ("GET", "/api/secrets/1/files/0"),
            ("GET", "/api/clips"),
            ("DELETE", "/api/clips"),
            ("DELETE", "/api/clips/1"),
            ("GET", "/api/clips/1/text"),
            ("PUT", "/api/clips/1/file"),
            ("GET", "/api/clips/1/file"),
            ("GET", "/api/limits"),
            ("GET", "/api/settings/notifications"),
            ("PATCH", "/api/settings/notifications"),
            ("POST", "/api/settings/notifications/test"),
            ("GET", "/api/people"),
            ("POST", "/api/vault/lock"),
            ("POST", "/auth/logout"),
        ] {
            let (s, _) = call(&h, method, path, cookie).await;
            assert_eq!(s, StatusCode::UNAUTHORIZED, "{method} {path} {cookie}");
        }
    }
}

#[tokio::test]
async fn devices_are_listed_and_signed_out_by_their_owner_only() {
    let h = harness().await;
    let (alice, bob) = (sign_in(&h, "alice").await, sign_in(&h, "bob").await);
    let (_, b) = call(&h, "GET", "/api/sessions", &alice).await;
    assert_eq!(b.as_array().unwrap().len(), 1);
    assert_eq!(b[0]["current"], true);
    let path = format!("/api/sessions/{}", b[0]["id"]);
    assert_eq!(
        call(&h, "DELETE", &path, &bob).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(
        call(&h, "DELETE", &path, &alice).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&h, "GET", "/api/me", &alice).await.0,
        StatusCode::UNAUTHORIZED
    );
}

#[tokio::test]
async fn dev_sign_in_only_exists_in_dev_mode() {
    let (s, _) = call(&harness().await, "POST", "/auth/dev-login", "").await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let h = harness_with(|st| {
        let mut cfg = (*st.cfg).clone();
        cfg.dev = true;
        cfg.public_url = "http://localhost:5173".into();
        st.cfg = Arc::new(cfg);
    })
    .await;
    let headers = [(CSRF_HEADER, "1")];
    let (s, hdr, _) = send(
        &h,
        "POST",
        "/auth/dev-login?user=eve",
        &headers,
        Body::empty(),
    )
    .await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, b) = call(&h, "GET", "/api/me", &cookie(&hdr, "ironleaf")).await;
    assert_eq!(b["email"], "eve@localhost");
}

#[tokio::test]
async fn sign_in_is_throttled() {
    let h = harness_with(|st| {
        let limit = Limit {
            burst: 2,
            per_minute: 1,
        };
        st.sign_ins = Arc::new(RateLimiter::new(limit, 10));
    })
    .await;
    for want in [303, 303, 429] {
        let (s, hdr, _) = send(&h, "GET", "/auth/callback", &[], Body::empty()).await;
        assert_eq!(s.as_u16(), want);
        assert_eq!(hdr.contains_key(header::RETRY_AFTER), want == 429);
    }
    // Nothing else is.
    assert_eq!(
        call(&h, "GET", "/api/me", "").await.0,
        StatusCode::UNAUTHORIZED
    );
}

// --- The whole sign-in, with a fake provider --------------------------------

/// `name=value` from an answer's `Set-Cookie` headers.
fn cookie(headers: &HeaderMap, name: &str) -> String {
    headers
        .get_all(header::SET_COOKIE)
        .iter()
        .map(|v| v.to_str().unwrap().split(';').next().unwrap())
        .find(|kv| kv.split('=').next() == Some(name))
        .unwrap_or_else(|| panic!("no {name} in {headers:?}"))
        .to_owned()
}

fn location(headers: &HeaderMap) -> &str {
    headers[header::LOCATION].to_str().unwrap()
}

struct Provider {
    h: Harness,
    fake: Arc<Mutex<Fake>>,
    key: TestKey,
}

impl Provider {
    async fn new() -> Self {
        let fake = Arc::new(Mutex::new(Fake::default()));
        let oidc = live(&serve(fake.clone()).await);
        let key = TestKey::p256();
        fake.lock().unwrap().keys = vec![key.jwk("k1")];
        let h = harness_with(|st| st.oidc = Some(Arc::new(oidc))).await;
        Self { h, fake, key }
    }

    /// Starts a sign-in: its state, nonce and flow cookie.
    async fn start(&self, return_to: &str) -> (String, String, String) {
        let uri = format!("/auth/login?return_to={return_to}");
        let (s, hdr, _) = send(&self.h, "GET", &uri, &[], Body::empty()).await;
        assert_eq!(s, StatusCode::SEE_OTHER);
        let url = reqwest::Url::parse(location(&hdr)).unwrap();
        let param = |name: &str| {
            let found = url.query_pairs().find(|(k, _)| k == name);
            found.unwrap().1.into_owned()
        };
        (param("state"), param("nonce"), cookie(&hdr, FLOW_COOKIE))
    }

    /// The provider's answer to the next exchange: `sub`, for `nonce`.
    fn will_answer(&self, sub: &str, nonce: &str) {
        let mut c = claims();
        c["sub"] = json!(sub);
        c["nonce"] = json!(nonce);
        self.fake.lock().unwrap().token = json!({ "id_token": self.key.sign("k1", &c) });
    }

    async fn callback(&self, query: &str, cookie: &str) -> HeaderMap {
        let uri = format!("/auth/callback?{query}");
        let (s, hdr, _) = send(&self.h, "GET", &uri, &[("cookie", cookie)], Body::empty()).await;
        assert_eq!(s, StatusCode::SEE_OTHER);
        hdr
    }

    async fn sessions(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM sessions")
            .fetch_one(&self.h.state.db)
            .await
            .unwrap()
    }
}

#[tokio::test]
async fn signing_in_makes_an_account_and_returns_to_the_page() {
    let p = Provider::new().await;
    let (state, nonce, flow) = p.start("/s").await;
    p.will_answer("alice", &nonce);
    let hdr = p.callback(&format!("code=c&state={state}"), &flow).await;
    assert_eq!(location(&hdr), "/s");
    let set = hdr.get_all(header::SET_COOKIE).iter();
    let session = set
        .map(|v| v.to_str().unwrap())
        .find(|v| v.starts_with(&format!("{COOKIE}=")))
        .unwrap();
    for part in [
        "; Path=/;",
        "; HttpOnly",
        "; SameSite=Lax",
        "; Secure",
        "; Max-Age=604800",
    ] {
        assert!(session.contains(part), "{part}: {session}");
    }
    let me = cookie(&hdr, COOKIE);
    let (_, b) = call(&p.h, "GET", "/api/me", &me).await;
    assert_eq!(
        (&b["email"], &b["vault"]),
        (&json!("me@example.test"), &json!("setup"))
    );

    // The token itself is nowhere in the database.
    let stored: Vec<u8> = sqlx::query_scalar("SELECT token_hash FROM sessions")
        .fetch_one(&p.h.state.db)
        .await
        .unwrap();
    assert_ne!(stored, me.split_once('=').unwrap().1.as_bytes());

    // The same callback a second time.
    let hdr = p.callback(&format!("code=c&state={state}"), &flow).await;
    assert_eq!(location(&hdr), "/?sign_in=expired");
    assert_eq!(p.sessions().await, 1);
}

#[tokio::test]
async fn a_sign_in_that_is_not_right_makes_no_session() {
    let p = Provider::new().await;
    // Started in another browser (login CSRF), or with someone else's cookie.
    let (state, nonce, _) = p.start("/").await;
    p.will_answer("mallory", &nonce);
    let (_, _, other_flow) = p.start("/").await;
    for cookie in ["", other_flow.as_str()] {
        let hdr = p.callback(&format!("code=c&state={state}"), cookie).await;
        assert_eq!(location(&hdr), "/?sign_in=expired");
    }
    // Cancelled at the provider.
    let (state, _, flow) = p.start("/").await;
    let hdr = p
        .callback(&format!("error=access_denied&state={state}"), &flow)
        .await;
    assert_eq!(location(&hdr), "/?sign_in=denied");
    // An ID token made for another sign-in.
    let (state, _, flow) = p.start("/").await;
    p.will_answer("alice", "another nonce");
    let hdr = p.callback(&format!("code=c&state={state}"), &flow).await;
    assert_eq!(location(&hdr), "/?sign_in=failed");
    assert_eq!(p.sessions().await, 0);
}

#[tokio::test]
async fn return_to_cannot_leave_the_site() {
    let p = Provider::new().await;
    for bad in [
        "https://evil.test",
        "//evil.test",
        "/%09/evil.test",
        "/%5Cevil.test",
    ] {
        let (state, nonce, flow) = p.start(bad).await;
        p.will_answer("alice", &nonce);
        let hdr = p.callback(&format!("code=c&state={state}"), &flow).await;
        assert_eq!(location(&hdr), "/", "{bad}");
    }
}
