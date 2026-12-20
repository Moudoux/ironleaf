//! `GET /api/attention` through the real router, with a fake provider and a
//! signing key made here.

use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{HeaderMap, StatusCode, header};
use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use serde_json::{Value, json};

use super::PATH;
use crate::auth::CSRF_HEADER;
use crate::auth::oidc::tests::{Fake, ISS, TestKey, claims, live, serve};
use crate::config::AttentionConfig;
use crate::tests::{Harness, harness, harness_with, post_json, send};
use crate::{db, vault};

const AUDIENCE: &str = "https://devops.example.test/attention";
const ORIGIN: &str = "https://devops.example.test";
const KID: &str = "k1";

struct Setup {
    h: Harness,
    key: TestKey,
}

fn now() -> i64 {
    db::now()
}

/// The router with the attention route on, and a provider at `base`.
async fn harness_at(base: &str) -> Harness {
    let oidc = live(base);
    harness_with(|st| {
        st.oidc = Some(Arc::new(oidc));
        let mut cfg = (*st.cfg).clone();
        cfg.attention = Some(AttentionConfig {
            audience: AUDIENCE.into(),
            origin: ORIGIN.into(),
        });
        st.cfg = Arc::new(cfg);
    })
    .await
}

async fn setup() -> Setup {
    let fake = Arc::new(Mutex::new(Fake::default()));
    let key = TestKey::p256();
    fake.lock().unwrap().keys = vec![key.jwk(KID)];
    let h = harness_at(&serve(fake).await).await;
    Setup { h, key }
}

/// The claims of an access token as Pocket ID makes them, for `sub`.
fn access(sub: &str) -> Value {
    json!({
        "iss": ISS, "aud": AUDIENCE, "sub": sub, "client_id": "devops.example.test",
        "scope": "attention.read", "scp": ["attention.read"],
        "iat": now(), "exp": now() + 300, "jti": "j1",
    })
}

fn b64(data: impl AsRef<[u8]>) -> String {
    URL_SAFE_NO_PAD.encode(data)
}

impl Setup {
    fn token_with(&self, header: Value, claims: &Value) -> String {
        self.key.sign_with(&header, claims)
    }

    fn token(&self, claims: &Value) -> String {
        let header = json!({ "alg": "ES256", "kid": KID, "typ": "at+jwt" });
        self.token_with(header, claims)
    }

    fn token_for(&self, sub: &str) -> String {
        self.token(&access(sub))
    }

    /// `GET /api/attention` from the landing page, with `token`.
    async fn ask(&self, token: &str) -> (StatusCode, HeaderMap, Value) {
        let auth = format!("Bearer {token}");
        self.ask_with(&[("authorization", &auth), ("origin", ORIGIN)])
            .await
    }

    async fn ask_with(&self, headers: &[(&str, &str)]) -> (StatusCode, HeaderMap, Value) {
        let (s, h, b) = send(&self.h, "GET", PATH, headers, Body::empty()).await;
        (s, h, serde_json::from_slice(&b).unwrap_or_default())
    }

    /// The actions for `sub`, which must be answered.
    async fn actions(&self, sub: &str) -> Value {
        let (s, _, b) = self.ask(&self.token_for(sub)).await;
        assert_eq!(s, StatusCode::OK, "{sub}: {b}");
        b
    }

    /// An account of the provider's, signed in to Ironleaf: its ID and cookie.
    async fn user(&self, issuer: &str, sub: &str) -> (i64, String) {
        let uid = db::upsert_user(&self.h.state.db, issuer, sub, None, None)
            .await
            .unwrap();
        let token = format!("session-of-{sub}-at-{issuer}");
        db::create_session(
            &self.h.state.db,
            &crate::auth::hash(&token),
            uid,
            None,
            3600,
        )
        .await
        .unwrap();
        (uid, format!("__Host-ironleaf={token}"))
    }

    async fn set_up_vault(&self, cookie: &str) {
        let body = json!({ "passphrase": crate::tests::PASSPHRASE });
        let (s, b) = post_json(&self.h, "/api/vault/passphrase", cookie, body).await;
        assert_eq!(s, StatusCode::OK, "{b}");
    }

    async fn users(&self) -> i64 {
        sqlx::query_scalar("SELECT count(*) FROM users")
            .fetch_one(&self.h.state.db)
            .await
            .unwrap()
    }
}

fn locked() -> Value {
    json!({ "actions": [{
        "id": "vault_locked",
        "title": "Unlock your secrets",
        "detail": "Your links are offline until you do",
        "path": "/",
    }] })
}

fn none() -> Value {
    json!({ "actions": [] })
}

/// CORS for the landing page, and never stored.
fn assert_for_the_page(h: &HeaderMap, what: &str) {
    assert_eq!(h[header::ACCESS_CONTROL_ALLOW_ORIGIN], ORIGIN, "{what}");
    assert_not_shared(h, what);
}

/// `Vary: Origin` and `no-store`, but no CORS grant.
fn assert_not_shared(h: &HeaderMap, what: &str) {
    assert!(
        h.get_all(header::VARY).iter().any(|v| v == "Origin"),
        "{what}: {h:?}"
    );
    assert!(
        !h.contains_key(header::ACCESS_CONTROL_ALLOW_CREDENTIALS),
        "{what}"
    );
    assert_eq!(h[header::CACHE_CONTROL], "no-store", "{what}");
}

#[tokio::test]
async fn each_vault_state() {
    let t = setup().await;
    let (uid, cookie) = t.user(ISS, "alice").await;
    // Someone who only views secrets has no vault, and needs none.
    assert_eq!(t.actions("alice").await, none(), "setup");
    t.set_up_vault(&cookie).await;
    assert_eq!(t.actions("alice").await, none(), "unlocked");
    vault::lock(&t.h.state, uid).await;
    let (s, h, b) = t.ask(&t.token_for("alice")).await;
    assert_eq!((s, b), (StatusCode::OK, locked()), "locked");
    assert_for_the_page(&h, "200");
    assert_eq!(h[header::CONTENT_TYPE], "application/json");
}

#[tokio::test]
async fn users_are_matched_on_issuer_and_sub_and_never_made() {
    let t = setup().await;
    let (alice, a) = t.user(ISS, "alice").await;
    let (_, b) = t.user(ISS, "bob").await;
    // The same sub at another provider is someone else.
    let (carol, c) = t.user("https://other.example.test", "carol").await;
    for cookie in [&a, &b, &c] {
        t.set_up_vault(cookie).await;
    }
    vault::lock(&t.h.state, alice).await;
    vault::lock(&t.h.state, carol).await;
    // Neither sees the other's state.
    assert_eq!(t.actions("alice").await, locked());
    assert_eq!(t.actions("bob").await, none());
    assert_eq!(t.actions("carol").await, none());
    let before = t.users().await;
    assert_eq!(t.actions("nobody").await, none());
    assert_eq!(t.users().await, before, "no account is made");
}

#[tokio::test]
async fn bad_tokens_are_refused_alike() {
    let t = setup().await;
    let (uid, cookie) = t.user(ISS, "alice").await;
    t.set_up_vault(&cookie).await;
    vault::lock(&t.h.state, uid).await;
    // The keys are fetched now, so an unknown key ID is a 401, not a 503.
    assert_eq!(t.actions("alice").await, locked());

    let with = |k: &str, v: Value| {
        let mut c = access("alice");
        c[k] = v;
        t.token(&c)
    };
    let without = |k: &str| {
        let mut c = access("alice");
        c.as_object_mut().unwrap().remove(k);
        t.token(&c)
    };
    let typ = |typ: Value| {
        let mut h = json!({ "alg": "ES256", "kid": KID });
        if !typ.is_null() {
            h["typ"] = typ;
        }
        t.token_with(h, &access("alice"))
    };
    let no_scope = {
        let mut c = access("alice");
        c.as_object_mut().unwrap().remove("scope");
        c.as_object_mut().unwrap().remove("scp");
        t.token(&c)
    };
    let scopes = |scope: Value, scp: Value| {
        let mut c = access("alice");
        c["scope"] = scope;
        c["scp"] = scp;
        t.token(&c)
    };
    let good = t.token_for("alice");
    let parts: Vec<&str> = good.split('.').collect();
    let tampered = {
        let mut c = access("alice");
        c["aud"] = json!("https://devops.example.test/other");
        format!("{}.{}.{}", parts[0], b64(c.to_string()), parts[2])
    };
    let unsigned = format!("{}.{}.", b64(r#"{"alg":"none","typ":"at+jwt"}"#), parts[1]);
    let hs256 = {
        let mut h = jsonwebtoken::Header::new(jsonwebtoken::Algorithm::HS256);
        h.typ = Some("at+jwt".into());
        h.kid = Some(KID.into());
        let secret = t.key.jwk(KID)["x"].as_str().unwrap().to_owned();
        let k = jsonwebtoken::EncodingKey::from_secret(secret.as_bytes()).unwrap();
        jsonwebtoken::encode(&h, &access("alice"), &k).unwrap()
    };
    // A real ID token for Ironleaf's own sign-in, and one dressed as an
    // access token.
    let mut id = claims();
    id["sub"] = json!("alice");
    let id_token = t.key.sign(KID, &id);
    let id_as_access = t.token(&id);
    let mut id_for_us = id.clone();
    id_for_us["aud"] = json!(AUDIENCE);
    let id_token_for_us = t.key.sign(KID, &id_for_us);

    let cases = [
        (
            "another key, same kid",
            TestKey::p256().sign_with(
                &json!({ "alg": "ES256", "kid": KID, "typ": "at+jwt" }),
                &access("alice"),
            ),
        ),
        (
            "unknown kid",
            t.token_with(
                json!({ "alg": "ES256", "kid": "k2", "typ": "at+jwt" }),
                &access("alice"),
            ),
        ),
        ("tampered", tampered),
        ("alg none", unsigned),
        ("HS256 with the public key", hs256),
        (
            "wrong issuer",
            with("iss", json!("https://evil.example.test")),
        ),
        ("issuer with a slash", with("iss", json!(format!("{ISS}/")))),
        ("no issuer", without("iss")),
        ("wrong audience", with("aud", json!("ironleaf"))),
        (
            "audience with a slash",
            with("aud", json!(format!("{AUDIENCE}/"))),
        ),
        ("extra audience", with("aud", json!([AUDIENCE, ISS]))),
        ("audience twice", with("aud", json!([AUDIENCE, AUDIENCE]))),
        ("empty audience", with("aud", json!([]))),
        ("no audience", without("aud")),
        ("no scope", no_scope),
        (
            "another scope",
            scopes(json!("attention.write"), json!(["openid"])),
        ),
        (
            "a scope that only starts the same",
            scopes(json!("attention.readx"), json!(["attention.reader"])),
        ),
        ("expired", with("exp", json!(now() - 3600))),
        ("no exp", without("exp")),
        ("not yet valid", with("nbf", json!(now() + 3600))),
        ("no sub", without("sub")),
        ("empty sub", with("sub", json!(""))),
        ("type JWT", typ(json!("JWT"))),
        ("type application/jwt", typ(json!("application/jwt"))),
        ("no type", typ(Value::Null)),
        ("an ID token", id_token),
        ("an ID token typed at+jwt", id_as_access),
        ("an ID token for the audience", id_token_for_us),
        ("garbage", "not.a.jwt".into()),
    ];
    let (_, _, refused) = t.ask_with(&[("origin", ORIGIN)]).await;
    assert_eq!(refused, json!({ "error": "not signed in" }));
    for (name, token) in cases {
        let (s, h, b) = t.ask(&token).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{name} must be refused");
        assert_eq!(b, refused, "{name}: says nothing of why");
        assert_for_the_page(&h, name);
    }
    for (name, auth) in [
        ("no token", None),
        ("Basic", Some(format!("Basic {good}"))),
        ("Bearer alone", Some("Bearer".into())),
        ("Bearer and a space", Some("Bearer ".into())),
        ("two tokens", Some(format!("Bearer {good} {good}"))),
        ("no scheme", Some(good.clone())),
    ] {
        let auth = auth.unwrap_or_default();
        let headers: &[(&str, &str)] = if auth.is_empty() {
            &[("origin", ORIGIN)]
        } else {
            &[("origin", ORIGIN), ("authorization", &auth)]
        };
        let (s, h, b) = t.ask_with(headers).await;
        assert_eq!((s, &b), (StatusCode::UNAUTHORIZED, &refused), "{name}");
        assert_for_the_page(&h, name);
    }
    let bearer = format!("Bearer {good}");
    let two = [
        ("authorization", bearer.as_str()),
        ("authorization", bearer.as_str()),
    ];
    assert_eq!(
        t.ask_with(&two).await.0,
        StatusCode::UNAUTHORIZED,
        "two headers"
    );
}

#[tokio::test]
async fn what_the_spec_allows_is_accepted() {
    let t = setup().await;
    let (uid, cookie) = t.user(ISS, "alice").await;
    t.set_up_vault(&cookie).await;
    vault::lock(&t.h.state, uid).await;
    let with = |k: &str, v: Value| {
        let mut c = access("alice");
        c[k] = v;
        t.token(&c)
    };
    let only = |keep: &str, v: Value| {
        let mut c = access("alice");
        let other = if keep == "scope" { "scp" } else { "scope" };
        c.as_object_mut().unwrap().remove(other);
        c[keep] = v;
        t.token(&c)
    };
    let typ = |typ: &str| {
        t.token_with(
            json!({ "alg": "ES256", "kid": KID, "typ": typ }),
            &access("alice"),
        )
    };
    for (name, token) in [
        ("audience in a list of one", with("aud", json!([AUDIENCE]))),
        ("scope only", only("scope", json!("openid attention.read"))),
        ("scp only", only("scp", json!(["attention.read"]))),
        ("scp as text", only("scp", json!("attention.read"))),
        ("type with application/", typ("application/at+jwt")),
        ("type in capitals", typ("AT+JWT")),
        ("nbf in the past", with("nbf", json!(now() - 10))),
        (
            "no kid",
            t.token_with(json!({ "alg": "ES256", "typ": "at+jwt" }), &access("alice")),
        ),
    ] {
        let (s, _, b) = t.ask(&token).await;
        assert_eq!((s, b), (StatusCode::OK, locked()), "{name}");
    }
    let auth = format!("bearer {}", t.token_for("alice"));
    let (s, _, b) = t.ask_with(&[("authorization", &auth)]).await;
    assert_eq!((s, b), (StatusCode::OK, locked()), "lowercase scheme");
}

#[tokio::test]
async fn cookies_are_ignored_and_nothing_is_touched() {
    let t = setup().await;
    let (alice, a) = t.user(ISS, "alice").await;
    let (_, b) = t.user(ISS, "bob").await;
    t.set_up_vault(&a).await;
    t.set_up_vault(&b).await;
    vault::lock(&t.h.state, alice).await;
    sqlx::query("UPDATE sessions SET last_used_at = 0")
        .execute(&t.h.state.db)
        .await
        .unwrap();
    let last_used = || async {
        sqlx::query_scalar::<_, i64>("SELECT max(last_used_at) FROM sessions")
            .fetch_one(&t.h.state.db)
            .await
            .unwrap()
    };

    let (s, _, _) = t.ask_with(&[("cookie", &a), ("origin", ORIGIN)]).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "a session alone");
    // Alice's cookie with Bob's token: Bob's answer.
    let auth = format!("Bearer {}", t.token_for("bob"));
    let (s, _, body) = t
        .ask_with(&[("cookie", &a), ("authorization", &auth)])
        .await;
    assert_eq!((s, body), (StatusCode::OK, none()));
    assert_eq!(t.actions("alice").await, locked());
    assert_eq!(last_used().await, 0, "no session was touched");

    // The control: the API proper does touch the session.
    let (s, _) = crate::tests::call(&t.h, "GET", "/api/me", &a).await;
    assert_eq!(s, StatusCode::OK);
    assert_ne!(last_used().await, 0);
}

#[tokio::test]
async fn the_token_is_refused_on_every_other_route() {
    let t = setup().await;
    let (uid, cookie) = t.user(ISS, "alice").await;
    t.set_up_vault(&cookie).await;
    let auth = format!("Bearer {}", t.token_for("alice"));
    // It works where it belongs.
    assert_eq!(t.actions("alice").await, none());
    for (method, path) in [
        ("GET", "/api/me"),
        ("GET", "/api/vault"),
        ("GET", "/api/sessions"),
        ("GET", "/api/secrets"),
        ("GET", "/api/limits"),
        ("GET", "/api/people"),
        ("GET", "/api/settings/notifications"),
        ("POST", "/api/vault/lock"),
        ("POST", "/auth/logout"),
    ] {
        let headers = [
            ("authorization", auth.as_str()),
            (CSRF_HEADER, "1"),
            ("origin", ORIGIN),
        ];
        let (s, h, _) = send(&t.h, method, path, &headers, Body::empty()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{method} {path}");
        assert!(
            !h.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            "{method} {path}"
        );
    }
    assert!(t.h.state.vaults.get(uid).is_some(), "still unlocked");
}

#[tokio::test]
async fn cors_is_for_the_landing_page_and_this_route_only() {
    let t = setup().await;
    let token = t.token_for("alice");
    let auth = format!("Bearer {token}");
    let preflight = |origin: &'static str| {
        let headers = [
            ("origin", origin),
            ("access-control-request-method", "GET"),
            ("access-control-request-headers", "authorization"),
        ];
        let h = &t.h;
        async move { send(h, "OPTIONS", PATH, &headers, Body::empty()).await }
    };

    // The preflight needs no token, and no CSRF header.
    let (s, h, body) = preflight(ORIGIN).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert!(body.is_empty());
    assert_eq!(h[header::ACCESS_CONTROL_ALLOW_METHODS], "GET");
    assert_eq!(h[header::ACCESS_CONTROL_ALLOW_HEADERS], "authorization");
    assert_for_the_page(&h, "preflight");

    // A 200 and a 401 for the page.
    let (s, h, _) = t.ask(&token).await;
    assert_eq!(s, StatusCode::OK);
    assert_for_the_page(&h, "200");
    let (s, h, _) = t.ask("bad").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
    assert_for_the_page(&h, "401");
    let (s, h, _) = send(&t.h, "POST", PATH, &[("origin", ORIGIN)], Body::empty()).await;
    assert_eq!(s, StatusCode::METHOD_NOT_ALLOWED);
    assert_for_the_page(&h, "405");

    // Any other origin is told nothing, though the answer is the same.
    for origin in [
        "https://evil.example.test",
        "https://devops.example.test.evil.test",
        "http://devops.example.test",
        "https://devops.example.test:443",
        "null",
    ] {
        let (s, h, _) = t
            .ask_with(&[("authorization", &auth), ("origin", origin)])
            .await;
        assert_eq!(s, StatusCode::OK, "{origin}");
        assert!(
            !h.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            "{origin}"
        );
        assert_not_shared(&h, origin);
        let (s, h, _) = preflight(origin).await;
        assert_eq!(s, StatusCode::NO_CONTENT, "{origin}");
        assert!(
            !h.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN),
            "{origin}"
        );
    }
    // Without an Origin header.
    let (_, h, _) = t.ask_with(&[("authorization", &auth)]).await;
    assert!(!h.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
    assert_not_shared(&h, "no origin");

    // No other route gets CORS headers, not even a preflight.
    for (method, path) in [
        ("GET", "/api/me"),
        ("OPTIONS", "/api/me"),
        ("GET", "/healthz"),
        ("GET", "/api/nope"),
    ] {
        let (_, h, _) = send(&t.h, method, path, &[("origin", ORIGIN)], Body::empty()).await;
        for name in [
            header::ACCESS_CONTROL_ALLOW_ORIGIN,
            header::ACCESS_CONTROL_ALLOW_METHODS,
            header::ACCESS_CONTROL_ALLOW_HEADERS,
            header::ACCESS_CONTROL_ALLOW_CREDENTIALS,
        ] {
            assert!(!h.contains_key(&name), "{method} {path} {name}");
        }
    }
}

#[tokio::test]
async fn a_provider_that_cannot_be_reached_is_a_503() {
    // A port that was just free: nothing answers there.
    let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let base = format!("http://{}", listener.local_addr().unwrap());
    drop(listener);
    let h = harness_at(&base).await;
    let t = Setup {
        h,
        key: TestKey::p256(),
    };
    let (s, h, b) = t.ask(&t.token_for("alice")).await;
    assert_eq!(s, StatusCode::SERVICE_UNAVAILABLE, "{b}");
    assert_for_the_page(&h, "503");
    // A token that can't even be read is still a 401.
    assert_eq!(t.ask("bad").await.0, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn without_the_settings_the_route_is_a_404() {
    let h = harness().await;
    for method in ["GET", "OPTIONS", "POST"] {
        let (s, hdr, _) = send(&h, method, PATH, &[("origin", ORIGIN)], Body::empty()).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{method}");
        assert!(!hdr.contains_key(header::ACCESS_CONTROL_ALLOW_ORIGIN));
    }
}
