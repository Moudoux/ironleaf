//! Secrets through the API. Nothing here runs the sweeper unless it says so.

use std::io::Write;
use std::sync::{Arc, Mutex};

use axum::body::Body;
use axum::http::{HeaderMap, StatusCode, header};
use serde_json::{Value, json};

use super::audit_tests::{Client, log as read_log};
use super::file_tests::{slow_upload, until_stored};
use super::*;
use crate::auth::CSRF_HEADER;
use crate::notify::fake::{Answer, TOKEN, connected, set};
use crate::tests::{
    Harness, PASSPHRASE, PUBLIC_URL, call, harness, harness_with, post_json, send, send_json,
    sign_in, sign_in_unlocked, unlock, user_id,
};
use crate::throttle::{FREE_ATTEMPTS, Limit, RateLimiter};

pub(super) const TEXT: &str = "the launch code is 0000\n<b>&amp;</b> 🍂";
pub(super) const PASSWORD: &str = "an orange leaf";
pub(super) const DAY: i64 = 24 * 3600;

/// `TEXT` for a day, for anyone with the link, with `changes` on top.
pub(super) fn body(changes: Value) -> Value {
    let mut b = json!({ "text": TEXT, "lifetime": DAY, "access": "link" });
    let changes = changes.as_object().cloned().unwrap_or_default();
    b.as_object_mut().unwrap().extend(changes);
    b
}

/// Creates and publishes a secret: its ID and token.
pub(super) async fn share(h: &Harness, cookie: &str, changes: Value) -> (i64, String) {
    let (s, b) = post_json(h, "/api/secrets", cookie, body(changes)).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let id = b["id"].as_i64().unwrap();
    (id, publish(h, cookie, id).await)
}

/// Publishes a draft: its token.
pub(super) async fn publish(h: &Harness, cookie: &str, id: i64) -> String {
    let publish = format!("/api/secrets/{id}/publish");
    let (s, b) = call(h, "POST", &publish, cookie).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let link = b["link"].as_str().unwrap();
    let token = link.strip_prefix(&format!("{PUBLIC_URL}/s#")).unwrap();
    assert_eq!(token.len(), 43);
    token.to_owned()
}

pub(super) async fn open(h: &Harness, cookie: &str, token: &str) -> (StatusCode, Value) {
    post_json(h, "/api/link/open", cookie, json!({ "token": token })).await
}

pub(super) async fn reveal(
    h: &Harness,
    cookie: &str,
    token: &str,
    pass: Option<&str>,
) -> (StatusCode, Value) {
    let body = json!({ "token": token, "password": pass });
    post_json(h, "/api/link/reveal", cookie, body).await
}

pub(super) async fn details(h: &Harness, cookie: &str, id: i64) -> Value {
    let (s, b) = call(h, "GET", &format!("/api/secrets/{id}"), cookie).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b
}

pub(crate) async fn sql(h: &Harness, sql: &str) -> Result<(), sqlx::Error> {
    let sql = sqlx::AssertSqlSafe(sql.to_owned());
    sqlx::raw_sql(sql).execute(&h.state.db).await.map(|_| ())
}

pub(crate) async fn count(h: &Harness, sql: &str) -> i64 {
    let sql = sqlx::AssertSqlSafe(sql.to_owned());
    sqlx::query_scalar(sql)
        .fetch_one(&h.state.db)
        .await
        .unwrap()
}

/// As if every secret had been made `secs` earlier, which the database itself
/// otherwise forbids.
pub(super) async fn age(h: &Harness, secs: i64) {
    let shift = format!(
        "DROP TRIGGER IF EXISTS secrets_never_loosen;
         UPDATE secrets SET created_at = created_at - {secs}, published_at = published_at - {secs},
                            expires_at = expires_at - {secs}, destroyed_at = destroyed_at - {secs}"
    );
    sql(h, &shift).await.unwrap();
}

pub(crate) fn blob_files(h: &Harness) -> usize {
    let dir = h.state.cfg.data_dir.join("blobs");
    std::fs::read_dir(dir).unwrap().count()
}

/// Waits for a request to be stopped in the queue for Argon2, whose one place
/// the test holds.
pub(super) async fn settle() {
    tokio::time::sleep(Duration::from_millis(100)).await;
}

// --- Sharing ---------------------------------------------------------------

#[tokio::test]
async fn a_secret_is_shared_viewed_and_gone_after_its_last_view() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (id, token) = share(&h, &me, json!({ "view_limit": 2, "label": " Wi-Fi\n " })).await;
    let d = details(&h, &me, id).await;
    assert_eq!(
        (&d["state"], &d["label"]),
        (&json!("live"), &json!("Wi-Fi"))
    );
    assert_eq!(d["link"], format!("{PUBLIC_URL}/s#{token}"));
    assert_eq!(
        d["expires_at"].as_i64().unwrap() - d["published_at"].as_i64().unwrap(),
        DAY
    );

    for _ in 0..3 {
        let (s, b) = open(&h, "", &token).await;
        assert_eq!((s, &b["status"]), (StatusCode::OK, &json!("ready")));
        assert_eq!(b["facts"]["last_view"], false);
    }
    assert_eq!(details(&h, &me, id).await["views"], 0, "opening is free");

    let (s, b) = reveal(&h, "", &token, None).await;
    assert_eq!((s, &b["text"]), (StatusCode::OK, &json!(TEXT)));
    assert_eq!(b["last_view"], false);
    let (_, b) = open(&h, "", &token).await;
    assert_eq!(b["facts"]["last_view"], true);
    assert_eq!(blob_files(&h), 1);
    let (_, b) = reveal(&h, "", &token, None).await;
    assert_eq!((&b["text"], &b["last_view"]), (&json!(TEXT), &json!(true)));

    assert_eq!(reveal(&h, "", &token, None).await.0, StatusCode::NOT_FOUND);
    let d = details(&h, &me, id).await;
    assert_eq!(
        (&d["state"], &d["reason"]),
        (&json!("destroyed"), &json!("views"))
    );
    assert_eq!((&d["views"], &d["label"]), (&json!(2), &json!("Wi-Fi")));
    assert_eq!(d["link"], Value::Null);
    assert_eq!(blob_files(&h), 0);
}

#[tokio::test]
async fn text_of_any_allowed_size_comes_back_exactly() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    for text in ["x".into(), "\u{1}".repeat(1 << 20), "é\r\n".repeat(50_000)] {
        let (id, token) = share(&h, &me, json!({ "text": text })).await;
        let (_, b) = reveal(&h, "", &token, None).await;
        assert!(b["text"] == text, "{} bytes", text.len());
        assert_eq!(details(&h, &me, id).await["size"], text.len());
    }
}

#[tokio::test]
async fn the_owner_can_look_without_using_a_view() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (id, token) = share(&h, &me, json!({ "view_limit": 1 })).await;
    let path = format!("/api/secrets/{id}/open");
    for _ in 0..2 {
        let (s, b) = call(&h, "POST", &path, &me).await;
        assert_eq!((s, &b["text"]), (StatusCode::OK, &json!(TEXT)));
    }
    assert_eq!(open(&h, &me, &token).await.1["facts"]["own"], true);
    assert_eq!(open(&h, "", &token).await.1["facts"]["own"], false);
    assert_eq!(reveal(&h, "", &token, None).await.0, StatusCode::OK);
    assert_eq!(call(&h, "POST", &path, &me).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn options_are_checked() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    for bad in [
        json!({ "text": " \n" }),
        json!({ "files": vec![json!({ "name": "a", "size": 1 }); 21] }),
        json!({ "files": [{ "name": "a", "size": 100 << 20 }] }),
        json!({ "files": vec![json!({ "name": "a", "size": u64::MAX }); 2] }),
        json!({ "files": [{ "name": "x".repeat(256), "size": 1 }] }),
        json!({ "text": "x".repeat((1 << 20) + 1) }),
        json!({ "lifetime": 299 }),
        json!({ "lifetime": 30 * DAY + 1 }),
        json!({ "view_limit": 0 }),
        json!({ "view_limit": 1001 }),
        json!({ "password": "1234567" }),
        json!({ "label": "x".repeat(101) }),
        json!({ "access": "everyone" }),
        json!({ "access": "chosen" }),
        json!({ "access": "chosen", "viewers": [uid] }),
        json!({ "access": "chosen", "viewers": [uid + 99] }),
    ] {
        let (s, b) = post_json(&h, "/api/secrets", &me, body(bad.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b} {}", bad.to_string().len());
    }
    assert_eq!(count(&h, "SELECT count(*) FROM secrets").await, 0);
    assert_eq!(blob_files(&h), 0);
}

#[tokio::test]
async fn sharing_needs_an_unlocked_vault() {
    let h = harness().await;
    let me = sign_in(&h, "alice").await;
    let (s, b) = post_json(&h, "/api/secrets", &me, body(json!({}))).await;
    assert_eq!((s, &b["code"]), (StatusCode::LOCKED, &json!("vault_setup")));
    let me = sign_in_unlocked(&h, "bob").await;
    vault::lock(&h.state, user_id(&h, "bob").await).await;
    let (s, b) = post_json(&h, "/api/secrets", &me, body(json!({}))).await;
    assert_eq!(
        (s, &b["code"]),
        (StatusCode::LOCKED, &json!("vault_locked"))
    );
}

#[tokio::test]
async fn drafts_have_no_link_and_do_not_stay() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (_, b) = post_json(&h, "/api/secrets", &me, body(json!({}))).await;
    let id = b["id"].as_i64().unwrap();
    let (_, all) = call(&h, "GET", "/api/secrets", &me).await;
    assert_eq!(all, json!([]));
    let path = format!("/api/secrets/{id}");
    assert_eq!(call(&h, "GET", &path, &me).await.0, StatusCode::NOT_FOUND);

    // Not while something in it is missing.
    let publish = format!("{path}/publish");
    sql(&h, "UPDATE blobs SET stored = 0").await.unwrap();
    assert_eq!(
        call(&h, "POST", &publish, &me).await.0,
        StatusCode::CONFLICT
    );
    sql(&h, "UPDATE blobs SET stored = 1").await.unwrap();
    assert_eq!(call(&h, "POST", &publish, &me).await.0, StatusCode::OK);
    // Nor twice, which would start its life again.
    assert_eq!(
        call(&h, "POST", &publish, &me).await.0,
        StatusCode::NOT_FOUND
    );

    post_json(&h, "/api/secrets", &me, body(json!({}))).await;
    assert_eq!(blob_files(&h), 2);
    sweep(&h.state, rows::DRAFT_TTL).await.unwrap();
    assert_eq!(blob_files(&h), 2, "an hour to publish it");
    sweep(&h.state, 0).await.unwrap();
    assert_eq!(blob_files(&h), 1);
    assert_eq!(details(&h, &me, id).await["state"], "live");
}

#[tokio::test]
async fn only_so_many_secrets_at_once() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    let fill = format!(
        "WITH RECURSIVE n(i) AS (SELECT 1 UNION ALL SELECT i + 1 FROM n WHERE i < {})
         INSERT INTO secrets (owner_id, state, access, has_password, size, lifetime, created_at)
         SELECT {uid}, 'draft', 'link', 0, 1, 60, 0 FROM n",
        MAX_LIVE - 1
    );
    sql(&h, &fill).await.unwrap();
    let (id, _) = share(&h, &me, json!({})).await;
    let (s, _) = post_json(&h, "/api/secrets", &me, body(json!({}))).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    call(&h, "DELETE", &format!("/api/secrets/{id}"), &me).await;
    share(&h, &me, json!({})).await;
}

// --- Who can view ------------------------------------------------------------

#[tokio::test]
async fn only_the_people_it_is_for_can_view_it() {
    let h = harness().await;
    let alice = sign_in_unlocked(&h, "alice").await;
    let (bob, eve) = (sign_in(&h, "bob").await, sign_in(&h, "eve").await);
    let (_, people) = call(&h, "GET", "/api/people", &alice).await;
    let emails: Vec<&str> = people
        .as_array()
        .unwrap()
        .iter()
        .map(|p| p["email"].as_str().unwrap())
        .collect();
    assert_eq!(emails, ["bob@example.test", "eve@example.test"]);

    let chosen = json!({ "access": "chosen", "viewers": [people[0]["id"]] });
    for (options, visitor, want, code) in [
        (json!({}), "", "ready", 200),
        (json!({ "access": "users" }), "", "sign_in", 401),
        (
            json!({ "access": "users" }),
            "__Host-ironleaf=x",
            "sign_in",
            401,
        ),
        (json!({ "access": "users" }), eve.as_str(), "ready", 200),
        (chosen.clone(), "", "sign_in", 401),
        (chosen.clone(), eve.as_str(), "refused", 403),
        (chosen.clone(), bob.as_str(), "ready", 200),
        (chosen.clone(), alice.as_str(), "ready", 200),
    ] {
        let (id, token) = share(&h, &alice, options.clone()).await;
        let (s, b) = open(&h, visitor, &token).await;
        assert_eq!(
            (s, &b["status"]),
            (StatusCode::OK, &json!(want)),
            "{options}"
        );
        assert_eq!(b.get("facts").is_some(), want == "ready", "{options}");
        let (s, b) = reveal(&h, visitor, &token, None).await;
        assert_eq!(s.as_u16(), code, "{options} {b}");
        assert_eq!(b.get("text").is_some(), code == 200);
        let views = details(&h, &alice, id).await["views"].clone();
        assert_eq!(views, i32::from(code == 200));
    }
}

/// PLAN §14: a second user can't see, open or change someone else's secret.
#[tokio::test]
async fn a_second_user_gets_nowhere() {
    let h = harness().await;
    let alice = sign_in_unlocked(&h, "alice").await;
    let bob = sign_in_unlocked(&h, "bob").await;
    let (id, token) = share(&h, &alice, json!({ "label": "private" })).await;
    let (_, b) = post_json(&h, "/api/secrets", &alice, body(json!({}))).await;
    let before = details(&h, &alice, id).await;

    let path = format!("/api/secrets/{id}");
    let change = json!({ "view_limit": 1, "expires_at": crate::db::now() + 60 });
    for (method, path) in [
        ("GET", path.clone()),
        ("PATCH", path.clone()),
        ("DELETE", path.clone()),
        ("POST", format!("{path}/open")),
        ("GET", format!("{path}/log")),
        ("POST", format!("/api/secrets/{}/publish", b["id"])),
        ("DELETE", format!("/api/secrets/{}", b["id"])),
    ] {
        let (s, b) = send_json(&h, method, &path, &bob, change.clone()).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{method} {path}");
        assert_eq!(b, json!({ "error": "not found" }));
        let (s, _) = send_json(&h, method, &path, "", change.clone()).await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{method} {path}");
    }
    assert_eq!(call(&h, "GET", "/api/secrets", &bob).await.1, json!([]));
    assert_eq!(details(&h, &alice, id).await, before);
    assert_eq!(reveal(&h, "", &token, None).await.0, StatusCode::OK);
}

#[tokio::test]
async fn links_have_a_request_limit_of_their_own() {
    let h = harness_with(|st| {
        let limit = Limit {
            burst: 3,
            per_minute: 1,
        };
        st.link_requests = Arc::new(RateLimiter::new(limit, 10));
    })
    .await;
    assert_eq!(open(&h, "", "x").await.0, StatusCode::NOT_FOUND);
    for want in [404, 404, 429, 429] {
        assert_eq!(reveal(&h, "", "x", None).await.0.as_u16(), want);
    }
    let (s, _) = call(&h, "GET", "/api/secrets", "").await;
    assert_eq!(s, StatusCode::UNAUTHORIZED, "nothing else is limited");
}

// --- View limits and passwords, with requests sent at once --------------------

/// PLAN §14: 50 simultaneous reveals of the last view.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_reveals_never_pass_the_limit() {
    let h = Arc::new(harness().await);
    let me = sign_in_unlocked(&h, "alice").await;
    for limit in [1, 3] {
        let (id, token) = share(&h, &me, json!({ "view_limit": limit })).await;
        let all: Vec<_> = (0..50)
            .map(|_| {
                let (h, token) = (h.clone(), token.clone());
                tokio::spawn(async move { reveal(&h, "", &token, None).await })
            })
            .collect();
        let mut seen = 0;
        for one in all {
            match one.await.unwrap() {
                (StatusCode::OK, b) => {
                    assert_eq!(b["text"], TEXT);
                    seen += 1;
                }
                (s, b) => assert_eq!(
                    (s, b),
                    (StatusCode::NOT_FOUND, json!({"error": "not found"}))
                ),
            }
        }
        assert_eq!(seen, limit);
        assert_eq!(details(&h, &me, id).await["views"], limit);
    }
}

#[tokio::test]
async fn a_password_is_needed_and_a_wrong_one_uses_no_view() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (id, token) = share(&h, &me, json!({ "password": PASSWORD, "view_limit": 1 })).await;
    assert_eq!(open(&h, "", &token).await.1["facts"]["password"], true);
    for wrong in [
        None,
        Some(""),
        Some("An orange leaf"),
        Some("an orange leaf "),
    ] {
        let (s, b) = reveal(&h, "", &token, wrong).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{wrong:?}");
        assert!(b.get("text").is_none());
    }
    assert_eq!(details(&h, &me, id).await["views"], 0);
    let (s, b) = reveal(&h, "", &token, Some(PASSWORD)).await;
    assert_eq!((s, &b["text"]), (StatusCode::OK, &json!(TEXT)));
}

/// PLAN §14: simultaneous password guesses.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_password_guesses_are_spaced_out() {
    let h = Arc::new(harness().await);
    let me = sign_in_unlocked(&h, "alice").await;
    let (_, token) = share(&h, &me, json!({ "password": PASSWORD })).await;
    let (_, other) = share(&h, &me, json!({ "password": PASSWORD })).await;
    let all: Vec<_> = (0..30)
        .map(|i| {
            let (h, token) = (h.clone(), token.clone());
            tokio::spawn(async move { reveal(&h, "", &token, Some(&format!("guess {i}"))).await.0 })
        })
        .collect();
    let mut tried = 0;
    for one in all {
        match one.await.unwrap() {
            StatusCode::BAD_REQUEST => tried += 1,
            s => assert_eq!(s, StatusCode::TOO_MANY_REQUESTS),
        }
    }
    assert_eq!(tried, FREE_ATTEMPTS);
    let (s, _) = reveal(&h, "", &token, Some(PASSWORD)).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "even the right one");
    // Guessing at one secret bothers neither another nor a vault.
    assert_eq!(
        reveal(&h, "", &other, Some(PASSWORD)).await.0,
        StatusCode::OK
    );
    vault::lock(&h.state, user_id(&h, "alice").await).await;
    assert_eq!(
        unlock(&h, &me, "passphrase", PASSPHRASE).await.0,
        StatusCode::OK
    );
}

// --- Expiry ------------------------------------------------------------------

/// PLAN §14: expiry with the sweeper stopped.
#[tokio::test]
async fn expiry_holds_without_the_sweeper() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (id, token) = share(&h, &me, json!({})).await;
    age(&h, DAY - 5).await;
    assert_eq!(open(&h, "", &token).await.0, StatusCode::OK);
    age(&h, 5).await;
    assert_eq!(open(&h, "", &token).await.0, StatusCode::NOT_FOUND);
    assert_eq!(reveal(&h, "", &token, None).await.0, StatusCode::NOT_FOUND);
    let path = format!("/api/secrets/{id}");
    let (s, _) = call(&h, "POST", &format!("{path}/open"), &me).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, _) = send_json(&h, "PATCH", &path, &me, json!({ "view_limit": 5 })).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let d = details(&h, &me, id).await;
    assert_eq!(
        (&d["state"], &d["reason"]),
        (&json!("destroyed"), &json!("expired"))
    );
    assert_eq!(
        (&d["link"], &d["destroyed_at"]),
        (&Value::Null, &d["expires_at"])
    );

    // The sweeper really hasn't been here, and now it has.
    let live = "SELECT count(*) FROM secrets WHERE state = 'live' AND cek IS NOT NULL";
    assert_eq!((count(&h, live).await, blob_files(&h)), (1, 1));
    sweep(&h.state, rows::DRAFT_TTL).await.unwrap();
    assert_eq!((count(&h, live).await, blob_files(&h)), (0, 0));
    assert_eq!(details(&h, &me, id).await["reason"], "expired");

    age(&h, 89 * DAY).await;
    sweep(&h.state, rows::DRAFT_TTL).await.unwrap();
    assert_eq!(count(&h, "SELECT count(*) FROM secrets").await, 1);
    age(&h, DAY).await;
    sweep(&h.state, rows::DRAFT_TTL).await.unwrap();
    assert_eq!(count(&h, "SELECT count(*) FROM secrets").await, 0);
}

/// A reveal that has passed every earlier check when the secret ends: while it
/// waits for Argon2, or at its last step, with the text already decrypted.
#[tokio::test]
async fn a_secret_that_ends_during_a_reveal_is_not_shown() {
    let h = Arc::new(harness().await);
    let me = sign_in_unlocked(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    for at in ["the password", "counting"] {
        for how in ["expires", "is revoked"] {
            let (id, token) = share(&h, &me, json!({ "password": PASSWORD })).await;
            let queue = h.state.link_passwords.argon.permits().clone();
            let (mut argon, mut counting) = (None, None);
            match at {
                "counting" => counting = Some(h.state.vaults.transition(uid).await),
                _ => argon = Some(queue.acquire_owned().await.unwrap()),
            }
            let h2 = h.clone();
            let waiting =
                tokio::spawn(async move { reveal(&h2, "", &token, Some(PASSWORD)).await });
            settle().await;
            assert!(!waiting.is_finished(), "held at {at}");
            if how == "expires" {
                age(&h, DAY).await;
            } else {
                let (s, _) = call(&h, "DELETE", &format!("/api/secrets/{id}"), &me).await;
                assert_eq!(s, StatusCode::NO_CONTENT);
            }
            drop((argon.take(), counting.take()));
            let (s, b) = waiting.await.unwrap();
            let gone = (StatusCode::NOT_FOUND, json!({ "error": "not found" }));
            assert_eq!((s, b), gone, "{how} at {at}");
            assert_eq!(details(&h, &me, id).await["views"], 0);
        }
    }
}

/// Its last view was taken between looking it up and reading its text, whose row
/// was still there but whose file is not. That's a dead link, not a fault.
#[tokio::test]
async fn a_text_that_disappears_during_a_reveal_is_a_dead_link() {
    let h = Arc::new(harness().await);
    let me = sign_in_unlocked(&h, "alice").await;
    for (ended, want) in [(true, 404), (false, 500)] {
        let (id, token) = share(&h, &me, json!({ "password": PASSWORD })).await;
        let queue = h.state.link_passwords.argon.permits().clone();
        let held = queue.acquire_owned().await.unwrap();
        let h2 = h.clone();
        let waiting = tokio::spawn(async move { reveal(&h2, "", &token, Some(PASSWORD)).await });
        settle().await;
        let file: String = sqlx::query_scalar("SELECT file FROM blobs WHERE secret_id = ?")
            .bind(id)
            .fetch_one(&h.state.db)
            .await
            .unwrap();
        h.state.blobs.remove(vec![file]).await;
        if ended {
            let end = format!(
                "UPDATE secrets SET state = 'destroyed', cek = NULL, token_hash = NULL,
                        token = NULL, password = NULL, destroyed_at = 0, reason = 'views'
                 WHERE id = {id}"
            );
            sql(&h, &end).await.unwrap();
        }
        drop(held);
        let (s, b) = waiting.await.unwrap();
        assert_eq!(s.as_u16(), want, "{b}");
    }
}

// --- Locking -----------------------------------------------------------------

/// PLAN §14: locking stops reveals.
#[tokio::test]
async fn locking_stops_reveals_even_one_under_way() {
    let h = Arc::new(harness().await);
    let me = sign_in_unlocked(&h, "alice").await;
    let (id, token) = share(&h, &me, json!({ "view_limit": 1, "password": PASSWORD })).await;

    // Past the first check, with the key in hand, waiting for Argon2.
    let queue = h.state.link_passwords.argon.permits().clone();
    let held = queue.acquire_owned().await.unwrap();
    let (h2, t2) = (h.clone(), token.clone());
    let waiting = tokio::spawn(async move { reveal(&h2, "", &t2, Some(PASSWORD)).await });
    settle().await;
    let (s, _) = call(&h, "POST", "/api/vault/lock", &me).await;
    assert_eq!(s, StatusCode::OK);
    drop(held);
    let (s, b) = waiting.await.unwrap();
    assert_eq!(
        (s, &b["code"]),
        (StatusCode::LOCKED, &json!("owner_locked"))
    );
    assert!(b.get("text").is_none());

    let (s, b) = open(&h, "", &token).await;
    assert_eq!((s, &b["status"]), (StatusCode::OK, &json!("locked")));
    let (s, _) = reveal(&h, "", &token, Some(PASSWORD)).await;
    assert_eq!(s, StatusCode::LOCKED);
    // The owner's pages too.
    let path = format!("/api/secrets/{id}");
    for (method, path) in [
        ("GET", "/api/secrets".to_owned()),
        ("GET", path.clone()),
        ("POST", format!("{path}/open")),
    ] {
        let (s, b) = call(&h, method, &path, &me).await;
        assert_eq!(
            (s, &b["code"]),
            (StatusCode::LOCKED, &json!("vault_locked"))
        );
    }

    unlock(&h, &me, "passphrase", PASSPHRASE).await;
    assert_eq!(details(&h, &me, id).await["views"], 0, "no view was used");
    assert_eq!(
        reveal(&h, "", &token, Some(PASSWORD)).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn a_secret_can_be_revoked_while_locked() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (id, token) = share(&h, &me, json!({})).await;
    vault::lock(&h.state, user_id(&h, "alice").await).await;
    let path = format!("/api/secrets/{id}");
    assert_eq!(
        call(&h, "DELETE", &path, &me).await.0,
        StatusCode::NO_CONTENT
    );
    assert_eq!(
        call(&h, "DELETE", &path, &me).await.0,
        StatusCode::NOT_FOUND
    );
    assert_eq!(open(&h, "", &token).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn resetting_a_vault_destroys_its_secrets_only() {
    let h = harness().await;
    let alice = sign_in_unlocked(&h, "alice").await;
    let bob = sign_in_unlocked(&h, "bob").await;
    let (_, gone) = share(&h, &alice, json!({})).await;
    post_json(&h, "/api/secrets", &alice, body(json!({}))).await;
    let (_, kept) = share(&h, &bob, json!({})).await;
    assert_eq!(blob_files(&h), 3);
    let confirm = json!({ "confirm": "alice@example.test" });
    let (s, _) = post_json(&h, "/api/vault/reset", &alice, confirm).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(count(&h, "SELECT count(*) FROM secrets").await, 1);
    assert_eq!(blob_files(&h), 1);
    assert_eq!(open(&h, "", &gone).await.0, StatusCode::NOT_FOUND);
    assert_eq!(reveal(&h, "", &kept, None).await.0, StatusCode::OK);
}

// --- Dead links --------------------------------------------------------------

/// PLAN §14: every kind of dead link gives an identical answer.
#[tokio::test]
async fn every_dead_link_looks_the_same() {
    let h = harness().await;
    let alice = sign_in_unlocked(&h, "alice").await;
    let bob = sign_in_unlocked(&h, "bob").await;
    let secret = json!({ "password": PASSWORD, "view_limit": 1 });
    let mut dead = vec![
        ("never existed", auth::random_token().unwrap()),
        ("nonsense", "'; DROP TABLE secrets".into()),
        ("empty", String::new()),
    ];
    let (_, t) = share(&h, &alice, secret.clone()).await;
    age(&h, DAY).await;
    sweep(&h.state, rows::DRAFT_TTL).await.unwrap();
    dead.push(("expired and swept up", t));
    let (_, t) = share(&h, &alice, secret.clone()).await;
    let (_, for_users) = share(&h, &alice, json!({ "access": "users" })).await;
    age(&h, DAY).await;
    dead.push(("expired", t));
    dead.push(("expired, for signed-in people", for_users));
    let (_, t) = share(&h, &alice, secret.clone()).await;
    assert_eq!(reveal(&h, "", &t, Some(PASSWORD)).await.0, StatusCode::OK);
    dead.push(("used up", t));
    let (id, t) = share(&h, &alice, secret.clone()).await;
    call(&h, "DELETE", &format!("/api/secrets/{id}"), &alice).await;
    dead.push(("revoked", t));
    let (id, t) = share(&h, &alice, secret.clone()).await;
    call(&h, "DELETE", &format!("/api/secrets/{id}"), &alice).await;
    vault::lock(&h.state, user_id(&h, "alice").await).await;
    dead.push(("revoked, and its owner locked", t));
    let (_, t) = share(&h, &bob, secret).await;
    let confirm = json!({ "confirm": "bob@example.test" });
    post_json(&h, "/api/vault/reset", &bob, confirm).await;
    dead.push(("its vault was reset", t));

    let mut first: Option<(StatusCode, HeaderMap, Vec<u8>)> = None;
    for (kind, token) in &dead {
        for cookie in ["", alice.as_str()] {
            for (path, body) in [
                ("/api/link/open", json!({ "token": token })),
                ("/api/link/reveal", json!({ "token": token })),
                (
                    "/api/link/reveal",
                    json!({ "token": token, "password": PASSWORD }),
                ),
                (
                    "/api/link/reveal",
                    json!({ "token": token, "password": "wrong" }),
                ),
            ] {
                let headers = [
                    ("cookie", cookie),
                    (CSRF_HEADER, "1"),
                    ("content-type", "application/json"),
                ];
                let got = send(&h, "POST", path, &headers, Body::from(body.to_string())).await;
                assert_eq!(got.0, StatusCode::NOT_FOUND, "{kind} {path}");
                assert_eq!(got.1[header::CACHE_CONTROL], "no-store");
                assert_eq!(
                    first.get_or_insert_with(|| got.clone()),
                    &got,
                    "{kind} {path}"
                );
            }
        }
    }
}

// --- Nothing on disk ---------------------------------------------------------

#[derive(Clone, Default)]
struct Log(Arc<Mutex<Vec<u8>>>);

impl Write for Log {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Everything the process logs from now on, at any level. For the whole process,
/// since a subscriber for one thread misses what other threads log, and events
/// that another test reached first.
fn capture_log() -> Log {
    let log = Log::default();
    let writer = log.clone();
    let subscriber = tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_writer(move || writer.clone())
        .finish();
    tracing::subscriber::set_global_default(subscriber).expect("only this test captures logs");
    log
}

pub(crate) fn has(haystack: &[u8], needle: &[u8]) -> bool {
    haystack.windows(needle.len()).any(|w| w == needle)
}

/// Every file under `data/`, names included, and whatever else this process
/// holds open that has no name: deleted temporary files and memory files.
pub(crate) fn everything_stored(h: &Harness) -> Vec<u8> {
    let mut out = Vec::new();
    let mut dirs = vec![h.state.cfg.data_dir.clone()];
    while let Some(dir) = dirs.pop() {
        for e in std::fs::read_dir(dir).unwrap() {
            let path = e.unwrap().path();
            out.extend_from_slice(path.as_os_str().as_encoded_bytes());
            if path.is_dir() {
                dirs.push(path);
            } else {
                out.extend(std::fs::read(&path).unwrap());
            }
        }
    }
    for fd in std::fs::read_dir("/proc/self/fd").unwrap().flatten() {
        let target = std::fs::read_link(fd.path()).unwrap_or_default();
        let target = target.to_string_lossy();
        let is_file = std::fs::metadata(fd.path()).is_ok_and(|m| m.is_file());
        if is_file && (target.ends_with("(deleted)") || target.contains("memfd:")) {
            out.extend(std::fs::read(fd.path()).unwrap_or_default());
        }
    }
    out
}

/// PLAN §14: a known marker in everything that is private appears nowhere on
/// disk or in the logs, at any level, nor in what is sent to Switchboard.
#[tokio::test]
async fn no_plaintext_is_ever_stored_or_logged() {
    let log = capture_log();
    let (h, switchboard) = connected().await;
    let me = sign_in_unlocked(&h, "alice").await;
    set(
        &h,
        &me,
        json!({ "token": TOKEN, "switches": { "expired": true } }),
    )
    .await;
    let text = "MARKER-text ".repeat(20_000);
    let contents = "MARKER-contents ".repeat(20_000);
    let options = json!({
        "text": text, "label": "MARKER-label", "password": "MARKER-password",
        "files": [{ "name": "MARKER-name.txt", "type": "text/MARKER", "size": contents.len() }],
    });
    let (_, b) = post_json(&h, "/api/secrets", &me, body(options)).await;
    let id = b["id"].as_i64().unwrap();
    // While it's on its way, too.
    let (to_upload, upload) = slow_upload(&h, &me, id, 0);
    let part = |s: &str| axum::body::Bytes::copy_from_slice(s.as_bytes());
    to_upload.send(part(&contents[..200_000])).await.unwrap();
    until_stored(&h, text.len() as u64 + 100_000).await;
    assert!(!has(&everything_stored(&h), b"MARKER"), "during the upload");
    to_upload.send(part(&contents[200_000..])).await.unwrap();
    drop(to_upload);
    assert_eq!(upload.await.unwrap(), StatusCode::NO_CONTENT);
    let token = publish(&h, &me, id).await;
    assert_eq!(open(&h, "", &token).await.0, StatusCode::OK);
    reveal(&h, "", &token, Some("MARKER-guess")).await;
    let (_, b) = reveal(&h, "", &token, Some("MARKER-password")).await;
    assert!(b["text"] == text, "the marker went through");
    assert_eq!(b["files"][0]["name"], "MARKER-name.txt");
    let own = format!("/api/secrets/{id}/files/0");
    let (_, _, got) = send(&h, "GET", &own, &[("cookie", &me)], Body::empty()).await;
    assert!(got == contents.as_bytes(), "and so did the file's");
    assert_eq!(details(&h, &me, id).await["label"], "MARKER-label");
    call(&h, "POST", &format!("/api/secrets/{id}/open"), &me).await;

    // The same on the clipboard.
    let clip = json!({ "text": text, "lifetime": DAY });
    let (_, b) = post_json(&h, "/api/clips", &me, clip).await;
    let (_, b) = call(&h, "GET", &format!("/api/clips/{}/text", b["id"]), &me).await;
    assert!(b["text"] == text, "a clip's marker went through");
    let file = json!({ "name": "MARKER-clip", "type": "a/MARKER", "size": contents.len() });
    let clip = json!({ "file": file, "lifetime": DAY });
    let (_, b) = post_json(&h, "/api/clips", &me, clip).await;
    let clip = format!("/api/clips/{}/file", b["id"]);
    let headers = [("cookie", me.as_str()), (CSRF_HEADER, "1")];
    let body = Body::from(contents.clone());
    let (s, ..) = send(&h, "PUT", &clip, &headers, body).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let (_, _, got) = send(&h, "GET", &clip, &headers, Body::empty()).await;
    assert!(got == contents.as_bytes(), "and so did its file's");

    // A visitor, with the vault open and locked. Their name is in `users` anyway,
    // until they change it: then only the log has the old one.
    let vera = sign_in(&h, "vera").await;
    let rename = async |name| {
        crate::db::upsert_user(&h.state.db, "https://id.test", "vera", None, Some(name))
            .await
            .unwrap();
        crate::db::empty_wal(&h.state.db).await;
    };
    rename("MARKER-vera").await;
    assert!(has(&everything_stored(&h), b"MARKER-vera"), "it is found");
    // Not a browser that a comment in the schema names.
    let visitor = Client {
        browser: "Mozilla/5.0 (X11; CrOS x86_64) Chrome/150.0 Safari/537.36 Edg/150.0",
        ..Client::new(&h, &vera, "203.0.113.77")
    };
    visitor.open(&token).await;
    visitor.reveal(&token, Some("MARKER-guess")).await;
    visitor.reveal(&token, Some("MARKER-password")).await;
    let uid = user_id(&h, "alice").await;
    vault::lock(&h.state, uid).await;
    visitor.open(&token).await;
    rename("Vera").await;
    let seen = [
        b"MARKER".as_slice(),
        token.as_bytes(),
        b"203.0.113.77",
        b"Edge on ChromeOS",
        // As in an event: the schema has a column that starts with it.
        b"\"wrong_password\"",
    ];
    let stored = everything_stored(&h);
    for private in seen {
        assert!(!has(&stored, private), "on disk while locked");
    }
    unlock(&h, &me, "passphrase", PASSPHRASE).await;
    let all = read_log(&h, &me, id).await;
    let vera = |kind: &str| {
        let mut all = all.iter().filter(|e| e["event"] == kind);
        all.any(|e| {
            e["who"]["person"]["name"] == "MARKER-vera"
                && e["who"]["address"] == "203.0.113.77"
                && e["who"]["device"] == "Edge on ChromeOS"
        })
    };
    for kind in ["opened", "wrong_password", "revealed", "locked"] {
        assert!(vera(kind), "{kind} went through");
    }
    while visitor.open("no such link").await != StatusCode::TOO_MANY_REQUESTS {}

    // Everything Switchboard was sent, and it was something of each kind.
    let guess = async || reveal(&h, "", &token, Some("MARKER-guess")).await.0;
    for _ in 0..5 {
        assert_eq!(guess().await, StatusCode::BAD_REQUEST);
    }
    let (_, gone) = share(&h, &me, json!({ "label": "MARKER-2", "view_limit": 1 })).await;
    reveal(&h, "", &gone, None).await;
    // As if the wait after five guesses were over.
    h.state.link_passwords.attempts.clear(id);
    switchboard.answers(Answer::Status(400));
    let (s, _) = reveal(&h, "", &token, Some("MARKER-password")).await;
    assert_eq!(s, StatusCode::OK);
    let sent = switchboard.take(6).await;
    let of = |kind: &str| sent.iter().any(|g| g.json["data"]["event"] == kind);
    assert!(of("viewed") && of("last-view") && of("waiting") && of("wrong-passwords"));
    for g in &sent {
        assert!(has(&g.raw, TOKEN.as_bytes()), "all of it is searched");
        for private in seen[..4].iter().chain(&[gone.as_bytes(), b"vera", b"Edge"]) {
            assert!(!has(&g.raw, private), "{}", g.json);
        }
    }

    for when in ["live", "revoked"] {
        let stored = everything_stored(&h);
        // What is readable on disk is found, so the search works.
        assert!(has(&stored, b"alice@example.test"), "{when}");
        let log = log.0.lock().unwrap().clone();
        for said in [
            "published a secret",
            "throttled a link",
            "a notification was not sent",
        ] {
            assert!(has(&log, said.as_bytes()), "{said}, {when}");
        }
        for private in seen.into_iter().chain([TOKEN.as_bytes()]) {
            assert!(!has(&stored, private), "on disk while {when}");
            assert!(!has(&log, private), "in the log while {when}");
        }
        call(&h, "DELETE", &format!("/api/secrets/{id}"), &me).await;
    }
}

/// Destroying a secret takes its sealed keys off the disk, the write-ahead log
/// included: someone who opens the vault later still can't open it.
#[tokio::test]
async fn destroyed_keys_leave_the_disk() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    for how in ["views", "revoked", "expired"] {
        let (id, token) = share(&h, &me, json!({ "password": PASSWORD, "view_limit": 1 })).await;
        let keys: (Vec<u8>, Vec<u8>, Vec<u8>, Vec<u8>) =
            sqlx::query_as("SELECT cek, token, token_hash, password FROM secrets WHERE id = ?")
                .bind(id)
                .fetch_one(&h.state.db)
                .await
                .unwrap();
        let keys = [keys.0, keys.1, keys.2, keys.3];
        let stored = everything_stored(&h);
        assert!(keys.iter().all(|k| has(&stored, k)), "they were there");
        match how {
            "views" => assert_eq!(
                reveal(&h, "", &token, Some(PASSWORD)).await.0,
                StatusCode::OK
            ),
            "revoked" => {
                call(&h, "DELETE", &format!("/api/secrets/{id}"), &me).await;
            }
            _ => {
                age(&h, DAY).await;
                sweep(&h.state, rows::DRAFT_TTL).await.unwrap();
            }
        }
        assert_eq!(details(&h, &me, id).await["reason"], how);
        let stored = everything_stored(&h);
        for (i, key) in keys.iter().enumerate() {
            assert!(!has(&stored, key), "{how}: key {i} is still there");
        }
        assert_eq!(blob_files(&h), 0, "{how}");
    }
}

#[tokio::test]
async fn blobs_nobody_owns_are_swept_up() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (_, token) = share(&h, &me, json!({})).await;
    h.state.blobs.write("leftover", vec![1]).await.unwrap();
    assert_eq!(blob_files(&h), 2);
    sweep(&h.state, rows::DRAFT_TTL).await.unwrap();
    assert_eq!(blob_files(&h), 1);
    assert_eq!(reveal(&h, "", &token, None).await.0, StatusCode::OK);
}

// --- Only ever tighter ---------------------------------------------------------

#[tokio::test]
async fn an_owner_can_only_tighten() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (id, token) = share(&h, &me, json!({})).await;
    let path = format!("/api/secrets/{id}");
    let d = details(&h, &me, id).await;
    let (now, end) = (crate::db::now(), d["expires_at"].as_i64().unwrap());
    assert_eq!(d["view_limit"], Value::Null);
    reveal(&h, "", &token, None).await;
    for (change, want) in [
        (json!({ "expires_at": end }), 400),
        (json!({ "expires_at": end + 1 }), 400),
        (json!({ "expires_at": now }), 400),
        (json!({ "view_limit": 1 }), 400),
        (json!({ "view_limit": 10 }), 200),
        (json!({ "view_limit": 10 }), 400),
        (json!({ "view_limit": 11 }), 400),
        (json!({ "view_limit": 2, "expires_at": end + 1 }), 400),
        (json!({ "view_limit": 2, "expires_at": now + 600 }), 200),
    ] {
        let (s, b) = send_json(&h, "PATCH", &path, &me, change.clone()).await;
        assert_eq!(s.as_u16(), want, "{change} {b}");
    }
    let d = details(&h, &me, id).await;
    assert_eq!(
        (&d["view_limit"], &d["expires_at"]),
        (&json!(2), &json!(now + 600))
    );
    let (_, b) = reveal(&h, "", &token, None).await;
    assert_eq!(b["last_view"], true);
}

/// Not changed and then refused: the answer needs the key.
#[tokio::test]
async fn tightening_while_locked_changes_nothing() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (id, _) = share(&h, &me, json!({})).await;
    vault::lock(&h.state, user_id(&h, "alice").await).await;
    let path = format!("/api/secrets/{id}");
    let (s, _) = send_json(&h, "PATCH", &path, &me, json!({ "view_limit": 5 })).await;
    assert_eq!(s, StatusCode::LOCKED);
    unlock(&h, &me, "passphrase", PASSPHRASE).await;
    assert_eq!(details(&h, &me, id).await["view_limit"], Value::Null);
}

/// The same rules in the database, whatever the code does.
#[tokio::test]
async fn the_database_refuses_to_loosen_anything() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    sign_in(&h, "bob").await;
    let bob = user_id(&h, "bob").await;
    let (a, _) = share(&h, &me, json!({ "view_limit": 5, "password": PASSWORD })).await;
    let (b, _) = share(&h, &me, json!({})).await;
    call(&h, "DELETE", &format!("/api/secrets/{b}"), &me).await;
    let uid = user_id(&h, "alice").await;
    let insert = "INSERT INTO secrets (owner_id, state, access, has_password, size, created_at,
                                       lifetime, published_at, expires_at, cek, token_hash, token)";
    for bad in [
        format!("UPDATE secrets SET expires_at = expires_at + 1 WHERE id = {a}"),
        format!("UPDATE secrets SET published_at = published_at + 1 WHERE id = {a}"),
        format!("UPDATE secrets SET view_limit = 6 WHERE id = {a}"),
        format!("UPDATE secrets SET view_limit = NULL WHERE id = {a}"),
        format!("UPDATE secrets SET views = 6 WHERE id = {a}"),
        format!("UPDATE secrets SET views = -1 WHERE id = {a}"),
        format!("UPDATE secrets SET password = NULL, has_password = 0 WHERE id = {a}"),
        format!("UPDATE secrets SET password = x'00' WHERE id = {a}"),
        format!("UPDATE secrets SET access = 'users' WHERE id = {a}"),
        format!("UPDATE secrets SET state = 'destroyed' WHERE id = {a}"),
        format!("UPDATE secrets SET cek = NULL WHERE id = {a}"),
        format!(
            "UPDATE secrets SET state = 'draft', published_at = NULL, expires_at = NULL WHERE id = {a}"
        ),
        format!("INSERT INTO secret_viewers VALUES ({a}, {bob})"),
        format!("UPDATE secrets SET cek = x'00' WHERE id = {b}"),
        format!(
            "UPDATE secrets SET state = 'live', cek = x'00', token_hash = x'00', token = x'00',
                        destroyed_at = NULL, reason = NULL WHERE id = {b}"
        ),
        format!(
            "{insert} VALUES ({uid}, 'live', 'link', 0, 1, 0, 60, 0, NULL, x'00', x'01', x'02')"
        ),
        format!(
            "{insert} VALUES ({uid}, 'live', 'link', 0, 1, 0, 60, 0, 2592001, x'00', x'01', x'02')"
        ),
        format!("{insert} VALUES ({bob}, 'live', 'link', 0, 1, 0, 60, 0, 60, x'00', x'01', x'02')"),
    ] {
        assert!(sql(&h, &bad).await.is_err(), "{bad}");
    }
    let good = format!(
        "{insert} VALUES ({uid}, 'live', 'link', 0, 1, 0, 60, 0, 2592000, x'00', x'01', x'02')"
    );
    sql(&h, &good).await.unwrap();
    sql(
        &h,
        &format!("UPDATE secrets SET view_limit = 4, expires_at = expires_at - 1 WHERE id = {a}"),
    )
    .await
    .unwrap();
}
