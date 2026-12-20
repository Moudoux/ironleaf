//! The audit log through the API (docs/PLAN.md §9).

use std::net::SocketAddr;
use std::sync::Arc;

use axum::body::Body;
use axum::extract::ConnectInfo;
use axum::http::{Request, StatusCode, header};
use serde_json::{Value, json};
use tower::ServiceExt;

use super::audit::MAX_EVENTS;
use super::tests::*;
use super::*;
use crate::auth::CSRF_HEADER;
use crate::db::{events, now};
use crate::tests::{
    Harness, PASSPHRASE, call, harness, harness_with, post_json, sign_in, sign_in_unlocked, unlock,
    user_id,
};

const FIREFOX: &str = "Mozilla/5.0 (X11; Linux x86_64; rv:150.0) Gecko/20100101 Firefox/150.0";
const SAFARI: &str = "Mozilla/5.0 (iPhone; CPU iPhone OS 19_0 like Mac OS X) Version/19 Safari/604";

/// Someone at an address, in a browser.
#[derive(Clone, Copy)]
pub(super) struct Client<'a> {
    pub h: &'a Harness,
    pub cookie: &'a str,
    pub ip: &'a str,
    pub browser: &'a str,
}

impl<'a> Client<'a> {
    pub fn new(h: &'a Harness, cookie: &'a str, ip: &'a str) -> Self {
        Self {
            h,
            cookie,
            ip,
            browser: FIREFOX,
        }
    }

    /// The answer's status, cookie and JSON.
    pub async fn ask(&self, method: &str, uri: &str, body: Value) -> (StatusCode, String, Value) {
        let mut req = Request::builder()
            .method(method)
            .uri(uri)
            .header("cookie", self.cookie)
            .header("user-agent", self.browser)
            .header(CSRF_HEADER, "1")
            .header("content-type", "application/json")
            .body(Body::from(body.to_string()))
            .unwrap();
        let peer = SocketAddr::new(self.ip.parse().unwrap(), 4711);
        req.extensions_mut().insert(ConnectInfo(peer));
        let (parts, body) = self.h.app.clone().oneshot(req).await.unwrap().into_parts();
        let body = axum::body::to_bytes(body, 1 << 23).await.unwrap();
        let set = parts.headers.get(header::SET_COOKIE);
        let cookie = set.map_or("", |v| v.to_str().unwrap().split(';').next().unwrap());
        let json = serde_json::from_slice(&body).unwrap_or_default();
        (parts.status, cookie.to_owned(), json)
    }

    pub async fn open(&self, token: &str) -> StatusCode {
        let body = json!({ "token": token });
        self.ask("POST", "/api/link/open", body).await.0
    }

    pub async fn reveal(&self, token: &str, password: Option<&str>) -> StatusCode {
        let body = json!({ "token": token, "password": password });
        self.ask("POST", "/api/link/reveal", body).await.0
    }
}

/// A secret's log as its owner gets it, newest first.
pub(super) async fn log(h: &Harness, cookie: &str, id: i64) -> Vec<Value> {
    let mut all = Vec::new();
    let mut before = String::new();
    loop {
        let uri = format!("/api/secrets/{id}/log{before}");
        let (s, b) = call(h, "GET", &uri, cookie).await;
        assert_eq!(s, StatusCode::OK, "{b}");
        all.extend(b["events"].as_array().unwrap().iter().cloned());
        if b["more"] == false {
            return all;
        }
        before = format!("?before={}", all.last().unwrap()["id"]);
    }
}

/// What happened, oldest first.
async fn kinds(h: &Harness, cookie: &str, id: i64) -> Vec<String> {
    let log = log(h, cookie, id).await;
    let kinds = log.iter().rev();
    kinds
        .map(|e| e["event"].as_str().unwrap().to_owned())
        .collect()
}

async fn lock(h: &Harness, sub: &str) {
    vault::lock(&h.state, user_id(h, sub).await).await;
}

async fn sweep_now(h: &Harness) {
    sweep(&h.state, rows::DRAFT_TTL).await.unwrap();
}

// --- Who can read it -----------------------------------------------------------

/// PLAN §14: a second user can't read the log of someone else's secret.
#[tokio::test]
async fn only_its_owner_can_read_a_log() {
    let h = harness().await;
    let alice = sign_in_unlocked(&h, "alice").await;
    let bob = sign_in_unlocked(&h, "bob").await;
    let chosen = json!({ "access": "chosen", "viewers": [user_id(&h, "bob").await] });
    let (id, token) = share(&h, &alice, chosen).await;
    // Not even for being allowed to view it.
    assert_eq!(reveal(&h, &bob, &token, None).await.0, StatusCode::OK);
    let uri = format!("/api/secrets/{id}/log");
    for when in ["live", "destroyed"] {
        let (s, b) = call(&h, "GET", &uri, &bob).await;
        assert_eq!(
            (s, b),
            (StatusCode::NOT_FOUND, json!({ "error": "not found" })),
            "{when}"
        );
        let (s, _) = call(&h, "GET", &uri, "").await;
        assert_eq!(s, StatusCode::UNAUTHORIZED, "{when}");
        assert!(log(&h, &alice, id).await.len() >= 2, "{when}");
        call(&h, "DELETE", &format!("/api/secrets/{id}"), &alice).await;
    }
    lock(&h, "alice").await;
    let (s, b) = call(&h, "GET", &uri, &alice).await;
    assert_eq!(
        (s, &b["code"]),
        (StatusCode::LOCKED, &json!("vault_locked"))
    );
    // A draft has none.
    unlock(&h, &alice, "passphrase", PASSPHRASE).await;
    let (_, b) = post_json(&h, "/api/secrets", &alice, body(json!({}))).await;
    let (s, _) = call(&h, "GET", &format!("/api/secrets/{}/log", b["id"]), &alice).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
}

// --- What is recorded ------------------------------------------------------------

/// Everything in PLAN §9, once, with when, who and from where.
#[tokio::test]
async fn every_event_is_recorded_once() {
    let h = harness_with(|st| {
        let mut cfg = (*st.cfg).clone();
        cfg.tailnet_address = Some("192.0.2.1".parse().unwrap());
        st.cfg = Arc::new(cfg);
    })
    .await;
    let alice = sign_in_unlocked(&h, "alice").await;
    let (bob, eve) = (sign_in(&h, "bob").await, sign_in(&h, "eve").await);
    let (bob_id, eve_id) = (user_id(&h, "bob").await, user_id(&h, "eve").await);
    let alice_id = user_id(&h, "alice").await;
    let owner = Client::new(&h, &alice, "198.51.100.1");
    let nobody = Client {
        browser: SAFARI,
        ..Client::new(&h, "", "192.0.2.1")
    };
    let bob = Client::new(&h, &bob, "2001:db8::b");
    let eve = Client::new(&h, &eve, "198.51.100.3");

    let start = now();
    let options = body(json!({
        "access": "chosen", "viewers": [bob_id], "password": PASSWORD, "view_limit": 5,
        "files": [{ "name": "a.txt", "size": 0 }, { "name": "b.txt", "size": 0 }],
    }));
    let (_, _, b) = owner.ask("POST", "/api/secrets", options).await;
    let id = b["id"].as_i64().unwrap();
    let path = format!("/api/secrets/{id}");
    for n in 0..2 {
        let uri = format!("{path}/files/{n}");
        let headers = [("cookie", alice.as_str()), (CSRF_HEADER, "1")];
        let (s, ..) = crate::tests::send(&h, "PUT", &uri, &headers, Body::empty()).await;
        assert_eq!(s, StatusCode::NO_CONTENT);
    }
    let (_, _, b) = owner
        .ask("POST", &format!("{path}/publish"), Value::Null)
        .await;
    let token = b["link"].as_str().unwrap().rsplit('#').next().unwrap();

    nobody.open(token).await;
    assert_eq!(eve.reveal(token, None).await, StatusCode::FORBIDDEN);
    lock(&h, "alice").await;
    assert_eq!(bob.open(token).await, StatusCode::OK);
    unlock(&h, &alice, "passphrase", PASSPHRASE).await;
    bob.open(token).await;
    bob.reveal(token, Some("a guess")).await;
    // Not a guess.
    bob.reveal(token, None).await;
    let body = json!({ "token": token, "password": PASSWORD });
    let (s, grant, b) = bob.ask("POST", "/api/link/reveal", body).await;
    assert_eq!(s, StatusCode::OK);
    let file = format!("/api/link/views/{}/files/1", b["view"].as_str().unwrap());
    let cookies = format!("{}; {grant}", bob.cookie);
    let with_grant = Client {
        cookie: &cookies,
        ..bob
    };
    let (s, ..) = with_grant.ask("GET", &file, Value::Null).await;
    assert_eq!(s, StatusCode::OK);
    let expires_at = now() + 3600;
    let change = json!({ "expires_at": expires_at, "view_limit": 3 });
    assert_eq!(owner.ask("PATCH", &path, change).await.0, StatusCode::OK);
    // Changes nothing, or is refused.
    owner.ask("PATCH", &path, json!({})).await;
    owner.ask("PATCH", &path, json!({ "view_limit": 4 })).await;
    owner
        .ask("POST", &format!("{path}/open"), Value::Null)
        .await;
    owner
        .ask("GET", &format!("{path}/files/0"), Value::Null)
        .await;
    // Reading the log or the details isn't an event.
    log(&h, &alice, id).await;
    details(&h, &alice, id).await;
    owner.ask("DELETE", &path, Value::Null).await;
    // Nothing is, once it's gone.
    nobody.open(token).await;
    bob.reveal(token, Some(PASSWORD)).await;
    with_grant.ask("GET", &file, Value::Null).await;
    owner.ask("DELETE", &path, Value::Null).await;
    owner
        .ask("POST", &format!("{path}/open"), Value::Null)
        .await;

    let person = |id: i64, sub: &str| {
        let email = format!("{sub}@example.test");
        json!({ "id": id, "name": null, "email": email })
    };
    let linux = "Firefox on Linux";
    let alice = json!({ "you": true, "person": person(alice_id, "alice"),
                        "address": "198.51.100.1", "device": linux });
    let bob = json!({ "you": false, "person": person(bob_id, "bob"),
                      "address": "2001:db8::b", "device": linux });
    let eve = json!({ "you": false, "person": person(eve_id, "eve"),
                      "address": "198.51.100.3", "device": linux });
    let nobody = json!({ "you": false, "person": null,
                         "address": "Tailnet", "device": "Safari on iOS" });
    let want = [
        json!({ "event": "created", "who": alice }),
        json!({ "event": "opened", "who": nobody }),
        json!({ "event": "refused", "who": eve }),
        json!({ "event": "locked", "who": bob }),
        json!({ "event": "opened", "who": bob }),
        json!({ "event": "wrong_password", "who": bob }),
        json!({ "event": "revealed", "who": bob, "last_view": false }),
        json!({ "event": "downloaded", "who": bob, "file": 1 }),
        json!({ "event": "changed", "who": alice, "expires_at": expires_at, "view_limit": 3 }),
        json!({ "event": "owner_opened", "who": alice, "file": null }),
        json!({ "event": "owner_opened", "who": alice, "file": 0 }),
        json!({ "event": "revoked", "who": alice }),
        json!({ "event": "destroyed", "who": null, "reason": "revoked" }),
    ];
    let reader = format!("__Host-ironleaf=token-of-{}", "alice");
    let mut got = log(&h, &reader, id).await;
    got.reverse();
    let mut last = start;
    for e in &mut got {
        let at = e["at"].as_i64().unwrap();
        assert!((last..=now()).contains(&at), "{e}");
        last = at;
        assert_eq!((&e["count"], &e["last"]), (&json!(1), &json!(at)), "{e}");
        for k in ["id", "at", "count", "last"] {
            e.as_object_mut().unwrap().remove(k);
        }
    }
    assert_eq!(json!(got), json!(want));
}

/// A last view destroys a secret at once, or later if it has files, when the
/// vault may be locked. What expired went when its time was up, however late the
/// sweeper is.
#[tokio::test]
async fn destruction_is_recorded_with_its_reason_and_time() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let files = json!({ "view_limit": 1, "files": [{ "name": "a", "size": 0 }] });
    for (how, changes, locked) in [
        ("views", json!({ "view_limit": 1 }), false),
        ("views", files, true),
        ("expired", json!({}), false),
        ("expired", json!({}), true),
    ] {
        let (_, b) = post_json(&h, "/api/secrets", &me, body(changes.clone())).await;
        let id = b["id"].as_i64().unwrap();
        if changes.get("files").is_some() {
            let uri = format!("/api/secrets/{id}/files/0");
            let headers = [("cookie", me.as_str()), (CSRF_HEADER, "1")];
            crate::tests::send(&h, "PUT", &uri, &headers, Body::empty()).await;
        }
        let token = publish(&h, &me, id).await;
        if how == "views" {
            assert_eq!(reveal(&h, "", &token, None).await.0, StatusCode::OK);
        } else {
            age(&h, DAY + 100).await;
        }
        if locked {
            lock(&h, "alice").await;
        }
        sweep_now(&h).await;
        sweep_now(&h).await;
        unlock(&h, &me, "passphrase", PASSPHRASE).await;

        let all = log(&h, &me, id).await;
        let destroyed = &all[0];
        assert_eq!(destroyed["event"], "destroyed", "{how} {locked}");
        assert_eq!(destroyed["reason"], how);
        assert_eq!(destroyed["who"], Value::Null);
        let d = details(&h, &me, id).await;
        assert_eq!(destroyed["at"], d["destroyed_at"], "{how} {locked}");
        let ago = now() - destroyed["at"].as_i64().unwrap();
        if how == "expired" {
            assert_eq!(destroyed["at"], d["expires_at"]);
            assert!((100..110).contains(&ago), "{ago}");
            assert_eq!(all.len(), 2);
        } else {
            assert!((0..10).contains(&ago), "{ago}");
            assert_eq!((all.len(), &all[1]["last_view"]), (3, &json!(true)));
        }
    }
}

// --- Together or not at all ------------------------------------------------------

/// Simultaneous reveals give exactly as many events as views counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn every_view_counted_is_one_event() {
    let h = Arc::new(harness().await);
    let me = sign_in_unlocked(&h, "alice").await;
    for (limit, want) in [(json!(null), 50), (json!(3), 3)] {
        let (id, token) = share(&h, &me, json!({ "view_limit": limit })).await;
        let all: Vec<_> = (0..50)
            .map(|_| {
                let (h, token) = (h.clone(), token.clone());
                tokio::spawn(async move { reveal(&h, "", &token, None).await.0 })
            })
            .collect();
        for one in all {
            one.await.unwrap();
        }
        assert_eq!(details(&h, &me, id).await["views"], want);
        let all = log(&h, &me, id).await;
        let of = |kind: &str| all.iter().filter(|e| e["event"] == kind).count();
        assert_eq!(of("revealed"), want);
        let last = all.iter().filter(|e| e["last_view"] == true).count();
        let ends = usize::from(limit != Value::Null);
        assert_eq!((last, of("destroyed")), (ends, ends));
    }
}

/// When the event can't be stored, what it's about doesn't happen either.
#[tokio::test]
async fn nothing_happens_without_its_event() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (id, token) = share(&h, &me, json!({ "view_limit": 1 })).await;
    let (_, b) = post_json(&h, "/api/secrets", &me, body(json!({}))).await;
    let draft = format!("/api/secrets/{}/publish", b["id"]);
    let path = format!("/api/secrets/{id}");
    // Here the view's own event is the only one.
    let (unlimited, others) = share(&h, &me, json!({})).await;
    let before = details(&h, &me, id).await;
    let refuse = "CREATE TRIGGER refuse BEFORE INSERT ON events
                  BEGIN SELECT RAISE(ABORT, 'refused by the test'); END";
    sql(&h, refuse).await.unwrap();

    let (s, b) = reveal(&h, "", &token, None).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert!(b.get("text").is_none());
    let (s, _) = reveal(&h, "", &others, None).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    assert_eq!(details(&h, &me, unlimited).await["views"], 0);
    let owner = Client::new(&h, &me, "198.51.100.1");
    for (method, uri, body) in [
        ("PATCH", path.clone(), json!({ "expires_at": now() + 60 })),
        ("POST", format!("{path}/open"), Value::Null),
        ("DELETE", path.clone(), Value::Null),
        ("POST", draft.clone(), Value::Null),
    ] {
        let (s, _, b) = owner.ask(method, &uri, body).await;
        assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR, "{method} {uri}");
        assert!(b.get("text").is_none());
    }
    assert_eq!(details(&h, &me, id).await, before);
    assert_eq!(blob_files(&h), 3);

    sql(&h, "DROP TRIGGER refuse").await.unwrap();
    assert_eq!(kinds(&h, &me, id).await, ["created"]);
    assert_eq!(call(&h, "POST", &draft, &me).await.0, StatusCode::OK);
    assert_eq!(reveal(&h, "", &token, None).await.0, StatusCode::OK);
}

/// A reveal or a guess that was under way when the secret ended leaves nothing in
/// the log after its end.
#[tokio::test]
async fn nothing_is_recorded_after_the_end() {
    let h = Arc::new(harness().await);
    let me = sign_in_unlocked(&h, "alice").await;
    for guess in [PASSWORD, "a wrong one"] {
        let (id, token) = share(&h, &me, json!({ "password": PASSWORD })).await;
        let queue = h.state.link_passwords.argon.permits().clone();
        let held = queue.acquire_owned().await.unwrap();
        let h2 = h.clone();
        let waiting = tokio::spawn(async move { reveal(&h2, "", &token, Some(guess)).await.0 });
        settle().await;
        assert!(!waiting.is_finished());
        call(&h, "DELETE", &format!("/api/secrets/{id}"), &me).await;
        drop(held);
        assert_ne!(waiting.await.unwrap(), StatusCode::OK);
        assert_eq!(
            kinds(&h, &me, id).await,
            ["created", "revoked", "destroyed"]
        );
    }
}

// --- While locked ----------------------------------------------------------------

async fn server_sealed(h: &Harness) -> Vec<events::EventRow> {
    sqlx::query_as(
        "SELECT id, secret_id, at, sealed_by, details FROM events WHERE sealed_by = 'server'",
    )
    .fetch_all(&h.state.db)
    .await
    .unwrap()
}

/// Events while locked are there after the next unlock, and then nothing the
/// server key opens is left on the disk, the write-ahead log included.
#[tokio::test]
async fn events_while_locked_are_resealed_at_the_next_unlock() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let bob = sign_in_unlocked(&h, "bob").await;
    let (tried, token) = share(&h, &me, json!({})).await;
    let (revoked, _) = share(&h, &me, json!({})).await;
    let (other, others) = share(&h, &bob, json!({})).await;
    assert!(server_sealed(&h).await.is_empty(), "not while unlocked");
    lock(&h, "alice").await;
    lock(&h, "bob").await;

    // Every version that is ever on the disk: a repeat writes an event again.
    let mut sealed: Vec<Vec<u8>> = Vec::new();
    for n in 0..3 {
        let who = Client::new(&h, "", ["192.0.2.1", "192.0.2.2", "192.0.2.1"][n]);
        assert_eq!(who.open(&token).await, StatusCode::OK);
        sealed.extend(server_sealed(&h).await.into_iter().map(|e| e.details));
    }
    open(&h, "", &others).await;
    let uri = format!("/api/secrets/{revoked}");
    assert_eq!(
        call(&h, "DELETE", &uri, &me).await.0,
        StatusCode::NO_CONTENT
    );
    open(&h, "", &token).await;
    let mine = |e: &events::EventRow| e.secret_id != other;
    let rows = server_sealed(&h).await;
    assert_eq!(rows.iter().filter(|e| mine(e)).count(), 5);
    sealed.extend(rows.into_iter().filter(mine).map(|e| e.details));
    let stored = everything_stored(&h);
    assert!(has(&stored, sealed.last().unwrap()), "they are found");

    let (s, _) = unlock(&h, &me, "passphrase", PASSPHRASE).await;
    assert_eq!(s, StatusCode::OK);
    let stored = everything_stored(&h);
    for (i, s) in sealed.iter().enumerate() {
        assert!(!has(&stored, s), "version {i} is still there");
    }
    let left = server_sealed(&h).await;
    assert!(left.iter().all(|e| !mine(e)), "all of alice's");
    assert_eq!(left.len(), 1, "and none of bob's");
    // Whatever the rows say: the server key opens none of them.
    let key = &h.state.key;
    let rows = events::page(&h.state.db, tried, None, 100).await.unwrap();
    for e in &rows {
        let aad = crypto::event_aad(e.secret_id, e.id);
        assert!(key.open(&aad, &e.details).is_err());
    }
    assert_eq!(
        kinds(&h, &me, tried).await,
        ["created", "locked", "locked", "locked"]
    );
    let all = log(&h, &me, tried).await;
    assert_eq!((&all[2]["count"], &all[1]["count"]), (&json!(2), &json!(1)));
    assert_eq!(all[2]["who"]["address"], "192.0.2.1");
    assert_eq!(
        kinds(&h, &me, revoked).await,
        ["created", "revoked", "destroyed"]
    );
}

/// Events that come while the vault is being locked and unlocked never end up
/// under the server key once it is open.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn no_event_slips_past_an_unlock() {
    let h = Arc::new(harness().await);
    let me = sign_in_unlocked(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    let key = h.state.vaults.get(uid).unwrap();
    let (id, _) = share(&h, &me, json!({})).await;
    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let noise: Vec<_> = (0..3)
        .map(|_| {
            let (st, stop) = (h.state.clone(), stop.clone());
            tokio::spawn(async move {
                let mut n = 0;
                while !stop.load(std::sync::atomic::Ordering::Relaxed) {
                    let mut tx = st.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
                    st.audit
                        .record(&mut tx, uid, id, 0, audit::Kind::Opened, None)
                        .await
                        .unwrap();
                    tx.commit().await.unwrap();
                    n += 1;
                    // SQLite's lock has no queue: the others need a chance.
                    tokio::time::sleep(std::time::Duration::from_millis(1)).await;
                }
                n
            })
        })
        .collect();
    let mut while_locked = 0;
    for _ in 0..40 {
        vault::lock(&h.state, uid).await;
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        while_locked += server_sealed(&h).await.len();
        assert_eq!(
            unlock(&h, &me, "passphrase", PASSPHRASE).await.0,
            StatusCode::OK
        );
        let left = server_sealed(&h).await.len();
        assert_eq!(left, 0, "while unlocked");
    }
    stop.store(true, std::sync::atomic::Ordering::Relaxed);
    for n in noise {
        assert!(n.await.unwrap() > 0);
    }
    assert!(while_locked > 0, "some came while it was locked");
    for e in events::page(&h.state.db, id, None, 1000).await.unwrap() {
        let aad = crypto::event_aad(id, e.id);
        assert!(crypto::open_with(key.dek(), &aad, &e.details).is_ok());
    }
}

/// The key is in memory before anything is resealed, or an event in between would
/// stay under the server key. A reader holds the unlock up while it empties the
/// write-ahead log, after resealing.
#[tokio::test]
async fn the_key_is_back_before_resealing() {
    let h = Arc::new(harness().await);
    let me = sign_in_unlocked(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    let (_, token) = share(&h, &me, json!({})).await;
    lock(&h, "alice").await;
    open(&h, "", &token).await;
    let mut reader = h.state.db.begin().await.unwrap();
    let seen: i64 = sqlx::query_scalar("SELECT count(*) FROM events")
        .fetch_one(&mut *reader)
        .await
        .unwrap();
    assert_eq!(seen, 2);
    let h2 = h.clone();
    let unlocking = tokio::spawn(async move { unlock(&h2, &me, "passphrase", PASSPHRASE).await.0 });
    for _ in 0..200 {
        if server_sealed(&h).await.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
    }
    assert!(server_sealed(&h).await.is_empty(), "resealed");
    assert!(!unlocking.is_finished(), "held up by the reader");
    assert!(h.state.vaults.get(uid).is_some(), "the key came first");
    reader.rollback().await.unwrap();
    assert_eq!(unlocking.await.unwrap(), StatusCode::OK);
}

/// An event that can't be opened doesn't keep anyone from unlocking, or from the
/// rest of the log.
#[tokio::test]
async fn a_damaged_event_does_not_matter() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (id, token) = share(&h, &me, json!({})).await;
    lock(&h, "alice").await;
    open(&h, "", &token).await;
    Client::new(&h, "", "192.0.2.1").open(&token).await;
    let damage = "UPDATE events SET details = x'0102' WHERE id = (SELECT max(id) - 1 FROM events)";
    sql(&h, damage).await.unwrap();
    let (s, _) = unlock(&h, &me, "passphrase", PASSPHRASE).await;
    assert_eq!(s, StatusCode::OK);
    assert!(server_sealed(&h).await.is_empty());
    assert_eq!(
        kinds(&h, &me, id).await,
        ["created", "unreadable", "locked"]
    );
    // Moved to another event, they don't open either.
    sql(
        &h,
        "UPDATE events SET details = (SELECT details FROM events ORDER BY id LIMIT 1)",
    )
    .await
    .unwrap();
    assert_eq!(
        kinds(&h, &me, id).await,
        ["created", "unreadable", "unreadable"]
    );
}

/// An unlock that was cut short before it resealed everything.
#[tokio::test]
async fn the_sweeper_reseals_what_an_unlock_missed() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (id, token) = share(&h, &me, json!({})).await;
    lock(&h, "alice").await;
    open(&h, "", &token).await;
    sweep_now(&h).await;
    assert_eq!(server_sealed(&h).await.len(), 1, "it has no key to do it");

    let refuse = "CREATE TRIGGER refuse BEFORE UPDATE ON events
                  BEGIN SELECT RAISE(ABORT, 'refused by the test'); END";
    sql(&h, refuse).await.unwrap();
    let (s, _) = unlock(&h, &me, "passphrase", PASSPHRASE).await;
    assert_eq!(s, StatusCode::OK, "no reason not to unlock");
    assert_eq!(server_sealed(&h).await.len(), 1);
    assert_eq!(kinds(&h, &me, id).await, ["created", "locked"], "readable");
    sql(&h, "DROP TRIGGER refuse").await.unwrap();
    sweep_now(&h).await;
    assert!(server_sealed(&h).await.is_empty());
    assert_eq!(kinds(&h, &me, id).await, ["created", "locked"]);
}

// --- Repeats and the cap -----------------------------------------------------------

#[tokio::test]
async fn repeats_from_one_visitor_are_merged_for_ten_minutes() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let eve = sign_in(&h, "eve").await;
    let (id, token) = share(&h, &me, json!({ "password": PASSWORD })).await;
    let (other, others) = share(&h, &me, json!({})).await;
    let first = Client::new(&h, "", "192.0.2.1");
    for _ in 0..3 {
        first.open(&token).await;
        assert_eq!(first.reveal(&token, Some("a guess")).await, 400);
    }
    // Anything else about a visitor makes it another one.
    Client::new(&h, "", "192.0.2.2").open(&token).await;
    Client::new(&h, &eve, "192.0.2.1").open(&token).await;
    let phone = Client {
        browser: SAFARI,
        ..first
    };
    phone.open(&token).await;
    first.open(&others).await;
    let counts = async |id| -> Vec<(String, i64)> {
        let all = log(&h, &me, id).await;
        let one = |e: &Value| {
            let kind = e["event"].as_str().unwrap().to_owned();
            (kind, e["count"].as_i64().unwrap())
        };
        all.iter().rev().map(one).collect()
    };
    let is = |want: &[(&str, i64)]| -> Vec<(String, i64)> {
        want.iter().map(|(k, n)| ((*k).to_owned(), *n)).collect()
    };
    let mut want = vec![
        ("created", 1),
        ("opened", 3),
        ("wrong_password", 3),
        ("opened", 1),
        ("opened", 1),
        ("opened", 1),
    ];
    assert_eq!(counts(id).await, is(&want));
    assert_eq!(counts(other).await, is(&[("created", 1), ("opened", 1)]));

    // Ten minutes from the first, however often it happens.
    h.state.audit.age(595).await;
    first.open(&token).await;
    want[1].1 = 4;
    assert_eq!(counts(id).await, is(&want));
    h.state.audit.age(5).await;
    first.open(&token).await;
    want.push(("opened", 1));
    assert_eq!(counts(id).await, is(&want));

    // Never a reveal, or what the owner does.
    for _ in 0..2 {
        assert_eq!(first.reveal(&others, None).await, StatusCode::OK);
        let path = format!("/api/secrets/{other}/open");
        call(&h, "POST", &path, &me).await;
    }
    assert_eq!(counts(other).await.len(), 6);
}

/// Simultaneous repeats are one event, with the right count.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn simultaneous_repeats_are_one_event() {
    let h = Arc::new(harness().await);
    let me = sign_in_unlocked(&h, "alice").await;
    let (id, token) = share(&h, &me, json!({})).await;
    let all: Vec<_> = (0..40)
        .map(|_| {
            let (h, token) = (h.clone(), token.clone());
            tokio::spawn(async move { open(&h, "", &token).await.0 })
        })
        .collect();
    for one in all {
        assert_eq!(one.await.unwrap(), StatusCode::OK);
    }
    let all = log(&h, &me, id).await;
    assert_eq!((all.len(), &all[0]["count"]), (2, &json!(40)));
}

/// A full log drops its oldest noise, and nothing else.
#[tokio::test]
async fn a_full_log_drops_only_noise() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    let (id, token) = share(&h, &me, json!({})).await;
    let fill = async |kind: audit::Kind, n: i64| {
        let mut tx = h.state.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
        for at in 0..n {
            let record = h
                .state
                .audit
                .record(&mut tx, uid, id, at, kind.clone(), None);
            record.await.unwrap();
        }
        tx.commit().await.unwrap();
    };
    let first = Client::new(&h, "", "192.0.2.1");
    first.open(&token).await;
    first.reveal(&token, None).await;
    let of = |all: &[Value], kind: &str| all.iter().filter(|e| e["event"] == kind).count() as i64;

    fill(audit::Kind::WrongPassword, MAX_EVENTS - 3).await;
    let all = log(&h, &me, id).await;
    assert_eq!((all.len() as i64, of(&all, "opened")), (MAX_EVENTS, 1));
    fill(audit::Kind::WrongPassword, 1).await;
    let all = log(&h, &me, id).await;
    assert_eq!((all.len() as i64, of(&all, "opened")), (MAX_EVENTS, 0));
    // One more of what was dropped is recorded afresh.
    first.open(&token).await;
    let all = log(&h, &me, id).await;
    assert_eq!(
        (&all[0]["event"], &all[0]["count"]),
        (&json!("opened"), &json!(1))
    );
    assert_eq!(all.len() as i64, MAX_EVENTS);
    assert_eq!((of(&all, "created"), of(&all, "revealed")), (1, 1));

    // Reveals take the place of noise, and then go past the most.
    fill(audit::Kind::Revealed { last_view: false }, MAX_EVENTS + 5).await;
    let all = log(&h, &me, id).await;
    assert_eq!(of(&all, "revealed"), MAX_EVENTS + 6);
    assert_eq!(all.len() as i64, MAX_EVENTS + 7, "and no noise");
    // The last of it still shows.
    first.open(&token).await;
    Client::new(&h, "", "192.0.2.2").open(&token).await;
    let all = log(&h, &me, id).await;
    assert_eq!(
        (&all[0]["event"], of(&all, "opened")),
        (&json!("opened"), 1)
    );
    assert_eq!(all[0]["who"]["address"], "192.0.2.2");
    assert_eq!(first.reveal(&token, None).await, StatusCode::OK);
    call(&h, "DELETE", &format!("/api/secrets/{id}"), &me).await;
    let all = log(&h, &me, id).await;
    assert_eq!(of(&all, "revealed"), MAX_EVENTS + 7);
    assert_eq!(of(&all, "opened"), 0);
    assert_eq!((of(&all, "revoked"), of(&all, "destroyed")), (1, 1));
}

// --- How long it stays -----------------------------------------------------------

#[tokio::test]
async fn a_log_lasts_90_days_after_destruction_or_until_a_reset() {
    let h = harness().await;
    let alice = sign_in_unlocked(&h, "alice").await;
    let bob = sign_in_unlocked(&h, "bob").await;
    let (id, _) = share(&h, &alice, json!({ "label": "Wi-Fi" })).await;
    call(&h, "DELETE", &format!("/api/secrets/{id}"), &alice).await;
    let all = "SELECT count(*) FROM events";
    assert_eq!(count(&h, all).await, 3);
    age(&h, 90 * DAY - 60).await;
    sweep_now(&h).await;
    assert_eq!(kinds(&h, &alice, id).await.len(), 3);
    assert_eq!(details(&h, &alice, id).await["label"], "Wi-Fi");
    age(&h, 60).await;
    sweep_now(&h).await;
    assert_eq!(count(&h, all).await, 0);

    // A reset takes it at once, off the disk as well, and only one's own.
    let (id, token) = share(&h, &alice, json!({})).await;
    share(&h, &bob, json!({})).await;
    lock(&h, "alice").await;
    open(&h, "", &token).await;
    let rows = events::page(&h.state.db, id, None, 10).await.unwrap();
    assert_eq!(rows.len(), 2);
    let confirm = json!({ "confirm": "alice@example.test" });
    let (s, _) = post_json(&h, "/api/vault/reset", &alice, confirm).await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(count(&h, all).await, 1, "bob's");
    let stored = everything_stored(&h);
    assert!(rows.iter().all(|e| !has(&stored, &e.details)));
}

/// What can be read on disk doesn't tell what happened: not by its length either.
#[tokio::test]
async fn events_all_have_one_length() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (id, token) = share(&h, &me, json!({ "view_limit": 1 })).await;
    open(&h, "", &token).await;
    Client::new(&h, &me, "2001:db8::1")
        .reveal(&token, None)
        .await;
    assert_eq!(log(&h, &me, id).await.len(), 4);
    let lengths = "SELECT count(DISTINCT length(details)) FROM events";
    assert_eq!(count(&h, lengths).await, 1);
}
