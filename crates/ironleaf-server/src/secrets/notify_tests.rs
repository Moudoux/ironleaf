//! What is sent to Switchboard, when, and what is never in it (docs/PLAN.md §10).

use std::sync::Arc;
use std::time::{Duration, Instant};

use axum::body::Body;
use axum::http::StatusCode;
use serde_json::{Value, json};

use super::audit_tests::Client;
use super::tests::*;
use super::*;
use crate::auth::CSRF_HEADER;
use crate::notify::fake::{Answer, Fake, SETTINGS, TOKEN, connected, set};
use crate::tests::{Harness, PASSPHRASE, call, post_json, sign_in, unlock, user_id};

const HOUR: Duration = Duration::from_secs(3600);

/// Alice, with an open vault and a token; her cookie and recovery code.
async fn owner(h: &Harness) -> (String, String) {
    let me = sign_in(h, "alice").await;
    let body = json!({ "passphrase": PASSPHRASE });
    let (s, b) = post_json(h, "/api/vault/passphrase", &me, body).await;
    assert_eq!(s, StatusCode::OK);
    set(h, &me, json!({ "token": TOKEN })).await;
    (me, b["recovery_code"].as_str().unwrap().to_owned())
}

async fn only(h: &Harness, cookie: &str, wanted: &str) {
    let mut s = json!({});
    for name in [
        "waiting",
        "viewed",
        "last_view",
        "wrong_passwords",
        "expired",
        "recovery",
    ] {
        s[name] = json!(name == wanted);
    }
    set(h, cookie, json!({ "switches": s })).await;
}

async fn lock(h: &Harness) {
    vault::lock(&h.state, user_id(h, "alice").await).await;
}

async fn sweep_now(h: &Harness) {
    sweep(&h.state, rows::DRAFT_TTL).await.unwrap();
}

/// Shares one empty file, on its last view.
async fn share_file(h: &Harness, cookie: &str) -> (i64, String) {
    let files = json!({ "view_limit": 1, "files": [{ "name": "a", "size": 0 }] });
    let (_, b) = post_json(h, "/api/secrets", cookie, body(files)).await;
    let id = b["id"].as_i64().unwrap();
    let uri = format!("/api/secrets/{id}/files/0");
    let headers = [("cookie", cookie), (CSRF_HEADER, "1")];
    crate::tests::send(h, "PUT", &uri, &headers, Body::empty()).await;
    (id, publish(h, cookie, id).await)
}

/// Makes everything happen that there is a notification for, each once.
async fn everything(h: &Harness, me: &str, code: &str) {
    let (_, viewed) = share(h, me, json!({})).await;
    reveal(h, "", &viewed, None).await;
    let (_, last) = share(h, me, json!({ "view_limit": 1 })).await;
    reveal(h, "", &last, None).await;
    let (_, guessed) = share(h, me, json!({ "password": PASSWORD })).await;
    for _ in 0..5 {
        reveal(h, "", &guessed, Some("a guess")).await;
    }
    lock(h).await;
    open(h, "", &viewed).await;
    assert_eq!(unlock(h, me, "recovery", code).await.0, StatusCode::OK);
    age(h, DAY + 1).await;
    sweep_now(h).await;
    sweep_now(h).await;
}

/// Each one is sent once for what it's about, with its switch on, and with the others
/// off nothing else is.
#[tokio::test]
async fn each_switch_is_for_its_own_notification() {
    for (switch, want) in [
        ("waiting", "waiting"),
        ("viewed", "viewed"),
        ("last_view", "last-view"),
        ("wrong_passwords", "wrong-passwords"),
        ("expired", "expired"),
        ("recovery", "recovery"),
        ("none", ""),
    ] {
        let (h, fake) = connected().await;
        let (me, code) = owner(&h).await;
        only(&h, &me, switch).await;
        everything(&h, &me, &code).await;
        match switch {
            "none" => drop(fake.take(0).await),
            // The last view is still a view.
            "viewed" => assert_eq!(fake.events(2).await, [want, want]),
            _ => assert_eq!(fake.events(1).await, [want], "{switch}"),
        }
    }
    // As everyone starts: all but "expired". Nor without a token.
    let (h, fake) = connected().await;
    let (me, code) = owner(&h).await;
    everything(&h, &me, &code).await;
    let mut got = fake.events(5).await;
    got.sort();
    let want = [
        "last-view",
        "recovery",
        "viewed",
        "waiting",
        "wrong-passwords",
    ];
    assert_eq!(got, want);
    set(&h, &me, json!({ "token": null })).await;
    everything(&h, &me, &code).await;
    fake.take(0).await;
}

#[tokio::test]
async fn a_last_view_is_one_notification() {
    let (h, fake) = connected().await;
    let (me, _) = owner(&h).await;
    let (id, token) = share_file(&h, &me).await;
    assert_eq!(reveal(&h, "", &token, None).await.0, StatusCode::OK);
    let got = fake.take(1).await.remove(0).json;
    assert_eq!(
        got["title"],
        "One of your secrets was viewed for the last time"
    );
    assert!(got["body"].as_str().unwrap().contains("Its files"), "{got}");
    assert_eq!(got["url"], format!("https://ironleaf.test/secrets/{id}"));
    // Nor is there another once the files are gone.
    h.state.grants.end_secret(id);
    sweep_now(&h).await;
    assert_eq!(details(&h, &me, id).await["state"], "destroyed");
    fake.take(0).await;
}

/// Only what expired is "expired": not a draft, a secret whose last view is over, or
/// what was destroyed long ago.
#[tokio::test]
async fn only_what_expired_is_told_as_expired() {
    let (h, fake) = connected().await;
    let (me, _) = owner(&h).await;
    only(&h, &me, "expired").await;
    share(&h, &me, json!({})).await;
    let (gone, _) = share(&h, &me, json!({})).await;
    call(&h, "DELETE", &format!("/api/secrets/{gone}"), &me).await;
    let (_, token) = share_file(&h, &me).await;
    reveal(&h, "", &token, None).await;
    post_json(&h, "/api/secrets", &me, body(json!({}))).await;
    share(&h, &me, json!({})).await;
    // While the server was down, as it were, with every vault locked.
    lock(&h).await;
    age(&h, 91 * DAY).await;
    sweep(&h.state, 0).await.unwrap();
    let got = fake.take(1).await.remove(0).json;
    assert_eq!(got["title"], "2 of your secrets expired");
    assert_eq!(count(&h, "SELECT count(*) FROM secrets").await, 3, "swept");
}

/// PLAN §10: it can be sent while the vault is locked, and at most hourly.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn someone_waiting_is_told_once_an_hour() {
    let (h, fake) = connected().await;
    let h = Arc::new(h);
    let (me, _) = owner(&h).await;
    let (id, token) = share(&h, &me, json!({})).await;
    let (_, other) = share(&h, &me, json!({})).await;
    lock(&h).await;
    let all: Vec<_> = (0..40)
        .map(|n| {
            let (h, token) = (h.clone(), token.clone());
            // Whoever they are.
            tokio::spawn(async move {
                let ip = format!("192.0.2.{}", n % 4);
                let who = Client::new(&h, "", &ip);
                if n % 2 == 0 {
                    assert_eq!(who.open(&token).await, StatusCode::OK);
                } else {
                    assert_eq!(who.reveal(&token, None).await, StatusCode::LOCKED);
                }
            })
        })
        .collect();
    for one in all {
        one.await.unwrap();
    }
    let got = fake.take(1).await.remove(0).json;
    assert_eq!(got["data"]["event"], "waiting");
    assert_eq!(got["url"], format!("https://ironleaf.test/secrets/{id}"));
    // Not again for a new event in the log, which is every ten minutes.
    h.state.audit.age(601).await;
    open(&h, "", &token).await;
    h.state.notify.age(HOUR - Duration::from_secs(5));
    open(&h, "", &token).await;
    fake.take(0).await;
    // Another secret is another matter.
    open(&h, "", &other).await;
    assert_eq!(fake.events(1).await, ["waiting"]);
    h.state.notify.age(Duration::from_secs(5));
    open(&h, "", &token).await;
    assert_eq!(fake.events(1).await, ["waiting"]);
}

/// One that couldn't be sent is tried again before the hour is over, but not at every
/// request.
#[tokio::test]
async fn a_failed_one_does_not_count_for_an_hour() {
    let (h, fake) = connected().await;
    let (me, _) = owner(&h).await;
    let (_, token) = share(&h, &me, json!({})).await;
    lock(&h).await;
    fake.answers(Answer::Status(500));
    open(&h, "", &token).await;
    fake.take(3).await;
    fake.answers(Answer::Accept);
    open(&h, "", &token).await;
    fake.take(0).await;
    h.state.notify.age(Duration::from_secs(300));
    open(&h, "", &token).await;
    assert_eq!(fake.events(1).await, ["waiting"]);
}

/// Someone who may not view it, or hasn't signed in, isn't kept waiting by the lock.
#[tokio::test]
async fn only_someone_who_may_view_it_is_waiting() {
    let (h, fake) = connected().await;
    let (me, _) = owner(&h).await;
    sign_in(&h, "bob").await;
    let eve = sign_in(&h, "eve").await;
    let chosen = json!({ "access": "chosen", "viewers": [user_id(&h, "bob").await] });
    let (_, token) = share(&h, &me, chosen).await;
    lock(&h).await;
    for cookie in ["", &eve] {
        open(&h, cookie, &token).await;
        reveal(&h, cookie, &token, None).await;
    }
    fake.take(0).await;
}

#[tokio::test]
async fn five_wrong_passwords_are_told_and_then_hourly() {
    let (h, fake) = connected().await;
    let (me, _) = owner(&h).await;
    let (id, token) = share(&h, &me, json!({ "password": PASSWORD })).await;
    let guess = async || reveal(&h, "", &token, Some("a guess")).await.0;
    for _ in 0..4 {
        assert_eq!(guess().await, StatusCode::BAD_REQUEST);
    }
    // The right one starts afresh.
    reveal(&h, "", &token, Some(PASSWORD)).await;
    assert_eq!(fake.events(1).await, ["viewed"]);
    for _ in 0..4 {
        assert_eq!(guess().await, StatusCode::BAD_REQUEST);
    }
    fake.take(0).await;
    assert_eq!(guess().await, StatusCode::BAD_REQUEST);
    assert_eq!(fake.events(1).await, ["wrong-passwords"]);
    // As if the waits between them were over. Refused ones aren't guesses.
    assert_eq!(guess().await, StatusCode::TOO_MANY_REQUESTS);
    h.state.link_passwords.attempts.clear(id);
    assert_eq!(guess().await, StatusCode::BAD_REQUEST);
    fake.take(0).await;
    h.state.notify.age(HOUR);
    assert_eq!(guess().await, StatusCode::BAD_REQUEST);
    assert_eq!(fake.events(1).await, ["wrong-passwords"]);
}

/// Owners know what they do themselves: viewing, waiting and guessing.
#[tokio::test]
async fn owners_are_not_told_of_themselves() {
    let (h, fake) = connected().await;
    let (me, _) = owner(&h).await;
    let (id, token) = share(&h, &me, json!({ "password": PASSWORD, "view_limit": 2 })).await;
    for _ in 0..5 {
        reveal(&h, &me, &token, Some("a guess")).await;
    }
    h.state.link_passwords.forget(id);
    lock(&h).await;
    open(&h, &me, &token).await;
    reveal(&h, &me, &token, None).await;
    unlock(&h, &me, "passphrase", PASSPHRASE).await;
    call(&h, "POST", &format!("/api/secrets/{id}/open"), &me).await;
    for _ in 0..2 {
        let (s, _) = reveal(&h, &me, &token, Some(PASSWORD)).await;
        assert_eq!(s, StatusCode::OK);
    }
    assert_eq!(details(&h, &me, id).await["views"], 2);
    fake.take(0).await;
}

/// Nothing is told that didn't happen: a view that couldn't be counted, or anything
/// about a secret that ended meanwhile.
#[tokio::test]
async fn nothing_is_sent_for_what_was_not_committed() {
    let (h, fake) = connected().await;
    let h = Arc::new(h);
    let (me, code) = owner(&h).await;
    set(&h, &me, json!({ "switches": { "expired": true } })).await;
    let (_, token) = share(&h, &me, json!({ "view_limit": 1 })).await;
    let (_, locked) = share(&h, &me, json!({})).await;
    let refuse = "CREATE TRIGGER refuse BEFORE INSERT ON events
                  BEGIN SELECT RAISE(ABORT, 'refused by the test'); END";
    sql(&h, refuse).await.unwrap();
    let (s, _) = reveal(&h, "", &token, None).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    lock(&h).await;
    let (s, _) = open(&h, "", &locked).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    unlock(&h, &me, "passphrase", PASSPHRASE).await;
    let wrong = code.replace(|c: char| c.is_ascii_alphanumeric(), "A");
    unlock(&h, &me, "recovery", &wrong).await;
    age(&h, DAY + 1).await;
    assert!(sweep(&h.state, rows::DRAFT_TTL).await.is_err());
    sql(&h, "DROP TRIGGER refuse").await.unwrap();
    fake.take(0).await;
    only(&h, &me, "none").await;
    sweep_now(&h).await;
    set(
        &h,
        &me,
        json!({ "switches": { "viewed": true, "last_view": true, "wrong_passwords": true } }),
    )
    .await;

    // Revoked while the password was being checked. The guess is the fifth.
    for guess in [PASSWORD, "a wrong one"] {
        let (id, token) = share(&h, &me, json!({ "password": PASSWORD })).await;
        for _ in 0..4 {
            reveal(&h, "", &token, Some("a guess")).await;
        }
        let queue = h.state.link_passwords.argon.permits().clone();
        let held = queue.acquire_owned().await.unwrap();
        let h2 = h.clone();
        let waiting = tokio::spawn(async move { reveal(&h2, "", &token, Some(guess)).await.0 });
        settle().await;
        assert!(!waiting.is_finished());
        call(&h, "DELETE", &format!("/api/secrets/{id}"), &me).await;
        // `revoke` forgets the guesses; here they are the point.
        h.state.link_passwords.wrong.lock().unwrap().insert(id, 4);
        drop(held);
        assert_ne!(waiting.await.unwrap(), StatusCode::OK);
        fake.take(0).await;
    }
    // Of 20 at once for one view, one is told.
    let (_, token) = share(&h, &me, json!({ "view_limit": 1 })).await;
    let all: Vec<_> = (0..20)
        .map(|_| {
            let (h, token) = (h.clone(), token.clone());
            tokio::spawn(async move { reveal(&h, "", &token, None).await.0 })
        })
        .collect();
    for one in all {
        one.await.unwrap();
    }
    assert_eq!(fake.events(1).await, ["last-view"]);
}

/// Ended between being looked up and being recorded as locked.
#[tokio::test]
async fn nobody_waits_for_a_secret_that_ended_meanwhile() {
    let (h, fake) = connected().await;
    let h = Arc::new(h);
    let (me, _) = owner(&h).await;
    let (id, token) = share(&h, &me, json!({})).await;
    lock(&h).await;
    // The write lock stops the request right before it's recorded.
    let mut tx = h.state.db.begin_with("BEGIN IMMEDIATE").await.unwrap();
    let h2 = h.clone();
    let opening = tokio::spawn(async move { open(&h2, "", &token).await });
    settle().await;
    assert!(!opening.is_finished());
    sqlx::query(
        "UPDATE secrets SET state = 'destroyed', cek = NULL, token_hash = NULL, token = NULL,
                            destroyed_at = 1, reason = 'revoked' WHERE id = ?",
    )
    .bind(id)
    .execute(&mut *tx)
    .await
    .unwrap();
    tx.commit().await.unwrap();
    opening.await.unwrap();
    fake.take(0).await;
}

/// Whatever Switchboard does, nobody waits for it and nothing fails.
#[tokio::test]
async fn switchboard_never_holds_anything_up() {
    let elsewhere = Fake::start().await;
    for how in [
        Answer::Hang,
        Answer::Status(500),
        Answer::Status(401),
        Answer::Redirect(elsewhere.base.clone()),
    ] {
        let (h, fake) = connected().await;
        let (me, code) = owner(&h).await;
        set(&h, &me, json!({ "switches": { "expired": true } })).await;
        fake.answers(how.clone());
        let (_, first) = share(&h, &me, json!({})).await;
        let (_, token) = share(&h, &me, json!({ "view_limit": 1 })).await;
        let start = Instant::now();
        let (s, b) = reveal(&h, "", &token, None).await;
        assert_eq!((s, &b["text"]), (StatusCode::OK, &json!(TEXT)), "{how:?}");
        // The transition lock is free again, too.
        lock(&h).await;
        assert_eq!(open(&h, "", &first).await.0, StatusCode::OK);
        assert_eq!(unlock(&h, &me, "recovery", &code).await.0, StatusCode::OK);
        age(&h, DAY + 1).await;
        sweep_now(&h).await;
        assert!(start.elapsed() < Duration::from_secs(5), "{how:?}");
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    elsewhere.take(0).await;
}

/// The most that are on their way at once, and that a full queue doesn't matter.
#[tokio::test]
async fn a_switchboard_that_hangs_does_not_pile_up_tasks() {
    let (h, fake) = connected().await;
    let (me, _) = owner(&h).await;
    let uid = user_id(&h, "alice").await;
    fake.answers(Answer::Hang);
    for _ in 0..200 {
        h.state.notify.tell(uid, Event::Recovery);
    }
    let (_, token) = share(&h, &me, json!({})).await;
    assert_eq!(reveal(&h, "", &token, None).await.0, StatusCode::OK);
    fake.take(128).await;
}

/// A label is included only if its owner says so, and never while locked.
#[tokio::test]
async fn labels_need_the_setting_and_an_open_vault() {
    let (h, fake) = connected().await;
    let (me, _) = owner(&h).await;
    let label = json!({ "label": "MARKER-label" });
    let (_, token) = share(&h, &me, label.clone()).await;
    reveal(&h, "", &token, None).await;
    let got = fake.take(1).await.remove(0);
    assert_eq!(got.json["title"], "One of your secrets was viewed");
    assert!(!has(&got.raw, b"MARKER"));

    let on = json!({ "switches": { "label": true, "expired": true } });
    set(&h, &me, on).await;
    reveal(&h, "", &token, None).await;
    let got = fake.take(1).await.remove(0);
    assert_eq!(got.json["title"], "“MARKER-label” was viewed");
    // Destroyed, a secret keeps its label.
    let (_, last) = share(&h, &me, json!({ "label": "MARKER-2", "view_limit": 1 })).await;
    reveal(&h, "", &last, None).await;
    let got = fake.take(1).await.remove(0);
    assert_eq!(got.json["title"], "“MARKER-2” was viewed for the last time");

    lock(&h).await;
    open(&h, "", &token).await;
    let got = fake.take(1).await.remove(0);
    assert_eq!(
        got.json["title"],
        "Someone is waiting for one of your secrets"
    );
    assert!(!has(&got.raw, b"MARKER"));
    age(&h, DAY + 1).await;
    sweep_now(&h).await;
    let got = fake.take(1).await.remove(0);
    assert_eq!(got.json["title"], "One of your secrets expired");
    assert!(!has(&got.raw, b"MARKER"));

    // Locked between two attempts.
    unlock(&h, &me, "passphrase", PASSPHRASE).await;
    let (_, token) = share(&h, &me, label).await;
    fake.answers(Answer::Status(500));
    reveal(&h, "", &token, None).await;
    tokio::time::sleep(Duration::from_millis(50)).await;
    lock(&h).await;
    let got = fake.take(3).await;
    assert!(has(&got[0].raw, b"MARKER"), "before it");
    assert!(!has(&got[2].raw, b"MARKER"), "after the lock");
}

/// The token is sealed on the disk, and gone once it's replaced, removed or the vault
/// is reset, the write-ahead log included.
#[tokio::test]
async fn a_token_is_sealed_and_leaves_the_disk() {
    let (h, _fake) = connected().await;
    let (me, _) = owner(&h).await;
    let sealed = async || -> Vec<u8> {
        sqlx::query_scalar("SELECT token FROM notify_settings")
            .fetch_one(&h.state.db)
            .await
            .unwrap()
    };
    let first = sealed().await;
    let stored = everything_stored(&h);
    assert!(has(&stored, &first), "it is found");
    assert!(!has(&stored, TOKEN.as_bytes()));
    set(&h, &me, json!({ "token": format!("{TOKEN}2") })).await;
    let second = sealed().await;
    let stored = everything_stored(&h);
    assert!(has(&stored, &second) && !has(&stored, &first));
    set(&h, &me, json!({ "token": null })).await;
    assert!(!has(&everything_stored(&h), &second));

    set(
        &h,
        &me,
        json!({ "token": TOKEN, "switches": { "viewed": false } }),
    )
    .await;
    let third = sealed().await;
    let confirm = json!({ "confirm": "alice@example.test" });
    let (s, _) = post_json(&h, "/api/vault/reset", &me, confirm).await;
    assert_eq!(s, StatusCode::OK);
    assert!(!has(&everything_stored(&h), &third));
    let (_, b) = call(&h, "GET", SETTINGS, &me).await;
    assert_eq!(
        (&b["token"], &b["switches"]["viewed"]),
        (&json!(false), &json!(true))
    );
    assert_ne!(b["url"], Value::Null);
}
