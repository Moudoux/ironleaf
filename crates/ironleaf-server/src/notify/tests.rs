//! The settings and the client. What is sent when is in `secrets::notify_tests`.

use serde_json::json;

use super::fake::{Answer, Fake, SETTINGS, TOKEN, connect, connected, set};
use super::*;
use crate::tests::{call, harness, harness_with, post_json, send_json, sign_in, user_id};

const TEST: &str = "/api/settings/notifications/test";

#[tokio::test]
async fn settings_need_no_vault_and_never_show_the_token() {
    let (h, fake) = connected().await;
    let me = sign_in(&h, "alice").await;
    let (s, b) = call(&h, "GET", SETTINGS, &me).await;
    assert_eq!(s, StatusCode::OK);
    let defaults = json!({
        "waiting": true, "viewed": true, "last_view": true, "wrong_passwords": true,
        "expired": false, "recovery": true, "label": false,
    });
    assert_eq!(
        b,
        json!({ "url": fake.base, "token": false, "switches": defaults, "last": null })
    );
    let (s, b) = post_json(&h, TEST, &me, Value::Null).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(b["error"], "Save a token first.");

    // The table's defaults are the same ones.
    let b = set(&h, &me, json!({})).await;
    assert_eq!(b["switches"], defaults);
    let b = set(&h, &me, json!({ "token": format!(" {TOKEN}\n") })).await;
    assert_eq!((&b["token"], &b["switches"]), (&json!(true), &defaults));
    assert!(!b.to_string().contains("sb_"));
    let b = set(
        &h,
        &me,
        json!({ "switches": { "viewed": false, "label": true } }),
    )
    .await;
    assert_eq!(b["token"], true, "it stays");
    assert_eq!(b["switches"]["viewed"], false);
    assert_eq!(b["switches"]["label"], true);
    assert_eq!(b["switches"]["waiting"], true);

    let long = "x".repeat(257);
    for bad in ["", "  ", "sb abc", "sb_ä", long.as_str()] {
        let (s, _) = send_json(&h, "PATCH", SETTINGS, &me, json!({ "token": bad })).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{bad:?}");
    }
    // Nobody sets the address, or what doesn't exist.
    for bad in [
        json!({ "url": "http://elsewhere" }),
        json!({ "switches": { "everything": true } }),
    ] {
        let (s, _) = send_json(&h, "PATCH", SETTINGS, &me, bad).await;
        assert_eq!(s, StatusCode::UNPROCESSABLE_ENTITY);
    }

    let (s, b) = post_json(&h, TEST, &me, Value::Null).await;
    assert_eq!((s, &b["last"]["error"]), (StatusCode::OK, &Value::Null));
    let got = fake.take(1).await.remove(0);
    assert_eq!(got.token, TOKEN);
    assert_eq!(got.json["data"], json!({ "event": "test" }));

    // A new token hasn't been tried, and neither has none.
    let b = set(&h, &me, json!({ "token": format!("{TOKEN}2") })).await;
    assert_eq!(b["last"], Value::Null);
    post_json(&h, TEST, &me, Value::Null).await;
    assert_eq!(fake.take(1).await[0].token, format!("{TOKEN}2"));
    let b = set(&h, &me, json!({ "token": null })).await;
    assert_eq!((&b["token"], &b["last"]), (&json!(false), &Value::Null));
    assert_eq!(b["switches"]["viewed"], false, "the choices stay");
    let (s, _) = post_json(&h, TEST, &me, Value::Null).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    fake.take(0).await;
}

#[tokio::test]
async fn without_an_address_there_are_no_notifications() {
    let h = harness().await;
    let me = sign_in(&h, "alice").await;
    let (_, b) = call(&h, "GET", SETTINGS, &me).await;
    assert_eq!(b["url"], Value::Null);
    let (s, _) = send_json(&h, "PATCH", SETTINGS, &me, json!({ "token": TOKEN })).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(
        post_json(&h, TEST, &me, Value::Null).await.0,
        StatusCode::BAD_REQUEST
    );
    // One from before can still be taken away.
    set(&h, &me, json!({ "token": null })).await;
}

/// Everything is about whoever is signed in.
#[tokio::test]
async fn settings_are_everyones_own() {
    let (h, fake) = connected().await;
    let alice = sign_in(&h, "alice").await;
    let bob = sign_in(&h, "bob").await;
    set(
        &h,
        &alice,
        json!({ "token": TOKEN, "switches": { "expired": true } }),
    )
    .await;
    post_json(&h, TEST, &alice, Value::Null).await;
    fake.take(1).await;
    let (_, hers) = call(&h, "GET", SETTINGS, &alice).await;
    assert_ne!(hers["last"], Value::Null);

    let (_, b) = call(&h, "GET", SETTINGS, &bob).await;
    assert_eq!((&b["token"], &b["last"]), (&json!(false), &Value::Null));
    assert_eq!(b["switches"]["expired"], false);
    let (s, _) = post_json(&h, TEST, &bob, Value::Null).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "not with hers");
    set(
        &h,
        &bob,
        json!({ "token": format!("{TOKEN}b"), "switches": { "waiting": false } }),
    )
    .await;
    set(&h, &bob, json!({ "token": null })).await;
    assert_eq!(call(&h, "GET", SETTINGS, &alice).await.1, hers);

    // Not even by moving it in the database: it's sealed for her.
    let (a, b) = (user_id(&h, "alice").await, user_id(&h, "bob").await);
    sqlx::query(
        "UPDATE notify_settings SET token =
             (SELECT token FROM notify_settings WHERE user_id = ?) WHERE user_id = ?",
    )
    .bind(a)
    .bind(b)
    .execute(&h.state.db)
    .await
    .unwrap();
    let (s, _) = post_json(&h, TEST, &bob, Value::Null).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    fake.take(0).await;
}

/// What goes wrong is explained to its user, and never with the token.
#[tokio::test]
async fn a_test_says_what_is_wrong() {
    let (h, fake) = connected().await;
    let me = sign_in(&h, "alice").await;
    set(&h, &me, json!({ "token": TOKEN })).await;
    for (code, want) in [
        (401, "doesn't know this token"),
        (400, "refused the notification: no good"),
        (503, "HTTP 503"),
        // Some other server.
        (200, "HTTP 200"),
    ] {
        fake.answers(Answer::Status(code));
        let (s, b) = post_json(&h, TEST, &me, Value::Null).await;
        let error = b["error"].as_str().unwrap();
        assert_eq!(s, StatusCode::BAD_GATEWAY, "{code}");
        assert!(error.contains(want), "{code}: {error}");
        let (_, b) = call(&h, "GET", SETTINGS, &me).await;
        assert_eq!(b["last"]["error"], error);
        assert!(!b.to_string().contains(TOKEN));
        // Whoever asked is waiting, so it's tried only once.
        fake.take(1).await;
    }
    fake.answers(Answer::Accept);
    let (_, b) = post_json(&h, TEST, &me, Value::Null).await;
    assert_eq!(b["last"]["error"], Value::Null);
}

/// The token goes to the configured address and nowhere else.
#[tokio::test]
async fn redirects_are_not_followed() {
    let (h, fake) = connected().await;
    let elsewhere = Fake::start().await;
    let me = sign_in(&h, "alice").await;
    set(&h, &me, json!({ "token": TOKEN })).await;
    let to = format!("{}/api/v1/notify", elsewhere.base);
    fake.answers(Answer::Redirect(to));
    let (s, b) = post_json(&h, TEST, &me, Value::Null).await;
    assert_eq!(s, StatusCode::BAD_GATEWAY);
    assert!(b["error"].as_str().unwrap().contains("HTTP 307"), "{b}");
    fake.take(1).await;
    elsewhere.take(0).await;
}

/// What may pass is tried again, and what won't isn't.
#[tokio::test]
async fn failures_are_tried_again_if_that_can_help() {
    let (h, fake) = connected().await;
    let me = sign_in(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    set(&h, &me, json!({ "token": TOKEN })).await;
    for (code, attempts) in [(500, 3), (429, 3), (408, 3), (400, 1), (401, 1), (307, 1)] {
        fake.answers(Answer::Status(code));
        h.state.notify.tell(uid, Event::Recovery);
        fake.take(attempts).await;
    }
    fake.answers(Answer::StatusOnce(500));
    h.state.notify.tell(uid, Event::Recovery);
    let got = fake.take(2).await;
    assert_eq!(got[0].json, got[1].json, "a repeat looks the same");
}

/// Signed by the CA in `IRONLEAF_OIDC_CA_FILE`, it is trusted; otherwise not, and the
/// token isn't sent.
#[tokio::test]
async fn switchboard_can_have_a_private_ca() {
    let dir = tempfile::tempdir().unwrap();
    let file = dir.path().join("ca.pem");
    std::fs::write(&file, include_bytes!("../../tests/data/test_ca.pem")).unwrap();
    let roots = crate::ca_certificates(&file).unwrap();
    for (roots, want) in [
        (&roots[..], StatusCode::OK),
        (&[][..], StatusCode::BAD_GATEWAY),
    ] {
        let fake = Fake::start_tls().await;
        let h = harness_with(|st| connect(st, &fake.base, roots)).await;
        let me = sign_in(&h, "alice").await;
        set(&h, &me, json!({ "token": TOKEN })).await;
        let (s, b) = post_json(&h, TEST, &me, Value::Null).await;
        assert_eq!(s, want, "{b}");
        fake.take(usize::from(want == StatusCode::OK)).await;
    }
}

#[test]
fn several_expired_secrets_are_one_message() {
    let url = "https://ironleaf.test";
    let m = message(&Event::Expired(vec![1, 2, 3]), &[], url);
    assert_eq!(m.title, "3 of your secrets expired");
    assert_eq!(m.body, "Their time was up, so they're destroyed.");
    assert_eq!(m.url, "https://ironleaf.test/");
    let m = message(&Event::Expired(vec![1, 2, 3]), &["Wi-Fi", "Door"], url);
    assert_eq!(
        m.body,
        "“Wi-Fi”\n“Door”\nand 1 more\nTheir time was up, so they're destroyed."
    );
    let m = message(&Event::Expired(vec![7]), &["Wi-Fi"], url);
    assert_eq!(m.title, "“Wi-Fi” expired");
    assert_eq!(m.url, "https://ironleaf.test/secrets/7");
}
