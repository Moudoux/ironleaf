//! The clipboard through the API. Nothing here runs the sweeper unless it says so.

use std::time::Duration;

use axum::body::{Body, Bytes};
use axum::http::{HeaderMap, Request, StatusCode, header};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tower::ServiceExt;

use crate::auth::CSRF_HEADER;
use crate::config::MB;
use crate::crypto::CHUNK;
use crate::db::secrets::DRAFT_TTL;
use crate::secrets::file_tests::until_stored;
use crate::secrets::sweep;
use crate::secrets::tests::{blob_files, count, everything_stored, has, sql};
use crate::tests::{
    Harness, PASSPHRASE, call, harness, harness_with, post_json, send, sign_in, sign_in_unlocked,
    unlock, user_id,
};
use crate::vault;

const HOUR: i64 = 3600;

fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

async fn add_text(h: &Harness, cookie: &str, text: &str) -> i64 {
    let body = json!({ "text": text, "lifetime": HOUR });
    let (s, b) = post_json(h, "/api/clips", cookie, body).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b["id"].as_i64().unwrap()
}

/// Makes room for a file, still to be uploaded.
async fn announce(h: &Harness, cookie: &str, size: usize) -> (StatusCode, Value) {
    let file = json!({ "name": "../a b.bin", "type": "a/b", "size": size });
    let body = json!({ "file": file, "lifetime": HOUR });
    post_json(h, "/api/clips", cookie, body).await
}

async fn upload(h: &Harness, cookie: &str, id: i64, body: Vec<u8>) -> StatusCode {
    let headers = [("cookie", cookie), (CSRF_HEADER, "1")];
    let uri = format!("/api/clips/{id}/file");
    send(h, "PUT", &uri, &headers, body.into()).await.0
}

async fn add_file(h: &Harness, cookie: &str, contents: Vec<u8>) -> i64 {
    let (s, b) = announce(h, cookie, contents.len()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let id = b["id"].as_i64().unwrap();
    let s = upload(h, cookie, id, contents).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    id
}

async fn download(h: &Harness, cookie: &str, id: i64) -> (StatusCode, HeaderMap, Vec<u8>) {
    let uri = format!("/api/clips/{id}/file");
    send(h, "GET", &uri, &[("cookie", cookie)], Body::empty()).await
}

async fn list(h: &Harness, cookie: &str) -> Vec<Value> {
    let (s, b) = call(h, "GET", "/api/clips", cookie).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b.as_array().unwrap().clone()
}

async fn text(h: &Harness, cookie: &str, id: i64) -> (StatusCode, Value) {
    call(h, "GET", &format!("/api/clips/{id}/text"), cookie).await
}

async fn delete(h: &Harness, cookie: &str, id: i64) -> StatusCode {
    call(h, "DELETE", &format!("/api/clips/{id}"), cookie)
        .await
        .0
}

/// As if every clip had been made `secs` earlier, which the database itself
/// otherwise forbids.
async fn age(h: &Harness, secs: i64) {
    let shift = format!(
        "DROP TRIGGER IF EXISTS clips_never_extended;
         UPDATE clips SET created_at = created_at - {secs}, added_at = added_at - {secs},
                          expires_at = expires_at - {secs}"
    );
    sql(h, &shift).await.unwrap();
}

#[tokio::test]
async fn texts_and_files_come_back_exactly_newest_first() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let long = "é\r\n\u{1}🍂".repeat(40_000);
    let mut ids = vec![
        add_text(&h, &me, " hi\n").await,
        add_text(&h, &me, &long).await,
    ];
    for size in [0, 1, CHUNK, 2 * CHUNK + 7] {
        let id = add_file(&h, &me, bytes(size)).await;
        let (s, headers, got) = download(&h, &me, id).await;
        assert_eq!(s, StatusCode::OK);
        assert!(got == bytes(size), "{size} bytes");
        assert_eq!(headers[header::CONTENT_TYPE], "application/octet-stream");
        assert_eq!(headers[header::X_CONTENT_TYPE_OPTIONS], "nosniff");
        let how = headers[header::CONTENT_DISPOSITION].to_str().unwrap();
        assert!(how.starts_with("attachment; filename=\".._a b.bin\""));
        ids.push(id);
    }
    assert_eq!(text(&h, &me, ids[0]).await.1["text"], " hi\n");
    assert!(text(&h, &me, ids[1]).await.1["text"] == long);

    let all = list(&h, &me).await;
    let listed: Vec<i64> = all.iter().map(|c| c["id"].as_i64().unwrap()).collect();
    ids.reverse();
    assert_eq!(listed, ids);
    assert_eq!(
        all[0]["file"],
        json!({ "name": ".._a b.bin", "type": "a/b" })
    );
    assert_eq!(all[0]["size"], 2 * CHUNK + 7);
    assert_eq!(all[5]["file"], Value::Null);
    let life = all[5]["expires_at"].as_i64().unwrap() - all[5]["added_at"].as_i64().unwrap();
    assert_eq!(life, HOUR);
    // Neither passes for the other.
    assert_eq!(text(&h, &me, ids[0]).await.0, StatusCode::NOT_FOUND);
    assert_eq!(download(&h, &me, ids[5]).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn what_is_added_is_checked() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let file = |size: u64| json!({ "name": "a", "size": size });
    for bad in [
        json!({}),
        json!({ "text": " \n" }),
        json!({ "text": "a", "file": file(1) }),
        json!({ "text": "x".repeat((1 << 20) + 1) }),
        json!({ "file": file((100 << 20) + 1) }),
        json!({ "file": file(u64::MAX) }),
        json!({ "file": { "name": "x".repeat(256), "size": 1 } }),
        json!({ "text": "a", "lifetime": 299 }),
        json!({ "text": "a", "lifetime": 7 * 24 * HOUR + 1 }),
    ] {
        let mut body = json!({ "lifetime": HOUR });
        let changes = bad.as_object().unwrap().clone();
        body.as_object_mut().unwrap().extend(changes);
        let (s, b) = post_json(&h, "/api/clips", &me, body).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{b}");
    }
    assert_eq!(count(&h, "SELECT count(*) FROM clips").await, 0);
    assert_eq!(blob_files(&h), 0);
}

#[tokio::test]
async fn nobody_else_can_get_at_it() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let bob = sign_in_unlocked(&h, "bob").await;
    let (t, f) = (
        add_text(&h, &me, "mine").await,
        add_file(&h, &me, bytes(9)).await,
    );
    let (_, b) = announce(&h, &me, 9).await;
    let pending = b["id"].as_i64().unwrap();
    assert!(list(&h, &bob).await.is_empty());
    assert_eq!(text(&h, &bob, t).await.0, StatusCode::NOT_FOUND);
    assert_eq!(download(&h, &bob, f).await.0, StatusCode::NOT_FOUND);
    let s = upload(&h, &bob, pending, bytes(9)).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    for id in [t, f, pending] {
        assert_eq!(delete(&h, &bob, id).await, StatusCode::NOT_FOUND);
    }
    let (s, _) = call(&h, "DELETE", "/api/clips", &bob).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    assert_eq!(list(&h, &me).await.len(), 2, "bob cleared only his own");
}

#[tokio::test]
async fn it_needs_an_unlocked_vault_but_for_clearing() {
    let h = harness().await;
    let new = sign_in(&h, "new").await;
    let (s, b) = call(&h, "GET", "/api/clips", &new).await;
    assert_eq!((s, &b["code"]), (StatusCode::LOCKED, &json!("vault_setup")));

    let me = sign_in_unlocked(&h, "alice").await;
    let (t, f) = (
        add_text(&h, &me, "a").await,
        add_file(&h, &me, bytes(9)).await,
    );
    let (_, b) = announce(&h, &me, 9).await;
    let pending = b["id"].as_i64().unwrap();
    vault::lock(&h.state, user_id(&h, "alice").await).await;
    assert_eq!(text(&h, &me, t).await.0, StatusCode::LOCKED);
    assert_eq!(download(&h, &me, f).await.0, StatusCode::LOCKED);
    assert_eq!(upload(&h, &me, pending, bytes(9)).await, StatusCode::LOCKED);
    assert_eq!(announce(&h, &me, 9).await.0, StatusCode::LOCKED);
    let (s, _) = call(&h, "GET", "/api/clips", &me).await;
    assert_eq!(s, StatusCode::LOCKED);
    assert_eq!(delete(&h, &me, t).await, StatusCode::NO_CONTENT);
    unlock(&h, &me, "passphrase", PASSPHRASE).await;
    assert_eq!(
        download(&h, &me, f).await.2,
        bytes(9),
        "the rest is still there"
    );
}

#[tokio::test]
async fn expiry_holds_without_the_sweeper_which_then_erases_it() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (t, f) = (
        add_text(&h, &me, "a").await,
        add_file(&h, &me, bytes(9)).await,
    );
    // The sweeper knows the clipboard's files from leftovers.
    sweep(&h.state, 0).await.unwrap();
    age(&h, HOUR - 60).await;
    sweep(&h.state, 0).await.unwrap();
    assert_eq!(text(&h, &me, t).await.0, StatusCode::OK);
    assert_eq!(download(&h, &me, f).await.2, bytes(9));

    age(&h, 60).await;
    assert!(list(&h, &me).await.is_empty());
    assert_eq!(text(&h, &me, t).await.0, StatusCode::NOT_FOUND);
    assert_eq!(download(&h, &me, f).await.0, StatusCode::NOT_FOUND);
    assert_eq!(blob_files(&h), 2);
    sweep(&h.state, DRAFT_TTL).await.unwrap();
    assert_eq!(blob_files(&h), 0);
    assert_eq!(count(&h, "SELECT count(*) FROM clips").await, 0);
}

#[tokio::test]
async fn the_database_never_extends_a_clip() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    add_text(&h, &me, "a").await;
    for change in [
        "expires_at = expires_at + 1",
        "added_at = added_at + 1",
        "added_at = NULL, expires_at = NULL",
    ] {
        let r = sql(&h, &format!("UPDATE clips SET {change}")).await;
        assert!(r.is_err(), "{change}");
    }
    sql(&h, "UPDATE clips SET expires_at = expires_at - 1")
        .await
        .unwrap();
}

#[tokio::test]
async fn clearing_leaves_nothing_on_the_disk() {
    let h = harness().await;
    for how in ["one", "all", "reset"] {
        let me = sign_in_unlocked(&h, how).await;
        let id = add_file(&h, &me, bytes(9)).await;
        let (cek, file): (Vec<u8>, String) = sqlx::query_as("SELECT cek, file FROM clips")
            .fetch_one(&h.state.db)
            .await
            .unwrap();
        assert!(has(&everything_stored(&h), &cek), "it is found");
        match how {
            "one" => assert_eq!(delete(&h, &me, id).await, StatusCode::NO_CONTENT),
            "all" => assert_eq!(
                call(&h, "DELETE", "/api/clips", &me).await.0,
                StatusCode::NO_CONTENT
            ),
            _ => {
                let confirm = json!({ "confirm": "reset@example.test" });
                let (s, _) = post_json(&h, "/api/vault/reset", &me, confirm).await;
                assert_eq!(s, StatusCode::OK);
            }
        }
        assert_eq!(blob_files(&h), 0, "{how}");
        let stored = everything_stored(&h);
        assert!(!has(&stored, &cek), "the key, {how}");
        assert!(!has(&stored, file.as_bytes()), "the name, {how}");
    }
}

#[tokio::test]
async fn an_upload_must_be_what_was_declared() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let size = CHUNK + 10;
    let (_, b) = announce(&h, &me, size).await;
    let id = b["id"].as_i64().unwrap();
    for len in [0, size - 1, size + 1] {
        let s = upload(&h, &me, id, bytes(len)).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(blob_files(&h), 0, "nothing stays of {len} bytes");
        assert!(list(&h, &me).await.is_empty(), "it isn't there yet");
        assert_eq!(download(&h, &me, id).await.0, StatusCode::NOT_FOUND);
    }
    let s = upload(&h, &me, id, bytes(size)).await;
    assert_eq!(s, StatusCode::NO_CONTENT);
    let s = upload(&h, &me, id, bytes(size)).await;
    assert_eq!(s, StatusCode::NOT_FOUND, "never replaced");
    assert_eq!(download(&h, &me, id).await.2, bytes(size));

    // One that never comes gives its room back.
    announce(&h, &me, size).await;
    age(&h, HOUR - 10).await;
    sweep(&h.state, DRAFT_TTL).await.unwrap();
    assert_eq!(count(&h, "SELECT count(*) FROM clips").await, 2);
    age(&h, 5).await;
    sweep(&h.state, HOUR - 10).await.unwrap();
    assert_eq!(count(&h, "SELECT count(*) FROM clips").await, 1);
}

/// Locking or clearing while a file is on its way in leaves nothing of it.
#[tokio::test]
async fn an_upload_is_cut_off() {
    let h = harness().await;
    for how in ["locked", "cleared"] {
        let me = sign_in_unlocked(&h, how).await;
        let (_, b) = announce(&h, &me, 3 * CHUNK).await;
        let (tx, rx) = mpsc::channel::<Bytes>(1);
        let body = stream::unfold(rx, |mut rx| async {
            Some((Ok::<_, std::io::Error>(rx.recv().await?), rx))
        });
        let req = Request::put(format!("/api/clips/{}/file", b["id"]))
            .header("cookie", &me)
            .header(CSRF_HEADER, "1")
            .body(Body::from_stream(body))
            .unwrap();
        let app = h.app.clone();
        let task = tokio::spawn(async move { app.oneshot(req).await.unwrap().status() });
        tx.send(bytes(2 * CHUNK).into()).await.unwrap();
        until_stored(&h, CHUNK as u64).await;
        if how == "locked" {
            vault::lock(&h.state, user_id(&h, how).await).await;
        } else {
            call(&h, "DELETE", "/api/clips", &me).await;
        }
        let _ = tx.send(bytes(CHUNK).into()).await;
        drop(tx);
        assert!(task.await.unwrap().is_client_error(), "{how}");
        assert_eq!(blob_files(&h), 0, "{how}");
    }
}

#[tokio::test]
async fn locking_and_clearing_cut_off_a_download() {
    let h = harness().await;
    for how in ["locked", "cleared", "expired"] {
        let me = sign_in_unlocked(&h, how).await;
        let id = add_file(&h, &me, bytes(20 * CHUNK)).await;
        let req = Request::get(format!("/api/clips/{id}/file"))
            .header("cookie", &me)
            .body(Body::empty())
            .unwrap();
        let resp = h.app.clone().oneshot(req).await.unwrap();
        let mut body = resp.into_body().into_data_stream();
        body.next().await.unwrap().unwrap();
        match how {
            "locked" => vault::lock(&h.state, user_id(&h, how).await).await,
            "cleared" => assert_eq!(delete(&h, &me, id).await, StatusCode::NO_CONTENT),
            _ => age(&h, HOUR).await,
        }
        let mut broke = false;
        while let Ok(Some(piece)) = tokio::time::timeout(Duration::from_secs(5), body.next()).await
        {
            broke = piece.is_err();
        }
        assert!(broke, "{how}: it must not pass for a whole file");
    }
}

#[tokio::test]
async fn it_shares_the_quota_with_secrets() {
    let h = harness_with(|st| {
        let mut cfg = (*st.cfg).clone();
        (cfg.max_secret, cfg.max_user) = (6 * MB, 10 * MB);
        st.cfg = cfg.into();
    })
    .await;
    let me = sign_in_unlocked(&h, "alice").await;
    let six = 6 * MB as usize;
    let secret = json!({ "lifetime": HOUR, "access": "link",
                         "files": [{ "name": "a", "size": six }] });
    // Sent at once, and only announced: that reserves it.
    let (a, b, c) = tokio::join!(
        announce(&h, &me, six),
        announce(&h, &me, six),
        post_json(&h, "/api/secrets", &me, secret.clone()),
    );
    let fit = [a.0, b.0, c.0].iter().filter(|s| s.is_success()).count();
    assert_eq!(fit, 1);

    call(&h, "DELETE", "/api/clips", &me).await;
    sql(&h, "DELETE FROM secrets").await.unwrap();
    assert_eq!(announce(&h, &me, six).await.0, StatusCode::OK);
    let (s, _) = post_json(&h, "/api/secrets", &me, secret.clone()).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "a clip leaves less for secrets");
    let (_, b) = call(&h, "GET", "/api/limits", &me).await;
    assert_eq!(b["left"], 4 * MB);
    call(&h, "DELETE", "/api/clips", &me).await;
    let (s, _) = post_json(&h, "/api/secrets", &me, secret).await;
    assert_eq!(s, StatusCode::OK);
}

#[tokio::test]
async fn there_is_a_most() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    for _ in 0..super::MAX_CLIPS {
        assert_eq!(announce(&h, &me, 0).await.0, StatusCode::OK);
    }
    assert_eq!(announce(&h, &me, 0).await.0, StatusCode::BAD_REQUEST);
}
