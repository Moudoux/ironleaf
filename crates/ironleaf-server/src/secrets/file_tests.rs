//! Files through the API: upload, download, grants, quotas and the last view.

use std::sync::Arc;
use std::time::Duration;

use axum::body::{Body, BodyDataStream, Bytes};
use axum::http::{HeaderMap, Request, StatusCode, header};
use futures_util::{StreamExt, stream};
use serde_json::{Value, json};
use tokio::sync::mpsc;
use tokio::task::JoinHandle;
use tower::ServiceExt;

use super::grants::{GRANT, Grants, MAX_DOWNLOAD};
use super::tests::*;
use super::*;
use crate::auth::CSRF_HEADER;
use crate::config::MB;
use crate::crypto::{CHUNK, HEADER_LEN, SEALED_CHUNK};
use crate::tests::{
    Harness, PASSPHRASE, call, harness, harness_with, post_json, send, sign_in, sign_in_unlocked,
    unlock, user_id,
};

/// `len` bytes that differ from chunk to chunk.
fn bytes(len: usize) -> Vec<u8> {
    (0..len).map(|i| (i % 251) as u8).collect()
}

async fn draft(h: &Harness, cookie: &str, sizes: &[usize], changes: Value) -> i64 {
    let files: Vec<Value> = sizes
        .iter()
        .enumerate()
        .map(|(n, size)| json!({ "name": format!("{n}.bin"), "type": "a/b", "size": size }))
        .collect();
    let mut b = body(json!({ "files": files }));
    let changes = changes.as_object().cloned().unwrap_or_default();
    b.as_object_mut().unwrap().extend(changes);
    let (s, b) = post_json(h, "/api/secrets", cookie, b).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b["id"].as_i64().unwrap()
}

async fn upload(h: &Harness, cookie: &str, id: i64, n: usize, body: impl Into<Body>) -> StatusCode {
    let uri = format!("/api/secrets/{id}/files/{n}");
    let headers = [("cookie", cookie), (CSRF_HEADER, "1")];
    send(h, "PUT", &uri, &headers, body.into()).await.0
}

/// An upload whose body is whatever is sent to it, until the sender is dropped.
pub(super) fn slow_upload(
    h: &Harness,
    cookie: &str,
    id: i64,
    n: usize,
) -> (mpsc::Sender<Bytes>, JoinHandle<StatusCode>) {
    let (tx, rx) = mpsc::channel::<Bytes>(1);
    let body = stream::unfold(rx, |mut rx| async {
        Some((Ok::<_, std::io::Error>(rx.recv().await?), rx))
    });
    let req = Request::put(format!("/api/secrets/{id}/files/{n}"))
        .header("cookie", cookie)
        .header(CSRF_HEADER, "1")
        .body(Body::from_stream(body))
        .unwrap();
    let app = h.app.clone();
    let task = tokio::spawn(async move { app.oneshot(req).await.unwrap().status() });
    (tx, task)
}

/// Waits until the blobs have at least `len` bytes together.
pub(super) async fn until_stored(h: &Harness, len: u64) {
    for _ in 0..200 {
        let dir = std::fs::read_dir(h.state.cfg.data_dir.join("blobs")).unwrap();
        let sizes = dir.filter_map(|e| Some(e.ok()?.metadata().ok()?.len()));
        if sizes.sum::<u64>() >= len {
            return;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    panic!("nothing was stored");
}

/// Shares files with these contents: the secret's ID and token.
async fn share_files(
    h: &Harness,
    cookie: &str,
    files: &[Vec<u8>],
    changes: Value,
) -> (i64, String) {
    let sizes: Vec<usize> = files.iter().map(Vec::len).collect();
    let id = draft(h, cookie, &sizes, changes).await;
    for (n, f) in files.iter().enumerate() {
        assert_eq!(
            upload(h, cookie, id, n, f.clone()).await,
            StatusCode::NO_CONTENT
        );
    }
    (id, publish(h, cookie, id).await)
}

/// What a visitor gets for a view: the answer, and the cookie with its path.
struct View {
    body: Value,
    cookie: String,
    path: String,
}

async fn view(h: &Harness, token: &str) -> View {
    let headers = [(CSRF_HEADER, "1"), ("content-type", "application/json")];
    let body = Body::from(json!({ "token": token }).to_string());
    let (s, headers, b) = send(h, "POST", "/api/link/reveal", &headers, body).await;
    let body: Value = serde_json::from_slice(&b).unwrap();
    assert_eq!(s, StatusCode::OK, "{body}");
    let set = headers[header::SET_COOKIE].to_str().unwrap();
    let path = format!("/api/link/views/{}", body["view"].as_str().unwrap());
    for part in [
        format!("; Path={path};"),
        "; HttpOnly;".into(),
        "; SameSite=Strict;".into(),
        "; Max-Age=900".into(),
        "; Secure".into(),
    ] {
        assert!(set.contains(&part), "{part}: {set}");
    }
    View {
        cookie: set.split(';').next().unwrap().to_owned(),
        body,
        path: format!("{path}/files"),
    }
}

async fn get(h: &Harness, uri: &str, cookie: &str) -> (StatusCode, HeaderMap, BodyDataStream) {
    let req = Request::get(uri)
        .header("cookie", cookie)
        .body(Body::empty())
        .unwrap();
    let resp = h.app.clone().oneshot(req).await.unwrap();
    let (parts, body) = resp.into_parts();
    (parts.status, parts.headers, body.into_data_stream())
}

/// The rest of a download, and whether it ended as a whole one does.
async fn rest(mut s: BodyDataStream) -> (Vec<u8>, bool) {
    let mut out = Vec::new();
    while let Some(piece) = s.next().await {
        match piece {
            Ok(b) => out.extend_from_slice(&b),
            Err(_) => return (out, false),
        }
    }
    (out, true)
}

async fn state(h: &Harness, id: i64) -> String {
    sqlx::query_scalar("SELECT state FROM secrets WHERE id = ?")
        .bind(id)
        .fetch_one(&h.state.db)
        .await
        .unwrap()
}

async fn sweep_now(h: &Harness) {
    sweep(&h.state, rows::DRAFT_TTL).await.unwrap();
}

// --- There and back ------------------------------------------------------------

#[tokio::test]
async fn files_of_any_size_come_back_exactly() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let files: Vec<Vec<u8>> = [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 7]
        .map(bytes)
        .to_vec();
    let sizes: Vec<usize> = files.iter().map(Vec::len).collect();
    let id = draft(&h, &me, &sizes, json!({})).await;
    for (n, f) in files.iter().enumerate() {
        // In pieces that fit neither the chunks nor each other.
        let (tx, task) = slow_upload(&h, &me, id, n);
        for piece in f.chunks(40_001) {
            tx.send(Bytes::copy_from_slice(piece)).await.unwrap();
        }
        drop(tx);
        assert_eq!(task.await.unwrap(), StatusCode::NO_CONTENT);
    }
    let token = publish(&h, &me, id).await;

    let (_, b) = open(&h, "", &token).await;
    assert_eq!(b["facts"]["files"], files.len());
    let v = view(&h, &token).await;
    assert_eq!(v.body["text"], TEXT);
    assert_eq!(v.body["download_for"], 900);
    let own = details(&h, &me, id).await;
    assert_eq!(own["contents"], v.body["files"]);
    assert_eq!(own["files"], files.len());
    for (n, f) in files.iter().enumerate() {
        let want = json!({ "name": format!("{n}.bin"), "type": "a/b", "size": f.len() });
        assert_eq!(v.body["files"][n], want);
        let mine = format!("/api/secrets/{id}/files/{n}");
        for (uri, cookie) in [(format!("{}/{n}", v.path), &v.cookie), (mine, &me)] {
            let (s, headers, body) = get(&h, &uri, cookie).await;
            assert_eq!(s, StatusCode::OK, "{uri}");
            for (name, want) in [
                (header::CONTENT_TYPE, "application/octet-stream"),
                (header::CONTENT_LENGTH, &f.len().to_string()),
                (header::X_CONTENT_TYPE_OPTIONS, "nosniff"),
                (header::CACHE_CONTROL, "no-store"),
            ] {
                assert_eq!(headers[name], want);
            }
            let how = headers[header::CONTENT_DISPOSITION].to_str().unwrap();
            assert!(how.starts_with("attachment;"), "{how}");
            assert!(rest(body).await == (f.clone(), true), "{uri}");
        }
    }
    assert_eq!(details(&h, &me, id).await["views"], 1, "downloads are free");
}

#[tokio::test]
async fn a_secret_can_be_only_files() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    for text in ["", " \n"] {
        let (id, token) = share_files(&h, &me, &[bytes(5)], json!({ "text": text })).await;
        let v = view(&h, &token).await;
        assert_eq!(v.body["text"], Value::Null);
        let (s, b) = call(&h, "POST", &format!("/api/secrets/{id}/open"), &me).await;
        assert_eq!((s, b), (StatusCode::OK, json!({ "text": null })));
        let (_, _, body) = get(&h, &format!("{}/0", v.path), &v.cookie).await;
        assert_eq!(rest(body).await.0, bytes(5));
    }
}

#[tokio::test]
async fn names_are_cleaned_before_they_are_kept() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let file = json!({ "name": "../a\u{202E}gpj\r\n.exe", "type": "a\r\nb", "size": 0 });
    let (_, b) = post_json(&h, "/api/secrets", &me, body(json!({ "files": [file] }))).await;
    let id = b["id"].as_i64().unwrap();
    assert_eq!(upload(&h, &me, id, 0, "").await, StatusCode::NO_CONTENT);
    publish(&h, &me, id).await;
    let want = json!([{ "name": ".._agpj.exe", "type": "", "size": 0 }]);
    assert_eq!(details(&h, &me, id).await["contents"], want);
}

#[tokio::test]
async fn an_upload_must_be_what_was_declared() {
    let h = harness().await;
    let (me, bob) = (
        sign_in_unlocked(&h, "alice").await,
        sign_in_unlocked(&h, "bob").await,
    );
    let size = CHUNK + 10;
    let id = draft(&h, &me, &[size], json!({ "text": "" })).await;
    let publish_it = format!("/api/secrets/{id}/publish");
    for (n, len, cookie, want) in [
        (0, size + 1, &me, 400),
        (0, 5 * CHUNK, &me, 400),
        (0, size - 1, &me, 400),
        (0, 0, &me, 400),
        (1, size, &me, 404),
        (0, size, &bob, 404),
    ] {
        let s = upload(&h, cookie, id, n, bytes(len)).await;
        assert_eq!(s.as_u16(), want, "{len} bytes to {n}");
        assert_eq!(blob_files(&h), 0, "nothing stays of {len} bytes");
        let (s, _) = call(&h, "POST", &publish_it, &me).await;
        assert_eq!(s, StatusCode::CONFLICT);
    }
    // A failed one can be tried again, but not two at once, nor a second time.
    let (tx, task) = slow_upload(&h, &me, id, 0);
    tx.send(bytes(10).into()).await.unwrap();
    until_stored(&h, 1).await;
    assert_eq!(
        upload(&h, &me, id, 0, bytes(size)).await,
        StatusCode::CONFLICT
    );
    tx.send(bytes(size - 10).into()).await.unwrap();
    drop(tx);
    assert_eq!(task.await.unwrap(), StatusCode::NO_CONTENT);
    assert_eq!(
        upload(&h, &me, id, 0, bytes(size)).await,
        StatusCode::CONFLICT
    );
    publish(&h, &me, id).await;
    assert_eq!(
        upload(&h, &me, id, 0, bytes(size)).await,
        StatusCode::NOT_FOUND
    );
    assert_eq!(blob_files(&h), 1);
}

/// However an upload ends early, nothing of it stays, and neither does the
/// draft if that is gone.
#[tokio::test]
async fn an_upload_cut_short_leaves_nothing() {
    let h = harness().await;
    for how in [
        "dropped",
        "cancelled",
        "swept",
        "locked",
        "relocked",
        "reset",
    ] {
        let me = sign_in_unlocked(&h, how).await;
        let uid = user_id(&h, how).await;
        let id = draft(&h, &me, &[3 * CHUNK], json!({ "text": "" })).await;
        let (tx, task) = slow_upload(&h, &me, id, 0);
        tx.send(bytes(2 * CHUNK).into()).await.unwrap();
        until_stored(&h, CHUNK as u64).await;
        match how {
            "dropped" => task.abort(),
            "cancelled" => {
                call(&h, "DELETE", &format!("/api/secrets/{id}"), &me).await;
            }
            "swept" => sweep(&h.state, 0).await.unwrap(),
            "reset" => {
                let confirm = json!({ "confirm": "reset@example.test" });
                let (s, _) = post_json(&h, "/api/vault/reset", &me, confirm).await;
                assert_eq!(s, StatusCode::OK);
                // A new vault must not make the old upload go on.
                let new = json!({ "passphrase": PASSPHRASE });
                let (s, _) = post_json(&h, "/api/vault/passphrase", &me, new).await;
                assert_eq!(s, StatusCode::OK);
            }
            _ => {
                vault::lock(&h.state, uid).await;
                if how == "relocked" {
                    unlock(&h, &me, "passphrase", PASSPHRASE).await;
                }
            }
        }
        let _ = tx.send(bytes(CHUNK).into()).await;
        drop(tx);
        match task.await {
            Ok(s) => assert!(
                [StatusCode::CONFLICT, StatusCode::LOCKED].contains(&s),
                "{how}: {s}"
            ),
            Err(e) => assert!(e.is_cancelled()),
        }
        // Dropping a request can leave a blocking write to finish by itself.
        for _ in 0..100 {
            if blob_files(&h) == 0 {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert_eq!(blob_files(&h), 0, "{how}");
        let stored = format!("SELECT count(*) FROM blobs WHERE secret_id = {id} AND stored");
        assert_eq!(count(&h, &stored).await, 0, "{how}");
        if ["cancelled", "swept", "reset"].contains(&how) {
            let drafts = format!("SELECT count(*) FROM secrets WHERE id = {id}");
            assert_eq!(count(&h, &drafts).await, 0, "{how}");
        }
        sweep(&h.state, 0).await.unwrap();
    }
}

/// An upload takes minutes: locking can't wait for it.
#[tokio::test]
async fn an_upload_does_not_hold_up_locking() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let id = draft(&h, &me, &[2 * CHUNK], json!({ "text": "" })).await;
    let (tx, _task) = slow_upload(&h, &me, id, 0);
    tx.send(bytes(10).into()).await.unwrap();
    until_stored(&h, 1).await;
    let lock = vault::lock(&h.state, user_id(&h, "alice").await);
    tokio::time::timeout(Duration::from_secs(5), lock)
        .await
        .expect("locked at once");
}

// --- Cut off -------------------------------------------------------------------

/// PLAN §14: locking cuts off a running download. So does whatever ends the
/// secret, for the visitor and the owner alike.
#[tokio::test]
async fn a_running_download_is_cut_off() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    let file = bytes(20 * CHUNK);
    for how in [
        "nothing",
        "lock",
        "lock and unlock",
        "revoke",
        "expire",
        "an hour",
    ] {
        for who in ["visitor", "owner"] {
            let (id, token) = share_files(&h, &me, std::slice::from_ref(&file), json!({})).await;
            let v = view(&h, &token).await;
            let (uri, cookie) = match who {
                "visitor" => (format!("{}/0", v.path), &v.cookie),
                _ => (format!("/api/secrets/{id}/files/0"), &me),
            };
            let (s, _, mut body) = get(&h, &uri, cookie).await;
            assert_eq!(s, StatusCode::OK);
            let first = body.next().await.unwrap().unwrap();
            match how {
                "nothing" => {}
                "lock" | "lock and unlock" => vault::lock(&h.state, uid).await,
                "revoke" => {
                    call(&h, "DELETE", &format!("/api/secrets/{id}"), &me).await;
                }
                "expire" => age(&h, DAY).await,
                // An owner's time can't be moved from here.
                _ if who == "owner" => continue,
                _ => h.state.grants.age(MAX_DOWNLOAD),
            }
            if how == "lock and unlock" {
                unlock(&h, &me, "passphrase", PASSPHRASE).await;
            }
            let (more, whole) = rest(body).await;
            let got = first.len() + more.len();
            if how == "nothing" {
                assert!(whole && got == file.len());
            } else {
                assert!(!whole, "{who}, {how}");
                // One chunk may have been waiting, and one on its way.
                assert!(got <= 3 * CHUNK, "{who}, {how}: {got}");
            }
            if who == "visitor" && !["nothing", "expire"].contains(&how) {
                let (s, ..) = get(&h, &uri, cookie).await;
                assert_eq!(s, StatusCode::NOT_FOUND, "{how}: the grant is gone");
            }
            if how == "lock" {
                unlock(&h, &me, "passphrase", PASSPHRASE).await;
            }
        }
    }
}

/// PLAN §14: files with chunks swapped, dropped or cut short are refused, over a
/// real connection, where a broken answer must not pass for a whole one.
#[tokio::test]
async fn a_tampered_file_never_arrives_whole() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    let app = h.app.clone();
    let server = tokio::spawn(async move { axum::serve(listener, app).await });
    crate::install_tls_provider();
    let client = reqwest::Client::new();

    let file = bytes(3 * CHUNK + 100);
    let (id, token) =
        share_files(&h, &me, std::slice::from_ref(&file), json!({ "text": "" })).await;
    let v = view(&h, &token).await;
    let name: String = sqlx::query_scalar("SELECT file FROM blobs WHERE secret_id = ?")
        .bind(id)
        .fetch_one(&h.state.db)
        .await
        .unwrap();
    let path = h.state.cfg.data_dir.join("blobs").join(name);
    let sealed = std::fs::read(&path).unwrap();
    let (head, chunks) = sealed.split_at(HEADER_LEN);
    let chunks: Vec<&[u8]> = chunks.chunks(SEALED_CHUNK).collect();
    let order = |order: &[usize]| {
        let chunks: Vec<&[u8]> = order.iter().map(|i| chunks[*i]).collect();
        [head, &chunks.concat()].concat()
    };
    let mut flipped = sealed.clone();
    *flipped.last_mut().unwrap() ^= 1;
    for (what, blob, size) in [
        ("untouched", sealed.clone(), file.len()),
        ("swapped", order(&[1, 0, 2, 3]), file.len()),
        ("repeated", order(&[0, 1, 1, 3]), file.len()),
        ("dropped", order(&[0, 2, 3]), file.len()),
        ("cut short", order(&[0, 1, 2]), file.len()),
        (
            "cut by a byte",
            sealed[..sealed.len() - 1].to_vec(),
            file.len(),
        ),
        ("with a byte changed at the end", flipped, file.len()),
        // The size in the database fits what is left.
        (
            "dropped, and its size changed",
            order(&[0, 2, 3]),
            2 * CHUNK + 100,
        ),
        (
            "cut short, and its size changed",
            order(&[0, 1, 2]),
            3 * CHUNK,
        ),
    ] {
        std::fs::write(&path, &blob).unwrap();
        sql(&h, &format!("UPDATE blobs SET size = {size}"))
            .await
            .unwrap();
        for (uri, cookie) in [
            (format!("{}/0", v.path), &v.cookie),
            (format!("/api/secrets/{id}/files/0"), &me),
        ] {
            let req = client.get(format!("http://{addr}{uri}"));
            let resp = req.header("cookie", cookie).send().await.unwrap();
            let status = resp.status().as_u16();
            let got = resp.bytes().await;
            if what == "untouched" {
                assert!(status == 200 && got.unwrap() == file);
            } else {
                assert!(status == 500 || got.is_err(), "{what}: {status}");
            }
        }
    }
    server.abort();
}

/// A view isn't used up for a file that can't be sent.
#[tokio::test]
async fn a_missing_file_costs_no_view() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (id, token) = share_files(&h, &me, &[bytes(9)], json!({ "text": "" })).await;
    let dir = h.state.cfg.data_dir.join("blobs");
    for e in std::fs::read_dir(dir).unwrap() {
        std::fs::remove_file(e.unwrap().path()).unwrap();
    }
    let (s, _) = reveal(&h, "", &token, None).await;
    assert_eq!(s, StatusCode::INTERNAL_SERVER_ERROR);
    // Its owner can still see it, and end it.
    assert_eq!(details(&h, &me, id).await["views"], 0);
    assert_eq!(h.state.grants.len(), 0);
}

// --- Grants --------------------------------------------------------------------

#[tokio::test]
async fn a_grant_opens_only_its_own_views_files() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (_, token) = share_files(&h, &me, &[bytes(5)], json!({})).await;
    let (_, other) = share_files(&h, &me, &[bytes(6)], json!({})).await;
    let (a, b, c) = (
        view(&h, &token).await,
        view(&h, &token).await,
        view(&h, &other).await,
    );
    for v in [&a, &b, &c] {
        let (s, _, body) = get(&h, &format!("{}/0", v.path), &v.cookie).await;
        assert_eq!(s, StatusCode::OK);
        assert!(rest(body).await.1);
    }
    let (name, secret) = a.cookie.split_once('=').unwrap();
    let a0 = format!("{}/0", a.path);
    for (uri, cookie) in [
        (a0.clone(), ""),
        (a0.clone(), &b.cookie),
        (a0.clone(), &c.cookie),
        (a0.clone(), me.as_str()),
        (a0.clone(), &format!("{name}=")),
        (a0.clone(), &format!("{name}={token}")),
        (format!("{}/0", c.path), &a.cookie),
        (format!("{}/1", a.path), &a.cookie),
        (format!("{}/-1", a.path), &a.cookie),
        (format!("/api/link/views/{secret}/files/0"), &a.cookie),
    ] {
        let (s, _, body) = get(&h, &uri, cookie).await;
        assert_eq!(s, StatusCode::NOT_FOUND, "{uri} with {cookie}");
        assert_eq!(rest(body).await.0, br#"{"error":"not found"}"#);
    }
    // The owner's own address isn't for visitors, or for other owners.
    let bob = sign_in_unlocked(&h, "bob").await;
    let (s, ..) = get(&h, "/api/secrets/1/files/0", &bob).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let (s, ..) = get(&h, "/api/secrets/1/files/0", &a.cookie).await;
    assert_eq!(s, StatusCode::UNAUTHORIZED);
}

#[tokio::test]
async fn a_grant_lasts_15_minutes() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (_, token) = share_files(&h, &me, &[bytes(5)], json!({})).await;
    let v = view(&h, &token).await;
    let uri = format!("{}/0", v.path);
    h.state.grants.age(GRANT - Duration::from_secs(5));
    sweep_now(&h).await;
    assert_eq!(get(&h, &uri, &v.cookie).await.0, StatusCode::OK);
    h.state.grants.age(Duration::from_secs(5));
    assert_eq!(get(&h, &uri, &v.cookie).await.0, StatusCode::NOT_FOUND);
}

#[tokio::test]
async fn a_grant_runs_only_so_many_downloads_at_once() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let (_, token) = share_files(&h, &me, &[bytes(9 * CHUNK)], json!({})).await;
    let v = view(&h, &token).await;
    let uri = format!("{}/0", v.path);
    let mut open = Vec::new();
    for _ in 0..20 {
        let (s, _, body) = get(&h, &uri, &v.cookie).await;
        assert_eq!(s, StatusCode::OK);
        open.push(body);
    }
    let (s, ..) = get(&h, &uri, &v.cookie).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
    assert!(rest(open.pop().unwrap()).await.1);
    settle().await;
    assert_eq!(get(&h, &uri, &v.cookie).await.0, StatusCode::OK);
}

// --- The last view ---------------------------------------------------------------

/// PLAN §8: no more reveals, but that view's downloads can finish, also one that
/// runs when the grant ends.
#[tokio::test]
async fn a_last_views_files_go_when_its_grant_ends() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let file = bytes(20 * CHUNK);
    for running in [false, true] {
        let files = std::slice::from_ref(&file);
        let (id, token) = share_files(&h, &me, files, json!({ "view_limit": 1 })).await;
        assert_eq!(blob_files(&h), 2);
        let v = view(&h, &token).await;
        assert_eq!(v.body["last_view"], true);

        // Over for everyone else, its owner included.
        assert_eq!(open(&h, "", &token).await.0, StatusCode::NOT_FOUND);
        assert_eq!(reveal(&h, "", &token, None).await.0, StatusCode::NOT_FOUND);
        assert_eq!(blob_files(&h), 1, "the text is gone");
        let d = details(&h, &me, id).await;
        assert_eq!((&d["state"], &d["link"]), (&json!("closing"), &Value::Null));
        assert_eq!(d["contents"], json!([]));
        let own = format!("/api/secrets/{id}");
        let (s, _) = call(&h, "POST", &format!("{own}/open"), &me).await;
        assert_eq!(s, StatusCode::NOT_FOUND);
        let (s, ..) = get(&h, &format!("{own}/files/0"), &me).await;
        assert_eq!(s, StatusCode::NOT_FOUND);

        let uri = format!("{}/0", v.path);
        for _ in 0..2 {
            sweep_now(&h).await;
            let (s, _, body) = get(&h, &uri, &v.cookie).await;
            assert_eq!(s, StatusCode::OK, "and again");
            assert!(rest(body).await == (file.clone(), true));
        }
        settle().await;

        let mut slow = None;
        if running {
            let (_, _, mut body) = get(&h, &uri, &v.cookie).await;
            body.next().await.unwrap().unwrap();
            slow = Some(body);
        }
        h.state.grants.age(GRANT);
        sweep_now(&h).await;
        if let Some(body) = slow {
            assert_eq!(state(&h, id).await, "closing", "one is under way");
            assert_eq!(get(&h, &uri, &v.cookie).await.0, StatusCode::NOT_FOUND);
            assert!(rest(body).await.1, "which may finish");
            settle().await;
            sweep_now(&h).await;
        }
        assert_eq!(state(&h, id).await, "destroyed");
        assert_eq!((blob_files(&h), h.state.grants.len()), (0, 0));
        assert_eq!(details(&h, &me, id).await["reason"], "views");
    }
}

/// Someone who stops reading can't keep the files for longer than an hour.
#[tokio::test]
async fn a_stalled_download_keeps_the_files_for_an_hour_at_most() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let limit = json!({ "view_limit": 1 });
    let (id, token) = share_files(&h, &me, &[bytes(20 * CHUNK)], limit).await;
    let v = view(&h, &token).await;
    let (_, _, mut stalled) = get(&h, &format!("{}/0", v.path), &v.cookie).await;
    stalled.next().await.unwrap().unwrap();
    h.state.grants.age(MAX_DOWNLOAD - Duration::from_secs(5));
    sweep_now(&h).await;
    assert_eq!(state(&h, id).await, "closing");
    h.state.grants.age(Duration::from_secs(5));
    sweep_now(&h).await;
    assert_eq!(state(&h, id).await, "destroyed");
    assert_eq!(blob_files(&h), 0);
    assert!(!rest(stalled).await.1);
}

#[tokio::test]
async fn a_used_up_secret_goes_with_its_grant_time_or_owner() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    for how in ["a restart", "a lock", "its time", "its owner"] {
        let limit = json!({ "view_limit": 1 });
        let (id, token) = share_files(&h, &me, &[bytes(5)], limit).await;
        let v = view(&h, &token).await;
        sweep_now(&h).await;
        assert_eq!(state(&h, id).await, "closing", "{how}");
        match how {
            "a restart" => {
                let mut st = h.state.clone();
                st.grants = Arc::<Grants>::default();
                sweep(&st, 0).await.unwrap();
            }
            "a lock" => {
                vault::lock(&h.state, uid).await;
                sweep_now(&h).await;
                unlock(&h, &me, "passphrase", PASSPHRASE).await;
            }
            "its time" => {
                age(&h, DAY).await;
                assert_eq!(details(&h, &me, id).await["reason"], "views");
                let uri = format!("{}/0", v.path);
                assert_eq!(get(&h, &uri, &v.cookie).await.0, StatusCode::NOT_FOUND);
                sweep_now(&h).await;
            }
            _ => {
                let (s, _) = call(&h, "DELETE", &format!("/api/secrets/{id}"), &me).await;
                assert_eq!(s, StatusCode::NO_CONTENT);
            }
        }
        assert_eq!(state(&h, id).await, "destroyed", "{how}");
        assert_eq!(blob_files(&h), 0, "{how}");
        assert_eq!(details(&h, &me, id).await["reason"], "views", "{how}");
    }
}

/// The sweeper can come at any moment, also right after the last view is
/// counted.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn the_sweeper_never_beats_a_last_view_to_its_files() {
    let h = Arc::new(harness().await);
    let me = sign_in_unlocked(&h, "alice").await;
    let h2 = h.clone();
    let sweeping = tokio::spawn(async move {
        loop {
            sweep_now(&h2).await;
        }
    });
    for _ in 0..40 {
        let limit = json!({ "view_limit": 1, "text": "" });
        let (_, token) = share_files(&h, &me, &[bytes(5)], limit).await;
        let v = view(&h, &token).await;
        tokio::time::sleep(Duration::from_millis(5)).await;
        let (s, ..) = get(&h, &format!("{}/0", v.path), &v.cookie).await;
        assert_eq!(s, StatusCode::OK);
    }
    sweeping.abort();
}

// --- Limits ----------------------------------------------------------------------

/// Drafts sent at once can't reserve more than there is together.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn uploads_at_once_cannot_pass_the_quota() {
    let h = harness_with(|st| {
        let mut cfg = (*st.cfg).clone();
        cfg.max_user = 10 * MB;
        st.cfg = Arc::new(cfg);
    })
    .await;
    let h = Arc::new(h);
    let me = sign_in_unlocked(&h, "alice").await;
    let bob = sign_in_unlocked(&h, "bob").await;
    let big = |size: u64| body(json!({ "text": "", "files": [{ "name": "a", "size": size }] }));
    let all: Vec<_> = (0..30)
        .map(|_| {
            let (h, me, big) = (h.clone(), me.clone(), big(3 * MB));
            tokio::spawn(async move { post_json(&h, "/api/secrets", &me, big).await })
        })
        .collect();
    let mut made = Vec::new();
    for one in all {
        match one.await.unwrap() {
            (StatusCode::OK, b) => made.push(b["id"].as_i64().unwrap()),
            (s, b) => assert_eq!(s, StatusCode::BAD_REQUEST, "{b}"),
        }
    }
    assert_eq!(made.len(), 3);
    let (_, b) = call(&h, "GET", "/api/limits", &me).await;
    assert_eq!((&b["left"], &b["secret"]), (&json!(MB), &json!(100 * MB)));
    // To the byte, text included, and nobody else's.
    let exact = body(json!({ "text": "abc", "files": [{ "name": "a", "size": MB - 2 }] }));
    let (s, _) = post_json(&h, "/api/secrets", &me, exact).await;
    assert_eq!(s, StatusCode::BAD_REQUEST);
    assert_eq!(
        post_json(&h, "/api/secrets", &bob, big(9 * MB)).await.0,
        StatusCode::OK
    );
    assert_eq!(
        post_json(&h, "/api/secrets", &me, big(MB)).await.0,
        StatusCode::OK
    );
    // A draft that is given up makes room again.
    call(&h, "DELETE", &format!("/api/secrets/{}", made[0]), &me).await;
    assert_eq!(
        post_json(&h, "/api/secrets", &me, big(3 * MB)).await.0,
        StatusCode::OK
    );
}

/// What is left free counts everyone's files that are still to come. In shares
/// of what is free now, as other programs use the same disk.
#[tokio::test]
async fn the_disk_is_never_filled() {
    let h = harness_with(|st| {
        let mut cfg = (*st.cfg).clone();
        let free = st.blobs.free().unwrap();
        (cfg.max_secret, cfg.max_user) = (free, free);
        cfg.min_free = free / 2;
        st.cfg = Arc::new(cfg);
    })
    .await;
    let (me, bob) = (
        sign_in_unlocked(&h, "alice").await,
        sign_in_unlocked(&h, "bob").await,
    );
    let third = h.state.cfg.min_free * 2 / 3;
    let big = body(json!({ "text": "", "files": [{ "name": "a", "size": third }] }));
    let (s, b) = post_json(&h, "/api/secrets", &me, big.clone()).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (s, _) = post_json(&h, "/api/secrets", &bob, big.clone()).await;
    assert_eq!(s, StatusCode::INSUFFICIENT_STORAGE);
    call(&h, "DELETE", &format!("/api/secrets/{}", b["id"]), &me).await;
    assert_eq!(
        post_json(&h, "/api/secrets", &bob, big).await.0,
        StatusCode::OK
    );
}

#[tokio::test]
async fn files_need_the_vault() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let id = draft(&h, &me, &[5], json!({})).await;
    let (shared, token) = share_files(&h, &me, &[bytes(5)], json!({})).await;
    let v = view(&h, &token).await;
    vault::lock(&h.state, user_id(&h, "alice").await).await;
    assert_eq!(upload(&h, &me, id, 0, bytes(5)).await, StatusCode::LOCKED);
    let (s, ..) = get(&h, &format!("/api/secrets/{shared}/files/0"), &me).await;
    assert_eq!(s, StatusCode::LOCKED);
    let (s, ..) = get(&h, &format!("{}/0", v.path), &v.cookie).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    let nobody = sign_in(&h, "eve").await;
    let (s, ..) = get(&h, &format!("/api/secrets/{shared}/files/0"), &nobody).await;
    assert_eq!(s, StatusCode::LOCKED, "set up first");
}

// --- Time limits ---------------------------------------------------------------

/// An upload that sends nothing for a while is over, and leaves nothing. Both limits
/// here are 3 seconds in tests.
#[tokio::test]
async fn a_silent_upload_ends() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let data = bytes(3 * CHUNK);
    let id = draft(&h, &me, &[data.len()], json!({})).await;
    let (tx, upload_task) = slow_upload(&h, &me, id, 0);
    for piece in data[..2 * CHUNK].chunks(CHUNK) {
        // Slow isn't silent.
        tokio::time::sleep(Duration::from_secs(2)).await;
        assert!(!upload_task.is_finished());
        tx.send(Bytes::copy_from_slice(piece)).await.unwrap();
    }
    let ended = tokio::time::timeout(Duration::from_secs(10), upload_task).await;
    let status = ended.expect("it was given up").unwrap();
    assert_eq!(status, StatusCode::BAD_REQUEST);
    assert_eq!(blob_files(&h), 1, "only the text");
    assert_eq!(
        upload(&h, &me, id, 0, data).await,
        StatusCode::NO_CONTENT,
        "it can be sent again"
    );
}

/// Owners have no grant that ends, so their downloads have a limit of their own.
#[tokio::test]
async fn an_owners_download_has_a_time_limit() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let data = bytes(8 * CHUNK);
    let (id, _) = share_files(&h, &me, std::slice::from_ref(&data), json!({})).await;
    let uri = format!("/api/secrets/{id}/files/0");
    for (pause, whole) in [(1, true), (4, false)] {
        let (s, _, mut body) = get(&h, &uri, &me).await;
        assert_eq!(s, StatusCode::OK);
        let first = body.next().await.unwrap().unwrap();
        tokio::time::sleep(Duration::from_secs(pause)).await;
        let (got, ended) = rest(body).await;
        assert_eq!(ended, whole, "after {pause} seconds");
        assert_eq!(first.len() + got.len() == data.len(), whole);
    }
}
