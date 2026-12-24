//! The vault through the API, with a software passkey, and what guards
//! unlocking.

use axum::http::StatusCode;
use serde_json::{Value, json};

use super::soft_passkey::SoftPasskey;
use super::*;
use crate::crypto::KdfParams;
use crate::tests::{
    Harness, PASSPHRASE, call, harness, post_json, sign_in, sign_in_unlocked, unlock, user_id,
};
use crate::throttle::FREE_ATTEMPTS;

const REGISTER: &str = "/api/vault/passkeys/register";
const REGISTER_FINISH: &str = "/api/vault/passkeys/register/finish";
const START: &str = "/api/vault/passkey/start";
const FINISH: &str = "/api/vault/passkey/finish";

/// Create the passkey on the server (first touch); returns its ID.
async fn register(h: &Harness, me: &str, pk: &SoftPasskey) -> String {
    let (s, b) = post_json(h, REGISTER, me, Value::Null).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let body = json!({
        "challenge_id": b["challenge_id"],
        "credential": pk.create(&b["options"]),
        "name": "Soft",
    });
    let (s, b) = post_json(h, REGISTER_FINISH, me, body).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b["passkey_id"].as_str().unwrap().to_owned()
}

/// Second touch, or an unlock: start, answer with `pk`, finish. `prf`
/// replaces the passkey's own output.
async fn answer(
    h: &Harness,
    me: &str,
    start: Value,
    pk: &SoftPasskey,
    prf: Option<Value>,
) -> (StatusCode, Value) {
    let (s, b) = post_json(h, START, me, start).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    let (credential, output) = pk.get(&b["options"]);
    let body = json!({
        "challenge_id": b["challenge_id"],
        "credential": credential,
        "prf": prf.unwrap_or(output.into()),
    });
    post_json(h, FINISH, me, body).await
}

#[tokio::test]
async fn the_recovery_code_is_listed_last() {
    let h = harness().await;
    // IDs are random, so one vault could be in order by chance.
    for n in 0..8 {
        let me = sign_in_unlocked(&h, &format!("user{n}")).await;
        let (s, info) = call(&h, "GET", "/api/vault", &me).await;
        assert_eq!(s, StatusCode::OK);
        let kinds: Vec<_> = info["unlockers"]
            .as_array()
            .unwrap()
            .iter()
            .map(|u| &u["kind"])
            .collect();
        assert_eq!(kinds, ["passphrase", "recovery"]);
    }
}

#[tokio::test]
async fn a_passkey_sets_up_and_unlocks() {
    let h = harness().await;
    let me = sign_in(&h, "alice").await;
    let pk = SoftPasskey::new(b"alice's passkey");
    let id = register(&h, &me, &pk).await;
    let (s, b) = answer(&h, &me, json!({ "passkey_id": id }), &pk, None).await;
    assert_eq!((s, &b["state"]), (StatusCode::OK, &json!("unlocked")));
    assert!(b["recovery_code"].is_string(), "shown once at setup");

    post_json(&h, "/api/vault/lock", &me, Value::Null).await;
    let (s, b) = answer(&h, &me, json!({}), &pk, None).await;
    assert_eq!((s, &b["state"]), (StatusCode::OK, &json!("unlocked")));
}

#[tokio::test]
async fn the_prf_output_must_be_32_bytes_and_the_user_verified() {
    let h = harness().await;
    let me = sign_in(&h, "alice").await;
    let mut pk = SoftPasskey::new(b"alice's passkey");
    let id = register(&h, &me, &pk).await;
    let enrol = json!({ "passkey_id": id });
    for prf in [
        Value::Null,
        json!(""),
        json!(super::b64(&[1; 31])),
        json!(super::b64(&[1; 33])),
        json!(super::b64(&[1; 64])),
    ] {
        let (s, b) = answer(&h, &me, enrol.clone(), &pk, Some(prf.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "{prf}: {b}");
    }
    pk.verifies_user = false;
    let (s, b) = answer(&h, &me, enrol, &pk, None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "presence isn't enough: {b}");
    assert!(b["error"].as_str().unwrap().contains("verify"), "{b}");
}

#[tokio::test]
async fn only_the_passkey_being_added_can_answer() {
    let h = harness().await;
    let me = sign_in(&h, "alice").await;
    let (a, b) = (
        SoftPasskey::new(b"passkey a"),
        SoftPasskey::new(b"passkey b"),
    );
    let id = register(&h, &me, &a).await;
    register(&h, &me, &b).await;
    let (s, r) = answer(&h, &me, json!({ "passkey_id": id }), &b, None).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "{r}");
    let uid = user_id(&h, "alice").await;
    assert!(
        db::list_unlockers(&h.state.db, uid)
            .await
            .unwrap()
            .is_empty()
    );
}

#[tokio::test]
async fn wrong_prf_outputs_count_as_attempts() {
    let h = harness().await;
    let me = sign_in(&h, "alice").await;
    let pk = SoftPasskey::new(b"alice's passkey");
    let id = register(&h, &me, &pk).await;
    answer(&h, &me, json!({ "passkey_id": id }), &pk, None).await;
    post_json(&h, "/api/vault/lock", &me, Value::Null).await;
    let wrong = json!(b64(&[9; 32]));
    for i in 0..FREE_ATTEMPTS {
        let (s, b) = answer(&h, &me, json!({}), &pk, Some(wrong.clone())).await;
        assert_eq!(s, StatusCode::BAD_REQUEST, "attempt {i}: {b}");
    }
    let (s, _) = answer(&h, &me, json!({}), &pk, None).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "even the right one");
    // The other ways to unlock share the count.
    let code = crypto::encode_recovery_code(&[7; 20]);
    let (s, _) = unlock(&h, &me, "recovery", &code).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS);
}

#[tokio::test]
async fn ceremonies_belong_to_their_user_and_are_capped() {
    let h = harness().await;
    let v = &h.state.vaults;
    let put = |user: i64| {
        let reg = v
            .webauthn
            .start_passkey_registration(routes::user_handle(user), "a", "a", None)
            .unwrap()
            .1;
        v.put_ceremony(user, Ceremony::Register(reg))
    };
    let id = put(1).unwrap();
    assert!(v.take_ceremony(2, &id).is_none(), "not theirs");
    assert!(v.take_ceremony(1, &id).is_some(), "still the owner's");
    assert!(v.take_ceremony(1, &id).is_none(), "single use");

    let (first, other) = (put(1).unwrap(), put(2).unwrap());
    let mut last = String::new();
    for _ in 0..MAX_CEREMONIES_PER_USER {
        last = put(1).unwrap();
    }
    assert!(v.take_ceremony(1, &first).is_none(), "the oldest went");
    assert!(v.take_ceremony(1, &last).is_some());
    assert!(v.take_ceremony(2, &other).is_some(), "others keep theirs");

    // Full: new ones are refused, and those in progress stay.
    let kept = put(2).unwrap();
    let mut user = 100;
    while v.ceremonies.lock().unwrap().len() < MAX_CEREMONIES {
        put(user).unwrap();
        user += 1;
    }
    assert!(matches!(put(user), Err(AppError::TooManyRequests(_))));
    assert!(v.take_ceremony(2, &kept).is_some());
    // Too old.
    let old = put(3).unwrap();
    let mut map = v.ceremonies.lock().unwrap();
    map.get_mut(&old).unwrap().started = Instant::now().checked_sub(CEREMONY_TTL).unwrap();
    drop(map);
    assert!(v.take_ceremony(3, &old).is_none());
}

/// An unlock that read its unlocker before a reset and finished after it
/// must not put the erased vault's key back in memory.
#[tokio::test]
async fn a_reset_beats_an_unlock_already_under_way() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    post_json(&h, "/api/vault/lock", &me, Value::Null).await;

    // The reset holds the lock; the unlock checks its passphrase and waits.
    let held = h.state.vaults.transition(uid).await;
    let racing = async {
        tokio::join!(
            unlock(&h, &me, "passphrase", PASSPHRASE),
            post_json(&h, "/api/vault/recovery", &me, Value::Null),
            async {
                tokio::time::sleep(Duration::from_millis(500)).await;
                assert!(h.state.vaults.get(uid).is_none(), "waits for the lock");
                h.state.vaults.close(uid, &held);
                db::reset_vault(&h.state.db, uid).await.unwrap();
                drop(held);
            }
        )
    };
    let ((s, b), (s2, _), ()) = racing.await;
    assert_eq!(s, StatusCode::CONFLICT, "{b}");
    assert_eq!(s2, StatusCode::LOCKED);
    assert!(h.state.vaults.get(uid).is_none());
    assert_eq!(state_of(&h.state, uid).await.unwrap(), VaultState::Setup);
    assert!(
        db::list_unlockers(&h.state.db, uid)
            .await
            .unwrap()
            .is_empty()
    );
}

/// A reset runs to its end even if the browser goes away meanwhile: half of
/// one could leave a vault that was meant to be gone.
#[tokio::test]
async fn a_dropped_reset_still_finishes() {
    let h = harness().await;
    sign_in_unlocked(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    let held = h.state.vaults.transition(uid).await;
    let request = reset(&h.state, uid);
    assert!(
        tokio::time::timeout(Duration::from_millis(50), request)
            .await
            .is_err(),
        "waits for the lock"
    );
    drop(held);
    for _ in 0..200 {
        if state_of(&h.state, uid).await.unwrap() == VaultState::Setup {
            assert!(h.state.vaults.get(uid).is_none());
            return;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    panic!("the reset was dropped with its request");
}

/// Argon2 can't be cancelled, so a dropped request must not let the next run
/// start beside the one still going.
#[tokio::test]
async fn a_dropped_request_keeps_argon2_to_one_run() {
    let h = harness().await;
    let v = &h.state.vaults;
    let slow = KdfParams {
        m_kib: 64 * 1024,
        t: 8,
        p: 1,
    };
    let run = v.argon.run(Zeroizing::new("x".into()), vec![0; 16], slow);
    let dropped = tokio::time::timeout(Duration::from_millis(1), run).await;
    assert!(dropped.is_err(), "still running");
    assert_eq!(
        v.argon.permits().available_permits(),
        0,
        "freed under a running hash"
    );
    // The next one waits for it, then runs.
    v.argon
        .run(Zeroizing::new("x".into()), vec![0; 16], KdfParams::DEFAULT)
        .await
        .unwrap();
    assert_eq!(v.argon.permits().available_permits(), 1);
}

/// However resets, unlocks and new unlockers interleave, a key in memory
/// always belongs to a stored vault that its passphrase opens.
#[tokio::test]
async fn resets_racing_setup_leave_one_consistent_vault() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    let set = json!({ "passphrase": PASSPHRASE });
    for round in 0..10 {
        tokio::join!(
            post_json(&h, "/api/vault/passphrase", &me, set.clone()),
            post_json(
                &h,
                "/api/vault/reset",
                &me,
                json!({ "confirm": "alice@example.test" })
            ),
            unlock(&h, &me, "passphrase", PASSPHRASE),
            post_json(&h, "/api/vault/recovery", &me, Value::Null),
        );
        let open = h.state.vaults.get(uid).is_some();
        let stored = db::has_vault(&h.state.db, uid).await.unwrap();
        let unlockers = db::list_unlockers(&h.state.db, uid).await.unwrap().len();
        assert!(stored || !open, "round {round}: a key without a vault");
        assert_eq!(unlockers, if stored { 2 } else { 0 }, "round {round}");
        if !stored {
            let (s, b) = post_json(&h, "/api/vault/passphrase", &me, set.clone()).await;
            assert_eq!(s, StatusCode::OK, "round {round}: {b}");
        }
        post_json(&h, "/api/vault/lock", &me, Value::Null).await;
        let (s, b) = unlock(&h, &me, "passphrase", PASSPHRASE).await;
        assert_eq!(s, StatusCode::OK, "round {round}: {b}");
    }
}

/// Through the API: with a passphrase and a passkey, removing both at once
/// leaves one of them.
#[tokio::test]
async fn racing_removals_keep_a_way_to_unlock() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    let pk = SoftPasskey::new(b"alice's passkey");
    let id = register(&h, &me, &pk).await;
    let (s, _) = answer(&h, &me, json!({ "passkey_id": id }), &pk, None).await;
    assert_eq!(s, StatusCode::OK);
    let phrase = db::list_unlockers(&h.state.db, uid)
        .await
        .unwrap()
        .into_iter()
        .find(|u| u.kind == KIND_PASSPHRASE)
        .unwrap();
    let (a, b) = (
        format!("/api/vault/unlockers/{}", phrase.id),
        format!("/api/vault/passkeys/{id}"),
    );
    let (a, b) = tokio::join!(call(&h, "DELETE", &a, &me), call(&h, "DELETE", &b, &me),);
    let mut got = [a.0, b.0];
    got.sort();
    assert_eq!(got, [StatusCode::NO_CONTENT, StatusCode::BAD_REQUEST]);
}

async fn state(h: &Harness, me: &str) -> Value {
    call(h, "GET", "/api/me", me).await.1["vault"].clone()
}

#[tokio::test]
async fn setup_lock_and_unlock() {
    let h = harness().await;
    let me = sign_in(&h, "alice").await;
    assert_eq!(state(&h, &me).await, "setup");
    let (s, _) = unlock(&h, &me, "passphrase", PASSPHRASE).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "nothing to unlock");
    let (s, b) = post_json(&h, "/api/vault/recovery", &me, Value::Null).await;
    assert_eq!((s, &b["code"]), (StatusCode::LOCKED, &json!("vault_setup")));

    let set = async |p: &str| {
        post_json(&h, "/api/vault/passphrase", &me, json!({ "passphrase": p })).await
    };
    assert_eq!(set("too short").await.0, StatusCode::BAD_REQUEST);
    assert_eq!(state(&h, &me).await, "setup");
    let (s, b) = set(PASSPHRASE).await;
    assert_eq!((s, &b["state"]), (StatusCode::OK, &json!("unlocked")));
    let code = b["recovery_code"].as_str().unwrap().to_owned();

    // The overview holds nothing that helps to open the vault.
    let (_, info) = call(&h, "GET", "/api/vault", &me).await;
    assert_eq!(info["unlockers"].as_array().unwrap().len(), 2);
    for field in ["wrapped", "salt", "params"] {
        assert!(!info.to_string().contains(field), "{field}: {info}");
    }

    // A new passphrase keeps the vault, and so the recovery code.
    let (s, b) = set("a different passphrase").await;
    assert_eq!((s, &b["recovery_code"]), (StatusCode::OK, &Value::Null));

    let lock = async || post_json(&h, "/api/vault/lock", &me, Value::Null).await;
    assert_eq!(lock().await.1["state"], "locked");
    assert_eq!(state(&h, &me).await, "locked");
    // Nothing that needs the key works, and no new one is made.
    for path in ["/api/vault/recovery", REGISTER] {
        let (s, b) = post_json(&h, path, &me, Value::Null).await;
        assert_eq!(
            (s, &b["code"]),
            (StatusCode::LOCKED, &json!("vault_locked"))
        );
    }
    assert_eq!(set(PASSPHRASE).await.0, StatusCode::LOCKED);

    let (s, _) = unlock(&h, &me, "passphrase", PASSPHRASE).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "it was replaced");
    let (s, _) = unlock(&h, &me, "passphrase", "a different passphrase").await;
    assert_eq!(s, StatusCode::OK);
    assert_eq!(state(&h, &me).await, "unlocked");

    lock().await;
    let wrong = crypto::encode_recovery_code(&[7; 20]);
    for bad in [wrong.as_str(), "not a code"] {
        let (s, _) = unlock(&h, &me, "recovery", bad).await;
        assert_eq!(s, StatusCode::BAD_REQUEST);
        assert_eq!(state(&h, &me).await, "locked");
    }
    let (s, _) = unlock(&h, &me, "recovery", &code.to_lowercase()).await;
    assert_eq!(s, StatusCode::OK);

    let (_, b) = post_json(&h, "/api/vault/recovery", &me, Value::Null).await;
    let new = b["recovery_code"].as_str().unwrap().to_owned();
    lock().await;
    let (s, _) = unlock(&h, &me, "recovery", &code).await;
    assert_eq!(s, StatusCode::BAD_REQUEST, "the old code is gone");
    let (s, _) = unlock(&h, &me, "recovery", &new).await;
    assert_eq!(s, StatusCode::OK);
}

/// The same data key comes back whichever way it was unlocked, and a restart
/// (a new set of vaults) forgets it.
#[tokio::test]
async fn every_unlocker_opens_the_same_key() {
    let h = harness().await;
    let me = sign_in(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    let body = json!({ "passphrase": PASSPHRASE });
    let (_, b) = post_json(&h, "/api/vault/passphrase", &me, body).await;
    let dek = *h.state.vaults.get(uid).unwrap().dek();
    for (how, with) in [
        ("passphrase", PASSPHRASE),
        ("recovery", b["recovery_code"].as_str().unwrap()),
    ] {
        lock(&h.state, uid).await;
        assert!(h.state.vaults.get(uid).is_none());
        assert_eq!(unlock(&h, &me, how, with).await.0, StatusCode::OK);
        assert!(*h.state.vaults.get(uid).unwrap().dek() == dek, "{how}");
    }
    assert!(Vaults::new(&h.state.cfg).unwrap().get(uid).is_none());
}

/// The stored copy opens only with the server key and the user's own key, in
/// the row it was made for.
#[tokio::test]
async fn a_stored_key_needs_both_keys_and_its_own_row() {
    let server = MasterKey::for_tests(1);
    let (kek, dek) = ([2; 32], [3; 32]);
    let new = new_unlocker(&server, 7, KIND_RECOVERY, &kek, &dek, vec![], None, None).unwrap();
    let row = Unlocker {
        id: new.id,
        user_id: 7,
        kind: new.kind.into(),
        passkey_id: None,
        salt: new.salt,
        params: None,
        wrapped: new.wrapped,
        created_at: 0,
        last_used_at: None,
    };
    assert!(*unwrap(&server, &row, &kek).unwrap().dek() == dek);
    assert!(unwrap(&server, &row, &[9; 32]).is_none());
    assert!(unwrap(&MasterKey::for_tests(9), &row, &kek).is_none());
    let other = Unlocker {
        user_id: 8,
        ..row.clone()
    };
    assert!(unwrap(&server, &other, &kek).is_none());
}

#[tokio::test]
async fn attempts_are_spaced_out_even_when_sent_at_once() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let bob = sign_in_unlocked(&h, "bob").await;
    for who in [&me, &bob] {
        post_json(&h, "/api/vault/lock", who, Value::Null).await;
    }
    // They all arrive before the first Argon2 run ends.
    let h = Arc::new(h);
    let mut tries = tokio::task::JoinSet::new();
    for _ in 0..12 {
        let (h, me) = (h.clone(), me.clone());
        tries.spawn(async move { unlock(&h, &me, "passphrase", "wrong passphrase").await.0 });
    }
    let got = tries.join_all().await;
    let count = |s| got.iter().filter(|g| **g == s).count();
    assert_eq!(count(StatusCode::BAD_REQUEST), 5, "{got:?}");
    assert_eq!(count(StatusCode::TOO_MANY_REQUESTS), 7, "{got:?}");

    let (s, _) = unlock(&h, &me, "passphrase", PASSPHRASE).await;
    assert_eq!(s, StatusCode::TOO_MANY_REQUESTS, "even the right one");
    let (s, _) = unlock(&h, &bob, "passphrase", PASSPHRASE).await;
    assert_eq!(s, StatusCode::OK, "others aren't held up");
}

#[tokio::test]
async fn the_last_way_in_stays_and_nobody_else_can_touch_it() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let bob = sign_in_unlocked(&h, "bob").await;
    let (_, info) = call(&h, "GET", "/api/vault", &me).await;
    for u in info["unlockers"].as_array().unwrap() {
        let path = format!("/api/vault/unlockers/{}", u["id"].as_str().unwrap());
        assert_eq!(
            call(&h, "DELETE", &path, &bob).await.0,
            StatusCode::NOT_FOUND
        );
        assert_eq!(
            call(&h, "DELETE", &path, &me).await.0,
            StatusCode::BAD_REQUEST
        );
    }
    let pk = SoftPasskey::new(b"alice's passkey");
    let id = register(&h, &me, &pk).await;
    let path = format!("/api/vault/passkeys/{id}");
    assert_eq!(
        call(&h, "DELETE", &path, &bob).await.0,
        StatusCode::NOT_FOUND
    );
    // Bob can't enrol it either.
    let (s, _) = post_json(&h, START, &bob, json!({ "passkey_id": id })).await;
    assert_eq!(s, StatusCode::NOT_FOUND);
    assert_eq!(
        call(&h, "DELETE", &path, &me).await.0,
        StatusCode::NO_CONTENT
    );
}

#[tokio::test]
async fn a_reset_needs_its_phrase_and_erases_only_your_own_vault() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let bob = sign_in_unlocked(&h, "bob").await;
    let reset = async |confirm: &str| {
        post_json(&h, "/api/vault/reset", &me, json!({ "confirm": confirm })).await
    };
    for wrong in ["", "erase", "bob@example.test"] {
        assert_eq!(reset(wrong).await.0, StatusCode::BAD_REQUEST, "{wrong}");
    }
    assert_eq!(state(&h, &me).await, "unlocked");
    assert_eq!(reset(" ALICE@example.test ").await.1["state"], "setup");
    assert_eq!(state(&h, &me).await, "setup");
    assert_eq!(state(&h, &bob).await, "unlocked");
    for table in ["vaults", "unlockers", "passkeys"] {
        let sql = format!("SELECT count(*) FROM {table} WHERE user_id = ?");
        let left: i64 = sqlx::query_scalar(sqlx::AssertSqlSafe(sql))
            .bind(user_id(&h, "alice").await)
            .fetch_one(&h.state.db)
            .await
            .unwrap();
        assert_eq!(left, 0, "{table}");
    }
}

/// Signing out leaves the vault open: the owner's links go on working.
#[tokio::test]
async fn signing_out_does_not_lock() {
    let h = harness().await;
    let me = sign_in_unlocked(&h, "alice").await;
    let uid = user_id(&h, "alice").await;
    post_json(&h, "/auth/logout", &me, Value::Null).await;
    assert_eq!(
        call(&h, "GET", "/api/me", &me).await.0,
        StatusCode::UNAUTHORIZED
    );
    assert!(h.state.vaults.get(uid).is_some());
}
