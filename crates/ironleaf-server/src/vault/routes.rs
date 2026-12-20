//! `/api/vault`: set up, unlock, lock and manage the ways to unlock.
//!
//! Passkeys here only unlock; signing in stays with OIDC. Adding one
//! takes two touches: one to create it (with the PRF extension requested,
//! since security keys only enable `hmac-secret` when asked at creation),
//! one to evaluate its PRF and wrap the data key. Request bodies of these
//! routes are never logged.

use axum::extract::{Path, State};
use axum::http::StatusCode;
use axum::routing::{delete, get, post};
use axum::{Json, Router};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use sha2::{Digest, Sha256};
use webauthn_rs::prelude::{
    Passkey, PasskeyAuthentication, PublicKeyCredential, RegisterPublicKeyCredential, Uuid,
};
use zeroize::Zeroizing;

use super::{
    Ceremony, INFO_PASSPHRASE, INFO_PRF, INFO_RECOVERY, KIND_PASSPHRASE, KIND_PRF, KIND_RECOVERY,
    VaultState, b64, finish_unlock, new_unlocker, recovery_unlocker, require, state_of, unb64,
    with_dek_or_create,
};
use crate::AppState;
use crate::auth::CurrentUser;
use crate::crypto::{self, KdfParams, passkey_aad};
use crate::db::{self, Removal, Removing};
use crate::error::{AppError, AppResult};

const MIN_PASSPHRASE_CHARS: usize = 12;
const MAX_PASSPHRASE_BYTES: usize = 1024;
const MAX_PASSKEYS: usize = 20;

fn clean_passphrase(p: String) -> AppResult<Zeroizing<String>> {
    let p = Zeroizing::new(p);
    if p.chars().count() < MIN_PASSPHRASE_CHARS {
        return Err(AppError::BadRequest(format!(
            "Use at least {MIN_PASSPHRASE_CHARS} characters. Four or more random words work well."
        )));
    }
    if p.len() > MAX_PASSPHRASE_BYTES {
        return Err(AppError::BadRequest("That passphrase is too long.".into()));
    }
    Ok(p)
}

fn clean_name(n: Option<&str>) -> String {
    let n: String = n
        .unwrap_or_default()
        .chars()
        .filter(|c| !c.is_control())
        .take(64)
        .collect();
    match n.trim() {
        "" => "Passkey".into(),
        t => t.into(),
    }
}

/// The phrase typed to confirm erasing everything: the account's email,
/// or `erase` when the identity provider gave none.
async fn reset_phrase(st: &AppState, uid: i64) -> AppResult<String> {
    let u = db::user(&st.db, uid).await?.ok_or(AppError::Unauthorized)?;
    Ok(u.email
        .filter(|e| !e.is_empty())
        .unwrap_or_else(|| "erase".into()))
}

// --- Overview, lock, reset -------------------------------------------------

#[derive(Serialize)]
struct UnlockerInfo {
    id: String,
    kind: String,
    passkey_id: Option<String>,
    /// The passkey's name, for passkey unlockers.
    name: Option<String>,
    created_at: i64,
    last_used_at: Option<i64>,
}

/// `GET /api/vault`
async fn info(State(st): State<AppState>, CurrentUser(uid): CurrentUser) -> AppResult<Json<Value>> {
    let state = state_of(&st, uid).await?;
    let passkeys = db::list_passkeys(&st.db, uid).await?;
    let unlockers: Vec<UnlockerInfo> = db::list_unlockers(&st.db, uid)
        .await?
        .into_iter()
        .map(|u| UnlockerInfo {
            name: u.passkey_id.as_ref().and_then(|pid| {
                passkeys
                    .iter()
                    .find(|p| &p.id == pid)
                    .map(|p| p.name.clone())
            }),
            id: u.id,
            kind: u.kind,
            passkey_id: u.passkey_id,
            created_at: u.created_at,
            last_used_at: u.last_used_at,
        })
        .collect();
    let passkeys: Vec<Value> = passkeys
        .iter()
        .map(|p| {
            let unlocks = unlockers
                .iter()
                .any(|u| u.passkey_id.as_deref() == Some(&p.id));
            json!({ "id": p.id, "name": p.name, "unlocks": unlocks,
                    "created_at": p.created_at, "last_used_at": p.last_used_at })
        })
        .collect();
    Ok(Json(json!({
        "state": state,
        "unlockers": unlockers,
        "passkeys": passkeys,
        "min_passphrase_chars": MIN_PASSPHRASE_CHARS,
        "reset_phrase": reset_phrase(&st, uid).await?,
    })))
}

/// `POST /api/vault/lock`: forget the key until the next unlock, which takes
/// the owner's links offline.
async fn lock(State(st): State<AppState>, CurrentUser(uid): CurrentUser) -> AppResult<Json<Value>> {
    super::lock(&st, uid).await;
    tracing::info!(user_id = uid, "locked vault");
    Ok(Json(json!({ "state": state_of(&st, uid).await? })))
}

#[derive(Deserialize)]
struct ResetBody {
    confirm: String,
}

/// `POST /api/vault/reset`: when every way to unlock is lost, erase the vault
/// with everything in it and start again.
async fn reset(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Json(body): Json<ResetBody>,
) -> AppResult<Json<Value>> {
    let phrase = reset_phrase(&st, uid).await?;
    if !body.confirm.trim().eq_ignore_ascii_case(&phrase) {
        return Err(AppError::BadRequest(format!(
            "Type {phrase} exactly to confirm."
        )));
    }
    super::reset(&st, uid).await?;
    tracing::warn!(user_id = uid, "erased vault at the user's request");
    Ok(Json(json!({ "state": VaultState::Setup })))
}

async fn remove(st: &AppState, uid: i64, what: Removing<'_>) -> AppResult<StatusCode> {
    match db::remove_unlocker(&st.db, uid, what).await? {
        Removal::Removed => {
            tracing::info!(user_id = uid, "removed a way to unlock");
            Ok(StatusCode::NO_CONTENT)
        }
        Removal::NotFound => Err(AppError::NotFound),
        Removal::Last => Err(AppError::BadRequest(
            "This is your only passkey or passphrase. Add another one first.".into(),
        )),
        Removal::Recovery => Err(AppError::BadRequest(
            "The recovery code can't be removed, only replaced with a new one.".into(),
        )),
    }
}

/// `DELETE /api/vault/unlockers/{id}`
async fn delete_unlocker(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    remove(&st, uid, Removing::Unlocker(&id)).await
}

/// `DELETE /api/vault/passkeys/{id}`, with its unlocker.
async fn delete_passkey(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Path(id): Path<String>,
) -> AppResult<StatusCode> {
    remove(&st, uid, Removing::Passkey(&id)).await
}

// --- Passphrase and recovery code ------------------------------------------

#[derive(Deserialize)]
struct PassphraseBody {
    passphrase: String,
}

/// `POST /api/vault/passphrase`: set up with a passphrase, or add/replace it.
async fn set_passphrase(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Json(body): Json<PassphraseBody>,
) -> AppResult<Json<Value>> {
    let passphrase = clean_passphrase(body.passphrase)?;
    // Refuse before spending a second of Argon2 on it.
    if state_of(&st, uid).await? == VaultState::Locked {
        return Err(AppError::Locked(VaultState::Locked));
    }
    let salt = crypto::random_secret::<16>()?.to_vec();
    let params = KdfParams::DEFAULT;
    let stretched = st
        .vaults
        .argon
        .run(passphrase, salt.clone(), params)
        .await?;
    let kek = crypto::hkdf_key(stretched.as_ref(), &salt, INFO_PASSPHRASE);
    let make = |dek: &[u8; 32]| {
        new_unlocker(
            &st.key,
            uid,
            KIND_PASSPHRASE,
            &kek,
            dek,
            salt,
            None,
            Some(params.encode()),
        )
    };
    let recovery_code = with_dek_or_create(&st, uid, make, async |u| {
        Ok(db::replace_unlocker(&st.db, uid, &u).await?)
    })
    .await?;
    tracing::info!(user_id = uid, "set passphrase");
    Ok(Json(json!({
        "state": VaultState::Unlocked,
        "recovery_code": recovery_code.as_deref().map(String::as_str),
    })))
}

/// `POST /api/vault/unlock/passphrase`
async fn unlock_passphrase(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Json(body): Json<PassphraseBody>,
) -> AppResult<Json<Value>> {
    let passphrase = Zeroizing::new(body.passphrase);
    if passphrase.len() > MAX_PASSPHRASE_BYTES {
        return Err(AppError::BadRequest("That passphrase isn't right.".into()));
    }
    let unlockers = db::list_unlockers(&st.db, uid).await?;
    let Some(row) = unlockers.iter().find(|u| u.kind == KIND_PASSPHRASE) else {
        return Err(AppError::BadRequest(
            "You haven't set a passphrase. Use your passkey or recovery code.".into(),
        ));
    };
    st.vaults.attempts.begin(uid)?;
    let params = KdfParams::decode(row.params.as_deref().unwrap_or_default())
        .ok_or_else(|| AppError::Internal("bad stored KDF parameters".into()))?;
    let stretched = st
        .vaults
        .argon
        .run(passphrase, row.salt.clone(), params)
        .await?;
    let kek = crypto::hkdf_key(stretched.as_ref(), &row.salt, INFO_PASSPHRASE);
    finish_unlock(&st, uid, row, &kek, "That passphrase isn't right.").await?;
    Ok(Json(json!({ "state": VaultState::Unlocked })))
}

#[derive(Deserialize)]
struct RecoveryBody {
    code: String,
}

/// `POST /api/vault/unlock/recovery`
async fn unlock_recovery(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Json(body): Json<RecoveryBody>,
) -> AppResult<Json<Value>> {
    let code = Zeroizing::new(body.code);
    let Some(bytes) = crypto::decode_recovery_code(&code) else {
        return Err(AppError::BadRequest(
            "That doesn't look like a recovery code: it has 32 letters and digits.".into(),
        ));
    };
    let unlockers = db::list_unlockers(&st.db, uid).await?;
    let Some(row) = unlockers.iter().find(|u| u.kind == KIND_RECOVERY) else {
        return Err(AppError::BadRequest(
            "There's no recovery code for this account.".into(),
        ));
    };
    st.vaults.attempts.begin(uid)?;
    let kek = crypto::hkdf_key(bytes.as_ref(), &row.salt, INFO_RECOVERY);
    finish_unlock(&st, uid, row, &kek, "That recovery code isn't right.").await?;
    Ok(Json(json!({ "state": VaultState::Unlocked })))
}

/// `POST /api/vault/recovery`: replace the recovery code (needs the key).
async fn new_recovery_code(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
) -> AppResult<Json<Value>> {
    // As in `with_dek_or_create`: a reset can't come in between.
    let _held = st.vaults.transition(uid).await;
    let key = require(&st, uid).await?;
    let (u, code) = recovery_unlocker(&st.key, uid, key.dek())?;
    db::replace_unlocker(&st.db, uid, &u).await?;
    tracing::info!(user_id = uid, "replaced recovery code");
    Ok(Json(json!({ "recovery_code": code.as_str() })))
}

// --- Passkeys with the PRF extension ---------------------------------------

/// A stable WebAuthn user handle that reveals nothing about the user.
pub(super) fn user_handle(uid: i64) -> Uuid {
    let h = Sha256::digest(format!("ironleaf/webauthn-user/{uid}"));
    let mut b = [0u8; 16];
    b.copy_from_slice(&h[..16]);
    Uuid::from_bytes(b)
}

async fn user_passkeys(st: &AppState, uid: i64) -> AppResult<Vec<(db::PasskeyRow, Passkey)>> {
    db::list_passkeys(&st.db, uid)
        .await?
        .into_iter()
        .map(|r| {
            let plain = st.key.open(&passkey_aad(uid, &r.id), &r.data)?;
            let pk: Passkey = serde_json::from_slice(&plain)?;
            Ok((r, pk))
        })
        .collect()
}

/// `POST /api/vault/passkeys/register`: options to create a new passkey.
async fn register_start(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
) -> AppResult<Json<Value>> {
    if state_of(&st, uid).await? == VaultState::Locked {
        return Err(AppError::Locked(VaultState::Locked));
    }
    let existing = user_passkeys(&st, uid).await?;
    if existing.len() >= MAX_PASSKEYS {
        return Err(AppError::BadRequest(
            "You have the most passkeys allowed. Remove one first.".into(),
        ));
    }
    let user = db::user(&st.db, uid).await?.ok_or(AppError::Unauthorized)?;
    let name = user.email.clone().unwrap_or_else(|| "Ironleaf".into());
    let display = user.name.clone().unwrap_or_else(|| name.clone());
    let exclude = existing
        .iter()
        .map(|(_, pk)| pk.cred_id().clone())
        .collect();
    let (ccr, reg) = st
        .vaults
        .webauthn
        .start_passkey_registration(user_handle(uid), &name, &display, Some(exclude))
        .map_err(|e| AppError::Internal(format!("webauthn: {e}")))?;
    let mut options = serde_json::to_value(&ccr)?;
    // Security keys only enable hmac-secret (PRF) when asked at creation.
    options["publicKey"]["extensions"]["prf"] = json!({});
    let challenge_id = st.vaults.put_ceremony(uid, Ceremony::Register(reg))?;
    Ok(Json(
        json!({ "challenge_id": challenge_id, "options": options }),
    ))
}

#[derive(Deserialize)]
struct RegisterFinish {
    challenge_id: String,
    credential: RegisterPublicKeyCredential,
    name: Option<String>,
}

/// `POST /api/vault/passkeys/register/finish`: store the new passkey. It
/// unlocks nothing until `/api/vault/passkey/start` enrols it.
async fn register_finish(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Json(body): Json<RegisterFinish>,
) -> AppResult<Json<Value>> {
    let Some(Ceremony::Register(reg)) = st.vaults.take_ceremony(uid, &body.challenge_id) else {
        return Err(AppError::BadRequest(
            "That request expired. Please try again.".into(),
        ));
    };
    let passkey = st
        .vaults
        .webauthn
        .finish_passkey_registration(&body.credential, &reg)
        .map_err(|e| {
            tracing::warn!(user_id = uid, "passkey registration failed: {e}");
            AppError::BadRequest("We couldn't verify that passkey. Please try again.".into())
        })?;
    let id = b64(passkey.cred_id().as_ref());
    let data = Zeroizing::new(serde_json::to_vec(&passkey)?);
    let sealed = st.key.seal(&passkey_aad(uid, &id), &data)?;
    if !db::insert_passkey(&st.db, uid, &id, &clean_name(body.name.as_deref()), &sealed).await? {
        return Err(AppError::Conflict(
            "This passkey is already registered.".into(),
        ));
    }
    tracing::info!(user_id = uid, "registered passkey");
    Ok(Json(json!({ "passkey_id": id })))
}

#[derive(Deserialize)]
struct PasskeyStart {
    passkey_id: Option<String>,
}

/// `POST /api/vault/passkey/start`: with `passkey_id`, enrol that passkey
/// (sets up the vault if there is none); without, unlock with any of the
/// user's PRF passkeys.
async fn passkey_start(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Json(body): Json<PasskeyStart>,
) -> AppResult<Json<Value>> {
    let passkeys = user_passkeys(&st, uid).await?;
    let unlockers = db::list_unlockers(&st.db, uid).await?;

    let (ceremony, prf): (Box<dyn FnOnce(PasskeyAuthentication) -> Ceremony>, Value);
    let allowed: Vec<Passkey>;
    match body.passkey_id {
        Some(pid) => {
            if state_of(&st, uid).await? == VaultState::Locked {
                return Err(AppError::Locked(VaultState::Locked));
            }
            if unlockers
                .iter()
                .any(|u| u.passkey_id.as_deref() == Some(pid.as_str()))
            {
                return Err(AppError::Conflict(
                    "This passkey already unlocks your vault.".into(),
                ));
            }
            let pk = passkeys
                .iter()
                .find(|(r, _)| r.id == pid)
                .map(|(_, pk)| pk.clone())
                .ok_or(AppError::NotFound)?;
            let salt = crypto::random_secret::<32>()?.to_vec();
            prf = json!({ "eval": { "first": b64(&salt) } });
            allowed = vec![pk];
            ceremony = Box::new(move |state| Ceremony::Enrol {
                passkey_id: pid,
                salt,
                state,
            });
        }
        None => {
            let mut by_cred = serde_json::Map::new();
            let mut list = Vec::new();
            for u in unlockers.iter().filter(|u| u.kind == KIND_PRF) {
                if let Some((r, pk)) = passkeys
                    .iter()
                    .find(|(r, _)| Some(&r.id) == u.passkey_id.as_ref())
                {
                    by_cred.insert(r.id.clone(), json!({ "first": b64(&u.salt) }));
                    list.push(pk.clone());
                }
            }
            if list.is_empty() {
                return Err(AppError::BadRequest(
                    "None of your passkeys can unlock your vault. Use your passphrase or recovery \
                     code."
                        .into(),
                ));
            }
            prf = json!({ "evalByCredential": by_cred });
            allowed = list;
            ceremony = Box::new(Ceremony::Unlock);
        }
    }

    let (rcr, auth) = st
        .vaults
        .webauthn
        .start_passkey_authentication(&allowed)
        .map_err(|e| AppError::Internal(format!("webauthn: {e}")))?;
    let mut options = serde_json::to_value(&rcr)?;
    options["publicKey"]["extensions"]["prf"] = prf;
    if let Some(o) = options.as_object_mut() {
        o.remove("mediation");
    }
    let challenge_id = st.vaults.put_ceremony(uid, ceremony(auth))?;
    Ok(Json(
        json!({ "challenge_id": challenge_id, "options": options }),
    ))
}

#[derive(Deserialize)]
struct PasskeyFinish {
    challenge_id: String,
    credential: PublicKeyCredential,
    /// `prf.results.first` from the browser, base64url. Missing when the
    /// passkey or browser doesn't support PRF.
    prf: Option<String>,
}

/// `POST /api/vault/passkey/finish`. Setting up returns `recovery_code`.
async fn passkey_finish(
    State(st): State<AppState>,
    CurrentUser(uid): CurrentUser,
    Json(body): Json<PasskeyFinish>,
) -> AppResult<Json<Value>> {
    // Wiped however this ends.
    let prf = body.prf.map(Zeroizing::new);
    let (auth, enrol) = match st.vaults.take_ceremony(uid, &body.challenge_id) {
        Some(Ceremony::Enrol {
            passkey_id,
            salt,
            state,
        }) => (state, Some((passkey_id, salt))),
        Some(Ceremony::Unlock(state)) => (state, None),
        _ => {
            return Err(AppError::BadRequest(
                "That request expired. Please try again.".into(),
            ));
        }
    };
    let result = st
        .vaults
        .webauthn
        .finish_passkey_authentication(&body.credential, &auth)
        .map_err(|e| {
            tracing::warn!(user_id = uid, "vault passkey check failed: {e}");
            AppError::BadRequest("We couldn't verify that passkey.".into())
        })?;
    let cred_id = b64(result.cred_id().as_ref());

    // Keep the signature counter and backup state current.
    if let Some((row, mut pk)) = user_passkeys(&st, uid)
        .await?
        .into_iter()
        .find(|(r, _)| r.id == cred_id)
    {
        let data = match pk.update_credential(&result) {
            Some(true) => {
                let plain = Zeroizing::new(serde_json::to_vec(&pk)?);
                Some(st.key.seal(&passkey_aad(uid, &row.id), &plain)?)
            }
            _ => None,
        };
        db::update_passkey(&st.db, uid, &row.id, data.as_deref()).await?;
    }

    let prf = prf
        .as_deref()
        .and_then(|p| unb64(p))
        .map(Zeroizing::new)
        .filter(|p| p.len() == 32)
        .ok_or_else(|| {
            AppError::BadRequest(
                "This passkey or browser doesn't support the PRF extension, so it can't \
                 unlock your vault. Use a passphrase instead, or try another browser."
                    .into(),
            )
        })?;

    match enrol {
        Some((passkey_id, salt)) => {
            if cred_id != passkey_id {
                return Err(AppError::BadRequest(
                    "A different passkey answered. Please try again.".into(),
                ));
            }
            let kek = crypto::hkdf_key(&prf, &salt, INFO_PRF);
            let make = |dek: &[u8; 32]| {
                new_unlocker(
                    &st.key,
                    uid,
                    KIND_PRF,
                    &kek,
                    dek,
                    salt,
                    Some(passkey_id),
                    None,
                )
            };
            let recovery_code = with_dek_or_create(&st, uid, make, async |u| {
                Ok(db::insert_unlocker(&st.db, uid, &u).await?)
            })
            .await?;
            tracing::info!(user_id = uid, "added passkey unlocker");
            Ok(Json(json!({
                "state": VaultState::Unlocked,
                "recovery_code": recovery_code.as_deref().map(String::as_str),
            })))
        }
        None => {
            let unlockers = db::list_unlockers(&st.db, uid).await?;
            let row = unlockers
                .iter()
                .find(|u| u.kind == KIND_PRF && u.passkey_id.as_deref() == Some(&cred_id))
                .ok_or_else(|| {
                    AppError::BadRequest("That passkey doesn't unlock your vault.".into())
                })?;
            st.vaults.attempts.begin(uid)?;
            let kek = crypto::hkdf_key(&prf, &row.salt, INFO_PRF);
            finish_unlock(
                &st,
                uid,
                row,
                &kek,
                "That passkey didn't produce the right key. If you set it up in another \
                 browser, try that one (some browsers differ for security keys), or use your \
                 passphrase or recovery code.",
            )
            .await?;
            Ok(Json(json!({ "state": VaultState::Unlocked })))
        }
    }
}

pub fn routes() -> Router<AppState> {
    Router::new()
        .route("/api/vault", get(info))
        .route("/api/vault/lock", post(lock))
        .route("/api/vault/reset", post(reset))
        .route("/api/vault/unlockers/{id}", delete(delete_unlocker))
        .route("/api/vault/passphrase", post(set_passphrase))
        .route("/api/vault/unlock/passphrase", post(unlock_passphrase))
        .route("/api/vault/unlock/recovery", post(unlock_recovery))
        .route("/api/vault/recovery", post(new_recovery_code))
        .route("/api/vault/passkeys/register", post(register_start))
        .route("/api/vault/passkeys/register/finish", post(register_finish))
        .route("/api/vault/passkeys/{id}", delete(delete_passkey))
        .route("/api/vault/passkey/start", post(passkey_start))
        .route("/api/vault/passkey/finish", post(passkey_finish))
}
