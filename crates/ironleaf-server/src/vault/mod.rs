//! Vaults: per-user data keys, unlocked by a passkey's PRF output, a passphrase
//! or a recovery code, and kept in memory until the server restarts or the owner
//! locks (docs/PLAN.md §4). From Ferrofluid.
//!
//! - Each user has one random data key (DEK), which every path to a secret's
//!   contents goes through.
//! - It is stored only wrapped by keys derived from what the user has (an
//!   unlocker each), and that is sealed again with the server key, so a leaked
//!   database alone can't even be guessed at offline.
//! - Signing in never unlocks anything, and signing out never locks: an owner's
//!   links work until "Lock now" or a restart. There is no lock when idle.

pub mod routes;
#[cfg(test)]
mod soft_passkey;
#[cfg(test)]
mod tests;

use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use serde::Serialize;
use tokio::sync::{OwnedMutexGuard, Semaphore};
use webauthn_rs::Webauthn;
use webauthn_rs::prelude::{PasskeyAuthentication, PasskeyRegistration, Url};
use zeroize::Zeroizing;

use crate::AppState;
use crate::config::Config;
use crate::crypto::{self, KdfParams, MasterKey, UserKey, dek_aad};
use crate::db::{self, NewUnlocker, Unlocker};
use crate::error::{AppError, AppResult};

pub const KIND_PRF: &str = "prf";
pub const KIND_PASSPHRASE: &str = "passphrase";
pub const KIND_RECOVERY: &str = "recovery";

/// Wrong passphrases, recovery codes or passkey keys allowed before attempts
/// are spaced out.
const FREE_ATTEMPTS: u32 = 5;
const ATTEMPT_SPACING: Duration = Duration::from_secs(30);
const CEREMONY_TTL: Duration = Duration::from_secs(300);
/// Passkey ceremonies in progress: per user (the oldest is dropped) and in
/// all (new ones are refused until some expire).
const MAX_CEREMONIES_PER_USER: usize = 8;
const MAX_CEREMONIES: usize = 1000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize)]
#[serde(rename_all = "lowercase")]
pub enum VaultState {
    /// No vault yet: someone who only views secrets never needs one.
    Setup,
    /// A vault exists but its key isn't in memory (after a restart or a lock).
    Locked,
    Unlocked,
}

/// An in-progress passkey ceremony; the challenge stays server-side.
pub enum Ceremony {
    Register(PasskeyRegistration),
    /// Evaluate a new passkey's PRF at `salt` and make it an unlocker.
    Enrol {
        passkey_id: String,
        salt: Vec<u8>,
        state: PasskeyAuthentication,
    },
    Unlock(PasskeyAuthentication),
}

struct PendingCeremony {
    /// Order of creation, to drop a user's oldest.
    seq: u64,
    started: Instant,
    user_id: i64,
    ceremony: Ceremony,
}

/// Proof that the caller holds a user's transition lock
/// ([`Vaults::transition`]).
pub(crate) struct Transition(#[allow(dead_code)] OwnedMutexGuard<()>);

/// Every unlocked user, plus what guards unlocking.
pub struct Vaults {
    unlocked: RwLock<HashMap<i64, Arc<UserKey>>>,
    /// Attempts per user since the last success: (count, time of the last).
    attempts: Mutex<HashMap<i64, (u32, Instant)>>,
    /// Argon2 uses 64 MiB per run: one at a time keeps the Pi alive.
    argon: Arc<Semaphore>,
    ceremonies: Mutex<HashMap<String, PendingCeremony>>,
    ceremony_seq: AtomicU64,
    /// Per user, setups, unlocks, locks, resets and changes of unlocker run
    /// one at a time, so no key outlives the vault it belongs to.
    transitions: Mutex<HashMap<i64, Arc<tokio::sync::Mutex<()>>>>,
    pub webauthn: Webauthn,
}

impl Vaults {
    pub fn new(cfg: &Config) -> Result<Self, String> {
        Ok(Self {
            unlocked: RwLock::default(),
            attempts: Mutex::default(),
            argon: Arc::new(Semaphore::new(1)),
            ceremonies: Mutex::default(),
            ceremony_seq: AtomicU64::new(0),
            transitions: Mutex::default(),
            webauthn: build_webauthn(cfg)?,
        })
    }

    pub fn get(&self, user_id: i64) -> Option<Arc<UserKey>> {
        self.unlocked.read().unwrap().get(&user_id).cloned()
    }

    /// The caller checked under the transition lock that the key belongs to the
    /// stored vault.
    fn open(&self, user_id: i64, key: UserKey, _held: &Transition) {
        let mut map = self.unlocked.write().unwrap();
        map.entry(user_id).or_insert_with(|| Arc::new(key));
    }

    /// Every way of locking goes through here.
    fn close(&self, user_id: i64, _held: &Transition) {
        self.unlocked.write().unwrap().remove(&user_id);
    }

    /// Start an unlock attempt: refuse it while attempts are spaced out,
    /// or count it as a failure until [`Self::clear_failures`] says it
    /// worked. Checking and counting under one lock means requests sent at
    /// once can't all pass the check before the first one fails (Argon2 is
    /// slow, and runs one at a time, so they would otherwise queue up
    /// unthrottled).
    fn begin_attempt(&self, user_id: i64) -> AppResult<()> {
        let mut map = self.attempts.lock().unwrap();
        let e = map.entry(user_id).or_insert((0, Instant::now()));
        if e.0 >= FREE_ATTEMPTS && e.1.elapsed() < ATTEMPT_SPACING {
            return Err(AppError::TooManyRequests(format!(
                "Too many wrong attempts. Wait {} seconds and try again.",
                (ATTEMPT_SPACING - e.1.elapsed()).as_secs().max(1)
            )));
        }
        e.0 += 1;
        e.1 = Instant::now();
        Ok(())
    }

    /// Wait for the user's transition lock (entries are tiny, and one per
    /// user who has used their vault since the start).
    pub(crate) async fn transition(&self, user_id: i64) -> Transition {
        let lock = self
            .transitions
            .lock()
            .unwrap()
            .entry(user_id)
            .or_default()
            .clone();
        Transition(lock.lock_owned().await)
    }

    fn clear_failures(&self, user_id: i64) {
        self.attempts.lock().unwrap().remove(&user_id);
    }

    /// Argon2id on a blocking thread, one run at a time server-wide. The
    /// permit goes with the run, not the request: a blocking task can't be
    /// cancelled, so a dropped request must not let a second run start
    /// beside it.
    pub(crate) async fn argon2id(
        &self,
        passphrase: Zeroizing<String>,
        salt: Vec<u8>,
        params: KdfParams,
    ) -> AppResult<Zeroizing<[u8; 32]>> {
        let permit = self
            .argon
            .clone()
            .acquire_owned()
            .await
            .map_err(|e| AppError::Internal(e.to_string()))?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            crypto::argon2id(passphrase.as_bytes(), &salt, params)
        })
        .await
        .map_err(|e| AppError::Internal(e.to_string()))?
        .map_err(AppError::from)
    }

    fn put_ceremony(&self, user_id: i64, ceremony: Ceremony) -> AppResult<String> {
        let id = b64(crypto::random_secret::<24>()?.as_ref());
        let mut map = self.ceremonies.lock().unwrap();
        map.retain(|_, c| c.started.elapsed() < CEREMONY_TTL);
        // One user can't crowd out the others: past their share, their
        // oldest ceremony goes.
        let mut mine: Vec<(u64, String)> = map
            .iter()
            .filter(|(_, c)| c.user_id == user_id)
            .map(|(k, c)| (c.seq, k.clone()))
            .collect();
        if mine.len() >= MAX_CEREMONIES_PER_USER {
            mine.sort();
            for (_, k) in &mine[..=mine.len() - MAX_CEREMONIES_PER_USER] {
                map.remove(k);
            }
        }
        if map.len() >= MAX_CEREMONIES {
            return Err(AppError::TooManyRequests(
                "Too many passkey requests are in progress. Try again in a few minutes.".into(),
            ));
        }
        map.insert(
            id.clone(),
            PendingCeremony {
                seq: self.ceremony_seq.fetch_add(1, Ordering::Relaxed),
                started: Instant::now(),
                user_id,
                ceremony,
            },
        );
        Ok(id)
    }

    /// Take the ceremony if it exists, is fresh and belongs to `user_id`.
    /// Someone else's is left for its owner.
    fn take_ceremony(&self, user_id: i64, id: &str) -> Option<Ceremony> {
        let mut map = self.ceremonies.lock().unwrap();
        if map.get(id)?.user_id != user_id {
            return None;
        }
        let c = map.remove(id)?;
        (c.started.elapsed() < CEREMONY_TTL).then_some(c.ceremony)
    }
}

/// The relying party is the public URL's host. In dev mode any port is allowed,
/// so Vite's server on :5173 works too.
fn build_webauthn(cfg: &Config) -> Result<Webauthn, String> {
    let origin = Url::parse(&cfg.public_url).map_err(|e| format!("IRONLEAF_PUBLIC_URL: {e}"))?;
    let rp_id = origin.host_str().ok_or("IRONLEAF_PUBLIC_URL has no host")?;
    webauthn_rs::WebauthnBuilder::new(rp_id, &origin)
        .map_err(|e| format!("passkeys: {e}"))?
        .rp_name("Ironleaf")
        .allow_any_port(cfg.dev)
        .build()
        .map_err(|e| format!("passkeys: {e}"))
}

pub(crate) fn b64(bytes: &[u8]) -> String {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD.encode(bytes)
}

pub(crate) fn unb64(s: &str) -> Option<Vec<u8>> {
    use base64::Engine;
    base64::engine::general_purpose::URL_SAFE_NO_PAD
        .decode(s.trim_end_matches('='))
        .ok()
}

// --- Access for the rest of the app ---------------------------------------

pub async fn state_of(st: &AppState, user_id: i64) -> AppResult<VaultState> {
    Ok(if st.vaults.get(user_id).is_some() {
        VaultState::Unlocked
    } else if db::has_vault(&st.db, user_id).await? {
        VaultState::Locked
    } else {
        VaultState::Setup
    })
}

/// The user's data key, or a "locked" / "set up first" error (423).
pub async fn require(st: &AppState, user_id: i64) -> AppResult<Arc<UserKey>> {
    match st.vaults.get(user_id) {
        Some(key) => Ok(key),
        None => Err(AppError::Locked(state_of(st, user_id).await?)),
    }
}

/// Forget the user's key.
pub async fn lock(st: &AppState, user_id: i64) {
    let held = st.vaults.transition(user_id).await;
    st.vaults.close(user_id, &held);
}

/// Lock the user and erase their vault. The transition lock is held
/// throughout, so an unlock that started earlier can't put the erased vault's
/// key back in memory. It runs to its end even if the request that asked for it
/// is dropped, or half of one would leave a vault that should be gone.
async fn reset(st: &AppState, user_id: i64) -> AppResult<()> {
    let st = st.clone();
    let task = tokio::spawn(async move {
        let held = st.vaults.transition(user_id).await;
        st.vaults.close(user_id, &held);
        db::reset_vault(&st.db, user_id).await?;
        st.vaults.clear_failures(user_id);
        Ok(())
    });
    task.await
        .unwrap_or_else(|e| Err(AppError::Internal(format!("vault reset: {e}"))))
}

// --- Wrapping --------------------------------------------------------------

const INFO_PRF: &str = "ironleaf/kek/v1/prf";
const INFO_PASSPHRASE: &str = "ironleaf/kek/v1/passphrase";
const INFO_RECOVERY: &str = "ironleaf/kek/v1/recovery";

fn new_id() -> AppResult<String> {
    Ok(b64(crypto::random_secret::<16>()?.as_ref()))
}

/// The DEK sealed with the KEK, then with the server key, both bound to the
/// user and the unlocker's ID.
#[allow(clippy::too_many_arguments)]
fn new_unlocker(
    master: &MasterKey,
    user_id: i64,
    kind: &'static str,
    kek: &[u8; 32],
    dek: &[u8; 32],
    salt: Vec<u8>,
    passkey_id: Option<String>,
    params: Option<String>,
) -> AppResult<NewUnlocker> {
    let id = new_id()?;
    let aad = dek_aad(user_id, &id);
    let inner = crypto::seal_with(kek, &aad, dek)?;
    let wrapped = master.seal(&aad, &inner)?;
    Ok(NewUnlocker {
        id,
        kind,
        passkey_id,
        salt,
        params,
        wrapped,
    })
}

/// Open an unlocker's wrapped key; `None` if the KEK is wrong.
fn unwrap(master: &MasterKey, row: &Unlocker, kek: &[u8; 32]) -> Option<UserKey> {
    let aad = dek_aad(row.user_id, &row.id);
    let inner = master.open(&aad, &row.wrapped).ok()?;
    let plain = crypto::open_with(kek, &aad, &inner).ok()?;
    let mut dek = Zeroizing::new([0u8; 32]);
    if plain.len() != dek.len() {
        return None;
    }
    dek.copy_from_slice(&plain);
    Some(UserKey::new(dek))
}

fn recovery_unlocker(
    master: &MasterKey,
    user_id: i64,
    dek: &[u8; 32],
) -> AppResult<(NewUnlocker, Zeroizing<String>)> {
    let code = crypto::random_secret::<20>()?;
    let salt = crypto::random_secret::<16>()?.to_vec();
    let kek = crypto::hkdf_key(code.as_ref(), &salt, INFO_RECOVERY);
    let u = new_unlocker(master, user_id, KIND_RECOVERY, &kek, dek, salt, None, None)?;
    Ok((u, crypto::encode_recovery_code(&code)))
}

/// Create the user's vault: a new DEK, `first` and a recovery code, which it
/// returns. The vault is unlocked afterwards.
async fn create_vault(
    st: &AppState,
    user_id: i64,
    first: impl FnOnce(&[u8; 32]) -> AppResult<NewUnlocker>,
    held: &Transition,
) -> AppResult<Zeroizing<String>> {
    let key = UserKey::generate()?;
    let first = first(key.dek())?;
    let (recovery, code) = recovery_unlocker(&st.key, user_id, key.dek())?;
    if !db::create_vault(&st.db, user_id, &[first, recovery]).await? {
        return Err(AppError::Conflict(
            "Your vault is already set up. Reload the page.".into(),
        ));
    }
    tracing::info!(user_id, "created vault");
    st.vaults.open(user_id, key, held);
    Ok(code)
}

/// Run `store` with a new unlocker for the user's DEK, creating the vault
/// first if there is none. Returns the recovery code when a vault was made.
/// Under the transition lock, so a reset can't come between reading the DEK
/// and storing the unlocker, which would outlive its vault.
async fn with_dek_or_create(
    st: &AppState,
    user_id: i64,
    make: impl FnOnce(&[u8; 32]) -> AppResult<NewUnlocker>,
    store: impl AsyncFnOnce(NewUnlocker) -> AppResult<()>,
) -> AppResult<Option<Zeroizing<String>>> {
    let held = st.vaults.transition(user_id).await;
    match state_of(st, user_id).await? {
        VaultState::Setup => Ok(Some(create_vault(st, user_id, make, &held).await?)),
        VaultState::Unlocked => {
            let key = require(st, user_id).await?;
            store(make(key.dek())?).await?;
            Ok(None)
        }
        VaultState::Locked => Err(AppError::Locked(VaultState::Locked)),
    }
}

/// Open the DEK from `row` with `kek` and put it to work. The attempt was
/// counted by [`Vaults::begin_attempt`]; success clears the count. `row` was
/// read before the slow key derivation, so it is checked again under the
/// transition lock: a reset or removal in between wins.
async fn finish_unlock(
    st: &AppState,
    user_id: i64,
    row: &Unlocker,
    kek: &[u8; 32],
    wrong: &str,
) -> AppResult<()> {
    let Some(key) = unwrap(&st.key, row, kek) else {
        tracing::warn!(user_id, kind = %row.kind, "failed unlock attempt");
        return Err(AppError::BadRequest(wrong.into()));
    };
    let held = st.vaults.transition(user_id).await;
    if !db::touch_unlocker(&st.db, user_id, &row.id).await? {
        return Err(AppError::Conflict(
            "The ways to unlock changed meanwhile. Reload the page and try again.".into(),
        ));
    }
    st.vaults.clear_failures(user_id);
    st.vaults.open(user_id, key, &held);
    tracing::info!(user_id, kind = %row.kind, "unlocked vault");
    Ok(())
}
