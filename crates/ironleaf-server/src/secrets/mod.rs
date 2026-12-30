//! Secrets that destroy themselves: sealing, opening and destroying them
//! (docs/PLAN.md §5 to §8). `routes` is for their owners, `links` for visitors.

pub mod audit;
#[cfg(test)]
mod audit_tests;
#[cfg(test)]
pub mod file_tests;
pub mod files;
pub mod grants;
pub mod links;
#[cfg(test)]
mod notify_tests;
pub mod routes;
#[cfg(test)]
pub mod tests;

use std::collections::HashMap;
use std::sync::Mutex;
use std::time::Duration;

use files::Meta;
use serde::Serialize;
use sqlx::sqlite::SqliteConnection;
use zeroize::Zeroizing;

use crate::AppState;
use crate::auth;
use crate::crypto::{
    self, ArgonQueue, KdfParams, Plaintext, UserKey, blob_aad, blob_key, meta_aad, secret_aad,
};
use crate::db::clips;
use crate::db::secrets::{self as rows, NewSecret, SealedFields};
use crate::error::{AppError, AppResult};
use crate::notify::Event;
use crate::throttle::Attempts;
use crate::vault;

/// Not destroyed yet, per user, drafts included.
const MAX_LIVE: i64 = 200;
/// Of one secret or clip, in bytes.
pub const MAX_TEXT: usize = 1024 * 1024;
/// JSON escapes can take six bytes for one of text.
pub const MAX_BODY: usize = 7 * MAX_TEXT;
const SWEEP_EVERY: Duration = Duration::from_secs(60);
const SALT_LEN: usize = 16;

/// Guards the passwords on links, apart from what guards the vaults, so that
/// guessing at a link never holds up someone who is unlocking.
#[derive(Default)]
pub struct LinkPasswords {
    attempts: Attempts,
    argon: ArgonQueue,
    /// Guesses that turned out wrong since the last right one. `attempts` also has
    /// those that are still being checked.
    wrong: Mutex<HashMap<i64, u32>>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Guess {
    Right,
    /// This many since the last right one.
    Wrong(u32),
}

impl LinkPasswords {
    /// What checks a password later: `salt || hash || parameters`.
    async fn verifier(&self, password: Zeroizing<String>) -> AppResult<Zeroizing<Vec<u8>>> {
        let salt = crypto::random_secret::<SALT_LEN>()?;
        let params = KdfParams::LINK;
        let hash = self.argon.run(password, salt.to_vec(), params).await?;
        let parts = [salt.as_ref(), hash.as_ref(), params.encode().as_bytes()].concat();
        Ok(Zeroizing::new(parts))
    }

    /// The guess is counted before the slow hash runs.
    async fn check(
        &self,
        id: i64,
        password: Zeroizing<String>,
        verifier: &[u8],
    ) -> AppResult<Guess> {
        self.attempts.begin(id)?;
        let bad = || AppError::Internal("bad stored password verifier".into());
        let (salt, rest) = verifier.split_at_checked(SALT_LEN).ok_or_else(bad)?;
        let (hash, params) = rest.split_at_checked(32).ok_or_else(bad)?;
        let params = std::str::from_utf8(params)
            .ok()
            .and_then(KdfParams::decode)
            .ok_or_else(bad)?;
        let got = self.argon.run(password, salt.to_vec(), params).await?;
        let right = aws_lc_rs::constant_time::verify_slices_are_equal(got.as_ref(), hash).is_ok();
        if right {
            self.forget(id);
            return Ok(Guess::Right);
        }
        let mut wrong = self.wrong.lock().unwrap();
        let n = wrong.entry(id).or_default();
        *n = n.saturating_add(1);
        Ok(Guess::Wrong(*n))
    }

    /// After a right guess, or once the secret is gone.
    fn forget(&self, id: i64) {
        self.attempts.clear(id);
        self.wrong.lock().unwrap().remove(&id);
    }
}

/// A file that will be uploaded to a draft.
struct NewFile {
    meta: Meta,
    size: u64,
}

/// A new secret's options, checked by `routes`.
struct Draft {
    /// None if it only has files.
    text: Option<Zeroizing<String>>,
    files: Vec<NewFile>,
    label: Option<Zeroizing<String>>,
    password: Option<Zeroizing<String>>,
    access: &'static str,
    viewers: Vec<i64>,
    view_limit: Option<i64>,
    lifetime: i64,
}

/// Refuses what the owner or the disk has no room for. Both limits count what has
/// been reserved, in the transaction that reserves it, so requests sent at once
/// can't pass them together.
pub async fn check_room(
    st: &AppState,
    tx: &mut SqliteConnection,
    owner_id: i64,
    size: u64,
) -> AppResult<()> {
    if rows::stored(&mut *tx, owner_id).await? as u64 + size > st.cfg.max_user {
        return Err(AppError::BadRequest(
            "That's more than you have room for. Destroy a secret with files or clear your \
             clipboard first."
                .into(),
        ));
    }
    // What is still to come is read before the free space: a file finished in
    // between counts twice rather than not at all.
    let awaited = rows::awaited(tx).await? as u64;
    let free = st.blobs.free();
    let free = free.map_err(|e| AppError::Internal(format!("free disk space: {e}")))?;
    if free < st.cfg.min_free.saturating_add(awaited).saturating_add(size) {
        tracing::warn!(free, "refused an upload: the disk is too full");
        return Err(AppError::DiskFull(
            "The server's disk is too full for that right now.".into(),
        ));
    }
    Ok(())
}

/// Seals a new secret as a draft, with its text on disk and room for its files.
/// Returns its ID.
async fn create(st: &AppState, owner_id: i64, d: Draft) -> AppResult<i64> {
    // Refuse before spending time on Argon2.
    vault::require(st, owner_id).await?;
    let verifier = match d.password {
        Some(p) => Some(st.link_passwords.verifier(p).await?),
        None => None,
    };

    // A vault reset can't come between reading the key and storing what it
    // sealed, which would outlive its vault.
    let _held = st.vaults.transition(owner_id).await;
    let key = vault::require(st, owner_id).await?;
    let cek = crypto::random_secret::<32>()?;
    let text_len = d.text.as_ref().map_or(0, |t| t.len() as u64);
    let size = text_len + d.files.iter().map(|f| f.size).sum::<u64>();

    let mut tx = st.db.begin_with("BEGIN IMMEDIATE").await?;
    if rows::count_open(&mut tx, owner_id).await? >= MAX_LIVE {
        return Err(AppError::BadRequest(format!(
            "You have {MAX_LIVE} secrets, the most allowed. Destroy one first."
        )));
    }
    check_room(st, &mut tx, owner_id, size).await?;
    let new = NewSecret {
        owner_id,
        access: d.access,
        has_password: verifier.is_some(),
        view_limit: d.view_limit,
        size: size as i64,
        lifetime: d.lifetime,
    };
    let id = rows::insert_draft(&mut tx, &new).await?;
    let seal = |field, value: &[u8]| crypto::seal_with(key.dek(), &secret_aad(id, field), value);
    let fields = SealedFields {
        cek: seal("cek", cek.as_ref())?,
        password: verifier.map(|v| seal("password", &v)).transpose()?,
        label: d.label.map(|l| seal("label", l.as_bytes())).transpose()?,
    };
    rows::fill_draft(&mut tx, id, &fields).await?;
    for user_id in d.viewers {
        if !rows::add_viewer(&mut tx, id, user_id).await? {
            return Err(AppError::BadRequest(
                "One of the people you chose has no account here any more.".into(),
            ));
        }
    }
    let mut text = None;
    if let Some(t) = d.text {
        let file = auth::random_token()?;
        let blob_id = rows::insert_text_blob(&mut tx, id, &file, text_len as i64).await?;
        text = Some((t, file, blob_id));
    }
    for f in d.files {
        let name = auth::random_token()?;
        let blob_id = rows::insert_file_blob(&mut tx, id, &name, f.size as i64).await?;
        let meta = files::seal_meta(&cek, blob_id, &meta_aad(id, blob_id), &f.meta)?;
        rows::set_meta(&mut tx, blob_id, &meta).await?;
    }
    tx.commit().await?;

    // After the row that names it, so the sweeper never takes it for a
    // leftover. If this fails, the draft can't be published and is swept up.
    if let Some((text, file, blob_id)) = text {
        let sealed = crypto::seal_blob(
            &blob_key(cek.as_ref(), blob_id),
            blob_aad(id, blob_id),
            text.as_bytes(),
        )?;
        st.blobs.write(&file, sealed).await?;
        rows::mark_stored(&st.db, blob_id).await?;
    }
    Ok(id)
}

/// Opens one of a secret's sealed fields with its owner's data key.
fn open_field(key: &UserKey, id: i64, field: &str, sealed: &[u8]) -> AppResult<Zeroizing<String>> {
    text(&open_field_bytes(key, id, field, sealed)?)
}

fn open_field_bytes(key: &UserKey, id: i64, field: &str, sealed: &[u8]) -> AppResult<Plaintext> {
    Ok(crypto::open_with(
        key.dek(),
        &secret_aad(id, field),
        sealed,
    )?)
}

pub fn text(plain: &[u8]) -> AppResult<Zeroizing<String>> {
    std::str::from_utf8(plain)
        .map(|s| Zeroizing::new(s.to_owned()))
        .map_err(|_| AppError::Internal("sealed text isn't UTF-8".into()))
}

/// Opens the content key of a secret or clip, whichever `aad` names.
pub fn open_cek(key: &UserKey, aad: &[u8], sealed: &[u8]) -> AppResult<Zeroizing<[u8; 32]>> {
    let plain = crypto::open_with(key.dek(), aad, sealed)?;
    let mut cek = Zeroizing::new([0u8; 32]);
    if plain.len() != cek.len() {
        return Err(AppError::Internal("bad stored content key".into()));
    }
    cek.copy_from_slice(&plain);
    Ok(cek)
}

/// Decrypts a secret's text, if it has one. Only for callers that checked who is
/// asking.
async fn read_text(st: &AppState, cek: &[u8; 32], id: i64) -> AppResult<Option<Zeroizing<String>>> {
    let Some((blob_id, file, size)) = rows::text_blob(&st.db, id).await? else {
        return Ok(None);
    };
    let sealed = st
        .blobs
        .read(&file, crypto::sealed_len(size as u64))
        .await?;
    let plain = crypto::open_blob(&blob_key(cek, blob_id), blob_aad(id, blob_id), &sealed)?;
    text(&plain).map(Some)
}

/// One of a secret's files, for someone who may have it. Its number is its place
/// in the list.
#[derive(Serialize)]
struct FileInfo {
    #[serde(flatten)]
    meta: Meta,
    size: i64,
}

/// What a secret's files are called.
async fn list_files(st: &AppState, cek: &[u8; 32], id: i64) -> AppResult<Vec<FileInfo>> {
    let mut out = Vec::new();
    for f in rows::files(&st.db, id).await? {
        out.push(FileInfo {
            meta: files::open_meta(cek, f.blob_id, &meta_aad(id, f.blob_id), &f.meta)?,
            size: f.size,
        });
    }
    Ok(out)
}

/// One pass of the sweeper. It only cleans up: what has expired or run out is
/// refused without it.
pub async fn sweep(st: &AppState, draft_ttl: i64) -> AppResult<()> {
    // Together per owner: after a restart it may be many.
    let mut expired: HashMap<i64, Vec<i64>> = HashMap::new();
    for s in rows::sweep(&st.db, draft_ttl, &st.audit, |id| st.grants.busy(id)).await? {
        tracing::info!(secret_id = s.id, "swept up a secret");
        st.link_passwords.forget(s.id);
        st.grants.end_secret(s.id);
        if s.expired {
            expired.entry(s.owner_id).or_default().push(s.id);
        }
    }
    for (owner_id, ids) in expired {
        st.notify.tell(owner_id, Event::Expired(ids));
    }
    st.grants.sweep();
    audit::reseal_leftovers(st).await?;
    let cleared = clips::sweep(&st.db, draft_ttl).await?;
    if cleared > 0 {
        tracing::info!(cleared, "swept up clips");
    }
    // Files are listed before rows: a new blob's row is there before its file.
    let files = st.blobs.list().await?;
    if files.is_empty() {
        return Ok(());
    }
    let known: std::collections::HashSet<String> =
        rows::blob_files(&st.db).await?.into_iter().collect();
    let leftover: Vec<String> = files.into_iter().filter(|f| !known.contains(f)).collect();
    if !leftover.is_empty() {
        st.blobs.remove(leftover).await;
    }
    Ok(())
}

pub async fn sweep_forever(st: AppState) {
    loop {
        tokio::time::sleep(SWEEP_EVERY).await;
        if let Err(e) = sweep(&st, rows::DRAFT_TTL).await {
            tracing::warn!(error = ?e, "sweeping secrets failed");
        }
    }
}
