//! Secrets that destroy themselves: sealing, opening and destroying them
//! (docs/PLAN.md §5 to §8). `routes` is for their owners, `links` for visitors.

pub mod links;
pub mod routes;
#[cfg(test)]
mod tests;

use std::time::Duration;

use zeroize::Zeroizing;

use crate::AppState;
use crate::auth;
use crate::crypto::{
    self, ArgonQueue, KdfParams, Plaintext, UserKey, blob_aad, blob_key, secret_aad,
};
use crate::db::secrets::{self as rows, NewSecret, SealedFields};
use crate::error::{AppError, AppResult};
use crate::throttle::Attempts;
use crate::vault;

/// Not destroyed yet, per user, drafts included.
const MAX_LIVE: i64 = 200;
const SWEEP_EVERY: Duration = Duration::from_secs(60);
const SALT_LEN: usize = 16;

/// Guards the passwords on links, apart from what guards the vaults, so that
/// guessing at a link never holds up someone who is unlocking.
#[derive(Default)]
pub struct LinkPasswords {
    attempts: Attempts,
    argon: ArgonQueue,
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
    ) -> AppResult<bool> {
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
            self.attempts.clear(id);
        }
        Ok(right)
    }
}

/// A new secret's options, checked by `routes`.
struct Draft {
    text: Zeroizing<String>,
    label: Option<Zeroizing<String>>,
    password: Option<Zeroizing<String>>,
    access: &'static str,
    viewers: Vec<i64>,
    view_limit: Option<i64>,
    lifetime: i64,
}

/// Seals a new secret as a draft, with its text on disk. Returns its ID.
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
    let file = auth::random_token()?;
    let size = d.text.len() as i64;

    let mut tx = st.db.begin_with("BEGIN IMMEDIATE").await?;
    if rows::count_open(&mut tx, owner_id).await? >= MAX_LIVE {
        return Err(AppError::BadRequest(format!(
            "You have {MAX_LIVE} secrets, the most allowed. Revoke one first."
        )));
    }
    let new = NewSecret {
        owner_id,
        access: d.access,
        has_password: verifier.is_some(),
        view_limit: d.view_limit,
        size,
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
    let blob_id = rows::insert_text_blob(&mut tx, id, &file, size).await?;
    tx.commit().await?;

    // After the row that names it, so the sweeper never takes it for a
    // leftover. If this fails, the draft can't be published and is swept up.
    let sealed = crypto::seal_blob(
        &blob_key(cek.as_ref(), blob_id),
        blob_aad(id, blob_id),
        d.text.as_bytes(),
    )?;
    st.blobs.write(&file, sealed).await?;
    rows::mark_stored(&st.db, blob_id).await?;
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

fn text(plain: &[u8]) -> AppResult<Zeroizing<String>> {
    std::str::from_utf8(plain)
        .map(|s| Zeroizing::new(s.to_owned()))
        .map_err(|_| AppError::Internal("sealed text isn't UTF-8".into()))
}

/// Decrypts a secret's text. Only for callers that checked who is asking.
async fn read_text(
    st: &AppState,
    key: &UserKey,
    id: i64,
    cek: &[u8],
) -> AppResult<Zeroizing<String>> {
    let cek = crypto::open_with(key.dek(), &secret_aad(id, "cek"), cek)?;
    let (blob_id, file, size) = rows::text_blob(&st.db, id)
        .await?
        .ok_or(AppError::NotFound)?;
    // Room for the header and tags.
    let sealed = st.blobs.read(&file, size as u64 + 4096).await?;
    let plain = crypto::open_blob(&blob_key(&cek, blob_id), blob_aad(id, blob_id), &sealed)?;
    text(&plain)
}

/// One pass of the sweeper. It only cleans up: what has expired or run out is
/// refused without it.
pub async fn sweep(st: &AppState, draft_ttl: i64) -> AppResult<()> {
    for id in rows::sweep(&st.db, draft_ttl).await? {
        tracing::info!(secret_id = id, "swept up a secret");
        st.link_passwords.attempts.clear(id);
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
