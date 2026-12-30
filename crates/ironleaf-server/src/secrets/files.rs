//! Files in and out, a chunk at a time, so that none is ever whole in memory.
//!
//! Neither direction holds the owner's transition lock, which would keep them
//! from locking their vault for as long as it takes. Both ask at every chunk
//! whether it's still open instead, and hold no more than a weak reference to
//! its key in between.

use std::io;
use std::sync::{Arc, Weak};
use std::time::{Duration, Instant};

use axum::body::{Body, Bytes};
use axum::http::{HeaderValue, header};
use axum::response::{IntoResponse, Response};
use futures_util::{StreamExt, stream};
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use zeroize::Zeroizing;

use super::audit::{Kind, Who};
use super::grants::{MAX_DOWNLOAD, Running};
use super::open_cek;
use crate::AppState;
use crate::blobs::BlobWriter;
use crate::crypto::{
    self, BlobOpener, BlobSealer, CHUNK, HEADER_LEN, Plaintext, SEALED_CHUNK, UserKey, blob_aad,
    blob_key, clip_aad, meta_aad, meta_key, secret_aad,
};
use crate::db::clips;
use crate::db::secrets::{self as rows, FileRow};
use crate::error::{AppError, AppResult};
use crate::vault;

/// An upload that sends nothing for this long is given up.
const IDLE: Duration = Duration::from_secs(if cfg!(test) { 3 } else { 60 });
/// The most an owner's own download may take, without a grant to say it.
const OWNER_DOWNLOAD: Duration = if cfg!(test) {
    Duration::from_secs(3)
} else {
    MAX_DOWNLOAD
};
const MAX_NAME_BYTES: usize = 255;
const MAX_TYPE_BYTES: usize = 127;
/// How often a download nobody is reading checks whether it may go on.
const CHECK_EVERY: Duration = Duration::from_secs(1);

/// What a file is called, as sealed in its row.
#[derive(Serialize, Deserialize)]
pub struct Meta {
    pub name: String,
    /// As the uploader's browser had it. Only shown: files are always sent as
    /// plain bytes.
    #[serde(rename = "type")]
    pub kind: String,
}

/// A file that will be uploaded, as it's announced.
#[derive(Deserialize)]
pub struct FileBody {
    name: String,
    #[serde(rename = "type", default)]
    kind: String,
    pub size: u64,
}

impl FileBody {
    /// What it will be called.
    pub fn meta(self) -> AppResult<Meta> {
        let name = clean_name(&self.name);
        if name.len() > MAX_NAME_BYTES {
            return Err(AppError::BadRequest(
                "One of the files has too long a name.".into(),
            ));
        }
        // Only for show, so anything odd is left out rather than refused.
        let fine =
            self.kind.len() <= MAX_TYPE_BYTES && self.kind.bytes().all(|b| b.is_ascii_graphic());
        let kind = if fine { self.kind } else { String::new() };
        Ok(Meta { name, kind })
    }
}

/// What a file belongs to.
#[derive(Debug, Clone, Copy)]
pub enum Item {
    Secret(i64),
    Clip(i64),
}

impl Item {
    /// Additional data for every chunk of the contents.
    fn aad(self, blob_id: i64) -> Vec<u8> {
        match self {
            Self::Secret(id) => blob_aad(id, blob_id),
            Self::Clip(id) => clip_aad(id, "contents"),
        }
    }

    /// Additional data for what the file is called.
    fn meta_aad(self, blob_id: i64) -> Vec<u8> {
        match self {
            Self::Secret(id) => meta_aad(id, blob_id),
            Self::Clip(id) => clip_aad(id, "meta"),
        }
    }

    async fn mark_stored(self, st: &AppState, blob_id: i64) -> AppResult<bool> {
        Ok(match self {
            Self::Secret(_) => rows::mark_stored(&st.db, blob_id).await?,
            Self::Clip(id) => clips::mark_stored(&st.db, id).await?,
        })
    }

    async fn still_there(self, st: &AppState) -> AppResult<bool> {
        Ok(match self {
            Self::Secret(id) => rows::still_there(&st.db, id).await?,
            Self::Clip(id) => clips::still_there(&st.db, id).await?,
        })
    }
}

/// `blob_id` is the clip's own ID for a clip, which has one blob.
pub fn seal_meta(cek: &[u8; 32], blob_id: i64, aad: &[u8], meta: &Meta) -> AppResult<Vec<u8>> {
    let json = Zeroizing::new(serde_json::to_vec(meta)?);
    Ok(crypto::seal_with(&meta_key(cek, blob_id), aad, &json)?)
}

pub fn open_meta(cek: &[u8; 32], blob_id: i64, aad: &[u8], sealed: &[u8]) -> AppResult<Meta> {
    let json = crypto::open_with(&meta_key(cek, blob_id), aad, sealed)?;
    Ok(serde_json::from_slice(&json)?)
}

async fn blocking<T: Send + 'static>(
    f: impl FnOnce() -> AppResult<T> + Send + 'static,
) -> AppResult<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| AppError::Internal(format!("a file's chunk: {e}")))?
}

fn disk(e: io::Error) -> AppError {
    AppError::Internal(format!("a file's blob: {e}"))
}

// --- In ----------------------------------------------------------------------

async fn still_unlocked(st: &AppState, uid: i64, key: &Weak<UserKey>) -> AppResult<()> {
    if st.vaults.still(uid, key) {
        return Ok(());
    }
    vault::require(st, uid).await?;
    Err(AppError::Conflict(
        "Your vault was locked while this was uploading. Please create it again.".into(),
    ))
}

/// Seals the draft's file number `n` as it arrives.
pub async fn store(st: &AppState, uid: i64, id: i64, n: i64, body: Body) -> AppResult<()> {
    let key = vault::require(st, uid).await?;
    let (cek, f) = rows::draft_file(&st.db, uid, id, n)
        .await?
        .ok_or(AppError::NotFound)?;
    let cek = open_cek(&key, &secret_aad(id, "cek"), &cek)?;
    receive(st, uid, Item::Secret(id), &key, &cek, f, body).await
}

/// Seals a file as it arrives. Whatever ends it early, even the request being
/// dropped, leaves nothing of it on the disk. Only for callers that checked that
/// `item` is the user's and still waits for it.
pub async fn receive(
    st: &AppState,
    uid: i64,
    item: Item,
    key: &Arc<UserKey>,
    cek: &[u8; 32],
    f: FileRow,
    body: Body,
) -> AppResult<()> {
    let twice = || AppError::Conflict("That file is here already, or on its way.".into());
    if f.stored {
        return Err(twice());
    }
    let blob_key = blob_key(cek, f.blob_id);
    let key = Arc::downgrade(key);
    let (mut sealer, header) = BlobSealer::new(&blob_key, item.aad(f.blob_id))?;
    let mut blob = st.blobs.create(&f.file).await?.ok_or_else(twice)?;
    blob = blocking(move || {
        blob.write(&header).map_err(disk)?;
        Ok(blob)
    })
    .await?;

    let size = f.size as u64;
    let mut got = 0u64;
    let new_chunk = || Zeroizing::new(Vec::with_capacity(CHUNK));
    let mut chunk: Plaintext = new_chunk();
    let mut data = body.into_data_stream();
    while let Some(piece) = tokio::time::timeout(IDLE, data.next())
        .await
        .map_err(|_| AppError::BadRequest("The upload stopped.".into()))?
    {
        let mut piece =
            piece.map_err(|_| AppError::BadRequest("The upload was cut off.".into()))?;
        got += piece.len() as u64;
        if got > size {
            return Err(AppError::BadRequest(
                "That file is larger than it was said to be.".into(),
            ));
        }
        while !piece.is_empty() {
            // Only now is it clear that it isn't the last.
            if chunk.len() == CHUNK {
                still_unlocked(st, uid, &key).await?;
                let full = std::mem::replace(&mut chunk, new_chunk());
                (blob, sealer) = blocking(move || {
                    blob.write(&sealer.next(&full)?).map_err(disk)?;
                    Ok((blob, sealer))
                })
                .await?;
            }
            let fits = piece.len().min(CHUNK - chunk.len());
            chunk.extend_from_slice(&piece.split_to(fits));
        }
    }
    if got < size {
        return Err(AppError::BadRequest(
            "That file is smaller than it was said to be.".into(),
        ));
    }
    let blob = blocking(move || {
        blob.write(&sealer.last(&chunk)?).map_err(disk)?;
        blob.sync().map_err(disk)?;
        Ok(blob)
    })
    .await?;

    // To its end even if the request is dropped, or a whole file could be deleted
    // whose row says it's there.
    let st = st.clone();
    let task = tokio::spawn(async move { keep(&st, uid, key, item, f.blob_id, blob).await });
    task.await
        .unwrap_or_else(|e| Err(AppError::Internal(format!("keeping a file: {e}"))))
}

/// Under the transition lock: a reset either came first, and took the row with
/// it, or finds the file to delete.
async fn keep(
    st: &AppState,
    uid: i64,
    key: Weak<UserKey>,
    item: Item,
    blob_id: i64,
    blob: BlobWriter,
) -> AppResult<()> {
    let _held = st.vaults.transition(uid).await;
    still_unlocked(st, uid, &key).await?;
    if !item.mark_stored(st, blob_id).await? {
        return Err(AppError::Conflict(
            "It took more than an hour, or was cancelled. Please create it again.".into(),
        ));
    }
    blob.keep();
    Ok(())
}

// --- Out ---------------------------------------------------------------------

enum Piece {
    Data(Bytes),
    /// All of it was sent. Without this the answer was cut off.
    End,
}

struct Download {
    st: AppState,
    owner_id: i64,
    item: Item,
    key: Weak<UserKey>,
    file: String,
    size: u64,
    /// For an owner, who has no grant to say it.
    until: Instant,
    /// Keeps the secret's files until this is over, for a visitor.
    running: Option<Running>,
}

/// Sends the secret's file number `n`. Only for callers that checked who is
/// asking. `running` is the visitor's; an owner has none. It's in the log before
/// anything is sent.
pub async fn send(
    st: &AppState,
    owner_id: i64,
    secret_id: i64,
    n: i64,
    running: Option<Running>,
    who: &Who,
) -> AppResult<Response> {
    let key = match &running {
        Some(_) => st.vaults.get(owner_id).ok_or(AppError::OwnerLocked)?,
        None => vault::require(st, owner_id).await?,
    };
    let (cek, f) = rows::file(&st.db, secret_id, n)
        .await?
        .ok_or(AppError::NotFound)?;
    let cek = open_cek(&key, &secret_aad(secret_id, "cek"), &cek)?;
    let ready = prepare(st, owner_id, Item::Secret(secret_id), &key, &cek, f).await?;
    let kind = match &running {
        Some(_) => Kind::Downloaded { file: n },
        None => Kind::OwnerOpened { file: Some(n) },
    };
    if !st
        .audit
        .note(&st.db, owner_id, secret_id, kind, who)
        .await?
    {
        return Err(AppError::NotFound);
    }
    Ok(ready.send(running))
}

/// A file that is all there, of which nothing has been sent.
pub struct Ready {
    download: Download,
    opener: BlobOpener,
    name: String,
}

/// Only for callers that checked who is asking.
pub async fn prepare(
    st: &AppState,
    owner_id: i64,
    item: Item,
    key: &Arc<UserKey>,
    cek: &[u8; 32],
    f: FileRow,
) -> AppResult<Ready> {
    let name = open_meta(cek, f.blob_id, &item.meta_aad(f.blob_id), &f.meta)?.name;
    let blob_key = blob_key(cek, f.blob_id);
    check_whole(st, &f).await?;
    let (blobs, file) = (st.blobs.clone(), f.file.clone());
    let aad = item.aad(f.blob_id);
    let opener = blocking(move || {
        let header = blobs.read_at(&file, 0, HEADER_LEN).map_err(disk)?;
        Ok(BlobOpener::new(&blob_key, aad, &header)?)
    })
    .await?;
    let download = Download {
        st: st.clone(),
        owner_id,
        item,
        key: Arc::downgrade(key),
        file: f.file,
        size: f.size as u64,
        until: Instant::now() + OWNER_DOWNLOAD,
        running: None,
    };
    Ok(Ready {
        download,
        opener,
        name,
    })
}

impl Ready {
    /// `running` is a visitor's; an owner has none.
    pub fn send(self, running: Option<Running>) -> Response {
        let Self {
            mut download,
            opener,
            name,
        } = self;
        download.running = running;
        let (size, item) = (download.size, download.item);
        // One chunk waits while another is on its way out.
        let (tx, rx) = mpsc::channel(1);
        tokio::spawn(async move {
            match download.run(opener, &tx).await {
                Ok(true) => {}
                Ok(false) => tracing::info!(?item, "a download was cut off"),
                Err(e) => tracing::error!(?item, error = ?e, "a download failed"),
            }
        });
        let body = stream::unfold(Some(rx), |rx| async move {
            let mut rx = rx?;
            match rx.recv().await {
                Some(Piece::Data(data)) => Some((Ok(data), Some(rx))),
                Some(Piece::End) => None,
                // Breaks the connection, so that it never passes for the whole file.
                None => Some((Err(io::Error::other("the download was cut off")), None)),
            }
        });
        let headers = [
            (
                header::CONTENT_TYPE,
                HeaderValue::from_static("application/octet-stream"),
            ),
            (header::CONTENT_LENGTH, HeaderValue::from(size)),
            (header::CONTENT_DISPOSITION, attachment(&name)),
        ];
        (headers, Body::from_stream(body)).into_response()
    }
}

/// Catches a blob that is missing or cut short before anything is sent, or a
/// view is used. What's in it is only checked as it's opened.
pub async fn check_whole(st: &AppState, f: &FileRow) -> AppResult<()> {
    let len = st.blobs.len(&f.file).await?;
    if len != crypto::sealed_len(f.size as u64) {
        return Err(AppError::Internal("a file's blob has a wrong size".into()));
    }
    Ok(())
}

impl Download {
    /// Asked at every chunk. It may have been revoked or cleared, or have expired,
    /// which ends downloads at once.
    async fn may_go_on(&self) -> AppResult<bool> {
        let in_time = match &self.running {
            Some(r) => r.in_time(),
            None => Instant::now() < self.until,
        };
        Ok(in_time
            && self.st.vaults.still(self.owner_id, &self.key)
            && self.item.still_there(&self.st).await?)
    }

    /// False if it was cut off, or nobody wants the rest.
    async fn run(self, mut opener: BlobOpener, tx: &mpsc::Sender<Piece>) -> AppResult<bool> {
        let last = crypto::chunks(self.size) - 1;
        for n in 0..=last {
            // Nothing is opened before there is room for it.
            let room = loop {
                if !self.may_go_on().await? {
                    return Ok(false);
                }
                match tokio::time::timeout(CHECK_EVERY, tx.reserve()).await {
                    Ok(Ok(room)) => break room,
                    Ok(Err(_)) => return Ok(false),
                    Err(_) => {}
                }
            };
            // It may have waited a while for that.
            if !self.may_go_on().await? {
                return Ok(false);
            }
            let at = n * SEALED_CHUNK as u64;
            let len = (crypto::sealed_len(self.size) - HEADER_LEN as u64 - at)
                .min(SEALED_CHUNK as u64) as usize;
            let (blobs, file) = (self.st.blobs.clone(), self.file.clone());
            let read = move || {
                blobs
                    .read_at(&file, HEADER_LEN as u64 + at, len)
                    .map_err(disk)
            };
            if n == last {
                let plain = blocking(move || Ok(opener.last(&read()?)?)).await?;
                room.send(Piece::Data(Bytes::from_owner(plain)));
                break;
            }
            let plain;
            (opener, plain) = blocking(move || {
                let plain = opener.next(&read()?)?;
                Ok((opener, plain))
            })
            .await?;
            room.send(Piece::Data(Bytes::from_owner(plain)));
        }
        // The visitor may have left already, having counted the bytes.
        let _ = tx.send(Piece::End).await;
        Ok(true)
    }
}

/// `Content-Disposition` for a name the uploader chose (RFC 6266): plain ASCII
/// for old clients, and all of it percent-encoded.
fn attachment(name: &str) -> HeaderValue {
    use std::fmt::Write;

    let plain: String = name
        .chars()
        .map(|c| match c {
            '"' | '\\' | '%' => '_',
            ' '..='~' => c,
            _ => '_',
        })
        .collect();
    let mut encoded = String::new();
    for b in name.bytes() {
        if b.is_ascii_alphanumeric() || b"-._~".contains(&b) {
            encoded.push(b as char);
        } else {
            write!(encoded, "%{b:02X}").expect("writing to a string");
        }
    }
    HeaderValue::from_str(&format!(
        "attachment; filename=\"{plain}\"; filename*=UTF-8''{encoded}"
    ))
    .expect("only printable ASCII")
}

/// A file name that is safe to show and to save: no path, no control characters,
/// and none that reverse the text around them, which can make `gpj.exe` look
/// like a picture.
pub fn clean_name(name: &str) -> String {
    let hides = |c: char| {
        c.is_control()
            || matches!(c, '\u{200E}' | '\u{200F}' | '\u{061C}' | '\u{2028}' | '\u{2029}'
                         | '\u{202A}'..='\u{202E}' | '\u{2066}'..='\u{2069}')
    };
    let clean: String = name
        .chars()
        .filter(|c| !hides(*c))
        .map(|c| if matches!(c, '/' | '\\') { '_' } else { c })
        .collect();
    match clean.trim() {
        "" | "." | ".." => "file".into(),
        t => t.to_owned(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_cannot_break_out_of_the_header() {
        for (name, want) in [
            (
                "notes.txt",
                "attachment; filename=\"notes.txt\"; filename*=UTF-8''notes.txt",
            ),
            (
                "a\"; x=\"b\\.txt",
                "attachment; filename=\"a_; x=_b_.txt\"; filename*=UTF-8''a%22%3B%20x%3D%22b%5C.txt",
            ),
            (
                "höst 🍂\r\nX: y",
                "attachment; filename=\"h_st ___X: y\"; filename*=UTF-8''h%C3%B6st%20%F0%9F%8D%82%0D%0AX%3A%20y",
            ),
        ] {
            assert_eq!(attachment(name), want);
        }
    }

    #[test]
    fn names_are_cleaned() {
        for (name, want) in [
            ("a b.txt", "a b.txt"),
            ("../../etc/passwd", ".._.._etc_passwd"),
            ("C:\\x", "C:_x"),
            ("photo\u{202E}gpj.exe", "photogpj.exe"),
            ("a\r\n\0b", "ab"),
            (" \n", "file"),
            ("..", "file"),
            ("", "file"),
        ] {
            assert_eq!(clean_name(name), want);
        }
    }
}
