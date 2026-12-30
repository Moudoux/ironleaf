//! Encryption at rest (docs/PLAN.md §5), from Ferrofluid.
//!
//! XChaCha20-Poly1305 with a random 24-byte nonce. The additional data binds
//! each blob to its row and purpose, so blobs can't be swapped between rows.
//! Blob layout: `version (1) || nonce (24) || ciphertext and tag`.
//!
//! Text and files are sealed in chunks instead ([`BlobSealer`]), so that files
//! never have to fit in memory.
//!
//! Two kinds of key:
//! - [`MasterKey`], the server key, from a file: seals stored passkeys and adds
//!   an outer layer to every wrapped data key, so a leaked database without the
//!   key file can't even be guessed at offline.
//! - [`UserKey`], one per user, in memory only while their vault is unlocked.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::Path;
use std::sync::Arc;

use aead_stream::{DecryptorBE32, EncryptorBE32};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{XChaCha20Poly1305, XNonce};
use tokio::sync::Semaphore;
use zeroize::Zeroizing;

const VERSION: u8 = 1;
const NONCE_LEN: usize = 24;

pub type Plaintext = Zeroizing<Vec<u8>>;

#[derive(Debug, thiserror::Error)]
pub enum CryptoError {
    #[error("server key file {0}: {1}")]
    KeyFile(String, String),
    #[error("encryption failed")]
    Encrypt,
    #[error("decryption failed (wrong key or tampered data)")]
    Decrypt,
    #[error("random number generator failed")]
    Rng,
    #[error("key derivation failed")]
    Kdf,
}

/// The server key, from a file. On its own it never opens a secret.
pub struct MasterKey(Zeroizing<[u8; 32]>);

/// 32 raw bytes, or 64 hex digits with whitespace around them
/// (`openssl rand -hex 32`).
fn parse_key(raw: &[u8]) -> Option<Zeroizing<[u8; 32]>> {
    let mut out = Zeroizing::new([0u8; 32]);
    if raw.len() == 32 {
        out.copy_from_slice(raw);
        return Some(out);
    }
    let hex = raw.trim_ascii();
    if hex.len() != 64 {
        return None;
    }
    let digit = |b: u8| (b as char).to_digit(16).map(|d| d as u8);
    for (byte, pair) in out.iter_mut().zip(hex.as_chunks::<2>().0) {
        *byte = digit(pair[0])? << 4 | digit(pair[1])?;
    }
    Some(out)
}

impl MasterKey {
    /// Refuses a file that group or others can access.
    pub fn load(path: &Path) -> Result<Self, CryptoError> {
        let fail = |e: String| CryptoError::KeyFile(path.display().to_string(), e);
        let meta = std::fs::metadata(path).map_err(|e| fail(e.to_string()))?;
        if meta.permissions().mode() & 0o077 != 0 {
            return Err(fail(
                "must not be accessible by group or others (chmod 400)".into(),
            ));
        }
        let raw = Zeroizing::new(std::fs::read(path).map_err(|e| fail(e.to_string()))?);
        parse_key(&raw)
            .map(Self)
            .ok_or_else(|| fail("expected 32 raw bytes or 64 hex characters".into()))
    }

    /// Creates a key file (mode 0400). Never overwrites; prints nothing.
    pub fn generate(path: &Path) -> Result<(), CryptoError> {
        let fail =
            |e: std::io::Error| CryptoError::KeyFile(path.display().to_string(), e.to_string());
        let key = random_secret::<32>()?;
        // Written straight into a buffer that is wiped on drop.
        const DIGITS: &[u8; 16] = b"0123456789abcdef";
        let mut text = Zeroizing::new([b'\n'; 65]);
        for (i, b) in key.iter().enumerate() {
            text[2 * i] = DIGITS[usize::from(b >> 4)];
            text[2 * i + 1] = DIGITS[usize::from(b & 15)];
        }
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o400)
            .open(path)
            .map_err(fail)?;
        f.write_all(text.as_ref())
            .and_then(|()| f.sync_all())
            .map_err(fail)
    }

    pub fn seal(&self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, CryptoError> {
        seal_with(&self.0, aad, plaintext)
    }

    pub fn open(&self, aad: &[u8], blob: &[u8]) -> Result<Plaintext, CryptoError> {
        open_with(&self.0, aad, blob)
    }
}

/// Seals `msg` under a 32-byte key.
pub fn seal_with(key: &[u8; 32], aad: &[u8], msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let mut nonce = [0u8; NONCE_LEN];
    getrandom::fill(&mut nonce).map_err(|_| CryptoError::Rng)?;
    let ct = XChaCha20Poly1305::new(key.into())
        .encrypt(&XNonce::from(nonce), Payload { msg, aad })
        .map_err(|_| CryptoError::Encrypt)?;
    let mut out = Vec::with_capacity(1 + NONCE_LEN + ct.len());
    out.push(VERSION);
    out.extend_from_slice(&nonce);
    out.extend_from_slice(&ct);
    Ok(out)
}

pub fn open_with(key: &[u8; 32], aad: &[u8], blob: &[u8]) -> Result<Plaintext, CryptoError> {
    if blob.len() < 1 + NONCE_LEN || blob[0] != VERSION {
        return Err(CryptoError::Decrypt);
    }
    let (nonce, msg) = blob[1..].split_at(NONCE_LEN);
    let nonce = XNonce::try_from(nonce).map_err(|_| CryptoError::Decrypt)?;
    XChaCha20Poly1305::new(key.into())
        .decrypt(&nonce, Payload { msg, aad })
        .map(Zeroizing::new)
        .map_err(|_| CryptoError::Decrypt)
}

// --- Blobs: sealed in chunks -------------------------------------------------

/// Plaintext in each chunk of a blob but the last, which may hold less.
pub const CHUNK: usize = 64 * 1024;
const TAG_LEN: usize = 16;
pub const SEALED_CHUNK: usize = CHUNK + TAG_LEN;
/// The 24-byte nonce without STREAM's chunk number (4) and last-chunk mark (1).
const PREFIX_LEN: usize = NONCE_LEN - 5;
pub const HEADER_LEN: usize = 1 + PREFIX_LEN;

/// How many chunks a blob of `size` bytes has: an empty one still has its last.
pub fn chunks(size: u64) -> u64 {
    size.div_ceil(CHUNK as u64).max(1)
}

/// How long a blob of `size` bytes is once sealed.
pub fn sealed_len(size: u64) -> u64 {
    HEADER_LEN as u64 + size + chunks(size) * TAG_LEN as u64
}

/// Seals a blob with the STREAM construction: the chunk number and whether it is
/// the last are part of each nonce, so chunks can't be reordered, dropped or cut
/// off. Layout: `version (1) || nonce prefix (19) || chunks`, each chunk
/// `ciphertext || tag`.
pub struct BlobSealer {
    stream: EncryptorBE32<XChaCha20Poly1305>,
    aad: Vec<u8>,
}

impl BlobSealer {
    /// The sealer, and the header that comes before the chunks.
    pub fn new(key: &[u8; 32], aad: Vec<u8>) -> Result<(Self, [u8; HEADER_LEN]), CryptoError> {
        let mut header = [VERSION; HEADER_LEN];
        getrandom::fill(&mut header[1..]).map_err(|_| CryptoError::Rng)?;
        let prefix = header[1..].try_into().map_err(|_| CryptoError::Encrypt)?;
        let stream = EncryptorBE32::from_aead(XChaCha20Poly1305::new(key.into()), prefix);
        Ok((Self { stream, aad }, header))
    }

    /// Any chunk but the last: exactly [`CHUNK`] bytes.
    pub fn next(&mut self, chunk: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if chunk.len() != CHUNK {
            return Err(CryptoError::Encrypt);
        }
        let aad = &self.aad;
        self.stream
            .encrypt_next(Payload { msg: chunk, aad })
            .map_err(|_| CryptoError::Encrypt)
    }

    /// The last chunk: up to [`CHUNK`] bytes, or none for an empty blob.
    pub fn last(self, chunk: &[u8]) -> Result<Vec<u8>, CryptoError> {
        if chunk.len() > CHUNK {
            return Err(CryptoError::Encrypt);
        }
        let aad = &self.aad;
        self.stream
            .encrypt_last(Payload { msg: chunk, aad })
            .map_err(|_| CryptoError::Encrypt)
    }
}

/// Opens what [`BlobSealer`] sealed, chunk by chunk. The blob is only whole once
/// [`Self::last`] has succeeded.
pub struct BlobOpener {
    stream: DecryptorBE32<XChaCha20Poly1305>,
    aad: Vec<u8>,
}

impl BlobOpener {
    pub fn new(key: &[u8; 32], aad: Vec<u8>, header: &[u8]) -> Result<Self, CryptoError> {
        if header.len() != HEADER_LEN || header[0] != VERSION {
            return Err(CryptoError::Decrypt);
        }
        let prefix = header[1..].try_into().map_err(|_| CryptoError::Decrypt)?;
        let stream = DecryptorBE32::from_aead(XChaCha20Poly1305::new(key.into()), prefix);
        Ok(Self { stream, aad })
    }

    pub fn next(&mut self, chunk: &[u8]) -> Result<Plaintext, CryptoError> {
        let aad = &self.aad;
        self.stream
            .decrypt_next(Payload { msg: chunk, aad })
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::Decrypt)
    }

    pub fn last(self, chunk: &[u8]) -> Result<Plaintext, CryptoError> {
        let aad = &self.aad;
        self.stream
            .decrypt_last(Payload { msg: chunk, aad })
            .map(Zeroizing::new)
            .map_err(|_| CryptoError::Decrypt)
    }
}

/// A whole blob at once, for text.
pub fn seal_blob(key: &[u8; 32], aad: Vec<u8>, msg: &[u8]) -> Result<Vec<u8>, CryptoError> {
    let (mut sealer, header) = BlobSealer::new(key, aad)?;
    let mut out = Vec::with_capacity(HEADER_LEN + msg.len() + (msg.len() / CHUNK + 1) * TAG_LEN);
    out.extend_from_slice(&header);
    let mut chunks = msg.chunks(CHUNK).peekable();
    while let Some(chunk) = chunks.next() {
        if chunks.peek().is_none() {
            out.extend(sealer.last(chunk)?);
            return Ok(out);
        }
        out.extend(sealer.next(chunk)?);
    }
    out.extend(sealer.last(&[])?);
    Ok(out)
}

pub fn open_blob(key: &[u8; 32], aad: Vec<u8>, blob: &[u8]) -> Result<Plaintext, CryptoError> {
    let (header, body) = blob
        .split_at_checked(HEADER_LEN)
        .ok_or(CryptoError::Decrypt)?;
    let mut opener = BlobOpener::new(key, aad, header)?;
    // Never grows, which would leave copies of the plaintext behind.
    let mut out = Zeroizing::new(Vec::with_capacity(body.len()));
    let mut chunks = body.chunks(SEALED_CHUNK).peekable();
    while let Some(chunk) = chunks.next() {
        if chunks.peek().is_none() {
            out.extend_from_slice(&opener.last(chunk)?);
            return Ok(out);
        }
        out.extend_from_slice(&opener.next(chunk)?);
    }
    Err(CryptoError::Decrypt)
}

/// `N` random bytes from the OS, wiped when dropped.
pub fn random_secret<const N: usize>() -> Result<Zeroizing<[u8; N]>, CryptoError> {
    let mut buf = Zeroizing::new([0u8; N]);
    getrandom::fill(buf.as_mut()).map_err(|_| CryptoError::Rng)?;
    Ok(buf)
}

/// HKDF-SHA256 to a 32-byte key.
pub fn hkdf_key(ikm: &[u8], salt: &[u8], info: &str) -> Zeroizing<[u8; 32]> {
    struct Len32;
    impl aws_lc_rs::hkdf::KeyType for Len32 {
        fn len(&self) -> usize {
            32
        }
    }
    let mut out = Zeroizing::new([0u8; 32]);
    let info = [info.as_bytes()];
    aws_lc_rs::hkdf::Salt::new(aws_lc_rs::hkdf::HKDF_SHA256, salt)
        .extract(ikm)
        .expand(&info, Len32)
        .and_then(|okm| okm.fill(out.as_mut()))
        .expect("32 bytes is a valid HKDF-SHA256 output length");
    out
}

/// A user's data key (DEK), in memory only while their vault is unlocked, and
/// wiped when dropped.
pub struct UserKey(Zeroizing<[u8; 32]>);

impl UserKey {
    pub fn new(dek: Zeroizing<[u8; 32]>) -> Self {
        Self(dek)
    }

    pub fn generate() -> Result<Self, CryptoError> {
        Ok(Self(random_secret()?))
    }

    pub fn dek(&self) -> &[u8; 32] {
        &self.0
    }
}

/// Argon2id parameters, stored next to each passphrase unlocker as
/// `m=…,t=…,p=…` so they can be raised later without breaking old ones.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct KdfParams {
    pub m_kib: u32,
    pub t: u32,
    pub p: u32,
}

impl KdfParams {
    /// 64 MiB, 3 passes: about a second on a Raspberry Pi 4. Tests use a
    /// cheap setting so the suite stays fast in debug builds.
    pub const DEFAULT: KdfParams = if cfg!(test) {
        KdfParams {
            m_kib: 256,
            t: 1,
            p: 1,
        }
    } else {
        KdfParams {
            m_kib: 64 * 1024,
            t: 3,
            p: 1,
        }
    };

    /// For link passwords: 19 MiB, 2 passes. Less than for a vault, as the
    /// verifier is sealed and guesses go through the server.
    pub const LINK: KdfParams = if cfg!(test) {
        KdfParams::DEFAULT
    } else {
        KdfParams {
            m_kib: 19 * 1024,
            t: 2,
            p: 1,
        }
    };

    pub fn encode(&self) -> String {
        format!("m={},t={},p={}", self.m_kib, self.t, self.p)
    }

    /// `None` for anything malformed (a missing, repeated or unknown field),
    /// and for parameters a tampered row could use to exhaust memory or time
    /// (more than 256 MiB, 16 passes or 4 lanes).
    pub fn decode(s: &str) -> Option<Self> {
        let (mut m, mut t, mut p) = (None, None, None);
        for part in s.split(',') {
            let (k, v) = part.split_once('=')?;
            let v: u32 = v.parse().ok()?;
            let slot = match k {
                "m" => &mut m,
                "t" => &mut t,
                "p" => &mut p,
                _ => return None,
            };
            if slot.replace(v).is_some() {
                return None;
            }
        }
        let p = KdfParams {
            m_kib: m?,
            t: t?,
            p: p?,
        };
        ((1..=256 * 1024).contains(&p.m_kib) && (1..=16).contains(&p.t) && (1..=4).contains(&p.p))
            .then_some(p)
    }
}

/// Argon2id of a passphrase. Slow on purpose: call it from a blocking thread.
pub fn argon2id(
    passphrase: &[u8],
    salt: &[u8],
    params: KdfParams,
) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
    let params = argon2::Params::new(params.m_kib, params.t, params.p, Some(32))
        .map_err(|_| CryptoError::Kdf)?;
    let argon = argon2::Argon2::new(argon2::Algorithm::Argon2id, argon2::Version::V0x13, params);
    let mut out = Zeroizing::new([0u8; 32]);
    argon
        .hash_password_into(passphrase, salt, out.as_mut())
        .map_err(|_| CryptoError::Kdf)?;
    Ok(out)
}

/// Runs Argon2id on a blocking thread, one at a time per queue: each run takes
/// tens of megabytes, and one at a time keeps the Pi alive.
pub struct ArgonQueue(Arc<Semaphore>);

impl Default for ArgonQueue {
    fn default() -> Self {
        Self(Arc::new(Semaphore::new(1)))
    }
}

impl ArgonQueue {
    /// The permit goes with the run, not the request: a blocking task can't be
    /// cancelled, so a dropped request must not let a second run start beside
    /// it.
    pub async fn run(
        &self,
        passphrase: Zeroizing<String>,
        salt: Vec<u8>,
        params: KdfParams,
    ) -> Result<Zeroizing<[u8; 32]>, CryptoError> {
        let permit = self.0.clone().acquire_owned().await;
        let permit = permit.map_err(|_| CryptoError::Kdf)?;
        tokio::task::spawn_blocking(move || {
            let _permit = permit;
            argon2id(passphrase.as_bytes(), &salt, params)
        })
        .await
        .map_err(|_| CryptoError::Kdf)?
    }

    #[cfg(test)]
    pub fn permits(&self) -> &Arc<Semaphore> {
        &self.0
    }
}

/// Crockford base32 (no padding), for recovery codes.
const CROCKFORD: &[u8; 32] = b"0123456789ABCDEFGHJKMNPQRSTVWXYZ";

/// 20 bytes → 32 characters in groups of four: `XXXX-XXXX-…`.
pub fn encode_recovery_code(bytes: &[u8; 20]) -> Zeroizing<String> {
    let mut chars = Zeroizing::new(String::with_capacity(39));
    let (mut acc, mut bits) = (0u32, 0u32);
    for &b in bytes {
        acc = ((acc << 8) | u32::from(b)) & 0xFFFF;
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            if !chars.is_empty() && chars.len() % 5 == 4 {
                chars.push('-');
            }
            chars.push(CROCKFORD[((acc >> bits) & 31) as usize] as char);
        }
    }
    chars
}

/// Parse a recovery code, ignoring case, dashes and whitespace, and accepting the
/// usual look-alikes (O→0, I/L→1). `None` unless it's 32 valid characters.
pub fn decode_recovery_code(code: &str) -> Option<Zeroizing<[u8; 20]>> {
    let mut out = Zeroizing::new([0u8; 20]);
    let (mut acc, mut bits, mut n, mut i) = (0u32, 0u32, 0usize, 0usize);
    for c in code.chars() {
        let c = match c.to_ascii_uppercase() {
            '-' => continue,
            c if c.is_whitespace() => continue,
            'O' => '0',
            'I' | 'L' => '1',
            c => c,
        };
        let v = CROCKFORD.iter().position(|&x| x as char == c)? as u32;
        n += 1;
        if n > 32 {
            return None;
        }
        acc = ((acc << 5) | v) & 0xFFFF;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out[i] = (acc >> bits) as u8;
            i += 1;
        }
    }
    (n == 32).then_some(out)
}

/// Additional data for a wrapped data key, both layers.
pub fn dek_aad(user_id: i64, unlocker_id: &str) -> Vec<u8> {
    format!("ironleaf/v1/dek/{user_id}/{unlocker_id}").into_bytes()
}

/// Additional data for a stored passkey (sealed with the server key). The
/// user is part of it, so a row moved to someone else doesn't open.
pub fn passkey_aad(user_id: i64, credential_id: &str) -> Vec<u8> {
    format!("ironleaf/v1/passkey/{user_id}/{credential_id}").into_bytes()
}

/// Additional data for a user's Switchboard token (sealed with the server key).
/// The user is part of it, so a row moved to someone else doesn't open.
pub fn notify_token_aad(user_id: i64) -> Vec<u8> {
    format!("ironleaf/v1/notify-token/{user_id}").into_bytes()
}

/// Additional data for one of a secret's sealed fields: `cek`, `token`,
/// `password` or `label`.
pub fn secret_aad(secret_id: i64, field: &str) -> Vec<u8> {
    format!("ironleaf/v1/secret/{secret_id}/{field}").into_bytes()
}

/// Additional data for an event in a secret's log, whichever key seals it.
pub fn event_aad(secret_id: i64, event_id: i64) -> Vec<u8> {
    format!("ironleaf/v1/event/{secret_id}/{event_id}").into_bytes()
}

/// The key a blob's chunks are sealed with: its own, from the secret's content
/// key.
pub fn blob_key(cek: &[u8], blob_id: i64) -> Zeroizing<[u8; 32]> {
    hkdf_key(cek, &[], &format!("ironleaf/blob/v1/{blob_id}"))
}

/// The key a file's name and type are sealed with, also its own.
pub fn meta_key(cek: &[u8], blob_id: i64) -> Zeroizing<[u8; 32]> {
    hkdf_key(cek, &[], &format!("ironleaf/blob-meta/v1/{blob_id}"))
}

/// Additional data for a file's name and type.
pub fn meta_aad(secret_id: i64, blob_id: i64) -> Vec<u8> {
    format!("ironleaf/v1/blob-meta/{secret_id}/{blob_id}").into_bytes()
}

/// Additional data for every chunk of a blob.
pub fn blob_aad(secret_id: i64, blob_id: i64) -> Vec<u8> {
    format!("ironleaf/v1/blob/{secret_id}/{blob_id}").into_bytes()
}

/// Additional data for what a clip has sealed: its `cek`, `meta` or `contents`.
pub fn clip_aad(clip_id: i64, field: &str) -> Vec<u8> {
    format!("ironleaf/v1/clip/{clip_id}/{field}").into_bytes()
}

#[cfg(test)]
impl MasterKey {
    pub fn for_tests(byte: u8) -> Self {
        Self(Zeroizing::new([byte; 32]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn opens_only_with_the_same_key_and_purpose() {
        let key = MasterKey::for_tests(1);
        let blob = key.seal(b"row/1", b"hello").unwrap();
        assert_eq!(key.open(b"row/1", &blob).unwrap().as_slice(), b"hello");
        assert!(key.open(b"row/2", &blob).is_err());
        assert!(MasterKey::for_tests(2).open(b"row/1", &blob).is_err());
        assert_ne!(blob, key.seal(b"row/1", b"hello").unwrap(), "fresh nonce");
    }

    #[test]
    fn refuses_any_changed_byte() {
        let key = MasterKey::for_tests(1);
        let blob = key.seal(b"a", b"hello").unwrap();
        for i in 0..blob.len() {
            let mut bad = blob.clone();
            bad[i] ^= 1;
            assert!(key.open(b"a", &bad).is_err(), "byte {i}");
            assert!(key.open(b"a", &blob[..i]).is_err(), "cut at {i}");
        }
    }

    #[test]
    fn blobs_of_every_length_roundtrip() {
        for len in [0, 1, CHUNK - 1, CHUNK, CHUNK + 1, 2 * CHUNK, 3 * CHUNK + 7] {
            let msg: Vec<u8> = (0..len).map(|i| (i % 251) as u8).collect();
            let blob = seal_blob(&[1; 32], b"a".to_vec(), &msg).unwrap();
            let opened = open_blob(&[1; 32], b"a".to_vec(), &blob).unwrap();
            assert!(*opened == msg, "{len}");
            assert_eq!(blob.len() as u64, sealed_len(len as u64));
            assert!(open_blob(&[2; 32], b"a".to_vec(), &blob).is_err());
            assert!(open_blob(&[1; 32], b"b".to_vec(), &blob).is_err());
        }
    }

    #[test]
    fn refuses_blobs_with_chunks_swapped_dropped_repeated_or_cut() {
        let msg = vec![7u8; 3 * CHUNK + 100];
        let blob = seal_blob(&[1; 32], Vec::new(), &msg).unwrap();
        let (header, body) = blob.split_at(HEADER_LEN);
        let chunks: Vec<&[u8]> = body.chunks(SEALED_CHUNK).collect();
        assert_eq!(chunks.len(), 4);
        let open = |order: &[usize]| {
            let mut b = header.to_vec();
            order.iter().for_each(|i| b.extend_from_slice(chunks[*i]));
            open_blob(&[1; 32], Vec::new(), &b)
        };
        assert!(open(&[0, 1, 2, 3]).is_ok());
        for bad in [
            &[1, 0, 2, 3][..],
            &[0, 2, 3],
            &[0, 0, 1, 2, 3],
            &[0, 1, 2],
            &[0],
            &[3],
            &[],
        ] {
            assert!(open(bad).is_err(), "{bad:?}");
        }
        for cut in [0, 1, HEADER_LEN, HEADER_LEN + 5, blob.len() - 1] {
            assert!(open_blob(&[1; 32], Vec::new(), &blob[..cut]).is_err());
        }
        for i in [0, 1, HEADER_LEN, blob.len() - 1] {
            let mut bad = blob.clone();
            bad[i] ^= 1;
            assert!(open_blob(&[1; 32], Vec::new(), &bad).is_err(), "byte {i}");
        }
    }

    #[test]
    fn key_file_forms() {
        let hex = "0f".repeat(32);
        assert_eq!(*parse_key(hex.as_bytes()).unwrap(), [15; 32]);
        assert_eq!(*parse_key(format!("{hex}\n").as_bytes()).unwrap(), [15; 32]);
        assert_eq!(*parse_key(&[7; 32]).unwrap(), [7; 32]);
        assert!(parse_key(b"").is_none());
        assert!(parse_key(&[7; 31]).is_none());
        assert!(parse_key("0g".repeat(32).as_bytes()).is_none());
        assert!(parse_key("é".repeat(32).as_bytes()).is_none());
    }

    #[test]
    fn generated_key_is_private_loads_and_is_never_overwritten() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        MasterKey::generate(&path).unwrap();
        let mode = std::fs::metadata(&path).unwrap().permissions().mode();
        assert_eq!(mode & 0o777, 0o400);
        let blob = MasterKey::load(&path).unwrap().seal(b"", b"x").unwrap();
        assert!(MasterKey::generate(&path).is_err());
        assert!(MasterKey::load(&path).unwrap().open(b"", &blob).is_ok());
    }

    #[test]
    fn refuses_a_key_others_can_read() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("k");
        MasterKey::generate(&path).unwrap();
        for mode in [0o440, 0o404] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).unwrap();
            assert!(MasterKey::load(&path).is_err(), "{mode:o}");
        }
    }

    #[test]
    fn recovery_codes_roundtrip() {
        let bytes = [0xA5u8; 20];
        let code = encode_recovery_code(&bytes);
        assert_eq!(code.len(), 39);
        assert_eq!(code.matches('-').count(), 7);
        assert_eq!(*decode_recovery_code(&code).unwrap(), bytes);
        let sloppy = code.to_lowercase().replace('-', " \n").replace('0', "o");
        assert_eq!(*decode_recovery_code(&sloppy).unwrap(), bytes);
        let random = random_secret::<20>().unwrap();
        assert_eq!(
            *decode_recovery_code(&encode_recovery_code(&random)).unwrap(),
            *random
        );
        assert!(decode_recovery_code(&code[..30]).is_none());
        assert!(decode_recovery_code(&format!("{}A", *code)).is_none());
        assert!(decode_recovery_code("UUUU").is_none());
    }

    #[test]
    fn kdf_params_and_derivation() {
        let p = KdfParams::DEFAULT;
        assert_eq!(KdfParams::decode(&p.encode()), Some(p));
        let max = KdfParams {
            m_kib: 256 * 1024,
            t: 16,
            p: 4,
        };
        assert_eq!(KdfParams::decode("m=262144,t=16,p=4"), Some(max));
        for bad in [
            "",
            "m=1,t=1",
            "m=0,t=1,p=1",
            "m=1,t=0,p=1",
            "m=1,t=1,p=0",
            "m=262145,t=1,p=1",
            "m=1,t=17,p=1",
            "m=1,t=1,p=5",
            "m=1,t=1,p=1,x=1",
            "m=1,t=1,p=1,m=1",
            "m=1,m=2,t=1,p=1",
            "m=1,t=1,p=1,",
            "m=-1,t=1,p=1",
        ] {
            assert!(KdfParams::decode(bad).is_none(), "{bad}");
        }
        let cheap = KdfParams {
            m_kib: 64,
            t: 1,
            p: 1,
        };
        let a = argon2id(b"correct horse", b"saltsaltsaltsalt", cheap).unwrap();
        let b = argon2id(b"correct horse", b"saltsaltsaltsalt", cheap).unwrap();
        let c = argon2id(b"correct horsf", b"saltsaltsaltsalt", cheap).unwrap();
        assert_eq!(*a, *b);
        assert_ne!(*a, *c);
        assert_ne!(*hkdf_key(&*a, b"s", "x"), *hkdf_key(&*a, b"s", "y"));
    }

    /// RFC 5869, test case 3. HKDF gives its output 32 bytes at a time, so
    /// the first 32 of the RFC's 42 are exactly a 32-byte output.
    #[test]
    fn hkdf_matches_rfc5869() {
        let key = hkdf_key(&[0x0b; 22], b"", "");
        let hex: String = key.iter().map(|b| format!("{b:02x}")).collect();
        assert_eq!(
            hex,
            "8da4e775a563c18f715f802a063c5a31b8a11f5c5ee1879ec3454e5f3c738d2d"
        );
    }
}
