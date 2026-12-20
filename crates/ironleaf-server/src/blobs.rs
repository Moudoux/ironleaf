//! Sealed texts and files, one file each in `data/blobs/` under a random name.
//! Nothing here ever sees plaintext.

use std::ffi::CString;
use std::fs::File;
use std::io::{self, Read, Write};
use std::mem::MaybeUninit;
use std::os::unix::ffi::OsStrExt;
use std::os::unix::fs::FileExt;
use std::path::PathBuf;

use crate::error::{AppError, AppResult};

#[derive(Clone)]
pub struct Blobs {
    dir: PathBuf,
}

impl Blobs {
    pub fn open(dir: PathBuf) -> io::Result<Self> {
        std::fs::create_dir_all(&dir)?;
        Ok(Self { dir })
    }

    /// Writes a new blob, on disk when this returns.
    pub async fn write(&self, name: &str, sealed: Vec<u8>) -> AppResult<()> {
        let path = self.dir.join(name);
        blocking("write", move || {
            let mut f = std::fs::File::create_new(path)?;
            f.write_all(&sealed)?;
            f.sync_all()
        })
        .await
    }

    /// Reads a blob, up to `max` bytes; more than that fails to open later.
    pub async fn read(&self, name: &str, max: u64) -> AppResult<Vec<u8>> {
        let path = self.dir.join(name);
        blocking("read", move || {
            let mut out = Vec::new();
            std::fs::File::open(path)?.take(max).read_to_end(&mut out)?;
            Ok(out)
        })
        .await
    }

    /// Starts a blob that is written bit by bit; `None` if there is one already.
    pub async fn create(&self, name: &str) -> AppResult<Option<BlobWriter>> {
        let path = self.dir.join(name);
        blocking("create", move || match File::create_new(&path) {
            Ok(file) => Ok(Some(BlobWriter {
                file,
                path,
                keep: false,
            })),
            Err(e) if e.kind() == io::ErrorKind::AlreadyExists => Ok(None),
            Err(e) => Err(e),
        })
        .await
    }

    pub async fn len(&self, name: &str) -> AppResult<u64> {
        let path = self.dir.join(name);
        blocking("look up", move || Ok(std::fs::metadata(path)?.len())).await
    }

    /// Exactly `len` bytes from `at`. Opens the file each time, so that nobody
    /// who reads slowly keeps the contents of a deleted blob on the disk. For
    /// blocking threads.
    pub fn read_at(&self, name: &str, at: u64, len: usize) -> io::Result<Vec<u8>> {
        let mut out = vec![0; len];
        File::open(self.dir.join(name))?.read_exact_at(&mut out, at)?;
        Ok(out)
    }

    /// Free space on the disk the blobs are on, in bytes.
    pub fn free(&self) -> io::Result<u64> {
        let dir = CString::new(self.dir.as_os_str().as_bytes())?;
        let mut s = MaybeUninit::<libc::statvfs>::uninit();
        // SAFETY: `dir` ends in a NUL, and `s` has room for what is written.
        if unsafe { libc::statvfs(dir.as_ptr(), s.as_mut_ptr()) } != 0 {
            return Err(io::Error::last_os_error());
        }
        // SAFETY: statvfs succeeded, so it filled `s` in.
        let s = unsafe { s.assume_init() };
        Ok(s.f_bavail.saturating_mul(s.f_frsize))
    }

    /// Deletes blobs whose keys are gone already. One that can't be deleted is
    /// tried again by the sweeper, as no row names it any more.
    pub async fn remove(&self, names: Vec<String>) {
        let dir = self.dir.clone();
        let done = blocking("delete", move || {
            for name in names {
                match std::fs::remove_file(dir.join(&name)) {
                    Err(e) if e.kind() != io::ErrorKind::NotFound => {
                        tracing::warn!(error = %e, "could not delete a blob; will try again");
                    }
                    _ => {}
                }
            }
            Ok(())
        });
        if let Err(e) = done.await {
            tracing::warn!(error = ?e, "could not delete blobs; will try again");
        }
    }

    pub async fn list(&self) -> AppResult<Vec<String>> {
        let dir = self.dir.clone();
        blocking("list", move || {
            std::fs::read_dir(dir)?
                .map(|e| Ok(e?.file_name().to_string_lossy().into_owned()))
                .collect()
        })
        .await
    }
}

/// A blob being written, from blocking threads. Deleted again when dropped,
/// unless it was kept.
pub struct BlobWriter {
    file: File,
    path: PathBuf,
    keep: bool,
}

impl BlobWriter {
    pub fn write(&mut self, sealed: &[u8]) -> io::Result<()> {
        self.file.write_all(sealed)
    }

    /// Waits until all of it is on the disk.
    pub fn sync(&self) -> io::Result<()> {
        self.file.sync_all()
    }

    pub fn keep(mut self) {
        self.keep = true;
    }
}

impl Drop for BlobWriter {
    fn drop(&mut self) {
        if !self.keep
            && let Err(e) = std::fs::remove_file(&self.path)
            && e.kind() != io::ErrorKind::NotFound
        {
            tracing::warn!(error = %e, "could not delete an unfinished blob; will try again");
        }
    }
}

async fn blocking<T: Send + 'static>(
    what: &'static str,
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> AppResult<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| AppError::Internal(format!("blob {what}: {e}")))?
        .map_err(|e| AppError::Internal(format!("blob {what}: {e}")))
}
