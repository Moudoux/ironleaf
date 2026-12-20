//! Sealed texts and files, one file each in `data/blobs/` under a random name.
//! Nothing here ever sees plaintext.

use std::io::{self, Read, Write};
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

async fn blocking<T: Send + 'static>(
    what: &'static str,
    f: impl FnOnce() -> io::Result<T> + Send + 'static,
) -> AppResult<T> {
    tokio::task::spawn_blocking(f)
        .await
        .map_err(|e| AppError::Internal(format!("blob {what}: {e}")))?
        .map_err(|e| AppError::Internal(format!("blob {what}: {e}")))
}
