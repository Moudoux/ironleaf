//! Records the commit the server is built from, so a new
//! build shows as a new version even though the crate version stays.
//!
//! `IRONLEAF_COMMIT` wins (the Docker build passes it, since `.git` isn't
//! in the build context); otherwise `git rev-parse HEAD`, if there is a
//! repository. Without either the commit is left out.

use std::path::PathBuf;
use std::process::Command;

fn git(args: &[&str]) -> Option<String> {
    let out = Command::new("git").args(args).output().ok()?;
    if !out.status.success() {
        return None;
    }
    let s = String::from_utf8(out.stdout).ok()?.trim().to_owned();
    (!s.is_empty()).then_some(s)
}

fn main() {
    println!("cargo:rerun-if-env-changed=IRONLEAF_COMMIT");
    let commit = match std::env::var("IRONLEAF_COMMIT") {
        Ok(c) if !c.trim().is_empty() => Some(c.trim().to_owned()),
        _ => {
            // Rebuild when HEAD moves: HEAD itself, the branch it names and
            // packed refs.
            if let Some(dir) = git(&["rev-parse", "--absolute-git-dir"]) {
                let dir = PathBuf::from(dir);
                println!("cargo:rerun-if-changed={}", dir.join("HEAD").display());
                println!(
                    "cargo:rerun-if-changed={}",
                    dir.join("packed-refs").display()
                );
                if let Some(r) = git(&["symbolic-ref", "-q", "HEAD"]) {
                    println!("cargo:rerun-if-changed={}", dir.join(r).display());
                }
            }
            git(&["rev-parse", "HEAD"])
        }
    };
    // Only a hex commit ID, shortened: nothing else reaches the binary.
    let commit = commit
        .filter(|c| c.len() >= 7 && c.bytes().all(|b| b.is_ascii_hexdigit()))
        .map(|c| c[..7].to_ascii_lowercase())
        .unwrap_or_default();
    println!("cargo:rustc-env=IRONLEAF_COMMIT={commit}");
}
