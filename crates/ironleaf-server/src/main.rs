//! Ironleaf: shares secrets that destroy themselves. The design is in
//! docs/PLAN.md.

mod attention;
mod auth;
mod blobs;
mod clips;
mod config;
mod crypto;
mod db;
mod error;
mod http;
mod notify;
mod secrets;
mod sql_limit;
#[cfg(test)]
mod tests;
mod throttle;
mod vault;

use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr};
use std::path::Path;
use std::process::ExitCode;
use std::sync::Arc;
use std::time::{Duration, Instant};

use crate::auth::oidc::Oidc;
use crate::blobs::Blobs;
use crate::config::Config;
use crate::crypto::MasterKey;
use crate::notify::Notifier;
use crate::secrets::LinkPasswords;
use crate::secrets::audit::Audit;
use crate::secrets::grants::Grants;
use crate::throttle::RateLimiter;
use crate::vault::Vaults;

const USAGE: &str = "usage: ironleaf-server [COMMAND]

  serve          run the server (the default), configured by IRONLEAF_* variables
  gen-key PATH   create a new server key file (mode 0400)
  healthcheck    exit 0 if the local server answers (for Docker)
  version        print the version";

type Result<T = ()> = std::result::Result<T, Box<dyn std::error::Error>>;

#[derive(Clone)]
pub struct AppState {
    pub db: sqlx::SqlitePool,
    pub cfg: Arc<Config>,
    /// The server key: seals stored passkeys, the outer layer of wrapped data
    /// keys, and events while their owner's vault is locked.
    pub key: Arc<MasterKey>,
    /// Unlocked users' data keys, in memory only.
    pub vaults: Arc<Vaults>,
    /// `None` only in dev mode.
    pub oidc: Option<Arc<Oidc>>,
    pub sign_ins: Arc<RateLimiter>,
    pub link_requests: Arc<RateLimiter>,
    pub link_passwords: Arc<LinkPasswords>,
    pub audit: Arc<Audit>,
    /// Views whose files may still be downloaded.
    pub grants: Arc<Grants>,
    pub blobs: Blobs,
    /// Sends notifications to Switchboard.
    pub notify: Arc<Notifier>,
}

fn main() -> ExitCode {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let args: Vec<&str> = args.iter().map(String::as_str).collect();
    let result = match args[..] {
        [] | ["serve"] => run(),
        ["gen-key", path] => gen_key(Path::new(path)),
        ["healthcheck"] => healthcheck(),
        ["version"] => {
            println!("{}", version());
            Ok(())
        }
        _ => {
            eprintln!("{USAGE}");
            return ExitCode::from(2);
        }
    };
    match result {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("error: {e}");
            ExitCode::FAILURE
        }
    }
}

/// The release version, and the commit if known: `0.1.0 (abc1234)`.
fn version() -> String {
    match env!("IRONLEAF_COMMIT") {
        "" => env!("CARGO_PKG_VERSION").to_owned(),
        commit => format!("{} ({commit})", env!("CARGO_PKG_VERSION")),
    }
}

fn gen_key(path: &Path) -> Result {
    MasterKey::generate(path)?;
    eprintln!("wrote a new server key to {} (mode 0400)", path.display());
    Ok(())
}

fn run() -> Result {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()),
        )
        .with_ansi(std::io::IsTerminal::is_terminal(&std::io::stdout()))
        .init();
    protect_process();
    // Small, for a Raspberry Pi shared with other services.
    tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .max_blocking_threads(4)
        .enable_all()
        .build()?
        .block_on(serve())
}

/// Unlocked keys live in this process: no core dumps, and no reading its
/// memory by other processes of the same user. Files it makes are private.
fn protect_process() {
    // SAFETY: both calls take plain integers and touch no memory.
    unsafe {
        libc::umask(0o077);
        if libc::prctl(libc::PR_SET_DUMPABLE, 0, 0, 0, 0) != 0 {
            tracing::warn!("could not mark the process non-dumpable");
        }
    }
}

async fn serve() -> Result {
    let cfg = Config::from_env()?;
    std::fs::create_dir_all(&cfg.data_dir)
        .map_err(|e| format!("data directory {}: {e}", cfg.data_dir.display()))?;
    let key = MasterKey::load(&cfg.master_key_file)?;
    let db = db::open(&cfg.db_path(), &key).await?;
    if !cfg.web_dir.join("index.html").is_file() {
        tracing::warn!(dir = %cfg.web_dir.display(), "no web app here; build it with `just web-build`");
    }
    let roots = match &cfg.ca_file {
        Some(path) => ca_certificates(path)
            .map_err(|e| format!("{} ({}): {e}", config::CA_FILE, path.display()))?,
        None => Vec::new(),
    };
    let oidc = match &cfg.oidc {
        Some(c) => {
            let http = http_client(&roots, Duration::from_secs(20))?;
            Some(Arc::new(Oidc::new(http, c.clone(), &cfg.public_url)))
        }
        None => None,
    };
    if cfg.dev {
        tracing::warn!("IRONLEAF_DEV=1: anyone who can reach this server can sign in");
    }
    let cfg = Arc::new(cfg);
    let (key, vaults) = (Arc::new(key), Arc::new(Vaults::new(&cfg)?));
    let notify = Notifier::new(
        db.clone(),
        key.clone(),
        vaults.clone(),
        http_client(&roots, notify::TIMEOUT)?,
        &cfg,
    );
    let state = AppState {
        db: db.clone(),
        notify: Arc::new(notify),
        audit: Arc::new(Audit::new(key.clone(), vaults.clone())),
        key,
        vaults,
        oidc,
        sign_ins: Arc::new(RateLimiter::new(
            throttle::SIGN_IN_LIMIT,
            throttle::MAX_CLIENTS,
        )),
        link_requests: Arc::new(RateLimiter::new(
            throttle::LINK_LIMIT,
            throttle::MAX_CLIENTS,
        )),
        link_passwords: Arc::default(),
        grants: Arc::default(),
        blobs: Blobs::open(cfg.data_dir.join("blobs"))?,
        cfg: cfg.clone(),
    };
    // What ended while the server was down goes before anyone can ask for it,
    // and so do all drafts: whoever was writing them has lost them.
    secrets::sweep(&state, 0)
        .await
        .map_err(|e| format!("sweeping secrets: {e:?}"))?;
    tokio::spawn(secrets::sweep_forever(state.clone()));
    tokio::spawn(clean_up_hourly(state.clone()));
    let listener = tokio::net::TcpListener::bind(cfg.listen)
        .await
        .map_err(|e| format!("listening on {}: {e}", cfg.listen))?;
    tracing::info!(
        version = version(),
        listen = %listener.local_addr()?,
        public_url = cfg.public_url,
        "ironleaf is running"
    );
    // The peer address is for throttling sign-ins and links, and for the logs.
    let app = http::app(state).into_make_service_with_connect_info::<SocketAddr>();
    axum::serve(listener, app)
        .with_graceful_shutdown(stop_signal())
        .await?;
    db.close().await;
    Ok(())
}

/// For the provider and for Switchboard. It never follows redirects, so a code, the
/// client secret or a user's token can't be sent anywhere but where it belongs.
pub fn http_client(
    roots: &[reqwest::Certificate],
    timeout: Duration,
) -> reqwest::Result<reqwest::Client> {
    install_tls_provider();
    reqwest::Client::builder()
        .user_agent(concat!("ironleaf/", env!("CARGO_PKG_VERSION")))
        .redirect(reqwest::redirect::Policy::none())
        .connect_timeout(Duration::from_secs(5))
        .timeout(timeout)
        .tls_certs_merge(roots.iter().cloned())
        .build()
}

fn ca_certificates(path: &Path) -> Result<Vec<reqwest::Certificate>> {
    let certs = reqwest::Certificate::from_pem_bundle(&std::fs::read(path)?)?;
    if certs.is_empty() {
        return Err("no certificates found".into());
    }
    Ok(certs)
}

/// aws-lc-rs for all TLS: it offers post-quantum key exchange first.
pub fn install_tls_provider() {
    // An error only means it is installed already.
    let _ = rustls::crypto::aws_lc_rs::default_provider().install_default();
}

async fn clean_up_hourly(st: AppState) {
    loop {
        if let Err(e) = db::cleanup(&st.db, auth::PENDING_TTL).await {
            tracing::warn!(error = %e, "cleanup failed");
        }
        st.sign_ins.sweep(Instant::now());
        st.link_requests.sweep(Instant::now());
        tokio::time::sleep(Duration::from_secs(3600)).await;
    }
}

async fn stop_signal() {
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .expect("SIGTERM handler");
    tokio::select! {
        _ = tokio::signal::ctrl_c() => {}
        _ = term.recv() => {}
    }
    tracing::info!("stopping");
}

/// Asks the local server for `/healthz`. The image has no shell or curl.
fn healthcheck() -> Result {
    use std::io::{Read, Write};

    let mut addr = config::listen_from_env()?;
    if addr.ip().is_unspecified() {
        addr.set_ip(match addr {
            SocketAddr::V4(_) => Ipv4Addr::LOCALHOST.into(),
            SocketAddr::V6(_) => Ipv6Addr::LOCALHOST.into(),
        });
    }
    let timeout = Duration::from_secs(3);
    let mut stream = std::net::TcpStream::connect_timeout(&addr, timeout)?;
    stream.set_read_timeout(Some(timeout))?;
    stream.set_write_timeout(Some(timeout))?;
    stream.write_all(b"GET /healthz HTTP/1.0\r\nHost: localhost\r\n\r\n")?;
    let mut head = [0u8; 12];
    stream.read_exact(&mut head)?;
    if !head.starts_with(b"HTTP/1.") || &head[8..] != b" 200" {
        return Err("/healthz did not answer 200".into());
    }
    Ok(())
}
