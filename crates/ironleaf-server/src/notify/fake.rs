//! A Switchboard for tests, on a loopback port.

use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use axum::Router;
use axum::body::{Body, Bytes};
use axum::extract::{Request, State};
use axum::http::header::{AUTHORIZATION, LOCATION};
use axum::http::{HeaderMap, StatusCode, Uri};
use axum::response::{IntoResponse, Response};
use serde_json::{Value, json};
use tokio::net::{TcpListener, TcpStream};

use super::*;
use crate::tests::{Harness, harness_with, send_json};

pub const TOKEN: &str = "sb_0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
pub const SETTINGS: &str = "/api/settings/notifications";

/// One request, whatever it was.
#[derive(Debug, Clone)]
pub struct Got {
    pub token: String,
    pub json: Value,
    /// All of it: the address, the headers and the body.
    pub raw: Vec<u8>,
}

#[derive(Debug, Clone)]
pub enum Answer {
    Accept,
    Status(u16),
    /// And then it accepts.
    StatusOnce(u16),
    Redirect(String),
    /// Not at all.
    Hang,
}

#[derive(Clone)]
pub struct Fake {
    pub base: String,
    got: Arc<Mutex<Vec<Got>>>,
    answer: Arc<Mutex<Answer>>,
}

impl Fake {
    pub async fn start() -> Self {
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake = Self::at(format!("http://{}", tcp.local_addr().unwrap()));
        let router = fake.router();
        tokio::spawn(async move { axum::serve(tcp, router).await.unwrap() });
        fake
    }

    /// With a certificate from `tests/data/test_ca.pem`.
    pub async fn start_tls() -> Self {
        use rustls::pki_types::pem::PemObject;
        use rustls::pki_types::{CertificateDer, PrivateKeyDer};

        let cert = include_bytes!("../../tests/data/test_tls_cert.pem");
        let key = include_bytes!("../../tests/data/test_tls_key.pem");
        let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
        let tls = rustls::ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(
                vec![CertificateDer::from_pem_slice(cert).unwrap()],
                PrivateKeyDer::from_pem_slice(key).unwrap(),
            )
            .unwrap();
        let tcp = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let fake = Self::at(format!("https://{}", tcp.local_addr().unwrap()));
        let listener = Tls {
            tcp,
            tls: tokio_rustls::TlsAcceptor::from(Arc::new(tls)),
        };
        let router = fake.router();
        tokio::spawn(async move { axum::serve(listener, router).await.unwrap() });
        fake
    }

    fn at(base: String) -> Self {
        Self {
            base,
            got: Arc::default(),
            answer: Arc::new(Mutex::new(Answer::Accept)),
        }
    }

    fn router(&self) -> Router {
        Router::new().fallback(receive).with_state(self.clone())
    }

    pub fn answers(&self, a: Answer) {
        *self.answer.lock().unwrap() = a;
    }

    /// Takes what came, once there are `n`, and makes sure that there aren't more.
    pub async fn take(&self, n: usize) -> Vec<Got> {
        for _ in 0..300 {
            if self.got.lock().unwrap().len() >= n {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        tokio::time::sleep(Duration::from_millis(150)).await;
        let got = std::mem::take(&mut *self.got.lock().unwrap());
        let titles: Vec<_> = got.iter().map(|g| &g.json["title"]).collect();
        assert_eq!(got.len(), n, "{titles:?}");
        got
    }

    /// What happened, by the names in `data.event`.
    pub async fn events(&self, n: usize) -> Vec<String> {
        let got = self.take(n).await;
        let event = |g: &Got| g.json["data"]["event"].as_str().unwrap().to_owned();
        got.iter().map(event).collect()
    }
}

/// As strict as the real one: POST, its path, JSON, and no field it doesn't know.
async fn receive(
    State(fake): State<Fake>,
    uri: Uri,
    headers: HeaderMap,
    req: Request<Body>,
) -> Response {
    let method = req.method().clone();
    let body: Bytes = axum::body::to_bytes(req.into_body(), 1 << 20)
        .await
        .unwrap();
    let json: Value = serde_json::from_slice(&body).unwrap_or_default();
    let mut raw = format!("{method} {uri} {headers:?}").into_bytes();
    raw.extend_from_slice(&body);
    let auth = headers.get(AUTHORIZATION).map(|v| v.to_str().unwrap());
    let token = auth.and_then(|a| a.strip_prefix("Bearer ")).unwrap_or("");
    let known = [
        "title", "body", "priority", "tags", "url", "icon", "data", "message",
    ];
    let fields = json.as_object().cloned().unwrap_or_default();
    let fine = method == "POST"
        && uri.path() == "/api/v1/notify"
        && fields.contains_key("title")
        && fields.keys().all(|k| known.contains(&k.as_str()));
    fake.got.lock().unwrap().push(Got {
        token: token.to_owned(),
        json,
        raw,
    });
    let answer = fake.answer.lock().unwrap().clone();
    let error = |code: u16| {
        let body = axum::Json(json!({ "error": "no good" }));
        (StatusCode::from_u16(code).unwrap(), body).into_response()
    };
    match answer {
        _ if !fine => error(400),
        Answer::Accept => (StatusCode::ACCEPTED, axum::Json(json!({ "id": "n1" }))).into_response(),
        Answer::Status(code) => error(code),
        Answer::StatusOnce(code) => {
            fake.answers(Answer::Accept);
            error(code)
        }
        Answer::Redirect(to) => (StatusCode::TEMPORARY_REDIRECT, [(LOCATION, to)]).into_response(),
        Answer::Hang => std::future::pending().await,
    }
}

struct Tls {
    tcp: TcpListener,
    tls: tokio_rustls::TlsAcceptor,
}

impl axum::serve::Listener for Tls {
    type Io = tokio_rustls::server::TlsStream<TcpStream>;
    type Addr = SocketAddr;

    async fn accept(&mut self) -> (Self::Io, SocketAddr) {
        loop {
            let Ok((tcp, addr)) = self.tcp.accept().await else {
                continue;
            };
            // Fails for a client that doesn't trust the certificate.
            if let Ok(io) = self.tls.accept(tcp).await {
                return (io, addr);
            }
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.tcp.local_addr()
    }
}

/// Points the harness at `base`, trusting `roots`, with short waits between attempts.
pub fn connect(st: &mut AppState, base: &str, roots: &[reqwest::Certificate]) {
    let mut cfg = (*st.cfg).clone();
    cfg.switchboard_url = Some(base.into());
    let http = crate::http_client(roots, TIMEOUT).unwrap();
    let (db, key, vaults) = (st.db.clone(), st.key.clone(), st.vaults.clone());
    let mut n = Notifier::new(db, key, vaults, http, &cfg);
    n.retries = vec![Duration::from_millis(100), Duration::from_millis(200)];
    st.notify = Arc::new(n);
    st.cfg = Arc::new(cfg);
}

pub async fn connected() -> (Harness, Fake) {
    let fake = Fake::start().await;
    let h = harness_with(|st| connect(st, &fake.base, &[])).await;
    (h, fake)
}

/// Changes someone's settings, which has to work.
pub async fn set(h: &Harness, cookie: &str, change: Value) -> Value {
    let (s, b) = send_json(h, "PATCH", SETTINGS, cookie, change).await;
    assert_eq!(s, StatusCode::OK, "{b}");
    b
}
