//! A small OpenID Connect client for one provider, from Ferrofluid: discovery,
//! authorization code with PKCE (S256), and ID token validation against the
//! provider's keys (OpenID Connect Core 3.1.3.7). Written by hand on reqwest and
//! `jsonwebtoken`, because the `openidconnect` crate needs an `rsa` with a known
//! timing weakness. Only the ID token is used; the access token is only checked
//! against `at_hash`, then dropped, and refresh tokens are discarded.
//!
//! It also checks the provider's RFC 9068 access tokens for `/api/attention`
//! ([`Oidc::validate_access`]), with the same keys and algorithms.

use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use jsonwebtoken::jwk::{AlgorithmParameters, EllipticCurve, Jwk, KeyAlgorithm, PublicKeyUse};
use jsonwebtoken::{
    Algorithm, AlgorithmFamily, DecodingKey, Header, Validation, decode, decode_header,
};
use serde::Deserialize;
use serde::de::DeserializeOwned;
use serde_json::Value;
use sha2::{Digest, Sha256, Sha384, Sha512};
use tokio::sync::{OnceCell, RwLock};

use crate::config::OidcConfig;

/// Asymmetric algorithms only: never HS* (shared secret) or `none`. A token
/// must also use one the provider announces in its discovery document.
const ALLOWED_ALGS: &[Algorithm] = &[
    Algorithm::RS256,
    Algorithm::RS384,
    Algorithm::RS512,
    Algorithm::PS256,
    Algorithm::PS384,
    Algorithm::PS512,
    Algorithm::ES256,
    Algorithm::ES384,
    Algorithm::EdDSA,
];
/// Don't refetch JWKS more often than this when an unknown `kid` shows up.
const JWKS_MIN_REFRESH: Duration = Duration::from_secs(60);
/// Clock skew allowed on `exp`, `nbf` and `iat`, in seconds.
const LEEWAY: u64 = 60;
/// The most read from the provider in one answer.
const MAX_RESPONSE_BYTES: usize = 1024 * 1024;

#[derive(Debug, Clone, Deserialize)]
pub struct Discovery {
    pub issuer: String,
    pub authorization_endpoint: String,
    pub token_endpoint: String,
    pub jwks_uri: String,
    /// Names, as a provider may list algorithms that aren't supported here.
    #[serde(default = "default_algorithms")]
    pub id_token_signing_alg_values_supported: Vec<String>,
}

/// What OpenID Connect uses unless the provider says otherwise.
fn default_algorithms() -> Vec<String> {
    vec!["RS256".into()]
}

#[derive(Debug, Deserialize)]
pub struct IdClaims {
    pub iss: String,
    pub sub: String,
    #[serde(default)]
    pub email: Option<String>,
    #[serde(default)]
    pub name: Option<String>,
    #[serde(default)]
    pub preferred_username: Option<String>,
    aud: Audience,
    #[serde(default)]
    azp: Option<String>,
    /// Required (Core 2); NumericDate may have a fraction.
    iat: f64,
    #[serde(default)]
    nonce: Option<String>,
    #[serde(default)]
    at_hash: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Audience {
    One(String),
    Many(Vec<String>),
}

/// An access token's claims (RFC 9068). `exp` is checked by `jsonwebtoken`.
#[derive(Debug, Deserialize)]
pub struct AccessClaims {
    pub iss: String,
    pub sub: String,
    aud: Audience,
    #[serde(default)]
    scope: Option<Scopes>,
    #[serde(default)]
    scp: Option<Scopes>,
}

/// Scopes: space-separated (`scope`, RFC 8693), or a list.
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum Scopes {
    Text(String),
    List(Vec<String>),
}

impl Scopes {
    fn has(&self, scope: &str) -> bool {
        match self {
            Self::Text(t) => t.split(' ').any(|s| s == scope),
            Self::List(l) => l.iter().any(|s| s == scope),
        }
    }
}

pub struct Oidc {
    http: reqwest::Client,
    cfg: OidcConfig,
    redirect_uri: String,
    discovery: OnceCell<Discovery>,
    jwks: RwLock<Option<(Instant, Vec<Jwk>)>>,
}

/// Why a sign-in or a token failed, for the log. Never holds a code, token or
/// secret.
#[derive(Debug, thiserror::Error)]
#[error("{msg}")]
pub struct OidcError {
    msg: String,
    /// The provider couldn't be asked, rather than the token being wrong.
    down: bool,
}

impl OidcError {
    /// Whether the provider's discovery document or keys couldn't be had.
    pub fn provider_down(&self) -> bool {
        self.down
    }
}

fn fail(msg: impl Into<String>) -> OidcError {
    OidcError {
        msg: msg.into(),
        down: false,
    }
}

fn down(msg: impl Into<String>) -> OidcError {
    OidcError {
        msg: msg.into(),
        down: true,
    }
}

/// Constant-time equality, for the nonce and `at_hash`.
fn same(a: &str, b: &str) -> bool {
    aws_lc_rs::constant_time::verify_slices_are_equal(a.as_bytes(), b.as_bytes()).is_ok()
}

/// The keys of a JWKS document, one by one, so that a kind of key that isn't
/// known doesn't rule out the others.
fn parse_keys(set: Vec<Value>) -> Vec<Jwk> {
    set.into_iter()
        .filter_map(|k| serde_json::from_value(k).ok())
        .collect()
}

/// Sends a request and reads the answer, up to `MAX_RESPONSE_BYTES`.
async fn send(req: reqwest::RequestBuilder) -> Result<(reqwest::StatusCode, Vec<u8>), String> {
    let mut resp = req.send().await.map_err(|e| e.to_string())?;
    let mut body = Vec::new();
    while let Some(chunk) = resp.chunk().await.map_err(|e| e.to_string())? {
        if body.len() + chunk.len() > MAX_RESPONSE_BYTES {
            return Err(format!("answer over {MAX_RESPONSE_BYTES} bytes"));
        }
        body.extend_from_slice(&chunk);
    }
    Ok((resp.status(), body))
}

impl Oidc {
    /// `http` must not follow redirects, so a code or the client secret is
    /// never sent anywhere but the provider's own endpoints.
    pub fn new(http: reqwest::Client, cfg: OidcConfig, public_url: &str) -> Self {
        Self {
            http,
            cfg,
            redirect_uri: format!("{public_url}/auth/callback"),
            discovery: OnceCell::new(),
            jwks: RwLock::new(None),
        }
    }

    #[cfg(test)]
    pub fn with_static(
        cfg: OidcConfig,
        discovery: Discovery,
        jwks: jsonwebtoken::jwk::JwkSet,
    ) -> Self {
        crate::install_tls_provider();
        Self {
            http: reqwest::Client::new(),
            cfg,
            redirect_uri: "http://localhost/auth/callback".into(),
            discovery: OnceCell::new_with(Some(discovery)),
            jwks: RwLock::new(Some((Instant::now(), jwks.keys))),
        }
    }

    /// Errors are the provider's fault: [`OidcError::provider_down`].
    async fn get_json<T: DeserializeOwned>(&self, what: &str, url: &str) -> Result<T, OidcError> {
        let req = self
            .http
            .get(url)
            .header(reqwest::header::ACCEPT, "application/json");
        let (status, body) = send(req).await.map_err(|e| down(format!("{what}: {e}")))?;
        if !status.is_success() {
            return Err(down(format!("{what} returned {status}")));
        }
        serde_json::from_slice(&body).map_err(|e| down(format!("{what}: {e}")))
    }

    /// Discovery is lazy, so Ironleaf starts even if Pocket ID is down.
    async fn discovery(&self) -> Result<&Discovery, OidcError> {
        self.discovery
            .get_or_try_init(|| async {
                let url = format!("{}/.well-known/openid-configuration", self.cfg.issuer);
                let d: Discovery = self.get_json("OIDC discovery", &url).await?;
                if d.issuer.trim_end_matches('/') != self.cfg.issuer {
                    return Err(down("issuer in discovery document does not match config"));
                }
                Ok(d)
            })
            .await
    }

    pub async fn authorize_url(
        &self,
        state: &str,
        nonce: &str,
        code_challenge: &str,
    ) -> Result<String, OidcError> {
        let d = self.discovery().await?;
        reqwest::Url::parse_with_params(
            &d.authorization_endpoint,
            &[
                ("response_type", "code"),
                ("client_id", self.cfg.client_id.as_str()),
                ("redirect_uri", self.redirect_uri.as_str()),
                ("scope", "openid profile email"),
                ("state", state),
                ("nonce", nonce),
                ("code_challenge", code_challenge),
                ("code_challenge_method", "S256"),
            ],
        )
        .map(String::from)
        .map_err(|e| fail(format!("bad authorization endpoint: {e}")))
    }

    /// Exchange the authorization code and validate the ID token.
    pub async fn exchange(
        &self,
        code: &str,
        verifier: &str,
        nonce: &str,
    ) -> Result<IdClaims, OidcError> {
        #[derive(Deserialize)]
        struct TokenResp {
            id_token: Option<String>,
            access_token: Option<String>,
        }
        let d = self.discovery().await?;
        let mut req = self
            .http
            .post(&d.token_endpoint)
            .header(reqwest::header::ACCEPT, "application/json")
            .form(&[
                ("grant_type", "authorization_code"),
                ("code", code),
                ("redirect_uri", self.redirect_uri.as_str()),
                ("client_id", self.cfg.client_id.as_str()),
                ("code_verifier", verifier),
            ]);
        if let Some(secret) = &self.cfg.client_secret {
            req = req.basic_auth(&self.cfg.client_id, Some(secret.expose()));
        }
        let (status, body) = send(req)
            .await
            .map_err(|e| fail(format!("token endpoint: {e}")))?;
        if !status.is_success() {
            return Err(fail(format!("token endpoint returned {status}")));
        }
        // Without serde's message, which can quote a part of the body.
        let t: TokenResp =
            serde_json::from_slice(&body).map_err(|_| fail("token response doesn't parse"))?;
        let id_token = t
            .id_token
            .ok_or_else(|| fail("token response has no id_token"))?;
        self.validate(&id_token, t.access_token.as_deref(), nonce)
            .await
    }

    /// Checks an ID token as OpenID Connect Core 3.1.3.7 says. `access_token`
    /// is the one that came with it, for `at_hash`.
    pub async fn validate(
        &self,
        id_token: &str,
        access_token: Option<&str>,
        nonce: &str,
    ) -> Result<IdClaims, OidcError> {
        let id_typ = |t: Option<&str>| {
            t.is_none_or(|t| {
                t.eq_ignore_ascii_case("JWT") || t.eq_ignore_ascii_case("application/jwt")
            })
        };
        let Checker {
            alg,
            key,
            issuer,
            mut v,
        } = self.checker(id_token, "ID token", id_typ).await?;
        v.set_audience(&[&self.cfg.client_id]);
        let c = decode::<IdClaims>(id_token, &key, &v)
            .map_err(|e| fail(format!("ID token rejected: {e}")))?
            .claims;

        if c.iss != issuer {
            return Err(fail("ID token issuer mismatch"));
        }
        if c.sub.is_empty() {
            return Err(fail("ID token has an empty sub"));
        }
        // `jsonwebtoken` accepts a token that is also for others; not here.
        let only_us = match &c.aud {
            Audience::One(aud) => *aud == self.cfg.client_id,
            Audience::Many(list) => {
                !list.is_empty() && list.iter().all(|aud| *aud == self.cfg.client_id)
            }
        };
        if !only_us || c.azp.as_ref().is_some_and(|azp| *azp != self.cfg.client_id) {
            return Err(fail("ID token is for another client too"));
        }
        if !c.iat.is_finite() || c.iat > (jsonwebtoken::get_current_timestamp() + LEEWAY) as f64 {
            return Err(fail("ID token issued in the future"));
        }
        if !c.nonce.as_deref().is_some_and(|n| same(n, nonce)) {
            return Err(fail("ID token nonce mismatch"));
        }
        if let Some(expected) = &c.at_hash {
            let ok = access_token
                .and_then(|t| access_token_hash(alg, t))
                .is_some_and(|got| same(expected, &got));
            if !ok {
                return Err(fail("ID token at_hash mismatch"));
            }
        }
        Ok(c)
    }

    /// Checks an RFC 9068 access token for `audience` (and nothing else) with
    /// `scope`. The type must be `at+jwt` (or `application/at+jwt`, as the ID
    /// token's type may have its `application/` too), so an ID token never passes.
    pub async fn validate_access(
        &self,
        token: &str,
        audience: &str,
        scope: &str,
    ) -> Result<AccessClaims, OidcError> {
        let at_typ = |t: Option<&str>| {
            t.is_some_and(|t| {
                t.eq_ignore_ascii_case("at+jwt") || t.eq_ignore_ascii_case("application/at+jwt")
            })
        };
        let Checker {
            key, issuer, mut v, ..
        } = self.checker(token, "access token", at_typ).await?;
        v.set_audience(&[audience]);
        let c = decode::<AccessClaims>(token, &key, &v)
            .map_err(|e| fail(format!("access token rejected: {e}")))?
            .claims;
        if c.iss != issuer {
            return Err(fail("access token issuer mismatch"));
        }
        if c.sub.is_empty() {
            return Err(fail("access token has an empty sub"));
        }
        let only_ours = match &c.aud {
            Audience::One(aud) => aud == audience,
            Audience::Many(list) => matches!(list.as_slice(), [aud] if aud == audience),
        };
        if !only_ours {
            return Err(fail("access token is for another audience too"));
        }
        let scoped = [&c.scope, &c.scp]
            .into_iter()
            .flatten()
            .any(|s| s.has(scope));
        if !scoped {
            return Err(fail("access token lacks the scope"));
        }
        Ok(c)
    }

    /// What ID and access tokens share: a plain JWS header of a type that
    /// `typ_ok` accepts, an algorithm on [`ALLOWED_ALGS`] that the provider
    /// announces, the provider's key for it, and checks of the signature,
    /// issuer, `exp`, `nbf` and `sub`. The caller sets the audience.
    async fn checker(
        &self,
        token: &str,
        what: &str,
        typ_ok: impl Fn(Option<&str>) -> bool,
    ) -> Result<Checker, OidcError> {
        let header: Header = decode_header(token).map_err(|_| fail(format!("malformed {what}")))?;
        if !typ_ok(header.typ.as_deref()) || header.cty.is_some() || header.crit.is_some() {
            return Err(fail(format!("unexpected {what} header")));
        }
        let alg = header.alg;
        let discovery = self.discovery().await?;
        let announced = discovery
            .id_token_signing_alg_values_supported
            .iter()
            .any(|name| name.parse::<Algorithm>().is_ok_and(|a| a == alg));
        if !ALLOWED_ALGS.contains(&alg) || !announced {
            return Err(fail(format!("{what} algorithm {alg:?} not allowed")));
        }
        let key = self.key_for(header.kid.as_deref(), alg).await?;
        let issuer = discovery.issuer.clone();
        let mut v = Validation::new(alg);
        v.set_issuer(&[&issuer]);
        v.set_required_spec_claims(&["exp", "iss", "aud", "sub"]);
        v.validate_nbf = true;
        v.leeway = LEEWAY;
        Ok(Checker {
            alg,
            key,
            issuer,
            v,
        })
    }

    /// The one key in the provider's set that can check an `alg` signature
    /// with key ID `kid`. Fetches the set again (at most once a minute) when
    /// none matches, as the provider may have rotated its keys.
    async fn key_for(&self, kid: Option<&str>, alg: Algorithm) -> Result<DecodingKey, OidcError> {
        let stale = {
            let cache = self.jwks.read().await;
            if let Some((_, keys)) = cache.as_ref()
                && let Some(jwk) = pick(keys, kid, alg)?
            {
                return DecodingKey::from_jwk(jwk).map_err(|_| fail("unusable signing key"));
            }
            cache
                .as_ref()
                .is_none_or(|(t, _)| t.elapsed() >= JWKS_MIN_REFRESH)
        };
        if !stale {
            return Err(fail("unknown signing key"));
        }
        let url = self.discovery().await?.jwks_uri.clone();
        #[derive(Deserialize)]
        struct Jwks {
            keys: Vec<Value>,
        }
        let set: Jwks = self.get_json("JWKS", &url).await?;
        let keys = parse_keys(set.keys);
        let key = pick(&keys, kid, alg)?.map(DecodingKey::from_jwk);
        *self.jwks.write().await = Some((Instant::now(), keys));
        key.ok_or_else(|| fail("unknown signing key"))?
            .map_err(|_| fail("unusable signing key"))
    }
}

/// A token's algorithm and key, its provider's issuer, and the checks so far.
struct Checker {
    alg: Algorithm,
    key: DecodingKey,
    issuer: String,
    v: Validation,
}

/// The key for `kid` and `alg`: none, one, or an error when several could
/// have signed (no guessing).
fn pick<'a>(
    keys: &'a [Jwk],
    kid: Option<&str>,
    alg: Algorithm,
) -> Result<Option<&'a Jwk>, OidcError> {
    let mut found = keys
        .iter()
        .filter(|k| kid.is_none() || k.common.key_id.as_deref() == kid)
        .filter(|k| usable(k, alg));
    let first = found.next();
    if found.next().is_some() {
        return Err(fail("several signing keys match the token"));
    }
    Ok(first)
}

/// Whether a key from the provider's set is one to check `alg` signatures with.
fn usable(key: &Jwk, alg: Algorithm) -> bool {
    let for_signing =
        !matches!(&key.common.public_key_use, Some(u) if *u != PublicKeyUse::Signature);
    let for_alg = key
        .common
        .key_algorithm
        .is_none_or(|a| a == KeyAlgorithm::from(alg));
    let right_kind = match (&key.algorithm, alg) {
        (AlgorithmParameters::RSA(_), _) => alg.family() == AlgorithmFamily::Rsa,
        (AlgorithmParameters::EllipticCurve(p), Algorithm::ES256) => p.curve == EllipticCurve::P256,
        (AlgorithmParameters::EllipticCurve(p), Algorithm::ES384) => p.curve == EllipticCurve::P384,
        (AlgorithmParameters::OctetKeyPair(p), Algorithm::EdDSA) => {
            p.curve == EllipticCurve::Ed25519
        }
        _ => false,
    };
    for_signing && for_alg && right_kind
}

/// The `at_hash` for an access token: the left half of its hash, with the
/// signature's hash function (SHA-512 for Ed25519).
fn access_token_hash(alg: Algorithm, access_token: &str) -> Option<String> {
    let t = access_token.as_bytes();
    let hash = match alg {
        Algorithm::RS256 | Algorithm::PS256 | Algorithm::ES256 => Sha256::digest(t).to_vec(),
        Algorithm::RS384 | Algorithm::PS384 | Algorithm::ES384 => Sha384::digest(t).to_vec(),
        Algorithm::RS512 | Algorithm::PS512 | Algorithm::EdDSA => Sha512::digest(t).to_vec(),
        _ => return None,
    };
    Some(URL_SAFE_NO_PAD.encode(&hash[..hash.len() / 2]))
}

#[cfg(test)]
pub(crate) mod tests {
    use std::sync::{Arc, Mutex};

    use super::*;
    use aws_lc_rs::rand::SystemRandom;
    use aws_lc_rs::rsa::KeySize;
    use aws_lc_rs::signature::{
        ECDSA_P256_SHA256_FIXED_SIGNING, EcdsaKeyPair, Ed25519KeyPair, KeyPair, RSA_PKCS1_SHA256,
        RsaKeyPair,
    };
    use jsonwebtoken::jwk::JwkSet;
    use serde_json::json;

    pub(crate) const ISS: &str = "https://id.example.test";
    const AUD: &str = "ironleaf";

    fn b64(data: impl AsRef<[u8]>) -> String {
        URL_SAFE_NO_PAD.encode(data)
    }

    /// A provider's signing key.
    pub(crate) enum TestKey {
        P256(EcdsaKeyPair),
        Ed25519(Ed25519KeyPair),
        Rsa(RsaKeyPair),
    }

    impl TestKey {
        pub(crate) fn p256() -> Self {
            Self::P256(EcdsaKeyPair::generate(&ECDSA_P256_SHA256_FIXED_SIGNING).unwrap())
        }

        pub(crate) fn alg(&self) -> &'static str {
            match self {
                Self::P256(_) => "ES256",
                Self::Ed25519(_) => "EdDSA",
                Self::Rsa(_) => "RS256",
            }
        }

        pub(crate) fn jwk(&self, kid: &str) -> Value {
            let mut jwk = match self {
                Self::P256(k) => {
                    // An uncompressed point: 4, x, y.
                    let p = k.public_key().as_ref();
                    json!({ "kty": "EC", "crv": "P-256", "x": b64(&p[1..33]), "y": b64(&p[33..]) })
                }
                Self::Ed25519(k) => {
                    json!({ "kty": "OKP", "crv": "Ed25519", "x": b64(k.public_key()) })
                }
                Self::Rsa(k) => {
                    let n = k.public_key().modulus().big_endian_without_leading_zero();
                    let e = k.public_key().exponent().big_endian_without_leading_zero();
                    json!({ "kty": "RSA", "n": b64(n), "e": b64(e) })
                }
            };
            jwk["kid"] = json!(kid);
            jwk["use"] = json!("sig");
            jwk["alg"] = json!(self.alg());
            jwk
        }

        pub(crate) fn sign(&self, kid: &str, claims: &Value) -> String {
            self.sign_with(
                &json!({ "alg": self.alg(), "kid": kid, "typ": "JWT" }),
                claims,
            )
        }

        pub(crate) fn sign_with(&self, header: &Value, claims: &Value) -> String {
            let input = format!("{}.{}", b64(header.to_string()), b64(claims.to_string()));
            let rng = SystemRandom::new();
            let sig = match self {
                Self::P256(k) => k.sign(&rng, input.as_bytes()).unwrap().as_ref().to_vec(),
                Self::Ed25519(k) => k.sign(input.as_bytes()).as_ref().to_vec(),
                Self::Rsa(k) => {
                    let mut sig = vec![0; k.public_modulus_len()];
                    k.sign(&RSA_PKCS1_SHA256, &rng, input.as_bytes(), &mut sig)
                        .unwrap();
                    sig
                }
            };
            format!("{input}.{}", b64(sig))
        }
    }

    fn cfg() -> OidcConfig {
        OidcConfig {
            issuer: ISS.into(),
            client_id: AUD.into(),
            client_secret: None,
        }
    }

    fn discovery(algs: &[&str], base: &str) -> Discovery {
        Discovery {
            issuer: ISS.into(),
            authorization_endpoint: format!("{ISS}/authorize"),
            token_endpoint: format!("{base}/token"),
            jwks_uri: format!("{base}/jwks"),
            id_token_signing_alg_values_supported: algs.iter().map(|a| a.to_string()).collect(),
        }
    }

    fn oidc_with(algs: &[&str], keys: &[Value]) -> Oidc {
        let jwks: JwkSet = serde_json::from_value(json!({ "keys": keys })).unwrap();
        Oidc::with_static(cfg(), discovery(algs, ISS), jwks)
    }

    const KID: &str = "test-key-1";

    /// A client that knows one key, and that key.
    fn oidc() -> (TestKey, Oidc) {
        let key = TestKey::p256();
        let o = oidc_with(&["ES256"], &[key.jwk(KID)]);
        (key, o)
    }

    fn now() -> i64 {
        crate::db::now()
    }

    pub(crate) fn claims() -> Value {
        json!({
            "iss": ISS, "aud": AUD, "sub": "user-123", "nonce": "n1",
            "email": "me@example.test", "iat": now(), "exp": now() + 300,
        })
    }

    fn at_hash(alg: Algorithm, access: &str) -> String {
        access_token_hash(alg, access).unwrap()
    }

    #[tokio::test]
    async fn accepts_valid_token() {
        let (key, o) = oidc();
        let t = key.sign(KID, &claims());
        let c = o.validate(&t, None, "n1").await.unwrap();
        assert_eq!(c.sub, "user-123");
        assert_eq!(c.email.as_deref(), Some("me@example.test"));
    }

    #[tokio::test]
    async fn accepts_what_the_spec_allows() {
        let (key, o) = oidc();
        let with = |k: &str, v: Value| {
            let mut c = claims();
            c[k] = v;
            key.sign(KID, &c)
        };
        let header = |h: Value| key.sign_with(&h, &claims());
        let cases = [
            ("aud as a list", with("aud", json!([AUD]))),
            ("azp is us", with("azp", json!(AUD))),
            ("nbf in the past", with("nbf", json!(now() - 10))),
            ("clock skew on iat", with("iat", json!(now() + 30))),
            ("fractional iat", with("iat", json!(now() as f64 - 0.5))),
            (
                "lowercase typ",
                header(json!({ "alg": "ES256", "kid": KID, "typ": "jwt" })),
            ),
            ("no typ", header(json!({ "alg": "ES256", "kid": KID }))),
            // The only key that fits, when the set has one.
            ("no kid", header(json!({ "alg": "ES256" }))),
        ];
        for (name, token) in cases {
            assert!(o.validate(&token, None, "n1").await.is_ok(), "{name}");
        }
    }

    #[tokio::test]
    async fn accepts_each_kind_of_key() {
        let keys = [
            TestKey::p256(),
            TestKey::Ed25519(Ed25519KeyPair::generate().unwrap()),
            TestKey::Rsa(RsaKeyPair::generate(KeySize::Rsa2048).unwrap()),
        ];
        let jwks: Vec<Value> = keys.iter().map(|k| k.jwk(k.alg())).collect();
        let o = oidc_with(&["ES256", "EdDSA", "RS256", "ES512"], &jwks);
        for key in &keys {
            let alg = key.alg();
            let mut c = claims();
            c["at_hash"] = json!(at_hash(alg.parse().unwrap(), "access"));
            let t = key.sign(alg, &c);
            let got = o.validate(&t, Some("access"), "n1").await.unwrap();
            assert_eq!(got.sub, "user-123", "{alg}");
            assert!(o.validate(&t, Some("other"), "n1").await.is_err(), "{alg}");
            assert!(o.validate(&t, None, "n1").await.is_err(), "{alg}");
            // Without a key ID: the only key of the right kind.
            let t = key.sign_with(&json!({ "alg": alg }), &c);
            assert!(o.validate(&t, Some("access"), "n1").await.is_ok(), "{alg}");
        }
        // Once the provider stops announcing an algorithm, its tokens fail.
        let o = oidc_with(&["RS256"], &jwks);
        let t = keys[0].sign("ES256", &claims());
        assert!(o.validate(&t, None, "n1").await.is_err());
    }

    #[tokio::test]
    async fn rejects_bad_tokens() {
        let (key, o) = oidc();
        let with = |k: &str, v: Value| {
            let mut c = claims();
            c[k] = v;
            key.sign(KID, &c)
        };
        let without = |k: &str| {
            let mut c = claims();
            c.as_object_mut().unwrap().remove(k);
            key.sign(KID, &c)
        };
        let header = |extra: Value| {
            let mut h = json!({ "alg": "ES256", "kid": KID });
            h.as_object_mut()
                .unwrap()
                .extend(extra.as_object().unwrap().clone());
            key.sign_with(&h, &claims())
        };
        let cases = [
            ("wrong nonce", with("nonce", json!("other"))),
            ("no nonce", without("nonce")),
            ("wrong issuer", with("iss", json!("https://evil.test"))),
            ("issuer with a slash", with("iss", json!(format!("{ISS}/")))),
            ("no issuer", without("iss")),
            ("wrong audience", with("aud", json!("someone-else"))),
            (
                "another audience too",
                with("aud", json!([AUD, "someone-else"])),
            ),
            ("empty audience", with("aud", json!([]))),
            ("no audience", without("aud")),
            ("another azp", with("azp", json!("someone-else"))),
            ("expired", with("exp", json!(now() - 3600))),
            ("no exp", without("exp")),
            ("not yet valid", with("nbf", json!(now() + 3600))),
            ("issued in the future", with("iat", json!(now() + 3600))),
            ("no iat", without("iat")),
            ("empty sub", with("sub", json!(""))),
            ("no sub", without("sub")),
            (
                "at_hash without an access token",
                with("at_hash", json!("AAAA")),
            ),
            ("unknown kid", key.sign("test-key-2", &claims())),
            (
                "another key, same kid",
                TestKey::p256().sign(KID, &claims()),
            ),
            ("another type", header(json!({ "typ": "at+jwt" }))),
            ("nested", header(json!({ "cty": "JWT" }))),
            ("critical header", header(json!({ "crit": ["x"], "x": 1 }))),
            ("garbage", "not.a.jwt".into()),
        ];
        for (name, token) in cases {
            assert!(
                o.validate(&token, None, "n1").await.is_err(),
                "{name} must be rejected"
            );
        }
        let t = with("at_hash", json!(at_hash(Algorithm::ES256, "access")));
        assert!(
            o.validate(&t, Some("other"), "n1").await.is_err(),
            "wrong at_hash"
        );

        // Tampered payload: signature no longer matches.
        let t = key.sign(KID, &claims());
        let parts: Vec<&str> = t.split('.').collect();
        let mut c = claims();
        c["sub"] = json!("admin");
        let forged = format!("{}.{}.{}", parts[0], b64(c.to_string()), parts[2]);
        assert!(o.validate(&forged, None, "n1").await.is_err());
        // `none`, and HS256 with the public key as the secret (key
        // confusion), even when the provider announces them.
        let jwk = key.jwk(KID);
        let o = oidc_with(&["ES256", "HS256", "none"], std::slice::from_ref(&jwk));
        let unsigned = format!("{}.{}.", b64(r#"{"alg":"none"}"#), parts[1]);
        assert!(o.validate(&unsigned, None, "n1").await.is_err());
        let hs = jsonwebtoken::encode(
            &jsonwebtoken::Header::new(Algorithm::HS256),
            &claims(),
            &jsonwebtoken::EncodingKey::from_secret(jwk["x"].as_str().unwrap().as_bytes()).unwrap(),
        )
        .unwrap();
        assert!(o.validate(&hs, None, "n1").await.is_err());
    }

    #[tokio::test]
    async fn refuses_unclear_or_unfit_keys() {
        let key = TestKey::p256();
        let t = key.sign(KID, &claims());
        let jwk = key.jwk(KID);
        let with = |k: &str, v: Value| {
            let mut j = jwk.clone();
            j[k] = v;
            j
        };
        // Two keys that could have signed it: a refusal, not a guess.
        let o = oidc_with(&["ES256"], &[jwk.clone(), TestKey::p256().jwk(KID)]);
        assert!(
            o.validate(&t, None, "n1").await.is_err(),
            "two with the kid"
        );
        let no_kid = key.sign_with(&json!({ "alg": "ES256" }), &claims());
        let o = oidc_with(&["ES256"], &[jwk.clone(), TestKey::p256().jwk("other")]);
        assert!(
            o.validate(&no_kid, None, "n1").await.is_err(),
            "no kid, two keys"
        );
        for (name, j) in [
            ("an encryption key", with("use", json!("enc"))),
            ("a key for another algorithm", with("alg", json!("ES384"))),
            ("a key on another curve", with("crv", json!("P-384"))),
        ] {
            let o = oidc_with(&["ES256"], &[j]);
            assert!(o.validate(&t, None, "n1").await.is_err(), "{name}");
        }
    }

    /// A fake provider on a loopback port: `/jwks` serves `keys`, `/token`
    /// answers with `token` and records the form it got.
    #[derive(Default)]
    pub(crate) struct Fake {
        pub(crate) keys: Vec<Value>,
        jwks_fetches: usize,
        pub(crate) token: Value,
        form: Option<String>,
    }

    pub(crate) async fn serve(fake: Arc<Mutex<Fake>>) -> String {
        let (f1, f2) = (fake.clone(), fake);
        let app = axum::Router::new()
            .route(
                "/jwks",
                axum::routing::get(move || {
                    let mut f = f1.lock().unwrap();
                    f.jwks_fetches += 1;
                    std::future::ready(axum::Json(json!({ "keys": f.keys.clone() })))
                }),
            )
            .route(
                "/token",
                axum::routing::post(move |body: String| {
                    let mut f = f2.lock().unwrap();
                    f.form = Some(body);
                    std::future::ready(axum::Json(f.token.clone()))
                }),
            );
        let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
        format!("http://{addr}")
    }

    pub(crate) fn live(base: &str) -> Oidc {
        let o = Oidc::with_static(cfg(), discovery(&["ES256"], base), JwkSet { keys: vec![] });
        // As if no keys had been fetched yet.
        *o.jwks.try_write().unwrap() = None;
        o
    }

    #[tokio::test]
    async fn fetches_keys_again_for_an_unknown_kid() {
        let fake = Arc::new(Mutex::new(Fake::default()));
        let base = serve(fake.clone()).await;
        let o = live(&base);
        let k1 = TestKey::p256();
        fake.lock().unwrap().keys = vec![k1.jwk("k1")];
        assert!(
            o.validate(&k1.sign("k1", &claims()), None, "n1")
                .await
                .is_ok()
        );
        assert!(
            o.validate(&k1.sign("k1", &claims()), None, "n1")
                .await
                .is_ok()
        );
        assert_eq!(fake.lock().unwrap().jwks_fetches, 1, "the set is cached");

        // The provider rotates its key: fetched again once the cache is a
        // minute old, and not before.
        let k2 = TestKey::p256();
        fake.lock().unwrap().keys = vec![k2.jwk("k2"), json!({ "kty": "unknown" })];
        assert!(
            o.validate(&k2.sign("k2", &claims()), None, "n1")
                .await
                .is_err()
        );
        assert_eq!(fake.lock().unwrap().jwks_fetches, 1, "rate-limited");
        if let Some((t, _)) = o.jwks.write().await.as_mut() {
            *t -= JWKS_MIN_REFRESH;
        }
        // A key of an unknown kind doesn't spoil the others.
        assert!(
            o.validate(&k2.sign("k2", &claims()), None, "n1")
                .await
                .is_ok()
        );
        assert_eq!(fake.lock().unwrap().jwks_fetches, 2);
        // The old key is gone with the old set.
        assert!(
            o.validate(&k1.sign("k1", &claims()), None, "n1")
                .await
                .is_err()
        );
    }

    #[tokio::test]
    async fn exchange_sends_the_verifier_and_checks_at_hash() {
        let fake = Arc::new(Mutex::new(Fake::default()));
        let base = serve(fake.clone()).await;
        let o = live(&base);
        let key = TestKey::p256();
        let mut c = claims();
        c["at_hash"] = json!(at_hash(Algorithm::ES256, "the-access-token"));
        {
            let mut f = fake.lock().unwrap();
            f.keys = vec![key.jwk("k1")];
            f.token = json!({ "id_token": key.sign("k1", &c), "access_token": "the-access-token" });
        }
        let got = o.exchange("the-code", "the-verifier", "n1").await.unwrap();
        assert_eq!(got.sub, "user-123");
        let form = fake.lock().unwrap().form.take().unwrap();
        let form: Vec<(String, String)> = reqwest::Url::parse(&format!("http://x/?{form}"))
            .unwrap()
            .query_pairs()
            .into_owned()
            .collect();
        for (k, v) in [
            ("grant_type", "authorization_code"),
            ("code", "the-code"),
            ("code_verifier", "the-verifier"),
            ("redirect_uri", "http://localhost/auth/callback"),
            ("client_id", AUD),
        ] {
            assert!(form.contains(&(k.into(), v.into())), "{k}");
        }

        // An access token that doesn't match the ID token's at_hash.
        fake.lock().unwrap().token["access_token"] = json!("another");
        assert!(o.exchange("the-code", "the-verifier", "n1").await.is_err());
        // No ID token at all.
        fake.lock().unwrap().token = json!({ "access_token": "the-access-token" });
        assert!(o.exchange("the-code", "the-verifier", "n1").await.is_err());
    }

    #[tokio::test]
    async fn authorize_url_carries_state_nonce_and_s256() {
        let url = oidc().1.authorize_url("st", "no", "ch").await.unwrap();
        let url = reqwest::Url::parse(&url).unwrap();
        let q: Vec<(String, String)> = url.query_pairs().into_owned().collect();
        for (k, v) in [
            ("response_type", "code"),
            ("client_id", AUD),
            ("scope", "openid profile email"),
            ("state", "st"),
            ("nonce", "no"),
            ("code_challenge", "ch"),
            ("code_challenge_method", "S256"),
        ] {
            assert!(q.contains(&(k.into(), v.into())), "{k}");
        }
    }

    /// Discovery documents that don't name algorithms mean RS256 (Core 15.1).
    #[test]
    fn discovery_defaults_to_rs256() {
        let d: Discovery = serde_json::from_value(json!({
            "issuer": ISS, "authorization_endpoint": "a", "token_endpoint": "t", "jwks_uri": "j",
        }))
        .unwrap();
        assert_eq!(d.id_token_signing_alg_values_supported, ["RS256"]);
    }

    /// The OpenID Connect Core example of an `at_hash` (A.3, RS256).
    #[test]
    fn at_hash_matches_the_spec() {
        assert_eq!(
            at_hash(
                Algorithm::RS256,
                "jHkWEdUXMU1BwAsC4vtUsZwnNvTIxEl0z9K3vx5KF0Y"
            ),
            "77QmUPtjPfzWtF2AnpK9RQ"
        );
    }
}
