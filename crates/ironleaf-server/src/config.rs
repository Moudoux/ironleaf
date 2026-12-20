//! Infrastructure configuration from `IRONLEAF_*` environment variables.
//! Secrets are read from files, never from variables.

use std::fmt;
use std::net::{IpAddr, SocketAddr};
use std::path::PathBuf;

use zeroize::Zeroizing;

/// The OIDC client's secret: never printed, wiped when dropped.
#[derive(Clone)]
pub struct ClientSecret(Zeroizing<String>);

impl ClientSecret {
    pub fn expose(&self) -> &str {
        &self.0
    }
}

impl fmt::Debug for ClientSecret {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("ClientSecret(..)")
    }
}

#[derive(Debug, Clone)]
pub struct OidcConfig {
    /// Without a trailing slash, such as `https://id.example.com`.
    pub issuer: String,
    pub client_id: String,
    /// Unset for a public client, which has only PKCE.
    pub client_secret: Option<ClientSecret>,
}

/// `GET /api/attention`, for the devops.lan landing page's banner.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttentionConfig {
    /// The only audience its access tokens may have, exactly as written.
    pub audience: String,
    /// The one browser origin allowed to read the answers, as an `Origin` header
    /// writes it.
    pub origin: String,
}

#[derive(Debug, Clone)]
pub struct Config {
    pub listen: SocketAddr,
    /// The exact origin opened in the browser, no trailing slash, such as
    /// `https://ironleaf.example.com`. Passkeys are bound to it.
    pub public_url: String,
    pub data_dir: PathBuf,
    pub web_dir: PathBuf,
    pub master_key_file: PathBuf,
    /// Only unset in dev mode, which can sign in without a provider.
    pub oidc: Option<OidcConfig>,
    /// More root certificates (PEM) for the provider and for Switchboard, such as
    /// a LAN CA, besides the system's.
    pub ca_file: Option<PathBuf>,
    /// Where Switchboard is, without a trailing slash. Unset: no notifications.
    pub switchboard_url: Option<String>,
    /// Reverse proxies whose `X-Forwarded-For` is believed.
    pub trusted_proxies: TrustedProxies,
    /// Where every device on the tailnet seems to come from, which the audit log
    /// shows as "Tailnet".
    pub tailnet_address: Option<IpAddr>,
    /// The most one secret may hold, in bytes.
    pub max_secret: u64,
    /// The most one user may store, drafts included, in bytes.
    pub max_user: u64,
    /// Disk space that new secrets must leave free, in bytes.
    pub min_free: u64,
    /// Adds `/auth/dev-login`. Refused unless the public URL is on localhost.
    pub dev: bool,
    /// Unset: `/api/attention` answers 404.
    pub attention: Option<AttentionConfig>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum ConfigError {
    #[error("missing environment variable {0}")]
    Missing(&'static str),
    #[error("invalid value for {0}: {1}")]
    Invalid(&'static str, String),
    #[error("cannot read the file in {0}: {1}")]
    File(&'static str, String),
    #[error("{0} needs {1} as well")]
    Needs(&'static str, &'static str),
}

const LISTEN: &str = "IRONLEAF_LISTEN";
const PUBLIC_URL: &str = "IRONLEAF_PUBLIC_URL";
const ISSUER: &str = "IRONLEAF_OIDC_ISSUER";
const CLIENT_ID: &str = "IRONLEAF_OIDC_CLIENT_ID";
const CLIENT_SECRET_FILE: &str = "IRONLEAF_OIDC_CLIENT_SECRET_FILE";
const SWITCHBOARD_URL: &str = "IRONLEAF_SWITCHBOARD_URL";
const TRUSTED_PROXIES: &str = "IRONLEAF_TRUSTED_PROXIES";
const TAILNET_ADDRESS: &str = "IRONLEAF_TAILNET_ADDRESS";
const MAX_SECRET: &str = "IRONLEAF_MAX_SECRET_MB";
const MAX_USER: &str = "IRONLEAF_MAX_USER_MB";
const MIN_FREE: &str = "IRONLEAF_MIN_FREE_GB";
const DEV: &str = "IRONLEAF_DEV";
pub const CA_FILE: &str = "IRONLEAF_OIDC_CA_FILE";
const ATTENTION_AUDIENCE: &str = "IRONLEAF_ATTENTION_AUDIENCE";
const ATTENTION_ORIGIN: &str = "IRONLEAF_ATTENTION_ORIGIN";

/// Units of 1024, as nginx counts in `client_max_body_size`.
pub const MB: u64 = 1024 * 1024;
const GB: u64 = 1024 * MB;

impl Config {
    pub fn from_env() -> Result<Self, ConfigError> {
        Self::from_vars(|name| std::env::var(name).ok())
    }

    /// Empty values count as unset.
    fn from_vars(get: impl Fn(&str) -> Option<String>) -> Result<Self, ConfigError> {
        let var = |name: &str| get(name).filter(|v| !v.trim().is_empty());
        let data_dir = PathBuf::from(var("IRONLEAF_DATA_DIR").unwrap_or_else(|| "/data".into()));
        let public_url =
            parse_public_url(&var(PUBLIC_URL).ok_or(ConfigError::Missing(PUBLIC_URL))?)
                .map_err(|e| ConfigError::Invalid(PUBLIC_URL, e.into()))?;
        let dev = match var(DEV).as_deref().map(str::trim) {
            None | Some("0") => false,
            // Anyone can sign in with it, so never on a real address.
            Some("1") if public_url.starts_with("http://") => true,
            Some("1") => {
                let why = format!("only works with {PUBLIC_URL} on http://localhost");
                return Err(ConfigError::Invalid(DEV, why));
            }
            Some(_) => return Err(ConfigError::Invalid(DEV, "expected 0 or 1".into())),
        };
        let oidc = match (var(ISSUER), var(CLIENT_ID)) {
            (None, None) if dev => None,
            (None, _) => return Err(ConfigError::Missing(ISSUER)),
            (_, None) => return Err(ConfigError::Missing(CLIENT_ID)),
            (Some(issuer), Some(client_id)) => Some(OidcConfig {
                issuer: parse_issuer(&issuer)
                    .map_err(|e| ConfigError::Invalid(ISSUER, e.into()))?,
                client_id: client_id.trim().to_owned(),
                client_secret: var(CLIENT_SECRET_FILE)
                    .map(|path| read_client_secret(&path))
                    .transpose()?,
            }),
        };
        let attention = match (var(ATTENTION_AUDIENCE), var(ATTENTION_ORIGIN)) {
            (None, None) => None,
            (Some(_), None) => {
                return Err(ConfigError::Needs(ATTENTION_AUDIENCE, ATTENTION_ORIGIN));
            }
            (None, Some(_)) => {
                return Err(ConfigError::Needs(ATTENTION_ORIGIN, ATTENTION_AUDIENCE));
            }
            // Its tokens come from the sign-in provider.
            (Some(_), Some(_)) if oidc.is_none() => {
                return Err(ConfigError::Needs(ATTENTION_AUDIENCE, ISSUER));
            }
            (Some(audience), Some(origin)) => Some(AttentionConfig {
                audience: audience.trim().to_owned(),
                origin: parse_origin(&origin)
                    .map_err(|e| ConfigError::Invalid(ATTENTION_ORIGIN, e.into()))?,
            }),
        };
        let max_secret = parse_size(MAX_SECRET, var(MAX_SECRET), 100, 1, MB)?;
        let max_user = parse_size(MAX_USER, var(MAX_USER), 1024, 1, MB)?;
        if max_user < max_secret {
            let why = format!("must be at least {MAX_SECRET}");
            return Err(ConfigError::Invalid(MAX_USER, why));
        }
        Ok(Self {
            max_secret,
            max_user,
            min_free: parse_size(MIN_FREE, var(MIN_FREE), 20, 0, GB)?,
            listen: parse_listen(var(LISTEN))?,
            public_url,
            oidc,
            ca_file: var(CA_FILE).map(PathBuf::from),
            switchboard_url: var(SWITCHBOARD_URL)
                .map(|u| parse_switchboard_url(&u))
                .transpose()
                .map_err(|e| ConfigError::Invalid(SWITCHBOARD_URL, e.into()))?,
            trusted_proxies: TrustedProxies::parse(&var(TRUSTED_PROXIES).unwrap_or_default())
                .map_err(|e| ConfigError::Invalid(TRUSTED_PROXIES, e))?,
            tailnet_address: var(TAILNET_ADDRESS)
                .map(|v| v.trim().parse().map(canonical))
                .transpose()
                .map_err(|_| {
                    ConfigError::Invalid(TAILNET_ADDRESS, "expected one IP address".into())
                })?,
            dev,
            attention,
            web_dir: var("IRONLEAF_WEB_DIR")
                .unwrap_or_else(|| "/app/web".into())
                .into(),
            master_key_file: var("IRONLEAF_MASTER_KEY_FILE")
                .map(PathBuf::from)
                .unwrap_or_else(|| data_dir.join("master.key")),
            data_dir,
        })
    }

    pub fn db_path(&self) -> PathBuf {
        self.data_dir.join("ironleaf.db")
    }

    pub fn https(&self) -> bool {
        self.public_url.starts_with("https://")
    }
}

/// A whole number of `unit` bytes, at least `min` of them, as bytes.
fn parse_size(
    name: &'static str,
    value: Option<String>,
    default: u64,
    min: u64,
    unit: u64,
) -> Result<u64, ConfigError> {
    /// Far past any disk, and far from overflowing once in bytes.
    const MAX: u64 = 1_000_000;
    let n = match value {
        None => Some(default),
        Some(v) => v.trim().parse().ok(),
    };
    n.filter(|n| (min..=MAX).contains(n))
        .map(|n| n * unit)
        .ok_or_else(|| {
            ConfigError::Invalid(name, format!("expected a whole number from {min} to {MAX}"))
        })
}

/// https, or http on this machine for a test provider.
fn parse_issuer(u: &str) -> Result<String, &'static str> {
    let u = u.trim().trim_end_matches('/');
    let local = ["http://localhost", "http://127.0.0.1"].iter().any(|p| {
        u.strip_prefix(p)
            .is_some_and(|rest| rest.is_empty() || rest.starts_with([':', '/']))
    });
    if !local && u.strip_prefix("https://").is_none_or(str::is_empty) {
        return Err("must start with https://");
    }
    Ok(u.to_owned())
}

/// A base URL, perhaps with a path. http too, for one on the same Docker network.
/// Nothing in it may be secret: every user sees it.
fn parse_switchboard_url(u: &str) -> Result<String, &'static str> {
    let plain = "must be a plain address, such as https://switchboard.example.com";
    let u = u.trim().trim_end_matches('/');
    let rest = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"))
        .ok_or("must start with https:// or http://")?;
    let odd = |c: char| matches!(c, '?' | '#' | '@' | '\\') || c.is_whitespace() || c.is_control();
    if rest.is_empty() || rest.starts_with(['/', ':']) || rest.contains(odd) {
        return Err(plain);
    }
    reqwest::Url::parse(u).map_err(|_| plain)?;
    Ok(u.to_owned())
}

/// A browser origin, written as an `Origin` header writes it, so that the
/// header can be compared byte for byte.
fn parse_origin(u: &str) -> Result<String, &'static str> {
    let plain = "must be only a scheme, host and port, such as https://devops.example.com";
    let u = u.trim().trim_end_matches('/');
    let rest = u
        .strip_prefix("https://")
        .or_else(|| u.strip_prefix("http://"))
        .ok_or("must start with https:// or http://")?;
    let odd =
        |c: char| matches!(c, '/' | '?' | '#' | '@' | '\\') || c.is_whitespace() || c.is_control();
    if rest.is_empty() || rest.starts_with(':') || rest.contains(odd) {
        return Err(plain);
    }
    let url = reqwest::Url::parse(u).map_err(|_| plain)?;
    if url.origin().ascii_serialization() != u {
        return Err("must be written as browsers send it: lowercase, without a default port");
    }
    Ok(u.to_owned())
}

fn read_client_secret(path: &str) -> Result<ClientSecret, ConfigError> {
    let fail = |e: String| ConfigError::File(CLIENT_SECRET_FILE, e);
    let raw = Zeroizing::new(
        std::fs::read_to_string(path.trim()).map_err(|e| fail(format!("{}: {e}", path.trim())))?,
    );
    match raw.trim() {
        "" => Err(fail("it is empty".into())),
        s => Ok(ClientSecret(Zeroizing::new(s.to_owned()))),
    }
}

/// A list of IP networks (`10.0.0.0/8`, `::1`, `fd00::/8`).
#[derive(Debug, Clone, Default)]
pub struct TrustedProxies(Vec<(IpAddr, u8)>);

impl TrustedProxies {
    /// A comma-separated list of IPs and CIDRs; empty means none.
    pub fn parse(s: &str) -> Result<Self, String> {
        let mut out = Vec::new();
        for part in s.split(',').map(str::trim).filter(|p| !p.is_empty()) {
            let (ip, bits) = match part.split_once('/') {
                Some((ip, bits)) => (ip, Some(bits)),
                None => (part, None),
            };
            let ip: IpAddr = ip.parse().map_err(|_| format!("'{part}' is not an IP"))?;
            let max = if ip.is_ipv4() { 32 } else { 128 };
            let bits = match bits {
                Some(b) => b
                    .parse::<u8>()
                    .ok()
                    .filter(|b| *b <= max)
                    .ok_or_else(|| format!("'{part}' has a bad prefix length"))?,
                None => max,
            };
            // Clients are matched as plain IPv4 (`canonical`), so an
            // IPv4-mapped network is stored that way too, with its prefix
            // counted within the IPv4 part. Kept as IPv6, its prefix could
            // exceed 32 bits once canonical, and matching would index past
            // the address.
            let (ip, bits) = match (ip, canonical(ip)) {
                (IpAddr::V6(_), IpAddr::V4(v4)) => {
                    let bits = bits.checked_sub(96).ok_or_else(|| {
                        format!("'{part}': an IPv4-mapped network needs a prefix of 96 or more")
                    })?;
                    (IpAddr::V4(v4), bits)
                }
                _ => (ip, bits),
            };
            out.push((ip, bits));
        }
        Ok(Self(out))
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        let ip = canonical(ip);
        self.0.iter().any(|(net, bits)| match (*net, ip) {
            (IpAddr::V4(n), IpAddr::V4(a)) => prefix_eq(&n.octets(), &a.octets(), *bits),
            (IpAddr::V6(n), IpAddr::V6(a)) => prefix_eq(&n.octets(), &a.octets(), *bits),
            _ => false,
        })
    }
}

/// IPv4-mapped IPv6 addresses (`::ffff:1.2.3.4`) as plain IPv4.
pub fn canonical(ip: IpAddr) -> IpAddr {
    match ip {
        IpAddr::V6(v6) => v6
            .to_ipv4_mapped()
            .map(IpAddr::V4)
            .unwrap_or(IpAddr::V6(v6)),
        v4 => v4,
    }
}

fn prefix_eq(a: &[u8], b: &[u8], bits: u8) -> bool {
    let full = usize::from(bits / 8);
    if a[..full] != b[..full] {
        return false;
    }
    let rest = bits % 8;
    rest == 0 || {
        let mask = 0xffu8 << (8 - rest);
        a[full] & mask == b[full] & mask
    }
}

/// `IRONLEAF_LISTEN` alone, for `healthcheck`, which needs nothing else.
pub fn listen_from_env() -> Result<SocketAddr, ConfigError> {
    parse_listen(std::env::var(LISTEN).ok().filter(|v| !v.trim().is_empty()))
}

fn parse_listen(v: Option<String>) -> Result<SocketAddr, ConfigError> {
    v.as_deref()
        .unwrap_or("0.0.0.0:8080")
        .trim()
        .parse()
        .map_err(|e: std::net::AddrParseError| ConfigError::Invalid(LISTEN, e.to_string()))
}

/// An origin: scheme, host and perhaps a port. https, except on this machine,
/// and a name, because browsers refuse passkeys anywhere else.
fn parse_public_url(u: &str) -> Result<String, &'static str> {
    let u = u.trim().trim_end_matches('/');
    let (https, rest) = match (u.strip_prefix("https://"), u.strip_prefix("http://")) {
        (Some(r), _) => (true, r),
        (_, Some(r)) => (false, r),
        _ => return Err("must start with https://"),
    };
    if rest.contains(['/', '?', '#', '@', '\\'])
        || rest.chars().any(|c| c.is_whitespace() || c.is_control())
    {
        return Err("must be only a scheme, host and port, such as https://ironleaf.example.com");
    }
    let host = match rest.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => host,
        Some(_) => return Err("has a bad port"),
        None => rest,
    };
    if host.is_empty() {
        return Err("has no host");
    }
    if host.starts_with('[') || host.parse::<IpAddr>().is_ok() {
        return Err("must be a name, not an IP address (on this machine, use http://localhost)");
    }
    if !https && host != "localhost" {
        return Err("must be https:// (http:// only works on localhost)");
    }
    Ok(u.to_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// With a provider, unless `vars` says otherwise.
    fn config(vars: &[(&str, &str)]) -> Result<Config, ConfigError> {
        let provider = [(ISSUER, "https://id.example.com/"), (CLIENT_ID, "ironleaf")];
        Config::from_vars(|n| {
            vars.iter()
                .chain(&provider)
                .find(|(k, _)| *k == n)
                .map(|(_, v)| (*v).to_owned())
        })
    }

    #[test]
    fn defaults() {
        let c = config(&[(PUBLIC_URL, "https://ironleaf.example.com/")]).unwrap();
        assert_eq!(c.listen, "0.0.0.0:8080".parse().unwrap());
        assert_eq!(c.public_url, "https://ironleaf.example.com");
        assert_eq!(c.db_path(), PathBuf::from("/data/ironleaf.db"));
        assert_eq!(c.master_key_file, PathBuf::from("/data/master.key"));
        assert_eq!(c.web_dir, PathBuf::from("/app/web"));
        assert_eq!(c.max_secret, 104_857_600);
        assert_eq!(c.max_user, 1_073_741_824);
        assert_eq!(c.min_free, 21_474_836_480);
    }

    #[test]
    fn sizes_are_whole_numbers_that_fit_together() {
        let sizes = [(MAX_SECRET, "5"), (MAX_USER, " 5 "), (MIN_FREE, "0")];
        let c = config(&[&[URL], &sizes[..]].concat()).unwrap();
        assert_eq!((c.max_secret, c.max_user, c.min_free), (5 * MB, 5 * MB, 0));
        for (name, bad) in [
            (MAX_SECRET, "0"),
            (MAX_SECRET, "100MB"),
            (MAX_SECRET, "1025"),
            (MAX_USER, "99"),
            (MAX_USER, "-1"),
            (MIN_FREE, "1.5"),
            (MIN_FREE, "18446744073709551615"),
        ] {
            let e = config(&[URL, (name, bad)]).unwrap_err();
            assert!(matches!(e, ConfigError::Invalid(..)), "{name}={bad}: {e}");
        }
    }

    #[test]
    fn public_url_is_required() {
        let missing = ConfigError::Missing(PUBLIC_URL);
        assert_eq!(config(&[]).unwrap_err(), missing);
        assert_eq!(config(&[(PUBLIC_URL, "  ")]).unwrap_err(), missing);
    }

    #[test]
    fn public_url_is_an_https_origin() {
        for ok in [
            "https://a.example",
            "https://a.example:8443",
            "http://localhost:5173",
        ] {
            assert_eq!(parse_public_url(ok).as_deref(), Ok(ok));
        }
        for bad in [
            "a.example",
            "ftp://a.example",
            "http://a.example",
            "http://localhost.evil.example",
            "https://",
            "https://:443",
            "https://a.example/path",
            "https://a.example?x",
            "https://user@a.example",
            "https://a.example:99999",
            "https://a b",
            "http://127.0.0.1:8080",
            "https://192.168.1.4",
            "https://[::1]:8443",
        ] {
            assert!(parse_public_url(bad).is_err(), "{bad}");
        }
    }

    #[test]
    fn bad_listen_address_is_refused() {
        let e = config(&[(PUBLIC_URL, "https://a.example"), (LISTEN, "8080")]).unwrap_err();
        assert!(matches!(e, ConfigError::Invalid(LISTEN, _)), "{e}");
    }

    const URL: (&str, &str) = (PUBLIC_URL, "https://a.example");
    const LOCAL: (&str, &str) = (PUBLIC_URL, "http://localhost:5173");

    #[test]
    fn a_provider_is_required_outside_dev_mode() {
        let c = config(&[URL]).unwrap();
        assert_eq!(c.oidc.unwrap().issuer, "https://id.example.com");
        assert!(!c.dev);
        for name in [ISSUER, CLIENT_ID] {
            let e = config(&[URL, (name, "")]).unwrap_err();
            assert_eq!(e, ConfigError::Missing(name));
        }
        let c = config(&[LOCAL, (DEV, "1"), (ISSUER, ""), (CLIENT_ID, "")]).unwrap();
        assert!(c.dev && c.oidc.is_none());
        for bad in ["http://id.example.com", "id.example.com", "https://"] {
            assert!(config(&[URL, (ISSUER, bad)]).is_err(), "{bad}");
        }
        assert!(parse_issuer("http://localhost.evil.example").is_err());
        assert!(parse_issuer("http://127.0.0.1:9000/realm").is_ok());
    }

    #[test]
    fn dev_mode_only_works_on_localhost() {
        assert!(config(&[LOCAL, (DEV, "1")]).unwrap().dev);
        assert!(!config(&[LOCAL, (DEV, "0")]).unwrap().dev);
        for bad in [[URL, (DEV, "1")], [LOCAL, (DEV, "yes")]] {
            let e = config(&bad).unwrap_err();
            assert!(matches!(e, ConfigError::Invalid(DEV, _)), "{e}");
        }
    }

    #[test]
    fn the_client_secret_is_read_from_its_file_and_never_printed() {
        let dir = tempfile::tempdir().unwrap();
        let path = dir.path().join("s");
        let vars = [URL, (CLIENT_SECRET_FILE, path.to_str().unwrap())];
        assert!(matches!(config(&vars), Err(ConfigError::File(..))));
        std::fs::write(&path, "\n").unwrap();
        assert!(matches!(config(&vars), Err(ConfigError::File(..))));
        std::fs::write(&path, "hush\n").unwrap();
        let c = config(&vars).unwrap();
        assert!(!format!("{c:?}").contains("hush"));
        let secret = c.oidc.unwrap().client_secret.unwrap();
        assert_eq!(secret.expose(), "hush");
    }

    #[test]
    fn switchboard_is_a_plain_address() {
        let url = |v| config(&[URL, (SWITCHBOARD_URL, v)]).map(|c| c.switchboard_url);
        assert_eq!(url(""), Ok(None));
        for (ok, want) in [
            (
                " https://notify.example.lan/ ",
                "https://notify.example.lan",
            ),
            ("http://switchboard:8080", "http://switchboard:8080"),
            ("http://host/prefix/", "http://host/prefix"),
        ] {
            assert_eq!(url(ok), Ok(Some(want.to_owned())));
        }
        for bad in [
            "switchboard:8080",
            "ftp://host",
            "http://",
            "http:///path",
            "http://:80",
            "http://user:pw@host",
            "http://host?x=1",
            "http://host#x",
            "http://ho st",
            "http://host:port",
        ] {
            let e = url(bad).unwrap_err();
            assert!(
                matches!(e, ConfigError::Invalid(SWITCHBOARD_URL, _)),
                "{bad}"
            );
        }
    }

    /// Switchboard needs it too, and dev mode may have no provider.
    #[test]
    fn the_ca_does_not_need_a_provider() {
        let vars = [
            LOCAL,
            (DEV, "1"),
            (ISSUER, ""),
            (CLIENT_ID, ""),
            (CA_FILE, "/ca.pem"),
        ];
        let c = config(&vars).unwrap();
        assert!(c.oidc.is_none());
        assert_eq!(c.ca_file, Some(PathBuf::from("/ca.pem")));
    }

    #[test]
    fn attention_needs_both_settings_and_a_provider() {
        const AUD: (&str, &str) = (ATTENTION_AUDIENCE, " https://devops.example/attention ");
        const ORIGIN: (&str, &str) = (ATTENTION_ORIGIN, "https://devops.example/");
        assert_eq!(config(&[URL]).unwrap().attention, None);
        assert_eq!(
            config(&[URL, AUD, ORIGIN]).unwrap().attention,
            Some(AttentionConfig {
                audience: "https://devops.example/attention".into(),
                origin: "https://devops.example".into(),
            })
        );
        assert_eq!(
            config(&[URL, AUD]).unwrap_err(),
            ConfigError::Needs(ATTENTION_AUDIENCE, ATTENTION_ORIGIN)
        );
        assert_eq!(
            config(&[URL, ORIGIN]).unwrap_err(),
            ConfigError::Needs(ATTENTION_ORIGIN, ATTENTION_AUDIENCE)
        );
        let e = config(&[
            LOCAL,
            (DEV, "1"),
            (ISSUER, ""),
            (CLIENT_ID, ""),
            AUD,
            ORIGIN,
        ]);
        assert_eq!(
            e.unwrap_err(),
            ConfigError::Needs(ATTENTION_AUDIENCE, ISSUER)
        );
        assert_eq!(
            ConfigError::Needs(ATTENTION_AUDIENCE, ATTENTION_ORIGIN).to_string(),
            "IRONLEAF_ATTENTION_AUDIENCE needs IRONLEAF_ATTENTION_ORIGIN as well"
        );
        for ok in ["http://localhost:8000", "https://a.example:8443"] {
            assert_eq!(parse_origin(ok).as_deref(), Ok(ok));
        }
        for bad in [
            "devops.example",
            "ftp://devops.example",
            "https://",
            "https://devops.example/path",
            "https://devops.example?x",
            "https://u@devops.example",
            "https://Devops.example",
            "https://devops.example:443",
            "https://devops example",
            "*",
        ] {
            let e = config(&[URL, AUD, (ATTENTION_ORIGIN, bad)]).unwrap_err();
            assert!(
                matches!(e, ConfigError::Invalid(ATTENTION_ORIGIN, _)),
                "{bad}"
            );
        }
    }

    #[test]
    fn the_tailnet_is_one_address() {
        let tailnet = |v| config(&[URL, (TAILNET_ADDRESS, v)]).map(|c| c.tailnet_address);
        assert_eq!(tailnet(""), Ok(None));
        let v4: IpAddr = "172.20.0.1".parse().unwrap();
        // Visitors are told apart by their plain IPv4 address, so it is one here.
        for same in [" 172.20.0.1 ", "::ffff:172.20.0.1"] {
            assert_eq!(tailnet(same), Ok(Some(v4)));
        }
        for bad in ["100.64.0.0/10", "tailnet", "172.20.0.1, 172.20.0.2"] {
            let e = tailnet(bad).unwrap_err();
            assert!(matches!(e, ConfigError::Invalid(TAILNET_ADDRESS, _)), "{e}");
        }
    }

    #[test]
    fn trusted_proxy_lists_parse() {
        let ip = |s: &str| -> IpAddr { s.parse().unwrap() };
        let p = TrustedProxies::parse(" 172.16.0.0/12 ,fd00::/8,127.0.0.1 ").unwrap();
        assert!(p.contains(ip("172.31.255.1")));
        assert!(!p.contains(ip("172.32.0.1")));
        assert!(p.contains(ip("fd12::1")));
        assert!(!p.contains(ip("fe80::1")));
        assert!(p.contains(ip("127.0.0.1")));
        assert!(p.contains(ip("::ffff:127.0.0.1")));
        assert!(!p.contains(ip("127.0.0.2")));
        assert!(!TrustedProxies::parse("").unwrap().contains(ip("127.0.0.1")));
        assert!(TrustedProxies::parse("10.0.0.0/33").is_err());
        // IPv4-mapped networks match as IPv4, with the prefix counted
        // within the IPv4 part.
        let mapped = TrustedProxies::parse("::ffff:10.0.0.0/104, ::ffff:192.168.1.5").unwrap();
        assert!(mapped.contains(ip("10.9.8.7")));
        assert!(mapped.contains(ip("::ffff:10.9.8.7")));
        assert!(!mapped.contains(ip("11.0.0.1")));
        assert!(mapped.contains(ip("192.168.1.5")));
        assert!(!mapped.contains(ip("192.168.1.6")));
        assert!(TrustedProxies::parse("::ffff:10.0.0.0/64").is_err());
        assert!(TrustedProxies::parse("example.com").is_err());
        assert!(
            TrustedProxies::parse("0.0.0.0/0")
                .unwrap()
                .contains(ip("8.8.8.8"))
        );
    }
}
