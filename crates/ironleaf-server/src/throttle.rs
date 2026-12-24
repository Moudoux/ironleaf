//! Limits on requests and on guesses, from Ferrofluid.
//!
//! Requests that need no session (signing in, links) go through a token bucket per client address, in
//! memory with a hard cap on entries.
//!
//! The client is the TCP peer, unless that peer is a trusted reverse proxy
//! (`IRONLEAF_TRUSTED_PROXIES`); then it is the right-most `X-Forwarded-For`
//! entry that isn't a trusted proxy, since everything to its left was written by
//! the client and could be forged.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr, SocketAddr};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use axum::Json;
use axum::extract::{ConnectInfo, Request, State};
use axum::http::{Extensions, HeaderMap, HeaderValue, StatusCode, header};
use axum::middleware::Next;
use axum::response::{IntoResponse, Response};
use serde_json::json;

use crate::AppState;
use crate::config::{TrustedProxies, canonical};
use crate::error::{AppError, AppResult};

/// `/auth/login` and `/auth/callback`, of which a sign-in uses one each: a
/// burst of 60, then one a second. Generous, as every device on the tailnet
/// reaches the Pi from one address.
pub const SIGN_IN_LIMIT: Limit = Limit {
    burst: 60,
    per_minute: 60,
};
/// Opening and revealing links: a burst of 120, then two a second. Generous for
/// the same reason. Guessing a 32-byte token is hopeless anyway, and passwords
/// have [`Attempts`]; this only bounds the load.
pub const LINK_LIMIT: Limit = Limit {
    burst: 120,
    per_minute: 120,
};
/// Clients tracked per limiter, at most.
pub const MAX_CLIENTS: usize = 4096;

#[derive(Clone, Copy, Debug)]
pub struct Limit {
    pub burst: u32,
    pub per_minute: u32,
}

/// A token bucket per client, bounded in memory.
pub struct RateLimiter {
    limit: Limit,
    max_clients: usize,
    /// Client → (tokens left, when last refilled).
    buckets: Mutex<HashMap<IpAddr, (f64, Instant)>>,
}

impl RateLimiter {
    pub fn new(limit: Limit, max_clients: usize) -> Self {
        Self {
            limit,
            max_clients,
            buckets: Mutex::new(HashMap::new()),
        }
    }

    fn rate(&self) -> f64 {
        f64::from(self.limit.per_minute) / 60.0
    }

    fn refilled(&self, (tokens, at): (f64, Instant), now: Instant) -> f64 {
        let elapsed = now.saturating_duration_since(at).as_secs_f64();
        (tokens + elapsed * self.rate()).min(f64::from(self.limit.burst))
    }

    fn wait_for_token(&self, tokens: f64) -> Duration {
        Duration::from_secs_f64(((1.0 - tokens) / self.rate()).max(0.0))
    }

    /// Use one of `client`'s requests; `Err` with the time until the next
    /// one when there is none left.
    pub fn hit(&self, client: IpAddr, now: Instant) -> Result<(), Duration> {
        let key = bucket_key(client);
        let mut map = self.buckets.lock().unwrap();
        if !map.contains_key(&key) && map.len() >= self.max_clients {
            // Full buckets carry no information: forget them first.
            let burst = f64::from(self.limit.burst);
            map.retain(|_, b| self.refilled(*b, now) < burst);
            if map.len() >= self.max_clients {
                // Still full (a flood from many addresses): stay bounded
                // and let this one through untracked.
                return Ok(());
            }
        }
        let b = map.entry(key).or_insert((f64::from(self.limit.burst), now));
        let tokens = self.refilled(*b, now);
        if tokens >= 1.0 {
            *b = (tokens - 1.0, now);
            Ok(())
        } else {
            *b = (tokens, now);
            Err(self.wait_for_token(tokens))
        }
    }

    /// Drop buckets that have refilled completely.
    pub fn sweep(&self, now: Instant) {
        let burst = f64::from(self.limit.burst);
        self.buckets
            .lock()
            .unwrap()
            .retain(|_, b| self.refilled(*b, now) < burst);
    }

    #[cfg(test)]
    pub fn len(&self) -> usize {
        self.buckets.lock().unwrap().len()
    }
}

/// One bucket per IPv4 address, and per /64 for IPv6 (one host usually
/// has a whole /64 to rotate through).
fn bucket_key(ip: IpAddr) -> IpAddr {
    match canonical(ip) {
        IpAddr::V6(v6) => {
            let s = v6.segments();
            IpAddr::V6(Ipv6Addr::new(s[0], s[1], s[2], s[3], 0, 0, 0, 0))
        }
        v4 => v4,
    }
}

/// One `X-Forwarded-For` entry: a bare IP, or one with a port.
fn parse_hop(s: &str) -> Option<IpAddr> {
    let s = s.trim();
    s.parse::<IpAddr>()
        .ok()
        .or_else(|| s.parse::<SocketAddr>().ok().map(|a| a.ip()))
        .map(canonical)
}

/// The client's IP: the TCP peer, or behind trusted proxies the right-most
/// `X-Forwarded-For` entry that isn't one of them. An unreadable entry
/// stops the walk at the last trusted hop. `None` only without a peer
/// (tests that don't serve over TCP).
pub fn client_ip(
    peer: Option<IpAddr>,
    headers: &HeaderMap,
    trusted: &TrustedProxies,
) -> Option<IpAddr> {
    let peer = canonical(peer?);
    if !trusted.contains(peer) {
        return Some(peer);
    }
    let hops: Vec<&str> = headers
        .get_all("x-forwarded-for")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .collect();
    let mut client = peer;
    for hop in hops.iter().rev() {
        match parse_hop(hop) {
            Some(ip) if trusted.contains(ip) => client = ip,
            Some(ip) => return Some(ip),
            None => break,
        }
    }
    Some(client)
}

/// [`client_ip`] of a request.
pub fn address(st: &AppState, extensions: &Extensions, headers: &HeaderMap) -> Option<IpAddr> {
    let peer = extensions.get::<ConnectInfo<SocketAddr>>();
    client_ip(peer.map(|c| c.0.ip()), headers, &st.cfg.trusted_proxies)
}

fn too_many(wait: Duration) -> Response {
    let secs = wait.as_secs_f64().ceil().max(1.0) as u64;
    let error = "Too many requests. Wait a moment and try again.";
    (
        StatusCode::TOO_MANY_REQUESTS,
        [(header::RETRY_AFTER, HeaderValue::from(secs))],
        Json(json!({ "error": error })),
    )
        .into_response()
}

/// Middleware for the routes that take part in signing in.
pub async fn sign_in(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let ip = address(&st, req.extensions(), req.headers());
    limited(&st.sign_ins, ip, req, next)
        .await
        .unwrap_or_else(|wait| {
            tracing::warn!(?ip, "throttled a sign-in");
            too_many(wait)
        })
}

/// Middleware for the routes that take a link.
pub async fn links(State(st): State<AppState>, req: Request, next: Next) -> Response {
    let ip = address(&st, req.extensions(), req.headers());
    limited(&st.link_requests, ip, req, next)
        .await
        .unwrap_or_else(|wait| {
            // Not whose: only a secret's owner learns who tried its link.
            tracing::warn!("throttled a link");
            too_many(wait)
        })
}

async fn limited(
    limiter: &RateLimiter,
    ip: Option<IpAddr>,
    req: Request,
    next: Next,
) -> Result<Response, Duration> {
    // Without a TCP peer (in-process tests) everyone shares one bucket.
    let ip = ip.unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    limiter.hit(ip, Instant::now())?;
    Ok(next.run(req).await)
}

/// Wrong guesses allowed before they are spaced out.
pub const FREE_ATTEMPTS: u32 = 5;
const ATTEMPT_SPACING: Duration = Duration::from_secs(30);

/// Counts guesses at a secret value, per vault or per shared secret, since the
/// last right one: (count, time of the last).
#[derive(Default)]
pub struct Attempts(Mutex<HashMap<i64, (u32, Instant)>>);

impl Attempts {
    /// Start an attempt: refuse it while attempts are spaced out, or count it as
    /// a failure until [`Self::clear`] says it worked. Checking and counting
    /// under one lock means requests sent at once can't all pass the check
    /// before the first one fails (Argon2 is slow, and runs one at a time, so
    /// they would otherwise queue up unthrottled).
    pub fn begin(&self, id: i64) -> AppResult<()> {
        let mut map = self.0.lock().unwrap();
        let e = map.entry(id).or_insert((0, Instant::now()));
        if e.0 >= FREE_ATTEMPTS && e.1.elapsed() < ATTEMPT_SPACING {
            let left = ATTEMPT_SPACING
                .saturating_sub(e.1.elapsed())
                .as_secs()
                .max(1);
            let s = if left == 1 { "" } else { "s" };
            return Err(AppError::TooManyRequests(format!(
                "Too many wrong attempts. Wait {left} second{s} and try again."
            )));
        }
        e.0 += 1;
        e.1 = Instant::now();
        Ok(())
    }

    pub fn clear(&self, id: i64) {
        self.0.lock().unwrap().remove(&id);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().unwrap()
    }

    fn xff(values: &[&str]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for v in values {
            h.append("x-forwarded-for", HeaderValue::from_str(v).unwrap());
        }
        h
    }

    #[test]
    fn client_ip_trusts_only_configured_proxies() {
        let none = TrustedProxies::default();
        let proxies = TrustedProxies::parse("10.0.0.0/8, ::1, 192.168.1.5").unwrap();

        // No proxies trusted: the peer, whatever the header says.
        let h = xff(&["203.0.113.9"]);
        assert_eq!(
            client_ip(Some(ip("10.0.0.2")), &h, &none),
            Some(ip("10.0.0.2"))
        );
        // An untrusted peer can't forge its address.
        assert_eq!(
            client_ip(Some(ip("198.51.100.7")), &h, &proxies),
            Some(ip("198.51.100.7"))
        );
        // A trusted peer: the right-most untrusted entry. The left part was
        // written by the client.
        let h = xff(&["1.1.1.1, 203.0.113.9", "10.1.2.3"]);
        assert_eq!(
            client_ip(Some(ip("10.0.0.2")), &h, &proxies),
            Some(ip("203.0.113.9"))
        );
        // IPv4-mapped peers and ports.
        let h = xff(&["203.0.113.9:4711"]);
        assert_eq!(
            client_ip(Some(ip("::ffff:192.168.1.5")), &h, &proxies),
            Some(ip("203.0.113.9"))
        );
        let h = xff(&["[2001:db8::1]:443"]);
        assert_eq!(
            client_ip(Some(ip("::1")), &h, &proxies),
            Some(ip("2001:db8::1"))
        );
        // No header, or only trusted hops: the left-most trusted hop.
        assert_eq!(
            client_ip(Some(ip("10.0.0.2")), &HeaderMap::new(), &proxies),
            Some(ip("10.0.0.2"))
        );
        let h = xff(&["10.9.9.9, 10.1.1.1"]);
        assert_eq!(
            client_ip(Some(ip("10.0.0.2")), &h, &proxies),
            Some(ip("10.9.9.9"))
        );
        // Garbage stops the walk at the last trusted hop.
        let h = xff(&["203.0.113.9, nonsense, 10.1.1.1"]);
        assert_eq!(
            client_ip(Some(ip("10.0.0.2")), &h, &proxies),
            Some(ip("10.1.1.1"))
        );
        // No TCP peer (in-process tests).
        assert_eq!(client_ip(None, &h, &proxies), None);
    }

    #[test]
    fn token_buckets_limit_and_refill() {
        let l = RateLimiter::new(
            Limit {
                burst: 3,
                per_minute: 6,
            },
            100,
        );
        let t0 = Instant::now();
        let a = ip("192.0.2.1");
        for _ in 0..3 {
            assert!(l.hit(a, t0).is_ok());
        }
        let wait = l.hit(a, t0).unwrap_err();
        assert!(wait <= Duration::from_secs(10) && wait > Duration::from_secs(9));
        // Other clients aren't affected; IPv6 counts per /64.
        assert!(l.hit(ip("192.0.2.2"), t0).is_ok());
        let v6 = ip("2001:db8:1:2::1");
        for _ in 0..3 {
            assert!(l.hit(v6, t0).is_ok());
        }
        assert!(l.hit(ip("2001:db8:1:2::ffff"), t0).is_err());
        assert!(l.hit(ip("2001:db8:1:3::1"), t0).is_ok());
        // One token every 10 s.
        assert!(l.hit(a, t0 + Duration::from_secs(10)).is_ok());
        assert!(l.hit(a, t0 + Duration::from_secs(11)).is_err());
        // Sweeping forgets clients whose bucket is full again.
        l.sweep(t0 + Duration::from_secs(3600));
        assert_eq!(l.len(), 0);
    }

    #[test]
    fn token_buckets_stay_bounded() {
        let l = RateLimiter::new(
            Limit {
                burst: 1,
                per_minute: 1,
            },
            4,
        );
        let t0 = Instant::now();
        for i in 0..10u8 {
            let _ = l.hit(IpAddr::V4(Ipv4Addr::new(192, 0, 2, i)), t0);
        }
        assert!(l.len() <= 4);
        // Once old buckets refill, new clients are tracked again.
        let later = t0 + Duration::from_secs(120);
        assert!(l.hit(ip("198.51.100.1"), later).is_ok());
        assert!(l.hit(ip("198.51.100.1"), later).is_err());
        assert!(l.len() <= 4);
    }
}
