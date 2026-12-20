//! Browser authentication: users and roles, password logins (argon2, rate limited), in-memory sessions behind an
//! `HttpOnly`, `SameSite=Strict` cookie, the CSRF token every state-changing request must echo, and the `Host` and
//! `Origin` checks against DNS rebinding and cross-site requests.

use std::collections::{BTreeMap, VecDeque};
use std::net::IpAddr;
use std::sync::{Arc, Mutex, OnceLock};
use std::time::Duration;

use axum::http::{HeaderMap, Method, header};
use serde::{Deserialize, Serialize};
use subtle::ConstantTimeEq;
use tokio::time::Instant;

use crate::config::SESSION_MAX;

/// The session cookie.
pub const COOKIE: &str = "ircu3_admin";
/// The header carrying the session's CSRF token on every state-changing request.
pub const CSRF_HEADER: &str = "x-csrf-token";
/// Failed logins from one address within [`LOGIN_WINDOW`] before further attempts get `429`.
pub const LOGIN_FAILURES: usize = 5;
pub const LOGIN_WINDOW: Duration = Duration::from_secs(60);
/// Sessions kept at most; the least recently used goes first.
pub const MAX_SESSIONS: usize = 1_000;
/// argon2 verifications run at once (each holds its memory cost, 19 MiB by default).
pub const VERIFY_CONCURRENCY: usize = 4;

/// What a user may do. A viewer may look at everything; only an admin may change the network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    Admin,
    Viewer,
}

/// An `admin.toml` `[[user]]`.
#[derive(Debug, Clone)]
pub struct User {
    pub name: String,
    /// argon2id PHC string.
    pub password_hash: String,
    pub role: Role,
}

/// A logged-in browser.
#[derive(Debug, Clone)]
pub struct Session {
    pub user: String,
    pub role: Role,
    /// The token the browser must send as [`CSRF_HEADER`].
    pub csrf: String,
    created: Instant,
    last_seen: Instant,
}

impl Session {
    /// A session kept nowhere (the open mode's implicit one) with CSRF token `csrf`.
    pub fn detached(user: &str, role: Role, csrf: &str) -> Session {
        let now = Instant::now();
        Session {
            user: user.to_string(),
            role,
            csrf: csrf.to_string(),
            created: now,
            last_seen: now,
        }
    }
}

/// 32 random bytes as hex.
pub fn random_token() -> String {
    let mut bytes = [0u8; 32];
    getrandom::fill(&mut bytes).expect("OS random number generator");
    hex::encode(bytes)
}

/// The sessions, by cookie value.
#[derive(Debug)]
pub struct Sessions {
    inner: Mutex<BTreeMap<String, Session>>,
    idle: Duration,
}

impl Sessions {
    pub fn new(idle: Duration) -> Sessions {
        Sessions {
            inner: Mutex::new(BTreeMap::new()),
            idle: idle.min(SESSION_MAX),
        }
    }

    fn map(&self) -> std::sync::MutexGuard<'_, BTreeMap<String, Session>> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// A new session for `user`; its cookie value and the session.
    pub fn create(&self, user: &str, role: Role) -> (String, Session) {
        let now = Instant::now();
        let session = Session {
            user: user.to_string(),
            role,
            csrf: random_token(),
            created: now,
            last_seen: now,
        };
        let token = random_token();
        let mut map = self.map();
        self.expire(&mut map, now);
        while map.len() >= MAX_SESSIONS {
            let oldest = map
                .iter()
                .min_by_key(|(_, s)| s.last_seen)
                .map(|(t, _)| t.clone());
            match oldest {
                Some(t) => map.remove(&t),
                None => break,
            };
        }
        map.insert(token.clone(), session.clone());
        (token, session)
    }

    /// The live session of cookie value `token`, marked as used now.
    pub fn get(&self, token: &str) -> Option<Session> {
        let now = Instant::now();
        let mut map = self.map();
        self.expire(&mut map, now);
        let s = map.get_mut(token)?;
        s.last_seen = now;
        Some(s.clone())
    }

    pub fn remove(&self, token: &str) {
        self.map().remove(token);
    }

    /// Sessions held (expired ones included until the next create or lookup).
    pub fn len(&self) -> usize {
        self.map().len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn expire(&self, map: &mut BTreeMap<String, Session>, now: Instant) {
        map.retain(|_, s| {
            now.duration_since(s.last_seen) < self.idle
                && now.duration_since(s.created) < SESSION_MAX
        });
    }
}

/// Failed logins per client address, for [`LOGIN_FAILURES`] per [`LOGIN_WINDOW`].
#[derive(Debug, Default)]
pub struct LoginLimiter {
    failures: Mutex<BTreeMap<IpAddr, VecDeque<Instant>>>,
}

impl LoginLimiter {
    fn map(&self) -> std::sync::MutexGuard<'_, BTreeMap<IpAddr, VecDeque<Instant>>> {
        self.failures.lock().unwrap_or_else(|e| e.into_inner())
    }

    /// Whether `addr` may try now (fewer than [`LOGIN_FAILURES`] failures in the window).
    pub fn allowed(&self, addr: IpAddr) -> bool {
        let now = Instant::now();
        let mut map = self.map();
        map.retain(|_, q| {
            while q
                .front()
                .is_some_and(|t| now.duration_since(*t) >= LOGIN_WINDOW)
            {
                q.pop_front();
            }
            !q.is_empty()
        });
        map.get(&addr).is_none_or(|q| q.len() < LOGIN_FAILURES)
    }

    pub fn failed(&self, addr: IpAddr) {
        self.map()
            .entry(addr)
            .or_default()
            .push_back(Instant::now());
    }
}

/// Checks `password` for `name` against `users` on a blocking thread, at most [`VERIFY_CONCURRENCY`] at once. An
/// unknown name is checked against a fixed hash all the same, so the answer takes as long either way.
pub async fn verify(users: &[User], name: &str, password: &str) -> Option<Role> {
    static SLOTS: OnceLock<Arc<tokio::sync::Semaphore>> = OnceLock::new();
    let slots = SLOTS.get_or_init(|| Arc::new(tokio::sync::Semaphore::new(VERIFY_CONCURRENCY)));
    let _permit = slots.clone().acquire_owned().await.ok()?;
    let user = users.iter().find(|u| u.name == name);
    let (hash, role) = match user {
        Some(u) => (u.password_hash.clone(), Some(u.role)),
        None => (decoy_hash(users), None),
    };
    let password = password.to_string();
    let ok =
        tokio::task::spawn_blocking(move || ircu3_host::auth::verify_password(&password, &hash))
            .await
            .unwrap_or(false);
    if ok { role } else { None }
}

/// A hash with the first user's parameters (or the defaults) that no password matches.
fn decoy_hash(users: &[User]) -> String {
    static DECOY: OnceLock<String> = OnceLock::new();
    match users.first() {
        // The same parameters cost the same time; a random salt and hash nobody knows the password of.
        Some(u) => {
            let params = u.password_hash.rsplitn(3, '$').nth(2).unwrap_or_default();
            format!("{params}$c2FsdHNhbHRzYWx0$AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA")
        }
        None => DECOY
            .get_or_init(|| ircu3_host::auth::hash_password(&random_token()).unwrap_or_default())
            .clone(),
    }
}

/// The value of cookie `name` in `headers`.
pub fn cookie<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a str> {
    headers
        .get_all(header::COOKIE)
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(';'))
        .filter_map(|kv| kv.trim().split_once('='))
        .find(|(k, _)| *k == name)
        .map(|(_, v)| v.trim())
}

/// `Set-Cookie` for session `token` (an empty `token` deletes the cookie).
pub fn set_cookie(token: &str, secure: bool) -> String {
    let secure = if secure { "; Secure" } else { "" };
    let expiry = if token.is_empty() { "; Max-Age=0" } else { "" };
    format!("{COOKIE}={token}; Path=/; HttpOnly; SameSite=Strict{secure}{expiry}")
}

/// Whether `presented` is `expected`, in constant time.
pub fn tokens_match(presented: &str, expected: &str) -> bool {
    presented.len() == expected.len() && bool::from(presented.as_bytes().ct_eq(expected.as_bytes()))
}

/// Why a request is refused before it reaches a handler, if it is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Refusal {
    /// `Host` is not an IP literal, `localhost` or a configured public name (DNS rebinding): 403.
    Host,
    /// A cross-site request (`Origin` not this page's, or `Sec-Fetch-Site: cross-site`): 403.
    Origin,
    /// A state-changing request without `Content-Type: application/json`: 415.
    ContentType,
}

impl Refusal {
    pub fn message(self) -> &'static str {
        match self {
            Refusal::Host => "Host must be an IP address, localhost or a configured public_name",
            Refusal::Origin => "cross-origin requests are not served",
            Refusal::ContentType => {
                "requests that change something need Content-Type: application/json"
            }
        }
    }
}

/// The checks every request passes: `Host`; for anything but `GET`/`HEAD`, a same-origin `Origin` (when present),
/// no `Sec-Fetch-Site: cross-site`, and `Content-Type: application/json`.
pub fn check_request(
    method: &Method,
    headers: &HeaderMap,
    public_names: &[String],
    tls: bool,
) -> Result<(), Refusal> {
    let host = headers.get(header::HOST).and_then(|v| v.to_str().ok());
    let Some(host) = host.filter(|h| allowed_host(h, public_names)) else {
        return Err(Refusal::Host);
    };
    if method == Method::GET || method == Method::HEAD {
        return Ok(());
    }
    if let Some(origin) = headers.get(header::ORIGIN) {
        let scheme = if tls { "https" } else { "http" };
        let same = origin
            .to_str()
            .is_ok_and(|o| o.eq_ignore_ascii_case(&format!("{scheme}://{host}")));
        if !same {
            return Err(Refusal::Origin);
        }
    }
    let cross_site = headers
        .get("sec-fetch-site")
        .and_then(|v| v.to_str().ok())
        .is_some_and(|v| v.eq_ignore_ascii_case("cross-site"));
    if cross_site {
        return Err(Refusal::Origin);
    }
    let json = headers
        .get(header::CONTENT_TYPE)
        .and_then(|v| v.to_str().ok())
        .and_then(|v| v.split(';').next())
        .is_some_and(|m| m.trim().eq_ignore_ascii_case("application/json"));
    if !json {
        return Err(Refusal::ContentType);
    }
    Ok(())
}

/// Whether `host` (a `Host` header: host, optional `:port`) names an IP literal, `localhost` or one of
/// `public_names` (lowercase).
pub fn allowed_host(host: &str, public_names: &[String]) -> bool {
    let port_ok = |p: &str| !p.is_empty() && p.bytes().all(|b| b.is_ascii_digit());
    if let Some(rest) = host.strip_prefix('[') {
        let Some((v6, after)) = rest.split_once(']') else {
            return false;
        };
        return v6.parse::<std::net::Ipv6Addr>().is_ok()
            && (after.is_empty() || after.strip_prefix(':').is_some_and(port_ok));
    }
    let name = match host.rsplit_once(':') {
        Some((name, port)) if port_ok(port) => name,
        Some(_) => return false,
        None => host,
    };
    name.parse::<std::net::Ipv4Addr>().is_ok()
        || name.eq_ignore_ascii_case("localhost")
        || public_names.iter().any(|p| name.eq_ignore_ascii_case(p))
}

#[cfg(test)]
pub(crate) mod tests {
    use axum::http::HeaderValue;

    use super::*;

    /// A cheap argon2id hash of `password` (m=8 KiB, t=1).
    pub(crate) fn cheap_hash(password: &str) -> String {
        let params = argon2::Params::new(8, 1, 1, None).expect("params");
        ircu3_host::auth::hash_with(password, b"ircu3-admin-salt", params).expect("hash")
    }

    pub(crate) fn users() -> Vec<User> {
        vec![
            User {
                name: "alice".into(),
                password_hash: cheap_hash("alice-pw"),
                role: Role::Admin,
            },
            User {
                name: "victor".into(),
                password_hash: cheap_hash("victor-pw"),
                role: Role::Viewer,
            },
        ]
    }

    #[tokio::test]
    async fn passwords_are_checked() {
        let users = users();
        assert_eq!(verify(&users, "alice", "alice-pw").await, Some(Role::Admin));
        assert_eq!(
            verify(&users, "victor", "victor-pw").await,
            Some(Role::Viewer)
        );
        assert_eq!(verify(&users, "alice", "victor-pw").await, None);
        assert_eq!(verify(&users, "alice", "").await, None);
        assert_eq!(verify(&users, "mallory", "alice-pw").await, None);
        assert_eq!(verify(&[], "alice", "alice-pw").await, None);
    }

    #[test]
    fn the_decoy_has_the_first_users_parameters() {
        let users = users();
        let decoy = decoy_hash(&users);
        assert!(decoy.starts_with("$argon2id$v=19$m=8,t=1,p=1$"), "{decoy}");
        assert!(ircu3_host::auth::check_phc(&decoy).is_ok(), "{decoy}");
    }

    #[tokio::test(start_paused = true)]
    async fn sessions_expire_when_idle_and_at_the_absolute_limit() {
        let sessions = Sessions::new(Duration::from_secs(60));
        let (token, s) = sessions.create("alice", Role::Admin);
        assert_eq!(token.len(), 64);
        assert_eq!(s.csrf.len(), 64);
        assert_ne!(token, s.csrf);
        tokio::time::advance(Duration::from_secs(59)).await;
        let got = sessions.get(&token).expect("still live");
        assert_eq!((got.user.as_str(), got.role), ("alice", Role::Admin));
        assert_eq!(got.csrf, s.csrf);
        // Used just now: another 59 s are fine, 60 s idle is not.
        tokio::time::advance(Duration::from_secs(59)).await;
        assert!(sessions.get(&token).is_some());
        tokio::time::advance(Duration::from_secs(60)).await;
        assert!(sessions.get(&token).is_none());
        assert!(sessions.get("nonsense").is_none());

        // Kept busy, a session still ends after SESSION_MAX.
        let busy = Sessions::new(SESSION_MAX);
        let (token, _) = busy.create("alice", Role::Admin);
        let step = Duration::from_secs(1800);
        let mut elapsed = Duration::ZERO;
        while elapsed + step < SESSION_MAX {
            tokio::time::advance(step).await;
            elapsed += step;
            assert!(busy.get(&token).is_some(), "after {elapsed:?}");
        }
        tokio::time::advance(step).await;
        assert!(busy.get(&token).is_none());
    }

    #[tokio::test]
    async fn logout_removes_the_session_and_the_count_is_capped() {
        let sessions = Sessions::new(Duration::from_secs(60));
        let (token, _) = sessions.create("alice", Role::Admin);
        sessions.remove(&token);
        assert!(sessions.get(&token).is_none());
        for _ in 0..MAX_SESSIONS + 5 {
            sessions.create("alice", Role::Admin);
        }
        assert_eq!(sessions.len(), MAX_SESSIONS);
    }

    #[tokio::test(start_paused = true)]
    async fn logins_are_rate_limited_per_address() {
        let limiter = LoginLimiter::default();
        let a: IpAddr = "127.0.0.1".parse().expect("ip");
        let b: IpAddr = "::1".parse().expect("ip");
        for _ in 0..LOGIN_FAILURES {
            assert!(limiter.allowed(a));
            limiter.failed(a);
        }
        assert!(!limiter.allowed(a));
        assert!(limiter.allowed(b), "per address");
        tokio::time::advance(LOGIN_WINDOW).await;
        assert!(limiter.allowed(a), "the window passed");
    }

    #[test]
    fn cookies_and_tokens() {
        let mut h = HeaderMap::new();
        h.append(
            header::COOKIE,
            HeaderValue::from_static("a=1; ircu3_admin=abc ; b=2"),
        );
        assert_eq!(cookie(&h, COOKIE), Some("abc"));
        assert_eq!(cookie(&h, "b"), Some("2"));
        assert_eq!(cookie(&h, "c"), None);
        let c = set_cookie("tok", true);
        for part in [
            "ircu3_admin=tok",
            "HttpOnly",
            "SameSite=Strict",
            "Secure",
            "Path=/",
        ] {
            assert!(c.contains(part), "{c}");
        }
        assert!(!set_cookie("tok", false).contains("Secure"));
        assert!(set_cookie("", false).contains("Max-Age=0"));
        assert!(tokens_match("abc", "abc"));
        assert!(!tokens_match("abc", "abd"));
        assert!(!tokens_match("ab", "abc"));
    }

    fn headers(pairs: &[(&'static str, &'static str)]) -> HeaderMap {
        let mut h = HeaderMap::new();
        for (k, v) in pairs {
            h.insert(*k, HeaderValue::from_static(v));
        }
        h
    }

    #[test]
    fn host_origin_and_content_type_are_checked() {
        let names = vec!["admin.example.net".to_string()];
        let ok = |m: Method, h: &[(&'static str, &'static str)], tls: bool| {
            check_request(&m, &headers(h), &names, tls)
        };
        assert_eq!(
            ok(Method::GET, &[("host", "127.0.0.1:8091")], false),
            Ok(())
        );
        assert_eq!(
            ok(Method::GET, &[("host", "localhost:8091")], false),
            Ok(())
        );
        assert_eq!(ok(Method::GET, &[("host", "[::1]:8091")], false), Ok(()));
        assert_eq!(
            ok(Method::GET, &[("host", "admin.example.net")], true),
            Ok(())
        );
        assert_eq!(
            ok(Method::GET, &[("host", "evil.example:8091")], false),
            Err(Refusal::Host)
        );
        assert_eq!(ok(Method::GET, &[], false), Err(Refusal::Host));

        let json = ("content-type", "application/json; charset=utf-8");
        let host = ("host", "127.0.0.1:8091");
        assert_eq!(ok(Method::POST, &[host, json], false), Ok(()));
        assert_eq!(
            ok(
                Method::POST,
                &[host, json, ("origin", "http://127.0.0.1:8091")],
                false
            ),
            Ok(())
        );
        assert_eq!(
            ok(
                Method::POST,
                &[host, json, ("origin", "http://evil.example")],
                false
            ),
            Err(Refusal::Origin)
        );
        // Under TLS the page's origin is https.
        assert_eq!(
            ok(
                Method::POST,
                &[host, json, ("origin", "http://127.0.0.1:8091")],
                true
            ),
            Err(Refusal::Origin)
        );
        assert_eq!(
            ok(
                Method::POST,
                &[host, json, ("sec-fetch-site", "cross-site")],
                false
            ),
            Err(Refusal::Origin)
        );
        assert_eq!(
            ok(Method::POST, &[host, ("content-type", "text/plain")], false),
            Err(Refusal::ContentType)
        );
        assert_eq!(
            ok(
                Method::POST,
                &[host, ("content-type", "application/x-www-form-urlencoded")],
                false
            ),
            Err(Refusal::ContentType)
        );
        assert_eq!(ok(Method::POST, &[host], false), Err(Refusal::ContentType));
    }
}
