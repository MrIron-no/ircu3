//! SASL account verification behind the [`AuthBackend`] seam.
//!
//! The IRC connection state machine (`ircu3_irc::sasl`) produces an [`AuthRequest`]; the shell
//! hands it to an [`AuthBackend`] with the [`AuthContext`] of the client and feeds the [`AuthResult`] back. The
//! backend is the policy service (`crate::policy::PolicyAuth`, `[policy]`). Without `[policy]` a node has no SASL
//! backend ([`NoSasl`]) and offers no `sasl` capability, as ircu2 does while its SASL server is not linked.
//!
//! The policy service bounds the work clients can queue with one [`Admission`]: at most so many verifications run at
//! once, at most [`MAX_WAITING_VERIFICATIONS`] wait for a slot, and a request beyond that fails at once ("server
//! busy", `904`). One address (an IPv6 `/64`) holds at most [`MAX_WAITING_PER_ADDR`] places of the queue, so a few
//! dozen connections from one host cannot starve everyone else. Together with one
//! request per connection (`ircu3_irc::sasl`) this bounds the work. `OPER` checks wait in a bounded queue too.

use std::collections::HashMap;
use std::net::IpAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use argon2::{Algorithm, Argon2, Params, PasswordHash, PasswordHasher, PasswordVerifier, Version};
use ircu3_irc::lookup::{WebircRequest, WebircResult};
use ircu3_irc::oper::{OperRequest, OperResult};
use ircu3_irc::remote::AccountLookupResult;
use ircu3_irc::sasl::{AuthRequest, AuthResult};
use tokio::sync::{OwnedSemaphorePermit, Semaphore};
use tracing::warn;

use crate::config::WebircConfig;
use crate::runtime::BoxFuture;

/// At most this many argon2 verifications (`OPER`, `WEBIRC`) run at once (each holds `m_cost` KiB of memory on a
/// blocking thread).
pub const MAX_CONCURRENT_VERIFICATIONS: usize = 4;
/// At most this many SASL requests wait for a verification slot; further ones fail at once. The same bound
/// applies to `OPER` checks ([`OperAuth`]).
pub const MAX_WAITING_VERIFICATIONS: usize = 64;
/// At most this many SASL requests of one address (an IPv6 `/64`) wait for a verification slot.
pub const MAX_WAITING_PER_ADDR: usize = 4;

/// The argon2 defaults (OWASP's minimum for argon2id): hashes with a smaller memory or time cost
/// are reported by [`weak_params`].
const MIN_M_COST: u32 = 19_456;
const MIN_T_COST: u32 = 2;

/// What the shell knows of the client a SASL request is for, beyond the request itself.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct AuthContext {
    /// The client's address (after `WEBIRC` or a PROXY header), if it parses; it shares the wait queue fairly.
    pub peer: Option<IpAddr>,
    /// The client connection is TLS.
    pub tls: bool,
    /// Lowercase hex SHA-256 of the client's TLS certificate, if it presented one.
    pub cert_sha256: Option<String>,
    /// `{server}-{conn}-{attempt}`: unique per verification and the same when a hot reload reissues it.
    pub request_id: String,
    /// The client's nick, or `*` before it has one.
    pub nick: String,
}

/// Verifies SASL credentials. The future must not borrow `self`, so a slow backend can run
/// detached from the connection that asked. Dropping the future cancels the request.
pub trait AuthBackend: Send + Sync {
    fn authenticate(&self, req: AuthRequest, ctx: AuthContext) -> BoxFuture<'static, AuthResult>;

    /// A service member's account lookup of `name` (`ServerOutput::AccountLookup`); `request_id` names it in logs.
    /// Only the policy backend answers; any other is unavailable.
    fn account_lookup(
        &self,
        _name: String,
        _request_id: String,
    ) -> BoxFuture<'static, AccountLookupResult> {
        Box::pin(async { AccountLookupResult::Unavailable("no policy backend".into()) })
    }
}

/// The bounds on queued verification work shared by the SASL backends: `concurrent` slots, at most `max_waiting`
/// requests waiting for one, at most `max_per_addr` of them from one address (an IPv6 `/64`).
pub struct Admission {
    slots: Arc<Semaphore>,
    /// Requests waiting for a slot.
    waiting: AtomicUsize,
    max_waiting: usize,
    /// Requests waiting for a slot, per address (`ircu3_irc::authfail::addr_key`); no zero entries.
    by_addr: Mutex<HashMap<String, usize>>,
    max_per_addr: usize,
}

impl Admission {
    pub fn new(concurrent: usize, max_waiting: usize, max_per_addr: usize) -> Admission {
        Admission {
            slots: Arc::new(Semaphore::new(concurrent)),
            waiting: AtomicUsize::new(0),
            max_waiting,
            by_addr: Mutex::new(HashMap::new()),
            max_per_addr,
        }
    }

    /// A slot: at once if one is free, else after waiting in the queue. `None` (logged) when the queue is full or
    /// `peer`'s address has its share of it: the caller fails the request ("server busy"). Dropping the future
    /// leaves the queue.
    pub async fn admit(&self, peer: Option<IpAddr>) -> Option<OwnedSemaphorePermit> {
        if let Ok(slot) = Arc::clone(&self.slots).try_acquire_owned() {
            return Some(slot);
        }
        let _addr = match peer {
            Some(ip) => {
                let Some(w) = AddrWaiter::join(&self.by_addr, ip, self.max_per_addr) else {
                    warn!(%ip, "SASL verification queue: the address has its share; refusing");
                    return None;
                };
                Some(w)
            }
            None => None,
        };
        let Some(_queued) = Waiter::join(&self.waiting, self.max_waiting) else {
            warn!("SASL verification queue full (server busy); refusing");
            return None;
        };
        Arc::clone(&self.slots).acquire_owned().await.ok()
    }

    /// Requests waiting for a slot now.
    #[cfg(test)]
    pub(crate) fn waiting(&self) -> usize {
        self.waiting.load(Ordering::SeqCst)
    }

    /// Takes a free slot (tests: fill the slots so that requests queue).
    #[cfg(test)]
    pub(crate) fn hold(&self) -> OwnedSemaphorePermit {
        Arc::clone(&self.slots)
            .try_acquire_owned()
            .expect("free slot")
    }

    /// Free slots now.
    #[cfg(test)]
    pub(crate) fn free(&self) -> usize {
        self.slots.available_permits()
    }

    /// No address has a place in the queue.
    #[cfg(test)]
    pub(crate) fn no_addresses(&self) -> bool {
        self.by_addr.lock().expect("lock").is_empty()
    }
}

/// No SASL backend: a node without `[policy]`. The `sasl` capability is not offered then (ircu2 `sasl_available`
/// without its SASL server), so no request should reach it; one that does fails.
pub struct NoSasl;

impl AuthBackend for NoSasl {
    fn authenticate(&self, _req: AuthRequest, _ctx: AuthContext) -> BoxFuture<'static, AuthResult> {
        Box::pin(async { AuthResult::Failure })
    }
}

/// One place in the wait queue for a verification slot; given back on drop (also on cancel).
struct Waiter<'a>(&'a AtomicUsize);

impl<'a> Waiter<'a> {
    fn join(count: &'a AtomicUsize, max: usize) -> Option<Waiter<'a>> {
        count
            .try_update(Ordering::SeqCst, Ordering::SeqCst, |n| {
                (n < max).then_some(n + 1)
            })
            .ok()
            .map(|_| Waiter(count))
    }
}

impl Drop for Waiter<'_> {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// One address's place in the wait queue; given back on drop (also on cancel).
struct AddrWaiter<'a> {
    map: &'a Mutex<HashMap<String, usize>>,
    key: String,
}

impl<'a> AddrWaiter<'a> {
    fn join(
        map: &'a Mutex<HashMap<String, usize>>,
        ip: IpAddr,
        max: usize,
    ) -> Option<AddrWaiter<'a>> {
        let key = ircu3_irc::authfail::addr_key(&ip.to_string());
        let mut m = map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        let n = m.entry(key.clone()).or_insert(0);
        if *n >= max {
            if *n == 0 {
                m.remove(&key);
            }
            return None;
        }
        *n += 1;
        Some(AddrWaiter { map, key })
    }
}

impl Drop for AddrWaiter<'_> {
    fn drop(&mut self) {
        let mut m = self
            .map
            .lock()
            .unwrap_or_else(std::sync::PoisonError::into_inner);
        if let Some(n) = m.get_mut(&self.key) {
            *n -= 1;
            if *n == 0 {
                m.remove(&self.key);
            }
        }
    }
}

/// `WEBIRC` against the `[[webirc]]` blocks (IRCu `find_webirc`): the first block one of whose hosts contains the
/// gateway's address and whose password hash `password` matches. The argon2 checks run on blocking threads, at most
/// [`MAX_CONCURRENT_VERIFICATIONS`] at once (further ones wait; a connection has one `WEBIRC` at most). A peer no
/// block's hosts contain is refused without any hashing.
pub struct WebircAuth {
    blocks: Arc<Vec<WebircConfig>>,
    slots: Arc<Semaphore>,
}

impl WebircAuth {
    pub fn new(blocks: Vec<WebircConfig>) -> WebircAuth {
        WebircAuth {
            blocks: Arc::new(blocks),
            slots: Arc::new(Semaphore::new(MAX_CONCURRENT_VERIFICATIONS)),
        }
    }

    /// The verdict on `req`; the future does not borrow `self`.
    pub fn check(&self, req: WebircRequest) -> BoxFuture<'static, WebircResult> {
        let (blocks, slots) = (Arc::clone(&self.blocks), Arc::clone(&self.slots));
        Box::pin(async move {
            let Ok(peer) = req.peer_ip.parse::<IpAddr>() else {
                return WebircResult::Refused;
            };
            let candidates: Vec<WebircConfig> = blocks
                .iter()
                .filter(|b| b.hosts.iter().any(|m| m.contains(peer)))
                .cloned()
                .collect();
            if candidates.is_empty() {
                return WebircResult::Refused;
            }
            let Ok(slot) = slots.acquire_owned().await else {
                return WebircResult::Refused;
            };
            let password = req.password;
            tokio::task::spawn_blocking(move || {
                let _slot = slot;
                candidates
                    .into_iter()
                    .find(|b| verify_password(&password, &b.password_hash))
                    .map_or(WebircResult::Refused, |b| WebircResult::Authorized {
                        description: b.description,
                    })
            })
            .await
            .unwrap_or(WebircResult::Refused)
        })
    }
}

/// `OPER` password checks (`ircu3_irc::oper`): the server matched the `[[oper]]` block (name, hosts, certificate)
/// and asks whether the password matches its hash. The argon2 checks run on blocking threads, at most
/// [`MAX_CONCURRENT_VERIFICATIONS`] at once; at most [`MAX_WAITING_VERIFICATIONS`] more wait for a slot (security
/// review), further ones fail at once (`464`). A connection has one `OPER` check at a time.
#[derive(Clone)]
pub struct OperAuth {
    slots: Arc<Semaphore>,
    waiting: Arc<AtomicUsize>,
    max_waiting: usize,
}

impl Default for OperAuth {
    fn default() -> OperAuth {
        OperAuth::with_limits(MAX_CONCURRENT_VERIFICATIONS, MAX_WAITING_VERIFICATIONS)
    }
}

impl OperAuth {
    /// `concurrent` checks at once, `waiting` more queued.
    pub fn with_limits(concurrent: usize, waiting: usize) -> OperAuth {
        OperAuth {
            slots: Arc::new(Semaphore::new(concurrent)),
            waiting: Arc::new(AtomicUsize::new(0)),
            max_waiting: waiting,
        }
    }

    /// The verdict on `req`; the future does not borrow `self`.
    pub fn check(&self, req: OperRequest) -> BoxFuture<'static, OperResult> {
        let slots = Arc::clone(&self.slots);
        let (waiting, max_waiting) = (Arc::clone(&self.waiting), self.max_waiting);
        Box::pin(async move {
            let slot = match Arc::clone(&slots).try_acquire_owned() {
                Ok(slot) => slot,
                Err(_) => {
                    let Some(_queued) = Waiter::join(&waiting, max_waiting) else {
                        warn!("OPER verification queue full (server busy); refusing");
                        return OperResult::Mismatch;
                    };
                    let Ok(slot) = slots.acquire_owned().await else {
                        return OperResult::Mismatch;
                    };
                    slot
                }
            };
            tokio::task::spawn_blocking(move || {
                let _slot = slot;
                if verify_password(&req.password, &req.password_hash) {
                    OperResult::Match
                } else {
                    OperResult::Mismatch
                }
            })
            .await
            .unwrap_or(OperResult::Mismatch)
        })
    }
}

/// `true` if `phc` is a valid argon2 PHC string that `password` matches. Uses the parameters
/// stored in `phc`.
pub fn verify_password(password: &str, phc: &str) -> bool {
    PasswordHash::new(phc).is_ok_and(|hash| {
        Argon2::default()
            .verify_password(password.as_bytes(), &hash)
            .is_ok()
    })
}

/// A new argon2id PHC string for `password` with the default parameters (argon2id v19,
/// m=19456 KiB, t=2, p=1) and a random 16-byte salt from the OS.
pub fn hash_password(password: &str) -> anyhow::Result<String> {
    let salt = argon2::password_hash::try_generate_salt()
        .map_err(|e| anyhow::anyhow!("no OS randomness for the salt: {e}"))?;
    hash_with(password, &salt, Params::default())
}

/// The argon2id PHC string of `password` with `salt` and `params`.
pub fn hash_with(password: &str, salt: &[u8], params: Params) -> anyhow::Result<String> {
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_with_salt(password.as_bytes(), salt)
        .map(|h| h.to_string())
        .map_err(|e| anyhow::anyhow!("argon2: {e}"))
}

/// Why `phc` is not usable as an account's `password_hash`, if it is not: it must parse as a PHC
/// string of algorithm `argon2id` with valid argon2 parameters, a salt and a hash.
pub fn check_phc(phc: &str) -> Result<(), String> {
    let hash = PasswordHash::new(phc).map_err(|e| format!("not a PHC string: {e}"))?;
    if hash.algorithm.as_str() != argon2::ARGON2ID_IDENT.as_str() {
        return Err(format!(
            "algorithm {:?} is not argon2id",
            hash.algorithm.as_str()
        ));
    }
    Params::try_from(&hash).map_err(|e| format!("bad argon2 parameters: {e}"))?;
    if hash.salt.is_none() || hash.hash.is_none() {
        return Err("missing salt or hash".into());
    }
    Ok(())
}

/// `true` if the argon2 PHC string `phc` has a memory cost below 19,456 KiB or a time cost below
/// 2 (the defaults of [`hash_password`]). Such hashes are accepted, with a warning at config
/// load. `false` for anything that does not parse ([`check_phc`] reports those).
pub fn weak_params(phc: &str) -> bool {
    PasswordHash::new(phc)
        .ok()
        .and_then(|h| Params::try_from(&h).ok())
        .is_some_and(|p| p.m_cost() < MIN_M_COST || p.t_cost() < MIN_T_COST)
}

/// Cheap argon2id hashes for tests (m=8 KiB, t=1, p=1; fixed salt).
#[cfg(test)]
pub fn test_phc(password: &str) -> String {
    let params = Params::new(8, 1, 1, None).expect("params");
    hash_with(password, b"ircu3-test-salt", params).expect("hash")
}

#[cfg(test)]
mod tests {
    use super::*;

    fn plain(authzid: &str, authcid: &str, password: &str) -> AuthRequest {
        AuthRequest::Plain {
            authzid: authzid.into(),
            authcid: authcid.into(),
            password: password.into(),
        }
    }

    /// Without `[policy]` every request fails (none should come: the `sasl` capability is not offered).
    #[tokio::test]
    async fn no_backend_fails_every_request() {
        let b: Box<dyn AuthBackend> = Box::new(NoSasl);
        assert_eq!(
            b.authenticate(plain("", "alice", "wonderland"), AuthContext::default())
                .await,
            AuthResult::Failure
        );
        assert_eq!(
            b.authenticate(
                AuthRequest::External {
                    cert_sha256: "00".repeat(32),
                    authzid: String::new(),
                },
                AuthContext::default()
            )
            .await,
            AuthResult::Failure
        );
    }

    fn phc_with(m: u32, t: u32, p: u32) -> String {
        let params = Params::new(m, t, p, None).expect("params");
        hash_with("x", b"ircu3-test-salt", params).expect("hash")
    }

    #[test]
    fn weak_parameters_are_below_the_defaults() {
        assert!(weak_params(&test_phc("x")));
        assert!(weak_params(&phc_with(19456, 1, 1)));
        assert!(weak_params(&phc_with(8192, 2, 1)));
        assert!(!weak_params(&hash_password("x").expect("hash")));
        assert!(!weak_params(&phc_with(65536, 3, 1)));
        assert!(
            !weak_params("not a hash"),
            "invalid hashes are check_phc's business"
        );
    }

    /// Waits until `n` requests are queued for a slot of `a`.
    async fn waiting(a: &Admission, n: usize) {
        for _ in 0..1000 {
            if a.waiting() == n {
                return;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        panic!("never {n} waiting");
    }

    /// A request for a slot of `a` from `peer`, run as a task: `true` once it got one (and gave it back).
    fn spawn_admit(a: &Arc<Admission>, peer: Option<IpAddr>) -> tokio::task::JoinHandle<bool> {
        let a = Arc::clone(a);
        tokio::spawn(async move { a.admit(peer).await.is_some() })
    }

    #[tokio::test]
    async fn waiters_for_a_verification_slot_are_bounded() {
        let a = Arc::new(Admission::new(1, 2, MAX_WAITING_PER_ADDR));
        // Every slot is taken: requests queue.
        let held = a.hold();
        let first = spawn_admit(&a, None);
        let second = spawn_admit(&a, None);
        waiting(&a, 2).await;
        // The queue is full: refused at once ("server busy").
        let busy = tokio::time::timeout(std::time::Duration::from_secs(1), a.admit(None))
            .await
            .expect("answered without waiting");
        assert!(busy.is_none());
        // A cancelled waiter leaves the queue.
        second.abort();
        let _ = second.await;
        waiting(&a, 1).await;
        let third = spawn_admit(&a, None);
        waiting(&a, 2).await;
        drop(held);
        assert!(first.await.expect("join"));
        assert!(third.await.expect("join"));
        assert_eq!(a.waiting(), 0);
        assert_eq!(a.free(), 1);
    }

    /// One address holds at most `MAX_WAITING_PER_ADDR` places of the wait queue
    /// (an IPv6 `/64` is one address), so a few dozen connections from one host cannot starve everyone else.
    #[tokio::test]
    async fn the_wait_queue_is_shared_per_address() {
        let a = Arc::new(Admission::new(
            1,
            MAX_WAITING_VERIFICATIONS,
            MAX_WAITING_PER_ADDR,
        ));
        let held = a.hold();
        let ip = |s: &str| Some(s.parse::<IpAddr>().expect("ip"));
        let mut queued = Vec::new();
        for n in 0..MAX_WAITING_PER_ADDR {
            queued.push(spawn_admit(&a, ip(&format!("2001:db8:1:2::{n}"))));
        }
        waiting(&a, MAX_WAITING_PER_ADDR).await;
        let busy = tokio::time::timeout(
            std::time::Duration::from_secs(1),
            a.admit(ip("2001:db8:1:2::ff")),
        )
        .await
        .expect("answered without waiting");
        assert!(busy.is_none(), "the /64 has its share");
        // Another address still queues.
        queued.push(spawn_admit(&a, ip("192.0.2.1")));
        waiting(&a, MAX_WAITING_PER_ADDR + 1).await;
        drop(held);
        for q in queued {
            assert!(q.await.expect("join"));
        }
        assert_eq!(a.waiting(), 0);
        assert!(a.no_addresses());
    }

    /// `OPER` checks waiting for a verification slot are bounded as SASL's are; a
    /// check beyond the bound fails at once.
    #[tokio::test]
    async fn oper_waiters_are_bounded() {
        let auth = OperAuth::with_limits(1, 1);
        let held = Arc::clone(&auth.slots)
            .try_acquire_owned()
            .expect("free slot");
        let phc = test_phc("secret");
        let req = || OperRequest {
            password: "secret".into(),
            password_hash: phc.clone(),
        };
        let first = tokio::spawn(auth.check(req()));
        for _ in 0..1000 {
            if auth.waiting.load(Ordering::SeqCst) == 1 {
                break;
            }
            tokio::time::sleep(std::time::Duration::from_millis(2)).await;
        }
        assert_eq!(auth.waiting.load(Ordering::SeqCst), 1);
        let busy = tokio::time::timeout(std::time::Duration::from_secs(1), auth.check(req()))
            .await
            .expect("answered without waiting");
        assert_eq!(busy, OperResult::Mismatch);
        drop(held);
        assert_eq!(first.await.expect("join"), OperResult::Match);
        assert_eq!(auth.waiting.load(Ordering::SeqCst), 0);
    }

    #[test]
    fn hash_password_makes_salted_default_argon2id() {
        let a = hash_password("pw").expect("hash");
        let b = hash_password("pw").expect("hash");
        assert!(a.starts_with("$argon2id$v=19$m=19456,t=2,p=1$"), "{a}");
        assert_ne!(a, b, "random salt");
        assert!(verify_password("pw", &a));
        assert!(!verify_password("pW", &a));
        check_phc(&a).expect("valid");
    }

    #[test]
    fn check_phc_accepts_only_argon2id() {
        check_phc(&test_phc("x")).expect("argon2id");
        let argon2i = Argon2::new(Algorithm::Argon2i, Version::V0x13, Params::default())
            .hash_password_with_salt(b"x", b"saltsaltsalt")
            .expect("hash")
            .to_string();
        for bad in [
            "",
            "5e884898da28047151d0e56f8dc6292773603d0d6aabbdd62a11ef721d1542d8",
            "$argon2id$",
            "$argon2id$v=19$m=8,t=1,p=1$c2FsdHNhbHQ",
            "$scrypt$ln=16,r=8,p=1$c2FsdHNhbHQ$aGFzaGhhc2hoYXNoaGFzaA",
            argon2i.as_str(),
        ] {
            assert!(check_phc(bad).is_err(), "{bad:?}");
        }
    }

    #[test]
    fn verify_password_rejects_garbage_hashes() {
        assert!(!verify_password("x", ""));
        assert!(!verify_password("x", "not a hash"));
    }

    fn webirc_auth() -> WebircAuth {
        let mask = |s: &str| ircu3_irc::ipcheck::IpMask::parse(s).expect("mask");
        WebircAuth::new(vec![
            WebircConfig {
                hosts: vec![mask("192.0.2.0/24")],
                password_hash: test_phc("kiwi-secret"),
                description: Some("KiwiIRC".into()),
            },
            WebircConfig {
                hosts: vec![mask("198.51.100.7"), mask("2001:db8::/32")],
                password_hash: test_phc("cloud-secret"),
                description: None,
            },
        ])
    }

    async fn webirc(peer_ip: &str, password: &str) -> WebircResult {
        webirc_auth()
            .check(WebircRequest {
                peer_ip: peer_ip.into(),
                password: password.into(),
            })
            .await
    }

    #[tokio::test]
    async fn webirc_needs_a_matching_host_and_password() {
        assert_eq!(
            webirc("192.0.2.10", "kiwi-secret").await,
            WebircResult::Authorized {
                description: Some("KiwiIRC".into())
            }
        );
        assert_eq!(
            webirc("2001:db8::5", "cloud-secret").await,
            WebircResult::Authorized { description: None }
        );
        assert_eq!(
            webirc("192.0.2.10", "wrong").await,
            WebircResult::Refused,
            "wrong password"
        );
        assert_eq!(
            webirc("203.0.113.1", "kiwi-secret").await,
            WebircResult::Refused,
            "wrong host"
        );
        assert_eq!(
            webirc("198.51.100.7", "kiwi-secret").await,
            WebircResult::Refused,
            "another block's password"
        );
        assert_eq!(
            webirc("not-an-ip", "kiwi-secret").await,
            WebircResult::Refused
        );
        assert_eq!(
            WebircAuth::new(Vec::new())
                .check(WebircRequest {
                    peer_ip: "192.0.2.10".into(),
                    password: "x".into()
                })
                .await,
            WebircResult::Refused
        );
    }

    #[tokio::test]
    async fn oper_checks_the_password_against_the_hash() {
        let check = |password: &str, password_hash: String| {
            OperAuth::default().check(OperRequest {
                password: password.into(),
                password_hash,
            })
        };
        assert_eq!(
            check("admin-secret", test_phc("admin-secret")).await,
            OperResult::Match
        );
        assert_eq!(
            check("wrong", test_phc("admin-secret")).await,
            OperResult::Mismatch
        );
        assert_eq!(check("x", "not a hash".into()).await, OperResult::Mismatch);
    }
}
