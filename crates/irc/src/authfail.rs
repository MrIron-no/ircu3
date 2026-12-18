//! Failure limits of `OPER` and SASL (neither IRCu's `m_oper.c` nor ircu2's SASL has
//! any, so these are ircu3's).
//!
//! - **Per connection**: a connection is closed after [`MAX_OPER_FAILURES`] failed `OPER`s (`464`, `491`, `532`).
//!   SASL had its limit already: [`MAX_SASL_FAILURES`] failures (`904`s and aborts) close the connection
//!   (`crate::conn`, `Too many authentication failures`).
//! - **Per address** ([`AuthFailures`]; an IPv6 `/64` is one address, as the flood caps count them): from
//!   [`BACKOFF_AFTER`] failures on, an `OPER` or SASL check from the address fails at once, without asking the host
//!   (no argon2 work; for SASL only the host's refusals of a verification count, not local decoding errors), until [`BACKOFF_BASE_MS`] doubled per further failure (at most [`BACKOFF_MAX_MS`]) passed since
//!   the last failure. A check refused this way counts for its connection but not for the address, so the delay stops
//!   growing once an address is backing off. An address without a failure for [`FORGET_MS`] is forgotten; at most
//!   [`MAX_TRACKED`] addresses are tracked (the oldest go first).

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

/// Failed `OPER`s after which the connection is closed.
pub const MAX_OPER_FAILURES: u32 = 3;
/// SASL failures after which the connection is closed (`crate::conn`'s limit).
pub use crate::conn::MAX_SASL_FAILURES;
/// Failures of one address after which it backs off.
pub const BACKOFF_AFTER: u32 = 5;
/// The first backoff delay.
pub const BACKOFF_BASE_MS: u64 = 2_000;
/// The longest backoff delay.
pub const BACKOFF_MAX_MS: u64 = 300_000;
/// An address without a failure for this long is forgotten.
pub const FORGET_MS: u64 = 600_000;
/// The most addresses tracked.
pub const MAX_TRACKED: usize = 4_096;
/// The close reason after too many failed `OPER`s.
pub const REASON_OPER_FAILURES: &str = "Too many failed OPER attempts";

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Record {
    failures: u32,
    last_ms: u64,
}

/// The recent `OPER`/SASL failures per address (see the module docs).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthFailures {
    by_addr: BTreeMap<String, Record>,
}

/// The tracking key of `ip`: the address, an IPv6 address's `/64`; the text as given when it does not parse.
pub fn addr_key(ip: &str) -> String {
    match ip.parse::<IpAddr>().map(|a| a.to_canonical()) {
        Ok(IpAddr::V6(v6)) => {
            let s = v6.segments();
            format!("{:x}:{:x}:{:x}:{:x}::/64", s[0], s[1], s[2], s[3])
        }
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Err(_) => ip.to_string(),
    }
}

impl AuthFailures {
    /// A failure of `ip` at `now_ms`.
    pub fn failed(&mut self, ip: &str, now_ms: u64) {
        self.forget(now_ms);
        let r = self.by_addr.entry(addr_key(ip)).or_default();
        r.failures = r.failures.saturating_add(1);
        r.last_ms = now_ms;
        if self.by_addr.len() > MAX_TRACKED
            && let Some(oldest) = self
                .by_addr
                .iter()
                .min_by_key(|(_, r)| r.last_ms)
                .map(|(k, _)| k.clone())
        {
            self.by_addr.remove(&oldest);
        }
    }

    /// `ip` is backing off at `now_ms`.
    pub fn backing_off(&self, ip: &str, now_ms: u64) -> bool {
        self.by_addr.get(&addr_key(ip)).is_some_and(|r| {
            r.failures >= BACKOFF_AFTER && now_ms < r.last_ms.saturating_add(delay_ms(r.failures))
        })
    }

    /// Forget the addresses without a failure for [`FORGET_MS`].
    pub fn forget(&mut self, now_ms: u64) {
        self.by_addr
            .retain(|_, r| now_ms < r.last_ms.saturating_add(FORGET_MS));
    }

    /// The addresses tracked.
    pub fn len(&self) -> usize {
        self.by_addr.len()
    }

    /// No address is tracked.
    pub fn is_empty(&self) -> bool {
        self.by_addr.is_empty()
    }
}

/// The backoff after `failures` failures ([`BACKOFF_AFTER`] or more).
fn delay_ms(failures: u32) -> u64 {
    let doublings = failures.saturating_sub(BACKOFF_AFTER).min(20);
    BACKOFF_BASE_MS
        .saturating_mul(1 << doublings)
        .min(BACKOFF_MAX_MS)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn backs_off_after_the_threshold_doubling_up_to_the_cap() {
        let mut f = AuthFailures::default();
        for n in 1..BACKOFF_AFTER {
            f.failed("192.0.2.1", 1000);
            assert!(!f.backing_off("192.0.2.1", 1000), "{n}");
        }
        f.failed("192.0.2.1", 1000);
        assert!(f.backing_off("192.0.2.1", 1000 + BACKOFF_BASE_MS - 1));
        assert!(!f.backing_off("192.0.2.1", 1000 + BACKOFF_BASE_MS));
        assert!(!f.backing_off("192.0.2.2", 1000), "per address");
        f.failed("192.0.2.1", 5000);
        assert!(f.backing_off("192.0.2.1", 5000 + 2 * BACKOFF_BASE_MS - 1));
        assert_eq!(delay_ms(1000), BACKOFF_MAX_MS);
    }

    #[test]
    fn an_ipv6_slash_64_is_one_address() {
        let mut f = AuthFailures::default();
        for n in 0..BACKOFF_AFTER {
            f.failed(&format!("2001:db8:1:2::{n}"), 0);
        }
        assert!(f.backing_off("2001:db8:1:2:ffff::1", 1));
        assert!(!f.backing_off("2001:db8:1:3::1", 1));
        assert_eq!(f.len(), 1);
    }

    #[test]
    fn quiet_addresses_are_forgotten_and_the_table_is_bounded() {
        let mut f = AuthFailures::default();
        f.failed("192.0.2.1", 0);
        f.forget(FORGET_MS);
        assert!(f.is_empty());
        for n in 0..=MAX_TRACKED as u64 {
            f.failed(&format!("10.{}.{}.{}", n >> 16, (n >> 8) & 255, n & 255), n);
        }
        assert_eq!(f.len(), MAX_TRACKED);
        assert!(!f.by_addr.contains_key("10.0.0.0"), "the oldest went");
    }
}
