//! IRCu's IP registry (`IPcheck.c`), sans-IO: connection throttling per address and free-target carry-over across
//! reconnects. Times are whole seconds (IRCu's `CurrentTime`), passed in.
//!
//! - **Addresses** are grouped as IRCu does: an IPv4 address (also IPv4-mapped) on its own, an IPv6 address by its
//!   /64 (a 6to4 `2002::/16` address by its /48). IPv6 connections are also counted per /48.
//! - **Throttling** ([`IpRegistry::local_connect`]): connecting `clone_limit` times from one address, each within
//!   `clone_period` seconds of the previous attempt, is refused ([`REASON_THROTTLED`]); so is the `clone_48_limit`th
//!   attempt from one IPv6 /48 within `clone_48_period` seconds of the previous one. Nothing is refused during the
//!   first `clone_delay` seconds after the server started, so users can reconnect after a restart. Addresses in
//!   `except` are never checked nor recorded.
//! - **Free targets** carry over: when a client leaves, its recent targets and how many free targets it had left
//!   (plus a bonus for time online past ten minutes) are stored for its address; the next connection from there
//!   starts with those targets and with at most that many free targets, regaining one per `TARGET_DELAY` since the
//!   last connection, up to `STARTTARGETS` (`ip_registry_update_free_targets`). Stored targets are dropped after
//!   two idle minutes, the whole entry after ten.
//! - IRCu also counts users connecting through other servers; here only this server's own connections are counted.

use std::collections::BTreeMap;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::flood::{MAXTARGETS, STARTTARGETS, TARGET_DELAY, Targets};

/// What a throttled connection is told before it is closed (IRCu `s_bsd.c` `throttle_message`).
pub const REASON_THROTTLED: &str = "Your host is trying to (re)connect too fast -- throttled";
/// The registry is swept for stale entries this often (IRCu `IPcheck_init`).
pub const EXPIRE_INTERVAL_SECS: i64 = 60;
/// An idle address (no connection open) loses its stored targets after this long.
const TARGETS_EXPIRE_SECS: i64 = 120;
/// An idle address is forgotten after this long.
const ENTRY_EXPIRE_SECS: i64 = 600;
/// Time online past which a leaving client earns extra free targets (IRCu `ip_registry_disconnect`).
const BONUS_AFTER_SECS: i64 = 600;

/// IRCu's `IPCHECK_*` features and `IPcheck { except }` addresses.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpCheckConfig {
    /// IRCu `IPCHECK_CLONE_LIMIT`.
    pub clone_limit: u32,
    /// IRCu `IPCHECK_CLONE_PERIOD`, seconds.
    pub clone_period: i64,
    /// IRCu `IPCHECK_48_CLONE_LIMIT`.
    pub clone_48_limit: u32,
    /// IRCu `IPCHECK_48_CLONE_PERIOD`, seconds.
    pub clone_48_period: i64,
    /// IRCu `IPCHECK_CLONE_DELAY`, seconds after start during which nothing is throttled.
    pub clone_delay: i64,
    /// Addresses never checked (IRCu `IPcheck { except }`).
    pub except: Vec<IpMask>,
}

impl Default for IpCheckConfig {
    /// IRCu's defaults.
    fn default() -> IpCheckConfig {
        IpCheckConfig {
            clone_limit: 4,
            clone_period: 40,
            clone_48_limit: 50,
            clone_48_period: 10,
            clone_delay: 600,
            except: Vec::new(),
        }
    }
}

/// An address with a prefix length (`192.0.2.0/24`, `2001:db8::/32`; a bare address is a full-length mask).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpMask {
    addr: IpAddr,
    bits: u8,
}

impl IpMask {
    /// Parses `addr[/bits]`. IPv4-mapped IPv6 masks count as IPv4.
    pub fn parse(text: &str) -> Option<IpMask> {
        let (addr, bits) = match text.split_once('/') {
            Some((a, b)) => (a, Some(b.parse::<u8>().ok()?)),
            None => (text, None),
        };
        let addr: IpAddr = addr.parse().ok()?;
        let (addr, bits) = match (addr, addr.to_canonical()) {
            (IpAddr::V6(_), IpAddr::V4(v4)) => (IpAddr::V4(v4), bits.map(|b| b.checked_sub(96))),
            (a, _) => (a, bits.map(Some)),
        };
        let max = if addr.is_ipv4() { 32 } else { 128 };
        let bits = match bits {
            None => max,
            Some(Some(b)) if b <= max => b,
            Some(_) => return None,
        };
        Some(IpMask { addr, bits })
    }

    pub fn contains(&self, ip: IpAddr) -> bool {
        match (self.addr, ip.to_canonical()) {
            (IpAddr::V4(net), IpAddr::V4(ip)) => prefix_eq(
                u128::from(u32::from(net)) << 96,
                u128::from(u32::from(ip)) << 96,
                self.bits,
            ),
            (IpAddr::V6(net), IpAddr::V6(ip)) => {
                prefix_eq(u128::from(net), u128::from(ip), self.bits)
            }
            _ => false,
        }
    }
}

impl std::fmt::Display for IpMask {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{}/{}", self.addr, self.bits)
    }
}

fn prefix_eq(a: u128, b: u128, bits: u8) -> bool {
    bits == 0 || (a ^ b) >> (128 - u32::from(bits)) == 0
}

/// The outcome of [`IpRegistry::local_connect`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Admission {
    /// Too fast: send [`REASON_THROTTLED`] and close. Nothing was recorded.
    Refused,
    /// Accepted and recorded: report the connection's end with [`IpRegistry::disconnect`]. `next_target`, when set,
    /// replaces the connection's next free target (the free targets its address had left).
    Counted { next_target: Option<i64> },
    /// Accepted from an exempt address; nothing recorded.
    Exempt,
}

/// What [`IpRegistry::connect_succeeded`] hands a newly registered client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Welcome {
    /// Recent targets left by the last client from this address, if still stored.
    pub targets: Option<[u64; MAXTARGETS]>,
    /// The IRCu registration notice: `on <connected> ca <attempts>(<limit>) ft <free>(<start>)[ tr]`.
    pub notice: String,
}

/// Stored free targets of an address (IRCu `IPTargetEntry`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct TargetEntry {
    count: i64,
    targets: [u64; MAXTARGETS],
}

/// One address (IRCu `IPRegistryEntry`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Entry {
    target: Option<TargetEntry>,
    last_connect: i64,
    connected: u16,
    attempts: u8,
}

/// One IPv6 /48 (IRCu `IPRegistry48`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct Entry48 {
    last_connect: i64,
    attempts: u16,
}

/// IRCu's IP registry for this server's client connections.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpRegistry {
    entries: BTreeMap<u64, Entry>,
    entries_48: BTreeMap<u64, Entry48>,
}

/// The registry key of `ip`: IRCu's canonical form (`ip_registry_canonicalize`), cut to the bits it compares.
fn key(ip: IpAddr) -> u64 {
    match ip.to_canonical() {
        IpAddr::V4(v4) => (0x2002_u64 << 48) | (u64::from(u32::from(v4)) << 16),
        IpAddr::V6(v6) => {
            let top = (u128::from(v6) >> 64) as u64;
            if top >> 48 == 0x2002 {
                top & !0xffff
            } else {
                top
            }
        }
    }
}

/// The /48 key of an IPv6 address; `None` for IPv4.
fn key_48(ip: IpAddr) -> Option<u64> {
    match ip.to_canonical() {
        IpAddr::V4(_) => None,
        IpAddr::V6(v6) => Some(((u128::from(v6) >> 80) as u64) << 16),
    }
}

impl Entry {
    fn new(now: i64) -> Entry {
        Entry {
            target: None,
            last_connect: now,
            connected: 1,
            attempts: 1,
        }
    }

    /// IRCu `ip_registry_update_free_targets`: stored free targets plus one per `TARGET_DELAY` since the last
    /// connection, at most `STARTTARGETS`.
    fn update_free_targets(&mut self, now: i64) -> i64 {
        let since = now - self.last_connect;
        match &mut self.target {
            None => STARTTARGETS,
            Some(t) => {
                t.count = (t.count + since / TARGET_DELAY).min(STARTTARGETS);
                t.count
            }
        }
    }
}

impl IpRegistry {
    pub fn new() -> IpRegistry {
        IpRegistry::default()
    }

    /// IRCu `ip_registry_check_local`: may a client connect from `ip` at `now`? `started`: when the server started.
    pub fn local_connect(
        &mut self,
        ip: IpAddr,
        now: i64,
        started: i64,
        cfg: &IpCheckConfig,
    ) -> Admission {
        if cfg.except.iter().any(|m| m.contains(ip)) {
            return Admission::Exempt;
        }
        let throttling = now - started > cfg.clone_delay;
        let k = key(ip);
        if let Some(k48) = key_48(ip) {
            let e48 = self.entries_48.entry(k48).or_insert(Entry48 {
                last_connect: now,
                attempts: 0,
            });
            if now - e48.last_connect > cfg.clone_48_period {
                e48.attempts = 0;
            }
            e48.last_connect = now;
            e48.attempts = e48.attempts.saturating_add(1);
            if u32::from(e48.attempts) >= cfg.clone_48_limit && throttling {
                if let Some(e) = self.entries.get_mut(&k) {
                    e.last_connect = now;
                }
                return Admission::Refused;
            }
        }
        let Some(entry) = self.entries.get_mut(&k) else {
            self.entries.insert(k, Entry::new(now));
            return Admission::Counted { next_target: None };
        };
        // Refuse rather than overflow the counter.
        let Some(connected) = entry.connected.checked_add(1) else {
            return Admission::Refused;
        };
        entry.connected = connected;
        if now - entry.last_connect > cfg.clone_period {
            entry.attempts = 0;
        }
        let free = entry.update_free_targets(now);
        entry.last_connect = now;
        entry.attempts = entry.attempts.saturating_add(1);
        if u32::from(entry.attempts) < cfg.clone_limit {
            Admission::Counted {
                next_target: Some(now - (TARGET_DELAY * free - 1)),
            }
        } else if throttling {
            entry.connected -= 1;
            Admission::Refused
        } else {
            Admission::Counted { next_target: None }
        }
    }

    /// IRCu `ip_registry_connect_succeeded`: a client counted from `ip` registered. `None` if the address is unknown
    /// (then IRCu sends no notice either).
    pub fn connect_succeeded(&self, ip: IpAddr, cfg: &IpCheckConfig) -> Option<Welcome> {
        let entry = self.entries.get(&key(ip))?;
        let (targets, free, tr) = match &entry.target {
            Some(t) => (Some(t.targets), t.count, " tr"),
            None => (None, STARTTARGETS, ""),
        };
        Some(Welcome {
            targets,
            notice: format!(
                "on {} ca {}({}) ft {}({}){tr}",
                entry.connected, entry.attempts, cfg.clone_limit, free, STARTTARGETS
            ),
        })
    }

    /// IRCu `ip_registry_disconnect`: a client counted from `ip`, connected since `first`, left at `now` with
    /// `targets`. Stores its recent targets and the fewest free targets any client from the address left with.
    pub fn disconnect(
        &mut self,
        ip: IpAddr,
        targets: &Targets,
        first: i64,
        now: i64,
        cfg: &IpCheckConfig,
    ) {
        let Some(entry) = self.entries.get_mut(&key(ip)) else {
            return;
        };
        entry.connected = entry.connected.saturating_sub(1);
        if entry.connected == 0 {
            // Otherwise the next connection would pay for attempts long past.
            if now - entry.last_connect > i64::from(cfg.clone_limit) * cfg.clone_period {
                entry.attempts = 0;
            }
            entry.update_free_targets(now);
            entry.last_connect = now;
        }
        let stored = entry.target.get_or_insert(TargetEntry {
            count: STARTTARGETS,
            targets: [0; MAXTARGETS],
        });
        stored.targets = targets.recent();
        let mut free = targets.free_at(now);
        // A bonus for time online past ten minutes.
        if now - first > BONUS_AFTER_SECS {
            free += (now - first - BONUS_AFTER_SECS) / TARGET_DELAY;
        }
        if free < stored.count {
            stored.count = free;
        }
    }

    /// IRCu `ip_registry_expire`: forget idle addresses after ten minutes and their targets after two.
    pub fn expire(&mut self, now: i64) {
        self.entries.retain(|_, e| {
            if e.connected > 0 {
                return true;
            }
            let idle = now - e.last_connect;
            if idle > ENTRY_EXPIRE_SECS {
                return false;
            }
            if idle > TARGETS_EXPIRE_SECS {
                e.target = None;
            }
            true
        });
        self.entries_48
            .retain(|_, e| now - e.last_connect <= ENTRY_EXPIRE_SECS);
    }

    /// Connections counted from `ip`'s address (IRCu `IPcheck_nr`).
    pub fn connected(&self, ip: IpAddr) -> u16 {
        self.entries.get(&key(ip)).map_or(0, |e| e.connected)
    }

    /// Addresses tracked (tests and status).
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

#[cfg(test)]
mod tests;
