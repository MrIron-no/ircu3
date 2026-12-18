//! Time for the runtime: the node's wall and monotonic [`Clock`], the actor's [`Timers`], and the system clock and
//! random seed helpers.

use std::collections::BTreeMap;
use std::io;
use std::sync::Arc;
use std::sync::atomic::{AtomicI64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use ircu3_core::ids::Time;
use ircu3_irc::hydra::HydraSeed;
use tokio::time::Instant;

/// Wall and monotonic time for the node.
///
/// `mono_ns` is `origin` plus the time since `start`: 0 at a fresh start, the predecessor's count
/// after a handover ([`Clock::with_origin`]), so absolute timer deadlines carried over stay valid.
#[derive(Debug, Clone)]
pub struct Clock {
    start: Instant,
    /// `mono_ns` at `start`.
    origin_ns: u64,
    offset_ms: Arc<AtomicI64>,
}

impl Clock {
    pub fn new() -> Clock {
        Clock::with_origin(0)
    }

    /// A clock whose monotonic time is `mono_ns` now and runs on from there (an adopted runtime
    /// continuing its predecessor's clock).
    pub fn with_origin(mono_ns: u64) -> Clock {
        Clock {
            start: Instant::now(),
            origin_ns: mono_ns,
            offset_ms: Arc::new(AtomicI64::new(0)),
        }
    }

    pub fn now(&self) -> Time {
        let offset = self.offset_ms.load(Ordering::Relaxed);
        let elapsed = u64::try_from(self.start.elapsed().as_nanos()).unwrap_or(u64::MAX);
        Time {
            wall_ms: unix_ms().saturating_add_signed(offset),
            mono_ns: self.origin_ns.saturating_add(elapsed),
        }
    }

    /// The instant at which `mono_ns` is reached (now, for a time before this clock started).
    pub fn deadline(&self, mono_ns: u64) -> Instant {
        self.start + Duration::from_nanos(mono_ns.saturating_sub(self.origin_ns))
    }

    /// The monotonic time at `at` (the inverse of [`Clock::deadline`]).
    pub fn mono_at(&self, at: Instant) -> u64 {
        let since = u64::try_from(at.saturating_duration_since(self.start).as_nanos());
        self.origin_ns.saturating_add(since.unwrap_or(u64::MAX))
    }

    /// Offset added to the wall clock passed into the node (admin `/clock`).
    pub fn offset(&self) -> &Arc<AtomicI64> {
        &self.offset_ms
    }
}

impl Default for Clock {
    fn default() -> Self {
        Clock::new()
    }
}

/// A fresh secret seed for Hydra attach tokens (`ircu3_irc::hydra`) from the operating system's random number
/// generator. A hot-reload handover carries the seed inside the server, so tokens stay valid across it.
pub fn hydra_seed() -> io::Result<HydraSeed> {
    let mut seed = [0u8; 32];
    getrandom::fill(&mut seed)
        .map_err(|e| io::Error::other(format!("OS random number generator: {e}")))?;
    Ok(HydraSeed(seed))
}

/// Milliseconds since the Unix epoch from the system clock.
pub fn unix_ms() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_or(0, |d| u64::try_from(d.as_millis()).unwrap_or(u64::MAX))
}

/// Pending timers, one deadline per key (the actor keys them by [`ServerTimer`](ircu3_irc::server::ServerTimer)).
#[derive(Debug)]
pub struct Timers<K> {
    deadlines: BTreeMap<K, Instant>,
}

impl<K> Default for Timers<K> {
    fn default() -> Self {
        Timers {
            deadlines: BTreeMap::new(),
        }
    }
}

impl<K: Ord + Copy> Timers<K> {
    /// Arms `timer` at `at`, replacing any pending deadline for the same key.
    pub fn set(&mut self, timer: K, at: Instant) {
        self.deadlines.insert(timer, at);
    }

    #[cfg(test)]
    #[allow(clippy::len_without_is_empty)]
    pub fn len(&self) -> usize {
        self.deadlines.len()
    }

    /// Every armed timer and its deadline, in key order.
    pub fn armed(&self) -> impl Iterator<Item = (K, Instant)> + '_ {
        self.deadlines.iter().map(|(&k, &at)| (k, at))
    }

    /// Waits for the earliest deadline (ties: lowest key), removes and returns its key.
    /// Pending forever while no timer is armed. Cancel-safe: nothing changes until it returns.
    pub async fn expired(&mut self) -> K {
        let next = self
            .deadlines
            .iter()
            .min_by_key(|&(id, at)| (*at, *id))
            .map(|(&id, &at)| (id, at));
        let Some((id, at)) = next else {
            return std::future::pending().await;
        };
        tokio::time::sleep_until(at).await;
        self.deadlines.remove(&id);
        id
    }
}
