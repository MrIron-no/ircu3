//! Link impairments ([`Impairment`]): latency, jitter, loss, bandwidth and black holes per direction of a direct
//! link, and the sender-side write limits a rate-limited direction runs into (`net::Backlog`).
//!
//! An impaired direction draws from the world RNG for its jitter and loss only; an unimpaired one draws nothing, so
//! a world that impairs nothing replays as before. A black hole either has an end (`blackhole_until_ns`: bytes sent
//! into it are scheduled for its end at once) or lasts until [`World::release_blackhole`] ([`World::blackhole`]:
//! bytes are held and sent when it is released). Either way no connection can be opened over the link meanwhile,
//! and its end re-dials the link.

use super::{Scheduled, World};
use crate::net::{self, Impairment, LinkKey, link_key};

impl World {
    /// Impairs the direction `from` -> `to` of their direct link from now on (replacing any earlier impairment of
    /// it); `Impairment::default()` clears it. Bytes already in flight are not affected. A black hole's end
    /// re-dials the link; ending a black hole without an end sends what it held.
    pub fn impair(&mut self, from: &str, to: &str, imp: Impairment) {
        let key = link_key(from, to);
        assert!(self.net.get(&key).is_some(), "no link {from} - {to}");
        let direction = (from.to_string(), to.to_string());
        let end = imp.blackhole_until_ns;
        let was_open = self
            .impaired
            .get(&direction)
            .is_some_and(|i| i.blackhole_until_ns == u64::MAX);
        let rate_lifted = imp.rate_bps == 0
            && self
                .impaired
                .get(&direction)
                .is_some_and(|i| i.rate_bps > 0);
        if rate_lifted {
            self.lift_rate(&key, to);
        }
        if imp == Impairment::default() {
            self.impaired.remove(&direction);
        } else {
            self.impaired.insert(direction.clone(), imp);
        }
        if end == u64::MAX {
            return;
        }
        if was_open {
            for (link, data) in self.held.remove(&direction).unwrap_or_default() {
                self.send(from, link, data);
            }
            self.schedule(self.now_ns, Scheduled::Redial { key: key.clone() });
        }
        if end > self.now_ns {
            self.schedule(end, Scheduled::Redial { key });
        }
    }

    /// The bandwidth limit of the direction towards `to` on `key`'s connection ends: the bytes its sender had queued
    /// behind the limit (scheduled for minutes or hours ahead) go out now, in order, as a sender's queue drains once
    /// its path is fast again.
    fn lift_rate(&mut self, key: &LinkKey, to: &str) {
        let now = self.now_ns;
        let Some(to_side) = [&key.0, &key.1].iter().position(|n| n.as_str() == to) else {
            return;
        };
        let Some(conn) = self.net.conn_mut(key) else {
            return;
        };
        conn.rate_lifted(to_side, now);
        let to_link = conn.ids[to_side];
        let later: Vec<(u64, u64)> = self
            .queue
            .iter()
            .filter(|(k, item)| {
                k.0 > now && matches!(item, Scheduled::Bytes { link, .. } if *link == to_link)
            })
            .map(|(&k, _)| k)
            .collect();
        for k in later {
            if let Some(item) = self.queue.remove(&k) {
                self.in_flight -= 1;
                self.schedule(now, item);
            }
        }
    }

    /// [`World::impair`] on both directions of the link between `a` and `b`.
    pub fn impair_link(&mut self, a: &str, b: &str, imp: Impairment) {
        self.impair(a, b, imp);
        self.impair(b, a, imp);
    }

    /// Black-holes `from` -> `to` on their direct link until [`World::release_blackhole`], keeping the direction's
    /// other impairments: the connection stays up (until the receiver's idle timeout closes it) but nothing sent that
    /// way arrives, and no new connection can be opened over the link. The release sends what was held, in order
    /// (TCP retransmitting through an outage that ended before the connection did); a connection that closed in the
    /// meantime loses what was held for it. Bytes already in flight still arrive.
    pub fn blackhole(&mut self, from: &str, to: &str) {
        let imp = Impairment {
            blackhole_until_ns: u64::MAX,
            ..self.impairment(from, to)
        };
        self.impair(from, to, imp);
    }

    /// Ends a black hole of `from` -> `to` now ([`World::blackhole`]'s, or one with an end yet to come, whose bytes
    /// still arrive at the end it had), keeping the direction's other impairments.
    pub fn release_blackhole(&mut self, from: &str, to: &str) {
        let imp = self.impairment(from, to);
        if imp.blackhole_until_ns > self.now_ns {
            let imp = Impairment {
                blackhole_until_ns: 0,
                ..imp
            };
            self.impair(from, to, imp);
        }
    }

    /// Bytes held in the black hole `from` -> `to` ([`World::blackhole`]; 0 if there is none).
    pub fn blackhole_bytes(&self, from: &str, to: &str) -> usize {
        self.held
            .get(&(from.to_string(), to.to_string()))
            .map_or(0, |held| held.iter().map(|(_, d)| d.len()).sum())
    }

    /// The current impairment of `from` -> `to` (the default if none).
    pub fn impairment(&self, from: &str, to: &str) -> Impairment {
        self.impaired
            .get(&(from.to_string(), to.to_string()))
            .copied()
            .unwrap_or_default()
    }

    /// [`World::impair`] on both directions of every direct link of `name`, as netem on its interface in both
    /// directions would.
    pub fn impair_node(&mut self, name: &str, imp: Impairment) {
        for (a, b) in self.net.keys() {
            let peer = if a == name {
                b
            } else if b == name {
                a
            } else {
                continue;
            };
            self.impair(name, &peer, imp);
            self.impair(&peer, name, imp);
        }
    }

    /// [`World::impair`] on both directions of every configured link.
    pub fn impair_all(&mut self, imp: Impairment) {
        for (a, b) in self.net.keys() {
            self.impair(&a, &b, imp);
            self.impair(&b, &a, imp);
        }
    }

    /// Clears every impairment ([`World::impair`] with the default on every impaired direction).
    pub fn clear_impairments(&mut self) {
        let directions: Vec<(String, String)> = self.impaired.keys().cloned().collect();
        for (from, to) in directions {
            self.impair(&from, &to, Impairment::default());
        }
    }

    /// Connections the senders' hosts gave up on so far (write stalled or queue overflow).
    pub fn link_failures(&self) -> u64 {
        self.link_failures
    }

    /// Most bytes ever queued at a sender of a rate-limited direction, not yet in its kernel's send buffer.
    pub fn max_backlog_bytes(&self) -> u64 {
        self.max_backlog_bytes
    }

    /// From now on, records every send over a direct link with its arrival time ([`World::sends`]), for tests that
    /// tell what the network did from what the nodes did. Draws no randomness. Sends into a black hole without an end
    /// are not recorded.
    pub fn record_sends(&mut self) {
        self.recording_sends = true;
    }

    /// The sends `from` -> `to` since [`World::record_sends`], as (sent, arrival) in world ns, in send order. The
    /// arrival includes the wait behind earlier sends (the stream is FIFO), so arrivals never decrease while a
    /// connection lasts.
    pub fn sends(&self, from: &str, to: &str) -> &[(u64, u64)] {
        self.sends
            .get(&(from.to_string(), to.to_string()))
            .map_or(&[], Vec::as_slice)
    }

    /// Bytes in flight (scheduled, not yet delivered) over every link.
    pub fn in_flight_bytes(&self) -> u64 {
        self.queue
            .values()
            .map(|s| match s {
                Scheduled::Bytes { data, .. } => data.len() as u64,
                _ => 0,
            })
            .sum()
    }

    /// Either direction of `key` is black-holed now: no connection can be opened over it.
    pub(super) fn blackholed(&self, key: &LinkKey) -> bool {
        let now = self.now_ns;
        [(&key.0, &key.1), (&key.1, &key.0)]
            .into_iter()
            .any(|(a, b)| {
                self.impaired
                    .get(&(a.clone(), b.clone()))
                    .is_some_and(|i| now < i.blackhole_until_ns)
            })
    }

    /// `Scheduled::LinkFail`: the sender's host drops the connection; both sides see `LinkDown` and the link is
    /// re-dialed later.
    pub(super) fn link_failed(&mut self, link: ircu3_node::io::LinkId) {
        let Some((key, _)) = self.net.endpoint(link) else {
            return;
        };
        self.link_failures += 1;
        self.tear_down(&key, None);
        self.schedule(
            self.now_ns.saturating_add(net::REDIAL_DELAY_NS),
            Scheduled::Redial { key },
        );
    }
}
