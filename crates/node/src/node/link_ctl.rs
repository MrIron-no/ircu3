//! `CONNECT` and `SQUIT` in the node: `Input::LinkDial` and `Input::LinkDrop` act on this
//! server's direct links to configured link neighbours only. A drop closes the links and holds them down for a while
//! (every `LinkUp` from the peer is closed meanwhile); a dial ends the hold and asks the shell to dial at once. Neither
//! touches the membership: the peer stays a member and may stay reachable through other links.
//!
//! Flap damping uses the same hold: a link this node closes as failing again and again is held down for longer
//! each time ([`Node::note_link_failed`]).
//!
//! Also the rest of a link's life outside the protocol: probe dials for a link that fell silent
//! ([`Node::probe_silent_links`], [`Node::supersede_silent_links`]), the goodbye at shutdown
//! ([`Node::on_shutdown`]), and the link reports this node gives about its neighbours in its topology (protocol 5,
//! [`Node::link_reports`]): since when each link is in its state, its hold-down and the shell's failing dials.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::{Incarnation, ServerId};

use super::{Link, Node};
use crate::frame::{Bye, DialReport, DialStep, Frame, HoldReport, LinkReport, bounded_dial_error};
use crate::io::{HoldCause, LinkHold, LinkId, MAX_LINK_HOLD_MS, Output, RequestId};

/// The reason a server shutting down gives in its `Frame::Bye`.
pub const BYE_SHUTDOWN: &str = "shutdown";

/// Flap damping: the hold after the second failing close of a link to the same peer within [`FLAP_FORGET_MS`].
pub const FLAP_HOLD_BASE_MS: u64 = 30_000;
/// Flap damping: the longest hold (each further failing close doubles it up to this).
pub const FLAP_HOLD_MAX_MS: u64 = 600_000;
/// Flap damping: a peer whose links this node has not closed as failing for this long starts afresh.
pub const FLAP_FORGET_MS: u64 = 900_000;

impl Node {
    /// Why a `LinkDial`/`LinkDrop` for `peer` is refused, if it is.
    fn link_ctl_refusal(&self, peer: ServerId) -> Option<&'static str> {
        if !self.network.neighbours(self.me.server).contains(&peer) {
            Some("not a configured link")
        } else {
            None
        }
    }

    /// `Input::LinkDial`: see there.
    pub(super) fn on_link_dial(&mut self, request: RequestId, peer: ServerId) {
        let linked = self
            .links
            .values()
            .any(|l| l.peer == peer && l.hello.is_some());
        let refusal = self
            .link_ctl_refusal(peer)
            .or(linked.then_some("already linked"));
        if let Some(reason) = refusal {
            self.out.push(Output::Refused {
                request,
                reason: reason.to_string(),
            });
            return;
        }
        self.held_down.remove(&peer);
        if let Some((_, until)) = self.flap_holds.get_mut(&peer) {
            *until = 0;
        }
        // Which end dials is per node (`[[peer]]` in node.toml), which the node does not know: the shell dials now
        // if `peer` is one of its peers, and ignores the request otherwise (the peer redials).
        self.out.push(Output::Dial { peer });
    }

    /// `Input::LinkDrop`: see there.
    pub(super) fn on_link_drop(&mut self, request: RequestId, peer: ServerId, hold_ms: u64) {
        if let Some(reason) = self.link_ctl_refusal(peer) {
            self.out.push(Output::Refused {
                request,
                reason: reason.to_string(),
            });
            return;
        }
        let hold_ns = hold_ms.min(MAX_LINK_HOLD_MS).saturating_mul(1_000_000);
        if hold_ns > 0 {
            self.held_down
                .insert(peer, self.now.mono_ns.saturating_add(hold_ns));
        } else {
            self.held_down.remove(&peer);
        }
        let links: Vec<LinkId> = self
            .links
            .iter()
            .filter(|(_, l)| l.peer == peer)
            .map(|(&link, _)| link)
            .collect();
        for link in links {
            self.close(link, "link dropped by operator".into());
        }
    }

    /// The link to `peer` is held down now.
    pub(super) fn is_held_down(&self, peer: ServerId) -> bool {
        self.held_down
            .get(&peer)
            .is_some_and(|&until| self.now.mono_ns < until)
    }

    /// Flap damping: this node closed a link to `peer`, of incarnation `incarnation`, as failing ("Ping timeout", or
    /// the peer not keeping up). The first such close in [`FLAP_FORGET_MS`] holds nothing (a one-off outage heals as
    /// fast as the link comes back); each further one holds the peer's links down ([`Node::flap_held`]) for
    /// [`FLAP_HOLD_BASE_MS`], doubling per close up to [`FLAP_HOLD_MAX_MS`]. A link that keeps failing (heavy loss,
    /// lag flickering around the timeouts, a slow reader) then splits its peer off once per hold instead of every few
    /// seconds, as IRCu's connect frequency spaces out its reconnects. An operator `CONNECT` (`Input::LinkDial`) ends
    /// a hold at once. The count and the hold are the incarnation's: a peer that restarted since starts afresh.
    pub(super) fn note_link_failed(&mut self, peer: ServerId, incarnation: Incarnation) {
        let now = self.now.mono_ns;
        let forget_ns = FLAP_FORGET_MS.saturating_mul(1_000_000);
        let same = self
            .flap_holds
            .get(&peer)
            .is_none_or(|(inc, _)| *inc == incarnation);
        let (count, last) = self.flaps.get(&peer).copied().unwrap_or((0, 0));
        let count = if same && count > 0 && now.saturating_sub(last) <= forget_ns {
            count.saturating_add(1)
        } else {
            1
        };
        self.flaps.insert(peer, (count, now));
        let until = if count < 2 {
            0
        } else {
            let hold_ms = FLAP_HOLD_BASE_MS
                .saturating_mul(1u64 << (count - 2).min(16))
                .min(FLAP_HOLD_MAX_MS);
            self.counters.flap_holds += 1;
            now.saturating_add(hold_ms.saturating_mul(1_000_000))
        };
        self.flap_holds.insert(peer, (incarnation, until));
    }

    /// Whether flap damping holds the links of `peer`'s incarnation `incarnation` down now (its Hello decides: one
    /// that restarted since its links failed is taken, and its count starts afresh).
    pub(super) fn flap_held(&mut self, peer: ServerId, incarnation: Incarnation) -> bool {
        match self.flap_holds.get(&peer) {
            Some(&(inc, until)) if inc == incarnation => self.now.mono_ns < until,
            Some(&(inc, _)) if inc < incarnation => {
                self.flap_holds.remove(&peer);
                self.flaps.remove(&peer);
                false
            }
            _ => false,
        }
    }

    /// Whether `link`, established, has carried nothing for twice the reachability timeout (stretched by the
    /// peer's announced idle back-off): long enough that its beacons stopped counting.
    pub(super) fn link_silent(&self, link: LinkId) -> bool {
        let Some(l) = self.links.get(&link).filter(|l| l.hello.is_some()) else {
            return false;
        };
        let stretch = self.liveness.heard(l.peer).map_or(1, |h| h.stretch.max(1));
        let silent_ns = self
            .cfg
            .reachability_timeout_ms
            .saturating_mul(2)
            .saturating_mul(stretch)
            .saturating_mul(1_000_000);
        self.now.mono_ns.saturating_sub(l.last_rx_mono_ns) > silent_ns
    }

    /// Tick: asks the shell for a probe dial (`Output::ProbeDial`) to every peer whose established links have all
    /// fallen silent ([`Node::link_silent`]). The first one goes out at once, the next after twice the reachability
    /// timeout, doubling up to `ping_freq_ms` while the links stay silent; a peer with a link that talks again
    /// starts afresh. The shell dials at most one probe per peer at a time. A probe that links supersedes the
    /// silent link ([`Node::supersede_silent_links`]); one that does not (the peer is gone, or the path is) costs a
    /// failed dial. Without it a connection that a NAT or a firewall dropped without a reset would be replaced only
    /// at the Ping timeout, twice `ping_freq_ms` later.
    pub(super) fn probe_silent_links(&mut self) {
        let mut silent = BTreeSet::new();
        let mut live = BTreeSet::new();
        for (&link, l) in &self.links {
            if l.hello.is_none() {
                continue;
            }
            if self.link_silent(link) {
                silent.insert(l.peer);
            } else {
                live.insert(l.peer);
            }
        }
        let due: BTreeSet<ServerId> = silent.difference(&live).copied().collect();
        self.probes.retain(|p, _| due.contains(p));
        if self.stopping {
            return;
        }
        let now = self.now.mono_ns;
        let first_ms = self.cfg.reachability_timeout_ms.saturating_mul(2);
        for peer in due {
            let (next_at, interval_ms) = self.probes.get(&peer).copied().unwrap_or((0, first_ms));
            if now < next_at {
                continue;
            }
            self.out.push(Output::ProbeDial { peer });
            self.counters.probe_dials += 1;
            let next = now.saturating_add(interval_ms.saturating_mul(1_000_000));
            let interval_ms = interval_ms
                .saturating_mul(2)
                .min(self.cfg.ping_freq_ms.max(first_ms));
            self.probes.insert(peer, (next, interval_ms));
        }
    }

    /// A link to `peer` was just established (`link`): every other established link to `peer` that has fallen
    /// silent is closed ("superseded by a new link"), not as a failure (no flap damping). The new link is a probe
    /// dial's, or a redial of the peer: either way the old connection died without telling.
    pub(super) fn supersede_silent_links(&mut self, link: LinkId, peer: ServerId) {
        let silent: Vec<LinkId> = self
            .links
            .iter()
            .filter(|(id, l)| **id != link && l.peer == peer)
            .map(|(&id, _)| id)
            .filter(|&id| self.link_silent(id))
            .collect();
        for old in silent {
            self.counters.links_superseded += 1;
            self.close(old, "superseded by a new link".into());
        }
        self.probes.remove(&peer);
    }

    /// `Input::Shutdown`: every established link gets `Frame::Bye` ("shutdown"); from now on links that come up are
    /// closed and no probe dial is asked for.
    pub(super) fn on_shutdown(&mut self) {
        self.stopping = true;
        let bye = Frame::Bye(Bye {
            reason: BYE_SHUTDOWN.to_string(),
        });
        self.broadcast(&bye, None);
    }

    /// Whether `Input::Shutdown` came.
    pub(super) fn is_stopping(&self) -> bool {
        self.stopping
    }

    /// The hold-downs in force now ([`NodeSnapshot::link_holds`](crate::io::NodeSnapshot::link_holds)), by ascending
    /// peer id; a peer held both ways is reported with the longer hold.
    pub(super) fn link_holds(&self) -> Vec<LinkHold> {
        let now = self.now.mono_ns;
        let mut holds: BTreeMap<ServerId, LinkHold> = BTreeMap::new();
        let operator = self
            .held_down
            .iter()
            .map(|(&peer, &until)| (peer, HoldCause::Operator, until));
        let flapping = self
            .flap_holds
            .iter()
            .map(|(&peer, &(_, until))| (peer, HoldCause::Flapping, until));
        for (peer, cause, until) in operator.chain(flapping) {
            if until <= now {
                continue;
            }
            let remaining_ms = (until - now) / 1_000_000;
            let hold = LinkHold {
                peer,
                cause,
                remaining_ms,
            };
            holds
                .entry(peer)
                .and_modify(|h| {
                    if remaining_ms > h.remaining_ms {
                        *h = hold;
                    }
                })
                .or_insert(hold);
        }
        holds.into_values().collect()
    }

    /// `Input::DialFailed`: one more failed dial of `peer` (a member), at `step`.
    pub(super) fn on_dial_failed(&mut self, peer: ServerId, step: DialStep, error: &str) {
        if self.network.member_by_id(peer).is_none() {
            return;
        }
        let now = self.now.wall_ms;
        let d = self.dials.entry(peer).or_insert_with(|| DialReport {
            step,
            error: String::new(),
            failures: 0,
            failing_since_ms: now,
        });
        d.step = step;
        d.error = bounded_dial_error(error);
        d.failures = d.failures.saturating_add(1);
    }

    /// `gone` was removed from the links: if it was established and no other established link to its peer is left,
    /// the peer's link is down from now on (its link report's `since_ms`).
    pub(super) fn note_link_gone(&mut self, gone: &Link) {
        if gone.hello.is_none() {
            return;
        }
        let still_up = self
            .links
            .values()
            .any(|l| l.peer == gone.peer && l.hello.is_some());
        if !still_up {
            self.link_down_since.insert(gone.peer, self.now.wall_ms);
        }
    }

    /// The link reports of this node's topology (protocol 5): one per configured link neighbour and per other peer it
    /// has a link to, by ascending peer id. `since_ms` is the earliest establishment among the peer's established
    /// links, else the earliest `LinkUp` among its links in the handshake, else when its last established link ended
    /// (0 where unknown); a hold-down's end is its time left from now.
    pub(super) fn link_reports(&self) -> Vec<LinkReport> {
        let mut peers = self.network.neighbours(self.me.server);
        peers.extend(self.links.values().map(|l| l.peer));
        let holds: BTreeMap<ServerId, LinkHold> =
            self.link_holds().into_iter().map(|h| (h.peer, h)).collect();
        let now = self.now.wall_ms;
        peers
            .into_iter()
            .map(|peer| {
                let links = || self.links.values().filter(move |l| l.peer == peer);
                let since_ms = if links().any(|l| l.hello.is_some()) {
                    links()
                        .filter(|l| l.hello.is_some())
                        .map(|l| l.established_wall_ms.unwrap_or(0))
                        .min()
                } else {
                    links().map(|l| l.up_wall_ms).min()
                }
                .or_else(|| self.link_down_since.get(&peer).copied())
                .unwrap_or(0);
                LinkReport {
                    peer,
                    since_ms,
                    hold: holds.get(&peer).map(|h| HoldReport {
                        cause: h.cause,
                        until_ms: now.saturating_add(h.remaining_ms),
                    }),
                    dial: self.dials.get(&peer).cloned(),
                }
            })
            .collect()
    }

    /// Tick: hold-downs that passed are forgotten, and the link report bookkeeping of servers that are no longer
    /// members.
    pub(super) fn forget_passed_holds(&mut self) {
        let network = &self.network;
        self.dials
            .retain(|peer, _| network.member_by_id(*peer).is_some());
        self.link_down_since
            .retain(|peer, _| network.member_by_id(*peer).is_some());
        let now = self.now.mono_ns;
        self.held_down.retain(|_, until| now < *until);
        let forget_ns = FLAP_FORGET_MS.saturating_mul(1_000_000);
        self.flaps
            .retain(|_, (_, last)| now.saturating_sub(*last) <= forget_ns);
        let flaps = &self.flaps;
        self.flap_holds
            .retain(|peer, (_, until)| now < *until || flaps.contains_key(peer));
    }
}
