//! Message buffer: deduplication, per-origin FIFO and dependency holds for
//! flooded client messages (frame kind 9).
//!
//! Messages never enter the log. Per origin, `next` is the lowest `msg_seq` not yet moved to
//! `blocked` (or skipped). A message below `next`, or already pending, is a duplicate. Pending
//! messages move to `blocked` in seq order; a gap before the pending head is skipped after the gap
//! timeout (the missing messages are lost: there is no retransmission). The head of `blocked` is
//! released once the origin's event `after_seq` is applied locally (`Log::is_applied`), so a
//! message never reaches clients before the state it was sent in (e.g. its sender's JOIN), and once
//! the origin's server is visible here: each server makes a healed server visible at its own tick,
//! so the sender's server may show the target (no 401) before the target's server shows the
//! sender, and a message sent in between waits for that netjoin instead of being dropped as
//! split-hidden (IRCu: what a server sends after the link is up follows its burst). A head waiting
//! for either is dropped after the dependency timeout.
//!
//! Guarantees. Every message is delivered at most once: `next` only grows, everything below it was
//! moved to `blocked` or skipped, and `blocked` is filled in seq order only, so delivery is FIFO per
//! origin. A message is lost only if it does not arrive within the gap timeout of a later one, or
//! it lies below the peer positions its stream started from (below), or its head waits past the
//! dependency timeout, or a bound below drops it. A held server's messages
//! (below) are lost only at the hold cap or when its hold ends without the server becoming visible.
//!
//! Holds. The node holds the servers whose users clients are shown but that this node does not show
//! itself (`Node::shown` minus the visible set): a server cut off by a `Partition` whose users the
//! state keeps (a soft split), or one not caught up yet. Their messages wait, in order, until the
//! server is visible again, which a heal (`Merge`) brings after the state changes they depend on:
//! nothing of a held server times out, neither a gap nor a blocked head, and the timeouts count from
//! the end of the hold, so a heal leaves the usual time for what is still on the way. A hold that
//! ends without the server becoming visible (a `Netsplit` removed its users) drops what it held, and
//! `next` moves past it, so none of it comes later. A held server is bounded by the bytes it holds
//! over all its origins (`hold_cap`, default `MSG_HOLD_BYTES`) instead of the per-origin bounds, and
//! its `msg_seq` window grows by what it holds; past the cap its oldest messages are dropped and
//! reported ([`MsgBuf::take_hold_overflow`]).
//!
//! Stream start. A node does not know where an origin's stream begins for it: it may come up, or
//! come back after a split, in the middle of it, and the first message it sees may have overtaken
//! earlier ones (flooding keeps per-link order, but a message can take a path that came up after
//! the one its predecessor took, or its predecessor can be lost on a link that went down and go
//! round the long way). So the first message seen from an origin, at `first`, does not set `next`
//! to itself: `next` is set to the lowest `msg_seq` that may still come, the origin's first (1)
//! or the `floor` below, but not more than `cap` below `first`. The messages in between are a gap
//! like any other: one that arrives within the gap timeout takes its place in order before `first`,
//! and after the timeout the gap is skipped. A stream that starts at that lowest `msg_seq` (an
//! origin's first message, or the floor itself) has no gap and is released at once; one that
//! starts above it waits up to the gap timeout for messages it may have overtaken.
//!
//! Peer positions. A node that just started (or restarted) has no state for any origin, so without more the first
//! message of every origin that had sent before waits the whole gap timeout for messages that will never come. Over
//! mesh protocol 3 each end of a link tells the other, once it has the other's Hello, per origin the `msg_seq` below
//! which it will never relay anything on the link (`frame::MsgPositions`: its `next` or `floor`, and its own next `msg_seq`).
//! A link sends only what its peer offers as new after the positions frame, and the peer offers nothing below its
//! `next` or `floor` as new, so no message below the position can come over that link any more. The node takes the
//! lowest position over all its established links, a link without one for the origin (a protocol 1 or 2 link, a peer
//! without a stream of it) counting as 1, and only for an origin it has no state for (no `next`, no `floor`): the
//! stream starts as above with that position as the lowest `msg_seq` that may still come (`peers_low`, in place of
//! 1). A first message at the position is released at once; one above it waits the gap timeout for the messages in
//! between, which any of the links may still bring; nothing that may still come is given up. Positions that arrive
//! later (a link established when its peer's positions are still on the way counts as 1 until they come) shorten a
//! stream that still waits for messages below its first one ([`MsgBuf::raise_start`]): `next` moves up to the new
//! lowest position, never past a message held, so the wait ends at once when nothing between can come any more.
//!
//! Why this loses nothing that should be delivered. The position is the lowest over the links the node has when the
//! stream starts, so with those links, nothing below it can arrive at all: the node delivers exactly what it would
//! without the positions, only without waiting for what cannot come. A message below it could arrive only over a
//! link established later, whose peer had not passed it yet; every peer linked when the stream started had already
//! passed it (released, skipped or, for its own, sent it) before it linked with this node. Such a message reached the
//! mesh around this node before the node joined it, as in IRCu, where a server gets what is sent after its link is
//! up and nothing from before; arriving after a later one was released, it is a duplicate, as any message is that
//! arrives after one following it. A message arriving below the position (which no link sends) starts the stream
//! as without positions. The same holds when later positions shorten a waiting stream: the lowest position over the
//! links of that moment, none of which can bring anything below it. Positions are not kept by the buffer and move
//! `next` only up, over messages that never arrived, so the guarantees below hold as they are.
//!
//! Bounds. Each origin holds at most `cap` (default `MSG_CAP`) pending plus blocked messages and
//! at most `MSG_ORIGIN_BYTES` of their payload (`Message::payload_bytes`); beyond either the
//! newest (the one being offered) is dropped. A `msg_seq` of `base + cap` or more is outside the
//! window and dropped, where `base` is `next`, or `first` while `next` is still below it; so a
//! skipped gap is at most `cap` long: one message with a huge `msg_seq` cannot push `next` past
//! everything its origin will ever send (only a stream's first message may lie at any distance,
//! as it always could). `msg_seq ==
//! u64::MAX` is never accepted, so `next` never overflows. State of an origin older than its
//! server's current incarnation is dropped by `MsgBuf::prune_stale`; the node keeps such messages
//! out to begin with.
//!
//! Restart after a split (`MsgBuf::forget_unreachable`). A node that missed `cap` or more of an
//! origin's messages in a row (a long partition from a busy server) would otherwise drop all its
//! later messages as out of window until the origin restarts. So once the origin's server is
//! unreachable and the origin holds nothing (no pending, no blocked message), its stream is
//! forgotten: `next` (and the gap timer) go, and `floor` keeps the old `next`. The first message
//! offered afterwards with `msg_seq >= floor` starts the stream again, however far ahead, waiting
//! for the gap down to the floor as above, and `floor` goes; one below `floor` is a duplicate.
//! Everything below the old `next` was released or skipped, so a message released before the
//! split and flooded again late is never delivered twice. `floor` is keyed by origin, so it lives
//! exactly as long as the server's incarnation: `MsgBuf::prune_stale` drops it with the rest of a
//! stale origin's state, and a new incarnation starts from 1. Messages the split hid between
//! `floor` and the restarting one and that do not arrive within the gap timeout are lost (no
//! retransmission): they were sent while no path led here.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::{Incarnation, OriginId, ServerId};
use ircu3_core::log::Log;
use serde::{Deserialize, Serialize};

use crate::io::Message;

/// Default most pending plus blocked messages per origin, and width of the `msg_seq` window above
/// `next` (`MsgBuf::cap`).
pub const MSG_CAP: usize = 10_000;
/// Most pending plus blocked payload bytes (`Message::payload_bytes`) per origin: 4 MiB.
pub const MSG_ORIGIN_BYTES: usize = 4 * 1024 * 1024;
/// Default most payload bytes held for one held server over all its origins (`MsgBuf::set_hold`): 256 MiB.
pub const MSG_HOLD_BYTES: usize = 256 * 1024 * 1024;

/// Result of [`MsgBuf::offer`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Offered {
    /// Not seen before and buffered: the node floods it on.
    New,
    /// Already released, skipped or pending: dropped.
    Duplicate,
    /// The origin's buffer is full (`cap` messages or `MSG_ORIGIN_BYTES`): dropped (and not
    /// flooded, or it would circulate forever since nothing marks it seen).
    Overflow,
    /// `msg_seq` is `next + cap` or beyond, or `u64::MAX`: dropped and not flooded.
    OutOfWindow,
}

/// Result of [`MsgBuf::release`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct Released {
    /// Ready for local delivery: ascending origin, FIFO within an origin.
    pub(crate) delivered: Vec<Message>,
    pub(crate) gaps_skipped: u64,
    pub(crate) dep_timeouts: u64,
    /// Heads dropped after the dependency timeout whose dependency was applied but whose origin's
    /// server did not become visible.
    pub(crate) hidden_timeouts: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct MsgBuf {
    /// Most pending plus blocked messages per origin, and the width of the `msg_seq` window
    /// above `next` (or above `first`, see below).
    #[serde(default = "default_cap")]
    cap: usize,
    /// Per origin, the lowest `msg_seq` not yet moved to `blocked` (or skipped).
    next: BTreeMap<OriginId, u64>,
    /// Out-of-order messages above `next`, by `msg_seq`.
    pending: BTreeMap<OriginId, BTreeMap<u64, Message>>,
    /// Monotonic time since which the pending head has waited for a gap before it.
    gap_since: BTreeMap<OriginId, u64>,
    /// In order (by `msg_seq`), waiting for their dependency, with the monotonic time they
    /// entered. A `BTreeMap` rather than a queue: node state uses only ordered maps, sets and
    /// vectors.
    blocked: BTreeMap<OriginId, BTreeMap<u64, (Message, u64)>>,
    /// Per origin, `payload_bytes` summed over pending and blocked; absent when 0.
    #[serde(default)]
    bytes: BTreeMap<OriginId, usize>,
    /// Per origin whose stream was forgotten while unreachable ([`MsgBuf::forget_unreachable`]),
    /// the `next` it had: the lowest `msg_seq` that may restart the stream. Never present
    /// together with `next`.
    #[serde(default)]
    floor: BTreeMap<OriginId, u64>,
    /// Per origin whose stream started above `next` (see "Stream start" in the module docs), the
    /// `msg_seq` it started at, while `next` is still at or below it: the base of the window.
    #[serde(default)]
    first: BTreeMap<OriginId, u64>,
    /// Held servers (see "Holds" in the module docs), current and ended ones whose origins still hold messages.
    #[serde(default)]
    holds: BTreeMap<ServerId, Hold>,
    /// Most payload bytes held for one held server, over all its origins.
    #[serde(default = "default_hold_cap")]
    hold_cap: usize,
    /// Messages dropped at the hold cap since the last [`MsgBuf::take_hold_overflow`], per server.
    #[serde(default)]
    hold_overflow: BTreeMap<ServerId, HoldOverflow>,
}

/// How an origin's messages wait in [`MsgBuf::release`].
#[derive(Debug, Clone, Copy)]
struct Wait {
    /// Its server is held: nothing times out.
    held: bool,
    /// The timeouts count from no earlier than this (the end of a hold).
    from: u64,
    now: u64,
}

/// A held server (see "Holds" in the module docs).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
struct Hold {
    /// Held now; false once the hold ended with the server visible, while its origins still hold messages.
    active: bool,
    /// Monotonic time the server was last seen held: the gap and dependency timeouts count from no earlier.
    last_ns: u64,
    /// The hold cap dropped messages during this hold.
    overflowed: bool,
}

/// Messages of a held server dropped at the hold cap ([`MsgBuf::take_hold_overflow`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct HoldOverflow {
    pub(crate) server: ServerId,
    pub(crate) dropped: u64,
    /// The first drop of this hold: the node tells the operators.
    pub(crate) first: bool,
}

fn default_cap() -> usize {
    MSG_CAP
}

fn default_hold_cap() -> usize {
    MSG_HOLD_BYTES
}

impl Default for MsgBuf {
    fn default() -> Self {
        Self::with_cap(MSG_CAP)
    }
}

impl MsgBuf {
    /// An empty buffer holding at most `cap` messages per origin, with a `msg_seq` window of
    /// `cap` above `next`.
    pub(crate) fn with_cap(cap: usize) -> Self {
        Self {
            cap,
            next: BTreeMap::new(),
            pending: BTreeMap::new(),
            gap_since: BTreeMap::new(),
            blocked: BTreeMap::new(),
            bytes: BTreeMap::new(),
            floor: BTreeMap::new(),
            first: BTreeMap::new(),
            holds: BTreeMap::new(),
            hold_cap: MSG_HOLD_BYTES,
            hold_overflow: BTreeMap::new(),
        }
    }

    /// `server` is held now.
    fn held(&self, server: ServerId) -> bool {
        self.holds.get(&server).is_some_and(|h| h.active)
    }

    /// The earliest monotonic time from which `origin`'s gap and dependency timeouts may count: the end of its
    /// server's hold, if any.
    fn timeouts_from(&self, origin: OriginId) -> u64 {
        self.holds.get(&origin.server).map_or(0, |h| h.last_ns)
    }

    /// The servers held now are `hold` (see "Holds" in the module docs), at monotonic time `now`, with at most
    /// `cap_bytes` held per server. A server held before and not now ends its hold: if it is `visible`, its
    /// messages are released as usual from now on, with the timeouts counted from now; otherwise its held messages
    /// are dropped, and so is every `msg_seq` below them, so none can come later. Returns how many were dropped.
    pub(crate) fn set_hold(
        &mut self,
        hold: &BTreeSet<ServerId>,
        visible: &BTreeSet<ServerId>,
        now: u64,
        cap_bytes: usize,
    ) -> u64 {
        self.hold_cap = cap_bytes;
        let ended: Vec<ServerId> = self
            .holds
            .iter()
            .filter(|(s, h)| h.active && !hold.contains(s))
            .map(|(s, _)| *s)
            .collect();
        let mut dropped = 0;
        for server in ended {
            if visible.contains(&server) {
                if let Some(h) = self.holds.get_mut(&server) {
                    h.active = false;
                    h.last_ns = now;
                }
            } else {
                dropped += self.drop_server(server);
                self.holds.remove(&server);
            }
        }
        for &server in hold {
            let h = self.holds.entry(server).or_default();
            if !h.active {
                *h = Hold::default();
            }
            h.active = true;
            h.last_ns = now;
        }
        // An ended hold is forgotten once its origins hold nothing.
        let busy: BTreeSet<ServerId> = self
            .pending
            .keys()
            .chain(self.blocked.keys())
            .map(|o| o.server)
            .collect();
        self.holds.retain(|s, h| h.active || busy.contains(s));
        dropped
    }

    /// Drops every pending and blocked message of `server`'s origins, moving `next` past them. Returns how many.
    fn drop_server(&mut self, server: ServerId) -> u64 {
        let origins: Vec<OriginId> = self
            .pending
            .keys()
            .chain(self.blocked.keys())
            .filter(|o| o.server == server)
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let mut dropped = 0;
        for origin in origins {
            let pending = self.pending.remove(&origin).unwrap_or_default();
            dropped += pending.len() as u64;
            dropped += self.blocked.remove(&origin).map_or(0, |b| b.len() as u64);
            if let Some(&top) = pending.keys().next_back()
                && let Some(next) = self.next.get_mut(&origin)
            {
                *next = (*next).max(top.saturating_add(1));
            }
            self.first.remove(&origin);
            self.gap_since.remove(&origin);
            self.bytes.remove(&origin);
        }
        dropped
    }

    /// Payload bytes `server`'s origins hold.
    fn server_bytes(&self, server: ServerId) -> usize {
        self.bytes
            .iter()
            .filter(|(o, _)| o.server == server)
            .map(|(_, b)| *b)
            .sum()
    }

    /// Makes room for `size` more bytes of held `server` below the hold cap by dropping its oldest messages (lowest
    /// incarnation, then lowest `msg_seq`, blocked before pending), but none newer than `(origin, seq)`, the
    /// message being offered. False if that is not enough: the offered one is the oldest, and it is dropped.
    fn make_room(&mut self, origin: OriginId, seq: u64, size: usize) -> bool {
        let mut dropped = 0;
        let fits = loop {
            if self.server_bytes(origin.server).saturating_add(size) <= self.hold_cap {
                break true;
            }
            let Some((o, s, in_blocked)) = self.oldest_of(origin.server) else {
                break false;
            };
            if (o, s) > (origin, seq) {
                break false;
            }
            let freed = if in_blocked {
                let blocked = self.blocked.get_mut(&o).expect("found");
                let size = blocked.remove(&s).map_or(0, |(m, _)| m.payload_bytes());
                if blocked.is_empty() {
                    self.blocked.remove(&o);
                }
                size
            } else {
                let pending = self.pending.get_mut(&o).expect("found");
                let size = pending.remove(&s).map_or(0, |m| m.payload_bytes());
                if pending.is_empty() {
                    self.pending.remove(&o);
                }
                // Never delivered: what lies below it is given up as a skipped gap would be.
                if let Some(next) = self.next.get_mut(&o) {
                    *next = (*next).max(s.saturating_add(1));
                }
                if self.first.get(&o).is_some_and(|&f| f <= s) {
                    self.first.remove(&o);
                }
                self.gap_since.remove(&o);
                size
            };
            if let Some(bytes) = self.bytes.get_mut(&o) {
                *bytes = bytes.saturating_sub(freed);
                if *bytes == 0 {
                    self.bytes.remove(&o);
                }
            }
            dropped += 1;
        };
        let dropped = dropped + u64::from(!fits);
        if dropped > 0 {
            let hold = self.holds.entry(origin.server).or_default();
            let first = !hold.overflowed;
            hold.overflowed = true;
            let report = self
                .hold_overflow
                .entry(origin.server)
                .or_insert(HoldOverflow {
                    server: origin.server,
                    dropped: 0,
                    first,
                });
            report.dropped += dropped;
        }
        fits
    }

    /// The oldest message `server`'s origins hold: `(origin, msg_seq, in blocked)`.
    fn oldest_of(&self, server: ServerId) -> Option<(OriginId, u64, bool)> {
        let blocked = self
            .blocked
            .iter()
            .filter(|(o, _)| o.server == server)
            .find_map(|(o, b)| b.keys().next().map(|s| (*o, *s, true)));
        let pending = self
            .pending
            .iter()
            .filter(|(o, _)| o.server == server)
            .find_map(|(o, p)| p.keys().next().map(|s| (*o, *s, false)));
        match (blocked, pending) {
            (Some(b), Some(p)) => Some(if (b.0, b.1) <= (p.0, p.1) { b } else { p }),
            (b, p) => b.or(p),
        }
    }

    /// Messages dropped at the hold cap since the last call, by server.
    pub(crate) fn take_hold_overflow(&mut self) -> Vec<HoldOverflow> {
        std::mem::take(&mut self.hold_overflow)
            .into_values()
            .collect()
    }

    /// [`MsgBuf::offer_at`] at monotonic time 0.
    #[cfg(test)]
    pub(crate) fn offer(&mut self, m: Message) -> Offered {
        self.offer_at(m, 0)
    }

    /// [`MsgBuf::offer_with`] without peer positions.
    #[cfg(test)]
    pub(crate) fn offer_at(&mut self, m: Message, now: u64) -> Offered {
        self.offer_with(m, now, None)
    }

    /// Whether `origin` has a stream or a floor here: peer positions are not used for it ("Peer positions" in the
    /// module docs).
    pub(crate) fn knows(&self, origin: OriginId) -> bool {
        self.next.contains_key(&origin) || self.floor.contains_key(&origin)
    }

    /// Per origin with a stream or a floor, the lowest `msg_seq` this buffer may still take as new: `next`, or the
    /// `floor`. What this node tells its peers (`frame::MsgPositions`).
    pub(crate) fn positions(&self) -> impl Iterator<Item = (OriginId, u64)> + '_ {
        self.next
            .iter()
            .chain(self.floor.iter())
            .map(|(&o, &p)| (o, p))
    }

    /// Origins whose stream started above `next` and still waits for messages below its first one: the streams
    /// later peer positions may shorten ([`MsgBuf::raise_start`]).
    pub(crate) fn waiting(&self) -> Vec<OriginId> {
        self.first.keys().copied().collect()
    }

    /// The node's links now bring nothing of `origin` below `low` ("Peer positions" in the module docs): a stream
    /// still waiting for messages below its first one stops waiting for those below `low`. `next` moves up to `low`,
    /// or to the lowest message held if that is lower; it never moves down, and nothing held is skipped.
    pub(crate) fn raise_start(&mut self, origin: OriginId, low: u64) {
        if !self.first.contains_key(&origin) {
            return;
        }
        let Some(next) = self.next.get_mut(&origin) else {
            return;
        };
        let head = self
            .pending
            .get(&origin)
            .and_then(|p| p.keys().next().copied());
        let to = head.map_or(low, |h| h.min(low));
        if to > *next {
            *next = to;
        }
    }

    /// Buffers a received message at monotonic time `now` (see the module docs). `peers_low` is the lowest position
    /// the node's links gave for the message's origin ("Peer positions"), used only when the origin has no state here.
    pub(crate) fn offer_with(&mut self, m: Message, now: u64, peers_low: Option<u64>) -> Offered {
        if m.msg_seq == u64::MAX {
            return Offered::OutOfWindow;
        }
        let (origin, seq) = (m.origin, m.msg_seq);
        if !self.next.contains_key(&origin) && !self.start_stream(origin, seq, now, peers_low) {
            return Offered::Duplicate;
        }
        let next = self.next.get(&origin).copied().unwrap_or(seq);
        let pending = self.pending.get(&origin);
        if seq < next || pending.is_some_and(|p| p.contains_key(&seq)) {
            return Offered::Duplicate;
        }
        let held =
            pending.map_or(0, BTreeMap::len) + self.blocked.get(&origin).map_or(0, BTreeMap::len);
        let size = m.payload_bytes();
        let on_hold = self.held(origin.server);
        if !on_hold
            && (held >= self.cap || self.held_bytes(origin).saturating_add(size) > MSG_ORIGIN_BYTES)
        {
            return Offered::Overflow;
        }
        // A held server's window grows with what it holds: a stream with a gap is not cut off while nothing skips.
        let window = if on_hold {
            self.cap.saturating_add(held)
        } else {
            self.cap
        };
        let base = self.first.get(&origin).map_or(next, |&f| f.max(next));
        if seq >= base && seq - base >= window as u64 {
            return Offered::OutOfWindow;
        }
        // Only messages older than this one make room, so `next` stays at or below it.
        if on_hold && !self.make_room(origin, seq, size) {
            return Offered::Overflow;
        }
        let bytes = self.held_bytes(origin);
        self.bytes.insert(origin, bytes + size);
        self.pending.entry(origin).or_default().insert(seq, m);
        Offered::New
    }

    /// The first message of `origin`'s stream (first seen, or first since it was forgotten) is
    /// `seq`: sets `next` to the lowest `msg_seq` that may still come before it (see "Stream
    /// start" and "Peer positions" in the module docs). False if `seq` is below the floor: a duplicate.
    fn start_stream(
        &mut self,
        origin: OriginId,
        seq: u64,
        now: u64,
        peers_low: Option<u64>,
    ) -> bool {
        let low = match (self.floor.get(&origin), peers_low) {
            (Some(&floor), _) if seq < floor => return false,
            (Some(&floor), _) => floor,
            // No link brings anything below the peers' position.
            (None, Some(peers)) if (1..=seq).contains(&peers) => peers,
            // An origin's `msg_seq`s are contiguous from 1.
            (None, _) => 1,
        };
        self.floor.remove(&origin);
        let next = if seq <= low {
            seq
        } else {
            low.max(seq.saturating_sub(self.cap as u64))
        };
        self.next.insert(origin, next);
        if next < seq {
            self.first.insert(origin, seq);
            self.gap_since.insert(origin, now);
        }
        true
    }

    /// Messages held over every origin, pending and blocked.
    pub(crate) fn held_len(&self) -> u64 {
        self.pending.values().map(|m| m.len() as u64).sum::<u64>()
            + self.blocked.values().map(|m| m.len() as u64).sum::<u64>()
    }

    /// Payload bytes `origin` holds in pending and blocked messages.
    pub(crate) fn held_bytes(&self, origin: OriginId) -> usize {
        self.bytes.get(&origin).copied().unwrap_or(0)
    }

    /// Forgets every origin whose incarnation is older than `current(server)` (its server
    /// restarted: the old stream has ended), held messages included. Returns how many held
    /// messages were dropped.
    pub(crate) fn prune_stale(&mut self, current: impl Fn(ServerId) -> Option<Incarnation>) -> u64 {
        let stale: Vec<OriginId> = self
            .next
            .keys()
            .chain(self.floor.keys())
            .filter(|o| current(o.server).is_some_and(|i| o.incarnation < i))
            .copied()
            .collect();
        let mut dropped = 0;
        for origin in stale {
            self.next.remove(&origin);
            self.floor.remove(&origin);
            self.first.remove(&origin);
            self.gap_since.remove(&origin);
            self.bytes.remove(&origin);
            dropped += self.pending.remove(&origin).map_or(0, |p| p.len() as u64);
            dropped += self.blocked.remove(&origin).map_or(0, |b| b.len() as u64);
        }
        dropped
    }

    /// Forgets the stream of every origin whose server is not `reachable` and that holds no
    /// pending or blocked message, keeping its `next` as its `floor` (see the module docs).
    /// Returns how many origins were forgotten.
    pub(crate) fn forget_unreachable(&mut self, reachable: impl Fn(ServerId) -> bool) -> u64 {
        let idle: Vec<(OriginId, u64)> = self
            .next
            .iter()
            .filter(|(o, _)| {
                !reachable(o.server)
                    && !self.pending.contains_key(o)
                    && !self.blocked.contains_key(o)
            })
            .map(|(&o, &next)| (o, next))
            .collect();
        for &(origin, next) in &idle {
            self.next.remove(&origin);
            self.gap_since.remove(&origin);
            self.first.remove(&origin);
            self.floor.insert(origin, next);
        }
        idle.len() as u64
    }

    /// Every origin with buffer state (a stream or a floor).
    #[cfg(test)]
    pub(crate) fn origins(&self) -> BTreeSet<OriginId> {
        self.next.keys().chain(self.floor.keys()).copied().collect()
    }

    /// Moves pending messages to `blocked` in order (skipping a gap older than `gap_timeout_ms`)
    /// and releases every blocked head whose dependency `log` has applied and whose origin's server
    /// is `visible` (dropping heads blocked longer than `dep_timeout_ms`).
    pub(crate) fn release(
        &mut self,
        log: &Log,
        visible: &BTreeSet<ServerId>,
        now_mono_ns: u64,
        gap_timeout_ms: u64,
        dep_timeout_ms: u64,
    ) -> Released {
        let mut out = Released::default();
        if self.pending.is_empty() && self.blocked.is_empty() {
            return out;
        }
        let gap_ns = gap_timeout_ms.saturating_mul(1_000_000);
        let dep_ns = dep_timeout_ms.saturating_mul(1_000_000);
        let origins: Vec<OriginId> = self
            .pending
            .keys()
            .chain(self.blocked.keys())
            .copied()
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        for origin in origins {
            // A held origin never times out; after its hold the timeouts count from the hold's end.
            let wait = Wait {
                held: self.held(origin.server),
                from: self.timeouts_from(origin),
                now: now_mono_ns,
            };
            self.drain_pending(origin, wait, gap_ns, &mut out);
            let shown = visible.contains(&origin.server);
            self.drain_blocked(origin, log, shown, wait, dep_ns, &mut out);
        }
        out
    }

    fn drain_pending(&mut self, origin: OriginId, wait: Wait, gap_ns: u64, out: &mut Released) {
        let Some(pending) = self.pending.get_mut(&origin) else {
            return;
        };
        let now = wait.now;
        let next = self.next.entry(origin).or_insert(1);
        while let Some(entry) = pending.first_entry() {
            let seq = *entry.key();
            if seq != *next {
                let since = *self.gap_since.entry(origin).or_insert(now);
                if wait.held || now.saturating_sub(since.max(wait.from)) < gap_ns {
                    break;
                }
                // `offer` keeps pending seqs below `next + cap`: the skip is bounded.
                out.gaps_skipped += 1;
            }
            self.gap_since.remove(&origin);
            let m = entry.remove();
            // `offer` never accepts `u64::MAX`; saturating all the same.
            *next = seq.saturating_add(1);
            self.blocked
                .entry(origin)
                .or_default()
                .insert(seq, (m, now));
        }
        if self.first.get(&origin).is_some_and(|&f| f < *next) {
            self.first.remove(&origin);
        }
        if pending.is_empty() {
            self.pending.remove(&origin);
            self.gap_since.remove(&origin);
        }
    }

    fn drain_blocked(
        &mut self,
        origin: OriginId,
        log: &Log,
        shown: bool,
        wait: Wait,
        dep_ns: u64,
        out: &mut Released,
    ) {
        let Some(blocked) = self.blocked.get_mut(&origin) else {
            return;
        };
        let now = wait.now;
        let mut freed = 0;
        while let Some(head) = blocked.first_entry() {
            let (m, since) = head.get();
            let applied = m.after_seq == 0 || log.is_applied(origin, m.after_seq);
            if applied && shown {
                let m = head.remove().0;
                freed += m.payload_bytes();
                out.delivered.push(m);
            } else if !wait.held && now.saturating_sub((*since).max(wait.from)) >= dep_ns {
                freed += head.remove().0.payload_bytes();
                if applied {
                    out.hidden_timeouts += 1;
                } else {
                    out.dep_timeouts += 1;
                }
            } else {
                break;
            }
        }
        if blocked.is_empty() {
            self.blocked.remove(&origin);
        }
        if let Some(bytes) = self.bytes.get_mut(&origin) {
            *bytes = bytes.saturating_sub(freed);
            if *bytes == 0 {
                self.bytes.remove(&origin);
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use ircu3_core::event::{Event, Payload};
    use ircu3_core::hlc::Stamp;
    use ircu3_core::ids::{Incarnation, ServerId, SessionId};
    use ircu3_core::state::State;

    use super::*;
    use crate::io::{MAX_MSG_TEXT_BYTES, MsgKind, MsgTarget};

    const MS: u64 = 1_000_000;
    const GAP: u64 = 2_000;
    const DEP: u64 = 10_000;

    fn o(s: u32) -> OriginId {
        OriginId {
            server: ServerId(s),
            incarnation: Incarnation(7),
        }
    }

    fn msg(origin: OriginId, msg_seq: u64, after_seq: u64) -> Message {
        Message {
            origin,
            msg_seq,
            stamp: Stamp {
                wall_ms: 1_000u64.saturating_add(msg_seq),
                counter: 0,
                server: origin.server,
                incarnation: origin.incarnation,
            },
            after_seq,
            from: SessionId(1),
            target: MsgTarget::Channel("#c".into()),
            kind: MsgKind::Privmsg,
            text: format!("m{msg_seq}"),
            tags: BTreeMap::new(),
        }
    }

    fn probe(origin: OriginId, seq: u64) -> Event {
        Event {
            origin,
            seq,
            stamp: Stamp {
                wall_ms: 100 + seq,
                counter: 0,
                server: origin.server,
                incarnation: origin.incarnation,
            },
            session: None,
            payload: Payload::Probe { value: seq },
        }
    }

    fn seqs(r: &Released) -> Vec<(u32, u64)> {
        r.delivered
            .iter()
            .map(|m| (m.origin.server.0, m.msg_seq))
            .collect()
    }

    fn release(b: &mut MsgBuf, log: &Log, ms: u64) -> Released {
        let every: BTreeSet<ServerId> = (0..16).map(ServerId).collect();
        b.release(log, &every, ms * MS, GAP, DEP)
    }

    fn empty_log() -> Log {
        Log::new(State::new())
    }

    #[test]
    fn a_stream_starting_at_its_first_message_is_released_at_once() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        assert_eq!(b.offer(msg(o(2), 1, 0)), Offered::New);
        assert_eq!(seqs(&release(&mut b, &log, 0)), vec![(2, 1)]);
        assert_eq!(b.offer(msg(o(2), 1, 0)), Offered::Duplicate);
        assert_eq!(b.offer(msg(o(2), 2, 0)), Offered::New);
        assert_eq!(seqs(&release(&mut b, &log, 0)), vec![(2, 2)]);
    }

    /// The first message seen from an origin may have overtaken earlier ones: it waits for them
    /// like for any gap, and they are delivered once each, in order, before it.
    #[test]
    fn a_first_message_late_is_delivered_before_the_one_that_overtook_it() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        assert_eq!(b.offer_at(msg(o(2), 3, 0), 0), Offered::New);
        assert_eq!(b.offer_at(msg(o(2), 4, 0), 5 * MS), Offered::New);
        assert!(release(&mut b, &log, 10).delivered.is_empty());
        assert_eq!(b.offer_at(msg(o(2), 2, 0), 20 * MS), Offered::New);
        assert!(release(&mut b, &log, 20).delivered.is_empty());
        assert_eq!(b.offer_at(msg(o(2), 1, 0), 30 * MS), Offered::New);
        assert_eq!(b.offer_at(msg(o(2), 1, 0), 31 * MS), Offered::Duplicate);
        assert_eq!(
            seqs(&release(&mut b, &log, 30)),
            vec![(2, 1), (2, 2), (2, 3), (2, 4)]
        );
        for seq in 1..=4 {
            assert_eq!(b.offer(msg(o(2), seq, 0)), Offered::Duplicate);
        }
    }

    /// What the first message seen may have overtaken and that does not come within the gap
    /// timeout is skipped; arriving later it is a duplicate, so nothing comes out of order.
    #[test]
    fn a_stream_start_gives_up_on_what_it_overtook_after_the_gap_timeout() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        assert_eq!(b.offer_at(msg(o(2), 5, 0), 100 * MS), Offered::New);
        assert!(release(&mut b, &log, 100 + GAP - 1).delivered.is_empty());
        let r = release(&mut b, &log, 100 + GAP);
        assert_eq!((seqs(&r), r.gaps_skipped), (vec![(2, 5)], 1));
        assert_eq!(b.offer(msg(o(2), 4, 0)), Offered::Duplicate);
        assert_eq!(b.offer(msg(o(2), 6, 0)), Offered::New);
        assert_eq!(seqs(&release(&mut b, &log, 100 + GAP)), vec![(2, 6)]);
    }

    /// A stream starting above its origin's first message waits for at most `cap` messages
    /// below it, and its window reaches `cap` above it until it was released.
    #[test]
    fn a_stream_start_waits_for_at_most_cap_below_it() {
        let (mut b, log) = (MsgBuf::with_cap(4), empty_log());
        assert_eq!(b.offer(msg(o(2), 10, 0)), Offered::New);
        assert_eq!(b.offer(msg(o(2), 5, 0)), Offered::Duplicate);
        assert_eq!(b.offer(msg(o(2), 14, 0)), Offered::OutOfWindow);
        assert_eq!(b.offer(msg(o(2), 13, 0)), Offered::New);
        assert_eq!(b.offer(msg(o(2), 7, 0)), Offered::New);
        assert_eq!(b.offer(msg(o(2), 6, 0)), Offered::New);
        assert_eq!(b.held_len(), 4);
        // 6 and 7 in order, then the gap 8-9 is waited for.
        assert_eq!(seqs(&release(&mut b, &log, 0)), vec![(2, 6), (2, 7)]);
        let r = release(&mut b, &log, GAP);
        assert_eq!((seqs(&r), r.gaps_skipped), (vec![(2, 10)], 1));
        // Past the start, the window counts from `next` (11) again.
        assert_eq!(b.offer(msg(o(2), 15, 0)), Offered::OutOfWindow);
        assert_eq!(b.offer(msg(o(2), 11, 0)), Offered::New);
    }

    /// A message overtaken in the middle of a stream waits behind the gap and comes in order.
    #[test]
    fn a_middle_message_late_is_delivered_in_order() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        b.offer(msg(o(2), 1, 0));
        assert_eq!(seqs(&release(&mut b, &log, 0)), vec![(2, 1)]);
        assert_eq!(b.offer(msg(o(2), 3, 0)), Offered::New);
        assert!(release(&mut b, &log, 1).delivered.is_empty());
        assert_eq!(b.offer(msg(o(2), 2, 0)), Offered::New);
        assert_eq!(seqs(&release(&mut b, &log, 2)), vec![(2, 2), (2, 3)]);
        assert_eq!(b.offer(msg(o(2), 2, 0)), Offered::Duplicate);
    }

    /// A stream whose start is overtaken while its origin is not visible here (a heal) keeps the
    /// order once the origin is shown.
    #[test]
    fn a_first_message_late_while_hidden_comes_first_once_shown() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        let none = BTreeSet::new();
        let shown = BTreeSet::from([ServerId(2)]);
        b.offer(msg(o(2), 2, 0));
        b.offer(msg(o(2), 3, 0));
        assert!(b.release(&log, &none, MS, GAP, DEP).delivered.is_empty());
        b.offer(msg(o(2), 1, 0));
        assert!(
            b.release(&log, &none, 2 * MS, GAP, DEP)
                .delivered
                .is_empty()
        );
        let r = b.release(&log, &shown, 3 * MS, GAP, DEP);
        assert_eq!(seqs(&r), vec![(2, 1), (2, 2), (2, 3)]);
    }

    #[test]
    fn duplicates_are_dropped_while_pending_and_after_release() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        assert_eq!(b.offer(msg(o(2), 1, 0)), Offered::New);
        assert_eq!(b.offer(msg(o(2), 3, 0)), Offered::New);
        assert_eq!(b.offer(msg(o(2), 3, 0)), Offered::Duplicate);
        assert_eq!(b.offer(msg(o(2), 1, 0)), Offered::Duplicate);
        assert_eq!(seqs(&release(&mut b, &log, 0)), vec![(2, 1)]);
        assert_eq!(b.offer(msg(o(2), 1, 0)), Offered::Duplicate);
        assert_eq!(b.offer(msg(o(2), 3, 0)), Offered::Duplicate);
    }

    #[test]
    fn fifo_per_origin_out_of_order_arrival() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        b.offer(msg(o(2), 1, 0));
        b.offer(msg(o(3), 1, 0));
        b.offer(msg(o(2), 4, 0));
        b.offer(msg(o(2), 3, 0));
        assert_eq!(seqs(&release(&mut b, &log, 0)), vec![(2, 1), (3, 1)]);
        b.offer(msg(o(2), 2, 0));
        assert_eq!(
            seqs(&release(&mut b, &log, 1)),
            vec![(2, 2), (2, 3), (2, 4)]
        );
    }

    #[test]
    fn gap_is_skipped_after_the_gap_timeout() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        b.offer(msg(o(2), 1, 0));
        b.offer(msg(o(2), 3, 0));
        b.offer(msg(o(2), 4, 0));
        assert_eq!(seqs(&release(&mut b, &log, 100)), vec![(2, 1)]);
        // The gap timer starts when the gap is first seen (t = 100 ms).
        assert!(release(&mut b, &log, 2_099).delivered.is_empty());
        let r = release(&mut b, &log, 2_100);
        assert_eq!(seqs(&r), vec![(2, 3), (2, 4)]);
        assert_eq!(r.gaps_skipped, 1);
        // The skipped message is lost: arriving late it is a duplicate.
        assert_eq!(b.offer(msg(o(2), 2, 0)), Offered::Duplicate);
    }

    #[test]
    fn gap_timer_restarts_for_a_new_gap() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        b.offer(msg(o(2), 1, 0));
        b.offer(msg(o(2), 3, 0));
        release(&mut b, &log, 0);
        b.offer(msg(o(2), 2, 0));
        assert_eq!(seqs(&release(&mut b, &log, 1_000)), vec![(2, 2), (2, 3)]);
        b.offer(msg(o(2), 5, 0));
        assert!(release(&mut b, &log, 2_500).delivered.is_empty());
        assert!(release(&mut b, &log, 4_499).delivered.is_empty());
        assert_eq!(seqs(&release(&mut b, &log, 4_500)), vec![(2, 5)]);
    }

    #[test]
    fn held_until_after_seq_applied() {
        let (mut b, mut log) = (MsgBuf::default(), empty_log());
        b.offer(msg(o(2), 1, 2));
        b.offer(msg(o(2), 2, 0));
        // FIFO: the second waits behind the first although it has no dependency.
        assert!(release(&mut b, &log, 0).delivered.is_empty());
        log.insert(probe(o(2), 1));
        assert!(release(&mut b, &log, 1).delivered.is_empty());
        log.insert(probe(o(2), 2));
        assert_eq!(seqs(&release(&mut b, &log, 2)), vec![(2, 1), (2, 2)]);
    }

    #[test]
    fn dependency_timeout_drops_the_head() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        b.offer(msg(o(2), 1, 3));
        assert!(release(&mut b, &log, 0).delivered.is_empty());
        b.offer(msg(o(2), 2, 0));
        assert!(release(&mut b, &log, 9_999).delivered.is_empty());
        let r = release(&mut b, &log, 10_000);
        assert_eq!(r.dep_timeouts, 1);
        assert_eq!(seqs(&r), vec![(2, 2)]);
    }

    /// A message whose origin's server is not visible yet (a heal this node has not made visible,
    /// while the sender's server already shows the target) waits for it, in order and without
    /// holding up other origins; past the dependency timeout it is dropped.
    #[test]
    fn a_hidden_origin_waits_until_visible() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        let only = |s: &[u32]| s.iter().copied().map(ServerId).collect::<BTreeSet<_>>();
        b.offer(msg(o(2), 1, 0));
        b.offer(msg(o(2), 2, 0));
        b.offer(msg(o(3), 1, 0));
        let r = b.release(&log, &only(&[1, 3]), 0, GAP, DEP);
        assert_eq!(seqs(&r), vec![(3, 1)]);
        assert!(
            b.release(&log, &only(&[1, 3]), 9_999 * MS, GAP, DEP)
                .delivered
                .is_empty()
        );
        let r = b.release(&log, &only(&[1, 2, 3]), 9_999 * MS, GAP, DEP);
        assert_eq!(seqs(&r), vec![(2, 1), (2, 2)]);
        // Never visible: dropped at the timeout, counted apart from unmet dependencies.
        b.offer(msg(o(2), 3, 0));
        b.release(&log, &only(&[1]), 10_000 * MS, GAP, DEP);
        let r = b.release(&log, &only(&[1]), 20_000 * MS, GAP, DEP);
        assert_eq!(
            (r.delivered.len(), r.hidden_timeouts, r.dep_timeouts),
            (0, 1, 0)
        );
        assert_eq!(b.held_len(), 0);
    }

    #[test]
    fn cap_drops_the_newest() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        // Blocked behind an unmet dependency, so nothing drains.
        for seq in 1..=MSG_CAP as u64 {
            assert_eq!(b.offer(msg(o(2), seq, 99)), Offered::New);
        }
        // Pending and blocked both count.
        assert!(release(&mut b, &log, 0).delivered.is_empty());
        assert_eq!(b.offer(msg(o(2), MSG_CAP as u64 + 1, 0)), Offered::Overflow);
        // Other origins are unaffected.
        assert_eq!(b.offer(msg(o(3), 1, 0)), Offered::New);
        // Dropped, not marked seen: offered again once there is room.
        let r = release(&mut b, &log, 10_000);
        assert_eq!(r.dep_timeouts, MSG_CAP as u64);
        assert_eq!(b.offer(msg(o(2), MSG_CAP as u64 + 1, 0)), Offered::New);
    }

    /// A message from `origin` whose text is `len` bytes.
    fn sized(origin: OriginId, msg_seq: u64, after_seq: u64, len: usize) -> Message {
        Message {
            text: "x".repeat(len),
            ..msg(origin, msg_seq, after_seq)
        }
    }

    #[test]
    fn byte_cap_drops_the_newest() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        let size = MAX_MSG_TEXT_BYTES;
        let fit = MSG_ORIGIN_BYTES / size;
        assert!(fit < MSG_CAP, "the byte cap binds before the count cap");
        // Blocked behind an unmet dependency, so nothing drains.
        for seq in 1..=fit as u64 {
            assert_eq!(b.offer(sized(o(2), seq, 99, size)), Offered::New);
        }
        assert!(release(&mut b, &log, 0).delivered.is_empty());
        let over = fit as u64 + 1;
        assert_eq!(b.offer(sized(o(2), over, 0, size)), Offered::Overflow);
        // A smaller one still fits in what is left.
        let left = MSG_ORIGIN_BYTES - fit * size;
        assert_eq!(b.offer(sized(o(2), over, 0, left)), Offered::New);
        // Other origins are unaffected.
        assert_eq!(b.offer(sized(o(3), 1, 0, size)), Offered::New);
        // Released or dropped messages give their bytes back.
        let r = release(&mut b, &log, 10_000);
        assert_eq!(r.dep_timeouts, fit as u64);
        assert_eq!(seqs(&r), vec![(2, over), (3, 1)]);
        assert_eq!(b.held_bytes(o(2)), 0);
        assert_eq!(b.offer(sized(o(2), over + 1, 0, size)), Offered::New);
        assert_eq!(b.held_bytes(o(2)), size);
    }

    #[test]
    fn seq_beyond_the_window_is_dropped_not_skipped_to() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        b.offer(msg(o(2), 1, 0));
        release(&mut b, &log, 0);
        // `next` is 2: the window is [2, 2 + MSG_CAP).
        let edge = 2 + MSG_CAP as u64;
        assert_eq!(b.offer(msg(o(2), edge, 0)), Offered::OutOfWindow);
        assert_eq!(b.offer(msg(o(2), u64::MAX - 1, 0)), Offered::OutOfWindow);
        assert_eq!(b.offer(msg(o(2), edge - 1, 0)), Offered::New);
        // The largest allowed skip, once the gap timer (started at 1 ms) runs out.
        assert!(release(&mut b, &log, 1).delivered.is_empty());
        let r = release(&mut b, &log, 2_001);
        assert_eq!((seqs(&r), r.gaps_skipped), (vec![(2, edge - 1)], 1));
        // The window moved with `next`.
        assert_eq!(b.offer(msg(o(2), edge, 0)), Offered::New);
    }

    #[test]
    fn seq_u64_max_is_refused_and_the_one_below_does_not_overflow() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        assert_eq!(b.offer(msg(o(2), u64::MAX, 0)), Offered::OutOfWindow);
        assert_eq!(b.offer(msg(o(2), u64::MAX - 1, 0)), Offered::New);
        // A first message far ahead waits the gap timeout for what it may have overtaken.
        assert!(release(&mut b, &log, 0).delivered.is_empty());
        assert_eq!(seqs(&release(&mut b, &log, GAP)), vec![(2, u64::MAX - 1)]);
        assert_eq!(b.offer(msg(o(2), u64::MAX - 1, 0)), Offered::Duplicate);
        assert_eq!(b.offer(msg(o(2), u64::MAX, 0)), Offered::OutOfWindow);
        assert!(release(&mut b, &log, 1).delivered.is_empty());
    }

    #[test]
    fn prune_drops_every_origin_of_an_older_incarnation() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        let old = o(2);
        let new = OriginId {
            incarnation: Incarnation(8),
            ..old
        };
        b.offer(msg(old, 1, 9));
        b.offer(msg(old, 3, 0));
        release(&mut b, &log, 0);
        b.offer(msg(o(3), 1, 9));
        b.offer(msg(new, 1, 9));
        let current = |s: ServerId| (s == ServerId(2)).then_some(Incarnation(8));
        assert_eq!(b.prune_stale(current), 2, "two held messages dropped");
        assert_eq!(b.origins(), BTreeSet::from([new, o(3)]));
        assert_eq!(b.held_bytes(old), 0);
        // Pruning again finds nothing.
        assert_eq!(b.prune_stale(current), 0);
    }

    /// A restarted server's stream starts from 1 again: its first message, overtaken, still comes
    /// first, and the old incarnation's state does not count.
    #[test]
    fn a_new_incarnation_waits_for_its_first_message() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        let new = OriginId {
            incarnation: Incarnation(8),
            ..o(2)
        };
        for seq in 1..=3 {
            b.offer(msg(o(2), seq, 0));
        }
        assert_eq!(seqs(&release(&mut b, &log, 0)).len(), 3);
        b.prune_stale(|_| Some(Incarnation(8)));
        assert_eq!(b.offer(msg(new, 2, 0)), Offered::New);
        assert!(release(&mut b, &log, 1).delivered.is_empty());
        assert_eq!(b.offer(msg(new, 1, 0)), Offered::New);
        assert_eq!(seqs(&release(&mut b, &log, 2)), vec![(2, 1), (2, 2)]);
    }

    /// Every origin's server is unreachable.
    fn none_reachable(_: ServerId) -> bool {
        false
    }

    #[test]
    fn cap_is_a_parameter() {
        let (mut b, log) = (MsgBuf::with_cap(4), empty_log());
        for seq in 1..=4 {
            assert_eq!(b.offer(msg(o(2), seq, 99)), Offered::New);
        }
        assert_eq!(b.offer(msg(o(2), 5, 0)), Offered::Overflow);
        assert!(release(&mut b, &log, 0).delivered.is_empty());
        release(&mut b, &log, 10_000);
        // `next` is 5: the window is [5, 9).
        assert_eq!(b.offer(msg(o(2), 9, 0)), Offered::OutOfWindow);
        assert_eq!(b.offer(msg(o(2), 8, 0)), Offered::New);
    }

    #[test]
    fn idle_unreachable_origin_restarts_its_stream_above_the_floor() {
        let (mut b, log) = (MsgBuf::with_cap(4), empty_log());
        b.offer(msg(o(2), 1, 0));
        b.offer(msg(o(2), 2, 0));
        assert_eq!(seqs(&release(&mut b, &log, 0)), vec![(2, 1), (2, 2)]);
        // Without a reset, a message far ahead is outside the window.
        assert_eq!(b.offer(msg(o(2), 50, 0)), Offered::OutOfWindow);
        // Reachable origins are kept.
        assert_eq!(b.forget_unreachable(|_| true), 0);
        assert_eq!(b.offer(msg(o(2), 50, 0)), Offered::OutOfWindow);
        assert_eq!(b.forget_unreachable(none_reachable), 1);
        // Released before the reset and flooded again late: still a duplicate.
        assert_eq!(b.offer(msg(o(2), 1, 0)), Offered::Duplicate);
        assert_eq!(b.offer(msg(o(2), 2, 0)), Offered::Duplicate);
        // The first one above the floor restarts the stream, however far ahead, waiting the gap
        // timeout for up to `cap` messages it may have overtaken.
        assert_eq!(b.offer(msg(o(2), 50, 0)), Offered::New);
        assert!(release(&mut b, &log, 1).delivered.is_empty());
        assert_eq!(b.offer(msg(o(2), 45, 0)), Offered::Duplicate);
        assert_eq!(b.offer(msg(o(2), 49, 0)), Offered::New);
        assert_eq!(seqs(&release(&mut b, &log, GAP)), vec![(2, 49), (2, 50)]);
        assert_eq!(b.offer(msg(o(2), 51, 0)), Offered::New);
        // 50 was released: 48 would come out of order.
        assert_eq!(b.offer(msg(o(2), 48, 0)), Offered::Duplicate);
        assert_eq!(seqs(&release(&mut b, &log, GAP)), vec![(2, 51)]);
        // The window applies again from the new `next`.
        assert_eq!(b.offer(msg(o(2), 56, 0)), Offered::OutOfWindow);
        // Forgetting an already forgotten origin is a no-op.
        assert_eq!(b.forget_unreachable(none_reachable), 1);
        assert_eq!(b.forget_unreachable(none_reachable), 0);
    }

    #[test]
    fn floor_covers_skipped_messages_too() {
        let (mut b, log) = (MsgBuf::with_cap(4), empty_log());
        b.offer(msg(o(2), 1, 0));
        b.offer(msg(o(2), 3, 0));
        release(&mut b, &log, 0);
        assert_eq!(seqs(&release(&mut b, &log, 2_000)), vec![(2, 3)]);
        b.forget_unreachable(none_reachable);
        // 2 was skipped (lost); arriving after the reset it must not restart the stream below
        // what was already delivered.
        assert_eq!(b.offer(msg(o(2), 2, 0)), Offered::Duplicate);
        assert_eq!(b.offer(msg(o(2), 3, 0)), Offered::Duplicate);
        assert_eq!(b.offer(msg(o(2), 4, 0)), Offered::New);
    }

    #[test]
    fn origin_holding_messages_is_not_reset() {
        let (mut b, log) = (MsgBuf::with_cap(4), empty_log());
        // Blocked behind an unmet dependency.
        b.offer(msg(o(2), 1, 9));
        // Pending behind a gap.
        b.offer(msg(o(3), 1, 0));
        b.offer(msg(o(3), 3, 0));
        release(&mut b, &log, 0);
        assert_eq!(b.forget_unreachable(none_reachable), 0);
        assert_eq!(b.offer(msg(o(2), 50, 0)), Offered::OutOfWindow);
        assert_eq!(b.offer(msg(o(3), 50, 0)), Offered::OutOfWindow);
        // Once drained (dependency and gap timeouts), they are reset.
        let r = release(&mut b, &log, 10_000);
        assert_eq!((seqs(&r), r.dep_timeouts), (vec![(3, 3)], 1));
        assert_eq!(b.forget_unreachable(none_reachable), 2);
        assert_eq!(b.offer(msg(o(2), 50, 0)), Offered::New);
        assert_eq!(b.offer(msg(o(3), 50, 0)), Offered::New);
    }

    #[test]
    fn floor_is_dropped_with_its_incarnation() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        b.offer(msg(o(2), 1, 0));
        release(&mut b, &log, 0);
        b.forget_unreachable(none_reachable);
        assert_eq!(b.origins(), BTreeSet::from([o(2)]), "the floor is state");
        let current = |_: ServerId| Some(Incarnation(8));
        assert_eq!(b.prune_stale(current), 0);
        assert_eq!(b.origins(), BTreeSet::new());
    }

    // ---- Peer positions ----

    /// [`MsgBuf::offer_with`] at monotonic time `ms` with the peers' position `low`.
    fn offer_low(b: &mut MsgBuf, m: Message, ms: u64, low: u64) -> Offered {
        b.offer_with(m, ms * MS, Some(low))
    }

    /// A stream whose first message is at the peers' position has nothing to wait for: released at once, and
    /// what follows comes in order.
    #[test]
    fn a_first_message_at_the_peers_position_is_released_at_once() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        assert!(!b.knows(o(2)));
        assert_eq!(offer_low(&mut b, msg(o(2), 42, 0), 0, 42), Offered::New);
        assert!(b.knows(o(2)));
        assert_eq!(seqs(&release(&mut b, &log, 0)), vec![(2, 42)]);
        assert_eq!(b.offer(msg(o(2), 43, 0)), Offered::New);
        assert_eq!(seqs(&release(&mut b, &log, 1)), vec![(2, 43)]);
        assert_eq!(b.offer(msg(o(2), 42, 0)), Offered::Duplicate);
        // Without the position, the same first message waits the gap timeout.
        let mut without = MsgBuf::default();
        assert_eq!(without.offer(msg(o(2), 42, 0)), Offered::New);
        assert!(release(&mut without, &log, GAP - 1).delivered.is_empty());
        assert_eq!(seqs(&release(&mut without, &log, GAP)), vec![(2, 42)]);
    }

    /// A first message above the peers' position waits for the messages between, and only for those: one that
    /// arrives within the gap timeout is delivered in its place, before the first; past the timeout the rest of the
    /// gap is skipped, never more than down to the position.
    #[test]
    fn a_first_message_above_the_peers_position_waits_down_to_it_only() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        assert_eq!(offer_low(&mut b, msg(o(2), 8, 0), 0, 5), Offered::New);
        assert!(release(&mut b, &log, 1).delivered.is_empty());
        // Below the position: no link brings it, and the stream does not wait for it.
        assert_eq!(b.offer(msg(o(2), 4, 0)), Offered::Duplicate);
        // Within the gap: nothing is lost, everything comes in order.
        assert_eq!(b.offer_at(msg(o(2), 5, 0), 10 * MS), Offered::New);
        assert_eq!(b.offer_at(msg(o(2), 6, 0), 11 * MS), Offered::New);
        assert_eq!(
            seqs(&release(&mut b, &log, 11)),
            vec![(2, 5), (2, 6)],
            "7 is still awaited"
        );
        assert!(release(&mut b, &log, GAP - 1).delivered.is_empty());
        let r = release(&mut b, &log, GAP + 11);
        assert_eq!((seqs(&r), r.gaps_skipped), (vec![(2, 8)], 1));
        assert_eq!(b.offer(msg(o(2), 7, 0)), Offered::Duplicate);
    }

    /// Every message between the position and the first one that arrives within the gap timeout is delivered, in
    /// order, once each, and the stream is released as soon as the last of them is in.
    #[test]
    fn nothing_between_the_peers_position_and_the_first_message_is_lost() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        assert_eq!(offer_low(&mut b, msg(o(2), 10, 0), 0, 7), Offered::New);
        for (seq, ms) in [(9, 100), (7, 200), (7, 300), (8, 400)] {
            b.offer_at(msg(o(2), seq, 0), ms * MS);
        }
        assert_eq!(
            seqs(&release(&mut b, &log, 400)),
            vec![(2, 7), (2, 8), (2, 9), (2, 10)]
        );
        let r = release(&mut b, &log, 10 * GAP);
        assert_eq!((r.delivered.len(), r.gaps_skipped), (0, 0));
    }

    /// A first message below the peers' position (no link sends one) starts its stream as without positions, so it
    /// is not lost; a position of 1 is no position.
    #[test]
    fn a_first_message_below_the_peers_position_starts_as_without_it() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        assert_eq!(offer_low(&mut b, msg(o(2), 3, 0), 0, 9), Offered::New);
        assert!(release(&mut b, &log, GAP - 1).delivered.is_empty());
        assert_eq!(b.offer(msg(o(2), 1, 0)), Offered::New);
        assert_eq!(b.offer(msg(o(2), 2, 0)), Offered::New);
        assert_eq!(
            seqs(&release(&mut b, &log, GAP - 1)),
            vec![(2, 1), (2, 2), (2, 3)]
        );
        assert_eq!(offer_low(&mut b, msg(o(3), 4, 0), 0, 1), Offered::New);
        assert_eq!(b.offer(msg(o(3), 1, 0)), Offered::New);
        assert_eq!(
            seqs(&release(&mut b, &log, 0)),
            vec![(3, 1)],
            "2 and 3 awaited"
        );
    }

    /// Positions are only for an origin without state: a stream goes on from its `next`, a forgotten one from its
    /// `floor`, whatever the peers say.
    #[test]
    fn peer_positions_do_not_override_a_stream_or_a_floor() {
        let (mut b, log) = (MsgBuf::with_cap(4), empty_log());
        b.offer(msg(o(2), 1, 0));
        assert_eq!(seqs(&release(&mut b, &log, 0)), vec![(2, 1)]);
        // A running stream: the position is not looked at, 3 waits for 2.
        assert_eq!(offer_low(&mut b, msg(o(2), 3, 0), 1, 3), Offered::New);
        assert!(release(&mut b, &log, 1).delivered.is_empty());
        assert_eq!(b.offer(msg(o(2), 2, 0)), Offered::New);
        assert_eq!(seqs(&release(&mut b, &log, 2)), vec![(2, 2), (2, 3)]);
        // A forgotten stream restarts from its floor (4), not from a higher position.
        assert_eq!(b.forget_unreachable(none_reachable), 1);
        assert!(b.knows(o(2)));
        assert_eq!(offer_low(&mut b, msg(o(2), 6, 0), 3, 6), Offered::New);
        assert!(release(&mut b, &log, 3).delivered.is_empty());
        assert_eq!(b.offer(msg(o(2), 4, 0)), Offered::New);
        assert_eq!(b.offer(msg(o(2), 5, 0)), Offered::New);
        assert_eq!(
            seqs(&release(&mut b, &log, 4)),
            vec![(2, 4), (2, 5), (2, 6)]
        );
    }

    /// Positions that arrive after a stream started cut its wait short, down to the lowest message held: what arrived
    /// still comes, in order, and nothing that never arrived is waited for below the position.
    #[test]
    fn later_positions_shorten_a_waiting_stream() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        assert_eq!(b.offer_at(msg(o(2), 9, 0), 0), Offered::New);
        assert_eq!(b.offer_at(msg(o(2), 6, 0), MS), Offered::New);
        assert_eq!(b.waiting(), vec![o(2)]);
        // 6 is held: the raise stops there; 6 goes at once, 7 and 8 are still awaited.
        b.raise_start(o(2), 9);
        assert_eq!(seqs(&release(&mut b, &log, 1)), vec![(2, 6)]);
        assert_eq!(b.offer(msg(o(2), 3, 0)), Offered::Duplicate);
        assert_eq!(b.offer(msg(o(2), 7, 0)), Offered::New);
        assert_eq!(b.offer(msg(o(2), 8, 0)), Offered::New);
        let r = release(&mut b, &log, 2);
        assert_eq!(
            (seqs(&r), r.gaps_skipped),
            (vec![(2, 7), (2, 8), (2, 9)], 0)
        );
        assert_eq!(b.waiting(), Vec::<OriginId>::new());
        // Nothing held below the first message: a raise to it releases the stream at once, a lower one does not, and
        // a raise never moves `next` down.
        assert_eq!(b.offer_at(msg(o(3), 5, 0), 0), Offered::New);
        b.raise_start(o(3), 4);
        assert!(release(&mut b, &log, 1).delivered.is_empty(), "4 may come");
        b.raise_start(o(3), 2);
        b.raise_start(o(3), 5);
        let r = release(&mut b, &log, 1);
        assert_eq!((seqs(&r), r.gaps_skipped), (vec![(3, 5)], 0));
        // A running stream is not moved.
        b.raise_start(o(3), 50);
        assert_eq!(b.offer(msg(o(3), 6, 0)), Offered::New);
        assert_eq!(seqs(&release(&mut b, &log, 2)), vec![(3, 6)]);
    }

    /// What this buffer tells its peers: per origin its `next`, or the `floor` of a forgotten stream.
    #[test]
    fn positions_are_next_and_floor() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        b.offer(msg(o(2), 1, 0));
        b.offer(msg(o(2), 2, 0));
        b.offer(msg(o(3), 5, 0));
        release(&mut b, &log, 0);
        assert_eq!(
            b.positions().collect::<Vec<_>>(),
            vec![(o(2), 3), (o(3), 1)],
            "o(3) waits for 1..=4"
        );
        b.forget_unreachable(|s| s != ServerId(2));
        assert_eq!(
            b.positions().collect::<BTreeSet<_>>(),
            BTreeSet::from([(o(2), 3), (o(3), 1)])
        );
    }

    // ---- Holds ----

    fn set(s: &[u32]) -> BTreeSet<ServerId> {
        s.iter().copied().map(ServerId).collect()
    }

    /// Messages of a held server wait past the gap and dependency timeouts and are released in order once its
    /// server is visible.
    #[test]
    fn a_held_origin_waits_past_the_timeouts_and_is_released_in_order() {
        let (mut b, mut log) = (MsgBuf::default(), empty_log());
        let (none, shown) = (set(&[1]), set(&[1, 2]));
        assert_eq!(b.set_hold(&set(&[2]), &none, 0, MSG_HOLD_BYTES), 0);
        // 1 depends on an event not applied yet, 3 waits behind a gap.
        assert_eq!(b.offer_at(msg(o(2), 1, 1), 0), Offered::New);
        assert_eq!(b.offer_at(msg(o(2), 3, 0), 0), Offered::New);
        for at in [GAP, DEP, 10 * DEP] {
            b.set_hold(&set(&[2]), &none, at * MS, MSG_HOLD_BYTES);
            let r = b.release(&log, &none, at * MS, GAP, DEP);
            assert_eq!(r, Released::default(), "held at {at} ms");
        }
        assert_eq!(b.offer_at(msg(o(2), 2, 0), 10 * DEP * MS), Offered::New);
        log.insert(probe(o(2), 1));
        // The heal: the server is visible, the hold ends.
        let end = 10 * DEP + 1;
        assert_eq!(b.set_hold(&set(&[]), &shown, end * MS, MSG_HOLD_BYTES), 0);
        let r = b.release(&log, &shown, end * MS, GAP, DEP);
        assert_eq!(seqs(&r), vec![(2, 1), (2, 2), (2, 3)]);
        assert_eq!(
            (r.gaps_skipped, r.dep_timeouts, r.hidden_timeouts),
            (0, 0, 0)
        );
    }

    /// Once a hold ends the timeouts count from its end, not from when the messages arrived.
    #[test]
    fn timeouts_count_from_the_end_of_the_hold() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        let (none, shown) = (set(&[1]), set(&[1, 2]));
        b.set_hold(&set(&[2]), &none, 0, MSG_HOLD_BYTES);
        b.offer_at(msg(o(2), 1, 0), 0);
        b.offer_at(msg(o(2), 3, 9), 0);
        b.set_hold(&set(&[2]), &none, 60_000 * MS, MSG_HOLD_BYTES);
        b.set_hold(&set(&[]), &shown, 60_001 * MS, MSG_HOLD_BYTES);
        let r = b.release(&log, &shown, 60_001 * MS, GAP, DEP);
        assert_eq!(seqs(&r), vec![(2, 1)]);
        // The gap before 3 is skipped a gap timeout after the hold ended.
        let r = b.release(&log, &shown, (60_001 + GAP - 1) * MS, GAP, DEP);
        assert_eq!(r.gaps_skipped, 0);
        let r = b.release(&log, &shown, (60_001 + GAP) * MS, GAP, DEP);
        assert_eq!(r.gaps_skipped, 1);
        // 3's dependency never comes: dropped a dependency timeout after it entered `blocked`.
        let r = b.release(&log, &shown, (60_001 + GAP + DEP - 1) * MS, GAP, DEP);
        assert_eq!(r.dep_timeouts, 0);
        let r = b.release(&log, &shown, (60_001 + GAP + DEP) * MS, GAP, DEP);
        assert_eq!(r.dep_timeouts, 1);
        assert_eq!(b.held_len(), 0);
    }

    /// A message blocked on its dependency through a hold times out a dependency timeout after the hold ended.
    #[test]
    fn a_dependency_waited_for_through_a_hold_times_out_after_it() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        let (none, shown) = (set(&[1]), set(&[1, 2]));
        b.set_hold(&set(&[2]), &none, 0, MSG_HOLD_BYTES);
        b.offer_at(msg(o(2), 1, 9), 0);
        assert_eq!(b.release(&log, &none, 0, GAP, DEP), Released::default());
        b.set_hold(&set(&[]), &shown, 60_000 * MS, MSG_HOLD_BYTES);
        let r = b.release(&log, &shown, (60_000 + DEP - 1) * MS, GAP, DEP);
        assert_eq!(r, Released::default());
        let r = b.release(&log, &shown, (60_000 + DEP) * MS, GAP, DEP);
        assert_eq!((r.dep_timeouts, b.held_len()), (1, 0));
    }

    /// A server that leaves the hold without becoming visible (a netsplit removed its users) has its held messages
    /// dropped and counted; arriving again they are duplicates, so none comes late.
    #[test]
    fn a_hold_ending_without_visibility_drops_and_counts() {
        let (mut b, log) = (MsgBuf::default(), empty_log());
        let none = set(&[1]);
        b.set_hold(&set(&[2, 3]), &none, 0, MSG_HOLD_BYTES);
        b.offer_at(msg(o(2), 1, 0), 0);
        b.offer_at(msg(o(2), 3, 0), 0);
        b.offer_at(msg(o(3), 1, 0), 0);
        assert!(b.release(&log, &none, MS, GAP, DEP).delivered.is_empty());
        assert_eq!(b.set_hold(&set(&[3]), &none, 2 * MS, MSG_HOLD_BYTES), 2);
        assert_eq!(b.held_len(), 1, "the other held server keeps its message");
        for seq in [1, 2, 3] {
            assert_eq!(b.offer(msg(o(2), seq, 0)), Offered::Duplicate, "{seq}");
        }
        assert_eq!(b.offer(msg(o(2), 4, 0)), Offered::New);
    }

    /// A held server is bounded by bytes over all its origins, not by the per-origin count, bytes and window: past
    /// the hold cap its oldest messages go, reported as the first overflow of the hold once.
    #[test]
    fn a_held_server_drops_its_oldest_past_the_hold_cap() {
        let (mut b, mut log) = (MsgBuf::with_cap(4), empty_log());
        let none = set(&[1]);
        let size = 100;
        let cap = 10 * size;
        b.set_hold(&set(&[2]), &none, 0, cap);
        // Twelve messages blocked behind an unmet dependency: more than `cap` (4) and than the hold cap (10).
        for seq in 1..=12 {
            assert_eq!(b.offer(sized(o(2), seq, 99, size)), Offered::New, "{seq}");
        }
        assert_eq!(b.held_len(), 10);
        assert_eq!(b.held_bytes(o(2)), cap);
        let overflow = |server, dropped, first| HoldOverflow {
            server: ServerId(server),
            dropped,
            first,
        };
        assert_eq!(b.take_hold_overflow(), vec![overflow(2, 2, true)]);
        assert_eq!(b.offer(sized(o(2), 13, 99, size)), Offered::New);
        assert_eq!(b.take_hold_overflow(), vec![overflow(2, 1, false)]);
        assert!(b.take_hold_overflow().is_empty());
        // The oldest went: 4..=13 remain, and 1..=3 are duplicates now.
        assert_eq!(b.offer(sized(o(2), 3, 99, size)), Offered::Duplicate);
        for seq in 1..=99 {
            log.insert(probe(o(2), seq));
        }
        let shown = set(&[1, 2]);
        b.set_hold(&set(&[]), &shown, MS, cap);
        let r = b.release(&log, &shown, MS, GAP, DEP);
        assert_eq!(seqs(&r), (4..=13).map(|s| (2, s)).collect::<Vec<_>>());
    }

    /// A held stream with a gap keeps accepting past the per-origin window: the window grows with what it holds.
    #[test]
    fn a_held_stream_with_a_gap_is_not_cut_by_the_window() {
        let (mut b, log) = (MsgBuf::with_cap(4), empty_log());
        let (none, shown) = (set(&[1]), set(&[1, 2]));
        b.set_hold(&set(&[2]), &none, 0, MSG_HOLD_BYTES);
        b.offer(msg(o(2), 1, 0));
        // 2 is lost on the way; 3.. keep coming.
        for seq in 3..=20 {
            assert_eq!(b.offer(msg(o(2), seq, 0)), Offered::New, "{seq}");
        }
        let end = 10 * DEP;
        b.set_hold(&set(&[]), &shown, end * MS, MSG_HOLD_BYTES);
        let r = b.release(&log, &shown, end * MS, GAP, DEP);
        assert_eq!(seqs(&r), vec![(2, 1)]);
        let r = b.release(&log, &shown, (end + GAP) * MS, GAP, DEP);
        assert_eq!(seqs(&r), (3..=20).map(|s| (2, s)).collect::<Vec<_>>());
        assert_eq!(r.gaps_skipped, 1);
    }
}
