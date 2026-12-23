//! Flooded client messages: sending, receiving, flooding and releasing.

use std::collections::BTreeMap;
use std::sync::Arc;

use ircu3_core::ids::{Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::state::{Membership, State, User};

use super::{MAX_FUTURE_SKEW_MS, Node};
use crate::frame::{Frame, MsgPosition, MsgPositions};
use crate::io::{
    AtRelease, LinkId, Message, MsgKind, MsgTarget, Output, msg_shape_ok, msg_within_limits,
};
use crate::liveness::Liveness;
use crate::msgbuf::{Offered, Released};

/// Messages released before a later event of the current `handle` call ([`Node::release_before_insert`]).
#[derive(Debug, Clone, Default)]
pub(super) struct Early {
    /// In release order (per origin in `msg_seq` order), each with the index in the call's inserted events of the
    /// first one it came before (`Output::Deliver::before`).
    delivered: Vec<(Message, u32)>,
    /// Per released message (`origin`, `msg_seq`), what the state held for it at its release.
    seen: BTreeMap<(OriginId, u64), Seen>,
}

/// What the state held for an early released message.
#[derive(Debug, Clone)]
struct Seen {
    from: SessionId,
    sender: Option<User>,
    /// For a channel target, its key and the members this server owns (shared by the messages released together).
    members: Option<(String, Arc<Members>)>,
}

type Members = BTreeMap<SessionId, Membership>;

impl Node {
    /// Releases buffered messages whose turn has come, whose dependency is applied and whose
    /// origin's server is visible, as `Deliver` outputs. Servers shown to clients but not visible
    /// here are held first (`msgbuf.rs`, "Holds"): nothing of theirs times out until the heal, and
    /// what a hold dropped is counted and, at the first drop of a hold at its cap, reported.
    ///
    /// What `release_before_insert` released earlier in the call comes first. Where a later event of
    /// the call changed what the state held for such a message (it removed the sender, or removed a
    /// member of the target channel that this server owns or changed its status), what it held is kept
    /// until the next call ([`Node::at_release`]).
    pub(super) fn release_messages(&mut self) {
        let hold = self.held_servers();
        let cap = usize::try_from(self.cfg.msg_hold_max_bytes).unwrap_or(usize::MAX);
        self.counters.msg_hold_dropped +=
            self.msgbuf
                .set_hold(&hold, &self.visible, self.now.mono_ns, cap);
        self.report_hold_overflow();
        let released = self.release_ready();
        let early = std::mem::take(&mut self.early);
        self.at_release = changed_since(self.log.state(), self.me.server, early.seen);
        for (message, before) in early.delivered {
            self.out.push(Output::Deliver {
                message,
                before: Some(before),
            });
        }
        for message in released {
            self.out.push(Output::Deliver {
                message,
                before: None,
            });
        }
    }

    /// Before an event goes into the log: releases what is ready now, so a message is released at its
    /// place in the order, before an event of the same call that comes after it (its sender's `QUIT`,
    /// `NICK` or `PART`, a `KICK` of a recipient), and notes its sender and, for a channel, the members
    /// this server owns, as the state has them now. The `Deliver` outputs still come at the end of the
    /// call, after `StateChanged` (`release_messages`).
    pub(super) fn release_before_insert(&mut self) {
        let released = self.release_ready();
        if released.is_empty() {
            return;
        }
        let state = self.log.state();
        let me = self.me.server;
        let mut members: BTreeMap<&str, Arc<Members>> = BTreeMap::new();
        for m in &released {
            let members = match &m.target {
                MsgTarget::Channel(key) => {
                    let own = members
                        .entry(key.as_str())
                        .or_insert_with(|| Arc::new(own_members(state, me, key)));
                    Some((key.clone(), Arc::clone(own)))
                }
                _ => None,
            };
            let seen = Seen {
                from: m.from,
                sender: state.users.get(&m.from).cloned(),
                members,
            };
            self.early.seen.insert((m.origin, m.msg_seq), seen);
        }
        // The index the next inserted event takes in `StateChanged::inserted`.
        let before = u32::try_from(self.changes.inserted.len()).unwrap_or(u32::MAX);
        self.early
            .delivered
            .extend(released.into_iter().map(|m| (m, before)));
    }

    /// `MsgBuf::release` with this node's log, visible set and timeouts, its counters counted.
    fn release_ready(&mut self) -> Vec<Message> {
        let Released {
            delivered,
            gaps_skipped,
            dep_timeouts,
            hidden_timeouts,
        } = self.msgbuf.release(
            &self.log,
            &self.visible,
            self.now.mono_ns,
            self.cfg.msg_gap_timeout_ms,
            self.cfg.msg_dep_timeout_ms,
        );
        self.counters.msg_gaps_skipped += gaps_skipped;
        self.counters.msg_dep_timeouts += dep_timeouts;
        self.counters.msg_hidden_timeouts += hidden_timeouts;
        delivered
    }

    /// What the state held for message `m`, delivered by the latest `handle` call, when it was
    /// released, where a later event of that call changed it: a `QUIT` right after a `PRIVMSG`, a
    /// service's pseudo-user introduced, sending one `NOTICE` and quit at once, a `KICK` of a
    /// recipient. `None` when nothing it depends on changed, and from the next call on.
    pub fn at_release(&self, m: &Message) -> Option<&AtRelease> {
        self.at_release.get(&(m.origin, m.msg_seq))
    }

    /// Counts the messages the hold cap dropped and reports the first drop of each hold.
    fn report_hold_overflow(&mut self) {
        for o in self.msgbuf.take_hold_overflow() {
            self.counters.msg_hold_overflow += o.dropped;
            if o.first {
                self.out.push(Output::HeldMessagesDropped {
                    server: o.server,
                    dropped: o.dropped,
                    cap_bytes: self.cfg.msg_hold_max_bytes,
                });
            }
        }
    }

    /// `Input::SendMessage`: stamp, deliver locally at once, then flood. The
    /// message depends on every own event created so far (`after_seq`), so no receiver shows
    /// it before the state it was sent in.
    pub(super) fn on_send_message(
        &mut self,
        from: SessionId,
        target: MsgTarget,
        kind: MsgKind,
        text: String,
        tags: BTreeMap<String, String>,
    ) {
        // A backstop: the irc layer bounds what it sends. Receivers would close the link.
        if !msg_within_limits(&text, &tags) || !msg_shape_ok(kind, &target) {
            self.counters.msg_local_dropped += 1;
            return;
        }
        let msg_seq = self.own.next_msg_seq;
        self.own.next_msg_seq += 1;
        let message = Message {
            origin: self.me,
            msg_seq,
            stamp: self.hlc.now(self.now.wall_ms),
            after_seq: self.own.next_seq - 1,
            from,
            target,
            kind,
            text,
            tags,
        };
        let frame = Frame::Message(message.clone());
        self.out.push(Output::Deliver {
            message,
            before: None,
        });
        self.flood_message(&frame, None);
    }

    /// A message frame from a peer: validated like an event (a member origin, a stamp of that
    /// origin, at most `MAX_FUTURE_SKEW_MS` ahead, an incarnation not above it) and for size
    /// (`msg_within_limits`) and `msg_seq < u64::MAX`, observed by the HLC, deduplicated and, if
    /// new, flooded on. Echoes of own messages are dropped, and so are messages of an origin
    /// older than its server's self-confirmed incarnation (`Liveness::confirmed_origin`;
    /// counted, the link stays up: a peer may forward them in good
    /// faith). Senders' permissions are not re-checked: the origin's irc layer decided; nor is `from`: the irc layer may only display it.
    pub(super) fn on_message(&mut self, from: LinkId, m: Message) {
        if !msg_within_limits(&m.text, &m.tags) {
            self.close(from, "message too large".into());
            return;
        }
        if m.msg_seq == u64::MAX {
            self.close(from, "bad msg_seq".into());
            return;
        }
        if !msg_shape_ok(m.kind, &m.target) {
            self.close(from, "bad message target".into());
            return;
        }
        if self.network.member_by_id(m.origin.server).is_none() {
            // A former member's message is dropped; the link stays up.
            if !self.known_servers.contains(&m.origin.server) {
                self.unknown_origin(from);
            }
            return;
        }
        if m.stamp.origin() != m.origin {
            self.close(from, "stamp origin mismatch".into());
            return;
        }
        if m.stamp.wall_ms > self.now.wall_ms.saturating_add(MAX_FUTURE_SKEW_MS) {
            self.close(from, "stamp too far in future".into());
            return;
        }
        if self.implausible(m.origin, m.stamp.wall_ms) {
            self.close(from, "implausible incarnation".into());
            return;
        }
        if m.origin == self.me {
            return;
        }
        if self
            .current_incarnation(m.origin.server)
            .is_some_and(|i| m.origin.incarnation < i)
        {
            self.counters.msg_stale += 1;
            return;
        }
        self.hlc.observe(&m.stamp);
        let frame = Frame::Message(m.clone());
        let peers_low = if self.msgbuf.knows(m.origin) {
            None
        } else {
            self.peers_low(m.origin)
        };
        match self.msgbuf.offer_with(m, self.now.mono_ns, peers_low) {
            Offered::New => self.flood_message(&frame, Some(from)),
            Offered::Duplicate => self.counters.msg_duplicates += 1,
            Offered::Overflow => self.counters.msg_overflow += 1,
            Offered::OutOfWindow => self.counters.msg_out_of_window += 1,
        }
        self.report_hold_overflow();
    }

    /// Tick, after step 1: drops buffered messages of origins older than their server's
    /// current incarnation (the server restarted; its old stream has ended).
    pub(super) fn prune_stale_messages(&mut self) {
        let (me, liveness) = (self.me, &self.liveness);
        let dropped = self
            .msgbuf
            .prune_stale(|server| current_incarnation(me, liveness, server));
        self.counters.msg_stale += dropped;
    }

    /// Tick, after step 1: forgets the message stream of every origin whose server is now
    /// unreachable and that holds no message, so its stream restarts after the heal even if this
    /// node missed more than a window's worth of it (`MsgBuf::forget_unreachable`).
    pub(super) fn forget_unreachable_streams(&mut self) {
        let reachable = self.liveness.reachable();
        self.msgbuf
            .forget_unreachable(|server| reachable.contains(&server));
    }

    /// The lowest position for `origin` over every established link (`msgbuf.rs`, "Peer positions"): a link without
    /// one counts as 1. `None` when that is 1, or there is no established link.
    fn peers_low(&self, origin: OriginId) -> Option<u64> {
        self.links
            .values()
            .filter(|l| l.hello.is_some())
            .map(|l| {
                l.msg_positions
                    .as_ref()
                    .and_then(|p| p.get(origin))
                    .unwrap_or(1)
            })
            .min()
            .filter(|&low| low > 1)
    }

    /// This node's message stream positions for its peers (frame kind 14): its own next `msg_seq`, and per origin of
    /// a current member it buffers messages of, the lowest `msg_seq` it may still take as new. An origin older than
    /// its server's current incarnation is left out: its stream has ended.
    pub(super) fn msg_positions(&self) -> MsgPositions {
        let own = MsgPosition {
            origin: self.me,
            next: self.own.next_msg_seq,
        };
        let others = self
            .msgbuf
            .positions()
            .filter(|(o, _)| {
                o.server != self.me.server
                    && self.network.member_by_id(o.server).is_some()
                    && self
                        .current_incarnation(o.server)
                        .is_none_or(|i| o.incarnation >= i)
            })
            .map(|(origin, next)| MsgPosition { origin, next });
        MsgPositions::new(std::iter::once(own).chain(others))
    }

    /// A peer's message stream positions arrived: every stream that still waits for messages below its first one
    /// waits no longer for those no link can bring now (`MsgBuf::raise_start`).
    pub(super) fn on_msg_positions(&mut self) {
        for origin in self.msgbuf.waiting() {
            if let Some(low) = self.peers_low(origin) {
                self.msgbuf.raise_start(origin, low);
            }
        }
    }

    /// Sends this node's message stream positions on `link` (protocol 3 on: when the peer's Hello arrived, or after a
    /// switch).
    pub(super) fn send_msg_positions(&mut self, link: LinkId) {
        let positions = self.msg_positions();
        self.send(link, &Frame::MsgPositions(positions));
    }

    fn current_incarnation(&self, server: ServerId) -> Option<Incarnation> {
        current_incarnation(self.me, &self.liveness, server)
    }

    /// Sends a message frame on every established link except `except`, in ascending `LinkId`.
    pub(super) fn flood_message(&mut self, frame: &Frame, except: Option<LinkId>) {
        self.broadcast(frame, except);
    }
}

/// The current incarnation of `server`: `me`'s own for itself, else the one `liveness` confirmed
/// by the server itself: its direct Hello or its own `ServerRestarted` (H1). A beacon guess or an
/// other applied event does not count.
fn current_incarnation(me: OriginId, liveness: &Liveness, server: ServerId) -> Option<Incarnation> {
    if server == me.server {
        Some(me.incarnation)
    } else {
        liveness.confirmed_origin(server).map(|o| o.incarnation)
    }
}

/// The members of channel `key` that server `me` owns, with their status.
fn own_members(state: &State, me: ServerId, key: &str) -> Members {
    let Some(channel) = state.channels.get(key) else {
        return Members::new();
    };
    channel
        .members
        .iter()
        .filter(|(s, _)| state.users.get(s).is_some_and(|u| u.owner.server == me))
        .map(|(s, m)| (*s, *m))
        .collect()
}

/// Of `seen`, what `state` (after the call) no longer holds: a sender it removed, a channel's own members of which
/// one left or changed its status.
fn changed_since(
    state: &State,
    me: ServerId,
    seen: BTreeMap<(OriginId, u64), Seen>,
) -> BTreeMap<(OriginId, u64), AtRelease> {
    let mut now: BTreeMap<String, Members> = BTreeMap::new();
    seen.into_iter()
        .filter_map(|(id, s)| {
            let sender = s.sender.filter(|_| !state.users.contains_key(&s.from));
            let members = s.members.and_then(|(key, then)| {
                let current = now
                    .entry(key)
                    .or_insert_with_key(|key| own_members(state, me, key));
                let changed = then
                    .iter()
                    .any(|(session, m)| current.get(session) != Some(m));
                changed.then(|| (*then).clone())
            });
            (sender.is_some() || members.is_some()).then_some((id, AtRelease { sender, members }))
        })
        .collect()
}
