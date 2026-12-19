//! Message ids on the state changes a Hydra connection is shown (`JOIN`, `PART`, `QUIT`, `KICK`, `MODE`, `NICK`,
//! `TOPIC` and the rest of a view flush), so a client can apply each change once, from whichever of its connections
//! delivers it first. A change that only a standby saw during a takeover is then not lost, and one seen on both is
//! not applied twice.
//!
//! The id must be the same on every server that shows the change to a connection of the session. View lines are
//! computed from the state, not carried by events, so the id is derived from the replicated event that caused the
//! change and from the change itself: per flush (or per step of a flush that shows its events one by one), every
//! event among its events is recorded against the users and channels it names (`view::Scope`), and an event that
//! changes more than it names (a `Partition`, a `Merge`, a config) against everything. A line takes the last such event
//! naming one of its users or channels, else the last one naming everything. Its id is a hash of that event's id (with
//! the op's index when the step is one op of a P10 batch of several), the line's content (its stamp left out: an
//! unhinted line is stamped with the local time) and its position among the wire lines it renders to.
//!
//! Every server applies the same events in the same order. Live events are shown one at a time
//! (`server/delivery.rs`, "in-order views"), so every server gives such a change the same id however its reads
//! grouped the events. A flush that shows the net change of its events (a heal, a burst, a rebuild) attributes it to
//! its last event; a server that took the same events in one by one shows them under their own ids, which costs the
//! client nothing but the deduplication of those lines. A change no event explains (visibility alone, the server's
//! view of a split) gets no id: it is not the same change on another server.

use std::collections::BTreeMap;

use ircu3_core::event::Event;
use ircu3_core::ids::{OriginId, SessionId};
use ircu3_core::rules::casefold_rfc1459;

use crate::diff::{ClientLine, Prefix};
use crate::line::IrcLine;
use crate::view::ShownView;
use crate::view::scope::Scope;

/// Domain separation of the id hash.
const CONTEXT: &str = "ircu3 hydra view msgid v1";

/// An event's id: its origin and sequence number.
type EventId = (OriginId, u64);

/// The causes of one flush's changes.
#[derive(Debug, Default)]
pub(crate) struct Anchors {
    /// The last event naming each user, with its position in the flush.
    users: BTreeMap<SessionId, (usize, EventId)>,
    /// The last event naming each channel (`State::channels` keys).
    channels: BTreeMap<String, (usize, EventId)>,
    /// The last event that may change more than it names.
    global: Option<(usize, EventId)>,
    /// The index of the op shown, when the flush step is one op of a P10 batch of several: two ops of one batch may
    /// make the same line.
    part: Option<u32>,
}

impl Anchors {
    pub(crate) fn of_events(events: &[Event]) -> Anchors {
        let mut a = Anchors::default();
        for (i, e) in events.iter().enumerate() {
            let id = (i, (e.origin, e.seq));
            match Scope::of_events(std::slice::from_ref(e)) {
                Some(scope) => {
                    for s in scope.named {
                        a.users.insert(s, id);
                    }
                    for c in scope.channels.into_keys() {
                        a.channels.insert(c, id);
                    }
                }
                None => a.global = Some(id),
            }
        }
        a
    }

    /// [`Anchors::of_events`] of one op, at index `part`, of a P10 batch of several ops.
    pub(crate) fn with_part(mut self, part: Option<u32>) -> Anchors {
        self.part = part;
        self
    }

    /// The event `line` is attributed to, if any; `nicks` finds the users the line names (the views it goes between).
    fn cause(&self, nicks: &BTreeMap<String, SessionId>, line: &ClientLine) -> Option<EventId> {
        let (users, channel) = subjects(line);
        let mut best = self.global;
        let mut consider = |c: Option<&(usize, EventId)>| {
            if let Some(&c) = c
                && best.is_none_or(|b| c.0 > b.0)
            {
                best = Some(c);
            }
        };
        for nick in users {
            if let Some(s) = nicks.get(&casefold_rfc1459(nick)) {
                consider(self.users.get(s));
            }
        }
        if let Some(ch) = channel {
            consider(self.channels.get(&casefold_rfc1459(ch)));
        }
        best.map(|(_, id)| id)
    }

    /// Tags the wire lines of `line` (rendered as `wire`) with their ids: `msgid` on each, distinct per position.
    pub(crate) fn tag(
        &self,
        nicks: &BTreeMap<String, SessionId>,
        line: &ClientLine,
        wire: &mut [IrcLine],
    ) {
        let Some((origin, seq)) = self.cause(nicks, line) else {
            return;
        };
        let content = format!("{:?}", without_stamp(line));
        for (i, l) in wire.iter_mut().enumerate() {
            let mut h = blake3::Hasher::new();
            h.update(CONTEXT.as_bytes());
            h.update(&origin.server.0.to_be_bytes());
            h.update(&origin.incarnation.0.to_be_bytes());
            h.update(&seq.to_be_bytes());
            if let Some(part) = self.part {
                h.update(b"op");
                h.update(&part.to_be_bytes());
            }
            h.update(content.as_bytes());
            h.update(&(i as u64).to_be_bytes());
            let hex = h.finalize().to_hex();
            l.tags
                .insert("msgid".to_string(), Some(format!("v{}", &hex[..24])));
        }
    }
}

/// The users of `views` by folded nick: who a line between them can name.
pub(crate) fn nicks_of(views: &[&ShownView]) -> BTreeMap<String, SessionId> {
    views
        .iter()
        .flat_map(|v| v.users.iter())
        .map(|(s, u)| (casefold_rfc1459(&u.nick), *s))
        .collect()
}

/// The nick of a user prefix.
fn nick(p: &Prefix) -> Option<&str> {
    match p {
        Prefix::User { nick, .. } => Some(nick.as_str()),
        Prefix::Server => None,
    }
}

/// The nicks and the channel a line is about.
fn subjects(line: &ClientLine) -> (Vec<&str>, Option<&str>) {
    match line {
        ClientLine::Nick { who, new_nick, .. } => (
            nick(who).into_iter().chain([new_nick.as_str()]).collect(),
            None,
        ),
        ClientLine::Join { who, channel, .. }
        | ClientLine::SelfJoin { who, channel, .. }
        | ClientLine::Part { who, channel, .. } => (nick(who).into_iter().collect(), Some(channel)),
        ClientLine::Kick {
            by,
            channel,
            target,
            ..
        } => (
            nick(by).into_iter().chain([target.as_str()]).collect(),
            Some(channel),
        ),
        ClientLine::Mode { by, channel, .. } | ClientLine::Topic { by, channel, .. } => {
            (nick(by).into_iter().collect(), Some(channel))
        }
        ClientLine::Quit { who, .. }
        | ClientLine::Account { who, .. }
        | ClientLine::Away { who, .. }
        | ClientLine::Realname { who, .. }
        | ClientLine::HostChange { who, .. } => (nick(who).into_iter().collect(), None),
    }
}

/// `line` with its stamp zeroed: an unhinted line is stamped with the local time.
fn without_stamp(line: &ClientLine) -> ClientLine {
    let mut l = line.clone();
    match &mut l {
        ClientLine::Nick { at_ms, .. }
        | ClientLine::Join { at_ms, .. }
        | ClientLine::SelfJoin { at_ms, .. }
        | ClientLine::Part { at_ms, .. }
        | ClientLine::Kick { at_ms, .. }
        | ClientLine::Quit { at_ms, .. }
        | ClientLine::Mode { at_ms, .. }
        | ClientLine::Topic { at_ms, .. }
        | ClientLine::Account { at_ms, .. }
        | ClientLine::Away { at_ms, .. }
        | ClientLine::Realname { at_ms, .. }
        | ClientLine::HostChange { at_ms, .. } => *at_ms = 0,
    }
    l
}
