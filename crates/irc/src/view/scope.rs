//! Narrowed view flushes: what a batch of events may have changed, and each client's views cut
//! down to that.
//!
//! A full flush projects every client's whole view and diffs it against what it was shown: work in the size of every
//! view, for every event. Most events name what they change: an `AWAY` its user, a `JOIN` its user and channel. A
//! [`Scope`] collects what the events name; [`Narrow::narrow`] then gives, per client, either nothing to do (the
//! events touch nothing it sees), or two small views — what it was shown and what it should be shown, restricted to the
//! channels and users the events may have changed — whose [`diff`](crate::diff::diff) is the diff of the whole views,
//! or `Full` (the client's own user changed, or its channels did: project the whole view).
//!
//! Why the restricted diff equals the whole one: every step of the diff looks at a channel or user only to tell what
//! changed about it, so channels and users left out (unchanged in both views) add no line, given that
//! - every user whose record, membership or member status may have changed is in the restriction (named by an event,
//!   or a member whose status differs in a channel whose statuses may all have changed), and with it every channel of
//!   the client that it is (or was) a member of, so "still shown", "gone" and the re-joins of a host change see all of
//!   its channels;
//! - whether a user is in the whole target view is decided on the whole view (a user parted from one channel but still
//!   in another is not quit);
//! - every actor (kicker, mode setter, topic setter) is named, so its prefix is looked up as on the whole views;
//! - the client's own channels are the same in both views (else `Full`), so no channel is joined or left;
//! - a channel shown `+d` or `+z` whose derived modes changed is looked at too: a member the client is not shown (a
//!   delayed join) may have quit without naming it.
//!
//! Anything else — a merge, a partition, a config or rules change, a visibility change, a P10 burst or nick
//! collision, a G-line, a Hydra change, more than [`MAX_NAMED`] users — is unscoped (`Scope::of_events` gives `None`)
//! and every client takes the full flush. Debug builds check every narrowed client against the full flush
//! (`server/delivery.rs`).

use std::borrow::Cow;
use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::event::{Event, ModeChange, Payload, ServiceAct};
use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::netconfig::NetSettings;
use ircu3_core::p10::{P10Op, P10Source};
use ircu3_core::rules::{self, casefold_rfc1459};
use ircu3_core::state::{Channel, Membership, State};

use super::{ShownChannel, ShownView, channel_header, derived_modes, member_shown, shown_user};

/// Named users above which a batch is not narrowed: every client would check each against its view.
pub const MAX_NAMED: usize = 512;

/// What a batch of events may have changed, when every event names it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Scope {
    /// Users whose record, memberships or member status the events may have changed, and the actors.
    pub named: BTreeSet<SessionId>,
    /// Channels (`State::channels` keys) whose name, modes, topic or lists the events may have changed; `true`: also
    /// the status of members that are not named (a `CLEARMODE`, a P10 mode, a P10 `JOIN` whose TS wipes the channel).
    pub channels: BTreeMap<String, bool>,
}

impl Scope {
    /// The scope of `events`, or `None` when one of them may change more than it names.
    pub fn of_events(events: &[Event]) -> Option<Scope> {
        let mut scope = Scope::default();
        for e in events {
            if !scope.add(&e.payload) {
                return None;
            }
        }
        (scope.named.len() <= MAX_NAMED).then_some(scope)
    }

    fn name(&mut self, session: SessionId) {
        self.named.insert(session);
    }

    fn source(&mut self, by: P10Source) {
        if let P10Source::User(s) = by {
            self.name(s);
        }
    }

    fn channel(&mut self, name: &str, whole: bool) {
        let all = self.channels.entry(casefold_rfc1459(name)).or_default();
        *all |= whole;
    }

    fn targets(&mut self, changes: &[ModeChange]) {
        for c in changes {
            if let ModeChange::Op { target, .. } | ModeChange::Voice { target, .. } = c {
                self.name(*target);
            }
        }
    }

    /// False if `payload` may change what it does not name.
    fn add(&mut self, payload: &Payload) -> bool {
        match payload {
            // A TLS fingerprint is never shown to clients.
            Payload::Probe { .. }
            | Payload::ServerReloaded { .. }
            | Payload::UserTlsFingerprint { .. } => {}
            Payload::UserConnect { session, .. }
            | Payload::UserRegister { session, .. }
            | Payload::UserIntroduce { session, .. }
            | Payload::HydraIntroduce { session, .. }
            | Payload::NickChange { session, .. }
            | Payload::UserQuit { session, .. }
            | Payload::UserAway { session, .. }
            | Payload::UserMode { session, .. }
            | Payload::UserAccount { session, .. }
            | Payload::UserSilence { session, .. }
            | Payload::UserRealname { session, .. }
            | Payload::ResumeToken { session, .. }
            | Payload::ResumeHold { session, .. }
            | Payload::ResumeTake { session, .. }
            | Payload::ResumeExpire { session, .. } => self.name(*session),
            Payload::UserKill {
                session, target, ..
            } => {
                self.name(*session);
                self.name(*target);
            }
            Payload::ChannelJoin {
                session, channel, ..
            }
            | Payload::ChannelPart {
                session, channel, ..
            }
            | Payload::ChannelTopic {
                session, channel, ..
            }
            | Payload::ChannelReveal { session, channel } => {
                self.name(*session);
                self.channel(channel, false);
            }
            Payload::ChannelKick {
                session,
                channel,
                target,
                ..
            }
            | Payload::ChannelInvite {
                session,
                channel,
                target,
            } => {
                self.name(*session);
                self.name(*target);
                self.channel(channel, false);
            }
            Payload::ChannelMode {
                session,
                channel,
                changes,
            }
            | Payload::OperMode {
                session,
                channel,
                changes,
            } => {
                self.name(*session);
                self.targets(changes);
                self.channel(channel, false);
            }
            Payload::ClearMode {
                session, channel, ..
            } => {
                self.name(*session);
                self.channel(channel, true);
            }
            Payload::P10Ops { ops } => return ops.iter().all(|op| self.add_p10(op)),
            Payload::ServiceAct { act, .. } => return self.add_service_act(act),
            _ => return false,
        }
        true
    }

    /// As [`Scope::add`] for a service member's server-sourced act. Its modes may wipe what they do not name (a
    /// forced mode, a `CLEARMODE`) and a G-line removes whom it matches: not narrowed; nor is a burst join, whose
    /// modes are a forced mode's.
    fn add_service_act(&mut self, act: &ServiceAct) -> bool {
        match act {
            ServiceAct::Kill { target, .. } => self.name(*target),
            ServiceAct::Kick {
                channel, target, ..
            }
            | ServiceAct::Invite { channel, target } => {
                self.name(*target);
                self.channel(channel, false);
            }
            ServiceAct::Topic { channel, .. } => self.channel(channel, false),
            ServiceAct::UserOpMode { target, .. } => self.name(*target),
            // No view shows jupes or S-lines.
            ServiceAct::Jupe { .. } | ServiceAct::Sline { .. } => {}
            ServiceAct::Mode { .. }
            | ServiceAct::OpMode { .. }
            | ServiceAct::ModeTs { .. }
            | ServiceAct::OpModeTs { .. }
            | ServiceAct::ClearMode { .. }
            | ServiceAct::Gline { .. }
            | ServiceAct::BurstJoin { .. } => return false,
        }
        true
    }

    /// As [`Scope::add`] for one op of a P10 batch (`apply_p10`). A nick introduction or change may kill
    /// the holder of the nick (a collision): not narrowed.
    fn add_p10(&mut self, op: &P10Op) -> bool {
        match op {
            // No view shows a TLS fingerprint.
            P10Op::EndOfBurst { .. } | P10Op::TlsFingerprint { .. } => {}
            P10Op::Quit { session, .. }
            | P10Op::UserMode { session, .. }
            | P10Op::Away { session, .. }
            | P10Op::Silence { session, .. }
            | P10Op::PartAll { session } => self.name(*session),
            P10Op::Kill { by, target, .. } => {
                self.source(*by);
                self.name(*target);
            }
            P10Op::UserOpMode { target, .. } | P10Op::Account { target, .. } => {
                self.name(*target);
            }
            P10Op::Part {
                session, channel, ..
            } => {
                self.name(*session);
                self.channel(channel, false);
            }
            // A TS older than the channel's wipes its modes and every member's status.
            P10Op::Join {
                session,
                channel,
                ts,
            } => {
                self.name(*session);
                self.channel(channel, ts.is_some());
            }
            P10Op::Create {
                session, channel, ..
            } => {
                self.name(*session);
                self.channel(channel, true);
            }
            P10Op::Kick {
                by,
                channel,
                target,
                ..
            } => {
                self.source(*by);
                self.name(*target);
                self.channel(channel, false);
            }
            P10Op::Mode {
                by,
                channel,
                changes,
                ..
            }
            | P10Op::OpMode {
                by,
                channel,
                changes,
            } => {
                self.source(*by);
                self.targets(changes);
                self.channel(channel, true);
            }
            P10Op::ClearMode { by, channel, .. } => {
                self.source(*by);
                self.channel(channel, true);
            }
            P10Op::Topic { by, channel, .. } => {
                self.source(*by);
                self.channel(channel, false);
            }
            P10Op::Invite {
                by,
                target,
                channel,
            } => {
                self.name(*by);
                self.name(*target);
                self.channel(channel, false);
            }
            _ => return false,
        }
        true
    }
}

/// One client's narrowed flush.
#[derive(Debug)]
pub enum Narrowed {
    /// Nothing the client sees changed.
    Unchanged,
    /// Diff these instead of the whole views, then [`Partial::patch`] the shown view.
    Partial(Partial),
    /// Project and diff the whole view.
    Full,
}

/// What a client was shown and should be shown, restricted to what the events may have changed.
#[derive(Debug)]
pub struct Partial {
    pub shown: ShownView,
    pub target: ShownView,
    /// The users of the restriction (the client included): their entries and memberships in `target` replace the
    /// shown ones.
    ids: BTreeSet<SessionId>,
    /// The channels whose own fields the events may have changed: `target` has them whole (the others' topic and
    /// lists are left out of both views).
    touched: BTreeSet<String>,
}

impl Partial {
    /// Bring the whole shown `view` to the whole target: the restricted parts replaced by the target's.
    pub fn patch(self, view: &mut ShownView) {
        for (key, t) in self.target.channels {
            let Some(c) = view.channels.get_mut(&key) else {
                continue;
            };
            for id in &self.ids {
                match t.members.get(id) {
                    Some(m) => {
                        c.members.insert(*id, *m);
                    }
                    None => {
                        c.members.remove(id);
                    }
                }
            }
            if self.touched.contains(&key) {
                let members = std::mem::take(&mut c.members);
                *c = ShownChannel { members, ..t };
            } else {
                c.was_deljoins = t.was_deljoins;
                c.tls_insecure = t.tls_insecure;
            }
        }
        let mut users = self.target.users;
        for id in &self.ids {
            match users.remove(id) {
                Some(u) => {
                    view.users.insert(*id, u);
                }
                None => {
                    view.users.remove(id);
                }
            }
        }
    }
}

/// What a narrowed flush computes once for every client.
pub struct Narrow<'a> {
    state: &'a State,
    visible: &'a BTreeSet<ServerId>,
    scope: &'a Scope,
    settings: Cow<'a, NetSettings>,
    exceptions: bool,
    /// Named users that are members of each channel now.
    joined: BTreeMap<&'a str, Vec<SessionId>>,
    /// [`derived_modes`] of the channels looked at so far.
    derived: BTreeMap<String, (bool, bool)>,
}

impl<'a> Narrow<'a> {
    pub fn new(state: &'a State, visible: &'a BTreeSet<ServerId>, scope: &'a Scope) -> Narrow<'a> {
        let mut joined: BTreeMap<&str, Vec<SessionId>> = BTreeMap::new();
        for id in &scope.named {
            for key in state.users.get(id).into_iter().flat_map(|u| &u.channels) {
                joined.entry(key.as_str()).or_default().push(*id);
            }
        }
        Narrow {
            state,
            visible,
            scope,
            settings: rules::settings(state),
            exceptions: rules::ban_exceptions(state),
            joined,
            derived: BTreeMap::new(),
        }
    }

    fn derived(&mut self, key: &str, chan: &Channel) -> (bool, bool) {
        if let Some(d) = self.derived.get(key) {
            return *d;
        }
        let d = derived_modes(self.state, chan);
        self.derived.insert(key.to_string(), d);
        d
    }

    /// The membership a client `me` is shown of `id` in `chan` under the current state.
    fn target_member(&self, chan: &Channel, me: SessionId, id: SessionId) -> Option<Membership> {
        chan.members
            .get(&id)
            .filter(|m| member_shown(self.state, self.visible, me, id, m))
            .copied()
    }

    /// The narrowed flush of the client shown `view`.
    pub fn narrow(&mut self, view: &ShownView) -> Narrowed {
        let state = self.state;
        let me = view.me;
        if self.scope.named.contains(&me) {
            return Narrowed::Full;
        }
        let Some(me_user) = state.users.get(&me) else {
            return Narrowed::Full;
        };
        // The client's channels as `project` finds them: they must be the shown ones.
        let mine = me_user.channels.iter().filter(|k| {
            state
                .channels
                .get(*k)
                .is_some_and(|c| c.members.contains_key(&me))
        });
        if !mine.eq(view.channels.keys()) {
            return Narrowed::Full;
        }
        // Named users the client was shown.
        let mut ids: BTreeSet<SessionId> = if self.scope.named.len() <= view.users.len() {
            self.scope
                .named
                .iter()
                .filter(|id| view.users.contains_key(id))
                .copied()
                .collect()
        } else {
            view.users
                .keys()
                .filter(|id| self.scope.named.contains(id))
                .copied()
                .collect()
        };
        let shown_named: Vec<SessionId> = ids.iter().copied().collect();
        // The channels to look at, and their state; the users whose status a whole-channel change changed.
        let mut looked: Vec<(&str, &Channel, bool)> = Vec::new();
        for (key, shown) in &view.channels {
            let touched = self.scope.channels.get(key).copied();
            let named = self.joined.contains_key(key.as_str())
                || shown_named.iter().any(|id| shown.members.contains_key(id));
            // A member the client is not shown (a delayed join, a split-hidden user) that quit, or parted all its
            // channels, names no channel: only the derived modes it counted in can tell. They can only go off that
            // way (going on takes a join, a reveal or a mode, which name the channel).
            let derived = (shown.was_deljoins || shown.tls_insecure)
                && state.channels.get(key).is_some_and(|c| {
                    self.derived(key, c) != (shown.was_deljoins, shown.tls_insecure)
                });
            if touched.is_none() && !named && !derived {
                continue;
            }
            let Some(chan) = state.channels.get(key) else {
                return Narrowed::Full;
            };
            ids.extend(self.joined.get(key.as_str()).into_iter().flatten());
            if touched == Some(true) {
                for (id, m) in &chan.members {
                    let now = member_shown(state, self.visible, me, *id, m).then_some(*m);
                    if now != shown.members.get(id).copied() {
                        ids.insert(*id);
                    }
                }
                ids.extend(
                    shown
                        .members
                        .keys()
                        .filter(|id| !chan.members.contains_key(id)),
                );
            }
            looked.push((key.as_str(), chan, touched.is_some()));
        }
        if looked.is_empty() {
            return Narrowed::Unchanged;
        }
        ids.insert(me);
        let mut shown_part = ShownView {
            me,
            users: BTreeMap::new(),
            channels: BTreeMap::new(),
        };
        let mut target_part = shown_part.clone();
        for &(key, chan, touched) in &looked {
            let Some(shown) = view.channels.get(key) else {
                continue;
            };
            let (mut old, mut new) = if touched {
                (shown.clone_header(), channel_header(chan, self.exceptions))
            } else {
                // Unchanged besides its members and derived modes: its lists and topic are left out of both.
                let bare = ShownChannel {
                    name: shown.name.clone(),
                    created: shown.created,
                    members: BTreeMap::new(),
                    modes: shown.modes.clone(),
                    topic: None,
                    bans: BTreeSet::new(),
                    excepts: BTreeSet::new(),
                    was_deljoins: shown.was_deljoins,
                    tls_insecure: shown.tls_insecure,
                };
                (bare.clone(), bare)
            };
            (new.was_deljoins, new.tls_insecure) = self.derived(key, chan);
            for id in &ids {
                if let Some(m) = shown.members.get(id) {
                    old.members.insert(*id, *m);
                }
                if let Some(m) = self.target_member(chan, me, *id) {
                    new.members.insert(*id, m);
                }
            }
            shown_part.channels.insert(key.to_string(), old);
            target_part.channels.insert(key.to_string(), new);
        }
        for id in &ids {
            if let Some(u) = view.users.get(id) {
                shown_part.users.insert(*id, u.clone());
            }
            let present = *id == me
                || view
                    .channels
                    .keys()
                    .any(|key| match target_part.channels.get(key) {
                        Some(c) => c.members.contains_key(id),
                        None => view.channels[key].members.contains_key(id),
                    });
            if present && let Some(u) = state.users.get(id) {
                target_part.users.insert(*id, shown_user(u, &self.settings));
            }
        }
        let touched = looked
            .iter()
            .filter(|(_, _, touched)| *touched)
            .map(|(key, _, _)| key.to_string())
            .collect();
        Narrowed::Partial(Partial {
            shown: shown_part,
            target: target_part,
            ids,
            touched,
        })
    }
}

impl ShownChannel {
    /// A copy without the members.
    fn clone_header(&self) -> ShownChannel {
        ShownChannel {
            name: self.name.clone(),
            created: self.created,
            members: BTreeMap::new(),
            modes: self.modes.clone(),
            topic: self.topic.clone(),
            bans: self.bans.clone(),
            excepts: self.excepts.clone(),
            was_deljoins: self.was_deljoins,
            tls_insecure: self.tls_insecure,
        }
    }
}

#[cfg(test)]
mod tests {
    use ircu3_core::event::ChanFlag;
    use ircu3_core::hlc::Stamp;
    use ircu3_core::ids::{Incarnation, OriginId};
    use ircu3_core::p10::ServerNumeric;

    use super::*;

    const A: SessionId = SessionId(1);
    const B: SessionId = SessionId(2);

    fn scope(payloads: Vec<Payload>) -> Option<Scope> {
        let events: Vec<Event> = payloads
            .into_iter()
            .map(|payload| Event {
                origin: OriginId {
                    server: ServerId(1),
                    incarnation: Incarnation(1),
                },
                seq: 1,
                stamp: Stamp::ZERO,
                session: None,
                payload,
            })
            .collect();
        Scope::of_events(&events)
    }

    #[test]
    fn user_and_channel_events_name_what_they_change() {
        let s = scope(vec![
            Payload::UserAway {
                session: A,
                message: Some("gone".into()),
            },
            Payload::ChannelKick {
                session: A,
                channel: "#Chan".into(),
                target: B,
                reason: String::new(),
            },
            Payload::ChannelMode {
                session: A,
                channel: "#other".into(),
                changes: vec![
                    ModeChange::Op {
                        target: SessionId(3),
                        on: true,
                    },
                    ModeChange::Flag {
                        flag: ChanFlag::DelJoins,
                        on: false,
                    },
                ],
            },
        ])
        .expect("scoped");
        assert_eq!(
            s.named,
            BTreeSet::from([A, B, SessionId(3)]),
            "actors, targets and op targets"
        );
        assert_eq!(
            s.channels,
            BTreeMap::from([("#chan".to_string(), false), ("#other".to_string(), false)])
        );
    }

    #[test]
    fn a_clearmode_may_change_every_member() {
        let s = scope(vec![Payload::ClearMode {
            session: A,
            channel: "#c".into(),
            modes: "ov".into(),
        }])
        .expect("scoped");
        assert_eq!(s.channels, BTreeMap::from([("#c".to_string(), true)]));
    }

    #[test]
    fn events_that_change_more_than_they_name_are_unscoped() {
        assert_eq!(
            scope(vec![Payload::ActivateRules { version: 6 }]),
            None,
            "rules change what every client is shown"
        );
        assert_eq!(scope(vec![Payload::Merge { sides: Vec::new() }]), None);
        // A P10 nick may collide with (and kill) whoever holds it.
        let nick = P10Op::NickChange {
            session: A,
            nick: "x".into(),
            ts: 1,
        };
        assert_eq!(scope(vec![Payload::P10Ops { ops: vec![nick] }]), None);
        let p10 = scope(vec![Payload::P10Ops {
            ops: vec![
                P10Op::Away {
                    session: A,
                    message: None,
                },
                P10Op::EndOfBurst {
                    numeric: ServerNumeric(1),
                },
            ],
        }])
        .expect("scoped");
        assert_eq!(p10.named, BTreeSet::from([A]));
    }

    #[test]
    fn too_many_named_users_are_unscoped() {
        let many: Vec<Payload> = (0..=MAX_NAMED as u128)
            .map(|i| Payload::UserAway {
                session: SessionId(i),
                message: None,
            })
            .collect();
        assert_eq!(scope(many), None);
    }
}
