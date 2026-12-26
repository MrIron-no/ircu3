//! The server in the hot-reload handover blob (`docs/design/hot-reload.md`): shown views that equal their
//! projection are left out and recomputed by the successor.
//!
//! A client's shown view (`ClientConn::shown`) is most of a large server's blob: it holds every member of every
//! channel the client is in, with their nick, ident and host, once per client. After a view flush it is exactly
//! `project(state, visible, me)`, which the successor can compute from the state the blob carries anyway. So
//! `Server`'s `Serialize` first checks every client's shown view against its projection (checked, never assumed: a
//! flush deferred while the node settles, a held flush or a ghost's frozen view all differ). The views that are equal
//! are serialized as `nil` and their sessions listed in `Server::projected_views`; [`Server::restore`] recomputes them
//! from the decoded state before anything can change it. Every other view travels whole.
//!
//! Serde gives a field no access to its container, so the set of projected sessions reaches `ClientConn::shown`'s
//! serializer through a thread-local, set while the server is serialized.

use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::sync::Arc;

use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::netconfig::NetSettings;
use ircu3_core::par;
use ircu3_core::rules;
use ircu3_core::state::{Channel, ListEntry, Membership, State, User};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{Client, ConnId, RestoreError, Server};
use crate::view::{ShownChannel, ShownUser, ShownView, shown_user};

thread_local! {
    /// The sessions whose view the server being serialized on this thread leaves out.
    static PROJECTED: RefCell<Option<Arc<BTreeSet<SessionId>>>> = const { RefCell::new(None) };
}

/// [`PROJECTED`] for the duration of one server's serialization, on the serializing thread and on every thread that
/// encodes a chunk of its clients (restored afterwards, also on panic).
struct Scope {
    previous: Option<Arc<BTreeSet<SessionId>>>,
}

impl Scope {
    fn enter(projected: Option<Arc<BTreeSet<SessionId>>>) -> Scope {
        Scope {
            previous: PROJECTED.with(|p| p.replace(projected)),
        }
    }
}

impl Drop for Scope {
    fn drop(&mut self) {
        let previous = self.previous.take();
        PROJECTED.with(|p| *p.borrow_mut() = previous);
    }
}

impl Serialize for Server {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        let _scope = Scope::enter(Some(Arc::new(self.views_to_project())));
        Server::serialize(self, serializer)
    }
}

impl<'de> Deserialize<'de> for Server {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Server, D::Error> {
        Server::deserialize(deserializer)
    }
}

/// `ClientConn::shown`: `nil` for a view the server being serialized leaves out.
pub(crate) fn ser_shown<S: Serializer>(
    shown: &Option<ShownView>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    let left_out = shown.as_ref().is_some_and(|view| {
        PROJECTED.with(|p| {
            p.borrow()
                .as_ref()
                .is_some_and(|set| set.contains(&view.me))
        })
    });
    if left_out {
        serializer.serialize_none()
    } else {
        shown.serialize(serializer)
    }
}

/// `Client::held` (commands as received): every one a MessagePack `bin`, like the other byte buffers. Reads the
/// arrays of bytes of format 1 as well.
pub(super) mod byte_lines {
    use std::collections::VecDeque;

    use serde::{Deserialize, Deserializer, Serializer};
    use serde_bytes::{ByteBuf, Bytes};

    pub(crate) fn serialize<S: Serializer>(
        lines: &VecDeque<Vec<u8>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        serializer.collect_seq(lines.iter().map(|line| Bytes::new(line)))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<VecDeque<Vec<u8>>, D::Error> {
        let lines = Vec::<ByteBuf>::deserialize(deserializer)?;
        Ok(lines.into_iter().map(ByteBuf::into_vec).collect())
    }
}

/// Clients per chunk of `Server::conns`.
const CONNS_PER_CHUNK: usize = 256;

/// `Server::conns` as chunks of [`CONNS_PER_CHUNK`] clients, each a byte string holding a MessagePack map (named
/// fields) of its clients, encoded and decoded on several threads (`ircu3_core::par`). Reads the plain map of
/// format 1 as well.
pub(super) mod conns {
    use serde::de::{self, MapAccess, SeqAccess, Visitor};
    use serde_bytes::{ByteBuf, Bytes};

    use super::*;

    type Conns = BTreeMap<ConnId, Client>;

    /// One chunk's clients, as a map.
    struct Chunk<'a>(&'a [(&'a ConnId, &'a Client)]);

    impl Serialize for Chunk<'_> {
        fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
            serializer.collect_map(self.0.iter().copied())
        }
    }

    pub(crate) fn serialize<S: Serializer>(
        conns: &Conns,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        let entries: Vec<(&ConnId, &Client)> = conns.iter().collect();
        let chunks: Vec<&[(&ConnId, &Client)]> = entries.chunks(CONNS_PER_CHUNK).collect();
        let projected = PROJECTED.with(|p| p.borrow().clone());
        let encoded = par::map_with(
            &chunks,
            1,
            || Scope::enter(projected.clone()),
            |_, chunk| rmp_serde::to_vec_named(&Chunk(chunk)),
        );
        let encoded = encoded
            .into_iter()
            .collect::<Result<Vec<Vec<u8>>, _>>()
            .map_err(serde::ser::Error::custom)?;
        serializer.collect_seq(encoded.iter().map(|chunk| Bytes::new(chunk)))
    }

    pub(crate) fn deserialize<'de, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Conns, D::Error> {
        deserializer.deserialize_seq(ConnsVisitor)
    }

    struct ConnsVisitor;

    impl<'de> Visitor<'de> for ConnsVisitor {
        type Value = Conns;

        fn expecting(&self, f: &mut fmt::Formatter) -> fmt::Result {
            f.write_str("chunks of clients as byte strings, or a map of clients")
        }

        fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Conns, A::Error> {
            let mut chunks = Vec::with_capacity(seq.size_hint().unwrap_or(0));
            while let Some(chunk) = seq.next_element::<ByteBuf>()? {
                chunks.push(chunk);
            }
            let decoded = par::map_with(
                &chunks,
                1,
                || (),
                |(), chunk| rmp_serde::from_slice::<Conns>(chunk),
            );
            let mut conns = Conns::new();
            for chunk in decoded {
                let mut chunk = chunk.map_err(de::Error::custom)?;
                conns.append(&mut chunk);
            }
            Ok(conns)
        }

        /// Format 1: the map itself.
        fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Conns, A::Error> {
            let mut conns = Conns::new();
            while let Some((id, client)) = map.next_entry::<ConnId, Client>()? {
                conns.insert(id, client);
            }
            Ok(conns)
        }
    }
}

/// `Server::projected_views`: the views left out of this serialization.
pub(super) fn ser_projected_views<S: Serializer>(
    pending: &BTreeSet<SessionId>,
    serializer: S,
) -> Result<S::Ok, S::Error> {
    PROJECTED.with(|p| match p.borrow().as_ref() {
        Some(set) => set.serialize(serializer),
        None => pending.serialize(serializer),
    })
}

impl Server {
    /// The sessions whose client's shown view equals its projection, plus those still to be recomputed (a decoded
    /// server serialized again). A view is left out only when its session belongs to exactly that client and to no
    /// other shown view.
    fn views_to_project(&self) -> BTreeSet<SessionId> {
        let state = self.node.state();
        let visible = self.node.shown();
        let mut shown_by: BTreeMap<SessionId, usize> = BTreeMap::new();
        for c in self.conns.values() {
            if let Some(view) = &c.conn.shown {
                *shown_by.entry(view.me).or_default() += 1;
            }
        }
        let own: Vec<&ShownView> = self
            .conns
            .iter()
            .filter_map(|(id, c)| {
                let view = c.conn.shown.as_ref()?;
                let me = view.me;
                let own = c.conn.session == Some(me)
                    && self.by_session.get(&me) == Some(id)
                    && shown_by.get(&me) == Some(&1);
                own.then_some(view)
            })
            .collect();
        let equal = par::map_with(
            &own,
            par::ITEMS_PER_THREAD,
            || ProjectionCheck::new(state, visible),
            |check, view| check.is_projection(view),
        );
        let mut projected = self.projected_views.clone();
        projected.extend(
            own.iter()
                .zip(equal)
                .filter(|(_, equal)| *equal)
                .map(|(view, _)| view.me),
        );
        projected
    }

    /// Restore: the views left out of the blob, projected from the decoded state.
    pub(super) fn recompute_projected_views(&mut self) -> Result<(), RestoreError> {
        let sessions: Vec<SessionId> = std::mem::take(&mut self.projected_views)
            .into_iter()
            .collect();
        let (state, visible) = (self.node.state(), self.node.shown());
        let views = par::map_with(
            &sessions,
            par::ITEMS_PER_THREAD,
            || ProjectionBuild::new(state, visible),
            |build, me| build.project(*me),
        );
        for (session, view) in sessions.into_iter().zip(views) {
            let missing = RestoreError::ProjectedView { session };
            let view = view.ok_or_else(|| missing.clone())?;
            let client = self
                .by_session
                .get(&session)
                .and_then(|id| self.conns.get_mut(id))
                .ok_or(missing)?;
            client.conn.shown = Some(view);
        }
        Ok(())
    }

    /// Restore: the base of in-order views (`server/delivery.rs`), which the blob leaves out (a whole state). With
    /// nothing changed since the last view flush (not `dirty`) and registered clients, that flush brought the views to
    /// the decoded state itself, so the successor's next flush shows its events one by one, as the predecessor's
    /// would have, instead of the net change: a message released before its sender's `QUIT` in the same node call
    /// still comes before the `QUIT`. A server reloaded with a flush pending (deferred while the node settles) cannot
    /// know the base, and its first flush shows the net change.
    pub(super) fn restore_view_steps(&mut self) {
        let has_clients = self
            .conns
            .values()
            .any(|c| c.conn.state == crate::conn::ConnState::Registered);
        if self.dirty || !has_clients {
            return;
        }
        self.views_base = Some(self.node.state().clone());
        self.views_in_order = true;
        self.step_events = Vec::new();
    }
}

/// What [`project`](crate::view::project) takes from one channel for a client in it whose own session passes the member filter, computed
/// once per channel.
struct ChannelProjection<'a> {
    chan: &'a Channel,
    /// The shown members, by session.
    members: Vec<(SessionId, Membership)>,
    /// Their users, in the same order.
    users: Vec<&'a User>,
    bans: Vec<&'a str>,
    /// Empty while the network has ban exceptions off.
    excepts: Vec<&'a str>,
    /// The derived `+d` and `+z` ([`ShownChannel::was_deljoins`], [`ShownChannel::tls_insecure`]).
    was_deljoins: bool,
    tls_insecure: bool,
}

/// `project`'s derived modes of `chan`: `(+d, +z)`.
fn derived_modes(state: &State, chan: &Channel) -> (bool, bool) {
    let was_deljoins = !chan.modes.del_joins && chan.members.values().any(|m| m.delayed);
    let tls_insecure = chan.modes.tls_only
        && chan
            .members
            .keys()
            .any(|id| state.users.get(id).is_some_and(|u| !u.umodes.tls));
    (was_deljoins, tls_insecure)
}

/// `project`'s member filter for a member other than `me`: reachable and not a delayed (`+D`) join.
fn shown_member(visible: &BTreeSet<ServerId>, user: &User, m: &Membership) -> bool {
    !m.delayed && crate::view::reachable(user, visible)
}

/// `project(state, visible, view.me) == Some(view)`, without building the projection: the per-channel part of it is
/// computed once and compared with every client's view of that channel. Exactly [`project`](crate::view::project)'s rules, to which
/// `tests::check_agrees_with_project` holds it.
struct ProjectionCheck<'a> {
    state: &'a State,
    visible: &'a BTreeSet<ServerId>,
    exceptions: bool,
    channels: BTreeMap<&'a str, ChannelProjection<'a>>,
}

impl<'a> ProjectionCheck<'a> {
    fn new(state: &'a State, visible: &'a BTreeSet<ServerId>) -> ProjectionCheck<'a> {
        ProjectionCheck {
            state,
            visible,
            exceptions: rules::ban_exceptions(state),
            channels: BTreeMap::new(),
        }
    }

    /// `project`'s member filter, `me` aside ([`crate::view::reachable`]).
    fn shown(visible: &BTreeSet<ServerId>, user: &User) -> bool {
        crate::view::reachable(user, visible)
    }

    fn channel(&mut self, key: &'a str, chan: &'a Channel) -> &ChannelProjection<'a> {
        let (state, visible, exceptions) = (self.state, self.visible, self.exceptions);
        self.channels.entry(key).or_insert_with(|| {
            let mut members = Vec::with_capacity(chan.members.len());
            let mut users = Vec::with_capacity(chan.members.len());
            for (id, m) in &chan.members {
                if let Some(u) = state.users.get(id).filter(|u| shown_member(visible, u, m)) {
                    members.push((*id, *m));
                    users.push(u);
                }
            }
            let (was_deljoins, tls_insecure) = derived_modes(state, chan);
            let masks = |list: &'a BTreeMap<String, ListEntry>| {
                let mut masks: Vec<&str> = list.values().map(|e| e.mask.as_str()).collect();
                masks.sort_unstable();
                masks.dedup();
                masks
            };
            ChannelProjection {
                chan,
                members,
                users,
                bans: masks(&chan.bans),
                excepts: if exceptions {
                    masks(&chan.excepts)
                } else {
                    Vec::new()
                },
                was_deljoins,
                tls_insecure,
            }
        })
    }

    fn is_projection(&mut self, view: &ShownView) -> bool {
        let state = self.state;
        let me = view.me;
        let Some(me_user) = state.users.get(&me) else {
            return false;
        };
        // `me` is always shown; when it would not pass the filter in a channel, it is added to that channel's members.
        let me_reachable = Self::shown(self.visible, me_user);
        // (session, user) of every shown user, by session: `me` and the shown members of the shown channels, merged
        // channel by channel (each channel's members are in session order).
        let mut users: Vec<(SessionId, &User)> = vec![(me, me_user)];
        let mut merged: Vec<(SessionId, &User)> = Vec::new();
        let mut shown_channels = view.channels.iter();
        for key in &me_user.channels {
            let Some(chan) = state.channels.get(key) else {
                continue;
            };
            let Some(&me_membership) = chan.members.get(&me) else {
                continue;
            };
            let me_extra = !me_reachable || me_membership.delayed;
            let Some((shown_key, shown)) = shown_channels.next() else {
                return false;
            };
            let p = self.channel(key, chan);
            let same = shown_key == key
                && shown.name == p.chan.name
                && shown.created == p.chan.created
                && shown.modes == p.chan.modes
                && shown.topic == p.chan.topic
                && shown.was_deljoins == p.was_deljoins
                && shown.tls_insecure == p.tls_insecure
                && shown
                    .bans
                    .iter()
                    .map(String::as_str)
                    .eq(p.bans.iter().copied())
                && shown
                    .excepts
                    .iter()
                    .map(String::as_str)
                    .eq(p.excepts.iter().copied());
            if !same {
                return false;
            }
            let shown_members = shown.members.iter().map(|(id, m)| (*id, *m));
            let members_match = if me_extra {
                let mut expected = p.members.clone();
                let at = expected.partition_point(|(id, _)| *id < me);
                expected.insert(at, (me, me_membership));
                shown_members.eq(expected)
            } else {
                shown_members.eq(p.members.iter().copied())
            };
            if !members_match {
                return false;
            }
            let members = p
                .members
                .iter()
                .map(|(id, _)| *id)
                .zip(p.users.iter().copied());
            merge_by_session(&users, members, &mut merged);
            std::mem::swap(&mut users, &mut merged);
        }
        if shown_channels.next().is_some() {
            return false;
        }
        let settings = rules::settings(state);
        view.users.len() == users.len()
            && view
                .users
                .iter()
                .zip(&users)
                .all(|((id, shown), (want, u))| {
                    id == want
                        && shown.nick == u.nick
                        && shown.ident == u.ident
                        && shown.host == rules::displayed_host(u, &settings)
                        && shown.server == Some(u.owner.server)
                        && shown.account == u.account
                        && shown.away == u.away
                        && shown.realname == u.realname
                        && shown.oper == u.shows_oper()
                })
    }
}

/// [`project`](crate::view::project) for many clients: each channel's part of the view (and its members' users) is built once and cloned
/// for every client in it. Exactly [`project`](crate::view::project)'s rules, to which `tests::build_agrees_with_project` holds it.
struct ProjectionBuild<'a> {
    state: &'a State,
    visible: &'a BTreeSet<ServerId>,
    exceptions: bool,
    settings: NetSettings,
    channels: BTreeMap<&'a str, (ShownChannel, BTreeMap<SessionId, ShownUser>)>,
}

impl<'a> ProjectionBuild<'a> {
    fn new(state: &'a State, visible: &'a BTreeSet<ServerId>) -> ProjectionBuild<'a> {
        ProjectionBuild {
            state,
            visible,
            exceptions: rules::ban_exceptions(state),
            settings: rules::settings(state).into_owned(),
            channels: BTreeMap::new(),
        }
    }

    /// The channel's view for a client that passes the member filter, and the users of its shown members.
    fn channel(
        &mut self,
        key: &'a str,
        chan: &'a Channel,
    ) -> &(ShownChannel, BTreeMap<SessionId, ShownUser>) {
        let (state, visible, exceptions) = (self.state, self.visible, self.exceptions);
        let settings = &self.settings;
        self.channels.entry(key).or_insert_with(|| {
            let mut members = BTreeMap::new();
            let mut users = BTreeMap::new();
            for (id, m) in &chan.members {
                if let Some(u) = state.users.get(id).filter(|u| shown_member(visible, u, m)) {
                    members.insert(*id, *m);
                    users.insert(*id, shown_user(u, settings));
                }
            }
            let (was_deljoins, tls_insecure) = derived_modes(state, chan);
            let masks = |list: &BTreeMap<String, ListEntry>| -> BTreeSet<String> {
                list.values().map(|e| e.mask.clone()).collect()
            };
            let shown = ShownChannel {
                name: chan.name.clone(),
                created: chan.created,
                members,
                modes: chan.modes.clone(),
                topic: chan.topic.clone(),
                bans: masks(&chan.bans),
                excepts: if exceptions {
                    masks(&chan.excepts)
                } else {
                    BTreeSet::new()
                },
                was_deljoins,
                tls_insecure,
            };
            (shown, users)
        })
    }

    fn project(&mut self, me: SessionId) -> Option<ShownView> {
        let state = self.state;
        let me_user = state.users.get(&me)?;
        let me_reachable = ProjectionCheck::shown(self.visible, me_user);
        let mut users: Option<BTreeMap<SessionId, ShownUser>> = None;
        let mut channels = BTreeMap::new();
        for key in &me_user.channels {
            let Some(chan) = state.channels.get(key) else {
                continue;
            };
            let Some(&me_membership) = chan.members.get(&me) else {
                continue;
            };
            let me_extra = !me_reachable || me_membership.delayed;
            let (shown, members) = self.channel(key, chan);
            let mut shown = shown.clone();
            if me_extra {
                shown.members.insert(me, me_membership);
            }
            match &mut users {
                None => users = Some(members.clone()),
                Some(users) => {
                    for (id, u) in members {
                        users.entry(*id).or_insert_with(|| u.clone());
                    }
                }
            }
            channels.insert(key.clone(), shown);
        }
        let mut users = users.unwrap_or_default();
        users.insert(me, shown_user(me_user, &self.settings));
        Some(ShownView {
            me,
            users,
            channels,
        })
    }
}

/// `a` and `b` (each in session order, without repeats) merged into `out`, in session order, without repeats.
fn merge_by_session<'u>(
    a: &[(SessionId, &'u User)],
    b: impl Iterator<Item = (SessionId, &'u User)>,
    out: &mut Vec<(SessionId, &'u User)>,
) {
    out.clear();
    let mut a = a.iter().copied().peekable();
    for item in b {
        while let Some(&x) = a.peek().filter(|x| x.0 < item.0) {
            out.push(x);
            a.next();
        }
        if a.peek().is_some_and(|x| x.0 == item.0) {
            a.next();
        }
        out.push(item);
    }
    out.extend(a);
}

#[cfg(test)]
mod tests;
