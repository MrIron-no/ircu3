//! `P10Ops` (p10-border.md §4.1): the P10 lines the border received, applied in order with
//! ircu2's server-side rules. Called from `apply::apply_with` once membership
//! has passed; also the hooks that remove the P10 side as a P10 `SQUIT` would ([`drop_all`], [`partition`],
//! [`server_restarted`], [`network_config`]), and `P10HandoffDone`, which lifts a passed handoff fence
//! ([`handoff_done`]).
//!
//! **Who may send.** Only the border member of the applied config's `p10` table. The first op that
//! introduces a server behind our numeric records the emitting origin as `P10State::owner`; later batches apply only
//! from that origin. A batch from a newer incarnation of the border means a new link: what the old incarnation
//! introduced goes first ([`drop_all`]), then the batch applies. A late batch of an older incarnation changes nothing.
//!
//! **Actors.** A session an op names as its actor must be a P10 user ([`crate::p10::P10State::users`]); a server
//! source must be a known P10 server. Targets may be any user. A refused op changes nothing; the border's outbound
//! diff (crate `ircu3-p10`) then puts the P10 side right, as ircu2 bounces a refused change.
//!
//! **Authority** (ircu2 per op): a server's channel `MODE`, `KICK`, `OPMODE`, `CLEARMODE` are forced (`m_mode.c`
//! `ms_mode` 205-232, `m_kick.c` `ms_kick`, `m_opmode.c` 216-236, `m_clearmode.c`); a user's `MODE` and its `KICK` of a
//! mesh member need channel op (`ms_mode` 233-245, `ms_kick` "bounce the kick"), its `KICK` of a P10 member does not
//! (`cli_from(who) == cptr`). `ACCOUNT` needs a uworld server (`m_account.c` 127-129). `TOPIC` and `INVITE` are not
//! checked (`ms_topic`, `ms_invite`). P10 operators act with the configured class: `KILL` of a mesh user
//! needs `KILL` in it (or a uworld server), `OPMODE`/`CLEARMODE` need `OPMODE`, G-lines `GLINE`/`BADCHAN`, jupes
//! `JUPE`. A P10 user can always be killed from the P10 side.
//!
//! **TS rules** are [`crate::p10::strict`]'s; a mesh channel's TS is its `created` stamp in seconds. When a P10 op
//! sets a TS, the stamp becomes `ts * 1000` ms on the border's server and incarnation; a TS the op leaves alone keeps
//! the mesh stamp (so mesh-side order is unchanged).

use std::collections::{BTreeMap, BTreeSet};

use crate::apply::{kill_user, remove_user};
use crate::apply_ban;
use crate::apply_channel;
use crate::apply_nick;
use crate::apply_oper;
use crate::apply_user;
use crate::event::{Event, ModeChange, UserModeChange};
use crate::hlc::Stamp;
use crate::ids::{Incarnation, OriginId, ServerId, SessionId};
use crate::netconfig::NetConfig;
use crate::oper::{OperGrant, Target};
use crate::p10::strict::{self, BurstChannel, Collision, NickClaim, RiderTraits};
use crate::p10::{
    BurstMember, ForeignServer, ForeignUser, MAX_CLIENT_NUMERIC, MAX_SERVER_NUMERIC, P10Config,
    P10Op, P10Source, ServerNumeric, UserOpMode,
};
use crate::privs::Priv;
use crate::rules;
use crate::state::{Channel, ListEntry, Membership, State, Topic, User};

/// `Payload::P10Ops` (see the module docs).
pub(crate) fn apply(state: &mut State, event: &Event, ops: &[P10Op]) {
    let Some(net) = state.network.as_ref() else {
        return;
    };
    let (Some(cfg), Some(border)) = (net.p10.clone(), net.p10_gateway().map(|m| m.id)) else {
        return;
    };
    if event.origin.server != border {
        return;
    }
    if state
        .restarted
        .get(&border)
        .is_some_and(|r| event.origin.incarnation < *r)
    {
        return;
    }
    match state.p10.owner {
        Some(o) if o == event.origin => {}
        Some(o) if event.origin.incarnation > o.incarnation => drop_all(state),
        Some(_) => return,
        None => {}
    }
    let cx = Cx {
        cfg: *cfg,
        origin: event.origin,
        event,
    };
    for op in ops {
        cx.op(state, op);
    }
}

/// `Payload::P10HandoffDone`: the configured gateway reports the handoff fence on `gateway` passed for good, so the
/// entry `(incarnation, stamp)` goes. Only from the gateway the applied config names, from an incarnation not known to
/// have restarted, and only an exact match: an entry that moved on to a newer incarnation (a restart), or that a
/// `Merge` or a later config set at another stamp, stays until the gateway reports that one.
pub(crate) fn handoff_done(
    state: &mut State,
    event: &Event,
    gateway: ServerId,
    incarnation: Incarnation,
    stamp: Stamp,
) {
    let Some(current) = state
        .network
        .as_ref()
        .and_then(|n| n.p10_gateway())
        .map(|m| m.id)
    else {
        return;
    };
    if event.origin.server != current
        || state
            .restarted
            .get(&current)
            .is_some_and(|r| event.origin.incarnation < *r)
    {
        return;
    }
    if state.p10.previous_gateways.get(&gateway) == Some(&(incarnation, stamp)) {
        state.p10.previous_gateways.remove(&gateway);
    }
}

/// Removes the whole P10 side: every P10 user (as by a quit) and every P10 server; nothing is linked after. The
/// handoff fence ([`crate::p10::P10State::previous_gateways`]) stays.
pub(crate) fn drop_all(state: &mut State) {
    let users: Vec<SessionId> = state.p10.users.keys().copied().collect();
    for sid in users {
        remove_user(state, sid);
    }
    let previous_gateways = std::mem::take(&mut state.p10.previous_gateways);
    state.p10 = Default::default();
    state.p10.previous_gateways = previous_gateways;
}

/// `Netsplit` hook (`apply_split::netsplit`): a side that split off the border's server for good keeps no P10 side
/// (its users went with that server's soft users already). The handoff fence stays, also on a previous gateway the side cuts off from every other
/// hub: a hub of the side may not hold the config that moved the link yet, and could still leave the side and
/// confirm that gateway's lease under the old config. The link gate judges a cut-off gateway instead.
pub(crate) fn partition(state: &mut State, side: &BTreeSet<ServerId>) {
    if state.p10.owner.is_some_and(|o| !side.contains(&o.server)) {
        drop_all(state);
    }
}

/// `ServerRestarted` hook: the border's incarnations up to `old` restarted, so their link is gone. The same holds
/// for a previous gateway's, but its newer incarnation, already running when this applies, may still hold a state
/// from before the move (it may have rejoined on another branch): its handoff fence moves on to the incarnations
/// above `old`, which must show they applied the move as the old one had to.
pub(crate) fn server_restarted(state: &mut State, server: ServerId, old: Incarnation) {
    if state
        .p10
        .owner
        .is_some_and(|o| o.server == server && o.incarnation <= old)
    {
        drop_all(state);
    }
    if let Some((incarnation, _)) = state.p10.previous_gateways.get_mut(&server)
        && *incarnation <= old
    {
        *incarnation = Incarnation(old.0.saturating_add(1));
    }
}

/// `server`'s incarnation as `state` knows it: the P10 side's owner if `server` linked it, else the newest
/// incarnation owning a user, else the lowest one not known to have restarted.
pub(crate) fn known_incarnation(state: &State, server: ServerId) -> Incarnation {
    if let Some(o) = state.p10.owner.filter(|o| o.server == server) {
        return o.incarnation;
    }
    let floor = state
        .restarted
        .get(&server)
        .copied()
        .unwrap_or(Incarnation(0));
    state
        .users
        .values()
        .filter(|u| u.owner.server == server)
        .map(|u| u.owner.incarnation)
        .fold(floor, Incarnation::max)
}

/// The handoff fence of a `NetworkConfig` at `stamp` that moves the P10 link from `old` to `new` (either may be no
/// gateway): the old gateway joins [`crate::p10::P10State::previous_gateways`], also when the state's side has
/// already cut it off from every other hub. That side may list a hub that is in fact gone already and never applies
/// this config; rejoined with the old gateway, it would confirm the old gateway's lease under the old config. A
/// fence on the new gateway itself (the link moving back) is lifted. The fences of earlier moves that have not
/// completed stay: each of those gateways may still hold its link.
fn fence_handoff(state: &mut State, stamp: Stamp, old: Option<ServerId>, new: Option<ServerId>) {
    if let Some(new) = new {
        state.p10.previous_gateways.remove(&new);
    }
    let Some(old) = old.filter(|&o| Some(o) != new) else {
        return;
    };
    let incarnation = known_incarnation(state, old);
    state
        .p10
        .previous_gateways
        .insert(old, (incarnation, stamp));
}

/// `NetworkConfig` hook at `stamp`, with the config before (`old`) and the one just applied: a config that moves
/// the link to another gateway (or drops it) sets the handoff fence ([`fence_handoff`]). A config without a `p10`
/// table, with another border, or another P10 name or numeric for the mesh removes the P10 side (the link it came
/// over is no longer ours). A changed operator class re-grants the P10 operators with the new one.
pub(crate) fn network_config(state: &mut State, stamp: Stamp, old: Option<&NetConfig>) {
    let old_gateway = old.and_then(|n| n.p10_gateway()).map(|m| m.id);
    let new_gateway = state
        .network
        .as_ref()
        .and_then(|n| n.p10_gateway())
        .map(|m| m.id);
    fence_handoff(state, stamp, old_gateway, new_gateway);
    if state.p10.is_empty() {
        return;
    }
    let new = state.network.as_ref();
    let new_p10 = new.and_then(|n| n.p10.as_ref());
    let border = new.and_then(|n| n.p10_gateway()).map(|m| m.id);
    let old_p10 = old.and_then(|n| n.p10.as_ref());
    let same_server = match (old_p10, new_p10) {
        (Some(a), Some(b)) => a.name.eq_ignore_ascii_case(&b.name) && a.numeric == b.numeric,
        _ => false,
    };
    if !same_server || border != state.p10.owner.map(|o| o.server) {
        drop_all(state);
        return;
    }
    let (Some(a), Some(b)) = (old_p10, new_p10) else {
        return;
    };
    if a.oper_class != b.oper_class {
        let class = b.oper_class.clone();
        let foreign: Vec<SessionId> = state.p10.users.keys().copied().collect();
        for sid in foreign {
            if let Some(u) = state.users.get_mut(&sid)
                && u.oper.is_some()
            {
                u.oper = Some(foreign_grant(&class));
            }
        }
    }
}

/// The grant of a P10 operator: the configured class, network-wide.
fn foreign_grant(class: &str) -> OperGrant {
    OperGrant::Service {
        class: class.to_owned(),
        scope: None,
    }
}

/// What a net ride (`strict::NetRide::kicks`) looks at of `session` when the mesh is the side that kicks it: a mesh
/// user's traits, as ircu2 kicks only its own (`MyUser`, `m_burst.c` 306-307); `None` for a P10 user, whose own
/// server kicks it when the `BURST` reaches it, and for a session that is no user.
pub(crate) fn rider_traits(state: &State, session: SessionId) -> Option<RiderTraits> {
    if is_foreign(state, session) {
        return None;
    }
    state.users.get(&session).map(|u| RiderTraits {
        oper: u.oper.is_some(),
        account: u.account.is_some(),
        tls: u.umodes.tls,
    })
}

/// The stamp of a P10 TS (seconds), on the border's server and incarnation.
pub(crate) fn ts_stamp(origin: OriginId, ts: u64) -> Stamp {
    Stamp {
        wall_ms: ts.saturating_mul(1000),
        counter: 0,
        server: origin.server,
        incarnation: origin.incarnation,
    }
}

/// A nick a P10 server may introduce: 1 to `MAX_NICKLEN` bytes, a letter or one of ``[]\`^{}|_`` first, then also
/// digits and `-` (ircu2 `IsNickChar`, `do_nick_name`).
fn nick_ok(nick: &str) -> bool {
    let special = |c: char| "[]\\`^{}|_".contains(c);
    let mut chars = nick.chars();
    nick.len() <= usize::from(rules::MAX_NICKLEN)
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || special(c))
        && chars.all(|c| c.is_ascii_alphanumeric() || special(c) || c == '-')
}

/// One batch's context: the config, the emitter, the event (its stamp is the border's receipt time).
struct Cx<'a> {
    cfg: P10Config,
    origin: OriginId,
    event: &'a Event,
}

impl Cx<'_> {
    fn op(&self, state: &mut State, op: &P10Op) {
        if let P10Op::Server { .. } = op {
            self.server(state, op);
            return;
        }
        if state.p10.owner != Some(self.origin) {
            return;
        }
        match op {
            P10Op::Server { .. } => {}
            P10Op::Squit { numeric, .. } => self.squit(state, *numeric),
            P10Op::EndOfBurst { numeric } => {
                if let Some(s) = state.p10.servers.get_mut(numeric) {
                    s.bursting = false;
                }
            }
            P10Op::Nick { .. } => self.nick(state, op),
            P10Op::NickChange { session, nick, ts } => self.nick_change(state, *session, nick, *ts),
            P10Op::Quit { session, .. } => {
                if is_foreign(state, *session) {
                    remove_user(state, *session);
                }
            }
            P10Op::Kill { by, target, reason } => self.kill(state, *by, *target, reason),
            P10Op::UserMode { session, changes } => self.user_mode(state, *session, changes),
            P10Op::UserOpMode { by, target, mode } => self.user_opmode(state, *by, *target, *mode),
            P10Op::Account {
                by,
                target,
                account,
                id,
                flags,
            } => {
                let uworld = state
                    .p10
                    .servers
                    .get(by)
                    .is_some_and(|s| self.cfg.is_uworld(&s.name));
                if uworld {
                    apply_user::account(state, *target, account, *id, *flags);
                }
            }
            P10Op::Away { session, message } => {
                if is_foreign(state, *session) {
                    apply_channel::away(state, *session, message.as_deref());
                }
            }
            P10Op::Silence { session, changes } => {
                // A remote user's list, without the limits its own server checks (`silence::update_remote`).
                if is_foreign(state, *session)
                    && let Some(user) = state.users.get_mut(session)
                {
                    user.silence = crate::silence::update_remote(&user.silence, changes).list;
                }
            }
            P10Op::Burst {
                channel,
                ts,
                modes,
                members,
                bans,
            } => self.burst(state, channel, *ts, modes, members, bans),
            P10Op::Create {
                session,
                channel,
                ts,
            } => self.create(state, *session, channel, *ts),
            P10Op::Join {
                session,
                channel,
                ts,
            } => self.join(state, *session, channel, *ts),
            P10Op::PartAll { session } => {
                if let Some(u) = state
                    .users
                    .get(session)
                    .filter(|_| is_foreign(state, *session))
                {
                    let channels = u.channels.clone();
                    apply_channel::leave_all(state, *session, &channels);
                }
            }
            P10Op::Part {
                session, channel, ..
            } => {
                if is_foreign(state, *session) {
                    apply_channel::part(state, *session, channel);
                }
            }
            P10Op::Kick {
                by,
                channel,
                target,
                ..
            } => self.kick(state, *by, channel, *target),
            P10Op::Mode {
                by,
                channel,
                changes,
                ts,
            } => self.mode(state, *by, channel, changes, *ts),
            P10Op::OpMode {
                by,
                channel,
                changes,
            } => match self.source(state, *by) {
                Some(P10Source::Server(_)) => self.forced_mode(state, *by, channel, changes),
                Some(P10Source::User(s)) => {
                    apply_oper::oper_mode(state, self.event, s, channel, changes);
                }
                None => {}
            },
            P10Op::ClearMode { by, channel, modes } => match self.source(state, *by) {
                Some(P10Source::Server(_)) => {
                    if let Some(chan) = state.channels.get_mut(&rules::casefold_rfc1459(channel)) {
                        apply_oper::clear_letters(chan, modes);
                    }
                }
                Some(P10Source::User(s)) => apply_oper::clear_mode(state, s, channel, modes),
                None => {}
            },
            P10Op::Topic {
                by,
                channel,
                chan_ts,
                topic_ts,
                setter,
                text,
            } => self.topic(
                state,
                *by,
                channel,
                *chan_ts,
                *topic_ts,
                setter.as_deref(),
                text,
            ),
            P10Op::Invite {
                by,
                target,
                channel,
            } => {
                if !is_foreign(state, *by) || !state.users.contains_key(target) {
                    return;
                }
                if let Some(chan) = state.channels.get_mut(&rules::casefold_rfc1459(channel))
                    && !chan.members.contains_key(target)
                {
                    chan.invites.insert(*target);
                }
            }
            P10Op::Gline {
                by,
                mask,
                active,
                expire_ms,
                lifetime_ms,
                lastmod,
                reason,
            } => self.gline(
                state,
                *by,
                mask,
                *active,
                *expire_ms,
                *lifetime_ms,
                *lastmod,
                reason,
            ),
            P10Op::Jupe {
                by,
                server,
                active,
                expire_ms,
                lastmod,
                reason,
            } => self.jupe(state, *by, server, *active, *expire_ms, *lastmod, reason),
            // There is no P10 spam filter: S-lines come only from the mesh's (`ServiceAct::Sline`). The border never
            // batches an `SL`; one in a log changes nothing.
            P10Op::Sline { .. } => {}
        }
    }

    /// `by` if it is a known P10 server or a P10 user.
    fn source(&self, state: &State, by: P10Source) -> Option<P10Source> {
        let ok = match by {
            P10Source::Server(n) => state.p10.servers.contains_key(&n),
            P10Source::User(s) => is_foreign(state, s),
        };
        ok.then_some(by)
    }

    /// The name a source sets things with: the server's name, or the user's `nick!user@host`.
    fn source_name(&self, state: &State, by: P10Source) -> String {
        match by {
            P10Source::Server(n) => state
                .p10
                .servers
                .get(&n)
                .map(|s| s.name.clone())
                .unwrap_or_default(),
            P10Source::User(s) => state
                .users
                .get(&s)
                .map(|u| format!("{}!{}@{}", u.nick, u.ident, u.host))
                .unwrap_or_default(),
        }
    }

    /// `SERVER` (ircu2 `m_server.c` `ms_server`, `check_loop_and_lh`; P11.md §4.4, §4.7). The first server must be
    /// our direct peer and links the P10 side (records the owner); there is one direct peer (a tree has one link). A
    /// numeric or name already known, ours, a member's (its config name or the name clients see, [`NetConfig::names_member`]), or
    /// a juped name is refused, as is a name outside the configured masks.
    fn server(&self, state: &mut State, op: &P10Op) {
        let P10Op::Server {
            numeric,
            name,
            uplink,
            hops,
            start_ts,
            link_ts,
            protocol,
            bursting,
            flags,
            description,
        } = op
        else {
            return;
        };
        let p = &state.p10;
        match p.owner {
            None if *uplink != self.cfg.numeric => return,
            Some(o) if o != self.origin => return,
            _ => {}
        }
        let direct_peer = p.servers.values().any(|s| s.uplink == self.cfg.numeric);
        let uplink_ok = if *uplink == self.cfg.numeric {
            !direct_peer
        } else {
            p.servers.contains_key(uplink)
        };
        // The mesh's own P10 servers (the gateway, a member's, the Hydra server) are ours to introduce.
        let name_taken = name.eq_ignore_ascii_case(&self.cfg.name)
            || name.eq_ignore_ascii_case(&self.cfg.hydra_name())
            || state.network.as_ref().is_some_and(|n| n.names_member(name))
            || p.servers
                .values()
                .any(|s| s.name.eq_ignore_ascii_case(name));
        let juped = state
            .jupes
            .get(&name.to_ascii_lowercase())
            .is_some_and(|j| rules::jupe_active(j, self.event.stamp.wall_ms));
        let ours = *numeric == self.cfg.numeric
            || Some(*numeric) == self.cfg.hydra_numeric()
            || state
                .network
                .as_ref()
                .is_some_and(|n| n.p10_member_servers().iter().any(|(_, m, _)| m == numeric));
        let ok = numeric.0 <= MAX_SERVER_NUMERIC
            && !ours
            && !p.servers.contains_key(numeric)
            && uplink_ok
            && crate::p10::server_name_ok(name)
            && self.cfg.server_allowed(name)
            && !name_taken
            && !juped;
        if !ok {
            return;
        }
        state.p10.owner = Some(self.origin);
        state.p10.servers.insert(
            *numeric,
            ForeignServer {
                name: name.clone(),
                uplink: *uplink,
                hops: *hops,
                start_ts: *start_ts,
                link_ts: *link_ts,
                protocol: *protocol,
                bursting: *bursting,
                flags: *flags,
                description: description.clone(),
            },
        );
    }

    /// `SQUIT` (P11.md §6.1): the server and its subtree go with their users; of our own numeric, everything. With no
    /// server left, nothing is linked.
    fn squit(&self, state: &mut State, numeric: ServerNumeric) {
        if numeric == self.cfg.numeric {
            drop_all(state);
            return;
        }
        let gone: BTreeSet<ServerNumeric> = state.p10.subtree(numeric).into_iter().collect();
        if gone.is_empty() {
            return;
        }
        let users: Vec<SessionId> = state
            .p10
            .users
            .iter()
            .filter(|(_, f)| gone.contains(&f.server))
            .map(|(s, _)| *s)
            .collect();
        for sid in users {
            remove_user(state, sid);
        }
        state.p10.servers.retain(|n, _| !gone.contains(n));
        if state.p10.servers.is_empty() {
            drop_all(state);
        }
    }

    /// `NICK` introduction (ircu2 `ms_nick` 283-497, `set_nick_name`; P11.md §7.1). The server must be known, the
    /// session new, the ident and host usable on a client line ([`crate::p10::ident_ok`], [`crate::p10::host_ok`]);
    /// a client numeric in use is a ghost whose old user goes (P11.md §2.3); a held nick collides
    /// ([`strict::nick_collision`], whoever holds it).
    fn nick(&self, state: &mut State, op: &P10Op) {
        let P10Op::Nick {
            session,
            server,
            numeric,
            nick,
            ts,
            ident,
            host,
            ip,
            realname,
            invisible,
            oper,
            umodes,
            account,
            account_meta,
        } = op
        else {
            return;
        };
        if !state.p10.servers.contains_key(server)
            || numeric.0 > MAX_CLIENT_NUMERIC
            || state.users.contains_key(session)
            || !nick_ok(nick)
            || !crate::p10::ident_ok(ident)
            || !crate::p10::host_ok(host)
        {
            return;
        }
        if let Some(ghost) = state.p10.session(*server, *numeric) {
            remove_user(state, ghost);
        }
        let claim = NickClaim { ts: *ts, ident, ip };
        if !self.collide(state, None, claim, nick) {
            return;
        }
        let account = account.clone().filter(|a| rules::valid_account(a));
        state.nicks.insert(rules::casefold_rfc1459(nick), *session);
        state.users.insert(
            *session,
            User {
                nick: nick.clone(),
                ident: ident.clone(),
                host: host.clone(),
                owner: self.origin,
                generation: crate::ids::Generation(0),
                realname: realname.clone(),
                account_meta: if account.is_some() {
                    *account_meta
                } else {
                    Default::default()
                },
                account,
                away: None,
                channels: BTreeSet::new(),
                invisible: *invisible,
                nick_ts: ts_stamp(self.origin, *ts),
                hydra: None,
                ip: ip.clone(),
                umodes: *umodes,
                oper: oper.then(|| foreign_grant(&self.cfg.oper_class)),
                silence: Vec::new(),
                resume: None,
                bot: false,
                connected_ms: ts.saturating_mul(1000),
            },
        );
        state.user_index.set(*session, ip, host);
        state.p10.insert_user(
            *session,
            ForeignUser {
                server: *server,
                numeric: *numeric,
            },
        );
    }

    /// The collision of `claim` (an introduction, or `changer`'s nick change) for `nick`: the holder (another
    /// session) or the incoming nick dies, or both ([`strict::nick_collision`]). True when the incoming nick may be
    /// taken (no holder, or the holder died alone).
    fn collide(
        &self,
        state: &mut State,
        changer: Option<SessionId>,
        claim: NickClaim,
        nick: &str,
    ) -> bool {
        let Some(holder) = state
            .nicks
            .get(&rules::casefold_rfc1459(nick))
            .copied()
            .filter(|h| Some(*h) != changer)
        else {
            return true;
        };
        let Some(h) = state.users.get(&holder) else {
            return true;
        };
        let held = NickClaim {
            ts: strict::ts_of(h.nick_ts),
            ident: &h.ident,
            ip: &h.ip,
        };
        match strict::nick_collision(claim, held) {
            Collision::NewDies => {
                if let Some(c) = changer {
                    remove_user(state, c);
                }
                false
            }
            Collision::OldDies => {
                remove_user(state, holder);
                true
            }
            Collision::BothDie => {
                remove_user(state, holder);
                if let Some(c) = changer {
                    remove_user(state, c);
                }
                false
            }
        }
    }

    /// `NICK` change of a P10 user (ircu2 `ms_nick` with a user source; P11.md §7.2): a case change applies; a held
    /// nick collides ([`Cx::collide`]); the nick TS becomes the given one.
    fn nick_change(&self, state: &mut State, session: SessionId, nick: &str, ts: u64) {
        if !is_foreign(state, session) || !nick_ok(nick) {
            return;
        }
        let Some(u) = state.users.get(&session) else {
            return;
        };
        let (ident, ip) = (u.ident.clone(), u.ip.clone());
        let claim = NickClaim {
            ts,
            ident: &ident,
            ip: &ip,
        };
        if self.collide(state, Some(session), claim, nick) {
            apply_nick::rename(state, session, nick, ts_stamp(self.origin, ts));
        }
    }

    /// `KILL` (`m_kill.c` `ms_kill`): see the module docs.
    fn kill(&self, state: &mut State, by: P10Source, target: SessionId, reason: &str) {
        let Some(by) = self.source(state, by) else {
            return;
        };
        if !state.users.contains_key(&target) {
            return;
        }
        if is_foreign(state, target) {
            remove_user(state, target);
            return;
        }
        match by {
            P10Source::Server(n) => {
                if state
                    .p10
                    .servers
                    .get(&n)
                    .is_some_and(|s| self.cfg.is_uworld(&s.name))
                {
                    kill_user(state, target, reason);
                }
            }
            P10Source::User(s) => apply_oper::kill(state, s, target, reason),
        }
    }

    /// A P10 user's own `MODE` (P11.md §7.3): `+o` takes the configured class whatever the change carries, `-o`
    /// drops it; the others as a mesh user's (`apply_user::mode_change`).
    fn user_mode(&self, state: &mut State, session: SessionId, changes: &[UserModeChange]) {
        if !is_foreign(state, session) {
            return;
        }
        for change in changes {
            match change {
                UserModeChange::Oper { .. } => {
                    if let Some(u) = state.users.get_mut(&session) {
                        u.oper = Some(foreign_grant(&self.cfg.oper_class));
                    }
                }
                UserModeChange::Invisible { on } => {
                    if let Some(u) = state.users.get_mut(&session) {
                        u.invisible = *on;
                    }
                }
                _ => apply_user::mode_change(state, self.event, session, change),
            }
        }
    }

    /// A user `OPMODE` (`m_opmode.c` `ms_opmode` 167-222): only from a uworld server (ircu2 also wants the U:line's
    /// oper flag for `+o`/`-o`; the signed config's `uworld` list carries none, so every uworld server may), applied
    /// by [`apply_user::user_opmode`] with the configured class.
    fn user_opmode(
        &self,
        state: &mut State,
        by: ServerNumeric,
        target: SessionId,
        mode: UserOpMode,
    ) {
        let uworld = state
            .p10
            .servers
            .get(&by)
            .is_some_and(|s| self.cfg.is_uworld(&s.name));
        if uworld {
            let grant = foreign_grant(&self.cfg.oper_class);
            apply_user::user_opmode(state, self.event, target, mode, grant);
        }
    }

    /// `BURST` ([`strict::burst`]; P11.md §8.1). Only P10 users join through it; our net riders are mesh users.
    fn burst(
        &self,
        state: &mut State,
        name: &str,
        ts: u64,
        modes: &crate::state::ChannelModes,
        members: &[BurstMember],
        bans: &[String],
    ) {
        if !rules::valid_channel_name(name) {
            return;
        }
        // At most a full list's worth per line:
        // the merge below is quadratic in ours and theirs, and the channel keeps at most `LIST_CEILING`
        // (`write_back`). A real `BURST` line (512 bytes) carries far fewer; only a broken event reaches the cut.
        let bans = &bans[..bans.len().min(rules::LIST_CEILING)];
        let theirs = BurstChannel {
            ts,
            modes: modes.clone(),
            members: members
                .iter()
                .filter(|m| is_foreign(state, m.session) && state.users.contains_key(&m.session))
                .map(|m| (m.session, (m.op, m.voice)))
                .collect(),
            bans: bans.iter().map(|b| rules::casefold_rfc1459(b)).collect(),
        };
        let masks: BTreeMap<String, &String> = bans
            .iter()
            .map(|b| (rules::casefold_rfc1459(b), b))
            .collect();
        let key = rules::casefold_rfc1459(name);
        let Some(chan) = state.channels.get(&key) else {
            if theirs.members.is_empty() {
                return;
            }
            let mut chan = new_channel(name, ts_stamp(self.origin, ts));
            chan.modes = theirs.modes.clone();
            self.write_back(state, &key, chan, &theirs, &masks);
            return;
        };
        let ours = BurstChannel {
            ts: strict::ts_of(chan.created),
            modes: chan.modes.clone(),
            members: chan
                .members
                .iter()
                .map(|(s, m)| (*s, (m.op, m.voice)))
                .collect(),
            bans: chan.bans.keys().cloned().collect(),
        };
        let out = strict::burst(&ours, &theirs, |sid| rider_traits(state, *sid));
        // Riders leave first; the channel stays for the burst's members even if they were all of ours.
        let mut chan = chan.clone();
        for rider in &out.riders {
            chan.members.remove(rider);
            if let Some(u) = state.users.get_mut(rider) {
                u.channels.remove(&key);
            }
        }
        if out.channel.ts != ours.ts {
            chan.created = ts_stamp(self.origin, out.channel.ts);
        }
        if out.wiped {
            chan.topic = None;
            chan.excepts.clear();
        }
        if out.net_ride {
            chan.invites.clear();
        }
        chan.modes = out.channel.modes.clone();
        chan.bans.retain(|k, _| out.channel.bans.contains(k));
        for (sid, (op, voice)) in &out.channel.members {
            if let Some(m) = chan.members.get_mut(sid) {
                m.op = *op;
                m.voice = *voice;
                m.delayed &= !(*op || *voice);
            }
        }
        let added = BurstChannel {
            members: out
                .channel
                .members
                .iter()
                .filter(|(s, _)| !chan.members.contains_key(s))
                .map(|(s, st)| (*s, *st))
                .collect(),
            ..out.channel.clone()
        };
        self.write_back(state, &key, chan, &added, &masks);
    }

    /// Stores `chan` under `key` with the members of `add` joined (delayed on `+D` without status) and the bans of
    /// `add` it lacks (`who` `*` as ircu2's bursted bans, `m_burst.c` 418) while the list holds fewer than
    /// `rules::LIST_CEILING` (IRCu limits no server's bans; the ceiling is the mesh's, docs/ircu-differences.md);
    /// a channel left without members goes.
    fn write_back(
        &self,
        state: &mut State,
        key: &str,
        mut chan: Channel,
        add: &BurstChannel<SessionId>,
        masks: &BTreeMap<String, &String>,
    ) {
        for (sid, (op, voice)) in &add.members {
            chan.members.insert(
                *sid,
                Membership {
                    op: *op,
                    voice: *voice,
                    delayed: chan.modes.del_joins && !op && !voice,
                },
            );
            // A member holds no invite: joining uses it up (`m_join.c` 294).
            chan.invites.remove(sid);
            if let Some(u) = state.users.get_mut(sid) {
                u.channels.insert(key.to_owned());
            }
        }
        for b in &add.bans {
            if !chan.bans.contains_key(b) && chan.bans.len() < rules::LIST_CEILING {
                chan.bans.insert(
                    b.clone(),
                    ListEntry {
                        mask: masks.get(b).map_or_else(|| b.clone(), |m| (*m).clone()),
                        set_by: "*".to_owned(),
                        set_at: self.event.stamp,
                    },
                );
            }
        }
        if chan.members.is_empty() {
            state.channels.remove(key);
        } else {
            state.channels.insert(key.to_owned(), chan);
        }
    }

    /// `CREATE` ([`strict::create`]; P11.md §8.2) of one channel by a P10 user.
    fn create(&self, state: &mut State, session: SessionId, name: &str, ts: u64) {
        if !is_foreign(state, session) || !rules::valid_channel_name(name) {
            return;
        }
        let key = rules::casefold_rfc1459(name);
        let bursting = state
            .p10
            .user(session)
            .and_then(|f| state.p10.servers.get(&f.server))
            .is_some_and(|s| s.bursting);
        let now = strict::ts_of(self.event.stamp);
        let Some(chan) = state.channels.get_mut(&key) else {
            let chan = new_channel(name, ts_stamp(self.origin, ts));
            self.join_as(state, &key, chan, session, true);
            return;
        };
        if chan.members.contains_key(&session) {
            return;
        }
        let op = match strict::create(strict::ts_of(chan.created), ts, now, bursting) {
            strict::Create::Op => {
                if strict::ts_of(chan.created) != ts {
                    chan.created = ts_stamp(self.origin, ts);
                }
                true
            }
            strict::Create::NoOp => false,
        };
        let chan = chan.clone();
        self.join_as(state, &key, chan, session, op);
    }

    /// `JOIN` ([`strict::join_wipes`]; P11.md §8.3) of one channel by a P10 user: no mode check (a server's join).
    fn join(&self, state: &mut State, session: SessionId, name: &str, ts: Option<u64>) {
        if !is_foreign(state, session) || !rules::valid_channel_name(name) {
            return;
        }
        let key = rules::casefold_rfc1459(name);
        let mut chan = match state.channels.get(&key) {
            None => new_channel(
                name,
                ts.filter(|t| *t != 0)
                    .map_or(self.event.stamp, |t| ts_stamp(self.origin, t)),
            ),
            Some(c) if c.members.contains_key(&session) => return,
            Some(c) => c.clone(),
        };
        if strict::join_wipes(strict::ts_of(chan.created), ts) {
            chan.created = ts_stamp(self.origin, ts.unwrap_or_default());
            chan.modes = rules::DEFAULT_CHANNEL_MODES;
            for m in chan.members.values_mut() {
                m.op = false;
                m.voice = false;
            }
        }
        self.join_as(state, &key, chan, session, false);
    }

    /// Stores `chan` with `session` joined (op as given; delayed on `+D` without op).
    fn join_as(
        &self,
        state: &mut State,
        key: &str,
        mut chan: Channel,
        session: SessionId,
        op: bool,
    ) {
        chan.invites.remove(&session);
        chan.members.insert(
            session,
            Membership {
                op,
                voice: false,
                delayed: chan.modes.del_joins && !op,
            },
        );
        state.channels.insert(key.to_owned(), chan);
        if let Some(u) = state.users.get_mut(&session) {
            u.channels.insert(key.to_owned());
        }
    }

    /// `KICK` (`m_kick.c` `ms_kick`): see the module docs.
    ///
    /// A P10 member goes even when its kicker is a user the mesh no longer has: `ms_kick` checks no kicker for a
    /// victim behind the kick's own link (236-237), and the P10 side has applied the kick. The mesh can have lost the
    /// kicker first, though it kicked on the P10 side before: a batch the border's side state at a Merge did not hold
    /// applies after that Merge, whose nick collision with a user of another side removed the kicker). Refused, the kick left the victim in the mesh's channel for good: the diff cannot join a P10 user.
    fn kick(&self, state: &mut State, by: P10Source, name: &str, target: SessionId) {
        let gone = matches!(by, P10Source::User(s) if !state.users.contains_key(&s));
        let by = match self.source(state, by) {
            Some(by) => Some(by),
            None if gone && is_foreign(state, target) => None,
            None => return,
        };
        let key = rules::casefold_rfc1459(name);
        let Some(chan) = state.channels.get(&key) else {
            return;
        };
        if !chan.members.contains_key(&target) {
            return;
        }
        let allowed = match by {
            None | Some(P10Source::Server(_)) => true,
            Some(P10Source::User(s)) => is_foreign(state, target) || apply_channel::is_op(chan, s),
        };
        if allowed {
            apply_channel::remove_member(state, &key, target);
        }
    }

    /// Channel `MODE` (`m_mode.c` `ms_mode`, [`strict::mode_ts`]): a server's is forced; a user's needs op and is then
    /// forced too (`m_mode.c` 244-251, `MODE_PARSE_FORCE`): `+R` and a channel service's `-o`, which a *local* user may
    /// not change (`channel.c` 3347-3350 `MyUser`), apply from a remote one, as GNUWorld's X sets `+R`.
    fn mode(
        &self,
        state: &mut State,
        by: P10Source,
        name: &str,
        changes: &[ModeChange],
        ts: Option<u64>,
    ) {
        let Some(by) = self.source(state, by) else {
            return;
        };
        let key = rules::casefold_rfc1459(name);
        let Some(chan) = state.channels.get(&key) else {
            return;
        };
        let accepted = match by {
            P10Source::Server(_) => true,
            P10Source::User(s) => apply_channel::is_op(chan, s),
        };
        if !accepted {
            return;
        }
        match strict::mode_ts(strict::ts_of(chan.created), ts) {
            strict::ModeTs::Ignore => return,
            strict::ModeTs::Adopt(t) => {
                if let Some(c) = state.channels.get_mut(&key) {
                    c.created = ts_stamp(self.origin, t);
                }
            }
            strict::ModeTs::Apply => {}
        }
        match by {
            P10Source::Server(_) | P10Source::User(_) => {
                self.forced_mode(state, by, name, changes);
            }
        }
    }

    /// A server's forced channel modes (`MODE_PARSE_FORCE`): each change applies as an operator's would.
    fn forced_mode(&self, state: &mut State, by: P10Source, name: &str, changes: &[ModeChange]) {
        // A user's changes are recorded under its nick, as ircu2's `cli_name` and the mesh's own `MODE`.
        let setter = match by {
            P10Source::User(s) => state
                .users
                .get(&s)
                .map(|u| u.nick.clone())
                .unwrap_or_default(),
            P10Source::Server(_) => self.source_name(state, by),
        };
        let exceptions = rules::ban_exceptions(state);
        if let Some(chan) = state.channels.get_mut(&rules::casefold_rfc1459(name)) {
            for change in changes {
                apply_channel::apply_change(chan, self.event, &setter, change, exceptions);
            }
        }
    }

    /// `TOPIC` ([`strict::topic_accepted`]; P11.md §8.6): the setter given or the source; the topic TS given, else
    /// the event's (never before the old one, `do_settopic`). A new text reveals a delayed setter.
    #[allow(clippy::too_many_arguments)]
    fn topic(
        &self,
        state: &mut State,
        by: P10Source,
        name: &str,
        chan_ts: Option<u64>,
        topic_ts: Option<u64>,
        setter: Option<&str>,
        text: &str,
    ) {
        let Some(by) = self.source(state, by) else {
            return;
        };
        let who = setter.map_or_else(|| self.source_name(state, by), str::to_owned);
        let Some(chan) = state.channels.get_mut(&rules::casefold_rfc1459(name)) else {
            return;
        };
        let ours = chan.topic.as_ref().map(|t| strict::ts_of(t.set_at));
        if !strict::topic_accepted(strict::ts_of(chan.created), ours, chan_ts, topic_ts) {
            return;
        }
        let old = chan.topic.as_ref().map_or("", |t| t.text.as_str());
        let changed = rules::casefold_rfc1459(old) != rules::casefold_rfc1459(text);
        let set_at = match topic_ts.filter(|t| *t != 0) {
            Some(t) => ts_stamp(self.origin, t),
            None => chan
                .topic
                .as_ref()
                .map_or(self.event.stamp, |t| t.set_at.max(self.event.stamp)),
        };
        if changed
            && let P10Source::User(s) = by
            && let Some(m) = chan.members.get_mut(&s)
        {
            m.delayed = false;
        }
        chan.topic = (!text.is_empty()).then(|| Topic {
            text: text.to_owned(),
            set_by: who,
            set_at,
        });
    }

    /// May `by` set network-wide bans needing `privilege` (a server always; a P10 operator with it in its class)?
    fn may_ban(&self, state: &State, by: P10Source, privilege: Priv) -> bool {
        match by {
            P10Source::Server(_) => true,
            P10Source::User(s) => state
                .users
                .get(&s)
                .and_then(|u| rules::oper_authority(state, u))
                .is_some_and(|a| a.may(privilege, Target::Network)),
        }
    }

    /// `GLINE` (`m_gline.c` `ms_gline`, P11.md §10), global forms: by `lastmod`, a newer change applies (as a mesh
    /// `GlineSet` would, `apply_ban::gline_apply`), an equal or older one changes nothing.
    #[allow(clippy::too_many_arguments)]
    fn gline(
        &self,
        state: &mut State,
        by: P10Source,
        mask: &str,
        active: Option<bool>,
        expire_ms: u64,
        lifetime_ms: u64,
        lastmod: u64,
        reason: &str,
    ) {
        let Some(by) = self.source(state, by) else {
            return;
        };
        let setter = self.source_name(state, by);
        let Some(given) = rules::make_gline(
            mask,
            reason,
            expire_ms,
            lifetime_ms,
            active.unwrap_or(true),
            &setter,
            ts_stamp(self.origin, lastmod),
        ) else {
            return;
        };
        let privilege = if given.badchan {
            Priv::Badchan
        } else {
            Priv::Gline
        };
        if !self.may_ban(state, by, privilege) {
            return;
        }
        if state
            .glines
            .get(&given.key())
            .is_some_and(|g| strict::ts_of(g.lastmod) >= lastmod)
        {
            return;
        }
        apply_ban::gline_apply(state, self.event.stamp.wall_ms, given, active);
    }

    /// `JUPE` (`m_jupe.c` `ms_jupe`, P11.md §10), global forms, by `lastmod` as G-lines. Our own name and members'
    /// cannot be juped.
    #[allow(clippy::too_many_arguments)]
    fn jupe(
        &self,
        state: &mut State,
        by: P10Source,
        server: &str,
        active: bool,
        expire_ms: u64,
        lastmod: u64,
        reason: &str,
    ) {
        let Some(by) = self.source(state, by) else {
            return;
        };
        if server.eq_ignore_ascii_case(&self.cfg.name) || !self.may_ban(state, by, Priv::Jupe) {
            return;
        }
        if state
            .jupes
            .get(&server.to_ascii_lowercase())
            .is_some_and(|j| strict::ts_of(j.lastmod) >= lastmod)
        {
            return;
        }
        let setter = self.source_name(state, by);
        apply_ban::jupe_apply(
            state,
            self.event.stamp.wall_ms,
            ts_stamp(self.origin, lastmod),
            &setter,
            server,
            reason,
            expire_ms,
            active,
        );
    }
}

/// `session` is a P10 user.
fn is_foreign(state: &State, session: SessionId) -> bool {
    state.p10.users.contains_key(&session)
}

/// A new channel `name` of TS `created`, no members yet.
fn new_channel(name: &str, created: Stamp) -> Channel {
    Channel {
        name: name.to_owned(),
        created,
        members: BTreeMap::new(),
        modes: rules::DEFAULT_CHANNEL_MODES,
        topic: None,
        bans: BTreeMap::new(),
        excepts: BTreeMap::new(),
        invites: BTreeSet::new(),
    }
}
