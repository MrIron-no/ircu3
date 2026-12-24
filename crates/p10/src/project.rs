//! The mesh state as the P10 peer should see it (p10-border.md §4.2 `project_p10`): the [`Target`] that
//! [`crate::diff`] drives the [`Mirror`](crate::mirror::Mirror) towards.
//!
//! It holds what the border controls: the mesh's P10 servers behind ours ([`mesh_servers`]: one per member that
//! carries users and is not split off, and the virtual Hydra server), mesh users under the numnicks the replicated
//! state gives them (`State::numnicks`), every global channel with the members either side can name, G-lines and
//! jupes. The P10 domain's own servers and users are the peer's; they appear only as channel members, through
//! [`Foreign`].
//!
//! Limits applied here (P11.md §15.3): a nick longer than `NICKLEN` (15) cannot be introduced to P10 and is left
//! out (counted in [`Target::skipped`]); the username is cut to 10 bytes, the host to 63, the realname to 50.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::numnick::NumnickHome;
use ircu3_core::oper::OperScope;
use ircu3_core::p10::P10State;
use ircu3_core::rules::{self, casefold_rfc1459};
use ircu3_core::state::{Channel, State, User};
use serde::{Deserialize, Serialize};

use crate::base64::{ClientNumeric, ServerNumeric};
use crate::mirror::{MChannel, MGline, MJupe, MMember, MModes, MServer, MTopic, MUser};
use crate::parse::{AccountArg, MAX_OPLEVEL, ServerFlags, Umodes};
use crate::scope::DiffScope;
use crate::wire::truncate_bytes;

/// `NICKLEN` (`include/ircd_defs.h:41`).
pub const NICKLEN: usize = 15;
/// `USERLEN` (`include/ircd_defs.h:47`).
pub const USERLEN: usize = 10;
/// `HOSTLEN` (`include/ircd_defs.h:66`).
pub const HOSTLEN: usize = 63;
/// `REALLEN` (`include/ircd_defs.h:76`).
pub const REALLEN: usize = 50;
/// Every simple channel mode ircu2 `main` knows, in BURST order (P11.md §15.1).
pub const ALL_CHANMODES: &str = "spmtinrDRcCuMZ";

/// Which mesh users belong to the P10 domain. The replicated `State::p10` ([`P10State`]) answers it.
pub trait Foreign {
    /// The P10 numeric of a user the peer introduced; `None` for a mesh user.
    fn foreign_numeric(&self, session: SessionId, user: &User) -> Option<ClientNumeric>;
}

impl Foreign for P10State {
    fn foreign_numeric(&self, session: SessionId, _user: &User) -> Option<ClientNumeric> {
        self.user(session)
            .and_then(|f| ClientNumeric::from_core(f.server, f.numeric))
    }
}

/// What the domain's peer supports (p10-border.md §2 `chanmodes`). The signed config's P10 table
/// (`NetConfig::p10`, `P10Config`) has no `chanmodes` yet, so the border uses the default (every mode ircu2 `main`
/// knows).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ProjectOpts {
    /// Simple channel modes the peer knows; others are left out (an unknown letter in a BURST is a protocol
    /// violation, `ircd/m_burst.c:288-291`).
    pub chanmodes: String,
}

impl Default for ProjectOpts {
    fn default() -> ProjectOpts {
        ProjectOpts {
            chanmodes: ALL_CHANMODES.to_string(),
        }
    }
}

/// The description of the virtual Hydra server's `SERVER` line.
pub const HYDRA_DESCRIPTION: &str = "Hydra sessions";

/// The description of a member's `SERVER` line: the one every member gives itself and every other member in `312`,
/// `351` and `LINKS`, so P10 clients see a member's server as the mesh's clients do. The network config's
/// `[p10] description` describes the gateway's own server only.
pub const MEMBER_DESCRIPTION: &str = "ircu3 mesh server";

/// The desired peer view.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Target {
    /// The mesh's P10 servers behind ours ([`mesh_servers`]).
    pub servers: BTreeMap<ServerNumeric, MServer>,
    /// Mesh users by their numnick on one of `servers` (`channels` filled).
    pub users: BTreeMap<ClientNumeric, MUser>,
    /// Session to numeric for every user the target names, ours and foreign.
    pub sessions: BTreeMap<SessionId, ClientNumeric>,
    /// Global channels by casefolded name.
    pub channels: BTreeMap<String, MChannel>,
    /// G-lines by casefolded mask.
    pub glines: BTreeMap<String, MGline>,
    /// Jupes by lowercased server name.
    pub jupes: BTreeMap<String, MJupe>,
    /// Mesh users that cannot be shown to P10 (nick too long).
    pub skipped: BTreeSet<SessionId>,
    /// The TLS client certificate fingerprints of `users` that have one (`State::tls_fingerprints`, rules version 2),
    /// for the `+z` argument of their `N`.
    #[serde(default)]
    pub fingerprints: BTreeMap<ClientNumeric, String>,
}

/// The mesh's P10 servers behind the gateway's (p10-border.md "Presentation to P10"), a flat tree: one per member
/// that carries users (every role but gateway, `NetConfig::p10_member_servers`) at the gateway's numeric plus its
/// member id, and the virtual Hydra server (`P10Config::hydra_numeric`). A member split off at the second stage of a
/// netsplit is left out; one only cut off by a soft split (the first stage, `State::soft_split`) stays, so P10 sees
/// nothing of it. Empty without a `p10` table.
pub fn mesh_servers(state: &State) -> BTreeMap<ServerNumeric, MServer> {
    let mut out = BTreeMap::new();
    let Some(net) = state.network.as_ref() else {
        return out;
    };
    let Some(p10) = net.p10.as_deref() else {
        return out;
    };
    let Some(gateway) = ServerNumeric::from_core(p10.numeric) else {
        return out;
    };
    let server = |name: String, description: &str| MServer {
        name,
        uplink: Some(gateway),
        hops: 2,
        link_ts: 0,
        protocol: 10,
        flags: ServerFlags {
            ipv6: true,
            ..ServerFlags::default()
        },
        bursting: false,
        description: description.to_string(),
    };
    for (id, numeric, name) in net.p10_member_servers() {
        if member_shown(state, id)
            && let Some(n) = ServerNumeric::from_core(numeric)
        {
            out.insert(n, server(name, MEMBER_DESCRIPTION));
        }
    }
    if let Some(n) = p10.hydra_numeric().and_then(ServerNumeric::from_core) {
        out.insert(n, server(p10.hydra_name(), HYDRA_DESCRIPTION));
    }
    out
}

/// Member `id`'s P10 server is shown: the member is on the state's side (the whole network before any
/// `Partition`), or held by a soft split.
fn member_shown(state: &State, id: ServerId) -> bool {
    state.side.as_ref().is_none_or(|s| s.contains(&id)) || state.soft_split.contains_key(&id)
}

/// The numnick of mesh user `session` (`State::numnicks`), when its server is shown ([`mesh_servers`]).
pub fn numnick_of(state: &State, session: SessionId) -> Option<ClientNumeric> {
    let p10 = state.network.as_ref()?.p10.as_deref()?;
    let n = state.numnicks.get(session)?;
    let server = match n.home {
        NumnickHome::Hydra => p10.hydra_numeric()?,
        NumnickHome::Member(id) => {
            if !member_shown(state, id) {
                return None;
            }
            p10.member_numeric(id)?
        }
    };
    ClientNumeric::from_core(server, n.client)
}

/// The P10 server mesh user `session` appears on: its numeric, name and description.
pub fn user_server(state: &State, session: SessionId) -> Option<(ServerNumeric, MServer)> {
    let n = numnick_of(state, session)?;
    let s = mesh_servers(state).remove(&n.server)?;
    Some((n.server, s))
}

/// Projects `state`. Mesh users take their numnicks from the state ([`numnick_of`]); `now_ms` decides which G-lines
/// are still kept.
pub fn project(state: &State, foreign: &impl Foreign, opts: &ProjectOpts, now_ms: u64) -> Target {
    let mut t = Target {
        servers: mesh_servers(state),
        ..Target::default()
    };
    for (sid, u) in &state.users {
        t.add_user(state, foreign, *sid, u);
    }
    for (key, c) in &state.channels {
        if !c.name.starts_with('#') {
            continue;
        }
        if let Some(pc) = project_channel(c, &t.sessions, opts) {
            for n in pc.members.keys() {
                if let Some(u) = t.users.get_mut(n) {
                    u.channels.insert(key.clone());
                }
            }
            t.channels.insert(key.clone(), pc);
        }
    }
    for g in state.glines.values() {
        if !rules::gline_alive(g, now_ms) {
            continue;
        }
        let mask = match &g.host {
            Some(h) => format!("{}@{h}", g.user),
            None => g.user.clone(),
        };
        t.glines.insert(
            casefold_rfc1459(&mask),
            MGline {
                mask,
                active: g.active,
                expire: g.expire_ms / 1000,
                lastmod: g.lastmod.wall_ms / 1000,
                lifetime: (g.lifetime_ms != 0).then_some(g.lifetime_ms / 1000),
                reason: g.reason.clone(),
            },
        );
    }
    for j in state.jupes.values() {
        t.jupes.insert(j.key(), project_jupe(j));
    }
    t
}

/// The part of [`project`] that `scope` names ([`crate::scope`]): the servers whole; the named users (with all their
/// channels); each named channel whole, with its members' numerics in `sessions` (members not named get no `MUser`);
/// the named jupes. No G-lines: a change that sets one may remove any user it matches, so the border diffs it whole.
/// `skipped` holds the named users that cannot be shown.
pub fn project_scoped(
    state: &State,
    foreign: &impl Foreign,
    opts: &ProjectOpts,
    scope: &DiffScope,
) -> Target {
    let mut t = Target {
        servers: mesh_servers(state),
        ..Target::default()
    };
    for sid in &scope.users {
        let Some(u) = state.users.get(sid) else {
            continue;
        };
        if let Some(n) = t.add_user(state, foreign, *sid, u) {
            let channels = u.channels.iter().filter(|k| {
                state
                    .channels
                    .get(*k)
                    .is_some_and(|c| c.name.starts_with('#') && c.members.contains_key(sid))
            });
            if let Some(mu) = t.users.get_mut(&n) {
                mu.channels.extend(channels.cloned());
            }
        }
    }
    for key in &scope.channels {
        let Some(c) = state.channels.get(key).filter(|c| c.name.starts_with('#')) else {
            continue;
        };
        for sid in c.members.keys() {
            if t.sessions.contains_key(sid) || t.skipped.contains(sid) {
                continue;
            }
            if let Some(u) = state.users.get(sid)
                && let Some(n) = shown_numeric(state, foreign, &t.servers, *sid, u)
            {
                t.sessions.insert(*sid, n);
            }
        }
        if let Some(pc) = project_channel(c, &t.sessions, opts) {
            t.channels.insert(key.clone(), pc);
        }
    }
    for key in &scope.jupes {
        if let Some(j) = state.jupes.get(key) {
            t.jupes.insert(key.clone(), project_jupe(j));
        }
    }
    t
}

impl Target {
    /// Adds mesh user `sid` as `project` shows it: a foreign user's numeric in `sessions`; one of ours also in `users`
    /// (without its channels), unless it cannot be shown (`skipped`). Returns our numnick for it.
    fn add_user(
        &mut self,
        state: &State,
        foreign: &impl Foreign,
        sid: SessionId,
        u: &User,
    ) -> Option<ClientNumeric> {
        if let Some(n) = foreign.foreign_numeric(sid, u) {
            self.sessions.insert(sid, n);
            return None;
        }
        let Some(n) = ours_numeric(state, &self.servers, sid, u) else {
            self.skipped.insert(sid);
            return None;
        };
        self.sessions.insert(sid, n);
        self.users.insert(n, project_user(state, u));
        if let Some(f) = state.tls_fingerprints.get(&sid) {
            self.fingerprints.insert(n, f.clone());
        }
        Some(n)
    }
}

/// The numeric under which `project` shows mesh user `sid` (with the shown `servers`): a foreign user's own, else our
/// numnick for it; `None` when it cannot be shown (a nick longer than [`NICKLEN`], a server not shown).
pub fn shown_numeric(
    state: &State,
    foreign: &impl Foreign,
    servers: &BTreeMap<ServerNumeric, MServer>,
    sid: SessionId,
    u: &User,
) -> Option<ClientNumeric> {
    foreign
        .foreign_numeric(sid, u)
        .or_else(|| ours_numeric(state, servers, sid, u))
}

/// Our numnick for mesh user `sid`, if it can be shown to P10.
fn ours_numeric(
    state: &State,
    servers: &BTreeMap<ServerNumeric, MServer>,
    sid: SessionId,
    u: &User,
) -> Option<ClientNumeric> {
    if u.nick.len() > NICKLEN {
        return None;
    }
    numnick_of(state, sid).filter(|n| servers.contains_key(&n.server))
}

fn project_jupe(j: &ircu3_core::state::Jupe) -> MJupe {
    MJupe {
        server: j.server.clone(),
        active: j.active,
        expire: j.expire_ms / 1000,
        lastmod: j.lastmod.wall_ms / 1000,
        reason: j.reason.clone(),
    }
}

/// A mesh user as P10 sees it (umode letters of P11.md §15.2; `+o` only for a network-wide operator, or a service's
/// pseudo-user shown `+o`).
pub fn project_user(state: &State, u: &User) -> MUser {
    let m = &u.umodes;
    let global_oper = m.pseudo_oper
        || rules::oper_authority(state, u).is_some_and(|a| a.scope == OperScope::Network);
    let mut letters = String::new();
    for (on, c) in [
        (global_oper, 'o'),
        (u.invisible, 'i'),
        (m.wallops, 'w'),
        (m.deaf, 'd'),
        (m.chserv, 'k'),
        (m.debug, 'g'),
        (u.account.is_some(), 'r'),
        (m.block_unauth, 'R'),
        (m.hidden_host, 'x'),
        (m.tls, 'z'),
        (m.hide_idle, 'I'),
        (m.common_chans, 'c'),
    ] {
        if on {
            letters.push(c);
        }
    }
    // umode_str (ircd/s_user.c:1352-1377): the id when non-zero, the flags only after an id.
    let account = u.account.as_ref().map(|name| {
        let id = (u.account_meta.id != 0).then_some(u.account_meta.id);
        AccountArg {
            name: name.clone(),
            id,
            flags: id.and((u.account_meta.flags != 0).then_some(u.account_meta.flags)),
        }
    });
    MUser {
        nick: u.nick.clone(),
        ts: u.nick_ts.wall_ms / 1000,
        user: truncate_bytes(&u.ident, USERLEN).to_string(),
        host: truncate_bytes(&u.host, HOSTLEN).to_string(),
        ip: u
            .ip
            .parse::<IpAddr>()
            .unwrap_or(IpAddr::V4(Ipv4Addr::UNSPECIFIED)),
        umodes: Umodes::from_letters(&letters),
        account,
        realname: truncate_bytes(&u.realname, REALLEN).to_string(),
        away: u.away.clone(),
        channels: BTreeSet::new(),
        silence: u.silence.clone(),
    }
}

/// A global channel with the members `sessions` names; `None` when none is left.
fn project_channel(
    c: &Channel,
    sessions: &BTreeMap<SessionId, ClientNumeric>,
    opts: &ProjectOpts,
) -> Option<MChannel> {
    let members: BTreeMap<ClientNumeric, MMember> = c
        .members
        .iter()
        .filter_map(|(s, m)| {
            Some((
                *sessions.get(s)?,
                MMember {
                    op: m.op.then_some(MAX_OPLEVEL),
                    voice: m.voice,
                },
            ))
        })
        .collect();
    if members.is_empty() {
        return None;
    }
    let cm = &c.modes;
    let mut flags = BTreeSet::new();
    for (on, ch) in [
        (cm.secret, 's'),
        (cm.private && !cm.secret, 'p'),
        (cm.moderated, 'm'),
        (cm.topic_ops, 't'),
        (cm.invite_only, 'i'),
        (cm.no_external, 'n'),
        (cm.reg_only, 'r'),
        (cm.del_joins, 'D'),
        (cm.registered, 'R'),
        (cm.no_colour, 'c'),
        (cm.no_ctcp, 'C'),
        (cm.no_part_msgs, 'u'),
        (cm.moderate_noreg, 'M'),
        (cm.tls_only, 'Z'),
    ] {
        if on && opts.chanmodes.contains(ch) {
            flags.insert(ch);
        }
    }
    Some(MChannel {
        name: c.name.clone(),
        ts: c.created.wall_ms / 1000,
        modes: MModes {
            flags,
            limit: cm.limit,
            key: cm.key.clone(),
            apass: None,
            upass: None,
        },
        members,
        zombies: Default::default(),
        zombie_ops: Default::default(),
        // IRCu bursts a channel's bans from the head of its list (`send_channel_modes`).
        bans: ircu3_core::chanlist::listed(&c.bans)
            .into_iter()
            .map(|b| b.mask.clone())
            .collect(),
        topic: c.topic.as_ref().map(|t| MTopic {
            text: t.text.clone(),
            // P10 records the setter's nick (`ircd/m_topic.c:212`); the mesh keeps `nick!ident@host`.
            setter: t.set_by.split('!').next().unwrap_or("").to_string(),
            ts: t.set_at.wall_ms / 1000,
        }),
    })
}

#[cfg(test)]
pub(crate) mod tests;
