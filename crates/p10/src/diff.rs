//! The P10 lines that take the peer from what it believes ([`Mirror`]) to the mesh projection ([`Target`])
//! (p10-border.md §4.2).
//!
//! [`burst`] is the net burst sent once the link registers (`ircd/s_serv.c:205-279` `server_estab`): G-lines and
//! jupes, the mesh's servers behind ours (`S`), our users (`N` from their servers, then `A` if away), channels (`B`
//! lines, then `T`), `EB`. [`diff`] is the steady state: it
//! compares the two views and sends the difference, naming the actor from [`Hints`] where it has one (a mesh
//! user's KICK, MODE, TOPIC) and our server otherwise. Every line produced is applied to the mirror before the
//! next is chosen, so later decisions see the peer's predicted state (for instance that a `CREATE` made someone op,
//! or that a user-sourced `MODE` would be bounced and must come from the server instead).
//!
//! Precondition: call [`diff`] only when no inbound P10 batch is pending in the mesh (the border flushes its
//! `P10Ops` and the mesh applies them first). Otherwise a P10 user the mesh has not applied yet looks removed by
//! the mesh and is killed.
//!
//! The mesh's servers form a flat tree behind ours (p10-border.md "Presentation to P10"). One that leaves the target
//! (a member split off for good) goes with one `SQUIT`, which takes its users along on the peer; one that comes
//! back, or a member new to the mesh, is introduced as a netjoin, as an ircu2 hub relays a server linking behind it:
//! `S` as bursting (`J10`), its users and channels, then its `EB` and its `EA`. The peer sets the server's
//! `FLAG_BURST` at the `S` (`ircd/m_server.c:785-787`), trades it for `FLAG_BURST_ACK` at the `EB` and clears that at
//! the `EA` (`ircd/m_endburst.c:123-124`, `162`). The net burst's servers are past their own bursts and go as `P10`
//! (`server_estab`, `ircd/s_serv.c:235`), which sets neither flag.
//!
//! Mesh heals stay on the mesh side: a channel whose mesh timestamp is older than the peer's gets the older timestamp
//! with a `MODE` outside the net burst (`ircd/channel.c:3516-3526`), which wipes nothing on the peer, and the diff
//! sends every change (status, modes, bans, joins and parts) explicitly.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::SessionId;
use ircu3_core::p10::P10State;
use ircu3_core::rules::casefold_rfc1459;

use crate::NetworkFeatures;
use crate::base64::{self, ClientNumeric, ServerNumeric};
use crate::mirror::{MChannel, MGline, MJupe, MMember, MServer, MTopic, MUser, Mirror};
use crate::numnick::NumnickTable;
use crate::parse::{
    Body, BurstMember, BurstModes, ChanMode, ChanModeChange, Gline, GlineAction, Jupe, MAX_OPLEVEL,
    Message, NickIntro, ServerIntro, Source,
};
use crate::project::{ALL_CHANMODES, Target};
use crate::render::{pack_burst, to_wire};
use crate::scope::DiffScope;
use crate::wire::{MAX_BODY_BYTES, WireError, sanitize_text, truncate_bytes};

/// `MAXMODEPARAMS` (`include/channel.h:44`).
pub const MAX_MODE_PARAMS: usize = 6;
/// The reason of the `SQUIT` of a mesh server split off from the gateway's side.
pub const SPLIT_REASON: &str = "Split from the mesh";
/// The reason of a net ride's `KICK` (`m_burst.c` 316).
pub const NET_RIDER_REASON: &str = "Net Rider";

/// Actors and reasons for the changes since the last diff, by mesh session (from the mesh events, as
/// `crates/irc` `diff::Hints::from_events`). Channel keys are casefolded names. Without a hint a change is
/// shown as the server's, with a generic reason.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Hints {
    /// Quit reasons.
    pub quits: BTreeMap<SessionId, String>,
    /// Kills by victim.
    pub kills: BTreeMap<SessionId, KillHint>,
    /// Part reasons by (channel, session).
    pub parts: BTreeMap<(String, SessionId), String>,
    /// Kicks by (channel, target): the kicker and the reason.
    pub kicks: BTreeMap<(String, SessionId), (Option<SessionId>, String)>,
    /// The last mode changer of a channel.
    pub mode_actors: BTreeMap<String, SessionId>,
    /// The member changes of a channel's mode events, in event order: the target and `o` or `v`. A `MODE` sends its
    /// member changes in this order (ircu2 `mode_process_clients`, `channel.c` 3215-3330).
    pub member_modes: BTreeMap<String, Vec<(SessionId, char)>>,
    /// The key and limit changes of a channel's mode events, in event order: `k` or `l`. ircu2 queues both while
    /// parsing, in command order (`mode_parse_limit`, `mode_parse_key`, `channel.c`), so `+kl key 30` stays `+kl`.
    pub param_modes: BTreeMap<String, Vec<char>>,
    /// The last topic setter of a channel.
    pub topic_actors: BTreeMap<String, SessionId>,
    /// Channels a service member's pseudo-user burst-joined (`ServiceAct::BurstJoin`), with the P10 server of that
    /// member: past its burst the channel's mode changes come from that server, as GNUWorld sends its `+o` (`server.cc`
    /// 1486-1491), unless a mesh user's do; an older TS goes as its `BURST`.
    pub burst_joins: BTreeMap<String, ServerNumeric>,
    /// Channels a `BURST` reached (a P10 `B`, a service's burst join): one of our users gone from one without a kick
    /// or part hint, and still a user, was kicked there as a Net Rider, which its own server tells the peer
    /// (`<server> K #c <user> :Net Rider`, `m_burst.c` 316).
    pub net_rides: BTreeSet<String>,
}

/// Who a mesh kill comes from on the peer (ircu2 `do_kill`'s `sptr`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Killer {
    /// A mesh user: an operator, or a service's pseudo-user. From its numnick.
    User(SessionId),
    /// One of the servers shown behind ours: a service member's server-sourced act. From its numeric.
    Server(ServerNumeric),
}

/// A kill by the mesh as the peer is to see it: `<killer> D <victim> :<path> (<reason>)`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct KillHint {
    /// `None`: our server.
    pub by: Option<Killer>,
    /// The kill path as our server relays the killer's kill (ircu2 `ms_kill`, `m_kill.c` 134: `<inpath>!<path>`),
    /// without the reason: `<server>!<host>!<nick>` for a user, `<server>!<server>` for a server. `None`, or a
    /// killer the peer does not know: the kill is our server's, its path our server's name.
    pub path: Option<String>,
    /// The reason, without the parentheses.
    pub reason: String,
}

/// The sessions of the P10 domain's users, for hints about them. The replicated `State::p10` ([`P10State`])
/// answers it (as does [`crate::translate::Translator`], whose map runs ahead by the batch not yet applied).
pub trait ForeignSessions {
    fn session_of(&self, n: ClientNumeric) -> Option<SessionId>;
}

impl ForeignSessions for P10State {
    fn session_of(&self, n: ClientNumeric) -> Option<SessionId> {
        let (server, client) = n.core();
        self.session(server, client)
    }
}

/// The first lookup, then the second: the replicated state, then a table that still knows the users the mesh
/// removed since the last diff (the border's [`crate::translate::Translator`]), so that their removal finds its hint.
impl<A: ForeignSessions, B: ForeignSessions> ForeignSessions for (&A, &B) {
    fn session_of(&self, n: ClientNumeric) -> Option<SessionId> {
        self.0.session_of(n).or_else(|| self.1.session_of(n))
    }
}

/// Context of one diff.
struct Out<'a> {
    mirror: &'a mut Mirror,
    lines: Vec<Message>,
    now: u64,
    features: NetworkFeatures,
}

impl Out<'_> {
    /// Fits the message's free text into a line, applies it to the mirror and queues it. A message that still
    /// cannot be rendered is dropped.
    fn emit(&mut self, mut m: Message) {
        if fit(&mut m).is_err() {
            return;
        }
        self.mirror.apply(&m, self.now);
        self.lines.push(m);
    }

    fn server(&self) -> Source {
        Source::Server(self.mirror.our)
    }
}

/// The free text of a message, if it has one that may be cut.
fn text_mut(b: &mut Body) -> Option<&mut String> {
    match b {
        Body::Quit { reason } | Body::Kick { reason, .. } => Some(reason),
        Body::Kill { reason, .. } => reason.as_mut(),
        Body::Topic { text, .. } => Some(text),
        Body::Away { message } => message.as_mut(),
        Body::Part { reason, .. } => reason.as_mut(),
        Body::Nick(n) => Some(&mut n.realname),
        Body::Gline(g) => g.reason.as_mut(),
        Body::Jupe(j) => Some(&mut j.reason),
        _ => None,
    }
}

/// Sanitizes the free text and cuts it until the line fits in 510 bytes.
fn fit(m: &mut Message) -> Result<(), WireError> {
    if let Some(t) = text_mut(&mut m.body) {
        *t = sanitize_text(t);
    }
    match to_wire(m) {
        Err(WireError::TooLong) => {
            let len = to_wire_len(m);
            if let Some(t) = text_mut(&mut m.body) {
                let over = len.saturating_sub(MAX_BODY_BYTES);
                let keep = t.len().saturating_sub(over);
                *t = truncate_bytes(t, keep).to_string();
            }
            to_wire(m).map(|_| ())
        }
        r => r.map(|_| ()),
    }
}

/// The length the message would have without the 510-byte check.
fn to_wire_len(m: &Message) -> usize {
    crate::render::render(m)
        .map(|l| {
            let mut n = l.prefix.as_ref().map_or(0, |p| p.len() + 1) + l.command.len();
            for p in &l.params {
                n += 2 + p.len();
            }
            n
        })
        .unwrap_or(usize::MAX)
}

/// The net burst (`server_estab`, `ircd/s_serv.c:205-279`): G-lines, jupes, our users, channels with our members
/// (each followed by its topic), `EB`. Applies everything to `mirror`. `now` is in seconds.
pub fn burst(mirror: &mut Mirror, target: &Target, now: u64) -> Vec<Message> {
    burst_with(mirror, target, now, NetworkFeatures::default())
}

/// [`burst`] with the gated extensions `features` turns on.
pub fn burst_with(
    mirror: &mut Mirror,
    target: &Target,
    now: u64,
    features: NetworkFeatures,
) -> Vec<Message> {
    let mut out = Out {
        mirror,
        lines: Vec::new(),
        now,
        features,
    };
    for g in target.glines.values() {
        out.emit(gline_msg(out.server(), g, now));
    }
    for j in target.jupes.values() {
        out.emit(jupe_msg(out.server(), j, now));
    }
    for (n, s) in &target.servers {
        out.emit(server_msg(out.server(), *n, s, false, now));
    }
    for (n, u) in &target.users {
        out.emit(nick_msg(*n, u, target.fingerprints.get(n), out.features));
        if let Some(away) = &u.away {
            out.emit(Message::new(
                Source::User(*n),
                Body::Away {
                    message: Some(away.clone()),
                },
            ));
        }
        for m in silence_msgs(*n, &[], &u.silence) {
            out.emit(m);
        }
    }
    for c in target.channels.values() {
        let ours: Vec<BurstMember> = c
            .members
            .iter()
            .filter(|(n, _)| out.mirror.is_ours(**n))
            .map(|(n, m)| burst_member(*n, m))
            .collect();
        if ours.is_empty() {
            continue;
        }
        for m in pack_burst(
            out.mirror.our,
            &c.name,
            c.ts,
            &burst_modes(c),
            &ours,
            &c.bans,
        ) {
            out.emit(m);
        }
        if let Some(t) = &c.topic {
            // "%H %Tu %Tu %s :%s" (ircd/channel.c:1216-1219).
            out.emit(topic_msg(out.server(), c, t));
        }
    }
    out.emit(Message::new(out.server(), Body::EndOfBurst));
    out.lines
}

/// The steady-state difference between `mirror` and `target`; see the module doc. `numnicks` holds the sessions of
/// our users the peer knows (the table of the previous target: [`NumnickTable::of_target`]), which names the users
/// that left. `now` is in seconds.
pub fn diff(
    mirror: &mut Mirror,
    target: &Target,
    hints: &Hints,
    numnicks: &NumnickTable,
    foreign: &impl ForeignSessions,
    now: u64,
) -> Vec<Message> {
    diff_with(
        mirror,
        target,
        hints,
        numnicks,
        foreign,
        now,
        NetworkFeatures::default(),
    )
}

/// [`diff`] with the gated extensions `features` turns on.
pub fn diff_with(
    mirror: &mut Mirror,
    target: &Target,
    hints: &Hints,
    numnicks: &NumnickTable,
    foreign: &impl ForeignSessions,
    now: u64,
    features: NetworkFeatures,
) -> Vec<Message> {
    diff_scoped(
        mirror, target, None, hints, numnicks, foreign, now, features,
    )
}

/// [`diff_with`] limited to `scope` ([`crate::scope`]): `target` is the scoped projection
/// ([`crate::project::project_scoped`]) and only the peer's view of what `scope` names is compared (users the peer may
/// still hold under a numeric the scope knows, the named channels and jupes; the servers whole). `None`: the whole
/// view, with `target` the whole projection.
#[allow(clippy::too_many_arguments)]
pub fn diff_scoped(
    mirror: &mut Mirror,
    target: &Target,
    scope: Option<&DiffScope>,
    hints: &Hints,
    numnicks: &NumnickTable,
    foreign: &impl ForeignSessions,
    now: u64,
    features: NetworkFeatures,
) -> Vec<Message> {
    let mut out = Out {
        mirror,
        lines: Vec::new(),
        now,
        features,
    };
    let session_of = |n: ClientNumeric| -> Option<SessionId> {
        numnicks.session(n).or_else(|| foreign.session_of(n))
    };
    diff_policy(&mut out, target);
    // Our servers: those split off go with their users; those back are introduced (their `EB` and `EA` come last).
    let split: Vec<(ServerNumeric, MServer)> = out
        .mirror
        .ours
        .iter()
        .filter(|(n, s)| {
            target
                .servers
                .get(n)
                .is_none_or(|t| !t.name.eq_ignore_ascii_case(&s.name))
        })
        .map(|(n, s)| (*n, s.clone()))
        .collect();
    for (_, s) in split {
        out.emit(Message::new(
            out.server(),
            Body::Squit {
                server: s.name,
                link_ts: s.link_ts,
                reason: SPLIT_REASON.into(),
            },
        ));
    }
    let joining: Vec<ServerNumeric> = target
        .servers
        .keys()
        .filter(|n| !out.mirror.ours.contains_key(n))
        .copied()
        .collect();
    for n in &joining {
        out.emit(server_msg(out.server(), *n, &target.servers[n], true, now));
    }
    // Users gone from the mesh, and our numnicks the mesh gave another session meanwhile (the old one leaves first).
    let named: BTreeSet<ClientNumeric> = target.sessions.values().copied().collect();
    let target_session: BTreeMap<ClientNumeric, SessionId> =
        target.sessions.iter().map(|(s, n)| (*n, *s)).collect();
    // The peer's users to look at: all of them, or those a scoped user may be known as.
    let candidates: Vec<ClientNumeric> = match scope {
        None => out.mirror.users.keys().copied().collect(),
        Some(scope) => {
            let mut c: BTreeSet<ClientNumeric> = scope.numerics_before().collect();
            for s in &scope.users {
                c.extend(numnicks.get(*s));
                c.extend(target.sessions.get(s));
            }
            c.into_iter()
                .filter(|n| out.mirror.users.contains_key(n))
                .collect()
        }
    };
    let gone: Vec<ClientNumeric> = candidates
        .into_iter()
        .filter(|n| {
            if out.mirror.is_ours(*n) {
                !target.users.contains_key(n)
                    || numnicks
                        .session(*n)
                        .is_some_and(|s| target_session.get(n) != Some(&s))
            } else {
                !named.contains(n)
            }
        })
        .collect();
    for n in gone {
        let session = session_of(n);
        let kill = session.and_then(|s| hints.kills.get(&s));
        if out.mirror.is_ours(n) && kill.is_none() {
            let reason = session
                .and_then(|s| hints.quits.get(&s).cloned())
                .unwrap_or_else(|| "Signed off".into());
            out.emit(Message::new(Source::User(n), Body::Quit { reason }));
        } else {
            let removed = KillHint {
                by: None,
                path: None,
                reason: "Removed by the mesh".into(),
            };
            out.emit(kill_msg(out.mirror, target, kill.unwrap_or(&removed), n));
        }
    }
    diff_nick_changes(&mut out, target);
    // New users.
    for (n, u) in &target.users {
        if !out.mirror.users.contains_key(n) {
            out.emit(nick_msg(*n, u, target.fingerprints.get(n), out.features));
            if let Some(away) = &u.away {
                out.emit(Message::new(
                    Source::User(*n),
                    Body::Away {
                        message: Some(away.clone()),
                    },
                ));
            }
        }
    }
    diff_user_attributes(&mut out, target);
    for n in &joining {
        burst_joining(&mut out, target, *n);
    }
    let keys: BTreeSet<String> = match scope {
        None => target
            .channels
            .keys()
            .chain(out.mirror.channels.keys())
            .cloned()
            .collect(),
        Some(scope) => scope.channels.clone(),
    };
    for key in keys {
        diff_channel(&mut out, target, hints, &session_of, &key);
    }
    // As an ircu2 hub relays a server linking behind it: its `EB`, then its `EA` (the mesh holds the peer's side
    // already), which clear the peer's `FLAG_BURST` and `FLAG_BURST_ACK` of it (`ircd/m_endburst.c` 122-124, 161-162).
    for n in joining {
        out.emit(Message::new(Source::Server(n), Body::EndOfBurst));
        out.emit(Message::new(Source::Server(n), Body::EobAck));
    }
    out.lines
}

/// The channel memberships of `server`, one of ours joining the peer (introduced bursting by this diff), as its own
/// burst before its `EB`: as an ircu2 hub relays the `BURST` of a server linking behind it, from that server
/// (`ms_burst` relays with the linking server as the source, `m_burst.c`), packed as `send_channel_modes`
/// (`channel.c`). Ops and voices ride in the member list. Where the peer has no channel, or one newer than the mesh's,
/// the burst carries the mesh's timestamp, modes and bans, which the peer takes (an older `BURST` wipes its side,
/// `m_burst.c` 281-360); otherwise only the members, at the peer's timestamp, so their status merges (equal TS,
/// 361-365) and the modes are left to [`diff_modes`], which names their actor. Users of `server` joining later go as
/// `JOIN`/`CREATE` and a `MODE` ([`diff_channel`]).
fn burst_joining(out: &mut Out, target: &Target, server: ServerNumeric) {
    for (key, tc) in &target.channels {
        let mc = out.mirror.channels.get(key);
        let members: Vec<BurstMember> = tc
            .members
            .iter()
            .filter(|(n, _)| n.server == server && out.mirror.users.contains_key(n))
            .filter(|(n, _)| mc.is_none_or(|c| !c.members.contains_key(n)))
            .map(|(n, m)| burst_member(*n, m))
            .collect();
        if members.is_empty() {
            continue;
        }
        let peer_ts = mc.map(|c| c.ts).filter(|ts| *ts != 0);
        let lines = match peer_ts {
            Some(ts) if tc.ts == 0 || tc.ts >= ts => {
                pack_burst(server, &tc.name, ts, &BurstModes::default(), &members, &[])
            }
            _ => pack_burst(
                server,
                &tc.name,
                tc.ts,
                &burst_modes(tc),
                &members,
                &tc.bans,
            ),
        };
        for m in lines {
            out.emit(m);
        }
    }
}

/// G-lines and jupes the mesh has newer than the peer.
fn diff_policy(out: &mut Out, target: &Target) {
    for (key, g) in &target.glines {
        if out
            .mirror
            .glines
            .get(key)
            .is_none_or(|m| m.lastmod < g.lastmod)
        {
            out.emit(gline_msg(out.server(), g, out.now));
        }
    }
    for (key, j) in &target.jupes {
        if out
            .mirror
            .jupes
            .get(key)
            .is_none_or(|m| m.lastmod < j.lastmod)
        {
            out.emit(jupe_msg(out.server(), j, out.now));
        }
    }
}

/// Nick changes of our users, in an order that never collides with another of our users; a change that can only
/// happen in a cycle (two users swapping nicks) becomes a quit and a new introduction.
fn diff_nick_changes(out: &mut Out, target: &Target) {
    let mut pending: Vec<ClientNumeric> = target
        .users
        .iter()
        .filter(|(n, u)| out.mirror.users.get(n).is_some_and(|m| m.nick != u.nick))
        .map(|(n, _)| *n)
        .collect();
    loop {
        let before = pending.len();
        pending.retain(|n| {
            let t = &target.users[n];
            let holder = out.mirror.find_nick(&t.nick);
            let blocked = holder
                .is_some_and(|h| h != *n && out.mirror.is_ours(h) && target.users.contains_key(&h));
            if blocked {
                return true;
            }
            out.emit(Message::new(
                Source::User(*n),
                Body::NickChange {
                    nick: t.nick.clone(),
                    ts: t.ts,
                },
            ));
            false
        });
        if pending.is_empty() {
            break;
        }
        if pending.len() == before {
            // A cycle: the first one quits (and is introduced again with its new nick), which frees its nick.
            let n = pending.remove(0);
            out.emit(Message::new(
                Source::User(n),
                Body::Quit {
                    reason: "Nick change".into(),
                },
            ));
        }
    }
}

/// User modes, account and away of our users.
fn diff_user_attributes(out: &mut Out, target: &Target) {
    for (n, t) in &target.users {
        let Some(m) = out.mirror.users.get(n).cloned() else {
            continue;
        };
        // Modes other than r and z (r comes with ACCOUNT; neither is ever removed).
        let mut add = String::new();
        let mut del = String::new();
        for c in crate::parse::UMODE_ORDER
            .chars()
            .filter(|c| !matches!(c, 'r' | 'z' | 'O' | 's'))
        {
            match (t.umodes.has(c), m.umodes.has(c)) {
                (true, false) => add.push(c),
                (false, true) => del.push(c),
                _ => {}
            }
        }
        if t.umodes.has('z') && !m.umodes.has('z') {
            add.push('z');
        }
        if !add.is_empty() || !del.is_empty() {
            let mut modes = String::new();
            if !add.is_empty() {
                modes.push('+');
                modes.push_str(&add);
            }
            if !del.is_empty() {
                modes.push('-');
                modes.push_str(&del);
            }
            out.emit(Message::new(
                Source::User(*n),
                Body::UserMode {
                    nick: t.nick.clone(),
                    modes,
                },
            ));
        }
        // The first ACCOUNT always; P10 refuses renames, and u2.10.12 any second ACCOUNT (P11.md §7.4), so an update
        // of an account the peer knows goes only with NETWORK_FEATURES (`ircd/m_account.c` 187-193): new flags, or
        // an id where the peer has none (a different id is refused there, 146-152).
        let update = match (&t.account, &m.account) {
            (Some(_), None) => true,
            (Some(a), Some(b)) if out.features.network_features && a.name == b.name => {
                let id = a.id.unwrap_or(0) != 0 && b.id.unwrap_or(0) == 0;
                let flags = a.flags.is_some() && a.flags != b.flags;
                let id_ok = b.id.unwrap_or(0) == 0 || a.id.unwrap_or(0) == 0 || a.id == b.id;
                (id || flags) && id_ok
            }
            _ => false,
        };
        if let (true, Some(a)) = (update, &t.account) {
            out.emit(Message::new(
                out.server(),
                Body::Account {
                    target: *n,
                    account: a.name.clone(),
                    id: a.id,
                    flags: a.flags,
                },
            ));
        }
        if t.away != m.away {
            out.emit(Message::new(
                Source::User(*n),
                Body::Away {
                    message: t.away.clone(),
                },
            ));
        }
        for msg in silence_msgs(*n, &m.silence, &t.silence) {
            out.emit(msg);
        }
    }
}

/// Most bytes of the update list of one `U` line (`forward_silences` flushes before 400, `m_silence.c` 214-226).
const SILENCE_LINE_BYTES: usize = 400;

/// The `U` lines that take the peer's copy `have` of user `n`'s SILENCE list to `want` (the mesh's): `<n> U *
/// <updates>`, removals first, then additions, as `forward_silences` broadcasts a user's updates (`m_silence.c`
/// 203-244). ircu2 broadcasts only removals and exceptions and sends a positive silence back lazily, toward the
/// server of a sender it silenced (`is_silenced`, `s_user.c` 1597-1636); the border sends every change, so the peer
/// holds the mesh's list (a remote user's list takes any update, `MyUser` limits aside, `m_silence.c` 128). Both
/// lists are kept by `silence::update`'s rules, so the removals and additions give `want` exactly; should they not,
/// the whole list is replaced.
fn silence_msgs(n: ClientNumeric, have: &[String], want: &[String]) -> Vec<Message> {
    if have == want {
        return Vec::new();
    }
    let updates = |have: &[String]| -> Vec<String> {
        have.iter()
            .filter(|e| !want.contains(e))
            .map(|e| format!("-{e}"))
            .chain(
                want.iter()
                    .filter(|e| !have.contains(e))
                    .map(|e| format!("+{e}")),
            )
            .collect()
    };
    let mut list = updates(have);
    let applied =
        ircu3_core::silence::update_remote(have, &crate::mirror::silence_changes(&list.join(",")));
    if applied.list != want {
        list = have
            .iter()
            .map(|e| format!("-{e}"))
            .chain(want.iter().map(|e| format!("+{e}")))
            .collect();
    }
    let mut lines = Vec::new();
    let mut cur = String::new();
    for u in list {
        if !cur.is_empty() && cur.len() + u.len() + 1 > SILENCE_LINE_BYTES {
            lines.push(std::mem::take(&mut cur));
        }
        if !cur.is_empty() {
            cur.push(',');
        }
        cur.push_str(&u);
    }
    if !cur.is_empty() {
        lines.push(cur);
    }
    lines
        .into_iter()
        .map(|masks| {
            Message::new(
                Source::User(n),
                Body::Silence {
                    target: "*".into(),
                    masks,
                },
            )
        })
        .collect()
}

/// One channel: timestamp, departures, arrivals, modes, topic.
fn diff_channel(
    out: &mut Out,
    target: &Target,
    hints: &Hints,
    session_of: &impl Fn(ClientNumeric) -> Option<SessionId>,
    key: &str,
) {
    let tc = target.channels.get(key);
    // The server of ours a service's burst join names, if the peer knows it.
    let burst_server = hints
        .burst_joins
        .get(key)
        .copied()
        .filter(|n| out.mirror.ours.contains_key(n));
    // A mesh channel older than the peer's (a heal without a netjoin, a service's `MODE` with an older timestamp): a
    // `MODE` carrying the older timestamp, which the peer takes without wiping anything (`ircd/channel.c:3516-3526`),
    // where a `BURST` with it would wipe the peer's modes, bans and its members' op and voice
    // (`ircd/m_burst.c:281-360`). The changes the diff would send anyway go with it, and the departures, arrivals and
    // the arrivals' status follow as for any channel; the `JOIN`s then carry the channel's own timestamp and wipe
    // nothing either (`ircd/m_join.c:406-432`). A service's burst join that took the older timestamp is a `BURST`
    // (`ServiceAct::BurstJoin`, which wiped the mesh's channel): it goes as one, from that service's server, as
    // GNUWorld bursts it, so the peer kicks its own net riders as the mesh kicked its.
    let lower = match (tc, out.mirror.channels.get(key)) {
        (Some(tc), Some(mc)) if tc.ts != 0 && tc.ts < mc.ts => Some(tc),
        _ => None,
    };
    if let Some(tc) = lower.filter(|_| hints.burst_joins.contains_key(key)) {
        let ours: Vec<BurstMember> = tc
            .members
            .iter()
            .filter(|(n, _)| out.mirror.is_ours(**n))
            .map(|(n, m)| burst_member(*n, m))
            .collect();
        let from = burst_server.unwrap_or(out.mirror.our);
        for m in pack_burst(from, &tc.name, tc.ts, &burst_modes(tc), &ours, &tc.bans) {
            out.emit(m);
        }
    } else if let Some(tc) = lower {
        diff_modes(out, tc, hints, target, key, burst_server, Some(tc.ts));
        if let Some(mc) = out.mirror.channels.get(key).filter(|mc| mc.ts > tc.ts) {
            // Nothing to change: the timestamp goes with a change the peer ignores, `-l` on a channel without a limit
            // or its own limit again (`ircd/channel.c:2436-2450`).
            let change = ChanModeChange {
                add: mc.modes.limit.is_some(),
                mode: ChanMode::Limit(mc.modes.limit),
            };
            out.emit(Message::new(
                out.server(),
                Body::Mode {
                    channel: mc.name.clone(),
                    changes: vec![change],
                    ts: Some(tc.ts),
                },
            ));
        }
    }
    // Departures.
    let leaving: Vec<ClientNumeric> = out
        .mirror
        .channels
        .get(key)
        .map(|mc| {
            mc.members
                .keys()
                .filter(|n| tc.is_none_or(|tc| !tc.members.contains_key(n)))
                .copied()
                .collect()
        })
        .unwrap_or_default();
    for n in leaving {
        let Some(name) = out.mirror.channels.get(key).map(|c| c.name.clone()) else {
            break;
        };
        let session = session_of(n);
        let kick = session.and_then(|s| hints.kicks.get(&(key.to_string(), s)));
        let ours = out.mirror.is_ours(n);
        let part = session.and_then(|s| hints.parts.get(&(key.to_string(), s)).cloned());
        if ours
            && kick.is_none()
            && part.is_none()
            && hints.net_rides.contains(key)
            && target.users.contains_key(&n)
        {
            out.emit(Message::new(
                Source::Server(n.server),
                Body::Kick {
                    channel: name,
                    target: n,
                    reason: NET_RIDER_REASON.into(),
                },
            ));
        } else if ours && kick.is_none() {
            out.emit(Message::new(
                Source::User(n),
                Body::Part {
                    channels: vec![name],
                    reason: part,
                },
            ));
        } else {
            let (by, reason) = kick.cloned().unwrap_or((None, String::new()));
            let kicker = by
                .and_then(|b| target.sessions.get(&b).copied())
                .filter(|k| out.mirror.is_ours(*k) && out.mirror.is_op(&name, *k));
            let source = kicker.map_or(out.server(), Source::User);
            out.emit(Message::new(
                source,
                Body::Kick {
                    channel: name.clone(),
                    target: n,
                    reason,
                },
            ));
            // The peer keeps our kicked member as a zombie until the member's own server acknowledges the kick with
            // its `PART`, as ircu2's does on receiving a `KICK` (`make_zombie`, `ircd/channel.c`). Without it the
            // zombie keeps the peer's channel, and its timestamp, alive after the mesh's is gone.
            if out
                .mirror
                .channels
                .get(key)
                .is_some_and(|c| c.zombies.contains(&n))
            {
                out.emit(Message::new(
                    Source::User(n),
                    Body::Part {
                        channels: vec![name],
                        reason: None,
                    },
                ));
            }
        }
    }
    let Some(tc) = tc else {
        return;
    };
    // Arrivals of our users: CREATE when the peer has no channel and the user is op, JOIN otherwise.
    for (n, m) in &tc.members {
        if !out.mirror.is_ours(*n) || !out.mirror.users.contains_key(n) {
            continue;
        }
        let present = out
            .mirror
            .channels
            .get(key)
            .map(|c| c.members.contains_key(n));
        match present {
            Some(true) => {}
            None if m.op.is_some() => out.emit(Message::new(
                Source::User(*n),
                Body::Create {
                    channels: vec![tc.name.clone()],
                    ts: tc.ts,
                },
            )),
            _ => out.emit(Message::new(
                Source::User(*n),
                Body::Join {
                    channels: vec![tc.name.clone()],
                    ts: Some(tc.ts),
                },
            )),
        }
    }
    diff_modes(out, tc, hints, target, key, burst_server, None);
    diff_topic(out, tc, hints, target, key);
}

/// Channel modes, bans and member status: from the last mesh user that changed them while an op, else from
/// `server` (a service's burst join), else from ours. Each line carries the channel's timestamp as the peer has it;
/// `lower_ts`, older than that, goes with the first line instead and the peer takes it.
fn diff_modes(
    out: &mut Out,
    tc: &MChannel,
    hints: &Hints,
    target: &Target,
    key: &str,
    server: Option<ServerNumeric>,
    lower_ts: Option<u64>,
) {
    let Some(mc) = out.mirror.channels.get(key).cloned() else {
        return;
    };
    let mut del = Vec::new();
    let mut add = Vec::new();
    // The flags in the order of ircu2's mode buffer (`channel.c` `modebuf_flush_int` 1640-1660), then the parameter
    // modes in the order `mode_parse` queues them: limit and key, bans, members (`channel.c` 3594-3617).
    for f in MODEBUF_FLAGS.chars() {
        match (tc.modes.flags.contains(&f), mc.modes.flags.contains(&f)) {
            (true, false) => add.push(ChanMode::Flag(f)),
            (false, true) => del.push(ChanMode::Flag(f)),
            _ => {}
        }
    }
    let limit = |del: &mut Vec<ChanMode>, add: &mut Vec<ChanMode>| {
        if tc.modes.limit != mc.modes.limit {
            match tc.modes.limit {
                Some(l) => add.push(ChanMode::Limit(Some(l))),
                None => del.push(ChanMode::Limit(None)),
            }
        }
    };
    let key_change = |del: &mut Vec<ChanMode>, add: &mut Vec<ChanMode>| {
        if tc.modes.key != mc.modes.key {
            if let Some(k) = &mc.modes.key {
                del.push(ChanMode::Key(k.clone()));
            }
            if let Some(k) = &tc.modes.key {
                add.push(ChanMode::Key(k.clone()));
            }
        }
    };
    // The limit first, unless the mode events changed the key before it.
    let params = hints.param_modes.get(key).map_or(&[][..], Vec::as_slice);
    let first = |c: char| params.iter().position(|&m| m == c).unwrap_or(usize::MAX);
    if first('k') < first('l') {
        key_change(&mut del, &mut add);
        limit(&mut del, &mut add);
    } else {
        limit(&mut del, &mut add);
        key_change(&mut del, &mut add);
    }
    let tbans: BTreeMap<String, &String> =
        tc.bans.iter().map(|b| (casefold_rfc1459(b), b)).collect();
    let mbans: BTreeMap<String, &String> =
        mc.bans.iter().map(|b| (casefold_rfc1459(b), b)).collect();
    for (f, b) in &mbans {
        if !tbans.contains_key(f) {
            del.push(ChanMode::Ban((*b).clone()));
        }
    }
    for (f, b) in &tbans {
        if !mbans.contains_key(f) {
            add.push(ChanMode::Ban((*b).clone()));
        }
    }
    let made = hints.member_modes.get(key).map_or(&[][..], Vec::as_slice);
    let rank = |n: ClientNumeric, letter: char| {
        made.iter()
            .position(|(s, l)| *l == letter && target.sessions.get(s) == Some(&n))
            .unwrap_or(usize::MAX)
    };
    let mut members = Vec::new();
    for (n, t) in &tc.members {
        let Some(m) = mc.members.get(n) else {
            continue;
        };
        if t.op.is_some() != m.op.is_some() {
            members.push((rank(*n, 'o'), t.op.is_some(), ChanMode::Op(*n, None)));
        }
        if t.voice != m.voice {
            members.push((rank(*n, 'v'), t.voice, ChanMode::Voice(*n)));
        }
    }
    members.sort_by_key(|m| m.0);
    for (_, on, mode) in members {
        if on {
            add.push(mode);
        } else {
            del.push(mode);
        }
    }
    let changes: Vec<ChanModeChange> = del
        .into_iter()
        .map(|mode| ChanModeChange { add: false, mode })
        .chain(
            add.into_iter()
                .map(|mode| ChanModeChange { add: true, mode }),
        )
        .collect();
    if changes.is_empty() {
        return;
    }
    let actor = hints
        .mode_actors
        .get(key)
        .and_then(|s| target.sessions.get(s))
        .copied()
        .filter(|a| out.mirror.is_ours(*a));
    for chunk in mode_chunks(&mc.name, &changes) {
        let source = actor
            .filter(|a| out.mirror.is_op(&mc.name, *a))
            .map(Source::User)
            .or(server.map(Source::Server))
            .unwrap_or(out.server());
        let ts = out
            .mirror
            .channels
            .get(key)
            .map(|c| c.ts)
            .filter(|t| *t != 0)
            .map(|t| lower_ts.map_or(t, |l| l.min(t)));
        out.emit(Message::new(
            source,
            Body::Mode {
                channel: mc.name.clone(),
                changes: chunk,
                ts,
            },
        ));
    }
}

/// The flags of ircu2's mode buffer in the order it writes them (`channel.c` `modebuf_flush_int` 1640-1660).
const MODEBUF_FLAGS: &str = "psmtinrDRcCuMZ";

/// Changes split into lines of at most [`MAX_MODE_PARAMS`] arguments that fit in 510 bytes with a 5-byte prefix
/// and a timestamp.
fn mode_chunks(channel: &str, changes: &[ChanModeChange]) -> Vec<Vec<ChanModeChange>> {
    let overhead = 5 + 3 + channel.len() + 1 + 11;
    let mut out: Vec<Vec<ChanModeChange>> = Vec::new();
    let mut cur: Vec<ChanModeChange> = Vec::new();
    let (mut args, mut len) = (0usize, overhead);
    for c in changes {
        let arg = c.mode.arg();
        let extra = 2 + arg.as_ref().map_or(0, |a| a.len() + 1);
        let new_args = args + usize::from(arg.is_some());
        if !cur.is_empty() && (new_args > MAX_MODE_PARAMS || len + extra > MAX_BODY_BYTES) {
            out.push(std::mem::take(&mut cur));
            args = 0;
            len = overhead;
        }
        args += usize::from(arg.is_some());
        len += extra;
        cur.push(c.clone());
    }
    if !cur.is_empty() {
        out.push(cur);
    }
    out
}

/// The topic, when the mesh's differs from the peer's.
fn diff_topic(out: &mut Out, tc: &MChannel, hints: &Hints, target: &Target, key: &str) {
    let Some(mc) = out.mirror.channels.get(key).cloned() else {
        return;
    };
    // The setter and the time are the topic's too (`topic_nick`, `topic_time`): the same text set again later, or by
    // another, goes out as well. A time older than the peer's cannot (see below).
    let same = match (&tc.topic, &mc.topic) {
        (Some(a), Some(b)) => a.text == b.text && a.setter == b.setter && a.ts <= b.ts,
        (None, None) => true,
        _ => false,
    };
    if same {
        return;
    }
    let source = hints
        .topic_actors
        .get(key)
        .and_then(|s| target.sessions.get(s))
        .copied()
        .filter(|a| out.mirror.is_ours(*a) && mc.members.contains_key(a))
        .map_or(out.server(), Source::User);
    // The peer ignores a topic older than its own (`ircd/m_topic.c:207-208`); the mesh's is the truth, so it
    // goes out no older than the peer's.
    let peer_ts = mc.topic.as_ref().map_or(0, |t| t.ts);
    let (text, setter, ts) = match &tc.topic {
        Some(t) => (t.text.clone(), t.setter.clone(), t.ts.max(peer_ts)),
        None => (
            String::new(),
            out.mirror.our_name.clone(),
            out.now.max(peer_ts),
        ),
    };
    out.emit(Message::new(
        source,
        Body::Topic {
            channel: mc.name.clone(),
            chan_ts: Some(mc.ts),
            topic_ts: Some(ts),
            setter: Some(if setter.is_empty() {
                out.mirror.our_name.clone()
            } else {
                setter
            }),
            text,
        },
    ));
}

fn burst_member(n: ClientNumeric, m: &MMember) -> BurstMember {
    BurstMember {
        numeric: n,
        op: m.op.map(|l| l.min(MAX_OPLEVEL)),
        voice: m.voice,
    }
}

fn burst_modes(c: &MChannel) -> BurstModes {
    BurstModes {
        // BURST mode order (P11.md §15.1).
        flags: ALL_CHANMODES
            .chars()
            .filter(|f| c.modes.flags.contains(f))
            .collect(),
        limit: c.modes.limit,
        key: c.modes.key.clone(),
        apass: c.modes.apass.clone(),
        upass: c.modes.upass.clone(),
    }
}

/// One of our servers (`"%s %d 0 %Tu %s%u %s%s +%s%s%s%s :%s"`, `ircd/s_serv.c:241-246`), from ours: `bursting`
/// (`J`) when it joins after the net burst, as a server linking behind us would.
fn server_msg(from: Source, n: ServerNumeric, s: &MServer, bursting: bool, now: u64) -> Message {
    Message::new(
        from,
        Body::Server(ServerIntro {
            name: s.name.clone(),
            hops: s.hops,
            start_ts: 0,
            link_ts: now,
            bursting,
            protocol: s.protocol,
            numeric: n,
            capacity: base64::capacity_mask(base64::MAX_CLIENTS),
            flags: s.flags.clone(),
            description: s.description.clone(),
        }),
    )
}

/// The introduction of our user `n` with its TLS certificate `fingerprint`, from its server.
fn nick_msg(
    n: ClientNumeric,
    u: &MUser,
    fingerprint: Option<&String>,
    features: NetworkFeatures,
) -> Message {
    Message::new(
        Source::Server(n.server),
        Body::Nick(NickIntro {
            nick: u.nick.clone(),
            hops: 1,
            ts: u.ts,
            user: u.user.clone(),
            host: u.host.clone(),
            umodes: u.umodes.clone(),
            account: u.account.clone(),
            // ircu2 main with NETWORK_FEATURES sends the certificate fingerprint after `+z`, `_` for a TLS user
            // without a certificate (s_user.c:1377-1390). Without it, `+z` goes alone, as older releases expect.
            fingerprint: (features.network_features && u.umodes.has('z'))
                .then(|| fingerprint.cloned().unwrap_or_else(|| "_".to_string())),
            ip: u.ip,
            numeric: n,
            realname: u.realname.clone(),
        }),
    )
}

/// "%C :%s!%s %s" (`ircd/m_kill.c:134`): from the killer when the peer knows it (one of our users, or a server shown
/// behind ours) with the hint's path, else from our server with its name as the path.
fn kill_msg(mirror: &Mirror, target: &Target, kill: &KillHint, victim: ClientNumeric) -> Message {
    let source = match kill.by {
        Some(Killer::User(s)) => target
            .sessions
            .get(&s)
            .copied()
            .filter(|k| mirror.is_ours(*k) && mirror.users.contains_key(k))
            .map(Source::User),
        Some(Killer::Server(n)) => mirror.is_our_server(n).then_some(Source::Server(n)),
        None => None,
    };
    let (source, path) = match (source, &kill.path) {
        (Some(source), Some(path)) => (source, path.clone()),
        _ => (Source::Server(mirror.our), mirror.our_name.clone()),
    };
    Message::new(
        source,
        Body::Kill {
            target: victim,
            path,
            reason: Some(format!("({})", kill.reason)),
        },
    )
}

/// "* %c%s%s%s %Tu %Tu %Tu :%s" (`ircd/gline.c:429-434`): expiry relative to now.
fn gline_msg(server: Source, g: &MGline, now: u64) -> Message {
    Message::new(
        server,
        Body::Gline(Gline {
            target: "*".into(),
            force: false,
            action: if g.active {
                GlineAction::Activate
            } else {
                GlineAction::Deactivate
            },
            mask: g.mask.clone(),
            expire: Some(g.expire.saturating_sub(now)),
            lastmod: Some(g.lastmod),
            lifetime: Some(g.lifetime.unwrap_or(g.expire)),
            reason: Some(g.reason.clone()),
        }),
    )
}

/// "* %c%s %Tu %Tu :%s" (`ircd/jupe.c:117`).
fn jupe_msg(server: Source, j: &MJupe, now: u64) -> Message {
    Message::new(
        server,
        Body::Jupe(Jupe {
            target: "*".into(),
            active: j.active,
            server: j.server.clone(),
            expire: j.expire.saturating_sub(now),
            lastmod: j.lastmod,
            reason: j.reason.clone(),
        }),
    )
}

fn topic_msg(server: Source, c: &MChannel, t: &MTopic) -> Message {
    Message::new(
        server,
        Body::Topic {
            channel: c.name.clone(),
            chan_ts: Some(c.ts),
            topic_ts: Some(t.ts),
            setter: Some(t.setter.clone()),
            text: t.text.clone(),
        },
    )
}

#[cfg(test)]
mod tests;
