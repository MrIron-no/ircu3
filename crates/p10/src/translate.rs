//! Inbound P10 messages to mesh operations (p10-border.md §4.1, §4.4).
//!
//! [`Translator::translate`] takes one parsed message from the peer and:
//! 1. checks its direction: the source must be a server or user the peer introduced (not ours, not unknown);
//!    `SQUIT` and `KILL` from an unknown source are kept and attributed to the peer, as `parse_server` lets them
//!    travel against a SQUIT (`ircd/parse.c:1187-1196`); everything else from an unknown or wrong-way source is
//!    dropped (P11.md §1.2);
//! 2. applies it to the [`Mirror`] (the peer already did);
//! 3. maps it to core's [`P10Op`]s (`ircu3_core::p10`, carried by `Payload::P10Ops`) for the mesh batch, messages
//!    to submit, protocol replies to send back (already applied to the mirror), and link events for the border.
//!
//! Foreign users get mesh sessions from a [`SessionAlloc`] (the border's `derive_session_id(border_origin,
//! counter)`). The translator keeps the numeric/session map of the users it has translated, which is ahead of
//! `State::p10` by the batch not yet applied; [`Translator::from_state`] rebuilds it from `State::p10` (at a
//! handover or restart). Projection and diff answer [`crate::project::Foreign`] and [`ForeignSessions`] from
//! `State::p10` itself.
//!
//! **Nick collisions**: the mirror decides with core's `strict::nick_collision`, and so does core's apply
//! of the `Nick`/`NickChange` op, which removes the loser on the mesh side (a mesh user included). So the op is
//! sent whatever the collision's outcome; the translator only sends the protocol KILLs and forgets the P10 losers.
//!
//! Times: TS values are P10 seconds as on the wire; G-line and jupe expiries become absolute milliseconds from the
//! `now` given (core's `P10Op::Gline`/`Jupe`), lifetimes (absolute on the wire) milliseconds, `lastmod` stays in
//! seconds.

use std::collections::BTreeMap;

use ircu3_core::chanlist;
use ircu3_core::event::{ChanFlag, ModeChange, UserModeChange};
use ircu3_core::ids::SessionId;
use ircu3_core::oper::OperGrant;
use ircu3_core::p10::{self as core_p10, BurstMember, P10State};
pub use ircu3_core::p10::{P10Op, P10Source};
use ircu3_core::state::{AccountMeta, ChannelModes, UserModes};
use serde::{Deserialize, Serialize};

use crate::base64::{ClientNumeric, ServerNumeric};
use crate::diff::ForeignSessions;
use crate::mirror::{Effect, Mirror, ip_text};
use crate::numnick::NumnickTable;
use crate::parse::{
    Body, BurstModes, ChanMode, ChanModeChange, GlineAction, Message, ServerFlags, Source, Umodes,
};

/// Where a P10 message goes in the mesh (P11.md §9.1).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum MsgTarget {
    Channel(String),
    User(SessionId),
    /// `nick[%host]@server`, for a service.
    Service(String),
    /// `$mask` / `$@mask` oper broadcasts.
    Mask(String),
}

/// A message to submit to the mesh from a foreign source.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum P10Message {
    /// From a P10 user, or from a P10 server (ircu2 shows a server's message with the server's name as its prefix).
    Privmsg {
        from: P10Source,
        target: MsgTarget,
        text: String,
    },
    Notice {
        from: P10Source,
        target: MsgTarget,
        text: String,
    },
    Wallchops {
        from: SessionId,
        channel: String,
        text: String,
    },
    Wallvoices {
        from: SessionId,
        channel: String,
        text: String,
    },
    Wallops {
        from: P10Source,
        text: String,
    },
    Wallusers {
        from: P10Source,
        text: String,
    },
    Desynch {
        from: P10Source,
        text: String,
    },
}

/// Link-level events the border handles itself.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum LinkEvent {
    Pass(String),
    Ping(Vec<String>),
    Pong(Vec<String>),
    Error(String),
    /// The peer (our direct link) finished its burst: answer `EA` (P11.md §5.1).
    PeerEndOfBurst,
    /// The server named acknowledged the end of a burst (`EA`, ircu2 `ms_end_of_burst_ack`).
    EobAck(String),
    /// An incoming `NICK` collided with a held nick (ircu2 `ms_nick`), for the operators' notice.
    NickCollision(NickCollision),
    /// The server `from` squit `server`, which is not its own downlink (ircu2 `exit_client`'s `Received SQUIT`).
    ReceivedSquit {
        server: String,
        from: String,
    },
    /// A `NICK` with a nick the mesh cannot hold, killed toward the peer (ircu2 `ms_nick`'s `Bad Nick` notice):
    /// the nick, and the name of the line's source.
    BadNick {
        nick: String,
        from: String,
    },
    /// The peer squit us.
    LinkSquit,
    /// An `SL` (S-line), ignored: there is no P10 spam filter. Counted by the border.
    SlineIgnored,
    /// SETTIME, ignored (event-stamp expiry; the border behaves as `RELIABLE_CLOCK`).
    Settime {
        ts: u64,
    },
    /// A remote query or other routed command (`W`, `R`, `V`, `XQ`, `XR`, ...).
    Query {
        from: P10Source,
        message: Box<Message>,
    },
    /// A numeric reply for one of our users (P11.md §12.2), from the server `from`.
    Numeric {
        from: P10Source,
        code: u16,
        target: Option<SessionId>,
        rest: String,
    },
}

/// What ircu2's `ms_nick` notice of a nick collision names.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NickCollision {
    /// The nick held, and by whom: one of ours (a mesh user) or a P10 user.
    pub holder: String,
    pub holder_ours: bool,
    pub holder_ts: u64,
    /// The incoming claim's timestamp.
    pub ts: u64,
    /// For a nick change, the changing user's nick before it; `None` for an introduction.
    pub changer: Option<String>,
    /// The two users' `user@host` differ (`strict::differ`).
    pub differ: bool,
}

/// The result of one inbound message.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Inbound {
    pub ops: Vec<P10Op>,
    pub messages: Vec<P10Message>,
    /// Lines to send back to the peer, already applied to the mirror.
    pub replies: Vec<Message>,
    pub link: Vec<LinkEvent>,
    /// Why the message was dropped, if it was (for the protocol violation counter).
    pub dropped: Option<&'static str>,
}

/// Session ids for new foreign users.
pub trait SessionAlloc {
    fn new_session(&mut self) -> SessionId;
}

/// The foreign users' numeric/session map and the inbound pipeline.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Translator {
    by_numeric: BTreeMap<ClientNumeric, SessionId>,
    by_session: BTreeMap<SessionId, ClientNumeric>,
    /// The peer sent its end of burst and has not acknowledged ours yet (ircu2's `FLAG_BURST_ACK` on the link).
    #[serde(default)]
    peer_awaits_ack: bool,
    /// Which of our lines that put our users on channels the peer has certainly taken ([`JoinFence`]).
    #[serde(default)]
    fence: JoinFence,
}

/// Our lines that put our users on a channel (`JOIN`, `CREATE`, `BURST`), numbered as sent, and the last of them the
/// peer has certainly taken: P10 links are FIFO both ways, so once the peer answers a `PING` we sent after a line
/// (`ms_ping` answers at once, `ircd/m_ping.c`), every line it sends from then on was sent after it took that line.
/// [`left_to_ours`] uses it to tell a channel the peer certainly kept from one it may have destroyed before our
/// members' lines reached it. Our users' channel changes are fenced too, for a peer that removes the user before it
/// reads them ([`Translator::take_back_crossed`]).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JoinFence {
    /// Lines sent on the link so far.
    sent: u64,
    /// Per casefolded channel, the number of the last line of ours that put our users on it, while the peer may not
    /// have taken it (entries at or below `taken` go).
    joined: BTreeMap<String, u64>,
    /// Every line up to this number is taken.
    taken: u64,
    /// The `PING` in flight: its origin token and the number of the last line sent before it.
    ping: Option<(String, u64)>,
    /// Our users' lines that change a channel (`MODE`, `OPMODE`, `KICK`, `TOPIC`) the peer may not have taken: the
    /// number of each, its source and its wire form. If the peer removes the user first, it drops them
    /// ([`Translator::take_back_crossed`]).
    #[serde(default)]
    acts: Vec<(u64, ClientNumeric, String)>,
}

impl JoinFence {
    /// Whether the peer may not have taken all our lines that put our users on `key` when it sent the line being
    /// read. A channel without such a line on this link (its members came before a handover, say) counts as taken.
    fn may_lack_ours(&self, key: &str) -> bool {
        self.joined.get(key).is_some_and(|n| *n > self.taken)
    }
}

impl ForeignSessions for Translator {
    fn session_of(&self, n: ClientNumeric) -> Option<SessionId> {
        self.by_numeric.get(&n).copied()
    }
}

/// `ChanFlag` of a simple channel mode letter (P11.md §15.1); `None` for letters the mesh does not have.
pub fn chan_flag(c: char) -> Option<ChanFlag> {
    Some(match c {
        'i' => ChanFlag::InviteOnly,
        'm' => ChanFlag::Moderated,
        'n' => ChanFlag::NoExternal,
        't' => ChanFlag::TopicOps,
        's' => ChanFlag::Secret,
        'p' => ChanFlag::Private,
        'r' => ChanFlag::RegOnly,
        'D' => ChanFlag::DelJoins,
        'R' => ChanFlag::Registered,
        'c' => ChanFlag::NoColour,
        'C' => ChanFlag::NoCtcp,
        'u' => ChanFlag::NoPartMsgs,
        'M' => ChanFlag::ModerateNoReg,
        'Z' => ChanFlag::TlsOnly,
        _ => return None,
    })
}

/// Mesh user modes of P10 umode letters (P11.md §15.2): (`+i`, the rest, `+o`).
pub fn mesh_umodes(u: &Umodes) -> (bool, UserModes, bool) {
    (
        u.has('i'),
        UserModes {
            wallops: u.has('w'),
            deaf: u.has('d'),
            chserv: u.has('k'),
            debug: u.has('g'),
            block_unauth: u.has('R'),
            hidden_host: u.has('x'),
            tls: u.has('z'),
            hide_idle: u.has('I'),
            common_chans: u.has('c'),
            // A P10 operator's `+o` is its foreign grant (the third value), never a pseudo-user's shown mode.
            pseudo_oper: false,
        },
        u.has('o'),
    )
}

impl Translator {
    pub fn new() -> Translator {
        Translator::default()
    }

    /// The map of the P10 users the mesh holds (`State::p10`), for a border that starts (restart, handover) with
    /// the P10 side already replicated. Ops of a batch not yet applied are not in it: the border rebuilds after
    /// its pending batch is applied.
    pub fn from_state(p10: &P10State) -> Translator {
        let mut t = Translator::default();
        for (session, f) in &p10.users {
            if let Some(n) = ClientNumeric::from_core(f.server, f.numeric) {
                t.by_numeric.insert(n, *session);
                t.by_session.insert(*session, n);
            }
        }
        t
    }

    /// The session of a numeric: ours from `numnicks`, foreign from the map.
    fn session(&self, numnicks: &NumnickTable, n: ClientNumeric) -> Option<SessionId> {
        numnicks
            .session(n)
            .or_else(|| self.by_numeric.get(&n).copied())
    }

    /// ircu2's `IsBurstOrBurstAck` of the link: the peer is bursting, or has ended its burst and not yet
    /// acknowledged ours (`ircd/m_endburst.c:123-124,162`).
    fn link_in_burst(&self, mirror: &Mirror) -> bool {
        self.peer_awaits_ack
            || mirror
                .peer
                .and_then(|p| mirror.servers.get(&p))
                .is_some_and(|s| s.bursting)
    }

    /// Whether ircu2's `ms_invite` drops a user's invite to `channel` (`ircd/m_invite.c:266-285`). An invite to a
    /// channel the peer does not know goes through without checks (the target gets the line only); otherwise one
    /// with a TS newer than the channel's, one without a TS while the link is in burst, and one from a user who is
    /// neither on the channel nor a channel service (`+k`) are dropped, without a protocol violation.
    fn invite_dropped(
        &self,
        mirror: &Mirror,
        source: Option<Source>,
        channel: &str,
        ts: Option<u64>,
    ) -> bool {
        let Some(c) = mirror.channel(channel) else {
            return false;
        };
        let stale = match ts {
            Some(ts) => ts > c.ts,
            None => self.link_in_burst(mirror),
        };
        let Some(Source::User(u)) = source else {
            return stale;
        };
        stale
            || !(c.members.contains_key(&u)
                || mirror.users.get(&u).is_some_and(|m| m.umodes.has('k')))
    }

    fn forget(&mut self, n: ClientNumeric) -> Option<SessionId> {
        let s = self.by_numeric.remove(&n)?;
        self.by_session.remove(&s);
        Some(s)
    }

    /// Records a line we send the peer ([`JoinFence`]): one that puts our users on a channel is numbered against it.
    pub fn note_sent(&mut self, mirror: &Mirror, m: &Message) {
        let f = &mut self.fence;
        f.sent += 1;
        let ours_from = |s: Option<Source>| matches!(s, Some(Source::User(u)) if mirror.is_ours(u));
        let keys: Vec<String> = match &m.body {
            Body::Join { channels, .. } | Body::Create { channels, .. } if ours_from(m.source) => {
                channels
                    .iter()
                    .filter(|c| c.as_str() != "0")
                    .map(|c| ircu3_core::rules::casefold_rfc1459(c))
                    .collect()
            }
            Body::Burst(b) if b.members.iter().any(|x| mirror.is_ours(x.numeric)) => {
                vec![ircu3_core::rules::casefold_rfc1459(&b.channel)]
            }
            _ => Vec::new(),
        };
        for k in keys {
            f.joined.insert(k, f.sent);
        }
        if let Some(Source::User(u)) = m.source
            && mirror.is_ours(u)
            && matches!(
                m.body,
                Body::Mode { .. } | Body::Opmode { .. } | Body::Kick { .. } | Body::Topic { .. }
            )
            && let Ok(line) = crate::render::to_wire(m)
        {
            f.acts.push((f.sent, u, line));
        }
        // A user of ours the view no longer holds left by a line of ours (its `QUIT`), which the peer reads after
        // everything we sent before it.
        f.acts.retain(|(_, u, _)| mirror.users.contains_key(u));
    }

    /// After a line of the peer: the lines of ours from users of ours it removed (a `KILL`, a nick collision) that it
    /// may not have taken when it did. ircu2 drops a line whose source it no longer knows, so each is taken back in
    /// the view ([`Mirror::take_back`]), newest first, for the next diff to send again what the mesh holds. True if
    /// any was.
    pub fn take_back_crossed(&mut self, mirror: &mut Mirror) -> bool {
        let f = &mut self.fence;
        let (gone, kept): (Vec<_>, Vec<_>) = std::mem::take(&mut f.acts)
            .into_iter()
            .partition(|(_, u, _)| !mirror.users.contains_key(u));
        f.acts = kept;
        for (_, _, line) in gone.iter().rev() {
            if let Ok(m) = crate::parse::parse_server(line.as_bytes()) {
                mirror.take_back(&m);
            }
        }
        !gone.is_empty()
    }

    /// The origin token of a fence `PING` to send now, if one is wanted: lines of ours that put our users on
    /// channels, or our users' channel changes, are not known to be taken and no fence is in flight. `now_ms` makes the token unique per link.
    pub fn fence_ping(&mut self, now_ms: u64) -> Option<String> {
        let f = &mut self.fence;
        if f.ping.is_some() || (f.acts.is_empty() && f.joined.values().all(|n| *n <= f.taken)) {
            return None;
        }
        let token = format!("!{now_ms}.{}", f.sent);
        f.ping = Some((token.clone(), f.sent));
        Some(token)
    }

    /// The peer's `PONG` with `origin`: the fence `PING` of that token is answered, so every line before it is taken.
    pub fn fence_pong(&mut self, origin: &str) {
        let f = &mut self.fence;
        if let Some((token, upto)) = &f.ping
            && token == origin
        {
            f.taken = f.taken.max(*upto);
            f.ping = None;
            let taken = f.taken;
            f.joined.retain(|_, n| *n > taken);
            f.acts.retain(|(n, _, _)| *n > taken);
        }
    }

    /// Number of foreign users mapped.
    pub fn len(&self) -> usize {
        self.by_numeric.len()
    }

    pub fn is_empty(&self) -> bool {
        self.by_numeric.is_empty()
    }

    /// Translates one message from the peer. `now` is in seconds.
    pub fn translate(
        &mut self,
        mirror: &mut Mirror,
        numnicks: &NumnickTable,
        alloc: &mut impl SessionAlloc,
        m: &Message,
        now: u64,
    ) -> Inbound {
        let cut;
        let m = match cut_user_fields(m) {
            Some(c) => {
                cut = c;
                &cut
            }
            None => m,
        };
        let mut out = Inbound::default();
        // Direction (P11.md §1.2).
        let source = match m.source {
            None => match &m.body {
                Body::Pass { password } => {
                    out.link.push(LinkEvent::Pass(password.clone()));
                    return out;
                }
                Body::Error { message } => {
                    out.link.push(LinkEvent::Error(message.clone()));
                    return out;
                }
                Body::Server(_) if mirror.peer.is_none() => None,
                _ => {
                    out.dropped = Some("unprefixed line");
                    return out;
                }
            },
            Some(s) => {
                let known = match s {
                    Source::Server(n) => {
                        !mirror.is_our_server(n) && mirror.servers.contains_key(&n)
                    }
                    Source::User(u) => !mirror.is_ours(u) && mirror.users.contains_key(&u),
                };
                if known {
                    Some(s)
                } else {
                    match &m.body {
                        // Allowed against a SQUIT; attributed to the link (parse.c:1187-1196).
                        Body::Squit { .. } | Body::Kill { .. } if !matches!(s, Source::User(u) if mirror.is_ours(u)) => {
                            mirror.peer.map(Source::Server)
                        }
                        Body::NickChange { .. } => {
                            // An unknown numeric changing nick is killed upstream (parse.c:1172-1182).
                            if let Source::User(u) = s
                                && !mirror.is_ours(u)
                                && mirror.servers.contains_key(&u.server)
                            {
                                let reply = Message::new(
                                    Source::Server(mirror.our),
                                    Body::Kill {
                                        target: u,
                                        path: mirror.our_name.clone(),
                                        reason: Some("(Unknown numeric nick)".into()),
                                    },
                                );
                                out.replies.push(reply);
                            }
                            out.dropped = Some("unknown prefix");
                            return out;
                        }
                        _ => {
                            out.dropped = Some(
                                if matches!(s, Source::User(u) if mirror.is_ours(u))
                                    || matches!(s, Source::Server(n) if mirror.is_our_server(n))
                                {
                                    "fake direction"
                                } else {
                                    "unknown prefix"
                                },
                            );
                            return out;
                        }
                    }
                }
            }
        };
        let by = match source {
            Some(Source::Server(s)) => P10Source::Server(s.core()),
            Some(Source::User(u)) => match self.by_numeric.get(&u) {
                Some(s) => P10Source::User(*s),
                None => P10Source::Server(u.server.core()),
            },
            None => P10Source::Server(core_p10::ServerNumeric(0)),
        };
        let user_session = |t: &Translator| match source {
            Some(Source::User(u)) => t.by_numeric.get(&u).copied(),
            _ => None,
        };
        // Bodies that need the state before the mirror applies them.
        let collision = nick_collision(mirror, source, &m.body);
        let squit_notice = received_squit(mirror, source, &m.body);
        let pre_kill_target = match &m.body {
            Body::Kill { target, .. } => self.session(numnicks, *target),
            _ => None,
        };
        let invite_target = match &m.body {
            Body::Invite { nick, channel, ts }
                if !self.invite_dropped(mirror, source, channel, *ts) =>
            {
                mirror
                    .find_nick(nick)
                    .and_then(|n| self.session(numnicks, n))
            }
            _ => None,
        };
        let squit_target = match &m.body {
            Body::Squit { server, .. } => mirror.find_server(server),
            _ => None,
        };
        // The channel's bans as the peer holds them before a `MODE`: its `+b`/`-b` name masks, which ircu2 turns into
        // explicit changes against the list it receives them on (`apply_ban`, for every source), as the event must
        // carry them ([`expand_bans`]). The mirror takes the link's lines in order, so a `MODE` read in one batch
        // after another that changed the list sees that change. Only a line with bans needs it.
        let bans_before: Vec<String> = match &m.body {
            Body::Mode {
                channel, changes, ..
            }
            | Body::Opmode { channel, changes }
                if changes.iter().any(|c| matches!(c.mode, ChanMode::Ban(_))) =>
            {
                mirror
                    .channel(channel)
                    .map(|c| c.bans.clone())
                    .unwrap_or_default()
            }
            _ => Vec::new(),
        };
        // A kicked member of ours: its server acknowledges the kick with the member's `PART` towards the kicker's
        // side (`make_zombie`, `ircd/channel.c`), which takes the zombie off the peer's channel.
        let kicked_ours = match &m.body {
            Body::Kick {
                channel, target, ..
            } => (mirror.is_ours(*target)
                && mirror
                    .channels
                    .get(&ircu3_core::rules::casefold_rfc1459(channel))
                    .is_some_and(|c| c.members.contains_key(target)))
            .then(|| (*target, channel.clone())),
            _ => None,
        };
        // An ident or host that cannot appear in a client line: refused before the mirror takes the user, and killed
        // toward the peer (as ircu2 kills a user it refuses), so both sides forget it.
        if let Body::Nick(ni) = &m.body
            && !(core_p10::ident_ok(&ni.user) && core_p10::host_ok(&ni.host))
        {
            out.replies.push(Message::new(
                Source::Server(mirror.our),
                Body::Kill {
                    target: ni.numeric,
                    path: mirror.our_name.clone(),
                    reason: Some("(Bad user name)".into()),
                },
            ));
            out.dropped = Some("bad ident or host");
            return out;
        }
        // A nick the mesh cannot hold (too long, or a character it refuses): killed toward the peer and forgotten,
        // as ircu2 `ms_nick` kills a nick `do_nick_name` would change (`m_nick.c` 305-345). A nick change takes
        // the user off the mesh too, as ircu2's KILL to its other servers does.
        let bad_nick = match (&m.body, source) {
            (Body::Nick(ni), _) if !core_p10::nick_ok(&ni.nick) => Some((ni.numeric, &ni.nick)),
            (Body::NickChange { nick, .. }, Some(Source::User(u))) if !core_p10::nick_ok(nick) => {
                Some((u, nick))
            }
            _ => None,
        };
        if let Some((target, nick)) = bad_nick {
            let peer = mirror
                .peer
                .and_then(|p| mirror.servers.get(&p))
                .map(|s| s.name.clone())
                .unwrap_or_default();
            let cut =
                crate::wire::truncate_bytes(nick, usize::from(ircu3_core::rules::MAX_NICKLEN));
            let reason = format!("({nick} <- {cut}[{peer}])");
            out.replies.push(Message::new(
                Source::Server(mirror.our),
                Body::Kill {
                    target,
                    path: mirror.our_name.clone(),
                    reason: Some(reason.clone()),
                },
            ));
            out.link.push(LinkEvent::BadNick {
                nick: nick.clone(),
                from: mirror.source_name(source),
            });
            if matches!(m.body, Body::NickChange { .. }) {
                mirror.remove_user(target);
                if let Some(session) = self.forget(target) {
                    out.ops.push(P10Op::Quit {
                        session,
                        reason: format!("Killed ({} {reason})", mirror.our_name),
                    });
                }
            }
            return out;
        }
        let me = Message {
            source,
            body: m.body.clone(),
        };
        let mixed: Vec<String> = mixed_channels(mirror)
            .into_iter()
            .filter(|k| self.fence.may_lack_ours(k))
            .collect();
        let fx = mirror.apply(&me, now);
        left_to_ours(mirror, &mixed);
        if let Some(c) = collision {
            out.link.push(LinkEvent::NickCollision(c));
        }
        let ignored = fx.iter().find_map(|e| match e {
            Effect::Ignored(why) => Some(*why),
            _ => None,
        });
        match &m.body {
            Body::Server(si) => {
                if let Some(why) = ignored {
                    // exit_new_server: SQUIT toward the link (P11.md §4.4).
                    out.replies.push(Message::new(
                        Source::Server(mirror.our),
                        Body::Squit {
                            server: si.name.clone(),
                            link_ts: si.link_ts,
                            reason: why.to_string(),
                        },
                    ));
                    out.dropped = Some(why);
                } else {
                    // The peer's uplink is us (core's `P10Op::Server`).
                    out.ops.push(P10Op::Server {
                        numeric: si.numeric.core(),
                        name: si.name.clone(),
                        uplink: source.map_or(mirror.our, |s| s.server()).core(),
                        hops: u16::try_from(si.hops).unwrap_or(u16::MAX),
                        start_ts: si.start_ts,
                        link_ts: si.link_ts,
                        protocol: u16::try_from(si.protocol).unwrap_or(u16::MAX),
                        bursting: si.bursting,
                        flags: core_flags(&si.flags),
                        description: si.description.clone(),
                    });
                }
            }
            Body::Squit { reason, .. } => {
                let applied = fx.contains(&Effect::LinkSquit) || ignored.is_none();
                if let (Some((server, from)), true) = (squit_notice, applied) {
                    out.link.push(LinkEvent::ReceivedSquit { server, from });
                }
                if fx.contains(&Effect::LinkSquit) {
                    // Our own numeric: core drops the whole P10 side.
                    out.link.push(LinkEvent::LinkSquit);
                    out.ops.push(P10Op::Squit {
                        numeric: mirror.our.core(),
                        reason: reason.clone(),
                    });
                    *self = Translator::default();
                } else if let (Some(t), None) = (squit_target, ignored) {
                    out.ops.push(P10Op::Squit {
                        numeric: t.core(),
                        reason: reason.clone(),
                    });
                }
                self.forget_removed(&fx);
            }
            Body::EndOfBurst => {
                if let Some(s) = source {
                    out.ops.push(P10Op::EndOfBurst {
                        numeric: s.server().core(),
                    });
                    if Some(s.server()) == mirror.peer {
                        self.peer_awaits_ack = true;
                        out.link.push(LinkEvent::PeerEndOfBurst);
                    }
                }
            }
            Body::EobAck => {
                if source.map(Source::server) == mirror.peer {
                    self.peer_awaits_ack = false;
                }
                if let Some(s) = source.and_then(|s| mirror.servers.get(&s.server())) {
                    out.link.push(LinkEvent::EobAck(s.name.clone()));
                }
            }
            Body::Nick(ni) => self.nick_intro(mirror, alloc, source, ni, &fx, &mut out),
            Body::NickChange { nick, ts } => {
                let Some(Source::User(u)) = source else {
                    return out;
                };
                let session = self.by_numeric.get(&u).copied();
                let lost = self.collisions(mirror, &fx, &mut out);
                // Sent whoever loses a collision: core's apply decides by the same rule.
                if let Some(session) = session {
                    out.ops.push(P10Op::NickChange {
                        session,
                        nick: nick.clone(),
                        ts: *ts,
                    });
                }
                self.record_kills(lost, None, &mut out);
            }
            Body::Quit { reason } => {
                if let Some(Source::User(u)) = source
                    && let Some(session) = self.forget(u)
                {
                    out.ops.push(P10Op::Quit {
                        session,
                        reason: reason.clone(),
                    });
                }
            }
            Body::Kill {
                target,
                path,
                reason,
            } => {
                if let Some(t) = pre_kill_target {
                    if mirror.is_ours(*target) {
                        // The ghost bounce (P11.md §7.7; ircd/m_kill.c ms_kill).
                        let bounce = Message::new(
                            Source::Server(mirror.our),
                            Body::Kill {
                                target: *target,
                                path: path.clone(),
                                reason: Some("(Ghost 5 Numeric Collided)".into()),
                            },
                        );
                        mirror.apply(&bounce, now);
                        out.replies.push(bounce);
                    } else {
                        self.forget(*target);
                    }
                    out.ops.push(P10Op::Kill {
                        by,
                        target: t,
                        reason: reason
                            .clone()
                            .unwrap_or_else(|| "(No reason supplied)".into()),
                    });
                }
            }
            Body::Away { message } => {
                if let Some(session) = user_session(self) {
                    out.ops.push(P10Op::Away {
                        session,
                        message: message.clone(),
                    });
                }
            }
            Body::Account {
                target,
                account,
                id,
                flags,
            } => {
                // Only a server sends ACCOUNT; core keeps ircu2's "id once, flags replace" rule itself.
                if let (Some(t), None, P10Source::Server(by)) =
                    (self.session(numnicks, *target), ignored, by)
                {
                    out.ops.push(P10Op::Account {
                        by,
                        target: t,
                        account: account.clone(),
                        id: id.unwrap_or(0),
                        flags: *flags,
                    });
                }
            }
            Body::UserMode { modes, .. } => {
                if let (Some(session), None) = (user_session(self), ignored) {
                    let changes = umode_changes(modes.split(' ').next().unwrap_or(""));
                    if !changes.is_empty() {
                        out.ops.push(P10Op::UserMode { session, changes });
                    }
                }
            }
            // A user OPMODE (`ms_opmode`: `+o`/`-o`/`+x` from a server, services); core checks the U:line.
            Body::UserOpmode { target, mode } => {
                if let (Some(Source::Server(s)), Some(t), None) =
                    (source, self.session(numnicks, *target), ignored)
                {
                    let mode = match mode.as_str() {
                        "+o" => Some(core_p10::UserOpMode::Oper),
                        "-o" => Some(core_p10::UserOpMode::Deoper),
                        "+x" => Some(core_p10::UserOpMode::HideHost),
                        _ => None,
                    };
                    if let Some(mode) = mode {
                        out.ops.push(P10Op::UserOpMode {
                            by: s.core(),
                            target: t,
                            mode,
                        });
                    }
                }
            }
            Body::Burst(b) => {
                if let Some(Source::Server(_)) = source {
                    let members = b
                        .members
                        .iter()
                        // Members not behind the link are skipped (ircd/m_burst.c:508-509).
                        .filter(|bm| !mirror.is_ours(bm.numeric))
                        .filter_map(|bm| {
                            Some(BurstMember {
                                session: self.by_numeric.get(&bm.numeric).copied()?,
                                op: bm.op.is_some(),
                                voice: bm.voice,
                            })
                        })
                        .collect();
                    out.ops.push(P10Op::Burst {
                        channel: b.channel.clone(),
                        ts: b.ts,
                        modes: b.modes.as_ref().map(burst_modes).unwrap_or_default(),
                        members,
                        bans: b.bans.clone(),
                    });
                }
            }
            Body::Create { channels, ts } => {
                if let Some(session) = user_session(self) {
                    for c in channels.iter().filter(|c| c.starts_with('#')) {
                        out.ops.push(P10Op::Create {
                            session,
                            channel: c.clone(),
                            ts: *ts,
                        });
                    }
                }
            }
            Body::Join { channels, ts } => {
                if let Some(session) = user_session(self) {
                    for c in channels {
                        if c == "0" {
                            out.ops.push(P10Op::PartAll { session });
                        } else if c.starts_with('#') {
                            out.ops.push(P10Op::Join {
                                session,
                                channel: c.clone(),
                                ts: *ts,
                            });
                        }
                    }
                }
            }
            Body::Part { channels, reason } => {
                if let Some(session) = user_session(self) {
                    for c in channels.iter().filter(|c| c.starts_with('#')) {
                        out.ops.push(P10Op::Part {
                            session,
                            channel: c.clone(),
                            reason: reason.clone().unwrap_or_default(),
                        });
                    }
                }
            }
            Body::Kick {
                channel,
                target,
                reason,
            } => {
                if let (Some((member, chan)), None) = (&kicked_ours, ignored) {
                    let ack = Message::new(
                        Source::User(*member),
                        Body::Part {
                            channels: vec![chan.clone()],
                            reason: None,
                        },
                    );
                    mirror.apply(&ack, now);
                    out.replies.push(ack);
                }
                if let Some(t) = self.session(numnicks, *target) {
                    out.ops.push(P10Op::Kick {
                        by,
                        channel: channel.clone(),
                        target: t,
                        reason: reason.clone(),
                    });
                }
            }
            Body::Mode {
                channel,
                changes,
                ts,
            } => {
                // A line whose bans all came to nothing is still an op: the channel's diff then tells the peer, which
                // took the line literally, the bans the mesh did not take.
                let changes = self.mode_changes(numnicks, changes);
                let any = !changes.is_empty();
                let changes = expand_bans(&bans_before, changes);
                if any || ts.is_some() {
                    out.ops.push(P10Op::Mode {
                        by,
                        channel: channel.clone(),
                        changes,
                        ts: *ts,
                    });
                }
            }
            Body::Opmode { channel, changes } => {
                let changes = self.mode_changes(numnicks, changes);
                let any = !changes.is_empty();
                let changes = expand_bans(&bans_before, changes);
                if any {
                    out.ops.push(P10Op::OpMode {
                        by,
                        channel: channel.clone(),
                        changes,
                    });
                }
            }
            Body::Clearmode { channel, letters } => out.ops.push(P10Op::ClearMode {
                by,
                channel: channel.clone(),
                modes: letters.clone(),
            }),
            Body::Topic {
                channel,
                chan_ts,
                topic_ts,
                setter,
                text,
            } => out.ops.push(P10Op::Topic {
                by,
                channel: channel.clone(),
                chan_ts: *chan_ts,
                topic_ts: *topic_ts,
                setter: setter.clone(),
                text: text.clone(),
            }),
            Body::Invite { channel, .. } => {
                if let (Some(from), Some(target)) = (user_session(self), invite_target) {
                    out.ops.push(P10Op::Invite {
                        by: from,
                        target,
                        channel: channel.clone(),
                    });
                }
            }
            Body::Gline(g) => {
                // Global forms only: a server target and `>`/`<` are ignored. Core's G-line takes an
                // absolute expiry in ms (0: none given, a modification keeps the old one), the lifetime in ms
                // (absolute on the wire; 0: none) and an empty reason for none (`apply_ban::gline_modify`).
                if g.target == "*"
                    && let Some(lastmod) = g.lastmod
                {
                    let active = match g.action {
                        GlineAction::Activate => Some(true),
                        GlineAction::Deactivate => Some(false),
                        GlineAction::Modify => None,
                        GlineAction::LocalActivate | GlineAction::LocalDeactivate => return out,
                    };
                    out.ops.push(P10Op::Gline {
                        by,
                        mask: g.mask.clone(),
                        active,
                        expire_ms: g.expire.map_or(0, |e| abs_ms(now, e)),
                        lifetime_ms: g.lifetime.map_or(0, |l| l.saturating_mul(1000)),
                        lastmod,
                        reason: g.reason.clone().unwrap_or_default(),
                    });
                }
            }
            Body::Jupe(j) => {
                if j.target == "*" {
                    out.ops.push(P10Op::Jupe {
                        by,
                        server: j.server.clone(),
                        active: j.active,
                        expire_ms: abs_ms(now, j.expire),
                        lastmod: j.lastmod,
                        reason: j.reason.clone(),
                    });
                }
            }
            // S-lines (ircu2 `ms_sline`): there is no P10 spam filter; the mesh's S-lines come from its own (a
            // service member). An `SL` is ignored and counted.
            Body::Sline(_) => out.link.push(LinkEvent::SlineIgnored),
            // Network config (CONFIG) is not replicated (no SASL relay); the mirror keeps it.
            Body::Config { .. } => {}
            Body::Settime { ts, .. } => out.link.push(LinkEvent::Settime { ts: *ts }),
            Body::Ping { params } => out.link.push(LinkEvent::Ping(params.clone())),
            Body::Pong { params } => out.link.push(LinkEvent::Pong(params.clone())),
            Body::Error { message } => out.link.push(LinkEvent::Error(message.clone())),
            Body::Pass { password } => out.link.push(LinkEvent::Pass(password.clone())),
            Body::Privmsg { target, text } | Body::Notice { target, text } => {
                // A user's (known to the translator) or a server's.
                let from = match source {
                    Some(Source::Server(_)) => Some(by),
                    _ => user_session(self).map(P10Source::User),
                };
                if let Some(from) = from
                    && let Some(target) = self.msg_target(mirror, numnicks, target)
                {
                    let text = text.clone();
                    out.messages
                        .push(if matches!(m.body, Body::Privmsg { .. }) {
                            P10Message::Privmsg { from, target, text }
                        } else {
                            P10Message::Notice { from, target, text }
                        });
                }
            }
            Body::Wallchops { channel, text } | Body::Wallvoices { channel, text } => {
                if let Some(from) = user_session(self) {
                    let (channel, text) = (channel.clone(), text.clone());
                    out.messages
                        .push(if matches!(m.body, Body::Wallchops { .. }) {
                            P10Message::Wallchops {
                                from,
                                channel,
                                text,
                            }
                        } else {
                            P10Message::Wallvoices {
                                from,
                                channel,
                                text,
                            }
                        });
                }
            }
            Body::Wallops { text } => out.messages.push(P10Message::Wallops {
                from: by,
                text: text.clone(),
            }),
            Body::Wallusers { text } => out.messages.push(P10Message::Wallusers {
                from: by,
                text: text.clone(),
            }),
            Body::Desynch { text } => out.messages.push(P10Message::Desynch {
                from: by,
                text: text.clone(),
            }),
            Body::Numeric { code, target, rest } => out.link.push(LinkEvent::Numeric {
                from: by,
                code: *code,
                target: ClientNumeric::parse(target).and_then(|n| numnicks.session(n)),
                rest: rest.clone(),
            }),
            // The user's own silence list (P11.md §7.8): `[+|-][~]mask`, `+` by default; core applies it as the
            // mesh's (`silence::update`).
            Body::Silence { masks, .. } => {
                if let Some(session) = user_session(self) {
                    let changes = crate::mirror::silence_changes(masks);
                    if !changes.is_empty() {
                        out.ops.push(P10Op::Silence { session, changes });
                    }
                }
            }
            // Zannels are not kept in the mesh.
            Body::Destruct { .. } => {}
            Body::Other { .. } => out.link.push(LinkEvent::Query {
                from: by,
                message: Box::new(me.clone()),
            }),
        }
        out
    }

    #[allow(clippy::too_many_arguments)]
    fn nick_intro(
        &mut self,
        mirror: &mut Mirror,
        alloc: &mut impl SessionAlloc,
        source: Option<Source>,
        ni: &crate::parse::NickIntro,
        fx: &[Effect],
        out: &mut Inbound,
    ) {
        // The user is created under the introducing server (ircd/s_user.c:540-546).
        if source.map(|s| s.server()) != Some(ni.numeric.server) {
            out.dropped = Some("nick numeric not on the introducing server");
            mirror.remove_user(ni.numeric);
            return;
        }
        // A numeric already in use: the old occupant goes.
        if let Some(old) = self.forget(ni.numeric) {
            out.ops.push(P10Op::Quit {
                session: old,
                reason: "Numeric nick collision (Ghost)".into(),
            });
        }
        let killed = self.collisions(mirror, fx, out);
        let lost = fx.iter().any(|e| {
            matches!(e, Effect::Removed { numeric, reason } if *numeric == ni.numeric && !reason.contains("Ghost"))
        });
        // Sent even when the incoming user lost a collision: core's apply decides by the same rule and
        // then does not create it; only a user that won is mapped.
        let session = alloc.new_session();
        if !lost {
            self.by_numeric.insert(ni.numeric, session);
            self.by_session.insert(session, ni.numeric);
        }
        let (invisible, umodes, oper) = mesh_umodes(&ni.umodes);
        let (server, numeric) = ni.numeric.core();
        out.ops.push(P10Op::Nick {
            session,
            server,
            numeric,
            nick: ni.nick.clone(),
            ts: ni.ts,
            ident: ni.user.clone(),
            host: ni.host.clone(),
            ip: ip_text(ni.ip),
            realname: ni.realname.clone(),
            invisible,
            oper,
            umodes,
            account: ni.account.as_ref().map(|a| a.name.clone()),
            account_meta: AccountMeta {
                id: ni.account.as_ref().and_then(|a| a.id).unwrap_or(0),
                flags: ni.account.as_ref().and_then(|a| a.flags).unwrap_or(0),
            },
        });
        // The certificate fingerprint after `+z`, in the same batch (`_` is ircu2's "no certificate", `s_user.c`
        // 1381-1390; core checks the form). The node sends it only under rules version 2.
        if let Some(f) = ni.fingerprint.as_ref().filter(|f| *f != "_") {
            out.ops.push(P10Op::TlsFingerprint {
                session,
                fingerprint: f.clone(),
            });
        }
        self.record_kills(killed, Some((ni.numeric, session)), out);
    }

    /// The nick collision losers of `fx` (`ircd/m_nick.c:436-495`): each is killed toward the peer (the KILL
    /// ircu2's receiver sends), and a losing P10 user is forgotten. Core's apply of the `Nick`/`NickChange` removes
    /// the losers on the mesh side by the same rule, a mesh user included. Returns the losing P10 users
    /// (numeric and the kill's quit reason), for [`Translator::record_kills`].
    fn collisions(
        &mut self,
        mirror: &mut Mirror,
        fx: &[Effect],
        out: &mut Inbound,
    ) -> Vec<(ClientNumeric, String)> {
        let mut lost = Vec::new();
        for e in fx {
            let Effect::Removed { numeric, reason } = e else {
                continue;
            };
            if reason.contains("Ghost") {
                continue;
            }
            let kill = Message::new(
                Source::Server(mirror.our),
                Body::Kill {
                    target: *numeric,
                    path: mirror.our_name.clone(),
                    reason: Some(format!("({reason})")),
                },
            );
            out.replies.push(kill);
            if !mirror.is_ours(*numeric) {
                lost.push((*numeric, format!("Killed ({} ({reason}))", mirror.our_name)));
            }
        }
        lost
    }

    /// A `Quit` op after the collision's `Nick`/`NickChange` for each P10 user the collision killed toward the peer,
    /// and the user forgotten. Core removes it at that op by the same rule, but only by the mesh state at the op's
    /// place in the log, which is not final: an earlier-stamped event that arrives later (the holder's `QUIT` from
    /// another member, placed before this batch) re-applies the batch, and the user would then keep the nick in the
    /// mesh while the peer applied our `KILL`. No diff can introduce a P10 user to its own tree, so the kill is
    /// recorded. `incoming` is the session the batch gave an incoming user that is not mapped.
    fn record_kills(
        &mut self,
        lost: Vec<(ClientNumeric, String)>,
        incoming: Option<(ClientNumeric, SessionId)>,
        out: &mut Inbound,
    ) {
        for (numeric, reason) in lost {
            let session = self
                .forget(numeric)
                .or_else(|| incoming.filter(|(n, _)| *n == numeric).map(|(_, s)| s));
            if let Some(session) = session {
                out.ops.push(P10Op::Quit { session, reason });
            }
        }
    }

    fn forget_removed(&mut self, fx: &[Effect]) {
        for e in fx {
            if let Effect::Removed { numeric, .. } = e {
                self.forget(*numeric);
            }
        }
    }

    /// Channel mode changes in mesh form; members unknown on either side and `A`/`U` are dropped.
    fn mode_changes(&self, numnicks: &NumnickTable, changes: &[ChanModeChange]) -> Vec<ModeChange> {
        changes
            .iter()
            .filter_map(|c| {
                Some(match &c.mode {
                    ChanMode::Flag(f) => ModeChange::Flag {
                        flag: chan_flag(*f)?,
                        on: c.add,
                    },
                    ChanMode::Limit(l) => ModeChange::Limit(if c.add { *l } else { None }),
                    ChanMode::Key(k) => ModeChange::Key(c.add.then(|| k.clone())),
                    ChanMode::Ban(b) => ModeChange::Ban {
                        mask: b.clone(),
                        on: c.add,
                    },
                    ChanMode::Op(n, _) => ModeChange::Op {
                        target: self.session(numnicks, *n)?,
                        on: c.add,
                    },
                    ChanMode::Voice(n) => ModeChange::Voice {
                        target: self.session(numnicks, *n)?,
                        on: c.add,
                    },
                    ChanMode::Apass(_) | ChanMode::Upass(_) => return None,
                })
            })
            .collect()
    }

    /// A PRIVMSG/NOTICE target (P11.md §9.1).
    fn msg_target(&self, mirror: &Mirror, numnicks: &NumnickTable, t: &str) -> Option<MsgTarget> {
        if t.starts_with('#') {
            return Some(MsgTarget::Channel(t.to_string()));
        }
        if t.starts_with('$') {
            return Some(MsgTarget::Mask(t.to_string()));
        }
        if t.contains('@') {
            return Some(MsgTarget::Service(t.to_string()));
        }
        if let Some(n) = ClientNumeric::parse(t) {
            return self.session(numnicks, n).map(MsgTarget::User);
        }
        // A nick (older peers): resolved by name.
        mirror
            .find_nick(t)
            .and_then(|n| self.session(numnicks, n))
            .map(MsgTarget::User)
    }
}

/// `changes` with their bans made explicit against `bans` ([`chanlist::expand`]): a `-b` takes every ban its mask
/// covers, a `+b` a ban covers is dropped, one covering bans removes them. A server, or a user of another server, is
/// held to no list limit by ircu2 (`mode_process_bans` limits `MyUser` only), so only core's ceiling counts.
fn expand_bans(bans: &[String], changes: Vec<ModeChange>) -> Vec<ModeChange> {
    chanlist::expand(
        bans.iter().map(String::as_str),
        [],
        changes,
        chanlist::Limits::unlimited(ircu3_core::rules::LIST_CEILING),
    )
}

/// The nick collision `body` (a `NICK` introduction or nick change from `source`) runs into, before the mirror
/// applies it: ircu2 `ms_nick`'s notice (`m_nick.c`, after the "real collision" checks). A nick change to the
/// changer's own nick is no collision.
fn nick_collision(mirror: &Mirror, source: Option<Source>, body: &Body) -> Option<NickCollision> {
    let (nick, ts, user, ip, changer) = match (body, source) {
        (Body::Nick(ni), _) => (&ni.nick, ni.ts, ni.user.as_str(), ni.ip, None),
        (Body::NickChange { nick, ts }, Some(Source::User(u))) => {
            let me = mirror.users.get(&u)?;
            if mirror.find_nick(nick) == Some(u) {
                return None;
            }
            (nick, *ts, me.user.as_str(), me.ip, Some(me.nick.clone()))
        }
        _ => return None,
    };
    let held = mirror.find_nick(nick)?;
    let holder = mirror.users.get(&held)?;
    let (ip, held_ip) = (ip_text(ip), ip_text(holder.ip));
    let differ = core_p10::strict::differ(
        core_p10::strict::NickClaim {
            ts,
            ident: user,
            ip: &ip,
        },
        core_p10::strict::NickClaim {
            ts: holder.ts,
            ident: &holder.user,
            ip: &held_ip,
        },
    );
    Some(NickCollision {
        holder: holder.nick.clone(),
        holder_ours: mirror.is_ours(held),
        holder_ts: holder.ts,
        ts,
        changer,
        differ,
    })
}

/// `(server, from)` when `body` is a server's `SQUIT` of a server that is not its own downlink, before the mirror
/// applies it (ircu2 `exit_client`: `killer != &me && cli_serv(victim)->up != killer`). A `SQUIT` of our own server
/// takes the link down: its victim is the peer, whose uplink is us.
fn received_squit(
    mirror: &Mirror,
    source: Option<Source>,
    body: &Body,
) -> Option<(String, String)> {
    let (Body::Squit { server, .. }, Some(Source::Server(killer))) = (body, source) else {
        return None;
    };
    let victim =
        if server.eq_ignore_ascii_case(&mirror.our_name) || *server == mirror.our.to_string() {
            mirror.peer?
        } else {
            mirror.find_server(server)?
        };
    let uplink = mirror.servers.get(&victim)?.uplink;
    if uplink == Some(killer) {
        return None;
    }
    let name = |n: ServerNumeric| mirror.servers.get(&n).map(|s| s.name.clone());
    Some((name(victim)?, name(killer)?))
}

/// The channels whose members in the mirror are of both sides.
fn mixed_channels(mirror: &Mirror) -> Vec<String> {
    mirror
        .channels
        .iter()
        .filter(|(_, c)| {
            c.members.keys().any(|n| mirror.is_ours(*n))
                && c.members.keys().any(|n| !mirror.is_ours(*n))
        })
        .map(|(k, _)| k.clone())
        .collect()
}

/// A line of the peer took the last of its own members out of a channel of `mixed` ([`mixed_channels`], before the
/// line) and left only ours. The peer may have applied it before our `JOIN`s that made them members, unless it
/// answered a `PING` sent after them first ([`JoinFence`]): our lines and its own cross, and which of ours it had then
/// is unknown. If it had none of them, it destroyed the channel
/// (`channel.c` `sub1_from_channel`) and our `JOIN` created it again with our timestamp and nothing else: no modes,
/// bans, topic or ops (`m_join.c` `ms_join` 360-372). ircu2 desyncs like this between two of its own servers; the
/// mirror takes the channel as so created (ops and voices of ours gone too), so the diff puts the mesh's modes, bans,
/// topic and ops on it again: lines that change nothing if the peer kept the channel, and that no P10 user sees, as
/// none is left in it (P10 one-pool run). Not for a channel with an admin pass (`+A`), which ircu2 keeps
/// when empty, nor for one the fence shows the peer kept: there the lines put back what the peer still had, and could
/// cross a later change of its own (a `CLEARMODE` that took the ops again).
///
/// [`JoinFence`]: crate::translate::JoinFence
fn left_to_ours(mirror: &mut Mirror, mixed: &[String]) {
    for key in mixed {
        let ours_only = mirror.channels.get(key).is_some_and(|c| {
            c.modes.apass.is_none() && c.members.keys().all(|n| mirror.is_ours(*n))
        });
        if !ours_only {
            continue;
        }
        if let Some(c) = mirror.channels.get_mut(key) {
            c.modes = crate::mirror::MModes::default();
            c.bans.clear();
            c.topic = None;
            for m in c.members.values_mut() {
                m.op = None;
                m.voice = false;
            }
        }
    }
}

/// A BURST mode block as core's channel modes: the flags the mesh has, the key and the limit (`A`/`U` have no
/// mesh form).
/// Channels the peer holds with an older timestamp than the mesh (p10-border.md), as the
/// `Burst` ops that take the mesh to the peer's channel: its timestamp, modes, bans and the ops and voices of its
/// own members. The older timestamp wins in IRCu, and no P10 line can make the peer's newer, so the mesh follows.
/// The one way this arises is a relink whose bursts cross: when the bursts' nick collisions kill every mesh member
/// of a channel, the mesh destroys it and takes the peer's newer `BURST`, while the peer has applied the mesh's older
/// one first (its members unknown, but a wipeout of the peer's modes and ops). ircu2 desyncs exactly like this
/// between two of its own servers (`m_burst.c:276-283`); the border knows the peer's result (its [`Mirror`]) and
/// gives it to the mesh. `target` is the mesh's projection, `sessions` the P10 users' mesh sessions. Call it only
/// with no inbound batch pending, as [`crate::diff::diff`].
pub fn older_peer_channels(
    mirror: &Mirror,
    target: &crate::project::Target,
    sessions: &impl ForeignSessions,
) -> Vec<P10Op> {
    let mut out = Vec::new();
    for (key, tc) in &target.channels {
        let Some(mc) = mirror.channels.get(key) else {
            continue;
        };
        if mc.ts == 0 || tc.ts == 0 || mc.ts >= tc.ts {
            continue;
        }
        let modes = BurstModes {
            flags: mc.modes.flags.iter().collect(),
            limit: mc.modes.limit,
            key: mc.modes.key.clone(),
            apass: mc.modes.apass.clone(),
            upass: mc.modes.upass.clone(),
        };
        let members = mc
            .members
            .iter()
            .filter(|(n, _)| !mirror.is_ours(**n))
            .filter_map(|(n, m)| {
                Some(BurstMember {
                    session: sessions.session_of(*n)?,
                    op: m.op.is_some(),
                    voice: m.voice,
                })
            })
            .collect();
        out.push(P10Op::Burst {
            channel: mc.name.clone(),
            ts: mc.ts,
            modes: burst_modes(&modes),
            members,
            bans: mc.bans.clone(),
        });
    }
    out
}

fn burst_modes(m: &BurstModes) -> ChannelModes {
    let mut c = ChannelModes {
        key: m.key.clone(),
        limit: m.limit,
        ..ChannelModes::default()
    };
    for flag in m.flags.chars().filter_map(chan_flag) {
        let f = match flag {
            ChanFlag::InviteOnly => &mut c.invite_only,
            ChanFlag::Moderated => &mut c.moderated,
            ChanFlag::NoExternal => &mut c.no_external,
            ChanFlag::TopicOps => &mut c.topic_ops,
            ChanFlag::Secret => &mut c.secret,
            ChanFlag::Private => &mut c.private,
            ChanFlag::RegOnly => &mut c.reg_only,
            ChanFlag::DelJoins => &mut c.del_joins,
            ChanFlag::Registered => &mut c.registered,
            ChanFlag::NoColour => &mut c.no_colour,
            ChanFlag::NoCtcp => &mut c.no_ctcp,
            ChanFlag::NoPartMsgs => &mut c.no_part_msgs,
            ChanFlag::ModerateNoReg => &mut c.moderate_noreg,
            ChanFlag::TlsOnly => &mut c.tls_only,
        };
        *f = true;
    }
    c
}

/// A P10 user's own `MODE` letters (`+abc-de`) as core's user mode changes (P11.md §15.2): `+o` with a grant core
/// replaces by the configured class, `-o`; `r` (an account, `ACCOUNT`'s), `z` (TLS, set at
/// introduction), `s` and `O` (no mesh form) are left out.
fn umode_changes(letters: &str) -> Vec<UserModeChange> {
    let mut out = Vec::new();
    let mut on = true;
    for c in letters.chars() {
        let change = match c {
            '+' | '-' => {
                on = c == '+';
                continue;
            }
            'o' if on => UserModeChange::Oper {
                grant: OperGrant::Service {
                    class: String::new(),
                    scope: None,
                },
            },
            'o' => UserModeChange::Deoper,
            'i' => UserModeChange::Invisible { on },
            'w' => UserModeChange::Wallops { on },
            'd' => UserModeChange::Deaf { on },
            'g' => UserModeChange::Debug { on },
            'R' => UserModeChange::BlockUnauth { on },
            'x' => UserModeChange::HiddenHost { on },
            'I' => UserModeChange::HideIdle { on },
            'c' => UserModeChange::CommonChans { on },
            'k' => UserModeChange::ChServ { on },
            _ => continue,
        };
        out.push(change);
    }
    out
}

/// Core's server flags of a `SERVER` line's (unknown letters dropped).
fn core_flags(f: &ServerFlags) -> core_p10::ServerFlags {
    core_p10::ServerFlags {
        hub: f.hub,
        service: f.service,
        ipv6: f.ipv6,
        tls: f.tls,
    }
}

/// `now` (seconds) plus a relative `secs`, in milliseconds.
fn abs_ms(now: u64, secs: u64) -> u64 {
    now.saturating_add(secs).saturating_mul(1000)
}

/// IRCu's `USERLEN`, `HOSTLEN` and `REALLEN` (`include/ircd_defs.h`).
const USERLEN: usize = 10;
const HOSTLEN: usize = 63;
const REALLEN: usize = 50;

/// A `NICK` introduction with its ident, host and realname cut to IRCu's limits, as ircu2 stores a remote user
/// (`s_user.c` 557-561): a P10 server built with longer limits (a relay such as PyLink) introduces users with
/// longer fields, and ircu2 takes them cut. `None` when nothing is too long.
fn cut_user_fields(m: &Message) -> Option<Message> {
    let Body::Nick(ni) = &m.body else {
        return None;
    };
    if ni.user.len() <= USERLEN && ni.host.len() <= HOSTLEN && ni.realname.len() <= REALLEN {
        return None;
    }
    let mut ni = ni.clone();
    ni.user = crate::wire::truncate_bytes(&ni.user, USERLEN).to_string();
    ni.host = crate::wire::truncate_bytes(&ni.host, HOSTLEN).to_string();
    ni.realname = crate::wire::truncate_bytes(&ni.realname, REALLEN).to_string();
    Some(Message {
        source: m.source,
        body: Body::Nick(ni),
    })
}

#[cfg(test)]
mod tests;
