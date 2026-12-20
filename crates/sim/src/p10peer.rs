//! A scripted P10 server tree for the simulator (p10-border.md): [`SimP10Peer`] stands for the ircu2 hub the
//! border links to and everything behind it (leaf servers, a GNUWorld-like services server and its bot), and the P10
//! oracle ([`P10View`], [`p10_failures`]) that compares what that tree believes with the mesh.
//!
//! The peer is built on `ircu3_p10::mirror::Mirror`, the model of ircu2's *receive* semantics the border also keeps:
//! every line the border sends is applied to the peer's mirror as ircu2 would apply it, and every line the peer
//! generates is applied there before it is sent (as an ircu2 server applies its own changes first). On top of the
//! mirror the peer answers as ircu2 does where ircu2 sends something back:
//! - handshake (`mr_server`): it accepts the border's `PASS`/`SERVER` (it is the accepting hub; the border dials),
//!   answers with its own and its net burst (G-lines, jupes, servers, users, channels with topics, `EB`);
//! - burst flags (`FLAG_BURST`, `FLAG_BURST_ACK`) of every server the border introduces, as ircu2 keeps them
//!   ([`SimP10Peer::burst_flags`]): the border's own server is bursting from its `SERVER` (`server_estab`,
//!   `s_serv.c` 153), a server introduced with `J` from its `S` (`ms_server`, `m_server.c` 785-787; `P` sets
//!   nothing); its `EB` clears `FLAG_BURST` and sets `FLAG_BURST_ACK` (`ms_end_of_burst`, `m_endburst.c` 123-124),
//!   its `EA` clears that (`ms_end_of_burst_ack`, `m_endburst.c` 162);
//! - `EB` of the direct link (the border's own server) is answered `EA` (`MyConnect(sptr)`, `m_endburst.c` 125-126;
//!   another server's `EB` gets no answer), `G` with `Z`;
//! - nick collisions (`ms_nick`, `m_nick.c` 408-495): a `KILL` for every loser, the incoming user or ours;
//! - an older `BURST` with net-ride modes kicks our riders (`ms_burst`, `m_burst.c` 308-318, core's
//!   `strict::NetRide`), as `K :Net Rider` from the rider's server;
//! - bounces: a `MODE` by a non-op (`ms_mode`, `m_mode.c` 233-242: the effective changes reversed, the source
//!   deopped) or with a newer channel timestamp (`channel.c` 3530-3556, reversed; not deopped here, see below); a
//!   `KICK` by a non-op of one of our users (`ms_kick`, `m_kick.c` 249-271: the victim re-joins, op/voice given back,
//!   the kicker deopped); a `CREATE` whose op is refused (`ms_create`: `-o`; none while the user's server is still
//!   bursting, `m_create.c` 200-218).
//!
//! Deviation: ircu2 also deops the source of a bounced newer-timestamp `MODE`, without applying that deop itself
//! (`channel.c` 3555), a desync of ircu2's own; the peer bounces it without the deop.
//!
//! - registration checks: with a [`CheckService`] the peer answers the border's
//!   `XQ <server> iauth:<token> :CHECK <nick> <user> <ip> <host> <account|*> :<realname>` aimed at that server as
//!   GNUWorld's `mod.ccontrol` does (`ccontrol::iauthXQCheck`, `ccontrol.cc` 6139-6213): `OK`, or `NO Connection limit
//!   exceeded from <ip><url>` for an address over its limit, from the service server to the asker.
//! - relayed SASL: with a [`SaslService`] the peer answers the border's `XQ <server> sasl:<cookie> :SASL …` aimed at
//!   that server as GNUWorld's `cservice::doXQSASL` does for `PLAIN` (`cservice.cc`): `SASL +` to the first step,
//!   then `OK <account>:<id>:0`, or for a registered user (named by numnick) an `AC` and `OK `, or `NO AUTHENTICATION
//!   FAILED as <name>`.
//! - invites: an `I` from the border is checked as ircu2's `ms_invite` does and invites our user
//!   ([`SimP10Peer::invites`]); [`SimP10Peer::join_checked`] joins past `+i` only with an invite.
//! - S-lines: [`SimP10Peer::sline`] sends an `SL`, which the border ignores (there is no P10 spam filter).
//!
//! The peer checks the direction of every line (a source must be the mesh's server or one of its users) and counts
//! what does not parse or comes from the wrong side in [`SimP10Peer::violations`]; the oracle requires none.

use std::collections::{BTreeMap, BTreeSet};
use std::net::{IpAddr, Ipv4Addr};

use ircu3_core::p10::strict::{NetRide, RiderTraits};
use ircu3_core::rules::casefold_rfc1459;
use ircu3_core::state::State;
use ircu3_p10::base64::{self, ClientNumeric, ServerNumeric};
use ircu3_p10::mirror::{Effect, MChannel, MUser, Mirror, ip_text};
use ircu3_p10::parse::{
    self, AccountArg, Body, BurstMember, BurstModes, ChanMode, ChanModeChange, Gline, GlineAction,
    Jupe, MAX_OPLEVEL, Message, NickIntro, ServerFlags, ServerIntro, Source, Umodes,
};
use ircu3_p10::project::{ALL_CHANMODES, ProjectOpts, project};
use ircu3_p10::render::{pack_burst, to_wire};
use ircu3_p10::tokens::Command;

/// Where the peer's link is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerPhase {
    /// No link.
    Down,
    /// Linked, waiting for the border's `PASS`/`SERVER`.
    Handshake,
    Registered,
}

/// A line the peer received, applied with an effect worth a look (for test failure messages).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Noted {
    pub line: String,
    pub what: String,
}

/// The scripted P10 tree. See the module docs.
#[derive(Debug, Clone)]
pub struct SimP10Peer {
    /// The hub's name and numeric (the border's direct peer).
    pub name: String,
    pub numeric: ServerNumeric,
    pub password: String,
    pub description: String,
    /// What the P10 tree believes. `mirror.our` is the mesh's P10 server.
    pub mirror: Mirror,
    phase: PeerPhase,
    their_pass: Option<String>,
    /// Lines to send to the border, in order (the world takes them).
    outbox: Vec<String>,
    /// The peer closes the link (an `ERROR` from the border, a refused handshake).
    close: Option<String>,
    /// Next client numeric per server.
    next_client: BTreeMap<ServerNumeric, u32>,
    start_ts: u64,
    /// Every line received from the border, in order, across links.
    pub received: Vec<String>,
    /// Every line sent to the border, in order, across links.
    pub sent: Vec<String>,
    /// Both directions interleaved, in order (`<< ` received, `>> ` sent), for failure messages.
    pub wire: Vec<String>,
    /// Lines that did not parse, or came from the wrong direction.
    pub violations: Vec<Noted>,
    /// Lines the mirror ignored or bounced, and collisions (for failure messages; crossing lines cause them).
    pub notes: Vec<Noted>,
    /// The border's `EB` arrived on the current link.
    pub got_eob: bool,
    /// The border answered our `EB` (`EA`) on the current link.
    pub got_eob_ack: bool,
    /// ircu2's burst flags of the servers the border introduced on the current link (see the module docs); a server
    /// the tree no longer knows may keep a stale entry, which [`SimP10Peer::unsettled`] skips.
    pub burst_flags: BTreeMap<ServerNumeric, BurstFlags>,
    /// Links completed (registered) so far.
    pub links: u64,
    /// A ccontrol-like check service on one of the tree's servers, if any.
    pub checks: Option<CheckService>,
    /// A GNUWorld-like SASL service on one of the tree's servers, if any.
    pub sasl: Option<SaslService>,
    /// Our users' invites from the border's `I` (ircu2 `add_invite` in `ms_invite`): (user, casefolded channel).
    /// [`SimP10Peer::join_checked`] lets an invited user past `+i` and uses the invite up.
    pub invites: BTreeSet<(ClientNumeric, String)>,
    /// The world's monotonic time in ms when the current line or call began, for [`SimP10Peer::wire`].
    pub clock_ms: u64,
    /// Our users' whole SILENCE lists, as their own servers keep them ([`SimP10Peer::silence`]); the mirror holds
    /// what was broadcast.
    pub own_silence: BTreeMap<ClientNumeric, Vec<String>>,
}

/// A service answering relayed SASL `PLAIN` as GNUWorld's `cservice::doXQSASL`: queries aimed at `server` (by numeric
/// or name) with `sasl:` routing. The first step (`SASL <ip> <fp> <mech>` or `SASL <numnick> <mech>`) is answered
/// `SASL +` (another mechanism than `PLAIN`: `NO An error has occurred`); the response is checked against
/// `accounts`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaslService {
    pub server: ServerNumeric,
    /// Account name to password and id.
    pub accounts: BTreeMap<String, (String, u64)>,
    /// Exchanges waiting for their response, by routing: the registered user's numnick, if named by one.
    pub open: BTreeMap<String, Option<ClientNumeric>>,
    /// Every query received: `(routing, query)`.
    pub queries: Vec<(String, String)>,
}

/// A service answering registration checks as `mod.ccontrol`'s `iauthXQCheck`: `CHECK` queries aimed at `server`
/// (by numeric or name) get `OK`, or `NO Connection limit exceeded from <ip><url>` when the query's IP is one of
/// `refuse` (an address over its limit); other queries (`DISCONNECT`, …) are ignored, as ccontrol's `OnXQuery` does.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CheckService {
    pub server: ServerNumeric,
    pub refuse: BTreeSet<String>,
    /// ccontrol's `url_excessive_conn`, appended to the reason.
    pub url: String,
    /// Every query received: `(routing, query)`.
    pub queries: Vec<(String, String)>,
}

/// A server's `FLAG_BURST` and `FLAG_BURST_ACK` (`include/client.h` 160-161) on the tree.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct BurstFlags {
    /// `FLAG_BURST`: the server's burst has not ended (no `EB` yet); `MAP` shows `*`.
    pub burst: bool,
    /// `FLAG_BURST_ACK`: the server ended its burst and has not acknowledged the other side's (`EA`); `MAP` shows
    /// `!`.
    pub ack: bool,
}

/// A user to introduce.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NewUser {
    pub nick: String,
    pub ident: String,
    pub host: String,
    pub ip: IpAddr,
    /// User mode letters (`userModeList`), e.g. `"i"`, `"iodk"` for a service bot.
    pub umodes: String,
    pub account: Option<String>,
    pub realname: String,
    /// Nick timestamp, seconds; `None`: now.
    pub ts: Option<u64>,
}

impl NewUser {
    /// A plain user `nick!nick@<nick>.p10.test` from 198.51.100.7.
    pub fn plain(nick: &str) -> NewUser {
        NewUser {
            nick: nick.to_string(),
            ident: nick.chars().take(10).collect(),
            host: format!("{}.p10.test", nick.to_ascii_lowercase()),
            ip: IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7)),
            umodes: "i".into(),
            account: None,
            realname: format!("P10 user {nick}"),
            ts: None,
        }
    }
}

impl SimP10Peer {
    /// A hub `name`/`numeric` for the mesh's P10 server `mesh_name`/`mesh_numeric`, sharing `password` with the
    /// border's `[[p10_link]]`.
    pub fn new(
        name: &str,
        numeric: u16,
        mesh_name: &str,
        mesh_numeric: u16,
        password: &str,
    ) -> SimP10Peer {
        let numeric = ServerNumeric::new(numeric).expect("hub numeric");
        let ours = ServerNumeric::new(mesh_numeric).expect("mesh numeric");
        let mut mirror = Mirror::new(ours, mesh_name);
        let start_ts = crate::World::START_WALL_MS / 1000 - 3_600;
        let me = Message {
            source: None,
            body: Body::Server(ServerIntro {
                name: name.to_string(),
                hops: 1,
                start_ts,
                link_ts: start_ts,
                bursting: false,
                protocol: 10,
                numeric,
                capacity: base64::capacity_mask(base64::MAX_CLIENTS),
                flags: ServerFlags {
                    hub: true,
                    ipv6: true,
                    ..ServerFlags::default()
                },
                description: "a simulated ircu2 hub".into(),
            }),
        };
        mirror.apply(&me, start_ts);
        SimP10Peer {
            name: name.to_string(),
            numeric,
            password: password.to_string(),
            description: "a simulated ircu2 hub".into(),
            mirror,
            phase: PeerPhase::Down,
            their_pass: None,
            outbox: Vec::new(),
            close: None,
            next_client: BTreeMap::new(),
            start_ts,
            received: Vec::new(),
            sent: Vec::new(),
            wire: Vec::new(),
            violations: Vec::new(),
            notes: Vec::new(),
            got_eob: false,
            got_eob_ack: false,
            burst_flags: BTreeMap::new(),
            links: 0,
            checks: None,
            sasl: None,
            invites: BTreeSet::new(),
            clock_ms: 0,
            own_silence: BTreeMap::new(),
        }
    }

    pub fn phase(&self) -> PeerPhase {
        self.phase
    }

    /// Linked and past the handshake.
    pub fn registered(&self) -> bool {
        self.phase == PeerPhase::Registered
    }

    /// The lines to send, in order (the world schedules them on the link).
    pub fn take_outbox(&mut self) -> Vec<String> {
        std::mem::take(&mut self.outbox)
    }

    /// The peer wants the link closed, and why.
    pub fn take_close(&mut self) -> Option<String> {
        self.close.take()
    }

    // ---- link ----

    /// A new link is up (the border dialled us): wait for its `PASS` and `SERVER`.
    pub fn link_up(&mut self) {
        self.phase = PeerPhase::Handshake;
        self.their_pass = None;
        self.outbox.clear();
        self.close = None;
        self.got_eob = false;
        self.got_eob_ack = false;
        self.burst_flags.clear();
    }

    /// The servers of the border's side the tree still has marked bursting or awaiting an ack (`IsBurstOrBurstAck`),
    /// with their flags. Empty once every burst ended both ways.
    pub fn unsettled(&self) -> Vec<(ServerNumeric, BurstFlags)> {
        self.burst_flags
            .iter()
            .filter(|(n, f)| {
                (f.burst || f.ack)
                    && ((**n == self.mirror.our && self.registered())
                        || self.mirror.ours.contains_key(*n))
            })
            .map(|(n, f)| (*n, *f))
            .collect()
    }

    /// The link is gone: the mesh's server and its users leave the tree (ircu2 `exit_client` of the server, `*.net
    /// *.split`). Our own servers, users, channels, G-lines and jupes stay.
    pub fn link_down(&mut self) {
        self.phase = PeerPhase::Down;
        self.outbox.clear();
        let ours: Vec<ClientNumeric> = self
            .mirror
            .users
            .keys()
            .filter(|n| self.mirror.is_ours(**n))
            .copied()
            .collect();
        for n in ours {
            self.mirror.remove_user(n);
        }
        // No burst carries a SILENCE list (`server_estab`, `ircd/s_serv.c`): the mesh of the next link learns our
        // users' lists afresh.
        for u in self.mirror.users.values_mut() {
            u.silence.clear();
        }
        self.mirror.ours.clear();
        self.burst_flags.clear();
    }

    /// One line from the border. `now` is in seconds.
    pub fn receive(&mut self, line: &str, now: u64) {
        self.received.push(line.to_string());
        self.wire
            .push(format!("{}ms {now} << {line}", self.clock_ms));
        match self.phase {
            PeerPhase::Down => {}
            PeerPhase::Handshake => self.handshake_line(line, now),
            PeerPhase::Registered => match parse::parse_server(line.as_bytes()) {
                Ok(m) => self.on_message(line, &m, now),
                // An unprefixed `ERROR` comes from the link itself (`parse_server` takes it as the link's).
                Err(e) => match parse::parse_unregistered(line.as_bytes()) {
                    Ok(Message {
                        source: None,
                        body: Body::Error { message },
                    }) => self.close = Some(format!("ERROR: {message}")),
                    _ => self.violation(line, &format!("unparsable: {e:?}")),
                },
            },
        }
    }

    fn handshake_line(&mut self, line: &str, now: u64) {
        let Ok(m) = parse::parse_unregistered(line.as_bytes()) else {
            self.violation(line, "unparsable before registration");
            return;
        };
        match m.body {
            Body::Pass { password } => self.their_pass = Some(password),
            Body::Error { message } => self.close = Some(format!("ERROR: {message}")),
            Body::Server(si) if m.source.is_none() => {
                let why = if si.name != self.mirror.our_name || si.numeric != self.mirror.our {
                    Some("No Connect block")
                } else if self.their_pass.as_deref() != Some(self.password.as_str()) {
                    Some("Bad password")
                } else if !(10..=11).contains(&si.protocol) {
                    Some("Incompatible protocol")
                } else {
                    None
                };
                if let Some(why) = why {
                    self.violation(line, why);
                    self.raw(format!(
                        "ERROR :Closing Link: {} by {} ({why})",
                        si.name, self.name
                    ));
                    self.close = Some(why.to_string());
                    return;
                }
                self.phase = PeerPhase::Registered;
                self.links += 1;
                // server_estab: SetBurst(cptr).
                self.burst_flags.clear();
                self.burst_flags.insert(
                    si.numeric,
                    BurstFlags {
                        burst: true,
                        ack: false,
                    },
                );
                self.send_burst(now);
            }
            _ => self.violation(line, "unexpected before registration"),
        }
    }

    /// Our `PASS`, `SERVER` and net burst (`server_estab`, `ircd/s_serv.c` 205-279).
    fn send_burst(&mut self, now: u64) {
        self.raw(format!("PASS :{}", self.password));
        let me = Message {
            source: None,
            body: Body::Server(ServerIntro {
                name: self.name.clone(),
                hops: 1,
                start_ts: self.start_ts,
                link_ts: now,
                bursting: true,
                protocol: 10,
                numeric: self.numeric,
                capacity: base64::capacity_mask(base64::MAX_CLIENTS),
                flags: self.mirror.servers[&self.numeric].flags.clone(),
                description: self.description.clone(),
            }),
        };
        self.queue(&me);
        let src = Source::Server(self.numeric);
        let glines: Vec<_> = self.mirror.glines.values().cloned().collect();
        for g in glines {
            self.queue(&Message::new(
                src,
                Body::Gline(Gline {
                    target: "*".into(),
                    force: false,
                    action: if g.active {
                        GlineAction::Activate
                    } else {
                        GlineAction::Deactivate
                    },
                    mask: g.mask.clone(),
                    expire: Some(g.expire.saturating_sub(now).max(1)),
                    lastmod: Some(g.lastmod),
                    lifetime: g.lifetime,
                    reason: Some(g.reason.clone()),
                }),
            ));
        }
        let jupes: Vec<_> = self.mirror.jupes.values().cloned().collect();
        for j in jupes {
            self.queue(&Message::new(
                src,
                Body::Jupe(Jupe {
                    target: "*".into(),
                    active: j.active,
                    server: j.server.clone(),
                    expire: j.expire.saturating_sub(now).max(1),
                    lastmod: j.lastmod,
                    reason: j.reason.clone(),
                }),
            ));
        }
        // Servers behind us, uplinks first.
        let mut sent = BTreeSet::from([self.numeric]);
        loop {
            let next: Vec<(ServerNumeric, ServerNumeric)> = self
                .mirror
                .servers
                .iter()
                .filter(|(n, s)| !sent.contains(*n) && s.uplink.is_some_and(|u| sent.contains(&u)))
                .map(|(n, s)| (*n, s.uplink.unwrap_or(self.numeric)))
                .collect();
            if next.is_empty() {
                break;
            }
            for (n, up) in next {
                sent.insert(n);
                let s = self.mirror.servers[&n].clone();
                self.queue(&Message::new(
                    Source::Server(up),
                    Body::Server(ServerIntro {
                        name: s.name,
                        hops: s.hops,
                        start_ts: 0,
                        link_ts: s.link_ts,
                        bursting: false,
                        protocol: s.protocol,
                        numeric: n,
                        capacity: base64::capacity_mask(base64::MAX_CLIENTS),
                        flags: s.flags,
                        description: s.description,
                    }),
                ));
            }
        }
        let users: Vec<(ClientNumeric, MUser)> = self
            .mirror
            .users
            .iter()
            .map(|(n, u)| (*n, u.clone()))
            .collect();
        for (n, u) in users {
            self.queue(&nick_msg(n, &u));
            if let Some(away) = &u.away {
                self.queue(&Message::new(
                    Source::User(n),
                    Body::Away {
                        message: Some(away.clone()),
                    },
                ));
            }
        }
        let chans: Vec<MChannel> = self.mirror.channels.values().cloned().collect();
        for c in chans {
            let members: Vec<BurstMember> = c
                .members
                .iter()
                .map(|(n, m)| BurstMember {
                    numeric: *n,
                    op: m.op,
                    voice: m.voice,
                })
                .collect();
            if members.is_empty() {
                continue;
            }
            for m in pack_burst(
                self.numeric,
                &c.name,
                c.ts,
                &burst_modes(&c),
                &members,
                &c.bans,
            ) {
                self.queue(&m);
            }
            if let Some(t) = &c.topic {
                self.queue(&Message::new(
                    src,
                    Body::Topic {
                        channel: c.name.clone(),
                        chan_ts: Some(c.ts),
                        topic_ts: Some(t.ts),
                        setter: Some(t.setter.clone()),
                        text: t.text.clone(),
                    },
                ));
            }
        }
        self.queue(&Message::new(src, Body::EndOfBurst));
    }

    fn violation(&mut self, line: &str, what: &str) {
        self.violations.push(Noted {
            line: line.to_string(),
            what: what.to_string(),
        });
    }

    fn note(&mut self, line: &str, what: String) {
        if self.notes.len() < 10_000 {
            self.notes.push(Noted {
                line: line.to_string(),
                what,
            });
        }
    }

    fn raw(&mut self, line: String) {
        self.wire.push(format!("{}ms >> {line}", self.clock_ms));
        self.sent.push(line.clone());
        self.outbox.push(line);
    }

    /// Queues a message without applying it.
    fn queue(&mut self, m: &Message) {
        match to_wire(m) {
            Ok(line) => self.raw(line),
            Err(e) => panic!("SimP10Peer cannot render {m:?}: {e:?}"),
        }
    }

    /// Applies a message of ours to the mirror and sends it when linked.
    fn emit(&mut self, m: &Message, now: u64) -> Vec<Effect> {
        let fx = self.mirror.apply(m, now);
        if self.registered() {
            self.queue(m);
        }
        fx
    }

    /// One message of a registered link: direction check, ircu2's receive semantics and its answers.
    fn on_message(&mut self, line: &str, m: &Message, now: u64) {
        let from_mesh = match m.source {
            // The mesh's server or one it introduced behind it (a member's, the Hydra server).
            Some(Source::Server(s)) => self.mirror.is_our_server(s),
            Some(Source::User(u)) => self.mirror.is_ours(u),
            None => matches!(m.body, Body::Error { .. }),
        };
        if !from_mesh {
            self.violation(line, "wrong direction");
            return;
        }
        if let Some(Source::User(u)) = m.source
            && !self.mirror.users.contains_key(&u)
            && !matches!(m.body, Body::Nick(_))
        {
            // A line of a user we killed (a crossing collision or kill): ircu2 drops it.
            self.note(line, "from an unknown user".into());
            return;
        }
        match &m.body {
            Body::Error { message } => {
                self.close = Some(format!("ERROR: {message}"));
                return;
            }
            Body::Ping { params } => {
                let origin = params.first().cloned().unwrap_or_default();
                self.queue(&Message::new(
                    Source::Server(self.numeric),
                    Body::Pong {
                        params: vec![self.name.clone(), origin],
                    },
                ));
                return;
            }
            Body::EndOfBurst => {
                let Some(s) = m.source.map(Source::server) else {
                    return;
                };
                // The server's own record ends its burst too (`ms_end_of_burst`, `m_endburst.c` 123).
                self.mirror.apply(m, now);
                let f = self.burst_flags.entry(s).or_default();
                f.burst = false;
                f.ack = true;
                if s == self.mirror.our {
                    self.got_eob = true;
                    self.queue(&Message::new(Source::Server(self.numeric), Body::EobAck));
                }
                return;
            }
            Body::EobAck => {
                let Some(s) = m.source.map(Source::server) else {
                    return;
                };
                self.burst_flags.entry(s).or_default().ack = false;
                if s == self.mirror.our {
                    self.got_eob_ack = true;
                }
                return;
            }
            Body::Burst(b) => self.net_riders(b, now),
            Body::Invite { nick, channel, ts } => {
                self.ms_invite(line, m.source, nick, channel, *ts);
                return;
            }
            Body::Other {
                command: Command::Xquery,
                params,
            } => {
                self.xquery(params, now);
                return;
            }
            Body::Other {
                command: Command::Whois,
                params,
            } => {
                if let Some(Source::User(asker)) = m.source {
                    self.ms_whois(asker, params);
                }
                return;
            }
            Body::Other {
                command: Command::Stats,
                params,
            } => {
                if let Some(Source::User(asker)) = m.source {
                    self.ms_stats(asker, params);
                }
                return;
            }
            _ => {}
        }
        // State before, for the bounces.
        let before = match &m.body {
            Body::Mode { channel, .. } | Body::Kick { channel, .. } => {
                self.mirror.channel(channel).cloned()
            }
            _ => None,
        };
        let fx = self.mirror.apply(m, now);
        // ms_server: a new server's flags start clear; `J` sets FLAG_BURST.
        if let Body::Server(si) = &m.body
            && self.mirror.ours.contains_key(&si.numeric)
        {
            self.burst_flags.insert(
                si.numeric,
                BurstFlags {
                    burst: si.bursting,
                    ack: false,
                },
            );
        }
        for e in &fx {
            match e {
                Effect::Removed { numeric, reason } if !reason.contains("Ghost") => {
                    // ms_nick: a KILL for each loser, to every server (the incoming one only towards its link).
                    self.note(line, format!("collision: {numeric} {reason}"));
                    self.queue(&Message::new(
                        Source::Server(self.numeric),
                        Body::Kill {
                            target: *numeric,
                            path: self.name.clone(),
                            reason: Some(format!("({reason})")),
                        },
                    ));
                }
                Effect::Ignored(why) => {
                    self.note(line, (*why).to_string());
                    self.bounce(m, why, before.as_ref());
                }
                _ => {}
            }
        }
    }

    /// ircu2's `ms_invite` (`ircd/m_invite.c:235-326`) for an `I` from the border: a server source is a protocol
    /// violation; the target must be one of our users; an invite to a channel the tree lacks, with a TS newer than the
    /// channel's, or without one while the source's server is bursting, or from a user who is neither on the channel
    /// nor a channel service (`+k`), or for a member, is dropped; else the target is invited (`add_invite`).
    fn ms_invite(
        &mut self,
        line: &str,
        source: Option<Source>,
        nick: &str,
        channel: &str,
        ts: Option<u64>,
    ) {
        let Some(Source::User(by)) = source else {
            self.violation(line, "Server attempting to invite");
            return;
        };
        let Some(target) = self.mirror.find_nick(nick) else {
            self.note(line, "invite: no such nick".into());
            return;
        };
        if self.mirror.is_ours(target) {
            self.violation(line, "invite of a user of the border's side");
            return;
        }
        let Some(c) = self.mirror.channel(channel) else {
            self.note(line, "invite: no such channel".into());
            return;
        };
        match ts {
            Some(ts) if ts > c.ts => {
                self.note(line, "invite: newer channel TS".into());
                return;
            }
            None if self
                .burst_flags
                .get(&by.server)
                .is_some_and(|f| f.burst || f.ack) =>
            {
                self.note(line, "invite: no TS while bursting".into());
                return;
            }
            _ => {}
        }
        let chserv = self
            .mirror
            .users
            .get(&by)
            .is_some_and(|u| u.umodes.has('k'));
        if !chserv && !c.members.contains_key(&by) {
            self.note(line, "invite: inviter not on the channel".into());
            return;
        }
        if c.members.contains_key(&target) {
            self.note(line, "invite: target on the channel".into());
            return;
        }
        let key = casefold_rfc1459(channel);
        self.invites.insert((target, key));
    }

    /// `ms_burst`'s Net Rider kicks (m_burst.c 296-318): an older `BURST` with `+i`, `+k` (another key), `+r` or
    /// `+Z` kicks our members it would not have let in, from their own server.
    fn net_riders(&mut self, b: &parse::Burst, now: u64) {
        let Some(c) = self.mirror.channel(&b.channel).cloned() else {
            return;
        };
        let Some(modes) = &b.modes else {
            return;
        };
        if c.ts <= b.ts || c.ts == 0 {
            return;
        }
        let ride = NetRide {
            invite_only: modes.flags.contains('i'),
            key_mismatch: modes
                .key
                .as_deref()
                .is_some_and(|k| k != c.modes.key.as_deref().unwrap_or("")),
            reg_only: modes.flags.contains('r'),
            tls_only: modes.flags.contains('Z'),
        };
        if !ride.any() {
            return;
        }
        for n in c.members.keys() {
            if self.mirror.is_ours(*n) {
                continue;
            }
            let Some(u) = self.mirror.users.get(n) else {
                continue;
            };
            let traits = RiderTraits {
                oper: u.umodes.has('o'),
                account: u.account.is_some(),
                tls: u.umodes.has('z'),
            };
            if ride.kicks(traits) {
                let kick = Message::new(
                    Source::Server(n.server),
                    Body::Kick {
                        channel: c.name.clone(),
                        target: *n,
                        reason: "Net Rider".into(),
                    },
                );
                self.emit(&kick, now);
            }
        }
    }

    /// ircu2's answer to a line it refused (see the module docs).
    fn bounce(&mut self, m: &Message, why: &str, before: Option<&MChannel>) {
        let me = Source::Server(self.numeric);
        match (&m.body, why) {
            (
                Body::Mode { changes, .. },
                "mode by a non-op is bounced" | "mode with a newer channel timestamp is bounced",
            ) => {
                let Some(c) = before else {
                    return;
                };
                let mut out = reverse_effective(c, changes);
                if why == "mode by a non-op is bounced"
                    && let Some(Source::User(src)) = m.source
                {
                    out.insert(
                        0,
                        ChanModeChange {
                            add: false,
                            mode: ChanMode::Op(src, None),
                        },
                    );
                }
                for chunk in out.chunks(6) {
                    self.queue(&Message::new(
                        me,
                        Body::Mode {
                            channel: c.name.clone(),
                            changes: chunk.to_vec(),
                            ts: Some(c.ts),
                        },
                    ));
                }
            }
            (
                Body::Kick {
                    channel, target, ..
                },
                "kick by a non-op is bounced",
            ) => {
                let Some(c) = before else {
                    return;
                };
                let Some(status) = c.members.get(target).copied() else {
                    return;
                };
                if self.mirror.is_ours(*target) {
                    // The victim is behind the kicker's own link: ircu2 passes the kick on (m_kick.c 249).
                    self.mirror
                        .remove_member(&casefold_rfc1459(channel), *target);
                    return;
                }
                self.queue(&Message::new(
                    Source::User(*target),
                    Body::Join {
                        channels: vec![c.name.clone()],
                        ts: Some(c.ts),
                    },
                ));
                if status.op.is_some() || status.voice {
                    let mut changes = Vec::new();
                    if let Some(Source::User(k)) = m.source {
                        changes.push(ChanModeChange {
                            add: false,
                            mode: ChanMode::Op(k, None),
                        });
                    }
                    if status.op.is_some() {
                        changes.push(ChanModeChange {
                            add: true,
                            mode: ChanMode::Op(*target, status.op.filter(|l| *l < MAX_OPLEVEL)),
                        });
                    }
                    if status.voice {
                        changes.push(ChanModeChange {
                            add: true,
                            mode: ChanMode::Voice(*target),
                        });
                    }
                    self.queue(&Message::new(
                        me,
                        Body::Mode {
                            channel: c.name.clone(),
                            changes,
                            ts: Some(c.ts),
                        },
                    ));
                }
            }
            (Body::Create { channels, .. }, "create op bounced") => {
                let Some(Source::User(u)) = m.source else {
                    return;
                };
                for name in channels {
                    let Some(c) = self.mirror.channel(name).cloned() else {
                        continue;
                    };
                    self.queue(&Message::new(
                        me,
                        Body::Mode {
                            channel: c.name.clone(),
                            changes: vec![ChanModeChange {
                                add: false,
                                mode: ChanMode::Op(u, None),
                            }],
                            ts: Some(c.ts),
                        },
                    ));
                }
            }
            _ => {}
        }
    }

    /// `XQ <target> <routing> :<query>` from the mesh's server: a [`CheckService`] on `target`, linked, answers a
    /// `CHECK` as ccontrol does (`XR <asker> <routing> :<reply>` from the service server).
    fn xquery(&mut self, params: &[String], now: u64) {
        let [target, routing, query] = params else {
            return;
        };
        if routing.starts_with("sasl:") {
            self.sasl_xquery(target, routing, query, now);
            return;
        }
        let our = self.mirror.our;
        let Some(svc) = self.checks.as_mut() else {
            return;
        };
        let Some(server) = self.mirror.servers.get(&svc.server) else {
            return;
        };
        if *target != svc.server.to_string() && !target.eq_ignore_ascii_case(&server.name) {
            return;
        }
        svc.queries.push((routing.clone(), query.clone()));
        // ccontrol: `st.size() < 6` → no answer; the command first, the IP fourth.
        let words: Vec<&str> = query.split(' ').collect();
        if words.len() < 6 || !words[0].eq_ignore_ascii_case("CHECK") {
            return;
        }
        let ip = words[3];
        let reply = if svc.refuse.contains(ip) {
            format!("NO Connection limit exceeded from {ip}{}", svc.url)
        } else {
            "OK".to_string()
        };
        let line = format!("{} XR {our} {routing} :{reply}", svc.server);
        self.raw(line);
    }

    /// ircu2's `ms_whois` (`ircd/m_whois.c` 459-528) for a mesh user's `W <server> :<list>`, answered by the tree's
    /// server `<server>` (the tree holds every server, so `hunt_server_cmd` needs no forwarding): per nick `311`,
    /// `312` and, for a user of that server (`MyConnect`, `do_whois` 229-233 with `parc >= 3`), `317` with no idle
    /// time and the nick's TS as signon; `401` for an unknown nick; one `318` for the list.
    fn ms_whois(&mut self, asker: ClientNumeric, params: &[String]) {
        let [target, list] = params else {
            return;
        };
        let Some(yy) = self.mirror.find_server(target) else {
            return;
        };
        let mut lines = Vec::new();
        for nick in list.split(',').filter(|n| !n.is_empty()) {
            let found = self
                .mirror
                .find_nick(nick)
                .and_then(|n| Some((n, self.mirror.users.get(&n)?)));
            let Some((n, u)) = found else {
                lines.push(format!("{yy} 401 {asker} {nick} :No such nick"));
                continue;
            };
            lines.push(format!(
                "{yy} 311 {asker} {} {} {} * :{}",
                u.nick, u.user, u.host, u.realname
            ));
            let server = self
                .mirror
                .servers
                .get(&n.server)
                .or_else(|| self.mirror.ours.get(&n.server));
            if let Some(s) = server {
                lines.push(format!(
                    "{yy} 312 {asker} {} {} :{}",
                    u.nick, s.name, s.description
                ));
            }
            if n.server == yy {
                lines.push(format!(
                    "{yy} 317 {asker} {} 0 {} :seconds idle, signon time",
                    u.nick, u.ts
                ));
            }
        }
        lines.push(format!("{yy} 318 {asker} {list} :End of /WHOIS list."));
        for line in lines {
            self.raw(line);
        }
    }

    /// ircu2's `ms_stats` for an `R <query> <server> [param]` aimed at one of our servers: `STATS u` (`242`, as
    /// `stats_uptime`) and any query's `219 <query> :End of /STATS report`.
    fn ms_stats(&mut self, asker: ClientNumeric, params: &[String]) {
        let (Some(query), Some(target)) = (params.first(), params.get(1)) else {
            return;
        };
        let Some(yy) = self.mirror.find_server(target) else {
            return;
        };
        if query == "u" {
            self.raw(format!("{yy} 242 {asker} :Server Up 0 days, 0:00:00"));
        }
        self.raw(format!("{yy} 219 {asker} {query} :End of /STATS report"));
    }

    /// A relayed SASL step for the [`SaslService`] (`cservice::doXQSASL`, `PLAIN` only).
    fn sasl_xquery(&mut self, target: &str, routing: &str, query: &str, now: u64) {
        use ::base64::Engine as _;
        let our = self.mirror.our;
        let Some(svc) = self.sasl.as_mut() else {
            return;
        };
        let Some(server) = self.mirror.servers.get(&svc.server) else {
            return;
        };
        if target != svc.server.to_string() && !target.eq_ignore_ascii_case(&server.name) {
            return;
        }
        svc.queries.push((routing.to_string(), query.to_string()));
        let words: Vec<&str> = query.split(' ').collect();
        if words.len() < 2 || words[0] != "SASL" {
            return;
        }
        let from = svc.server;
        let mut account_for = None;
        let reply = match svc.open.remove(routing) {
            Some(numnick) => {
                let raw = ::base64::engine::general_purpose::STANDARD
                    .decode(words[1])
                    .unwrap_or_default();
                let text = String::from_utf8_lossy(&raw).into_owned();
                let fields: Vec<&str> = text.split('\0').collect();
                let (name, password) = match fields[..] {
                    [_, name, password] => (name, password),
                    _ => ("", ""),
                };
                match svc.accounts.get(name) {
                    Some((pw, id)) if pw == password => match numnick {
                        Some(n) => {
                            account_for = Some((n, name.to_string()));
                            "OK ".to_string()
                        }
                        None => format!("OK {name}:{id}:0"),
                    },
                    _ => format!("NO AUTHENTICATION FAILED as {name}"),
                }
            }
            None => {
                // `SASL <numnick> <mech>` for a registered user, `SASL <ip> <fp> <mech>` otherwise.
                let (numnick, mech) = match words[..] {
                    [_, n, mech] => (ClientNumeric::parse(n), mech),
                    [_, _, _, mech] => (None, mech),
                    _ => (None, ""),
                };
                if mech.eq_ignore_ascii_case("PLAIN") {
                    svc.open.insert(routing.to_string(), numnick);
                    "SASL +".to_string()
                } else {
                    "NO An error has occurred".to_string()
                }
            }
        };
        if let Some((n, name)) = account_for {
            self.account(from, n, &name, now);
        }
        self.raw(format!("{from} XR {our} {routing} :{reply}"));
    }

    // ---- generated traffic ----

    /// A server behind `uplink` (`None`: the hub), introduced with `S` and ended with its `EB` and its `EA`: what an
    /// ircu2 hub relays of a server linking behind it (`ms_end_of_burst` and `ms_end_of_burst_ack` pass the new
    /// server's `EB` and `EA` on, `m_endburst.c` 122, 161).
    pub fn add_server(
        &mut self,
        name: &str,
        numeric: u16,
        uplink: Option<ServerNumeric>,
        service: bool,
        now: u64,
    ) -> ServerNumeric {
        let numeric = ServerNumeric::new(numeric).expect("server numeric");
        let up = uplink.unwrap_or(self.numeric);
        let hops = self.mirror.servers.get(&up).map_or(1, |s| s.hops + 1);
        let m = Message::new(
            Source::Server(up),
            Body::Server(ServerIntro {
                name: name.to_string(),
                hops,
                start_ts: 0,
                link_ts: now,
                bursting: true,
                protocol: 10,
                numeric,
                capacity: base64::capacity_mask(base64::MAX_CLIENTS),
                flags: ServerFlags {
                    service,
                    ..ServerFlags::default()
                },
                description: format!("P10 server {name}"),
            }),
        );
        self.emit(&m, now);
        self.emit(
            &Message::new(Source::Server(numeric), Body::EndOfBurst),
            now,
        );
        self.emit(&Message::new(Source::Server(numeric), Body::EobAck), now);
        numeric
    }

    /// `SQ` of one of our servers (its subtree and users leave).
    pub fn squit(&mut self, server: ServerNumeric, reason: &str, now: u64) {
        let Some(s) = self.mirror.servers.get(&server) else {
            return;
        };
        let m = Message::new(
            Source::Server(self.numeric),
            Body::Squit {
                server: s.name.clone(),
                link_ts: s.link_ts,
                reason: reason.to_string(),
            },
        );
        self.emit(&m, now);
    }

    /// `SQ` of the mesh's server: the hub drops the link (the border drops the P10 side).
    pub fn squit_mesh(&mut self, reason: &str) {
        let m = Message::new(
            Source::Server(self.numeric),
            Body::Squit {
                server: self.mirror.our_name.clone(),
                link_ts: 0,
                reason: reason.to_string(),
            },
        );
        if self.registered() {
            self.queue(&m);
            self.close = Some(format!("SQUIT: {reason}"));
        }
    }

    /// A user on `server` (`None`: the hub). Returns its numeric.
    pub fn add_user(
        &mut self,
        server: Option<ServerNumeric>,
        u: &NewUser,
        now: u64,
    ) -> ClientNumeric {
        let server = server.unwrap_or(self.numeric);
        let next = self.next_client.entry(server).or_insert(0);
        let n = ClientNumeric::new(server, *next).expect("client numeric");
        *next += 1;
        let mut umodes = Umodes::from_letters(&u.umodes);
        if u.account.is_some() {
            umodes.set('r', true);
        }
        let m = Message::new(
            Source::Server(server),
            Body::Nick(NickIntro {
                nick: u.nick.clone(),
                hops: 1,
                ts: u.ts.unwrap_or(now),
                user: u.ident.clone(),
                host: u.host.clone(),
                umodes,
                account: u.account.as_ref().map(|a| AccountArg {
                    name: a.clone(),
                    id: None,
                    flags: None,
                }),
                fingerprint: None,
                ip: u.ip,
                numeric: n,
                realname: u.realname.clone(),
            }),
        );
        self.emit_with_collisions(&m, now);
        n
    }

    /// Our own `N`, `N` change, as the hub (`ms_nick`, `ircd/m_nick.c:446-497`) passes it on toward the border when
    /// it collides with a user the hub knows, ours or the mesh's: the user that loses is killed toward every server
    /// (`sendcmdto_serv_butone`), and the line goes on only if its user won. A new user that lost is killed only back
    /// toward the server that introduced it (`sendcmdto_one` to `cptr`), so the border sees neither its `N` nor that
    /// `KILL`; a nick change that lost is a `KILL` of its user toward every server. Equal timestamps kill both, and the
    /// line does not go on.
    ///
    /// Before every line was sent with a `KILL` of each loser after it: the border saw a tree user the hub
    /// never passed on, collided it with the tree's own winner by its own rules and lost the tree's user in the mesh
    /// (a test-model bug, not ircu2's behaviour).
    fn emit_with_collisions(&mut self, m: &Message, now: u64) {
        let line = to_wire(m).unwrap_or_default();
        let new = match (&m.body, m.source) {
            (Body::Nick(ni), _) => Some((ni.numeric, true)),
            (Body::NickChange { .. }, Some(Source::User(u))) => Some((u, false)),
            _ => None,
        };
        let fx = self.mirror.apply(m, now);
        let mut lost = false;
        let mut kills = Vec::new();
        for e in fx {
            if let Effect::Removed { numeric, reason } = e
                && !reason.contains("Ghost")
            {
                self.note(&line, format!("collision: {numeric} {reason}"));
                let intro = new.is_some_and(|(n, intro)| n == numeric && intro);
                lost |= new.is_some_and(|(n, _)| n == numeric);
                if !intro {
                    kills.push(Message::new(
                        Source::Server(self.numeric),
                        Body::Kill {
                            target: numeric,
                            path: self.name.clone(),
                            reason: Some(format!("({reason})")),
                        },
                    ));
                }
            }
        }
        if !self.registered() {
            return;
        }
        for k in &kills {
            self.queue(k);
        }
        if !lost {
            self.queue(m);
        }
    }

    pub fn nick_change(&mut self, who: ClientNumeric, nick: &str, now: u64) {
        let m = Message::new(
            Source::User(who),
            Body::NickChange {
                nick: nick.to_string(),
                ts: now,
            },
        );
        self.emit_with_collisions(&m, now);
    }

    pub fn quit(&mut self, who: ClientNumeric, reason: &str, now: u64) {
        let m = Message::new(
            Source::User(who),
            Body::Quit {
                reason: reason.to_string(),
            },
        );
        self.emit(&m, now);
    }

    /// `JOIN` as ircu2 sends it for a local user: `C` (op) for a channel the tree lacks, else `J` with its TS.
    pub fn join(&mut self, who: ClientNumeric, channel: &str, now: u64) {
        let m = match self.mirror.channel(channel) {
            None => Message::new(
                Source::User(who),
                Body::Create {
                    channels: vec![channel.to_string()],
                    ts: now,
                },
            ),
            Some(c) => Message::new(
                Source::User(who),
                Body::Join {
                    channels: vec![c.name.clone()],
                    ts: Some(c.ts),
                },
            ),
        };
        self.emit(&m, now);
    }

    /// `JOIN` of one of our users with ircu2's local `+i` check (`can_join`, `ircd/channel.c`): refused
    /// (`ERR_INVITEONLYCHAN`, `false`) on a `+i` channel without an invite, else joined as [`SimP10Peer::join`],
    /// using an invite up (`del_invite`, as `m_join` does, `ircd/m_join.c:294`).
    pub fn join_checked(&mut self, who: ClientNumeric, channel: &str, now: u64) -> bool {
        let key = casefold_rfc1459(channel);
        let invited = self.invites.contains(&(who, key.clone()));
        if self
            .mirror
            .channel(channel)
            .is_some_and(|c| c.modes.flags.contains(&'i'))
            && !invited
        {
            return false;
        }
        self.invites.remove(&(who, key));
        self.join(who, channel, now);
        true
    }

    /// `J 0` of one of our users: it leaves every channel (`m_join.c`, `join0`).
    pub fn part_all(&mut self, who: ClientNumeric, now: u64) {
        let m = Message::new(
            Source::User(who),
            Body::Join {
                channels: vec!["0".to_string()],
                ts: None,
            },
        );
        self.emit(&m, now);
    }

    /// `M <nick> <modes>` of one of our users, from the user (`send_umode_out`, `ircd/s_user.c`).
    pub fn user_mode(&mut self, who: ClientNumeric, modes: &str, now: u64) {
        let Some(nick) = self.mirror.users.get(&who).map(|u| u.nick.clone()) else {
            return;
        };
        let m = Message::new(
            Source::User(who),
            Body::UserMode {
                nick,
                modes: modes.to_string(),
            },
        );
        self.emit(&m, now);
    }

    /// `C` with an explicit timestamp.
    pub fn create(&mut self, who: ClientNumeric, channel: &str, ts: u64, now: u64) {
        let m = Message::new(
            Source::User(who),
            Body::Create {
                channels: vec![channel.to_string()],
                ts,
            },
        );
        self.emit(&m, now);
    }

    pub fn part(&mut self, who: ClientNumeric, channel: &str, now: u64) {
        let m = Message::new(
            Source::User(who),
            Body::Part {
                channels: vec![channel.to_string()],
                reason: Some("leaving".into()),
            },
        );
        self.emit(&m, now);
    }

    /// `KICK` from `by`. A user of ours must be an operator of the channel: its server refuses it otherwise
    /// (`m_kick`, `ERR_CHANOPRIVSNEEDED`, `ircd/m_kick.c`), and the hub would bounce rather than relay one that got
    /// past (`ms_kick`, 236-260), so nothing is sent.
    pub fn kick(
        &mut self,
        by: Source,
        channel: &str,
        target: ClientNumeric,
        reason: &str,
        now: u64,
    ) {
        if let Source::User(u) = by
            && !self.mirror.is_op(channel, u)
        {
            return;
        }
        let m = Message::new(
            by,
            Body::Kick {
                channel: channel.to_string(),
                target,
                reason: reason.to_string(),
            },
        );
        self.emit(&m, now);
    }

    /// A `SILENCE` of our user `who` (`[+|-][~]mask,…`) on its own server (`m_silence`, `forward_silences`,
    /// `ircd/m_silence.c` 113-279): every update applies to its whole list (with the limits of a local user), and
    /// only those that removed an entry, and exceptions added, are broadcast (`<who> U * <updates>`, 203-244); a
    /// positive silence stays on the user's server.
    pub fn silence(&mut self, who: ClientNumeric, updates: &str, now: u64) {
        let mut sent = Vec::new();
        for change in ircu3_p10::mirror::silence_changes(updates) {
            let list = self.own_silence.entry(who).or_default();
            let o = ircu3_core::silence::update(list, std::slice::from_ref(&change));
            if o.echo.is_empty() {
                continue;
            }
            *list = o.list;
            if !change.on {
                sent.push(format!("-{}", change.mask));
            } else if change.mask.starts_with('~') && o.full.is_empty() {
                sent.push(format!("+{}", change.mask));
            }
        }
        if sent.is_empty() {
            return;
        }
        let m = Message::new(
            Source::User(who),
            Body::Silence {
                target: "*".into(),
                masks: sent.join(","),
            },
        );
        self.emit(&m, now);
    }

    /// `M` with the channel's TS (the tree's view). A user of ours must be an operator of the channel, as for
    /// [`SimP10Peer::kick`] (`m_mode`, `ms_mode`, `ircd/m_mode.c` 232-242; a channel service is no exception).
    pub fn mode(&mut self, by: Source, channel: &str, changes: Vec<ChanModeChange>, now: u64) {
        if let Source::User(u) = by
            && !self.mirror.is_op(channel, u)
        {
            return;
        }
        let ts = self.mirror.channel(channel).map(|c| c.ts);
        let m = Message::new(
            by,
            Body::Mode {
                channel: channel.to_string(),
                changes,
                ts,
            },
        );
        self.emit(&m, now);
    }

    /// `OM` (services or an oper: forced).
    pub fn opmode(&mut self, by: Source, channel: &str, changes: Vec<ChanModeChange>, now: u64) {
        let m = Message::new(
            by,
            Body::Opmode {
                channel: channel.to_string(),
                changes,
            },
        );
        self.emit(&m, now);
    }

    /// `CM` (services or an oper).
    pub fn clearmode(&mut self, by: Source, channel: &str, letters: &str, now: u64) {
        let m = Message::new(
            by,
            Body::Clearmode {
                channel: channel.to_string(),
                letters: letters.to_string(),
            },
        );
        self.emit(&m, now);
    }

    pub fn topic(&mut self, by: Source, channel: &str, text: &str, now: u64) {
        let chan_ts = self.mirror.channel(channel).map(|c| c.ts);
        let setter = self.mirror.source_name(Some(by));
        let m = Message::new(
            by,
            Body::Topic {
                channel: channel.to_string(),
                chan_ts,
                topic_ts: Some(now),
                setter: Some(setter),
                text: text.to_string(),
            },
        );
        self.emit(&m, now);
    }

    /// `I` (invite) of the user holding `nick` to `channel`, with the channel's TS as GNUWorld sends it.
    pub fn invite(&mut self, by: ClientNumeric, nick: &str, channel: &str, now: u64) {
        let ts = self.mirror.channel(channel).map(|c| c.ts);
        self.invite_with_ts(by, nick, channel, ts, now);
    }

    /// `I` (invite) with the channel TS given (`None`: no TS parameter).
    pub fn invite_with_ts(
        &mut self,
        by: ClientNumeric,
        nick: &str,
        channel: &str,
        ts: Option<u64>,
        now: u64,
    ) {
        // A user of the tree inviting another: the target's server checks it and keeps the invite (`ms_invite`,
        // `ircd/m_invite.c` 268-300); the line also reaches the border.
        if let Some(target) = self.mirror.find_nick(nick)
            && !self.mirror.is_ours(target)
            && let Some(c) = self.mirror.channel(channel)
            && ts.is_none_or(|ts| ts <= c.ts)
            && (c.members.contains_key(&by)
                || self
                    .mirror
                    .users
                    .get(&by)
                    .is_some_and(|u| u.umodes.has('k')))
            && !c.members.contains_key(&target)
        {
            self.invites.insert((target, casefold_rfc1459(channel)));
        }
        let m = Message::new(
            Source::User(by),
            Body::Invite {
                nick: nick.to_string(),
                channel: channel.to_string(),
                ts,
            },
        );
        self.emit(&m, now);
    }

    /// `D` (kill) of any user, ours or the mesh's.
    pub fn kill(&mut self, by: Source, target: ClientNumeric, reason: &str, now: u64) {
        let path = self.mirror.source_name(Some(by));
        let m = Message::new(
            by,
            Body::Kill {
                target,
                path,
                reason: Some(format!("({reason})")),
            },
        );
        self.emit(&m, now);
    }

    /// `AC` from a (U:lined) server.
    pub fn account(&mut self, by: ServerNumeric, target: ClientNumeric, account: &str, now: u64) {
        let m = Message::new(
            Source::Server(by),
            Body::Account {
                target,
                account: account.to_string(),
                id: None,
                flags: None,
            },
        );
        self.emit(&m, now);
    }

    /// A global G-line from `by` (`active`: `+`/`-`), `expire_s` from now.
    #[allow(clippy::too_many_arguments)]
    pub fn gline(
        &mut self,
        by: Source,
        mask: &str,
        active: bool,
        expire_s: u64,
        lastmod: u64,
        reason: &str,
        now: u64,
    ) {
        let m = Message::new(
            by,
            Body::Gline(Gline {
                target: "*".into(),
                force: false,
                action: if active {
                    GlineAction::Activate
                } else {
                    GlineAction::Deactivate
                },
                mask: mask.to_string(),
                expire: Some(expire_s),
                lastmod: Some(lastmod),
                lifetime: Some(now + expire_s),
                reason: Some(reason.to_string()),
            }),
        );
        self.emit(&m, now);
    }

    /// A global jupe from `by`.
    pub fn jupe(&mut self, by: Source, server: &str, active: bool, expire_s: u64, now: u64) {
        let m = Message::new(
            by,
            Body::Jupe(Jupe {
                target: "*".into(),
                active,
                server: server.to_string(),
                expire: expire_s,
                lastmod: now,
                reason: "juped by the P10 side".into(),
            }),
        );
        self.emit(&m, now);
    }

    /// A `BURST` of one channel from `server` outside the net burst (GNUWorld's way of joining with op; also a TS
    /// war).
    #[allow(clippy::too_many_arguments)]
    pub fn burst_channel(
        &mut self,
        server: ServerNumeric,
        channel: &str,
        ts: u64,
        modes: BurstModes,
        members: Vec<BurstMember>,
        bans: Vec<String>,
        now: u64,
    ) {
        for m in pack_burst(server, channel, ts, &modes, &members, &bans) {
            self.emit(&m, now);
        }
    }

    /// `P` (or `O`) from one of our users to `target` (a numeric, a channel or `nick@server`).
    pub fn privmsg(&mut self, from: ClientNumeric, target: &str, text: &str, notice: bool) {
        let body = if notice {
            Body::Notice {
                target: target.to_string(),
                text: text.to_string(),
            }
        } else {
            Body::Privmsg {
                target: target.to_string(),
                text: text.to_string(),
            }
        };
        if self.registered() {
            self.queue(&Message::new(Source::User(from), body));
        }
    }

    /// `A` (away) of one of our users.
    pub fn away(&mut self, who: ClientNumeric, message: Option<&str>, now: u64) {
        let m = Message::new(
            Source::User(who),
            Body::Away {
                message: message.map(str::to_string),
            },
        );
        self.emit(&m, now);
    }

    /// `SL` from `server` (ircu2 `ms_sline`'s form: `<+|-> <lastmod> <expire> <types> :<pattern>`), never expiring,
    /// `lastmod` now.
    pub fn sline(
        &mut self,
        server: ServerNumeric,
        active: bool,
        types: &str,
        pattern: &str,
        now: u64,
    ) {
        if self.registered() {
            let action = if active { '+' } else { '-' };
            self.raw(format!("{server} SL {action} {now} 0 {types} :{pattern}"));
        }
    }

    /// A raw line to the border, as is (protocol errors on purpose).
    pub fn send_raw(&mut self, line: &str) {
        if self.phase != PeerPhase::Down {
            self.raw(line.to_string());
        }
    }

    /// A well-formed line of ours sent exactly as written (spacing, omitted optional parameters) and applied to the
    /// mirror as parsed, as a services server that formats its own lines would send it.
    pub fn send_line(&mut self, line: &str, now: u64) {
        let m = parse::parse_server(line.as_bytes())
            .unwrap_or_else(|e| panic!("SimP10Peer cannot parse {line:?}: {e:?}"));
        self.mirror.apply(&m, now);
        if self.registered() {
            self.raw(line.to_string());
        }
    }

    // ---- queries ----

    /// Our user holding `nick`.
    pub fn user(&self, nick: &str) -> Option<ClientNumeric> {
        self.mirror.find_nick(nick)
    }

    /// Every `P`/`O` the border sent: (source numeric, target, text).
    pub fn messages(&self) -> Vec<(String, String, String)> {
        self.received
            .iter()
            .filter_map(|l| {
                let m = parse::parse_server(l.as_bytes()).ok()?;
                match m.body {
                    Body::Privmsg { target, text } | Body::Notice { target, text } => {
                        Some((m.source?.to_string(), target, text))
                    }
                    _ => None,
                }
            })
            .collect()
    }
}

/// The reverse of the changes a refused `MODE` would have made to `c` (ircu2's `MODE_PARSE_BOUNCE`: only effective
/// changes, reversed against what the channel holds).
fn reverse_effective(c: &MChannel, changes: &[ChanModeChange]) -> Vec<ChanModeChange> {
    let mut out = Vec::new();
    for ch in changes {
        let rev = |mode: ChanMode, add: bool| ChanModeChange { add, mode };
        match &ch.mode {
            ChanMode::Flag(f) => {
                if ch.add != c.modes.flags.contains(f) {
                    out.push(rev(ChanMode::Flag(*f), !ch.add));
                }
            }
            ChanMode::Limit(_) => match c.modes.limit {
                Some(l) => out.push(rev(ChanMode::Limit(Some(l)), true)),
                None if ch.add => out.push(rev(ChanMode::Limit(None), false)),
                None => {}
            },
            ChanMode::Key(k) => match &c.modes.key {
                Some(old) => out.push(rev(ChanMode::Key(old.clone()), true)),
                None if ch.add => out.push(rev(ChanMode::Key(k.clone()), false)),
                None => {}
            },
            ChanMode::Ban(b) => {
                let has = c
                    .bans
                    .iter()
                    .any(|x| casefold_rfc1459(x) == casefold_rfc1459(b));
                if ch.add != has {
                    out.push(rev(ChanMode::Ban(b.clone()), !ch.add));
                }
            }
            ChanMode::Op(n, _) => {
                if let Some(m) = c.members.get(n)
                    && ch.add != m.op.is_some()
                {
                    out.push(rev(ChanMode::Op(*n, None), !ch.add));
                }
            }
            ChanMode::Voice(n) => {
                if let Some(m) = c.members.get(n)
                    && ch.add != m.voice
                {
                    out.push(rev(ChanMode::Voice(*n), !ch.add));
                }
            }
            ChanMode::Apass(_) | ChanMode::Upass(_) => {}
        }
    }
    out
}

fn burst_modes(c: &MChannel) -> BurstModes {
    BurstModes {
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

fn nick_msg(n: ClientNumeric, u: &MUser) -> Message {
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
            fingerprint: u.umodes.has('z').then(|| "_".to_string()),
            ip: u.ip,
            numeric: n,
            realname: u.realname.clone(),
        }),
    )
}

// ---- the P10 oracle ----
//
// What the oracle compares is everything an ircu2 server of the tree keeps that crosses P10 and that the mesh
// replicates: servers (numeric, name, uplink, hops, protocol, burst state, flags, description, link TS), users (nick,
// numnick, server, nick TS, ident, host, IP, realname, the user modes P10 carries, away text, account with its id and
// flags), channels (TS, name, members with op and voice, zombies, every simple mode, key, limit, bans, topic with its
// setter and time), G-lines and jupes. Left out, each because one side does not keep it or because ircu2's own
// servers do not agree on it:
// - invites: ircu2 keeps one only on the invited user's own server (`add_invite` for `MyConnect`, `ircd/m_invite.c`
//   296-301), relays it only towards that server, and no burst carries it (`send_channel_modes`, `ircd/channel.c`),
//   so the tree's servers hold different invite lists and a relinked side cannot learn the other's.
// - user modes `+O` and `+s`: local modes (`include/client.h` 186-187), never sent over P10 (`send_umode`,
//   `ircd/s_user.c` 1435-1437); the mesh keeps neither for a P10 user.
// - the hidden host: ircu2 derives it from `+x` and the account (`hide_hostmask`, `ircd/s_user.c`), both compared.
// - account flags without an id: `AC` carries the flags only after the id (`ircd/m_account.c` 124-186), and the
//   introduction only with one (`umode_str`, `ircd/s_user.c` 1352-1377), so they count only with an id.
// - a channel's `+A`/`+U` passwords and op levels: the mesh has neither (docs/ircu-differences.md); a member's op
//   is compared as op or not.
// - ban setters and times: ircu2 records its own receipt (`mode_parse_ban` sets `who` to the source and `when` to
//   `TStime()`, `ircd/channel.c`; a bursted ban's is `*`, `ircd/m_burst.c` 418), which differs between ircu2's own
//   servers; the masks are compared exactly.
// - the link TS of the mesh's own servers and of the peer itself: the time each end of the link introduced itself
//   or its servers, which ircu2 does not agree on either (`mr_server` takes the line's, `ircd/m_server.c` 651, then
//   `check_start_timestamp` may set it to the receiver's clock, 447-476; the sending server keeps its own start).
//   Servers behind the peer carry theirs as relayed (`ms_server`, 763) and are compared.
// - unknown server flag letters: ircu2 ignores them (`ms_server`, `ircd/m_server.c`).
// - the expiry of jupes and G-lines: `J` and `GL` carry it as an offset (`gl_expire - TStime()`, `ircd/gline.c` 433
//   and 976), which each server adds to its own clock when the line arrives (`ms_jupe`, `ircd/m_jupe.c` 150 and 169;
//   `abs_expire`, `ircd/m_gline.c` 115-116 and 299-300), so ircu2's servers differ by the propagation delay; the
//   activity, lastmod and reason are compared. A G-line's lifetime follows: an update raises it to at least the
//   new expiry (`gline_modify`, `ircd/gline.c` 841-852), so it too is the receiver's own.
// - SILENCE lists of the tree's users beyond what their servers broadcast: ircu2 broadcasts a user's removals and
//   exceptions only (`forward_silences`, `ircd/m_silence.c` 203-244) and sends a positive silence lazily, back toward
//   the server of a sender it silenced (`is_silenced`, `ircd/s_user.c` 1597-1636), so the mesh holds the broadcast
//   part (and what such replies added); the tree's view of a user of its own is that part too
//   ([`SimP10Peer::silence`]).
// - mesh users the projection leaves out (a nick longer than `NICKLEN`, P11.md §15.3), and a channel only they are
//   on: the border cannot show them.

/// A server as both sides must see it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VServer {
    /// Its P10 numeric (`YY`).
    pub numeric: String,
    /// The lowercased name of its uplink (the mesh's own server for the hub and the mesh's servers).
    pub uplink: String,
    pub hops: u32,
    pub protocol: u32,
    pub bursting: bool,
    /// `h`, `s`, `6`, `t` as set.
    pub flags: String,
    pub description: String,
    /// `None` for the mesh's own servers (not replicated, see above).
    pub link_ts: Option<u64>,
}

/// A user as both sides must see it.
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord)]
pub struct VUser {
    pub nick: String,
    /// Its numnick (`YYXXX`): the same on every node and in the tree (p10-border.md "Numnicks").
    pub numeric: String,
    /// The lowercased name of its server.
    pub server: String,
    /// The P10 tree introduced it (else the mesh did).
    pub p10: bool,
    pub ts: u64,
    pub ident: String,
    pub host: String,
    pub ip: String,
    pub realname: String,
    /// The user modes P10 carries, in `userModeList` order.
    pub umodes: String,
    pub away: Option<String>,
    /// Name, id and flags (0: none).
    pub account: Option<(String, u64, u64)>,
    /// The SILENCE list (`~` for an exception), sorted: for a mesh user the mesh's list, which the border sends in
    /// full; for a user of the tree what its server broadcast (see above).
    pub silence: Vec<String>,
}

/// A channel as both sides must see it; members by casefolded nick with (op, voice). `zombies`: kicked members the
/// tree still holds because their server never acknowledged the kick (the mesh has none).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VChannel {
    pub name: String,
    pub ts: u64,
    pub flags: BTreeSet<char>,
    pub limit: Option<u32>,
    pub key: Option<String>,
    pub members: BTreeMap<String, (bool, bool)>,
    pub zombies: BTreeSet<String>,
    pub bans: BTreeSet<String>,
    /// Text, setter's nick (or server name) and time.
    pub topic: Option<(String, String, u64)>,
}

/// A G-line: active, lastmod, reason (the expiry and lifetime are each receiver's own, see above).
pub type VGline = (bool, u64, String);
/// A jupe: active, lastmod, reason (the expiry is each receiver's own, see above).
pub type VJupe = (bool, u64, String);

/// The P10-visible network: what the peer's tree believes, or one mesh node's state as the tree should see it.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct P10View {
    /// P10 servers by lowercased name, the mesh's own servers behind ours included (one per member shown, and the
    /// Hydra server).
    pub servers: BTreeMap<String, VServer>,
    /// Users by casefolded nick.
    pub users: BTreeMap<String, VUser>,
    pub channels: BTreeMap<String, VChannel>,
    /// G-lines by casefolded mask.
    pub glines: BTreeMap<String, VGline>,
    /// Jupes by lowercased server name.
    pub jupes: BTreeMap<String, VJupe>,
}

fn flag_letters(hub: bool, service: bool, ipv6: bool, tls: bool) -> String {
    [(hub, 'h'), (service, 's'), (ipv6, '6'), (tls, 't')]
        .into_iter()
        .filter(|(on, _)| *on)
        .map(|(_, c)| c)
        .collect()
}

fn vserver(
    n: ServerNumeric,
    s: &ircu3_p10::mirror::MServer,
    uplink: String,
    no_ts: bool,
) -> VServer {
    VServer {
        numeric: n.to_string(),
        uplink: uplink.to_ascii_lowercase(),
        hops: s.hops,
        protocol: s.protocol,
        bursting: s.bursting,
        flags: flag_letters(s.flags.hub, s.flags.service, s.flags.ipv6, s.flags.tls),
        description: s.description.clone(),
        link_ts: (!no_ts).then_some(s.link_ts),
    }
}

/// `u` as the oracle compares it; `server` its server's name.
fn vuser(n: ClientNumeric, u: &MUser, server: &str, p10: bool) -> VUser {
    let umodes: String = u
        .umodes
        .letters()
        .chars()
        .filter(|c| !matches!(c, 'O' | 's'))
        .collect();
    VUser {
        nick: u.nick.clone(),
        numeric: n.to_string(),
        server: server.to_ascii_lowercase(),
        p10,
        ts: u.ts,
        ident: u.user.clone(),
        host: u.host.clone(),
        ip: ip_text(u.ip),
        realname: u.realname.clone(),
        umodes,
        away: u.away.clone(),
        account: u.account.as_ref().map(|a| {
            let id = a.id.unwrap_or(0);
            (
                a.name.clone(),
                id,
                if id == 0 { 0 } else { a.flags.unwrap_or(0) },
            )
        }),
        silence: {
            let mut l = u.silence.clone();
            l.sort();
            l
        },
    }
}

impl P10View {
    /// What the peer's tree believes.
    pub fn of_peer(peer: &SimP10Peer) -> P10View {
        let m = &peer.mirror;
        let mut v = P10View::default();
        for (n, s) in &m.servers {
            let up = s
                .uplink
                .and_then(|u| m.servers.get(&u))
                .map_or_else(|| m.our_name.clone(), |u| u.name.clone());
            let direct = s.uplink.is_none();
            v.servers
                .insert(s.name.to_ascii_lowercase(), vserver(*n, s, up, direct));
        }
        for (n, s) in &m.ours {
            let up = s
                .uplink
                .and_then(|u| m.ours.get(&u))
                .map_or_else(|| m.our_name.clone(), |u| u.name.clone());
            v.servers
                .insert(s.name.to_ascii_lowercase(), vserver(*n, s, up, true));
        }
        let server_name = |n: ClientNumeric| {
            m.servers
                .get(&n.server)
                .or_else(|| m.ours.get(&n.server))
                .map_or_else(|| format!("?{}", n.server), |s| s.name.clone())
        };
        let mut nick_of = BTreeMap::new();
        for (n, u) in &m.users {
            nick_of.insert(*n, casefold_rfc1459(&u.nick));
            v.users.insert(
                casefold_rfc1459(&u.nick),
                vuser(*n, u, &server_name(*n), !m.is_ours(*n)),
            );
        }
        for (k, c) in &m.channels {
            v.channels.insert(k.clone(), vchannel(c, &nick_of));
        }
        for (k, g) in &m.glines {
            v.glines.insert(k.clone(), vgline(g));
        }
        for (k, j) in &m.jupes {
            v.jupes.insert(k.clone(), vjupe(j));
        }
        v
    }

    /// One mesh node's state as the P10 tree should see it: the mesh's servers and users as the border projects them
    /// (`ircu3_p10::project`), the P10 domain's servers and users from the replicated state, global channels, G-lines
    /// and jupes. `now_ms` decides which G-lines are alive.
    pub fn of_state(state: &State, now_ms: u64) -> Option<P10View> {
        let cfg = state.network.as_ref()?.p10.as_deref()?;
        let t = project(state, &state.p10, &ProjectOpts::default(), now_ms);
        let mut v = P10View::default();
        for (n, s) in &t.servers {
            v.servers.insert(
                s.name.to_ascii_lowercase(),
                vserver(*n, s, cfg.name.clone(), true),
            );
        }
        for (n, s) in &state.p10.servers {
            let up = state
                .p10
                .servers
                .get(&s.uplink)
                .map_or_else(|| cfg.name.clone(), |u| u.name.clone());
            let numeric =
                ServerNumeric::from_core(*n).map_or_else(|| format!("?{}", n.0), |n| n.to_string());
            v.servers.insert(
                s.name.to_ascii_lowercase(),
                VServer {
                    numeric,
                    uplink: up.to_ascii_lowercase(),
                    hops: u32::from(s.hops),
                    protocol: u32::from(s.protocol),
                    bursting: s.bursting,
                    flags: flag_letters(s.flags.hub, s.flags.service, s.flags.ipv6, s.flags.tls),
                    description: s.description.clone(),
                    link_ts: (s.uplink != cfg.numeric).then_some(s.link_ts),
                },
            );
        }
        let mut nick_of = BTreeMap::new();
        for (sid, n) in &t.sessions {
            let Some(u) = state.users.get(sid) else {
                continue;
            };
            nick_of.insert(*n, casefold_rfc1459(&u.nick));
            let vu = match t.users.get(n) {
                Some(mu) => {
                    let server = t.servers.get(&n.server).map_or("?", |s| s.name.as_str());
                    vuser(*n, mu, server, false)
                }
                None => {
                    // A P10 user: the replicated record, read as the border would show it, not truncated.
                    let mut mu = ircu3_p10::project::project_user(state, u);
                    mu.user.clone_from(&u.ident);
                    mu.host.clone_from(&u.host);
                    mu.realname.clone_from(&u.realname);
                    let server = state
                        .p10
                        .user(*sid)
                        .and_then(|f| state.p10.servers.get(&f.server))
                        .map_or("?", |s| s.name.as_str());
                    vuser(*n, &mu, server, true)
                }
            };
            v.users.insert(casefold_rfc1459(&u.nick), vu);
        }
        for (k, c) in &t.channels {
            v.channels.insert(k.clone(), vchannel(c, &nick_of));
        }
        for (k, g) in &t.glines {
            v.glines.insert(k.clone(), vgline(g));
        }
        for (k, j) in &t.jupes {
            v.jupes.insert(k.clone(), vjupe(j));
        }
        Some(v)
    }

    /// Human-readable differences (`self` is "left", `other` "right"); empty when equal.
    pub fn differences(&self, other: &P10View, left: &str, right: &str) -> Vec<String> {
        let mut out = Vec::new();
        diff_maps(
            &self.servers,
            &other.servers,
            "server",
            left,
            right,
            &mut out,
        );
        diff_maps(&self.users, &other.users, "user", left, right, &mut out);
        diff_maps(
            &self.channels,
            &other.channels,
            "channel",
            left,
            right,
            &mut out,
        );
        diff_maps(&self.glines, &other.glines, "gline", left, right, &mut out);
        diff_maps(&self.jupes, &other.jupes, "jupe", left, right, &mut out);
        out
    }
}

fn vgline(g: &ircu3_p10::mirror::MGline) -> VGline {
    (g.active, g.lastmod, g.reason.clone())
}

fn vjupe(j: &ircu3_p10::mirror::MJupe) -> VJupe {
    (j.active, j.lastmod, j.reason.clone())
}

fn vchannel(c: &MChannel, nick_of: &BTreeMap<ClientNumeric, String>) -> VChannel {
    VChannel {
        name: c.name.clone(),
        ts: c.ts,
        flags: c.modes.flags.clone(),
        limit: c.modes.limit,
        key: c.modes.key.clone(),
        members: c
            .members
            .iter()
            .map(|(n, m)| {
                (
                    nick_of.get(n).cloned().unwrap_or_else(|| format!("?{n}")),
                    (m.op.is_some(), m.voice),
                )
            })
            .collect(),
        zombies: c
            .zombies
            .iter()
            .map(|n| nick_of.get(n).cloned().unwrap_or_else(|| format!("?{n}")))
            .collect(),
        bans: c.bans.iter().cloned().collect(),
        topic: c
            .topic
            .as_ref()
            .map(|t| (t.text.clone(), t.setter.clone(), t.ts)),
    }
}

fn diff_maps<K: Ord + std::fmt::Debug, V: PartialEq + std::fmt::Debug>(
    a: &BTreeMap<K, V>,
    b: &BTreeMap<K, V>,
    what: &str,
    left: &str,
    right: &str,
    out: &mut Vec<String>,
) {
    for (k, va) in a {
        match b.get(k) {
            None => out.push(format!("{what} {k:?} only on {left}: {va:?}")),
            Some(vb) if vb != va => {
                out.push(format!(
                    "{what} {k:?} differs: {left} {va:?} / {right} {vb:?}"
                ));
            }
            _ => {}
        }
    }
    for (k, vb) in b {
        if !a.contains_key(k) {
            out.push(format!("{what} {k:?} only on {right}: {vb:?}"));
        }
    }
}

/// The P10 oracle on a quiet world: every live node's projection is the same, and the peer's tree believes exactly
/// that; the peer saw no protocol violation and has none of the border's servers bursting or awaiting the ack of its
/// burst ([`SimP10Peer::unsettled`]). `now_ms` is the world's wall time. Empty = pass.
pub fn p10_failures(world: &crate::World, peer: &SimP10Peer, now_ms: u64) -> Vec<String> {
    let mut out = Vec::new();
    for v in &peer.violations {
        out.push(format!("peer: protocol violation {:?}: {}", v.line, v.what));
    }
    for (n, f) in peer.unsettled() {
        out.push(format!(
            "peer: server {n} still {}",
            if f.burst {
                "bursting"
            } else {
                "awaiting the ack of its burst"
            }
        ));
    }
    let mut first: Option<(String, P10View)> = None;
    for name in world.node_names() {
        let Some(node) = world.node(&name) else {
            continue;
        };
        let Some(view) = P10View::of_state(node.state(), now_ms) else {
            out.push(format!("{name}: no P10 table in the applied config"));
            continue;
        };
        match &first {
            None => first = Some((name, view)),
            Some((n0, v0)) => {
                for d in v0.differences(&view, n0, &name) {
                    out.push(format!("mesh projections differ: {d}"));
                }
            }
        }
    }
    if let Some((n0, v0)) = &first {
        let pv = P10View::of_peer(peer);
        for d in v0.differences(&pv, n0, "peer") {
            out.push(format!("P10 oracle: {d}"));
        }
    }
    out
}
