//! The P10 border's core types and IRCu's strict TS rules (p10-border.md).
//!
//! The mesh appears to a P10 network as one P10 server whose name and numeric come from the signed config
//! ([`P10Config`], `NetConfig::p10`), through a single configured member of role `gateway` (`P10Config::gateway`: no
//! claim, no standby takeover; an administrator moves the link to another gateway member by signing a new config). What the P10 side holds (its servers, and
//! which mesh users are its users) is replicated state ([`P10State`], `State::p10`); the border turns P10 lines into
//! [`P10Op`]s carried by `Payload::P10Ops` and applied by `apply_p10`.
//!
//! **Identities.** A P10 server is known by its numeric ([`ServerNumeric`], two base64 characters, 0..=4095; P11.md
//! §2.2), a P10 user by its server and client numeric ([`ClientNumeric`], three base64 characters, 0..=262143; §2.3).
//! Both are opaque numbers here: the base64 forms, parsing and rendering live in the sans-IO `ircu3-p10` crate. A
//! foreign user is an ordinary `state::User` owned by the border's origin, under a `SessionId` the border derives;
//! [`P10State::users`] records its numerics, which is what makes it foreign.
//!
//! **Strict TS rules** ([`strict`]) are ircu2's, ported as pure functions with the ircu2 line they follow (sources
//! cited from ircu2 `main`, `ircd/*.c`). They apply only to P10 ops (p10-border.md §4.1); the mesh keeps its own rules
//! for mesh events, including its nick-collision rule.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::event::{ModeChange, SilenceChange, UserModeChange};
use crate::hlc::Stamp;
use crate::ids::{Incarnation, OriginId, ServerId, SessionId};
use crate::state::{AccountMeta, ChannelModes, UserModes};

/// Highest P10 server numeric: two base64 characters (P11.md §2.2, `AA`..`]]`).
pub const MAX_SERVER_NUMERIC: u16 = 4095;
/// Highest P10 client numeric: three base64 characters (P11.md §2.3).
pub const MAX_CLIENT_NUMERIC: u32 = 262_143;
/// IRCu's `HOSTLEN` (`include/ircd_defs.h`): the longest P10 server name.
pub const MAX_SERVER_NAME: usize = 63;
/// IRCu's `REALLEN` (`include/ircd_defs.h`): the longest server description.
pub const MAX_SERVER_DESCRIPTION: usize = 50;
/// Most uworld names and server masks the P10 config may list.
pub const MAX_P10_NAMES: usize = 32;
/// The virtual server of Hydra sessions has the numeric `P10Config::numeric + HYDRA_SERVER_OFFSET`: the last of the
/// 1024 numerics from the gateway's on, so members numbered 1 to 1022 sit between the gateway and it. A member whose
/// id would give the same numeric is refused (`NetConfig::check`).
pub const HYDRA_SERVER_OFFSET: u16 = 1023;
/// The virtual Hydra server's name is this prefix and the gateway's P10 name.
pub const HYDRA_SERVER_PREFIX: &str = "hydra.";

/// A P10 server numeric (0..=[`MAX_SERVER_NUMERIC`]), opaque here: the base64 form is the `ircu3-p10` crate's.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ServerNumeric(pub u16);

/// A P10 client numeric on its server (0..=[`MAX_CLIENT_NUMERIC`]), the `XXX` of `YYXXX`; opaque here.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ClientNumeric(pub u32);

/// The P10 border of the signed network config (`NetConfig::p10`), hosted by a gateway member. Off (`None`) by
/// default: no border, as every extra beyond the mesh is opt-in.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P10Config {
    /// The mesh's P10 server name, e.g. `mesh.undernet.org`. Not a member's name.
    pub name: String,
    /// The mesh's P10 server numeric (0..=[`MAX_SERVER_NUMERIC`]).
    pub numeric: ServerNumeric,
    /// The description of our `SERVER` line.
    pub description: String,
    /// The member that hosts the P10 link: a member of role `gateway`, and the only one whose events carry P10 ops.
    /// Moving the link to another gateway member is a new config.
    pub gateway: String,
    /// The operator class P10 operators act with on the mesh; IRCu's global operator defaults (`oper`)
    /// unless set. Must be a class of the config.
    #[serde(default = "default_oper_class")]
    pub oper_class: String,
    /// P10 servers trusted as IRCu's `UWorld` (U:lines): their `ACCOUNT` applies (`m_account.c` 127-129), and their
    /// KILLs reach mesh users. Server names, compared case-insensitively.
    #[serde(default)]
    pub uworld: Vec<String>,
    /// Masks (`*`/`?`) of the P10 server names the border accepts; empty: any name.
    #[serde(default)]
    pub servers: Vec<String>,
    /// The P10 servers the gateway may be directly linked to (one at a time): 1 to [`MAX_P10_NAMES`] server names,
    /// compared case-insensitively. A directly connected peer of another name is refused at its `SERVER` line.
    #[serde(default)]
    pub uplinks: Vec<String>,
    /// ircu2's `FEATURE NETWORK_FEATURES` for the border's output: the P10 extensions older ircu2 releases cannot parse
    /// (the `+z` certificate fingerprint argument of `NICK`, an `ACCOUNT` update for a user already logged in). Off by
    /// default, unlike ircu2's, so a border links to any P10 release; inbound the extensions are always accepted. In
    /// the signed config so that every gateway the link is handed to behaves the same.
    #[serde(default)]
    pub network_features: bool,
    /// ircu2's `FEATURE NETWORK_TIME`: `@time=` on the P10 link; only with `network_features` (`check` refuses it
    /// alone). Off by default.
    #[serde(default)]
    pub network_time: bool,
}

fn default_oper_class() -> String {
    "oper".to_owned()
}

impl P10Config {
    /// What `NetConfig::check` asks of the P10 table (the member and class checks are `NetConfig`'s).
    pub fn check(&self) -> Result<(), &'static str> {
        if !server_name_ok(&self.name) {
            return Err("p10 name is not a server name");
        }
        if self.numeric.0 > MAX_SERVER_NUMERIC {
            return Err("p10 numeric above 4095");
        }
        if self.description.len() > MAX_SERVER_DESCRIPTION
            || self.description.chars().any(char::is_control)
        {
            return Err("p10 description too long or not text");
        }
        if self.uworld.len() > MAX_P10_NAMES || self.servers.len() > MAX_P10_NAMES {
            return Err("too many p10 uworld names or server masks");
        }
        if !self.uworld.iter().all(|n| server_name_ok(n)) {
            return Err("p10 uworld entry is not a server name");
        }
        if !self.servers.iter().all(|m| server_mask_ok(m)) {
            return Err("p10 server mask is not a mask");
        }
        if self.uplinks.is_empty() {
            return Err("p10 uplinks is empty");
        }
        if self.uplinks.len() > MAX_P10_NAMES {
            return Err("too many p10 uplinks");
        }
        if !self.uplinks.iter().all(|n| server_name_ok(n)) {
            return Err("p10 uplink is not a server name");
        }
        if self
            .uplinks
            .iter()
            .any(|n| n.eq_ignore_ascii_case(&self.name))
        {
            return Err("p10 uplink is the p10 name");
        }
        if !self.uplinks.iter().all(|n| self.server_allowed(n)) {
            return Err("p10 uplink matches no p10 server mask");
        }
        if self.network_time && !self.network_features {
            return Err("p10 network_time without network_features");
        }
        if self.hydra_numeric().is_none() {
            return Err(
                "p10 numeric leaves no room for the Hydra server (numeric + 1023 above 4095)",
            );
        }
        let hydra = self.hydra_name();
        if !server_name_ok(&hydra) {
            return Err("p10 name too long for the Hydra server's name (hydra.<name>)");
        }
        if self.is_uplink(&hydra) {
            return Err("p10 uplink is the Hydra server's name");
        }
        Ok(())
    }

    /// The P10 numeric of member `id`'s server: the gateway's numeric plus the member id, `None` past
    /// [`MAX_SERVER_NUMERIC`].
    pub fn member_numeric(&self, id: ServerId) -> Option<ServerNumeric> {
        let n = u32::from(self.numeric.0).checked_add(id.0)?;
        u16::try_from(n)
            .ok()
            .filter(|n| *n <= MAX_SERVER_NUMERIC)
            .map(ServerNumeric)
    }

    /// The numeric of the virtual server of Hydra sessions: the gateway's numeric plus [`HYDRA_SERVER_OFFSET`],
    /// `None` past [`MAX_SERVER_NUMERIC`].
    pub fn hydra_numeric(&self) -> Option<ServerNumeric> {
        self.member_numeric(ServerId(u32::from(HYDRA_SERVER_OFFSET)))
    }

    /// The name of the virtual server of Hydra sessions: `hydra.<name>`.
    pub fn hydra_name(&self) -> String {
        format!("{HYDRA_SERVER_PREFIX}{}", self.name)
    }

    /// `name` is one of the [`P10Config::uworld`] servers.
    pub fn is_uworld(&self, name: &str) -> bool {
        self.uworld.iter().any(|u| u.eq_ignore_ascii_case(name))
    }

    /// `name` is one of the [`P10Config::uplinks`]: a P10 server the gateway may be directly linked to.
    pub fn is_uplink(&self, name: &str) -> bool {
        self.uplinks.iter().any(|u| u.eq_ignore_ascii_case(name))
    }

    /// A P10 server called `name` may link: [`P10Config::servers`] is empty or one of its masks matches.
    pub fn server_allowed(&self, name: &str) -> bool {
        self.servers.is_empty()
            || self
                .servers
                .iter()
                .any(|m| crate::rules::mask_matches_casefold(m, name))
    }
}

/// A P10 server name: 1 to [`MAX_SERVER_NAME`] bytes of ASCII letters, digits, `-`, `_` and `.`, with a dot (ircu2
/// `m_server.c` refuses a name without one, `check_loop_and_lh` and `ms_server` "Bogus server name").
pub fn server_name_ok(name: &str) -> bool {
    (1..=MAX_SERVER_NAME).contains(&name.len())
        && name.contains('.')
        && name
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.'))
}

/// A P10 user's nick as the mesh takes it: at most [`rules::MAX_NICKLEN`](crate::rules::MAX_NICKLEN) bytes, a letter
/// or one of ``[]\\`^{}|_`` first, then those, digits and `-` (ircu2 `do_nick_name`, `s_user.c`).
pub fn nick_ok(nick: &str) -> bool {
    let special = |c: char| "[]\\`^{}|_".contains(c);
    let mut chars = nick.chars();
    nick.len() <= usize::from(crate::rules::MAX_NICKLEN)
        && chars
            .next()
            .is_some_and(|c| c.is_ascii_alphabetic() || special(c))
        && chars.all(|c| c.is_ascii_alphanumeric() || special(c) || c == '-')
}

/// IRCu's `USERLEN` (`include/ircd_defs.h`): the longest user name (ident).
pub const MAX_IDENT: usize = 10;
/// IRCu's `HOSTLEN` (`include/ircd_defs.h`): the longest host name.
pub const MAX_HOST: usize = 63;

/// One word usable in `nick!ident@host` on a client line: printable ASCII without blank, `!` or `@` (so no NUL,
/// CR, LF or other control character).
fn user_word_ok(word: &str, max: usize) -> bool {
    (1..=max).contains(&word.len())
        && word
            .bytes()
            .all(|b| b.is_ascii_graphic() && !matches!(b, b'!' | b'@'))
}

/// A P10 user's ident: 1 to [`MAX_IDENT`] bytes of [`user_word_ok`] (an unchecked ident
/// could break or inject client lines).
pub fn ident_ok(ident: &str) -> bool {
    user_word_ok(ident, MAX_IDENT)
}

/// A P10 user's host: 1 to [`MAX_HOST`] bytes of [`user_word_ok`].
pub fn host_ok(host: &str) -> bool {
    user_word_ok(host, MAX_HOST)
}

fn server_mask_ok(mask: &str) -> bool {
    (1..=MAX_SERVER_NAME).contains(&mask.len())
        && mask
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_' | b'.' | b'*' | b'?'))
}

/// IRCu's server flags of a `SERVER` line (P11.md §4.6) the mesh keeps: `h` hub, `s` service, `6` IPv6-capable,
/// `z` the link is TLS.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerFlags {
    pub hub: bool,
    pub service: bool,
    pub ipv6: bool,
    pub tls: bool,
}

/// A server of the P10 network, as its `SERVER` line introduced it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignServer {
    pub name: String,
    /// Its uplink: our own numeric for the border's direct peer, else another foreign server.
    pub uplink: ServerNumeric,
    pub hops: u16,
    /// Start and link timestamps (seconds) of its `SERVER` line.
    pub start_ts: u64,
    pub link_ts: u64,
    /// `J10` (bursting) or `P10` as announced: the protocol number.
    pub protocol: u16,
    /// Not yet past its `END_OF_BURST` (ircu2 `IsBurst`).
    pub bursting: bool,
    pub flags: ServerFlags,
    pub description: String,
}

/// A mesh user that is a P10 user: its server and client numeric (the user record is `State::users`').
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ForeignUser {
    pub server: ServerNumeric,
    pub numeric: ClientNumeric,
}

/// The replicated P10 side (`State::p10`). Empty unless a border is configured and linked. Encoded without
/// `numerics`, which is rebuilt from `users` when read.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
#[serde(from = "P10StateFields")]
pub struct P10State {
    /// The border origin (server and incarnation) whose ops built this state. Set by the first op that introduces a
    /// server; cleared with the whole P10 side. Ops of another origin change nothing, except a newer incarnation of
    /// the configured border, which first drops what its old incarnation introduced (the link is new).
    pub owner: Option<OriginId>,
    /// The P10 servers by numeric.
    pub servers: BTreeMap<ServerNumeric, ForeignServer>,
    /// The P10 users: which mesh users are foreign, with their numerics.
    pub users: BTreeMap<SessionId, ForeignUser>,
    /// `(server, client numeric)` -> session: the reverse of `users` (derived, not encoded).
    #[serde(skip_serializing)]
    pub numerics: BTreeMap<(ServerNumeric, ClientNumeric), SessionId>,
    /// The handoff fence: every gateway a signed config moved the P10 link away from that is not yet known to have
    /// closed its link, by server, with its incarnation as this state knew it then and the stamp of the event that
    /// moved it (a `NetworkConfig`, or a `Merge` that joined a side still naming it). While any is set, the current
    /// gateway links only once each of them is known to have applied its event, and so to have closed its link
    /// (`Node::p10_may_link`). Each entry has its own rules: a `ServerRestarted` covering its incarnation moves it on
    /// to the newer ones; a config that names its server the gateway again removes it; the configured gateway's
    /// `P10HandoffDone` naming it exactly removes it (`apply_p10::handoff_done`). A `Partition` removes none, even one
    /// cutting its server off from every other hub (the link gate judges that case). Kept when the P10 side is
    /// dropped.
    #[serde(default)]
    pub previous_gateways: BTreeMap<ServerId, (Incarnation, Stamp)>,
}

/// What [`P10State`] encodes.
#[derive(Deserialize)]
struct P10StateFields {
    owner: Option<OriginId>,
    servers: BTreeMap<ServerNumeric, ForeignServer>,
    users: BTreeMap<SessionId, ForeignUser>,
    #[serde(default)]
    previous_gateways: BTreeMap<ServerId, (Incarnation, Stamp)>,
}

impl From<P10StateFields> for P10State {
    fn from(f: P10StateFields) -> P10State {
        let mut p = P10State {
            owner: f.owner,
            servers: f.servers,
            previous_gateways: f.previous_gateways,
            ..P10State::default()
        };
        for (session, foreign) in f.users {
            p.insert_user(session, foreign);
        }
        p
    }
}

impl P10State {
    /// Nothing is linked (the handoff fence, [`P10State::previous_gateways`], is not part of the linked side).
    pub fn is_empty(&self) -> bool {
        self.owner.is_none()
            && self.servers.is_empty()
            && self.users.is_empty()
            && self.numerics.is_empty()
    }

    /// The fenced previous gateways ([`P10State::previous_gateways`]): each origin with the stamp of the event that
    /// moved the link away from it.
    pub fn fenced(&self) -> impl Iterator<Item = (OriginId, Stamp)> + '_ {
        self.previous_gateways
            .iter()
            .map(|(&server, &(incarnation, stamp))| {
                (
                    OriginId {
                        server,
                        incarnation,
                    },
                    stamp,
                )
            })
    }

    /// The foreign record of `session`, if it is a P10 user.
    pub fn user(&self, session: SessionId) -> Option<&ForeignUser> {
        self.users.get(&session)
    }

    /// The session of the P10 user `server`/`numeric`.
    pub fn session(&self, server: ServerNumeric, numeric: ClientNumeric) -> Option<SessionId> {
        self.numerics.get(&(server, numeric)).copied()
    }

    /// Records `session` as the P10 user `foreign`.
    pub(crate) fn insert_user(&mut self, session: SessionId, foreign: ForeignUser) {
        self.numerics
            .insert((foreign.server, foreign.numeric), session);
        self.users.insert(session, foreign);
    }

    /// Forgets the P10 user `session` (the user record is removed by the caller).
    pub(crate) fn remove_user(&mut self, session: SessionId) {
        if let Some(f) = self.users.remove(&session)
            && self.numerics.get(&(f.server, f.numeric)) == Some(&session)
        {
            self.numerics.remove(&(f.server, f.numeric));
        }
    }

    /// `numeric` and every server behind it (whose uplink chain reaches it).
    pub fn subtree(&self, numeric: ServerNumeric) -> Vec<ServerNumeric> {
        let mut out = vec![numeric];
        let mut i = 0;
        while let Some(&n) = out.get(i) {
            let below: Vec<ServerNumeric> = self
                .servers
                .iter()
                .filter(|(c, s)| s.uplink == n && **c != n && !out.contains(c))
                .map(|(c, _)| *c)
                .collect();
            out.extend(below);
            i += 1;
        }
        out.retain(|n| self.servers.contains_key(n));
        out
    }
}

/// The source of a P10 op: a P10 server or a P10 user.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum P10Source {
    Server(ServerNumeric),
    User(SessionId),
}

/// One member of a `BURST` (P11.md §8.1): its session and channel status.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct BurstMember {
    pub session: SessionId,
    pub op: bool,
    pub voice: bool,
}

/// One P10 line as the mesh applies it (carried in order by `Payload::P10Ops`). Variant order is
/// append-only. Sessions are the border's derived `SessionId`s for P10 users (and the mesh's own for targets); TS
/// values are P10 seconds. What each does is `apply_p10`'s; the module docs there cite ircu2 per op.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum P10Op {
    /// `SERVER`/`S` (P11.md §4.3, §4.7): a P10 server joins behind `uplink`.
    Server {
        numeric: ServerNumeric,
        name: String,
        uplink: ServerNumeric,
        hops: u16,
        start_ts: u64,
        link_ts: u64,
        protocol: u16,
        bursting: bool,
        flags: ServerFlags,
        description: String,
    },
    /// `SQUIT`/`SQ` (§6.1): the server and everything behind it go, with their users. Our own numeric: the whole P10
    /// side (the border's link closed).
    Squit {
        numeric: ServerNumeric,
        reason: String,
    },
    /// `END_OF_BURST`/`EB` (§5.1).
    EndOfBurst { numeric: ServerNumeric },
    /// `NICK`/`N` introduction (§7.1).
    Nick {
        session: SessionId,
        server: ServerNumeric,
        numeric: ClientNumeric,
        nick: String,
        /// The nick's TS (seconds).
        ts: u64,
        ident: String,
        host: String,
        /// The IP as text (`ipmask::ntoa` form), decoded from base64 by the border; empty when unknown.
        ip: String,
        realname: String,
        /// `+i`.
        invisible: bool,
        /// `+o`: a P10 operator, acting with the configured class.
        oper: bool,
        umodes: UserModes,
        /// `+r <account>[:<id>[:<flags>]]`.
        account: Option<String>,
        account_meta: AccountMeta,
    },
    /// `NICK`/`N` change (§7.2).
    NickChange {
        session: SessionId,
        nick: String,
        ts: u64,
    },
    /// `QUIT`/`Q` (§7.6).
    Quit { session: SessionId, reason: String },
    /// `KILL`/`D` (§7.7).
    Kill {
        by: P10Source,
        target: SessionId,
        reason: String,
    },
    /// `MODE`/`M` of a P10 user's own user modes (§7.3). `Oper` (its grant ignored) and `Deoper` are `+o`/`-o`.
    UserMode {
        session: SessionId,
        changes: Vec<UserModeChange>,
    },
    /// `ACCOUNT`/`AC` (§7.4) from a uworld server.
    Account {
        by: ServerNumeric,
        target: SessionId,
        account: String,
        id: u64,
        flags: Option<u64>,
    },
    /// `AWAY`/`A` (§7.5).
    Away {
        session: SessionId,
        message: Option<String>,
    },
    /// `SILENCE`/`U` (§7.8).
    Silence {
        session: SessionId,
        changes: Vec<SilenceChange>,
    },
    /// `BURST`/`B` (§8.1).
    Burst {
        channel: String,
        ts: u64,
        modes: ChannelModes,
        members: Vec<BurstMember>,
        bans: Vec<String>,
    },
    /// `CREATE`/`C` (§8.2), one channel.
    Create {
        session: SessionId,
        channel: String,
        ts: u64,
    },
    /// `JOIN`/`J` (§8.3), one channel; `JOIN 0` is [`P10Op::PartAll`].
    Join {
        session: SessionId,
        channel: String,
        ts: Option<u64>,
    },
    /// `JOIN 0`: the user leaves every channel (clients see IRCu's `Left all channels`, `m_join.c` 81).
    PartAll { session: SessionId },
    /// `PART`/`L` (§8.4), one channel, with the line's reason: empty for none (ircu2 `ms_part` takes an empty
    /// reason as none, `m_part.c` 202). JSON may omit it.
    Part {
        session: SessionId,
        channel: String,
        #[serde(default)]
        reason: String,
    },
    /// `KICK`/`K` (§8.5).
    Kick {
        by: P10Source,
        channel: String,
        target: SessionId,
        reason: String,
    },
    /// `MODE`/`M` of a channel (§8.7), with its trailing TS if any.
    Mode {
        by: P10Source,
        channel: String,
        changes: Vec<ModeChange>,
        ts: Option<u64>,
    },
    /// `OPMODE`/`OM` of a channel (§8.8).
    OpMode {
        by: P10Source,
        channel: String,
        changes: Vec<ModeChange>,
    },
    /// `CLEARMODE`/`CM` (§8.9): the letters of `modes`.
    ClearMode {
        by: P10Source,
        channel: String,
        modes: String,
    },
    /// `TOPIC`/`T` (§8.6): with the channel's and the topic's TS when given.
    Topic {
        by: P10Source,
        channel: String,
        chan_ts: Option<u64>,
        topic_ts: Option<u64>,
        setter: Option<String>,
        text: String,
    },
    /// `INVITE`/`I` (§8.11).
    Invite {
        by: SessionId,
        target: SessionId,
        channel: String,
    },
    /// `GLINE`/`GL` (§10), global forms only. Times are milliseconds (the border converts), `lastmod`
    /// is P10's (seconds).
    Gline {
        by: P10Source,
        mask: String,
        active: Option<bool>,
        expire_ms: u64,
        lifetime_ms: u64,
        lastmod: u64,
        reason: String,
    },
    /// `JUPE`/`JU` (§10), global forms only.
    Jupe {
        by: P10Source,
        server: String,
        active: bool,
        expire_ms: u64,
        lastmod: u64,
        reason: String,
    },
    /// `OPMODE`/`OM` of a user (P11.md §7.10, ircu2 `m_opmode.c` `ms_opmode` 167-222), services' `+o`/`-o`/`+x` of
    /// any user (mesh or P10). Applied only from a uworld server.
    UserOpMode {
        by: ServerNumeric,
        target: SessionId,
        mode: UserOpMode,
    },
    /// `SLINE`/`SL` (ircu2 `m_sline.c` `ms_sline`): `+`/`-` (`active`), `lastmod` and `expire` in P10 seconds (an
    /// absolute expiry, 0 never), the types and the pattern. Kept for the encoding only: the border ignores an `SL`
    /// (there is no P10 spam filter) and apply changes nothing for one.
    Sline {
        by: P10Source,
        active: bool,
        lastmod: u64,
        expire: u64,
        types: crate::sline::SlineTypes,
        pattern: String,
    },
    /// The certificate fingerprint after `+z` in a P10 user's `NICK`/`N` introduction (ircu2 `NETWORK_FEATURES`,
    /// `s_user.c` 1282-1284, 1377-1390), right after its `Nick` op in the same batch: the user's
    /// `State::tls_fingerprints` entry. Sent only under `rules::TLS_FINGERPRINT_RULES` (rules version 2), never for
    /// `_` (no certificate); applied only for a P10 user with `+z`, when well formed.
    TlsFingerprint {
        session: SessionId,
        fingerprint: String,
    },
}

/// The modes of a user `OPMODE` (ircu2 supports exactly `+o`, `-o` and `+x`), from a uworld server over P10
/// (`P10Op::UserOpMode`) or a service member's server (`ServiceAct::UserOpMode`). Variant order is append-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserOpMode {
    /// `+o`: the configured class (`[p10] oper_class` for a uworld server, the grant's `oper_class` for a service).
    Oper,
    /// `-o`.
    Deoper,
    /// `+x`: host hiding, for a user with an account.
    HideHost,
}

/// IRCu's strict TS rules (p10-border.md §4.1), pure. Timestamps are P10 seconds; a mesh stamp's TS is
/// [`ts_of`]`(stamp)`.
pub mod strict {
    use std::collections::{BTreeMap, BTreeSet};

    use crate::hlc::Stamp;
    use crate::ipmask;
    use crate::rules;
    use crate::state::ChannelModes;

    /// ircu2 `TS_LAG_TIME` (`include/channel.h` 174, one day): a `CREATE` older than this is bounced
    /// (`m_create.c` 173).
    pub const TS_LAG_TIME: u64 = 86_400;
    /// A zannel `BURST` up to this many seconds older does not deop our side (`m_burst.c` 233-260).
    pub const ZANNEL_SLACK: u64 = 4;

    /// The P10 TS (seconds) of a mesh stamp.
    pub fn ts_of(stamp: Stamp) -> u64 {
        stamp.wall_ms / 1000
    }

    /// One side of a nick collision: the nick's TS (seconds), user name and IP.
    #[derive(Debug, Clone, Copy)]
    pub struct NickClaim<'a> {
        pub ts: u64,
        pub ident: &'a str,
        pub ip: &'a str,
    }

    /// Who a nick collision kills (ircu2 `m_nick.c` 446-497).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Collision {
        /// The incoming nick (introduction or change) dies; the holder keeps it.
        NewDies,
        /// The holder dies; the incoming nick takes it.
        OldDies,
        /// Equal TS: both die.
        BothDie,
    }

    /// ircu2 `ms_nick`'s `differ` (`m_nick.c` 416-418, 430-432): the IPs differ (`memcmp` of the addresses) or the
    /// user names differ (`ircd_strcmp`, case-insensitive). IPs compare as addresses (`::ffff:a.b.c.d` is
    /// `a.b.c.d`); an unknown IP (`""`, `0.0.0.0`, `::`, or text that is no address) is ircu2's all-zero address,
    /// so all unknown IPs are the same one. The border's mirror (crate `ircu3-p10`) uses this function too.
    pub fn differ(new: NickClaim, old: NickClaim) -> bool {
        known_ip(new.ip) != known_ip(old.ip)
            || rules::casefold_rfc1459(new.ident) != rules::casefold_rfc1459(old.ident)
    }

    /// The address of `ip`, `None` when unknown (see [`differ`]).
    fn known_ip(ip: &str) -> Option<ipmask::IrcAddr> {
        const V4_ZERO: ipmask::IrcAddr = [0, 0, 0, 0, 0, 0xffff, 0, 0];
        ipmask::parse_addr(ip).filter(|a| *a != [0; 8] && *a != V4_ZERO)
    }

    /// ircu2 `ms_nick` (`m_nick.c` 283-497): with [`differ`], the incoming nick dies when `differ && new.ts >=
    /// old.ts` or `!differ && new.ts <= old.ts` (446-447), and the holder dies otherwise or on equal TS (both then,
    /// 476-495).
    pub fn nick_collision(new: NickClaim, old: NickClaim) -> Collision {
        let differ = differ(new, old);
        let new_dies = (differ && new.ts >= old.ts) || (!differ && new.ts <= old.ts);
        match (new_dies, new.ts == old.ts) {
            (true, true) => Collision::BothDie,
            (true, false) => Collision::NewDies,
            (false, _) => Collision::OldDies,
        }
    }

    /// ircu2 `netride_modes` (`m_burst.c` 110-140): which of a `BURST`'s modes make our newer side's members net
    /// riders. `key_mismatch`: it has `+k` with another key than ours (`strcmp`, case-sensitive; no key is "").
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct NetRide {
        pub invite_only: bool,
        pub key_mismatch: bool,
        pub reg_only: bool,
        pub tls_only: bool,
    }

    impl NetRide {
        /// `netride_modes` of the incoming `modes` against our key.
        pub fn of(modes: &ChannelModes, our_key: Option<&str>) -> NetRide {
            NetRide {
                invite_only: modes.invite_only,
                key_mismatch: modes
                    .key
                    .as_deref()
                    .is_some_and(|k| k != our_key.unwrap_or("")),
                reg_only: modes.reg_only,
                tls_only: modes.tls_only,
            }
        }

        /// Any net-ride mode (`check_modes != 0`).
        pub fn any(self) -> bool {
            self.invite_only || self.key_mismatch || self.reg_only || self.tls_only
        }

        /// Our member is kicked as a "Net Rider" (`m_burst.c` 308-318): on a key mismatch, or under `+i` unless an
        /// operator (`IsAnOper`), `+r` without an account, `+Z` not on TLS.
        pub fn kicks(self, member: RiderTraits) -> bool {
            self.key_mismatch
                || (self.invite_only && !member.oper)
                || (self.reg_only && !member.account)
                || (self.tls_only && !member.tls)
        }
    }

    /// What a net ride looks at of a member.
    #[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
    pub struct RiderTraits {
        pub oper: bool,
        pub account: bool,
        pub tls: bool,
    }

    /// A channel as a `BURST` carries it: TS, modes, members with op and voice, bans (casefolded masks).
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BurstChannel<K: Ord> {
        pub ts: u64,
        pub modes: ChannelModes,
        pub members: BTreeMap<K, (bool, bool)>,
        pub bans: BTreeSet<String>,
    }

    /// What a `BURST` did to our channel.
    #[derive(Debug, Clone, PartialEq, Eq)]
    pub struct BurstOutcome<K: Ord> {
        pub channel: BurstChannel<K>,
        /// Our members kicked as "Net Rider".
        pub riders: BTreeSet<K>,
        /// Our modes, ops, voices and bans were wiped (the burst was older), so our topic goes too (`m_burst.c`
        /// 353-359).
        pub wiped: bool,
        /// The older burst had net-ride modes: invites are cleared (`mode_invite_clear`, 302).
        pub net_ride: bool,
    }

    /// ircu2 `ms_burst` (`m_burst.c` 210-560) applied to our channel `ours` for an incoming `theirs`. `traits` says
    /// what a net ride looks at of a member of ours that is ours to kick (ircu2's `MyUser`), `None` for one that is
    /// not (a member behind the burst's own link).
    /// - Zannel slack (233-275): an incoming burst with no members and no modes (`parc == 3`) up to
    ///   [`ZANNEL_SLACK`] seconds older than ours takes our TS; an incoming non-empty burst up to that much newer
    ///   than our memberless channel gives it its TS. (A mesh channel always has members, so the second never
    ///   applies to the mesh's own channels.)
    /// - Older (`creationtime > timestamp`, 281-360): net-ride modes kick our members ([`NetRide::kicks`]); our
    ///   modes, key, limit, bans, ops and voices are wiped; the burst's modes, members with their status and bans
    ///   are taken; the TS becomes theirs.
    /// - Equal (361-365): modes are added (flags OR, the smaller key by `ircd_strcmp`, `channel.c` 2566-2570, the
    ///   smaller limit, 2449-2456; `+s` beats `+p`), members join with their status, bans are added without masks
    ///   another encompasses (376-430, order-free as the mesh merge's `drop_encompassed`).
    /// - Newer: the burst's members join without op or voice; nothing else changes (their own server kicks its net
    ///   riders and wipes its side when it gets our burst).
    pub fn burst<K: Ord + Clone>(
        ours: &BurstChannel<K>,
        theirs: &BurstChannel<K>,
        traits: impl Fn(&K) -> Option<RiderTraits>,
    ) -> BurstOutcome<K> {
        let mut ts = theirs.ts;
        let zannel = theirs.members.is_empty()
            && theirs.modes == ChannelModes::default()
            && theirs.bans.is_empty();
        if zannel
            && ts < ours.ts
            && ours.ts <= ts.saturating_add(ZANNEL_SLACK)
            && !ours.members.is_empty()
        {
            ts = ours.ts;
        }
        let mut our_ts = ours.ts;
        if !zannel
            && our_ts < ts
            && ts <= our_ts.saturating_add(ZANNEL_SLACK)
            && ours.members.is_empty()
        {
            our_ts = ts;
        }
        let mut out = ours.clone();
        out.ts = our_ts;
        let mut riders = BTreeSet::new();
        let mut wiped = false;
        let mut net_ride = false;
        if our_ts > ts {
            let ride = NetRide::of(&theirs.modes, ours.modes.key.as_deref());
            net_ride = ride.any();
            if net_ride {
                riders = ours
                    .members
                    .keys()
                    .filter(|k| traits(k).is_some_and(|t| ride.kicks(t)))
                    .cloned()
                    .collect();
            }
            out.members.retain(|k, _| !riders.contains(k));
            for m in out.members.values_mut() {
                *m = (false, false);
            }
            out.ts = ts;
            out.modes = theirs.modes.clone();
            out.bans = theirs.bans.clone();
            for (k, status) in &theirs.members {
                out.members.insert(k.clone(), *status);
            }
            wiped = true;
        } else if our_ts == ts {
            out.modes = merge_modes(&ours.modes, &theirs.modes);
            for (k, (op, voice)) in &theirs.members {
                let e = out.members.entry(k.clone()).or_insert((false, false));
                e.0 |= op;
                e.1 |= voice;
            }
            out.bans = merge_bans(&ours.bans, &theirs.bans);
        } else {
            for k in theirs.members.keys() {
                out.members.entry(k.clone()).or_insert((false, false));
            }
        }
        BurstOutcome {
            channel: out,
            riders,
            wiped,
            net_ride,
        }
    }

    /// Equal-TS `BURST` modes (`m_burst.c` 361-365 with `MODE_PARSE_SET`): flags OR, the smaller key
    /// (`channel.c` 2566-2570, `ircd_strcmp`; equal ignoring case: the bytewise smaller, so the result does not
    /// depend on the side), the smaller limit (2449-2456), and `+s` drops `+p` (3356-3363). Symmetric.
    pub fn merge_modes(a: &ChannelModes, b: &ChannelModes) -> ChannelModes {
        let key = match (&a.key, &b.key) {
            (Some(x), Some(y)) => Some(
                if (rules::casefold_rfc1459(x), x) <= (rules::casefold_rfc1459(y), y) {
                    x.clone()
                } else {
                    y.clone()
                },
            ),
            (x, y) => x.clone().or_else(|| y.clone()),
        };
        let limit = match (a.limit, b.limit) {
            (Some(x), Some(y)) => Some(x.min(y)),
            (x, y) => x.or(y),
        };
        let mut m = ChannelModes {
            invite_only: a.invite_only || b.invite_only,
            moderated: a.moderated || b.moderated,
            no_external: a.no_external || b.no_external,
            topic_ops: a.topic_ops || b.topic_ops,
            secret: a.secret || b.secret,
            private: a.private || b.private,
            key,
            limit,
            reg_only: a.reg_only || b.reg_only,
            del_joins: a.del_joins || b.del_joins,
            registered: a.registered || b.registered,
            no_colour: a.no_colour || b.no_colour,
            no_ctcp: a.no_ctcp || b.no_ctcp,
            no_part_msgs: a.no_part_msgs || b.no_part_msgs,
            moderate_noreg: a.moderate_noreg || b.moderate_noreg,
            tls_only: a.tls_only || b.tls_only,
        };
        if m.secret {
            m.private = false;
        }
        m
    }

    /// Equal-TS `BURST` bans (`m_burst.c` 376-430): the union without masks another encompasses (`mmatch`), as the
    /// mesh merge's `drop_encompassed` (order-free). Masks are casefolded.
    pub fn merge_bans(a: &BTreeSet<String>, b: &BTreeSet<String>) -> BTreeSet<String> {
        let mut list: BTreeMap<String, crate::state::ListEntry> = a
            .iter()
            .chain(b)
            .map(|k| {
                (
                    k.clone(),
                    crate::state::ListEntry {
                        mask: k.clone(),
                        set_by: String::new(),
                        set_at: Stamp::ZERO,
                    },
                )
            })
            .collect();
        crate::merge::drop_encompassed(&mut list);
        list.into_keys().collect()
    }

    /// What a `CREATE` does to an existing channel (`m_create.c` 160-232).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum Create {
        /// The creator joins with op and the channel takes `ts` (226-230, "Set (or correct) our copy of the TS").
        Op,
        /// "badop": the creator joins without op and the TS stays (`m_create.c` 203-221: bounced, or deopped by
        /// the burst that follows).
        NoOp,
    }

    /// `m_create.c` 166-232 for an existing channel of TS `chan_ts`: a `CREATE` of TS `ts` at `now` (seconds) that
    /// is stale (`now - ts > TS_LAG_TIME`) or newer than ours (our channel has members, so the zannel exception
    /// never applies) is a badop when the creator's server is not bursting, or it is and `ts > chan_ts + 4`
    /// (197-216).
    pub fn create(chan_ts: u64, ts: u64, now: u64, server_bursting: bool) -> Create {
        let stale = now.saturating_sub(ts) > TS_LAG_TIME;
        if !(stale || ts > chan_ts) {
            return Create::Op;
        }
        if !server_bursting || ts > chan_ts.saturating_add(ZANNEL_SLACK) {
            Create::NoOp
        } else {
            Create::Op
        }
    }

    /// `ms_join` (`m_join.c` 406-432): a `JOIN` with a TS older than the channel's makes the channel take it and
    /// wipes its modes, key, limit, ops and voices (not the bans or the topic).
    pub fn join_wipes(chan_ts: u64, ts: Option<u64>) -> bool {
        ts.is_some_and(|ts| ts != 0 && ts < chan_ts)
    }

    /// What a channel `MODE`'s trailing TS does (`channel.c` `mode_parse` 3515-3552).
    #[derive(Debug, Clone, Copy, PartialEq, Eq)]
    pub enum ModeTs {
        /// No TS, or the channel's: the modes apply.
        Apply,
        /// An older TS: the channel takes it and the modes apply ("respect earlier TS", 3525-3526).
        Adopt(u64),
        /// A newer TS: the modes are ignored (3527-3550; ircu2 bounces them, the outbound diff does here).
        Ignore,
    }

    /// See [`ModeTs`].
    pub fn mode_ts(chan_ts: u64, ts: Option<u64>) -> ModeTs {
        match ts {
            Some(ts) if ts != 0 && ts < chan_ts => ModeTs::Adopt(ts),
            Some(ts) if ts > chan_ts => ModeTs::Ignore,
            _ => ModeTs::Apply,
        }
    }

    /// `ms_topic` (`m_topic.c` 202-208): ignored when the channel is older than the given channel TS, or our topic
    /// is newer than the given topic TS.
    pub fn topic_accepted(
        chan_ts: u64,
        topic_ts_ours: Option<u64>,
        chan_ts_given: Option<u64>,
        topic_ts_given: Option<u64>,
    ) -> bool {
        let chan_older = chan_ts_given.is_some_and(|ts| ts != 0 && chan_ts < ts);
        let topic_newer =
            topic_ts_given.is_some_and(|ts| ts != 0 && topic_ts_ours.is_some_and(|ours| ours > ts));
        !chan_older && !topic_newer
    }
}

#[cfg(test)]
mod tests;
