//! Typed P10 messages and their parser (the `ms_*` handlers' parameter layouts in ircu2 `ircd/m_*.c`; P11.md §4-§12,
//! P10 forms).
//!
//! [`Message`] is the one model for both directions: [`parse_line`] reads it from a [`Line`] and
//! [`crate::render::render`] writes it back, so that `parse(render(m)) == m` for every well-formed message (the
//! proptests in `render/tests.rs`).
//!
//! The parser checks syntax only: parameter counts, numerics, timestamps. Whether a message is acceptable (its
//! source exists and is behind the link, a channel is known, an `ACCOUNT` comes from a U:lined server) is decided
//! by [`crate::mirror`] and [`crate::translate`].

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::base64::{self, ClientNumeric, ServerNumeric};
use crate::tokens::Command;
use crate::wire::{self, Line, WireError};

/// `MAXOPLEVEL` (`include/channel.h:208`): the op level of an op without op-level information (`:o`).
pub const MAX_OPLEVEL: u16 = 999;

/// The originator of a message: its numeric prefix (P11.md §1.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Source {
    Server(ServerNumeric),
    User(ClientNumeric),
}

impl Source {
    /// `parse_server`'s rule (`ircd/parse.c:1146-1162`): one or two characters are a server, three or five a user.
    pub fn parse(s: &str) -> Option<Source> {
        match s.len() {
            1 | 2 => ServerNumeric::parse(s).map(Source::Server),
            3 | 5 => ClientNumeric::parse(s).map(Source::User),
            _ => None,
        }
    }

    /// The server the source is on.
    pub fn server(self) -> ServerNumeric {
        match self {
            Source::Server(s) => s,
            Source::User(u) => u.server,
        }
    }
}

impl fmt::Display for Source {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Source::Server(s) => s.fmt(f),
            Source::User(u) => u.fmt(f),
        }
    }
}

/// One P10 message. `source` is `None` only for the unprefixed lines of an unregistered link (`PASS`, `SERVER`,
/// `ERROR`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Message {
    pub source: Option<Source>,
    pub body: Body,
}

impl Message {
    pub fn new(source: Source, body: Body) -> Message {
        Message {
            source: Some(source),
            body,
        }
    }
}

/// Server flags of a `SERVER` line (`ircd/m_server.c:487-498` `set_server_flags`). Unknown characters are kept in
/// `other` in the order received.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerFlags {
    pub hub: bool,
    pub service: bool,
    pub ipv6: bool,
    pub tls: bool,
    pub other: String,
}

impl ServerFlags {
    fn parse(s: &str) -> ServerFlags {
        let mut f = ServerFlags::default();
        for c in s.chars() {
            match c {
                'h' => f.hub = true,
                's' => f.service = true,
                '6' => f.ipv6 = true,
                'z' => f.tls = true,
                c => f.other.push(c),
            }
        }
        f
    }

    /// The letters in ircu2's order (`h s 6 z`, `ircd/m_server.c:806`), then the unknown ones.
    pub fn letters(&self) -> String {
        let mut s = String::new();
        for (on, c) in [
            (self.hub, 'h'),
            (self.service, 's'),
            (self.ipv6, '6'),
            (self.tls, 'z'),
        ] {
            if on {
                s.push(c);
            }
        }
        s.push_str(&self.other);
        s
    }
}

/// `SERVER` (self introduction, unprefixed) or `S` (a server behind the sender): P11.md §4.3, §4.7;
/// `ircd/m_server.c:507-509` (`parv[1]` .. `parv[7]`, description last).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ServerIntro {
    pub name: String,
    pub hops: u32,
    /// Start timestamp; always 0 for introduced servers.
    pub start_ts: u64,
    pub link_ts: u64,
    /// `J`: still bursting; `P`: burst complete.
    pub bursting: bool,
    pub protocol: u32,
    pub numeric: ServerNumeric,
    /// The capacity mask (P11.md §2.3).
    pub capacity: u32,
    pub flags: ServerFlags,
    pub description: String,
}

/// User modes as ircu2 sends them: letters of `userModeList` (`ircd/s_user.c:492-507`), kept in that order.
#[derive(Debug, Clone, Default, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct Umodes(String);

/// `userModeList` order (`ircd/s_user.c:492-507`).
pub const UMODE_ORDER: &str = "oOiwsdkgrRxzIc";

impl Umodes {
    /// The letters of `s` that are user modes, deduplicated, in `userModeList` order. Other characters are dropped.
    pub fn from_letters(s: &str) -> Umodes {
        Umodes(UMODE_ORDER.chars().filter(|c| s.contains(*c)).collect())
    }

    pub fn has(&self, c: char) -> bool {
        self.0.contains(c)
    }

    pub fn set(&mut self, c: char, on: bool) {
        if UMODE_ORDER.contains(c) && self.has(c) != on {
            let mut s = self.0.clone();
            if on {
                s.push(c);
            } else {
                s.retain(|x| x != c);
            }
            *self = Umodes::from_letters(&s);
        }
    }

    pub fn letters(&self) -> &str {
        &self.0
    }

    pub fn is_empty(&self) -> bool {
        self.0.is_empty()
    }
}

/// The `+r` argument: `account[:id[:flags]]` (`ircd/s_user.c:1260-1279`, `umode_str` :1327-1377).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AccountArg {
    pub name: String,
    pub id: Option<u64>,
    pub flags: Option<u64>,
}

impl AccountArg {
    fn parse(s: &str) -> Option<AccountArg> {
        let mut parts = s.splitn(3, ':');
        let name = parts.next()?.to_string();
        if name.is_empty() {
            return None;
        }
        let id = match parts.next() {
            Some(v) => Some(parse_u64(v)?),
            None => None,
        };
        let flags = match parts.next() {
            Some(v) => Some(parse_u64(v)?),
            None => None,
        };
        Some(AccountArg { name, id, flags })
    }

    /// The wire form. A flags value without an id is written with id 0.
    pub fn to_wire(&self) -> String {
        match (self.id, self.flags) {
            (None, None) => self.name.clone(),
            (Some(id), None) => format!("{}:{id}", self.name),
            (id, Some(flags)) => format!("{}:{}:{flags}", self.name, id.unwrap_or(0)),
        }
    }
}

/// `N` introducing a user (P11.md §7.1; `ircd/s_serv.c:254-262`, `ircd/s_user.c:540-568`):
/// `<YY> N <nick> <hops> <ts> <user> <host> [+<umodes> [<args>]] <ip> <YYXXX> :<realname>`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NickIntro {
    pub nick: String,
    pub hops: u32,
    pub ts: u64,
    pub user: String,
    pub host: String,
    pub umodes: Umodes,
    /// The `+r` argument; present exactly when `umodes` has `r`.
    pub account: Option<AccountArg>,
    /// The `+z` argument ircu2 `main` sends with `NETWORK_FEATURES` (a certificate fingerprint, `_` for none,
    /// `ircd/s_user.c:1381-1390`); absent from u2.10.12.
    pub fingerprint: Option<String>,
    pub ip: IpAddr,
    pub numeric: ClientNumeric,
    pub realname: String,
}

/// A member of a `BURST` line with its status (P11.md §8.1, P10 layout).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct BurstMember {
    pub numeric: ClientNumeric,
    /// Op level when opped: [`MAX_OPLEVEL`] for `:o`.
    pub op: Option<u16>,
    pub voice: bool,
}

impl BurstMember {
    /// The group `send_channel_modes` emits the member in (`ircd/channel.c:1029-1031`): none, voice, op, op+voice.
    pub fn group(&self) -> u8 {
        match (self.op.is_some(), self.voice) {
            (false, false) => 0,
            (false, true) => 1,
            (true, false) => 2,
            (true, true) => 3,
        }
    }
}

/// The mode block of the first `BURST` line of a channel: simple modes, then `l`, `k`, `A`, `U` with their
/// arguments in that order (`ircd/channel.c:909-975` `channel_modes`).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct BurstModes {
    /// Simple mode letters as received (`s|p m t i n r D R c C u M Z`).
    pub flags: String,
    pub limit: Option<u32>,
    pub key: Option<String>,
    pub apass: Option<String>,
    pub upass: Option<String>,
}

/// One `BURST` line (P11.md §8.1): `<YY> B <#chan> <ts> [+<modes> <args>] [<members>] [:%<bans>]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Burst {
    pub channel: String,
    pub ts: u64,
    pub modes: Option<BurstModes>,
    /// In the mandatory order (none, voice, op, op+voice; ops by increasing level) for the line to render as
    /// listed; [`Burst::canonical`] sorts them.
    pub members: Vec<BurstMember>,
    pub bans: Vec<String>,
}

impl Burst {
    /// The members in `send_channel_modes`'s order: by group, ops by increasing op level, stable otherwise.
    pub fn canonical(mut self) -> Burst {
        self.members.sort_by_key(|m| {
            (
                m.group(),
                if m.group() >= 2 { m.op.unwrap_or(0) } else { 0 },
            )
        });
        self
    }
}

/// One channel mode change (`ircd/channel.c` `mode_parse`, P11.md §8.7).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ChanMode {
    /// A mode without argument (`s p m t i n r D R c C u M Z`, and any unknown letter).
    Flag(char),
    /// `l`: the limit when set; no argument when removed.
    Limit(Option<u32>),
    /// `k`: the key, also when removed.
    Key(String),
    Ban(String),
    /// `o`: the member and an op level (`<YYXXX>:<level>`, sent when below 999).
    Op(ClientNumeric, Option<u16>),
    Voice(ClientNumeric),
    /// `A` (admin pass, `OPLEVELS`).
    Apass(String),
    /// `U` (user pass, `OPLEVELS`).
    Upass(String),
}

impl ChanMode {
    pub fn letter(&self) -> char {
        match self {
            ChanMode::Flag(c) => *c,
            ChanMode::Limit(_) => 'l',
            ChanMode::Key(_) => 'k',
            ChanMode::Ban(_) => 'b',
            ChanMode::Op(..) => 'o',
            ChanMode::Voice(_) => 'v',
            ChanMode::Apass(_) => 'A',
            ChanMode::Upass(_) => 'U',
        }
    }

    /// The argument as sent; `None` for flags and for a removed limit.
    pub fn arg(&self) -> Option<String> {
        match self {
            ChanMode::Flag(_) | ChanMode::Limit(None) => None,
            ChanMode::Limit(Some(n)) => Some(n.to_string()),
            ChanMode::Key(s) | ChanMode::Ban(s) | ChanMode::Apass(s) | ChanMode::Upass(s) => {
                Some(s.clone())
            }
            ChanMode::Op(n, Some(level)) if *level < MAX_OPLEVEL => Some(format!("{n}:{level}")),
            ChanMode::Op(n, _) => Some(n.to_string()),
            ChanMode::Voice(n) => Some(n.to_string()),
        }
    }
}

/// A channel mode change with its sense.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChanModeChange {
    pub add: bool,
    pub mode: ChanMode,
}

/// What a `GLINE` does (`ircd/m_gline.c` `ms_gline`: `+`, `-`, `>`, `<` or nothing).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum GlineAction {
    Activate,
    Deactivate,
    LocalActivate,
    LocalDeactivate,
    Modify,
}

/// `GL <target> [!][+|-|>|<]<mask> [<expire>] [<lastmod>] [<lifetime>] [:<reason>]` (P11.md §10.1). `expire`
/// is relative seconds; `lifetime` absolute.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Gline {
    /// `*` (global) or a server numeric.
    pub target: String,
    pub force: bool,
    pub action: GlineAction,
    pub mask: String,
    pub expire: Option<u64>,
    pub lastmod: Option<u64>,
    pub lifetime: Option<u64>,
    pub reason: Option<String>,
}

/// `SL <+|-> <lastmod> <expire> <types> :<pattern>` (ircu2 `ircd/m_sline.c` `ms_sline`; `sline_burst` writes it
/// so). `expire` is absolute seconds (0: never); `types` the letters `A`/`P`/`C`/`L`/`Q`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Sline {
    pub active: bool,
    pub lastmod: u64,
    pub expire: u64,
    pub types: ircu3_core::sline::SlineTypes,
    pub pattern: String,
}

/// `JU <target> [+|-]<server> <expire> <lastmod> :<reason>` (P11.md §10.2; `ircd/jupe.c:117`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Jupe {
    pub target: String,
    pub active: bool,
    pub server: String,
    /// Relative seconds.
    pub expire: u64,
    pub lastmod: u64,
    pub reason: String,
}

/// The body of a [`Message`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Body {
    /// `PASS :<password>` (unregistered).
    Pass {
        password: String,
    },
    Server(ServerIntro),
    /// `ERROR` / `Y`.
    Error {
        message: String,
    },
    Nick(NickIntro),
    /// `<YYXXX> N <newnick> <ts>`.
    NickChange {
        nick: String,
        ts: u64,
    },
    Quit {
        reason: String,
    },
    /// `<numnick> D <YYXXX> :<path> <reason>` (P10 form, `ircd/m_kill.c:134`). `reason` is everything after the
    /// first space of the last parameter.
    Kill {
        target: ClientNumeric,
        path: String,
        reason: Option<String>,
    },
    /// `SQ <server> <link-ts> :<reason>`.
    Squit {
        server: String,
        link_ts: u64,
        reason: String,
    },
    EndOfBurst,
    EobAck,
    /// `G` with its parameters as sent (P11.md §6.2: AsLL `!<sec.ms> <target> <sec.ms>` or legacy forms).
    Ping {
        params: Vec<String>,
    },
    /// `Z` with its parameters as sent.
    Pong {
        params: Vec<String>,
    },
    /// `A :<message>`; `None` (`A` or `A :`) clears it (`ircd/m_away.c`).
    Away {
        message: Option<String>,
    },
    /// `<YY> AC <YYXXX> <account> [<id> [<flags>]]` (`ircd/m_account.c:199-204`).
    Account {
        target: ClientNumeric,
        account: String,
        id: Option<u64>,
        flags: Option<u64>,
    },
    /// `<YYXXX> M <nick> :<modes>`: user modes (P11.md §7.3). `modes` is the mode string as sent (`+iw-x`).
    UserMode {
        nick: String,
        modes: String,
    },
    /// `<YY> OM <YYXXX> +o|-o|+x` (P11.md §7.10).
    UserOpmode {
        target: ClientNumeric,
        mode: String,
    },
    Burst(Burst),
    /// `<YYXXX> C <#chan>[,<#chan>...] <ts>`.
    Create {
        channels: Vec<String>,
        ts: u64,
    },
    /// `<YYXXX> J <#chan>[,<#chan>...] [<ts>]`; a channel `0` is `JOIN 0` (part all).
    Join {
        channels: Vec<String>,
        ts: Option<u64>,
    },
    /// `<YYXXX> L <#chan>[,<#chan>...] [:<reason>]`.
    Part {
        channels: Vec<String>,
        reason: Option<String>,
    },
    /// `<numnick> K <#chan> <YYXXX> :<reason>`.
    Kick {
        channel: String,
        target: ClientNumeric,
        reason: String,
    },
    /// `<numnick> T <#chan> [<chan-ts> [<topic-ts> [<setter>]]] :<topic>` (`ircd/m_topic.c:203-212`).
    Topic {
        channel: String,
        chan_ts: Option<u64>,
        topic_ts: Option<u64>,
        setter: Option<String>,
        text: String,
    },
    /// `<numnick> M <#chan> <modes> [<args>] [<chan-ts>]` (P11.md §8.7).
    Mode {
        channel: String,
        changes: Vec<ChanModeChange>,
        ts: Option<u64>,
    },
    /// `<numnick> OM <#chan> <modes> [<args>]`.
    Opmode {
        channel: String,
        changes: Vec<ChanModeChange>,
    },
    /// `<numnick> CM <#chan> <letters>`.
    Clearmode {
        channel: String,
        letters: String,
    },
    /// `<YY> DE <#chan> <ts>`.
    Destruct {
        channel: String,
        ts: u64,
    },
    /// `<YYXXX> I <nick> <#chan> [<chan-ts>]` (P10: invitee by nick).
    Invite {
        nick: String,
        channel: String,
        ts: Option<u64>,
    },
    Privmsg {
        target: String,
        text: String,
    },
    Notice {
        target: String,
        text: String,
    },
    Wallchops {
        channel: String,
        text: String,
    },
    Wallvoices {
        channel: String,
        text: String,
    },
    Wallops {
        text: String,
    },
    Wallusers {
        text: String,
    },
    Desynch {
        text: String,
    },
    /// `<YYXXX> U <target> <masks>`.
    Silence {
        target: String,
        masks: String,
    },
    Gline(Gline),
    Jupe(Jupe),
    Sline(Sline),
    /// `<YY> CF <ts> <key> [:<value>]` (P11.md §10.4).
    Config {
        ts: u64,
        key: String,
        value: Option<String>,
    },
    /// `SE <ts> [<target>]`.
    Settime {
        ts: u64,
        target: Option<String>,
    },
    /// A relayed numeric reply: `<YY> <nnn> <target> <rest>`; `rest` is raw, colon included.
    Numeric {
        code: u16,
        target: String,
        rest: String,
    },
    /// A command the border routes without a typed form (remote queries `W`/`R`/`V`/..., `XQ`, `XR`, `PR`, ...):
    /// the parameters as split.
    Other {
        command: Command,
        params: Vec<String>,
    },
}

/// Why a line is not a valid P10 message.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParseError {
    Wire(WireError),
    /// Neither a token nor a long name of [`Command`].
    UnknownCommand(String),
    /// The prefix is not a numeric.
    BadPrefix(String),
    /// A prefixed line where none is allowed, or the reverse.
    Prefix,
    /// Too few parameters or a malformed one.
    Params {
        command: Command,
        why: &'static str,
    },
}

impl From<WireError> for ParseError {
    fn from(e: WireError) -> ParseError {
        ParseError::Wire(e)
    }
}

/// Parses a line of an established link ([`wire::parse_server`] then [`parse_line`]).
pub fn parse_server(raw: &[u8]) -> Result<Message, ParseError> {
    parse_line(&wire::parse_server(raw)?)
}

/// Parses a line of a link that has not registered ([`wire::parse_unregistered`] then [`parse_line`]).
pub fn parse_unregistered(raw: &[u8]) -> Result<Message, ParseError> {
    parse_line(&wire::parse_unregistered(raw)?)
}

/// C's `strtoll` as ircu2 uses it for times: the leading decimal characters (after an optional `+`), 0 when there
/// are none (a negative value too), saturating.
fn strtoll(s: &str) -> u64 {
    let s = s.strip_prefix('+').unwrap_or(s);
    let n = s.bytes().take_while(u8::is_ascii_digit).count();
    s[..n].bytes().fold(0u64, |acc, b| {
        acc.saturating_mul(10).saturating_add(u64::from(b - b'0'))
    })
}

fn parse_u64(s: &str) -> Option<u64> {
    if s.is_empty() || !s.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    s.parse().ok()
}

fn parse_u32(s: &str) -> Option<u32> {
    u32::try_from(parse_u64(s)?).ok()
}

/// Channel name check of `IsChannelName` (`#` or `&`).
pub fn is_channel_name(s: &str) -> bool {
    s.starts_with('#') || s.starts_with('&')
}

struct Params<'a> {
    command: Command,
    p: &'a [String],
}

impl<'a> Params<'a> {
    fn need(&self, n: usize) -> Result<(), ParseError> {
        if self.p.len() < n {
            return Err(self.err("too few parameters"));
        }
        Ok(())
    }

    fn err(&self, why: &'static str) -> ParseError {
        ParseError::Params {
            command: self.command,
            why,
        }
    }

    fn get(&self, i: usize) -> Result<&'a str, ParseError> {
        self.p
            .get(i)
            .map(String::as_str)
            .ok_or_else(|| self.err("too few parameters"))
    }

    fn u64(&self, i: usize) -> Result<u64, ParseError> {
        parse_u64(self.get(i)?).ok_or_else(|| self.err("bad number"))
    }

    fn client(&self, i: usize) -> Result<ClientNumeric, ParseError> {
        ClientNumeric::parse(self.get(i)?).ok_or_else(|| self.err("bad client numeric"))
    }

    fn list(&self, i: usize) -> Result<Vec<String>, ParseError> {
        let v: Vec<String> = self
            .get(i)?
            .split(',')
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect();
        if v.is_empty() {
            return Err(self.err("empty list"));
        }
        Ok(v)
    }
}

/// Parses a split line into a [`Message`].
pub fn parse_line(line: &Line) -> Result<Message, ParseError> {
    let source = match &line.prefix {
        None => None,
        Some(p) => Some(Source::parse(p).ok_or_else(|| ParseError::BadPrefix(p.clone()))?),
    };
    if line.command.len() == 3 && line.command.bytes().all(|b| b.is_ascii_digit()) {
        let code: u16 = line.command.parse().map_err(|_| WireError::BadNumeric)?;
        let target = line.params.first().cloned().unwrap_or_default();
        let rest = line.params.get(1).cloned().unwrap_or_default();
        if source.is_none() || target.is_empty() {
            return Err(ParseError::Prefix);
        }
        return Ok(Message {
            source,
            body: Body::Numeric { code, target, rest },
        });
    }
    let command = Command::from_wire(&line.command)
        .ok_or_else(|| ParseError::UnknownCommand(line.command.clone()))?;
    let p = Params {
        command,
        p: &line.params,
    };
    // Only these may come without a prefix (P11.md §1.2).
    let unprefixed_ok = matches!(command, Command::Pass | Command::Server | Command::Error);
    if source.is_none() && !unprefixed_ok {
        return Err(ParseError::Prefix);
    }
    let body = match command {
        Command::Pass => Body::Pass {
            // `mr_pass` re-joins several parameters with spaces (P11.md §4.2).
            password: line.params.join(" "),
        },
        Command::Server => Body::Server(parse_server_intro(&p, line)?),
        Command::Error => Body::Error {
            message: p.get(0).unwrap_or("").to_string(),
        },
        Command::Nick => {
            if matches!(source, Some(Source::Server(_))) {
                Body::Nick(parse_nick_intro(&p)?)
            } else {
                p.need(2)?;
                Body::NickChange {
                    nick: p.get(0)?.to_string(),
                    ts: p.u64(1)?,
                }
            }
        }
        Command::Quit => Body::Quit {
            reason: p.get(0).unwrap_or("").to_string(),
        },
        Command::Kill => {
            p.need(2)?;
            let last = p.get(p.p.len() - 1)?;
            let (path, reason) = match last.split_once(' ') {
                Some((path, reason)) => (path.to_string(), Some(reason.to_string())),
                None => (last.to_string(), None),
            };
            Body::Kill {
                target: p.client(0)?,
                path,
                reason,
            }
        }
        Command::Squit => {
            p.need(1)?;
            Body::Squit {
                server: p.get(0)?.to_string(),
                // A missing timestamp is a protocol violation but still processed (P11.md §6.1): 0.
                link_ts: if p.p.len() >= 3 { p.u64(1)? } else { 0 },
                reason: if p.p.len() >= 2 {
                    p.get(p.p.len() - 1)?.to_string()
                } else {
                    String::new()
                },
            }
        }
        Command::EndOfBurst => Body::EndOfBurst,
        Command::EobAck => Body::EobAck,
        Command::Ping => Body::Ping {
            params: line.params.clone(),
        },
        Command::Pong => Body::Pong {
            params: line.params.clone(),
        },
        Command::Away => Body::Away {
            message: p.get(0).ok().filter(|s| !s.is_empty()).map(str::to_string),
        },
        Command::Account => {
            p.need(2)?;
            Body::Account {
                target: p.client(0)?,
                account: p.get(1)?.to_string(),
                id: if p.p.len() > 2 { Some(p.u64(2)?) } else { None },
                flags: if p.p.len() > 3 { Some(p.u64(3)?) } else { None },
            }
        }
        Command::Mode => {
            p.need(2)?;
            let target = p.get(0)?;
            if is_channel_name(target) {
                let (changes, rest) = parse_chan_modes(&p, 1)?;
                let ts = match rest {
                    [] => None,
                    [ts] => Some(parse_u64(ts).ok_or_else(|| p.err("bad mode timestamp"))?),
                    _ => return Err(p.err("extra mode arguments")),
                };
                Body::Mode {
                    channel: target.to_string(),
                    changes,
                    ts,
                }
            } else {
                Body::UserMode {
                    nick: target.to_string(),
                    modes: p.p[1..].join(" "),
                }
            }
        }
        Command::Opmode => {
            p.need(2)?;
            let target = p.get(0)?;
            if is_channel_name(target) {
                let (changes, rest) = parse_chan_modes(&p, 1)?;
                if !rest.is_empty() {
                    return Err(p.err("extra mode arguments"));
                }
                Body::Opmode {
                    channel: target.to_string(),
                    changes,
                }
            } else {
                Body::UserOpmode {
                    target: p.client(0)?,
                    mode: p.get(1)?.to_string(),
                }
            }
        }
        Command::Burst => Body::Burst(parse_burst(&p)?),
        Command::Create => {
            p.need(2)?;
            Body::Create {
                channels: p.list(0)?,
                ts: p.u64(1)?,
            }
        }
        Command::Join => {
            p.need(1)?;
            Body::Join {
                channels: p.list(0)?,
                ts: if p.p.len() > 1 { Some(p.u64(1)?) } else { None },
            }
        }
        Command::Part => {
            p.need(1)?;
            Body::Part {
                channels: p.list(0)?,
                reason: p.p.get(1).cloned(),
            }
        }
        Command::Kick => {
            p.need(2)?;
            Body::Kick {
                channel: p.get(0)?.to_string(),
                target: p.client(1)?,
                reason: p.p.get(2).cloned().unwrap_or_default(),
            }
        }
        Command::Topic => {
            p.need(2)?;
            let n = p.p.len();
            Body::Topic {
                channel: p.get(0)?.to_string(),
                chan_ts: if n >= 3 { Some(p.u64(1)?) } else { None },
                topic_ts: if n >= 4 { Some(p.u64(2)?) } else { None },
                setter: if n >= 5 {
                    Some(p.get(3)?.to_string())
                } else {
                    None
                },
                text: p.get(n - 1)?.to_string(),
            }
        }
        Command::Clearmode => {
            p.need(2)?;
            Body::Clearmode {
                channel: p.get(0)?.to_string(),
                letters: p.get(1)?.to_string(),
            }
        }
        Command::Destruct => {
            p.need(2)?;
            Body::Destruct {
                channel: p.get(0)?.to_string(),
                ts: p.u64(1)?,
            }
        }
        Command::Invite => {
            p.need(2)?;
            Body::Invite {
                nick: p.get(0)?.to_string(),
                channel: p.get(1)?.to_string(),
                ts: if p.p.len() > 2 { Some(p.u64(2)?) } else { None },
            }
        }
        Command::Privmsg | Command::Notice | Command::Wallchops | Command::Wallvoices => {
            p.need(2)?;
            let target = p.get(0)?.to_string();
            let text = p.get(1)?.to_string();
            match command {
                Command::Privmsg => Body::Privmsg { target, text },
                Command::Notice => Body::Notice { target, text },
                Command::Wallchops => Body::Wallchops {
                    channel: target,
                    text,
                },
                _ => Body::Wallvoices {
                    channel: target,
                    text,
                },
            }
        }
        Command::Wallops | Command::Wallusers | Command::Desynch => {
            p.need(1)?;
            let text = p.get(0)?.to_string();
            match command {
                Command::Wallops => Body::Wallops { text },
                Command::Wallusers => Body::Wallusers { text },
                _ => Body::Desynch { text },
            }
        }
        Command::Silence => {
            p.need(2)?;
            Body::Silence {
                target: p.get(0)?.to_string(),
                masks: p.get(1)?.to_string(),
            }
        }
        Command::Gline => Body::Gline(parse_gline(&p, line.trailing)?),
        Command::Jupe => {
            p.need(5)?;
            let (active, server) = match p.get(1)?.split_at_checked(1) {
                Some(("+", s)) => (true, s),
                Some(("-", s)) => (false, s),
                _ => return Err(p.err("jupe without +/-")),
            };
            Body::Jupe(Jupe {
                target: p.get(0)?.to_string(),
                active,
                server: server.to_string(),
                expire: p.u64(2)?,
                lastmod: p.u64(3)?,
                reason: p.get(p.p.len() - 1)?.to_string(),
            })
        }
        Command::Sline => {
            // `ms_sline`: five parameters; the action's first character `+`/`-`; the times through `strtoll` (a
            // non-number is 0: `lastmod` 0 is "now", `expire` 0 never); a known type letter; a non-empty pattern.
            p.need(5)?;
            let active = match p.get(0)?.as_bytes().first() {
                Some(b'+') => true,
                Some(b'-') => false,
                _ => return Err(p.err("sline action without +/-")),
            };
            let types = ircu3_core::sline::SlineTypes::parse(p.get(3)?)
                .ok_or_else(|| p.err("sline type"))?;
            let pattern = p.get(4)?.to_string();
            if pattern.is_empty() {
                return Err(p.err("empty sline pattern"));
            }
            Body::Sline(Sline {
                active,
                lastmod: strtoll(p.get(1)?),
                expire: strtoll(p.get(2)?),
                types,
                pattern,
            })
        }
        Command::Config => {
            p.need(2)?;
            Body::Config {
                ts: p.u64(0)?,
                key: p.get(1)?.to_string(),
                value: p.p.get(2).cloned(),
            }
        }
        Command::Settime => {
            p.need(1)?;
            Body::Settime {
                ts: p.u64(0)?,
                target: p.p.get(1).cloned(),
            }
        }
        other => Body::Other {
            command: other,
            params: line.params.clone(),
        },
    };
    Ok(Message { source, body })
}

/// `SERVER` / `S` (`ircd/m_server.c:535-577`, `:713-777`): at least 7 parameters (ircu2's `parc < 8` counts the
/// prefix); the flags are the 7th parameter when it starts with `+` (`*parv[7] == '+'`), even when that parameter is
/// also the description, else none.
fn parse_server_intro(p: &Params, line: &Line) -> Result<ServerIntro, ParseError> {
    p.need(7)?;
    let proto = p.get(4)?;
    let bursting = match proto.as_bytes().first() {
        Some(b'J') => true,
        Some(b'P') => false,
        _ => return Err(p.err("bogus protocol")),
    };
    let protocol = parse_u32(&proto[1..]).ok_or_else(|| p.err("bogus protocol"))?;
    let (numeric, capacity) =
        base64::parse_server_yxx(p.get(5)?).ok_or_else(|| p.err("bogus numeric mask"))?;
    let flags = p
        .get(6)?
        .strip_prefix('+')
        .map(ServerFlags::parse)
        .unwrap_or_default();
    Ok(ServerIntro {
        name: p.get(0)?.to_string(),
        hops: parse_u32(p.get(1)?).ok_or_else(|| p.err("bad hop count"))?,
        start_ts: p.u64(2)?,
        link_ts: p.u64(3)?,
        bursting,
        protocol,
        numeric,
        capacity,
        flags,
        description: p.get(line.params.len() - 1)?.to_string(),
    })
}

/// `N` introduction: ip, numeric and realname are always the last three parameters; the umode string is the 6th
/// parameter when it starts with `+`, and its arguments fill the gap (`ircd/s_user.c:540-568`). `r` and `z` take
/// the next argument in letter order when there is one (`set_user_mode`, `ircd/s_user.c:1156-1167`).
fn parse_nick_intro(p: &Params) -> Result<NickIntro, ParseError> {
    p.need(8)?;
    let n = p.p.len();
    let (umodes, account, fingerprint) = if n > 8 && p.get(5)?.starts_with('+') {
        let letters = p.get(5)?;
        let mut args = p.p[6..n - 3].iter();
        let (mut account, mut fingerprint) = (None, None);
        for c in letters.chars() {
            match c {
                'r' => {
                    if let Some(a) = args.next() {
                        account = Some(AccountArg::parse(a).ok_or_else(|| p.err("bad account"))?);
                    }
                }
                'z' => fingerprint = args.next().cloned(),
                _ => {}
            }
        }
        if args.next().is_some() {
            return Err(p.err("extra umode arguments"));
        }
        let umodes = Umodes::from_letters(letters);
        if umodes.has('r') && account.is_none() {
            return Err(p.err("+r without account"));
        }
        (umodes, account, fingerprint)
    } else if n == 8 {
        (Umodes::default(), None, None)
    } else {
        return Err(p.err("umode string expected"));
    };
    Ok(NickIntro {
        nick: p.get(0)?.to_string(),
        hops: parse_u32(p.get(1)?).ok_or_else(|| p.err("bad hop count"))?,
        ts: p.u64(2)?,
        user: p.get(3)?.to_string(),
        host: p.get(4)?.to_string(),
        umodes,
        account,
        fingerprint,
        ip: base64::decode_ip(p.get(n - 3)?).ok_or_else(|| p.err("bad base64 ip"))?,
        numeric: p.client(n - 2)?,
        realname: p.get(n - 1)?.to_string(),
    })
}

/// Channel mode letters that take an argument when set (`b k l o v A U`) or removed (`b k o v A U`).
fn takes_arg(c: char, add: bool) -> bool {
    match c {
        'b' | 'k' | 'o' | 'v' | 'A' | 'U' => true,
        'l' => add,
        _ => false,
    }
}

/// Parses `<modes> <args...>` starting at parameter `at`; returns the changes and the unused parameters.
fn parse_chan_modes<'a>(
    p: &Params<'a>,
    at: usize,
) -> Result<(Vec<ChanModeChange>, &'a [String]), ParseError> {
    let modes = p.get(at)?;
    let mut args = p.p[at + 1..].iter();
    let mut used = 0;
    let mut add = true;
    let mut changes = Vec::new();
    for c in modes.chars() {
        match c {
            '+' => add = true,
            '-' => add = false,
            c => {
                let arg = if takes_arg(c, add) {
                    used += 1;
                    Some(
                        args.next()
                            .ok_or_else(|| p.err("mode argument missing"))?
                            .as_str(),
                    )
                } else {
                    None
                };
                let mode = match (c, arg) {
                    ('l', Some(a)) => {
                        ChanMode::Limit(Some(parse_u32(a).ok_or_else(|| p.err("bad limit"))?))
                    }
                    ('l', None) => ChanMode::Limit(None),
                    ('k', Some(a)) => ChanMode::Key(a.to_string()),
                    ('b', Some(a)) => ChanMode::Ban(a.to_string()),
                    ('A', Some(a)) => ChanMode::Apass(a.to_string()),
                    ('U', Some(a)) => ChanMode::Upass(a.to_string()),
                    ('v', Some(a)) => ChanMode::Voice(
                        ClientNumeric::parse(a).ok_or_else(|| p.err("bad numeric"))?,
                    ),
                    ('o', Some(a)) => {
                        let (num, level) = match a.split_once(':') {
                            Some((n, l)) => (
                                n,
                                Some(
                                    u16::try_from(
                                        parse_u64(l).ok_or_else(|| p.err("bad op level"))?,
                                    )
                                    .map_err(|_| p.err("bad op level"))?,
                                ),
                            ),
                            None => (a, None),
                        };
                        ChanMode::Op(
                            ClientNumeric::parse(num).ok_or_else(|| p.err("bad numeric"))?,
                            level,
                        )
                    }
                    (c, _) => ChanMode::Flag(c),
                };
                changes.push(ChanModeChange { add, mode });
            }
        }
    }
    Ok((changes, &p.p[at + 1 + used..]))
}

/// `BURST` (`ircd/m_burst.c:208-560`): parameters after the timestamp are a mode block (`+`, with `l`/`k`/`A`/`U`
/// arguments), a ban list (`%`) or a member list.
fn parse_burst(p: &Params) -> Result<Burst, ParseError> {
    p.need(2)?;
    let channel = p.get(0)?.to_string();
    if !channel.starts_with('#') {
        // `IsChannelName` and a global channel; `&` channels never cross a link.
        return Err(p.err("invalid channel name in BURST"));
    }
    let ts = p.u64(1)?;
    let mut burst = Burst {
        channel,
        ts,
        modes: None,
        members: Vec::new(),
        bans: Vec::new(),
    };
    let mut i = 2;
    while i < p.p.len() {
        let param = p.get(i)?;
        if let Some(letters) = param.strip_prefix('+') {
            let mut modes = BurstModes::default();
            for c in letters.chars() {
                let mut next = || {
                    i += 1;
                    p.get(i)
                };
                match c {
                    'l' => {
                        modes.limit = Some(parse_u32(next()?).ok_or_else(|| p.err("bad limit"))?)
                    }
                    'k' => modes.key = Some(next()?.to_string()),
                    'A' => modes.apass = Some(next()?.to_string()),
                    'U' => modes.upass = Some(next()?.to_string()),
                    '-' | '+' => return Err(p.err("invalid mode string in BURST")),
                    c => modes.flags.push(c),
                }
            }
            burst.modes = Some(modes);
        } else if let Some(bans) = param.strip_prefix('%') {
            burst.bans.extend(
                bans.split(' ')
                    .filter(|s| !s.is_empty())
                    .map(str::to_string),
            );
        } else {
            parse_burst_members(p, param, &mut burst.members)?;
        }
        i += 1;
    }
    Ok(burst)
}

/// A member list `num[:spec],num[:spec],...` with `ms_burst`'s specifier rules (`ircd/m_burst.c:440-505`): a
/// specifier applies to its member and the following ones; `o` is level 999; the first digit-only specifier, and
/// any digits after `v`, are absolute levels; later digit-only specifiers are increments.
fn parse_burst_members(
    p: &Params,
    list: &str,
    out: &mut Vec<BurstMember>,
) -> Result<(), ParseError> {
    // (op, voice) of the current specifier; `oplevel` -1 means "next digits are absolute".
    let (mut op, mut voice) = (false, false);
    let mut oplevel: i32 = -1;
    for item in list.split(',').filter(|s| !s.is_empty()) {
        let (num, spec) = match item.split_once(':') {
            Some((n, s)) => (n, Some(s)),
            None => (item, None),
        };
        if let Some(spec) = spec {
            let mut needs_reset = true;
            let mut chars = spec.chars().peekable();
            while let Some(c) = chars.next() {
                match c {
                    'o' => {
                        oplevel = i32::from(MAX_OPLEVEL);
                        if needs_reset {
                            voice = false;
                            needs_reset = false;
                        }
                        op = true;
                        if chars.peek() == Some(&'v') {
                            voice = true;
                            chars.next();
                        }
                    }
                    'v' => {
                        if needs_reset {
                            op = false;
                            needs_reset = false;
                        }
                        voice = true;
                        oplevel = -1;
                    }
                    d if d.is_ascii_digit() => {
                        let mut incr = d.to_digit(10).unwrap_or(0) as i32;
                        while let Some(n) = chars.peek().and_then(|c| c.to_digit(10)) {
                            incr = incr.saturating_mul(10).saturating_add(n as i32);
                            chars.next();
                        }
                        if oplevel == -1 {
                            if needs_reset {
                                voice = false;
                                needs_reset = false;
                            }
                            oplevel = 0;
                        }
                        op = true;
                        oplevel = oplevel.saturating_add(incr);
                        if oplevel > i32::from(MAX_OPLEVEL) {
                            return Err(p.err("invalid cumulative oplevel"));
                        }
                    }
                    _ => return Err(p.err("invalid flag in nick part of burst")),
                }
            }
        }
        let numeric = ClientNumeric::parse(num).ok_or_else(|| p.err("bad member numeric"))?;
        out.push(BurstMember {
            numeric,
            op: op.then(|| {
                u16::try_from(oplevel.clamp(0, i32::from(MAX_OPLEVEL))).unwrap_or(MAX_OPLEVEL)
            }),
            voice,
        });
    }
    Ok(())
}

/// `GLINE` (`ircd/m_gline.c` `ms_gline`): `<target> [!][+-><]<mask>`, then by count: `<lastmod>`;
/// `<expire> <lastmod>`; `<expire> <lastmod> <lifetime|reason>`; `<expire> <lastmod> <lifetime> <reason>`. A third
/// value is the reason when written as a trailing parameter or not a number, else the lifetime.
fn parse_gline(p: &Params, trailing: bool) -> Result<Gline, ParseError> {
    p.need(2)?;
    let mut mask = p.get(1)?;
    let force = match mask.strip_prefix('!') {
        Some(m) => {
            mask = m;
            true
        }
        None => false,
    };
    let action = match mask.as_bytes().first() {
        Some(b'+') => GlineAction::Activate,
        Some(b'-') => GlineAction::Deactivate,
        Some(b'>') => GlineAction::LocalActivate,
        Some(b'<') => GlineAction::LocalDeactivate,
        _ => GlineAction::Modify,
    };
    if action != GlineAction::Modify {
        mask = &mask[1..];
    }
    if mask.is_empty() {
        return Err(p.err("empty mask"));
    }
    let rest = &p.p[2..];
    let (mut expire, mut lastmod, mut lifetime, mut reason) = (None, None, None, None);
    match rest.len() {
        0 => {}
        1 => lastmod = Some(p.u64(2)?),
        n => {
            expire = Some(p.u64(2)?);
            lastmod = Some(p.u64(3)?);
            if n == 3 {
                match parse_u64(&rest[2]) {
                    Some(v) if !trailing => lifetime = Some(v),
                    _ => reason = Some(rest[2].clone()),
                }
            } else if n >= 4 {
                lifetime = Some(p.u64(4)?);
                reason = Some(rest[n - 1].clone());
            }
        }
    }
    Ok(Gline {
        target: p.get(0)?.to_string(),
        force,
        action,
        mask: mask.to_string(),
        expire,
        lastmod,
        lifetime,
        reason,
    })
}

#[cfg(test)]
mod tests;
