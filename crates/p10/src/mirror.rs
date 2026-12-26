//! A model of what the P10 peer believes: its servers and users, ours as we introduced them, channels, G-lines,
//! jupes and network config (p10-border.md §4.1, §4.2).
//!
//! Every message crossing the link is applied here with ircu2's *receive* semantics, whichever way it went: the
//! peer's own lines (it applied them before sending) and ours (it applies them when they arrive). For crossing
//! messages the order is unknowable; the rules below are chosen so both orders end in the same state where ircu2's
//! do (the lower channel timestamp wins and wipes, equal timestamps merge, newer ones add members only; the nick
//! collision rule is symmetric). [`crate::diff`] then compares the mirror with the mesh projection and sends what
//! closes the gap, applying each line it sends here too.
//!
//! Deliberate simplifications, each corrected by the next diff rather than modelled:
//! - Net Rider kicks are not predicted; the side that kicks sends `K` lines, which are applied.
//! - Mode bounces of a `MODE`/`KICK` of ours by a user not opped on the peer are predicted (the change is not
//!   applied); the peer's bounce lines are applied when they come back. The peer's own `MODE`/`KICK` is applied as
//!   it is: its server applied it before relaying it, and the diff bounces what the mesh refused.
//! - Empty channels are dropped at once (no zannels), unless they have an admin pass (`+A`).
//! - Hidden (`+D`) membership and op levels beyond the stored number are not modelled.
//!
//! Zombies are modelled for our users only ([`MChannel::zombies`]): a `KICK` of one of our members that does not come
//! from the member's own server (or a server between it and us) leaves the member a zombie (`make_zombie`,
//! `ircd/channel.c`), which still keeps the channel and its timestamp alive, until the member's `PART` (its server's
//! acknowledgement), `QUIT` or `JOIN` takes it off.

use std::collections::{BTreeMap, BTreeSet};
use std::net::IpAddr;

use ircu3_core::event::SilenceChange;
use ircu3_core::p10::strict;
use ircu3_core::rules::{casefold_rfc1459, mask_matches_folded};
use ircu3_core::silence;

/// The most bans a channel keeps: core's hard ceiling (`rules::LIST_CEILING`, a mesh deviation: ircu2 limits no
/// server's bans), so the mirror holds what the mesh holds.
const MAX_BANS: usize = ircu3_core::rules::LIST_CEILING;
use serde::{Deserialize, Serialize};

use crate::base64::{ClientNumeric, ServerNumeric};
use crate::parse::{
    AccountArg, Body, Burst, ChanMode, ChanModeChange, GlineAction, MAX_OPLEVEL, Message,
    ServerFlags, ServerIntro, Source, Umodes,
};

/// The mesh's text of a P10 IP (`User::ip`, `P10Op::Nick::ip`): `""` for the unknown address (`0.0.0.0`, P10
/// `AAAAAA`), else the address.
pub fn ip_text(ip: IpAddr) -> String {
    if ip.is_unspecified() {
        String::new()
    } else {
        ip.to_string()
    }
}

/// The updates of a `U` line's list (`[+|-][~]mask,…`, `apply_silence`, `m_silence.c` 62-105): `+` by default, `~`
/// kept on the mask for an exception; empty masks are dropped.
pub fn silence_changes(masks: &str) -> Vec<SilenceChange> {
    masks
        .split(',')
        .filter_map(|m| {
            let (on, mask) = match m.strip_prefix('-') {
                Some(rest) => (false, rest),
                None => (true, m.strip_prefix('+').unwrap_or(m)),
            };
            (!mask.is_empty() && mask != "~").then(|| SilenceChange {
                mask: mask.to_string(),
                on,
            })
        })
        .collect()
}

/// A server the peer knows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MServer {
    pub name: String,
    /// `None` for the peer itself (our direct link) and for us.
    pub uplink: Option<ServerNumeric>,
    pub hops: u32,
    pub link_ts: u64,
    pub protocol: u32,
    pub flags: ServerFlags,
    pub bursting: bool,
    pub description: String,
}

/// A user the peer knows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MUser {
    pub nick: String,
    /// Nick timestamp, seconds.
    pub ts: u64,
    pub user: String,
    pub host: String,
    pub ip: IpAddr,
    pub umodes: Umodes,
    pub account: Option<AccountArg>,
    pub realname: String,
    pub away: Option<String>,
    /// Casefolded names of the channels the user is on.
    pub channels: BTreeSet<String>,
    /// The user's SILENCE list as the peer holds it (entries as `silence::update` keeps them, `~` for an
    /// exception): what `U` lines told it, applied as `forward_silences` does for a remote user (`m_silence.c`).
    #[serde(default)]
    pub silence: Vec<String>,
}

/// A channel member's status.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MMember {
    /// Op level when opped.
    pub op: Option<u16>,
    pub voice: bool,
}

/// Channel modes.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct MModes {
    /// Simple modes (`s p m t i n r D R c C u M Z` and unknown letters).
    pub flags: BTreeSet<char>,
    pub limit: Option<u32>,
    pub key: Option<String>,
    pub apass: Option<String>,
    pub upass: Option<String>,
}

/// A channel's topic.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MTopic {
    pub text: String,
    pub setter: String,
    pub ts: u64,
}

/// A channel the peer knows.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MChannel {
    /// The name as first seen.
    pub name: String,
    /// Creation timestamp; 0 is "unknown" (a `J` without a timestamp created it).
    pub ts: u64,
    pub modes: MModes,
    pub members: BTreeMap<ClientNumeric, MMember>,
    /// Our users kicked here whose own server has not acknowledged the kick with a `PART` yet: no members (they see
    /// and do nothing on the channel), but they keep it from being empty (`make_zombie`, `ircd/channel.c`).
    #[serde(default)]
    pub zombies: BTreeSet<ClientNumeric>,
    /// The zombies that were operators: a zombie keeps its membership's status, and a server takes a `MODE` or `KICK`
    /// from it as from an operator (`find_member_link` returns a zombie's membership, `ircd/channel.c`; `ms_mode`,
    /// `ircd/m_mode.c` 232; `ms_kick`, `ircd/m_kick.c` 236), until a `CLEARMODE o` (`do_clearmode` clears every
    /// member's).
    #[serde(default)]
    pub zombie_ops: BTreeSet<ClientNumeric>,
    /// Ban masks in the order set.
    pub bans: Vec<String>,
    pub topic: Option<MTopic>,
}

impl MChannel {
    /// Whether the channel has neither members nor zombies (ircu2's `chptr->users == 0`).
    pub fn is_empty(&self) -> bool {
        self.members.is_empty() && self.zombies.is_empty()
    }
}

/// A global G-line.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MGline {
    pub mask: String,
    pub active: bool,
    /// Absolute expiry, seconds.
    pub expire: u64,
    pub lastmod: u64,
    pub lifetime: Option<u64>,
    pub reason: String,
}

/// A global jupe.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MJupe {
    pub server: String,
    pub active: bool,
    /// Absolute expiry, seconds.
    pub expire: u64,
    pub lastmod: u64,
    pub reason: String,
}

/// What applying a message did besides the obvious.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Effect {
    /// The message changed nothing: stale, unknown target, refused or bounced.
    Ignored(&'static str),
    /// A user removed as a side effect: a nick collision, a numeric ghost or a server split.
    Removed {
        numeric: ClientNumeric,
        reason: String,
    },
    /// A server removed by a SQUIT (with its users, reported as `Removed`).
    ServerGone(ServerNumeric),
    /// The peer squit our own server: the link is closing.
    LinkSquit,
}

/// The peer's view of the network.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Mirror {
    /// Our server: its numeric and name.
    pub our: ServerNumeric,
    pub our_name: String,
    /// The peer (our direct link) once its SERVER line is applied.
    pub peer: Option<ServerNumeric>,
    /// Every server the peer knows except ours.
    pub servers: BTreeMap<ServerNumeric, MServer>,
    /// The servers we introduced behind ours (the mesh's member servers and its Hydra server, p10-border.md
    /// "Presentation to P10"), as the peer knows them.
    #[serde(default)]
    pub ours: BTreeMap<ServerNumeric, MServer>,
    pub users: BTreeMap<ClientNumeric, MUser>,
    /// Casefolded nick to numeric.
    pub nicks: BTreeMap<String, ClientNumeric>,
    /// Casefolded name to channel.
    pub channels: BTreeMap<String, MChannel>,
    /// Casefolded mask to G-line.
    pub glines: BTreeMap<String, MGline>,
    /// Lowercased server name to jupe.
    pub jupes: BTreeMap<String, MJupe>,
    /// Network config: key to (timestamp, value).
    pub config: BTreeMap<String, (u64, String)>,
}

/// User modes a server-sourced `+o`/`-o` or `+x` from `OPMODE` may set (P11.md §7.10).
const USER_OPMODES: &[&str] = &["+o", "-o", "+x"];

impl Mirror {
    pub fn new(our: ServerNumeric, our_name: &str) -> Mirror {
        Mirror {
            our,
            our_name: our_name.to_string(),
            peer: None,
            servers: BTreeMap::new(),
            ours: BTreeMap::new(),
            users: BTreeMap::new(),
            nicks: BTreeMap::new(),
            channels: BTreeMap::new(),
            glines: BTreeMap::new(),
            jupes: BTreeMap::new(),
            config: BTreeMap::new(),
        }
    }

    /// Whether `n` is one of our users: a user of our server or of a server we introduced.
    pub fn is_ours(&self, n: ClientNumeric) -> bool {
        self.is_our_server(n.server)
    }

    /// Whether `s` is our server or one we introduced behind it.
    pub fn is_our_server(&self, s: ServerNumeric) -> bool {
        s == self.our || self.ours.contains_key(&s)
    }

    /// The server we introduced named `name` (case-insensitive) or with that numeric.
    pub fn find_ours(&self, name_or_numeric: &str) -> Option<ServerNumeric> {
        if let Some(n) = ServerNumeric::parse(name_or_numeric).filter(|n| self.ours.contains_key(n))
        {
            return Some(n);
        }
        self.ours
            .iter()
            .find(|(_, s)| s.name.eq_ignore_ascii_case(name_or_numeric))
            .map(|(n, _)| *n)
    }

    /// The user holding `nick`, casefolded.
    pub fn find_nick(&self, nick: &str) -> Option<ClientNumeric> {
        self.nicks.get(&casefold_rfc1459(nick)).copied()
    }

    pub fn channel(&self, name: &str) -> Option<&MChannel> {
        self.channels.get(&casefold_rfc1459(name))
    }

    /// The server named `name` (case-insensitive) or with that numeric.
    pub fn find_server(&self, name_or_numeric: &str) -> Option<ServerNumeric> {
        if let Some(n) =
            ServerNumeric::parse(name_or_numeric).filter(|n| self.servers.contains_key(n))
        {
            return Some(n);
        }
        self.servers
            .iter()
            .find(|(_, s)| s.name.eq_ignore_ascii_case(name_or_numeric))
            .map(|(n, _)| *n)
    }

    /// Whether a user is opped on a channel.
    pub fn is_op(&self, channel: &str, user: ClientNumeric) -> bool {
        self.channel(channel).is_some_and(|c| {
            c.members.get(&user).is_some_and(|m| m.op.is_some())
                || (c.zombies.contains(&user) && c.zombie_ops.contains(&user))
        })
    }

    /// Applies one message with ircu2's receive semantics. `now` is the current time in seconds (relative G-line
    /// and jupe expiry, CREATE's lag check).
    pub fn apply(&mut self, m: &Message, now: u64) -> Vec<Effect> {
        let mut fx = Vec::new();
        match &m.body {
            Body::Server(si) => self.apply_server(m.source, si, &mut fx),
            Body::Squit {
                server, link_ts, ..
            } => self.apply_squit(server, *link_ts, &mut fx),
            Body::EndOfBurst => {
                if let Some(s) = m.source.map(|s| s.server()) {
                    if let Some(s) = self.servers.get_mut(&s) {
                        s.bursting = false;
                    } else if let Some(s) = self.ours.get_mut(&s) {
                        s.bursting = false;
                    }
                }
            }
            Body::Nick(ni) => self.apply_nick_intro(ni, &mut fx),
            Body::NickChange { nick, ts } => match m.source {
                Some(Source::User(u)) => self.apply_nick_change(u, nick, *ts, &mut fx),
                _ => fx.push(Effect::Ignored("nick change from a server")),
            },
            Body::Quit { .. } => match m.source {
                Some(Source::User(u)) => self.remove_user(u),
                _ => fx.push(Effect::Ignored("server QUIT")),
            },
            Body::Kill { target, .. } => {
                if !self.users.contains_key(target) {
                    fx.push(Effect::Ignored("kill target unknown"));
                }
                self.remove_user(*target);
            }
            Body::Away { message } => match m.source.and_then(|s| self.source_user(s)) {
                Some(u) => u.away = message.clone(),
                None => fx.push(Effect::Ignored("away from unknown user")),
            },
            Body::Account {
                target,
                account,
                id,
                flags,
            } => self.apply_account(*target, account, *id, *flags, &mut fx),
            Body::UserMode { nick, modes } => self.apply_user_mode(m.source, nick, modes, &mut fx),
            // Only a server's (`ms_opmode` takes the channel path for a user's); `+x` only with an account
            // (`IsAccount(dptr)`). Only the user's own server applies it; the others learn the change from that
            // server's `M` (`send_umode_out`). So the peer's own user changes here, as the peer predicts its own
            // server's `M`, but one of ours does not: the peer sees it once our diff sends the `M`.
            Body::UserOpmode { target, mode } => {
                let ours = self.is_ours(*target);
                match self.users.get_mut(target) {
                    Some(u)
                        if USER_OPMODES.contains(&mode.as_str())
                            && matches!(m.source, Some(Source::Server(_)))
                            && (mode != "+x" || u.account.is_some()) =>
                    {
                        if !ours {
                            let on = mode.starts_with('+');
                            u.umodes.set(mode.chars().nth(1).unwrap_or('o'), on);
                        }
                    }
                    _ => fx.push(Effect::Ignored("user opmode")),
                }
            }
            // `ms_silence` (`m_silence.c` 321-333): the source user's list takes the updates (a server's is a
            // protocol violation); the target (`*` or the user a silence is sent back to) only routes the line.
            Body::Silence { masks, .. } => match m.source.and_then(|s| self.source_user(s)) {
                Some(u) => {
                    u.silence = silence::update_remote(&u.silence, &silence_changes(masks)).list;
                }
                None => fx.push(Effect::Ignored("silence from unknown user")),
            },
            Body::Burst(b) => self.apply_burst(b),
            Body::Create { channels, ts } => match m.source {
                Some(Source::User(u)) if self.users.contains_key(&u) => {
                    for c in channels {
                        self.apply_create(u, c, *ts, now, &mut fx);
                    }
                }
                _ => fx.push(Effect::Ignored("create from unknown user")),
            },
            Body::Join { channels, ts } => match m.source {
                Some(Source::User(u)) if self.users.contains_key(&u) => {
                    for c in channels {
                        if c == "0" {
                            self.part_all(u);
                        } else {
                            self.apply_join(u, c, *ts);
                        }
                    }
                }
                _ => fx.push(Effect::Ignored("join from unknown user")),
            },
            Body::Part { channels, .. } => match m.source {
                Some(Source::User(u)) => {
                    for c in channels {
                        self.remove_member(&casefold_rfc1459(c), u);
                    }
                }
                _ => fx.push(Effect::Ignored("part from a server")),
            },
            Body::Kick {
                channel, target, ..
            } => {
                let key = casefold_rfc1459(channel);
                let allowed = match m.source {
                    Some(Source::Server(_)) | None => true,
                    // The peer's own kick is applied: its server took it before relaying it (`ms_kick` relays only
                    // what it does not bounce, `m_kick.c` 236-260), whatever our lines on the way changed since. Ours
                    // the peer bounces when our user is not opped there (P11.md §8.5; ircu2 exempts no channel
                    // service), but only for a victim from another direction than the kick's (`m_kick.c` 236-237,
                    // `cli_from(who) != cptr`): one of ours goes, op or not.
                    Some(Source::User(k)) => {
                        !self.is_ours(k) || self.is_op(channel, k) || self.is_ours(*target)
                    }
                };
                if !allowed {
                    fx.push(Effect::Ignored("kick by a non-op is bounced"));
                } else if self.kick_leaves_zombie(m.source, *target) {
                    self.make_zombie(&key, *target);
                } else {
                    self.remove_member(&key, *target);
                }
            }
            Body::Topic {
                channel,
                chan_ts,
                topic_ts,
                setter,
                text,
            } => {
                let who = setter.clone().unwrap_or_else(|| self.source_name(m.source));
                self.apply_topic(channel, *chan_ts, *topic_ts, who, text, now, &mut fx);
            }
            Body::Mode {
                channel,
                changes,
                ts,
            } => self.apply_mode(m.source, channel, changes, *ts, &mut fx),
            Body::Opmode { channel, changes } => {
                let key = casefold_rfc1459(channel);
                if let Some(chan) = self.channels.get_mut(&key) {
                    apply_changes(chan, changes);
                } else {
                    fx.push(Effect::Ignored("opmode on unknown channel"));
                }
            }
            Body::Clearmode { channel, letters } => self.apply_clearmode(channel, letters),
            Body::Destruct { channel, ts } => {
                let key = casefold_rfc1459(channel);
                if let Some(c) = self.channels.get(&key)
                    && c.is_empty()
                    && *ts <= c.ts
                {
                    self.channels.remove(&key);
                }
            }
            Body::Gline(g) => {
                // Global forms only; local ones (a server target, `>`/`<`) are not kept (p10-border.md §4.1).
                if g.target != "*"
                    || matches!(
                        g.action,
                        GlineAction::LocalActivate | GlineAction::LocalDeactivate
                    )
                {
                    fx.push(Effect::Ignored("local gline"));
                } else if let Some(lastmod) = g.lastmod {
                    let key = casefold_rfc1459(&g.mask);
                    let old = self.glines.get(&key).cloned();
                    if old.as_ref().is_some_and(|o| o.lastmod >= lastmod) {
                        fx.push(Effect::Ignored("gline not newer"));
                    } else {
                        let active = match g.action {
                            GlineAction::Activate => true,
                            GlineAction::Deactivate => false,
                            _ => old.as_ref().is_none_or(|o| o.active),
                        };
                        self.glines.insert(
                            key,
                            MGline {
                                mask: g.mask.clone(),
                                active,
                                expire: g
                                    .expire
                                    .map(|e| now.saturating_add(e))
                                    .or(old.as_ref().map(|o| o.expire))
                                    .unwrap_or(now),
                                lastmod,
                                lifetime: g.lifetime.or(old.as_ref().and_then(|o| o.lifetime)),
                                reason: g
                                    .reason
                                    .clone()
                                    .or(old.map(|o| o.reason))
                                    .unwrap_or_else(|| "No reason".into()),
                            },
                        );
                    }
                }
            }
            Body::Jupe(j) => {
                if j.target != "*" {
                    fx.push(Effect::Ignored("local jupe"));
                } else {
                    let key = j.server.to_ascii_lowercase();
                    if self.jupes.get(&key).is_some_and(|o| o.lastmod >= j.lastmod) {
                        fx.push(Effect::Ignored("jupe not newer"));
                    } else {
                        self.jupes.insert(
                            key,
                            MJupe {
                                server: j.server.clone(),
                                active: j.active,
                                expire: now.saturating_add(j.expire),
                                lastmod: j.lastmod,
                                reason: j.reason.clone(),
                            },
                        );
                    }
                }
            }
            Body::Config { ts, key, value } => {
                if self.config.get(key).is_some_and(|(t, _)| t >= ts) {
                    fx.push(Effect::Ignored("config not newer"));
                } else {
                    match value {
                        Some(v) => {
                            self.config.insert(key.clone(), (*ts, v.clone()));
                        }
                        None => {
                            self.config.remove(key);
                        }
                    }
                }
            }
            // Messages and queries change no state.
            Body::Pass { .. }
            | Body::Error { .. }
            | Body::EobAck
            | Body::Ping { .. }
            | Body::Pong { .. }
            | Body::Invite { .. }
            | Body::Privmsg { .. }
            | Body::Notice { .. }
            | Body::Wallchops { .. }
            | Body::Wallvoices { .. }
            | Body::Wallops { .. }
            | Body::Wallusers { .. }
            | Body::Desynch { .. }
            | Body::Settime { .. }
            | Body::Numeric { .. }
            | Body::Sline(_)
            | Body::Other { .. } => {}
        }
        fx
    }

    fn source_user(&mut self, s: Source) -> Option<&mut MUser> {
        match s {
            Source::User(u) => self.users.get_mut(&u),
            Source::Server(_) => None,
        }
    }

    /// The name of a source: a user's nick or a server's name.
    pub fn source_name(&self, s: Option<Source>) -> String {
        match s {
            Some(Source::User(u)) => self
                .users
                .get(&u)
                .map(|u| u.nick.clone())
                .unwrap_or_default(),
            Some(Source::Server(s)) if s == self.our => self.our_name.clone(),
            Some(Source::Server(s)) => self
                .servers
                .get(&s)
                .or_else(|| self.ours.get(&s))
                .map(|s| s.name.clone())
                .unwrap_or_default(),
            None => String::new(),
        }
    }

    fn apply_server(&mut self, source: Option<Source>, si: &ServerIntro, fx: &mut Vec<Effect>) {
        // check_loop_and_lh (ircd/m_server.c:123-433): our own name or numeric, or a numeric already in use by
        // another name, is refused.
        // Our own lines: a server we introduce behind ours.
        if let Some(Source::Server(s)) = source
            && self.is_our_server(s)
        {
            self.ours.insert(
                si.numeric,
                MServer {
                    name: si.name.clone(),
                    uplink: Some(s),
                    hops: si.hops,
                    link_ts: si.link_ts,
                    protocol: si.protocol,
                    flags: si.flags.clone(),
                    bursting: si.bursting,
                    description: si.description.clone(),
                },
            );
            return;
        }
        if self.is_our_server(si.numeric)
            || si.name.eq_ignore_ascii_case(&self.our_name)
            || self
                .ours
                .values()
                .any(|s| s.name.eq_ignore_ascii_case(&si.name))
        {
            fx.push(Effect::Ignored("server collides with us"));
            return;
        }
        if let Some(old) = self.servers.get(&si.numeric)
            && !old.name.eq_ignore_ascii_case(&si.name)
        {
            fx.push(Effect::Ignored("numeric collision"));
            return;
        }
        if self
            .servers
            .iter()
            .any(|(n, s)| *n != si.numeric && s.name.eq_ignore_ascii_case(&si.name))
        {
            fx.push(Effect::Ignored("server already exists"));
            return;
        }
        let uplink = match source {
            Some(s) => Some(s.server()),
            None => {
                self.peer = Some(si.numeric);
                None
            }
        };
        self.servers.insert(
            si.numeric,
            MServer {
                name: si.name.clone(),
                uplink,
                hops: si.hops,
                link_ts: si.link_ts,
                protocol: si.protocol,
                flags: si.flags.clone(),
                bursting: si.bursting,
                description: si.description.clone(),
            },
        );
    }

    fn apply_squit(&mut self, server: &str, link_ts: u64, fx: &mut Vec<Effect>) {
        if server.eq_ignore_ascii_case(&self.our_name)
            || ServerNumeric::parse(server) == Some(self.our)
        {
            fx.push(Effect::LinkSquit);
            return;
        }
        // One of the servers we introduced: it goes with its users (ours are introduced by the mesh alone, so the
        // next diff brings it back unless the mesh dropped it too).
        if let Some(target) = self.find_ours(server) {
            if link_ts != 0 && self.ours.get(&target).is_some_and(|s| s.link_ts != link_ts) {
                fx.push(Effect::Ignored("squit with a stale link timestamp"));
                return;
            }
            let users: Vec<ClientNumeric> = self
                .users
                .keys()
                .filter(|u| u.server == target)
                .copied()
                .collect();
            for u in users {
                self.remove_user(u);
                fx.push(Effect::Removed {
                    numeric: u,
                    reason: "*.net *.split".into(),
                });
            }
            self.ours.remove(&target);
            fx.push(Effect::ServerGone(target));
            return;
        }
        let Some(target) = self.find_server(server) else {
            fx.push(Effect::Ignored("squit of unknown server"));
            return;
        };
        // A timestamp that is not the server's is a stale duplicate; 0 forces (P11.md §6.1).
        if link_ts != 0
            && self
                .servers
                .get(&target)
                .is_some_and(|s| s.link_ts != link_ts)
        {
            fx.push(Effect::Ignored("squit with a stale link timestamp"));
            return;
        }
        let mut gone = BTreeSet::from([target]);
        loop {
            let more: Vec<ServerNumeric> = self
                .servers
                .iter()
                .filter(|(n, s)| !gone.contains(n) && s.uplink.is_some_and(|u| gone.contains(&u)))
                .map(|(n, _)| *n)
                .collect();
            if more.is_empty() {
                break;
            }
            gone.extend(more);
        }
        let users: Vec<ClientNumeric> = self
            .users
            .keys()
            .filter(|u| gone.contains(&u.server))
            .copied()
            .collect();
        for u in users {
            self.remove_user(u);
            fx.push(Effect::Removed {
                numeric: u,
                reason: "*.net *.split".into(),
            });
        }
        for s in gone {
            self.servers.remove(&s);
            if self.peer == Some(s) {
                self.peer = None;
            }
            fx.push(Effect::ServerGone(s));
        }
    }

    /// The nick collision of `ms_nick` (`ircd/m_nick.c:408-495`, P11.md §14.1) between an incoming claim (`ts`,
    /// `user`, `ip`) and the holder `old`: whether the incoming one and the holder die, and the kill reason. The rule
    /// is core's `strict::nick_collision` (the mesh's apply of the same `Nick`/`NickChange` decides with
    /// the same function, so the mesh and the peer agree).
    fn collision(ts: u64, user: &str, ip: IpAddr, old: &MUser) -> (bool, bool, &'static str) {
        let (ip, old_ip) = (ip_text(ip), ip_text(old.ip));
        let new = strict::NickClaim {
            ts,
            ident: user,
            ip: &ip,
        };
        let held = strict::NickClaim {
            ts: old.ts,
            ident: &old.user,
            ip: &old_ip,
        };
        let reason = if strict::differ(new, held) {
            "overruled by older nick"
        } else {
            "nick collision from same user@host"
        };
        let (new_dies, old_dies) = match strict::nick_collision(new, held) {
            strict::Collision::NewDies => (true, false),
            strict::Collision::OldDies => (false, true),
            strict::Collision::BothDie => (true, true),
        };
        (new_dies, old_dies, reason)
    }

    fn apply_nick_intro(&mut self, ni: &crate::parse::NickIntro, fx: &mut Vec<Effect>) {
        // A numeric already in use exits the old occupant (SetRemoteNumNick, ircd/numnicks.c:340-350).
        if self.users.contains_key(&ni.numeric) {
            self.remove_user(ni.numeric);
            fx.push(Effect::Removed {
                numeric: ni.numeric,
                reason: "Numeric nick collision (Ghost)".into(),
            });
        }
        if let Some(old) = self.find_nick(&ni.nick) {
            let (new_dies, old_dies, reason) =
                Mirror::collision(ni.ts, &ni.user, ni.ip, &self.users[&old]);
            if old_dies {
                self.remove_user(old);
                fx.push(Effect::Removed {
                    numeric: old,
                    reason: reason.into(),
                });
            }
            if new_dies {
                fx.push(Effect::Removed {
                    numeric: ni.numeric,
                    reason: reason.into(),
                });
                return;
            }
        }
        self.nicks.insert(casefold_rfc1459(&ni.nick), ni.numeric);
        self.users.insert(
            ni.numeric,
            MUser {
                nick: ni.nick.clone(),
                ts: ni.ts,
                user: ni.user.clone(),
                host: ni.host.clone(),
                ip: ni.ip,
                umodes: ni.umodes.clone(),
                account: ni.account.clone(),
                realname: ni.realname.clone(),
                away: None,
                channels: BTreeSet::new(),
                silence: Vec::new(),
            },
        );
    }

    fn apply_nick_change(&mut self, who: ClientNumeric, nick: &str, ts: u64, fx: &mut Vec<Effect>) {
        let Some(me) = self.users.get(&who).cloned() else {
            fx.push(Effect::Ignored("nick change of unknown user"));
            return;
        };
        if let Some(old) = self.find_nick(nick).filter(|o| *o != who) {
            let (new_dies, old_dies, reason) =
                Mirror::collision(ts, &me.user, me.ip, &self.users[&old]);
            if old_dies {
                self.remove_user(old);
                fx.push(Effect::Removed {
                    numeric: old,
                    reason: reason.into(),
                });
            }
            if new_dies {
                self.remove_user(who);
                fx.push(Effect::Removed {
                    numeric: who,
                    reason: reason.into(),
                });
                return;
            }
        }
        self.nicks.remove(&casefold_rfc1459(&me.nick));
        self.nicks.insert(casefold_rfc1459(nick), who);
        if let Some(u) = self.users.get_mut(&who) {
            u.nick = nick.to_string();
            u.ts = ts;
        }
    }

    fn apply_account(
        &mut self,
        target: ClientNumeric,
        account: &str,
        id: Option<u64>,
        flags: Option<u64>,
        fx: &mut Vec<Effect>,
    ) {
        let Some(u) = self.users.get_mut(&target) else {
            fx.push(Effect::Ignored("account for unknown user"));
            return;
        };
        match &mut u.account {
            // ms_account (ircd/m_account.c:133-161): the name never changes; an id is adopted only when none is
            // stored; flags are updated.
            Some(a) if a.name != account => fx.push(Effect::Ignored("account rename")),
            Some(a) => {
                if a.id.unwrap_or(0) == 0 {
                    a.id = id.or(a.id);
                }
                if flags.is_some() {
                    a.flags = flags;
                }
            }
            None => {
                u.account = Some(AccountArg {
                    name: account.to_string(),
                    id,
                    flags,
                });
                u.umodes.set('r', true);
            }
        }
    }

    fn apply_user_mode(
        &mut self,
        source: Option<Source>,
        nick: &str,
        modes: &str,
        fx: &mut Vec<Effect>,
    ) {
        let Some(target) = self.find_nick(nick) else {
            fx.push(Effect::Ignored("mode for unknown nick"));
            return;
        };
        // A user may only change its own modes (P11.md §7.3); a server may set any.
        if matches!(source, Some(Source::User(u)) if u != target) {
            fx.push(Effect::Ignored("mode for another user"));
            return;
        }
        let mut words = modes.split(' ');
        let letters = words.next().unwrap_or("");
        let mut args = words;
        let Some(u) = self.users.get_mut(&target) else {
            return;
        };
        let mut add = true;
        for c in letters.chars() {
            match c {
                '+' => add = true,
                '-' => add = false,
                // There is no -r and no -z (ircd/s_user.c:1156-1167).
                'r' => {
                    if add
                        && u.account.is_none()
                        && let Some(a) = args.next().and_then(|a| {
                            let mut parts = a.splitn(3, ':');
                            let name = parts.next()?.to_string();
                            let id = parts.next().and_then(|v| v.parse().ok());
                            let flags = parts.next().and_then(|v| v.parse().ok());
                            Some(AccountArg { name, id, flags })
                        })
                    {
                        u.account = Some(a);
                        u.umodes.set('r', true);
                    }
                }
                'z' => {
                    if add {
                        u.umodes.set('z', true);
                    }
                }
                c => u.umodes.set(c, add),
            }
        }
    }

    /// Removes a user from everything.
    pub fn remove_user(&mut self, n: ClientNumeric) {
        if let Some(u) = self.users.remove(&n) {
            if self.nicks.get(&casefold_rfc1459(&u.nick)) == Some(&n) {
                self.nicks.remove(&casefold_rfc1459(&u.nick));
            }
            for c in u.channels {
                self.drop_member(&c, n);
            }
        }
    }

    fn part_all(&mut self, u: ClientNumeric) {
        let chans: Vec<String> = self
            .users
            .get(&u)
            .map(|u| u.channels.iter().cloned().collect())
            .unwrap_or_default();
        for c in chans {
            self.remove_member(&c, u);
        }
    }

    /// Removes a membership; an empty channel goes unless it has an admin pass.
    pub fn remove_member(&mut self, key: &str, n: ClientNumeric) {
        if let Some(u) = self.users.get_mut(&n) {
            u.channels.remove(key);
        }
        self.drop_member(key, n);
    }

    fn drop_member(&mut self, key: &str, n: ClientNumeric) {
        if let Some(c) = self.channels.get_mut(key) {
            c.members.remove(&n);
            c.zombies.remove(&n);
            c.zombie_ops.remove(&n);
            if c.is_empty() && c.modes.apass.is_none() {
                self.channels.remove(key);
            }
        }
    }

    /// Whether a `KICK` from `source` leaves `target` a zombie here (`make_zombie`, `ircd/channel.c`): only one of our
    /// users, and only when no server on the way from the kicker's server to us is the target's own (that server
    /// removed it already and sends no `PART`). A kick from the peer's side always does: our `PART` acknowledges it.
    fn kick_leaves_zombie(&self, source: Option<Source>, target: ClientNumeric) -> bool {
        if !self.is_ours(target) {
            return false;
        }
        let mut cur = source.map(|s| s.server());
        for _ in 0..=self.ours.len() {
            let Some(s) = cur.filter(|s| self.is_our_server(*s)) else {
                break;
            };
            if s == target.server {
                return false;
            }
            if s == self.our {
                break;
            }
            cur = Some(self.ours.get(&s).and_then(|o| o.uplink).unwrap_or(self.our));
        }
        true
    }

    /// Turns `n`'s membership of `key` into a zombie; when only zombies would be left, `n` goes at once instead
    /// (`channel_all_zombies`, `ircd/channel.c:1552`).
    fn make_zombie(&mut self, key: &str, n: ClientNumeric) {
        let Some(c) = self.channels.get_mut(key) else {
            return;
        };
        let Some(status) = c.members.remove(&n) else {
            return;
        };
        if c.members.is_empty() {
            self.remove_member(key, n);
        } else {
            c.zombies.insert(n);
            if status.op.is_some() {
                c.zombie_ops.insert(n);
            } else {
                c.zombie_ops.remove(&n);
            }
        }
    }

    fn add_member(&mut self, key: &str, name: &str, ts: u64, n: ClientNumeric, status: MMember) {
        let chan = self
            .channels
            .entry(key.to_string())
            .or_insert_with(|| MChannel {
                name: name.to_string(),
                ts,
                modes: MModes::default(),
                members: BTreeMap::new(),
                zombies: BTreeSet::new(),
                zombie_ops: BTreeSet::new(),
                bans: Vec::new(),
                topic: None,
            });
        chan.members.insert(n, status);
        if let Some(u) = self.users.get_mut(&n) {
            u.channels.insert(key.to_string());
        }
    }

    /// `ms_burst` (`ircd/m_burst.c:208-560`) without the Net Rider kicks.
    fn apply_burst(&mut self, b: &Burst) {
        let key = casefold_rfc1459(&b.channel);
        let mut ts = b.ts;
        let zannel = b.modes.is_none() && b.members.is_empty() && b.bans.is_empty();
        let existing = self.channels.get(&key).map(|c| (c.ts, !c.is_empty()));
        // `creationtime` 0 means new or unknown (m_burst.c:228).
        let (mut ours, has_users) = existing.unwrap_or((0, false));
        if ours != 0 {
            // Zannel window (m_burst.c:230-275).
            if zannel {
                if ts < ours && ours <= ts + strict::ZANNEL_SLACK && has_users {
                    ts = ours;
                }
            } else if ours < ts && ts <= ours + strict::ZANNEL_SLACK && !has_users {
                ours = ts;
                if let Some(c) = self.channels.get_mut(&key) {
                    c.ts = ts;
                }
            }
        }
        let (set, wipeout) = if ours == 0 || ours > ts {
            (true, true)
        } else {
            (ours == ts, false)
        };
        if zannel && existing.is_none() {
            // An empty channel we do not keep: nothing to record.
            return;
        }
        let chan = self
            .channels
            .entry(key.clone())
            .or_insert_with(|| MChannel {
                name: b.channel.clone(),
                ts,
                modes: MModes::default(),
                members: BTreeMap::new(),
                zombies: BTreeSet::new(),
                zombie_ops: BTreeSet::new(),
                bans: Vec::new(),
                topic: None,
            });
        if wipeout {
            chan.ts = ts;
            chan.modes = MModes::default();
            chan.topic = None;
        }
        if set {
            if let Some(m) = &b.modes {
                chan.modes.flags.extend(m.flags.chars());
                // A lower limit already set wins (channel.c:2452-2456); so does a key that sorts first
                // (channel.c:2565-2570).
                if let Some(l) = m.limit
                    && chan.modes.limit.is_none_or(|old| l <= old)
                {
                    chan.modes.limit = Some(l);
                }
                if let Some(k) = &m.key
                    && chan
                        .modes
                        .key
                        .as_ref()
                        .is_none_or(|old| casefold_rfc1459(old) > casefold_rfc1459(k))
                {
                    chan.modes.key = Some(k.clone());
                }
                if m.apass.is_some() {
                    chan.modes.apass = m.apass.clone();
                }
                if m.upass.is_some() {
                    chan.modes.upass = m.upass.clone();
                }
            }
            // Bans (m_burst.c:378-432): an existing equal ban is kept; one covered by an existing (not wiped)
            // ban is dropped; existing bans the new one covers are removed. On wipeout every old ban not
            // repeated goes. As in core, a line counts at most `LIST_CEILING` bans and the channel keeps at most
            // that many; the old bans are casefolded once per line, so a line costs at
            // most its bans × the channel's bans matches (a real 512-byte line carries a few dozen bans).
            let mut old: Vec<(String, String, bool)> = chan
                .bans
                .drain(..)
                .map(|b| (casefold_rfc1459(&b), b, wipeout))
                .collect();
            let mut added = Vec::new();
            let mut added_folded = BTreeSet::new();
            for ban in b.bans.iter().take(MAX_BANS) {
                let fb = casefold_rfc1459(ban);
                let mut keep = true;
                for (fo, _, wiped) in old.iter_mut() {
                    let fo = &*fo;
                    if *fo == fb {
                        *wiped = false;
                        keep = false;
                        break;
                    } else if !*wiped && mask_matches_folded(fo, &fb) {
                        keep = false;
                        break;
                    } else if mask_matches_folded(&fb, fo) {
                        *wiped = true;
                    }
                }
                if keep && added_folded.insert(fb.clone()) {
                    added.push((fb, ban.clone()));
                }
            }
            chan.bans = old
                .into_iter()
                .filter(|(_, _, w)| !w)
                .map(|(_, b, _)| b)
                .collect();
            let room = MAX_BANS.saturating_sub(chan.bans.len());
            if added.len() > room {
                // Core adds in casefolded order (a `BTreeSet`): keep the same ones.
                added.sort();
                added.truncate(room);
            }
            chan.bans.extend(added.into_iter().map(|(_, b)| b));
        }
        let burst_members: BTreeSet<ClientNumeric> = b.members.iter().map(|m| m.numeric).collect();
        if wipeout {
            for (n, m) in chan.members.iter_mut() {
                if !burst_members.contains(n) {
                    *m = MMember::default();
                }
            }
        }
        let name = chan.name.clone();
        let chan_ts = chan.ts;
        for m in &b.members {
            if !self.users.contains_key(&m.numeric) {
                continue;
            }
            let incoming = if set {
                MMember {
                    op: m.op,
                    voice: m.voice,
                }
            } else {
                MMember::default()
            };
            let merged = match self
                .channels
                .get(&key)
                .and_then(|c| c.members.get(&m.numeric))
            {
                // Already on the channel (a CREATE or JOIN raced the burst): status merged.
                Some(old) => MMember {
                    op: match (old.op, incoming.op) {
                        (Some(a), Some(b)) => Some(a.min(b)),
                        (a, b) => a.or(b),
                    },
                    voice: old.voice || incoming.voice,
                },
                None => incoming,
            };
            self.add_member(&key, &name, chan_ts, m.numeric, merged);
        }
        if self
            .channels
            .get(&key)
            .is_some_and(|c| c.is_empty() && c.modes.apass.is_none())
        {
            self.channels.remove(&key);
        }
    }

    /// `ms_create` (`ircd/m_create.c:150-260`).
    fn apply_create(
        &mut self,
        u: ClientNumeric,
        name: &str,
        ts: u64,
        now: u64,
        fx: &mut Vec<Effect>,
    ) {
        if !name.starts_with('#') {
            fx.push(Effect::Ignored("create of a non-global channel"));
            return;
        }
        let key = casefold_rfc1459(name);
        let bursting = self
            .servers
            .get(&u.server)
            .or_else(|| self.ours.get(&u.server))
            .is_some_and(|s| s.bursting);
        let op = match self.channels.get(&key) {
            None => true,
            // `find_member_link` finds a zombie too.
            Some(c) if c.members.contains_key(&u) || c.zombies.contains(&u) => {
                fx.push(Effect::Ignored("create of a channel already joined"));
                return;
            }
            Some(c) => {
                // Core's `strict::create` (m_create.c:166-232); a channel of unknown TS (0) or a zannel without
                // +A takes a CREATE that is not stale (the mesh's channels always have members, so core never
                // meets these).
                let stale = now.saturating_sub(ts) > strict::TS_LAG_TIME;
                let exempt = c.ts == 0 || (c.is_empty() && c.modes.apass.is_none());
                if (exempt && !stale)
                    || strict::create(c.ts, ts, now, bursting) == strict::Create::Op
                {
                    true
                } else if bursting {
                    // m_create.c:210-217: a user of a server still bursting joins without op, and nothing is
                    // bounced.
                    fx.push(Effect::Ignored("create op dropped during the burst"));
                    false
                } else {
                    fx.push(Effect::Ignored("create op bounced"));
                    false
                }
            }
        };
        // A user of the peer's side creating a channel we have: the peer had no such channel when it sent the
        // `CREATE` (else it sends a `JOIN`), so its user holds op there, and the lines of ours that crossed it change
        // nothing of that (an older `CREATE` only corrects the TS, `m_create.c` 226-230). Its op stays here until our
        // bounce (`-o`, `m_create.c` 203-209), which the diff sends as the mesh refused the op.
        let bounced = !op && !bursting && !self.is_ours(u) && self.channels.contains_key(&key);
        let status = MMember {
            op: (op || bounced).then_some(MAX_OPLEVEL),
            voice: false,
        };
        if op && let Some(c) = self.channels.get_mut(&key) {
            c.ts = ts;
        }
        self.add_member(&key, name, ts, u, status);
    }

    /// `ms_join` (`ircd/m_join.c:318-440`).
    fn apply_join(&mut self, u: ClientNumeric, name: &str, ts: Option<u64>) {
        if !name.starts_with('#') {
            return;
        }
        let key = casefold_rfc1459(name);
        let creation = ts.unwrap_or(0);
        // A zombie's `JOIN` takes the zombie off first, then joins as anyone (m_join.c:372-382).
        if self
            .channels
            .get(&key)
            .is_some_and(|c| c.zombies.contains(&u))
        {
            self.remove_member(&key, u);
        }
        if let Some(c) = self.channels.get_mut(&key) {
            if c.members.contains_key(&u) {
                return;
            }
            // An older timestamp, or any timestamp on an empty channel without +A, is adopted and wipes every
            // mode, ops and voices (m_join.c:400-440).
            if strict::join_wipes(c.ts, ts)
                || (creation != 0 && c.modes.apass.is_none() && c.is_empty())
            {
                c.ts = creation;
                c.modes = MModes::default();
                for m in c.members.values_mut() {
                    *m = MMember::default();
                }
            }
        }
        self.add_member(&key, name, creation, u, MMember::default());
    }

    #[allow(clippy::too_many_arguments)]
    fn apply_topic(
        &mut self,
        channel: &str,
        chan_ts: Option<u64>,
        topic_ts: Option<u64>,
        who: String,
        text: &str,
        now: u64,
        fx: &mut Vec<Effect>,
    ) {
        let Some(c) = self.channels.get_mut(&casefold_rfc1459(channel)) else {
            fx.push(Effect::Ignored("topic on unknown channel"));
            return;
        };
        // ms_topic (ircd/m_topic.c:203-212, core's `strict::topic_accepted`): a topic from a younger channel or an
        // older topic is ignored.
        let current = c.topic.as_ref().map(|t| t.ts);
        if !strict::topic_accepted(c.ts, current, chan_ts, topic_ts) {
            fx.push(Effect::Ignored(
                if strict::topic_accepted(c.ts, None, chan_ts, None) {
                    "older topic"
                } else {
                    "topic from a younger channel"
                },
            ));
            return;
        }
        c.topic = (!text.is_empty()).then(|| MTopic {
            text: text.to_string(),
            setter: who,
            ts: topic_ts.filter(|t| *t != 0).unwrap_or(now),
        });
    }

    /// `ms_mode` for a channel (P11.md §8.7).
    fn apply_mode(
        &mut self,
        source: Option<Source>,
        channel: &str,
        changes: &[ChanModeChange],
        ts: Option<u64>,
        fx: &mut Vec<Effect>,
    ) {
        let key = casefold_rfc1459(channel);
        // The peer's own mode is applied, as it took it before relaying it (`ms_mode` relays a user's mode only when
        // it does not bounce it, `m_mode.c` 232-251); one of ours by a user not opped there is bounced (ircu2 exempts
        // no channel service, 232-242).
        let source_ok = match source {
            Some(Source::User(u)) => !self.is_ours(u) || self.is_op(channel, u),
            _ => true,
        };
        let Some(chan) = self.channels.get_mut(&key) else {
            fx.push(Effect::Ignored("mode on unknown channel"));
            return;
        };
        // Core's `strict::mode_ts` (channel.c:3515-3552); a channel of unknown TS (0) takes any.
        match strict::mode_ts(chan.ts, ts) {
            strict::ModeTs::Adopt(t) => chan.ts = t,
            strict::ModeTs::Ignore if chan.ts != 0 => {
                fx.push(Effect::Ignored(
                    "mode with a newer channel timestamp is bounced",
                ));
                return;
            }
            strict::ModeTs::Ignore => chan.ts = ts.unwrap_or_default(),
            strict::ModeTs::Apply => {}
        }
        if !source_ok {
            fx.push(Effect::Ignored("mode by a non-op is bounced"));
            return;
        }
        apply_changes(chan, changes);
    }

    /// Takes back a channel change of ours (`MODE`, `OPMODE`, `KICK`, `TOPIC` from one of our users) that the peer
    /// may have dropped: it removed the user (a `KILL`, a nick collision) perhaps before it read the line, and a
    /// server drops a line from a source it no longer knows (`parse_server`, `ircd/parse.c`). The view then claims
    /// the opposite of each change (a flag, ban, key, limit or status removed if the line set it, set if the line
    /// removed it; the kicked member back; no topic), so the next diff sends what the mesh holds: lines that change
    /// nothing where the peer did take the line.
    pub fn take_back(&mut self, m: &Message) {
        match &m.body {
            Body::Mode {
                channel, changes, ..
            }
            | Body::Opmode { channel, changes } => {
                let Some(chan) = self.channels.get_mut(&casefold_rfc1459(channel)) else {
                    return;
                };
                for c in changes.iter().rev() {
                    take_back_change(chan, c);
                }
            }
            Body::Kick {
                channel, target, ..
            } => {
                if !self.users.contains_key(target) {
                    return;
                }
                if let Some(chan) = self.channels.get_mut(&casefold_rfc1459(channel)) {
                    chan.zombies.remove(target);
                    chan.zombie_ops.remove(target);
                    chan.members.entry(*target).or_default();
                }
            }
            Body::Topic { channel, .. } => {
                if let Some(chan) = self.channels.get_mut(&casefold_rfc1459(channel)) {
                    chan.topic = None;
                }
            }
            _ => {}
        }
    }

    /// `do_clearmode` (`ircd/m_clearmode.c`): removes every listed mode.
    fn apply_clearmode(&mut self, channel: &str, letters: &str) {
        let Some(c) = self.channels.get_mut(&casefold_rfc1459(channel)) else {
            return;
        };
        for l in letters.chars() {
            match l {
                'o' => {
                    c.members.values_mut().for_each(|m| m.op = None);
                    c.zombie_ops.clear();
                }
                'v' => c.members.values_mut().for_each(|m| m.voice = false),
                'b' => c.bans.clear(),
                'k' => c.modes.key = None,
                'l' => c.modes.limit = None,
                'A' => c.modes.apass = None,
                'U' => c.modes.upass = None,
                f => {
                    c.modes.flags.remove(&f);
                }
            }
        }
    }
}

/// The opposite of one change ([`Mirror::take_back`]). A limit the line removed comes back as 0, which no channel
/// holds (ircu2 refuses `+l 0`), so the diff sends the mesh's limit, or its absence, whatever the peer had.
fn take_back_change(chan: &mut MChannel, c: &ChanModeChange) {
    match &c.mode {
        ChanMode::Flag(f) => {
            if c.add {
                chan.modes.flags.remove(f);
            } else {
                chan.modes.flags.insert(*f);
            }
        }
        ChanMode::Limit(_) => chan.modes.limit = (!c.add).then_some(0),
        ChanMode::Key(k) => chan.modes.key = (!c.add).then(|| k.clone()),
        ChanMode::Apass(k) => chan.modes.apass = (!c.add).then(|| k.clone()),
        ChanMode::Upass(k) => chan.modes.upass = (!c.add).then(|| k.clone()),
        ChanMode::Ban(b) => {
            let fb = casefold_rfc1459(b);
            let at = chan.bans.iter().position(|x| casefold_rfc1459(x) == fb);
            match (c.add, at) {
                (true, Some(i)) => {
                    chan.bans.remove(i);
                }
                (false, None) if chan.bans.len() < MAX_BANS => chan.bans.push(b.clone()),
                _ => {}
            }
        }
        ChanMode::Op(n, level) => {
            if let Some(m) = chan.members.get_mut(n) {
                m.op = (!c.add).then(|| level.unwrap_or(MAX_OPLEVEL));
            }
        }
        ChanMode::Voice(n) => {
            if let Some(m) = chan.members.get_mut(n) {
                m.voice = !c.add;
            }
        }
    }
}

/// Applies mode changes to a channel (forced). The bans are casefolded once per line (`folded`, kept in step with
/// `chan.bans`), so a line costs no more than its changes × the channel's bans comparisons.
fn apply_changes(chan: &mut MChannel, changes: &[ChanModeChange]) {
    let mut folded: Option<Vec<String>> = None;
    for c in changes {
        match &c.mode {
            ChanMode::Flag(f) => {
                if c.add {
                    // +s and +p exclude each other (P11.md §8.7).
                    match f {
                        's' => {
                            chan.modes.flags.remove(&'p');
                        }
                        'p' => {
                            chan.modes.flags.remove(&'s');
                        }
                        _ => {}
                    }
                    chan.modes.flags.insert(*f);
                } else {
                    chan.modes.flags.remove(f);
                }
            }
            ChanMode::Limit(l) => chan.modes.limit = if c.add { *l } else { None },
            ChanMode::Key(k) => chan.modes.key = c.add.then(|| k.clone()),
            ChanMode::Apass(k) => chan.modes.apass = c.add.then(|| k.clone()),
            ChanMode::Upass(k) => chan.modes.upass = c.add.then(|| k.clone()),
            ChanMode::Ban(b) => {
                let fb = casefold_rfc1459(b);
                let folded = folded
                    .get_or_insert_with(|| chan.bans.iter().map(|x| casefold_rfc1459(x)).collect());
                let at = folded.iter().position(|x| *x == fb);
                match (c.add, at) {
                    (true, None) if chan.bans.len() < MAX_BANS => {
                        chan.bans.push(b.clone());
                        folded.push(fb);
                    }
                    (false, Some(i)) => {
                        chan.bans.remove(i);
                        folded.remove(i);
                    }
                    _ => {}
                }
            }
            ChanMode::Op(n, level) => {
                if let Some(m) = chan.members.get_mut(n) {
                    m.op = c.add.then(|| level.unwrap_or(MAX_OPLEVEL));
                }
            }
            ChanMode::Voice(n) => {
                if let Some(m) = chan.members.get_mut(n) {
                    m.voice = c.add;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests;
