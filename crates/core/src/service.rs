//! Service members (docs/design/service-members.md): the per-member grant of the signed network config
//! ([`ServiceGrant`], [`Scope`]) and the authority check apply runs for every event a service member's origin authors
//! ([`refusal`], used by `apply_service` and, ahead of it, by the node and the irc layer for a precise local answer).
//!
//! A service member (`NetRole::Service`, zero votes) is a full replica: it receives and applies the log as any node.
//! What it may author is decided here, deterministically, against the grant in the network config **at that point of
//! the log** (`State::network`), so a config change mid-log changes the authority exactly at its position and every
//! node refuses the same events. Events of ordinary members never reach this module.

use serde::de::{self, SeqAccess, Visitor};
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use crate::event::{ChanFlag, Event, ModeChange, Payload, ServiceAct, UserModeChange};
use crate::ids::{ServerId, SessionId};
use crate::netconfig::{NetConfig, NetRole};
use crate::p10::UserOpMode;
use crate::rules;
use crate::state::{State, UserModes};

/// One authority a service member may hold. Bit numbers (the binary encoding) are append-only; names are what
/// `network.toml` and JSON use.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum Scope {
    /// Introduce, rename and quit its own pseudo-users (within `nicks`, `max_pseudo_users`, `umodes`).
    Pseudo,
    /// `MODE` on any channel from a pseudo-user that is not a channel operator there (forced, as `OPMODE`).
    ChannelMode,
    /// `OPMODE` (`Payload::OperMode`) from a pseudo-user.
    ChannelOpmode,
    /// `CLEARMODE` (`Payload::ClearMode`) from a pseudo-user.
    ChannelClearmode,
    /// `KICK` from any channel without being a channel operator there, from a pseudo-user or the server.
    ChannelKick,
    /// `TOPIC` on any channel without being a member or operator there, from a pseudo-user or the server.
    ChannelTopic,
    /// The channel registration state, `+R` (`ChanFlag::Registered`), in a forced `MODE` or `OPMODE`.
    ChannelRegister,
    /// Set any user's account (`UserAccount`; set once, never renamed, as ircu2's `AC`).
    AccountSet,
    /// User mode changes on any user (`UserMode` for a user it does not own); never operator grants (those are
    /// [`Scope::UserOpmode`]'s).
    UserMode,
    /// `KILL` any user but channel services (`+k`) and other services' pseudo-users, from a pseudo-user or the server.
    UserKill,
    /// `GLINE` (and BADCHAN), within `gline_max_ms`, from a pseudo-user or the server.
    Gline,
    /// `JUPE`, from a pseudo-user or the server.
    Jupe,
    /// Messages to every user (`MsgTarget::Broadcast` other than `WALLOPS`).
    Broadcast,
    /// `WALLOPS` from a pseudo-user or the server.
    Wallops,
    /// Answer registration checks (and other directed queries) that name this member.
    QueryAnswer,
    /// Answer SASL exchanges a node sends to this member (node.toml `[sasl] backend = "service"`).
    SaslAnswer,
    /// `NOTICE`/`PRIVMSG` to a user with the service's server name as the source (`:uworld.undernet.org NOTICE
    /// nick :…`). Also to a channel.
    ServerNotice,
    /// `INVITE` to any channel without being a channel operator there, from a pseudo-user or the server.
    ChannelInvite,
    /// The spam filter: set S-lines and answer the verdicts on held messages. At most one member holds it.
    Sline,
    /// A user `OPMODE` from the service's server (`ServiceAct::UserOpMode`, ircu2's `OPMODE <nick> +o|-o|+x`): make
    /// a mesh user an operator of one of the grant's `oper_classes`, remove any operator grant, hide a logged-in
    /// user's host.
    UserOpmode,
    /// `JOIN` from one of its pseudo-users without the join checks of an existing channel (bans, `+i`, `+k`, `+l`,
    /// `+r`, `+Z`), as ircu2 never checks a JOIN from a U-lined server's user (`m_join.c` `ms_join`).
    ChannelJoin,
    /// A burst join of one of its pseudo-users (`ServiceAct::BurstJoin`): it joins a channel as one member of an ircu2
    /// `BURST` (`m_burst.c`), with op or voice and modes, at the channel's TS, as GNUWorld's `xServer::JoinChannel`
    /// does (`server.cc`).
    ChannelBurst,
    /// With [`Scope::ChannelBurst`], a burst join with a TS older than the channel's: the channel takes it and its
    /// modes, bans, topic and every member's op and voice are wiped (`m_burst.c` 281-360).
    ChannelBurstTs,
    /// Send an `XQUERY` to another server (ircu2's `m_xquery.c`): a P10 server through the border, or another
    /// service member over the mesh, and receive its `XREPLY` lines. Answering an `XQUERY` addressed to this member
    /// needs no scope.
    QueryXquery,
    /// Look up an account by name in the network's policy backend (cservice-api), through a member that has one: its
    /// canonical name and id, or that it does not exist.
    AccountLookup,
    /// With [`Scope::ChannelMode`] or [`Scope::ChannelOpmode`], a channel `MODE` or `OPMODE` carrying the channel's
    /// timestamp (`ServiceAct::Mode`'s `ts`): an older one becomes the channel's, as a P10 server's `MODE` timestamp
    /// does (ircu2 `channel.c` 3515-3526), without the wipe of an older `BURST`.
    ChannelTs,
    /// Read the users' TLS client certificate fingerprints (`User::tls_fingerprint`), which clients never see.
    UserTlsFingerprint,
}

/// Every scope, in bit order.
pub const SCOPES: [Scope; 27] = [
    Scope::Pseudo,
    Scope::ChannelMode,
    Scope::ChannelOpmode,
    Scope::ChannelClearmode,
    Scope::ChannelKick,
    Scope::ChannelTopic,
    Scope::ChannelRegister,
    Scope::AccountSet,
    Scope::UserMode,
    Scope::UserKill,
    Scope::Gline,
    Scope::Jupe,
    Scope::Broadcast,
    Scope::Wallops,
    Scope::QueryAnswer,
    Scope::SaslAnswer,
    Scope::ServerNotice,
    Scope::ChannelInvite,
    Scope::Sline,
    Scope::UserOpmode,
    Scope::ChannelJoin,
    Scope::ChannelBurst,
    Scope::ChannelBurstTs,
    Scope::QueryXquery,
    Scope::AccountLookup,
    Scope::ChannelTs,
    Scope::UserTlsFingerprint,
];

impl Scope {
    /// The config name.
    pub fn name(self) -> &'static str {
        match self {
            Scope::Pseudo => "pseudo",
            Scope::ChannelMode => "channel.mode",
            Scope::ChannelOpmode => "channel.opmode",
            Scope::ChannelClearmode => "channel.clearmode",
            Scope::ChannelKick => "channel.kick",
            Scope::ChannelTopic => "channel.topic",
            Scope::ChannelRegister => "channel.register",
            Scope::AccountSet => "account.set",
            Scope::UserMode => "user.mode",
            Scope::UserKill => "user.kill",
            Scope::Gline => "gline",
            Scope::Jupe => "jupe",
            Scope::Broadcast => "broadcast",
            Scope::Wallops => "wallops",
            Scope::QueryAnswer => "query.answer",
            Scope::SaslAnswer => "sasl.answer",
            Scope::ServerNotice => "server.notice",
            Scope::ChannelInvite => "channel.invite",
            Scope::Sline => "sline",
            Scope::UserOpmode => "user.opmode",
            Scope::ChannelJoin => "channel.join",
            Scope::ChannelBurst => "channel.burst",
            Scope::ChannelBurstTs => "channel.burst.ts",
            Scope::QueryXquery => "query.xquery",
            Scope::AccountLookup => "account.lookup",
            Scope::ChannelTs => "channel.ts",
            Scope::UserTlsFingerprint => "user.tls.fingerprint",
        }
    }

    /// The scope named `name`, if any.
    pub fn from_name(name: &str) -> Option<Scope> {
        SCOPES.into_iter().find(|s| s.name() == name)
    }

    fn bit(self) -> u64 {
        1 << (self as u32)
    }
}

impl std::fmt::Display for Scope {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str(self.name())
    }
}

/// A set of [`Scope`]s: a list of names in human-readable formats, a `u64` of bits in binary ones (an unknown bit or
/// name is refused).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Scopes(u64);

impl Scopes {
    pub const NONE: Scopes = Scopes(0);

    pub fn of(scopes: &[Scope]) -> Scopes {
        Scopes(scopes.iter().fold(0, |a, s| a | s.bit()))
    }

    pub fn has(self, scope: Scope) -> bool {
        self.0 & scope.bit() != 0
    }

    pub fn with(self, scope: Scope) -> Scopes {
        Scopes(self.0 | scope.bit())
    }

    pub fn without(self, scope: Scope) -> Scopes {
        Scopes(self.0 & !scope.bit())
    }

    /// The scopes, in bit order.
    pub fn iter(self) -> impl Iterator<Item = Scope> {
        SCOPES.into_iter().filter(move |s| self.has(*s))
    }

    fn known(bits: u64) -> bool {
        bits >> SCOPES.len() == 0
    }
}

impl Serialize for Scopes {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if serializer.is_human_readable() {
            serializer.collect_seq(self.iter().map(Scope::name))
        } else {
            serializer.serialize_u64(self.0)
        }
    }
}

impl<'de> Deserialize<'de> for Scopes {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct V;
        impl<'de> Visitor<'de> for V {
            type Value = Scopes;
            fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
                f.write_str("a list of scope names or scope bits")
            }
            fn visit_u64<E: de::Error>(self, v: u64) -> Result<Scopes, E> {
                if !Scopes::known(v) {
                    return Err(E::custom("unknown scope bit"));
                }
                Ok(Scopes(v))
            }
            fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Scopes, A::Error> {
                let mut s = Scopes::NONE;
                while let Some(name) = seq.next_element::<String>()? {
                    let scope = Scope::from_name(&name)
                        .ok_or_else(|| de::Error::custom(format!("unknown scope {name:?}")))?;
                    s = s.with(scope);
                }
                Ok(s)
            }
        }
        if deserializer.is_human_readable() {
            deserializer.deserialize_seq(V)
        } else {
            deserializer.deserialize_u64(V)
        }
    }
}

/// Default [`ServiceGrant::max_pseudo_users`].
pub const DEFAULT_MAX_PSEUDO_USERS: u16 = 4;
/// Largest [`ServiceGrant::max_pseudo_users`].
pub const MAX_PSEUDO_USERS: u16 = 4096;
/// Most nick patterns of one grant.
pub const MAX_NICK_PATTERNS: usize = 64;
/// Most grants of one config.
pub const MAX_SERVICES: usize = 64;
/// Most entries of one grant's [`ServiceGrant::oper_classes`] (a config defines at most as many classes).
pub const MAX_GRANT_OPER_CLASSES: usize = crate::oper::MAX_OPER_CLASSES;
/// The user mode letters a pseudo-user may be granted (`ServiceGrant::umodes`): IRCu's replicated `userModeList`
/// letters other than `+z`, which is no grant: a service introduce's `tls` gives it (the pseudo-user's only
/// connection is its service member's mesh link, mutual TLS), and the service chooses it per pseudo-user. `o` is the
/// shown operator mode only (`UserModes::pseudo_oper`): it gives no operator grant and no privilege.
pub const GRANTABLE_UMODES: &str = "oiwdkgRxIc";

/// What one service member may do (`[[service]]` of the signed config): the member it is for, its scopes and the
/// limits of its pseudo-users and G-lines. Fields are positional in the binary encoding: append-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServiceGrant {
    /// The service member's name (`NetMember::name`, role `service`).
    pub member: String,
    #[serde(default)]
    pub scopes: Scopes,
    /// The nicks its pseudo-users may take: `*`/`?` globs, matched casefolded; `["*"]` is any nick. Empty: none.
    #[serde(default)]
    pub nicks: Vec<String>,
    /// The most pseudo-users it may have at once (`1..=MAX_PSEUDO_USERS`).
    #[serde(default = "default_max_pseudo_users")]
    pub max_pseudo_users: u16,
    /// The user mode letters (of [`GRANTABLE_UMODES`]) its pseudo-users may carry, e.g. `"dik"`; `o` lets them be
    /// introduced as shown operators (no privilege). Empty: none.
    #[serde(default)]
    pub umodes: String,
    /// The longest G-line it may set, in ms from the event's stamp (0: IRCu's `GLINE_MAX_EXPIRE`, 7 days).
    #[serde(default)]
    pub gline_max_ms: u64,
    /// The operator classes this service's `OPMODE +o` ([`Scope::UserOpmode`]) may give, the first the default (an
    /// act naming no class gives it): classes of the config's `oper_classes`, each once, at most
    /// [`MAX_GRANT_OPER_CLASSES`]; not empty with that scope (`check_all`).
    #[serde(default)]
    pub oper_classes: Vec<String>,
}

fn default_max_pseudo_users() -> u16 {
    DEFAULT_MAX_PSEUDO_USERS
}

impl ServiceGrant {
    /// A grant for `member` with `scopes` and the defaults otherwise.
    pub fn new(member: &str, scopes: &[Scope]) -> ServiceGrant {
        ServiceGrant {
            member: member.to_owned(),
            scopes: Scopes::of(scopes),
            nicks: Vec::new(),
            max_pseudo_users: DEFAULT_MAX_PSEUDO_USERS,
            umodes: String::new(),
            gline_max_ms: 0,
            oper_classes: Vec::new(),
        }
    }

    pub fn has(&self, scope: Scope) -> bool {
        self.scopes.has(scope)
    }

    /// `nick` matches one of the grant's nick patterns.
    pub fn nick_allowed(&self, nick: &str) -> bool {
        self.nicks
            .iter()
            .any(|p| rules::mask_matches_casefold(p, nick))
    }

    /// Every mode of `umodes` (and `+i` when `invisible`) is one the grant allows; `+z` never in `umodes` (an
    /// introduce's `tls` gives it, unchecked).
    pub fn umodes_allowed(&self, umodes: &UserModes, invisible: bool) -> bool {
        let has = |c: char| self.umodes.contains(c);
        !umodes.tls
            && (!umodes.pseudo_oper || has('o'))
            && (!invisible || has('i'))
            && (!umodes.wallops || has('w'))
            && (!umodes.deaf || has('d'))
            && (!umodes.chserv || has('k'))
            && (!umodes.debug || has('g'))
            && (!umodes.block_unauth || has('R'))
            && (!umodes.hidden_host || has('x'))
            && (!umodes.hide_idle || has('I'))
            && (!umodes.common_chans || has('c'))
    }

    /// The class an `OPMODE +o` naming `class` gives: `class` when the grant lists it, the grant's first class for
    /// `None`; `None` when the grant does not allow it (or lists no class).
    pub fn oper_class_for<'a>(&'a self, class: Option<&'a str>) -> Option<&'a str> {
        match class {
            None => self.oper_classes.first().map(String::as_str),
            Some(c) => self.oper_classes.iter().any(|g| g == c).then_some(c),
        }
    }

    /// The G-line cap of the grant, in ms.
    pub fn gline_cap_ms(&self) -> u64 {
        match self.gline_max_ms {
            0 => rules::GLINE_MAX_EXPIRE_MS,
            n => n.min(rules::GLINE_MAX_EXPIRE_MS),
        }
    }

    /// Why the grant is not well formed, if it is not (part of `NetConfig::check`).
    pub fn check(&self) -> Result<(), &'static str> {
        if !(1..=MAX_PSEUDO_USERS).contains(&self.max_pseudo_users) {
            return Err("service max_pseudo_users out of range");
        }
        if self.nicks.len() > MAX_NICK_PATTERNS {
            return Err("too many service nick patterns");
        }
        if self.nicks.iter().any(|n| {
            n.is_empty()
                || n.len() > 64
                || n.chars().any(|c| c == ' ' || c == ',' || c.is_control())
        }) {
            return Err(
                "service nick pattern is empty or holds a space, comma or control character",
            );
        }
        if !self.umodes.chars().all(|c| GRANTABLE_UMODES.contains(c)) {
            return Err("service umodes holds a letter that is not grantable");
        }
        if self.oper_classes.len() > MAX_GRANT_OPER_CLASSES {
            return Err("too many service oper_classes");
        }
        if self
            .oper_classes
            .iter()
            .enumerate()
            .any(|(i, c)| self.oper_classes[..i].contains(c))
        {
            return Err("service oper_classes names a class twice");
        }
        Ok(())
    }
}

/// The grants of `config` as `NetConfig::check` wants them: at most [`MAX_SERVICES`], sorted by strictly ascending
/// member name, each well formed and for a member of role `service`; and every service member has exactly one grant,
/// zero votes, no mesh or client address (nobody dials a service, clients never see one), only links to hubs, and is
/// not the P10 border. Below [`rules::OPMODE_WITHOUT_CLASS_RULES`] (`rules_version`, the rules the config is applied
/// under) a grant with the `user.opmode` scope must list at least one operator class.
pub fn check_all(config: &NetConfig, rules_version: u16) -> Result<(), &'static str> {
    let grants = &config.services;
    if grants.len() > MAX_SERVICES {
        return Err("too many service grants");
    }
    if !grants.windows(2).all(|w| w[0].member < w[1].member) {
        return Err("service grants not sorted by unique member");
    }
    if grants.iter().filter(|g| g.has(Scope::Sline)).count() > 1 {
        return Err("more than one service member holds the sline scope");
    }
    for g in grants {
        g.check()?;
        if g.oper_classes
            .iter()
            .any(|class| !config.oper_classes.iter().any(|c| &c.name == class))
        {
            return Err("service oper_classes names a class the config does not define");
        }
        if g.oper_classes.is_empty()
            && g.has(Scope::UserOpmode)
            && !rules::opmode_without_class(rules_version)
        {
            return Err("service with the user.opmode scope has no oper_classes");
        }
        if !config
            .members
            .iter()
            .any(|m| m.name == g.member && m.role == NetRole::Service)
        {
            return Err("service grant names no service member");
        }
    }
    for m in config.members.iter().filter(|m| m.role == NetRole::Service) {
        if m.votes != 0 {
            return Err("service member with votes");
        }
        if m.address.is_some() || m.client_address.is_some() {
            return Err("service member with an address");
        }
        if !grants.iter().any(|g| g.member == m.name) {
            return Err("service member without a grant");
        }
        let hub = |name: &str| {
            config
                .members
                .iter()
                .any(|h| h.name == name && h.role == NetRole::Hub)
        };
        for l in &config.links {
            let other = if l.a == m.name {
                &l.b
            } else if l.b == m.name {
                &l.a
            } else {
                continue;
            };
            if !hub(other) {
                return Err("service member linked to a member that is not a hub");
            }
        }
    }
    Ok(())
}

/// The spam filter: the service member whose grant holds [`Scope::Sline`] (at most one, `check_all`).
pub fn spam_filter(config: &NetConfig) -> Option<&crate::netconfig::NetMember> {
    let grant = config.services.iter().find(|g| g.has(Scope::Sline))?;
    config
        .members
        .iter()
        .find(|m| m.name == grant.member && m.role == NetRole::Service)
}

/// `server` is a service member of `config`.
pub fn is_service(config: &NetConfig, server: ServerId) -> bool {
    config
        .member(server)
        .is_some_and(|m| m.role == NetRole::Service)
}

/// The grant of service member `server` in `config`, if it is one.
pub fn grant_of(config: &NetConfig, server: ServerId) -> Option<&ServiceGrant> {
    let m = config
        .member(server)
        .filter(|m| m.role == NetRole::Service)?;
    config.services.iter().find(|g| g.member == m.name)
}

/// The grant of the service member that authored `event` (a network config applied), if it is one: the events
/// [`refusal`] decides. Only a config with service members has any.
pub fn authoring_grant<'a>(state: &'a State, event: &Event) -> Option<&'a ServiceGrant> {
    grant_of(state.network.as_ref()?, event.origin.server)
}

/// Why apply refuses a service member's event (every node alike).
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum Refusal {
    /// The payload is not one a service member authors (client connections, Hydra, resume, the P10 border's).
    #[error("not a service payload")]
    NotForServices,
    /// The grant lacks the scope.
    #[error("missing scope {0}")]
    Scope(Scope),
    /// The acting session (a pseudo-user's event, or a service act's `by`) is not a live pseudo-user of this service.
    #[error("not an own pseudo-user")]
    NotOwn,
    /// A pseudo-user nick outside the grant's `nicks`.
    #[error("nick not granted")]
    Nick,
    /// `max_pseudo_users` reached.
    #[error("too many pseudo-users")]
    TooMany,
    /// A user mode the grant does not allow (operator grants never; the shown `+o` only with `o` in `umodes`).
    #[error("user mode not granted")]
    Umode,
    /// The target is protected (a channel service or another service's pseudo-user).
    #[error("protected target")]
    Protected,
    /// A G-line longer than the grant's cap.
    #[error("g-line longer than the granted cap")]
    GlineCap,
    /// An S-line while the signed config has no `[sline]` table (S-lines are off).
    #[error("s-lines are off")]
    SlinesOff,
    /// A value the act cannot carry (an S-line pattern that is empty, too long or holds a line break; a class on a
    /// user `OPMODE` other than `+o`).
    #[error("malformed act")]
    Malformed,
    /// A user `OPMODE` of a P10 user: only mesh users (the P10 side's operators are its own servers').
    #[error("not a mesh user")]
    P10User,
    /// A user `OPMODE` of one of the service's own pseudo-users (they carry the grant's `umodes` instead).
    #[error("own pseudo-user")]
    OwnPseudoUser,
    /// A user `OPMODE +o` naming a class the grant's `oper_classes` does not list, naming none while the list is
    /// empty, or giving a class the applied config does not define.
    #[error("operator class not granted")]
    OperClass,
    /// The act needs a rules version above the one the network runs (a `MODE` with a timestamp below
    /// `rules::MODE_TS_RULES`).
    #[error("needs rules version {0}")]
    Rules(u16),
    /// A channel `MODE` whose timestamp is newer than the channel's: ircu2 bounces it (`channel.c` 3527-3550).
    #[error("channel timestamp newer than the channel's")]
    NewerTs,
}

/// What a service member's event may do once [`check`] passed.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Authority {
    /// Apply as any node's event (the ordinary IRCu rules decide).
    Ordinary,
    /// Apply with the scope's authority instead of the actor's channel operator or operator status.
    Forced,
}

/// Apply's verdict on `event`, authored by the service member whose grant is `grant`, against `state` (the state the
/// event applies to). [`refusal`] is its public form.
pub(crate) fn check(
    state: &State,
    grant: &ServiceGrant,
    event: &Event,
) -> Result<Authority, Refusal> {
    use Authority::{Forced, Ordinary};
    let me = event.origin.server;
    let own = |sid: &SessionId| state.users.get(sid).is_some_and(|u| u.owner.server == me);
    let need = |scope: Scope| {
        if grant.has(scope) {
            Ok(())
        } else {
            Err(Refusal::Scope(scope))
        }
    };
    let own_actor = |sid: &SessionId| {
        if own(sid) {
            Ok(())
        } else {
            Err(Refusal::NotOwn)
        }
    };
    let touches_registered = |changes: &[ModeChange]| {
        changes.iter().any(|c| {
            matches!(
                c,
                ModeChange::Flag {
                    flag: ChanFlag::Registered,
                    ..
                }
            )
        })
    };
    if is_mechanics(&event.payload) {
        return Ok(Ordinary);
    }
    match &event.payload {
        // Node mechanics: a service member is a full replica and runs them like any node.
        Payload::Probe { .. }
        | Payload::ServerRestarted { .. }
        | Payload::ActivateRules { .. }
        | Payload::Exclude { .. }
        | Payload::Readmit { .. }
        | Payload::NetworkConfig { .. }
        | Payload::Partition { .. }
        | Payload::Netsplit { .. }
        | Payload::Merge { .. }
        | Payload::ServerReloaded { .. } => Ok(Ordinary),
        // Clients, Hydra, resume and the border are not a service's.
        Payload::UserConnect { .. }
        | Payload::UserRegister { .. }
        | Payload::HydraIntroduce { .. }
        | Payload::HydraEnable { .. }
        | Payload::HydraAttach { .. }
        | Payload::HydraAck { .. }
        | Payload::HydraDetach { .. }
        | Payload::HydraPromote { .. }
        | Payload::HydraRekey { .. }
        | Payload::ResumeToken { .. }
        | Payload::ResumeHold { .. }
        | Payload::ResumeTake { .. }
        | Payload::ResumeExpire { .. }
        | Payload::UserAddress { .. }
        | Payload::UserTlsFingerprint { .. }
        | Payload::P10Ops { .. }
        | Payload::P10HandoffDone { .. } => Err(Refusal::NotForServices),
        Payload::UserIntroduce {
            nick,
            account,
            umodes,
            invisible,
            ..
        } => {
            need(Scope::Pseudo)?;
            if !grant.nick_allowed(nick) {
                return Err(Refusal::Nick);
            }
            if !grant.umodes_allowed(umodes, *invisible) {
                return Err(Refusal::Umode);
            }
            if account.is_some() {
                need(Scope::AccountSet)?;
            }
            let count = state
                .users
                .values()
                .filter(|u| u.owner.server == me)
                .count();
            if count >= usize::from(grant.max_pseudo_users) {
                return Err(Refusal::TooMany);
            }
            Ok(Ordinary)
        }
        Payload::NickChange { session, nick } => {
            own_actor(session)?;
            need(Scope::Pseudo)?;
            if !grant.nick_allowed(nick) {
                return Err(Refusal::Nick);
            }
            Ok(Ordinary)
        }
        // A pseudo-user acting as an ordinary user under ordinary IRCu rules needs no scope.
        Payload::UserQuit { session, .. }
        | Payload::UserAway { session, .. }
        | Payload::UserRealname { session, .. }
        | Payload::UserSilence { session, .. }
        | Payload::ChannelJoin { session, .. }
        | Payload::ChannelPart { session, .. }
        | Payload::ChannelReveal { session, .. } => {
            own_actor(session)?;
            Ok(Ordinary)
        }
        Payload::ChannelInvite { session, .. } => {
            own_actor(session)?;
            Ok(if grant.has(Scope::ChannelInvite) {
                Forced
            } else {
                Ordinary
            })
        }
        Payload::UserMode { session, changes } => {
            for c in changes {
                match c {
                    UserModeChange::Oper { .. } => return Err(Refusal::Umode),
                    // `+k` only on its own pseudo-users, and only when granted.
                    UserModeChange::ChServ { on: true }
                        if !(own(session) && grant.umodes.contains('k')) =>
                    {
                        return Err(Refusal::Umode);
                    }
                    _ => {}
                }
            }
            if own(session) {
                Ok(Ordinary)
            } else {
                need(Scope::UserMode)?;
                if state.users.contains_key(session) {
                    Ok(Forced)
                } else {
                    Err(Refusal::NotOwn)
                }
            }
        }
        Payload::ChannelKick { session, .. } => {
            own_actor(session)?;
            Ok(if grant.has(Scope::ChannelKick) {
                Forced
            } else {
                Ordinary
            })
        }
        Payload::ChannelTopic { session, .. } => {
            own_actor(session)?;
            Ok(if grant.has(Scope::ChannelTopic) {
                Forced
            } else {
                Ordinary
            })
        }
        Payload::ChannelMode {
            session, changes, ..
        } => {
            own_actor(session)?;
            if touches_registered(changes) {
                need(Scope::ChannelRegister)?;
                need(Scope::ChannelMode)?;
            }
            Ok(if grant.has(Scope::ChannelMode) {
                Forced
            } else {
                Ordinary
            })
        }
        Payload::OperMode {
            session, changes, ..
        } => {
            own_actor(session)?;
            need(Scope::ChannelOpmode)?;
            if touches_registered(changes) {
                need(Scope::ChannelRegister)?;
            }
            Ok(Forced)
        }
        Payload::ClearMode { session, .. } => {
            own_actor(session)?;
            need(Scope::ChannelClearmode)?;
            Ok(Forced)
        }
        Payload::UserAccount { .. } => {
            need(Scope::AccountSet)?;
            Ok(Forced)
        }
        Payload::UserKill {
            session, target, ..
        } => {
            own_actor(session)?;
            need(Scope::UserKill)?;
            killable(state, me, *target)?;
            Ok(Forced)
        }
        Payload::GlineSet {
            session, expire_ms, ..
        } => {
            own_actor(session)?;
            need(Scope::Gline)?;
            gline_within(grant, event, *expire_ms)?;
            Ok(Forced)
        }
        Payload::JupeSet { session, .. } => {
            own_actor(session)?;
            need(Scope::Jupe)?;
            Ok(Forced)
        }
        // Service acts: the grant alone decides; a source pseudo-user (`by`) must be one of its own, and changes only
        // how the act is shown.
        Payload::ServiceAct { act, by } => {
            if let Some(by) = by {
                own_actor(by)?;
            }
            match act {
                ServiceAct::Mode { changes, .. } => {
                    need(Scope::ChannelMode)?;
                    if touches_registered(changes) {
                        need(Scope::ChannelRegister)?;
                    }
                }
                ServiceAct::OpMode { changes, .. } => {
                    need(Scope::ChannelOpmode)?;
                    if touches_registered(changes) {
                        need(Scope::ChannelRegister)?;
                    }
                }
                ServiceAct::ModeTs {
                    channel,
                    changes,
                    ts,
                } => {
                    mode_ts_ok(state, grant, channel, *ts)?;
                    need(Scope::ChannelMode)?;
                    if touches_registered(changes) {
                        need(Scope::ChannelRegister)?;
                    }
                }
                ServiceAct::OpModeTs {
                    channel,
                    changes,
                    ts,
                } => {
                    mode_ts_ok(state, grant, channel, *ts)?;
                    need(Scope::ChannelOpmode)?;
                    if touches_registered(changes) {
                        need(Scope::ChannelRegister)?;
                    }
                }
                ServiceAct::ClearMode { .. } => need(Scope::ChannelClearmode)?,
                ServiceAct::Kill { target, .. } => {
                    need(Scope::UserKill)?;
                    killable(state, me, *target)?;
                }
                ServiceAct::Gline { expire_ms, .. } => {
                    need(Scope::Gline)?;
                    gline_within(grant, event, *expire_ms)?;
                }
                ServiceAct::Jupe { .. } => need(Scope::Jupe)?,
                ServiceAct::Kick { target, .. } => {
                    need(Scope::ChannelKick)?;
                    if state.users.get(target).is_some_and(|t| t.umodes.chserv) {
                        return Err(Refusal::Protected);
                    }
                }
                ServiceAct::Topic { .. } => need(Scope::ChannelTopic)?,
                ServiceAct::Invite { .. } => need(Scope::ChannelInvite)?,
                ServiceAct::UserOpMode {
                    target,
                    mode,
                    class,
                } => {
                    need(Scope::UserOpmode)?;
                    if state.p10.users.contains_key(target) {
                        return Err(Refusal::P10User);
                    }
                    if own(target) {
                        return Err(Refusal::OwnPseudoUser);
                    }
                    if *mode != UserOpMode::Oper && class.is_some() {
                        return Err(Refusal::Malformed);
                    }
                    if *mode == UserOpMode::Oper
                        && !grant
                            .oper_class_for(class.as_deref())
                            .is_some_and(|c| rules::oper_class_exists(state, c))
                    {
                        return Err(Refusal::OperClass);
                    }
                }
                ServiceAct::BurstJoin {
                    channel, ts, modes, ..
                } => {
                    // A burst join is a pseudo-user's: there is no server form.
                    if by.is_none() {
                        return Err(Refusal::Malformed);
                    }
                    need(Scope::ChannelBurst)?;
                    if modes.registered {
                        need(Scope::ChannelRegister)?;
                    }
                    let older = state
                        .channels
                        .get(&rules::casefold_rfc1459(channel))
                        .is_some_and(|c| {
                            ts.is_some_and(|ts| {
                                ts != 0 && ts < crate::p10::strict::ts_of(c.created)
                            })
                        });
                    if older {
                        need(Scope::ChannelBurstTs)?;
                    }
                }
                ServiceAct::Sline { pattern, .. } => {
                    need(Scope::Sline)?;
                    if state.network.as_ref().is_none_or(|n| n.sline.is_none()) {
                        return Err(Refusal::SlinesOff);
                    }
                    if !crate::sline::pattern_ok(pattern) {
                        return Err(Refusal::Malformed);
                    }
                }
            }
            Ok(Forced)
        }
    }
}

/// The timestamp of a service's channel `MODE` (`ServiceAct::ModeTs`, `ServiceAct::OpModeTs`): only from
/// `rules::MODE_TS_RULES` on (whatever `ts`, so no build below it ever applies the act); 0 is no timestamp; any other
/// needs `channel.ts` and is refused when it is newer, in whole seconds, than the channel's (`p10::strict::mode_ts`).
/// A channel that does not exist takes no mode, so its timestamp is not checked.
fn mode_ts_ok(state: &State, grant: &ServiceGrant, channel: &str, ts: u64) -> Result<(), Refusal> {
    if !rules::service_mode_ts(state) {
        return Err(Refusal::Rules(rules::MODE_TS_RULES));
    }
    if ts == 0 {
        return Ok(());
    }
    if !grant.has(Scope::ChannelTs) {
        return Err(Refusal::Scope(Scope::ChannelTs));
    }
    let newer = state
        .channels
        .get(&rules::casefold_rfc1459(channel))
        .is_some_and(|c| {
            crate::p10::strict::mode_ts(crate::p10::strict::ts_of(c.created), Some(ts))
                == crate::p10::strict::ModeTs::Ignore
        });
    if newer { Err(Refusal::NewerTs) } else { Ok(()) }
}

/// `target` may be killed by service member `me`: not a channel service (`+k`, as ircu2's `m_kill` refuses) and not
/// another service's pseudo-user. A target that is gone is left to apply (nothing happens).
fn killable(state: &State, me: ServerId, target: SessionId) -> Result<(), Refusal> {
    let net = state.network.as_ref();
    let protected = state.users.get(&target).is_some_and(|t| {
        t.umodes.chserv
            || (t.owner.server != me && net.is_some_and(|n| is_service(n, t.owner.server)))
    });
    if protected {
        Err(Refusal::Protected)
    } else {
        Ok(())
    }
}

/// A G-line expiry within the grant's cap, counted from the event's stamp.
fn gline_within(grant: &ServiceGrant, event: &Event, expire_ms: u64) -> Result<(), Refusal> {
    if expire_ms > event.stamp.wall_ms.saturating_add(grant.gline_cap_ms()) {
        Err(Refusal::GlineCap)
    } else {
        Ok(())
    }
}

/// The node-mechanics payloads a service member authors like any node (it is a full replica).
pub fn is_mechanics(payload: &Payload) -> bool {
    matches!(
        payload,
        Payload::Probe { .. }
            | Payload::ServerRestarted { .. }
            | Payload::ActivateRules { .. }
            | Payload::Exclude { .. }
            | Payload::Readmit { .. }
            | Payload::NetworkConfig { .. }
            | Payload::Partition { .. }
            | Payload::Netsplit { .. }
            | Payload::Merge { .. }
            | Payload::ServerReloaded { .. }
    )
}

/// Why apply refuses `event` at `state`, if it is a service member's event it refuses (`None` for any other event,
/// and for a service event it applies). Pure: the node and the irc layer ask it before they create an event, the log
/// counts refusals with it.
pub fn refusal(state: &State, event: &Event) -> Option<Refusal> {
    let grant = authoring_grant(state, event)?;
    check(state, grant, event).err()
}
