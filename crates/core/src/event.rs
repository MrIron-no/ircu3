//! Event envelope: `Event` and the append-only `Payload` enum; event identity is `(origin, seq)`.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};

use crate::hlc::Stamp;
use crate::ids::{AttachId, Generation, Incarnation, OriginId, ServerId, SessionId};
use crate::netconfig::NetConfig;
use crate::oper::OperGrant;
use crate::state::UserModes;

/// One replicated event. `UserConnect`, `NickChange`, `UserQuit`, the channel/user variants
/// 8-15 and 17 and `HydraIntroduce` (44) carry `session: Some((session, Generation(0)))` (the actor for 8-15); the Hydra
/// variants 20-25 carry `Some((session, current generation))` (the session's current generation
/// is stamped into every session event), and so do the variants 26-34, 39, 42 and 47 (the
/// actor's session) and the resume variants 35-38; all other payloads carry `None`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Event {
    pub origin: OriginId,
    /// Contiguous from 1 per origin.
    pub seq: u64,
    /// `stamp.server`/`stamp.incarnation` equal the origin's.
    pub stamp: Stamp,
    pub session: Option<(SessionId, Generation)>,
    pub payload: Payload,
}

/// Variant order is append-only. Never reorder or insert.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Payload {
    Probe {
        value: u64,
    },
    UserConnect {
        session: SessionId,
        nick: String,
        ident: String,
        host: String,
    },
    NickChange {
        session: SessionId,
        nick: String,
    },
    UserQuit {
        session: SessionId,
        reason: String,
    },
    ServerRestarted {
        server: ServerId,
        old_incarnation: Incarnation,
    },
    ActivateRules {
        version: u16,
    },
    Exclude {
        origin: OriginId,
        cutoff_seq: u64,
        votes: u16,
        lowest_hub: ServerId,
    },
    Readmit {
        origin: OriginId,
        from_seq: u64,
        to_seq: u64,
    },
    /// 8
    UserRegister {
        session: SessionId,
        nick: String,
        ident: String,
        host: String,
        realname: String,
        account: Option<String>,
        /// User mode `+i` from the start (`USER <u> <mode>` with bit 8 set, IRCu `m_user`). Last
        /// field; JSON may omit it (false).
        #[serde(default)]
        invisible: bool,
    },
    /// 9
    ChannelJoin {
        session: SessionId,
        channel: String,
        key: Option<String>,
    },
    /// 10
    ChannelPart {
        session: SessionId,
        channel: String,
        reason: String,
    },
    /// 11; `session` is the actor.
    ChannelKick {
        session: SessionId,
        channel: String,
        target: SessionId,
        reason: String,
    },
    /// 12; `session` is the actor.
    ChannelMode {
        session: SessionId,
        channel: String,
        changes: Vec<ModeChange>,
    },
    /// 13
    ChannelTopic {
        session: SessionId,
        channel: String,
        text: String,
    },
    /// 14
    ChannelInvite {
        session: SessionId,
        channel: String,
        target: SessionId,
    },
    /// 15
    UserAway {
        session: SessionId,
        message: Option<String>,
    },
    /// 16: a signed network config. `signature` is the admin's ed25519
    /// signature of `encode(&config)`; `votes` the emitter's reachable vote weight when it
    /// created the event (claimed, not checked).
    NetworkConfig {
        config: NetConfig,
        signature: Vec<u8>,
        votes: u16,
    },
    /// 17: user mode changes of `session`, by the user itself.
    UserMode {
        session: SessionId,
        changes: Vec<UserModeChange>,
    },
    /// 18 (split-semantics.md §4): this branch continues with the servers in `side`. Users of servers cut off stay
    /// as soft users until a `Netsplit` removes them (`State::soft_split`), members outside it are marked absent, and
    /// the channels just before are pushed as a fork base. `cut` is the emitter's contiguous seq per origin outside `side` (for the Log's
    /// branch placement; apply ignores it).
    Partition {
        side: BTreeSet<ServerId>,
        cut: BTreeMap<OriginId, u64>,
    },
    /// 19 (split-semantics.md §4): the state becomes `merge::merge_sides` of the referenced side states,
    /// which apply takes from a `apply::BlobSource` by hash (blob transfer is).
    Merge {
        sides: Vec<SideRef>,
    },
    /// 20 (hydra.md): `session` becomes a Hydra session whose primary attachment is
    /// `(event.origin, event.seq)`. By the owner; needs an account and a network config. `uplinks` are the hubs the
    /// owner's server declares as its uplinks (hydra.md "Owner-uplink domain": its signed-config link neighbours that
    /// are hubs, or itself on a hub), stored as the session's domain as given.
    HydraEnable {
        session: SessionId,
        #[serde(with = "crate::netconfig::key_hex")]
        token_hash: [u8; 32],
        ip: String,
        #[serde(default)]
        uplinks: BTreeSet<ServerId>,
    },
    /// 21: a standby attachment of `session`, from the standby's own server
    /// (`attach.origin`). `uplinks`: the standby's server's declared uplinks (as for `HydraEnable`), the session's
    /// next domain if this standby is promoted while the current domain is on the side.
    HydraAttach {
        session: SessionId,
        attach: AttachId,
        account: String,
        ip: String,
        #[serde(default)]
        uplinks: BTreeSet<ServerId>,
    },
    /// 22: the owner acknowledges standby `attach` on `server` in the current
    /// generation (self-contained: `server` must be `attach.origin.server`).
    HydraAck {
        session: SessionId,
        attach: AttachId,
        server: ServerId,
    },
    /// 23: standby `attach` leaves the session (by the owner or the standby's server).
    HydraDetach {
        session: SessionId,
        attach: AttachId,
        reason: String,
    },
    /// 24: voluntary handoff by the owner to the eligible standby `to`; with
    /// `keep_old` the old primary stays as an (unacked) standby.
    HydraPromote {
        session: SessionId,
        to: AttachId,
        keep_old: bool,
    },
    /// 25: the owner replaces the attach token's hash.
    HydraRekey {
        session: SessionId,
        #[serde(with = "crate::netconfig::key_hex")]
        token_hash: [u8; 32],
    },
    /// 26: a registered user with everything IRCu's `NICK` burst line carries (`UserRegister`'s
    /// successor): its IP, the replicated user modes and whether it is on TLS (`+z`, which
    /// `umodes.tls` follows). `invisible` is `+i` from the start, as in `UserRegister`.
    UserIntroduce {
        session: SessionId,
        nick: String,
        ident: String,
        host: String,
        ip: String,
        realname: String,
        account: Option<String>,
        umodes: UserModes,
        tls: bool,
        invisible: bool,
        /// The account's id (ircu2 `acc_id`) of a login before registration, which ircu2's introduction carries with
        /// the account (`umode_str`, `s_user.c` 1352-1377); 0: none, and ignored without `account`. JSON may omit it
        /// (0).
        #[serde(default)]
        account_id: u64,
        /// The account's flags (ircu2 `acc_flags`, `include/struct.h` 92) of that login, which the introduction
        /// carries after the id (`account:id:flags`, `s_user.c` 1360-1366); 0: none, and ignored without `account`.
        /// Last field; JSON may omit it (0).
        #[serde(default)]
        account_flags: u64,
    },
    /// 27: ircu2's `AC <user> <account> [<id> [<flags>]]` (`m_account.c` 124-186, accounts as in
    /// ircu network-wide): a user without an account logs in to `account` (SASL or services after registration); for
    /// a user with an account only the same name applies, bringing a first non-zero `id` and new `flags`. There is no
    /// logout and no rename: apply ignores another name (and a different non-zero id). `flags: None` keeps them.
    UserAccount {
        session: SessionId,
        account: String,
        id: u64,
        flags: Option<u64>,
    },
    /// 28: operator `session` kills `target`; the authority (`KILL`/`LOCAL_KILL`) is checked in apply
    /// against the replicated privileges.
    UserKill {
        session: SessionId,
        target: SessionId,
        reason: String,
    },
    /// 29: `OPMODE`: operator `session` changes `channel`'s modes without being a channel operator.
    OperMode {
        session: SessionId,
        channel: String,
        changes: Vec<ModeChange>,
    },
    /// 30: `CLEARMODE`: operator `session` clears the modes of `channel` named by the letters of `modes`
    /// (IRCu's set, `ovpsmikbl` and the flags after `p`).
    ClearMode {
        session: SessionId,
        channel: String,
        modes: String,
    },
    /// 31: operator `session` sets (adds, modifies, activates or deactivates) the global G-line `mask`
    /// (`user@host`, `user@ip/bits`, `#channel` for BADCHAN, `$R<realname>`). Times are wall milliseconds. `active`
    /// `None` leaves the activity as it is when the event applies (IRCu's `GLINE_MODIFY`, a change without `+`/`-`),
    /// so a concurrent (de)activation elsewhere is never undone; a new G-line is then added active.
    GlineSet {
        session: SessionId,
        mask: String,
        reason: String,
        expire_ms: u64,
        lifetime_ms: u64,
        #[serde(default)]
        active: Option<bool>,
    },
    /// 32: operator `session` sets the jupe of server `server`.
    JupeSet {
        session: SessionId,
        server: String,
        reason: String,
        expire_ms: u64,
        active: bool,
    },
    /// 33: delayed member `session` of `channel` becomes visible (spoke, or got op or voice).
    ChannelReveal {
        session: SessionId,
        channel: String,
    },
    /// 34: `SILENCE` changes of `session`'s list, in order.
    UserSilence {
        session: SessionId,
        changes: Vec<SilenceChange>,
    },
    /// 35 (resume.md): by the owner's server: `Some` sets the session's resume token hash (`tls`: the
    /// token's connection is on TLS; `hold_ms`: the owner's hold window), `None` makes it not resumable. Ignored while
    /// the session is held.
    ResumeToken {
        session: SessionId,
        #[serde(with = "crate::netconfig::key_hex_opt")]
        token_hash: Option<[u8; 32]>,
        tls: bool,
        hold_ms: u64,
    },
    /// 36: by the owner's server: the session's last connection went (`BRB`, or a transport loss); it is
    /// held until `until_ms` (wall clock), then quits with `quit`. `away` (`BRB`'s reason) is the away message
    /// meanwhile.
    ResumeHold {
        session: SessionId,
        until_ms: u64,
        quit: String,
        away: Option<String>,
    },
    /// 37: from any member server, which becomes the owner: a client resumed the session with the token
    /// hashing to `old_hash` (the current one); `token_hash` is the new connection's token. Generation + 1.
    ResumeTake {
        session: SessionId,
        #[serde(with = "crate::netconfig::key_hex")]
        old_hash: [u8; 32],
        #[serde(with = "crate::netconfig::key_hex")]
        token_hash: [u8; 32],
        tls: bool,
    },
    /// 38: from any member server: the held session's deadline passed (applies only with a stamp at or
    /// after it); the user quits with `reason`.
    ResumeExpire {
        session: SessionId,
        reason: String,
    },
    /// 39 (IRCv3 `setname`): by the owner's server: `session`'s realname becomes `realname`.
    /// Changes nothing while the network config has `features.setname` off (`rules::features`).
    UserRealname {
        session: SessionId,
        realname: String,
    },
    /// 40: the origin's server completed a hot reload (hot-reload.md): it now runs `build`, after a freeze
    /// of `freeze_ms`. Changes no state; every server notices its operators (`SNO_NETWORK`).
    ServerReloaded {
        build: String,
        freeze_ms: u64,
    },
    /// 41 (p10-border.md): P10 lines the border received, in their order, as one atomic step
    /// (`apply_p10`). Applies only from the configured border member (`NetConfig::p10`) and, once the P10
    /// side is linked, only from the origin (incarnation) that linked it (`P10State::owner`).
    P10Ops {
        ops: Vec<crate::p10::P10Op>,
    },
    /// 42: by the owner's server right after it took `session` over (a
    /// `ResumeTake` or a Hydra promotion): the user's `host` and `ip` become those of the connection that now carries
    /// it, so G-lines, bans and WHOIS see where the user is.
    UserAddress {
        session: SessionId,
        host: String,
        ip: String,
    },
    /// 43 (service-members.md): a service member acts as its server, with no pseudo-user (as uworld and GNUWorld's
    /// `mod.ccontrol` act over P10: modes, kills, G-lines, jupes, kicks, topics, invites, S-lines, user `OPMODE`s).
    /// Applies only from a service member's origin, within its grant (`service::check`); from any other origin it
    /// changes nothing. Carries no session.
    ///
    /// With `by`, a live pseudo-user of the same member, the act is shown with that pseudo-user as its source, as
    /// GNUWorld's acts are over P10 ([`ServiceAct::as_pseudo_user`]): the authority is still the grant's scopes alone
    /// (the pseudo-user needs no operator grant). `None`: the server's act. JSON may omit it.
    ServiceAct {
        act: ServiceAct,
        #[serde(default)]
        by: Option<SessionId>,
    },
    /// 44 (hydra.md "Starting a session"): a registered user whose connection starts a Hydra session, introduced and
    /// made a Hydra session in one step. The fields up to `invisible` are `UserIntroduce`'s and apply as it does;
    /// then, for the user just introduced, the session is created as `HydraEnable` creates it: the primary
    /// attachment is `(event.origin, event.seq)`, the token hash is `token_hash`, the session's address is `ip` and
    /// its domain `uplinks` (the hubs the owner's server declares, as in `HydraEnable`). The Hydra part needs what
    /// `HydraEnable` needs (an account, a network config, fewer sessions of the account than the limit) and at least
    /// one uplink; without it the user is introduced as an ordinary user. No server ever sees the user without its
    /// session, so every rendering of the user (views, the P10 border) is a Hydra session's from the first.
    HydraIntroduce {
        session: SessionId,
        nick: String,
        ident: String,
        host: String,
        ip: String,
        realname: String,
        account: Option<String>,
        umodes: UserModes,
        tls: bool,
        invisible: bool,
        #[serde(with = "crate::netconfig::key_hex")]
        token_hash: [u8; 32],
        uplinks: BTreeSet<ServerId>,
        /// As `UserIntroduce`'s. JSON may omit it (0).
        #[serde(default)]
        account_id: u64,
        /// As `UserIntroduce`'s. Last field; JSON may omit it (0).
        #[serde(default)]
        account_flags: u64,
    },
    /// 45 (p10-border.md "Handoff fence"): by the configured P10 gateway once the handoff fence on `gateway`, a
    /// previous gateway, is passed for good (every hub holds the move; p10-border.md "The link gate"): the entry
    /// `(incarnation, stamp)` of `P10State::previous_gateways` is removed. Applies only from the gateway the applied
    /// config names, from an incarnation not known to have restarted, and only when the entry matches exactly;
    /// otherwise (the fence moved on to a newer incarnation, a `Merge` re-fenced at its own stamp, the link moved
    /// again) it changes nothing.
    P10HandoffDone {
        gateway: ServerId,
        incarnation: Incarnation,
        stamp: Stamp,
    },
    /// 46 (split-semantics.md, "Soft split"): from a server of the current side, the soft split of each of `servers`
    /// ends: the users a `Partition` kept for it (`State::soft_split`) are removed as IRCu's `*.net *.split` QUITs
    /// remove them, and the P10 side goes with its link's server. Servers not soft split are ignored, so a repeated
    /// `Netsplit`, or one after the `Merge` that took a server back in, changes nothing.
    Netsplit {
        servers: BTreeSet<ServerId>,
    },
    /// 47 (rules version 2, `rules::TLS_FINGERPRINT_RULES`): `session`'s TLS client certificate fingerprint
    /// (`State::tls_fingerprints`) becomes `fingerprint`, the SHA-256 of the certificate as 64 lowercase hex digits
    /// (`rules::valid_tls_fingerprint`); `None` removes it. Sent by the server whose connection carries the user:
    /// - just **before** the `UserIntroduce` or `HydraIntroduce` of a connection with a certificate, for the session
    ///   it introduces (the introducing server's events apply in their order, so no state shows the user without
    ///   it); the introduction keeps it only for the user it creates with `+z`;
    /// - by the owner's server right after it took `session` over (a `ResumeTake` or a Hydra promotion), when the
    ///   connection now carrying the user has another certificate than the one recorded.
    ///
    /// For an existing user only the owner's server's applies (rule 4), and a fingerprint only for a user with `+z`.
    /// Below rules version 2, and for a fingerprint that is not well formed, it changes nothing.
    UserTlsFingerprint {
        session: SessionId,
        fingerprint: Option<String>,
    },
}

/// A service member's act ([`Payload::ServiceAct`]), its server's or, with `by`, one of its pseudo-users'. Variant
/// order is append-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ServiceAct {
    /// `MODE <channel> …` from the service's server (scope `channel.mode`; `+R` also `channel.register`).
    Mode {
        channel: String,
        changes: Vec<ModeChange>,
    },
    /// `OPMODE <channel> …` from the service's server (scope `channel.opmode`; `+R` also `channel.register`).
    OpMode {
        channel: String,
        changes: Vec<ModeChange>,
    },
    /// `CLEARMODE <channel> <modes>` from the service's server (scope `channel.clearmode`).
    ClearMode { channel: String, modes: String },
    /// `KILL <target> :<reason>` from the service's server (scope `user.kill`). Never a channel service (`+k`) or
    /// another service's pseudo-user.
    Kill { target: SessionId, reason: String },
    /// A global G-line set by the service's server (scope `gline`): the fields of [`Payload::GlineSet`], with the
    /// same semantics (`active: None` modifies; `Some(false)` deactivates, the only removal, as in ircu2), the expiry
    /// at most the grant's `gline_max_ms` after the event's stamp.
    Gline {
        mask: String,
        reason: String,
        expire_ms: u64,
        lifetime_ms: u64,
        active: Option<bool>,
    },
    /// A jupe set, activated or deactivated by the service's server (scope `jupe`), as [`Payload::JupeSet`]. A
    /// deactivation keeps the jupe's reason and expiry; deactivating a server without a live jupe changes nothing.
    Jupe {
        server: String,
        reason: String,
        expire_ms: u64,
        active: bool,
    },
    /// `KICK <channel> <target> :<reason>` from the service's server (scope `channel.kick`). Never a channel
    /// service (`+k`).
    Kick {
        channel: String,
        target: SessionId,
        reason: String,
    },
    /// `TOPIC <channel> :<text>` from the service's server (scope `channel.topic`); empty text clears it.
    Topic { channel: String, text: String },
    /// `INVITE <target> <channel>` from the service's server (scope `channel.invite`): the target may join past `+i`.
    Invite { channel: String, target: SessionId },
    /// An S-line set by the spam filter's server (scope `sline`; ircu2's `SL`): the pattern, `+`/`-`, the absolute
    /// expiry in Unix seconds (0 never) and the message types. Needs the signed config's `[sline]` table.
    Sline {
        pattern: String,
        active: bool,
        expire: u64,
        types: crate::sline::SlineTypes,
    },
    /// `OPMODE <nick> +o|-o|+x` from the service's server (scope `user.opmode`; ircu2's `ms_opmode`, as a uworld
    /// server's `OM` over P10, `P10Op::UserOpMode`): `+o` makes a user who is no operator one of `class` (an
    /// `OperGrant::ServiceMember`, network-wide), re-classes a grant this member gave, and leaves any other operator
    /// grant as it is; `-o` removes any operator grant, `+x` hides the host of a user with an account. Only mesh
    /// users, never the service's own pseudo-users.
    UserOpMode {
        target: SessionId,
        mode: crate::p10::UserOpMode,
        /// With `+o`: a class of the grant's `oper_classes`; `None` is the grant's default (its first). Only `+o`
        /// carries one.
        class: Option<String>,
    },
    /// A burst join of the act's pseudo-user (`by`, required; scope `channel.burst`), applied by every node as one
    /// member of an ircu2 `BURST` (`m_burst.c` `ms_burst`), as GNUWorld's `xServer::JoinChannel` joins its clients
    /// (`server.cc`):
    /// - no such channel: it is created at `ts` (`None`: the event's time) with exactly `modes`, the pseudo-user
    ///   joined with `op`/`voice`;
    /// - the channel exists, `ts` is `None` (or 0) or not older than the channel's: the pseudo-user joins with
    ///   `op`/`voice` at the channel's TS (GNUWorld never bursts a newer one, `server.cc` 1452-1458), `modes` are
    ///   added as an equal-TS `BURST` adds them (flags or'ed, the smaller key and limit), already a member: the
    ///   status is added;
    /// - `ts` older than the channel's (scope `channel.burst.ts` too): the channel takes it, its modes, key, limit,
    ///   bans, ban exceptions, topic and every member's op and voice are wiped (`m_burst.c` 281-360; GNUWorld's
    ///   `removeAllChanModes`), then the pseudo-user is joined with its status and `modes` set. Members are not
    ///   kicked as net riders.
    ///
    /// `+R` in `modes` also needs `channel.register`. Clients see the `JOIN` and then a server `MODE`, as for a
    /// member of a netjoin.
    BurstJoin {
        channel: String,
        ts: Option<u64>,
        modes: crate::state::ChannelModes,
        op: bool,
        voice: bool,
    },
    /// `MODE <channel> … <ts>` (rules version 2, `rules::MODE_TS_RULES`): [`ServiceAct::Mode`] with the channel's
    /// timestamp, as GNUWorld's `xServer::Mode(chan, modes, channelTS)` sends it without joining (scope `channel.ts`
    /// too). `ts`, in Unix seconds, applies as a P10 server's `MODE` timestamp (`p10::strict::mode_ts`, ircu2
    /// `channel.c` 3515-3552), compared with the channel's in whole seconds (`p10::strict::ts_of`):
    /// - older than the channel's: the channel takes it and the changes apply; nothing is wiped (3525-3526);
    /// - equal: the changes apply;
    /// - newer: the act is refused (`service::Refusal::NewerTs`), as ircu2 bounces a desynced server's `MODE`;
    /// - 0: no timestamp, as [`ServiceAct::Mode`].
    ///
    /// Below rules version 2 it is refused (`service::Refusal::Rules`). Clients see the `MODE` only.
    ModeTs {
        channel: String,
        changes: Vec<ModeChange>,
        ts: u64,
    },
    /// `OPMODE <channel> …` with the channel's timestamp (rules version 2): [`ServiceAct::OpMode`] with `ts` as for
    /// [`ServiceAct::ModeTs`] (scope `channel.ts` too).
    OpModeTs {
        channel: String,
        changes: Vec<ModeChange>,
        ts: u64,
    },
}

impl ServiceAct {
    /// The pseudo-user event `by`'s act is shown as (and applied as, once the service check passed): `Mode` a
    /// `ChannelMode`, `OpMode` an `OperMode`, `ClearMode` a `ClearMode`, `Kill` a `UserKill`, `Gline` a `GlineSet`,
    /// `Jupe` a `JupeSet`, `Kick` a `ChannelKick`, `Topic` a `ChannelTopic`, `Invite` a `ChannelInvite`. `UserOpMode`
    /// and `Sline` have no user form (`None`): they stay the server's; `BurstJoin` neither (it is a join and the
    /// server's mode, as a `BURST` is shown). `ModeTs` and `OpModeTs` are shown as `Mode` and `OpMode`: apply takes
    /// their timestamp into the channel before the changes (`apply_service`).
    pub fn as_pseudo_user(&self, by: SessionId) -> Option<Payload> {
        let session = by;
        Some(match self.clone() {
            ServiceAct::Mode { channel, changes }
            | ServiceAct::ModeTs {
                channel, changes, ..
            } => Payload::ChannelMode {
                session,
                channel,
                changes,
            },
            ServiceAct::OpMode { channel, changes }
            | ServiceAct::OpModeTs {
                channel, changes, ..
            } => Payload::OperMode {
                session,
                channel,
                changes,
            },
            ServiceAct::ClearMode { channel, modes } => Payload::ClearMode {
                session,
                channel,
                modes,
            },
            ServiceAct::Kill { target, reason } => Payload::UserKill {
                session,
                target,
                reason,
            },
            ServiceAct::Gline {
                mask,
                reason,
                expire_ms,
                lifetime_ms,
                active,
            } => Payload::GlineSet {
                session,
                mask,
                reason,
                expire_ms,
                lifetime_ms,
                active,
            },
            ServiceAct::Jupe {
                server,
                reason,
                expire_ms,
                active,
            } => Payload::JupeSet {
                session,
                server,
                reason,
                expire_ms,
                active,
            },
            ServiceAct::Kick {
                channel,
                target,
                reason,
            } => Payload::ChannelKick {
                session,
                channel,
                target,
                reason,
            },
            ServiceAct::Topic { channel, text } => Payload::ChannelTopic {
                session,
                channel,
                text,
            },
            ServiceAct::Invite { channel, target } => Payload::ChannelInvite {
                session,
                channel,
                target,
            },
            ServiceAct::UserOpMode { .. }
            | ServiceAct::Sline { .. }
            | ServiceAct::BurstJoin { .. } => return None,
        })
    }
}

impl Event {
    /// The event as clients and the P10 side are shown it: a service act with a source pseudo-user
    /// ([`Payload::ServiceAct`] `by`) as that pseudo-user's event ([`ServiceAct::as_pseudo_user`], with the
    /// pseudo-user as the event's session); any other event as it is.
    pub fn presented(&self) -> std::borrow::Cow<'_, Event> {
        if let Payload::ServiceAct { act, by: Some(by) } = &self.payload
            && let Some(payload) = act.as_pseudo_user(*by)
        {
            return std::borrow::Cow::Owned(Event {
                session: Some((*by, Generation(0))),
                payload,
                ..self.clone()
            });
        }
        std::borrow::Cow::Borrowed(self)
    }
}

/// One change of a `UserSilence` event: add (`on`) or remove `mask`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SilenceChange {
    pub mask: String,
    pub on: bool,
}

/// One side of a `Merge`: its servers, its contiguous seq per origin (`cut`), its highest stamp, and the hash of its
/// `merge::SideState` (`SideState::hash`, the blake3 of the side's state encoding).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SideRef {
    pub side: BTreeSet<ServerId>,
    pub cut: BTreeMap<OriginId, u64>,
    pub max_stamp: Stamp,
    #[serde(with = "crate::netconfig::key_hex")]
    pub hash: [u8; 32],
}

/// One change of a `UserMode` event. Variant order is append-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum UserModeChange {
    /// `+i` / `-i`.
    Invisible { on: bool },
    /// `+o` with `grant`: only from the owner's exact origin, which checked `OPER` against its
    /// `[[oper]]` entry or took the grant from the account backend's login; apply stores it as `User::oper` if the
    /// class exists and the grant is well formed (an `OperGrant::Oper` must name the emitting server as its `node`).
    Oper { grant: OperGrant },
    /// `-o`.
    Deoper,
    /// `+w` / `-w`.
    Wallops { on: bool },
    /// `+d` / `-d`.
    Deaf { on: bool },
    /// `+g` / `-g`.
    Debug { on: bool },
    /// `+R` / `-R`.
    BlockUnauth { on: bool },
    /// `+x` (there is no `-x`; `on: false` changes nothing).
    HiddenHost { on: bool },
    /// `+I` / `-I`.
    HideIdle { on: bool },
    /// `+c` / `-c`.
    CommonChans { on: bool },
    /// `+k` / `-k`.
    ChServ { on: bool },
    /// `+B` / `-B` (IRCv3 bot mode): changes nothing while the network config has
    /// `features.bot_mode` off (`rules::features`).
    Bot { on: bool },
}

/// One change of a `ChannelMode` event. Variant order is append-only.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum ModeChange {
    Flag { flag: ChanFlag, on: bool },
    Key(Option<String>),
    Limit(Option<u32>),
    Op { target: SessionId, on: bool },
    Voice { target: SessionId, on: bool },
    Ban { mask: String, on: bool },
    Except { mask: String, on: bool },
}

/// Boolean channel modes. Variant order is append-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ChanFlag {
    InviteOnly,
    Moderated,
    NoExternal,
    TopicOps,
    Secret,
    Private,
    /// `+r`.
    RegOnly,
    /// `+D`.
    DelJoins,
    /// `+R`.
    Registered,
    /// `+c`.
    NoColour,
    /// `+C`.
    NoCtcp,
    /// `+u`.
    NoPartMsgs,
    /// `+M`.
    ModerateNoReg,
    /// `+Z`.
    TlsOnly,
}

/// Position in the total order. Own-stamp events have sub = 0. An event readmitted by Readmit R
/// has key (R.stamp, seq), and seq >= 1, so it sorts right after R. An event a `Merge` M
/// places after itself (split-semantics.md §4 "Log") has key `(M.stamp, 1, own stamp)`:
/// right after M, in the order of the events' own stamps (which keeps per-origin FIFO and causal
/// order across origins). Keys are unique.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct OrderKey {
    pub stamp: Stamp,
    pub sub: u64,
    /// Own stamp of an event a Merge placed; `Stamp::ZERO` for every other key.
    #[serde(default = "zero_stamp")]
    pub tie: Stamp,
}

fn zero_stamp() -> Stamp {
    Stamp::ZERO
}

impl OrderKey {
    /// `(stamp, sub)` with `tie = Stamp::ZERO`: an own-stamp or Readmit-placed key.
    pub fn new(stamp: Stamp, sub: u64) -> OrderKey {
        OrderKey {
            stamp,
            sub,
            tie: Stamp::ZERO,
        }
    }

    /// Key of an event (own stamp `own`) a Merge stamped `merge` places right after itself.
    pub fn after_merge(merge: Stamp, own: Stamp) -> OrderKey {
        OrderKey {
            stamp: merge,
            sub: 1,
            tie: own,
        }
    }
}

/// Precedence of an Exclude (smaller = stronger): (Reverse(votes), lowest_hub, stamp).
pub type Precedence = (std::cmp::Reverse<u16>, ServerId, Stamp);

impl Event {
    /// Event identity `(origin, seq)`.
    pub fn id(&self) -> (OriginId, u64) {
        (self.origin, self.seq)
    }

    /// Own key: `(stamp, 0)`.
    pub fn order_key(&self) -> OrderKey {
        OrderKey::new(self.stamp, 0)
    }

    /// `Exclude | Readmit`.
    pub fn is_fence(&self) -> bool {
        matches!(
            self.payload,
            Payload::Exclude { .. } | Payload::Readmit { .. }
        )
    }

    /// `Partition | Merge` (the branch fences, split-semantics.md §4 "Log").
    pub fn is_branch_fence(&self) -> bool {
        matches!(
            self.payload,
            Payload::Partition { .. } | Payload::Merge { .. }
        )
    }

    /// `Some` only for `Exclude`.
    pub fn precedence(&self) -> Option<Precedence> {
        match self.payload {
            Payload::Exclude {
                votes, lowest_hub, ..
            } => Some((std::cmp::Reverse(votes), lowest_hub, self.stamp)),
            _ => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::encoding::{decode, encode};

    fn origin(s: u32, i: u64) -> OriginId {
        OriginId {
            server: ServerId(s),
            incarnation: Incarnation(i),
        }
    }

    fn sid() -> SessionId {
        SessionId(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210)
    }

    /// One payload of every variant, in declaration order.
    fn all_payloads() -> Vec<Payload> {
        vec![
            Payload::Probe { value: u64::MAX },
            Payload::UserConnect {
                session: sid(),
                nick: "alice".into(),
                ident: "a".into(),
                host: "example.org".into(),
            },
            Payload::NickChange {
                session: sid(),
                nick: "[Bob]".into(),
            },
            Payload::UserQuit {
                session: sid(),
                reason: "bye ünïcode".into(),
            },
            Payload::ServerRestarted {
                server: ServerId(2),
                old_incarnation: Incarnation(1_767_225_600_000),
            },
            Payload::ActivateRules { version: 2 },
            Payload::Exclude {
                origin: origin(3, 9),
                cutoff_seq: 10,
                votes: 2,
                lowest_hub: ServerId(1),
            },
            Payload::Readmit {
                origin: origin(3, 9),
                from_seq: 11,
                to_seq: 245,
            },
            Payload::UserRegister {
                session: sid(),
                nick: "alice".into(),
                ident: "a".into(),
                host: "example.org".into(),
                realname: "Alice Ü".into(),
                account: Some("acct".into()),
                invisible: true,
            },
            Payload::ChannelJoin {
                session: sid(),
                channel: "#Chan".into(),
                key: Some("k".into()),
            },
            Payload::ChannelPart {
                session: sid(),
                channel: "#chan".into(),
                reason: "bye".into(),
            },
            Payload::ChannelKick {
                session: sid(),
                channel: "#chan".into(),
                target: SessionId(7),
                reason: "out".into(),
            },
            Payload::ChannelMode {
                session: sid(),
                channel: "#chan".into(),
                changes: all_mode_changes(),
            },
            Payload::ChannelTopic {
                session: sid(),
                channel: "#chan".into(),
                text: "topic".into(),
            },
            Payload::ChannelInvite {
                session: sid(),
                channel: "#chan".into(),
                target: SessionId(7),
            },
            Payload::UserAway {
                session: sid(),
                message: Some("away".into()),
            },
            Payload::NetworkConfig {
                config: crate::netconfig::test_config(2),
                signature: vec![0xaa; 64],
                votes: 3,
            },
            Payload::UserMode {
                session: sid(),
                changes: vec![UserModeChange::Invisible { on: true }],
            },
            Payload::Partition {
                side: BTreeSet::from([ServerId(1), ServerId(2)]),
                cut: BTreeMap::from([(origin(3, 9), 17)]),
            },
            Payload::Merge {
                sides: vec![SideRef {
                    side: BTreeSet::from([ServerId(3)]),
                    cut: BTreeMap::from([(origin(3, 9), 40)]),
                    max_stamp: Stamp::ZERO,
                    hash: [0xab; 32],
                }],
            },
            Payload::HydraEnable {
                session: sid(),
                token_hash: [0x11; 32],
                ip: "192.0.2.1".into(),
                uplinks: BTreeSet::from([ServerId(1)]),
            },
            Payload::HydraAttach {
                session: sid(),
                attach: attach_id(),
                account: "acct".into(),
                ip: "192.0.2.1".into(),
                uplinks: BTreeSet::from([ServerId(1), ServerId(3)]),
            },
            Payload::HydraAck {
                session: sid(),
                attach: attach_id(),
                server: ServerId(2),
            },
            Payload::HydraDetach {
                session: sid(),
                attach: attach_id(),
                reason: "quit".into(),
            },
            Payload::HydraPromote {
                session: sid(),
                to: attach_id(),
                keep_old: true,
            },
            Payload::HydraRekey {
                session: sid(),
                token_hash: [0x22; 32],
            },
            Payload::UserIntroduce {
                account_id: 0,
                account_flags: 7,
                session: sid(),
                nick: "alice".into(),
                ident: "a".into(),
                host: "example.org".into(),
                ip: "192.0.2.1".into(),
                realname: "Alice".into(),
                account: Some("acct".into()),
                umodes: UserModes {
                    wallops: true,
                    hidden_host: true,
                    pseudo_oper: true,
                    ..UserModes::default()
                },
                tls: true,
                invisible: true,
            },
            Payload::UserAccount {
                session: sid(),
                account: "acct".into(),
                id: 42,
                flags: Some(7),
            },
            Payload::UserKill {
                session: sid(),
                target: SessionId(7),
                reason: "out".into(),
            },
            Payload::OperMode {
                session: sid(),
                channel: "#chan".into(),
                changes: all_mode_changes(),
            },
            Payload::ClearMode {
                session: sid(),
                channel: "#chan".into(),
                modes: "ovpsmikbl".into(),
            },
            Payload::GlineSet {
                session: sid(),
                mask: "*@192.0.2.0/24".into(),
                reason: "spam".into(),
                expire_ms: 1_767_225_700_000,
                lifetime_ms: 1_767_225_800_000,
                active: Some(true),
            },
            Payload::JupeSet {
                session: sid(),
                server: "old.example".into(),
                reason: "gone".into(),
                expire_ms: 1_767_225_700_000,
                active: true,
            },
            Payload::ChannelReveal {
                session: sid(),
                channel: "#chan".into(),
            },
            Payload::UserSilence {
                session: sid(),
                changes: vec![SilenceChange {
                    mask: "*!*@spam".into(),
                    on: true,
                }],
            },
            Payload::ResumeToken {
                session: sid(),
                token_hash: Some([5; 32]),
                tls: true,
                hold_ms: 60_000,
            },
            Payload::ResumeHold {
                session: sid(),
                until_ms: 1_767_225_660_000,
                quit: "Quit: brb".into(),
                away: Some("brb".into()),
            },
            Payload::ResumeTake {
                session: sid(),
                old_hash: [5; 32],
                token_hash: [6; 32],
                tls: false,
            },
            Payload::ResumeExpire {
                session: sid(),
                reason: "Quit: brb".into(),
            },
            Payload::UserRealname {
                session: sid(),
                realname: "Alice A.".into(),
            },
            Payload::ServerReloaded {
                build: "0.1.0+abc".into(),
                freeze_ms: 12,
            },
            Payload::P10Ops {
                ops: vec![
                    crate::p10::P10Op::EndOfBurst {
                        numeric: crate::p10::ServerNumeric(3),
                    },
                    crate::p10::P10Op::Join {
                        session: sid(),
                        channel: "#chan".into(),
                        ts: Some(1_767_225_600),
                    },
                ],
            },
            Payload::UserAddress {
                session: sid(),
                host: "new.example.org".into(),
                ip: "203.0.113.9".into(),
            },
        ]
    }

    /// The `P10HandoffDone` payload (45): its variant index, its postcard bytes (the server id, the incarnation, then
    /// the stamp's fields in order) and its JSON shape.
    #[test]
    fn p10_handoff_done_payload_index_bytes_and_json() {
        let p = Payload::P10HandoffDone {
            gateway: ServerId(1),
            incarnation: Incarnation(7),
            stamp: Stamp {
                wall_ms: 300,
                counter: 2,
                server: ServerId(3),
                incarnation: Incarnation(5),
            },
        };
        assert_eq!(hex(&encode(&p)), "2d0107ac02020305");
        let v = serde_json::to_value(&p).expect("json");
        assert_eq!(v["P10HandoffDone"]["gateway"], 1);
        assert_eq!(v["P10HandoffDone"]["incarnation"], 7);
        assert_eq!(v["P10HandoffDone"]["stamp"]["wall_ms"], 300);
        assert_eq!(serde_json::from_value::<Payload>(v).ok().as_ref(), Some(&p));
    }

    /// The `Netsplit` payload (46): its variant index, its postcard bytes (the set of server ids) and its JSON shape.
    #[test]
    fn netsplit_payload_index_bytes_and_json() {
        let p = Payload::Netsplit {
            servers: BTreeSet::from([ServerId(3), ServerId(4)]),
        };
        assert_eq!(hex(&encode(&p)), "2e020304");
        let v = serde_json::to_value(&p).expect("json");
        assert_eq!(v["Netsplit"]["servers"], serde_json::json!([3, 4]));
        assert_eq!(serde_json::from_value::<Payload>(v).ok().as_ref(), Some(&p));
    }

    /// The `UserTlsFingerprint` payload (47, appended): its variant index, its postcard bytes (the session, then the
    /// optional fingerprint) and its JSON shape.
    #[test]
    fn user_tls_fingerprint_payload_index_bytes_and_json() {
        let p = Payload::UserTlsFingerprint {
            session: SessionId(7),
            fingerprint: Some("0f".repeat(32)),
        };
        assert_eq!(
            hex(&encode(&p)),
            format!("2f070140{}", hex("0f".repeat(32).as_bytes()))
        );
        let v = serde_json::to_value(&p).expect("json");
        assert_eq!(v["UserTlsFingerprint"]["fingerprint"], "0f".repeat(32));
        assert_eq!(serde_json::from_value::<Payload>(v).ok().as_ref(), Some(&p));
        let none = Payload::UserTlsFingerprint {
            session: SessionId(7),
            fingerprint: None,
        };
        assert_eq!(hex(&encode(&none)), "2f0700");
    }

    /// `ServiceAct::ModeTs` (12) and `ServiceAct::OpModeTs` (13), appended: the channel, the changes, then the
    /// timestamp.
    #[test]
    fn mode_ts_acts_are_appended() {
        let act = |act| Payload::ServiceAct { act, by: None };
        let mode = act(ServiceAct::ModeTs {
            channel: "#c".into(),
            changes: Vec::new(),
            ts: 1000,
        });
        assert_eq!(hex(&encode(&mode)), "2b0c02236300e80700");
        let opmode = act(ServiceAct::OpModeTs {
            channel: "#c".into(),
            changes: Vec::new(),
            ts: 1000,
        });
        assert_eq!(hex(&encode(&opmode)), "2b0d02236300e80700");
        for p in [mode, opmode] {
            let v = serde_json::to_value(&p).expect("json");
            assert_eq!(serde_json::from_value::<Payload>(v).ok().as_ref(), Some(&p));
        }
    }

    /// The `UserAddress` payload (42): its variant index and JSON shape.
    #[test]
    fn user_address_payload_index_and_json() {
        let all = all_payloads();
        let p = &all[42];
        assert_eq!(crate::encoding::encode(p)[0], 42);
        let v = serde_json::to_value(p).expect("json");
        assert_eq!(v["UserAddress"]["host"], "new.example.org");
        assert_eq!(v["UserAddress"]["ip"], "203.0.113.9");
        assert_eq!(serde_json::from_value::<Payload>(v).ok().as_ref(), Some(p));
    }

    /// The `HydraIntroduce` payload (44): its variant index, its postcard bytes (the `UserIntroduce` fields up to
    /// `invisible`, then the token hash, the uplinks, the account id and flags) and its JSON shape (the token hash as hex, as
    /// in `HydraEnable`).
    #[test]
    fn hydra_introduce_payload_index_bytes_and_json() {
        let p = Payload::HydraIntroduce {
            account_id: 0,
            account_flags: 0,
            session: sid(),
            nick: "alice".into(),
            ident: "a".into(),
            host: "example.org".into(),
            ip: "192.0.2.1".into(),
            realname: "Alice".into(),
            account: Some("acct".into()),
            umodes: UserModes::default(),
            tls: true,
            invisible: false,
            token_hash: [0x11; 32],
            uplinks: BTreeSet::from([ServerId(1), ServerId(3)]),
        };
        assert_eq!(
            hex(&encode(&p)),
            format!(
                "2c90e4d0b287d3aeeefedfb7de9af1d9a2a30205616c69636501610b6578616d706c652e6f7267093139322e302e322e3105416c696365010461636374000000000000000000000100{}0201030000",
                "11".repeat(32)
            )
        );
        let v = serde_json::to_value(&p).expect("json");
        assert_eq!(v["HydraIntroduce"]["token_hash"], "11".repeat(32));
        assert_eq!(v["HydraIntroduce"]["uplinks"], serde_json::json!([1, 3]));
        assert_eq!(serde_json::from_value::<Payload>(v).ok().as_ref(), Some(&p));
    }

    /// The `ServiceAct` payload (43): its variant index, its postcard bytes (the act, then the source pseudo-user) and
    /// its JSON shape (`by` may be omitted: the server's act).
    #[test]
    fn service_act_payload_index_bytes_and_json() {
        let p = Payload::ServiceAct {
            act: ServiceAct::Kill {
                target: SessionId(7),
                reason: "out".into(),
            },
            by: Some(SessionId(9)),
        };
        assert_eq!(hex(&encode(&p)), "2b0307036f75740109");
        let v = serde_json::to_value(&p).expect("json");
        assert_eq!(v["ServiceAct"]["by"], serde_json::json!(SessionId(9)));
        assert_eq!(serde_json::from_value::<Payload>(v).ok().as_ref(), Some(&p));
        let server = serde_json::json!({"ServiceAct": {"act": {"Kill": {"target": SessionId(7), "reason": "out"}}}});
        assert_eq!(
            serde_json::from_value::<Payload>(server).ok(),
            Some(Payload::ServiceAct {
                act: ServiceAct::Kill {
                    target: SessionId(7),
                    reason: "out".into(),
                },
                by: None,
            })
        );
    }

    /// The `ServiceAct::BurstJoin` act (11, appended) and the reason of `P10Op::Part` (15): their postcard bytes, and
    /// JSON that may omit the part's reason.
    #[test]
    fn burst_join_act_and_part_reason_bytes() {
        let p = Payload::ServiceAct {
            act: ServiceAct::BurstJoin {
                channel: "#c".into(),
                ts: Some(5000),
                modes: crate::state::ChannelModes {
                    secret: true,
                    ..Default::default()
                },
                op: true,
                voice: false,
            },
            by: Some(SessionId(9)),
        };
        assert_eq!(
            hex(&encode(&p)),
            "2b0b0223630188270000000001000000000000000000000001000109"
        );
        let part = Payload::P10Ops {
            ops: vec![crate::p10::P10Op::Part {
                session: SessionId(7),
                channel: "#c".into(),
                reason: "bye".into(),
            }],
        };
        assert_eq!(hex(&encode(&part)), "29010f0702236303627965");
        let bare = serde_json::json!({"P10Ops": {"ops": [{"Part": {"session": SessionId(7), "channel": "#c"}}]}});
        assert_eq!(
            serde_json::from_value::<Payload>(bare).ok(),
            Some(Payload::P10Ops {
                ops: vec![crate::p10::P10Op::Part {
                    session: SessionId(7),
                    channel: "#c".into(),
                    reason: String::new(),
                }],
            })
        );
    }

    /// The P10 ops payload's JSON (the test-control inject and `/state` dumps read it).
    #[test]
    fn p10_payload_json_shape() {
        let all = all_payloads();
        let v = serde_json::to_value(&all[41]).expect("json");
        assert_eq!(
            v["P10Ops"]["ops"][0],
            serde_json::json!({"EndOfBurst": {"numeric": 3}})
        );
        assert_eq!(v["P10Ops"]["ops"][1]["Join"]["ts"], 1_767_225_600);
        assert_eq!(
            serde_json::from_value::<Payload>(v).ok().as_ref(),
            Some(&all[41])
        );
    }

    /// One change of every `UserModeChange` variant, in declaration order.
    fn all_user_mode_changes() -> Vec<UserModeChange> {
        vec![
            UserModeChange::Invisible { on: true },
            UserModeChange::Oper {
                grant: crate::oper::OperGrant::Service {
                    class: "oper".into(),
                    scope: None,
                },
            },
            UserModeChange::Deoper,
            UserModeChange::Wallops { on: true },
            UserModeChange::Deaf { on: true },
            UserModeChange::Debug { on: true },
            UserModeChange::BlockUnauth { on: true },
            UserModeChange::HiddenHost { on: true },
            UserModeChange::HideIdle { on: true },
            UserModeChange::CommonChans { on: true },
            UserModeChange::ChServ { on: true },
            UserModeChange::Bot { on: true },
        ]
    }

    fn attach_id() -> AttachId {
        AttachId {
            origin: origin(2, 9),
            n: 4,
        }
    }

    /// One change of every `ModeChange` variant, in declaration order.
    fn all_mode_changes() -> Vec<ModeChange> {
        vec![
            ModeChange::Flag {
                flag: ChanFlag::Secret,
                on: true,
            },
            ModeChange::Key(Some("k".into())),
            ModeChange::Limit(Some(5)),
            ModeChange::Op {
                target: SessionId(7),
                on: true,
            },
            ModeChange::Voice {
                target: SessionId(7),
                on: false,
            },
            ModeChange::Ban {
                mask: "*!*@bad".into(),
                on: true,
            },
            ModeChange::Except {
                mask: "*!*@good".into(),
                on: false,
            },
        ]
    }

    const ALL_FLAGS: [ChanFlag; 14] = [
        ChanFlag::InviteOnly,
        ChanFlag::Moderated,
        ChanFlag::NoExternal,
        ChanFlag::TopicOps,
        ChanFlag::Secret,
        ChanFlag::Private,
        ChanFlag::RegOnly,
        ChanFlag::DelJoins,
        ChanFlag::Registered,
        ChanFlag::NoColour,
        ChanFlag::NoCtcp,
        ChanFlag::NoPartMsgs,
        ChanFlag::ModerateNoReg,
        ChanFlag::TlsOnly,
    ];

    fn event_with(payload: Payload, seq: u64) -> Event {
        let o = origin(1, 1_767_225_600_000);
        let session = match &payload {
            Payload::UserConnect { session, .. }
            | Payload::NickChange { session, .. }
            | Payload::UserQuit { session, .. }
            | Payload::UserRegister { session, .. }
            | Payload::ChannelJoin { session, .. }
            | Payload::ChannelPart { session, .. }
            | Payload::ChannelKick { session, .. }
            | Payload::ChannelMode { session, .. }
            | Payload::ChannelTopic { session, .. }
            | Payload::ChannelInvite { session, .. }
            | Payload::UserAway { session, .. }
            | Payload::UserMode { session, .. }
            | Payload::UserIntroduce { session, .. }
            | Payload::UserAccount { session, .. }
            | Payload::UserKill { session, .. }
            | Payload::OperMode { session, .. }
            | Payload::ClearMode { session, .. }
            | Payload::GlineSet { session, .. }
            | Payload::JupeSet { session, .. }
            | Payload::ChannelReveal { session, .. }
            | Payload::UserSilence { session, .. }
            | Payload::UserRealname { session, .. }
            | Payload::UserAddress { session, .. }
            | Payload::HydraIntroduce { session, .. } => Some((*session, Generation(0))),
            Payload::ResumeToken { session, .. }
            | Payload::ResumeHold { session, .. }
            | Payload::ResumeTake { session, .. }
            | Payload::ResumeExpire { session, .. } => Some((*session, Generation(2))),
            Payload::HydraEnable { session, .. }
            | Payload::HydraAttach { session, .. }
            | Payload::HydraAck { session, .. }
            | Payload::HydraDetach { session, .. }
            | Payload::HydraPromote { session, .. }
            | Payload::HydraRekey { session, .. } => Some((*session, Generation(3))),
            _ => None,
        };
        Event {
            origin: o,
            seq,
            stamp: Stamp {
                wall_ms: 1_767_225_600_000 + seq,
                counter: 3,
                server: o.server,
                incarnation: o.incarnation,
            },
            session,
            payload,
        }
    }

    #[test]
    fn event_roundtrip_postcard() {
        for (i, payload) in all_payloads().into_iter().enumerate() {
            let ev = event_with(payload, i as u64 + 1);
            let bytes = encode(&ev);
            let back: Event = decode(&bytes).expect("decode event");
            assert_eq!(back, ev);
        }
    }

    #[test]
    fn payload_variant_indices_are_append_only() {
        // postcard encodes the variant index as the first (varint) byte; this locks the order.
        for (i, payload) in all_payloads().iter().enumerate() {
            assert_eq!(encode(payload)[0] as usize, i, "{payload:?}");
        }
    }

    /// Lowercase hex of `bytes`.
    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    /// The bytes of lowercase hex `s`.
    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).expect("hex"))
            .collect()
    }

    /// Asserts `encode(value) == golden` and `decode(golden) == value` for each pair; on a mismatch prints the whole
    /// table of actual encodings so a reviewer sees every change at once.
    fn assert_frozen<T>(what: &str, values: &[T], golden: &[&str])
    where
        T: Serialize + serde::de::DeserializeOwned + PartialEq + std::fmt::Debug,
    {
        assert_eq!(values.len(), golden.len(), "{what}: table length");
        let actual: Vec<String> = values.iter().map(|v| hex(&encode(v))).collect();
        let changed: Vec<usize> = (0..values.len())
            .filter(|&i| actual[i] != golden[i])
            .collect();
        assert!(
            changed.is_empty(),
            "{what}: frozen encodings changed at {changed:?}; a released format may only change under a new rules \
             version. Actual table:\n{}",
            actual
                .iter()
                .map(|h| format!("        \"{h}\",\n"))
                .collect::<String>()
        );
        for (value, g) in values.iter().zip(golden) {
            assert_eq!(decode::<T>(&unhex(g)).as_ref(), Ok(value), "{what}: {g}");
        }
    }

    /// Frozen postcard bytes of `all_payloads()[i]`, every variant. The formats are frozen: a change here needs a new
    /// rules version (a new variant), never an edit of an existing one.
    const FROZEN_PAYLOAD_BYTES: [&str; 43] = [
        "00ffffffffffffffffff01",
        "0190e4d0b287d3aeeefedfb7de9af1d9a2a30205616c69636501610b6578616d706c652e6f7267",
        "0290e4d0b287d3aeeefedfb7de9af1d9a2a302055b426f625d",
        "0390e4d0b287d3aeeefedfb7de9af1d9a2a3020d62796520c3bc6ec3af636f6465",
        "040280d0eab6b733",
        "0502",
        "0603090a0201",
        "0703090bf501",
        "0890e4d0b287d3aeeefedfb7de9af1d9a2a30205616c69636501610b6578616d706c652e6f726708416c69636520c39c01046163637401",
        "0990e4d0b287d3aeeefedfb7de9af1d9a2a30205234368616e01016b",
        "0a90e4d0b287d3aeeefedfb7de9af1d9a2a30205236368616e03627965",
        "0b90e4d0b287d3aeeefedfb7de9af1d9a2a30205236368616e07036f7574",
        "0c90e4d0b287d3aeeefedfb7de9af1d9a2a30205236368616e070004010101016b02010503070104070005072a212a406261640106082a212a40676f6f6400",
        "0d90e4d0b287d3aeeefedfb7de9af1d9a2a30205236368616e05746f706963",
        "0e90e4d0b287d3aeeefedfb7de9af1d9a2a30205236368616e07",
        "0f90e4d0b287d3aeeefedfb7de9af1d9a2a302010461776179",
        "1002036e6574ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c04010273310001010773313a373030300140616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261620000020273320001010773323a373030300140616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261620000030273330001010773333a373030300140616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261620000040273340100010773343a37303030014061626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162000001027331027334000c80dddb0101011275736572732e756e6465726e65742e6f7267093132372e302e302e3100030561646d696ef1bdf5fa05000668656c706572b180a00800046f706572f1bda5fa01000000000040aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa03",
        "1190e4d0b287d3aeeefedfb7de9af1d9a2a302010001",
        "1202010201030911",
        "130101030103092800000000abababababababababababababababababababababababababababababababab",
        "1490e4d0b287d3aeeefedfb7de9af1d9a2a3021111111111111111111111111111111111111111111111111111111111111111093139322e302e322e310101",
        "1590e4d0b287d3aeeefedfb7de9af1d9a2a3020209040461636374093139322e302e322e31020103",
        "1690e4d0b287d3aeeefedfb7de9af1d9a2a30202090402",
        "1790e4d0b287d3aeeefedfb7de9af1d9a2a3020209040471756974",
        "1890e4d0b287d3aeeefedfb7de9af1d9a2a30202090401",
        "1990e4d0b287d3aeeefedfb7de9af1d9a2a3022222222222222222222222222222222222222222222222222222222222222222",
        "1a90e4d0b287d3aeeefedfb7de9af1d9a2a30205616c69636501610b6578616d706c652e6f7267093139322e302e322e3105416c6963650104616363740100000000010000000101010007",
        "1b90e4d0b287d3aeeefedfb7de9af1d9a2a30204616363742a0107",
        "1c90e4d0b287d3aeeefedfb7de9af1d9a2a30207036f7574",
        "1d90e4d0b287d3aeeefedfb7de9af1d9a2a30205236368616e070004010101016b02010503070104070005072a212a406261640106082a212a40676f6f6400",
        "1e90e4d0b287d3aeeefedfb7de9af1d9a2a30205236368616e096f7670736d696b626c",
        "1f90e4d0b287d3aeeefedfb7de9af1d9a2a3020e2a403139322e302e322e302f3234047370616da0ddf0b6b733c0eaf6b6b7330101",
        "2090e4d0b287d3aeeefedfb7de9af1d9a2a3020b6f6c642e6578616d706c6504676f6e65a0ddf0b6b73301",
        "2190e4d0b287d3aeeefedfb7de9af1d9a2a30205236368616e",
        "2290e4d0b287d3aeeefedfb7de9af1d9a2a30201082a212a407370616d01",
        "2390e4d0b287d3aeeefedfb7de9af1d9a2a30201050505050505050505050505050505050505050505050505050505050505050501e0d403",
        "2490e4d0b287d3aeeefedfb7de9af1d9a2a302e0a4eeb6b73309517569743a206272620103627262",
        "2590e4d0b287d3aeeefedfb7de9af1d9a2a3020505050505050505050505050505050505050505050505050505050505050505060606060606060606060606060606060606060606060606060606060606060600",
        "2690e4d0b287d3aeeefedfb7de9af1d9a2a30209517569743a20627262",
        "2790e4d0b287d3aeeefedfb7de9af1d9a2a30208416c69636520412e",
        "2809302e312e302b6162630c",
        "290202030d90e4d0b287d3aeeefedfb7de9af1d9a2a30205236368616e0180f2d6ca06",
        "2a90e4d0b287d3aeeefedfb7de9af1d9a2a3020f6e65772e6578616d706c652e6f72670b3230332e302e3131332e39",
    ];

    #[test]
    fn payload_encodings_are_frozen() {
        assert_frozen("Payload", &all_payloads(), &FROZEN_PAYLOAD_BYTES);
    }

    /// Frozen postcard bytes of `all_user_mode_changes()`.
    const RELEASED_USER_MODE_CHANGE_BYTES: [&str; 12] = [
        "0001",
        "0100046f70657200",
        "02",
        "0301",
        "0401",
        "0501",
        "0601",
        "0701",
        "0801",
        "0901",
        "0a01",
        "0b01",
    ];

    #[test]
    fn released_user_mode_change_encodings_are_frozen() {
        assert_frozen(
            "UserModeChange",
            &all_user_mode_changes(),
            &RELEASED_USER_MODE_CHANGE_BYTES,
        );
    }

    /// Frozen postcard bytes of an `Event` envelope around a Hydra payload (`HydraAck`) and an
    /// operator one (`UserKill`), with a session generation.
    const RELEASED_EVENT_BYTES: [&str; 2] = [
        "0180d0eab6b7330787d0eab6b733030180d0eab6b7330190e4d0b287d3aeeefedfb7de9af1d9a2a302031690e4d0b287d3aeeefedfb7de9af1d9a2a30202090402",
        "0180d0eab6b7330888d0eab6b733030180d0eab6b7330190e4d0b287d3aeeefedfb7de9af1d9a2a302001c90e4d0b287d3aeeefedfb7de9af1d9a2a30207036f7574",
    ];

    #[test]
    fn released_event_envelope_encoding_is_frozen() {
        let all = all_payloads();
        let hydra = event_with(all[22].clone(), 7);
        let parity = event_with(all[28].clone(), 8);
        assert_frozen("Event", &[hydra, parity], &RELEASED_EVENT_BYTES);
    }

    #[test]
    fn payload_variant_count_is_43() {
        assert_eq!(all_payloads().len(), 43);
    }

    #[test]
    fn resume_payload_json_shape() {
        let all = all_payloads();
        let v = serde_json::to_value(&all[35]).expect("json");
        assert_eq!(v["ResumeToken"]["token_hash"], "05".repeat(32));
        assert_eq!(v["ResumeToken"]["hold_ms"], 60_000);
        let none = Payload::ResumeToken {
            session: sid(),
            token_hash: None,
            tls: false,
            hold_ms: 0,
        };
        let v0 = serde_json::to_value(&none).expect("json");
        assert_eq!(v0["ResumeToken"]["token_hash"], serde_json::Value::Null);
        assert_eq!(serde_json::from_value::<Payload>(v0).ok(), Some(none));
        let v = serde_json::to_value(&all[36]).expect("json");
        assert_eq!(v["ResumeHold"]["away"], "brb");
        let v = serde_json::to_value(&all[37]).expect("json");
        assert_eq!(v["ResumeTake"]["old_hash"], "05".repeat(32));
        assert_eq!(v["ResumeTake"]["token_hash"], "06".repeat(32));
        let v = serde_json::to_value(&all[38]).expect("json");
        assert_eq!(v["ResumeExpire"]["reason"], "Quit: brb");
        for p in &all[35..] {
            let back: Payload =
                serde_json::from_value(serde_json::to_value(p).expect("json")).expect("back");
            assert_eq!(&back, p);
        }
    }

    #[test]
    fn parity_payload_json_shape() {
        let all = all_payloads();
        let v = serde_json::to_value(&all[26]).expect("json");
        let p = &v["UserIntroduce"];
        assert_eq!(p["ip"], "192.0.2.1");
        assert_eq!(p["umodes"]["wallops"], true);
        assert_eq!(p["umodes"]["hidden_host"], true);
        assert_eq!(p["umodes"]["deaf"], false);
        assert_eq!(p["umodes"]["pseudo_oper"], true);
        assert_eq!(p["tls"], true);
        assert_eq!(p["invisible"], true);
        let v = serde_json::to_value(&all[27]).expect("json");
        assert_eq!(v["UserAccount"]["account"], "acct");
        assert_eq!(v["UserAccount"]["id"], 42);
        assert_eq!(v["UserAccount"]["flags"], 7);
        let v = serde_json::to_value(&all[28]).expect("json");
        assert_eq!(v["UserKill"]["reason"], "out");
        let v = serde_json::to_value(&all[30]).expect("json");
        assert_eq!(v["ClearMode"]["modes"], "ovpsmikbl");
        let v = serde_json::to_value(&all[31]).expect("json");
        assert_eq!(v["GlineSet"]["mask"], "*@192.0.2.0/24");
        assert_eq!(v["GlineSet"]["active"], true);
        // `active` may be omitted: a modify without `+`/`-`.
        let mut modify = v.clone();
        modify["GlineSet"]
            .as_object_mut()
            .expect("object")
            .remove("active");
        let modify: Payload = serde_json::from_value(modify).expect("active omitted");
        assert!(matches!(modify, Payload::GlineSet { active: None, .. }));
        let v = serde_json::to_value(&all[32]).expect("json");
        assert_eq!(v["JupeSet"]["server"], "old.example");
        let v = serde_json::to_value(&all[33]).expect("json");
        assert_eq!(v["ChannelReveal"]["channel"], "#chan");
        let v = serde_json::to_value(&all[34]).expect("json");
        assert_eq!(
            v["UserSilence"]["changes"],
            serde_json::json!([{"mask": "*!*@spam", "on": true}])
        );
        let v = serde_json::to_value(UserModeChange::Oper {
            grant: crate::oper::OperGrant::Oper {
                class: "oper".into(),
                scope: Some(crate::oper::OperScope::Servers(vec![ServerId(2)])),
                entry: "admin".into(),
                node: ServerId(2),
            },
        })
        .expect("json");
        assert_eq!(
            v,
            serde_json::json!({"Oper": {"grant": {"Oper": {
                "class": "oper", "scope": {"servers": [2]}, "entry": "admin", "node": 2
            }}}})
        );
        assert_eq!(
            serde_json::to_value(UserModeChange::Deoper).expect("json"),
            serde_json::json!("Deoper")
        );
    }

    #[test]
    fn hydra_payload_json_shape() {
        let all = all_payloads();
        let v = serde_json::to_value(&all[20]).expect("json");
        assert_eq!(v["HydraEnable"]["token_hash"], "11".repeat(32));
        assert_eq!(v["HydraEnable"]["ip"], "192.0.2.1");
        assert_eq!(v["HydraEnable"]["uplinks"], serde_json::json!([1]));
        let v = serde_json::to_value(&all[21]).expect("json");
        assert_eq!(v["HydraAttach"]["attach"], "2:9/4");
        assert_eq!(v["HydraAttach"]["account"], "acct");
        assert_eq!(v["HydraAttach"]["uplinks"], serde_json::json!([1, 3]));
        let v = serde_json::to_value(&all[22]).expect("json");
        assert_eq!(v["HydraAck"]["server"], 2);
        let v = serde_json::to_value(&all[23]).expect("json");
        assert_eq!(v["HydraDetach"]["reason"], "quit");
        let v = serde_json::to_value(&all[24]).expect("json");
        assert_eq!(v["HydraPromote"]["to"], "2:9/4");
        assert_eq!(v["HydraPromote"]["keep_old"], true);
        let v = serde_json::to_value(&all[25]).expect("json");
        assert_eq!(v["HydraRekey"]["token_hash"], "22".repeat(32));
    }

    #[test]
    fn split_payload_json_shape() {
        let v = serde_json::to_value(&all_payloads()[18]).expect("json");
        assert_eq!(v["Partition"]["side"], serde_json::json!([1, 2]));
        assert_eq!(v["Partition"]["cut"]["3:9"], 17);
        let v = serde_json::to_value(&all_payloads()[19]).expect("json");
        let side = &v["Merge"]["sides"][0];
        assert_eq!(side["hash"], "ab".repeat(32));
        assert_eq!(side["cut"]["3:9"], 40);
        assert_eq!(side["max_stamp"]["wall_ms"], 0);
    }

    #[test]
    fn user_mode_change_variant_indices_are_append_only() {
        let all = all_user_mode_changes();
        assert_eq!(all.len(), 12);
        for (i, change) in all.iter().enumerate() {
            assert_eq!(encode(change)[0] as usize, i, "{change:?}");
            assert_eq!(
                decode::<UserModeChange>(&encode(change)),
                Ok(change.clone())
            );
        }
        assert_eq!(encode(&all[0]), vec![0, 1]);
        assert_eq!(encode(&UserModeChange::Deoper), vec![2]);
    }

    #[test]
    fn user_register_invisible_defaults_to_false_in_json() {
        let json = serde_json::json!({"UserRegister": {
            "session": "00000000000000000000000000000001", "nick": "n", "ident": "i", "host": "h",
            "realname": "r", "account": null}});
        let p: Payload = serde_json::from_value(json).expect("decode");
        assert!(matches!(
            p,
            Payload::UserRegister {
                invisible: false,
                ..
            }
        ));
        let v = serde_json::to_value(Payload::UserMode {
            session: SessionId(1),
            changes: vec![UserModeChange::Invisible { on: false }],
        })
        .expect("json");
        assert_eq!(
            v["UserMode"]["changes"],
            serde_json::json!([{"Invisible": {"on": false}}])
        );
    }

    #[test]
    fn mode_change_variant_indices_are_append_only() {
        for (i, change) in all_mode_changes().iter().enumerate() {
            assert_eq!(encode(change)[0] as usize, i, "{change:?}");
        }
    }

    #[test]
    fn chan_flag_variant_indices_are_append_only() {
        for (i, flag) in ALL_FLAGS.iter().enumerate() {
            assert_eq!(encode(flag), vec![i as u8], "{flag:?}");
        }
    }

    #[test]
    fn mode_change_none_values_roundtrip() {
        for change in [
            ModeChange::Key(None),
            ModeChange::Limit(None),
            ModeChange::Limit(Some(0)),
            ModeChange::Limit(Some(u32::MAX)),
        ] {
            let bytes = encode(&change);
            assert_eq!(decode::<ModeChange>(&bytes), Ok(change.clone()));
            let json = serde_json::to_string(&change).expect("json");
            assert_eq!(serde_json::from_str::<ModeChange>(&json).ok(), Some(change));
        }
    }

    #[test]
    fn channel_payload_json_shape() {
        let ev = event_with(
            Payload::ChannelMode {
                session: SessionId(1),
                channel: "#c".into(),
                changes: vec![
                    ModeChange::Flag {
                        flag: ChanFlag::TopicOps,
                        on: false,
                    },
                    ModeChange::Key(None),
                ],
            },
            3,
        );
        let v = serde_json::to_value(&ev).expect("json");
        assert_eq!(
            v["session"],
            serde_json::json!(["00000000000000000000000000000001", 0])
        );
        let m = &v["payload"]["ChannelMode"];
        assert_eq!(m["channel"], "#c");
        assert_eq!(
            m["changes"],
            serde_json::json!([{"Flag": {"flag": "TopicOps", "on": false}}, {"Key": null}])
        );
        let away = serde_json::to_value(Payload::UserAway {
            session: SessionId(1),
            message: None,
        })
        .expect("json");
        assert_eq!(away["UserAway"]["message"], serde_json::Value::Null);
    }

    #[test]
    fn event_json_roundtrip() {
        for (i, payload) in all_payloads().into_iter().enumerate() {
            let ev = event_with(payload, i as u64 + 1);
            let json = serde_json::to_string(&ev).expect("json");
            let back: Event = serde_json::from_str(&json).expect("parse json");
            assert_eq!(back, ev);
        }
    }

    #[test]
    fn event_json_shape() {
        let ev = event_with(Payload::Probe { value: 5 }, 1);
        let v = serde_json::to_value(&ev).expect("json");
        assert_eq!(v["origin"], "1:1767225600000");
        assert_eq!(v["seq"], 1);
        assert_eq!(v["session"], serde_json::Value::Null);
        assert_eq!(v["payload"]["Probe"]["value"], 5);
        let ev = event_with(
            Payload::UserQuit {
                session: SessionId(1),
                reason: "x".into(),
            },
            2,
        );
        let v = serde_json::to_value(&ev).expect("json");
        assert_eq!(
            v["session"],
            serde_json::json!(["00000000000000000000000000000001", 0])
        );
    }

    #[test]
    fn order_key_orders_stamp_then_sub() {
        let ev = event_with(Payload::Probe { value: 0 }, 1);
        let a = OrderKey::new(ev.stamp, 0);
        let b = OrderKey::new(ev.stamp, 1);
        let later = Stamp {
            counter: ev.stamp.counter + 1,
            ..ev.stamp
        };
        assert!(a < b);
        assert!(b < OrderKey::new(later, 0));
    }

    #[test]
    fn after_merge_keys_sort_after_the_merge_by_own_stamp() {
        let m = event_with(Payload::Probe { value: 0 }, 5).stamp;
        let early = event_with(Payload::Probe { value: 0 }, 1).stamp;
        let late = event_with(Payload::Probe { value: 0 }, 2).stamp;
        let next = Stamp {
            counter: m.counter + 1,
            ..m
        };
        let (k1, k2) = (
            OrderKey::after_merge(m, early),
            OrderKey::after_merge(m, late),
        );
        assert!(OrderKey::new(m, 0) < k1 && k1 < k2);
        assert!(k2 < OrderKey::new(next, 0));
    }

    #[test]
    fn order_key_json_without_tie_decodes() {
        let k: OrderKey = serde_json::from_value(serde_json::json!({
            "stamp": {"wall_ms": 1, "counter": 0, "server": 1, "incarnation": 1},
            "sub": 2
        }))
        .expect("json");
        assert_eq!(k.tie, Stamp::ZERO);
    }

    #[test]
    fn precedence_more_votes_is_stronger() {
        let s = Stamp::ZERO;
        let strong: Precedence = (std::cmp::Reverse(3), ServerId(5), s);
        let weak: Precedence = (std::cmp::Reverse(2), ServerId(1), s);
        assert!(strong < weak);
    }

    use crate::encoding::canonical_hash;
    use proptest::prelude::*;

    #[test]
    fn id_is_origin_and_seq() {
        let ev = event_with(Payload::Probe { value: 1 }, 17);
        assert_eq!(ev.id(), (origin(1, 1_767_225_600_000), 17));
    }

    #[test]
    fn order_key_is_own_stamp_with_sub_zero() {
        let ev = event_with(Payload::Probe { value: 1 }, 4);
        let expected = OrderKey::new(
            Stamp {
                wall_ms: 1_767_225_600_004,
                counter: 3,
                server: ServerId(1),
                incarnation: Incarnation(1_767_225_600_000),
            },
            0,
        );
        assert_eq!(ev.order_key(), expected);
    }

    #[test]
    fn network_config_payload_json_shape() {
        let config = crate::netconfig::test_config(2);
        let ev = event_with(
            Payload::NetworkConfig {
                config: config.clone(),
                signature: vec![1, 2],
                votes: 3,
            },
            1,
        );
        let v = serde_json::to_value(&ev).expect("json");
        let p = &v["payload"]["NetworkConfig"];
        assert_eq!(p["votes"], 3);
        assert_eq!(p["signature"], serde_json::json!([1, 2]));
        assert_eq!(p["config"]["version"], 2);
        assert_eq!(
            p["config"]["admin_key"],
            crate::encoding::hex32(&config.admin_key)
        );
        assert_eq!(v["session"], serde_json::Value::Null);
        let back: Event = serde_json::from_value(v).expect("decode");
        assert_eq!(back, ev);
    }

    #[test]
    fn is_fence_only_for_exclude_and_readmit() {
        let fences: Vec<bool> = all_payloads()
            .into_iter()
            .map(|p| event_with(p, 1).is_fence())
            .collect();
        // Declaration order: Probe, UserConnect, NickChange, UserQuit, ServerRestarted,
        // ActivateRules, Exclude, Readmit, then the eight channel/user variants,
        // NetworkConfig, UserMode, Partition, Merge, the six Hydra variants, the nine
        // parity variants, the four resume variants, `UserRealname`, `ServerReloaded`, `P10Ops`, `UserAddress` and
        // `ServiceAct`.
        let mut expected = vec![false, false, false, false, false, false, true, true];
        expected.extend([false; 35]);
        assert_eq!(fences, expected);
    }

    #[test]
    fn precedence_only_for_exclude() {
        for p in all_payloads() {
            let is_exclude = matches!(p, Payload::Exclude { .. });
            let ev = event_with(p, 1);
            assert_eq!(ev.precedence().is_some(), is_exclude, "{ev:?}");
        }
    }

    #[test]
    fn precedence_is_reverse_votes_lowest_hub_stamp() {
        let ev = event_with(
            Payload::Exclude {
                origin: origin(3, 9),
                cutoff_seq: 10,
                votes: 2,
                lowest_hub: ServerId(1),
            },
            5,
        );
        assert_eq!(
            ev.precedence(),
            Some((std::cmp::Reverse(2), ServerId(1), ev.stamp))
        );
    }

    #[test]
    fn precedence_ties_break_on_lowest_hub_then_stamp() {
        let mk = |hub: u32, seq: u64| {
            event_with(
                Payload::Exclude {
                    origin: origin(3, 9),
                    cutoff_seq: 10,
                    votes: 2,
                    lowest_hub: ServerId(hub),
                },
                seq,
            )
            .precedence()
        };
        // Same votes: lower hub id is stronger even with a later stamp.
        assert!(mk(1, 9) < mk(2, 1));
        // Same votes and hub: earlier stamp is stronger.
        assert!(mk(1, 1) < mk(1, 2));
    }

    fn arb_origin() -> impl Strategy<Value = OriginId> {
        (0u32..4, 0u64..4).prop_map(|(s, i)| origin(s, i))
    }

    fn arb_stamp() -> impl Strategy<Value = Stamp> {
        (0u64..4, 0u32..4, 0u32..4, 0u64..4).prop_map(|(w, c, s, i)| Stamp {
            wall_ms: w,
            counter: c,
            server: ServerId(s),
            incarnation: Incarnation(i),
        })
    }

    fn arb_flag() -> impl Strategy<Value = ChanFlag> {
        proptest::sample::select(ALL_FLAGS.to_vec())
    }

    fn arb_mode_change() -> impl Strategy<Value = ModeChange> {
        let sid = any::<u128>().prop_map(SessionId);
        prop_oneof![
            (arb_flag(), any::<bool>()).prop_map(|(flag, on)| ModeChange::Flag { flag, on }),
            proptest::option::of(".*").prop_map(ModeChange::Key),
            proptest::option::of(any::<u32>()).prop_map(ModeChange::Limit),
            (sid.clone(), any::<bool>()).prop_map(|(target, on)| ModeChange::Op { target, on }),
            (sid, any::<bool>()).prop_map(|(target, on)| ModeChange::Voice { target, on }),
            (".*", any::<bool>()).prop_map(|(mask, on)| ModeChange::Ban { mask, on }),
            (".*", any::<bool>()).prop_map(|(mask, on)| ModeChange::Except { mask, on }),
        ]
    }

    fn arb_channel_payload() -> impl Strategy<Value = Payload> {
        let sid = any::<u128>().prop_map(SessionId);
        prop_oneof![
            (
                sid.clone(),
                ".*",
                ".*",
                ".*",
                ".*",
                proptest::option::of(".*"),
                any::<bool>()
            )
                .prop_map(
                    |(session, nick, ident, host, realname, account, invisible)| {
                        Payload::UserRegister {
                            session,
                            nick,
                            ident,
                            host,
                            realname,
                            account,
                            invisible,
                        }
                    }
                ),
            (sid.clone(), ".*", proptest::option::of(".*")).prop_map(|(session, channel, key)| {
                Payload::ChannelJoin {
                    session,
                    channel,
                    key,
                }
            }),
            (sid.clone(), ".*", ".*").prop_map(|(session, channel, reason)| {
                Payload::ChannelPart {
                    session,
                    channel,
                    reason,
                }
            }),
            (sid.clone(), ".*", sid.clone(), ".*").prop_map(
                |(session, channel, target, reason)| Payload::ChannelKick {
                    session,
                    channel,
                    target,
                    reason,
                }
            ),
            (
                sid.clone(),
                ".*",
                proptest::collection::vec(arb_mode_change(), 0..6)
            )
                .prop_map(|(session, channel, changes)| Payload::ChannelMode {
                    session,
                    channel,
                    changes,
                }),
            (sid.clone(), ".*", ".*").prop_map(|(session, channel, text)| {
                Payload::ChannelTopic {
                    session,
                    channel,
                    text,
                }
            }),
            (sid.clone(), ".*", sid.clone()).prop_map(|(session, channel, target)| {
                Payload::ChannelInvite {
                    session,
                    channel,
                    target,
                }
            }),
            (sid.clone(), proptest::option::of(".*"))
                .prop_map(|(session, message)| Payload::UserAway { session, message }),
            (sid, proptest::collection::vec(any::<bool>(), 0..3)).prop_map(|(session, ons)| {
                Payload::UserMode {
                    session,
                    changes: ons
                        .into_iter()
                        .map(|on| UserModeChange::Invisible { on })
                        .collect(),
                }
            }),
        ]
    }

    fn arb_payload() -> impl Strategy<Value = Payload> {
        prop_oneof![
            arb_core_payload(),
            arb_channel_payload(),
            crate::netconfig::arb_network_config_payload(),
            arb_split_payload(),
            arb_hydra_payload(),
            arb_parity_payload(),
            arb_resume_payload(),
        ]
    }

    pub(crate) fn arb_resume_payload() -> impl Strategy<Value = Payload> {
        let sid = || any::<u128>().prop_map(SessionId);
        prop_oneof![
            (
                sid(),
                proptest::option::of(any::<[u8; 32]>()),
                any::<bool>(),
                any::<u64>()
            )
                .prop_map(|(session, token_hash, tls, hold_ms)| Payload::ResumeToken {
                    session,
                    token_hash,
                    tls,
                    hold_ms,
                }),
            (sid(), any::<u64>(), ".*", proptest::option::of(".*")).prop_map(
                |(session, until_ms, quit, away)| Payload::ResumeHold {
                    session,
                    until_ms,
                    quit,
                    away,
                }
            ),
            (sid(), any::<[u8; 32]>(), any::<[u8; 32]>(), any::<bool>()).prop_map(
                |(session, old_hash, token_hash, tls)| Payload::ResumeTake {
                    session,
                    old_hash,
                    token_hash,
                    tls,
                }
            ),
            (sid(), ".*").prop_map(|(session, reason)| Payload::ResumeExpire { session, reason }),
        ]
    }

    pub(crate) fn arb_user_modes() -> impl Strategy<Value = UserModes> {
        proptest::array::uniform10(any::<bool>()).prop_map(|b| UserModes {
            wallops: b[0],
            deaf: b[1],
            chserv: b[2],
            debug: b[3],
            block_unauth: b[4],
            hidden_host: b[5],
            tls: b[6],
            hide_idle: b[7],
            common_chans: b[8],
            pseudo_oper: b[9],
        })
    }

    pub(crate) fn arb_user_mode_change() -> impl Strategy<Value = UserModeChange> {
        prop_oneof![
            any::<bool>().prop_map(|on| UserModeChange::Invisible { on }),
            (any::<bool>(), "[a-z]{1,3}", any::<u32>()).prop_map(|(service, class, node)| {
                let grant = if service {
                    crate::oper::OperGrant::Service { class, scope: None }
                } else {
                    crate::oper::OperGrant::Oper {
                        class,
                        scope: Some(crate::oper::OperScope::Servers(vec![ServerId(node)])),
                        entry: "e".into(),
                        node: ServerId(node),
                    }
                };
                UserModeChange::Oper { grant }
            }),
            Just(UserModeChange::Deoper),
            any::<bool>().prop_map(|on| UserModeChange::Wallops { on }),
            any::<bool>().prop_map(|on| UserModeChange::Deaf { on }),
            any::<bool>().prop_map(|on| UserModeChange::Debug { on }),
            any::<bool>().prop_map(|on| UserModeChange::BlockUnauth { on }),
            any::<bool>().prop_map(|on| UserModeChange::HiddenHost { on }),
            any::<bool>().prop_map(|on| UserModeChange::HideIdle { on }),
            any::<bool>().prop_map(|on| UserModeChange::CommonChans { on }),
            any::<bool>().prop_map(|on| UserModeChange::ChServ { on }),
            any::<bool>().prop_map(|on| UserModeChange::Bot { on }),
        ]
    }

    fn arb_parity_payload() -> impl Strategy<Value = Payload> {
        let sid = || any::<u128>().prop_map(SessionId);
        prop_oneof![
            (
                sid(),
                (".*", ".*", ".*", ".*", ".*"),
                proptest::option::of(".*"),
                arb_user_modes(),
                any::<bool>(),
                any::<bool>()
            )
                .prop_map(
                    |(
                        session,
                        (nick, ident, host, ip, realname),
                        account,
                        umodes,
                        tls,
                        invisible,
                    )| {
                        Payload::UserIntroduce {
                            account_id: 0,
                            account_flags: 0,
                            session,
                            nick,
                            ident,
                            host,
                            ip,
                            realname,
                            account,
                            umodes,
                            tls,
                            invisible,
                        }
                    }
                ),
            (
                sid(),
                ".*",
                any::<u64>(),
                proptest::option::of(any::<u64>())
            )
                .prop_map(|(session, account, id, flags)| Payload::UserAccount {
                    session,
                    account,
                    id,
                    flags
                }),
            (sid(), sid(), ".*").prop_map(|(session, target, reason)| Payload::UserKill {
                session,
                target,
                reason
            }),
            (
                sid(),
                ".*",
                proptest::collection::vec(arb_mode_change(), 0..4)
            )
                .prop_map(|(session, channel, changes)| Payload::OperMode {
                    session,
                    channel,
                    changes
                }),
            (sid(), ".*", ".*").prop_map(|(session, channel, modes)| Payload::ClearMode {
                session,
                channel,
                modes
            }),
            (
                sid(),
                ".*",
                ".*",
                any::<u64>(),
                any::<u64>(),
                any::<Option<bool>>()
            )
                .prop_map(|(session, mask, reason, expire_ms, lifetime_ms, active)| {
                    Payload::GlineSet {
                        session,
                        mask,
                        reason,
                        expire_ms,
                        lifetime_ms,
                        active,
                    }
                }),
            (sid(), ".*", ".*", any::<u64>(), any::<bool>()).prop_map(
                |(session, server, reason, expire_ms, active)| Payload::JupeSet {
                    session,
                    server,
                    reason,
                    expire_ms,
                    active,
                }
            ),
            (sid(), ".*")
                .prop_map(|(session, channel)| Payload::ChannelReveal { session, channel }),
            (
                sid(),
                proptest::collection::vec(
                    (".*", any::<bool>()).prop_map(|(mask, on)| SilenceChange { mask, on }),
                    0..3
                )
            )
                .prop_map(|(session, changes)| Payload::UserSilence { session, changes }),
            (sid(), ".*")
                .prop_map(|(session, realname)| Payload::UserRealname { session, realname }),
            (".*", any::<u64>())
                .prop_map(|(build, freeze_ms)| Payload::ServerReloaded { build, freeze_ms }),
            (sid(), ".*", ".*").prop_map(|(session, host, ip)| Payload::UserAddress {
                session,
                host,
                ip
            }),
            (
                sid(),
                proptest::collection::vec(arb_user_mode_change(), 0..4)
            )
                .prop_map(|(session, changes)| Payload::UserMode { session, changes }),
        ]
    }

    fn arb_hydra_payload() -> impl Strategy<Value = Payload> {
        let sid = || any::<u128>().prop_map(SessionId);
        let attach = || (arb_origin(), any::<u64>()).prop_map(|(origin, n)| AttachId { origin, n });
        prop_oneof![
            (
                sid(),
                any::<[u8; 32]>(),
                ".*",
                proptest::collection::btree_set(any::<u32>().prop_map(ServerId), 0..4)
            )
                .prop_map(|(session, token_hash, ip, uplinks)| Payload::HydraEnable {
                    session,
                    token_hash,
                    ip,
                    uplinks,
                }),
            (
                sid(),
                attach(),
                ".*",
                ".*",
                proptest::collection::btree_set(any::<u32>().prop_map(ServerId), 0..4)
            )
                .prop_map(|(session, attach, account, ip, uplinks)| {
                    Payload::HydraAttach {
                        session,
                        attach,
                        account,
                        ip,
                        uplinks,
                    }
                }),
            (sid(), attach(), any::<u32>()).prop_map(|(session, attach, s)| Payload::HydraAck {
                session,
                attach,
                server: ServerId(s),
            }),
            (sid(), attach(), ".*").prop_map(|(session, attach, reason)| {
                Payload::HydraDetach {
                    session,
                    attach,
                    reason,
                }
            }),
            (sid(), attach(), any::<bool>()).prop_map(|(session, to, keep_old)| {
                Payload::HydraPromote {
                    session,
                    to,
                    keep_old,
                }
            }),
            (sid(), any::<[u8; 32]>()).prop_map(|(session, token_hash)| Payload::HydraRekey {
                session,
                token_hash
            }),
        ]
    }

    fn arb_split_payload() -> impl Strategy<Value = Payload> {
        let side = || proptest::collection::btree_set((0u32..6).prop_map(ServerId), 0..4);
        let cut = || proptest::collection::btree_map(arb_origin(), any::<u64>(), 0..3);
        prop_oneof![
            (side(), cut()).prop_map(|(side, cut)| Payload::Partition { side, cut }),
            proptest::collection::vec(
                (side(), cut(), arb_stamp(), any::<[u8; 32]>()).prop_map(
                    |(side, cut, max_stamp, hash)| SideRef {
                        side,
                        cut,
                        max_stamp,
                        hash
                    }
                ),
                0..3
            )
            .prop_map(|sides| Payload::Merge { sides }),
        ]
    }

    fn arb_core_payload() -> impl Strategy<Value = Payload> {
        let sid = any::<u128>().prop_map(SessionId);
        prop_oneof![
            any::<u64>().prop_map(|value| Payload::Probe { value }),
            (sid.clone(), ".*", ".*", ".*").prop_map(|(session, nick, ident, host)| {
                Payload::UserConnect {
                    session,
                    nick,
                    ident,
                    host,
                }
            }),
            (sid.clone(), ".*").prop_map(|(session, nick)| Payload::NickChange { session, nick }),
            (sid, ".*").prop_map(|(session, reason)| Payload::UserQuit { session, reason }),
            (any::<u32>(), any::<u64>()).prop_map(|(s, i)| Payload::ServerRestarted {
                server: ServerId(s),
                old_incarnation: Incarnation(i),
            }),
            any::<u16>().prop_map(|version| Payload::ActivateRules { version }),
            (arb_origin(), any::<u64>(), any::<u16>(), any::<u32>()).prop_map(
                |(origin, cutoff_seq, votes, hub)| Payload::Exclude {
                    origin,
                    cutoff_seq,
                    votes,
                    lowest_hub: ServerId(hub),
                }
            ),
            (arb_origin(), any::<u64>(), any::<u64>()).prop_map(|(origin, from_seq, to_seq)| {
                Payload::Readmit {
                    origin,
                    from_seq,
                    to_seq,
                }
            }),
        ]
    }

    fn arb_event() -> impl Strategy<Value = Event> {
        (
            (any::<u32>(), any::<u64>()),
            any::<u64>(),
            any::<u64>(),
            any::<u32>(),
            proptest::option::of((any::<u128>(), any::<u32>())),
            arb_payload(),
        )
            .prop_map(|((s, i), seq, wall_ms, counter, session, payload)| Event {
                origin: origin(s, i),
                seq,
                stamp: Stamp {
                    wall_ms,
                    counter,
                    server: ServerId(s),
                    incarnation: Incarnation(i),
                },
                session: session.map(|(id, g)| (SessionId(id), Generation(g))),
                payload,
            })
    }

    proptest! {
        #[test]
        fn decode_encode_roundtrip(ev in arb_event()) {
            let bytes = encode(&ev);
            let back: Event = decode(&bytes).expect("decode event");
            prop_assert_eq!(&back, &ev);
            // Re-encoding the decoded value yields identical bytes.
            prop_assert_eq!(encode(&back), bytes);
        }

        #[test]
        fn json_roundtrip_any_event(ev in arb_event()) {
            let json = serde_json::to_string(&ev).expect("json");
            let back: Event = serde_json::from_str(&json).expect("parse json");
            prop_assert_eq!(back, ev);
        }

        #[test]
        fn encoding_of_equal_events_is_identical(ev in arb_event()) {
            let copy = ev.clone();
            prop_assert_eq!(encode(&ev), encode(&copy));
            prop_assert_eq!(canonical_hash(&ev), canonical_hash(&copy));
        }

        #[test]
        fn order_key_order_matches_stamp_order(a in arb_stamp(), b in arb_stamp()) {
            let ea = Event { stamp: a, ..event_with(Payload::Probe { value: 0 }, 1) };
            let eb = Event { stamp: b, ..event_with(Payload::Probe { value: 0 }, 2) };
            prop_assert_eq!(ea.order_key().cmp(&eb.order_key()), a.cmp(&b));
            prop_assert_eq!(ea.order_key().stamp, a);
            prop_assert_eq!(ea.order_key().sub, 0);
        }
    }
}
