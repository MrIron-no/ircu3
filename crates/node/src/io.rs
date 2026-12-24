//! Node interface types: `Input`, `Output`, `InjectOp`, link, timer and request identifiers.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::event::{Event, ModeChange, SilenceChange, UserModeChange};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{AttachId, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::netconfig::{EntryId, NetConfig};
use ircu3_core::state::{Membership, State, User, UserModes};
use serde::{Deserialize, Serialize};

use crate::config::NetworkConfig;
use crate::frame::{BranchId, DialStep, LinkReport, PeerLink, ServerVersion, StateDigest};
use crate::node::P10LinkGate;

/// Assigned by the shell/sim: monotonically increasing, never reused in a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct LinkId(pub u64);

/// Assigned by the caller: monotonically increasing.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct RequestId(pub u64);

/// Structural timer identity. Variant order is append-only.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum TimerId {
    /// Periodic tick, every `heartbeat_interval_ms`.
    Beacon,
    /// Own event seq.
    AckTimeout {
        seq: u64,
    },
    GapRetry {
        origin: OriginId,
    },
    SnapshotTimeout,
    JoinGrace,
}

/// The network config chain head a proposal was made against (`Input::ProposeNetworkConfig::expect_head`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ExpectHead {
    /// The last entry of `State::network_chain` must be this one.
    Entry(EntryId),
    /// No config may be applied yet: the chain must be empty.
    NoConfig,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum Input {
    /// `peer` is already verified by TLS (fingerprint + SAN).
    LinkUp {
        link: LinkId,
        peer: ServerId,
    },
    LinkDown {
        link: LinkId,
    },
    Bytes {
        link: LinkId,
        data: Vec<u8>,
    },
    TimerFired {
        timer: TimerId,
    },
    Inject {
        request: RequestId,
        op: InjectOp,
    },
    /// A client message: stamped, delivered locally at once (`Deliver`), then
    /// flooded as frame kind 9. Never stored in the log, never retransmitted, and never refused
    /// for any reason but size: one over the limits of [`msg_within_limits`] is dropped without
    /// a trace but the `msg_local_dropped` counter. The caller (the irc layer) must gate sending
    /// (registration, permission to send to `target`, rate limits, size); receivers do not
    /// re-check it.
    SendMessage {
        from: SessionId,
        target: MsgTarget,
        kind: MsgKind,
        /// At most `MAX_MSG_TEXT_BYTES`.
        text: String,
        /// Client-only `+` tags: at most `MAX_MSG_TAGS`, of at most `MAX_MSG_TAG_BYTES` together.
        tags: BTreeMap<String, String>,
    },
    /// A signed network config to put into effect. Refused (`Output::Refused`)
    /// unless the node is Ready, not halted, its own origin is not excluded are
    /// active, it is on the majority side, and the config is well formed, newer than the
    /// applied one and signed by the applied admin key. With no config applied yet it may take
    /// any version from 1, carry this node's pinned `NodeConfig::admin_key` and be signed by it.
    /// On accept the node creates the `NetworkConfig` event (`Created` with `request`) and an
    /// `Exclude` of every removed member's current origin.
    ///
    /// With `expect_head` the proposal is a compare-and-swap: it is refused as "stale" unless the head of
    /// `State::network_chain` is the expected one, checked in the same step that creates the event, so two proposals
    /// made against the same head cannot both pass at this node.
    ProposeNetworkConfig {
        request: RequestId,
        config: NetConfig,
        signature: Vec<u8>,
        #[serde(default)]
        expect_head: Option<ExpectHead>,
    },
    /// An opaque remote query to server `to` (a member other than this one), e.g. a remote
    /// `WHOIS`. Flooded as frame kind 10 with a TTL of the member count and deduplicated by `(origin, id)`; the
    /// target's node hands it up as `Output::Query`. `id` names it in the answer (`Output::QueryReply`), in
    /// `Output::QueryTimeout` (no answer within `QUERY_EXPIRY_MS`) and in `Output::Refused`: "no such server" (not a member, or this server), "unreachable", "payload too large" (over
    /// `MAX_QUERY_PAYLOAD_BYTES`), "too many queries" (`MAX_PENDING_QUERIES` unanswered) and "duplicate query id".
    /// Not refused = sent.
    Query {
        id: RequestId,
        to: ServerId,
        #[serde(with = "serde_bytes")]
        payload: Vec<u8>,
    },
    /// The answer to `Output::Query { from, id,.. }`: `to` is that `from`, `id` its id. Flooded as frame
    /// kind 11 like a query. Never refused (it is no request of this node): dropped and counted in
    /// `Counters::query_replies_dropped` over `MAX_QUERY_PAYLOAD_BYTES`, addressed to this server,
    /// or a second answer to the same query (within `QUERY_EXPIRY_MS`).
    QueryReply {
        to: OriginId,
        id: RequestId,
        #[serde(with = "serde_bytes")]
        payload: Vec<u8>,
    },
    /// Ends a hold-down of the configured link to `peer` (`LinkDrop`) and asks the shell
    /// to dial it now (`Output::Dial`); a shell that does not dial `peer` (not one of its `[[peer]]` entries) ignores
    /// that, and the peer redials.
    /// Refused: "not a configured link" (`peer` is not a link neighbour of this server in the
    /// effective network config), "already linked". Not refused = accepted. Never changes the membership.
    LinkDial {
        request: RequestId,
        peer: ServerId,
    },
    /// Closes this server's direct links to `peer` and holds the link down for
    /// `hold_ms` (capped at `MAX_LINK_HOLD_MS`): every `LinkUp` from `peer` meanwhile is closed ("held down") until
    /// the hold passes or a `LinkDial` ends it. The peer stays a member and may stay reachable through other links.
    /// Refused: "not a configured link". Not refused = accepted.
    LinkDrop {
        request: RequestId,
        peer: ServerId,
        hold_ms: u64,
    },
    /// The shell's dial of `peer` failed at `step` with `error`: counted for the link reports this node puts in its
    /// topology (`frame::LinkReport::dial`) until a link to `peer` is established or `DialCleared`
    /// comes. The error is cut to `frame::MAX_DIAL_ERROR_BYTES`.
    DialFailed {
        peer: ServerId,
        step: DialStep,
        error: String,
    },
    /// The shell dialled `peer` successfully, or no longer dials it: its failing dials are forgotten.
    DialCleared {
        peer: ServerId,
    },
    /// The server shuts down: every established link gets `Frame::Bye` ("shutdown"), so the neighbours split it off
    /// for their clients as soon as their side partitioned it off instead of after the stage 2 timer
    /// (split-semantics.md, "Soft split"). Links that come up from now on are closed. The shell flushes the links
    /// briefly before it stops.
    Shutdown,
}

/// Largest payload of a remote query or reply (`Input::Query`, `Input::QueryReply`), in bytes. A received one over
/// it closes its link.
pub const MAX_QUERY_PAYLOAD_BYTES: usize = 64 * 1024;
/// A query unanswered this long (monotonic, checked every tick) ends with `Output::QueryTimeout`; an entry of the
/// query/reply seen-set is forgotten after it.
pub const QUERY_EXPIRY_MS: u64 = 10_000;
/// Most own queries awaiting an answer.
pub const MAX_PENDING_QUERIES: usize = 1_024;
/// Most entries of the query/reply seen-set (dedupe); when it is full the oldest entry goes first.
pub const MAX_QUERY_SEEN: usize = 8_192;
/// Longest hold-down a `LinkDrop` sets (one day).
pub const MAX_LINK_HOLD_MS: u64 = 86_400_000;

/// Largest `Message::text`, in bytes. A received message over it closes its link.
pub const MAX_MSG_TEXT_BYTES: usize = 1024;
/// Largest total of `Message::tags` key and value bytes (the IRCv3 client-tag budget). A
/// received message over it closes its link.
pub const MAX_MSG_TAG_BYTES: usize = 4094;
/// Most `Message::tags` entries. A received message over it closes its link.
pub const MAX_MSG_TAGS: usize = 32;

/// Total key and value bytes of `tags`.
pub fn msg_tag_bytes(tags: &BTreeMap<String, String>) -> usize {
    tags.iter().map(|(k, v)| k.len() + v.len()).sum()
}

/// `text` and `tags` are within `MAX_MSG_TEXT_BYTES`, `MAX_MSG_TAGS` and `MAX_MSG_TAG_BYTES`.
pub fn msg_within_limits(text: &str, tags: &BTreeMap<String, String>) -> bool {
    text.len() <= MAX_MSG_TEXT_BYTES
        && tags.len() <= MAX_MSG_TAGS
        && msg_tag_bytes(tags) <= MAX_MSG_TAG_BYTES
}

/// A flooded client message (frame kind 9). Deduplicated by
/// `(origin, msg_seq)`, delivered FIFO per origin, and held until the origin's state events up
/// to `after_seq` are applied locally.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Message {
    pub origin: OriginId,
    /// Contiguous from 1 per origin; the origin's own counter, separate from event seqs.
    pub msg_seq: u64,
    /// The origin's HLC at send time; the client-facing server-time.
    pub stamp: Stamp,
    /// The origin's last event seq at send time (`own.next_seq - 1`); 0 = no dependency.
    pub after_seq: u64,
    pub from: SessionId,
    pub target: MsgTarget,
    pub kind: MsgKind,
    pub text: String,
    /// Client-only `+` tags.
    pub tags: BTreeMap<String, String>,
}

impl Message {
    /// `"{server}-{incarnation}-{msg_seq}"` with the numeric server id and incarnation: unique
    /// network-wide, since a restarted server gets a new incarnation.
    pub fn msgid(&self) -> String {
        format!(
            "{}-{}-{}",
            self.origin.server.0, self.origin.incarnation.0, self.msg_seq
        )
    }

    /// Bytes of client payload (`text` plus tag keys and values): what a message buffer
    /// accounts for it.
    pub fn payload_bytes(&self) -> usize {
        self.text.len() + msg_tag_bytes(&self.tags)
    }
}

/// What the state held for a message when it was released, where a later event of the same `handle` call changed
/// that (`Node::at_release`): the message is rendered as of its place in the order, as IRCu delivers what was sent
/// before a `QUIT` or a `KICK`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct AtRelease {
    /// The sender, if a later event of the call removed it from the state.
    pub sender: Option<User>,
    /// The members of the target channel that this server owns, with their status, if a later event of the call
    /// removed one of them or changed its status.
    pub members: Option<BTreeMap<SessionId, Membership>>,
}

/// Variant order is append-only (wire format).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MsgTarget {
    /// Case-folded (`casefold_rfc1459`) channel name.
    Channel(String),
    User(SessionId),
    /// Every server's local clients (`WALLOPS`, `WALLUSERS`); the irc layer picks the recipients.
    Broadcast,
    /// A user addressed in IRCu's directed form `nick[%host]@server` (ircu2
    /// `relay_directed_message`), `name` being that target as the sender wrote it. Delivered like `User`; the
    /// P10 border relays it to the service server as `P <name> :text`, which GNUWorld takes as a secure message.
    /// `name` holds an `@` and is at most [`MAX_DIRECTED_NAME_BYTES`] (`msg_shape_ok`).
    Directed {
        user: SessionId,
        name: String,
    },
}

impl MsgTarget {
    /// The user a `User` or `Directed` target names.
    pub fn user(&self) -> Option<SessionId> {
        match self {
            MsgTarget::User(sid) | MsgTarget::Directed { user: sid, .. } => Some(*sid),
            MsgTarget::Channel(_) | MsgTarget::Broadcast => None,
        }
    }
}

/// Longest `MsgTarget::Directed` name, in bytes (a nick, a host and a server name fit with room to spare).
pub const MAX_DIRECTED_NAME_BYTES: usize = 255;

/// Variant order is append-only (wire format).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum MsgKind {
    Privmsg,
    Notice,
    Tagmsg,
    /// `WALLCHOPS`, to a channel's operators (a `Channel` target).
    Wallchops,
    /// `WALLVOICES`, to a channel's voiced members and operators (a `Channel` target).
    Wallvoices,
    /// `WALLOPS` (a `Broadcast` target).
    Wallops,
    /// `WALLUSERS` (a `Broadcast` target).
    Wallusers,
}

/// Whether `kind` may go to `target`: `Wallchops`/`Wallvoices` only to a channel, `Wallops`/`Wallusers` only as a
/// `Broadcast`, the others to any target; a `Directed` name holds an `@` and is at most [`MAX_DIRECTED_NAME_BYTES`].
/// A received message that does not fit closes its link.
pub fn msg_shape_ok(kind: MsgKind, target: &MsgTarget) -> bool {
    if let MsgTarget::Directed { name, .. } = target
        && (name.len() > MAX_DIRECTED_NAME_BYTES || !name.contains('@'))
    {
        return false;
    }
    match kind {
        MsgKind::Wallchops | MsgKind::Wallvoices => matches!(target, MsgTarget::Channel(_)),
        MsgKind::Wallops | MsgKind::Wallusers => matches!(target, MsgTarget::Broadcast),
        MsgKind::Privmsg | MsgKind::Notice | MsgKind::Tagmsg => true,
    }
}

/// JSON (admin `/inject`): internally tagged, e.g.
/// `{"op":"connect","session":"<32 hex>","nick":"alice","ident":"a","host":"h"}`.
///
/// Internally tagged enums serialize with postcard (sim trace hash) but cannot be decoded with
/// postcard. Nothing decodes `Input` from postcard.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "op", rename_all = "snake_case")]
pub enum InjectOp {
    Probe {
        value: u64,
    },
    Connect {
        session: SessionId,
        nick: String,
        ident: String,
        host: String,
    },
    NickChange {
        session: SessionId,
        nick: String,
    },
    Quit {
        session: SessionId,
        reason: String,
    },
    /// The node does not validate the ops below: `apply` decides.
    Register {
        session: SessionId,
        nick: String,
        ident: String,
        host: String,
        realname: String,
        #[serde(default)]
        account: Option<String>,
        /// User mode `+i` from the start.
        #[serde(default)]
        invisible: bool,
    },
    Join {
        session: SessionId,
        channel: String,
        #[serde(default)]
        key: Option<String>,
    },
    Part {
        session: SessionId,
        channel: String,
        reason: String,
    },
    /// `session` is the actor.
    Kick {
        session: SessionId,
        channel: String,
        target: SessionId,
        reason: String,
    },
    /// `session` is the actor.
    Mode {
        session: SessionId,
        channel: String,
        changes: Vec<ModeChange>,
    },
    Topic {
        session: SessionId,
        channel: String,
        text: String,
    },
    Invite {
        session: SessionId,
        channel: String,
        target: SessionId,
    },
    Away {
        session: SessionId,
        #[serde(default)]
        message: Option<String>,
    },
    /// The user's own mode changes (`+i`).
    UserMode {
        session: SessionId,
        changes: Vec<UserModeChange>,
    },
    /// The Hydra ops below (hydra.md). Unlike the ops above the node checks them against its current state first (`node/hydra.rs`),
    /// refusing with the reason, so the client layer can answer at once; `apply` still has the last word.
    ///
    /// `session`, a local user with an account, becomes a Hydra session whose primary attachment is
    /// `(this origin, seq of the created event)`. `token_hash` is 64 hex digits in JSON.
    HydraEnable {
        session: SessionId,
        #[serde(with = "ircu3_core::netconfig::key_hex")]
        token_hash: [u8; 32],
        ip: String,
    },
    /// A standby attachment of `session` on this server, for a client logged in as `account` from `ip`. The node
    /// allocates the `AttachId` (`(this origin, seq of the created event)`, unique per origin); the caller reads it
    /// from the `Created` event's `Payload::HydraAttach`.
    HydraAttach {
        session: SessionId,
        account: String,
        ip: String,
    },
    /// The owner (this server) acknowledges standby `attach` in the current generation.
    HydraAck {
        session: SessionId,
        attach: AttachId,
    },
    /// Standby `attach` leaves: by the owner, or by the standby's own server.
    HydraDetach {
        session: SessionId,
        attach: AttachId,
        reason: String,
    },
    /// Voluntary handoff by the owner (this server) to the eligible standby `to`.
    HydraPromote {
        session: SessionId,
        to: AttachId,
        #[serde(default)]
        keep_old: bool,
    },
    /// The owner (this server) replaces the attach token's hash (64 hex digits in JSON).
    HydraRekey {
        session: SessionId,
        #[serde(with = "ircu3_core::netconfig::key_hex")]
        token_hash: [u8; 32],
    },
    /// The resume ops below (resume.md) are checked like the Hydra ops
    /// (`node/resume.rs`, `ResumeRefusal`).
    ///
    /// The owner (this server) sets (`Some`, hex in JSON) or drops (`None`) the session's resume token.
    ResumeToken {
        session: SessionId,
        #[serde(with = "ircu3_core::netconfig::key_hex_opt")]
        token_hash: Option<[u8; 32]>,
        tls: bool,
        hold_ms: u64,
    },
    /// The owner (this server) holds the session (its last connection went) until `until_ms` (wall clock).
    ResumeHold {
        session: SessionId,
        until_ms: u64,
        quit: String,
        #[serde(default)]
        away: Option<String>,
    },
    /// This server takes the session over for a client that presented the token hashing to `old_hash`.
    ResumeTake {
        session: SessionId,
        #[serde(with = "ircu3_core::netconfig::key_hex")]
        old_hash: [u8; 32],
        #[serde(with = "ircu3_core::netconfig::key_hex")]
        token_hash: [u8; 32],
        tls: bool,
    },
    /// The held session's deadline passed: it quits with `reason`.
    ResumeExpire {
        session: SessionId,
        reason: String,
    },
    /// The ops below, and a `UserMode` carrying a change other than `Invisible`, are, like the Hydra ops, checked against the current state as apply will check them (`node/parity.rs`,
    /// `ParityRefusal`); `apply` keeps the last word.
    ///
    /// `UserIntroduce`: a registered user with its IP, replicated user modes and TLS (`+z`), `UserRegister`'s
    /// successor. With `hydra` (an attach token's hash; hex in JSON) the user starts as a Hydra session: the node
    /// creates `HydraIntroduce` instead, with this server's declared uplinks (hydra.md "Starting a session"); `apply`
    /// introduces the user without the session if its conditions fail.
    Introduce {
        session: SessionId,
        nick: String,
        ident: String,
        host: String,
        ip: String,
        realname: String,
        #[serde(default)]
        account: Option<String>,
        #[serde(default)]
        umodes: UserModes,
        #[serde(default)]
        tls: bool,
        #[serde(default)]
        invisible: bool,
        #[serde(default, with = "ircu3_core::netconfig::key_hex_opt")]
        hydra: Option<[u8; 32]>,
        /// The id (ircu2 `acc_id`) of `account`, given at a login before registration; 0: none.
        #[serde(default)]
        account_id: u64,
        /// The flags (ircu2 `acc_flags`) of `account`, given with that login; 0: none.
        #[serde(default)]
        account_flags: u64,
        /// The SHA-256 fingerprint of the connection's TLS client certificate (64 lowercase hex digits); `None`
        /// without one. The introduction carries it only under `rules::TLS_FINGERPRINT_RULES`; refused from a service
        /// member. JSON may omit it.
        #[serde(default)]
        tls_fingerprint: Option<String>,
    },
    /// `UserAccount`: the user logs in to `account`, or (same name) its account gets a first `id` or new `flags`
    /// (ircu2's `AC`; IRCu's account rules: no logout, no rename). JSON may omit `id` (0: none) and `flags` (kept).
    Account {
        session: SessionId,
        account: String,
        #[serde(default)]
        id: u64,
        #[serde(default)]
        flags: Option<u64>,
    },
    /// `UserKill`: operator `session` kills `target`.
    Kill {
        session: SessionId,
        target: SessionId,
        reason: String,
    },
    /// `OperMode` (`OPMODE`).
    OperMode {
        session: SessionId,
        channel: String,
        changes: Vec<ModeChange>,
    },
    /// `ClearMode` (`CLEARMODE`): the letters of `modes`.
    ClearMode {
        session: SessionId,
        channel: String,
        modes: String,
    },
    /// `GlineSet`: times are wall milliseconds; `active` `None` leaves the activity unchanged (IRCu's `GLINE_MODIFY`).
    Gline {
        session: SessionId,
        mask: String,
        reason: String,
        expire_ms: u64,
        lifetime_ms: u64,
        #[serde(default)]
        active: Option<bool>,
    },
    /// `JupeSet`.
    Jupe {
        session: SessionId,
        server: String,
        reason: String,
        expire_ms: u64,
        active: bool,
    },
    /// `ChannelReveal`: the delayed member `session` of `channel` becomes visible.
    Reveal {
        session: SessionId,
        channel: String,
    },
    /// `UserSilence`: `SILENCE` changes, in order.
    Silence {
        session: SessionId,
        changes: Vec<SilenceChange>,
    },
    /// `UserRealname` (IRCv3 `SETNAME`): refused while the network has `features.setname` off.
    Realname {
        session: SessionId,
        realname: String,
    },
    /// `ServerReloaded`: this server completed a hot reload to `build`, frozen `freeze_ms`.
    Reloaded {
        build: String,
        freeze_ms: u64,
    },
    /// `P10Ops` (p10-border.md): a batch of P10 lines the border received, translated by
    /// `ircu3-p10`, in their order. Only the P10 border member of the applied signed config may submit it;
    /// refused for the reasons of `node/p10.rs` (`P10Refusal`): no border
    /// configured, not the border, excluded, an empty batch, over `MAX_P10_BATCH_OPS` ops or `MAX_P10_BATCH_BYTES`
    /// bytes, or `MAX_P10_BACKLOG` batches unacked. A refused batch means the border's mirror ran ahead of the mesh:
    /// the border closes its P10 link.
    P10Ops {
        ops: Vec<ircu3_core::p10::P10Op>,
    },
    /// `UserAddress`: this server took `session` over (a resume, a Hydra
    /// promotion) on a connection from `host` and `ip`. Refused for a user of another server and for
    /// an empty or malformed host or an IP that does not parse (`invalid address`).
    Address {
        session: SessionId,
        host: String,
        ip: String,
    },
    /// `UserTlsFingerprint`: this server took `session` over (a resume, a Hydra promotion) on a connection whose TLS
    /// client certificate fingerprint is `fingerprint` (`None`: none). Refused for a user of another server, for a
    /// fingerprint that is not 64 lowercase hex digits (`invalid TLS fingerprint`) and below
    /// `rules::TLS_FINGERPRINT_RULES` (`needs rules version 2`).
    TlsFingerprint {
        session: SessionId,
        fingerprint: Option<String>,
    },
    /// `ServiceAct` (service-members.md): a service member acts as its server (every
    /// `ircu3_core::event::ServiceAct`), or, with `by`, as one of its live pseudo-users (shown as that pseudo-user's
    /// act; the authority is still the grant's). Only a service member of the applied config may submit it (else
    /// "service: not a service member"), within its grant (`ircu3_core::service::refusal`). JSON may omit `by`.
    ServiceAct {
        act: ircu3_core::event::ServiceAct,
        #[serde(default)]
        by: Option<SessionId>,
    },
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
// `Created` carries a full `Event`; the channel payloads (8-15) made it large. Not boxed to keep
// the variant shape stable for callers.
#[allow(clippy::large_enum_variant)]
pub enum Output {
    Send {
        link: LinkId,
        data: Vec<u8>,
    },
    Close {
        link: LinkId,
        reason: String,
    },
    /// Replaces any pending timer with the same id.
    SetTimer {
        timer: TimerId,
        at_mono_ns: u64,
    },
    Created {
        request: Option<RequestId>,
        origin: OriginId,
        seq: u64,
        event: Event,
    },
    Confirmed {
        request: Option<RequestId>,
        origin: OriginId,
        seq: u64,
    },
    ConfirmTimeout {
        request: Option<RequestId>,
        origin: OriginId,
        seq: u64,
    },
    /// Reasons: "not ready", "halted: `<msg>`", for the Hydra and resume ops the validation reasons of `node/hydra.rs` (`HydraRefusal`) and `node/resume.rs`
    /// (`ResumeRefusal`); for
    /// `ProposeNetworkConfig` also "excluded", "no majority", "no admin key configured",
    /// "admin key mismatch", "invalid config: `<why>`", "first config must be version 1 or above",
    /// "not newer", "bad signature", "votes exceed the current total" and "stale" (the chain head is not the
    /// `expect_head` given). For the parity ops the reasons of `node/parity.rs`
    /// (`ParityRefusal`); for `P10Ops` the reasons of
    /// `node/p10.rs` (`P10Refusal`); for `Query`, `LinkDial` and `LinkDrop` the reasons
    /// their docs list (a query's `request` is its `id`).
    Refused {
        request: RequestId,
        reason: String,
    },
    /// A message to hand to local clients: own messages at once, received ones once released
    /// by the message buffer (in order, dependency applied). At most once per `(origin,
    /// msg_seq)`.
    Deliver {
        message: Message,
        /// Released before an event of the same call (`release_before_insert`): the index in this call's
        /// `StateChanged::inserted` of the first event it came before; `None`: after all of them. Every `Deliver` is
        /// pushed after `StateChanged`, so this keeps the message's place among the events, for a layer that relays
        /// both in order (the P10 border). In-process only, never encoded on the mesh.
        #[serde(default)]
        before: Option<u32>,
    },
    /// The visible set (reachable and caught up) changed; recomputed each tick.
    VisibilityChanged {
        visible: BTreeSet<ServerId>,
    },
    /// The messages held for `server` (`msgbuf.rs`, "Holds": a server whose users clients are shown but that this
    /// node does not show itself, e.g. one cut off by a soft split) reached `cap_bytes`, and its oldest were
    /// dropped. Pushed at the first drop of a hold; every drop is counted (`Counters::msg_hold_overflow`).
    HeldMessagesDropped {
        server: ServerId,
        dropped: u64,
        cap_bytes: u64,
    },
    /// Pushed at the end of `handle` when the call inserted an event with a non-error outcome
    /// or loaded a snapshot (including a local rebuild from history).
    StateChanged {
        /// Events inserted in this call, in insertion order, whose outcome was not
        /// `Duplicate`, `BelowBase`, `BaseConflict` or `KeyCollision`.
        inserted: Vec<Event>,
        /// Any insert rewound or released held entries (applied events other than itself), a
        /// snapshot was loaded or the log rebuilt, or the phase changed: the state may differ from
        /// the previous one by more than `inserted`.
        full: bool,
        /// Not `full`, and every event of `inserted` was applied as itself, at the end of the log, in this order (none
        /// held, unplaced, foreign or an inert fence): the state is the previous one with each of them applied in turn
        /// (`apply`), which lets a client layer show the changes one by one.
        #[serde(default)]
        in_order: bool,
    },
    /// The effective network config (`Node::network`) changed: a signed config applied (or,
    /// after a rewind, un-applied). A first config that does not carry the pinned admin key is
    /// a no-op in `apply` (genesis `admin_root`). Not pushed for a state whose chain is rooted
    /// at another key (a backstop): the node halts instead. Pushed at the end of `handle`,
    /// after the node closed its links to servers that are no longer members. The shell should
    /// rebuild its dial set and certificate pins from it.
    NetworkChanged {
        config: NetworkConfig,
    },
    /// A remote query for this server (`Input::Query` at `from`), at most once per `(from, id)`. Answer it
    /// with `Input::QueryReply { to: from, id, .. }`.
    Query {
        from: OriginId,
        id: RequestId,
        payload: Vec<u8>,
    },
    /// The answer of server `from` to this node's `Input::Query` `id`: at most one per query, and only while
    /// it is pending (not after its `QueryTimeout`).
    QueryReply {
        from: OriginId,
        id: RequestId,
        payload: Vec<u8>,
    },
    /// This node's query `id` got no answer within `QUERY_EXPIRY_MS` (the target went away, is partitioned
    /// off, or did not answer); a later answer is dropped.
    QueryTimeout {
        id: RequestId,
    },
    /// Dial the configured link to `peer` now, skipping any redial back-off, if this server
    /// dials it (one of its `[[peer]]` entries). A shell that cannot redial early, or does not dial `peer`, ignores
    /// it: the node lets the next redial through.
    Dial {
        peer: ServerId,
    },
    /// An established link to `peer` has carried nothing for twice the reachability timeout: open another
    /// connection to the same peer alongside it, if this server dials `peer` (one of its `[[peer]]` entries). Once
    /// its Hello arrives the silent link is closed ("superseded"), so a connection that a NAT or a firewall dropped
    /// without a reset is replaced in seconds instead of at the Ping timeout. At most one such request per peer
    /// at a time, with growing intervals while the link stays silent. A shell that does not dial `peer` ignores it.
    ProbeDial {
        peer: ServerId,
    },
    /// Service members (`Node::set_final_events`): the watermark W advanced and `events` (in order) were folded into
    /// the final state (`Node::final_state`), whose position is now `frontier`. Final events are never rewound.
    Finalized {
        events: Vec<Event>,
        frontier: ircu3_core::hlc::Stamp,
    },
    /// Service members (`Node::set_final_events`): the log was replaced (a snapshot join, an adoption, a rule-R
    /// rebuild): the final state is now the new log's base at `frontier`; resync from `Node::final_state`.
    FinalReset {
        frontier: ircu3_core::hlc::Stamp,
    },
}

/// Same shape as the `/audit` JSON.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuditPage {
    pub next: u64,
    pub events: Vec<Event>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Phase {
    Joining,
    Ready,
    Adopting,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkInfo {
    pub link: LinkId,
    pub peer: ServerId,
    pub peer_incarnation: Option<Incarnation>,
    pub established: bool,
    /// The mesh protocol version this server encodes the link's frames at: the one negotiated with the peer, or the
    /// one an in-band renegotiation moved the link to; `None` while the peer's preamble is awaited.
    #[serde(default)]
    pub protocol: Option<u16>,
    /// Wall time (ms since the epoch) the link was established (the peer's Hello arrived); `None` while it is not,
    /// and for a link handed over by a build that did not record it.
    #[serde(default)]
    pub established_ms: Option<u64>,
    /// Wall time (ms since the epoch) this server came to hold everything the peer's Hello said it held
    /// (`MeshNote::SyncedFrom`); `None` before, and for a link handed over by a build that did not record it.
    #[serde(default)]
    pub synced_ms: Option<u64>,
    /// Wall time (ms since the epoch) the peer came to hold what this server replayed to it at the handshake
    /// (`MeshNote::SyncedTo`); `None` before, and for a link handed over by a build that did not record it.
    #[serde(default)]
    pub peer_synced_ms: Option<u64>,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Counters {
    // DR-required:
    pub rewinds: u64,
    pub rewound_events: u64,
    pub events_applied: u64,
    pub duplicates_dropped: u64,
    pub bytes_sent: u64,
    pub bytes_received: u64,
    pub compactions: u64,
    // Additions:
    pub events_created: u64,
    pub excludes_applied: u64,
    pub readmits_applied: u64,
    pub inert_fences: u64,
    pub below_base: u64,
    pub base_conflicts: u64,
    pub snapshots_loaded: u64,
    pub snapshot_mismatches: u64,
    pub gap_requests: u64,
    pub confirm_timeouts: u64,
    pub buffer_over_limit_ticks: u64,
    /// Times the node entered `Adopting` (divergence or "behind"). Defaults
    /// to 0 in JSON from nodes that predate it.
    #[serde(default)]
    pub adoptions: u64,
    /// Received snapshots discarded because one of this node's own held events contradicted
    /// them on re-entry; the next peer is tried.
    #[serde(default)]
    pub reentry_conflicts: u64,
    /// Logs rebuilt from genesis over the node's own full history after a `BaseConflict` or
    /// `BelowBase` (rule R).
    #[serde(default)]
    pub history_rebuilds: u64,
    /// Own `Exclude`/`Readmit` events not created because they contradicted this node's own
    /// compacted base (the log rejected them).
    #[serde(default)]
    pub fences_withheld: u64,
    /// `LogCounters::resolution_drift`; must stay 0.
    #[serde(default)]
    pub resolution_drift: u64,
    /// Events left out of a snapshot re-entry because an earlier seq of their origin was
    /// missing; delivery fetches them again.
    #[serde(default)]
    pub reentry_skipped: u64,
    /// Received messages dropped as duplicates (`msg_seq` already seen).
    #[serde(default)]
    pub msg_duplicates: u64,
    /// Received messages dropped because their origin's buffer was full (`msgbuf::MSG_CAP`
    /// messages or `msgbuf::MSG_ORIGIN_BYTES` payload bytes).
    #[serde(default)]
    pub msg_overflow: u64,
    /// Received messages dropped because their `msg_seq` lay `msgbuf::MSG_CAP` or more past
    /// the next expected one (a gap that large is never skipped).
    #[serde(default)]
    pub msg_out_of_window: u64,
    /// Received messages of an origin older than the sender's current incarnation, dropped on
    /// arrival or pruned from the buffer.
    #[serde(default)]
    pub msg_stale: u64,
    /// Own messages (`Input::SendMessage`) dropped for exceeding the size limits.
    #[serde(default)]
    pub msg_local_dropped: u64,
    /// Received out-of-order events dropped without a gap request: their origin is a third (or
    /// later) never-accepted incarnation of its server waiting at once (`delivery::admits`).
    #[serde(default)]
    pub pending_dropped: u64,
    /// Origins whose gap repair made no progress for `delivery::MAX_GAP_RETRIES` retries; their
    /// want and pending events were dropped.
    #[serde(default)]
    pub pending_expired: u64,
    /// Received seq-1 events dropped because their server already had
    /// `MAX_UNCONFIRMED_INCARNATIONS` unconfirmed incarnations with accepted events.
    #[serde(default)]
    pub incarnations_dropped: u64,
    /// Frames (events, beacons, messages, queries) of a server this node never knew as a member, received while it
    /// was not Ready (joining or adopting: its membership is still the start-up `network.toml` or an older config, so
    /// a member added by a later signed config is not known yet). Dropped with the link kept; once Ready such a
    /// frame closes the link ("unknown origin").
    #[serde(default)]
    pub unknown_origin_dropped: u64,
    /// Times the effective network config went to a lower version (or to none) outside a
    /// rewind or a rule-R rebuild; adopted all the same (L2). Should stay 0.
    #[serde(default)]
    pub network_downgrades: u64,
    /// `LogCounters`: inserts of another branch's events (held aside, never applied).
    #[serde(default)]
    pub foreign: u64,
    /// Held-aside events dropped by the hold bound (`log::FOREIGN_HOLD_MAX`).
    #[serde(default)]
    pub foreign_dropped: u64,
    /// Events subsumed by an effective Merge.
    #[serde(default)]
    pub subsumed: u64,
    /// Merges applied.
    #[serde(default)]
    pub merges_applied: u64,
    /// Partitions and Merges skipped because they are not effective on this branch.
    #[serde(default)]
    pub inert_branch_fences: u64,
    /// Partitions this node created as its side's leader.
    #[serde(default)]
    pub partitions_emitted: u64,
    /// Merges this node created as the heal leader.
    #[serde(default)]
    pub merges_emitted: u64,
    /// Side states fetched from peers for a Merge.
    #[serde(default)]
    pub blobs_fetched: u64,
    /// Side states served to peers.
    #[serde(default)]
    pub blobs_served: u64,
    /// Message gaps skipped after the gap timeout (the missing messages are lost).
    #[serde(default)]
    pub msg_gaps_skipped: u64,
    /// Messages dropped because their dependency was not applied within the dependency
    /// timeout.
    #[serde(default)]
    pub msg_dep_timeouts: u64,
    /// Messages dropped because their origin's server did not become visible within the
    /// dependency timeout (their dependency was applied).
    #[serde(default)]
    pub msg_hidden_timeouts: u64,
    /// Held messages dropped because their server's hold ended without it becoming visible: a `Netsplit` removed
    /// its users before a heal (`msgbuf.rs`, "Holds").
    #[serde(default)]
    pub msg_hold_dropped: u64,
    /// Held messages dropped at the hold cap (`NodeConfig::msg_hold_max_bytes`), oldest first.
    #[serde(default)]
    pub msg_hold_overflow: u64,
    /// Checkpoints (single-side Merges) this node created as its branch's leader.
    #[serde(default)]
    pub checkpoints_emitted: u64,
    /// Joins by snapshot (a ready peer could no longer replay what this node lacked).
    #[serde(default)]
    pub snapshot_joins: u64,
    /// Query and reply frames dropped because their `(origin, id)` was seen already (or was this node's own).
    #[serde(default)]
    pub query_duplicates: u64,
    /// Query and reply frames for another server not forwarded because their TTL ran out.
    #[serde(default)]
    pub query_ttl_dropped: u64,
    /// Own queries that got no answer within `QUERY_EXPIRY_MS` (`Output::QueryTimeout`).
    #[serde(default)]
    pub query_timeouts: u64,
    /// Answers dropped: received for no pending own query (late, or a second answer), or an
    /// `Input::QueryReply` this node does not send (too large, or to itself).
    #[serde(default)]
    pub query_replies_dropped: u64,
    /// `LinkUp`s closed because their peer's link was held down (`Input::LinkDrop`).
    #[serde(default)]
    pub links_held_down: u64,
    /// Links to a peer held down by flap damping: a link this node closed as failing ("Ping timeout", or the peer
    /// not keeping up) again soon after the previous one (`node/link_ctl.rs`).
    #[serde(default)]
    pub flap_holds: u64,
    /// Probe dials asked of the shell for a link that fell silent (`Output::ProbeDial`).
    #[serde(default)]
    pub probe_dials: u64,
    /// Silent links closed because a newer link to the same peer came up ("superseded by a new link").
    #[serde(default)]
    pub links_superseded: u64,
    /// Times this node, Ready at genesis because no ready peer answered within `join_grace_ms`, met a ready peer
    /// already ahead of it (a higher active rules version, or a prune horizon above what it holds) and went back to
    /// `Joining` to join that history instead of keeping its own ("A genesis that was a join").
    #[serde(default)]
    pub genesis_rejoins: u64,
    /// Times this node, outside its branch's side with no reachable server of that side left on the branch (no one
    /// could ever take it in or offer its branch at a heal), took a ready peer's snapshot of another branch
    ///.
    #[serde(default)]
    pub stranded_rejoins: u64,
    /// Events of a server held back from the log because they followed its own `Partition` that left this
    /// node out while this node's branch still had it.
    #[serde(default)]
    pub split_tail_deferred: u64,
    /// Applications of a service member's event its grant refused (`ircu3_core::service::refusal`, every
    /// node alike; counted again when a rewind re-applies it).
    #[serde(default)]
    pub service_refused: u64,
    /// Inject ops of this service member refused before an event was created (the grant's local check).
    #[serde(default)]
    pub service_refused_local: u64,
    /// Links closed because the peer's preamble named no protocol version this build speaks.
    #[serde(default)]
    pub protocol_mismatches: u64,
    /// Links moved to a higher protocol version in-band (`node/renegotiation.rs`), counted by both ends.
    #[serde(default)]
    pub protocol_switches: u64,
}

/// A server of the soft split (split-semantics.md, "Soft split"): a `Partition` cut it off, and its users stay
/// shown to clients until a `Netsplit` removes them or a heal takes the server back.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct SoftSplit {
    pub server: ServerId,
    /// Wall time (ms since the epoch) of the `Partition` that cut it off.
    pub since_ms: u64,
    /// How long until its users leave this server's clients in a `Netsplit` if it stays silent: twice `ping_freq`
    /// less how long this server has not heard it (0: due; the side's leader emits the `Netsplit`). Full while it
    /// is heard again but not merged back yet. `None`: never (a test switch).
    #[serde(default)]
    pub netsplit_in_ms: Option<u64>,
}

/// Everything `GET /state` serves; JSON mapping
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeSnapshot {
    pub server_name: String,
    pub server_id: ServerId,
    pub incarnation: Incarnation,
    pub ready: bool,
    pub halted: Option<String>,
    pub rules_version: u16,
    pub max_rules_version: u16,
    pub state_hash: String,
    pub state: State,
    pub seq_vector: BTreeMap<OriginId, u64>,
    pub watermark: Option<Stamp>,
    pub frontier: Option<Stamp>,
    pub reachable: Vec<ServerId>,
    pub links: Vec<LinkInfo>,
    pub counters: Counters,
    pub phase: Phase,
    pub base_frontier: Stamp,
    pub stalled: bool,
    pub unplaced: BTreeMap<OriginId, u64>,
    pub log_len: u64,
    pub archive_len: u64,
    /// `Log::pruned()`: per origin, the highest seq this node can no longer serve. Always empty
    /// while no node prunes. Defaults to empty in JSON from older nodes.
    #[serde(default)]
    pub pruned: BTreeMap<OriginId, u64>,
    /// Reachable votes are a strict majority of all votes.
    #[serde(default)]
    pub majority: bool,
    /// Reachable and caught up, as of the last tick; self always included.
    #[serde(default)]
    pub visible: Vec<ServerId>,
    /// Reachable servers that, as far as this node can tell, do not show it (`Node::unseen_by`); empty in a healthy
    /// network.
    #[serde(default)]
    pub unseen_by: Vec<ServerId>,
    /// The soft split (`Node::soft_split`): servers cut off whose users clients still see, by ascending id.
    #[serde(default)]
    pub soft_split: Vec<SoftSplit>,
    /// Every server as this node hears it through beacon digests, by ascending id (self included).
    #[serde(default)]
    pub mesh: Vec<MeshServer>,
    /// This server's P10 link gate (`Node::p10_link_gate`) at the snapshot: `open` while it may hold a P10 link,
    /// otherwise the first condition that fails (`no_gateway` on a server that is not the configured gateway).
    #[serde(default)]
    pub p10_link: P10LinkGate,
    /// Configured link neighbours whose links this server holds down now (an operator `SQUIT`, `Input::LinkDrop`, or
    /// flap damping), by ascending peer id. Empty from older nodes.
    #[serde(default)]
    pub link_holds: Vec<LinkHold>,
}

/// A hold-down of this server's links to one peer: every link from it is closed until the hold passes or an
/// operator `CONNECT` (`Input::LinkDial`) ends it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkHold {
    pub peer: ServerId,
    pub cause: HoldCause,
    /// How long the hold still lasts.
    pub remaining_ms: u64,
}

/// Why a peer's links are held down. Part of the link reports (`frame::HoldReport`, encoded as the variant's index):
/// a new cause needs a new protocol version.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum HoldCause {
    /// An operator dropped the link with a hold (`SQUIT`, `Input::LinkDrop`).
    Operator,
    /// Flap damping: links to the peer failed again and again.
    Flapping,
}

/// One server of the mesh as a node hears it through beacon digests (Addendum B mesh reports).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MeshServer {
    pub server: ServerId,
    /// Its name in the node's effective network config.
    pub name: Option<String>,
    /// The incarnation its latest beacon came from; `None`: never heard.
    pub incarnation: Option<Incarnation>,
    pub reachable: bool,
    /// Ms since its latest beacon arrived; `None` for the node itself and for servers never heard.
    pub heard_ms_ago: Option<u64>,
    /// The beacon interval it announced (idle back-off).
    pub interval_ms: Option<u64>,
    /// Its branch (`Log::branch_id`); `None` while it never partitioned, or never heard.
    pub branch: Option<BranchId>,
    pub max_rules_version: Option<u16>,
    pub state: Option<StateDigest>,
    /// Its direct links, from its latest topology report; `None` if none was heard.
    pub links: Option<Vec<PeerLink>>,
    /// The servers it hears (its reachable set, itself left out).
    pub hears: Option<Vec<ServerId>>,
    /// Its account of each of its link neighbours, from its latest topology report (`frame::Topology::reports`);
    /// `None` if that report had none.
    #[serde(default)]
    pub link_reports: Option<Vec<LinkReport>>,
    /// Its version string (`frame::Topology::version`), from its latest topology report (this node's own for
    /// itself); `None` if that report had none (a server that reports no version), or none has arrived yet.
    #[serde(default)]
    pub version: Option<ServerVersion>,
}

#[cfg(test)]
mod tests {
    use super::*;
    use ircu3_core::event::{ChanFlag, Payload};
    use serde_json::{Value, json};

    const SID: &str = "0123456789abcdef0123456789abcdef";

    fn sid() -> SessionId {
        SID.parse().expect("session id")
    }

    fn origin(s: u32, i: u64) -> OriginId {
        OriginId {
            server: ServerId(s),
            incarnation: Incarnation(i),
        }
    }

    fn all_ops() -> Vec<InjectOp> {
        vec![
            InjectOp::Probe { value: 42 },
            InjectOp::Connect {
                session: sid(),
                nick: "alice".into(),
                ident: "a".into(),
                host: "h".into(),
            },
            InjectOp::NickChange {
                session: sid(),
                nick: "bob".into(),
            },
            InjectOp::Quit {
                session: sid(),
                reason: "bye".into(),
            },
            InjectOp::Register {
                session: sid(),
                nick: "alice".into(),
                ident: "a".into(),
                host: "h".into(),
                realname: "Alice".into(),
                account: Some("acct".into()),
                invisible: true,
            },
            InjectOp::Join {
                session: sid(),
                channel: "#c".into(),
                key: Some("k".into()),
            },
            InjectOp::Part {
                session: sid(),
                channel: "#c".into(),
                reason: "bye".into(),
            },
            InjectOp::Kick {
                session: sid(),
                channel: "#c".into(),
                target: sid(),
                reason: "out".into(),
            },
            InjectOp::Mode {
                session: sid(),
                channel: "#c".into(),
                changes: vec![
                    ModeChange::Flag {
                        flag: ChanFlag::InviteOnly,
                        on: true,
                    },
                    ModeChange::Key(Some("k".into())),
                    ModeChange::Limit(None),
                ],
            },
            InjectOp::Topic {
                session: sid(),
                channel: "#c".into(),
                text: "hi".into(),
            },
            InjectOp::Invite {
                session: sid(),
                channel: "#c".into(),
                target: sid(),
            },
            InjectOp::Away {
                session: sid(),
                message: None,
            },
            InjectOp::UserMode {
                session: sid(),
                changes: vec![UserModeChange::Invisible { on: true }],
            },
        ]
    }

    #[test]
    fn inject_op_json_exact_form() {
        let expected = [
            json!({"op":"probe","value":42}),
            json!({"op":"connect","session":SID,"nick":"alice","ident":"a","host":"h"}),
            json!({"op":"nick_change","session":SID,"nick":"bob"}),
            json!({"op":"quit","session":SID,"reason":"bye"}),
            json!({"op":"register","session":SID,"nick":"alice","ident":"a","host":"h",
                   "realname":"Alice","account":"acct","invisible":true}),
            json!({"op":"join","session":SID,"channel":"#c","key":"k"}),
            json!({"op":"part","session":SID,"channel":"#c","reason":"bye"}),
            json!({"op":"kick","session":SID,"channel":"#c","target":SID,"reason":"out"}),
            json!({"op":"mode","session":SID,"channel":"#c","changes":[
                {"Flag":{"flag":"InviteOnly","on":true}},{"Key":"k"},{"Limit":null}]}),
            json!({"op":"topic","session":SID,"channel":"#c","text":"hi"}),
            json!({"op":"invite","session":SID,"channel":"#c","target":SID}),
            json!({"op":"away","session":SID,"message":null}),
            json!({"op":"user_mode","session":SID,"changes":[{"Invisible":{"on":true}}]}),
        ];
        assert_eq!(all_ops().len(), expected.len());
        for (op, want) in all_ops().iter().zip(expected) {
            assert_eq!(serde_json::to_value(op).expect("json"), want);
        }
    }

    #[test]
    fn inject_op_json_roundtrip() {
        for op in all_ops() {
            let s = serde_json::to_string(&op).expect("json");
            assert_eq!(serde_json::from_str::<InjectOp>(&s).ok(), Some(op));
        }
    }

    #[test]
    fn inject_op_parses_admin_body() {
        let body = format!(
            r#"{{"op":"connect","session":"{SID}","nick":"alice","ident":"a","host":"h"}}"#
        );
        let op: InjectOp = serde_json::from_str(&body).expect("parse");
        assert_eq!(op, all_ops()[1]);
        // Key order does not matter.
        let op: InjectOp = serde_json::from_str(r#"{"value":7,"op":"probe"}"#).expect("parse");
        assert_eq!(op, InjectOp::Probe { value: 7 });
    }

    #[test]
    fn inject_op_optional_fields_may_be_omitted() {
        let op: InjectOp =
            serde_json::from_value(json!({"op":"join","session":SID,"channel":"#c"}))
                .expect("parse");
        assert_eq!(
            op,
            InjectOp::Join {
                session: sid(),
                channel: "#c".into(),
                key: None
            }
        );
        let op: InjectOp =
            serde_json::from_value(json!({"op":"away","session":SID})).expect("parse");
        assert_eq!(
            op,
            InjectOp::Away {
                session: sid(),
                message: None
            }
        );
        let op: InjectOp = serde_json::from_value(json!({"op":"register","session":SID,
            "nick":"n","ident":"i","host":"h","realname":"r"}))
        .expect("parse");
        assert!(matches!(
            op,
            InjectOp::Register {
                account: None,
                invisible: false,
                ..
            }
        ));
    }

    #[test]
    fn inject_op_rejects_malformed_json() {
        for bad in [
            r#"{"value":7}"#,
            r#"{"op":"Probe","value":7}"#,
            r#"{"op":"frobnicate"}"#,
            r#"{"op":"probe"}"#,
            r#"{"op":"probe","value":-1}"#,
            r#"{"op":"quit","session":"ABC","reason":"x"}"#,
            r#"{"op":"quit","session":"0123456789ABCDEF0123456789ABCDEF","reason":"x"}"#,
        ] {
            assert!(
                serde_json::from_str::<InjectOp>(bad).is_err(),
                "accepted {bad}"
            );
        }
    }

    #[test]
    fn input_and_output_serialize_with_postcard() {
        // The sim trace hash encodes every delivered Input; it must not fail.
        let inputs = [
            Input::LinkUp {
                link: LinkId(1),
                peer: ServerId(2),
            },
            Input::LinkDown { link: LinkId(1) },
            Input::Bytes {
                link: LinkId(1),
                data: vec![1, 2, 3],
            },
            Input::TimerFired {
                timer: TimerId::GapRetry {
                    origin: origin(2, 3),
                },
            },
            Input::Inject {
                request: RequestId(9),
                op: all_ops()[1].clone(),
            },
        ];
        for input in &inputs {
            assert!(!ircu3_core::encoding::encode(input).is_empty());
        }
    }

    /// The new inputs serialize (sim trace hash) and the new outputs round-trip; the message shapes.
    #[test]
    fn p8_0b_inputs_outputs_and_message_shapes() {
        let inputs = [
            Input::Query {
                id: RequestId(1),
                to: ServerId(2),
                payload: vec![1, 2],
            },
            Input::QueryReply {
                to: origin(1, 2),
                id: RequestId(1),
                payload: vec![],
            },
            Input::LinkDial {
                request: RequestId(3),
                peer: ServerId(2),
            },
            Input::LinkDrop {
                request: RequestId(4),
                peer: ServerId(2),
                hold_ms: 60_000,
            },
            Input::DialFailed {
                peer: ServerId(2),
                step: DialStep::Handshake,
                error: "timed out".into(),
            },
            Input::DialCleared { peer: ServerId(2) },
            Input::Inject {
                request: RequestId(5),
                op: InjectOp::Silence {
                    session: sid(),
                    changes: vec![SilenceChange {
                        mask: "*!*@x".into(),
                        on: true,
                    }],
                },
            },
        ];
        for input in &inputs {
            assert!(!ircu3_core::encoding::encode(input).is_empty());
            let json = serde_json::to_string(input).expect("json");
            assert_eq!(
                serde_json::from_str::<Input>(&json).ok().as_ref(),
                Some(input)
            );
        }
        let outputs = [
            Output::Query {
                from: origin(1, 2),
                id: RequestId(1),
                payload: b"q".to_vec(),
            },
            Output::QueryReply {
                from: origin(3, 4),
                id: RequestId(1),
                payload: b"r".to_vec(),
            },
            Output::QueryTimeout { id: RequestId(1) },
            Output::Dial { peer: ServerId(2) },
        ];
        for o in &outputs {
            let bytes = ircu3_core::encoding::encode(o);
            assert_eq!(
                ircu3_core::encoding::decode::<Output>(&bytes).as_ref(),
                Ok(o)
            );
        }
        let chan = MsgTarget::Channel("#c".into());
        let user = MsgTarget::User(sid());
        for kind in [MsgKind::Privmsg, MsgKind::Notice, MsgKind::Tagmsg] {
            for target in [&chan, &user, &MsgTarget::Broadcast] {
                assert!(msg_shape_ok(kind, target));
            }
        }
        for kind in [MsgKind::Wallchops, MsgKind::Wallvoices] {
            assert!(msg_shape_ok(kind, &chan));
            assert!(!msg_shape_ok(kind, &user) && !msg_shape_ok(kind, &MsgTarget::Broadcast));
        }
        for kind in [MsgKind::Wallops, MsgKind::Wallusers] {
            assert!(msg_shape_ok(kind, &MsgTarget::Broadcast));
            assert!(!msg_shape_ok(kind, &user) && !msg_shape_ok(kind, &chan));
        }
        // The directed form of a private message.
        let directed = MsgTarget::Directed {
            user: sid(),
            name: "X@services.testnet".into(),
        };
        assert_eq!(directed.user(), Some(sid()));
        assert_eq!(user.user(), Some(sid()));
        assert_eq!(chan.user(), None);
        for kind in [MsgKind::Privmsg, MsgKind::Notice, MsgKind::Tagmsg] {
            assert!(msg_shape_ok(kind, &directed));
        }
        for kind in [MsgKind::Wallchops, MsgKind::Wallops] {
            assert!(!msg_shape_ok(kind, &directed));
        }
        let no_at = MsgTarget::Directed {
            user: sid(),
            name: "X".into(),
        };
        let long = MsgTarget::Directed {
            user: sid(),
            name: format!("X@{}", "a".repeat(MAX_DIRECTED_NAME_BYTES)),
        };
        assert!(!msg_shape_ok(MsgKind::Privmsg, &no_at));
        assert!(!msg_shape_ok(MsgKind::Privmsg, &long));
    }

    #[test]
    fn timer_id_postcard_roundtrip_and_order() {
        let timers = [
            TimerId::Beacon,
            TimerId::AckTimeout { seq: 5 },
            TimerId::GapRetry {
                origin: origin(1, 2),
            },
            TimerId::SnapshotTimeout,
            TimerId::JoinGrace,
        ];
        for (i, t) in timers.iter().enumerate() {
            let bytes = ircu3_core::encoding::encode(t);
            assert_eq!(bytes[0] as usize, i, "variant index of {t:?}");
            assert_eq!(ircu3_core::encoding::decode::<TimerId>(&bytes), Ok(*t));
        }
    }

    #[test]
    fn output_postcard_roundtrip() {
        let ev = Event {
            origin: origin(1, 2),
            seq: 1,
            stamp: Stamp::ZERO,
            session: None,
            payload: Payload::Probe { value: 1 },
        };
        let outputs = [
            Output::Send {
                link: LinkId(1),
                data: vec![0, 1],
            },
            Output::Close {
                link: LinkId(1),
                reason: "unknown server".into(),
            },
            Output::SetTimer {
                timer: TimerId::Beacon,
                at_mono_ns: 500_000_000,
            },
            Output::Created {
                request: Some(RequestId(1)),
                origin: origin(1, 2),
                seq: 1,
                event: ev,
            },
            Output::Confirmed {
                request: None,
                origin: origin(1, 2),
                seq: 1,
            },
            Output::ConfirmTimeout {
                request: Some(RequestId(2)),
                origin: origin(1, 2),
                seq: 2,
            },
            Output::Refused {
                request: RequestId(3),
                reason: "not ready".into(),
            },
        ];
        for o in &outputs {
            let bytes = ircu3_core::encoding::encode(o);
            assert_eq!(
                ircu3_core::encoding::decode::<Output>(&bytes).as_ref(),
                Ok(o)
            );
        }
    }

    fn sample_snapshot() -> NodeSnapshot {
        let mut seq_vector = BTreeMap::new();
        seq_vector.insert(origin(1, 1_767_225_600_000), 3);
        let mut unplaced = BTreeMap::new();
        unplaced.insert(origin(3, 9), 2);
        let stamp = Stamp {
            wall_ms: 1_767_225_600_500,
            counter: 1,
            server: ServerId(1),
            incarnation: Incarnation(1_767_225_600_000),
        };
        NodeSnapshot {
            server_name: "hub1".into(),
            server_id: ServerId(1),
            incarnation: Incarnation(1_767_225_600_000),
            ready: true,
            halted: None,
            rules_version: 1,
            max_rules_version: 2,
            state_hash: "ab".repeat(32),
            state: State::new(),
            seq_vector,
            watermark: None,
            frontier: Some(stamp),
            reachable: vec![ServerId(1), ServerId(2)],
            links: vec![LinkInfo {
                link: LinkId(4),
                peer: ServerId(2),
                peer_incarnation: Some(Incarnation(7)),
                established: true,
                protocol: Some(3),
                established_ms: Some(1_767_225_600_000),
                synced_ms: Some(1_767_225_600_500),
                peer_synced_ms: None,
            }],
            counters: Counters {
                bytes_sent: 10,
                ..Counters::default()
            },
            phase: Phase::Ready,
            base_frontier: Stamp::ZERO,
            stalled: false,
            unplaced,
            log_len: 3,
            archive_len: 0,
            pruned: BTreeMap::new(),
            majority: true,
            visible: vec![ServerId(1)],
            unseen_by: Vec::new(),
            soft_split: Vec::new(),
            mesh: Vec::new(),
            p10_link: P10LinkGate::Open,
            link_holds: vec![LinkHold {
                peer: ServerId(3),
                cause: HoldCause::Operator,
                remaining_ms: 5_000,
            }],
        }
    }

    #[test]
    fn node_snapshot_json_keys_and_forms() {
        let v = serde_json::to_value(sample_snapshot()).expect("json");
        let obj = v.as_object().expect("object");
        let mut keys: Vec<&str> = obj.keys().map(String::as_str).collect();
        keys.sort_unstable();
        let mut want = vec![
            "server_name",
            "server_id",
            "incarnation",
            "ready",
            "halted",
            "rules_version",
            "max_rules_version",
            "state_hash",
            "state",
            "seq_vector",
            "watermark",
            "frontier",
            "reachable",
            "links",
            "counters",
            "phase",
            "base_frontier",
            "stalled",
            "unplaced",
            "log_len",
            "archive_len",
            "pruned",
            "majority",
            "visible",
            "unseen_by",
            "soft_split",
            "mesh",
            "p10_link",
            "link_holds",
        ];
        want.sort_unstable();
        assert_eq!(keys, want);
        assert_eq!(v["p10_link"], "open");
        assert_eq!(
            v["link_holds"],
            json!([{"peer":3,"cause":"operator","remaining_ms":5_000}])
        );

        assert_eq!(v["server_id"], 1);
        assert_eq!(v["incarnation"], 1_767_225_600_000u64);
        assert_eq!(v["halted"], Value::Null);
        assert_eq!(v["seq_vector"], json!({"1:1767225600000": 3}));
        assert_eq!(v["watermark"], Value::Null);
        assert_eq!(
            v["frontier"],
            json!({"wall_ms":1_767_225_600_500u64,"counter":1,"server":1,"incarnation":1_767_225_600_000u64})
        );
        assert_eq!(v["reachable"], json!([1, 2]));
        assert_eq!(
            v["links"],
            json!([{"link":4,"peer":2,"peer_incarnation":7,"established":true,"protocol":3,"established_ms":1_767_225_600_000u64,"synced_ms":1_767_225_600_500u64,"peer_synced_ms":null}])
        );
        assert_eq!(v["phase"], "ready");
        assert_eq!(v["unplaced"], json!({"3:9": 2}));
        assert_eq!(v["majority"], true);
        assert_eq!(v["visible"], json!([1]));
    }

    #[test]
    fn node_snapshot_majority_and_visible_default_when_absent() {
        let mut v = serde_json::to_value(sample_snapshot()).expect("json");
        let obj = v.as_object_mut().expect("object");
        obj.remove("majority");
        obj.remove("visible");
        obj.remove("unseen_by");
        obj.remove("soft_split");
        obj.remove("link_holds");
        let snap: NodeSnapshot = serde_json::from_value(v).expect("parse");
        assert!(snap.link_holds.is_empty());
        assert!(!snap.majority);
        assert!(snap.visible.is_empty());
        assert!(snap.unseen_by.is_empty());
        assert!(snap.soft_split.is_empty());
    }

    #[test]
    fn msgid_is_server_incarnation_seq() {
        let m = Message {
            origin: origin(3, 1_767_225_600_000),
            msg_seq: 42,
            stamp: Stamp::ZERO,
            after_seq: 0,
            from: sid(),
            target: MsgTarget::Channel("#c".into()),
            kind: MsgKind::Privmsg,
            text: "hi".into(),
            tags: BTreeMap::new(),
        };
        assert_eq!(m.msgid(), "3-1767225600000-42");
    }

    #[test]
    fn node_snapshot_counters_include_dr_keys() {
        let v = serde_json::to_value(Counters::default()).expect("json");
        for key in [
            "rewinds",
            "rewound_events",
            "events_applied",
            "duplicates_dropped",
            "bytes_sent",
            "bytes_received",
            "compactions",
        ] {
            assert_eq!(v[key], 0, "missing counter {key}");
        }
    }

    #[test]
    fn node_snapshot_json_roundtrip_and_tolerates_unknown_fields() {
        let snap = sample_snapshot();
        let mut v = serde_json::to_value(&snap).expect("json");
        assert_eq!(
            serde_json::from_value::<NodeSnapshot>(v.clone()).ok(),
            Some(snap.clone())
        );
        v["future_field"] = json!(1);
        assert_eq!(serde_json::from_value::<NodeSnapshot>(v).ok(), Some(snap));
    }

    #[test]
    fn counters_added_by_node_rebase_default_when_absent() {
        // `/state` JSON from a node built before `adoptions` and `resolution_drift` existed.
        let mut v = serde_json::to_value(Counters {
            adoptions: 3,
            resolution_drift: 1,
            ..Counters::default()
        })
        .expect("json");
        assert_eq!(
            (v["adoptions"].clone(), v["resolution_drift"].clone()),
            (json!(3), json!(1))
        );
        let obj = v.as_object_mut().expect("object");
        obj.remove("adoptions");
        obj.remove("resolution_drift");
        assert_eq!(
            serde_json::from_value::<Counters>(v).ok(),
            Some(Counters::default())
        );
    }

    #[test]
    fn phase_json_is_lowercase() {
        for (p, s) in [
            (Phase::Joining, "\"joining\""),
            (Phase::Ready, "\"ready\""),
            (Phase::Adopting, "\"adopting\""),
        ] {
            assert_eq!(serde_json::to_string(&p).ok().as_deref(), Some(s));
            assert_eq!(serde_json::from_str::<Phase>(s).ok(), Some(p));
        }
    }

    #[test]
    fn audit_page_json_shape() {
        let page = AuditPage {
            next: 1,
            events: vec![Event {
                origin: origin(1, 2),
                seq: 1,
                stamp: Stamp::ZERO,
                session: None,
                payload: Payload::Probe { value: 3 },
            }],
        };
        let v = serde_json::to_value(&page).expect("json");
        assert_eq!(v["next"], 1);
        assert_eq!(v["events"][0]["origin"], "1:2");
        assert_eq!(serde_json::from_value::<AuditPage>(v).ok(), Some(page));
    }
}
