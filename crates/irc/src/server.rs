//! `Server`: hosts the mesh [`Node`] and the client connections, sans-IO.
//!
//! The host feeds [`ServerInput`]s to [`Server::handle`] and acts on the returned [`ServerOutput`]s. Node inputs pass
//! straight to the node; node outputs pass back to the host, except the answers to the server's own requests
//! ([`RequestId`]s with the high bit set, [`SERVER_REQUEST_BIT`]): those are consumed here. Hosts must keep the high bit
//! of their own request ids clear (checked by a `debug_assert`). The host must never forward a client-originated
//! [`Input::SendMessage`] itself: client messages go through `Server::submit_message`, which checks permission, size
//! and rate; a host `SendMessage` bypasses all of that.
//!
//! - **Registration**: a connection's `ReadyToRegister` waits until the node is Ready, then the nick is checked against
//!   the merged state (casefolded; split-hidden users count as in use: `433`), and a `register` inject (`connect`
//!   while rules < 3) is submitted. When the node reports `Created` the welcome burst goes out with the nick the state
//!   actually holds (apply may have given a guest nick). A refusal other than "not ready" answers `NOTICE` + `437`;
//!   "not ready" waits for the node to be Ready again. Lines the client sent behind the registration (pipelined
//!   `JOIN`, `PRIVMSG`, …) wait in its receive queue meanwhile (see `conn.rs`) and run, in order, at the end of the
//!   call in which registration completed (after the welcome burst) or failed (after the `433`/`437`).
//! - **Views**: `StateChanged` collects the inserted events as diff hints and marks the views dirty, and so does
//!   `VisibilityChanged`. Views are projected through the servers the node shows (`Node::shown`: the branch side and
//!   the servers of a soft split, split-semantics.md "Soft split"), not through its visible set, so a server cut off
//!   until a heal never looks split. After each client line, node input and sweep, [`Server`] flushes: per registered client
//!   `project` → `diff` → `render` → `to_wire`, narrowed to what the events name when they name everything they
//!   change (`view::scope`: only the clients that see it, only those channels and users). Only while the node is Ready; deferred while the node is settling, at
//!   most `settle_defer_ms`. A client whose own session is missing from the state keeps its last view (frozen) and is
//!   closed after `ghost_close_ms` with "Session lost in net merge"; one a nick collision killed (a claim in the log,
//!   a P10 `NICK`, a `Merge`; `State::nick_kills`) is closed at once with `436` and IRCu's `ERROR :Closing Link:
//!   <nick> by <servername> (Killed (…))`. A Merge's kills and Net Riders are diff hints (`merge::merge_sides` recomputed from the side states the node holds), and
//!   the flush carrying it is marked [`ServerOutput::ClientSend`] `burst` (split-semantics.md).
//! - **In-order views**: live events are shown one by one, in log order, as ircu2 relays each line it processes, also
//!   when several reach the server in one read (one node call, one flush): a change and the change that undoes it are
//!   both shown, and a `KICK` after a `MODE` comes after it. The server keeps the state its views were last brought up
//!   to (`views_base`); when every event since was applied in turn at the end of the log (`StateChanged::in_order`),
//!   the flush applies them to it one at a time (a P10 batch one op at a time) and diffs the views after each, with
//!   that event's hints, so a change apply ignores (a TS-ignored mode) shows nothing. A flush shows the net change of
//!   its events, as IRCu shows a netjoin, for a heal (`Merge`), a split (`Partition`, `Netsplit`, a change of the
//!   shown servers), a P10 link, burst or split (or any P10 batch while a P10 server bursts), a rewind or rebuild
//!   (`StateChanged::full`), and past `MAX_VIEW_STEPS` steps; the base is then copied from the node state.
//! - **Deliveries** (`Output::Deliver`) are queued and rendered after the views: a channel message to every client
//!   whose shown view has the channel, except the sender (no echo-message); a private message to the target's client.
//!   `msgid`/client tags with `message-tags`, `time` with `server-time`; `TAGMSG` only to `message-tags` clients. The
//!   sender prefix comes from the state when the message is delivered by the node (`Message.from` is display-only),
//!   or, for a sender a later event of the same node call removed, from the record the node kept of it
//!   (`Node::at_release`; docs/design/split-semantics.md "A message and a later event in one batch").
//!   A message whose origin server is not shown (`Node::shown`), or whose sender is on a server that is not shown, is
//!   dropped (`dropped_hidden`): clients must not see traffic from split-off servers. The node already holds a message
//!   until its origin's server is visible here (a heal shows it at this server's tick, possibly after the sender's
//!   server showed the target; a server in a soft split is held until the heal), so this drop is a backstop. Recipients
//!   are chosen when the queue is flushed. A flush that shows its events one by one (in-order views) delivers each
//!   message at its place among them, as ircu2 relays a channel line to the members it has when it reads it: before
//!   the steps of the events the node applied after releasing it, to the clients shown the channel then, from the
//!   state then (the sender as it was, its nick before a later `NICK`). So a client kicked from the channel gets what
//!   was sent before the `KICK`, ahead of it, and nothing sent after it, also if it rejoined before the flush. A flush
//!   that shows the net change delivers after the views, from the views as then shown: while such a flush is deferred
//!   (settling, not Ready) a client that joins the channel before the flush receives the message and one that left
//!   does not, also when a later event of the node call that released the message removed it (a `KICK` right behind
//!   the message): it was already shown that `KICK`, and IRCu never sends a channel line after it. A member a later
//!   event of that call left in the channel gets the message with its status at the message's place (a `WALLCHOPS`
//!   before a deop).
//! - **Invites**: a `ChannelInvite`, a service member's `ServiceAct::Invite` or a P10 user's `P10Op::Invite` in
//!   `StateChanged.inserted` whose target is a local client and that apply let through (the target is in the channel's
//!   invite list) is rendered `:inviter INVITE <target> :<#chan>` after the deliveries,
//!   whichever server the inviter is on. A `P10Op::Invite` to a channel that does not exist is rendered as well, with
//!   the name as given (IRCu's `ms_invite`). Dropped like a delivery if its origin or the inviter's server is not shown
//!   when flushed. An invite inserted `Held` or `Unplaced` and applied only later is not rendered. On the gateway, a
//!   `ChannelInvite` of a P10 user goes to the P10 side as the inviter's `I` (`server/border.rs`).
//! - **Disconnect**: `QUIT` submits a `quit` with the sanitized reason; any other close of a registered client submits
//!   `quit "Connection closed"` (or the close reason), queued in `pending_quits` while the node is not Ready.
//! - **Sweep** (every `sweep_interval_ms`, [`ServerOutput::SetSweep`]): connection timers, frozen-view closes, retries
//!   of pending quits and registrations, and the settling deadline of a deferred flush.
//! - **Flood protection** is IRCu's (with the throttle instead of the kill by default): connection
//!   classes, the receive-queue limits and input lag (`conn.rs`; the read gate and its caps in `server/flood.rs`),
//!   target-change and nick-change throttling (`server/flood.rs`).
//! - **Rate limit** (an extra, with `msg_rate_limit`; off by default): one token bucket per client connection (not
//!   per target): `msg_burst` messages, refilled one per `msg_refill_ms`. A message over the limit is dropped with a
//!   `NOTICE` and counted (`rate_limited`).
//!
//! State and phase are read from the [`Node`] directly; the server keeps only whether the node was Ready after the
//! last node call, to retry what waited for Ready when it becomes Ready.

use std::collections::{BTreeMap, BTreeSet, VecDeque};
use std::net::IpAddr;

use ircu3_core::event::Event;
use ircu3_core::ids::{Incarnation, ServerId, SessionId, Time};
use ircu3_core::rules::{self, casefold_rfc1459};
use ircu3_core::state::{Channel, State};
use ircu3_node::config::NodeConfig;
use ircu3_node::frame::ServerVersion;
use ircu3_node::io::{
    InjectOp, Input, Message, MsgKind, MsgTarget, Output, RequestId, TimerId, msg_within_limits,
};
use ircu3_node::node::Node;
use serde::{Deserialize, Serialize};

use crate::commands::list::Listing;
use crate::config::ServerConfig;
pub use crate::conn::PeerInfo;
use crate::conn::{ClientConn, ConnCtx, ConnState, Lusers};
use crate::flood::{NickDelay, TargetKey, Targets, secs};
use crate::hydra::HydraSeed;
use crate::ipcheck::{EXPIRE_INTERVAL_SECS, IpRegistry};
use crate::line::{IrcLine, sanitize_text, truncate_to_fit};
use crate::lookup::{LookupRequest, LookupResult, WebircInfo, WebircRequest, WebircResult};
use crate::numeric;
use crate::oper::{LocalModes, OperRequest, OperResult};
use crate::p10link::{P10Input, P10Output};
use crate::sasl::{AuthRequest, AuthResult};
use crate::whowas::{UserNow, Whowas};

mod account_lookup;
mod bans;
mod border;
pub(crate) mod config_notice;
pub(crate) mod delivery;
mod flood;
pub(crate) mod handover;
mod hydra;
mod label;
mod link_notices;
pub(crate) mod local_stats;
mod lookup;
pub(crate) mod monitor;
mod notices;
mod oper;
mod regcheck;
mod registration;
mod reload;
mod remote;
mod resume;
mod sasl_relay;
mod service;
mod service_xquery;
mod sline;
mod visibility;

pub use service::{ServiceEvent, ServiceInput};

pub(crate) use border::TAG_MASK;
pub(crate) use remote::Asker;

use delivery::coalesce;
#[cfg(test)]
use delivery::{Gate, flush_gate};
use registration::welcome_ctx;

/// Set in every [`RequestId`] the server allocates; host request ids must keep it clear.
pub const SERVER_REQUEST_BIT: u64 = 1 << 63;
/// Close reason of a client whose own session stayed missing from the state.
pub const REASON_SESSION_LOST: &str = "Session lost in net merge";
/// Quit reason of a registered client whose connection closed without `QUIT`.
pub const REASON_CONNECTION_CLOSED: &str = "Connection closed";
/// Longest quit reason submitted to the mesh, in bytes.
pub const QUITLEN: usize = 160;
/// IRCu's `KILLCHASETIMELIMIT` default: for how many seconds a given-up nick still names the user that changed it
/// ([`Server::find_chasing`]).
pub const KILLCHASETIMELIMIT: i64 = 30;
/// `004` user modes: IRCu's `infousermodes` (`include/client.h`) without `O` (there are no local operators).
pub const USER_MODES: &str = "dioswkgxczIR";
/// `004` user modes with IRCv3 bot mode on (`features.bot_mode`): `B` after IRCu's.
pub const USER_MODES_BOT: &str = "dioswkgxczIRB";
/// `004` channel modes: IRCu's `infochanmodes` without oplevels (`include/channel.h`).
pub const CHAN_MODES: &str = "biklmnopstvrDdRcCuMZz";
/// `004` channel modes when the network enables ban exceptions (`+e`, [`rules::ban_exceptions`]): `e` after `b`.
pub const CHAN_MODES_EXCEPTS: &str = "beiklmnopstvrDdRcCuMZz";
/// `004` channel modes taking a parameter.
pub const CHAN_MODES_WITH_PARAM: &str = "bklov";
/// `004` channel modes taking a parameter when the network enables ban exceptions.
pub const CHAN_MODES_WITH_PARAM_EXCEPTS: &str = "beklov";

/// The `004` mode lists `(user modes, channel modes, channel modes with a parameter)` under `state`: IRCu's
/// (`dioswkgxczIR biklmnopstvrDdRcCuMZz bklov`, without `O`); `e` added with ban exceptions, `B` with bot mode.
pub fn myinfo_modes(state: &State) -> (&'static str, &'static str, &'static str) {
    if rules::ban_exceptions(state) {
        (
            user_modes(state),
            CHAN_MODES_EXCEPTS,
            CHAN_MODES_WITH_PARAM_EXCEPTS,
        )
    } else {
        (user_modes(state), CHAN_MODES, CHAN_MODES_WITH_PARAM)
    }
}

fn user_modes(state: &State) -> &'static str {
    if rules::features(state).bot_mode {
        USER_MODES_BOT
    } else {
        USER_MODES
    }
}

const MS: u64 = 1_000_000;
/// Diff hints kept for the next view flush; past this the flush diffs without hints (no quit/part/kick reasons).
const MAX_HINT_EVENTS: usize = 10_000;
/// Steps (events, a P10 batch counting one per op) above which a view flush shows the net change of its events, as for
/// a burst, instead of each change in turn: every step diffs the views it touches.
const MAX_VIEW_STEPS: usize = 256;
/// `Merge`s kept for a later flush while this node lacks their side states (`delivery::merge_hints`).
const MAX_PENDING_MERGES: usize = 4;

/// The request was allocated by the server (high bit set).
pub fn is_server_request(request: RequestId) -> bool {
    request.0 & SERVER_REQUEST_BIT != 0
}

/// Assigned by the host: unique per client connection, never reused in a process.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct ConnId(pub u64);

/// The timers a host keeps for a server: the node's own and the sweep.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum ServerTimer {
    Node(TimerId),
    /// Every `sweep_interval_ms`: pings, registration timeout, frozen views, pending quits.
    Sweep,
}

#[derive(Debug, Clone, PartialEq, Eq)]
// `Node` carries a node `Input`, large for its `ProposeNetworkConfig`; not boxed, to keep the variant shape stable for hosts.
#[allow(clippy::large_enum_variant)]
pub enum ServerInput {
    Node(Input),
    /// A connection from `ip` was accepted and is not yet a client (IRCu `IPcheck_local_connect` in `s_bsd.c`
    /// `add_connection`, before any TLS handshake): the IP registry admits it or refuses it as throttled (counted,
    /// with a server notice). Ask [`Server::is_admitted`] for the verdict; a refused connection gets nothing from the
    /// server: the host writes [`crate::ipcheck::REASON_THROTTLED`] if it can and closes it. An admitted `conn`
    /// either opens ([`ServerInput::ClientOpen`], which then uses this admission instead of checking again) or is
    /// given up ([`ServerInput::ClientAbandoned`]).
    ClientAdmit {
        conn: ConnId,
        ip: IpAddr,
    },
    /// An admitted connection ended before it opened (e.g. its TLS handshake failed): it leaves the IP registry.
    ClientAbandoned {
        conn: ConnId,
    },
    /// A connection opened. Unless [`ServerInput::ClientAdmit`] admitted `conn` already, the IP registry checks its
    /// address now.
    ClientOpen {
        conn: ConnId,
        peer: PeerInfo,
    },
    ClientBytes {
        conn: ConnId,
        data: Vec<u8>,
    },
    /// The transport closed the connection (or finished closing it after a [`ServerOutput::ClientClose`]).
    ClientClosed {
        conn: ConnId,
    },
    /// The host dropped the connection because more was queued for it than its class's SendQ
    /// ([`Server::client_sendq`]): it quits `Max sendQ exceeded` (IRCu `dead_link`, `send.c` 241-246). Nothing more is
    /// sent for `conn`.
    ClientSendqExceeded {
        conn: ConnId,
    },
    AuthResult {
        conn: ConnId,
        attempt: u64,
        result: AuthResult,
    },
    /// The [`ServerTimer::Sweep`] fired.
    Sweep,
    /// An answer to [`ServerOutput::LookupRequest`] `attempt` (DNS and ident each answer once, in any order).
    LookupResult {
        conn: ConnId,
        attempt: u64,
        result: LookupResult,
    },
    /// The verdict on [`ServerOutput::WebircRequest`] `attempt`.
    WebircResult {
        conn: ConnId,
        attempt: u64,
        result: WebircResult,
    },
    /// The verdict on [`ServerOutput::OperRequest`] `attempt`.
    OperResult {
        conn: ConnId,
        attempt: u64,
        result: OperResult,
    },
    /// The answer to [`ServerOutput::Rehash`]: the client-facing settings reloaded from the host's config (`REHASH`). The server keeps its name, network and creation time; `motd_only` takes only the MOTD (`REHASH m`).
    /// Values `SET` changed are replaced, as IRCu's REHASH re-reads its `F:` lines.
    Reconfigure {
        cfg: Box<ServerConfig>,
        motd_only: bool,
    },
    /// The host just adopted this server in a hot reload (hot-reload.md): it now runs `build`, after a freeze of
    /// `freeze_ms`. A `ServerReloaded` event tells every server (`server/reload.rs`).
    HotReloaded {
        build: String,
        freeze_ms: u64,
    },
    /// A P10 link of the border (the host's `[[p10_link]]`; [`crate::p10link`]).
    P10(P10Input),
    /// What the host of a service member does (`server/service.rs`).
    Service(ServiceInput),
    /// The policy backend's answer to [`ServerOutput::AccountLookup`] `id` (`server/account_lookup.rs`).
    AccountLookupResult {
        id: u64,
        result: crate::remote::AccountLookupResult,
    },
}

#[derive(Debug, Clone, PartialEq, Eq)]
// `Node` carries a node `Output`, large for the same reason (a full `Event`); not boxed, like `Output::Created`, to
// keep the variant shape stable for hosts.
#[allow(clippy::large_enum_variant)]
pub enum ServerOutput {
    Node(Output),
    ClientSend {
        conn: ConnId,
        data: Vec<u8>,
        /// Part of a net merge's view flush (a netjoin: JOINs, MODEs, KICKs for a whole side): the host may queue it
        /// beyond the client's SendQ limit, up to twice it (split-semantics.md §4 "Client layer"), and should keep
        /// that allowance until the queue is back under the limit.
        burst: bool,
    },
    /// Close the connection after writing what was sent before. The `ERROR` line has already been sent; `error` is the
    /// reason, for logs. Nothing more is sent for `conn`.
    ClientClose {
        conn: ConnId,
        error: String,
    },
    /// The flood throttle ([`crate::config::FloodOverflow::Throttle`]): stop reading `conn`'s socket (`paused`) or
    /// read it again. While paused the host should still notice the peer closing (on Linux by the socket's
    /// read-closed readiness) and report [`ServerInput::ClientClosed`]. A host that cannot pause may ignore it: the
    /// connection then closes `Excess Flood` at its hard cap ([`crate::flood::hard_cap`]). After a handover the host
    /// pauses again every connection [`Server::read_paused`] names.
    ClientReadGate {
        conn: ConnId,
        paused: bool,
    },
    AuthRequest {
        conn: ConnId,
        attempt: u64,
        request: AuthRequest,
    },
    /// The client aborted `attempt` of `conn`: stop checking it, but still answer it with `ServerInput::AuthResult`
    /// (any verdict; it is ignored), since `conn` starts no other check until then. A host that answers every
    /// request anyway may ignore this.
    AuthCancel {
        conn: ConnId,
        attempt: u64,
    },
    /// Replaces any pending sweep timer.
    SetSweep {
        at_mono_ns: u64,
    },
    /// Look up the connection's DNS name and/or ident (`crate::lookup`) and answer with
    /// [`ServerInput::LookupResult`]s carrying `attempt`. Late or unasked answers are ignored.
    LookupRequest {
        conn: ConnId,
        attempt: u64,
        request: LookupRequest,
    },
    /// Lookup `attempt` of `conn` is no longer wanted (timed out or superseded by `WEBIRC`): stop it. No answer needed.
    LookupCancel {
        conn: ConnId,
        attempt: u64,
    },
    /// Check a `WEBIRC` against the host's `[[webirc]]` blocks and answer with [`ServerInput::WebircResult`]. Must be
    /// answered: the connection's registration waits for it.
    WebircRequest {
        conn: ConnId,
        attempt: u64,
        request: WebircRequest,
    },
    /// Check an `OPER` password against the matching `[[oper]]` block's hash and answer with
    /// [`ServerInput::OperResult`]. A late answer (the client left or opered meanwhile) is ignored; an unanswered one
    /// leaves the client's `OPER` without a reply.
    OperRequest {
        conn: ConnId,
        attempt: u64,
        request: OperRequest,
    },
    /// An operator's `REHASH`: reload the config and answer with [`ServerInput::Reconfigure`] (`motd_only`:
    /// `REHASH m`, IRCu's MOTD cache flush). A host that cannot reload ignores it.
    Rehash {
        motd_only: bool,
    },
    /// An operator's `RESTART`: restart the server, by a hot-reload upgrade where the host has one (no client
    /// or link drops), else by restarting the process.
    Restart {
        by: String,
    },
    /// An operator's `DIE`: stop the server.
    Die {
        by: String,
    },
    /// Something the host should log as a warning (an operator grant that could not be applied).
    Warning {
        text: String,
    },
    /// Something the host should log for the record, not as a warning (ircu2's `LS_WHO` log of an operator's `WHO x`
    /// or `WHO e`).
    Log {
        text: String,
    },
    /// For a P10 link of the border ([`crate::p10link`]).
    P10(P10Output),
    /// For the host of a service member (`server/service.rs`).
    Service(ServiceEvent),
    /// A service member asks this node's policy backend (`ServerConfig::account_lookup`) for the account `name`
    /// (`server/account_lookup.rs`): answer with [`ServerInput::AccountLookupResult`] carrying `id` within the mesh
    /// query expiry (10 s), or the asker tries another member. A host without a backend never gets one.
    AccountLookup {
        id: u64,
        name: String,
    },
}

/// One client as `GET /clients` reports it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientInfo {
    pub conn: ConnId,
    pub registered: bool,
    pub nick: Option<String>,
    pub session: Option<SessionId>,
    pub ip: String,
    pub tls: bool,
    pub account: Option<String>,
    /// Display names of the channels the client is shown in.
    pub channels: Vec<String>,
    /// The client's own session is missing from the state (view frozen).
    pub ghost: bool,
    /// The connection's Hydra role (`pending`, `standby` or `primary`), if it takes part in a Hydra session.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hydra_role: Option<String>,
    /// The Hydra session's generation (with `hydra_role`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hydra_generation: Option<u64>,
    /// Reading is paused by the flood throttle ([`ServerOutput::ClientReadGate`]).
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub read_paused: bool,
}

/// Server-side counters.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerCounters {
    /// Lines the checked format refused (malformed peer data); never sent.
    pub dropped_lines: u64,
    /// Deliveries dropped: sender unknown, queue overflow, or unformattable.
    pub dropped_deliveries: u64,
    /// Messages a client sent over its per-connection rate limit (dropped).
    pub rate_limited: u64,
    /// Deliveries dropped because the origin server or the sender's server is not visible.
    pub dropped_hidden: u64,
    /// Quits of this server's sessions the node refused for a reason other than "not ready" (not retried).
    pub refused_quits: u64,
    /// Connections refused by IRCu's IP registry for reconnecting too fast.
    pub throttled: u64,
    /// Connections not looked up because `lookup.max_inflight` were already in flight.
    #[serde(default)]
    pub lookups_skipped: u64,
    /// Commands of held Hydra primaries dropped because the buffer was full, or discarded on demotion or isolation.
    #[serde(default)]
    pub hydra_dropped: u64,
    /// Sessions resumed on this server (`RESUME`, resume.md).
    #[serde(default)]
    pub resumes: u64,
    /// The most connections (clients and mesh links) at once, counted at registrations (STATS u's `250`).
    #[serde(default)]
    pub max_connections: u64,
    /// The most registered clients at once (STATS u's `250`).
    #[serde(default)]
    pub max_clients: u64,
    /// Server notices broadcast by a gateway member (`server/notices.rs`, [`Server::snotice_network`]) that were not
    /// shown: not from a gateway member, malformed, or from a server not visible now.
    #[serde(default)]
    pub network_notices_dropped: u64,
}

/// Why a client may not send a message (PRIVMSG/NOTICE/TAGMSG) to a target.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CannotSend {
    /// The client is not registered, or its own session is missing from the state: `451`.
    NotRegistered,
    /// No such user, or one on a split-hidden server: `401`.
    NoSuchNick,
    /// `403`.
    NoSuchChannel,
    /// `+n` and not a member, `+m` and not op/voice, or banned and not op/voice: `404`.
    CannotSendToChan,
    /// The text is refused by `+c` (colour) or `+C` (CTCP): `404`, for NOTICE too (ircu2
    /// `relay_channel_notice` answers it as well).
    Filtered,
    /// Text or tags over the mesh message limits: `417`.
    TooLong,
    /// Over the client's message rate (`msg_rate_limit`): a `NOTICE`, the message is dropped.
    RateLimited,
    /// No free target (IRCu `check_target_limit`): the `439`, if any, was already sent; nothing more is answered.
    TargetLimited,
    /// The target has `+R` and the sender no account (ircu2 `should_block_unauth_user`): `477` to a
    /// PRIVMSG, nothing to a NOTICE.
    NeedAccount,
    /// The target silences the sender (`is_silenced`) or has `+c` and shares no channel with it
    /// (`commonchans_drop`): dropped, nothing is answered.
    Dropped,
    /// An S-line matched and the message is held for the spam filter's verdict (`server/sline.rs`):
    /// nothing is answered now.
    Held,
}

impl CannotSend {
    /// The reply to `nick` about `target` (as the client wrote it).
    pub fn reply(self, server: &str, nick: &str, target: &str) -> IrcLine {
        match self {
            CannotSend::NotRegistered => numeric::err_notregistered(server, nick),
            CannotSend::NoSuchNick => numeric::err_nosuchnick(server, nick, target),
            CannotSend::NoSuchChannel => numeric::err_nosuchchannel(server, nick, target),
            CannotSend::CannotSendToChan | CannotSend::Filtered => {
                numeric::err_cannotsendtochan(server, nick, target)
            }
            CannotSend::TooLong => numeric::err_inputtoolong(server, nick),
            CannotSend::RateLimited => notice(
                server,
                nick,
                &format!("*** Message to {target} dropped: sending too fast"),
            ),
            // Not sent: `message` skips it (the 439 went out with the check).
            CannotSend::TargetLimited => notice(server, nick, "*** Target change too fast"),
            CannotSend::NeedAccount => {
                crate::commands::relay::err_blocked_unauth(server, nick, target)
            }
            // Not sent: the message commands skip them.
            CannotSend::Dropped => {
                notice(server, nick, &format!("*** Message to {target} dropped"))
            }
            CannotSend::Held => notice(server, nick, &format!("*** Message to {target} held")),
        }
    }
}

/// [`Server::set_version`] refused a string that is not a mesh version string.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
#[error("a version is 1 to 64 bytes of printable ASCII without spaces")]
pub struct InvalidVersion;

/// Why [`Server::restore`] refused a handed-over server.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum RestoreError {
    /// The new config names another server (id, name, network or pinned admin key).
    #[error("{what} changed from {old} to {new}")]
    Identity {
        what: &'static str,
        old: String,
        new: String,
    },
    /// The new config's `max_rules_version` is below the rules version the network runs.
    #[error("rules version {active} is active but the new config supports at most {supported}")]
    RulesBelowActive { active: u16, supported: u16 },
    /// The new config's `max_rules_version` is below the one this server advertised to its peers.
    #[error(
        "rules version {advertised} was advertised but the new config supports at most {supported}"
    )]
    RulesBelowAdvertised { advertised: u16, supported: u16 },
    /// The blob says a client was shown its projection, but there is no such client or no projection of its session.
    #[error("the projected view of session {session:?} cannot be recomputed")]
    ProjectedView { session: SessionId },
}

/// What a server request was for.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
enum Pending {
    Register {
        conn: ConnId,
        generation: u64,
        session: SessionId,
        nick: String,
        /// The Hydra session the registration starts, if the connection negotiated the cap (`server/hydra.rs`).
        #[serde(default)]
        hydra: Option<hydra::HydraStart>,
    },
    Quit {
        session: SessionId,
        reason: String,
    },
    /// A command of `conn`; `target` names what a refusal is about (`437 <target>`).
    Command {
        conn: ConnId,
        target: String,
    },
    /// The `HydraAttach` of the attaching connection `conn` (`server/hydra.rs`).
    HydraAttach {
        conn: ConnId,
    },
    /// A `HydraRekey` issuing a new attach token to `conn`'s client: the token is sent once the event is created.
    HydraToken {
        conn: ConnId,
        token: String,
        generation: u32,
    },
    /// Any other Hydra op; a refusal answers `FAIL HYDRA` to `conn`, if any.
    HydraOp {
        conn: Option<ConnId>,
    },
    /// The promotion of a standby after the primary connection of `session` went: a refusal quits the session with
    /// `reason` instead.
    HydraHandoff {
        session: SessionId,
        reason: String,
    },
    /// The `ResumeTake` of the resuming connection `conn` (`server/resume.rs`).
    ResumeTake {
        conn: ConnId,
        session: SessionId,
    },
    /// A `ResumeHold` of `session`: `BRB` of `brb`'s connection (with its timeout in seconds), else a lost connection
    /// (a refusal quits with `quit`).
    ResumeHold {
        session: SessionId,
        quit: String,
        brb: Option<(ConnId, u64)>,
    },
    /// Any other resume op (`ResumeToken`, `ResumeExpire`); a refusal changes nothing.
    ResumeOp,
    /// An op of the server's own (`server/reload.rs`: `ServerReloaded`); a refusal changes nothing.
    Background,
    /// A remote operator query of `conn` to `server` (`server/remote.rs`): a refusal or timeout answers `402`.
    /// `answerer` is the name of the server asked (a member's, or a P10 server's): the answer's lines come from it
    /// (`None` in a blob of an older build: the lines keep their prefix).
    Remote {
        conn: ConnId,
        server: String,
        #[serde(default)]
        answerer: Option<String>,
    },
    /// A `CONNECT` (`LinkDial`) or `SQUIT` (`LinkDrop`) of `conn` about `server`: a refusal is noticed.
    Link {
        conn: Option<ConnId>,
        server: String,
        connect: bool,
    },
    /// A batch of P10 ops from the border's link `link` (`server/border.rs`): a refusal closes the link.
    P10Batch {
        link: crate::p10link::P10LinkId,
    },
    /// Registration check `key` of `conn` sent to the P10 border (`RemoteRequest::Iauth`, `server/regcheck.rs`): a
    /// refusal or a timeout makes it unreachable.
    CheckAck {
        conn: ConnId,
        key: u64,
    },
    /// A registration check or spam verdict message whose answer changes nothing (`IauthReply`, `IauthDone`,
    /// `SpamReply`, `SpamDone`).
    CheckNote,
    /// Held message `token` sent to the P10 border (`RemoteRequest::Spam`, `server/sline.rs`): a refusal or a
    /// timeout makes the spam filter unreachable (the message is delivered).
    SpamAck {
        token: u64,
    },
    /// SASL attempt `attempt` of `conn` sent to the service member `to` (`RemoteRequest::Sasl`,
    /// `server/service.rs`): its reply is the verdict; a refusal or a timeout fails the attempt.
    Sasl {
        conn: ConnId,
        attempt: u64,
        to: ServerId,
    },
    /// A step of relayed SASL exchange `key` sent to the P10 border (`RemoteRequest::SaslRelay`,
    /// `server/sasl_relay.rs`): `Unreachable`, a refusal or a timeout tells the client the login server is
    /// disconnected.
    SaslRelayAck {
        key: u64,
    },
    /// The question to the P10 border whether SASL can be relayed (`RemoteRequest::SaslRelayInfo`).
    SaslRelayStatus,
    /// `XQUERY` `key` of this service member sent to the member asked or the P10 border (`RemoteRequest::XQuery`,
    /// `server/service_xquery.rs`): anything but `Sent`, a refusal or a timeout fails it.
    XQueryAck {
        key: u64,
    },
    /// Registration check `key` a P10 server asked, sent to the service member named (`RemoteRequest::Iauth`,
    /// `server/border/p10_checks.rs`): anything but `Sent`, a refusal or a timeout answers the P10 server `402`.
    P10CheckAck {
        key: u64,
    },
    /// Account lookup `key` of this service member sent to a member that may have a policy backend
    /// (`RemoteRequest::AccountLookup`, `server/account_lookup.rs`): its answer, or the next member.
    AccountLookup {
        key: u64,
    },
    /// A `PRIVMSG`/`NOTICE` of `conn` to `name` (`<name>@<service>`, no pseudo-user) sent to the service
    /// (`RemoteRequest::Directed`): `NoSuchName` answers `401`, a refusal or a timeout `402` (a PRIVMSG only).
    Stealth {
        conn: ConnId,
        name: String,
        kind: MsgKind,
    },
}

/// Token bucket of one client connection's messages (PRIVMSG/NOTICE/TAGMSG, all targets together).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
struct RateBucket {
    tokens: u32,
    last_mono: u64,
}

impl RateBucket {
    fn full(burst: u32, now: u64) -> RateBucket {
        RateBucket {
            tokens: burst,
            last_mono: now,
        }
    }

    /// Refill one token per `refill_ns` elapsed (up to `burst`), then take one if any.
    fn take(&mut self, burst: u32, refill_ns: u64, now: u64) -> bool {
        match now.saturating_sub(self.last_mono).checked_div(refill_ns) {
            Some(gained) => {
                if gained > 0 {
                    let gained = u32::try_from(gained).unwrap_or(u32::MAX);
                    self.tokens = self.tokens.saturating_add(gained).min(burst);
                    self.last_mono = self
                        .last_mono
                        .saturating_add(u64::from(gained).saturating_mul(refill_ns));
                }
                if self.tokens >= burst {
                    self.last_mono = now;
                }
            }
            // No refill interval: no limit.
            None => self.tokens = burst,
        }
        if self.tokens == 0 {
            return false;
        }
        self.tokens -= 1;
        true
    }
}

/// What the IP registry recorded for a connection admitted at accept ([`ServerInput::ClientAdmit`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Admitted {
    /// The address counted; `None` for an exempt one (nothing recorded).
    ip: Option<IpAddr>,
    /// The connection's next free target, when its address had fewer left.
    next_target: Option<i64>,
}

/// One client connection and the server's bookkeeping for it.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub(crate) struct Client {
    pub(crate) conn: ClientConn,
    /// The registration request in flight.
    reg_request: Option<RequestId>,
    rate: RateBucket,
    /// Recent targets and the next free one (IRCu target-change throttling, `server/flood.rs`).
    targets: Targets,
    nick_delay: NickDelay,
    /// Casefolded channels joined without a free target (IRCu's delayed targets).
    delayed_targets: BTreeSet<String>,
    /// The peer address, when the IP registry counted this connection.
    ipchecked: Option<IpAddr>,
    /// When the connection opened, in seconds (IRCu `cli_firsttime`).
    first_secs: i64,
    /// DNS/ident lookups and `WEBIRC` of this connection (`server/lookup.rs`).
    #[serde(default)]
    lookup: lookup::LookupState,
    /// Last activity, in seconds (IRCu `cli_user()->last`): registration, then every PRIVMSG (`FEAT_IDLE_FROM_MSG`).
    #[serde(default)]
    last_secs: i64,
    /// A LIST in progress (IRCu's `cli_listing`), continued at each sweep.
    #[serde(default)]
    pub(crate) listing: Option<Listing>,
    /// The user modes kept per connection (`+o` as its grant, `+w`, `+s` and its mask, `+g`; `crate::oper`).
    #[serde(default)]
    pub(crate) modes: LocalModes,
    /// An `OPER` whose password the host is checking (`server/oper.rs`).
    #[serde(default)]
    oper_check: Option<oper::PendingOper>,
    /// Commands (as sent) waiting behind `oper_check`.
    #[serde(default, with = "handover::byte_lines")]
    held: VecDeque<Vec<u8>>,
    /// The connection's part in a Hydra session (`server/hydra.rs`).
    #[serde(default)]
    pub(crate) hydra: Option<hydra::HydraConn>,
    /// The client sent `QUIT`: a Hydra primary ends its session instead of handing it off.
    #[serde(default)]
    quit_requested: bool,
    /// The connection's resume token and attempts (`server/resume.rs`).
    #[serde(default)]
    resume: resume::ResumeConn,
    /// A `Client` block password check of the registration (`server/bans.rs`).
    #[serde(default)]
    pass: bans::PassCheck,
    /// The IRCv3 `MONITOR` list (`server/monitor.rs`).
    #[serde(default)]
    monitor: monitor::MonitorList,
    /// The connection class its `[[client]]` block gave it at admission (`None`: the default class). The name, not
    /// the limits, so a REHASH or a hot reload applies the class as configured then.
    #[serde(default)]
    pub(crate) class: Option<String>,
    /// When (monotonic ns) this connection became a Hydra primary by a promotion: a SendQ overflow within
    /// `[flood] sendq_handoff_window_secs` of it quits instead of handing off again.
    #[serde(default)]
    pub(crate) promoted_mono: Option<u64>,
    /// The view this Hydra primary is shown is held back (its server cannot confirm the session while a standby
    /// elsewhere may take it over): the next flush after the hold shows it the whole change at once.
    #[serde(default)]
    pub(crate) view_held: bool,
    /// Failed `OPER`s of this connection (`crate::authfail`).
    #[serde(default)]
    oper_failures: u32,
    /// Registration checks of this connection while it registers (`server/regcheck.rs`).
    #[serde(default, skip_serializing_if = "crate::regcheck::ConnChecks::is_empty")]
    pub(crate) checks: crate::regcheck::ConnChecks,
}

/// What WHO and WHOIS know only about this server's own clients.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct LocalUser {
    /// The peer address as the host reported it.
    pub(crate) ip: String,
    pub(crate) tls: bool,
    /// Seconds since the last activity.
    pub(crate) idle: i64,
    /// When the user connected, in Unix seconds: the replicated [`User::connected_ms`] truncated to whole seconds,
    /// the same value on every server and in the P10 gateway's `N` line.
    ///
    /// [`User::connected_ms`]: ircu3_core::state::User::connected_ms
    pub(crate) signon: i64,
    /// The modes kept per connection (operator status, `+w`, `+g`).
    pub(crate) modes: LocalModes,
    /// What an accepted `WEBIRC` left (WHOIS `320`).
    pub(crate) webirc: Option<crate::lookup::WebircInfo>,
}

/// A delivery waiting for the next flush, with the sender prefix resolved when the node delivered it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Queued {
    message: Message,
    prefix: String,
    /// What the state held for the message when the node released it, where a later event of the same node call
    /// changed it (`Node::at_release`): a sender it removed, the channel's members of this server as they were.
    #[serde(default)]
    at_release: Option<Box<ircu3_node::io::AtRelease>>,
    /// The message's place among the events kept for the next flush (`Server::step_events`): it came before the event
    /// at this index (the length: after all of them). An in-order flush delivers it there, between the views' steps
    /// (`server/delivery.rs`, "in-order views"). `None` while the next flush shows the net change. Not handed over:
    /// the first flush after a hot reload shows the net change.
    #[serde(skip)]
    step: Option<usize>,
    /// `prefix` is the sending user's: an in-order flush renders it as the user was at the message's place.
    #[serde(skip)]
    user_prefix: bool,
}

impl Queued {
    /// The sender as it was when the message was released, if the state no longer has it.
    fn departed_sender(&self) -> Option<&ircu3_core::state::User> {
        self.at_release.as_ref().and_then(|a| a.sender.as_ref())
    }
}

/// An applied `ChannelInvite` for a local client, rendered as `INVITE` at the next flush.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct QueuedInvite {
    /// The event's origin server: the invite is dropped if it is not visible when flushed.
    origin: ServerId,
    from: SessionId,
    target: SessionId,
    /// The channel's display name.
    channel: String,
}

/// Serialized for the hot-reload handover with its shown views projected (`server/handover.rs`): the derive below is
/// `Server::serialize`/`Server::deserialize`, which the `Serialize`/`Deserialize` impls there wrap.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(remote = "Self")]
pub struct Server {
    node: Node,
    cfg: ServerConfig,
    /// Chunked and encoded on several threads in the handover blob (`server/handover.rs`).
    #[serde(with = "handover::conns")]
    conns: BTreeMap<ConnId, Client>,
    by_session: BTreeMap<SessionId, ConnId>,
    /// Counter of sessions created by this node's origin (`derive_session_id`).
    next_session: u64,
    /// Counter of server requests: `RequestId(SERVER_REQUEST_BIT | n)`.
    next_request: u64,
    pending: BTreeMap<RequestId, Pending>,
    pending_quits: Vec<(SessionId, String)>,
    /// Monotonic time since when a flush has been deferred because the node is settling.
    settling_since: Option<u64>,
    /// State or visibility changed since the last view flush.
    dirty: bool,
    /// Events inserted since the last view flush: the diff hints (at most [`MAX_HINT_EVENTS`]).
    hint_events: Vec<Event>,
    /// More than [`MAX_HINT_EVENTS`] were inserted since the last flush: diff without hints.
    hints_overflow: bool,
    /// Since the last view flush the state may have changed by more than `hint_events` (a rewind, a rebuild, a hints
    /// overflow): the next flush projects every client's whole view (`view::scope`).
    #[serde(default)]
    views_full: bool,
    /// The visible set of the last view flush: a change projects every whole view. `None` (the first flush, or after
    /// a hot reload) too.
    #[serde(default)]
    views_visible: Option<BTreeSet<ServerId>>,
    /// `State::nick_kills.recorded()` at the last view flush: a nick collision since kills users no event names, so
    /// a change projects every whole view. Not handed over: the first flush after a hot reload projects every view.
    #[serde(skip)]
    views_nick_kills: u64,
    /// The state the clients' views were last brought up to (`server/delivery.rs`, "in-order views"): the next
    /// flush steps it through the events inserted meanwhile, showing each change in turn. `None` while no client is
    /// registered, and after a hot reload.
    #[serde(skip)]
    views_base: Option<State>,
    /// Every `StateChanged` since the last view flush was `in_order` (and not `full`): `step_events` holds every
    /// event inserted meanwhile, as applied.
    #[serde(skip)]
    views_in_order: bool,
    /// The events inserted since the last view flush, as the log applied them (`hint_events` holds them as shown), while
    /// `views_in_order`; at most [`MAX_VIEW_STEPS`].
    #[serde(skip)]
    step_events: Vec<Event>,
    /// A lasting visibility gap under watch (`server/visibility.rs`).
    #[serde(default)]
    visibility: visibility::VisibilityWatch,
    /// Ops [`Server::inject`] submitted for clients so far: a line's count is its state changes (input lag, M3).
    #[serde(skip)]
    client_ops: u64,
    /// Merges whose side states were missing at the last flush: their kills and Net Riders are hints once they are
    /// held (at most [`MAX_PENDING_MERGES`]).
    #[serde(default)]
    pending_merges: Vec<Event>,
    deliveries: VecDeque<Queued>,
    invites: VecDeque<QueuedInvite>,
    /// The node was Ready after the last node call.
    was_ready: bool,
    /// `Time` of the current (or last) `handle` call.
    now: Time,
    /// IRCu's IP registry of this server's client connections (`ipcheck.rs`).
    ipcheck: IpRegistry,
    /// Connections the IP registry admitted at accept ([`ServerInput::ClientAdmit`]) that have not opened yet: the
    /// address counted (`None` for an exempt one) and the next free target it left. A restore releases them (their
    /// connections stay with the predecessor).
    #[serde(default)]
    admitted: BTreeMap<ConnId, Admitted>,
    /// When the server started, in seconds (IRCu `cli_since(&me)`, for `clone_delay`).
    started_secs: i64,
    /// When the IP registry is next swept for stale entries, in seconds.
    next_ipcheck_expire: i64,
    counters: ServerCounters,
    /// What `STATS l`, `m`, `t` and `w` report (`server/local_stats.rs`).
    #[serde(default)]
    local_stats: local_stats::LocalStats,
    /// WHOWAS history, filled at view flushes ([`Whowas::observe`]).
    #[serde(default)]
    whowas: Whowas,
    /// Connections with a lookup in progress (`server/lookup.rs`): a cache of what the connections' state says,
    /// not serialized but recounted by [`Server::restore`].
    #[serde(skip)]
    lookups_in_flight: usize,
    /// What the last server notice observation saw (`server/notices.rs`).
    #[serde(default)]
    seen: notices::MeshSeen,
    /// The network config last noticed (`server/config_notice.rs`). Not handed over: [`Server::restore`] takes the
    /// config the node holds.
    #[serde(skip)]
    config_seen: config_notice::ConfigSeen,
    /// Whether some local client has a server notice mask; `None`: not known (recomputed when asked). Reset whenever
    /// a client's modes change or a client goes.
    #[serde(skip)]
    listeners: Option<bool>,
    /// Per peer, the link lines held back on `SNO_NETWORK` (`server/link_notices.rs`).
    #[serde(skip)]
    link_quiet: BTreeMap<ServerId, link_notices::Quiet>,
    /// Hydra bookkeeping of this server (`server/hydra.rs`): the token seed, counters and attach rates.
    #[serde(default)]
    hydra: hydra::HydraState,
    /// Resume bookkeeping of this server (`server/resume.rs`): the token counter, held sessions' local modes,
    /// expiries submitted.
    #[serde(default)]
    resumes: resume::ResumeServer,
    /// Recent `OPER`/SASL failures per address (`crate::authfail`).
    #[serde(default)]
    auth_failures: crate::authfail::AuthFailures,
    /// Labeled-response captures and batches (`server/label.rs`).
    #[serde(default)]
    labels: label::Labels,
    /// The G-line and jupe notice bookkeeping (`server/bans.rs`; kept by a hot reload). The field keeps its name so
    /// a blob of an older build (which also carried local bans here, now ignored) still restores it.
    #[serde(default)]
    bans: crate::bans::ObservedBans,
    /// A hot reload to announce once the node is Ready (`ServerInput::HotReloaded`): the build and the freeze.
    #[serde(default)]
    pending_reload: Option<(String, u64)>,
    /// Sessions whose client's shown view is its projection and was left out of the handover blob
    /// (`server/handover.rs`). Empty except in a decoded server, until [`Server::restore`] recomputes the views.
    #[serde(default, serialize_with = "handover::ser_projected_views")]
    projected_views: BTreeSet<SessionId>,
    /// Bulk loading ([`Server::hold_views`]): view flushes wait until released.
    #[serde(skip)]
    views_held: bool,
    /// Registration check counters by check name (`STATS b`, `server/regcheck.rs`).
    #[serde(default)]
    check_stats: crate::regcheck::CheckStatsMap,
    /// The last registration check key allocated (seeded from the wall clock at start, so keys of a restarted
    /// server do not repeat the previous incarnation's).
    #[serde(default)]
    next_check_key: u64,
    /// The connection of each registration check key in flight (`server/regcheck.rs`).
    #[serde(default)]
    check_index: BTreeMap<u64, ConnId>,
    /// The P10 border's relayed registration checks and spam verdicts (`server/border/xquery.rs`).
    #[serde(default)]
    xq: border::XqRelay,
    /// A service member's open `XQUERY`s (`server/service_xquery.rs`).
    #[serde(default)]
    xquery_asked: service_xquery::XqAsked,
    /// Account lookups: a service member's own, and those this node asks its policy backend for
    /// (`server/account_lookup.rs`).
    #[serde(default)]
    account_lookups: account_lookup::AccountLookups,
    /// SASL relayed to the P10 services: this server's exchanges and what the border last said
    /// (`server/sasl_relay.rs`).
    #[serde(default)]
    sasl_relay: sasl_relay::RelayClient,
    /// S-lines: the hold queue, its counters and the notice bookkeeping (`server/sline.rs`).
    #[serde(default)]
    slines: crate::sline::SlineHolds,
    /// The P10 border's links (`server/border.rs`). Not in the blob: a link's protocol state
    /// travels in the host's handover record ([`Server::p10_link_state`], `P10Input::Adopted`).
    #[serde(skip)]
    border: border::Border,
    /// Scratch, drained at the end of every call (so always empty when serialized).
    #[serde(skip)]
    out: Vec<ServerOutput>,
    /// Connections whose registration completed or failed during this call: their lines that waited for it run at
    /// the end of the call ([`Server::resume_waiting`]), so always empty when serialized.
    #[serde(skip)]
    resume: BTreeSet<ConnId>,
    /// Tests: overrides the node's readiness as the server sees it.
    #[cfg(test)]
    #[serde(skip)]
    pub(crate) ready_override: Option<bool>,
    /// Tests: overrides the node's Hydra lease as the server sees it.
    #[cfg(test)]
    #[serde(skip)]
    pub(crate) lease_override: Option<bool>,
    /// Tests: overrides the node's `(unseen_by, hidden_reachable)` as the server sees them.
    #[cfg(test)]
    #[serde(skip)]
    pub(crate) visibility_override: Option<(BTreeSet<ServerId>, BTreeSet<ServerId>)>,
}

impl Server {
    pub fn new(
        node_cfg: NodeConfig,
        mut cfg: ServerConfig,
        incarnation: Incarnation,
        now: Time,
    ) -> (Server, Vec<ServerOutput>) {
        cfg.server_name = own_server_name(&node_cfg);
        let (mut node, node_out) = Node::new(node_cfg, incarnation, now);
        node.set_version(ServerVersion::new(cfg.version.as_str()));
        let was_ready = node.ready();
        let config_seen = config_notice::ConfigSeen::of(node.state(), node.halted().is_some());
        let mut server = Server {
            node,
            cfg,
            conns: BTreeMap::new(),
            by_session: BTreeMap::new(),
            next_session: 0,
            next_request: 0,
            pending: BTreeMap::new(),
            pending_quits: Vec::new(),
            settling_since: None,
            dirty: false,
            hint_events: Vec::new(),
            hints_overflow: false,
            views_full: false,
            views_visible: None,
            views_nick_kills: 0,
            views_base: None,
            views_in_order: false,
            step_events: Vec::new(),
            visibility: Default::default(),
            client_ops: 0,
            pending_merges: Vec::new(),
            deliveries: VecDeque::new(),
            invites: VecDeque::new(),
            was_ready,
            now,
            ipcheck: IpRegistry::new(),
            admitted: BTreeMap::new(),
            started_secs: secs(now.mono_ns),
            next_ipcheck_expire: secs(now.mono_ns) + EXPIRE_INTERVAL_SECS,
            counters: ServerCounters::default(),
            local_stats: local_stats::LocalStats::default(),
            whowas: Whowas::default(),
            lookups_in_flight: 0,
            seen: notices::MeshSeen::default(),
            config_seen,
            listeners: None,
            link_quiet: BTreeMap::new(),
            hydra: hydra::HydraState::default(),
            resumes: resume::ResumeServer::default(),
            auth_failures: Default::default(),
            labels: label::Labels::default(),
            bans: crate::bans::ObservedBans::default(),
            pending_reload: None,
            projected_views: BTreeSet::new(),
            views_held: false,
            check_stats: Default::default(),
            check_index: BTreeMap::new(),
            next_check_key: now.wall_ms.saturating_mul(1_000),
            slines: crate::sline::SlineHolds {
                next_token: now.wall_ms.saturating_mul(1_000),
                ..Default::default()
            },
            xq: Default::default(),
            xquery_asked: Default::default(),
            account_lookups: Default::default(),
            sasl_relay: Default::default(),
            border: border::Border::default(),
            out: Vec::new(),
            resume: BTreeSet::new(),
            #[cfg(test)]
            ready_override: None,
            #[cfg(test)]
            lease_override: None,
            #[cfg(test)]
            visibility_override: None,
        };
        server.node_outputs(node_out);
        server.schedule_sweep();
        server.warn_unknown_disabled_checks();
        let out = server.take_out();
        (server, out)
    }

    /// A server handed over by another process (hot reload, `docs/design/hot-reload.md`), decoded from its blob, made
    /// to run on freshly loaded config: `node_cfg` and `cfg` replace the configs it was serialized with (like a
    /// REHASH), and the new `max_rules_version` reaches peers with the next beacon. Everything else (the node's
    /// origin and incarnation, sequence numbers, HLC, log, links and timers; every client connection) continues as
    /// is, so peers and clients see no restart. Nothing is output: the host carries the timers over. A decoded server
    /// runs only once restored: the shown views left out of the blob are recomputed here (`server/handover.rs`).
    ///
    /// Refused ([`RestoreError`]) when the identity changed (server id or name, network name, pinned admin key), when
    /// the new config supports a lower rules version than the one active, or lower than the one this server
    /// advertised (peers may already have activated up to it).
    pub fn restore(
        server: Server,
        node_cfg: NodeConfig,
        cfg: ServerConfig,
    ) -> Result<Server, RestoreError> {
        Server::restore_with(server, node_cfg, cfg, false)
    }

    /// [`Server::restore`], where `allow_rules_downgrade` lets a `max_rules_version` below the advertised one through
    /// (an operator's explicit override, `[upgrade] allow_rules_downgrade`); below the active version stays refused.
    pub fn restore_with(
        mut server: Server,
        node_cfg: NodeConfig,
        mut cfg: ServerConfig,
        allow_rules_downgrade: bool,
    ) -> Result<Server, RestoreError> {
        cfg.server_name = own_server_name(&node_cfg);
        let old = server.node.config();
        let identity = |what: &'static str, old: String, new: String| {
            if old == new {
                Ok(())
            } else {
                Err(RestoreError::Identity { what, old, new })
            }
        };
        identity(
            "server id",
            old.server_id.0.to_string(),
            node_cfg.server_id.0.to_string(),
        )?;
        identity(
            "server name",
            old.server_name.clone(),
            node_cfg.server_name.clone(),
        )?;
        identity(
            "network name",
            old.network.name.clone(),
            node_cfg.network.name.clone(),
        )?;
        identity(
            "network admin key",
            format!("{:?}", old.admin_key),
            format!("{:?}", node_cfg.admin_key),
        )?;
        let supported = node_cfg.max_rules_version;
        let active = server.node.state().rules_version;
        if supported < active {
            return Err(RestoreError::RulesBelowActive { active, supported });
        }
        let advertised = old.max_rules_version;
        if supported < advertised && !allow_rules_downgrade {
            return Err(RestoreError::RulesBelowAdvertised {
                advertised,
                supported,
            });
        }
        // On the state and shown set they were checked against, before the new config could change either. A blob
        // from a build that did not keep the shown set gets it computed here.
        server.node.refresh_shown();
        server.recompute_projected_views()?;
        server.restore_view_steps();
        server.node.replace_config(node_cfg);
        server.config_seen =
            config_notice::ConfigSeen::of(server.node.state(), server.node.halted().is_some());
        server.cfg = cfg;
        server
            .node
            .set_version(ServerVersion::new(server.cfg.version.as_str()));
        server.lookups_in_flight = server.count_lookups();
        server.release_admissions();
        debug_assert!(server.out.is_empty(), "outputs are drained by every call");
        Ok(server)
    }

    pub fn handle(&mut self, now: Time, input: ServerInput) -> Vec<ServerOutput> {
        self.now = now;
        self.count_input(&input);
        match input {
            ServerInput::Node(input) => {
                if let Input::Inject { request, .. } = &input {
                    debug_assert!(
                        !is_server_request(*request),
                        "host request ids must keep SERVER_REQUEST_BIT clear"
                    );
                }
                let out = self.node.handle(now, input);
                self.node_outputs(out);
                self.flush_views();
            }
            ServerInput::ClientAdmit { conn, ip } => self.client_admit(conn, ip),
            ServerInput::ClientAbandoned { conn } => self.client_abandoned(conn),
            ServerInput::ClientOpen { conn, peer } => {
                self.client_open(conn, peer);
                self.start_lookup(conn);
            }
            ServerInput::ClientBytes { conn, data } => {
                self.sync_lag_exempt(conn);
                let ctx = conn_ctx_of(
                    &self.cfg,
                    self.node.state(),
                    &self.sasl_relay,
                    self.conns.get(&conn),
                );
                if let Some(c) = self.conns.get_mut(&conn) {
                    let events = c.conn.on_bytes(&data, now.mono_ns, &ctx);
                    self.conn_events(conn, events);
                }
            }
            ServerInput::ClientClosed { conn } => {
                self.drop_conn(conn, REASON_CONNECTION_CLOSED, None);
                self.flush_views();
            }
            ServerInput::ClientSendqExceeded { conn } => {
                self.drop_conn(conn, crate::flood::REASON_MAX_SENDQ, None);
                self.flush_views();
            }
            ServerInput::AuthResult {
                conn,
                attempt,
                result,
            } => self.auth_result(conn, attempt, result, true),
            ServerInput::Sweep => {
                // An early wake-up for the P10 border's coalesced diff (`border.rs`) or a registration check's
                // timeout runs nothing else.
                if !self.p10_early_wake() {
                    self.sweep();
                    crate::commands::list::continue_listings(self);
                }
                self.checks_tick();
                self.slines_tick();
                self.p10_expire_whois();
            }
            ServerInput::LookupResult {
                conn,
                attempt,
                result,
            } => {
                self.on_lookup_result(conn, attempt, result);
                self.flush_views();
            }
            ServerInput::WebircResult {
                conn,
                attempt,
                result,
            } => {
                self.on_webirc_result(conn, attempt, result);
                self.flush_views();
            }
            ServerInput::OperResult {
                conn,
                attempt,
                result,
            } => {
                if !self.pass_result(conn, attempt, result) {
                    self.on_oper_result(conn, attempt, result);
                }
                self.flush_views();
            }
            ServerInput::Reconfigure { cfg, motd_only } => self.reconfigure(*cfg, motd_only),
            ServerInput::HotReloaded { build, freeze_ms } => {
                self.pending_reload = Some((build, freeze_ms));
                self.flush_views();
            }
            ServerInput::P10(input) => self.p10_input(input),
            ServerInput::Service(input) => {
                self.service_input(input);
                self.flush_views();
            }
            ServerInput::AccountLookupResult { id, result } => {
                self.account_lookup_answered(id, result);
            }
        }
        self.p10_after_input();
        self.resume_waiting();
        self.take_out()
    }

    /// Bulk loading, for benchmarks that build a large server through its inputs: while held, view flushes (and the
    /// deliveries and invites queued behind them) wait, so loading costs no per-input projection of every client.
    /// Releasing flushes once and returns what that sent.
    #[doc(hidden)]
    pub fn hold_views(&mut self, hold: bool) -> Vec<ServerOutput> {
        self.views_held = hold;
        if !hold {
            self.flush_views();
        }
        self.take_out()
    }

    pub fn node(&self) -> &Node {
        &self.node
    }

    /// The mesh protocol versions the node offers on links that come up from now on (`Node::set_protocols`): a
    /// simulator plays a server of an older build in a mixed-version mesh with it.
    #[doc(hidden)]
    pub fn set_mesh_protocols(&mut self, protocols: ircu3_node::frame::ProtocolRange) {
        self.node.set_protocols(protocols);
    }

    /// Sets the version string the server shows (`002`, `004`, `351`) and reports to the mesh in its topology
    /// (`Node::set_version`), so every server shows the same one for it. A service member that is its own program
    /// sets its program's; one that is not a valid mesh version string (at most 64 bytes of printable ASCII without
    /// spaces) is refused and nothing changes.
    pub fn set_version(&mut self, version: &str) -> Result<(), InvalidVersion> {
        let v = ServerVersion::new(version).ok_or(InvalidVersion)?;
        self.cfg.version = version.to_string();
        self.node.set_version(Some(v));
        Ok(())
    }

    pub fn config(&self) -> &ServerConfig {
        &self.cfg
    }

    /// The client-facing settings, for `SET`/`RESET`: changed in memory until the next REHASH.
    pub(crate) fn config_mut(&mut self) -> &mut ServerConfig {
        self.listeners = None;
        &mut self.cfg
    }

    /// The head-in-sand settings as they apply to `conn`: an operator on this server sees through them (IRCu checks
    /// `IsAnOper` next to each `HIS_*` feature); the hidden names stay.
    pub(crate) fn his_for(&self, conn: ConnId) -> crate::config::HisConfig {
        self.his_as(self.is_oper(conn))
    }

    /// The head-in-sand settings for an asker who is an operator (`oper`, IRCu `IsAnOper`) or not: also another
    /// server's user asking over a remote query ([`Server::his_for`]).
    pub(crate) fn his_as(&self, oper: bool) -> crate::config::HisConfig {
        let his = &self.cfg.his;
        if !oper {
            return his.clone();
        }
        crate::config::HisConfig {
            servername: his.servername.clone(),
            serverinfo: his.serverinfo.clone(),
            urlservers: his.urlservers.clone(),
            ..crate::config::HisConfig::off(&self.cfg.network_name)
        }
    }

    /// Replace the head-in-sand settings (tests).
    #[cfg(test)]
    pub(crate) fn set_his(&mut self, his: crate::config::HisConfig) {
        self.cfg.his = his;
    }

    /// Replace the config of the server's `network.toml` (tests).
    #[cfg(test)]
    pub(crate) fn set_network_file(&mut self, file: Option<ircu3_core::netconfig::NetConfig>) {
        self.cfg.network_file = file;
    }

    pub fn counters(&self) -> ServerCounters {
        self.counters
    }

    /// This server is a gateway member of the applied network config (`NetRole::Gateway`): it may host the P10
    /// border and takes no clients.
    pub fn is_gateway(&self) -> bool {
        let me = self.node.origin().server;
        self.node
            .state()
            .network
            .as_ref()
            .and_then(|n| n.member(me))
            .is_some_and(|m| m.role == ircu3_core::netconfig::NetRole::Gateway)
    }

    /// This server accepts client connections: it is neither a service member nor a gateway member.
    pub fn takes_clients(&self) -> bool {
        !self.is_service() && !self.is_gateway()
    }

    /// Every client connection, in `ConnId` order.
    pub fn clients(&self) -> Vec<ClientInfo> {
        self.conns
            .iter()
            .map(|(&id, c)| ClientInfo {
                conn: id,
                registered: c.conn.state == ConnState::Registered,
                nick: c.conn.reg.nick.clone(),
                session: c.conn.session,
                ip: c.conn.peer.ip.clone(),
                tls: c.conn.peer.tls,
                account: c.conn.account().map(str::to_string),
                channels: c
                    .conn
                    .shown
                    .as_ref()
                    .map(|v| v.channels.values().map(|ch| ch.name.clone()).collect())
                    .unwrap_or_default(),
                ghost: c.conn.ghost_since.is_some(),
                hydra_role: c.hydra.as_ref().map(|h| h.role.name().to_string()),
                hydra_generation: c
                    .hydra
                    .as_ref()
                    .and_then(|_| self.node.state().users.get(&c.conn.session?))
                    .map(|u| u64::from(u.generation.0)),
                read_paused: c.conn.throttled(),
            })
            .collect()
    }

    /// Set the secret seed of Hydra attach tokens (`crate::hydra`). The host fills it from the OS at startup; a
    /// hot-reload handover carries it inside the server.
    pub fn set_hydra_seed(&mut self, seed: HydraSeed) {
        self.hydra.seed = seed;
    }

    /// The Hydra token seed was set ([`Server::set_hydra_seed`]).
    pub fn hydra_seed_set(&self) -> bool {
        !self.hydra.seed.is_unset()
    }

    /// The Hydra token seed (for hosts and tests; it never leaves the process but in a handover blob).
    pub fn hydra_seed(&self) -> HydraSeed {
        self.hydra.seed
    }

    /// May `session` send a message to `target` (registration, existence, visibility, `+n`/`+m`/`+M`/`+r`/`+Z`/bans:
    /// IRCu's `client_can_send_to_channel`, [`rules::client_can_send`])? Size and rate are checked by
    /// `Server::submit_message`.
    pub fn can_send(&self, session: SessionId, target: &MsgTarget) -> Result<(), CannotSend> {
        let state = self.node.state();
        let Some(me) = state.users.get(&session) else {
            return Err(CannotSend::NotRegistered);
        };
        match target {
            MsgTarget::Channel(key) => {
                let chan = self
                    .channel_visible_to(session, key)
                    .ok_or(CannotSend::NoSuchChannel)?;
                let exceptions = rules::ban_exceptions(state);
                let settings = rules::settings(state);
                if rules::client_can_send(chan, session, me, &settings, exceptions) {
                    Ok(())
                } else {
                    Err(CannotSend::CannotSendToChan)
                }
            }
            // A directed target is a P10 service's user (`Server::find_message_target`).
            MsgTarget::User(sid) | MsgTarget::Directed { user: sid, .. } => {
                if self.is_visible(*sid) {
                    Ok(())
                } else {
                    Err(CannotSend::NoSuchNick)
                }
            }
            // WALLOPS/WALLUSERS, checked by their commands (operators only).
            MsgTarget::Broadcast => Ok(()),
        }
    }

    // ---- helpers for the command modules ----

    /// The merged state.
    pub fn state(&self) -> &State {
        self.node.state()
    }

    /// The applied network config enables channel ban exceptions (`+e`, [`rules::ban_exceptions`]): off by default.
    pub fn ban_exceptions(&self) -> bool {
        rules::ban_exceptions(self.node.state())
    }

    /// Client-facing name of the server `id`, the same on every node: the member name when it is a full DNS name
    /// (contains a `.`), else `<member name>.<network name>` ([`ircu3_core::netconfig::client_server_name`]);
    /// `<id>.<network name>` if `id` is not a member. Ours is [`ServerConfig::server_name`], which [`Server::new`]
    /// and [`Server::restore`] set by the same rule from the node's member name (fixed while the process runs, as
    /// the node's identity is).
    pub fn server_name_of(&self, id: ServerId) -> String {
        if id == self.node.origin().server {
            return self.cfg.server_name.clone();
        }
        self.node.network().client_name_of(id)
    }

    /// Servers whose users clients see (`Node::shown`): the branch side and the servers of a soft split, whose
    /// users stay shown until the `Netsplit` or the heal (split-semantics.md, "Soft split").
    pub fn shown(&self) -> &BTreeSet<ServerId> {
        self.node.shown()
    }

    /// The shown servers clients see linked (`Node::linked_servers`): server lists and the `Net junction`/`Net
    /// break` notices follow it.
    pub fn linked_servers(&self) -> &BTreeSet<ServerId> {
        self.node.linked_servers()
    }

    /// The node's visible set (`Node::visible`): reachable and caught up as of its last tick. The mesh's own view;
    /// clients follow [`Server::shown`].
    pub fn visible(&self) -> &BTreeSet<ServerId> {
        self.node.visible()
    }

    /// `session` is in the state and [`crate::view::reachable`]: its server (or an eligible Hydra standby's)
    /// is shown and its nick passes [`crate::conn::is_valid_nick`] (split-hidden users and users with a
    /// peer-supplied nick this server would refuse, such as `@eve`, are `401` to queries). A soft user (its server
    /// cut off by a soft split) is visible: a message to it is accepted and held on its side until the heal.
    pub fn is_visible(&self, session: SessionId) -> bool {
        self.node
            .state()
            .users
            .get(&session)
            .is_some_and(|u| crate::view::reachable(u, self.node.shown()))
    }

    /// `name` is a channel name: `#…` or `&…` (IRCu's `IsChannelName`). No `&` channel ever exists, so an `&` name
    /// answers as an unknown channel, as in ircu2 with `FEAT_LOCAL_CHANNELS` off.
    pub fn is_channel_name(&self, name: &str) -> bool {
        name.starts_with('#') || name.starts_with('&')
    }

    /// The visible user holding `nick` (casefolded).
    pub fn find_user(&self, nick: &str) -> Option<SessionId> {
        let sid = *self.node.state().nicks.get(&casefold_rfc1459(nick))?;
        self.is_visible(sid).then_some(sid)
    }

    /// IRCu's `find_chasing` (`channel.c`): the visible user holding `nick`, or else the one that gave it up by a
    /// nick change less than [`KILLCHASETIMELIMIT`] seconds ago (the WHOWAS history, IRCu's `get_history`). MODE
    /// `+o`/`+v` and KICK follow it.
    pub fn find_chasing(&self, nick: &str) -> Option<SessionId> {
        self.find_user(nick).or_else(|| {
            let sid = self
                .whowas
                .chase(nick, self.now_unix(), KILLCHASETIMELIMIT)?;
            (self.node.state().users.contains_key(&sid) && self.is_visible(sid)).then_some(sid)
        })
    }

    /// The channel with the casefolded name `folded` as `session` may see it: it does not exist (`403`) for a
    /// non-member when every member is on a split-hidden server. A `+s` channel exists as in IRCu (`442`/`482`/`404`
    /// to non-members); the commands that RFC 2811 §4.2.6 lets hide it (TOPIC, NAMES, LIST) check `+s` themselves.
    pub fn channel_visible_to(&self, session: SessionId, folded: &str) -> Option<&Channel> {
        let chan = self.node.state().channels.get(folded)?;
        if chan.members.contains_key(&session) {
            return Some(chan);
        }
        self.has_visible_member(chan).then_some(chan)
    }

    /// At least one member of `chan` is on a visible server.
    fn has_visible_member(&self, chan: &Channel) -> bool {
        chan.members.keys().any(|s| self.is_visible(*s))
    }

    /// Sessions of this server's registered clients connected over TLS. Remote users' transports are not in the
    /// state, so only local clients can be known to use TLS.
    pub fn tls_sessions(&self) -> BTreeSet<SessionId> {
        self.conns
            .values()
            .filter(|c| c.conn.peer.tls)
            .filter_map(|c| c.conn.session)
            .collect()
    }

    /// This server's registered clients by session, with what only this server knows of them (address, TLS, idle
    /// time, signon).
    pub(crate) fn local_users(&self) -> BTreeMap<SessionId, LocalUser> {
        let (now, unix) = (self.now_secs(), self.now_unix());
        let users = &self.node.state().users;
        self.conns
            .values()
            .filter(|c| c.conn.state == ConnState::Registered && !c.is_standby())
            .filter_map(|c| {
                let session = c.conn.session?;
                // Derived from the replicated connect time, not from this server's wall and monotonic clocks at the
                // time of the query: their sub-second phases differ, so the difference would drift by a second.
                let signon = users
                    .get(&session)
                    .map(|u| u.connected_ms / 1000)
                    .filter(|s| *s != 0)
                    .and_then(|s| i64::try_from(s).ok())
                    .unwrap_or_else(|| unix.saturating_sub(now.saturating_sub(c.first_secs)));
                let local = LocalUser {
                    ip: c.conn.peer.ip.clone(),
                    tls: c.conn.peer.tls,
                    idle: now.saturating_sub(c.last_secs),
                    signon,
                    modes: c.modes.clone(),
                    webirc: c.lookup.webirc().cloned(),
                };
                Some((session, local))
            })
            .collect()
    }

    /// The wall-clock time of the current `handle` call, in Unix seconds.
    pub(crate) fn now_unix(&self) -> i64 {
        i64::try_from(self.now.wall_ms / 1000).unwrap_or(i64::MAX)
    }

    /// When the server started, in Unix seconds (IRCu `cli_firsttime(&me)`), from the monotonic time since.
    pub(crate) fn started_unix(&self) -> i64 {
        self.now_unix()
            .saturating_sub(self.now_secs().saturating_sub(self.started_secs))
    }

    /// The WHOWAS history.
    pub(crate) fn whowas(&self) -> &Whowas {
        &self.whowas
    }

    /// `conn` was active now (IRCu sets `cli_user()->last` on PRIVMSG with `FEAT_IDLE_FROM_MSG`, the default).
    pub(crate) fn touch(&mut self, conn: ConnId) {
        let now = self.now_secs();
        if let Some(c) = self.conns.get_mut(&conn) {
            c.last_secs = now;
        }
    }

    /// The LIST in progress of `conn`, if `conn` exists.
    pub(crate) fn listing_mut(&mut self, conn: ConnId) -> Option<&mut Option<Listing>> {
        self.conns.get_mut(&conn).map(|c| &mut c.listing)
    }

    /// Connections with a LIST in progress.
    pub(crate) fn listing_conns(&self) -> Vec<ConnId> {
        self.conns
            .iter()
            .filter(|(_, c)| c.listing.is_some())
            .map(|(&id, _)| id)
            .collect()
    }

    /// Compare the users clients can see now with the last observation: nick changes and users gone go to the
    /// WHOWAS history ([`Whowas::observe`]).
    fn observe_whowas(&mut self) {
        let now = self.now_unix();
        let mut whowas = std::mem::take(&mut self.whowas);
        let state = self.node.state();
        let settings = rules::settings(state);
        let users = state
            .users
            .iter()
            .filter(|(id, _)| self.is_visible(**id))
            .map(|(&id, u)| {
                // IRCu `add_history`: the host others see, and the real one of a hidden user (`HasHiddenHost`).
                let host = rules::displayed_host(u, &settings);
                let real_host = (*host != u.host).then_some(u.host.as_str());
                let now = UserNow {
                    nick: &u.nick,
                    ident: &u.ident,
                    host,
                    real_host,
                    server: u.owner.server,
                    realname: &u.realname,
                    away: u.away.as_deref(),
                };
                (id, now)
            });
        whowas.observe(now, users, |id| self.server_name_of(id));
        self.whowas = whowas;
    }

    /// `nick` is held by any user in the state, split-hidden ones included (`433`).
    pub fn nick_in_use(&self, nick: &str) -> bool {
        self.node
            .state()
            .nicks
            .contains_key(&casefold_rfc1459(nick))
    }

    pub fn client(&self, conn: ConnId) -> Option<&ClientConn> {
        self.conns.get(&conn).map(|c| &c.conn)
    }

    #[cfg_attr(not(test), allow(dead_code))]
    pub(crate) fn client_mut(&mut self, conn: ConnId) -> Option<&mut ClientConn> {
        self.conns.get_mut(&conn).map(|c| &mut c.conn)
    }

    /// What an accepted `WEBIRC` left on `conn` (gateway address, block description), for WHOIS `350`.
    pub fn webirc_of(&self, conn: ConnId) -> Option<&WebircInfo> {
        self.conns.get(&conn).and_then(|c| c.lookup.webirc())
    }

    /// The registered session of `conn`.
    pub fn session_of(&self, conn: ConnId) -> Option<SessionId> {
        self.conns.get(&conn).and_then(|c| c.conn.session)
    }

    /// The nick numerics to `conn` address (`*` if none).
    pub(crate) fn nick_of(&self, conn: ConnId) -> &str {
        self.conns.get(&conn).map_or("*", |c| c.conn.target())
    }

    /// [`Server::lusers`] for the welcome burst of `conn`, which is still registering: IRCu's `register_user` counts
    /// the new client (and the peaks) before its `m_lusers`, so it is no unknown connection but a local client.
    pub(crate) fn lusers_registering(&self, conn: ConnId) -> Lusers {
        let mut l = self.lusers();
        if self
            .conns
            .get(&conn)
            .is_some_and(|c| c.conn.state == ConnState::Registering)
        {
            l.unknown = l.unknown.saturating_sub(1);
            l.local_clients += 1;
            l.max_clients = l.max_clients.max(l.local_clients);
        }
        l
    }

    /// Network counts for `251`–`255` and the peaks of the `Highest connection count` notice.
    pub fn lusers(&self) -> Lusers {
        let visible = self.node.linked_servers();
        let state = self.node.state();
        // Neither split-hidden users nor those with an invalid nick. IRCu counts users without `+i` and those with
        // it (network-wide) apart.
        let local_clients = self
            .conns
            .values()
            .filter(|c| c.conn.state == ConnState::Registered && !c.is_standby())
            .count() as u64;
        let (mut users, mut invisible) = (0u64, 0u64);
        for (_, u) in state.users.iter().filter(|(s, _)| self.is_visible(**s)) {
            if u.invisible {
                invisible += 1;
            } else {
                users += 1;
            }
        }
        Lusers {
            users,
            invisible,
            // Every server LINKS lists: the mesh's and the P10 tree behind its gateway (IRCu counts every server it
            // knows, `UserStats.servers`).
            servers: (visible.len() + crate::commands::servers::p10_tree(self).len()) as u64,
            // Operator status is replicated; every operator is `+o` (there are no local operators), a service's
            // pseudo-user shown `+o` included.
            opers: state
                .users
                .iter()
                .filter(|(s, u)| u.shows_oper() && self.is_visible(**s))
                .count() as u64,
            unknown: self
                .conns
                .values()
                .filter(|c| c.conn.state == ConnState::Registering)
                .count() as u64,
            // Every channel, secret ones too (IRCu `UserStats.channels`, `m_lusers.c` 124-125: counted by
            // `get_channel`, `channel.c` 1374), but not those held only by split-hidden users (IRCu's split removes
            // those users, and their channels with them).
            channels: state
                .channels
                .values()
                .filter(|c| self.has_visible_member(c))
                .count() as u64,
            local_clients,
            local_servers: self.node.established_links(),
            // The peaks are counted when a client registers; what is here now counts too.
            max_connections: self
                .counters
                .max_connections
                .max(self.conns.len() as u64 + self.node.established_links()),
            max_clients: self.counters.max_clients.max(local_clients),
        }
    }

    /// `text` for the host's log ([`ServerOutput::Log`]).
    pub(crate) fn log_info(&mut self, text: String) {
        self.out.push(ServerOutput::Log { text });
    }

    /// Send `lines` to `conn` (checked format; refused lines are dropped and counted).
    pub(crate) fn reply(&mut self, conn: ConnId, lines: Vec<IrcLine>) {
        self.send_lines(conn, &lines);
    }

    /// Submit `op` for the client `conn` as a server request. A refusal answers `437 <target> :<reason>`.
    pub(crate) fn inject(&mut self, conn: ConnId, target: &str, op: InjectOp) -> RequestId {
        self.client_ops += 1;
        let request = self.alloc_request();
        self.pending.insert(
            request,
            Pending::Command {
                conn,
                target: target.to_string(),
            },
        );
        self.node_input(Input::Inject { request, op });
        request
    }

    /// Send a message from the registered client `conn`: permission ([`Server::can_send`]), the target-change limit
    /// (users, and `+n` channels, as IRCu), size and rate are checked first; on success the node stamps, delivers and
    /// floods it.
    pub(crate) fn submit_message(
        &mut self,
        conn: ConnId,
        target: MsgTarget,
        kind: MsgKind,
        text: String,
        tags: BTreeMap<String, String>,
    ) -> Result<(), CannotSend> {
        self.submit_message_as(conn, target, kind, text, tags, false)
    }

    /// [`Server::submit_message`]; a `whisper` (CPRIVMSG/CNOTICE, ircu2 `s_user.c` `whisper`) skips the target-change
    /// limit and the `+c` check (the commands checked a shared channel).
    pub(crate) fn submit_message_as(
        &mut self,
        conn: ConnId,
        target: MsgTarget,
        kind: MsgKind,
        text: String,
        tags: BTreeMap<String, String>,
        whisper: bool,
    ) -> Result<(), CannotSend> {
        let session = self
            .conns
            .get(&conn)
            .filter(|c| c.conn.state == ConnState::Registered)
            .and_then(|c| c.conn.session)
            .ok_or(CannotSend::NotRegistered)?;
        self.can_send(session, &target)?;
        // The `439` names the user's nick or the channel's display name, as IRCu.
        let state = self.node.state();
        let limited = match &target {
            MsgTarget::User(sid) => state
                .users
                .get(sid)
                .map(|u| (TargetKey::user(*sid), u.nick.clone())),
            MsgTarget::Channel(folded) => state
                .channels
                .get(folded)
                .filter(|c| c.modes.no_external)
                .map(|c| (TargetKey::channel(folded), c.name.clone())),
            // ircu2's `relay_directed_message` hands a directed message to the service server unchecked: no target
            // limit, and none of the user filters below.
            MsgTarget::Broadcast | MsgTarget::Directed { .. } => None,
        };
        if let Some((key, name)) = limited
            && !whisper
            && self.target_limited(conn, key, &name, false)
        {
            return Err(CannotSend::TargetLimited);
        }
        if let MsgTarget::User(dest) = &target {
            self.user_filters(session, *dest, kind, whisper)?;
        }
        if let MsgTarget::Channel(folded) = &target {
            self.clear_delayed_target(conn, folded);
            // `+c`/`+C` (ircu2 `ircd_relay.c` 115-131): checked at the sender's server, after the target.
            // WALLCHOPS and WALLVOICES have no such check (`m_wallchops.c`, `m_wallvoices.c`).
            if matches!(kind, MsgKind::Privmsg | MsgKind::Notice)
                && self
                    .node
                    .state()
                    .channels
                    .get(folded)
                    .is_some_and(|c| !rules::channel_text_allowed(c, &text))
            {
                return Err(CannotSend::Filtered);
            }
        }
        if !msg_within_limits(&text, &tags) {
            return Err(CannotSend::TooLong);
        }
        let (burst, refill_ns, now) = (
            self.cfg.msg_burst,
            self.cfg.msg_refill_ms.saturating_mul(MS),
            self.now.mono_ns,
        );
        if self.cfg.msg_rate_limit
            && let Some(c) = self.conns.get_mut(&conn)
            && !c.rate.take(burst, refill_ns, now)
        {
            self.counters.rate_limited += 1;
            return Err(CannotSend::RateLimited);
        }
        // S-lines (ircu2 `sline_check_privmsg`/`sline_check_chanmsg`, after the relay's other checks): a
        // match is held for the spam filter's verdict. Not for CPRIVMSG/CNOTICE (ircu2's `whisper` has no check).
        if !whisper && self.sline_hold(conn, session, &target, kind, &text, &tags) {
            return Err(CannotSend::Held);
        }
        if let MsgTarget::Channel(folded) = &target {
            self.reveal_before_message(conn, session, folded);
        }
        self.node_input(Input::SendMessage {
            from: session,
            target,
            kind,
            text,
            tags,
        });
        Ok(())
    }

    /// The checks of a private message at the sender's server, in ircu2's order (`ircd_relay.c`
    /// `relay_private_message`, `s_user.c` `whisper`): the target's `+R` (not for TAGMSG, `relay_private_tagmsg`),
    /// its SILENCE list, its `+c` (not for a whisper). The target's server checks them again at delivery
    /// (`server_relay_private_message`, `server/delivery.rs`).
    fn user_filters(
        &self,
        from: SessionId,
        to: SessionId,
        kind: MsgKind,
        whisper: bool,
    ) -> Result<(), CannotSend> {
        let state = self.node.state();
        let (Some(me), Some(dest)) = (state.users.get(&from), state.users.get(&to)) else {
            return Ok(());
        };
        if kind != MsgKind::Tagmsg && rules::blocks_unauth(from, me, to, dest) {
            return Err(CannotSend::NeedAccount);
        }
        if rules::is_silenced(me, dest, &rules::settings(state))
            || (!whisper && rules::common_chans_drop(state, from, to))
        {
            return Err(CannotSend::Dropped);
        }
        Ok(())
    }

    /// A message from a delayed member of the channel `folded` reveals it first (ircu2 `ircd_relay.c`
    /// `RevealDelayedJoinIfNeeded`). The `ChannelReveal` is injected before the message is submitted, so the message
    /// depends on it (`Message::after_seq`): no receiver is shown the message before the member's JOIN.
    fn reveal_before_message(&mut self, conn: ConnId, session: SessionId, folded: &str) {
        let state = self.node.state();
        let Some(chan) = state.channels.get(folded) else {
            return;
        };
        if !chan.members.get(&session).is_some_and(|m| m.delayed) {
            return;
        }
        let channel = chan.name.clone();
        let op = InjectOp::Reveal {
            session,
            channel: channel.clone(),
        };
        self.inject(conn, &channel, op);
    }

    /// IRCu's `member_can_send_to_channel` for the member `session` of `chan` ([`rules::member_can_send`]).
    pub(crate) fn member_can_speak(&self, session: SessionId, chan: &Channel) -> bool {
        let state = self.node.state();
        let (Some(m), Some(user)) = (chan.members.get(&session), state.users.get(&session)) else {
            return false;
        };
        let settings = rules::settings(state);
        rules::member_can_send(chan, *m, user, &settings, rules::ban_exceptions(state))
    }

    /// `QUIT [:reason]` of a registered client: quit with `Quit: <reason>` and close. As IRCu's `m_quit`, a client
    /// that may not speak in one of its channels ([`Server::member_can_speak`]) quits with `Signed off` instead, and
    /// the message is dropped while channels joined without a free target are not paid for.
    pub(crate) fn quit_command(&mut self, conn: ConnId, line: &IrcLine) {
        let muted = self.session_of(conn).is_some_and(|session| {
            let state = self.node.state();
            state.users.get(&session).is_some_and(|user| {
                user.channels
                    .iter()
                    .filter_map(|key| state.channels.get(key))
                    .any(|chan| !self.member_can_speak(session, chan))
            })
        });
        // S-lines of type `Q` (`m_quit.c` 113-121): a matching reason (even an empty one) quits `Signed off`
        // when the user is on a channel it is not delayed on.
        let slined = line
            .params
            .first()
            .is_some_and(|r| self.sline_strips(conn, ircu3_core::sline::SlineTypes::QUIT, r))
            && self.session_of(conn).is_some_and(|session| {
                let state = self.node.state();
                state.users.get(&session).is_some_and(|user| {
                    user.channels.iter().any(|key| {
                        state
                            .channels
                            .get(key)
                            .and_then(|c| c.members.get(&session))
                            .is_some_and(|m| !m.delayed)
                    })
                })
            });
        let message = line
            .params
            .first()
            .filter(|r| !r.is_empty() && !self.quit_target_limited(conn));
        let reason = match message {
            _ if muted || slined => "Signed off".to_string(),
            Some(r) => format!("Quit: {r}"),
            None => "Quit".to_string(),
        };
        if let Some(c) = self.conns.get_mut(&conn) {
            c.quit_requested = true;
        }
        self.quit_conn(conn, &reason);
    }

    // ---- internals ----

    fn take_out(&mut self) -> Vec<ServerOutput> {
        let out = coalesce(std::mem::take(&mut self.out));
        self.count_outputs(&out);
        out
    }

    fn schedule_sweep(&mut self) {
        let at = self
            .now
            .mono_ns
            .saturating_add(self.cfg.sweep_interval_ms.saturating_mul(MS));
        self.border.sweep_at = at;
        self.border.wake_at = None;
        self.out.push(ServerOutput::SetSweep { at_mono_ns: at });
    }

    fn alloc_request(&mut self) -> RequestId {
        self.next_request += 1;
        let request = RequestId(SERVER_REQUEST_BIT | self.next_request);
        self.label_request(request);
        request
    }

    fn node_input(&mut self, input: Input) {
        let out = self.node.handle(self.now, input);
        self.node_outputs(out);
    }

    /// The node's Hydra lease over the hubs of its current side holds now (`Node::hydra_lease_valid`).
    #[cfg(test)]
    fn lease_valid(&self) -> bool {
        if let Some(valid) = self.lease_override {
            return valid;
        }
        self.node.hydra_lease_valid(self.now)
    }

    /// The Hydra lease of `session` holds now: a hub of the session's hub domain confirms this server, or it is one
    /// (`Node::hydra_session_lease_valid`, hydra.md "Owner-uplink domain").
    fn session_lease_valid(&self, session: SessionId) -> bool {
        #[cfg(test)]
        if let Some(valid) = self.lease_override {
            return valid;
        }
        self.node.hydra_session_lease_valid(session, self.now)
    }

    /// The node is Ready (as the server acts on it).
    fn ready(&self) -> bool {
        #[cfg(test)]
        if let Some(ready) = self.ready_override {
            return ready;
        }
        self.node.ready()
    }

    /// After a node call: retry what waited for Ready if the node just became Ready.
    fn check_ready(&mut self) {
        let ready = self.ready();
        let became_ready = ready && !self.was_ready;
        self.was_ready = ready;
        if became_ready {
            self.retry_pending();
        }
    }
}

/// This node's client-facing name ([`Server::server_name_of`]): from its member name, the node's identity.
fn own_server_name(node_cfg: &NodeConfig) -> String {
    ircu3_core::netconfig::client_server_name(&node_cfg.server_name, &node_cfg.network.name)
}

/// [`conn_ctx`] with the class of `client` (the default class without one).
fn conn_ctx_of<'a>(
    cfg: &'a ServerConfig,
    state: &'a State,
    relay: &'a sasl_relay::RelayClient,
    client: Option<&Client>,
) -> ConnCtx<'a> {
    ConnCtx {
        class: cfg.class_limits(client.and_then(|c| c.class.as_deref())),
        ..conn_ctx(cfg, state, relay)
    }
}

/// The connection settings under `state`: its nick length (`rules::nicklen`), jupes and features. The class is the
/// default one ([`conn_ctx_of`] takes a connection's own).
fn conn_ctx<'a>(
    cfg: &'a ServerConfig,
    state: &'a State,
    relay: &'a sasl_relay::RelayClient,
) -> ConnCtx<'a> {
    ConnCtx {
        server_name: &cfg.server_name,
        sasl_plain: cfg.sasl_plain,
        sasl_external: cfg.sasl_external,
        sasl_relay: relay.ctx(cfg),
        flood: cfg.flood,
        class: cfg.class_limits(None),
        nicklen: rules::nicklen(state),
        resume: cfg.resume.enabled,
        resume_plaintext: !cfg.resume.tls_only,
        caps: cfg.caps,
        nick_jupes: rules::nick_jupes(state),
        features: rules::features(state),
        sts: cfg.sts,
    }
}

/// NUL/CR/LF replaced, cut to [`QUITLEN`] bytes.
fn clean_reason(reason: &str) -> String {
    truncate_to_fit(&sanitize_text(reason), QUITLEN).to_string()
}

/// `:server NOTICE nick :text`, for the command modules.
pub(crate) fn server_notice(server: &str, nick: &str, text: &str) -> IrcLine {
    notice(server, nick, text)
}

/// `:server NOTICE nick :text`.
fn notice(server: &str, nick: &str, text: &str) -> IrcLine {
    let mut line = IrcLine {
        prefix: Some(server.to_string()),
        command: "NOTICE".to_string(),
        params: vec![nick.to_string()],
        ..IrcLine::default()
    };
    numeric::push_text(&mut line, text);
    line
}

#[cfg(test)]
pub(crate) mod test_mesh;
#[cfg(test)]
mod tests;
