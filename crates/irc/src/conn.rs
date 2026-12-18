//! One client connection: line decoding, registration (`CAP`, `AUTHENTICATE`, `NICK`, `USER`, `PASS`), the welcome
//! burst and the connection timers, sans-IO.
//!
//! The future `Server` drives a [`ClientConn`] with [`ClientConn::on_bytes`], [`ClientConn::on_auth_result`] and
//! [`ClientConn::on_sweep`], and acts on the [`ConnEvent`]s they return, in order. Registration works like this:
//!
//! 1. The client sends `NICK` and `USER`, and ends any capability negotiation with `CAP END`. A `CAP LS`/`CAP REQ`
//!    suspends registration until `CAP END` ([`CapNegotiator::negotiating`]).
//! 2. The connection emits [`ConnEvent::ReadyToRegister`] with a fresh `generation` and the nick, ident, realname and
//!    SASL account. A SASL exchange still in progress at that moment is aborted (`906`), as in the IRCu fork. While
//!    unregistered, a later `NICK`, `USER` or SASL login emits a new `ReadyToRegister` (a higher generation) that
//!    supersedes the previous one. `AUTHENTICATE` stays allowed while a `ReadyToRegister` is outstanding: a login
//!    that succeeds then supersedes it the same way.
//! 3. The `Server` checks the nick against the merged state. If it is taken it calls [`ClientConn::reject_nick`]
//!    (`433`; the client stays unregistered and must send another `NICK`). Otherwise it registers the session from
//!    the event and calls [`ClientConn::complete_registration`] with the nick actually assigned, which returns the
//!    welcome burst. Both take the event's generation and do nothing for a superseded one, so the `Server` can never
//!    complete registration with details the connection no longer holds. `complete_registration` uses the event's
//!    ident, realname and account (the `900` line matches the registered session) and aborts (`906`) any SASL
//!    exchange started after the event was emitted.
//!
//! While the server holds registration ([`ClientConn::set_hold`]: DNS/ident lookups or a `WEBIRC` check in progress,
//! see `crate::lookup`) no `ReadyToRegister` is emitted; releasing the hold emits the one that waited. The ident of a
//! `ReadyToRegister` follows [`IdentSource`]: `~` + the `USER` name, an identd's answer, or the `USER` name trusted
//! after `WEBIRC`.
//!
//! **Pipelined lines** (`NICK`/`USER`/`JOIN` in one read, `CAP END` then `JOIN`): IRCu registers synchronously, so a
//! line after the one that completed registration sees a registered client. Here registration is asynchronous, so
//! while it is in progress ([`ClientConn::awaiting_registration`]: a `ReadyToRegister` or `ReadyToAttach` outstanding,
//! or one that only waits for the server's hold) the first line that needs registration stops line processing: it
//! and every line after it stay in the receive queue, in order, until registration completes or fails, and the
//! `Server` then calls [`ClientConn::resume`]. Lines that IRCu takes before registration (`CAP`, `AUTHENTICATE`,
//! `PING`, `PONG`, `PASS`, `NICK`, `USER`, `WEBIRC`, `QUIT`, `HYDRA ATTACH`) still run at once unless such a line is
//! waiting before them. Waiting lines stay subject to IRCu's flood control: they count toward the `CLIENT_FLOOD`
//! limit (`Excess Flood`) and are charged input lag when they run, and the registration timeout still applies. When
//! registration fails (`433`, a refusal), the waiting lines run unregistered, which answers the ones that need
//! registration with `451` as IRCu does for a client whose `NICK` was refused.
//!
//! Choices (documented here because IRCu differs or is silent):
//! - **Nick syntax** is IRCu's `do_nick_name`: the first character must be a letter or one of ``[]\`^{}|_``, later
//!   ones may also be digits or `-`. Like IRCu, the nick is cut at the first other character and at the network's
//!   nick length ([`ConnCtx::nicklen`], `rules::nicklen`) (`NICK ab$c` registers `ab`); if nothing is left the reply
//!   is `432`. A nick jupe of the network ([`ConnCtx::nick_jupes`]) is `433` and the `NICK` is ignored (IRCu
//!   `m_nick.c` 184-191).
//! - **Over-long lines** ([`LineError::TooLong`] and the tag-length errors) answer `417 ERR_INPUTTOOLONG` and are
//!   dropped, registered or not (see `line.rs`: rejecting beats IRCu's truncation). Other malformed lines are dropped
//!   silently.
//! - **Decoder overflow** ([`LineError::Overflow`]: over [`crate::line::MAX_LINE_BYTES`] without a newline) closes the
//!   connection with [`REASON_OVERFLOW`]: no client sends such a line by accident.
//! - **Flood protection** is IRCu's ([`crate::flood`]): received bytes queue in a receive queue; over the class's
//!   `maxflood` or the `CLIENT_TAG_FLOOD` limit right after a read the connection closes with `Excess Flood`
//!   (`overflow = "kill"`) or, by default, emits [`ConnEvent::ReadGate`] and is read again once the queue drained to
//!   half (the throttle: `Excess Flood` past [`crate::flood::hard_cap`] or after `throttle_max_secs`; no ping timeout
//!   meanwhile); queued lines are processed while the input lag allows, the rest by [`ClientConn::on_sweep`]. The
//!   keepalive follows the class's ping frequency. Unlike IRCu, an unknown command adds lag too (the dispatch table is
//!   the server's, so the connection cannot tell).
//! - **SASL `900`** before registration is deferred, as in the IRCu fork (`check_auth_finished`): `903` is sent at
//!   once, `900` opens the welcome burst, when the full `nick!ident@host` is known.
//! - **`AUTHENTICATE` after registration** answers `907` if logged in, else `462`: the account is part of the
//!   registration event, so a later login could not be reflected. Now a
//!   registered client without an account may log in: success emits [`ConnEvent::LoggedIn`] (the server applies
//!   `UserAccount` and answers `900`/`903`), as the IRCu fork's after-registration SASL.
//! - **SASL limits**: [`MAX_SASL_FAILURES`] failures close the connection, where a failure is a `904` or an abort
//!   (`*`, `CAP REQ :-sasl`, the timeout) of a request the auth backend is checking; an exchange (including the wait
//!   for the auth backend) older than [`SASL_TIMEOUT_NS`] is aborted with `906` by [`ClientConn::on_sweep`]. Such an
//!   abort emits [`ConnEvent::AuthCancel`], and no new exchange starts (`904`) until the aborted request is answered,
//!   so a connection has at most one request at the backend. These caps are interim (not from IRCu; see
//!   `docs/design/`).
//! - **Accounts** from the auth backend must pass [`valid_account`] (at most ircu2's `ACCOUNTLEN`, 12); anything else
//!   is treated as a failure (`904`). An account is fixed once set: a login that ends after the services
//!   gave the user one is answered `907`.
//! - **Realnames** have ASCII control characters (`\x00`–`\x1F`, which includes the mIRC formatting codes) removed,
//!   so `WHO`/`WHOIS` replies never carry them.
//! - **Serialization** is complete (hot-reload handover, `docs/design/hot-reload.md`): the receive queue, the line
//!   decoder's partial line and the SASL exchange (a partial `AUTHENTICATE` response, an outstanding or aborted
//!   attempt) all survive, so a restored connection continues exactly where it stopped. The host must still answer
//!   an outstanding SASL attempt (it reissues the request). After a crash-style restore, where the answer to an
//!   outstanding `ReadyToRegister` may have been lost, the `Server` can call [`ClientConn::pending_ready`] and act
//!   on it again.
//! - **Hydra attach** (hydra.md, `undernet.org/hydra`): the cap is offered only over TLS ([`PeerInfo::tls`], which a
//!   `WEBIRC` gateway clears unless it marks the client secure), since attach tokens and the mirrored stream must not
//!   travel in the clear. Before registration, `HYDRA ATTACH <sid> <token>` asks to attach this connection as a
//!   standby of an existing session instead of registering a new one. It needs the cap (else `FAIL HYDRA NEED_CAPS`
//!   and the connection closes); one attempt per connection (a second `ATTACH` closes with `FAIL HYDRA
//!   ALREADY_ATTACHING`); a connection that is already registering another way (a `RESUME` outstanding, or a
//!   `ReadyToRegister` emitted) gets `462` and goes on that way. Once negotiation ended and registration is not held,
//!   the connection emits [`ConnEvent::ReadyToAttach`] (once) instead of [`ConnEvent::ReadyToRegister`]: `NICK` and
//!   `USER` are ignored. The `Server` checks the attach and answers with [`ClientConn::complete_attach`] or closes
//!   the connection. Other `HYDRA` subcommands need registration (`451`). While the connection is part of a session
//!   ([`HydraLink`], set by the `Server`) it cannot drop `undernet.org/hydra`, `message-tags` or `echo-message` (`CAP NAK`), and as a
//!   standby it may not send `AUTHENTICATE` (`FAIL AUTHENTICATE NOT_PRIMARY`); a primary's is `907`, as for any client
//!   with an account, so the session's account never changes.
//! - **Resume** (resume.md, `undernet.org/resume`): the cap is offered only when [`ConnCtx::resume`] (and, on a
//!   plaintext connection, [`ConnCtx::resume_plaintext`]) says so; enabling or disabling it emits
//!   [`ConnEvent::ResumeCap`] (the server issues the token). `RESUME <token>` before registration (with the cap, else
//!   `FAIL RESUME CANNOT_RESUME`; after registration `FAIL RESUME REGISTRATION_IS_COMPLETED`) emits
//!   [`ConnEvent::Resume`] at once, even while capability negotiation is still open, and holds registration and
//!   the lines that need it until the `Server` answers with [`ClientConn::complete_resume`] (registration completes
//!   with the session's details) or [`ClientConn::fail_resume`] (registration continues as usual).
//! - **Close reasons** ([`ConnEvent::Close`]) may include client text (`QUIT :reason`): the `Server` must sanitize them
//!   before writing them into an `ERROR` or a `QUIT` relayed to others.

use ircu3_core::encoding::{encode, hash_bytes};
use ircu3_core::ids::{OriginId, SessionId};
use ircu3_core::rules::{MAX_NICKLEN, casefold_rfc1459};
use serde::{Deserialize, Serialize};

use crate::caps::{Cap, CapConfig, CapContext, CapNegotiator, CapSet};
use crate::config::{CapToggles, ClassLimits, FloodConfig, FloodOverflow};
use crate::flood::{
    MAX_LAG, REASON_EXCESS_FLOOD, hard_cap, oper_uncharged, penalty, recvq_flood, secs,
    state_penalty,
};
use crate::isupport::isupport_lines;
use crate::line::{IrcLine, LineDecoder, LineError, MAX_LINE_BYTES, Trailing, truncate_to_fit};
use crate::numeric;
use crate::render::user_prefix;
use crate::sasl::{
    AuthRequest, AuthResult, SaslConfig, SaslContext, SaslReply, SaslState, SaslStep,
};

const SECOND_NS: u64 = 1_000_000_000;
/// An emptied receive queue that grew past this gives its memory back.
const RECVQ_SHRINK_ABOVE_BYTES: usize = 4096;

/// An unregistered connection is closed this long after it opened.
pub const REGISTRATION_TIMEOUT_NS: u64 = 60 * SECOND_NS;
/// A SASL exchange still unfinished this long after it started is aborted (`906`).
pub const SASL_TIMEOUT_NS: u64 = 30 * SECOND_NS;
/// The connection is closed after this many failed SASL attempts (`904`).
pub const MAX_SASL_FAILURES: u32 = 3;
/// A registered client of the default class silent this long is sent a `PING` (its `pingfreq`, 90 seconds).
pub const PING_IDLE_NS: u64 = 90 * SECOND_NS;
/// A registered client of the default class silent this long is closed with [`REASON_PING_TIMEOUT`] (twice it).
pub const PING_TIMEOUT_NS: u64 = 180 * SECOND_NS;
/// Longest ident, `~` included (IRCu `USERLEN`).
pub const USERLEN: usize = 10;
/// Longest realname in bytes (IRCu `REALLEN`).
pub const REALLEN: usize = 50;
/// Longest account name accepted from the auth backend (ircu2 `ACCOUNTLEN`, 12), and the check of one.
pub use ircu3_core::rules::{ACCOUNTLEN, valid_account};

/// IRCu `auth_ping_timeout` (`s_auth.c` 1007, 1022).
pub const REASON_REGISTRATION_TIMEOUT: &str = "Registration Timeout";
pub const REASON_PING_TIMEOUT: &str = "Ping timeout";
pub const REASON_OVERFLOW: &str = "Max line length exceeded";
pub const REASON_SASL_FAILURES: &str = "Too many authentication failures";

/// The transport's facts about a client connection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerInfo {
    /// Textual peer IP address.
    pub ip: String,
    pub tls: bool,
    /// SHA-256 fingerprint of the client certificate, if one was presented.
    pub cert_sha256: Option<String>,
    /// The peer's port (for the ident query); 0 if unknown.
    #[serde(default)]
    pub port: u16,
    /// The textual local address the client connected to (the ident query goes out from it); empty if unknown.
    #[serde(default)]
    pub local_ip: String,
    /// The local port the client connected to (for the ident query); 0 if unknown.
    #[serde(default)]
    pub local_port: u16,
    /// `ip` came from a proxy in front of the server (a PROXY protocol header, or `CF-Connecting-IP` on a Cloudflare
    /// WebSocket listener), not from the socket: no ident query (the TCP peer is the proxy; ircu2
    /// `feat/proxy-protocol`), and the user name keeps its `~` while ident lookups are on.
    #[serde(default)]
    pub proxied: bool,
}

/// The connection's part in a Hydra session, as the `Server` sets it ([`ClientConn::hydra_link`]).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum HydraLink {
    /// Not part of a Hydra session.
    #[default]
    None,
    /// The session's primary connection.
    Primary,
    /// A standby (or a connection whose attach is in flight).
    Standby,
}

/// Where the registered user name comes from (IRCu `IsGotId`, `cli_wline`).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum IdentSource {
    /// Unverified: `~` + the `USER` name ([`ident_from_user`]).
    #[default]
    Unverified,
    /// An identd's answer, already cleaned (`crate::lookup::clean_username`).
    Ident(String),
    /// Trusted: the cleaned `USER` name without `~`, after an accepted `WEBIRC` or with ident lookups off (ircu2
    /// `s_auth.c` 528-545 prepends `~` only with `DoIdentLookups`).
    Trusted,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub enum ConnState {
    #[default]
    Registering,
    Registered,
    /// A [`ConnEvent::Close`] or [`ConnEvent::Quit`] was emitted; further input is ignored.
    Closing,
}

/// What `USER` supplied, cleaned.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UserInfo {
    /// `~` + the cleaned user name, at most [`USERLEN`] bytes.
    pub ident: String,
    pub realname: String,
    /// The mode parameter asked for `+i` (IRCu `m_user`: a decimal number with bit 8 set).
    #[serde(default)]
    pub invisible: bool,
    /// The mode parameter as sent (registration sets every user mode it asks for: `crate::umode::registration_flags`).
    #[serde(default)]
    pub modes: String,
}

/// Registration progress.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct Registration {
    pub nick: Option<String>,
    pub user: Option<UserInfo>,
    pub sasl: SaslState,
    /// When the SASL exchange in progress started (monotonic ns).
    sasl_since: Option<u64>,
    sasl_failures: u32,
    /// The `USER` name, cleaned, without `~` (`crate::lookup::username_from_user`).
    #[serde(default)]
    user_name: String,
    /// Generation of the last [`ConnEvent::ReadyToRegister`] emitted (0: none yet).
    generation: u64,
    /// The outstanding [`ConnEvent::ReadyToRegister`], emitted for the current details and not yet answered.
    pending: Option<ReadySnapshot>,
    /// A generation the server refused ([`ClientConn::refuse_registration`]): it is not retried, and lines no longer
    /// wait for it.
    #[serde(default)]
    refused: Option<u64>,
    /// The nick a registration check forced ([`ClientConn::force_nick`]).
    #[serde(default)]
    forced_nick: Option<String>,
    /// A registration check forced the nick, or tried to ([`ClientConn::lock_nick`]): the client's `NICK` is ignored
    /// until it registers.
    #[serde(default)]
    nick_locked: bool,
}

/// The details of an emitted [`ConnEvent::ReadyToRegister`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ReadySnapshot {
    pub generation: u64,
    pub nick: String,
    pub ident: String,
    pub realname: String,
    pub account: Option<String>,
    #[serde(default)]
    pub invisible: bool,
}

impl ReadySnapshot {
    fn event(&self) -> ConnEvent {
        ConnEvent::ReadyToRegister {
            generation: self.generation,
            nick: self.nick.clone(),
            ident: self.ident.clone(),
            realname: self.realname.clone(),
            account: self.account.clone(),
            invisible: self.invisible,
        }
    }
}

/// Per-connection settings from the server.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ConnCtx<'a> {
    /// Client-facing server name: prefix of server lines and numerics.
    pub server_name: &'a str,
    /// Offer SASL `PLAIN`.
    pub sasl_plain: bool,
    /// Offer SASL `EXTERNAL`.
    pub sasl_external: bool,
    /// The relay backend (`[sasl] backend = "p10"`, [`crate::sasl_relay`]): every `AUTHENTICATE` goes to the P10
    /// services; replaces `sasl_plain` and `sasl_external`.
    pub sasl_relay: Option<crate::sasl_relay::RelayConfig<'a>>,
    /// Receive-queue limits and input lag.
    pub flood: FloodConfig,
    /// The connection's class: its receive-queue limit (`maxflood`) and ping frequency.
    pub class: ClassLimits,
    /// The network's nick length now (`rules::nicklen`): `NICK` is cut to it.
    pub nicklen: usize,
    /// Resume is enabled: offer `undernet.org/resume` to TLS connections.
    pub resume: bool,
    /// With [`ConnCtx::resume`]: offer it to plaintext connections too (`[resume] tls_only` off).
    pub resume_plaintext: bool,
    /// The node's `[caps]` toggles ([`crate::caps::CapConfig::toggles`]).
    pub caps: CapToggles,
    /// The network's nick jupes (`rules::nick_jupes`): `NICK` to one is `433` (IRCu `m_nick.c` 184-191).
    pub nick_jupes: &'a [String],
    /// The network's optional features (`rules::features`): the IRCv3 caps of.
    pub features: ircu3_core::netconfig::NetFeatures,
    /// The node's STS policy (`[sts]`), offered while `features.sts` is on.
    pub sts: Option<crate::caps::StsPolicy>,
}

/// Longest `label` tag value honoured (IRCv3 labeled-response: "MUST NOT exceed 64 bytes"; ircu2's
/// `LABEL_VALUE_MAX`). A longer or empty label is ignored: the command runs unlabeled.
pub const LABEL_VALUE_MAX: usize = 64;

/// The label of `line` if the client may have it answered labeled: it negotiated `batch` and `labeled-response`
/// (ircu2's `parse_client` checks both), and the tag has a value of 1 to [`LABEL_VALUE_MAX`] bytes.
pub fn request_label(caps: &CapNegotiator, line: &IrcLine) -> Option<String> {
    if !(caps.has(Cap::LabeledResponse) && caps.has(Cap::Batch)) {
        return None;
    }
    line.tags
        .get("label")?
        .as_ref()
        .filter(|v| !v.is_empty() && v.len() <= LABEL_VALUE_MAX)
        .cloned()
}

/// What the server must do, in order.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ConnEvent {
    /// Send these lines (each formats with the checked [`IrcLine::format`]).
    Send(Vec<IrcLine>),
    /// Close the connection with this reason. Nothing follows. The reason may contain client text (`QUIT`): sanitize
    /// it before writing it into an `ERROR` or a relayed `QUIT`.
    Close(String),
    /// The client quit itself (`QUIT`, or an unregistered `POST`): close the connection with this reason but send it
    /// nothing, no `ERROR` (IRCu `exit_client`, `s_misc.c` 421: no `ERROR` when `victim == cli_from(killer)`, "the
    /// source knows already"). Nothing follows. Sanitize the reason as for [`ConnEvent::Close`].
    Quit(String),
    /// Check these credentials and answer with [`ClientConn::on_auth_result`] and the same `attempt`.
    AuthRequest { attempt: u64, request: AuthRequest },
    /// The relay backend: pass this step of relayed exchange `attempt` to the P10 services, then answer with
    /// [`ClientConn::on_relay_reply`] (or [`ClientConn::on_relay_lost`]) and the same `attempt`.
    SaslRelay {
        attempt: u64,
        step: crate::sasl_relay::RelayStep,
    },
    /// The relay backend: relayed exchange `attempt` ended at this server (aborted, timed out, refused); the
    /// services' side of it can be forgotten.
    SaslRelayEnd { attempt: u64 },
    /// The client aborted `attempt` while it was being checked: stop checking it, then still answer it with
    /// [`ClientConn::on_auth_result`] (any verdict; it is ignored). Until then the connection may not start another
    /// verification.
    AuthCancel { attempt: u64 },
    /// Registration details are complete: check the nick, then [`ClientConn::complete_registration`] or
    /// [`ClientConn::reject_nick`], passing `generation`. Supersedes any earlier `ReadyToRegister` of this connection
    /// (generations increase).
    ReadyToRegister {
        generation: u64,
        nick: String,
        ident: String,
        realname: String,
        account: Option<String>,
        /// Register with user mode `+i` (`USER` mode bit 8).
        invisible: bool,
    },
    /// A command from a registered client for the server to dispatch (everything except `CAP`, `AUTHENTICATE`,
    /// `USER`, `PASS`, `PING` and `PONG`, which the connection answers itself).
    Command(IrcLine),
    /// `WEBIRC` from an unregistered client, with its parameters, for the server to check.
    Webirc(Vec<String>),
    /// [`ConnCtx::sasl_registered`]: the registered client logged in to `account` by SASL. The server
    /// applies the account (`UserAccount`), then sends `900` and `903` (the connection sent neither).
    LoggedIn { account: String },
    /// `HYDRA ATTACH <session> <token>` (as sent) once negotiation ended: check it, then
    /// [`ClientConn::complete_attach`] or close. Emitted once per connection (again by [`ClientConn::pending_ready`]
    /// after a restore). `account` is the SASL account at that moment.
    ReadyToAttach {
        session: String,
        token: String,
        account: Option<String>,
    },
    /// `undernet.org/resume` was enabled (`on`) or disabled by a `CAP REQ`: issue (or drop) the resume token.
    ResumeCap { on: bool },
    /// `RESUME <token>` before registration: check it, then [`ClientConn::complete_resume`] or
    /// [`ClientConn::fail_resume`]. Emitted again by [`ClientConn::pending_ready`] while unanswered. `account` is the
    /// SASL account at that moment.
    Resume {
        token: String,
        account: Option<String>,
    },
    /// IRCv3 labeled-response: the events up to the next [`ConnEvent::LabelEnd`] answer one client line that
    /// carried this label ([`request_label`]); the server captures what it sends the client meanwhile and answers
    /// with exactly one labeled response (`server/label.rs`).
    LabelStart(String),
    /// The end of the labeled line's events.
    LabelEnd,
    /// The throttle ([`crate::config::FloodOverflow::Throttle`]): stop reading the client's socket (`paused`), or
    /// read it again. Pausing is subject to the server's throttle caps (`max_throttled_per_ip`, `_percent`).
    ReadGate { paused: bool },
}

/// A `HYDRA ATTACH` waiting for the end of negotiation.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct AttachRequest {
    pub session: String,
    pub token: String,
    /// [`ConnEvent::ReadyToAttach`] was emitted.
    #[serde(default)]
    pub emitted: bool,
}

/// Network counts for `251`–`255`.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Lusers {
    /// Visible users network-wide.
    pub users: u64,
    pub invisible: u64,
    pub servers: u64,
    pub opers: u64,
    /// Unregistered local connections.
    pub unknown: u64,
    pub channels: u64,
    /// Local clients.
    pub local_clients: u64,
    /// Servers directly linked to this one.
    pub local_servers: u64,
    /// IRCu's `max_connection_count`: the most connections (clients and links) seen at once.
    pub max_connections: u64,
    /// IRCu's `max_client_count`: the most local clients seen at once.
    pub max_clients: u64,
}

/// Everything the welcome burst shows.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct WelcomeCtx<'a> {
    pub server_name: &'a str,
    pub network: &'a str,
    pub version: &'a str,
    /// Human-readable creation date for `003`.
    pub created: &'a str,
    /// `004` mode lists.
    pub user_modes: &'a str,
    pub chan_modes: &'a str,
    pub chan_modes_with_param: &'a str,
    /// The network's optional features (`rules::features`): with ban exceptions `005` advertises `EXCEPTS=e` and `e`
    /// in `CHANMODES`; the IRCv3 extras add their tokens (`isupport::token_groups`).
    pub features: ircu3_core::netconfig::NetFeatures,
    /// `005 NICKLEN` (`rules::nicklen`).
    pub nicklen: usize,
    pub lusers: Lusers,
    /// `None`: no MOTD (`422`).
    pub motd: Option<&'a [String]>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ClientConn {
    pub state: ConnState,
    caps: CapNegotiator,
    pub reg: Registration,
    pub session: Option<SessionId>,
    /// What the client has been shown (set by the server's view flush). Left out of the handover blob when it is the
    /// projection (`server/handover.rs`).
    #[serde(serialize_with = "crate::server::handover::ser_shown")]
    pub shown: Option<crate::view::ShownView>,
    pub peer: PeerInfo,
    host: String,
    opened_mono: u64,
    pub last_rx_mono: u64,
    /// A `PING` was sent and nothing has been received since.
    pub ping_sent: bool,
    /// Set by the server while the client's own session is missing from state.
    pub ghost_since: Option<u64>,
    /// IRCu's `since`: the client's lines are processed while this is less than [`MAX_LAG`] seconds ahead of now.
    since: i64,
    /// No input lag at all: an operator while `[flood] oper_lag_exempt` is on. Set by the server.
    #[serde(default)]
    pub(crate) lag_exempt: bool,
    /// An operator (IRCu `IsAnOper`): the commands [`oper_uncharged`] names add no lag (`parse.c` 985). Set by the
    /// server.
    #[serde(default)]
    pub(crate) is_oper: bool,
    /// Since when (monotonic ns) reading is paused because the receive queue went over the class's `maxflood`
    /// ([`FloodOverflow::Throttle`]); `None` while reading. Survives a handover, so the host pauses the adopted socket
    /// again.
    #[serde(default)]
    throttled_since: Option<u64>,
    /// Registration waits (DNS/ident lookups or a `WEBIRC` check in progress): no `ReadyToRegister` until released.
    #[serde(default)]
    hold: bool,
    /// Where the user name comes from.
    #[serde(default)]
    ident_source: IdentSource,
    /// A `WEBIRC` was taken (a second one is refused).
    #[serde(default)]
    webirc_seen: bool,
    /// A `HYDRA ATTACH` (Hydra standby) instead of a registration.
    #[serde(default)]
    attach: Option<AttachRequest>,
    /// The connection's part in a Hydra session. Set by the server. While it is in one, the session's caps
    /// (`crate::hydra::SESSION_CAPS`) cannot be removed; a standby may not send `AUTHENTICATE`.
    #[serde(default)]
    pub(crate) hydra_link: HydraLink,
    /// A `RESUME <token>` the server has not answered yet.
    #[serde(default)]
    resume: Option<String>,
    /// The last `PASS` before registration (checked against a `Client` block's password, `server/bans.rs`).
    #[serde(default)]
    pass: Option<crate::bans::Password>,
    /// Received bytes not yet processed (IRCu's receive queue).
    #[serde(with = "serde_bytes")]
    recvq: Vec<u8>,
    decoder: LineDecoder,
}

/// Collects events, merging adjacent sends.
#[derive(Default)]
struct Out(Vec<ConnEvent>);

impl Out {
    fn send(&mut self, lines: impl IntoIterator<Item = IrcLine>) {
        let lines: Vec<IrcLine> = lines.into_iter().collect();
        if lines.is_empty() {
            return;
        }
        match self.0.last_mut() {
            Some(ConnEvent::Send(prev)) => prev.extend(lines),
            _ => self.0.push(ConnEvent::Send(lines)),
        }
    }
}

impl ClientConn {
    /// A new connection opened at `now` (monotonic ns).
    pub fn new(peer: PeerInfo, now: u64) -> ClientConn {
        ClientConn {
            state: ConnState::Registering,
            caps: CapNegotiator::new(),
            reg: Registration::default(),
            session: None,
            shown: None,
            host: host_from_ip(&peer.ip),
            peer,
            opened_mono: now,
            last_rx_mono: now,
            ping_sent: false,
            ghost_since: None,
            since: secs(now),
            lag_exempt: false,
            is_oper: false,
            throttled_since: None,
            hold: false,
            ident_source: IdentSource::Unverified,
            webirc_seen: false,
            attach: None,
            hydra_link: HydraLink::None,
            resume: None,
            pass: None,
            recvq: Vec::new(),
            decoder: LineDecoder::new(),
        }
    }

    pub fn caps(&self) -> &CapNegotiator {
        &self.caps
    }

    /// The client's host: the peer IP, `0`-prefixed if it starts with `:`.
    pub fn host(&self) -> &str {
        &self.host
    }

    /// `USER`'s mode parameter as sent (empty before `USER`, and for an attached or resumed connection).
    pub fn user_modes(&self) -> &str {
        self.reg.user.as_ref().map_or("", |u| u.modes.as_str())
    }

    /// The `PASS` given before registration, if any.
    pub fn password(&self) -> Option<&str> {
        self.pass.as_ref().map(|p| p.0.as_str())
    }

    pub fn ident(&self) -> Option<&str> {
        self.reg.user.as_ref().map(|u| u.ident.as_str())
    }

    /// Replace the host (a confirmed DNS name, or a `WEBIRC` host). Only while registering.
    pub fn set_host(&mut self, host: &str) {
        if self.state == ConnState::Registering {
            self.host = host.to_string();
        }
    }

    /// The connection is not on TLS after all (a `WEBIRC` gateway that did not mark the client secure): the TLS
    /// session and its certificate are the gateway's. Hydra, offered only over TLS, is taken away if it was enabled.
    pub fn drop_tls(&mut self) {
        self.peer.tls = false;
        self.peer.cert_sha256 = None;
        self.caps.revoke(Cap::Hydra);
    }

    /// Replace the peer address (an accepted `WEBIRC`). The host is not changed. Only while registering.
    pub fn set_peer_ip(&mut self, ip: &str) {
        if self.state == ConnState::Registering {
            self.peer.ip = ip.to_string();
        }
    }

    /// Set where the user name comes from. Only while registering; a `ReadyToRegister` already emitted keeps its
    /// ident (the server holds registration while the source may still change, [`ClientConn::set_hold`]).
    pub fn set_ident_source(&mut self, source: IdentSource) {
        if self.state == ConnState::Registering {
            self.ident_source = source;
        }
    }

    /// Registration is held (lookups or a `WEBIRC` check in progress).
    pub fn held(&self) -> bool {
        self.hold
    }

    /// Hold or release registration. Releasing emits the `ReadyToRegister` that waited, if the details are complete.
    pub fn set_hold(&mut self, hold: bool, ctx: &ConnCtx) -> Vec<ConnEvent> {
        let mut out = Out::default();
        let was = self.hold;
        self.hold = hold;
        if was && !hold && self.state == ConnState::Registering {
            self.check_ready(ctx, &mut out);
        }
        out.0
    }

    /// The SASL account, once logged in.
    pub fn account(&self) -> Option<&str> {
        self.reg.sasl.account()
    }

    /// The user of this connection has `account` (fixed once set), given by the services or by the session
    /// a `RESUME` took: `AUTHENTICATE` is `907` from now on (ircu2 `m_sasl.c` 165-166, `FLAG_ACCOUNT`).
    pub fn adopt_account(&mut self, account: &str) {
        self.reg.sasl.adopt_account(account);
    }

    /// The operator grant the account backend gave with the SASL login, taken once: the server applies
    /// it right after the user's introduction, or at once for a login after registration.
    pub fn take_service_oper(&mut self) -> Option<crate::sasl::ServiceOper> {
        self.reg.sasl.take_oper()
    }

    /// The account id the backend gave with the SASL login (0: none), taken once: the server replicates it with the
    /// account.
    pub fn take_account_id(&mut self) -> u64 {
        self.reg.sasl.take_account_id()
    }

    /// The account id the backend gave with the SASL login (0: none), not taken: the introduction carries it.
    pub fn account_id(&self) -> u64 {
        self.reg.sasl.account_id()
    }

    /// The outstanding [`ConnEvent::ReadyToRegister`] (or [`ConnEvent::ReadyToAttach`]), if any: re-emit it after a
    /// restore.
    pub fn pending_ready(&self) -> Option<ConnEvent> {
        if self.state != ConnState::Registering {
            return None;
        }
        if let Some(a) = &self.attach {
            return a.emitted.then(|| self.attach_event(a));
        }
        if let Some(token) = &self.resume {
            return Some(self.resume_event(token));
        }
        self.reg.pending.as_ref().map(ReadySnapshot::event)
    }

    /// A `RESUME` is waiting for the server's answer.
    pub fn resuming(&self) -> bool {
        self.resume.is_some()
    }

    fn resume_event(&self, token: &str) -> ConnEvent {
        ConnEvent::Resume {
            token: token.to_string(),
            account: self.reg.sasl.account().map(str::to_string),
        }
    }

    /// The connection asked to attach as a Hydra standby (`HYDRA ATTACH`).
    pub fn attaching(&self) -> bool {
        self.attach.is_some()
    }

    fn attach_event(&self, a: &AttachRequest) -> ConnEvent {
        ConnEvent::ReadyToAttach {
            session: a.session.clone(),
            token: a.token.clone(),
            account: self.reg.sasl.account().map(str::to_string),
        }
    }

    /// The nick numerics address: the current nick, or `*` before there is one.
    pub fn target(&self) -> &str {
        self.reg.nick.as_deref().unwrap_or("*")
    }

    /// Feed raw socket bytes received at `now`: queue them, check the receive-queue limits, then process lines as
    /// the input lag allows (IRCu `read_packet`).
    pub fn on_bytes(&mut self, data: &[u8], now: u64, ctx: &ConnCtx) -> Vec<ConnEvent> {
        let mut out = Out::default();
        if self.state == ConnState::Closing {
            return out.0;
        }
        if !data.is_empty() {
            self.last_rx_mono = now;
            self.ping_sent = false;
            self.since = self.since.max(secs(now));
        }
        self.recvq.extend_from_slice(data);
        let (body, tags) = recvq_flood(&self.recvq);
        let limit = ctx.class.maxflood;
        let tag_limit = ctx.flood.client_tag_flood;
        let over = |body_limit: usize, tag_limit_now: usize| {
            body > body_limit || (tag_limit > 0 && tags > tag_limit_now)
        };
        if over(limit, tag_limit) {
            // IRCu kills at once; the throttle only past its hard cap (a host that kept reading).
            let kill = match ctx.flood.overflow {
                FloodOverflow::Kill => true,
                FloodOverflow::Throttle => over(hard_cap(limit), hard_cap(tag_limit)),
            };
            if kill {
                self.recvq = Vec::new();
                self.close(REASON_EXCESS_FLOOD, &mut out);
                return out.0;
            }
        }
        self.process_lines(now, ctx, &mut out);
        // The throttle pauses what is still over the limit once the lines that may run have run (a burst the lag lets
        // through at once needs no pause), and releases at half the limit.
        let (body, tags) = recvq_flood(&self.recvq);
        if self.state != ConnState::Closing
            && self.throttled_since.is_none()
            && (body > limit || (tag_limit > 0 && tags > tag_limit))
        {
            self.throttled_since = Some(now);
            out.0.push(ConnEvent::ReadGate { paused: true });
        }
        self.check_throttle_release(now, ctx, &mut out);
        out.0
    }

    /// Lines received but not yet processed (waiting for the input lag or for registration), in bytes.
    pub fn queued_bytes(&self) -> usize {
        self.recvq.len()
    }

    /// Reading is paused by the throttle ([`ConnEvent::ReadGate`]).
    pub fn throttled(&self) -> bool {
        self.throttled_since.is_some()
    }

    /// Process the lines that waited for registration to complete or fail (see the module docs), as the input lag
    /// allows. Call it once registration completed or failed; it does nothing while registration is still in
    /// progress.
    pub fn resume(&mut self, now: u64, ctx: &ConnCtx) -> Vec<ConnEvent> {
        let mut out = Out::default();
        self.process(now, ctx, &mut out);
        out.0
    }

    /// A promoted Hydra primary starts in debt: its next line waits for the full input
    /// lag, so a client cannot win a fresh burst by forcing a handoff.
    pub(crate) fn start_in_debt(&mut self, now: u64) {
        self.since = self.since.max(secs(now).saturating_add(MAX_LAG));
    }

    /// The server ran `command` (a line of this connection), which made `changes` replicated state changes: charge
    /// their [`state_penalty`] as the line's own lag is charged (not to a lag-exempt connection, nor for an operator's
    /// [`oper_uncharged`] command). Lines still queued wait for it.
    pub fn charge_state_changes(&mut self, command: &str, changes: u64, ctx: &ConnCtx) {
        let uncharged = self.lag_exempt || (self.is_oper && oper_uncharged(command));
        if Self::lagged(ctx) && !uncharged {
            self.since = self.since.saturating_add(state_penalty(changes));
        }
    }

    /// The input lag applies to this connection: IRCu's `client_throttle`, unless the class's `maxflood` exceeds
    /// `CLIENT_FLOOD` (IRCu `ExemptThrottle`, `s_bsd.c` 714-727).
    fn lagged(ctx: &ConnCtx) -> bool {
        ctx.flood.client_throttle && ctx.class.maxflood <= ctx.flood.client_flood
    }

    /// The server refused the [`ConnEvent::ReadyToRegister`] with `generation` (not to be retried): lines no longer
    /// wait for it. Nothing changes if it is not the outstanding one.
    pub fn refuse_registration(&mut self, generation: u64) {
        if self.is_pending(generation) {
            self.reg.refused = Some(generation);
        }
    }

    /// The outstanding [`ConnEvent::ReadyToRegister`] was refused by the server ([`ClientConn::refuse_registration`]).
    pub fn registration_refused(&self) -> bool {
        self.reg
            .pending
            .as_ref()
            .is_some_and(|p| self.reg.refused == Some(p.generation))
    }

    /// Registration is in progress: a `ReadyToRegister` (not refused) or a `ReadyToAttach` is outstanding, or one
    /// would be emitted but for the server's hold (lookups, `WEBIRC`). Lines that need registration wait meanwhile.
    pub fn awaiting_registration(&self) -> bool {
        if self.state != ConnState::Registering {
            return false;
        }
        let negotiated = !self.caps.negotiating();
        if self.resume.is_some() {
            return true;
        }
        if let Some(a) = &self.attach {
            return a.emitted || (self.hold && negotiated);
        }
        if self.reg.pending.is_some() {
            return !self.registration_refused();
        }
        self.hold && negotiated && self.reg.nick.is_some() && self.reg.user.is_some()
    }

    /// `line` must wait for registration in progress (see the module docs).
    fn waits_for_registration(&self, line: &IrcLine) -> bool {
        let before_registration = match line.command.as_str() {
            "CAP"
            | "AUTHENTICATE"
            | "PING"
            | "PONG"
            | "PASS"
            | "NICK"
            | "USER"
            | "WEBIRC"
            | "QUIT"
            | crate::resume::COMMAND => true,
            crate::hydra::COMMAND => line
                .params
                .first()
                .is_some_and(|p| p.eq_ignore_ascii_case("ATTACH")),
            _ => false,
        };
        !before_registration && self.awaiting_registration()
    }

    /// Process complete queued lines while the client's lag allows, up to a line that must wait for registration.
    fn process(&mut self, now: u64, ctx: &ConnCtx, out: &mut Out) {
        self.process_lines(now, ctx, out);
        self.check_throttle_release(now, ctx, out);
    }

    /// The throttle ends once the receive queue drained to half the class's limit (and half the tag limit):
    /// reading resumes, and the client counts as heard from now (it was not idle, only paused).
    fn check_throttle_release(&mut self, now: u64, ctx: &ConnCtx, out: &mut Out) {
        if self.throttled_since.is_none() || self.state == ConnState::Closing {
            return;
        }
        let (body, tags) = recvq_flood(&self.recvq);
        let tag_limit = ctx.flood.client_tag_flood;
        if body <= ctx.class.maxflood / 2 && (tag_limit == 0 || tags <= tag_limit / 2) {
            self.throttled_since = None;
            self.last_rx_mono = now;
            self.ping_sent = false;
            out.0.push(ConnEvent::ReadGate { paused: false });
        }
    }

    fn process_lines(&mut self, now: u64, ctx: &ConnCtx, out: &mut Out) {
        let lagged = Self::lagged(ctx);
        while self.state != ConnState::Closing && !(lagged && self.since - secs(now) >= MAX_LAG) {
            let Some(end) = self.recvq.iter().position(|&b| b == b'\n') else {
                if self.recvq.len() >= MAX_LINE_BYTES {
                    self.recvq = Vec::new();
                    self.close(REASON_OVERFLOW, out);
                }
                break;
            };
            let raw: Vec<u8> = self.recvq.drain(..=end).collect();
            // The decoder holds nothing between lines (only whole lines are fed), so a waiting line can go back to
            // the receive queue as it came.
            let whole = self.decoder.buffered() == 0;
            let results = self.decoder.feed(&raw);
            if whole
                && let [Ok(line)] = results.as_slice()
                && self.waits_for_registration(line)
            {
                self.recvq.splice(0..0, raw);
                break;
            }
            if self.recvq.is_empty() && self.recvq.capacity() > RECVQ_SHRINK_ABOVE_BYTES {
                self.recvq = Vec::new();
            }
            for result in results {
                match result {
                    Ok(line) => {
                        let uncharged =
                            self.lag_exempt || (self.is_oper && oper_uncharged(&line.command));
                        if lagged && !uncharged {
                            let text = raw.strip_suffix(b"\n").unwrap_or(&raw);
                            let text = text.strip_suffix(b"\r").unwrap_or(text);
                            self.since += penalty(text);
                        }
                        match request_label(&self.caps, &line) {
                            Some(label) => {
                                out.0.push(ConnEvent::LabelStart(label));
                                self.on_line(line, now, ctx, out);
                                out.0.push(ConnEvent::LabelEnd);
                            }
                            None => self.on_line(line, now, ctx, out),
                        }
                    }
                    Err(
                        LineError::TooLong | LineError::TagsTooLong | LineError::ClientTagsTooLong,
                    ) => {
                        out.send([numeric::err_inputtoolong(ctx.server_name, self.target())]);
                    }
                    Err(LineError::Overflow) => self.close(REASON_OVERFLOW, out),
                    Err(_) => {}
                }
            }
        }
    }

    /// The auth backend's verdict for `attempt`. Stale verdicts are ignored, and so is any verdict once the connection
    /// is no longer registering (the account is fixed at registration).
    pub fn on_auth_result(
        &mut self,
        attempt: u64,
        result: AuthResult,
        now: u64,
        ctx: &ConnCtx,
    ) -> Vec<ConnEvent> {
        let mut out = Out::default();
        let registered = self.state == ConnState::Registered;
        if self.state != ConnState::Registering && !registered {
            return out.0;
        }
        let result = match result {
            AuthResult::Success { account, .. } if !valid_account(&account) => AuthResult::Failure,
            r => r,
        };
        let previous = self.account().map(str::to_string);
        let had_account = previous.is_some();
        let mut replies = self.reg.sasl.auth_result(attempt, result);
        if registered && let Some(previous) = previous {
            // IRCu's account rules: the services gave the user an account while this login was at the backend; it stays, and the
            // login is answered as one after it (ircu2 `m_sasl.c` 165-166). The same account is this login's own
            // (relayed services set it with `AC` before they answer, ircu2 `sasl.c` 377-388): `900` and `903`.
            if replies.contains(&SaslReply::Success) {
                let same = self
                    .account()
                    .is_some_and(|a| a.eq_ignore_ascii_case(&previous));
                self.reg.sasl.adopt_account(&previous);
                self.reg.sasl.take_oper();
                replies = if same {
                    out.0.push(ConnEvent::LoggedIn { account: previous });
                    Vec::new()
                } else {
                    vec![SaslReply::Already]
                };
            }
        } else if registered {
            // The server applies the account first, then sends `900` (with the identity it gives) and `903`.
            if let Some(account) = self.account().filter(|_| !had_account) {
                out.0.push(ConnEvent::LoggedIn {
                    account: account.to_string(),
                });
                replies.retain(|r| !matches!(r, SaslReply::Success));
            }
        }
        let step = SaslStep {
            replies,
            ..SaslStep::default()
        };
        self.sasl_step(step, now, ctx, &mut out);
        if !had_account && self.account().is_some() && self.state == ConnState::Registering {
            self.reg.pending = None;
            self.check_ready(ctx, &mut out);
        }
        out.0
    }

    /// The relayed exchange in progress (the relay backend), if any.
    pub fn sasl_relay_attempt(&self) -> Option<u64> {
        self.reg.sasl.relay_attempt()
    }

    /// The P10 services' reply to relayed exchange `attempt`: a challenge (`AUTHENTICATE <data>`), a refusal (`904`
    /// with their reason) or a login, which is answered as the other backends' verdicts are
    /// ([`ClientConn::on_auth_result`]: the account in the registration, or [`ConnEvent::LoggedIn`] once registered).
    /// An `OK` naming no account logs a registered client in to the account it has (the services set it first);
    /// otherwise it fails. Ignored for another exchange.
    pub fn on_relay_reply(
        &mut self,
        attempt: u64,
        reply: crate::sasl_relay::XrReply,
        now: u64,
        ctx: &ConnCtx,
    ) -> Vec<ConnEvent> {
        use crate::sasl_relay::XrReply;
        if !matches!(self.state, ConnState::Registering | ConnState::Registered)
            || self.reg.sasl.relay_attempt() != Some(attempt)
        {
            return Vec::new();
        }
        let mut out = Out::default();
        let step = match reply {
            XrReply::Challenge(data) => self.reg.sasl.relay_challenge(attempt, &data),
            XrReply::No(reason) => self.reg.sasl.relay_failed(attempt, &reason),
            XrReply::Ok(info) => {
                let account = info.map(|i| (i.name, i.id)).or_else(|| {
                    // The registered client's own account, set by the services' `AC`.
                    self.state
                        .eq(&ConnState::Registered)
                        .then(|| self.account().map(|a| (a.to_string(), 0)))
                        .flatten()
                });
                match account {
                    Some((account, account_id)) if self.reg.sasl.relay_succeeded(attempt) => {
                        return self.on_auth_result(
                            attempt,
                            AuthResult::Success {
                                account,
                                account_id,
                                oper: None,
                            },
                            now,
                            ctx,
                        );
                    }
                    _ => self.reg.sasl.relay_failed(attempt, ""),
                }
            }
        };
        self.sasl_step(step, now, ctx, &mut out);
        out.0
    }

    /// No P10 services server can be asked for relayed exchange `attempt` (the border has none, or lost it):
    /// `904 :The login server is currently disconnected…`, not counted as a failure.
    pub fn on_relay_lost(&mut self, attempt: u64, now: u64, ctx: &ConnCtx) -> Vec<ConnEvent> {
        let mut out = Out::default();
        let step = self.reg.sasl.relay_lost(attempt);
        self.sasl_step(step, now, ctx, &mut out);
        out.0
    }

    /// Periodic timer check at `now`: registration and SASL timeouts, keepalive `PING` and ping timeout.
    pub fn on_sweep(&mut self, now: u64, ctx: &ConnCtx) -> Vec<ConnEvent> {
        let mut out = Out::default();
        if self.state != ConnState::Closing
            && self.throttled_since.is_some_and(|since| {
                now.saturating_sub(since) >= ctx.flood.throttle_max_secs.saturating_mul(SECOND_NS)
            })
        {
            self.recvq = Vec::new();
            self.close(REASON_EXCESS_FLOOD, &mut out);
            return out.0;
        }
        let ping_freq = ctx.class.pingfreq_secs.saturating_mul(SECOND_NS);
        match self.state {
            ConnState::Closing => {}
            ConnState::Registering => {
                if now.saturating_sub(self.opened_mono) >= REGISTRATION_TIMEOUT_NS {
                    self.close(REASON_REGISTRATION_TIMEOUT, &mut out);
                    return out.0;
                }
            }
            // A throttled client proved it is alive by flooding: no ping timeout while it waits for its queue to
            // drain (the throttle's own limit, `throttle_max_secs`, bounds the wait).
            ConnState::Registered if self.throttled_since.is_some() => {}
            ConnState::Registered => {
                // IRCu `check_pings`: a `PING` after the class's ping frequency, the timeout after twice it.
                let idle = now.saturating_sub(self.last_rx_mono);
                if idle >= ping_freq.saturating_mul(2) {
                    self.close(REASON_PING_TIMEOUT, &mut out);
                    return out.0;
                }
                if idle >= ping_freq && !self.ping_sent {
                    self.ping_sent = true;
                    out.send([IrcLine {
                        command: "PING".to_string(),
                        params: vec![ctx.server_name.to_string()],
                        trailing: Trailing::Always,
                        ..IrcLine::default()
                    }]);
                }
            }
        }
        // A relayed exchange has the services' timeout (`sasl.timeout`) and ends `904` as in ircu2.
        let relay_timeout = self.reg.sasl.relay_attempt().map(|_| {
            ctx.sasl_relay
                .map_or(crate::sasl_relay::DEFAULT_TIMEOUT_SECS, |r| r.timeout_secs)
                .saturating_mul(SECOND_NS)
        });
        let timeout = relay_timeout.unwrap_or(SASL_TIMEOUT_NS);
        if self
            .reg
            .sasl_since
            .is_some_and(|since| now.saturating_sub(since) >= timeout)
        {
            let step = match relay_timeout {
                Some(_) => self.reg.sasl.relay_timeout(),
                None => self.reg.sasl.abort(),
            };
            self.sasl_step(step, now, ctx, &mut out);
        }
        // Queued lines waiting for the input lag (IRCu's two-second process timer).
        self.process(now, ctx, &mut out);
        out.0
    }

    /// The nick of the [`ConnEvent::ReadyToRegister`] with `generation` is taken: `433`. The client stays
    /// unregistered; if `nick` is still its nick, it must send a new `NICK` before registration is attempted again.
    /// Empty, and nothing changes, if `generation` is not the outstanding one.
    pub fn reject_nick(&mut self, generation: u64, nick: &str, ctx: &ConnCtx) -> Vec<IrcLine> {
        if !self.is_pending(generation) {
            return Vec::new();
        }
        self.reg.pending = None;
        if self
            .reg
            .nick
            .as_deref()
            .is_some_and(|n| casefold_rfc1459(n) == casefold_rfc1459(nick))
        {
            self.reg.nick = None;
        }
        vec![numeric::err_nicknameinuse(
            ctx.server_name,
            self.target(),
            &echo_token(nick, ctx.nicklen),
        )]
    }

    /// Registration of the [`ConnEvent::ReadyToRegister`] with `generation` succeeded with `nick` (the one actually
    /// assigned) and `session`: `906` if a SASL exchange was still running (it is aborted), then the welcome burst,
    /// `900` first if the event carried an account. Empty, and nothing changes, if `generation` is not the outstanding
    /// one.
    pub fn complete_registration(
        &mut self,
        generation: u64,
        nick: &str,
        session: SessionId,
        ctx: &WelcomeCtx,
    ) -> Vec<IrcLine> {
        if !self.is_pending(generation) {
            return Vec::new();
        }
        let Some(snap) = self.reg.pending.take() else {
            return Vec::new();
        };
        let s = ctx.server_name;
        let mut lines = Vec::new();
        // A verification still running is not cancelled here (this returns lines only); its verdict is ignored
        // once registered.
        for reply in self.reg.sasl.abort().replies {
            lines.push(reply.to_line(s, nick, ""));
        }
        self.reg.sasl_since = None;
        if let Some(account) = &snap.account {
            let mask = user_prefix(nick, &snap.ident, &self.host).unwrap_or_default();
            lines.push(
                SaslReply::LoggedIn {
                    account: account.clone(),
                }
                .to_line(s, nick, &mask),
            );
        }
        lines.extend(welcome_burst(s, nick, ctx));

        self.state = ConnState::Registered;
        self.session = Some(session);
        self.reg.nick = Some(nick.to_string());
        let modes = self.user_modes().to_string();
        self.reg.user = Some(UserInfo {
            ident: snap.ident,
            realname: snap.realname,
            invisible: snap.invisible,
            modes,
        });
        lines
    }

    /// The attach of this connection succeeded: it becomes a registered connection of `session` with the session's
    /// `nick`, `ident` and `realname`. Returns `001` and `005` only (hydra.md "standbys
    /// keep mirroring": no `002`-`004`, LUSERS or MOTD; the connection joins a session that already had them; `005`
    /// stays because a client parses the network's limits from it); empty, and nothing changes, unless the connection is registering with an emitted attach.
    pub fn complete_attach(
        &mut self,
        session: SessionId,
        nick: &str,
        ident: &str,
        realname: &str,
        ctx: &WelcomeCtx,
    ) -> Vec<IrcLine> {
        if self.state != ConnState::Registering || !self.attach.as_ref().is_some_and(|a| a.emitted)
        {
            return Vec::new();
        }
        let s = ctx.server_name;
        let mut lines = Vec::new();
        for reply in self.reg.sasl.abort().replies {
            lines.push(reply.to_line(s, nick, ""));
        }
        self.reg.sasl_since = None;
        lines.push(numeric::rpl_welcome(s, nick, ctx.network));
        lines.extend(isupport_lines(
            s,
            nick,
            ctx.network,
            ctx.features,
            ctx.nicklen,
        ));
        self.state = ConnState::Registered;
        self.session = Some(session);
        self.reg.nick = Some(nick.to_string());
        self.reg.pending = None;
        self.reg.user = Some(UserInfo {
            ident: ident.to_string(),
            realname: realname.to_string(),
            invisible: false,
            modes: String::new(),
        });
        lines
    }

    /// The `RESUME` of this connection succeeded: it becomes a registered connection of `session` with the session's
    /// `nick`, `ident` and `realname` (`invisible`: `+i`). Returns `RESUME SUCCESS <nick>` and the registration burst
    /// as for a new client (`001`–`005`, LUSERS, MOTD), without a `900` (the session keeps its own account); a SASL
    /// exchange still running is aborted (`906`) first. Empty, and nothing changes, unless a `RESUME` is outstanding.
    pub fn complete_resume(
        &mut self,
        session: SessionId,
        nick: &str,
        ident: &str,
        realname: &str,
        invisible: bool,
        ctx: &WelcomeCtx,
    ) -> Vec<IrcLine> {
        if self.state != ConnState::Registering || self.resume.take().is_none() {
            return Vec::new();
        }
        let s = ctx.server_name;
        let mut lines = Vec::new();
        for reply in self.reg.sasl.abort().replies {
            lines.push(reply.to_line(s, nick, ""));
        }
        self.reg.sasl_since = None;
        lines.push(crate::resume::success_line(s, nick));
        lines.extend(welcome_burst(s, nick, ctx));
        self.state = ConnState::Registered;
        self.session = Some(session);
        self.reg.nick = Some(nick.to_string());
        self.reg.pending = None;
        self.reg.user = Some(UserInfo {
            ident: ident.to_string(),
            realname: realname.to_string(),
            invisible,
            modes: String::new(),
        });
        lines
    }

    /// The outstanding `RESUME` failed (the server sent its `FAIL RESUME`): registration continues as usual. Returns
    /// what that emits (a `ReadyToRegister` if the details are complete).
    pub fn fail_resume(&mut self, ctx: &ConnCtx) -> Vec<ConnEvent> {
        let mut out = Out::default();
        if self.resume.take().is_some() && self.state == ConnState::Registering {
            self.check_ready(ctx, &mut out);
        }
        out.0
    }

    /// `generation` names the outstanding [`ConnEvent::ReadyToRegister`] of a registering connection.
    fn is_pending(&self, generation: u64) -> bool {
        self.state == ConnState::Registering
            && self
                .reg
                .pending
                .as_ref()
                .is_some_and(|p| p.generation == generation)
    }

    fn close(&mut self, reason: &str, out: &mut Out) {
        self.state = ConnState::Closing;
        out.0.push(ConnEvent::Close(reason.to_string()));
    }

    /// The client's own `QUIT` (or unregistered `POST`): [`ConnEvent::Quit`].
    fn quit(&mut self, reason: &str, out: &mut Out) {
        self.state = ConnState::Closing;
        out.0.push(ConnEvent::Quit(reason.to_string()));
    }

    fn on_line(&mut self, line: IrcLine, now: u64, ctx: &ConnCtx, out: &mut Out) {
        let s = ctx.server_name;
        let registered = self.state == ConnState::Registered;
        match line.command.as_str() {
            "CAP" => self.on_cap(&line, now, ctx, out),
            // A standby may not act for the session; its account is the session's and cannot change.
            "AUTHENTICATE" if registered && self.hydra_link == HydraLink::Standby => {
                use crate::hydra::{FailCode, fail_line};
                out.send([fail_line(s, "AUTHENTICATE", FailCode::NotPrimary, &[])]);
            }
            "AUTHENTICATE" => self.on_authenticate(&line, now, ctx, out),
            // IRCu's `m_unregistered` before registration (`parse.c`); once registered `m_ping`, unless the line
            // names another server: an operator's `mo_ping` routes it (`commands/ping.rs`).
            "PING" if !registered => out.send([numeric::err_notregistered(s, self.target())]),
            "PING"
                if line.params.get(1).is_some_and(|d| {
                    !d.is_empty() && !d.eq_ignore_ascii_case(s) && !line.params[0].is_empty()
                }) =>
            {
                out.0.push(ConnEvent::Command(line))
            }
            "PING" => out.send([pong(s, self.target(), &line.params)]),
            "PONG" => {}
            "PASS" if !registered => {
                self.pass = line
                    .params
                    .first()
                    .map(|p| crate::bans::Password(p.clone()));
            }
            "WEBIRC" if registered => {
                out.send([numeric::err_alreadyregistred(s, self.target())]);
            }
            "USER" | "PASS" | "SERVER" if registered => {
                out.send([numeric::err_alreadyregistred(s, self.target())]);
            }
            crate::resume::COMMAND if registered => {
                use crate::resume::{FailCode, fail};
                out.send([fail(s, FailCode::RegistrationIsCompleted, "")]);
            }
            crate::resume::COMMAND => self.on_resume(&line, ctx, out),
            _ if registered => out.0.push(ConnEvent::Command(line)),
            "NICK" => self.on_nick(&line, ctx, out),
            "USER" => self.on_user(&line, ctx, out),
            "WEBIRC" => self.on_webirc(line.params, ctx, out),
            crate::hydra::COMMAND => self.on_hydra(&line, ctx, out),
            // `m_quit` for both (`parse.c`: an unregistered `POST`, an HTTP request, quits); the comment is the last
            // parameter.
            "QUIT" | "POST" => {
                let reason = match line.params.last().filter(|r| !r.is_empty()) {
                    Some(r) => format!("Quit: {r}"),
                    None => "Quit".to_string(),
                };
                self.quit(&reason, out);
            }
            _ => out.send([numeric::err_notregistered(s, self.target())]),
        }
    }

    fn on_cap(&mut self, line: &IrcLine, now: u64, ctx: &ConnCtx, out: &mut Out) {
        let registered = self.state == ConnState::Registered;
        let nick = self.target().to_string();
        let cap_ctx = CapContext {
            server: ctx.server_name,
            nick: &nick,
            registered,
        };
        // A Hydra session needs its caps on every connection of it (and an attach in flight will need them).
        let locked = if self.hydra_link != HydraLink::None
            || self.attach.as_ref().is_some_and(|a| a.emitted)
        {
            crate::hydra::SESSION_CAPS.into_iter().collect()
        } else {
            CapSet::EMPTY
        };
        let cfg = CapConfig {
            sasl_plain: ctx.sasl_plain,
            sasl_external: ctx.sasl_external,
            sasl_relay: ctx
                .sasl_relay
                .map(|r| if r.available { r.mechanisms } else { "" }),
            // Attach tokens and the mirrored stream must not travel in the clear: TLS only (or a connection the server
            // treats as secure, `PeerInfo::tls`).
            hydra: self.peer.tls,
            hydra_standbys: ircu3_core::rules::MAX_HYDRA_STANDBYS,
            locked,
            resume: ctx.resume && (self.peer.tls || ctx.resume_plaintext),
            toggles: ctx.caps,
            setname: ctx.features.setname,
            standard_replies: ctx.features.standard_replies,
            sts: ctx.sts.filter(|_| ctx.features.sts),
            tls: self.peer.tls,
        };
        let had_resume = self.caps.has(Cap::Resume);
        out.send(self.caps.handle(&line.params, &cap_ctx, &cfg));
        if self.caps.has(Cap::Resume) != had_resume {
            out.0.push(ConnEvent::ResumeCap {
                on: self.caps.has(Cap::Resume),
            });
        }
        if !self.caps.has(Cap::Sasl) {
            let step = self.reg.sasl.abort();
            self.sasl_step(step, now, ctx, out);
        }
        if !registered {
            self.check_ready(ctx, out);
        }
    }

    fn on_authenticate(&mut self, line: &IrcLine, now: u64, ctx: &ConnCtx, out: &mut Out) {
        let sasl_ctx = SaslContext {
            cap_enabled: self.caps.has(Cap::Sasl),
            cert_sha256: self.peer.cert_sha256.as_deref(),
        };
        let step = match &ctx.sasl_relay {
            Some(relay) => self
                .reg
                .sasl
                .relay_authenticate(&line.params, &sasl_ctx, relay),
            None => {
                let cfg = SaslConfig {
                    plain: ctx.sasl_plain,
                    external: ctx.sasl_external,
                };
                self.reg.sasl.authenticate(&line.params, &sasl_ctx, &cfg)
            }
        };
        self.sasl_step(step, now, ctx, out);
    }

    /// Act on a SASL step: send its replies (`900` deferred before registration), cancel an aborted verification,
    /// count failures (`904`, and aborting a verification), track the exchange's start time, then pass on its request
    /// unless the connection is closing.
    fn sasl_step(&mut self, step: SaslStep, now: u64, ctx: &ConnCtx, out: &mut Out) {
        let nick = self.target().to_string();
        let mut failed = step.cancel.is_some();
        let lines: Vec<IrcLine> = step
            .replies
            .iter()
            .filter(|r| !matches!(r, SaslReply::LoggedIn { .. }))
            .inspect(|r| failed |= matches!(r, SaslReply::Fail | SaslReply::FailText(_)))
            .map(|r| r.to_line(ctx.server_name, &nick, ""))
            .collect();
        out.send(lines);
        if let Some(attempt) = step.cancel {
            out.0.push(ConnEvent::AuthCancel { attempt });
        }
        if let Some(attempt) = step.relay_end {
            out.0.push(ConnEvent::SaslRelayEnd { attempt });
        }
        self.reg.sasl_since = if self.reg.sasl.in_progress() {
            Some(self.reg.sasl_since.unwrap_or(now))
        } else {
            None
        };
        if failed {
            self.reg.sasl_failures += 1;
            if self.reg.sasl_failures >= MAX_SASL_FAILURES {
                self.close(REASON_SASL_FAILURES, out);
                return;
            }
        }
        if let Some((attempt, request)) = step.request
            && self.state != ConnState::Closing
        {
            out.0.push(ConnEvent::AuthRequest { attempt, request });
        }
        if let Some((attempt, step)) = step.relay
            && self.state != ConnState::Closing
        {
            out.0.push(ConnEvent::SaslRelay { attempt, step });
        }
    }

    fn on_nick(&mut self, line: &IrcLine, ctx: &ConnCtx, out: &mut Out) {
        let s = ctx.server_name;
        let Some(arg) = line.params.first().filter(|a| !a.is_empty()) else {
            out.send([numeric::err_nonicknamegiven(s, self.target())]);
            return;
        };
        let Some(nick) = parse_nick(arg, ctx.nicklen) else {
            out.send([numeric::err_erroneusnickname(
                s,
                self.target(),
                &echo_token(arg, ctx.nicklen),
            )]);
            return;
        };
        // IRCu `m_nick.c` 184-191: a juped nick (`isNickJuped`, exact and case-insensitive) is "in use"; the `NICK`
        // is ignored.
        let folded = casefold_rfc1459(&nick);
        if ctx.nick_jupes.iter().any(|j| casefold_rfc1459(j) == folded) {
            out.send([numeric::err_nicknameinuse(s, self.target(), &nick)]);
            return;
        }
        if self.reg.nick.as_deref() == Some(nick.as_str()) {
            return;
        }
        // ircu2 PR #97 (`set_nick_name`): once a registration check forced the nick, or tried to, the client cannot
        // change it before registering; the `NICK` is ignored.
        if self.reg.nick_locked {
            return;
        }
        self.reg.nick = Some(nick);
        self.reg.pending = None;
        self.check_ready(ctx, out);
    }

    /// A registration check forced `nick` (checked by the server: valid, not juped, free): the nick the client
    /// registers with, also in an outstanding `ReadyToRegister`. Returns `:<old> NICK :<nick>` when the client had a
    /// nick that differs other than in case (ircu2 PR #97's `iauth_cmd_nick_forced` tells the client before renaming
    /// it). Nothing once registered.
    pub fn force_nick(&mut self, nick: &str) -> Option<IrcLine> {
        if self.state != ConnState::Registering {
            return None;
        }
        let own = self.reg.nick.clone().unwrap_or_default();
        self.reg.forced_nick = Some(nick.to_string());
        self.reg.nick_locked = true;
        self.reg.nick = Some(nick.to_string());
        if let Some(p) = self.reg.pending.as_mut() {
            p.nick = nick.to_string();
        }
        if own.is_empty() || casefold_rfc1459(&own) == casefold_rfc1459(nick) {
            return None;
        }
        let mut line = IrcLine {
            prefix: Some(own),
            command: "NICK".to_string(),
            ..IrcLine::default()
        };
        numeric::push_text(&mut line, nick);
        Some(line)
    }

    /// A registration check's forced nick could not be used and another is awaited: the client keeps its nick and
    /// its `NICK` is ignored until it registers (ircu2 PR #97).
    pub fn lock_nick(&mut self) {
        if self.state == ConnState::Registering {
            self.reg.nick_locked = true;
        }
    }

    /// The nick a registration check forced, if any.
    pub fn forced_nick(&self) -> Option<&str> {
        self.reg.forced_nick.as_deref()
    }

    fn on_user(&mut self, line: &IrcLine, ctx: &ConnCtx, out: &mut Out) {
        if line.params.len() < 4 {
            out.send([numeric::err_needmoreparams(
                ctx.server_name,
                self.target(),
                "USER",
            )]);
            return;
        }
        let user = UserInfo {
            ident: ident_from_user(&line.params[0]),
            realname: clean_realname(&line.params[3]),
            invisible: user_mode_invisible(&line.params[1]),
            modes: line.params[1].clone(),
        };
        let user_name = crate::lookup::username_from_user(&line.params[0]);
        if self.reg.user.as_ref() == Some(&user) && self.reg.user_name == user_name {
            return;
        }
        self.reg.user = Some(user);
        self.reg.user_name = user_name;
        self.reg.pending = None;
        self.check_ready(ctx, out);
    }

    /// `WEBIRC <password> <ident> <hostname> <ip>` (IRCu `m_webirc`), checked for order and shape here, before any later
    /// line, so that registration is held from this line on: only before `USER` and only once (else closed with
    /// `Use a different port`, as ircu2 answers on a port that takes no `WEBIRC`), `461` with fewer than four
    /// parameters, closed with `WEBIRC needs IP address` for an empty IP. A well-formed one holds registration and
    /// goes to the server ([`ConnEvent::Webirc`]) to be authorized.
    fn on_webirc(&mut self, params: Vec<String>, ctx: &ConnCtx, out: &mut Out) {
        if self.reg.user.is_some() || self.webirc_seen {
            self.close(crate::lookup::REASON_WEBIRC_PORT, out);
            return;
        }
        if params.len() < 4 {
            out.send([numeric::err_needmoreparams(
                ctx.server_name,
                self.target(),
                "WEBIRC",
            )]);
            return;
        }
        if params[3].is_empty() {
            self.close(crate::lookup::REASON_WEBIRC_NO_IP, out);
            return;
        }
        self.webirc_seen = true;
        self.hold = true;
        out.0.push(ConnEvent::Webirc(params));
    }

    /// `HYDRA` before registration: only `ATTACH <session> <token>` (see the module docs).
    fn on_hydra(&mut self, line: &IrcLine, ctx: &ConnCtx, out: &mut Out) {
        use crate::hydra::{FailCode, fail};
        let s = ctx.server_name;
        let sub = line.params.first().map(|p| p.to_ascii_uppercase());
        if sub.as_deref() != Some("ATTACH") {
            out.send([numeric::err_notregistered(s, self.target())]);
            return;
        }
        // One way to register: a `RESUME` outstanding or a registration already emitted keeps going, as a `RESUME`
        // on an attaching connection is refused and the attach keeps going.
        if self.resume.is_some() || (self.reg.pending.is_some() && !self.registration_refused()) {
            out.send([numeric::err_alreadyregistred(s, self.target())]);
            return;
        }
        let code = if !self.caps.has(Cap::Hydra) {
            Some(FailCode::NeedCaps)
        } else if self.attach.is_some() {
            Some(FailCode::AlreadyAttaching)
        } else if line.params.len() < 3 || line.params[1].is_empty() || line.params[2].is_empty() {
            Some(FailCode::InvalidParams)
        } else {
            None
        };
        if let Some(code) = code {
            out.send([fail(s, code)]);
            self.close(&format!("Hydra attach failed ({})", code.as_str()), out);
            return;
        }
        self.attach = Some(AttachRequest {
            session: line.params[1].clone(),
            token: line.params[2].clone(),
            emitted: false,
        });
        self.check_ready(ctx, out);
    }

    /// `RESUME <token>` before registration (see the module docs): with the cap, not while another registration path
    /// (an attach, an emitted `ReadyToRegister`, another `RESUME`) is in progress.
    fn on_resume(&mut self, line: &IrcLine, ctx: &ConnCtx, out: &mut Out) {
        use crate::resume::{FailCode, fail, why};
        let s = ctx.server_name;
        let Some(token) = line.params.first().filter(|t| !t.is_empty()) else {
            out.send([numeric::err_needmoreparams(
                s,
                self.target(),
                crate::resume::COMMAND,
            )]);
            return;
        };
        let refusal = if !self.caps.has(Cap::Resume) {
            Some(why::NO_CAP)
        } else if self.resume.is_some() {
            Some(why::IN_PROGRESS)
        } else if self.attach.is_some()
            || (self.reg.pending.is_some() && !self.registration_refused())
        {
            Some(why::REGISTERING)
        } else {
            None
        };
        if let Some(why) = refusal {
            out.send([fail(s, FailCode::CannotResume, why)]);
            return;
        }
        self.resume = Some(token.clone());
        out.0.push(self.resume_event(token));
    }

    /// The ident a `ReadyToRegister` gives `user` now ([`IdentSource`]).
    fn ident_for(&self, user: &UserInfo) -> String {
        match &self.ident_source {
            IdentSource::Unverified => user.ident.clone(),
            IdentSource::Ident(ident) => ident.clone(),
            IdentSource::Trusted if !self.reg.user_name.is_empty() => self.reg.user_name.clone(),
            IdentSource::Trusted => user.ident.clone(),
        }
    }

    /// The details a `ReadyToRegister` would carry now (generation 0), once nick and user are in and the server's
    /// hold (lookups, `WEBIRC`) is released, even while capability negotiation is still open: what a registration
    /// check that does not wait for SASL is sent (`crate::regcheck`). `None` for a connection that attaches, resumes
    /// or registered.
    pub fn registration_preview(&self) -> Option<ReadySnapshot> {
        if self.state != ConnState::Registering
            || self.hold
            || self.resume.is_some()
            || self.attach.is_some()
        {
            return None;
        }
        let (Some(nick), Some(user)) = (self.reg.nick.clone(), self.reg.user.as_ref()) else {
            return None;
        };
        Some(ReadySnapshot {
            generation: 0,
            nick,
            ident: self.ident_for(user),
            realname: user.realname.clone(),
            account: self.reg.sasl.account().map(str::to_string),
            invisible: user.invisible,
        })
    }

    /// Emit [`ConnEvent::ReadyToRegister`] once nick, user and capability negotiation are done; for a `HYDRA ATTACH`,
    /// [`ConnEvent::ReadyToAttach`] once negotiation is done. Nothing while a `RESUME` is outstanding.
    fn check_ready(&mut self, ctx: &ConnCtx, out: &mut Out) {
        if self.state != ConnState::Registering
            || self.hold
            || self.caps.negotiating()
            || self.resume.is_some()
        {
            return;
        }
        if let Some(a) = &self.attach {
            if !a.emitted {
                let event = self.attach_event(a);
                if let Some(a) = self.attach.as_mut() {
                    a.emitted = true;
                }
                out.0.push(event);
            }
            return;
        }
        if self.reg.pending.is_some() {
            return;
        }
        let (Some(nick), Some(user)) = (self.reg.nick.clone(), self.reg.user.clone()) else {
            return;
        };
        // Registration ends SASL: an aborted verification is cancelled but not counted as a failure.
        let step = self.reg.sasl.abort();
        self.reg.sasl_since = None;
        out.send(
            step.replies
                .iter()
                .map(|r| r.to_line(ctx.server_name, &nick, "")),
        );
        if let Some(attempt) = step.cancel {
            out.0.push(ConnEvent::AuthCancel { attempt });
        }
        self.reg.generation += 1;
        let snap = ReadySnapshot {
            generation: self.reg.generation,
            nick,
            ident: self.ident_for(&user),
            realname: user.realname,
            account: self.reg.sasl.account().map(str::to_string),
            invisible: user.invisible,
        };
        out.0.push(snap.event());
        self.reg.pending = Some(snap);
    }
}

/// `001`–`005`, LUSERS and the MOTD (or `422`) for `nick`: the registration burst.
fn welcome_burst(s: &str, nick: &str, ctx: &WelcomeCtx) -> Vec<IrcLine> {
    let mut lines = vec![
        numeric::rpl_welcome(s, nick, ctx.network),
        numeric::rpl_yourhost(s, nick, ctx.version),
        numeric::rpl_created(s, nick, ctx.created),
        numeric::rpl_myinfo(
            s,
            nick,
            ctx.version,
            ctx.user_modes,
            ctx.chan_modes,
            ctx.chan_modes_with_param,
        ),
    ];
    lines.extend(isupport_lines(
        s,
        nick,
        ctx.network,
        ctx.features,
        ctx.nicklen,
    ));
    lines.extend(luser_lines(s, nick, &ctx.lusers));
    lines.extend(motd_lines(s, nick, ctx.motd));
    lines
}

/// `SessionId` of the `counter`-th session created by `origin`: the first 16 bytes of
/// `blake3(encode(&(origin, counter)))`, read big-endian (so its hex form is the hash's first 32 hex digits).
pub fn derive_session_id(origin: OriginId, counter: u64) -> SessionId {
    let hash = hash_bytes(&encode(&(origin, counter)));
    let mut first = [0u8; 16];
    first.copy_from_slice(&hash[..16]);
    SessionId(u128::from_be_bytes(first))
}

/// IRCu nick characters after the first: `A`–`}` (letters and ``[\]^_`{|}``), digits and `-`.
fn is_nick_char(c: char) -> bool {
    matches!(c, 'A'..='}' | '0'..='9' | '-')
}

/// IRCu `do_nick_name`: `None` if the first character is `-`, a digit or not a nick character; otherwise the longest
/// prefix of nick characters, at most `max_len` bytes (the network's nick length, `rules::nicklen`; nick characters
/// are ASCII).
pub fn parse_nick(arg: &str, max_len: usize) -> Option<String> {
    let first = arg.chars().next()?;
    if first == '-' || first.is_ascii_digit() {
        return None;
    }
    let nick: String = arg
        .chars()
        .take_while(|&c| is_nick_char(c))
        .take(max_len)
        .collect();
    (!nick.is_empty()).then_some(nick)
}

/// A nick some server could accept from a local client at the largest nick length ([`parse_nick`] at
/// `MAX_NICKLEN` keeps all of it, so a nick taken before the network lowered its nick length still counts), or one of
/// core's guest nicks (`Guest-` + 12 or 32 hex digits, longer than `MAX_NICKLEN`). Peer-supplied nicks are stored
/// verbatim by core, so a nick like `@eve` or `+eve` (which a client would read as channel status in NAMES) can reach
/// the merged state; users whose nick fails this are hidden from clients like split-hidden users (see
/// `crate::view::project`).
pub fn is_valid_nick(nick: &str) -> bool {
    parse_nick(nick, usize::from(MAX_NICKLEN)).as_deref() == Some(nick) || is_guest_nick(nick)
}

/// `Guest-` (any case) + exactly 12 or 32 lowercase hex digits: the shapes of `rules::guest_nick` and
/// `rules::guest_nick_fallback`.
fn is_guest_nick(nick: &str) -> bool {
    nick.get(..6)
        .is_some_and(|p| p.eq_ignore_ascii_case("guest-"))
        && matches!(nick[6..].len(), 12 | 32)
        && nick[6..]
            .bytes()
            .all(|b| matches!(b, b'0'..=b'9' | b'a'..=b'f'))
}

/// `~` + the user name (up to any `@`; `NoUser` if empty) with characters other than ASCII letters, digits, `-`, `.`
/// and `_` replaced by `_` (IRCu `clean_username`), at most [`USERLEN`] bytes in all.
pub fn ident_from_user(user: &str) -> String {
    let name = user.split('@').next().unwrap_or("");
    let name = if name.is_empty() { "NoUser" } else { name };
    let mut ident = String::from("~");
    ident.extend(
        name.chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_') {
                    c
                } else {
                    '_'
                }
            })
            .take(USERLEN - 1),
    );
    ident
}

/// `USER`'s mode parameter asks for `+i`, as IRCu `m_user`: a decimal number with bit 8 set (one too large for a
/// `u64` counts, as `strtoul` saturates), or a mode string starting with `+` that leaves `i` set. Bit 4 and other
/// letters (`+w`) are ignored: there is no `+w`.
fn user_mode_invisible(mode: &str) -> bool {
    if !mode.is_empty() && mode.bytes().all(|b| b.is_ascii_digit()) {
        return match mode.parse::<u64>() {
            Ok(m) => m & 8 != 0,
            Err(_) => true,
        };
    }
    if !mode.starts_with('+') {
        return false;
    }
    let (mut adding, mut on) = (true, false);
    for c in mode.chars() {
        match c {
            '+' => adding = true,
            '-' => adding = false,
            'i' => on = adding,
            _ => {}
        }
    }
    on
}

/// The realname without ASCII control characters (`\x00`–`\x1F`): `No Info` if that is empty, cut to [`REALLEN`]
/// bytes.
fn clean_realname(realname: &str) -> String {
    let clean: String = realname
        .chars()
        .filter(|c| !matches!(c, '\x00'..='\x1F'))
        .collect();
    if clean.is_empty() {
        "No Info".to_string()
    } else {
        truncate_to_fit(&clean, REALLEN).to_string()
    }
}

/// The host shown for a peer IP: the IP itself, prefixed with `0` if it starts with `:` (IPv6 `::1` → `0::1`), so it
/// is a valid middle parameter; `unknown` if the transport gave no IP.
pub fn host_from_ip(ip: &str) -> String {
    if ip.is_empty() {
        "unknown".to_string()
    } else if ip.starts_with(':') {
        format!("0{ip}")
    } else {
        ip.to_string()
    }
}

/// Client text echoed as one middle parameter: its first word without leading `:`, at most `max_len` bytes, or `*`.
fn echo_token(s: &str, max_len: usize) -> String {
    let word = s
        .split(' ')
        .find(|w| !w.is_empty())
        .unwrap_or("")
        .trim_start_matches(':');
    let word = truncate_to_fit(word, max_len);
    if word.is_empty() {
        "*".to_string()
    } else {
        word.to_string()
    }
}

/// `PING <token>` → `:server PONG server :<token>`; no token → `409`.
pub(crate) fn pong(server: &str, nick: &str, params: &[String]) -> IrcLine {
    let Some(token) = params.first().filter(|t| !t.is_empty()) else {
        let mut line = numeric::numeric(server, "409", nick, Vec::new());
        numeric::push_text(&mut line, "No origin specified");
        return line;
    };
    let mut line = IrcLine {
        prefix: Some(server.to_string()),
        command: "PONG".to_string(),
        params: vec![server.to_string()],
        ..IrcLine::default()
    };
    numeric::push_text(&mut line, token);
    line
}

/// `251`, then `252`/`253`/`254` when their count is non-zero (as IRCu), then `255` and the `Highest connection count`
/// notice.
pub fn luser_lines(server: &str, nick: &str, l: &Lusers) -> Vec<IrcLine> {
    let mut lines = vec![numeric::rpl_luserclient(
        server,
        nick,
        l.users,
        l.invisible,
        l.servers,
    )];
    if l.opers > 0 {
        lines.push(numeric::rpl_luserop(server, nick, l.opers));
    }
    if l.unknown > 0 {
        lines.push(numeric::rpl_luserunknown(server, nick, l.unknown));
    }
    if l.channels > 0 {
        lines.push(numeric::rpl_luserchannels(server, nick, l.channels));
    }
    lines.push(numeric::rpl_luserme(
        server,
        nick,
        l.local_clients,
        l.local_servers,
    ));
    // `m_lusers.c` 129-131 (and `ms_lusers`): after `255`, always.
    let mut peak = IrcLine {
        prefix: Some(server.to_string()),
        command: "NOTICE".to_string(),
        params: vec![nick.to_string()],
        ..IrcLine::default()
    };
    numeric::push_text(
        &mut peak,
        &format!(
            "Highest connection count: {} ({} clients)",
            l.max_connections, l.max_clients
        ),
    );
    lines.push(peak);
    lines
}

/// `375`, one `372` per line, `376`; `422` when there is no MOTD.
pub fn motd_lines(server: &str, nick: &str, motd: Option<&[String]>) -> Vec<IrcLine> {
    let Some(motd) = motd else {
        return vec![numeric::err_nomotd(server, nick)];
    };
    let mut lines = vec![numeric::rpl_motdstart(server, nick)];
    lines.extend(motd.iter().map(|l| numeric::rpl_motd(server, nick, l)));
    lines.push(numeric::rpl_endofmotd(server, nick));
    lines
}

#[cfg(test)]
mod tests;
