//! `HandoverState`: everything a runtime hands to its successor (`docs/design/hot-reload.md`, "Blob").
//!
//! The connections themselves travel next to it as transport handles (in one process the stream objects, across
//! processes their file descriptors); every record names its handle by index. Fields added later must carry
//! `#[serde(default)]` so the previous release's blobs still decode (golden fixture `tests/fixtures/handover-v*.bin`).

use ircu3_core::ids::{Incarnation, ServerId};
use ircu3_irc::lookup::{LookupRequest, WebircRequest};
use ircu3_irc::oper::OperRequest;
use ircu3_irc::p10link::{P10LinkId, P10LinkState};
use ircu3_irc::sasl::AuthRequest;
use ircu3_irc::server::{ConnId, Server, ServerTimer};
use ircu3_node::io::LinkId;
use ircu3_p10::wire::Framer;
use ircu3_platform::TrafficSecrets;
use serde::{Deserialize, Serialize};

/// Version of the blob layout. Bumped on any change an older binary could not decode or would misread; the fixture of
/// every accepted format stays (`tests/fixtures/handover-v<format>.bin`).
pub const HANDOVER_FORMAT: u32 = 1;
/// The oldest blob layout this binary accepts.
pub const MIN_ACCEPTED_FORMAT: u32 = HANDOVER_FORMAT;

/// What a runtime hands over.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HandoverState {
    /// The server and its node, as they were frozen. The successor restores it on its freshly loaded configs
    /// (`Server::restore`).
    pub server: Server,
    pub clients: Vec<ClientRecord>,
    pub links: Vec<LinkRecord>,
    /// The border's P10 links (p10-border.md). Left out when there are none, so a blob without them is
    /// unchanged; an older build ignores it (it would drop such a link: hand a P10 border over only forwards).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub p10_links: Vec<P10LinkRecord>,
    pub listeners: Vec<ListenerRecord>,
    pub counters: RuntimeCounters,
    /// Armed timers, as absolute monotonic times of the runtime's clock (`clock` carries it on).
    pub timers: Vec<TimerRecord>,
    /// SASL verifications that were running: the successor runs them again.
    pub pending_auth: Vec<PendingAuth>,
    /// DNS/ident lookups that were running: the successor runs them again (the server ignores a repeated answer).
    #[serde(default)]
    pub pending_lookups: Vec<PendingLookup>,
    /// `WEBIRC` checks that were running: the successor runs them again.
    #[serde(default)]
    pub pending_webirc: Vec<PendingWebirc>,
    /// `OPER` password checks that were running: the successor runs them again.
    #[serde(default)]
    pub pending_oper: Vec<PendingOper>,
    pub clock: ClockOrigin,
    /// The node's incarnation: the successor keeps it (peers see no restart).
    pub incarnation: Incarnation,
    /// Monotonic time at which the freeze began (the successor reports the freeze length).
    pub frozen_at_mono_ns: u64,
    /// The previous upgrade this server went through, if any.
    pub last_upgrade: Option<LastUpgrade>,
}

/// How a connection's bytes travel.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum TransportKind {
    /// Plain TCP: the descriptor is the connection.
    Plain,
    /// TLS in userspace (rustls, only while `[upgrade] enabled` is off): only an in-process handover can carry it
    /// (the TLS state lives in the stream object).
    Rustls,
    /// Kernel TLS 1.2: the kernel holds keys and sequence numbers; the descriptor is the connection.
    KtlsTls12,
    /// Kernel TLS 1.3: as `KtlsTls12`, plus the record's `secrets` to follow the peer's next KeyUpdate.
    KtlsTls13,
}

/// One client connection.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClientRecord {
    pub conn: ConnId,
    /// Index of its transport handle.
    pub handle: u32,
    pub transport: TransportKind,
    /// The peer address the server knows the client by.
    pub peer_ip: String,
    /// kTLS traffic secrets (`KtlsTls12` / `KtlsTls13`).
    #[serde(default)]
    pub secrets: Option<TrafficSecrets>,
    /// Queued for the client and not yet written.
    #[serde(with = "serde_bytes")]
    pub unsent: Vec<u8>,
    /// Received from the client and not yet fed to the server.
    #[serde(with = "serde_bytes")]
    pub unread: Vec<u8>,
    /// The server closed the client: write `unsent`, then close.
    pub closing: bool,
    /// kTLS: the peer asked for a KeyUpdate and ours is not sent yet (`KtlsHandoff::key_update_pending`).
    #[serde(default)]
    pub key_update_pending: bool,
    /// A WebSocket client: its framing state (a partial frame received, a partial line to send); `unsent` and
    /// `unread` are wire bytes (frames). Left out for other clients, so their records are unchanged; an older build
    /// ignores it (it would take the client's frames for IRC lines: hand WebSocket clients over only forwards).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ws: Option<crate::ws::Codec>,
}

/// One mesh link the node knows about.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkRecord {
    pub link: LinkId,
    pub peer: ServerId,
    pub handle: u32,
    pub transport: TransportKind,
    /// Which side opened the connection.
    pub dialled: bool,
    /// The peer's address, for logs.
    pub remote: String,
    /// kTLS traffic secrets (`KtlsTls12` / `KtlsTls13`).
    #[serde(default)]
    pub secrets: Option<TrafficSecrets>,
    #[serde(with = "serde_bytes")]
    pub unsent: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub unread: Vec<u8>,
    /// The node closed the link (the reason): write `unsent`, then close.
    pub closing: Option<String>,
    /// kTLS: the peer asked for a KeyUpdate and ours is not sent yet (`KtlsHandoff::key_update_pending`).
    #[serde(default)]
    pub key_update_pending: bool,
}

/// One P10 link of the border (`runtime/p10.rs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P10LinkRecord {
    pub link: P10LinkId,
    /// Its `[[p10_link]] name`: the successor takes the password, ping frequency and SendQ from its own entry of that
    /// name (the ones below if it has none).
    pub name: String,
    pub handle: u32,
    pub transport: TransportKind,
    /// Which side opened the connection.
    pub dialled: bool,
    /// The peer's address, for logs.
    pub remote: String,
    /// The pin the peer's certificate matched (TLS).
    pub cert_sha256: Option<String>,
    pub ping_freq_ms: u64,
    pub sendq: u64,
    /// kTLS traffic secrets (`KtlsTls12` / `KtlsTls13`).
    #[serde(default)]
    pub secrets: Option<TrafficSecrets>,
    #[serde(with = "serde_bytes")]
    pub unsent: Vec<u8>,
    #[serde(with = "serde_bytes")]
    pub unread: Vec<u8>,
    /// A partial line received and not yet complete.
    #[serde(default)]
    pub framer: Framer,
    /// The server closed the link (the reason): write `unsent`, then close.
    pub closing: Option<String>,
    /// kTLS: the peer asked for a KeyUpdate and ours is not sent yet.
    #[serde(default)]
    pub key_update_pending: bool,
    /// The border's protocol state of the link (`Server::p10_link_state`), opaque here: handed back to the
    /// successor's server with `P10Input::Adopted`. Versioned by its own `format`.
    #[serde(default)]
    pub state: Option<P10LinkState>,
}

/// What a listener is for.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ListenerKind {
    Mesh,
    Client {
        tls: bool,
    },
    /// `p10_listen`: P10 servers connect to it (an older build cannot decode a blob with one).
    P10,
}

/// One bound listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ListenerRecord {
    pub kind: ListenerKind,
    pub addr: String,
    /// Index among the handed-over listeners.
    pub handle: u32,
}

/// The runtime's id counters and link accounting.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RuntimeCounters {
    /// Next `LinkId` (link ids are never reused in a node's life).
    pub next_link: u64,
    /// Next host `RequestId`.
    pub next_request: u64,
    /// Next `ConnId`.
    pub next_conn: u64,
    /// `LinkUp` / `LinkDown` inputs fed to the node so far.
    pub links_up: u64,
    pub links_down: u64,
    /// Next `P10LinkId` (never reused either); 0 in a blob of a build without P10 links (taken as 1).
    #[serde(default)]
    pub next_p10_link: u64,
}

/// An armed timer.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct TimerRecord {
    pub timer: ServerTimer,
    pub at_mono_ns: u64,
}

/// A SASL verification to run again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAuth {
    pub conn: ConnId,
    pub attempt: u64,
    pub request: AuthRequest,
}

/// DNS/ident lookups to run again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingLookup {
    pub conn: ConnId,
    pub attempt: u64,
    pub request: LookupRequest,
}

/// A `WEBIRC` check to run again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingWebirc {
    pub conn: ConnId,
    pub attempt: u64,
    pub request: WebircRequest,
}

/// An `OPER` password check to run again.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingOper {
    pub conn: ConnId,
    pub attempt: u64,
    pub request: OperRequest,
}

/// Where the runtime's monotonic clock stood when it was exported, so the successor continues it and absolute
/// timer deadlines stay valid.
///
/// The successor starts its clock at `mono_ns` plus the time elapsed since the export: measured on the machine's
/// monotonic clock (`raw_ns`, `CLOCK_MONOTONIC_RAW` on Linux, shared by both processes) when the blob carries it, else
/// as the wall time elapsed since `unix_ms`; either clamped to [`MAX_GAP_MS`].
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ClockOrigin {
    pub mono_ns: u64,
    pub unix_ms: u64,
    /// Test-control offset added to the wall clock.
    pub wall_offset_ms: i64,
    /// `ircu3_platform::monotonic_raw_ns()` at the export.
    #[serde(default)]
    pub raw_ns: Option<u64>,
}

/// Longest gap between export and adoption the successor's clock accounts for: a wall clock that jumped further is
/// not trusted.
pub const MAX_GAP_MS: u64 = 10_000;

/// An upgrade this server went through.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LastUpgrade {
    /// When the successor took over (wall clock).
    pub unix_ms: u64,
    /// How long clients and links were frozen.
    pub freeze_ms: u64,
}
