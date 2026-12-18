//! The interface between a host's P10 links and the [`Server`](crate::server::Server) (p10-border.md).
//!
//! The host (ircd's `runtime/p10.rs`) owns the sockets of the border's P10 links: it dials or accepts them, runs TLS,
//! cuts the byte stream into lines (at most [`MAX_LINE_BODY`] bytes each, as ircu2's `server_dopacket`), writes what
//! the server sends, enforces the SendQ and redials with a backoff. Everything said on the link (PASS, SERVER, the
//! burst, PING/PONG, translation and the outbound diff) is the server's (the border glue).
//!
//! Inputs ([`P10Input`], fed as `ServerInput::P10`), per link and in order:
//! - [`P10Input::LinkUp`] once a new connection is up (TCP, and TLS with the pinned certificate when configured).
//!   Nothing was said on it yet: our `PASS` and `SERVER` are the server's to send.
//! - [`P10Input::Adopted`] instead of `LinkUp` for a link a hot reload carried over (same connection, already
//!   registered): `state` is what [`Server::p10_link_state`](crate::server::Server::p10_link_state) returned for it
//!   before the export.
//! - [`P10Input::Line`] for every line received, without its terminator.
//! - [`P10Input::LinkDown`] exactly once when the link is gone (peer closed, I/O error, ping timeout, SendQ exceeded,
//!   or after a [`P10Output::Close`] was carried out). Nothing more arrives for the link.
//!
//! Outputs ([`P10Output`], returned as `ServerOutput::P10`): [`P10Output::Send`] queues one line (the host appends
//! CR LF and cuts it at [`MAX_LINE_BODY`] bytes); [`P10Output::Close`] writes what is queued, then closes the link
//! (followed by `LinkDown`). Output for an unknown or closed link is dropped.

use serde::{Deserialize, Serialize};

/// The longest line body either way, in bytes, without CR LF (ircu2's 512-byte `BUFSIZE` line).
pub const MAX_LINE_BODY: usize = 510;

/// Assigned by the host: one per P10 connection, never reused in a node's life (kept across hot reloads).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(transparent)]
pub struct P10LinkId(pub u64);

/// What the host knows about a P10 link: its `[[p10_link]]` entry and the connection.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P10LinkInfo {
    /// The peer's server name, as `[[p10_link]] name` gives it: its `SERVER` line must name it.
    pub name: String,
    /// The link password (`password_file`): sent as our `PASS` and expected in the peer's (ircu2's `Connect`
    /// block password serves both ways).
    pub password: String,
    /// This side dialled.
    pub outbound: bool,
    /// The peer's address, for logs and notices.
    pub remote: String,
    /// TLS: the SHA-256 (lowercase hex) of the peer's certificate, which matched the configured pin. `None` on a
    /// plaintext link (`allow_plaintext`).
    pub cert_sha256: Option<String>,
    /// `ping_freq_secs` in ms: how long the link may be idle before the server sends a `PING`. The host closes a link
    /// that received nothing for twice this long ("Ping timeout").
    pub ping_freq_ms: u64,
}

impl P10LinkInfo {
    pub fn tls(&self) -> bool {
        self.cert_sha256.is_some()
    }
}

// The password stays out of logs.
impl std::fmt::Debug for P10LinkInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("P10LinkInfo")
            .field("name", &self.name)
            .field("password", &"<hidden>")
            .field("outbound", &self.outbound)
            .field("remote", &self.remote)
            .field("cert_sha256", &self.cert_sha256)
            .field("ping_freq_ms", &self.ping_freq_ms)
            .finish()
    }
}

/// The border's protocol state of one link (its mirror, numnick table, translator, …), opaque to the host: carried
/// across a hot reload in the link's handover record. `format` is the border's to version; a state of a format it
/// does not know is taken as none (the link is then closed and redialled).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P10LinkState {
    pub format: u32,
    #[serde(with = "serde_bytes")]
    pub data: Vec<u8>,
}

/// From the host to the server (`ServerInput::P10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum P10Input {
    LinkUp {
        link: P10LinkId,
        info: P10LinkInfo,
    },
    /// A link carried over by a hot reload, with the state the server gave for it before the export.
    Adopted {
        link: P10LinkId,
        info: P10LinkInfo,
        state: Option<P10LinkState>,
    },
    /// One line, without CR LF, at most [`MAX_LINE_BODY`] bytes (decoded lossily as UTF-8).
    Line {
        link: P10LinkId,
        line: String,
    },
    LinkDown {
        link: P10LinkId,
        reason: String,
    },
}

/// From the server to the host (`ServerOutput::P10`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum P10Output {
    /// Queue `line` (no CR LF) for the peer.
    Send { link: P10LinkId, line: String },
    /// Write what is queued, then close; `reason` is for logs (an `ERROR`/`SQUIT` line is the server's to send
    /// first).
    Close { link: P10LinkId, reason: String },
}
