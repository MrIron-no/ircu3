//! DNS, ident and WEBIRC: what the [`crate::server::Server`] asks its host and IRCu's checks of the answers
//! (`s_auth.c`, `m_webirc.c`), sans-IO.
//!
//! - **Lookups**: when a client connects, the server sends ircu2's `NOTICE AUTH :*** Looking up your hostname` and
//!   `NOTICE AUTH :*** Checking Ident` (as [`LookupConfig`] enables them) and emits one
//!   [`LookupRequest`]. The host answers with up to one [`LookupResult::Dns`] and one [`LookupResult::Ident`], each when
//!   it is ready. Registration waits until both are in or [`LookupConfig::timeout_ms`] (IRCu `AUTH_TIMEOUT`, 9 s) has
//!   passed. A loopback peer gets the server's name as its host without a DNS query (IRCu `start_dns_query`).
//! - **DNS** is forward-confirmed by the host: the PTR name and the A/AAAA addresses of that name. The server applies
//!   ircu2's `auth_dns_callback`: no name or no addresses → "Couldn't look up", the peer IP not among the addresses →
//!   the mismatch notice, a name failing [`valid_hostname`] → "Invalid hostname"; only then the name becomes the
//!   host. Otherwise the host stays the IP.
//! - **Cap**: at most [`LookupConfig::max_inflight`] connections are looked up at once; a connection over it skips
//!   its lookups as if they had timed out, at once.
//! - **Ident**: a `USERID` reply makes the user name [`clean_username`] of it, without `~`; without one it is `~` +
//!   the `USER` name, at most [`crate::conn::USERLEN`] bytes in all.
//! - **WEBIRC** `<password> <ident> <hostname> <ip>`: the host checks the password and the peer's address against its
//!   `[[webirc]]` blocks ([`WebircRequest`], verified off the server's thread). Accepted, the connection takes the
//!   given IP and host and its `USER` name is trusted (no `~`).

use std::fmt;
use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use crate::conn::USERLEN;
use crate::line::IrcLine;
use crate::numeric;

/// IRCu `AUTH_TIMEOUT` (9 s): registration waits at most this long for the DNS and ident answers.
pub const AUTH_TIMEOUT_MS: u64 = 9_000;
/// IRCu `HOSTLEN`: the longest host name accepted.
pub const HOSTLEN: usize = 63;
/// Default of [`LookupConfig::max_inflight`].
pub const MAX_INFLIGHT: usize = 256;

fn default_max_inflight() -> usize {
    MAX_INFLIGHT
}

/// Which lookups run for a new connection, and how long registration waits for them.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupConfig {
    /// Reverse DNS with forward confirmation (IRCu: on unless `NODNS`).
    pub dns: bool,
    /// RFC 1413 ident (IRCu: on unless the `-I` flag or `DoIdentLookups` turned it off).
    pub ident: bool,
    /// IRCu `AUTH_TIMEOUT`, in milliseconds.
    pub timeout_ms: u64,
    /// At most this many connections are being looked up at once (not in IRCu). A connection takes one slot for
    /// its DNS and ident together, from its request until both answers are in, the timeout, a `WEBIRC` or its
    /// close. Over the cap a connection is not looked up: it gets a timeout's notices at once and registers with
    /// its IP and a `~` user name. `0` would skip every lookup; `ircd` refuses it.
    #[serde(default = "default_max_inflight")]
    pub max_inflight: usize,
}

impl LookupConfig {
    /// Nothing is looked up: the host is the IP and every user name gets `~`. The sans-IO default, since a host must
    /// answer the requests; `ircd` turns both on unless `[lookup]` says otherwise.
    pub const OFF: LookupConfig = LookupConfig {
        dns: false,
        ident: false,
        timeout_ms: AUTH_TIMEOUT_MS,
        max_inflight: MAX_INFLIGHT,
    };
    /// IRCu's defaults: DNS and ident on, 9 s.
    pub const IRCU: LookupConfig = LookupConfig {
        dns: true,
        ident: true,
        timeout_ms: AUTH_TIMEOUT_MS,
        max_inflight: MAX_INFLIGHT,
    };
}

impl Default for LookupConfig {
    fn default() -> LookupConfig {
        LookupConfig::OFF
    }
}

/// What the host must look up for a connection: the reverse DNS of `ip` (if `dns`) and its ident (if `ident`), asking
/// the identd at `ip:113`, from `local_ip`, about `remote_port , local_port`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupRequest {
    pub ip: IpAddr,
    /// The address the client connected to (the ident query goes out from it); `None` if the transport did not say.
    pub local_ip: Option<IpAddr>,
    pub local_port: u16,
    pub remote_port: u16,
    pub dns: bool,
    pub ident: bool,
}

/// One answer to a [`LookupRequest`].
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum LookupResult {
    /// The PTR name of the IP (`None`: no name, an error or the host's own timeout) and the A/AAAA addresses of that
    /// name (empty: none or the forward lookup failed).
    Dns {
        hostname: Option<String>,
        addrs: Vec<IpAddr>,
    },
    /// The user id of a `USERID` reply (`None`: no reply, an error or a reply without one).
    Ident { user: Option<String> },
}

/// ircu2's `HeaderMessages` (`s_auth.c`), sent raw as `NOTICE AUTH :<text>` before registration.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Report {
    DoDns,
    FinDns,
    FailDns,
    DoId,
    FinId,
    FailId,
    IpMismatch,
    InvalDns,
}

impl Report {
    pub fn text(self) -> &'static str {
        match self {
            Report::DoDns => "*** Looking up your hostname",
            Report::FinDns => "*** Found your hostname",
            Report::FailDns => "*** Couldn't look up your hostname",
            Report::DoId => "*** Checking Ident",
            Report::FinId => "*** Got ident response",
            Report::FailId => "*** No ident response",
            Report::IpMismatch => {
                "*** Your forward and reverse DNS do not match, ignoring hostname."
            }
            Report::InvalDns => "*** Invalid hostname",
        }
    }

    /// `NOTICE AUTH :<text>`, without a prefix, as ircu2 sends it.
    pub fn line(self) -> IrcLine {
        let mut line = IrcLine {
            command: "NOTICE".to_string(),
            params: vec!["AUTH".to_string()],
            ..IrcLine::default()
        };
        numeric::push_text(&mut line, self.text());
        line
    }
}

/// IRCu `auth_verify_hostname` (`IsHostChar`: letters, digits, ``[\]^{|}~``, `-`, `_`, `.`, `:`), at most [`HOSTLEN`]
/// bytes. Unlike IRCu an empty name is refused too, and so is one starting with `:` (it could not be a middle
/// parameter).
pub fn valid_hostname(host: &str) -> bool {
    (1..=HOSTLEN).contains(&host.len())
        && !host.starts_with(':')
        && host
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b"[\\]^{|}~-_.:".contains(&b))
}

/// The DNS answer for a client at `ip`, as ircu2's `auth_dns_callback` judges it: the notice and, if the name passed,
/// the host name to use.
pub fn dns_outcome(
    ip: IpAddr,
    hostname: Option<&str>,
    addrs: &[IpAddr],
) -> (Report, Option<String>) {
    let Some(name) = hostname.filter(|_| !addrs.is_empty()) else {
        return (Report::FailDns, None);
    };
    let ip = ip.to_canonical();
    if !addrs.iter().any(|a| a.to_canonical() == ip) {
        return (Report::IpMismatch, None);
    }
    if !valid_hostname(name) {
        return (Report::InvalDns, None);
    }
    (Report::FinDns, Some(name.to_string()))
}

/// IRCu `clean_username` with ircu3's user-name characters ([`crate::conn::ident_from_user`]): up to the first ASCII
/// control character, ASCII letters, digits, `-`, `.` and `_` kept and anything else replaced by `_`, at most
/// [`USERLEN`] bytes.
pub fn clean_username(name: &str) -> String {
    name.chars()
        .take_while(|c| !c.is_ascii_control())
        .map(|c| {
            if c.is_ascii_alphanumeric() || matches!(c, '-' | '.' | '_') {
                c
            } else {
                '_'
            }
        })
        .take(USERLEN)
        .collect()
}

/// The user name `USER` gave, as IRCu's `m_user` takes it: up to any `@`, `NoUser` if empty, cleaned
/// ([`clean_username`]).
pub fn username_from_user(user: &str) -> String {
    let name = user.split('@').next().unwrap_or("");
    clean_username(if name.is_empty() { "NoUser" } else { name })
}

/// A `WEBIRC` to authorize: the gateway's `password`, from the connection's real peer address `peer_ip`.
#[derive(Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebircRequest {
    pub peer_ip: String,
    pub password: String,
}

impl fmt::Debug for WebircRequest {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebircRequest")
            .field("peer_ip", &self.peer_ip)
            .field("password", &"<redacted>")
            .finish()
    }
}

/// The host's verdict on a [`WebircRequest`] (IRCu `find_webirc`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum WebircResult {
    /// A block whose hosts contain the peer address has this password; its description, if any.
    Authorized {
        description: Option<String>,
    },
    Refused,
}

/// What an accepted `WEBIRC` left on a connection (for WHOIS `350`, rendered later).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct WebircInfo {
    /// The gateway's address: the connection's real peer.
    pub gateway_ip: String,
    /// The `[[webirc]]` block's description.
    pub description: Option<String>,
}

pub const REASON_WEBIRC_PORT: &str = "Use a different port";
pub const REASON_WEBIRC_NO_IP: &str = "WEBIRC needs IP address";
pub const REASON_WEBIRC_REFUSED: &str = "WEBIRC not authorized";
pub const REASON_WEBIRC_SPOOF: &str = "WEBIRC invalid spoof";

#[cfg(test)]
mod tests;
