//! `[[p10_link]]` and `p10_listen` of `node.toml` (p10-border.md): the border's links to a P10 network, IRCu's
//! `Connect` blocks for P10 servers. Only the member the signed network config names as its P10 border
//! (`NetConfig::p10.gateway`) uses them; any other node loads them and ignores them (the runtime logs it).
//!
//! The link secret lives in `password_file` (owner-only, like the TLS key), never in the signed config: ircu2's
//! `Connect` password serves both ways (our `PASS` and the peer's), and ircu2 keeps at most `PASSWDLEN` (20)
//! characters of a `PASS` (`include/ircd_defs.h` 79).

use std::fmt;
use std::net::IpAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ircu3_irc::ipcheck::IpMask;
use serde::Deserialize;

/// ircu2's `PASSWDLEN`: the longest password a `PASS` carries.
pub const PASSWDLEN: usize = 20;
/// Default `ping_freq_secs`: ircu2's recommended `Server` class `pingfreq` (`doc/example.conf` 163).
pub const DEFAULT_PING_FREQ_SECS: u64 = 90;
/// Default `connect_freq_secs`: ircu2's `Server` class `connectfreq` (`doc/example.conf` 164), the longest wait
/// between two dials.
pub const DEFAULT_CONNECT_FREQ_SECS: u64 = 300;
/// Default `sendq` (p10-border.md §6): a link with more queued is closed "Max SendQ exceeded".
pub const DEFAULT_SENDQ: usize = 20 << 20;
/// Longest P10 server name (ircu2's `HOSTLEN`).
const NAME_MAX: usize = 63;

/// One `[[p10_link]]` as written.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct P10LinkEntry {
    name: String,
    address: Option<String>,
    #[serde(default)]
    accept_from: Vec<String>,
    password_file: PathBuf,
    tls: Option<bool>,
    #[serde(default, deserialize_with = "ircu3_core::netconfig::deserialize_pins")]
    cert_sha256: Vec<String>,
    #[serde(default, deserialize_with = "ircu3_core::netconfig::deserialize_pins")]
    key_sha256: Vec<String>,
    allow_plaintext: Option<bool>,
    ping_freq_secs: Option<u64>,
    autoconnect: Option<bool>,
    connect_freq_secs: Option<u64>,
    sendq: Option<usize>,
}

/// One link to a P10 server.
#[derive(Clone, PartialEq, Eq)]
pub struct P10LinkConfig {
    /// The peer's server name; its `SERVER` line must carry it.
    pub name: String,
    /// `host:port` to dial (resolved at each dial); `None`: accepted only.
    pub address: Option<String>,
    /// The addresses an inbound connection for this link may come from (on `p10_listen`); empty: never accepted.
    pub accept_from: Vec<IpMask>,
    /// The link password, read from `password_file`.
    pub password: String,
    pub tls: bool,
    /// With `tls`: certificate pins (lowercase hex SHA-256s of a certificate's DER) and key pins (of its
    /// SubjectPublicKeyInfo DER); the peer's leaf certificate must match one of either kind. At least one pin in all,
    /// at most `MAX_PINS` of each kind. Both empty without TLS.
    pub cert_sha256: Vec<String>,
    pub key_sha256: Vec<String>,
    /// Idle time before the server pings; twice this without a byte closes the link ("Ping timeout").
    pub ping_freq: Duration,
    /// Dial `address` whenever no P10 link is up (ircu2's `autoconnect`).
    pub autoconnect: bool,
    /// The longest wait between dials (the backoff's cap; ircu2's `connectfreq`).
    pub connect_freq: Duration,
    /// Bytes queued for the peer and not yet written; more closes the link.
    pub sendq: usize,
}

impl P10LinkConfig {
    /// Whether an inbound connection from `ip` may be this link.
    pub fn accepts(&self, ip: IpAddr) -> bool {
        let ip = ip.to_canonical();
        self.accept_from.iter().any(|m| m.contains(ip))
    }
}

impl fmt::Debug for P10LinkConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("P10LinkConfig")
            .field("name", &self.name)
            .field("address", &self.address)
            .field("accept_from", &self.accept_from)
            .field("password", &"<hidden>")
            .field("tls", &self.tls)
            .field("cert_sha256", &self.cert_sha256)
            .field("key_sha256", &self.key_sha256)
            .field("ping_freq", &self.ping_freq)
            .field("autoconnect", &self.autoconnect)
            .field("connect_freq", &self.connect_freq)
            .field("sendq", &self.sendq)
            .finish()
    }
}

/// Validates the `[[p10_link]]` entries of `node_path`; `members` are the network's member names and the server
/// names clients see for them (`netconfig::client_server_name`), `listen` whether
/// `p10_listen` is set. An error is `(field, reason)`.
pub(super) fn p10_links(
    node_path: &Path,
    entries: Vec<P10LinkEntry>,
    members: &[String],
    listen: bool,
) -> Result<Vec<P10LinkConfig>, (&'static str, String)> {
    let mut out: Vec<P10LinkConfig> = Vec::with_capacity(entries.len());
    for e in entries {
        let n = &e.name;
        let name_ok = n.len() <= NAME_MAX
            && n.contains('.')
            && n.bytes()
                .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_'));
        if !name_ok {
            return Err((
                "p10_link.name",
                format!(
                    "{n:?} is not a server name (up to {NAME_MAX} of letters, digits, '.', '-', '_', with a dot)"
                ),
            ));
        }
        if members.iter().any(|m| m.eq_ignore_ascii_case(n)) {
            return Err((
                "p10_link.name",
                format!("{n:?} is a member of this network (a member's name or server name)"),
            ));
        }
        if out.iter().any(|l| l.name.eq_ignore_ascii_case(n)) {
            return Err(("p10_link.name", format!("{n:?} is listed twice")));
        }
        if let Some(a) = &e.address
            && !ircu3_core::netconfig::address_ok(a)
        {
            return Err(("p10_link.address", format!("{n}: {a:?} is not host:port")));
        }
        let mut accept_from = Vec::with_capacity(e.accept_from.len());
        for m in &e.accept_from {
            accept_from.push(IpMask::parse(m).ok_or_else(|| {
                (
                    "p10_link.accept_from",
                    format!("{n}: {m:?} is not an IP address or addr/bits mask"),
                )
            })?);
        }
        if e.address.is_none() && accept_from.is_empty() {
            return Err((
                "p10_link.address",
                format!("{n}: needs address (to dial) or accept_from (to accept), or both"),
            ));
        }
        if !accept_from.is_empty() && !listen {
            return Err((
                "p10_link.accept_from",
                format!("{n}: accepting needs p10_listen (the address P10 servers connect to)"),
            ));
        }
        let autoconnect = e.autoconnect.unwrap_or(e.address.is_some());
        if autoconnect && e.address.is_none() {
            return Err((
                "p10_link.autoconnect",
                format!("{n}: autoconnect needs an address to dial"),
            ));
        }
        let tls = e.tls.unwrap_or(true);
        let cert_sha256 = link_pins(n, "p10_link.cert_sha256", &e.cert_sha256)?;
        let key_sha256 = link_pins(n, "p10_link.key_sha256", &e.key_sha256)?;
        if tls && cert_sha256.is_empty() && key_sha256.is_empty() {
            return Err((
                "p10_link.cert_sha256",
                format!(
                    "{n}: a TLS link pins the peer's certificate: cert_sha256 = \"<64 hex digits>\" (its SHA-256) \
                     or key_sha256 = \"<64 hex digits>\" (its public key's), as `ircd pin <cert.pem>` prints them"
                ),
            ));
        }
        if !tls && !(cert_sha256.is_empty() && key_sha256.is_empty()) {
            let field = if cert_sha256.is_empty() {
                "p10_link.key_sha256"
            } else {
                "p10_link.cert_sha256"
            };
            return Err((field, format!("{n}: only with tls = true")));
        }
        if !tls && e.allow_plaintext != Some(true) {
            return Err((
                "p10_link.allow_plaintext",
                format!(
                    "{n}: tls = false sends the link password and all traffic in the clear; set allow_plaintext = true to mean it"
                ),
            ));
        }
        let positive = |field: &'static str, v: Option<u64>, default: u64| match v {
            Some(0) => Err((field, format!("{n}: must be greater than 0"))),
            Some(v) => Ok(v),
            None => Ok(default),
        };
        let ping = positive(
            "p10_link.ping_freq_secs",
            e.ping_freq_secs,
            DEFAULT_PING_FREQ_SECS,
        )?;
        let connect = positive(
            "p10_link.connect_freq_secs",
            e.connect_freq_secs,
            DEFAULT_CONNECT_FREQ_SECS,
        )?;
        let sendq = match e.sendq {
            Some(0) => return Err(("p10_link.sendq", format!("{n}: must be greater than 0"))),
            Some(v) => v,
            None => DEFAULT_SENDQ,
        };
        let password = read_password(node_path, &e.password_file)
            .map_err(|why| ("p10_link.password_file", format!("{n}: {why}")))?;
        out.push(P10LinkConfig {
            name: e.name,
            address: e.address,
            accept_from,
            password,
            tls,
            cert_sha256,
            key_sha256,
            ping_freq: Duration::from_secs(ping),
            autoconnect,
            connect_freq: Duration::from_secs(connect),
            sendq,
        });
    }
    Ok(out)
}

/// The pins of one kind of link `n` (`field`), lowercased: at most `MAX_PINS` (the network config's bound), each 64
/// hex digits, none twice.
fn link_pins(
    n: &str,
    field: &'static str,
    pins: &[String],
) -> Result<Vec<String>, (&'static str, String)> {
    use ircu3_core::netconfig::{MAX_PINS, pin_ok};
    if pins.len() > MAX_PINS {
        return Err((
            field,
            format!("{n}: {} pins, at most {MAX_PINS}", pins.len()),
        ));
    }
    let mut out: Vec<String> = Vec::with_capacity(pins.len());
    for p in pins {
        let pin = p.to_ascii_lowercase();
        if !pin_ok(&pin) {
            return Err((field, format!("{n}: {p:?} must be 64 hex digits")));
        }
        if out.contains(&pin) {
            return Err((field, format!("{n}: {p:?} is listed twice")));
        }
        out.push(pin);
    }
    Ok(out)
}

/// The password in `file` (relative to node.toml's directory): its first line, owner-only, 1..=[`PASSWDLEN`] bytes
/// without control characters.
fn read_password(node_path: &Path, file: &Path) -> Result<String, String> {
    let path = match node_path.parent() {
        Some(dir) if file.is_relative() => dir.join(file),
        _ => file.to_path_buf(),
    };
    let shown = path.display();
    match super::loose_mode(&path) {
        Ok(Some(mode)) => {
            return Err(format!(
                "{shown} is accessible by group or others (mode {mode:o}); chmod 600 it"
            ));
        }
        Ok(None) => {}
        Err(e) => return Err(format!("{shown}: cannot read: {e}")),
    }
    let text = std::fs::read_to_string(&path).map_err(|e| format!("{shown}: cannot read: {e}"))?;
    let line = text.lines().next().unwrap_or("");
    if line.is_empty() {
        return Err(format!("{shown}: empty; the first line is the password"));
    }
    if line.len() > PASSWDLEN {
        return Err(format!(
            "{shown}: the password must be at most {PASSWDLEN} bytes (ircu2's PASSWDLEN)"
        ));
    }
    if line.chars().any(char::is_control) {
        return Err(format!("{shown}: the password has control characters"));
    }
    Ok(line.to_string())
}

#[cfg(test)]
mod tests;
