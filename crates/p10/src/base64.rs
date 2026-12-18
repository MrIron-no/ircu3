//! P10 base64: numerics and IP addresses (ircu2 `ircd/numnicks.c`; P11.md §2).
//!
//! The alphabet maps `A` to 0 and `]` to 63. Server numerics are two digits (0..4095), client numerics three
//! (0..262143), written together as `YYXXX`. IPv4 addresses are six digits; IPv6 addresses are eight three-digit
//! groups with the longest run of zero groups replaced by one `_`.
//!
//! Decoding is strict where ircu2 is lenient: a character outside the alphabet makes the value invalid (ircu2 reads
//! it as 0), so a garbled numeric can never alias a real one.

use std::fmt;

use ircu3_core::p10::{ClientNumeric as CoreClient, ServerNumeric as CoreServer};
use serde::{Deserialize, Serialize};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// ircu2 `convert2y` (`ircd/numnicks.c:102-107`).
pub const ALPHABET: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789[]";
/// `NN_MAX_SERVER`: number of server numerics.
pub const MAX_SERVERS: u16 = 4096;
/// `NN_MAX_CLIENT`: number of client numerics per server.
pub const MAX_CLIENTS: u32 = 262_144;
/// What [`encode_ip`] writes for an unknown address.
pub const UNKNOWN_IP: &str = "AAAAAA";

/// The value of one alphabet character.
fn digit(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'[' => Some(62),
        b']' => Some(63),
        _ => None,
    }
}

/// `inttobase64`: the low `width * 6` bits of `v` as exactly `width` digits, most significant first.
pub fn encode(v: u32, width: usize) -> String {
    let mut out = vec![b'A'; width];
    let mut v = u64::from(v);
    for slot in out.iter_mut().rev() {
        *slot = ALPHABET[(v & 63) as usize];
        v >>= 6;
    }
    out.into_iter().map(char::from).collect()
}

/// `base64toint`, strict: `None` for an empty string, a character outside the alphabet or more than 32 bits.
pub fn decode(s: &str) -> Option<u32> {
    if s.is_empty() || s.len() > 6 {
        return None;
    }
    let mut v: u64 = 0;
    for c in s.bytes() {
        v = (v << 6) | u64::from(digit(c)?);
    }
    u32::try_from(v).ok()
}

/// A server numeric, 0..4095.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ServerNumeric(u16);

impl ServerNumeric {
    /// `None` above 4095.
    pub fn new(v: u16) -> Option<ServerNumeric> {
        (v < MAX_SERVERS).then_some(ServerNumeric(v))
    }

    /// Two characters, or the legacy one-character form (P11.md §1.2).
    pub fn parse(s: &str) -> Option<ServerNumeric> {
        match s.len() {
            1 | 2 => ServerNumeric::new(u16::try_from(decode(s)?).ok()?),
            _ => None,
        }
    }

    pub fn value(self) -> u16 {
        self.0
    }

    /// The same numeric as core's opaque number (`ircu3_core::p10::ServerNumeric`).
    pub fn core(self) -> CoreServer {
        CoreServer(self.0)
    }

    /// Core's number as a wire numeric; `None` above 4095.
    pub fn from_core(n: CoreServer) -> Option<ServerNumeric> {
        ServerNumeric::new(n.0)
    }
}

impl fmt::Display for ServerNumeric {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&encode(u32::from(self.0), 2))
    }
}

/// A client numeric: its server and the client part, 0..262143.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct ClientNumeric {
    pub server: ServerNumeric,
    pub client: u32,
}

impl ClientNumeric {
    /// `None` when `client` is above 262143.
    pub fn new(server: ServerNumeric, client: u32) -> Option<ClientNumeric> {
        (client < MAX_CLIENTS).then_some(ClientNumeric { server, client })
    }

    /// `YYXXX`, or the legacy `YXX` (`SetRemoteNumNick`, `ircd/numnicks.c:333-338`).
    pub fn parse(s: &str) -> Option<ClientNumeric> {
        let (server, client) = match s.len() {
            5 => (s.get(..2)?, s.get(2..)?),
            3 => (s.get(..1)?, s.get(1..)?),
            _ => return None,
        };
        ClientNumeric::new(ServerNumeric::parse(server)?, decode(client)?)
    }

    /// The same numeric as core's opaque numbers: the server and the client part (`ircu3_core::p10`).
    pub fn core(self) -> (CoreServer, CoreClient) {
        (self.server.core(), CoreClient(self.client))
    }

    /// Core's numbers as a wire numeric; `None` when either is out of range.
    pub fn from_core(server: CoreServer, client: CoreClient) -> Option<ClientNumeric> {
        ClientNumeric::new(ServerNumeric::from_core(server)?, client.0)
    }
}

impl fmt::Display for ClientNumeric {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}{}", self.server, encode(self.client, 3))
    }
}

/// `SetYXXCapacity` (`ircd/numnicks.c:269-296`): the capacity mask for `max_clients`, the next power of two of at
/// least 16, minus one, capped at `NN_MAX_CLIENT - 1`.
pub fn capacity_mask(max_clients: u32) -> u32 {
    let mut n: u32 = 16;
    while n < max_clients && n < MAX_CLIENTS {
        n <<= 1;
    }
    n - 1
}

/// SERVER's numeric field: `YY` plus a three-digit capacity mask, or the legacy `Y` plus two digits
/// (`SetServerYXX`, `ircd/numnicks.c:243-253`).
pub fn parse_server_yxx(s: &str) -> Option<(ServerNumeric, u32)> {
    let (num, mask) = match s.len() {
        5 => (s.get(..2)?, s.get(2..)?),
        3 => (s.get(..1)?, s.get(1..)?),
        _ => return None,
    };
    Some((ServerNumeric::parse(num)?, decode(mask)?))
}

/// SERVER's numeric field, five characters.
pub fn format_server_yxx(num: ServerNumeric, mask: u32) -> String {
    format!("{num}{}", encode(mask, 3))
}

/// ircu2 `irc_in_addr_is_ipv4` (`include/res.h:141-144`) on 16-bit segments: IPv4-mapped (`::ffff:a.b.c.d`) or
/// IPv4-compatible with a non-zero seventh segment.
fn segments_ipv4(s: &[u16; 8]) -> Option<Ipv4Addr> {
    let low_zero = s[..5].iter().all(|x| *x == 0);
    if low_zero && ((s[5] == 0 && s[6] != 0) || s[5] == 0xffff) {
        Some(Ipv4Addr::from((u32::from(s[6]) << 16) | u32::from(s[7])))
    } else {
        None
    }
}

/// `iptobase64` (ircu2 `ircd/numnicks.c:444-497`): IPv4 (and IPv4-mapped)
/// as six digits; IPv6 as eight three-digit groups with the longest run of zero groups (the first on a tie) written
/// as `_`. Unlike ircu2 the longest run is always the true one (see the quirk test).
pub fn encode_ip(ip: IpAddr) -> String {
    let segs = match ip {
        IpAddr::V4(v4) => return encode(u32::from(v4), 6),
        IpAddr::V6(v6) => v6.segments(),
    };
    if let Some(v4) = segments_ipv4(&segs) {
        return encode(u32::from(v4), 6);
    }
    // The longest run of zero segments, the first on a tie.
    let (mut best_start, mut best_len) = (0usize, 0usize);
    let mut i = 0;
    while i < 8 {
        if segs[i] == 0 {
            let start = i;
            while i < 8 && segs[i] == 0 {
                i += 1;
            }
            if i - start > best_len {
                best_start = start;
                best_len = i - start;
            }
        } else {
            i += 1;
        }
    }
    let mut out = String::with_capacity(25);
    let mut i = 0;
    while i < 8 {
        if best_len > 0 && i == best_start {
            out.push('_');
            i += best_len;
        } else {
            out.push_str(&encode(u32::from(segs[i]), 3));
            i += 1;
        }
    }
    out
}

/// [`encode_ip`] of a mesh `User.ip` string; anything that is not an address (`""` for unknown) is
/// [`UNKNOWN_IP`].
pub fn encode_ip_str(ip: &str) -> String {
    ip.parse::<IpAddr>()
        .map(encode_ip)
        .unwrap_or_else(|_| UNKNOWN_IP.to_string())
}

/// `base64toip` (ircu2 `ircd/numnicks.c:500-532`), strict: six characters are IPv4 (all zero stays `0.0.0.0`);
/// otherwise three-digit groups with at most one `_` standing for at least one zero group, eight groups in all.
/// `None` for anything else.
pub fn decode_ip(s: &str) -> Option<IpAddr> {
    if s.len() == 6 {
        return Some(IpAddr::V4(Ipv4Addr::from(decode(s)?)));
    }
    let (head, tail) = match s.split_once('_') {
        Some((h, t)) => (h, Some(t)),
        None => (s, None),
    };
    let groups = |part: &str| -> Option<Vec<u16>> {
        if !part.len().is_multiple_of(3) {
            return None;
        }
        part.as_bytes()
            .chunks(3)
            .map(|c| u16::try_from(decode(std::str::from_utf8(c).ok()?)?).ok())
            .collect()
    };
    let head = groups(head)?;
    let mut segs = [0u16; 8];
    match tail {
        None => {
            if head.len() != 8 {
                return None;
            }
            segs.copy_from_slice(&head);
        }
        Some(tail) => {
            let tail = groups(tail)?;
            if head.len() + tail.len() >= 8 {
                return None;
            }
            segs[..head.len()].copy_from_slice(&head);
            segs[8 - tail.len()..].copy_from_slice(&tail);
        }
    }
    let v6 = Ipv6Addr::new(
        segs[0], segs[1], segs[2], segs[3], segs[4], segs[5], segs[6], segs[7],
    );
    Some(IpAddr::V6(v6))
}

#[cfg(test)]
mod tests;
