//! HAProxy PROXY protocol header parser (`proxy = "yes"` listeners), as ircu2's `feat/proxy-protocol` branch
//! (`ircd/proxy_protocol.c`) parses it.
//!
//! Two wire formats are accepted at the very start of a connection, told apart by their first byte:
//!
//! - **v1** (text): one line of at most [`V1_MAX`] bytes including CRLF,
//!   `PROXY <TCP4|TCP6> <src> <dst> <sport> <dport>\r\n`, fields separated by exactly one space. `<src>` must be a
//!   plain address of the family the protocol names; ports are decimal 0..=65535. `PROXY UNKNOWN` and any other shape
//!   are refused.
//! - **v2** (binary): the 12-byte signature, then version/command (high nibble 2; low nibble 0 LOCAL, 1 PROXY),
//!   family/protocol (high nibble 1 INET, 2 INET6; low nibble 1 STREAM), then the big-endian 16-bit length of the
//!   address block. LOCAL ignores the address block (a proxy's own health check: the connection keeps its socket
//!   address). PROXY needs STREAM over INET or INET6. TLVs after the addresses are skipped, never read. A header
//!   longer than [`HEADER_MAX`] is refused.
//!
//! An unspecified source (`0.0.0.0`, `::`, `::ffff:0.0.0.0`) is refused in both formats. The parser is fed everything
//! received so far and answers [`Parse::NeedMore`] until it can decide; the answer never changes as more bytes of the
//! same header arrive, so every byte seen while it needs more belongs to the header.

use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

/// Longest header read (ircu2 `PROXY_HDR_MAX`): a v2 header announcing more is refused.
pub const HEADER_MAX: usize = 1024;
/// Longest v1 line including CRLF (ircu2 `PROXY_V1_MAX`, the protocol's limit).
pub const V1_MAX: usize = 107;
/// The fixed part of a v2 header: signature, version/command, family/protocol, length.
const V2_HDR_LEN: usize = 16;
/// The v2 signature.
const V2_SIG: [u8; 12] = *b"\r\n\r\n\0\r\nQUIT\n";
/// The v1 prefix.
const V1_PREFIX: &[u8] = b"PROXY ";

/// A complete header.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Header {
    /// The client's address (`Proxy`), or none (v2 `LOCAL`: keep the socket's address).
    pub source: Option<(IpAddr, u16)>,
    /// The header's length: the bytes to consume before the client's own stream starts.
    pub len: usize,
}

/// What the bytes so far say.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Parse {
    /// A valid prefix of a header that is not complete yet.
    NeedMore,
    /// Not a header this server accepts (the reason, for logs).
    Invalid(&'static str),
    Done(Header),
}

/// Parses a PROXY header from the start of `buf` (everything received so far).
pub fn parse(buf: &[u8]) -> Parse {
    let Some(&first) = buf.first() else {
        return Parse::NeedMore;
    };
    if first == V2_SIG[0] {
        let n = buf.len().min(V2_SIG.len());
        if buf[..n] != V2_SIG[..n] {
            return Parse::Invalid("not a PROXY header");
        }
        if buf.len() < V2_SIG.len() {
            return Parse::NeedMore;
        }
        return parse_v2(buf);
    }
    let n = buf.len().min(V1_PREFIX.len());
    if buf[..n] != V1_PREFIX[..n] {
        return Parse::Invalid("not a PROXY header");
    }
    if buf.len() < V1_PREFIX.len() {
        return Parse::NeedMore;
    }
    parse_v1(buf)
}

/// Whether `ip` may stand for a client: not unspecified (also not as an IPv4-mapped address).
fn source_ok(ip: IpAddr) -> bool {
    !ip.to_canonical().is_unspecified()
}

/// A decimal port of 1 to 5 digits, at most 65535.
fn port(field: &str) -> Option<u16> {
    if field.is_empty() || field.len() > 5 || !field.bytes().all(|b| b.is_ascii_digit()) {
        return None;
    }
    field.parse().ok()
}

fn parse_v1(buf: &[u8]) -> Parse {
    let lim = buf.len().min(V1_MAX);
    let Some(end) = buf[..lim].windows(2).position(|w| w == b"\r\n") else {
        return if buf.len() >= V1_MAX {
            Parse::Invalid("PROXY v1 line too long")
        } else {
            Parse::NeedMore
        };
    };
    let Ok(line) = std::str::from_utf8(&buf[..end]) else {
        return Parse::Invalid("PROXY v1 line is not text");
    };
    // Exactly six non-empty fields separated by single spaces.
    let fields: Vec<&str> = line.split(' ').collect();
    if fields.len() != 6 || fields.iter().any(|f| f.is_empty()) {
        return Parse::Invalid("malformed PROXY v1 line");
    }
    let v4 = match fields[1] {
        "TCP4" => true,
        "TCP6" => false,
        "UNKNOWN" => return Parse::Invalid("PROXY UNKNOWN"),
        _ => return Parse::Invalid("unsupported PROXY v1 protocol"),
    };
    let src: IpAddr = match (v4, fields[2]) {
        (true, s) => match s.parse::<Ipv4Addr>() {
            Ok(a) => IpAddr::V4(a),
            Err(_) => return Parse::Invalid("bad PROXY v1 source address"),
        },
        (false, s) => match s.parse::<Ipv6Addr>() {
            // An IPv4-mapped address is IPv4, not the TCP6 the line names.
            Ok(a) if a.to_ipv4_mapped().is_none() => IpAddr::V6(a),
            _ => return Parse::Invalid("bad PROXY v1 source address"),
        },
    };
    if !source_ok(src) {
        return Parse::Invalid("unspecified PROXY source address");
    }
    let (Some(sport), Some(_dport)) = (port(fields[4]), port(fields[5])) else {
        return Parse::Invalid("bad PROXY v1 port");
    };
    Parse::Done(Header {
        source: Some((src, sport)),
        len: end + 2,
    })
}

fn parse_v2(buf: &[u8]) -> Parse {
    if buf.len() < V2_HDR_LEN {
        return Parse::NeedMore;
    }
    let ver = buf[12] >> 4;
    let cmd = buf[12] & 0x0f;
    let family = buf[13] >> 4;
    let proto = buf[13] & 0x0f;
    let addr_len = usize::from(u16::from_be_bytes([buf[14], buf[15]]));
    if ver != 2 || cmd > 1 {
        return Parse::Invalid("unsupported PROXY v2 version or command");
    }
    let len = V2_HDR_LEN + addr_len;
    if len > HEADER_MAX {
        return Parse::Invalid("PROXY v2 header too long");
    }
    if buf.len() < len {
        return Parse::NeedMore;
    }
    if cmd == 0 {
        return Parse::Done(Header { source: None, len });
    }
    if proto != 1 {
        return Parse::Invalid("PROXY v2 protocol is not STREAM");
    }
    let addrs = &buf[V2_HDR_LEN..len];
    let source = match family {
        1 if addr_len >= 12 => {
            let ip = Ipv4Addr::new(addrs[0], addrs[1], addrs[2], addrs[3]);
            (IpAddr::V4(ip), u16::from_be_bytes([addrs[8], addrs[9]]))
        }
        2 if addr_len >= 36 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&addrs[..16]);
            let ip = IpAddr::V6(Ipv6Addr::from(octets)).to_canonical();
            (ip, u16::from_be_bytes([addrs[32], addrs[33]]))
        }
        1 | 2 => return Parse::Invalid("PROXY v2 address block too short"),
        _ => return Parse::Invalid("unsupported PROXY v2 address family"),
    };
    if !source_ok(source.0) {
        return Parse::Invalid("unspecified PROXY source address");
    }
    Parse::Done(Header {
        source: Some(source),
        len,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v2(cmd: u8, fam: u8, addrs: &[u8]) -> Vec<u8> {
        let mut b = V2_SIG.to_vec();
        b.push(0x20 | cmd);
        b.push(fam);
        b.extend_from_slice(&u16::try_from(addrs.len()).expect("len").to_be_bytes());
        b.extend_from_slice(addrs);
        b
    }

    fn inet(src: [u8; 4], sport: u16) -> Vec<u8> {
        let mut a = src.to_vec();
        a.extend_from_slice(&[192, 0, 2, 1]);
        a.extend_from_slice(&sport.to_be_bytes());
        a.extend_from_slice(&6667u16.to_be_bytes());
        a
    }

    fn done(p: Parse) -> Header {
        match p {
            Parse::Done(h) => h,
            other => panic!("not done: {other:?}"),
        }
    }

    fn invalid(p: Parse) {
        assert!(matches!(p, Parse::Invalid(_)), "{p:?}");
    }

    #[test]
    fn v1_tcp4_and_tcp6() {
        let line = b"PROXY TCP4 198.51.100.7 192.0.2.1 40000 6667\r\nNICK x\r\n";
        let h = done(parse(line));
        assert_eq!(h.source, Some(("198.51.100.7".parse().expect("ip"), 40000)));
        assert_eq!(&line[h.len..], b"NICK x\r\n", "only the header is consumed");
        let h = done(parse(b"PROXY TCP6 2001:db8::7 2001:db8::1 1 6697\r\n"));
        assert_eq!(h.source, Some(("2001:db8::7".parse().expect("ip"), 1)));
    }

    #[test]
    fn v1_needs_more_until_the_crlf() {
        let line = b"PROXY TCP4 198.51.100.7 192.0.2.1 40000 6667\r\n";
        for n in 0..line.len() {
            assert_eq!(parse(&line[..n]), Parse::NeedMore, "prefix of {n}");
        }
        done(parse(line));
    }

    #[test]
    fn v1_refusals() {
        for bad in [
            &b"PROXY UNKNOWN\r\n"[..],
            b"PROXY UNKNOWN ffff:: ffff:: 1 2\r\n",
            b"PROXY TCP5 1.2.3.4 1.2.3.5 1 2\r\n",
            b"PROXY TCP4 1.2.3.4  1.2.3.5 1 2\r\n",
            b"PROXY TCP4 1.2.3.4 1.2.3.5 1 2 3\r\n",
            b"PROXY TCP4 1.2.3.4 1.2.3.5 1\r\n",
            b"PROXY TCP4 2001:db8::1 1.2.3.5 1 2\r\n",
            b"PROXY TCP6 1.2.3.4 2001:db8::1 1 2\r\n",
            b"PROXY TCP6 ::ffff:1.2.3.4 2001:db8::1 1 2\r\n",
            b"PROXY TCP4 1.2.3.0/24 1.2.3.5 1 2\r\n",
            b"PROXY TCP4 0.0.0.0 1.2.3.5 1 2\r\n",
            b"PROXY TCP6 :: 2001:db8::1 1 2\r\n",
            b"PROXY TCP4 1.2.3.4 1.2.3.5 65536 2\r\n",
            b"PROXY TCP4 1.2.3.4 1.2.3.5 -1 2\r\n",
            b"PROXY TCP4 1.2.3.4 1.2.3.5 000001 2\r\n",
            b"NICK foo\r\n",
            b"\x16\x03\x01\x02\x00",
            b"GET / HTTP/1.1\r\n",
            b"proxy TCP4 1.2.3.4 1.2.3.5 1 2\r\n",
        ] {
            invalid(parse(bad));
        }
    }

    #[test]
    fn v1_without_crlf_in_107_bytes_is_refused() {
        let mut long = b"PROXY TCP6 ".to_vec();
        long.resize(V1_MAX, b'1');
        invalid(parse(&long));
        assert_eq!(parse(&long[..V1_MAX - 1]), Parse::NeedMore);
    }

    #[test]
    fn v2_inet_and_inet6_with_tlvs() {
        let mut addrs = inet([203, 0, 113, 9], 5555);
        addrs.extend_from_slice(&[0x04, 0x00, 0x01, 0xAA]); // a TLV, skipped
        let mut b = v2(1, 0x11, &addrs);
        b.extend_from_slice(b"\x16\x03\x01");
        let h = done(parse(&b));
        assert_eq!(h.source, Some(("203.0.113.9".parse().expect("ip"), 5555)));
        assert_eq!(&b[h.len..], b"\x16\x03\x01", "the ClientHello stays");

        let mut a6 = "2001:db8::9"
            .parse::<Ipv6Addr>()
            .expect("ip")
            .octets()
            .to_vec();
        a6.extend_from_slice(&Ipv6Addr::LOCALHOST.octets());
        a6.extend_from_slice(&7u16.to_be_bytes());
        a6.extend_from_slice(&6697u16.to_be_bytes());
        let h = done(parse(&v2(1, 0x21, &a6)));
        assert_eq!(h.source, Some(("2001:db8::9".parse().expect("ip"), 7)));
    }

    #[test]
    fn v2_local_keeps_the_socket_address() {
        let b = v2(0, 0x00, &[]);
        assert_eq!(
            parse(&b),
            Parse::Done(Header {
                source: None,
                len: 16
            })
        );
        // LOCAL skips whatever address block it carries.
        let h = done(parse(&v2(0, 0x11, &inet([0, 0, 0, 0], 0))));
        assert_eq!(
            h,
            Header {
                source: None,
                len: 28
            }
        );
    }

    #[test]
    fn v2_needs_more_until_complete() {
        let b = v2(1, 0x11, &inet([203, 0, 113, 9], 1));
        for n in 0..b.len() {
            assert_eq!(parse(&b[..n]), Parse::NeedMore, "prefix of {n}");
        }
        done(parse(&b));
    }

    #[test]
    fn v2_refusals() {
        // Unsupported family (UNIX, UNSPEC under PROXY), DGRAM, short blocks, zero source, bad version/command.
        invalid(parse(&v2(1, 0x31, &[0; 216])));
        invalid(parse(&v2(1, 0x00, &[])));
        invalid(parse(&v2(1, 0x12, &inet([203, 0, 113, 9], 1))));
        invalid(parse(&v2(1, 0x11, &[1, 2, 3, 4])));
        invalid(parse(&v2(1, 0x21, &[0; 20])));
        invalid(parse(&v2(1, 0x11, &inet([0, 0, 0, 0], 1))));
        invalid(parse(&v2(1, 0x21, &[0; 36])));
        let mut mapped_zero = Ipv4Addr::UNSPECIFIED.to_ipv6_mapped().octets().to_vec();
        mapped_zero.extend_from_slice(&[0; 20]);
        invalid(parse(&v2(1, 0x21, &mapped_zero)));
        let mut b = v2(1, 0x11, &inet([203, 0, 113, 9], 1));
        b[12] = 0x11; // version 1
        invalid(parse(&b));
        b[12] = 0x22; // command 2
        invalid(parse(&b));
        // A broken signature.
        let mut b = v2(1, 0x11, &inet([203, 0, 113, 9], 1));
        b[7] = b'X';
        invalid(parse(&b));
        invalid(parse(b"\r\n\r\nX"));
    }

    #[test]
    fn v2_over_1024_bytes_is_refused_at_once() {
        let mut b = V2_SIG.to_vec();
        b.extend_from_slice(&[0x21, 0x11]);
        b.extend_from_slice(&u16::try_from(HEADER_MAX - 15).expect("len").to_be_bytes());
        invalid(parse(&b));
        // Exactly 1024 bytes is fine.
        let addrs = {
            let mut a = inet([203, 0, 113, 9], 1);
            a.resize(HEADER_MAX - 16, 0);
            a
        };
        assert_eq!(done(parse(&v2(1, 0x11, &addrs))).len, HEADER_MAX);
    }
}
