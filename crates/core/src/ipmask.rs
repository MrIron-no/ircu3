//! IRCu's IP addresses and masks, without the standard library's network types (the core does no I/O):
//! `ipmask_parse` and `ircd_aton_ip4` (ircu2 `ircd_string.c` 481-680), `ipmask_check` (`match.c` 855-867),
//! `ircd_ntoa_r` (`ircd_string.c` 383-450) and `irc_in_addr_is_ipv4` (`res.h` 141-144).
//!
//! An address is IRCu's `struct irc_in_addr`: eight 16-bit words, here in host order. An IPv4 address is held
//! IPv4-mapped (`::ffff:a.b.c.d`), as IRCu stores IPv4 clients, so an IPv4 mask (`a.b.c.0/24` becomes
//! `::ffff:a.b.c.0/120`) matches them and matching is family-blind, as in IRCu.

use serde::{Deserialize, Serialize};

/// IRCu's `struct irc_in_addr`: eight 16-bit words, host order.
pub type IrcAddr = [u16; 8];

/// A parsed IP mask: IRCu's `(irc_in_addr, bits)` pair (a ban's `address`/`addrbits`, a G-line's
/// `gl_addr`/`gl_bits`). `bits` counts from the top of the 128-bit address (an IPv4 `/24` is 120).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub struct IpMask {
    pub addr: IrcAddr,
    pub bits: u8,
}

impl IpMask {
    /// `ipmask_check(addr, self.addr, self.bits)`.
    pub fn contains(&self, addr: &IrcAddr) -> bool {
        ipmask_check(addr, &self.addr, self.bits)
    }
}

/// The byte at `i`, `0` past the end (C's terminating NUL).
fn at(input: &[u8], i: usize) -> u8 {
    input.get(i).copied().unwrap_or(0)
}

/// IRCu's `ircd_aton_ip4`: a dotted quad, `a.b.*` (bits = 8 per given part) or `a.b.c.d/bits` (a `/` only when
/// `want_bits`; trailing bytes after the bits are ignored, as in IRCu). Returns the address (host order), the bits
/// and the bytes used.
fn aton_ip4(input: &[u8], want_bits: bool) -> Option<(u32, u32, usize)> {
    if at(input, 0) == b'.' {
        return None;
    }
    let (mut dots, mut pos, mut part, mut ip, mut bits) = (0u32, 0usize, 0u32, 0u32, 32u32);
    loop {
        match at(input, pos) {
            0 => {
                if dots < 3 {
                    return None;
                }
                break;
            }
            b'.' => {
                dots += 1;
                if dots > 3 {
                    return None;
                }
                pos += 1;
                if at(input, pos) == b'.' {
                    return None;
                }
                ip |= part << (32 - 8 * dots);
                part = 0;
                if at(input, pos) == b'*' {
                    loop {
                        pos += 1;
                        if !matches!(at(input, pos), b'*' | b'.') {
                            break;
                        }
                    }
                    if at(input, pos) != 0 {
                        return None;
                    }
                    return Some((ip, dots * 8, pos));
                }
            }
            b'/' => {
                if !want_bits || !at(input, pos + 1).is_ascii_digit() {
                    return None;
                }
                bits = 0;
                loop {
                    pos += 1;
                    let c = at(input, pos);
                    if !c.is_ascii_digit() {
                        break;
                    }
                    bits = bits.saturating_mul(10).saturating_add(u32::from(c - b'0'));
                }
                if bits > 32 {
                    return None;
                }
                break;
            }
            c @ b'0'..=b'9' => {
                part = part * 10 + u32::from(c - b'0');
                pos += 1;
                if part > 255 {
                    return None;
                }
            }
            _ => return None,
        }
    }
    ip |= part << (24 - 8 * dots);
    Some((ip, bits, pos))
}

/// IRCu's `ipmask_parse` (with `pbits`): an IPv6 address or mask (`::`, an embedded IPv4 tail, `/bits`, a trailing
/// `*`), an IPv4 address or mask (`a.b.c.d`, `a.b.*`, `a.b.c.d/bits`, stored IPv4-mapped with 96 added to the bits)
/// or `*` (everything, 0 bits). Returns the mask and the bytes of `input` used (IRCu's return value, `0` meaning
/// failure becomes `None`); like IRCu, some forms ignore bytes after the bits. Input stops at a NUL, as a C string.
pub fn ipmask_parse(input: &str) -> Option<(IpMask, usize)> {
    let input = input.split('\0').next().unwrap_or_default().as_bytes();
    let colon_at = input.iter().position(|&b| b == b':');
    let dot_at = input.iter().position(|&b| b == b'.');
    if let Some(c) = colon_at
        && dot_at.is_none_or(|d| d > c)
    {
        return parse_v6(input);
    }
    if dot_at.is_some() || input.contains(&b'/') {
        let (ip4, bits, len) = aton_ip4(input, true)?;
        let mut addr = [0u16; 8];
        addr[5] = 0xffff;
        addr[6] = (ip4 >> 16) as u16;
        addr[7] = (ip4 & 0xffff) as u16;
        return Some((
            IpMask {
                addr,
                bits: (bits + 96) as u8,
            },
            len,
        ));
    }
    if at(input, 0) == b'*' {
        let mut pos = 0;
        loop {
            pos += 1;
            if at(input, pos) != b'*' {
                break;
            }
        }
        if at(input, pos) != 0 {
            return None;
        }
        return Some((
            IpMask {
                addr: [0; 8],
                bits: 0,
            },
            pos,
        ));
    }
    None
}

/// The IPv6 branch of `ipmask_parse` (Paul Vixie's `::` trick: parse as one `:`, remember where, shift the words
/// after it to the end).
fn parse_v6(input: &[u8]) -> Option<(IpMask, usize)> {
    let mut ip = [0u16; 8];
    let (mut part, mut pos, mut ii, mut colon) = (0u32, 0usize, 0usize, 8usize);
    let mut part_start = 0usize;
    let mut bits = 0u32;
    if at(input, 0) == b':' {
        if at(input, 1) != b':' || at(input, 2) == b':' {
            return None;
        }
        colon = 0;
        pos = 2;
        part_start = pos;
    }
    let mut finished = false;
    while ii < 8 {
        let c = at(input, pos);
        match c {
            b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F' => {
                let v = match c {
                    b'0'..=b'9' => c - b'0',
                    b'a'..=b'f' => c - b'a' + 10,
                    _ => c - b'A' + 10,
                };
                part = (part << 4) | u32::from(v);
                if part > 0xffff {
                    return None;
                }
                pos += 1;
            }
            b':' => {
                pos += 1;
                part_start = pos;
                if at(input, pos) == b'.' {
                    return None;
                }
                ip[ii] = part as u16;
                ii += 1;
                part = 0;
                if at(input, pos) == b':' {
                    if colon < 8 || ii == 8 {
                        return None;
                    }
                    colon = ii;
                    pos += 1;
                }
            }
            b'.' => {
                let (ip4, b4, len) = aton_ip4(input.get(part_start..).unwrap_or_default(), true)?;
                if ii > 6 {
                    return None;
                }
                ip[ii] = (ip4 >> 16) as u16;
                ip[ii + 1] = (ip4 & 0xffff) as u16;
                ii += 2;
                bits = b4 + 96;
                pos = part_start + len;
                finished = true;
                break;
            }
            b'/' => {
                if !at(input, pos + 1).is_ascii_digit() {
                    return None;
                }
                ip[ii] = part as u16;
                ii += 1;
                part = 0;
                loop {
                    pos += 1;
                    let d = at(input, pos);
                    if !d.is_ascii_digit() {
                        break;
                    }
                    part = part.saturating_mul(10).saturating_add(u32::from(d - b'0'));
                }
                if part > 128 {
                    return None;
                }
                bits = part;
                finished = true;
                break;
            }
            b'*' => {
                loop {
                    pos += 1;
                    if !matches!(at(input, pos), b'*' | b':') {
                        break;
                    }
                }
                if at(input, pos) != 0 || colon < 8 {
                    return None;
                }
                if part != 0 && ii < 8 {
                    ip[ii] = part as u16;
                    ii += 1;
                }
                return Some((
                    IpMask {
                        addr: ip,
                        bits: (ii * 16) as u8,
                    },
                    pos,
                ));
            }
            0 => {
                ip[ii] = part as u16;
                ii += 1;
                if colon == 8 && ii < 8 {
                    return None;
                }
                bits = 128;
                finished = true;
                break;
            }
            _ => return None,
        }
    }
    if !finished && at(input, pos) != 0 {
        return None;
    }
    if colon < 8 {
        for jj in 0..ii - colon {
            ip[7 - jj] = ip[ii - jj - 1];
        }
        for jj in 0..8 - ii {
            ip[colon + jj] = 0;
        }
    }
    Some((
        IpMask {
            addr: ip,
            bits: bits as u8,
        },
        pos,
    ))
}

/// One whole address (what a client connects from): `ipmask_parse` taking all of `text` as 128 bits, no `/` or `*`.
/// An IPv4 address comes back IPv4-mapped.
pub fn parse_addr(text: &str) -> Option<IrcAddr> {
    if text.contains(['/', '*', '\0']) {
        return None;
    }
    match ipmask_parse(text) {
        Some((m, len)) if len == text.len() && m.bits == 128 => Some(m.addr),
        _ => None,
    }
}

/// IRCu's `ipmask_check`: the top `bits` bits of `addr` and `mask` agree (`bits` 0 matches everything).
pub fn ipmask_check(addr: &IrcAddr, mask: &IrcAddr, bits: u8) -> bool {
    let mut bits = u32::from(bits);
    for k in 0..8 {
        if bits < 16 {
            return (u32::from(addr[k] ^ mask[k]) >> (16 - bits)) == 0;
        }
        if addr[k] != mask[k] {
            return false;
        }
        bits -= 16;
        if bits == 0 {
            return true;
        }
    }
    true
}

/// IRCu's `irc_in_addr_is_ipv4`: IPv4-mapped (`::ffff:a.b.c.d`) or IPv4-compatible (`::a.b.c.d`, not `::` or
/// `::0.0.x.y`).
pub fn is_ipv4(addr: &IrcAddr) -> bool {
    addr[..5].iter().all(|w| *w == 0) && ((addr[5] == 0 && addr[6] != 0) || addr[5] == 0xffff)
}

/// IRCu's `ircd_ntoa_r`: dotted quad for an IPv4 address, else lowercase hex words with the longest zero run after
/// the first word shown as `::` (IRCu's search starts at word 1 and does not always reset its run counter, so
/// `::1` prints as `0::1`; reproduced, since bans are matched against this text).
pub fn ntoa(addr: &IrcAddr) -> String {
    if is_ipv4(addr) {
        return format!(
            "{}.{}.{}.{}",
            addr[6] >> 8,
            addr[6] & 0xff,
            addr[7] >> 8,
            addr[7] & 0xff
        );
    }
    let (mut max_start, mut max_zeros, mut curr_zeros) = (1usize, 0usize, 0usize);
    let mut ii = 1;
    while ii < 8 {
        if addr[ii] == 0 {
            curr_zeros += 1;
        } else if curr_zeros > max_zeros {
            max_start = ii - curr_zeros;
            max_zeros = curr_zeros;
            curr_zeros = 0;
        }
        ii += 1;
    }
    if curr_zeros > max_zeros {
        max_start = ii - curr_zeros;
        max_zeros = curr_zeros;
    }
    let mut out = String::new();
    let mut ii = 0;
    while ii < 8 {
        if max_zeros > 0 && ii == max_start {
            out.push(':');
            ii += max_zeros;
            continue;
        }
        out.push_str(&format!("{:x}", addr[ii]));
        if ii < 7 {
            out.push(':');
        }
        ii += 1;
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v4(a: u8, b: u8, c: u8, d: u8) -> IrcAddr {
        [
            0,
            0,
            0,
            0,
            0,
            0xffff,
            u16::from(a) << 8 | u16::from(b),
            u16::from(c) << 8 | u16::from(d),
        ]
    }

    fn mask(s: &str) -> Option<(IrcAddr, u8)> {
        ipmask_parse(s).map(|(m, _)| (m.addr, m.bits))
    }

    #[test]
    fn ipv4_forms_parse_as_ircu() {
        assert_eq!(mask("1.2.3.4"), Some((v4(1, 2, 3, 4), 128)));
        assert_eq!(mask("10.0.0.0/8"), Some((v4(10, 0, 0, 0), 104)));
        assert_eq!(mask("10/8"), Some((v4(10, 0, 0, 0), 104)), "a short net");
        assert_eq!(mask("192.168.*"), Some((v4(192, 168, 0, 0), 112)));
        assert_eq!(mask("192.168.*.*"), Some((v4(192, 168, 0, 0), 112)));
        assert_eq!(mask("1.2.3.*"), Some((v4(1, 2, 3, 0), 120)));
        assert_eq!(mask("1.2.3.4/32"), Some((v4(1, 2, 3, 4), 128)));
        assert_eq!(mask("1.2.3.4/0"), Some((v4(1, 2, 3, 4), 96)));
        for bad in [
            "1.2.3",
            "1.2.3.4.5",
            "256.1.1.1",
            ".1.2.3",
            "1..2.3",
            "1.2.3.4/33",
            "1.2.3.4/",
            "1.2.*.4",
            "a.b.c.d",
            "1.2.3.4x",
        ] {
            assert_eq!(mask(bad), None, "{bad}");
        }
        // IRCu ignores what follows the bits.
        assert_eq!(
            ipmask_parse("1.2.3.0/24x").map(|(m, n)| (m.bits, n)),
            Some((120, 10))
        );
    }

    #[test]
    fn ipv6_forms_parse_as_ircu() {
        let full = [0x2001, 0xdb8, 0, 0, 0, 0, 0, 1];
        assert_eq!(mask("2001:db8::1"), Some((full, 128)));
        assert_eq!(mask("2001:DB8:0:0:0:0:0:1"), Some((full, 128)));
        assert_eq!(mask("::1"), Some(([0, 0, 0, 0, 0, 0, 0, 1], 128)));
        assert_eq!(mask("::"), Some(([0; 8], 128)));
        assert_eq!(
            mask("2001:db8::/32"),
            Some(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32))
        );
        assert_eq!(
            mask("2001:db8:*"),
            Some(([0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32))
        );
        assert_eq!(
            mask("::ffff:1.2.3.4"),
            Some((v4(1, 2, 3, 4), 128)),
            "mapped"
        );
        assert_eq!(
            mask("::1.2.3.4"),
            Some(([0, 0, 0, 0, 0, 0, 0x102, 0x304], 128)),
            "compatible"
        );
        assert_eq!(mask("::ffff:10.0.0.0/8"), Some((v4(10, 0, 0, 0), 104)));
        for bad in [
            ":1",
            ":::1",
            "1::2::3",
            "1:2:3",
            "12345::1",
            "2001:db8::/129",
            "g::1",
            "1:2:3:4:5:6:7:8:9",
            "1::2:*",
        ] {
            assert_eq!(mask(bad), None, "{bad}");
        }
    }

    #[test]
    fn star_alone_is_everything() {
        assert_eq!(mask("*"), Some(([0; 8], 0)));
        assert_eq!(mask("***"), Some(([0; 8], 0)));
        assert_eq!(mask("*x"), None);
        assert_eq!(mask("host.example"), None, "not a mask");
        assert_eq!(mask(""), None);
    }

    #[test]
    fn parse_addr_takes_whole_addresses_only() {
        assert_eq!(parse_addr("192.0.2.1"), Some(v4(192, 0, 2, 1)));
        assert_eq!(parse_addr("::ffff:192.0.2.1"), Some(v4(192, 0, 2, 1)));
        assert_eq!(
            parse_addr("2001:db8::1"),
            Some([0x2001, 0xdb8, 0, 0, 0, 0, 0, 1])
        );
        for bad in [
            "192.0.2.*",
            "192.0.2.0/24",
            "2001:db8::/32",
            "*",
            "",
            "host",
            "::1/128",
        ] {
            assert_eq!(parse_addr(bad), None, "{bad}");
        }
    }

    #[test]
    fn ipmask_check_matches_prefixes_family_blind() {
        let ip = v4(192, 0, 2, 77);
        let check = |m: &str| {
            let (mask, _) = ipmask_parse(m).expect("mask");
            mask.contains(&ip)
        };
        assert!(check("192.0.2.0/24"));
        assert!(check("192.0.2.64/26"));
        assert!(!check("192.0.2.0/26"));
        assert!(check("192.0.*"));
        assert!(
            check("::ffff:192.0.2.0/24"),
            "the bits of an IPv4 tail are IPv4 bits"
        );
        assert!(ipmask_parse("::ffff:192.0.2.0/120").is_none());
        assert!(check("*"));
        assert!(check("192.0.2.77"));
        assert!(!check("192.0.2.78"));
        assert!(!check("10.0.0.0/8"));
        let v6 = parse_addr("2001:db8:1::5").expect("addr");
        assert!(ipmask_check(&v6, &[0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 32));
        assert!(!ipmask_check(&v6, &[0x2001, 0xdb9, 0, 0, 0, 0, 0, 0], 32));
        assert!(ipmask_check(&v6, &[0x2001, 0xdb8, 0, 0, 0, 0, 0, 0], 31));
        assert!(ipmask_check(&v6, &[0; 8], 0));
        assert!(
            !ipmask_check(&v6, &ip, 3),
            "2001:… and ::ffff:… differ in the third bit"
        );
    }

    #[test]
    fn ntoa_prints_as_ircu() {
        assert_eq!(ntoa(&v4(192, 0, 2, 1)), "192.0.2.1");
        assert_eq!(ntoa(&[0, 0, 0, 0, 0, 0, 0x102, 0x304]), "1.2.3.4");
        assert_eq!(ntoa(&[0x2001, 0xdb8, 0, 0, 0, 0, 0, 1]), "2001:db8::1");
        assert_eq!(ntoa(&[0, 0, 0, 0, 0, 0, 0, 1]), "0::1", "IRCu's quirk");
        assert_eq!(
            ntoa(&[0x2001, 0xdb8, 1, 2, 3, 4, 5, 6]),
            "2001:db8:1:2:3:4:5:6"
        );
        assert_eq!(ntoa(&[0xfe80, 0, 0, 0, 1, 0, 0, 1]), "fe80::1:0:0:1");
    }

    #[test]
    fn is_ipv4_follows_res_h() {
        assert!(is_ipv4(&v4(1, 2, 3, 4)));
        assert!(is_ipv4(&[0, 0, 0, 0, 0, 0, 1, 0]));
        assert!(!is_ipv4(&[0, 0, 0, 0, 0, 0, 0, 1]));
        assert!(!is_ipv4(&[1, 0, 0, 0, 0, 0xffff, 1, 1]));
    }
}
