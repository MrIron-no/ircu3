//! WHO's second parameter (IRCu's `m_who.c`): match selectors, WHOX fields (`%…`) and the query type, plus the IP
//! helpers the `i` selector and the `%i` field need (`ircd_string.c` `ircd_ntoa`, `ipmask_parse`, `match.c`
//! `ipmask_check`).

use std::net::{IpAddr, Ipv6Addr};

/// `FEAT_HIDDEN_IP`'s default: the address WHOX `%i` shows when the real one is not known here (a remote user whose IP is not known here) or is hidden.
pub(crate) const HIDDEN_IP: &str = "127.0.0.1";

/// WHOX fields (`whocmds.h` `WHO_FIELD_*`); a 354 reply shows them in this order.
pub(crate) mod field {
    pub(crate) const QTY: u16 = 1;
    pub(crate) const CHA: u16 = 2;
    pub(crate) const UID: u16 = 4;
    pub(crate) const NIP: u16 = 8;
    pub(crate) const HOS: u16 = 16;
    pub(crate) const SER: u16 = 32;
    pub(crate) const NIC: u16 = 64;
    pub(crate) const FLA: u16 = 128;
    pub(crate) const DIS: u16 = 256;
    pub(crate) const REN: u16 = 512;
    pub(crate) const IDL: u16 = 1024;
    pub(crate) const ACC: u16 = 2048;
    pub(crate) const OPL: u16 = 4096;
}

/// Which user fields a WHO mask is matched against (IRCu's `matchsel`), and the `o`, `d` and `x` selectors (IRCu's
/// `bitsel`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub(crate) struct WhoSelect {
    pub(crate) nick: bool,
    pub(crate) user: bool,
    pub(crate) host: bool,
    /// `i`: the IP address (local users only: remote addresses are not known here).
    pub(crate) ip: bool,
    pub(crate) server: bool,
    pub(crate) realname: bool,
    pub(crate) account: bool,
    /// `o`: only users the asker sees as operators (IRCu's `WHOSELECT_OPER` and `SeeOper`).
    pub(crate) oper: bool,
    /// `d`: list the delayed (`+D`) members of a channel too (IRCu's `WHOSELECT_DELAY`).
    pub(crate) delay: bool,
    /// `x`: an operator's extra visibility (IRCu's `WHOSELECT_EXTRA`); WHO keeps it only for an operator holding
    /// `WHOX`.
    pub(crate) extra: bool,
    /// `e`: the real user name and host in the user and host fields (ircu2 PR #98's `WHOSELECT_REAL`); WHO keeps it
    /// only for an operator holding `WHOX`.
    pub(crate) real: bool,
}

impl WhoSelect {
    /// Some user field is selected for matching (IRCu's non-zero `matchsel`).
    pub(crate) fn matches_any(&self) -> bool {
        self.nick
            || self.user
            || self.host
            || self.ip
            || self.server
            || self.realname
            || self.account
    }
}

/// The parsed second parameter of WHO: `[<selectors>][%<fields>[,<querytype>]]`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct WhoArgs {
    pub(crate) sel: WhoSelect,
    /// [`field`] bits; 0 is the default `352` reply.
    pub(crate) fields: u16,
    /// IRCu's counter: the characters after `%` (known or not), or 7 for the default reply; WHO's output budget is
    /// `2048 / (counter + 4)`.
    pub(crate) counter: i64,
    /// The query type of the `t` field: at most three leading digits of what follows the `,`.
    pub(crate) qrt: Option<String>,
}

impl WhoArgs {
    /// IRCu's parse of `parv[2]` (`m_who.c`): selectors up to `%` or `,` (including `o`, `d` and `x`); then field
    /// letters up to `,`; then the query type, kept only with the `t` field. No match selector selects nick, user,
    /// host and server.
    pub(crate) fn parse(flags: &str) -> WhoArgs {
        let b = flags.as_bytes();
        let mut i = 0;
        let mut next = || {
            let ch = b.get(i).copied().unwrap_or(0);
            i += 1;
            ch
        };
        let mut sel = WhoSelect::default();
        let mut ch;
        loop {
            ch = next();
            if ch == 0 || ch == b'%' || ch == b',' {
                break;
            }
            match ch.to_ascii_lowercase() {
                b'o' => sel.oper = true,
                b'd' => sel.delay = true,
                b'x' => sel.extra = true,
                b'e' => sel.real = true,
                b'n' => sel.nick = true,
                b'u' => sel.user = true,
                b'h' => sel.host = true,
                b'i' => sel.ip = true,
                b's' => sel.server = true,
                b'r' => sel.realname = true,
                b'a' => sel.account = true,
                _ => {}
            }
        }
        let (mut fields, mut counter) = (0u16, 0i64);
        if ch == b'%' {
            loop {
                ch = next();
                if ch == 0 || ch == b',' {
                    break;
                }
                counter += 1;
                fields |= match ch.to_ascii_lowercase() {
                    b'c' => field::CHA,
                    b'd' => field::DIS,
                    b'f' => field::FLA,
                    b'h' => field::HOS,
                    b'i' => field::NIP,
                    b'l' => field::IDL,
                    b'n' => field::NIC,
                    b'r' => field::REN,
                    b's' => field::SER,
                    b't' => field::QTY,
                    b'u' => field::UID,
                    b'a' => field::ACC,
                    b'o' => field::OPL,
                    _ => 0,
                };
            }
        }
        let rest = (ch != 0).then(|| &flags[i.min(flags.len())..]);
        if !sel.matches_any() {
            sel.nick = true;
            sel.user = true;
            sel.host = true;
            sel.server = true;
        }
        if fields == 0 {
            counter = 7;
        }
        let qrt = rest.filter(|_| fields & field::QTY != 0).map(|r| {
            r.bytes()
                .take(3)
                .take_while(u8::is_ascii_digit)
                .map(char::from)
                .collect()
        });
        WhoArgs {
            sel,
            fields,
            counter,
            qrt,
        }
    }
}

/// An address as IRCu's `struct irc_in_addr`: eight 16-bit words, IPv4 mapped as `::ffff:a.b.c.d`.
pub(crate) type InAddr = [u16; 8];

pub(crate) fn in_addr(ip: IpAddr) -> InAddr {
    match ip {
        IpAddr::V4(v4) => v4.to_ipv6_mapped().segments(),
        IpAddr::V6(v6) => v6.segments(),
    }
}

/// IRCu's `irc_in_addr_is_ipv4`: mapped (`::ffff:0:0/96`) or compatible (`::/96` but not `::` or `::1`-like zero
/// high word).
fn is_ipv4(a: &InAddr) -> bool {
    a[..5].iter().all(|w| *w == 0) && ((a[5] == 0 && a[6] != 0) || a[5] == 0xffff)
}

/// IRCu's `ircd_ntoa`: dotted quad for IPv4; IPv6 in lower-case hex with the longest run of zero words after the
/// first one written `::` (never at the start, so the text never begins with `:`), ported with its quirks.
pub(crate) fn ircd_ntoa(ip: IpAddr) -> String {
    let a = in_addr(ip);
    if is_ipv4(&a) {
        return format!(
            "{}.{}.{}.{}",
            a[6] >> 8,
            a[6] & 0xff,
            a[7] >> 8,
            a[7] & 0xff
        );
    }
    let (mut max_start, mut max_zeros, mut curr_zeros) = (1usize, 0usize, 0usize);
    let mut ii = 1;
    while ii < 8 {
        if a[ii] == 0 {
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
        out.push_str(&format!("{:x}", a[ii]));
        if ii < 7 {
            out.push(':');
        }
        ii += 1;
    }
    out
}

/// IRCu's `ircd_aton_ip4` with bits: dotted decimal, `a.b.*` wildcards (8 bits per given octet) or `/bits`.
fn aton_ip4(input: &[u8]) -> Option<(u32, u8)> {
    if input.first() == Some(&b'.') {
        return None;
    }
    let (mut dots, mut pos, mut part, mut ip, mut bits) = (0u32, 0usize, 0u32, 0u32, 32u32);
    let at = |p: usize| input.get(p).copied().unwrap_or(0);
    loop {
        match at(pos) {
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
                if at(pos) == b'.' {
                    return None;
                }
                ip |= part << (32 - 8 * dots);
                part = 0;
                if at(pos) == b'*' {
                    while at(pos) == b'*' || at(pos) == b'.' {
                        pos += 1;
                    }
                    if at(pos) != 0 {
                        return None;
                    }
                    return Some((ip, u8::try_from(dots * 8).ok()?));
                }
            }
            b'/' => {
                if !at(pos + 1).is_ascii_digit() {
                    return None;
                }
                bits = 0;
                pos += 1;
                while at(pos).is_ascii_digit() {
                    bits = bits * 10 + u32::from(at(pos) - b'0');
                    if bits > 32 {
                        return None;
                    }
                    pos += 1;
                }
                break;
            }
            d @ b'0'..=b'9' => {
                part = part * 10 + u32::from(d - b'0');
                if part > 255 {
                    return None;
                }
                pos += 1;
            }
            _ => return None,
        }
    }
    ip |= part << (24 - 8 * dots.min(3));
    Some((ip, u8::try_from(bits).ok()?))
}

/// IRCu's `ipmask_parse` for WHO's `i` selector: `*` (everything), IPv4 as [`aton_ip4`], or an IPv6 address with an
/// optional `/bits`. IRCu's further IPv6 forms (trailing `*`, embedded IPv4) are not accepted here.
pub(crate) fn ipmask_parse(mask: &str) -> Option<(InAddr, u8)> {
    let colon = mask.find(':');
    let dot = mask.find('.');
    if colon.is_some_and(|c| dot.is_none_or(|d| d > c)) {
        let (addr, bits) = match mask.split_once('/') {
            Some((a, b)) if !b.is_empty() && b.bytes().all(|c| c.is_ascii_digit()) => {
                (a, b.parse::<u8>().ok().filter(|b| *b <= 128)?)
            }
            Some(_) => return None,
            None => (mask, 128),
        };
        let v6: Ipv6Addr = addr.parse().ok()?;
        return Some((v6.segments(), bits));
    }
    if dot.is_some() || mask.contains('/') {
        let (ip, bits) = aton_ip4(mask.as_bytes())?;
        let mapped = std::net::Ipv4Addr::from(ip).to_ipv6_mapped().segments();
        return Some((mapped, bits + 96));
    }
    let stars = mask.bytes().take_while(|b| *b == b'*').count();
    (stars > 0 && stars == mask.len()).then_some(([0; 8], 0))
}

/// IRCu's `ipmask_check`: the first `bits` bits of `addr` and `mask` agree.
pub(crate) fn ipmask_check(addr: &InAddr, mask: &InAddr, bits: u8) -> bool {
    let mut bits = u32::from(bits);
    for k in 0..8 {
        if bits < 16 {
            return bits == 0 || (addr[k] ^ mask[k]) >> (16 - bits) == 0;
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

#[cfg(test)]
mod tests {
    use super::*;

    fn ip(s: &str) -> IpAddr {
        s.parse().expect("ip")
    }

    #[test]
    fn selectors_fields_and_query_type() {
        let a = WhoArgs::parse("");
        assert!(a.sel.nick && a.sel.user && a.sel.host && a.sel.server);
        assert!(!(a.sel.ip || a.sel.realname || a.sel.account || a.sel.oper));
        assert_eq!((a.fields, a.counter, a.qrt.clone()), (0, 7, None));

        let a = WhoArgs::parse("nR%tcnF,123456");
        assert!(a.sel.nick && a.sel.realname && !a.sel.user);
        assert_eq!(a.fields, field::QTY | field::CHA | field::NIC | field::FLA);
        assert_eq!(a.counter, 4);
        assert_eq!(a.qrt.as_deref(), Some("123"));

        // Unknown field letters count for the budget; the query type is kept only with `t`.
        let a = WhoArgs::parse("%nzz,42");
        assert_eq!((a.fields, a.counter, a.qrt.clone()), (field::NIC, 3, None));
        assert_eq!(WhoArgs::parse("%t,x1").qrt.as_deref(), Some(""));
        assert_eq!(WhoArgs::parse("%t").qrt, None);
        // `%` with no known field is the default reply.
        let a = WhoArgs::parse("o%");
        assert!(a.sel.oper && a.sel.nick);
        assert_eq!((a.fields, a.counter), (0, 7));
        // Selectors stop at `,`.
        assert!(!WhoArgs::parse(",r").sel.realname);
        assert!(WhoArgs::parse("i").sel.ip && !WhoArgs::parse("i").sel.nick);
    }

    #[test]
    fn ntoa_is_ircu_shaped() {
        assert_eq!(ircd_ntoa(ip("192.0.2.7")), "192.0.2.7");
        assert_eq!(ircd_ntoa(ip("::ffff:10.1.2.3")), "10.1.2.3");
        assert_eq!(ircd_ntoa(ip("::1")), "0::1");
        assert_eq!(ircd_ntoa(ip("2001:db8::1")), "2001:db8::1");
        assert_eq!(ircd_ntoa(ip("2001:db8:0:0:1:0:0:1")), "2001:db8::1:0:0:1");
        assert_eq!(ircd_ntoa(ip("fe80::")), "fe80::");
        assert_eq!(ircd_ntoa(ip("1:2:3:4:5:6:7:8")), "1:2:3:4:5:6:7:8");
    }

    #[test]
    fn ipmasks_parse_and_match() {
        let addr = in_addr(ip("192.0.2.7"));
        for (mask, hit) in [
            ("192.0.2.7", true),
            ("192.0.2.8", false),
            ("192.0.2.0/24", true),
            ("192.0.3.0/24", false),
            ("192.0.*", true),
            ("193.*", false),
            ("*", true),
            ("192.0.0.0/8", true),
        ] {
            let (m, bits) = ipmask_parse(mask).unwrap_or_else(|| panic!("{mask}"));
            assert_eq!(ipmask_check(&addr, &m, bits), hit, "{mask}");
        }
        for bad in [
            "alice",
            "1.2.3",
            "1..2.3.4",
            "300.1.1.1",
            "1.2.3.4/33",
            "a*",
            "::1/200",
        ] {
            assert_eq!(ipmask_parse(bad), None, "{bad}");
        }
        let (m, bits) = ipmask_parse("2001:db8::/32").expect("v6");
        assert!(ipmask_check(&in_addr(ip("2001:db8::5")), &m, bits));
        assert!(!ipmask_check(&in_addr(ip("2001:db9::5")), &m, bits));
    }
}
