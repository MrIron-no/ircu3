use super::*;
use proptest::prelude::*;
use std::net::{Ipv4Addr, Ipv6Addr};

// ---- alphabet and integers: ircu2 ircd/numnicks.c:102-107 (convert2y), :151-159 (inttobase64) ----

#[test]
fn alphabet_is_ircu2_convert2y() {
    // ircu2 ircd/numnicks.c:102-107.
    assert_eq!(
        ALPHABET,
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789[]"
    );
}

#[test]
fn encode_fixed_width_golden() {
    // inttobase64 (ircu2 ircd/numnicks.c:151-159) writes exactly `count` digits, most significant first.
    assert_eq!(encode(0, 2), "AA");
    assert_eq!(encode(1, 2), "AB");
    assert_eq!(encode(63, 2), "A]");
    assert_eq!(encode(64, 2), "BA");
    assert_eq!(encode(4095, 2), "]]");
    assert_eq!(encode(0, 3), "AAA");
    assert_eq!(encode(262_143, 3), "]]]");
    // Higher bits than `count` digits hold are dropped, as inttobase64 does.
    assert_eq!(encode(4096, 2), "AA");
}

#[test]
fn decode_golden() {
    // base64toint (ircu2 ircd/numnicks.c:136-144).
    assert_eq!(decode("AA"), Some(0));
    assert_eq!(decode("AB"), Some(1));
    assert_eq!(decode("]]"), Some(4095));
    assert_eq!(decode("]]]"), Some(262_143));
    assert_eq!(decode("B]AAAB"), Some(0x7f00_0001));
}

#[test]
fn decode_refuses_characters_outside_the_alphabet() {
    // ircu2 maps them to 0 (convert2n, ircd/numnicks.c:110-129); the border refuses them instead, so a garbled
    // numeric can never alias a real one.
    assert_eq!(decode("A:"), None);
    assert_eq!(decode("A "), None);
    assert_eq!(decode(""), None);
    assert_eq!(decode("A_"), None);
    assert_eq!(decode("ABCDEFG"), None, "more than 32 bits");
}

// ---- server and client numerics ----

#[test]
fn server_numeric_parse_and_display() {
    // Server numerics are two characters, 0..4095 (P11.md §2.2; NN_MAX_SERVER, ircu2 ircd/numnicks.c:71).
    let n = ServerNumeric::parse("AB").expect("AB");
    assert_eq!(n.value(), 1);
    assert_eq!(n.to_string(), "AB");
    assert_eq!(
        ServerNumeric::new(4095).map(|n| n.to_string()),
        Some("]]".to_string())
    );
    assert_eq!(ServerNumeric::new(4096), None);
    // The legacy one-character form (ircu 2.10.00-2.10.10) decodes: P11.md §1.2, ircu2 ircd/parse.c:1159-1162.
    assert_eq!(ServerNumeric::parse("B").map(|n| n.value()), Some(1));
    assert_eq!(ServerNumeric::parse("ABC"), None);
}

#[test]
fn client_numeric_parse_and_display() {
    // YYXXX (P11.md §2.3): server AB, client AAC.
    let n = ClientNumeric::parse("ABAAC").expect("ABAAC");
    assert_eq!(n.server.value(), 1);
    assert_eq!(n.client, 2);
    assert_eq!(n.to_string(), "ABAAC");
    // The legacy Y + XX form (SetRemoteNumNick, ircu2 ircd/numnicks.c:333-338).
    let legacy = ClientNumeric::parse("BAC").expect("BAC");
    assert_eq!(legacy.server.value(), 1);
    assert_eq!(legacy.client, 2);
    // Display is always the full five-character form.
    assert_eq!(legacy.to_string(), "ABAAC");
    assert_eq!(ClientNumeric::parse("ABAA"), None);
    assert_eq!(ClientNumeric::parse("ABAAAA"), None);
}

/// Core's opaque numbers (`ircu3_core::p10`) and the wire numerics are the same values: `AF` is 5, `AFAAB` is server
/// 5, client 1; out-of-range core values have no wire form.
#[test]
fn numerics_convert_to_and_from_core() {
    use ircu3_core::p10 as core;
    let s = ServerNumeric::parse("AF").expect("AF");
    assert_eq!(s.core(), core::ServerNumeric(5));
    assert_eq!(ServerNumeric::from_core(core::ServerNumeric(5)), Some(s));
    assert_eq!(ServerNumeric::from_core(core::ServerNumeric(4096)), None);
    let c = ClientNumeric::parse("AFAAB").expect("AFAAB");
    assert_eq!(c.core(), (core::ServerNumeric(5), core::ClientNumeric(1)));
    assert_eq!(
        ClientNumeric::from_core(core::ServerNumeric(5), core::ClientNumeric(1)),
        Some(c)
    );
    assert_eq!(
        ClientNumeric::from_core(core::ServerNumeric(5), core::ClientNumeric(262_144)),
        None
    );
}

#[test]
fn capacity_mask_from_max_clients() {
    // SetYXXCapacity (ircu2 ircd/numnicks.c:269-296): the next power of two at least 16, minus one.
    assert_eq!(capacity_mask(0), 15);
    assert_eq!(capacity_mask(16), 15);
    assert_eq!(capacity_mask(17), 31);
    assert_eq!(capacity_mask(262_144), 262_143);
    assert_eq!(capacity_mask(1_000_000), 262_143, "capped at NN_MAX_CLIENT");
    assert_eq!(encode(capacity_mask(262_144), 3), "]]]");
}

#[test]
fn server_yxx_with_capacity() {
    // SERVER's `<YYXXX>` field (ircu2 ircd/numnicks.c:243-253 SetServerYXX; P11.md §4.3).
    let (num, mask) = parse_server_yxx("AB]]]").expect("5 chars");
    assert_eq!(num.value(), 1);
    assert_eq!(mask, 262_143);
    let (num, mask) = parse_server_yxx("AFAD]").expect("5 chars");
    assert_eq!(num.to_string(), "AF");
    assert_eq!(mask, 255);
    // The legacy 3-character form: one numeric character and a two-character mask.
    let (num, mask) = parse_server_yxx("B]]").expect("3 chars");
    assert_eq!(num.value(), 1);
    assert_eq!(mask, 4095);
    assert_eq!(parse_server_yxx("AB]]"), None);
    assert_eq!(
        format_server_yxx(ServerNumeric::new(1).expect("1"), 262_143),
        "AB]]]"
    );
}

// ---- IP addresses: ircu2 ircd/numnicks.c:444-532; P11.md §2.4 table "verified against iptobase64()" ----

fn v4(s: &str) -> IpAddr {
    IpAddr::V4(s.parse::<Ipv4Addr>().expect("v4"))
}

fn v6(s: &str) -> IpAddr {
    IpAddr::V6(s.parse::<Ipv6Addr>().expect("v6"))
}

#[test]
fn ip_golden_table_encode() {
    // P11.md §2.4 worked examples.
    assert_eq!(encode_ip(v4("127.0.0.1")), "B]AAAB");
    assert_eq!(encode_ip(v4("192.0.2.5")), "DAAAIF");
    assert_eq!(encode_ip(v6("2001:db8::1")), "CABA24_AAB");
    assert_eq!(encode_ip(v6("2001:db8:15::")), "CABA24AAV_");
    assert_eq!(encode_ip(v6("::1")), "_AAB");
    assert_eq!(encode_ip(v6("::")), "_");
    assert_eq!(encode_ip(v6("2002:c000:205::1")), "CACMAAAIF_AAB");
    // An IPv4-mapped address is IPv4 (irc_in_addr_is_ipv4, ircu2 include/res.h:141; iptobase64 :446-448).
    assert_eq!(encode_ip(v6("::ffff:127.0.0.1")), "B]AAAB");
    // Unknown address: all zero, six characters (P11.md §2.4; base64toip keeps 0.0.0.0, numnicks.c:504-510).
    assert_eq!(encode_ip(v4("0.0.0.0")), "AAAAAA");
}

#[test]
fn ip_golden_table_decode() {
    assert_eq!(decode_ip("B]AAAB"), Some(v4("127.0.0.1")));
    assert_eq!(decode_ip("DAAAIF"), Some(v4("192.0.2.5")));
    assert_eq!(decode_ip("CABA24_AAB"), Some(v6("2001:db8::1")));
    assert_eq!(decode_ip("CABA24AAV_"), Some(v6("2001:db8:15::")));
    assert_eq!(decode_ip("_AAB"), Some(v6("::1")));
    assert_eq!(decode_ip("_"), Some(v6("::")));
    assert_eq!(decode_ip("CACMAAAIF_AAB"), Some(v6("2002:c000:205::1")));
    // An all-zero six-character value stays 0.0.0.0 (ircu2 ircd/numnicks.c:506-507).
    assert_eq!(decode_ip("AAAAAA"), Some(v4("0.0.0.0")));
    // The full 24-character form without compression.
    assert_eq!(
        decode_ip("CABA24AABAACAADAAEAAFAAG"),
        Some(v6("2001:db8:1:2:3:4:5:6"))
    );
}

#[test]
fn ip_decode_refuses_malformed_values() {
    for bad in [
        // More than eight groups: 27 characters, and 24 plus a `_` with more.
        "CABA24AABAACAADAAEAAFAAGAAH",
        "CABA24AABAACAADAAEAAFAAG_AAB",
        // Seven groups and no `_`: too short to be an address.
        "CABA24AABAACAADAAEAAF",
        // Groups on both sides of `_` filling all eight: nothing left to compress.
        "CABA24AABAACAADAAE_AAFAAG",
        // A truncated group before or after the `_`, or of the whole value.
        "CABA2_AAB",
        "CABA24_AA",
        "CABA24AABAACAADAAEAAFAA",
        "CABA2",
        // A group above 0xFFFF, a character outside the alphabet, a second `_`.
        "]]]A24_AAB",
        "CAB!24_AAB",
        "CABA24_AAB_AAC",
        "",
    ] {
        assert_eq!(decode_ip(bad), None, "{bad:?}");
    }
}

#[test]
fn ip_ties_compress_the_first_zero_run() {
    // Only one run is compressed; with two runs of equal length the first wins (P11.md §2.4; the strict `>` in
    // ircu2 ircd/numnicks.c:468-479).
    assert_eq!(encode_ip(v6("1:0:0:1:2:0:0:3")), "AAB_AABAACAAAAAAAAD");
    assert_eq!(
        decode_ip("AAB_AABAACAAAAAAAAD"),
        Some(v6("1:0:0:1:2:0:0:3"))
    );
}

#[test]
fn ip_longest_zero_run_is_compressed_even_after_a_shorter_one() {
    let ip = v6("1:0:1:0:0:0:1:1");
    let enc = encode_ip(ip);
    assert_eq!(enc, "AABAAAAAB_AABAAB");
    assert_eq!(decode_ip(&enc), Some(ip));
}

#[test]
fn ip_encoder_does_not_copy_ircu2_run_counter_quirk() {
    // ircu2's iptobase64 (ircd/numnicks.c:466-474) does not reset its zero-run counter at a non-zero segment that
    // ends a run no longer than the best so far. For 1:0:1:0:1:0:0:1 it picks max_start 4 (a non-zero segment) and
    // emits "AABAAAAABAAA_AAB", which base64toip (518-523) decodes as 1:0:1:0:0:0:0:1. The border encodes the true
    // longest run, which every base64toip decodes back to the address.
    let ip = v6("1:0:1:0:1:0:0:1");
    let enc = encode_ip(ip);
    assert_eq!(enc, "AABAAAAABAAAAAB_AAB");
    assert_eq!(decode_ip(&enc), Some(ip));
    // ircu2's own output for the address decodes exactly as base64toip does.
    assert_eq!(decode_ip("AABAAAAABAAA_AAB"), Some(v6("1:0:1:0:0:0:0:1")));
}

#[test]
fn decode_ip_refuses_malformed() {
    assert_eq!(decode_ip(""), None);
    assert_eq!(decode_ip("B]AAA"), None, "5 characters");
    assert_eq!(decode_ip("__"), None, "two compressed runs");
    assert_eq!(
        decode_ip("AABAAC"),
        Some(v4("0.4.0.2")),
        "6 characters is always IPv4"
    );
    assert_eq!(decode_ip("AABAAC_AAD_"), None);
    assert_eq!(
        decode_ip("AABAACAAD"),
        None,
        "9 characters without `_` is not 8 groups"
    );
    assert_eq!(decode_ip("AB:AAAA"), None);
    // `_` standing for no zero group at all (8 groups already present) is refused.
    assert_eq!(decode_ip("AABAACAADAAEAAFAAGAAHAAI_"), None);
}

#[test]
fn ip_from_mesh_string() {
    // `User.ip` is text; "" (unknown) becomes AAAAAA (p10-border.md §3 "IP").
    assert_eq!(encode_ip_str(""), "AAAAAA");
    assert_eq!(encode_ip_str("not an ip"), "AAAAAA");
    assert_eq!(encode_ip_str("127.0.0.1"), "B]AAAB");
    assert_eq!(encode_ip_str("2001:db8::1"), "CABA24_AAB");
}

proptest! {
    #[test]
    fn prop_int_round_trip(v in 0u32..262_144) {
        prop_assert_eq!(decode(&encode(v, 3)), Some(v));
    }

    #[test]
    fn prop_server_numeric_round_trip(v in 0u16..4096) {
        let n = ServerNumeric::new(v).expect("in range");
        prop_assert_eq!(ServerNumeric::parse(&n.to_string()), Some(n));
    }

    #[test]
    fn prop_client_numeric_round_trip(s in 0u16..4096, c in 0u32..262_144) {
        let n = ClientNumeric::new(ServerNumeric::new(s).expect("s"), c).expect("c");
        prop_assert_eq!(ClientNumeric::parse(&n.to_string()), Some(n));
    }

    #[test]
    fn prop_ipv4_round_trip(raw in any::<u32>()) {
        let ip = IpAddr::V4(Ipv4Addr::from(raw));
        let enc = encode_ip(ip);
        prop_assert_eq!(enc.len(), 6);
        prop_assert_eq!(decode_ip(&enc), Some(ip));
    }

    #[test]
    fn prop_ipv6_round_trip(segs in proptest::collection::vec(prop_oneof![Just(0u16), any::<u16>()], 8)) {
        let mut a = [0u16; 8];
        a.copy_from_slice(&segs);
        let ip6 = Ipv6Addr::new(a[0], a[1], a[2], a[3], a[4], a[5], a[6], a[7]);
        let ip = IpAddr::V6(ip6);
        let enc = encode_ip(ip);
        let expect = match ip6.to_ipv4_mapped() {
            Some(m) => IpAddr::V4(m),
            None if is_compat_v4(&a) => IpAddr::V4(Ipv4Addr::from(
                (u32::from(a[6]) << 16) | u32::from(a[7]),
            )),
            None => ip,
        };
        prop_assert_eq!(decode_ip(&enc), Some(expect));
    }
}

/// ircu2's `irc_in_addr_is_ipv4` (include/res.h:141-144) also takes `::a.b.c.d` with a non-zero seventh segment
/// (IPv4-compatible) as IPv4.
fn is_compat_v4(a: &[u16; 8]) -> bool {
    a[..6].iter().all(|s| *s == 0) && a[6] != 0
}
