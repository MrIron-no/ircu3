use super::*;
use proptest::prelude::*;

fn line(prefix: Option<&str>, command: &str, params: &[&str]) -> Line {
    Line {
        prefix: prefix.map(str::to_string),
        command: command.to_string(),
        params: params.iter().map(|s| s.to_string()).collect(),
        trailing: false,
    }
}

fn ps(raw: &str) -> Line {
    parse_server(raw.as_bytes()).expect("parse")
}

// ---- parse_server: ircu2 ircd/parse.c:1063-1361 ----

#[test]
fn server_line_with_numeric_prefix() {
    // P11.md §16 example lines.
    assert_eq!(
        ps("AB N MrFoo 1 947957852 ~me myhost.example.net +ir foo:42 B]AAAB ABAAA :Mr Foo"),
        line(
            Some("AB"),
            "N",
            &[
                "MrFoo",
                "1",
                "947957852",
                "~me",
                "myhost.example.net",
                "+ir",
                "foo:42",
                "B]AAAB",
                "ABAAA",
                "Mr Foo"
            ]
        )
    );
    assert_eq!(ps("AF EB"), line(Some("AF"), "EB", &[]));
    assert_eq!(
        ps("ABAAA Q :Leaving"),
        line(Some("ABAAA"), "Q", &["Leaving"])
    );
}

#[test]
fn trailing_flag_records_the_colon() {
    assert!(ps("ABAAA Q :Leaving").trailing);
    assert!(!ps("ABAAA J #foobar 947957734").trailing);
    // An empty trailing parameter is kept (`A :` is an away with empty text; `ms_away` sees parc 2).
    assert_eq!(ps("ABAAA A :"), line(Some("ABAAA"), "A", &[""]));
}

#[test]
fn repeated_spaces_collapse_and_leading_spaces_are_skipped() {
    // "Never "FRANCE " again!!": parse.c:1331-1334 clears every blank.
    assert_eq!(
        ps("  AB   J   #a   5  "),
        line(Some("AB"), "J", &["#a", "5"])
    );
}

#[test]
fn at_most_fifteen_parameters_the_last_keeps_the_rest() {
    // MAXPARA 15 (include/msg.h:36); parse.c:1350-1352 stops splitting and leaves the rest in the last parameter.
    let raw = "AB X 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17";
    let l = ps(raw);
    assert_eq!(l.params.len(), 15);
    assert_eq!(l.params[14], "15 16 17");
}

#[test]
fn numeric_reply_keeps_target_and_raw_rest() {
    // parse.c:1239-1251 and :1344-1345: a numeric has two parameters, the destination and the rest (its colon kept
    // for do_numeric).
    assert_eq!(
        ps("AB 311 ACAAB Foo ~foo host.example.net * :Foo Bar"),
        line(
            Some("AB"),
            "311",
            &["ACAAB", "Foo ~foo host.example.net * :Foo Bar"]
        )
    );
}

#[test]
fn tags_are_skipped() {
    // ircu2 main parses a tag block before the prefix (parse.c:1080-1086); P10 never needs one.
    assert_eq!(
        ps("@time=2026-09-04T11:42:03.000Z ABAAA P #test :hello"),
        line(Some("ABAAA"), "P", &["#test", "hello"])
    );
}

#[test]
fn line_terminators_are_stripped() {
    assert_eq!(ps("AF EB\r\n"), line(Some("AF"), "EB", &[]));
    assert_eq!(ps("AF EB\n"), line(Some("AF"), "EB", &[]));
}

#[test]
fn server_line_errors() {
    assert_eq!(parse_server(b""), Err(WireError::Empty));
    assert_eq!(parse_server(b"   "), Err(WireError::Empty));
    // A prefix with no command: parse.c:1212-1218 ("Empty message").
    assert_eq!(parse_server(b"AB"), Err(WireError::NoCommand));
    assert_eq!(parse_server(b"AB   "), Err(WireError::NoCommand));
    assert_eq!(
        parse_server(b"AB 000 x"),
        Err(WireError::BadNumeric),
        "parse.c:1242-1247"
    );
}

#[test]
fn over_long_body_is_cut_at_510_bytes() {
    // A server link's input is cut, not refused (server_dopacket); BUFSIZE 512 includes CRLF (ircd_defs.h:98).
    let raw = format!("ABAAA P #c :{}", "x".repeat(600));
    let l = ps(&raw);
    assert_eq!(l.prefix.as_deref(), Some("ABAAA"));
    assert_eq!(l.params[1].len(), 510 - "ABAAA P #c :".len());
}

/// NUL, CR and LF inside a line become blanks (ircu2 ends a line at CR or LF and a C string at NUL), so no field of a
/// parsed line (realname, away, topic, reason, …) carries them.
#[test]
fn nul_cr_and_lf_inside_a_line_become_blanks() {
    let l = ps("AF N x 1 1 u h +i AAAAAA AFAAA :real\0na\rme\nx");
    assert_eq!(l.params.last().map(String::as_str), Some("real na me x"));
    let l = parse_unregistered(b"ERROR :bad\0\rthing").expect("parse");
    assert_eq!(l.params, ["bad  thing"]);
    // A middle parameter is split there.
    let l = ps("ABAAA A a\0b :away");
    assert_eq!(l.params, ["a", "b", "away"]);
}

#[test]
fn invalid_utf8_is_replaced() {
    // As crates/irc's line codec: text is decoded lossily.
    let l = parse_server(b"ABAAA P #c :caf\xe9").expect("parse");
    assert_eq!(l.params[1], "caf\u{fffd}");
}

// ---- parse_unregistered: PASS / SERVER / ERROR before registration have no prefix ----

#[test]
fn unregistered_lines_have_no_prefix() {
    assert_eq!(
        parse_unregistered(b"PASS :secret").expect("pass"),
        line(None, "PASS", &["secret"])
    );
    assert_eq!(
        parse_unregistered(
            b"SERVER hub.example.net 1 947901540 947958150 J10 AFAD] +h :Example hub"
        )
        .expect("server"),
        line(
            None,
            "SERVER",
            &[
                "hub.example.net",
                "1",
                "947901540",
                "947958150",
                "J10",
                "AFAD]",
                "+h",
                "Example hub"
            ]
        )
    );
    // A textual prefix is allowed and kept with its colon so callers can refuse it.
    assert_eq!(
        parse_unregistered(b":x ERROR :Closing Link").expect("error"),
        line(Some(":x"), "ERROR", &["Closing Link"])
    );
}

// ---- formatting ----

#[test]
fn format_golden() {
    let mut l = line(Some("ABAAA"), "Q", &["Leaving"]);
    l.trailing = true;
    assert_eq!(l.to_wire().expect("fmt"), "ABAAA Q :Leaving");
    // A last parameter needing a colon gets one even without the flag.
    assert_eq!(
        line(Some("AB"), "P", &["#c", "a b"])
            .to_wire()
            .expect("fmt"),
        "AB P #c :a b"
    );
    assert_eq!(
        line(Some("AB"), "A", &[""]).to_wire().expect("fmt"),
        "AB A :"
    );
    assert_eq!(
        line(Some("AB"), "A", &[":x"]).to_wire().expect("fmt"),
        "AB A ::x"
    );
    assert_eq!(line(Some("AF"), "EB", &[]).to_wire().expect("fmt"), "AF EB");
    assert_eq!(
        line(None, "PASS", &["secret"]).to_wire().expect("fmt"),
        "PASS secret"
    );
}

#[test]
fn format_refuses_what_would_not_parse_back() {
    assert_eq!(
        line(Some("AB"), "P", &["a b", "x"]).to_wire(),
        Err(WireError::BadParam)
    );
    assert_eq!(
        line(Some("AB"), "P", &["", "x"]).to_wire(),
        Err(WireError::BadParam)
    );
    assert_eq!(
        line(Some("AB"), "P", &[":a", "x"]).to_wire(),
        Err(WireError::BadParam)
    );
    assert_eq!(
        line(Some("AB"), "P", &["#c", "a\r\nAB SQ x"]).to_wire(),
        Err(WireError::BadParam)
    );
    assert_eq!(
        line(Some("AB"), "P", &["#c", "a\0"]).to_wire(),
        Err(WireError::BadParam)
    );
    assert_eq!(
        line(Some("A B"), "P", &["#c"]).to_wire(),
        Err(WireError::BadPrefix)
    );
    assert_eq!(
        line(Some("AB"), "", &[]).to_wire(),
        Err(WireError::NoCommand)
    );
    let long = "x".repeat(600);
    assert_eq!(
        line(Some("AB"), "P", &["#c", &long]).to_wire(),
        Err(WireError::TooLong)
    );
    let mut sixteen: Vec<String> = (0..16).map(|i| i.to_string()).collect();
    sixteen[15] = "last".into();
    let l = Line {
        prefix: Some("AB".into()),
        command: "X".into(),
        params: sixteen,
        trailing: false,
    };
    assert_eq!(l.to_wire(), Err(WireError::TooManyParams));
}

#[test]
fn truncate_text_cuts_at_a_char_boundary() {
    assert_eq!(truncate_bytes("héllo", 2), "h");
    assert_eq!(truncate_bytes("héllo", 3), "hé");
    assert_eq!(truncate_bytes("abc", 10), "abc");
    assert_eq!(sanitize_text("a\r\nb\0c"), "a  b c");
}

// ---- framing ----

#[test]
fn framer_splits_lines_across_reads() {
    let mut f = Framer::default();
    let got = f.push(b"AB EB\r\nAB E");
    assert_eq!(got, vec![b"AB EB".to_vec()]);
    let got = f.push(b"A\nAB G x\r\n");
    assert_eq!(got, vec![b"AB EA".to_vec(), b"AB G x".to_vec()]);
    assert!(f.push(b"\r\n\r\n").is_empty(), "empty lines are dropped");
}

#[test]
fn framer_cuts_overlong_lines() {
    let mut f = Framer::default();
    let mut data = vec![b'x'; MAX_LINE_BYTES + 100];
    data.extend_from_slice(b"\nAB EB\n");
    let got = f.push(&data);
    assert_eq!(got.len(), 2);
    assert_eq!(got[0].len(), MAX_LINE_BYTES);
    assert_eq!(got[1], b"AB EB".to_vec());
}

proptest! {
    #[test]
    fn prop_format_parse_round_trip(
        prefix in "[A-Za-z0-9\\[\\]]{2}([A-Za-z0-9\\[\\]]{3})?",
        command in "[A-Z]{1,2}",
        middles in proptest::collection::vec("[!-9;-~][!-~]{0,8}", 0..8),
        last in proptest::option::of("[ -~]{0,30}"),
    ) {
        let mut params = middles;
        if let Some(l) = last { params.push(l); }
        let l = Line { prefix: Some(prefix), command, params, trailing: false };
        let wire = l.to_wire().expect("format");
        prop_assert_eq!(parse_server(wire.as_bytes()).expect("parse"), l);
    }
}
