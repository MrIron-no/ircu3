use super::*;
use proptest::prelude::*;

fn p(raw: &str) -> IrcLine {
    parse(raw.as_bytes()).expect("parse")
}

fn line(prefix: Option<&str>, command: &str, params: &[&str]) -> IrcLine {
    IrcLine {
        tags: BTreeMap::new(),
        prefix: prefix.map(str::to_string),
        command: command.to_string(),
        params: params.iter().map(|s| s.to_string()).collect(),
        trailing: Trailing::Auto,
    }
}

fn fmt(l: &IrcLine) -> String {
    String::from_utf8(l.format().expect("format")).expect("utf8")
}

// ---- parse golden cases ----

#[test]
fn parse_bare_command() {
    assert_eq!(p("QUIT"), line(None, "QUIT", &[]));
}

#[test]
fn parse_crlf_and_lf_terminators() {
    assert_eq!(p("PING :x\r\n"), line(None, "PING", &["x"]));
    assert_eq!(p("PING :x\n"), line(None, "PING", &["x"]));
    assert_eq!(p("PING :x\r"), line(None, "PING", &["x"]));
}

#[test]
fn parse_middle_and_trailing_params() {
    assert_eq!(
        p("PRIVMSG #chan :hello there"),
        line(None, "PRIVMSG", &["#chan", "hello there"])
    );
    assert_eq!(
        p("USER guest 0 * :Real Name"),
        line(None, "USER", &["guest", "0", "*", "Real Name"])
    );
}

#[test]
fn parse_empty_trailing() {
    assert_eq!(p("TOPIC #c :"), line(None, "TOPIC", &["#c", ""]));
}

#[test]
fn parse_trailing_with_colons_and_spaces() {
    assert_eq!(
        p("PRIVMSG #c ::-) a  b :c "),
        line(None, "PRIVMSG", &["#c", ":-) a  b :c "])
    );
}

#[test]
fn parse_collapses_repeated_spaces_and_trailing_space() {
    assert_eq!(
        p("MODE  #c   +o  nick  "),
        line(None, "MODE", &["#c", "+o", "nick"])
    );
}

#[test]
fn parse_lowercase_command_is_uppercased() {
    assert_eq!(p("privmsg #c :hi"), line(None, "PRIVMSG", &["#c", "hi"]));
}

#[test]
fn parse_numerics() {
    assert_eq!(
        p(":irc.example 001 alice :Welcome to the network"),
        line(
            Some("irc.example"),
            "001",
            &["alice", "Welcome to the network"]
        )
    );
    assert_eq!(
        p(":srv 353 me = #c :@alice +bob carol"),
        line(Some("srv"), "353", &["me", "=", "#c", "@alice +bob carol"])
    );
}

#[test]
fn parse_prefix_forms() {
    assert_eq!(
        p(":server.name PING :t"),
        line(Some("server.name"), "PING", &["t"])
    );
    assert_eq!(p(":nick NICK new"), line(Some("nick"), "NICK", &["new"]));
    assert_eq!(
        p(":nick!~user@host.example JOIN #c"),
        line(Some("nick!~user@host.example"), "JOIN", &["#c"])
    );
    assert_eq!(p(":nick@host QUIT"), line(Some("nick@host"), "QUIT", &[]));
}

#[test]
fn parse_tags_with_and_without_values() {
    let l = p("@time=2026-01-01T00:00:00.000Z;msgid=abc;+draft/typing=active;bare PRIVMSG #c :hi");
    let mut tags = BTreeMap::new();
    tags.insert(
        "time".to_string(),
        Some("2026-01-01T00:00:00.000Z".to_string()),
    );
    tags.insert("msgid".to_string(), Some("abc".to_string()));
    tags.insert("+draft/typing".to_string(), Some("active".to_string()));
    tags.insert("bare".to_string(), None);
    assert_eq!(l.tags, tags);
    assert_eq!(l.command, "PRIVMSG");
    assert_eq!(l.params, vec!["#c", "hi"]);
}

#[test]
fn parse_tag_escapes() {
    let l = p(r"@k=a\:b\sc\\d\re\nf;x=\q;y=end\ TAGMSG #c");
    assert_eq!(l.tags["k"].as_deref(), Some("a;b c\\d\re\nf"));
    // Unknown escape drops the backslash; trailing lone backslash is dropped.
    assert_eq!(l.tags["x"].as_deref(), Some("q"));
    assert_eq!(l.tags["y"].as_deref(), Some("end"));
}

#[test]
fn parse_empty_tag_value_equals_missing() {
    let l = p("@a=;b TAGMSG #c");
    assert_eq!(l.tags["a"], None);
    assert_eq!(l.tags["b"], None);
}

#[test]
fn parse_duplicate_tag_last_wins() {
    let l = p("@a=1;a=2 TAGMSG #c");
    assert_eq!(l.tags["a"].as_deref(), Some("2"));
}

#[test]
fn parse_tags_and_prefix() {
    let l = p("@id=1 :nick!u@h PRIVMSG #c :x");
    assert_eq!(l.prefix.as_deref(), Some("nick!u@h"));
    assert_eq!(l.tags["id"].as_deref(), Some("1"));
}

#[test]
fn parse_rejects_malformed() {
    assert_eq!(parse(b""), Err(LineError::Empty));
    assert_eq!(parse(b"\r\n"), Err(LineError::Empty));
    assert_eq!(parse(b"   \r\n"), Err(LineError::Empty));
    assert_eq!(parse(b": PING"), Err(LineError::BadPrefix));
    assert_eq!(parse(b":prefix"), Err(LineError::MissingCommand));
    assert_eq!(parse(b"@a=b"), Err(LineError::MissingCommand));
    assert_eq!(parse(b"@ PING"), Err(LineError::BadTag));
    assert_eq!(parse(b"@a;;b PING"), Err(LineError::BadTag));
    assert_eq!(parse(b"@=v PING"), Err(LineError::BadTag));
    assert_eq!(parse(b"@+ PING"), Err(LineError::BadTag));
    assert_eq!(parse(b"12 x"), Err(LineError::BadCommand("12".into())));
    assert_eq!(parse(b"1234 x"), Err(LineError::BadCommand("1234".into())));
    assert_eq!(
        parse(b"PRIV-MSG x"),
        Err(LineError::BadCommand("PRIV-MSG".into()))
    );
    assert_eq!(parse(b"PING a\0b"), Err(LineError::BadChar));
    assert_eq!(parse(b"PING a\rb"), Err(LineError::BadChar));
    assert_eq!(parse(b"PING a\nb"), Err(LineError::BadChar));
}

#[test]
fn parse_invalid_utf8_is_lossy() {
    let l = parse(b"PRIVMSG #c :caf\xe9").expect("parse");
    assert_eq!(l.params[1], "caf\u{fffd}");
}

// ---- limits ----

#[test]
fn body_limit_is_512_bytes_including_crlf() {
    // "PRIVMSG #c :" is 12 bytes; 498 more gives 510 + CRLF = 512.
    let ok = format!("PRIVMSG #c :{}\r\n", "a".repeat(498));
    assert_eq!(ok.len(), 512);
    assert!(parse(ok.as_bytes()).is_ok());
    let too_long = format!("PRIVMSG #c :{}\r\n", "a".repeat(499));
    assert_eq!(parse(too_long.as_bytes()), Err(LineError::TooLong));
    // Same limit without a terminator: the CRLF is counted even when absent.
    let bare = format!("PRIVMSG #c :{}", "a".repeat(499));
    assert_eq!(parse(bare.as_bytes()), Err(LineError::TooLong));
}

#[test]
fn body_limit_excludes_tags() {
    let raw = format!(
        "@a={} PRIVMSG #c :{}\r\n",
        "v".repeat(1000),
        "a".repeat(498)
    );
    assert!(parse(raw.as_bytes()).is_ok());
}

#[test]
fn client_tag_limit_is_4094_bytes() {
    // Client tag data "+k=<v>" (excluding '@' and the trailing space).
    let ok = format!("@+k={} TAGMSG #c", "v".repeat(4094 - 3));
    assert!(parse(ok.as_bytes()).is_ok());
    let too_long = format!("@+k={} TAGMSG #c", "v".repeat(4094 - 2));
    assert_eq!(
        parse(too_long.as_bytes()),
        Err(LineError::ClientTagsTooLong)
    );
    // Two client tags: their data plus the ';' between them counts.
    let two = format!("@+a={};+b={} TAGMSG #c", "v".repeat(2000), "v".repeat(2088));
    assert_eq!(two.find(' ').expect("space") - 1, 4095);
    assert_eq!(parse(two.as_bytes()), Err(LineError::ClientTagsTooLong));
    // Server tags do not count toward the client limit.
    let mixed = format!("@a={};+k={} TAGMSG #c", "v".repeat(4000), "v".repeat(4000));
    assert!(parse(mixed.as_bytes()).is_ok());
}

#[test]
fn total_tag_limit_is_8191_bytes() {
    // Whole tag section including '@' and the trailing space.
    let ok = format!("@a={} PING", "v".repeat(8191 - 4));
    assert!(parse(ok.as_bytes()).is_ok());
    let too_long = format!("@a={} PING", "v".repeat(8191 - 3));
    assert_eq!(parse(too_long.as_bytes()), Err(LineError::TagsTooLong));
}

// ---- format golden cases ----

#[test]
fn format_simple() {
    assert_eq!(fmt(&line(None, "QUIT", &[])), "QUIT\r\n");
    assert_eq!(fmt(&line(None, "NICK", &["alice"])), "NICK alice\r\n");
}

#[test]
fn format_trailing_only_when_needed() {
    assert_eq!(fmt(&line(None, "JOIN", &["#c"])), "JOIN #c\r\n");
    assert_eq!(
        fmt(&line(None, "PRIVMSG", &["#c", "hi there"])),
        "PRIVMSG #c :hi there\r\n"
    );
    assert_eq!(fmt(&line(None, "TOPIC", &["#c", ""])), "TOPIC #c :\r\n");
    assert_eq!(
        fmt(&line(None, "PRIVMSG", &["#c", ":)"])),
        "PRIVMSG #c ::)\r\n"
    );
    assert_eq!(
        fmt(&line(None, "PRIVMSG", &["#c", "word"])),
        "PRIVMSG #c word\r\n"
    );
}

#[test]
fn format_numeric_with_prefix() {
    assert_eq!(
        fmt(&line(
            Some("irc.example"),
            "001",
            &["alice", "Welcome to the network"]
        )),
        ":irc.example 001 alice :Welcome to the network\r\n"
    );
}

fn with_trailing(mut l: IrcLine, t: Trailing) -> IrcLine {
    l.trailing = t;
    l
}

#[test]
fn format_trailing_always_forces_colon() {
    let l = with_trailing(
        line(Some("s"), "CAP", &["*", "ACK", "sasl"]),
        Trailing::Always,
    );
    assert_eq!(fmt(&l), ":s CAP * ACK :sasl\r\n");
    // Reads back with the default style: same message.
    let mut back = p(&fmt(&l));
    assert_eq!(back.trailing, Trailing::Auto);
    back.trailing = Trailing::Always;
    assert_eq!(back, l);
    // Text that needs ':' anyway is unchanged; no params writes no ':'.
    let l = with_trailing(line(Some("s"), "X", &["a b"]), Trailing::Always);
    assert_eq!(fmt(&l), ":s X :a b\r\n");
    let l = with_trailing(line(Some("s"), "X", &[]), Trailing::Always);
    assert_eq!(fmt(&l), ":s X\r\n");
    let l = with_trailing(line(Some("s"), "X", &[""]), Trailing::Always);
    assert_eq!(fmt(&l), ":s X :\r\n");
}

#[test]
fn format_trailing_never_requires_token_last() {
    let ok = with_trailing(
        line(Some("s"), "341", &["me", "bob", "#c"]),
        Trailing::Never,
    );
    assert_eq!(fmt(&ok), ":s 341 me bob #c\r\n");
    for bad in ["", "#a b", ":x"] {
        let l = with_trailing(line(Some("s"), "341", &["me", "bob", bad]), Trailing::Never);
        assert_eq!(l.format(), Err(FormatError::BadParam(2)), "{bad:?}");
    }
    let l = with_trailing(line(Some("s"), "X", &[]), Trailing::Never);
    assert_eq!(fmt(&l), ":s X\r\n");
}

/// IRCu's `%s` of an empty string in a middle position (`512` from `m_gline` without a mask): written as nothing;
/// other malformed middles are still refused.
#[test]
fn format_trailing_always_empty_middle_writes_an_empty_middle() {
    let l = with_trailing(
        line(Some("s"), "512", &["me", "", "No such gline"]),
        Trailing::AlwaysEmptyMiddle,
    );
    assert_eq!(fmt(&l), ":s 512 me  :No such gline\r\n");
    let l = with_trailing(
        line(Some("s"), "X", &["a", "b"]),
        Trailing::AlwaysEmptyMiddle,
    );
    assert_eq!(fmt(&l), ":s X a :b\r\n");
    for bad in ["a b", ":x"] {
        let l = with_trailing(
            line(Some("s"), "X", &["me", bad, "t"]),
            Trailing::AlwaysEmptyMiddle,
        );
        assert_eq!(l.format(), Err(FormatError::BadParam(1)), "{bad:?}");
    }
    let l = with_trailing(
        line(Some("s"), "512", &["me", "", "No such gline"]),
        Trailing::Always,
    );
    assert_eq!(l.format(), Err(FormatError::BadParam(1)), "only on request");
}

#[test]
fn parse_never_records_trailing_style() {
    assert_eq!(p(":s CAP * ACK :sasl").trailing, Trailing::Auto);
    assert_eq!(p(":s CAP * ACK sasl"), p(":s CAP * ACK :sasl"));
}

#[test]
fn format_tags_sorted_and_escaped() {
    let mut l = line(Some("n!u@h"), "PRIVMSG", &["#c", "x"]);
    l.tags
        .insert("time".into(), Some("2026-01-01T00:00:00.000Z".into()));
    l.tags.insert("+k".into(), Some("a;b c\\d\re\nf".into()));
    l.tags.insert("bare".into(), None);
    l.tags.insert("empty".into(), Some(String::new()));
    assert_eq!(
        fmt(&l),
        "@+k=a\\:b\\sc\\\\d\\re\\nf;bare;empty;time=2026-01-01T00:00:00.000Z :n!u@h PRIVMSG #c x\r\n"
    );
}

#[test]
fn format_parse_golden_roundtrip() {
    for raw in [
        ":irc.example 001 alice :Welcome to the network\r\n",
        "@msgid=1;time=t :a!b@c PRIVMSG #c :hello world\r\n",
        "PING :\r\n",
        "MODE #c +ov alice bob\r\n",
    ] {
        assert_eq!(fmt(&p(raw)), raw);
    }
}

// ---- format validation ----

const INJECT: &str = "a\r\nQUIT";

fn tagged(key: &str, value: Option<&str>) -> IrcLine {
    let mut l = line(None, "TAGMSG", &["#c"]);
    l.tags.insert(key.into(), value.map(str::to_string));
    l
}

#[test]
fn format_rejects_crlf_injection_in_every_field() {
    assert_eq!(
        line(Some(INJECT), "PRIVMSG", &["#c", "x"]).format(),
        Err(FormatError::BadChar)
    );
    assert_eq!(line(None, INJECT, &[]).format(), Err(FormatError::BadChar));
    assert_eq!(
        line(None, "PRIVMSG", &[INJECT, "x"]).format(),
        Err(FormatError::BadChar)
    );
    assert_eq!(
        line(None, "PRIVMSG", &["#c", INJECT]).format(),
        Err(FormatError::BadChar)
    );
    assert_eq!(
        line(None, "KICK", &["#c", "bob", "bye\r\nQUIT :x"]).format(),
        Err(FormatError::BadChar)
    );
    assert_eq!(tagged(INJECT, None).format(), Err(FormatError::BadChar));
    // CR, LF and NUL each on their own.
    for bad in ["a\rb", "a\nb", "a\0b"] {
        assert_eq!(
            line(None, "PRIVMSG", &["#c", bad]).format(),
            Err(FormatError::BadChar)
        );
    }
}

#[test]
fn format_escapes_crlf_in_tag_values() {
    let wire = tagged("k", Some(INJECT)).format().expect("format");
    assert_eq!(wire, b"@k=a\\r\\nQUIT TAGMSG #c\r\n");
    assert_eq!(
        tagged("k", Some("a\0b")).format(),
        Err(FormatError::BadChar)
    );
}

#[test]
fn format_rejects_bad_prefix() {
    for bad in ["", "a b"] {
        assert_eq!(
            line(Some(bad), "PING", &["x"]).format(),
            Err(FormatError::BadPrefix)
        );
    }
}

#[test]
fn format_rejects_bad_command() {
    assert_eq!(
        line(None, "", &[]).format(),
        Err(FormatError::MissingCommand)
    );
    for bad in [
        "PRIV MSG", "12", "1234", "PRIV-MSG", "privmsg", "A1", "\u{e9}",
    ] {
        assert_eq!(
            line(None, bad, &[]).format(),
            Err(FormatError::BadCommand(bad.into())),
            "{bad:?}"
        );
    }
    assert!(line(None, "001", &[]).format().is_ok());
}

#[test]
fn format_rejects_bad_middle_params() {
    for (params, idx) in [
        (&["", "x"][..], 0),
        (&["a b", "x"][..], 0),
        (&[":a", "x"][..], 0),
        (&["#c", "", "x"][..], 1),
    ] {
        assert_eq!(
            line(None, "MODE", params).format(),
            Err(FormatError::BadParam(idx)),
            "{params:?}"
        );
    }
    // The last parameter may be empty, contain spaces or start with ':'.
    assert!(line(None, "MODE", &["#c", ": a b"]).format().is_ok());
    assert!(line(None, "MODE", &["#c", ""]).format().is_ok());
}

#[test]
fn format_rejects_bad_tag_keys() {
    for bad in [
        "", "+", "a b", "a;b", "a=b", "k\u{e9}", "/k", "v/", "+v/", "a/b/c", "a_b",
    ] {
        assert_eq!(
            tagged(bad, None).format(),
            Err(FormatError::BadTagKey(bad.into())),
            "{bad:?}"
        );
    }
    for good in [
        "k",
        "+k",
        "msgid",
        "example.com/foo-bar",
        "+draft/typing",
        "a-b.c/D-9",
    ] {
        assert!(tagged(good, Some("v")).format().is_ok(), "{good:?}");
    }
}

#[test]
fn format_body_limit_boundary() {
    // "PRIVMSG #c :" (12) + 498 + CRLF = 512.
    let ok = line(None, "PRIVMSG", &["#c", &format!(" {}", "a".repeat(497))]);
    assert_eq!(ok.format().expect("format").len(), 512);
    let over = line(None, "PRIVMSG", &["#c", &format!(" {}", "a".repeat(498))]);
    assert_eq!(over.format(), Err(FormatError::TooLong));
    // Tags do not count toward the body.
    let mut tagged_ok = ok.clone();
    tagged_ok.tags.insert("a".into(), Some("v".repeat(1000)));
    assert!(tagged_ok.format().is_ok());
}

#[test]
fn format_tag_section_limit_boundary() {
    // '@' + "a=" + value + ' ' <= 8191.
    assert!(tagged("a", Some(&"v".repeat(8191 - 4))).format().is_ok());
    assert_eq!(
        tagged("a", Some(&"v".repeat(8191 - 3))).format(),
        Err(FormatError::TagsTooLong)
    );
    // The escaped size counts: each ';' becomes two bytes.
    assert_eq!(
        tagged("a", Some(&";".repeat(4094))).format(),
        Err(FormatError::TagsTooLong)
    );
}

#[test]
fn format_client_tag_limit_boundary() {
    assert!(tagged("+k", Some(&"v".repeat(4094 - 3))).format().is_ok());
    assert_eq!(
        tagged("+k", Some(&"v".repeat(4094 - 2))).format(),
        Err(FormatError::ClientTagsTooLong)
    );
    // Two client tags plus the ';' between them: 2002 + 1 + 2092 = 4095.
    let mut two = tagged("+a", Some(&"v".repeat(1999)));
    two.tags.insert("+b".into(), Some("v".repeat(2089)));
    assert_eq!(two.format(), Err(FormatError::ClientTagsTooLong));
    // Server tags do not count.
    let mut mixed = tagged("+k", Some(&"v".repeat(4000)));
    mixed.tags.insert("a".into(), Some("v".repeat(4000)));
    assert!(mixed.format().is_ok());
}

#[test]
fn sanitize_text_replaces_line_breaks_and_nul() {
    assert_eq!(sanitize_text("a\r\nQUIT\0x"), "a  QUIT x");
    assert_eq!(sanitize_text("plain text"), "plain text");
    let l = line(None, "KICK", &["#c", "bob", &sanitize_text(INJECT)]);
    assert_eq!(fmt(&l), "KICK #c bob :a  QUIT\r\n");
}

#[test]
fn truncate_to_fit_respects_char_boundaries() {
    assert_eq!(truncate_to_fit("hello", 10), "hello");
    assert_eq!(truncate_to_fit("hello", 3), "hel");
    assert_eq!(truncate_to_fit("hello", 0), "");
    // 'é' is 2 bytes: a cut inside it backs off to the boundary.
    assert_eq!(truncate_to_fit("a\u{e9}b", 2), "a");
    assert_eq!(truncate_to_fit("a\u{e9}b", 3), "a\u{e9}");
}

#[test]
fn parse_rejects_invalid_tag_keys() {
    for raw in [
        "@a_b PING",
        "@/k PING",
        "@v/ PING",
        "@a/b/c PING",
        "@k\u{e9}=1 PING",
        "@+/k PING",
    ] {
        assert_eq!(parse(raw.as_bytes()), Err(LineError::BadTag), "{raw:?}");
    }
    assert!(parse(b"@example.com/k-1=v;+draft/typing PING").is_ok());
}

// ---- decoder ----

fn feed_all(d: &mut LineDecoder, chunks: &[&[u8]]) -> Vec<Result<IrcLine, LineError>> {
    let mut out = Vec::new();
    for c in chunks {
        out.extend(d.feed(c));
    }
    out
}

#[test]
fn decoder_splits_lines_in_one_chunk() {
    let mut d = LineDecoder::new();
    let out = d.feed(b"NICK a\r\nUSER u 0 * :r\nPING :x\r\n");
    assert_eq!(
        out,
        vec![
            Ok(line(None, "NICK", &["a"])),
            Ok(line(None, "USER", &["u", "0", "*", "r"])),
            Ok(line(None, "PING", &["x"])),
        ]
    );
}

#[test]
fn decoder_handles_partial_chunks() {
    let mut d = LineDecoder::new();
    assert!(d.feed(b"PRIV").is_empty());
    assert!(d.feed(b"MSG #c :hel").is_empty());
    assert!(d.feed(b"lo\r").is_empty());
    assert_eq!(
        d.feed(b"\nPI"),
        vec![Ok(line(None, "PRIVMSG", &["#c", "hello"]))]
    );
    assert_eq!(d.feed(b"NG x\n"), vec![Ok(line(None, "PING", &["x"]))]);
}

#[test]
fn decoder_byte_at_a_time() {
    let mut d = LineDecoder::new();
    let raw = b"@a=b\\sc :n!u@h PRIVMSG #c :hi\r\nQUIT\r\n";
    let mut out = Vec::new();
    for b in raw {
        out.extend(d.feed(&[*b]));
    }
    assert_eq!(out.len(), 2);
    assert_eq!(
        fmt(out[0].as_ref().expect("ok")),
        "@a=b\\sc :n!u@h PRIVMSG #c hi\r\n"
    );
    assert_eq!(out[1], Ok(line(None, "QUIT", &[])));
}

#[test]
fn decoder_skips_empty_lines() {
    let mut d = LineDecoder::new();
    let out = d.feed(b"\r\n\nPING x\r\n  \r\n");
    assert_eq!(out, vec![Ok(line(None, "PING", &["x"]))]);
}

#[test]
fn decoder_reports_parse_errors_and_continues() {
    let mut d = LineDecoder::new();
    let long = format!("PRIVMSG #c :{}\r\n", "a".repeat(600));
    let out = feed_all(&mut d, &[long.as_bytes(), b"PING x\r\n"]);
    assert_eq!(
        out,
        vec![Err(LineError::TooLong), Ok(line(None, "PING", &["x"]))]
    );
}

#[test]
fn decoder_overflow_errors_once_and_resyncs() {
    let mut d = LineDecoder::new();
    let junk = vec![b'a'; MAX_LINE_BYTES + 10];
    let out = feed_all(&mut d, &[&junk, &junk, b"tail\r\nPING x\r\n"]);
    assert_eq!(
        out,
        vec![Err(LineError::Overflow), Ok(line(None, "PING", &["x"]))]
    );
}

#[test]
fn decoder_overflow_in_one_chunk_with_following_line() {
    let mut d = LineDecoder::new();
    let mut data = vec![b'a'; MAX_LINE_BYTES + 1];
    data.extend_from_slice(b"\nPING y\n");
    assert_eq!(
        d.feed(&data),
        vec![Err(LineError::Overflow), Ok(line(None, "PING", &["y"]))]
    );
}

#[test]
fn decoder_accepts_max_length_client_line() {
    // IRCu's client limits: 4094 bytes of tag data (`@` and the space excluded) + a 512-byte body including CRLF.
    let raw = format!(
        "@a={} PRIVMSG #c :{}\r\n",
        "v".repeat(4094 - 2),
        "b".repeat(498)
    );
    assert_eq!(raw.len(), 1 + 4094 + 1 + 512);
    let mut d = LineDecoder::new();
    let out = d.feed(raw.as_bytes());
    assert_eq!(out.len(), 1);
    assert!(out[0].is_ok());
}

#[test]
fn decoder_applies_the_client_limit_to_all_tag_data() {
    // IRCu's parse_client: every tag a client sends counts toward TAGDATA_CLIENT_MAX, not only `+` ones.
    let mut d = LineDecoder::new();
    let over = format!("@a={} PING x\r\n", "v".repeat(4094 - 1));
    assert_eq!(
        d.feed(over.as_bytes()),
        vec![Err(LineError::ClientTagsTooLong)]
    );
    let mixed = format!(
        "@a={};+k={} TAGMSG #c\r\n",
        "v".repeat(2100),
        "v".repeat(2000)
    );
    assert_eq!(
        d.feed(mixed.as_bytes()),
        vec![Err(LineError::ClientTagsTooLong)]
    );
    // The next line is read normally, and a long body is refused, never cut.
    let body = format!("PRIVMSG #c :{}\r\nPING y\r\n", "a".repeat(499));
    let out = d.feed(body.as_bytes());
    assert_eq!(out[0], Err(LineError::TooLong));
    assert_eq!(out[1].as_ref().map(|l| l.command.as_str()), Ok("PING"));
    // parse_client agrees with parse below the limit.
    let ok = format!("@a={} PING x", "v".repeat(4094 - 2));
    assert_eq!(parse_client(ok.as_bytes()), parse(ok.as_bytes()));
}

#[test]
fn decoder_buffer_stays_bounded() {
    let mut d = LineDecoder::new();
    for _ in 0..10 {
        let _ = d.feed(&[b'x'; 4096]);
        assert!(d.buffered() <= MAX_LINE_BYTES);
    }
}

#[test]
fn decoder_shrinks_buffer_after_long_line() {
    let mut d = LineDecoder::new();
    let long = format!("@a={} PING x\r\n", "v".repeat(8000));
    assert_eq!(d.feed(long.as_bytes()).len(), 1);
    assert!(d.buf.capacity() <= 1024, "capacity {}", d.buf.capacity());
    // Split across feeds so the buffer really grows.
    let _ = d.feed(&long.as_bytes()[..5000]);
    assert_eq!(d.feed(&long.as_bytes()[5000..]).len(), 1);
    assert!(d.buf.capacity() <= 1024, "capacity {}", d.buf.capacity());
    // Also after an overflow.
    let _ = d.feed(&vec![b'a'; MAX_LINE_BYTES - 1]);
    let _ = d.feed(b"aa\n");
    assert!(d.buf.capacity() <= 1024, "capacity {}", d.buf.capacity());
}

// ---- properties ----

fn word() -> impl Strategy<Value = String> {
    // Middle parameter: non-empty, no space/NUL/CR/LF, does not start with ':'.
    "[a-zA-Z0-9#&!@*+=._\\-\\[\\]{}|^`][a-zA-Z0-9#&!@*+=._:\\-\\[\\]{}|^`]{0,15}"
}

fn trailing() -> impl Strategy<Value = String> {
    "[ a-zA-Z0-9:#!@,.;\\-\u{e9}\u{263a}]{0,40}"
}

fn tag_key() -> impl Strategy<Value = String> {
    "\\+?([a-z]{1,8}\\.[a-z]{2,4}/)?[a-zA-Z0-9\\-]{1,12}"
}

fn tag_value() -> impl Strategy<Value = Option<String>> {
    prop_oneof![Just(None), "[ -~;\\\\\r\n\u{e9}]{1,20}".prop_map(Some),]
}

fn command() -> impl Strategy<Value = String> {
    prop_oneof!["[A-Z]{1,10}", "[0-9]{3}"]
}

fn prefix() -> impl Strategy<Value = Option<String>> {
    proptest::option::of("[a-zA-Z0-9.\\-]{1,10}(![~a-z]{1,8}@[a-z0-9.:]{1,16})?")
}

prop_compose! {
    fn irc_line()(
        tags in proptest::collection::btree_map(tag_key(), tag_value(), 0..4),
        prefix in prefix(),
        command in command(),
        middles in proptest::collection::vec(word(), 0..8),
        last in proptest::option::of(trailing()),
    ) -> IrcLine {
        let mut params = middles;
        params.extend(last);
        IrcLine { tags, prefix, command, params, trailing: Trailing::Auto }
    }
}

#[test]
fn equality_ignores_trailing_syntax() {
    let auto = line(Some("srv"), "TOPIC", &["#c", "x"]);
    let always = IrcLine {
        trailing: Trailing::Always,
        ..auto.clone()
    };
    let never = IrcLine {
        trailing: Trailing::Never,
        ..auto.clone()
    };
    assert_eq!(auto, always);
    assert_eq!(auto, never);
    // Every other field still counts.
    let other = IrcLine {
        params: vec!["#c".into(), "y".into()],
        ..always.clone()
    };
    assert_ne!(always, other);
}

proptest! {
    #[test]
    fn prop_parse_format_roundtrip(l in irc_line()) {
        let wire = l.format().expect("format");
        prop_assert!(wire.ends_with(b"\r\n"));
        prop_assert_eq!(parse(&wire), Ok(l.clone()));
        // Through the decoder too, split at an arbitrary point.
        let mut d = LineDecoder::new();
        let mid = wire.len() / 2;
        let mut out = d.feed(&wire[..mid]);
        out.extend(d.feed(&wire[mid..]));
        prop_assert_eq!(out, vec![Ok(l)]);
    }

    #[test]
    fn prop_format_is_stable(raw in "[ -~]{0,80}") {
        // Whatever parses, re-formats to a fixed point.
        if let Ok(l) = parse(raw.as_bytes()) {
            let once = l.format().expect("format");
            let again = parse(&once).expect("reparse").format().expect("format");
            prop_assert_eq!(once, again);
        }
    }

    #[test]
    fn prop_parse_never_panics(raw in proptest::collection::vec(any::<u8>(), 0..600)) {
        let _ = parse(&raw);
        let mut d = LineDecoder::new();
        let _ = d.feed(&raw);
    }

    #[test]
    fn prop_body_limit(n in 0usize..1100) {
        let raw = format!("PRIVMSG #c :{}\r\n", "a".repeat(n));
        let r = parse(raw.as_bytes());
        if raw.len() <= 512 {
            prop_assert!(r.is_ok());
        } else {
            prop_assert_eq!(r, Err(LineError::TooLong));
        }
    }
}

/// Any short string, biased toward IRC-significant characters.
fn nasty() -> impl Strategy<Value = String> {
    "[a-zA-Z0-9 :;@!+=/.\\\\\\-\r\n\u{0}\u{e9}]{0,12}"
}

prop_compose! {
    fn nasty_line()(
        tags in proptest::collection::btree_map(
            prop_oneof![tag_key(), nasty()],
            proptest::option::of(nasty()),
            0..3,
        ),
        prefix in proptest::option::of(prop_oneof![
            prefix().prop_map(Option::unwrap_or_default),
            nasty(),
        ]),
        command in prop_oneof![command(), nasty()],
        params in proptest::collection::vec(prop_oneof![word(), trailing(), nasty()], 0..5),
    ) -> IrcLine {
        IrcLine { tags, prefix, command, params, trailing: Trailing::Auto }
    }
}

/// `Some("")` tag values format as bare tags and parse back as `None`.
fn normalized(l: &IrcLine) -> IrcLine {
    let mut n = l.clone();
    for v in n.tags.values_mut() {
        if v.as_deref() == Some("") {
            *v = None;
        }
    }
    n
}

/// One to three LF-terminated lines of up to ~9.3 KB each, straddling the decoder limit.
fn big_stream() -> impl Strategy<Value = Vec<u8>> {
    proptest::collection::vec(
        (
            0usize..9300,
            prop_oneof![Just(b'a'), Just(b' '), Just(b'@'), Just(b'\r')],
            any::<bool>(),
        ),
        1..4,
    )
    .prop_map(|parts| {
        let mut out = Vec::new();
        for (n, fill, tagged) in parts {
            if tagged {
                out.extend_from_slice(b"@a=");
            }
            out.extend(std::iter::repeat_n(fill, n));
            out.extend_from_slice(b" PING x\r\n");
        }
        out
    })
}

proptest! {
    #[test]
    fn prop_checked_format_roundtrips(l in nasty_line()) {
        if let Ok(wire) = l.format() {
            prop_assert!(wire.ends_with(b"\r\n"));
            prop_assert_eq!(wire.iter().filter(|&&b| b == b'\n').count(), 1);
            prop_assert_eq!(wire.iter().filter(|&&b| b == b'\r').count(), 1);
            prop_assert!(!wire.contains(&0));
            prop_assert_eq!(parse(&wire), Ok(normalized(&l)));
        }
    }

    #[test]
    fn prop_big_inputs_never_panic(raw in proptest::collection::vec(any::<u8>(), 8000..9300)) {
        let _ = parse(&raw);
        let mut d = LineDecoder::new();
        let _ = d.feed(&raw);
        prop_assert!(d.buffered() <= MAX_LINE_BYTES);
    }

    #[test]
    fn prop_decoder_chunking_is_transparent(
        data in big_stream(),
        cuts in proptest::collection::vec(any::<prop::sample::Index>(), 0..12),
    ) {
        let expected = LineDecoder::new().feed(&data);
        let mut points: Vec<usize> = cuts.iter().map(|i| i.index(data.len() + 1)).collect();
        points.sort_unstable();
        let mut d = LineDecoder::new();
        let mut got = Vec::new();
        let mut start = 0;
        for p in points.into_iter().chain([data.len()]) {
            got.extend(d.feed(&data[start..p]));
            prop_assert!(d.buffered() <= MAX_LINE_BYTES);
            start = p;
        }
        prop_assert_eq!(got, expected);
    }
}
