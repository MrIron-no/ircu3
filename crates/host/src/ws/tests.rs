use super::*;

const MASK: [u8; 4] = [0x37, 0xfa, 0x21, 0x3d];

fn req(headers: &str) -> Vec<u8> {
    format!("GET / HTTP/1.1\r\nHost: irc.example\r\n{headers}\r\n").into_bytes()
}

const BASIC: &str = "Upgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\n\
     Sec-WebSocket-Version: 13\r\n";

fn done(r: Request) -> Upgrade {
    match r {
        Request::Done(u) => u,
        other => panic!("not done: {other:?}"),
    }
}

fn rules() -> HandshakeRules<'static> {
    HandshakeRules::default()
}

#[test]
fn sha1_vectors() {
    let hex = |d: [u8; 20]| hex::encode(d);
    assert_eq!(hex(sha1(b"")), "da39a3ee5e6b4b0d3255bfef95601890afd80709");
    assert_eq!(
        hex(sha1(b"abc")),
        "a9993e364706816aba3e25717850c26c9cd0d89d"
    );
    assert_eq!(
        hex(sha1(
            b"abcdbcdecdefdefgefghfghighijhijkijkljklmklmnlmnomnopnopq"
        )),
        "84983e441c3bd26ebaae4aa1f95129e5e54670f1"
    );
    assert_eq!(
        hex(sha1(&[b'a'; 1000])),
        "291e9a6c66994949b57ba5e650361e98fc36b1ba"
    );
}

#[test]
fn accept_key_is_rfc6455s_example() {
    assert_eq!(
        accept_key("dGhlIHNhbXBsZSBub25jZQ=="),
        "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
    );
}

#[test]
fn handshake_without_subprotocol_is_text_without_a_protocol_header() {
    let mut buf = req(BASIC);
    let len = buf.len();
    buf.extend_from_slice(b"\x81\x80");
    let u = done(parse_request(&buf, rules()));
    assert_eq!(u.mode, Mode::Text);
    assert_eq!(u.subprotocol, None);
    assert_eq!(u.len, len, "the frames after the request stay");
    let resp = String::from_utf8(u.response).expect("text");
    assert!(
        resp.starts_with("HTTP/1.1 101 Switching Protocols\r\n"),
        "{resp}"
    );
    assert!(resp.contains("Sec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n"));
    assert!(!resp.contains("Sec-WebSocket-Protocol"));
    assert!(resp.ends_with("\r\n\r\n"));
}

#[test]
fn handshake_picks_the_clients_first_ircv3_subprotocol() {
    let h = |p: &str| format!("{BASIC}Sec-WebSocket-Protocol: {p}\r\n");
    let u = done(parse_request(
        &req(&h("chat, binary.ircv3.net, text.ircv3.net")),
        rules(),
    ));
    assert_eq!(
        (u.mode, u.subprotocol),
        (Mode::Binary, Some(SUBPROTOCOL_BINARY))
    );
    let resp = String::from_utf8(u.response).expect("text");
    assert!(resp.contains("Sec-WebSocket-Protocol: binary.ircv3.net\r\n"));
    let u = done(parse_request(
        &req(&h("text.ircv3.net,binary.ircv3.net")),
        rules(),
    ));
    assert_eq!(
        (u.mode, u.subprotocol),
        (Mode::Text, Some(SUBPROTOCOL_TEXT))
    );
    let u = done(parse_request(&req(&h("xmpp")), rules()));
    assert_eq!((u.mode, u.subprotocol), (Mode::Text, None));
}

#[test]
fn handshake_headers_are_case_insensitive_tokens() {
    let headers = "upgrade: WebSocket\r\nCONNECTION: keep-alive, Upgrade\r\n\
                   sec-websocket-key:  abc \r\n";
    let u = done(parse_request(&req(headers), rules()));
    let resp = String::from_utf8(u.response).expect("text");
    assert!(resp.contains(&format!("Sec-WebSocket-Accept: {}\r\n", accept_key("abc"))));
}

#[test]
fn handshake_refusals() {
    let without = |name: &str| -> String {
        BASIC
            .split("\r\n")
            .filter(|l| !l.is_empty() && !l.starts_with(name))
            .map(|l| format!("{l}\r\n"))
            .collect()
    };
    for headers in [
        without("Upgrade"),
        without("Connection"),
        without("Sec-WebSocket-Key"),
        BASIC.replace("Version: 13", "Version: 8"),
        BASIC.replace("websocket", "h2c"),
    ] {
        assert!(
            matches!(parse_request(&req(&headers), rules()), Request::Invalid(_)),
            "{headers}"
        );
    }
    // No version at all is tolerated (ircu2).
    done(parse_request(
        &req(&without("Sec-WebSocket-Version")),
        rules(),
    ));
    // Not a GET.
    let post = format!("POST / HTTP/1.1\r\n{BASIC}\r\n");
    assert!(matches!(
        parse_request(post.as_bytes(), rules()),
        Request::Invalid(_)
    ));
}

#[test]
fn handshake_waits_for_the_blank_line_within_4096_bytes() {
    let full = req(BASIC);
    for n in 0..full.len() {
        assert_eq!(parse_request(&full[..n], rules()), Request::NeedMore);
    }
    let mut long = b"GET / HTTP/1.1\r\nX-Pad: ".to_vec();
    long.resize(HANDSHAKE_MAX, b'a');
    assert!(matches!(parse_request(&long, rules()), Request::Invalid(_)));
    assert_eq!(
        parse_request(&long[..HANDSHAKE_MAX - 1], rules()),
        Request::NeedMore
    );
}

#[test]
fn origin_allowlist_only_when_configured() {
    let with_origin = format!("{BASIC}Origin: https://Web.Example\r\n");
    done(parse_request(&req(&with_origin), rules()));
    let allowed = vec!["https://web.example".to_string()];
    let r = HandshakeRules {
        allowed_origins: &allowed,
        ..rules()
    };
    done(parse_request(&req(&with_origin), r));
    let other = format!("{BASIC}Origin: https://evil.example\r\n");
    assert!(matches!(
        parse_request(&req(&other), r),
        Request::Invalid(_)
    ));
    assert!(
        matches!(parse_request(&req(BASIC), r), Request::Invalid(_)),
        "no Origin with an allowlist"
    );
}

#[test]
fn cf_connecting_ip_only_when_trusted() {
    let spoofed = format!("{BASIC}CF-Connecting-IP: 198.51.100.9\r\n");
    let u = done(parse_request(&req(&spoofed), rules()));
    assert_eq!(u.client_ip, None, "ignored on a plain websocket listener");
    let cf = HandshakeRules {
        trust_cloudflare: true,
        ..rules()
    };
    let u = done(parse_request(&req(&spoofed), cf));
    assert_eq!(u.client_ip, Some("198.51.100.9".parse().expect("ip")));
    for bad in [
        "",
        "CF-Connecting-IP: nonsense\r\n",
        "CF-Connecting-IP: 0.0.0.0\r\n",
    ] {
        let h = format!("{BASIC}{bad}");
        assert!(
            matches!(parse_request(&req(&h), cf), Request::Invalid(_)),
            "{bad:?}"
        );
    }
}

#[test]
fn masked_text_frames_become_lines() {
    let mut d = Decoder::default();
    let mut input = client_frame(true, OP_TEXT, b"NICK alice", MASK);
    input.extend(client_frame(true, OP_BINARY, b"USER a 0 * :A\r\n", MASK));
    let out = d.decode(&input);
    assert_eq!(out.lines, b"NICK alice\r\nUSER a 0 * :A\r\n");
    assert!(out.reply.is_empty());
    assert_eq!(out.end, None);
}

#[test]
fn frames_split_anywhere_decode_the_same() {
    let mut input = client_frame(true, OP_TEXT, b"PRIVMSG #x :hello", MASK);
    input.extend(client_frame(true, OP_PING, b"tok", MASK));
    input.extend(client_frame(true, OP_TEXT, &[b'a'; 300], MASK));
    let whole = Decoder::default().decode(&input);
    for split in 0..input.len() {
        let mut d = Decoder::default();
        let a = d.decode(&input[..split]);
        let b = d.decode(&input[split..]);
        assert_eq!([a.lines, b.lines].concat(), whole.lines, "split at {split}");
        assert_eq!([a.reply, b.reply].concat(), whole.reply);
    }
    // Byte by byte, through a serialized state every time (a hot reload between any two bytes).
    let mut d = Decoder::default();
    let mut lines = Vec::new();
    for b in &input {
        let blob = serde_json::to_vec(&d).expect("encode");
        d = serde_json::from_slice(&blob).expect("decode");
        lines.extend(d.decode(std::slice::from_ref(b)).lines);
    }
    assert_eq!(lines, whole.lines);
}

#[test]
fn fragments_make_one_line_and_control_frames_may_interleave() {
    let mut d = Decoder::default();
    let mut input = client_frame(false, OP_TEXT, b"PRIVMSG #x :", MASK);
    input.extend(client_frame(true, OP_PING, b"", MASK));
    input.extend(client_frame(false, OP_CONT, b"hel", MASK));
    input.extend(client_frame(true, OP_CONT, b"lo", MASK));
    let out = d.decode(&input);
    assert_eq!(out.lines, b"PRIVMSG #x :hello\r\n");
    assert_eq!(server_frames(&out.reply).0, vec![(OP_PONG, Vec::new())]);
}

#[test]
fn ping_gets_a_pong_with_its_data_and_pong_is_ignored() {
    let mut d = Decoder::default();
    let mut input = client_frame(true, OP_PING, b"12345", MASK);
    input.extend(client_frame(true, OP_PONG, b"zz", MASK));
    let out = d.decode(&input);
    assert!(out.lines.is_empty());
    assert_eq!(
        server_frames(&out.reply).0,
        vec![(OP_PONG, b"12345".to_vec())]
    );
}

#[test]
fn close_is_answered_and_ends_decoding() {
    let mut d = Decoder::default();
    let mut input = client_frame(true, OP_CLOSE, &1001u16.to_be_bytes(), MASK);
    input.extend(client_frame(true, OP_TEXT, b"QUIT", MASK));
    let out = d.decode(&input);
    assert_eq!(out.end, Some(End::Closed));
    assert!(out.lines.is_empty(), "nothing after Close");
    assert_eq!(
        server_frames(&out.reply).0,
        vec![(OP_CLOSE, CLOSE_NORMAL.to_be_bytes().to_vec())]
    );
    assert_eq!(d.decode(b"more").lines, b"");
}

#[test]
fn an_unmasked_frame_fails_the_connection() {
    let mut d = Decoder::default();
    let mut input = client_frame(true, OP_TEXT, b"NICK a", MASK);
    input.extend_from_slice(b"\x81\x06NICK b");
    let out = d.decode(&input);
    assert_eq!(out.lines, b"NICK a\r\n", "what came before is kept");
    assert!(matches!(out.end, Some(End::Violation(_))));
    assert_eq!(
        server_frames(&out.reply).0,
        vec![(OP_CLOSE, CLOSE_PROTOCOL_ERROR.to_be_bytes().to_vec())]
    );
}

#[test]
fn oversized_messages_are_cut_and_the_rest_dropped() {
    let mut d = Decoder::default();
    // A 64-bit length frame well over the limit, then a normal one.
    let big = vec![b'x'; 70_000];
    let mut input = client_frame(true, OP_TEXT, &big, MASK);
    input.extend(client_frame(true, OP_TEXT, b"PING :after", MASK));
    let out = d.decode(&input);
    let lines: Vec<&[u8]> = out.lines.split(|&b| b == b'\n').collect();
    assert_eq!(lines[0].len(), MAX_MESSAGE + 1, "cut at the limit (and CR)");
    assert_eq!(lines[1], b"PING :after\r");
    assert!(
        d.message.capacity() <= 2 * MAX_MESSAGE + 64,
        "bounded memory"
    );
    // Fragments add up to the same limit.
    let mut d = Decoder::default();
    let mut input = Vec::new();
    for _ in 0..10 {
        input.extend(client_frame(false, OP_CONT, &[b'y'; 1000], MASK));
    }
    input.extend(client_frame(true, OP_CONT, b"", MASK));
    assert_eq!(d.decode(&input).lines.len(), MAX_MESSAGE + 2);
}

#[test]
fn oversized_control_frames_and_reserved_opcodes_are_skipped() {
    let mut d = Decoder::default();
    let mut input = client_frame(true, OP_PING, &[b'p'; 200], MASK);
    input.extend(client_frame(true, 0x3, b"reserved", MASK));
    input.extend(client_frame(true, 0xB, b"reserved control", MASK));
    input.extend(client_frame(true, OP_TEXT, b"NICK z", MASK));
    let out = d.decode(&input);
    assert!(out.reply.is_empty(), "no Pong for a ping over 125 bytes");
    assert_eq!(out.lines, b"NICK z\r\n");
}

#[test]
fn empty_messages_are_no_lines() {
    let mut d = Decoder::default();
    let mut input = client_frame(true, OP_TEXT, b"", MASK);
    input.extend(client_frame(true, OP_TEXT, b"\r\n", MASK));
    assert!(d.decode(&input).lines.is_empty());
}

#[test]
fn encoder_frames_each_line_without_crlf() {
    let mut e = Encoder::new(Mode::Text);
    let out = e.encode(b":srv 001 a :Welcome\r\n:srv 002 a :Host");
    assert_eq!(
        server_frames(&out),
        (vec![(OP_TEXT, b":srv 001 a :Welcome".to_vec())], Vec::new())
    );
    let out = e.encode(b" is srv\r\n");
    assert_eq!(
        server_frames(&out).0,
        vec![(OP_TEXT, b":srv 002 a :Host is srv".to_vec())]
    );
    let mut b = Encoder::new(Mode::Binary);
    let out = b.encode(b"PING :\xff\xfe\r\n");
    assert_eq!(
        server_frames(&out).0,
        vec![(OP_BINARY, b"PING :\xff\xfe".to_vec())]
    );
}

#[test]
fn encoder_uses_16_and_64_bit_lengths() {
    let mut e = Encoder::new(Mode::Binary);
    let line = [vec![b'a'; 200], b"\r\n".to_vec()].concat();
    let out = e.encode(&line);
    assert_eq!(&out[..4], &[0x82, 126, 0, 200]);
    let line = [vec![b'a'; 70_000], b"\n".to_vec()].concat();
    let out = e.encode(&line);
    assert_eq!(out[1], 127);
    assert_eq!(server_frames(&out).0[0].1.len(), 70_000);
}

#[test]
fn text_mode_replaces_each_invalid_byte() {
    assert_eq!(sanitize_utf8(b"plain"), b"plain");
    assert_eq!(
        sanitize_utf8("h\u{e9}j \u{1F600}".as_bytes()),
        "h\u{e9}j \u{1F600}".as_bytes()
    );
    // Latin-1 é, a lone continuation byte, a truncated 3-byte sequence (two bytes: two replacements, as ircu2).
    assert_eq!(
        sanitize_utf8(b"\xe9 \x80 \xe2\x82"),
        "\u{FFFD} \u{FFFD} \u{FFFD}\u{FFFD}".as_bytes()
    );
    // Overlong, surrogate, beyond U+10FFFF.
    assert_eq!(sanitize_utf8(b"\xc0\xaf"), "\u{FFFD}\u{FFFD}".as_bytes());
    assert_eq!(
        sanitize_utf8(b"\xed\xa0\x80"),
        "\u{FFFD}\u{FFFD}\u{FFFD}".as_bytes()
    );
    assert_eq!(
        sanitize_utf8(b"\xf4\x90\x80\x80"),
        "\u{FFFD}\u{FFFD}\u{FFFD}\u{FFFD}".as_bytes()
    );
    let mut e = Encoder::new(Mode::Text);
    let out = e.encode(b"PRIVMSG #x :caf\xe9\r\n");
    let payload = &server_frames(&out).0[0].1;
    assert!(std::str::from_utf8(payload).is_ok());
}

#[test]
fn encoder_state_survives_serialization() {
    let mut e = Encoder::new(Mode::Text);
    assert!(e.encode(b"PART #a").is_empty());
    let blob = serde_json::to_vec(&e).expect("encode");
    let mut e: Encoder = serde_json::from_slice(&blob).expect("decode");
    assert_eq!(
        server_frames(&e.encode(b"\r\n")).0,
        vec![(OP_TEXT, b"PART #a".to_vec())]
    );
}
