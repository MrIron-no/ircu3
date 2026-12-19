use super::*;
use crate::line::parse;
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use ircu3_core::encoding::hex32;
use ircu3_core::ids::{Incarnation, ServerId};
use proptest::prelude::*;

const S: &str = "irc.example.net";
const CTX: ConnCtx<'static> = ConnCtx {
    server_name: S,
    sasl_plain: true,
    sasl_external: false,
    sasl_relay: None,
    flood: UNTHROTTLED,
    class: crate::config::ClassLimits::default_for(&UNTHROTTLED),
    nicklen: 12,
    resume: false,
    resume_plaintext: false,
    caps: crate::config::CapToggles::ALL_ON,
    nick_jupes: &[],
    features: ircu3_core::netconfig::NetFeatures {
        ban_exceptions: false,
        setname: false,
        bot_mode: false,
        monitor: false,
        standard_replies: false,
        sts: false,
        opmode: false,
    },
    sts: None,
};
/// IRCu's receive-queue limits without the input lag: most tests send many lines at one instant.
const UNTHROTTLED: FloodConfig = FloodConfig {
    client_throttle: false,
    ..FloodConfig::IRCU
};
const SEC: u64 = 1_000_000_000;
const T0: u64 = 1_000 * SEC;

fn peer(ip: &str) -> PeerInfo {
    PeerInfo {
        ip: ip.to_string(),
        tls: false,
        cert_sha256: None,
        ..PeerInfo::default()
    }
}

fn conn() -> ClientConn {
    ClientConn::new(peer("192.0.2.7"), T0)
}

fn wire(line: &IrcLine) -> String {
    String::from_utf8(line.format().expect("format")).expect("utf8")
}

/// Every sent line as wire text, in order.
fn sent(events: &[ConnEvent]) -> Vec<String> {
    events
        .iter()
        .flat_map(|e| match e {
            ConnEvent::Send(lines) => lines.iter().map(wire).collect(),
            _ => Vec::new(),
        })
        .collect()
}

fn feed(c: &mut ClientConn, text: &str) -> Vec<ConnEvent> {
    c.on_bytes(text.as_bytes(), T0, &CTX)
}

fn ready(events: &[ConnEvent]) -> Option<(String, String, String, Option<String>)> {
    events.iter().rev().find_map(|e| match e {
        ConnEvent::ReadyToRegister {
            nick,
            ident,
            realname,
            account,
            ..
        } => Some((
            nick.clone(),
            ident.clone(),
            realname.clone(),
            account.clone(),
        )),
        _ => None,
    })
}

/// The generation of the last `ReadyToRegister` in `events`.
fn generation(events: &[ConnEvent]) -> u64 {
    events
        .iter()
        .rev()
        .find_map(|e| match e {
            ConnEvent::ReadyToRegister { generation, .. } => Some(*generation),
            _ => None,
        })
        .expect("ReadyToRegister")
}

/// The generation of the outstanding `ReadyToRegister`.
fn pending_gen(c: &ClientConn) -> u64 {
    match c.pending_ready() {
        Some(ConnEvent::ReadyToRegister { generation, .. }) => generation,
        other => panic!("no pending ready: {other:?}"),
    }
}

fn complete(c: &mut ClientConn, nick: &str, ctx: &WelcomeCtx) -> Vec<IrcLine> {
    let g = pending_gen(c);
    c.complete_registration(g, nick, sid(), ctx)
}

fn closed(events: &[ConnEvent]) -> Option<String> {
    events.iter().find_map(|e| match e {
        ConnEvent::Close(r) => Some(r.clone()),
        _ => None,
    })
}

fn auth_request(events: &[ConnEvent]) -> Option<(u64, AuthRequest)> {
    events.iter().find_map(|e| match e {
        ConnEvent::AuthRequest { attempt, request } => Some((*attempt, request.clone())),
        _ => None,
    })
}

fn plain_b64(user: &str, pass: &str) -> String {
    BASE64.encode(format!("\0{user}\0{pass}"))
}

const MOTD: &[String] = &[];

fn welcome_ctx<'a>(motd: Option<&'a [String]>, lusers: Lusers) -> WelcomeCtx<'a> {
    WelcomeCtx {
        server_name: S,
        network: "ircu3net",
        version: "u3.0.1",
        created: "Sat Dec 12 2026 at 10:00:00 UTC",
        user_modes: "i",
        chan_modes: "beiklmnpst",
        chan_modes_with_param: "beklov",
        features: ircu3_core::netconfig::NetFeatures {
            ban_exceptions: true,
            ..Default::default()
        },
        nicklen: 12,
        lusers,
        motd,
    }
}

fn sid() -> SessionId {
    SessionId(0x0123_4567_89ab_cdef_fedc_ba98_7654_3210)
}

/// A conn that has completed registration as `alice`.
fn registered() -> ClientConn {
    let mut c = conn();
    let ev = feed(&mut c, "NICK alice\r\nUSER a 0 * :Alice\r\n");
    let lines = c.complete_registration(
        generation(&ev),
        "alice",
        sid(),
        &welcome_ctx(None, Lusers::default()),
    );
    assert!(!lines.is_empty());
    c
}

// ---- plain registration ----

#[test]
fn nick_then_user_is_ready() {
    let mut c = conn();
    let ev = feed(&mut c, "NICK alice\r\n");
    assert_eq!(ev, vec![]);
    let ev = feed(&mut c, "USER alice 0 * :Alice Example\r\n");
    assert_eq!(
        ev,
        vec![ConnEvent::ReadyToRegister {
            generation: 1,
            nick: "alice".into(),
            ident: "~alice".into(),
            realname: "Alice Example".into(),
            account: None,
            invisible: false,
        }]
    );
    assert_eq!(c.state, ConnState::Registering);
}

#[test]
fn user_mode_bit_8_asks_for_plus_i() {
    // IRCu `m_user`: a decimal mode with bit 8 set is +i (bit 4, +w, does not exist here), and so is a `+` mode
    // string that sets `i`; anything else is not.
    for (mode, want) in [
        ("8", true),
        ("12", true),
        ("15", true),
        ("0", false),
        ("4", false),
        ("7", false),
        ("8x", false),
        ("*", false),
        ("+i", true),
        ("+wi", true),
        ("+i-i", false),
        ("+w", false),
        ("i", false),
    ] {
        let mut c = conn();
        feed(&mut c, "NICK alice\r\n");
        let ev = feed(&mut c, &format!("USER alice {mode} * :Alice\r\n"));
        let got = ev.iter().find_map(|e| match e {
            ConnEvent::ReadyToRegister { invisible, .. } => Some(*invisible),
            _ => None,
        });
        assert_eq!(got, Some(want), "{mode}");
    }
}

#[test]
fn user_then_nick_is_ready() {
    let mut c = conn();
    assert_eq!(feed(&mut c, "USER bob 8 * :Bob\r\n"), vec![]);
    let ev = feed(&mut c, "NICK bob\r\n");
    assert_eq!(ready(&ev).map(|r| r.0), Some("bob".into()));
}

#[test]
fn ready_in_one_packet_and_split_bytes() {
    let mut c = conn();
    let ev = feed(&mut c, "NICK carol\r\nUSER c 0 * :C\r\n");
    assert!(ready(&ev).is_some());

    let mut c = conn();
    let mut all = Vec::new();
    for b in b"NICK carol\r\nUSER c 0 * :C\r\n" {
        all.extend(c.on_bytes(&[*b], T0, &CTX));
    }
    assert_eq!(ready(&all).map(|r| r.0), Some("carol".into()));
}

#[test]
fn pass_is_ignored() {
    let mut c = conn();
    assert_eq!(feed(&mut c, "PASS secret\r\n"), vec![]);
    let ev = feed(&mut c, "NICK a\r\nUSER a 0 * :a\r\n");
    assert!(ready(&ev).is_some());
}

#[test]
fn complete_registration_sets_state() {
    let mut c = conn();
    feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\n");
    let lines = complete(&mut c, "Guest-0123", &welcome_ctx(None, Lusers::default()));
    assert_eq!(
        wire(&lines[0]),
        ":irc.example.net 001 Guest-0123 :Welcome to the ircu3net IRC Network, Guest-0123\r\n"
    );
    assert_eq!(c.state, ConnState::Registered);
    assert_eq!(c.session, Some(sid()));
    assert_eq!(c.reg.nick.as_deref(), Some("Guest-0123"));
    assert_eq!(c.target(), "Guest-0123");
}

#[test]
fn complete_registration_before_user_or_twice_is_noop() {
    let mut c = conn();
    feed(&mut c, "NICK alice\r\n");
    assert_eq!(c.pending_ready(), None);
    for g in [0, 1] {
        assert!(
            c.complete_registration(g, "alice", sid(), &welcome_ctx(None, Lusers::default()))
                .is_empty()
        );
    }
    assert_eq!(c.state, ConnState::Registering);
    let mut c = registered();
    assert_eq!(c.pending_ready(), None);
    assert!(
        c.complete_registration(1, "x", SessionId(9), &welcome_ctx(None, Lusers::default()))
            .is_empty()
    );
    assert_eq!(c.session, Some(sid()));
}

#[test]
fn nick_change_while_awaiting_server_supersedes() {
    let mut c = conn();
    let ev = feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\n");
    assert_eq!(ready(&ev).map(|r| r.0), Some("alice".into()));
    let ev = feed(&mut c, "NICK alice2\r\n");
    assert_eq!(ready(&ev).map(|r| r.0), Some("alice2".into()));
    // Same nick again: nothing new.
    assert_eq!(feed(&mut c, "NICK alice2\r\n"), vec![]);
}

#[test]
fn reject_nick_sends_433_and_waits_for_new_nick() {
    let mut c = conn();
    let ev = feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\n");
    let lines = c.reject_nick(generation(&ev), "alice", &CTX);
    assert_eq!(
        lines.iter().map(wire).collect::<Vec<_>>(),
        vec![":irc.example.net 433 * alice :Nickname is already in use.\r\n"]
    );
    assert_eq!(c.state, ConnState::Registering);
    assert_eq!(c.reg.nick, None);
    assert_eq!(c.pending_ready(), None);
    // Not ready again until a new NICK.
    assert_eq!(feed(&mut c, "USER a 0 * :A\r\n"), vec![]);
    let ev = feed(&mut c, "NICK alice_\r\n");
    assert_eq!(ready(&ev).map(|r| r.0), Some("alice_".into()));
}

#[test]
fn reject_nick_stale_generation_is_noop() {
    let mut c = conn();
    let v1 = generation(&feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\n"));
    let v2 = generation(&feed(&mut c, "NICK bob\r\n"));
    assert!(v2 > v1);
    assert_eq!(c.reject_nick(v1, "alice", &CTX), vec![]);
    assert_eq!(c.reg.nick.as_deref(), Some("bob"));
    assert_eq!(pending_gen(&c), v2);
    // The current generation can still be completed.
    let lines = c.complete_registration(v2, "bob", sid(), &welcome_ctx(None, Lusers::default()));
    assert_eq!(lines[0].command, "001");
}

#[test]
fn reject_nick_casefolds_rfc1459() {
    let mut c = conn();
    let ev = feed(&mut c, "NICK Al[ice]\r\nUSER a 0 * :A\r\n");
    c.reject_nick(generation(&ev), "al{ICE}", &CTX);
    assert_eq!(c.reg.nick, None);
}

#[test]
fn generations_increase_with_each_ready() {
    let mut c = conn();
    let v1 = generation(&feed(&mut c, "NICK a\r\nUSER a 0 * :A\r\n"));
    let v2 = generation(&feed(&mut c, "NICK b\r\n"));
    let v3 = generation(&feed(&mut c, "USER b 0 * :B\r\n"));
    assert!(v1 < v2 && v2 < v3, "{v1} {v2} {v3}");
}

#[test]
fn complete_stale_generation_while_newer_outstanding_is_noop() {
    let mut c = conn();
    let v1 = generation(&feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\n"));
    let v2 = generation(&feed(&mut c, "NICK alice2\r\n"));
    assert!(
        c.complete_registration(v1, "alice", sid(), &welcome_ctx(None, Lusers::default()))
            .is_empty()
    );
    assert_eq!(c.state, ConnState::Registering);
    assert_eq!(c.session, None);
    assert_eq!(pending_gen(&c), v2);
    let lines = c.complete_registration(v2, "alice2", sid(), &welcome_ctx(None, Lusers::default()));
    assert_eq!(lines[0].command, "001");
    assert_eq!(c.state, ConnState::Registered);
}

#[test]
fn complete_uses_the_ready_snapshot() {
    let mut c = conn();
    feed(
        &mut c,
        "CAP REQ :sasl\r\nNICK alice\r\nUSER alice 0 * :Alice\r\n",
    );
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    let ev = feed(
        &mut c,
        &format!("AUTHENTICATE {}\r\n", plain_b64("alice", "pw")),
    );
    let (attempt, _) = auth_request(&ev).expect("request");
    c.on_auth_result(
        attempt,
        AuthResult::Success {
            account: "alice".into(),
            account_id: 0,
            account_flags: 0,
            oper: None,
        },
        T0,
        &CTX,
    );
    let ev = feed(&mut c, "CAP END\r\n");
    let g = generation(&ev);
    // Details changed behind the connection's back: the burst still shows what the server registered.
    c.reg.user = Some(UserInfo {
        ident: "~other".into(),
        realname: "Other".into(),
        invisible: false,
        modes: "0".into(),
    });
    let lines = c.complete_registration(g, "alice", sid(), &welcome_ctx(None, Lusers::default()));
    assert_eq!(
        wire(&lines[0]),
        ":irc.example.net 900 alice alice!~alice@192.0.2.7 alice :You are now logged in as alice\r\n"
    );
    assert_eq!(c.ident(), Some("~alice"));
}

#[test]
fn pending_ready_re_emits_after_restore() {
    let mut c = conn();
    let ev = feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\n");
    let want = ev.last().cloned();
    assert_eq!(c.pending_ready(), want);
    let json = serde_json::to_string(&c).expect("serialize");
    let mut back: ClientConn = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(back.pending_ready(), want);
    let lines = back.complete_registration(
        generation(&ev),
        "alice",
        sid(),
        &welcome_ctx(None, Lusers::default()),
    );
    assert_eq!(lines[0].command, "001");
    assert_eq!(back.pending_ready(), None);
}

// ---- errors before registration ----

#[test]
fn commands_before_registration_get_451() {
    let mut c = conn();
    for cmd in ["JOIN #a", "PRIVMSG x :hi", "MODE alice", "WHOIS x", "FOO"] {
        let ev = feed(&mut c, &format!("{cmd}\r\n"));
        assert_eq!(
            sent(&ev),
            vec![":irc.example.net 451 * :You have not registered\r\n"],
            "{cmd}"
        );
    }
    feed(&mut c, "NICK alice\r\n");
    assert_eq!(
        sent(&feed(&mut c, "JOIN #a\r\n")),
        vec![":irc.example.net 451 alice :You have not registered\r\n"]
    );
}

#[test]
fn nick_errors() {
    let mut c = conn();
    assert_eq!(
        sent(&feed(&mut c, "NICK\r\n")),
        vec![":irc.example.net 431 * :No nickname given\r\n"]
    );
    assert_eq!(
        sent(&feed(&mut c, "NICK :\r\n")),
        vec![":irc.example.net 431 * :No nickname given\r\n"]
    );
    assert_eq!(
        sent(&feed(&mut c, "NICK 1abc\r\n")),
        vec![":irc.example.net 432 * 1abc :Erroneous Nickname\r\n"]
    );
    assert_eq!(
        sent(&feed(&mut c, "NICK :-a b\r\n")),
        vec![":irc.example.net 432 * -a :Erroneous Nickname\r\n"]
    );
    assert_eq!(
        sent(&feed(&mut c, "NICK ::x\r\n")),
        vec![":irc.example.net 432 * x :Erroneous Nickname\r\n"]
    );
    assert_eq!(c.reg.nick, None);
}

#[test]
fn user_errors() {
    let mut c = conn();
    assert_eq!(
        sent(&feed(&mut c, "USER a 0 *\r\n")),
        vec![":irc.example.net 461 * USER :Not enough parameters\r\n"]
    );
    assert_eq!(c.reg.user, None);
    let mut c = registered();
    assert_eq!(
        sent(&feed(&mut c, "USER a 0 * :A\r\n")),
        vec![":irc.example.net 462 alice :You may not reregister\r\n"]
    );
    assert_eq!(
        sent(&feed(&mut c, "PASS x\r\n")),
        vec![":irc.example.net 462 alice :You may not reregister\r\n"]
    );
    // `parse.c`: `SERVER` from a client is `m_registered`.
    assert_eq!(
        sent(&feed(&mut c, "SERVER x 1 :y\r\n")),
        vec![":irc.example.net 462 alice :You may not reregister\r\n"]
    );
}

#[test]
fn nick_validation_table() {
    let long = "a".repeat(40);
    let twelve = "a".repeat(12);
    let cases: Vec<(&str, Option<&str>)> = vec![
        ("alice", Some("alice")),
        ("Alice99", Some("Alice99")),
        ("a-b", Some("a-b")),
        ("[foo]", Some("[foo]")),
        ("\\bar", Some("\\bar")),
        ("`x^", Some("`x^")),
        ("{a}|b", Some("{a}|b")),
        ("_u", Some("_u")),
        ("x", Some("x")),
        ("1abc", None),
        ("-abc", None),
        ("$abc", None),
        ("~abc", None),
        ("", None),
        ("é", None),
        // Cut at the first non-nick character, as IRCu.
        ("ab$c", Some("ab")),
        ("ab.c", Some("ab")),
        ("abé", Some("ab")),
        ("a~b", Some("a")),
        // Cut at the nick length, as IRCu (`NICKLEN` 12 by default).
        (long.as_str(), Some(twelve.as_str())),
        ("abcdefghijklmnop", Some("abcdefghijkl")),
    ];
    for (input, want) in cases {
        assert_eq!(parse_nick(input, 12).as_deref(), want, "{input:?}");
    }
    assert_eq!(
        parse_nick("abcdefghijklmnop", 15).as_deref(),
        Some("abcdefghijklmno")
    );
}

// ---- ident and host ----

#[test]
fn ident_derivation() {
    let cases = [
        ("alice", "~alice"),
        ("averyverylongname", "~averyvery"),
        ("a@host", "~a"),
        ("@host", "~NoUser"),
        ("a!b", "~a_b"),
        ("~x", "~_x"),
        ("ünï", "~_n_"),
        ("a.b-c_d", "~a.b-c_d"),
    ];
    for (user, want) in cases {
        let got = ident_from_user(user);
        assert_eq!(got, want, "{user:?}");
        assert!(got.len() <= USERLEN);
    }
}

#[test]
fn realname_control_characters_are_stripped() {
    let mut c = conn();
    feed(&mut c, "NICK n\r\n");
    let ev = feed(&mut c, "USER u 0 * :\x02Bold\x0f \x034red\x01\x1f\r\n");
    assert_eq!(ready(&ev).expect("ready").2, "Bold 4red");
    let mut c = conn();
    feed(&mut c, "NICK n\r\n");
    let ev = feed(&mut c, "USER u 0 * :\x02\x03\r\n");
    assert_eq!(ready(&ev).expect("ready").2, "No Info");
}

#[test]
fn ident_and_realname_from_user_command() {
    let mut c = conn();
    feed(&mut c, "NICK n\r\n");
    let ev = feed(&mut c, "USER verylongusername 0 * :\r\n");
    let (_, ident, realname, _) = ready(&ev).expect("ready");
    assert_eq!(ident, "~verylongu");
    assert_eq!(realname, "No Info");
    assert_eq!(c.ident(), Some("~verylongu"));

    let mut c = conn();
    feed(&mut c, "NICK n\r\n");
    let long = "r".repeat(80);
    let ev = feed(&mut c, &format!("USER u 0 * :{long}\r\n"));
    assert_eq!(ready(&ev).expect("ready").2, "r".repeat(REALLEN));
}

#[test]
fn host_derivation() {
    assert_eq!(host_from_ip(""), "unknown");
    assert_eq!(ClientConn::new(peer(""), T0).host(), "unknown");
    assert_eq!(host_from_ip("192.0.2.1"), "192.0.2.1");
    assert_eq!(host_from_ip("2001:db8::1"), "2001:db8::1");
    assert_eq!(host_from_ip("::1"), "0::1");
    assert_eq!(host_from_ip("::ffff:192.0.2.1"), "0::ffff:192.0.2.1");
    assert_eq!(ClientConn::new(peer("::1"), 0).host(), "0::1");
}

// ---- PING / PONG / QUIT ----

/// Before registration `PING` is `451` (IRCu's `parse.c` table: `m_unregistered`); `PONG` is the registration
/// handler's. Once registered `PING` is answered here, unless it names another server: that goes to the command
/// handler (an operator's `mo_ping` routes it).
#[test]
fn ping_pong_before_and_after_registration() {
    let mut c = conn();
    assert_eq!(
        sent(&feed(&mut c, "PING :abc def\r\n")),
        vec![":irc.example.net 451 * :You have not registered\r\n"]
    );
    assert_eq!(feed(&mut c, "PONG :x\r\n"), vec![]);
    let mut c = registered();
    assert_eq!(
        sent(&feed(&mut c, "PING :abc def\r\n")),
        vec![":irc.example.net PONG irc.example.net :abc def\r\n"]
    );
    assert_eq!(
        sent(&feed(&mut c, "PING tok\r\n")),
        vec![":irc.example.net PONG irc.example.net :tok\r\n"]
    );
    assert_eq!(
        sent(&feed(&mut c, "PING tok IRC.example.net\r\n")),
        vec![":irc.example.net PONG irc.example.net :tok\r\n"]
    );
    assert_eq!(
        sent(&feed(&mut c, "PING\r\n")),
        vec![":irc.example.net 409 alice :No origin specified\r\n"]
    );
    let ev = feed(&mut c, "PING tok other.example.net\r\n");
    assert!(
        matches!(&ev[..], [ConnEvent::Command(l)] if l.command == "PING"),
        "{ev:?}"
    );
    assert_eq!(feed(&mut c, "PONG irc.example.net\r\n"), vec![]);
}

#[test]
fn quit_before_registration_closes() {
    let mut c = conn();
    assert_eq!(
        feed(&mut c, "QUIT :bye now\r\nNICK x\r\n"),
        vec![ConnEvent::Quit("Quit: bye now".into())]
    );
    assert_eq!(c.state, ConnState::Closing);
    assert_eq!(feed(&mut c, "NICK y\r\n"), vec![]);
    let mut c = conn();
    assert_eq!(
        feed(&mut c, "QUIT\r\n"),
        vec![ConnEvent::Quit("Quit".into())]
    );
}

/// `parse.c`: an unregistered `POST` (an HTTP request to the IRC port) is `m_quit`.
#[test]
fn post_before_registration_closes() {
    let mut c = conn();
    assert_eq!(
        feed(&mut c, "POST / HTTP/1.1\r\nHost: x\r\n"),
        vec![ConnEvent::Quit("Quit: HTTP/1.1".into())]
    );
}

#[test]
fn registered_commands_pass_up() {
    let mut c = registered();
    let ev = feed(&mut c, "JOIN #a\r\nNICK bob\r\nQUIT :bye\r\n");
    let cmds: Vec<String> = ev
        .iter()
        .map(|e| match e {
            ConnEvent::Command(l) => l.command.clone(),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(cmds, vec!["JOIN", "NICK", "QUIT"]);
    assert_eq!(ev[0], ConnEvent::Command(parse(b"JOIN #a").expect("parse")));
}

// ---- CAP ----

#[test]
fn cap_ls_suspends_registration_until_end() {
    let mut c = conn();
    let ev = feed(&mut c, "CAP LS 302\r\nNICK alice\r\nUSER a 0 * :A\r\n");
    assert_eq!(
        sent(&ev),
        vec![
            ":irc.example.net CAP * LS :account-notify account-tag away-notify batch chghost echo-message extended-join invite-notify labeled-response message-tags multi-prefix sasl=PLAIN server-time userhost-in-names\r\n"
        ]
    );
    assert!(ready(&ev).is_none());
    let ev = feed(&mut c, "CAP REQ :server-time multi-prefix\r\n");
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net CAP alice ACK :multi-prefix server-time\r\n"]
    );
    assert!(ready(&ev).is_none());
    let ev = feed(&mut c, "CAP END\r\n");
    assert_eq!(ready(&ev).map(|r| r.0), Some("alice".into()));
    assert!(c.caps().has(Cap::ServerTime));
    assert!(c.caps().has(Cap::MultiPrefix));
}

#[test]
fn cap_orders() {
    // CAP after NICK/USER still suspends (as long as it arrives before ReadyToRegister).
    let mut c = conn();
    feed(&mut c, "NICK a\r\nCAP LS\r\nUSER a 0 * :A\r\n");
    assert_eq!(c.state, ConnState::Registering);
    let ev = feed(&mut c, "CAP END\r\n");
    assert!(ready(&ev).is_some());

    // CAP REQ without LS suspends too.
    let mut c = conn();
    let ev = feed(&mut c, "CAP REQ :sasl\r\nNICK a\r\nUSER a 0 * :A\r\n");
    assert!(ready(&ev).is_none());
    assert!(ready(&feed(&mut c, "CAP END\r\n")).is_some());

    // CAP END without negotiation is harmless.
    let mut c = conn();
    let ev = feed(&mut c, "CAP END\r\nNICK a\r\nUSER a 0 * :A\r\n");
    assert!(ready(&ev).is_some());

    // CAP LIST does not suspend.
    let mut c = conn();
    let ev = feed(&mut c, "CAP LIST\r\nNICK a\r\nUSER a 0 * :A\r\n");
    assert!(ready(&ev).is_some());
}

#[test]
fn cap_after_registration() {
    let mut c = registered();
    let ev = feed(&mut c, "CAP REQ :message-tags\r\nCAP END\r\n");
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net CAP alice ACK :message-tags\r\n"]
    );
    assert!(c.caps().has(Cap::MessageTags));
    assert!(!ev.iter().any(|e| matches!(e, ConnEvent::Command(_))));
}

// ---- SASL ----

fn sasl_conn() -> ClientConn {
    let mut c = conn();
    feed(
        &mut c,
        "CAP LS 302\r\nCAP REQ :sasl\r\nNICK alice\r\nUSER alice 0 * :Alice\r\n",
    );
    c
}

#[test]
fn sasl_plain_success_flow() {
    let mut c = sasl_conn();
    assert_eq!(
        sent(&feed(&mut c, "AUTHENTICATE PLAIN\r\n")),
        vec!["AUTHENTICATE +\r\n"]
    );
    let ev = feed(
        &mut c,
        &format!("AUTHENTICATE {}\r\n", plain_b64("alice", "pw")),
    );
    let (attempt, req) = auth_request(&ev).expect("request");
    assert_eq!(
        req,
        AuthRequest::Plain {
            authzid: String::new(),
            authcid: "alice".into(),
            password: "pw".into()
        }
    );
    let ev = c.on_auth_result(
        attempt,
        AuthResult::Success {
            account: "alice".into(),
            account_id: 0,
            account_flags: 0,
            oper: None,
        },
        T0,
        &CTX,
    );
    // 900 is deferred to the welcome burst; 903 now.
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net 903 alice :SASL authentication successful\r\n"]
    );
    assert!(ready(&ev).is_none(), "still negotiating");
    assert_eq!(c.account(), Some("alice"));
    let ev = feed(&mut c, "CAP END\r\n");
    assert_eq!(
        ready(&ev),
        Some((
            "alice".into(),
            "~alice".into(),
            "Alice".into(),
            Some("alice".into())
        ))
    );
    let lines = c.complete_registration(
        generation(&ev),
        "alice",
        sid(),
        &welcome_ctx(None, Lusers::default()),
    );
    assert_eq!(
        wire(&lines[0]),
        ":irc.example.net 900 alice alice!~alice@192.0.2.7 alice :You are now logged in as alice\r\n"
    );
    assert_eq!(lines[1].command, "001");
    assert_eq!(
        sent(&feed(&mut c, "AUTHENTICATE PLAIN\r\n")),
        vec![":irc.example.net 907 alice :You have already authenticated using SASL\r\n"]
    );
}

#[test]
fn sasl_before_nick_uses_star() {
    let mut c = conn();
    feed(&mut c, "CAP REQ :sasl\r\nAUTHENTICATE PLAIN\r\n");
    let ev = feed(&mut c, &format!("AUTHENTICATE {}\r\n", plain_b64("u", "p")));
    let (attempt, _) = auth_request(&ev).expect("request");
    let ev = c.on_auth_result(attempt, AuthResult::Failure, T0, &CTX);
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net 904 * :SASL authentication failed\r\n"]
    );
}

#[test]
fn sasl_failure_then_retry() {
    let mut c = sasl_conn();
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    let ev = feed(
        &mut c,
        &format!("AUTHENTICATE {}\r\n", plain_b64("alice", "bad")),
    );
    let (attempt, _) = auth_request(&ev).expect("request");
    let ev = c.on_auth_result(attempt, AuthResult::Failure, T0, &CTX);
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net 904 alice :SASL authentication failed\r\n"]
    );
    assert_eq!(c.account(), None);
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    let ev = feed(
        &mut c,
        &format!("AUTHENTICATE {}\r\n", plain_b64("alice", "pw")),
    );
    let (attempt2, _) = auth_request(&ev).expect("request");
    assert!(attempt2 > attempt);
    // The stale verdict is ignored.
    assert_eq!(
        c.on_auth_result(attempt, AuthResult::Failure, T0, &CTX),
        vec![]
    );
    c.on_auth_result(
        attempt2,
        AuthResult::Success {
            account: "alice".into(),
            account_id: 0,
            account_flags: 0,
            oper: None,
        },
        T0,
        &CTX,
    );
    assert_eq!(c.account(), Some("alice"));
}

#[test]
fn sasl_client_abort() {
    let mut c = sasl_conn();
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    assert_eq!(
        sent(&feed(&mut c, "AUTHENTICATE *\r\n")),
        vec![":irc.example.net 906 alice :SASL authentication aborted\r\n"]
    );
    assert!(!c.reg.sasl.in_progress());
    // Aborting before the request reached the backend is not a failure.
    assert_eq!(c.reg.sasl_failures, 0);
}

fn cancelled(events: &[ConnEvent]) -> Option<u64> {
    events.iter().find_map(|e| match e {
        ConnEvent::AuthCancel { attempt } => Some(*attempt),
        _ => None,
    })
}

#[test]
fn sasl_abort_while_pending_cancels_and_counts_as_failure() {
    let mut c = sasl_conn();
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    let ev = feed(
        &mut c,
        &format!("AUTHENTICATE {}\r\n", plain_b64("alice", "pw")),
    );
    let (attempt, _) = auth_request(&ev).expect("request");
    let ev = feed(&mut c, "AUTHENTICATE *\r\n");
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net 906 alice :SASL authentication aborted\r\n"]
    );
    assert_eq!(cancelled(&ev), Some(attempt));
    assert_eq!(c.reg.sasl_failures, 1);
    // Until the aborted attempt is answered, a new exchange is refused.
    assert_eq!(
        sent(&feed(&mut c, "AUTHENTICATE PLAIN\r\n")),
        vec![":irc.example.net 904 alice :SASL authentication failed\r\n"]
    );
    assert_eq!(c.reg.sasl_failures, 2);
    assert_eq!(
        c.on_auth_result(attempt, AuthResult::Failure, T0, &CTX),
        vec![]
    );
    assert_eq!(
        sent(&feed(&mut c, "AUTHENTICATE PLAIN\r\n")),
        vec!["AUTHENTICATE +\r\n"]
    );
}

#[test]
fn sasl_abort_loop_has_one_verification_outstanding_and_closes() {
    let mut c = sasl_conn();
    let payload = format!("AUTHENTICATE {}\r\n", plain_b64("alice", "pw"));
    let mut requests = 0;
    let mut cancels = 0;
    let mut close = None;
    for _ in 0..20 {
        for line in [
            "AUTHENTICATE PLAIN\r\n",
            payload.as_str(),
            "AUTHENTICATE *\r\n",
        ] {
            let events = feed(&mut c, line);
            requests += usize::from(auth_request(&events).is_some());
            cancels += usize::from(cancelled(&events).is_some());
            close = close.or(closed(&events));
        }
    }
    assert_eq!(requests, 1, "no verdict came back: one request only");
    assert_eq!(cancels, 1);
    assert_eq!(c.state, ConnState::Closing);
    assert_eq!(close, Some(REASON_SASL_FAILURES.to_string()));
}

#[test]
fn sasl_timeout_while_pending_cancels() {
    let mut c = sasl_conn();
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    let ev = feed(
        &mut c,
        &format!("AUTHENTICATE {}\r\n", plain_b64("alice", "pw")),
    );
    let (attempt, _) = auth_request(&ev).expect("request");
    let ev = c.on_sweep(T0 + SASL_TIMEOUT_NS + 1, &CTX);
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net 906 alice :SASL authentication aborted\r\n"]
    );
    assert_eq!(cancelled(&ev), Some(attempt));
}

#[test]
fn sasl_without_cap_is_ignored() {
    let mut c = conn();
    assert_eq!(feed(&mut c, "AUTHENTICATE PLAIN\r\n"), vec![]);
    assert_eq!(
        sent(&feed(&mut c, "AUTHENTICATE\r\n")),
        vec![":irc.example.net 461 * AUTHENTICATE :Not enough parameters\r\n"]
    );
}

#[test]
fn cap_req_minus_sasl_mid_exchange_aborts() {
    let mut c = sasl_conn();
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    let ev = feed(
        &mut c,
        &format!("AUTHENTICATE {}\r\n", plain_b64("alice", "pw")),
    );
    let (attempt, _) = auth_request(&ev).expect("request");
    let ev = feed(&mut c, "CAP REQ :-sasl\r\n");
    assert_eq!(
        sent(&ev),
        vec![
            ":irc.example.net CAP alice ACK :-sasl\r\n",
            ":irc.example.net 906 alice :SASL authentication aborted\r\n",
        ]
    );
    assert_eq!(cancelled(&ev), Some(attempt));
    assert_eq!(c.reg.sasl_failures, 1);
    // The late verdict is ignored.
    let ev = c.on_auth_result(
        attempt,
        AuthResult::Success {
            account: "alice".into(),
            account_id: 0,
            account_flags: 0,
            oper: None,
        },
        T0,
        &CTX,
    );
    assert_eq!(ev, vec![]);
    assert_eq!(c.account(), None);
    // -sasl without an exchange: just the ACK.
    let mut c = sasl_conn();
    assert_eq!(
        sent(&feed(&mut c, "CAP REQ :-sasl\r\n")),
        vec![":irc.example.net CAP alice ACK :-sasl\r\n"]
    );
}

#[test]
fn cap_end_mid_exchange_aborts_and_registers_without_account() {
    let mut c = sasl_conn();
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    let ev = feed(&mut c, "CAP END\r\n");
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net 906 alice :SASL authentication aborted\r\n"]
    );
    assert_eq!(ready(&ev).expect("ready").3, None);
}

#[test]
fn sasl_login_while_awaiting_server_re_emits_ready() {
    let mut c = conn();
    feed(&mut c, "CAP REQ :sasl\r\nCAP END\r\n");
    let ev = feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\n");
    assert_eq!(ready(&ev).expect("ready").3, None);
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    let ev = feed(
        &mut c,
        &format!("AUTHENTICATE {}\r\n", plain_b64("alice", "pw")),
    );
    let (attempt, _) = auth_request(&ev).expect("request");
    let ev = c.on_auth_result(
        attempt,
        AuthResult::Success {
            account: "alice".into(),
            account_id: 0,
            account_flags: 0,
            oper: None,
        },
        T0,
        &CTX,
    );
    assert_eq!(ready(&ev).expect("ready").3, Some("alice".into()));
}

#[test]
fn complete_while_sasl_pending_aborts_without_account() {
    let mut c = conn();
    feed(&mut c, "CAP REQ :sasl\r\nCAP END\r\n");
    let ev = feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\n");
    let g = generation(&ev);
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    let ev = feed(
        &mut c,
        &format!("AUTHENTICATE {}\r\n", plain_b64("alice", "pw")),
    );
    let (attempt, _) = auth_request(&ev).expect("request");
    let lines = c.complete_registration(g, "alice", sid(), &welcome_ctx(None, Lusers::default()));
    assert_eq!(
        wire(&lines[0]),
        ":irc.example.net 906 alice :SASL authentication aborted\r\n"
    );
    assert_eq!(lines[1].command, "001");
    assert!(lines.iter().all(|l| l.command != "900"));
    assert!(!c.reg.sasl.in_progress());
    assert_eq!(c.account(), None);
    // The late verdict is dropped: no account, no 903.
    let ev = c.on_auth_result(
        attempt,
        AuthResult::Success {
            account: "alice".into(),
            account_id: 0,
            account_flags: 0,
            oper: None,
        },
        T0,
        &CTX,
    );
    assert_eq!(ev, vec![]);
    assert_eq!(c.account(), None);
    // No SASL timeout fires later either.
    assert_eq!(
        sent(&c.on_sweep(T0 + SASL_TIMEOUT_NS, &CTX)),
        Vec::<String>::new()
    );
}

#[test]
fn sasl_login_while_awaiting_supersedes_with_new_generation() {
    let mut c = conn();
    feed(&mut c, "CAP REQ :sasl\r\nCAP END\r\n");
    let v1 = generation(&feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\n"));
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    let ev = feed(
        &mut c,
        &format!("AUTHENTICATE {}\r\n", plain_b64("alice", "pw")),
    );
    let (attempt, _) = auth_request(&ev).expect("request");
    let ev = c.on_auth_result(
        attempt,
        AuthResult::Success {
            account: "alice".into(),
            account_id: 0,
            account_flags: 0,
            oper: None,
        },
        T0,
        &CTX,
    );
    let v2 = generation(&ev);
    assert!(v2 > v1);
    // v1 (no account) is stale now.
    assert!(
        c.complete_registration(v1, "alice", sid(), &welcome_ctx(None, Lusers::default()))
            .is_empty()
    );
    let lines = c.complete_registration(v2, "alice", sid(), &welcome_ctx(None, Lusers::default()));
    assert_eq!(lines[0].command, "900");
    assert_eq!(c.account(), Some("alice"));
}

#[test]
fn invalid_account_from_backend_is_a_failure() {
    for bad in [
        "",
        "has space",
        "a\r\nQUIT",
        "x!y",
        "a@b",
        ":lead",
        "ünï",
        // ircu2 ACCOUNTLEN is 12 (`include/ircd_defs.h:71`).
        "abcdefghijklm",
        &"a".repeat(ACCOUNTLEN + 1),
    ] {
        let mut c = sasl_conn();
        feed(&mut c, "AUTHENTICATE PLAIN\r\n");
        let ev = feed(
            &mut c,
            &format!("AUTHENTICATE {}\r\n", plain_b64("alice", "pw")),
        );
        let (attempt, _) = auth_request(&ev).expect("request");
        let ev = c.on_auth_result(
            attempt,
            AuthResult::Success {
                account: bad.to_string(),
                account_id: 0,
                account_flags: 0,
                oper: None,
            },
            T0,
            &CTX,
        );
        assert_eq!(
            sent(&ev),
            vec![":irc.example.net 904 alice :SASL authentication failed\r\n"],
            "{bad:?}"
        );
        assert_eq!(c.account(), None);
    }
    assert!(valid_account("Alice_[1]"));
    assert!(valid_account(&"a".repeat(ACCOUNTLEN)));
    assert!(valid_account("abcdefghijkl"));
}

#[test]
fn sasl_attempt_limit_closes() {
    let mut c = sasl_conn();
    let mut events = Vec::new();
    for i in 0..MAX_SASL_FAILURES {
        assert_eq!(c.state, ConnState::Registering, "attempt {i}");
        feed(&mut c, "AUTHENTICATE PLAIN\r\n");
        // Undecodable response: 904 without asking the backend.
        events = feed(&mut c, "AUTHENTICATE !!!!\r\n");
    }
    assert_eq!(
        sent(&events),
        vec![":irc.example.net 904 alice :SASL authentication failed\r\n"]
    );
    assert_eq!(closed(&events), Some(REASON_SASL_FAILURES.to_string()));
    assert_eq!(c.state, ConnState::Closing);
}

#[test]
fn sasl_third_failure_sends_904_then_closes() {
    let mut c = sasl_conn();
    for i in 0..2 {
        feed(&mut c, "AUTHENTICATE PLAIN\r\n");
        let ev = feed(&mut c, "AUTHENTICATE !!!!\r\n");
        assert_eq!(closed(&ev), None, "failure {i}");
        assert_eq!(c.state, ConnState::Registering, "failure {i}");
    }
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    let ev = feed(&mut c, "AUTHENTICATE !!!!\r\n");
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net 904 alice :SASL authentication failed\r\n"]
    );
    assert_eq!(
        closed(&ev),
        Some("Too many authentication failures".to_string())
    );
    assert_eq!(c.state, ConnState::Closing);
}

#[test]
fn sasl_failures_from_backend_count() {
    let mut c = sasl_conn();
    for _ in 0..MAX_SASL_FAILURES {
        feed(&mut c, "AUTHENTICATE PLAIN\r\n");
        let ev = feed(
            &mut c,
            &format!("AUTHENTICATE {}\r\n", plain_b64("alice", "x")),
        );
        let (attempt, _) = auth_request(&ev).expect("request");
        let ev = c.on_auth_result(attempt, AuthResult::Failure, T0, &CTX);
        if c.state == ConnState::Closing {
            assert_eq!(closed(&ev), Some(REASON_SASL_FAILURES.to_string()));
        }
    }
    assert_eq!(c.state, ConnState::Closing);
}

#[test]
fn sasl_unknown_mechanism_counts_as_failure() {
    let mut c = sasl_conn();
    assert_eq!(
        sent(&feed(&mut c, "AUTHENTICATE FOO\r\n")),
        vec![
            ":irc.example.net 908 alice PLAIN :are available SASL mechanisms\r\n",
            ":irc.example.net 904 alice :SASL authentication failed\r\n",
        ]
    );
    assert_eq!(c.reg.sasl_failures, 1);
}

#[test]
fn sasl_external_uses_peer_cert() {
    let ctx = ConnCtx {
        server_name: S,
        sasl_plain: true,
        sasl_external: true,
        sasl_relay: None,
        flood: UNTHROTTLED,
        class: crate::config::ClassLimits::default_for(&UNTHROTTLED),
        nicklen: 12,
        resume: false,
        resume_plaintext: false,
        caps: crate::config::CapToggles::ALL_ON,
        nick_jupes: &[],
        features: ircu3_core::netconfig::NetFeatures {
            ban_exceptions: false,
            setname: false,
            bot_mode: false,
            monitor: false,
            standard_replies: false,
            sts: false,
            opmode: false,
        },
        sts: None,
    };
    let mut c = ClientConn::new(
        PeerInfo {
            ip: "192.0.2.1".into(),
            tls: true,
            cert_sha256: Some("abcd".into()),
            ..PeerInfo::default()
        },
        T0,
    );
    c.on_bytes(b"CAP REQ :sasl\r\nAUTHENTICATE EXTERNAL\r\n", T0, &ctx);
    let ev = c.on_bytes(b"AUTHENTICATE +\r\n", T0, &ctx);
    assert_eq!(
        auth_request(&ev).map(|r| r.1),
        Some(AuthRequest::External {
            cert_sha256: "abcd".into(),
            authzid: String::new(),
        })
    );
}

// ---- timers ----

#[test]
fn registration_timeout() {
    let mut c = conn();
    feed(&mut c, "NICK a\r\n");
    assert_eq!(c.on_sweep(T0 + REGISTRATION_TIMEOUT_NS - 1, &CTX), vec![]);
    assert_eq!(
        c.on_sweep(T0 + REGISTRATION_TIMEOUT_NS, &CTX),
        vec![ConnEvent::Close(REASON_REGISTRATION_TIMEOUT.into())]
    );
    assert_eq!(c.state, ConnState::Closing);
    assert_eq!(c.on_sweep(T0 + 2 * REGISTRATION_TIMEOUT_NS, &CTX), vec![]);
}

#[test]
fn registration_timeout_not_reset_by_traffic() {
    let mut c = conn();
    c.on_bytes(b"PING x\r\n", T0 + 59 * SEC, &CTX);
    assert_eq!(
        closed(&c.on_sweep(T0 + 60 * SEC, &CTX)),
        Some(REASON_REGISTRATION_TIMEOUT.into())
    );
}

#[test]
fn registered_conn_has_no_registration_timeout() {
    let mut c = registered();
    c.on_bytes(b"PONG x\r\n", T0 + 100 * SEC, &CTX);
    assert_eq!(c.on_sweep(T0 + 101 * SEC, &CTX), vec![]);
}

#[test]
fn sasl_exchange_timeout() {
    let mut c = sasl_conn();
    c.on_bytes(b"AUTHENTICATE PLAIN\r\n", T0 + SEC, &CTX);
    // Further chunks do not restart the clock.
    c.on_bytes(
        &[b"AUTHENTICATE ".as_slice(), &[b'A'; 400], b"\r\n"].concat(),
        T0 + 20 * SEC,
        &CTX,
    );
    assert_eq!(c.on_sweep(T0 + SEC + SASL_TIMEOUT_NS - 1, &CTX), vec![]);
    let ev = c.on_sweep(T0 + SEC + SASL_TIMEOUT_NS, &CTX);
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net 906 alice :SASL authentication aborted\r\n"]
    );
    assert!(!c.reg.sasl.in_progress());
    assert_eq!(c.on_sweep(T0 + 2 * SEC + SASL_TIMEOUT_NS, &CTX), vec![]);
}

#[test]
fn sasl_timeout_covers_pending_backend() {
    let mut c = sasl_conn();
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    let ev = feed(
        &mut c,
        &format!("AUTHENTICATE {}\r\n", plain_b64("alice", "pw")),
    );
    let (attempt, _) = auth_request(&ev).expect("request");
    let ev = c.on_sweep(T0 + SASL_TIMEOUT_NS, &CTX);
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net 906 alice :SASL authentication aborted\r\n"]
    );
    assert_eq!(
        c.on_auth_result(
            attempt,
            AuthResult::Success {
                account: "alice".into(),
                account_id: 0,
                account_flags: 0,
                oper: None
            },
            T0,
            &CTX
        ),
        vec![]
    );
}

#[test]
fn finished_sasl_does_not_time_out() {
    let mut c = sasl_conn();
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    feed(&mut c, "AUTHENTICATE *\r\n");
    assert_eq!(c.on_sweep(T0 + SASL_TIMEOUT_NS, &CTX), vec![]);
}

#[test]
fn ping_idle_and_timeout() {
    let mut c = registered();
    assert_eq!(c.on_sweep(T0 + PING_IDLE_NS - 1, &CTX), vec![]);
    let ev = c.on_sweep(T0 + PING_IDLE_NS, &CTX);
    assert_eq!(sent(&ev), vec!["PING :irc.example.net\r\n"]);
    assert!(c.ping_sent);
    // Only one PING per idle period.
    assert_eq!(c.on_sweep(T0 + PING_IDLE_NS + SEC, &CTX), vec![]);
    assert_eq!(
        c.on_sweep(T0 + PING_TIMEOUT_NS, &CTX),
        vec![ConnEvent::Close(REASON_PING_TIMEOUT.into())]
    );
    assert_eq!(c.state, ConnState::Closing);
}

#[test]
fn any_traffic_resets_idle() {
    let mut c = registered();
    c.on_sweep(T0 + PING_IDLE_NS, &CTX);
    c.on_bytes(b"PONG :irc.example.net\r\n", T0 + PING_IDLE_NS + SEC, &CTX);
    assert!(!c.ping_sent);
    assert_eq!(c.last_rx_mono, T0 + PING_IDLE_NS + SEC);
    assert_eq!(c.on_sweep(T0 + PING_TIMEOUT_NS, &CTX), vec![]);
    let ev = c.on_sweep(T0 + 2 * PING_IDLE_NS + SEC, &CTX);
    assert_eq!(sent(&ev), vec!["PING :irc.example.net\r\n"]);
}

// ---- line errors ----

#[test]
fn too_long_line_gets_417_and_is_dropped() {
    let mut c = conn();
    let long = format!("NICK {}\r\n", "a".repeat(600));
    assert_eq!(
        sent(&feed(&mut c, &long)),
        vec![":irc.example.net 417 * :Input line was too long\r\n"]
    );
    assert_eq!(c.reg.nick, None);
    assert_eq!(c.state, ConnState::Registering);
    let mut c = registered();
    let long = format!("PRIVMSG x :{}\r\n", "a".repeat(600));
    let ev = feed(&mut c, &long);
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net 417 alice :Input line was too long\r\n"]
    );
    assert!(!ev.iter().any(|e| matches!(e, ConnEvent::Command(_))));
}

#[test]
fn overflow_closes() {
    // Without receive-queue limits large enough to hold it, such a line is an Excess Flood first.
    let ctx = ConnCtx {
        flood: FloodConfig {
            client_flood: usize::MAX,
            ..UNTHROTTLED
        },
        class: crate::config::ClassLimits {
            maxflood: usize::MAX,
            pingfreq_secs: 90,
        },
        ..CTX
    };
    let mut c = conn();
    let ev = c.on_bytes(&vec![b'a'; crate::line::MAX_LINE_BYTES + 10], T0, &ctx);
    assert_eq!(ev, vec![ConnEvent::Close(REASON_OVERFLOW.into())]);
    assert_eq!(c.state, ConnState::Closing);
    assert_eq!(feed(&mut c, "\r\nNICK a\r\n"), vec![]);
}

#[test]
fn malformed_and_empty_lines_are_dropped() {
    let mut c = conn();
    assert_eq!(
        feed(&mut c, "\r\n   \r\n:\r\n@ X\r\n12ab\r\nA\0B\r\n"),
        vec![]
    );
}

// ---- welcome burst goldens ----

#[test]
fn welcome_burst_golden_with_motd() {
    let mut c = conn();
    feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\n");
    let motd = vec!["Hello".to_string(), "World".to_string()];
    let lusers = Lusers {
        users: 5,
        invisible: 2,
        servers: 3,
        opers: 1,
        unknown: 4,
        channels: 6,
        local_clients: 7,
        local_servers: 2,
        max_connections: 12,
        max_clients: 9,
    };
    let lines = complete(&mut c, "alice", &welcome_ctx(Some(&motd), lusers));
    let got: Vec<String> = lines.iter().map(wire).collect();
    let want = vec![
        ":irc.example.net 001 alice :Welcome to the ircu3net IRC Network, alice\r\n",
        ":irc.example.net 002 alice :Your host is irc.example.net, running version u3.0.1\r\n",
        ":irc.example.net 003 alice :This server was created Sat Dec 12 2026 at 10:00:00 UTC\r\n",
        ":irc.example.net 004 alice irc.example.net u3.0.1 i beiklmnpst beklov\r\n",
        ":irc.example.net 005 alice WHOX WALLCHOPS WALLVOICES USERIP CPRIVMSG CNOTICE SILENCE=25 MODES=6 MAXCHANNELS=10 MAXBANS=100 NICKLEN=12 :are supported by this server\r\n",
        ":irc.example.net 005 alice MAXNICKLEN=15 TOPICLEN=160 AWAYLEN=160 KICKLEN=160 CHANNELLEN=200 MAXCHANNELLEN=200 CHANTYPES=# PREFIX=(ov)@+ STATUSMSG=@+ CHANMODES=be,k,l,imnpstrDdRcCuMZ CASEMAPPING=rfc1459 NETWORK=ircu3net CLIENTTAGDENY=* :are supported by this server\r\n",
        ":irc.example.net 005 alice EXCEPTS=e MAXLIST=e:100 TARGMAX=PRIVMSG:20,NOTICE:20,TAGMSG:20 :are supported by this server\r\n",
        ":irc.example.net 251 alice :There are 5 users and 2 invisible on 3 servers\r\n",
        ":irc.example.net 252 alice 1 :operator(s) online\r\n",
        ":irc.example.net 253 alice 4 :unknown connection(s)\r\n",
        ":irc.example.net 254 alice 6 :channels formed\r\n",
        ":irc.example.net 255 alice :I have 7 clients and 2 servers\r\n",
        ":irc.example.net NOTICE alice :Highest connection count: 12 (9 clients)\r\n",
        ":irc.example.net 375 alice :- irc.example.net Message of the Day - \r\n",
        ":irc.example.net 372 alice :- Hello\r\n",
        ":irc.example.net 372 alice :- World\r\n",
        ":irc.example.net 376 alice :End of /MOTD command.\r\n",
    ];
    assert_eq!(got, want);
}

#[test]
fn welcome_burst_golden_without_motd_and_zero_counts() {
    let mut c = conn();
    feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\n");
    let lusers = Lusers {
        users: 1,
        servers: 1,
        local_clients: 1,
        max_connections: 1,
        max_clients: 1,
        ..Lusers::default()
    };
    let lines = complete(&mut c, "alice", &welcome_ctx(None, lusers));
    let got: Vec<String> = lines.iter().skip(7).map(wire).collect();
    assert_eq!(
        got,
        vec![
            ":irc.example.net 251 alice :There are 1 users and 0 invisible on 1 servers\r\n",
            ":irc.example.net 255 alice :I have 1 clients and 0 servers\r\n",
            ":irc.example.net NOTICE alice :Highest connection count: 1 (1 clients)\r\n",
            ":irc.example.net 422 alice :MOTD File is missing\r\n",
        ]
    );
}

#[test]
fn empty_motd_is_start_and_end() {
    assert_eq!(
        motd_lines(S, "n", Some(MOTD))
            .iter()
            .map(|l| l.command.as_str())
            .collect::<Vec<_>>(),
        vec!["375", "376"]
    );
}

// ---- session id ----

#[test]
fn session_id_is_first_16_bytes_of_hash() {
    let origin = OriginId {
        server: ServerId(3),
        incarnation: Incarnation(1_700_000_000_000),
    };
    let id = derive_session_id(origin, 42);
    let hash = hash_bytes(&encode(&(origin, 42u64)));
    assert_eq!(id.to_string(), hex32(&hash)[..32]);
    assert_ne!(derive_session_id(origin, 43), id);
    assert_eq!(derive_session_id(origin, 42), id);
}

// ---- serde ----

#[test]
fn serde_round_trip() {
    let mut c = sasl_conn();
    feed(&mut c, "AUTHENTICATE PLAIN\r\n");
    c.ghost_since = Some(5);
    let json = serde_json::to_string(&c).expect("serialize");
    let back: ClientConn = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(serde_json::to_string(&back).expect("serialize"), json);
    assert_eq!(back.reg, c.reg);
    assert_eq!(back.caps(), c.caps());
    assert_eq!(back.host(), c.host());

    let c = registered();
    let json = serde_json::to_string(&c).expect("serialize");
    let mut back: ClientConn = serde_json::from_str(&json).expect("deserialize");
    assert_eq!(back.state, ConnState::Registered);
    assert_eq!(back.session, Some(sid()));
    // Still works after the round trip.
    assert_eq!(
        sent(&feed(&mut back, "PING x\r\n")),
        vec![":irc.example.net PONG irc.example.net :x\r\n"]
    );
}

// ---- properties ----

fn check_events(events: &[ConnEvent]) -> Result<(), TestCaseError> {
    for e in events {
        if let ConnEvent::Send(lines) = e {
            for l in lines {
                prop_assert!(l.format().is_ok(), "unformattable {l:?}");
            }
        }
        if let ConnEvent::ReadyToRegister { nick, ident, .. } = e {
            prop_assert!(parse_nick(nick, CTX.nicklen).as_deref() == Some(nick.as_str()));
            prop_assert!(user_prefix(nick, ident, "h").is_some());
        }
    }
    Ok(())
}

fn arb_chunk() -> impl Strategy<Value = Vec<u8>> {
    let words = prop::sample::select(vec![
        "CAP LS 302\r\n",
        "CAP REQ :sasl\r\n",
        "CAP REQ :-sasl\r\n",
        "CAP END\r\n",
        "NICK alice\r\n",
        "NICK :\r\n",
        "USER a 0 * :A\r\n",
        "AUTHENTICATE PLAIN\r\n",
        "AUTHENTICATE *\r\n",
        "AUTHENTICATE +\r\n",
        "PING :x y\r\n",
        "JOIN #a\r\n",
        "QUIT :bye\r\n",
        "\r\n",
    ]);
    prop_oneof![
        prop::collection::vec(any::<u8>(), 0..700),
        words.prop_map(|w| w.as_bytes().to_vec()),
        "[ -~]{0,40}".prop_map(|s| format!("NICK {s}\r\n").into_bytes()),
        "[ -~]{0,40}".prop_map(|s| format!("USER {s}\r\n").into_bytes()),
        "[ -~]{0,40}".prop_map(|s| format!("CAP {s}\r\n").into_bytes()),
        "[ -~]{0,40}".prop_map(|s| format!("AUTHENTICATE {s}\r\n").into_bytes()),
        "[ -~]{0,600}".prop_map(|s| format!("PING :{s}\r\n").into_bytes()),
    ]
}

proptest! {
    #[test]
    fn arbitrary_input_never_panics_or_emits_bad_lines(
        chunks in prop::collection::vec(arb_chunk(), 0..30),
        complete in any::<bool>(),
    ) {
        let mut c = conn();
        let mut now = T0;
        for chunk in &chunks {
            now += SEC;
            let ev = c.on_bytes(chunk, now, &CTX);
            check_events(&ev)?;
            if let Some((attempt, _)) = auth_request(&ev) {
                let ev = c.on_auth_result(attempt, AuthResult::Success { account: "acct".into(), account_id: 0, account_flags: 0, oper: None }, now, &CTX);
                check_events(&ev)?;
            }
            if complete && let Some((nick, ..)) = ready(&ev) {
                let lines = c.complete_registration(generation(&ev), &nick, sid(), &welcome_ctx(None, Lusers::default()));
                for l in &lines {
                    prop_assert!(l.format().is_ok(), "unformattable {l:?}");
                }
            }
            check_events(&c.on_sweep(now, &CTX))?;
        }
        check_events(&c.on_sweep(now + PING_TIMEOUT_NS, &CTX))?;
    }
}

#[test]
fn valid_nicks_follow_local_rules() {
    // Up to MAXNICKLEN, whatever the network's current nick length.
    let longest = "n".repeat(usize::from(MAX_NICKLEN));
    for ok in ["alice", "[a]-b_c`{|}^", "A", &longest, "Guest-0123abcd"] {
        assert!(is_valid_nick(ok), "{ok:?}");
    }
    let too_long = "n".repeat(usize::from(MAX_NICKLEN) + 1);
    for bad in [
        "",
        "@eve",
        "+eve",
        "-eve",
        "1eve",
        "e ve",
        "eve!x@y",
        "ev:e",
        "é",
        "#c",
        &too_long,
        // Longer than MAXNICKLEN: no nick is exempt.
        "Guest-0123456789ab",
        "Guest-0123456789abcdeffedcba9876543210",
    ] {
        assert!(!is_valid_nick(bad), "{bad:?}");
    }
}

// ---- Hydra attach (hydra.md) ----

const HYDRA_CTX: ConnCtx<'static> = CTX;

fn hfeed(c: &mut ClientConn, text: &str) -> Vec<ConnEvent> {
    c.on_bytes(text.as_bytes(), T0, &HYDRA_CTX)
}

/// A connection over TLS: the only kind Hydra is offered on.
fn tls_conn() -> ClientConn {
    ClientConn::new(
        PeerInfo {
            tls: true,
            ..peer("192.0.2.7")
        },
        T0,
    )
}

/// The Hydra cap is offered only over TLS, with the standby limit as its value in `LS 302`; on plaintext it is not
/// listed and a `REQ` of it is refused.
#[test]
fn hydra_cap_is_offered_only_over_tls() {
    let mut c = conn();
    let ls = sent(&hfeed(&mut c, "CAP LS 302\r\n")).concat();
    assert!(!ls.contains("undernet.org/hydra"), "{ls}");
    assert_eq!(
        sent(&hfeed(
            &mut c,
            "CAP REQ :undernet.org/hydra message-tags\r\n"
        )),
        vec![":irc.example.net CAP * NAK :undernet.org/hydra message-tags\r\n"]
    );
    assert!(!c.caps().has(Cap::Hydra));
    let mut c = tls_conn();
    let ls = sent(&hfeed(&mut c, "CAP LS 302\r\n")).concat();
    assert!(
        ls.contains(&format!(
            " undernet.org/hydra=standbys={} ",
            ircu3_core::rules::MAX_HYDRA_STANDBYS
        )),
        "{ls}"
    );
    hfeed(&mut c, "CAP REQ :undernet.org/hydra message-tags\r\n");
    assert!(c.caps().has(Cap::Hydra));
    // A gateway that says the client is not on TLS takes the cap away.
    c.drop_tls();
    assert!(!c.peer.tls && c.peer.cert_sha256.is_none());
    assert!(!c.caps().has(Cap::Hydra));
    assert!(c.caps().has(Cap::MessageTags));
}

/// A connection registers one way: `HYDRA ATTACH` while a `RESUME` is outstanding, or after a registration was
/// started, is refused with `462` and changes nothing (as `RESUME` on an attaching connection is `CANNOT_RESUME`).
#[test]
fn hydra_attach_is_refused_once_another_registration_started() {
    let resume_ctx = ConnCtx {
        resume: true,
        resume_plaintext: true,
        ..HYDRA_CTX
    };
    let mut c = tls_conn();
    let ev = c.on_bytes(
        b"CAP LS 302\r\nCAP REQ :undernet.org/hydra message-tags undernet.org/resume\r\nRESUME tok\r\n\
          HYDRA ATTACH s t\r\n",
        T0,
        &resume_ctx,
    );
    assert!(
        sent(&ev).contains(&":irc.example.net 462 * :You may not reregister\r\n".to_string()),
        "{ev:?}"
    );
    assert!(!c.attaching() && c.resuming() && closed(&ev).is_none());
    // A registration already emitted.
    let mut c = tls_conn();
    let ev = hfeed(
        &mut c,
        "CAP REQ :undernet.org/hydra message-tags\r\nNICK x\r\nUSER x 0 * :x\r\nCAP END\r\nHYDRA ATTACH s t\r\n",
    );
    assert!(ready(&ev).is_some());
    assert!(sent(&ev).iter().any(|l| l.contains(" 462 ")), "{ev:?}");
    assert!(!c.attaching() && attach_event(&ev).is_none() && closed(&ev).is_none());
}

/// A connection of a Hydra session keeps `undernet.org/hydra`, `message-tags` and `echo-message`: a `REQ` dropping
/// one is NAKed; once it leaves the session it may drop them.
#[test]
fn a_hydra_connection_cannot_drop_the_required_caps() {
    let mut c = tls_conn();
    hfeed(
        &mut c,
        "CAP REQ :undernet.org/hydra message-tags echo-message server-time\r\nNICK a\r\nUSER a 0 * :a\r\nCAP END\r\n",
    );
    complete(&mut c, "a", &welcome_ctx(None, Lusers::default()));
    for link in [HydraLink::Primary, HydraLink::Standby] {
        c.hydra_link = link;
        for req in ["-undernet.org/hydra", "-message-tags", "-echo-message"] {
            let ev = hfeed(&mut c, &format!("CAP REQ :{req}\r\n"));
            assert_eq!(
                sent(&ev),
                vec![format!(":irc.example.net CAP a NAK :{req}\r\n")]
            );
        }
    }
    assert!(
        c.caps().has(Cap::Hydra)
            && c.caps().has(Cap::MessageTags)
            && c.caps().has(Cap::EchoMessage)
    );
    c.hydra_link = HydraLink::None;
    let ev = hfeed(&mut c, "CAP REQ :-message-tags\r\n");
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net CAP a ACK :-message-tags\r\n"]
    );
}

/// The account of a Hydra session never changes: a primary's re-authentication is `907`, and a standby may not send
/// `AUTHENTICATE` at all (`FAIL AUTHENTICATE NOT_PRIMARY`, as for any command but the standby's few).
#[test]
fn a_hydra_connection_cannot_change_its_account() {
    let mut c = tls_conn();
    hfeed(&mut c, "CAP REQ :undernet.org/hydra message-tags sasl\r\n");
    let ev = hfeed(
        &mut c,
        &format!(
            "AUTHENTICATE PLAIN\r\nAUTHENTICATE {}\r\n",
            plain_b64("acct", "pw")
        ),
    );
    let (attempt, _) = auth_request(&ev).expect("auth request");
    c.on_auth_result(
        attempt,
        AuthResult::Success {
            account: "acct".into(),
            account_id: 0,
            account_flags: 0,
            oper: None,
        },
        T0,
        &HYDRA_CTX,
    );
    hfeed(&mut c, "NICK a\r\nUSER a 0 * :a\r\nCAP END\r\n");
    complete(&mut c, "a", &welcome_ctx(None, Lusers::default()));
    c.hydra_link = HydraLink::Primary;
    let ev = hfeed(&mut c, "AUTHENTICATE PLAIN\r\n");
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net 907 a :You have already authenticated using SASL\r\n"]
    );
    c.hydra_link = HydraLink::Standby;
    let ev = hfeed(&mut c, "AUTHENTICATE PLAIN\r\n");
    assert_eq!(
        sent(&ev),
        vec![
            ":irc.example.net FAIL AUTHENTICATE NOT_PRIMARY :Only the primary connection may do this\r\n"
        ]
    );
    assert_eq!(c.account(), Some("acct"));
}

fn attach_event(events: &[ConnEvent]) -> Option<(String, String, Option<String>)> {
    events.iter().find_map(|e| match e {
        ConnEvent::ReadyToAttach {
            session,
            token,
            account,
        } => Some((session.clone(), token.clone(), account.clone())),
        _ => None,
    })
}

#[test]
fn hydra_attach_waits_for_cap_end_and_ignores_nick_user() {
    let mut c = tls_conn();
    let ev = hfeed(
        &mut c,
        "CAP LS 302\r\nCAP REQ :undernet.org/hydra message-tags server-time\r\nNICK x\r\nUSER x 0 * :X\r\n\
         HYDRA ATTACH abc 1.tok\r\n",
    );
    assert_eq!(attach_event(&ev), None, "negotiation still open");
    assert_eq!(ready(&ev), None);
    assert!(c.attaching());
    let ev = hfeed(&mut c, "CAP END\r\n");
    assert_eq!(
        attach_event(&ev),
        Some(("abc".into(), "1.tok".into(), None))
    );
    assert_eq!(
        ready(&ev),
        None,
        "NICK/USER do not register an attaching connection"
    );
    // Emitted once; a later NICK changes nothing; a restore re-emits it.
    let ev = hfeed(&mut c, "NICK y\r\n");
    assert_eq!(ev, vec![]);
    assert!(matches!(
        c.pending_ready(),
        Some(ConnEvent::ReadyToAttach { .. })
    ));
    assert_eq!(c.state, ConnState::Registering);
}

#[test]
fn hydra_attach_after_cap_end_is_ready_at_once() {
    let mut c = tls_conn();
    hfeed(
        &mut c,
        "CAP REQ :undernet.org/hydra message-tags\r\nCAP END\r\n",
    );
    let ev = hfeed(&mut c, "HYDRA attach s t\r\n");
    assert_eq!(attach_event(&ev), Some(("s".into(), "t".into(), None)));
}

#[test]
fn hydra_attach_failures_close_the_connection() {
    // Without the cap.
    let mut c = conn();
    let ev = feed(&mut c, "HYDRA ATTACH s t\r\n");
    assert_eq!(
        sent(&ev),
        vec![
            ":irc.example.net FAIL HYDRA NEED_CAPS :The undernet.org/hydra, message-tags and echo-message capabilities are required\r\n"
        ]
    );
    assert_eq!(
        closed(&ev).as_deref(),
        Some("Hydra attach failed (NEED_CAPS)")
    );
    // Missing parameters.
    let mut c = tls_conn();
    let ev = hfeed(&mut c, "CAP REQ undernet.org/hydra\r\nHYDRA ATTACH s\r\n");
    assert!(
        sent(&ev)
            .iter()
            .any(|l| l.contains("FAIL HYDRA INVALID_PARAMS"))
    );
    assert!(closed(&ev).is_some());
    // One attempt per connection.
    let mut c = tls_conn();
    let ev = hfeed(
        &mut c,
        "CAP REQ undernet.org/hydra\r\nHYDRA ATTACH s t\r\nHYDRA ATTACH s t\r\n",
    );
    assert!(
        sent(&ev)
            .iter()
            .any(|l| l.contains("FAIL HYDRA ALREADY_ATTACHING"))
    );
    assert_eq!(
        closed(&ev).as_deref(),
        Some("Hydra attach failed (ALREADY_ATTACHING)")
    );
    // Other subcommands need registration.
    let mut c = tls_conn();
    let ev = hfeed(&mut c, "CAP REQ undernet.org/hydra\r\nHYDRA LIST\r\n");
    assert!(sent(&ev).iter().any(|l| l.contains(" 451 ")));
    assert_eq!(closed(&ev), None);
}

#[test]
fn hydra_attach_carries_the_sasl_account_and_completes() {
    let mut c = tls_conn();
    let ev = hfeed(
        &mut c,
        "CAP REQ :undernet.org/hydra message-tags sasl\r\nAUTHENTICATE PLAIN\r\n",
    );
    assert!(sent(&ev).contains(&"AUTHENTICATE +\r\n".to_string()));
    let ev = hfeed(
        &mut c,
        &format!("AUTHENTICATE {}\r\n", plain_b64("acct", "pw")),
    );
    let (attempt, _) = auth_request(&ev).expect("auth request");
    c.on_auth_result(
        attempt,
        AuthResult::Success {
            account: "acct".into(),
            account_id: 0,
            account_flags: 0,
            oper: None,
        },
        T0,
        &HYDRA_CTX,
    );
    let ev = hfeed(&mut c, "HYDRA ATTACH s t\r\nCAP END\r\n");
    assert_eq!(
        attach_event(&ev),
        Some(("s".into(), "t".into(), Some("acct".into())))
    );
    let ctx = welcome_ctx(None, Lusers::default());
    let lines: Vec<String> = c
        .complete_attach(sid(), "alice", "~a", "Alice", &ctx)
        .iter()
        .map(wire)
        .collect();
    let codes: Vec<&str> = lines.iter().filter_map(|l| l.split(' ').nth(1)).collect();
    // A standby's burst skips 002-004 (and LUSERS/MOTD): 001, then 005.
    assert_eq!(codes[0], "001", "{lines:?}");
    assert!(
        codes.len() > 1 && codes[1..].iter().all(|c| *c == "005"),
        "{lines:?}"
    );
    assert_eq!(c.state, ConnState::Registered);
    assert_eq!(c.session, Some(sid()));
    assert_eq!(c.target(), "alice");
    assert_eq!(c.ident(), Some("~a"));
    // Only once.
    assert!(
        c.complete_attach(sid(), "alice", "~a", "Alice", &ctx)
            .is_empty()
    );
    assert_eq!(c.pending_ready(), None);
}

#[test]
fn complete_attach_needs_an_emitted_attach() {
    let mut c = tls_conn();
    let ctx = welcome_ctx(None, Lusers::default());
    assert!(c.complete_attach(sid(), "a", "~a", "A", &ctx).is_empty());
    hfeed(&mut c, "CAP REQ undernet.org/hydra\r\nHYDRA ATTACH s t\r\n");
    assert!(
        c.complete_attach(sid(), "a", "~a", "A", &ctx).is_empty(),
        "not emitted while negotiating"
    );
}

// ---- lines pipelined behind registration ----

/// The commands the connection passed up, in order.
fn commands(events: &[ConnEvent]) -> Vec<String> {
    events
        .iter()
        .filter_map(|e| match e {
            ConnEvent::Command(line) => Some(line.command.clone()),
            _ => None,
        })
        .collect()
}

#[test]
fn lines_after_nick_and_user_in_one_read_wait_for_registration() {
    let mut c = conn();
    let ev = feed(
        &mut c,
        "NICK alice\r\nUSER a 0 * :A\r\nJOIN #c\r\nPING x\r\nPRIVMSG #c :hi\r\n",
    );
    assert!(ready(&ev).is_some());
    // No 451, and the PING behind the JOIN waits too (IRCu answers in order).
    assert_eq!(sent(&ev), Vec::<String>::new());
    assert!(c.awaiting_registration());
    assert_eq!(
        c.queued_bytes(),
        "JOIN #c\r\nPING x\r\nPRIVMSG #c :hi\r\n".len()
    );
    // Nothing runs while the registration is outstanding (more input, sweeps, early resumes).
    assert_eq!(feed(&mut c, "MODE alice\r\n"), vec![]);
    assert_eq!(c.on_sweep(T0, &CTX), vec![]);
    assert_eq!(c.resume(T0, &CTX), vec![]);
    assert!(!complete(&mut c, "alice", &welcome_ctx(None, Lusers::default())).is_empty());
    assert!(!c.awaiting_registration());
    let ev = c.resume(T0, &CTX);
    assert_eq!(commands(&ev), vec!["JOIN", "PRIVMSG", "MODE"]);
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net PONG irc.example.net :x\r\n"]
    );
    assert!(
        matches!(&ev[1], ConnEvent::Send(_)),
        "PONG between JOIN and PRIVMSG: {ev:?}"
    );
    assert_eq!(c.queued_bytes(), 0);
}

#[test]
fn cap_end_then_join_waits_for_registration() {
    let mut c = conn();
    let ev = feed(
        &mut c,
        "CAP LS 302\r\nNICK alice\r\nUSER a 0 * :A\r\nCAP REQ :server-time\r\nCAP END\r\nJOIN #c\r\n",
    );
    assert!(ready(&ev).is_some());
    assert!(!sent(&ev).iter().any(|l| l.contains(" 451 ")), "{ev:?}");
    complete(&mut c, "alice", &welcome_ctx(None, Lusers::default()));
    assert_eq!(commands(&c.resume(T0, &CTX)), vec!["JOIN"]);
}

#[test]
fn lines_before_nick_and_user_are_complete_still_get_451() {
    let mut c = conn();
    // Without NICK and USER, or still negotiating, the client is not registering yet: 451 as IRCu.
    let ev = feed(
        &mut c,
        "JOIN #a\r\nNICK alice\r\nJOIN #b\r\nCAP LS\r\nUSER a 0 * :A\r\nJOIN #c\r\nCAP END\r\nJOIN #d\r\n",
    );
    let lines: Vec<String> = sent(&ev)
        .into_iter()
        .filter(|l| l.contains(" 451 "))
        .collect();
    assert_eq!(
        lines,
        vec![
            ":irc.example.net 451 * :You have not registered\r\n",
            ":irc.example.net 451 alice :You have not registered\r\n",
            ":irc.example.net 451 alice :You have not registered\r\n",
        ]
    );
    assert!(ready(&ev).is_some());
    complete(&mut c, "alice", &welcome_ctx(None, Lusers::default()));
    let ev = c.resume(T0, &CTX);
    assert_eq!(ev.len(), 1);
    assert_eq!(commands(&ev), vec!["JOIN"]);
}

#[test]
fn a_rejected_nick_runs_the_waiting_lines_unregistered() {
    // IRCu: `NICK alice` (in use) gets 433, so the JOIN behind it gets 451 and the next NICK registers.
    let mut c = conn();
    let ev = feed(
        &mut c,
        "NICK alice\r\nUSER a 0 * :A\r\nJOIN #c\r\nNICK bob\r\nJOIN #d\r\n",
    );
    let g = generation(&ev);
    assert_eq!(
        c.reject_nick(g, "alice", &CTX)
            .iter()
            .map(wire)
            .collect::<Vec<_>>(),
        vec![":irc.example.net 433 * alice :Nickname is already in use.\r\n"]
    );
    let ev = c.resume(T0, &CTX);
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net 451 * :You have not registered\r\n"]
    );
    assert_eq!(ready(&ev).map(|r| r.0), Some("bob".to_string()));
    // The JOIN after the new NICK waits for that registration.
    assert!(c.awaiting_registration());
    assert_eq!(c.queued_bytes(), "JOIN #d\r\n".len());
    complete(&mut c, "bob", &welcome_ctx(None, Lusers::default()));
    assert_eq!(commands(&c.resume(T0, &CTX)), vec!["JOIN"]);
}

#[test]
fn a_refused_registration_runs_the_waiting_lines_unregistered() {
    let mut c = conn();
    let ev = feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\nJOIN #c\r\n");
    let g = generation(&ev);
    c.refuse_registration(g + 1);
    assert!(c.awaiting_registration(), "not the outstanding generation");
    c.refuse_registration(g);
    assert!(c.registration_refused());
    assert!(!c.awaiting_registration());
    assert_eq!(
        sent(&c.resume(T0, &CTX)),
        vec![":irc.example.net 451 alice :You have not registered\r\n"]
    );
    // A new NICK registers again, and lines wait for it.
    let ev = feed(&mut c, "NICK alice2\r\nJOIN #c\r\n");
    assert!(ready(&ev).is_some());
    assert!(!c.registration_refused());
    assert_eq!(sent(&ev), Vec::<String>::new());
}

#[test]
fn lines_wait_while_registration_is_held() {
    let mut c = conn();
    c.set_hold(true, &CTX);
    // Nothing waits yet: a PING is handled at once while the lookups run, as an unregistered client's (`451`).
    let ev = feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\nPING x\r\n");
    assert_eq!(ready(&ev), None);
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net 451 alice :You have not registered\r\n"]
    );
    assert!(c.awaiting_registration());
    let ev = feed(&mut c, "PRIVMSG bob :hi\r\nPING y\r\n");
    assert_eq!(ev, vec![]);
    let ev = c.set_hold(false, &CTX);
    assert!(ready(&ev).is_some());
    assert!(c.awaiting_registration());
    complete(&mut c, "alice", &welcome_ctx(None, Lusers::default()));
    let ev = c.resume(T0, &CTX);
    assert_eq!(commands(&ev), vec!["PRIVMSG"]);
    assert_eq!(
        sent(&ev),
        vec![":irc.example.net PONG irc.example.net :y\r\n"]
    );
}

#[test]
fn waiting_lines_count_toward_the_receive_queue_flood_limit() {
    let mut c = conn();
    feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\n");
    let line = format!("PRIVMSG #c :{}\r\n", "x".repeat(100));
    let mut queued = 0;
    loop {
        let ev = feed(&mut c, &line);
        queued += line.len();
        if let Some(reason) = closed(&ev) {
            assert_eq!(reason, REASON_EXCESS_FLOOD);
            assert!(queued > FloodConfig::IRCU.client_flood, "{queued}");
            break;
        }
        assert_eq!(ev, vec![]);
        assert!(queued <= FloodConfig::IRCU.client_flood, "{queued}");
    }
}

#[test]
fn waiting_lines_are_charged_input_lag_when_they_run() {
    let throttled = ConnCtx {
        flood: FloodConfig::IRCU,
        ..CTX
    };
    let mut c = conn();
    let ev = c.on_bytes(
        b"NICK alice\r\nUSER a 0 * :A\r\nJOIN #1\r\nJOIN #2\r\nJOIN #3\r\nJOIN #4\r\nJOIN #5\r\nJOIN #6\r\n",
        T0,
        &throttled,
    );
    assert!(ready(&ev).is_some());
    complete(&mut c, "alice", &welcome_ctx(None, Lusers::default()));
    // NICK and USER took 4 of the 10 seconds; each JOIN takes 2 more: three run now, the rest as the lag drains.
    assert_eq!(commands(&c.resume(T0, &throttled)).len(), 3);
    assert_eq!(c.on_sweep(T0, &throttled), vec![]);
    assert_eq!(commands(&c.on_sweep(T0 + 2 * SEC, &throttled)).len(), 1);
    assert_eq!(commands(&c.on_sweep(T0 + 10 * SEC, &throttled)).len(), 2);
}

#[test]
fn lines_after_hydra_attach_wait_for_the_attach() {
    let mut c = tls_conn();
    let ev = hfeed(
        &mut c,
        "CAP REQ :undernet.org/hydra message-tags\r\nHYDRA ATTACH s t\r\nCAP END\r\nPRIVMSG #c :hi\r\n",
    );
    assert!(attach_event(&ev).is_some());
    assert!(!sent(&ev).iter().any(|l| l.contains(" 451 ")), "{ev:?}");
    assert!(c.awaiting_registration());
    let ctx = welcome_ctx(None, Lusers::default());
    assert!(
        !c.complete_attach(sid(), "alice", "~a", "Alice", &ctx)
            .is_empty()
    );
    assert_eq!(commands(&c.resume(T0, &HYDRA_CTX)), vec!["PRIVMSG"]);
}

#[test]
fn waiting_lines_survive_a_serde_round_trip() {
    let mut c = conn();
    feed(&mut c, "NICK alice\r\nUSER a 0 * :A\r\nJOIN #c\r\n");
    let mut back: ClientConn =
        serde_json::from_str(&serde_json::to_string(&c).expect("ser")).expect("de");
    assert!(back.awaiting_registration());
    complete(&mut back, "alice", &welcome_ctx(None, Lusers::default()));
    assert_eq!(commands(&back.resume(T0, &CTX)), vec!["JOIN"]);
}

// ---- Resume (resume.md) ----

const RESUME_CTX: ConnCtx<'static> = ConnCtx {
    resume: true,
    resume_plaintext: true,
    ..CTX
};

fn rfeed(c: &mut ClientConn, text: &str) -> Vec<ConnEvent> {
    c.on_bytes(text.as_bytes(), T0, &RESUME_CTX)
}

fn resume_event(events: &[ConnEvent]) -> Option<(String, Option<String>)> {
    events.iter().find_map(|e| match e {
        ConnEvent::Resume { token, account } => Some((token.clone(), account.clone())),
        _ => None,
    })
}

#[test]
fn resume_cap_is_offered_by_the_context_and_reports_changes() {
    let mut c = conn();
    let ev = feed(&mut c, "CAP LS 302\r\n");
    assert!(!sent(&ev).concat().contains("undernet.org/resume"));
    // Plaintext connection, TLS-only server: not offered.
    let tls_only = ConnCtx {
        resume: true,
        ..CTX
    };
    let ev = c.on_bytes(b"CAP LS 302\r\n", T0, &tls_only);
    assert!(!sent(&ev).concat().contains("undernet.org/resume"));
    let ev = rfeed(&mut c, "CAP REQ :undernet.org/resume\r\n");
    assert!(ev.contains(&ConnEvent::ResumeCap { on: true }), "{ev:?}");
    let ev = rfeed(&mut c, "CAP REQ :undernet.org/resume\r\n");
    assert!(
        !ev.iter().any(|e| matches!(e, ConnEvent::ResumeCap { .. })),
        "unchanged"
    );
    let ev = rfeed(&mut c, "CAP REQ :-undernet.org/resume\r\n");
    assert!(ev.contains(&ConnEvent::ResumeCap { on: false }), "{ev:?}");
}

#[test]
fn resume_before_cap_end_holds_registration_until_answered() {
    let mut c = conn();
    let ev = rfeed(
        &mut c,
        "CAP LS 302\r\nNICK dan-backup\r\nUSER d 0 * :d\r\nCAP REQ :undernet.org/resume\r\nRESUME tok\r\n\
         CAP END\r\nJOIN #x\r\n",
    );
    assert_eq!(resume_event(&ev), Some(("tok".into(), None)));
    assert_eq!(
        ready(&ev),
        None,
        "no registration while the resume is pending"
    );
    assert!(c.resuming() && c.awaiting_registration());
    assert!(c.queued_bytes() > 0, "JOIN waits");
    assert!(matches!(c.pending_ready(), Some(ConnEvent::Resume { .. })));
    // Failure: registration continues with the connection's own details.
    let ev = c.fail_resume(&RESUME_CTX);
    assert_eq!(ready(&ev).map(|r| r.0), Some("dan-backup".to_string()));
    assert!(!c.resuming());
}

#[test]
fn a_second_resume_while_one_is_pending_is_refused() {
    let mut c = conn();
    rfeed(&mut c, "CAP REQ :undernet.org/resume\r\nRESUME tok\r\n");
    let ev = rfeed(&mut c, "RESUME other\r\n");
    assert_eq!(resume_event(&ev), None);
    assert!(
        sent(&ev)
            .concat()
            .contains("CANNOT_RESUME :Cannot resume connection, a resume is already in progress"),
        "{ev:?}"
    );
}

#[test]
fn complete_resume_registers_with_the_sessions_details() {
    let mut c = conn();
    rfeed(&mut c, "CAP REQ :undernet.org/resume\r\nRESUME tok\r\n");
    let w = welcome_ctx(None, Lusers::default());
    let lines = c.complete_resume(sid(), "dan", "~u", "Dan", true, &w);
    let text: Vec<String> = lines.iter().map(wire).collect();
    assert_eq!(text[0], ":irc.example.net RESUME SUCCESS dan\r\n");
    assert!(text[1].starts_with(":irc.example.net 001 dan "), "{text:?}");
    assert!(text.iter().any(|l| l.contains(" 422 dan ")), "{text:?}");
    assert_eq!(c.state, ConnState::Registered);
    assert_eq!(c.session, Some(sid()));
    assert_eq!(c.reg.nick.as_deref(), Some("dan"));
    assert!(
        c.reg
            .user
            .as_ref()
            .is_some_and(|u| u.invisible && u.ident == "~u")
    );
    // Only once.
    assert!(
        c.complete_resume(sid(), "dan", "~u", "Dan", true, &w)
            .is_empty()
    );
    // After registration: REGISTRATION_IS_COMPLETED.
    let ev = rfeed(&mut c, "RESUME tok\r\n");
    assert!(
        sent(&ev)
            .concat()
            .contains("FAIL RESUME REGISTRATION_IS_COMPLETED")
    );
}

#[test]
fn resume_refusals_in_the_connection() {
    // Without the cap.
    let mut c = conn();
    let ev = rfeed(&mut c, "RESUME tok\r\n");
    assert!(
        sent(&ev).concat().contains("FAIL RESUME CANNOT_RESUME"),
        "{ev:?}"
    );
    assert!(!c.resuming());
    // Missing token.
    let ev = rfeed(&mut c, "RESUME\r\n");
    assert!(sent(&ev).concat().contains(" 461 * RESUME "), "{ev:?}");
    // A registration already emitted.
    let mut c = conn();
    let ev = rfeed(
        &mut c,
        "CAP REQ :undernet.org/resume\r\nCAP END\r\nNICK a\r\nUSER a 0 * :a\r\n",
    );
    assert!(ready(&ev).is_some());
    let ev = rfeed(&mut c, "RESUME tok\r\n");
    assert!(
        sent(&ev).concat().contains(
            "CANNOT_RESUME :Cannot resume connection, registration is already in progress"
        ),
        "{ev:?}"
    );
}
