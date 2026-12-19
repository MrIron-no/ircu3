//! SASL relayed to the P10 services (`[sasl] backend = "p10"` on hub2, `server/sasl_relay.rs`; the border's side
//! `border/sasl.rs`): ircu2's `XQ <server> sasl:<cookie> :SASL …` out, `XR` back, with GNUWorld (`Az`) as the
//! services server named by the network config (`CF sasl.*`).

use super::*;

/// PLAIN `alice` / `secret`, base64.
const ALICE_PLAIN: &str = "YWxpY2UAYWxpY2UAc2VjcmV0";

/// The border linked to GNUWorld, the network config naming it the SASL server with `mechanisms`, and hub2 relaying
/// SASL (its status polled once).
fn relaying(mechanisms: &str) -> B {
    let mut b = B::new();
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.peer(&format!("Az CF 1767225600 sasl.server :{PEER}"));
    b.peer(&format!("Az CF 1767225600 sasl.mechanisms :{mechanisms}"));
    b.take_link();
    b.hub.config_mut().sasl_p10 = true;
    b.advance(b.now_ms + 11_000);
    b
}

/// A client of hub2 from 192.0.2.`id` that negotiated `sasl` and sent `NICK`/`USER` (registration waits for
/// `CAP END`); what it got.
fn sasl_client(b: &mut B, id: u64, nick: &str) -> (ConnId, Vec<String>) {
    let conn = ConnId(id);
    b.hub_input(ServerInput::ClientOpen {
        conn,
        peer: PeerInfo {
            ip: format!("192.0.2.{id}"),
            ..PeerInfo::default()
        },
    });
    b.send(
        conn,
        &format!("CAP LS 302\r\nCAP REQ :sasl\r\nNICK {nick}\r\nUSER {nick} 0 * :Real {nick}"),
    );
    (conn, b.take(conn))
}

/// ircu2's flow for a client that is not registered yet: `SASL <ip> <fp|_> <mech>`, the services' `SASL +` shown as
/// `AUTHENTICATE +`, the response relayed as is, `OK <account>:<id>…` is `903` at once and `900` with the welcome; the
/// account and its id are the session's, network-wide.
#[test]
fn plain_through_the_services_before_registration() {
    let mut b = relaying("PLAIN,EXTERNAL");
    let (alice, lines) = sasl_client(&mut b, 1, "alice");
    assert!(has(&lines, "sasl=PLAIN,EXTERNAL"), "{lines:?}");
    assert!(has(&lines, "ACK :sasl"), "{lines:?}");
    assert!(b.cmd(alice, "AUTHENTICATE PLAIN").is_empty());
    assert_eq!(b.take_link(), ["AB XQ Az sasl:1 :SASL 192.0.2.1 _ PLAIN"]);
    b.peer("Az XR AB sasl:1 :SASL +");
    assert_eq!(b.take(alice), ["AUTHENTICATE +"]);
    assert!(
        b.cmd(alice, &format!("AUTHENTICATE {ALICE_PLAIN}"))
            .is_empty()
    );
    assert_eq!(
        b.take_link(),
        [format!("AB XQ Az sasl:1 :SASL {ALICE_PLAIN}")]
    );
    b.peer("Az XR AB sasl:1 :OK alice:42:3 +x");
    assert_eq!(
        b.take(alice),
        [format!(":{HUB} 903 alice :SASL authentication successful")]
    );
    assert!(b.server.xq.tokens.is_empty(), "OK ends the cookie");
    let lines = b.cmd(alice, "CAP END");
    assert!(
        has(
            &lines,
            " 900 alice alice!alice@192.0.2.1 alice :You are now logged in as alice"
        ),
        "{lines:?}"
    );
    assert!(has(&lines, " 001 alice "), "{lines:?}");
    let s = b.hub.session_of(alice).expect("registered");
    for server in [&b.hub, &b.server] {
        let user = &server.state().users[&s];
        assert_eq!(user.account.as_deref(), Some("alice"));
        assert_eq!(user.account_meta.id, 42);
        assert_eq!(user.account_meta.flags, 3);
    }
    // The services see the account, its id and flags in the user's introduction (ircu2 `umode_str`, `s_user.c`
    // 1352-1377).
    b.advance(b.now_ms + 1_000);
    let n = b.numeric(s);
    let link = b.take_link();
    assert!(
        link.iter().any(|l| l.starts_with("AE N alice ")
            && l.contains(" +r alice:42:3 ")
            && l.contains(&n)),
        "{link:?}"
    );
}

/// `NO <reason>` is `904` with the services' reason; a new exchange gets a new cookie; `*` aborts (`906`) and the
/// border forgets the cookie, so a late `XR` reaches nobody.
#[test]
fn refusal_retry_and_abort() {
    let mut b = relaying("PLAIN");
    let (alice, _) = sasl_client(&mut b, 1, "alice");
    b.cmd(alice, "AUTHENTICATE PLAIN");
    b.take_link();
    b.peer("Az XR AB sasl:1 :NO AUTHENTICATION FAILED as alice");
    assert_eq!(
        b.take(alice),
        [format!(":{HUB} 904 alice :AUTHENTICATION FAILED as alice")]
    );
    assert!(b.server.xq.tokens.is_empty());
    b.cmd(alice, "AUTHENTICATE PLAIN");
    assert_eq!(b.take_link(), ["AB XQ Az sasl:2 :SASL 192.0.2.1 _ PLAIN"]);
    assert_eq!(
        b.cmd(alice, "AUTHENTICATE *"),
        [format!(":{HUB} 906 alice :SASL authentication aborted")]
    );
    assert!(b.server.xq.tokens.is_empty(), "the border forgot it");
    assert!(b.take_link().is_empty(), "the services are told nothing");
    b.peer("Az XR AB sasl:2 :OK alice");
    assert!(b.take(alice).is_empty());
    // An unknown mechanism: `908` with the services' list, then `904`.
    assert_eq!(
        b.cmd(alice, "AUTHENTICATE SCRAM-SHA-256"),
        [
            format!(":{HUB} 908 alice PLAIN :are available SASL mechanisms"),
            format!(":{HUB} 904 alice :SASL authentication failed"),
        ]
    );
}

/// Only the server asked answers, naming us, with the cookie's routing; anything else is dropped. A challenge that
/// is no single word is not shown.
#[test]
fn only_the_services_server_asked_answers() {
    let mut b = relaying("PLAIN");
    let (alice, _) = sasl_client(&mut b, 1, "alice");
    b.cmd(alice, "AUTHENTICATE PLAIN");
    b.take_link();
    for line in [
        "BA XR AB sasl:1 :OK mallory",
        "Az XR BA sasl:1 :OK mallory",
        "Az XR AB iauth:1 :OK mallory",
        "Az XR AB sasl:9 :OK mallory",
        "Az XR AB sasl:1 :MORE mallory",
        "Az XR AB sasl:1 :SASL two words",
    ] {
        b.peer(line);
        assert!(b.take(alice).is_empty(), "{line}");
    }
    assert_eq!(b.server.xq.tokens.len(), 1);
    b.peer("Az XR AB sasl:1 :SASL +");
    assert_eq!(b.take(alice), ["AUTHENTICATE +"]);
}

/// Without a configured and linked services server the capability is not offered (ircu2's `sasl_available`); one
/// that goes away answers `904 :The login server is currently disconnected.  Please excuse the inconvenience.`,
/// at once and mid-exchange.
#[test]
fn no_services_server_is_disconnected() {
    let mut b = B::new();
    b.gnuworld_links();
    b.gnuworld_bursts();
    b.hub.config_mut().sasl_p10 = true;
    b.advance(b.now_ms + 11_000);
    let (_, lines) = sasl_client(&mut b, 1, "alice");
    assert!(
        !has(&lines, " sasl") && has(&lines, "NAK :sasl"),
        "not offered without CF: {lines:?}"
    );
    // Configured, but naming a server that is not linked.
    b.peer("Az CF 1767225600 sasl.server :nowhere.p10.example");
    b.peer("Az CF 1767225600 sasl.mechanisms :PLAIN");
    b.advance(b.now_ms + 11_000);
    let (_, lines) = sasl_client(&mut b, 2, "bob");
    assert!(has(&lines, "NAK :sasl"), "{lines:?}");

    let disconnected =
        "904 carol :The login server is currently disconnected.  Please excuse the inconvenience.";
    let mut b = relaying("PLAIN");
    let (carol, _) = sasl_client(&mut b, 3, "carol");
    b.cmd(carol, "AUTHENTICATE PLAIN");
    b.take_link();
    // The services server goes mid-exchange: the border tells hub2 at its next sweep.
    b.down("gone");
    b.advance(b.now_ms + 1_500);
    assert_eq!(b.take(carol), [format!(":{HUB} {disconnected}")]);
    assert!(b.server.xq.tokens.is_empty());
    // A new exchange: hub2 knows there is none to ask.
    let lines = b.cmd(carol, "AUTHENTICATE PLAIN");
    assert_eq!(lines, [format!(":{HUB} {disconnected}")]);
    assert!(b.cmd(carol, "CAP END").iter().any(|l| l.contains(" 001 ")));
}

/// `sasl.timeout` (seconds): an exchange older than it is `904 :Authentication timed out` (ircu2's
/// `sasl_timeout_callback`), and the border forgets its cookie.
#[test]
fn the_network_timeout_ends_an_exchange() {
    let mut b = relaying("PLAIN");
    b.peer("Az CF 1767225600 sasl.timeout :5");
    b.advance(b.now_ms + 11_000);
    let (alice, _) = sasl_client(&mut b, 1, "alice");
    let start = b.now_ms;
    b.cmd(alice, "AUTHENTICATE PLAIN");
    b.peer("Az XR AB sasl:1 :SASL +");
    b.take(alice);
    b.advance(start + 4_000);
    assert!(b.take(alice).is_empty());
    b.advance(start + 6_000);
    assert_eq!(
        b.take(alice),
        [format!(":{HUB} 904 alice :Authentication timed out")]
    );
    assert!(b.server.xq.tokens.is_empty());
}

/// A client leaving mid-exchange: the border forgets the cookie; the services are told nothing (as ircu2).
#[test]
fn a_client_leaving_forgets_the_cookie() {
    let mut b = relaying("PLAIN");
    let (alice, _) = sasl_client(&mut b, 1, "alice");
    b.cmd(alice, "AUTHENTICATE PLAIN");
    b.take_link();
    assert_eq!(b.server.xq.tokens.len(), 1);
    b.hub_input(ServerInput::ClientClosed { conn: alice });
    assert!(b.server.xq.tokens.is_empty());
    assert!(b.take_link().iter().all(|l| !l.contains(" XQ ")));
}

/// A registered user is named by its numnick (`SASL <numnick> <mech>`); GNUWorld sets the account with `AC`, then
/// answers a bare `OK`: `900` and `903`, the account the services' (the border completes the `OK` with it).
#[test]
fn a_registered_user_logs_in_by_numnick() {
    let mut b = relaying("PLAIN");
    let (alice, s) = b.client(1, "alice");
    let n = b.numeric(s);
    b.take_link();
    assert!(has(&b.cmd(alice, "CAP REQ :sasl"), "ACK :sasl"));
    b.cmd(alice, "AUTHENTICATE PLAIN");
    assert_eq!(b.take_link(), [format!("AB XQ Az sasl:1 :SASL {n} PLAIN")]);
    b.peer("Az XR AB sasl:1 :SASL +");
    assert_eq!(b.take(alice), ["AUTHENTICATE +"]);
    b.cmd(alice, &format!("AUTHENTICATE {ALICE_PLAIN}"));
    b.take_link();
    b.peer(&format!("Az AC {n} alice 42 0"));
    b.peer("Az XR AB sasl:1 :OK ");
    let lines = b.take(alice);
    assert!(
        has(
            &lines,
            " 900 alice alice!alice@192.0.2.1 alice :You are now logged in as alice"
        ),
        "{lines:?}"
    );
    assert!(
        has(&lines, " 903 alice :SASL authentication successful"),
        "{lines:?}"
    );
    assert!(!has(&lines, " 907 "), "{lines:?}");
    assert_eq!(b.hub.state().users[&s].account.as_deref(), Some("alice"));
    assert_eq!(
        b.cmd(alice, "AUTHENTICATE PLAIN"),
        [format!(
            ":{HUB} 907 alice :You have already authenticated using SASL"
        )]
    );
}

/// The border's cookies are in its handover blob: an exchange goes on after a hot reload of the gateway.
#[test]
fn cookies_survive_a_handover_of_the_border() {
    let mut b = relaying("PLAIN");
    let (alice, _) = sasl_client(&mut b, 1, "alice");
    b.cmd(alice, "AUTHENTICATE PLAIN");
    b.take_link();
    let state = b.server.p10_link_state(LINK).expect("link state");
    let blob = crate::handover::encode(&b.server).expect("encodes");
    let decoded: Server = crate::handover::decode(&blob).expect("decodes");
    let cfg = b.server.config().clone();
    let node_cfg = b.server.node().config().clone();
    b.server = Server::restore(decoded, node_cfg, cfg).expect("restores");
    b.input(ServerInput::P10(P10Input::Adopted {
        link: LINK,
        info: info(false),
        state: Some(state),
    }));
    b.peer("Az XR AB sasl:1 :SASL +");
    assert_eq!(b.take(alice), ["AUTHENTICATE +"]);
    b.cmd(alice, &format!("AUTHENTICATE {ALICE_PLAIN}"));
    assert_eq!(
        b.take_link(),
        [format!("AB XQ Az sasl:1 :SASL {ALICE_PLAIN}")]
    );
    b.peer("Az XR AB sasl:1 :OK alice");
    assert!(has(&b.take(alice), " 903 "));
}

/// Steps from a member that is not configured to ask, or naming no exchange of it, are `Unreachable`; the status
/// question is answered from the network config.
#[test]
fn the_border_answers_status_and_refuses_unknown_exchanges() {
    let mut b = relaying(" PLAIN , EXTERNAL,bad name");
    b.peer("Az CF 1767225600 sasl.timeout :12");
    let status = b.server.sasl_border_status();
    assert_eq!(
        status,
        crate::remote::SaslRelayStatus {
            available: true,
            mechanisms: "PLAIN,EXTERNAL".into(),
            timeout_secs: 12,
        }
    );
    let data = crate::remote::SaslRelayStep::Data {
        data: ALICE_PLAIN.into(),
    };
    assert_eq!(
        b.server.sasl_border_step(HUB_ORIGIN, 77, &data),
        crate::remote::IauthAck::Unreachable
    );
    let start = |mechanism: &str, ip: &str| crate::remote::SaslRelayStep::Start {
        mechanism: mechanism.into(),
        ip: ip.into(),
        cert_sha256: Some("AB".repeat(32)),
        session: None,
    };
    assert_eq!(
        b.server
            .sasl_border_step(HUB_ORIGIN, 78, &start("PLAIN", "not-an-ip")),
        crate::remote::IauthAck::Unreachable
    );
    assert_eq!(
        b.server
            .sasl_border_step(HUB_ORIGIN, 79, &start("TWO WORDS", "192.0.2.9")),
        crate::remote::IauthAck::Unreachable
    );
    assert_eq!(
        b.server
            .sasl_border_step(HUB_ORIGIN, 80, &start("EXTERNAL", "192.0.2.9")),
        crate::remote::IauthAck::Sent
    );
    let fp = "AB".repeat(32);
    let lines: Vec<String> = b
        .server
        .take_out()
        .into_iter()
        .filter_map(|o| match o {
            ServerOutput::P10(P10Output::Send { line, .. }) => Some(line),
            _ => None,
        })
        .collect();
    assert_eq!(
        lines,
        [format!("AB XQ Az sasl:1 :SASL 192.0.2.9 {fp} EXTERNAL")]
    );
}
