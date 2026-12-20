//! Registration checks through the border:
//! `XQ` out, `XR` in only from the server asked, the relay for another member's client, the pipeline's outcomes.

use ircu3_core::regcheck::{CheckHold, CheckKind, OnUnreachable, RegCheck};
use ircu3_node::frame::{FrameDecoder, QueryFrame};

use super::*;
use crate::remote::{IauthAck, RemoteReply, RemoteRequest};

pub(super) fn check(name: &str, server: &str, kind: CheckKind) -> RegCheck {
    RegCheck {
        name: name.into(),
        server: server.into(),
        kind,
        hold: CheckHold::Soft,
        timeout_ms: 5_000,
        wait_for_sasl: true,
        on_unreachable: OnUnreachable::Accept,
        query: None,
    }
}

/// The signed config again, as `version`, with `checks`.
pub(super) fn set_checks(b: &mut B, version: u64, checks: Vec<RegCheck>) {
    let mut config = b.server.state().network.clone().expect("config");
    config.version = version;
    config.registration_checks = checks;
    b.propose(1 << 40 | version, config);
    assert_eq!(
        b.server.state().network.as_ref().map(|n| n.version),
        Some(version)
    );
}

/// The border linked to GNUWorld (`Az`, with `fake.p10.example` `BA` behind it) and the network's `checks`.
fn linked_with(checks: Vec<RegCheck>) -> B {
    let mut b = B::new();
    b.gnuworld_links();
    b.gnuworld_bursts();
    set_checks(&mut b, 2, checks);
    b.take_link();
    b
}

/// A client 192.0.2.`id` sends `NICK`/`USER`; what it was sent so far.
fn connect(b: &mut B, id: u64, nick: &str) -> (ConnId, Vec<String>) {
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
        &format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}"),
    );
    (conn, b.take(conn))
}

fn registered(lines: &[String]) -> bool {
    has(lines, " 001 ")
}

/// What `STATS b` lists (its command path is tested with the other STATS queries).
fn stats_b(b: &mut B) -> Vec<String> {
    b.hub
        .checks_report(HUB, "op")
        .iter()
        .map(|l| {
            String::from_utf8(l.format().expect("formats"))
                .expect("utf8")
                .trim_end()
                .to_string()
        })
        .collect()
}

/// ccontrol's `CHECK` (iauthd-c's `dronecheck`): `XQ <server> iauth:<token> :CHECK <nick> <user> <ip> <host> * :<real>`;
/// registration waits; `OK` registers the client. The user is the ident registration gives (here, without ident lookups, the
/// `USER` name as is).
#[test]
fn a_check_goes_out_as_xq_and_ok_registers() {
    let mut b = linked_with(vec![check("limits", PEER, CheckKind::Dronecheck)]);
    let (alice, lines) = connect(&mut b, 1, "alice");
    assert!(!registered(&lines), "{lines:?}");
    assert_eq!(
        b.take_link(),
        ["AB XQ Az iauth:1 :CHECK alice alice 192.0.2.1 192.0.2.1 * :Real alice"]
    );
    // Lines that need registration wait behind it.
    b.send(alice, "JOIN #c");
    assert!(b.take(alice).is_empty());
    b.peer("Az XR AB iauth:1 :OK");
    let lines = b.take(alice);
    assert!(registered(&lines), "{lines:?}");
    assert!(has(&lines, "JOIN #c"), "{lines:?}");
    assert!(
        b.server.xq.tokens.is_empty(),
        "a final reply ends the token"
    );
}

/// `NO <reason>` rejects at once with ccontrol's reason, as ircu2's `iauth_cmd_kill`.
#[test]
fn no_rejects_with_the_reason() {
    let mut b = linked_with(vec![check("limits", PEER, CheckKind::Dronecheck)]);
    let (alice, _) = connect(&mut b, 1, "alice");
    b.take_link();
    b.peer("Az XR AB iauth:1 :NO Connection limit exceeded from 192.0.2.1");
    assert_eq!(
        b.take(alice),
        [format!(
            "ERROR :Closing Link: alice by {HUB} (Connection limit exceeded from 192.0.2.1)"
        )]
    );
    assert!(b.hub.client(alice).is_none());
    let stats = stats_b(&mut b);
    assert!(
        has(
            &stats,
            &format!(" limits {PEER} dronecheck 1 0 1 0 0 0 0 0")
        ),
        "{stats:?}"
    );
}

/// An `XR` naming the token from any server but the one asked is dropped (ircu2's `ms_xreply` does not check);
/// so is one aimed at another server or with other routing.
#[test]
fn an_xr_from_another_server_is_ignored() {
    let mut b = linked_with(vec![check("limits", PEER, CheckKind::Dronecheck)]);
    let (alice, _) = connect(&mut b, 1, "alice");
    b.take_link();
    b.peer("BA XR AB iauth:1 :NO spoofed");
    b.peer("Az XR BA iauth:1 :NO not for us");
    b.peer("Az XR AB spam:1 :NO other routing");
    b.peer("Az XR AB iauth:99 :NO no such token");
    assert!(b.take(alice).is_empty());
    assert!(b.hub.client(alice).is_some());
    b.peer("Az XR AB iauth:1 :OK");
    assert!(registered(&b.take(alice)));
}

/// `MORE`/`AGAIN` tell the client (`NOTICE AUTH :*** …`); a verify check's `MORE` holds past its timeout until `OK`.
#[test]
fn verify_more_holds_until_ok() {
    let mut v = check("verify", PEER, CheckKind::Verify);
    v.timeout_ms = 1_000;
    let mut b = linked_with(vec![v]);
    let (alice, _) = connect(&mut b, 1, "alice");
    assert_eq!(
        b.take_link(),
        ["AB XQ Az iauth:1 :VERIFY alice alice 192.0.2.1 192.0.2.1 * :Real alice"]
    );
    b.peer("Az XR AB iauth:1 :MORE Please verify at https://verify.example");
    assert_eq!(
        b.take(alice),
        ["NOTICE AUTH :*** Please verify at https://verify.example"]
    );
    b.advance(b.now_ms + 3_000);
    assert!(!registered(&b.take(alice)), "hard after MORE");
    b.peer("Az XR AB iauth:1 :AGAIN Still waiting");
    assert_eq!(b.take(alice), ["NOTICE AUTH :*** Still waiting"]);
    b.peer("Az XR AB iauth:1 :OK Thanks");
    let lines = b.take(alice);
    assert_eq!(lines[0], "NOTICE AUTH :*** Thanks");
    assert!(registered(&lines), "{lines:?}");
}

/// A soft hold nobody answers is released at its timeout; a hard one is not.
#[test]
fn soft_holds_time_out_and_hard_ones_wait() {
    let mut soft = check("limits", PEER, CheckKind::Dronecheck);
    soft.timeout_ms = 2_000;
    let mut b = linked_with(vec![soft.clone()]);
    let start = b.now_ms;
    let (alice, _) = connect(&mut b, 1, "alice");
    b.advance(start + 1_900);
    assert!(!registered(&b.take(alice)));
    b.advance(start + 2_100);
    assert!(registered(&b.take(alice)));
    let stats = stats_b(&mut b);
    assert!(
        has(
            &stats,
            &format!(" limits {PEER} dronecheck 1 0 0 0 0 1 0 0")
        ),
        "{stats:?}"
    );

    let mut hard = soft;
    hard.hold = CheckHold::Hard;
    let mut b = linked_with(vec![hard]);
    let start = b.now_ms;
    let (alice, _) = connect(&mut b, 1, "alice");
    b.advance(start + 10_000);
    assert!(!registered(&b.take(alice)));
    b.peer("Az XR AB iauth:1 :OK");
    assert!(registered(&b.take(alice)));
}

/// A server that is not linked is unreachable: `accept` registers at once, `reject` closes.
#[test]
fn unreachable_servers_accept_or_reject() {
    let mut b = linked_with(vec![check(
        "gone",
        "nowhere.p10.example",
        CheckKind::Dronecheck,
    )]);
    let (_, lines) = connect(&mut b, 1, "alice");
    assert!(registered(&lines), "{lines:?}");
    assert!(b.take_link().iter().all(|l| !l.contains(" XQ ")));

    let mut reject = check("gone", "nowhere.p10.example", CheckKind::Dronecheck);
    reject.on_unreachable = OnUnreachable::Reject;
    let mut b = linked_with(vec![reject]);
    let (alice, lines) = connect(&mut b, 1, "alice");
    assert!(
        has(
            &lines,
            &format!("ERROR :Closing Link: alice by {HUB} (Registration check unavailable")
        ),
        "{lines:?}"
    );
    assert!(b.hub.client(alice).is_none());
}

/// The peer gone: the check is unreachable and the client accepted.
#[test]
fn a_lost_peer_makes_the_check_unreachable() {
    let mut b = linked_with(vec![check("limits", PEER, CheckKind::Dronecheck)]);
    b.down("gone");
    let (_, lines) = connect(&mut b, 1, "alice");
    assert!(registered(&lines), "{lines:?}");
    let stats = stats_b(&mut b);
    assert!(
        has(
            &stats,
            &format!(" limits {PEER} dronecheck 0 0 0 0 0 0 1 0")
        ),
        "{stats:?}"
    );
}

/// A check this node disables is not sent; STATS shows it disabled.
#[test]
fn a_disabled_check_is_skipped_and_shown() {
    let mut b = linked_with(vec![check("limits", PEER, CheckKind::Dronecheck)]);
    let mut cfg = b.hub.config().clone();
    cfg.disabled_checks = vec!["limits".into(), "nosuch".into()];
    b.hub_input(ServerInput::Reconfigure {
        cfg: Box::new(cfg),
        motd_only: false,
    });
    assert!(
        b.warnings.iter().any(|w| w.contains("\"nosuch\"")),
        "{:?}",
        b.warnings
    );
    assert!(!b.warnings.iter().any(|w| w.contains("\"limits\"")));
    let (_, lines) = connect(&mut b, 1, "alice");
    assert!(registered(&lines), "{lines:?}");
    assert!(b.take_link().iter().all(|l| !l.contains(" XQ ")));
    let stats = stats_b(&mut b);
    assert!(
        has(
            &stats,
            &format!("-limits {PEER} dronecheck 0 0 0 0 0 0 0 1 (disabled)")
        ),
        "{stats:?}"
    );
}

/// Every check fires in parallel; any `NO` rejects even while another is still out.
#[test]
fn checks_fire_in_parallel_and_any_no_rejects() {
    let mut b = linked_with(vec![
        check("limits", PEER, CheckKind::Dronecheck),
        check("verify", PEER, CheckKind::Verify),
    ]);
    let (alice, _) = connect(&mut b, 1, "alice");
    let link = b.take_link();
    assert_eq!(link.len(), 2, "{link:?}");
    assert!(link[0].starts_with("AB XQ Az iauth:1 :CHECK "));
    assert!(link[1].starts_with("AB XQ Az iauth:2 :VERIFY "));
    b.peer("Az XR AB iauth:1 :OK");
    assert!(!registered(&b.take(alice)));
    b.peer("Az XR AB iauth:2 :NO not verified");
    assert!(has(&b.take(alice), "(not verified)"));
}

/// A check that does not wait for SASL goes out before `CAP END`, with the account `*`; one that waits goes after,
/// with the account.
#[test]
fn wait_for_sasl_decides_when_a_check_goes_out() {
    let mut early = check("early", PEER, CheckKind::Custom);
    early.wait_for_sasl = false;
    early.query = Some("EARLY {nick} {account|*}".into());
    let mut late = check("late", PEER, CheckKind::Custom);
    late.query = Some("LATE {nick} {account|*}".into());
    let mut b = linked_with(vec![early, late]);
    let conn = ConnId(1);
    b.hub_input(ServerInput::ClientOpen {
        conn,
        peer: PeerInfo {
            ip: "192.0.2.1".into(),
            ..PeerInfo::default()
        },
    });
    b.send(conn, "CAP LS 302\r\nNICK alice\r\nUSER alice 0 * :A");
    assert_eq!(b.take_link(), ["AB XQ Az iauth:1 :EARLY alice *"]);
    b.send(conn, "CAP END");
    assert_eq!(b.take_link(), ["AB XQ Az iauth:2 :LATE alice *"]);
    b.peer("Az XR AB iauth:2 :OK");
    assert!(!registered(&b.take(conn)), "the early check still holds");
    b.peer("Az XR AB iauth:1 :OK");
    assert!(registered(&b.take(conn)));
}

/// A client that leaves while a check is out: the server is told `DISCONNECT` (iauthd-c PR #2) and the token goes.
#[test]
fn a_client_leaving_tells_the_server_disconnect() {
    let mut b = linked_with(vec![check("verify", PEER, CheckKind::Verify)]);
    let (alice, _) = connect(&mut b, 1, "alice");
    b.take_link();
    b.hub_input(ServerInput::ClientClosed { conn: alice });
    assert_eq!(b.take_link(), ["AB XQ Az iauth:1 :DISCONNECT"]);
    assert!(b.server.xq.tokens.is_empty());
}

/// The checks and the border's tokens are in the handover blob: a reply after a hot reload still registers.
#[test]
fn pending_checks_survive_a_handover() {
    let mut b = linked_with(vec![check("limits", PEER, CheckKind::Dronecheck)]);
    let (alice, _) = connect(&mut b, 1, "alice");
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
    assert_eq!(b.server.xq.tokens.len(), 1);
    b.peer("Az XR AB iauth:1 :OK");
    assert!(registered(&b.take(alice)));
}

/// No checks configured: registration exactly as before (no `XQ`, at once).
#[test]
fn no_checks_no_queries() {
    let mut b = linked_with(Vec::new());
    let (_, lines) = connect(&mut b, 1, "alice");
    assert!(registered(&lines));
    assert!(b.take_link().iter().all(|l| !l.contains(" XQ ")));
}

/// The frames leaf1's node sends the border this test reads back: query replies and queries to leaf1.
fn frames_to_leaf(b: &mut B) -> Vec<Frame> {
    std::mem::take(&mut b.mesh)
        .iter()
        .filter_map(|data| {
            let mut d = FrameDecoder::new();
            d.push(data);
            d.next_frame().ok().flatten()
        })
        .collect()
}

/// Another member's client: its server sends `RemoteRequest::Iauth` to the border, which acknowledges `Sent`, relays
/// the `XQ`, and sends the `XR` back as a `RemoteRequest::IauthReply` query; `IauthDone` with `disconnect` sends
/// `DISCONNECT`.
#[test]
fn checks_of_another_member_are_relayed() {
    let mut leaf = Leaf::default();
    let mut b = B::with_leaf(&mut leaf);
    b.gnuworld_links();
    b.gnuworld_bursts();
    set_checks(
        &mut b,
        2,
        vec![check("limits", PEER, CheckKind::Dronecheck)],
    );
    b.take_link();
    b.mesh.clear();
    let ask = |id: u64, request: RemoteRequest| {
        Frame::Query(QueryFrame {
            origin: Leaf::ORIGIN,
            id: RequestId(id),
            to: ServerId(1),
            ttl: 4,
            payload: request.encode(),
        })
    };
    Leaf::frame(
        &mut b,
        &ask(
            0x51,
            RemoteRequest::Iauth {
                key: 42,
                server: PEER.into(),
                query: "CHECK far ~far 192.0.2.77 far.example * :Far Away".into(),
            },
        ),
    );
    assert_eq!(
        b.take_link(),
        ["AB XQ Az iauth:1 :CHECK far ~far 192.0.2.77 far.example * :Far Away"]
    );
    let frames = frames_to_leaf(&mut b);
    let acks: Vec<_> = frames
        .iter()
        .filter_map(|f| match f {
            Frame::QueryReply(r) if r.id == RequestId(0x51) => IauthAck::decode(&r.payload),
            _ => None,
        })
        .collect();
    assert_eq!(acks, [IauthAck::Sent]);
    // A server it does not know: unreachable.
    Leaf::frame(
        &mut b,
        &ask(
            0x52,
            RemoteRequest::Iauth {
                key: 43,
                server: "nowhere.p10.example".into(),
                query: "CHECK x".into(),
            },
        ),
    );
    let acks: Vec<_> = frames_to_leaf(&mut b)
        .iter()
        .filter_map(|f| match f {
            Frame::QueryReply(r) if r.id == RequestId(0x52) => IauthAck::decode(&r.payload),
            _ => None,
        })
        .collect();
    assert_eq!(acks, [IauthAck::Unreachable]);
    // The reply, spoofed and real.
    b.peer("BA XR AB iauth:1 :NO spoofed");
    assert!(
        frames_to_leaf(&mut b)
            .iter()
            .all(|f| !matches!(f, Frame::Query(_)))
    );
    b.peer("Az XR AB iauth:1 :MORE wait");
    let relayed: Vec<RemoteRequest> = frames_to_leaf(&mut b)
        .iter()
        .filter_map(|f| match f {
            Frame::Query(q) if q.to == ServerId(2) => RemoteRequest::decode(&q.payload),
            _ => None,
        })
        .collect();
    assert_eq!(
        relayed,
        [RemoteRequest::IauthReply {
            key: 42,
            text: "MORE wait".into()
        }]
    );
    Leaf::frame(
        &mut b,
        &ask(
            0x53,
            RemoteRequest::IauthDone {
                key: 42,
                disconnect: true,
            },
        ),
    );
    assert_eq!(b.take_link(), ["AB XQ Az iauth:1 :DISCONNECT"]);
    let done: Vec<_> = frames_to_leaf(&mut b)
        .iter()
        .filter_map(|f| match f {
            Frame::QueryReply(r) if r.id == RequestId(0x53) => RemoteReply::decode(&r.payload),
            _ => None,
        })
        .collect();
    assert_eq!(done, [RemoteReply::default()]);
    assert!(b.server.xq.tokens.is_empty());
}

/// A TLS client with a certificate: its SHA-256 fingerprint goes in the query, before the account; without one the
/// query has no such word.
#[test]
fn the_query_carries_the_certificate_fingerprint() {
    let mut b = linked_with(vec![check("limits", PEER, CheckKind::Dronecheck)]);
    let fp = "ab".repeat(32);
    let conn = ConnId(1);
    b.hub_input(ServerInput::ClientOpen {
        conn,
        peer: PeerInfo {
            ip: "192.0.2.1".into(),
            tls: true,
            cert_sha256: Some(fp.clone()),
            ..PeerInfo::default()
        },
    });
    b.send(conn, "NICK alice\r\nUSER alice 0 * :Real alice");
    assert_eq!(
        b.take_link(),
        [format!(
            "AB XQ Az iauth:1 :CHECK alice alice 192.0.2.1 192.0.2.1 {fp} * :Real alice"
        )]
    );
}

/// ircu2 PR #97 with `[registration] forced_nick`: `NICK <nick>` makes the client register with that nick, told first
/// (`:<old> NICK :<nick>`); its own `NICK` is ignored from then on; the check still waits for its `OK`.
#[test]
fn a_check_forces_the_nick() {
    let mut b = linked_with(vec![check("limits", PEER, CheckKind::Dronecheck)]);
    b.hub.config_mut().forced_nick = true;
    let (alice, _) = connect(&mut b, 1, "alice");
    b.take_link();
    b.peer("Az XR AB iauth:1 :NICK Forced");
    assert_eq!(b.take(alice), [":alice NICK :Forced"]);
    b.send(alice, "NICK other");
    assert!(b.take(alice).is_empty(), "ignored");
    b.peer("Az XR AB iauth:1 :OK");
    let lines = b.take(alice);
    assert!(has(&lines, " 001 Forced "), "{lines:?}");
    assert!(b.hub.find_user("Forced").is_some());
    assert!(b.hub.find_user("other").is_none());
}

/// Without `[registration] forced_nick` a `NICK` reply is ignored.
#[test]
fn a_forced_nick_needs_the_switch() {
    let mut b = linked_with(vec![check("limits", PEER, CheckKind::Dronecheck)]);
    let (alice, _) = connect(&mut b, 1, "alice");
    b.take_link();
    b.peer("Az XR AB iauth:1 :NICK Forced");
    assert!(b.take(alice).is_empty());
    b.peer("Az XR AB iauth:1 :OK");
    assert!(has(&b.take(alice), " 001 alice "));
}

/// ircu2 PR #97: a forced nick in use, juped, not valid or missing is not applied; the client keeps its nick, is told
/// nothing, its own `NICK` is ignored, and the check may force another, which then registers the client.
#[test]
fn a_forced_nick_that_cannot_be_used_waits_for_another() {
    let mut b = linked_with(vec![check("limits", PEER, CheckKind::Dronecheck)]);
    b.hub.config_mut().forced_nick = true;
    let (bob, _) = connect(&mut b, 2, "bob");
    b.take_link();
    b.peer("Az XR AB iauth:1 :OK");
    assert!(registered(&b.take(bob)));
    let (alice, _) = connect(&mut b, 1, "alice");
    b.take_link();
    for reply in ["NICK Bob", "NICK 1bad", "NICK", "NICK ~"] {
        b.peer(&format!("Az XR AB iauth:2 :{reply}"));
        assert!(b.take(alice).is_empty(), "{reply}");
    }
    b.send(alice, "NICK other");
    assert!(b.take(alice).is_empty(), "the client's NICK is ignored");
    b.peer("Az XR AB iauth:2 :NICK Forced");
    assert_eq!(b.take(alice), [":alice NICK :Forced"]);
    b.peer("Az XR AB iauth:2 :OK");
    let lines = b.take(alice);
    assert!(has(&lines, " 001 Forced "), "{lines:?}");
}

/// ircu2 PR #97: after a forced nick that cannot be used, the check's `OK` does not register the client (it waits for
/// a usable forced nick); the check's timeout still applies: a soft hold registers the client with its own nick at
/// the deadline.
#[test]
fn ok_after_an_unusable_forced_nick_waits_for_the_timeout() {
    let mut soft = check("limits", PEER, CheckKind::Dronecheck);
    soft.timeout_ms = 2_000;
    let mut b = linked_with(vec![soft]);
    b.hub.config_mut().forced_nick = true;
    let start = b.now_ms;
    let (alice, _) = connect(&mut b, 1, "alice");
    b.take_link();
    b.peer("Az XR AB iauth:1 :NICK 1bad");
    b.peer("Az XR AB iauth:1 :OK");
    assert!(b.take(alice).is_empty());
    b.advance(start + 1_900);
    assert!(b.take(alice).is_empty());
    b.advance(start + 2_100);
    let lines = b.take(alice);
    assert!(has(&lines, " 001 alice "), "{lines:?}");
}

/// A forced nick someone takes before the client registers closes the client, as ircu2's `m_nick.c` closes an
/// unregistered client whose nick another signs on with.
#[test]
fn a_forced_nick_taken_before_registration() {
    let mut b = linked_with(vec![check("limits", PEER, CheckKind::Dronecheck)]);
    b.hub.config_mut().forced_nick = true;
    let (alice, _) = connect(&mut b, 1, "alice");
    b.take_link();
    b.peer("Az XR AB iauth:1 :NICK Forced");
    assert_eq!(b.take(alice), [":alice NICK :Forced"]);
    // Another client registers as Forced meanwhile.
    let (other, _) = connect(&mut b, 2, "Forced");
    b.take_link();
    b.peer("Az XR AB iauth:2 :OK");
    assert!(registered(&b.take(other)));
    b.peer("Az XR AB iauth:1 :OK");
    assert_eq!(
        b.take(alice),
        [format!(
            "ERROR :Closing Link: Forced by {HUB} (Overridden by other sign on)"
        )]
    );
}

/// The border linked to GNUWorld with leaf1 a service member holding `scopes`.
pub(super) fn service_leaf(leaf: &mut Leaf, scopes: &[ircu3_core::service::Scope]) -> B {
    let mut b = B::with_leaf(leaf);
    b.gnuworld_links();
    b.gnuworld_bursts();
    let mut config = b.server.state().network.clone().expect("config");
    config.version = 2;
    for m in &mut config.members {
        if m.name == "leaf1" {
            m.role = ircu3_core::netconfig::NetRole::Service;
            m.votes = 0;
            m.address = None;
        }
    }
    // A service member links only to hubs: the signed config names hub2 as leaf1's neighbour (its mesh link to the
    // gateway stays up).
    for l in &mut config.links {
        if l.a == "hub1" && l.b == "leaf1" {
            l.a = "hub2".into();
        }
    }
    config.services = vec![ircu3_core::service::ServiceGrant::new("leaf1", scopes)];
    b.propose(1 << 40 | 2, config);
    assert_eq!(
        b.server.state().network.as_ref().map(|n| n.version),
        Some(2)
    );
    assert!(
        b.server
            .state()
            .network
            .as_ref()
            .is_some_and(|n| n.is_service(ServerId(2)))
    );
    b.take_link();
    b.mesh.clear();
    b
}

pub(super) fn ask_frame(id: u64, request: RemoteRequest) -> Frame {
    Frame::Query(QueryFrame {
        origin: Leaf::ORIGIN,
        id: RequestId(id),
        to: ServerId(1),
        ttl: 4,
        payload: request.encode(),
    })
}

fn xquery(key: u64, server: &str, routing: &str, query: &str) -> RemoteRequest {
    RemoteRequest::XQuery {
        key,
        server: server.into(),
        routing: routing.into(),
        query: query.into(),
    }
}

/// The acknowledgements of query `id` the border sent leaf1.
fn acks_of(frames: &[Frame], id: u64) -> Vec<IauthAck> {
    frames
        .iter()
        .filter_map(|f| match f {
            Frame::QueryReply(r) if r.id == RequestId(id) => IauthAck::decode(&r.payload),
            _ => None,
        })
        .collect()
}

/// The requests the border sent leaf1 as queries.
fn queries_to_leaf(frames: &[Frame]) -> Vec<RemoteRequest> {
    frames
        .iter()
        .filter_map(|f| match f {
            Frame::Query(q) if q.to == ServerId(2) => RemoteRequest::decode(&q.payload),
            _ => None,
        })
        .collect()
}

fn xreply(routing: &str, text: &str) -> RemoteRequest {
    RemoteRequest::XReply {
        server: PEER.into(),
        routing: routing.into(),
        text: text.into(),
    }
}

/// The P10 numeric the border's `XQ` came from (the first word of its line).
fn xq_source(line: &str) -> String {
    line.split(' ').next().expect("source").to_string()
}

/// A service member's `XQUERY` of a P10 server (GNUWorld's mod.cservice `ISUSER`, `cservice.cc` `doXQIsCheck`): the
/// border relays it as `<member's server> XQ <target> service:<token> :<query>` (ircu2's `ms_xquery` forwards with
/// the asker as the source, `m_xquery.c` 137-139), acknowledges `Sent`, and sends every `XR` of the server asked back
/// to the asker with the asker's routing, as many lines as come (plain `XQUERY` has no final reply), until the asker
/// says it is done. An `XR` from any other server, or naming another token or routing, is dropped.
#[test]
fn a_service_xquery_is_relayed_and_its_replies_come_back() {
    use ircu3_core::service::Scope;
    let mut leaf = Leaf::default();
    let mut b = service_leaf(&mut leaf, &[Scope::QueryXquery]);
    Leaf::frame(
        &mut b,
        &ask_frame(0x61, xquery(7, PEER, "ccontrol-1", "ISUSER +alice +nobody")),
    );
    let lines = b.take_link();
    assert_eq!(lines.len(), 1, "{lines:?}");
    let src = xq_source(&lines[0]);
    // leaf1's own P10 server (the mesh's numeric 1 plus its id 2).
    assert_eq!(src, "AD");
    assert_eq!(
        lines[0],
        format!("{src} XQ Az service:1 :ISUSER +alice +nobody")
    );
    assert_eq!(acks_of(&frames_to_leaf(&mut b), 0x61), [IauthAck::Sent]);
    b.peer(&format!("BA XR {src} service:1 :ISUSER YES 1:spoofed:0"));
    b.peer(&format!(
        "Az XR {src} service:2 :ISUSER YES 1:no-such-token:0"
    ));
    b.peer(&format!(
        "Az XR {src} iauth:1 :ISUSER YES 1:other-routing:0"
    ));
    assert!(queries_to_leaf(&frames_to_leaf(&mut b)).is_empty());
    b.peer(&format!("Az XR {src} service:1 :ISUSER YES 5:alice:0"));
    b.peer(&format!("Az XR {src} service:1 :ISUSER NO +nobody"));
    b.peer(&format!("Az XR {src} service:1 :ISUSER EOL"));
    assert_eq!(
        queries_to_leaf(&frames_to_leaf(&mut b)),
        [
            xreply("ccontrol-1", "ISUSER YES 5:alice:0"),
            xreply("ccontrol-1", "ISUSER NO +nobody"),
            xreply("ccontrol-1", "ISUSER EOL"),
        ]
    );
    assert_eq!(b.server.xq.tokens.len(), 1, "no final reply in XQUERY");
    // The asker is done: the token is forgotten and later lines are dropped.
    Leaf::frame(
        &mut b,
        &ask_frame(0x62, RemoteRequest::XQueryDone { key: 7 }),
    );
    assert!(b.server.xq.tokens.is_empty());
    assert!(b.take_link().is_empty(), "no DISCONNECT for an XQUERY");
    b.peer(&format!("Az XR {src} service:1 :ISUSER EOL"));
    assert!(queries_to_leaf(&frames_to_leaf(&mut b)).is_empty());
}

/// A server that is not linked is unreachable at once (ircu2's `ms_xquery`: `Server has disconnected`); so is any
/// query of a member without `query.xquery`, whose `XQ` never goes out.
#[test]
fn a_service_xquery_of_an_unlinked_server_or_without_the_scope_is_unreachable() {
    use ircu3_core::service::Scope;
    let mut leaf = Leaf::default();
    let mut b = service_leaf(&mut leaf, &[Scope::QueryXquery]);
    Leaf::frame(
        &mut b,
        &ask_frame(0x61, xquery(7, "nowhere.p10.example", "r", "ISUSER +alice")),
    );
    assert_eq!(
        acks_of(&frames_to_leaf(&mut b), 0x61),
        [IauthAck::Unreachable]
    );
    assert!(b.take_link().is_empty());
    assert!(b.server.xq.tokens.is_empty());

    let mut leaf = Leaf::default();
    let mut b = service_leaf(&mut leaf, &[Scope::QueryAnswer]);
    Leaf::frame(
        &mut b,
        &ask_frame(0x61, xquery(7, PEER, "r", "ISUSER +alice")),
    );
    assert_eq!(
        acks_of(&frames_to_leaf(&mut b), 0x61),
        [IauthAck::Unreachable]
    );
    assert!(b.take_link().is_empty());
    assert!(b.server.xq.tokens.is_empty());
}

/// A relayed `XQUERY` without a reply for `TOKEN_IDLE_MS` is forgotten; each reply restarts the wait.
#[test]
fn a_service_xquery_token_expires_when_idle() {
    use crate::server::border::xquery::TOKEN_IDLE_MS;
    use ircu3_core::service::Scope;
    let mut leaf = Leaf::default();
    let mut b = service_leaf(&mut leaf, &[Scope::QueryXquery]);
    Leaf::frame(
        &mut b,
        &ask_frame(0x61, xquery(7, PEER, "r", "ISUSER +alice")),
    );
    let src = xq_source(&b.take_link()[0]);
    let start = b.now_ms;
    leaf.live_until(&mut b, start + TOKEN_IDLE_MS / 2);
    b.peer(&format!("Az XR {src} service:1 :ISUSER YES 5:alice:0"));
    leaf.live_until(&mut b, start + TOKEN_IDLE_MS + 1_000);
    assert_eq!(b.server.xq.tokens.len(), 1, "the reply restarted the wait");
    leaf.live_until(&mut b, start + TOKEN_IDLE_MS * 3 / 2 + 2_000);
    assert!(b.server.xq.tokens.is_empty());
}

/// A relayed `XQUERY`'s token is in the handover blob: a reply after a hot reload still reaches the asker.
#[test]
fn a_service_xquery_survives_a_handover() {
    use ircu3_core::service::Scope;
    let mut leaf = Leaf::default();
    let mut b = service_leaf(&mut leaf, &[Scope::QueryXquery]);
    Leaf::frame(
        &mut b,
        &ask_frame(0x61, xquery(7, PEER, "r", "ISUSER +alice")),
    );
    let src = xq_source(&b.take_link()[0]);
    b.mesh.clear();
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
    b.peer(&format!("Az XR {src} service:1 :ISUSER EOL"));
    assert_eq!(
        queries_to_leaf(&frames_to_leaf(&mut b)),
        [xreply("r", "ISUSER EOL")]
    );
}
