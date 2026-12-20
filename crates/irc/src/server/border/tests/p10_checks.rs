//! Registration checks P10 servers ask service members: an iauthd's `XQ <member> iauth:<routing> :<query>` reaches
//! the member as a check, its replies go back as `XR`, and the member hears when the client registered or left.

use ircu3_core::regcheck::CheckKind;
use ircu3_core::service::Scope;
use ircu3_node::frame::{FrameDecoder, QueryReplyFrame};

use super::xquery::{ask_frame, check, service_leaf, set_checks};
use super::*;
use crate::remote::{IauthAck, RemoteRequest};

/// leaf1's client-visible name: the server a check of the signed config names.
const LEAF_NAME: &str = "leaf1.testnet";
/// An iauthd's routing (iauthd-c's `<client>/<ip>/<port>` form).
const ROUTING: &str = "iauth:5/127.0.0.1/6667";
/// iauthd-c's `dronecheck` query for a client from 127.0.0.1.
const QUERY: &str = "CHECK drone ~drone 127.0.0.1 drone.example * :Drone";

/// The border linked to GNUWorld (`Az`, `fake.p10.example` `BA` behind it) with leaf1 (`AD` on the P10 side) a
/// service member holding `scopes`, and the signed config's `checks`.
fn linked(leaf: &mut Leaf, scopes: &[Scope], checks: Vec<ircu3_core::regcheck::RegCheck>) -> B {
    let mut b = service_leaf(leaf, scopes);
    set_checks(&mut b, 3, checks);
    b.take_link();
    b.mesh.clear();
    b
}

/// The usual setup: leaf1 with `query.answer` and the network's `dronecheck` naming it.
fn dronescan(leaf: &mut Leaf) -> B {
    linked(
        leaf,
        &[Scope::QueryAnswer],
        vec![check("drones", LEAF_NAME, CheckKind::Dronecheck)],
    )
}

/// Every frame the gateway sent leaf1 since the last call.
fn frames(b: &mut B) -> Vec<Frame> {
    let mut out = Vec::new();
    for data in std::mem::take(&mut b.mesh) {
        let mut d = FrameDecoder::new();
        d.push(&data);
        while let Ok(Some(f)) = d.next_frame() {
            out.push(f);
        }
    }
    out
}

/// The queries the gateway sent leaf1: their ids and requests.
fn queries(frames: &[Frame]) -> Vec<(RequestId, RemoteRequest)> {
    frames
        .iter()
        .filter_map(|f| match f {
            Frame::Query(q) if q.to == Leaf::ORIGIN.server => {
                RemoteRequest::decode(&q.payload).map(|r| (q.id, r))
            }
            _ => None,
        })
        .collect()
}

/// leaf1's server acknowledges the gateway's query `id` with `ack`.
fn ack(b: &mut B, id: RequestId, ack: IauthAck) {
    let me = b.server.node().origin();
    Leaf::frame(
        b,
        &Frame::QueryReply(QueryReplyFrame {
            origin: Leaf::ORIGIN,
            to: me,
            id,
            ttl: 4,
            payload: ack.encode(),
        }),
    );
}

/// The service answers check `key` with `text` (its server's `RemoteRequest::IauthReply` to the gateway).
fn answer(b: &mut B, n: u64, key: u64, text: &str) {
    Leaf::frame(
        b,
        &ask_frame(
            n,
            RemoteRequest::IauthReply {
                key,
                text: text.into(),
            },
        ),
    );
}

/// `BA` asks leaf1 `QUERY` with `ROUTING`; leaf1's server takes it (`Sent`). The check's key.
fn asked(b: &mut B) -> u64 {
    b.peer(&format!("BA XQ AD {ROUTING} :{QUERY}"));
    let sent = queries(&frames(b));
    let [(id, RemoteRequest::Iauth { key, server, query })] = sent.as_slice() else {
        panic!("one check: {sent:?}");
    };
    assert_eq!(server, "leaf1");
    assert_eq!(query, QUERY, "the iauthd's line, unchanged");
    ack(b, *id, IauthAck::Sent);
    *key
}

fn done(key: u64, disconnect: bool) -> RemoteRequest {
    RemoteRequest::IauthDone { key, disconnect }
}

/// ircu2's `ms_xquery` answer to a query it cannot pass on (`m_xquery.c` 135-137), from the gateway's server.
const DISCONNECTED: &str = "AB 402 BA * :Server has disconnected";

/// The iauthd's `XQ` reaches the service member as a check with the line unchanged; its `MORE` and `AGAIN` go back as
/// `XR <asker> <routing> :<reply>` from the member's own P10 server (ircu2's `ms_xreply` hands iauthd
/// `X <that server's name> <routing> :<reply>`, `m_xreply.c` 129-130, `s_auth.c` 1495-1499) and keep the check;
/// `OK` ends it.
#[test]
fn an_xq_reaches_the_member_and_its_replies_go_back_as_xr() {
    let mut leaf = Leaf::default();
    let mut b = dronescan(&mut leaf);
    let key = asked(&mut b);
    assert!(b.take_link().is_empty(), "nothing back before a reply");
    answer(&mut b, 0x71, key, "MORE Please wait");
    answer(&mut b, 0x72, key, "AGAIN Still checking");
    assert_eq!(
        b.take_link(),
        [
            format!("AD XR BA {ROUTING} :MORE Please wait"),
            format!("AD XR BA {ROUTING} :AGAIN Still checking"),
        ]
    );
    assert_eq!(
        b.server.xq.inbound.len(),
        1,
        "MORE and AGAIN keep the check"
    );
    answer(&mut b, 0x73, key, "OK");
    assert_eq!(b.take_link(), [format!("AD XR BA {ROUTING} :OK")]);
    assert!(b.server.xq.inbound.is_empty(), "OK ends the check");
    // A reply after the end, or naming another key, goes nowhere.
    answer(&mut b, 0x74, key, "OK again");
    answer(&mut b, 0x75, key + 1000, "OK");
    assert!(b.take_link().is_empty());
    // The member's server is told nothing more: the service ended the check itself.
    assert!(queries(&frames(&mut b)).is_empty());
}

/// `NO <reason>` goes back as is and ends the check.
#[test]
fn no_goes_back_and_ends_the_check() {
    let mut leaf = Leaf::default();
    let mut b = dronescan(&mut leaf);
    let key = asked(&mut b);
    answer(&mut b, 0x71, key, "NO Drones are not welcome");
    assert_eq!(
        b.take_link(),
        [format!("AD XR BA {ROUTING} :NO Drones are not welcome")]
    );
    assert!(b.server.xq.inbound.is_empty());
}

/// A reply naming the check from any member but the one asked is dropped.
#[test]
fn a_reply_from_another_member_is_dropped() {
    let mut leaf = Leaf::default();
    let mut b = dronescan(&mut leaf);
    let key = asked(&mut b);
    // hub2 answers in leaf1's place.
    let me = b.server.node().origin();
    b.hub_input(ServerInput::Node(Input::Query {
        id: RequestId(0x5151),
        to: me.server,
        payload: RemoteRequest::IauthReply {
            key,
            text: "OK".into(),
        }
        .encode(),
    }));
    assert!(b.take_link().is_empty());
    assert_eq!(b.server.xq.inbound.len(), 1);
}

/// A target ircu2 could not pass the query on to (`ms_xquery`'s `FindNServer` fails: `402 * :Server has
/// disconnected`, `m_xquery.c` 135-137) is answered at once, and so is a member that may not answer: not a service
/// member, without `query.answer`, or not a check server of the signed config. Nothing reaches any member.
#[test]
fn a_target_that_cannot_answer_is_told_at_once() {
    // No such server; a mesh member that is no service member (hub2, `AE`).
    let mut leaf = Leaf::default();
    let mut b = dronescan(&mut leaf);
    for target in ["Zz", "AE"] {
        b.peer(&format!("BA XQ {target} {ROUTING} :{QUERY}"));
        assert_eq!(b.take_link(), [DISCONNECTED], "{target}");
    }
    // Aimed at the gateway's own server: ircu2 logs a query to itself and answers nothing.
    b.peer(&format!("BA XQ AB {ROUTING} :{QUERY}"));
    assert!(b.take_link().is_empty());
    assert!(queries(&frames(&mut b)).is_empty());
    assert!(b.server.xq.inbound.is_empty());

    // leaf1 without `query.answer`.
    let mut leaf = Leaf::default();
    let mut b = linked(
        &mut leaf,
        &[Scope::QueryXquery],
        vec![check("drones", LEAF_NAME, CheckKind::Dronecheck)],
    );
    b.peer(&format!("BA XQ AD {ROUTING} :{QUERY}"));
    assert_eq!(b.take_link(), [DISCONNECTED]);
    assert!(queries(&frames(&mut b)).is_empty());

    // leaf1 with the scope but no check of the signed config names it.
    let mut leaf = Leaf::default();
    let mut b = linked(&mut leaf, &[Scope::QueryAnswer], Vec::new());
    b.peer(&format!("BA XQ AD {ROUTING} :{QUERY}"));
    assert_eq!(b.take_link(), [DISCONNECTED]);
    assert!(queries(&frames(&mut b)).is_empty());
}

/// The member's server cannot take the check (`Unreachable`: it lost the scope, or it is not the member named) or
/// does not acknowledge it: the asker gets the same `402` and the check is forgotten.
#[test]
fn an_unreachable_member_is_told_back() {
    let mut leaf = Leaf::default();
    let mut b = dronescan(&mut leaf);
    b.peer(&format!("BA XQ AD {ROUTING} :{QUERY}"));
    let sent = queries(&frames(&mut b));
    let (id, _) = sent[0];
    assert!(b.take_link().is_empty());
    ack(&mut b, id, IauthAck::Unreachable);
    assert_eq!(b.take_link(), [DISCONNECTED]);
    assert!(b.server.xq.inbound.is_empty());

    // No acknowledgement within the mesh query expiry.
    b.peer(&format!("BA XQ AD {ROUTING} :{QUERY}"));
    assert_eq!(queries(&frames(&mut b)).len(), 1);
    let until = b.now_ms + 12_000;
    leaf.live_until(&mut b, until);
    assert_eq!(b.take_link(), [DISCONNECTED]);
    assert!(b.server.xq.inbound.is_empty());
}

/// Routings other than `iauth:` are not registration checks and stay ignored, as before; so is an `XQ` from a user.
#[test]
fn other_routings_are_ignored() {
    let mut leaf = Leaf::default();
    let mut b = dronescan(&mut leaf);
    b.peer(&format!("BA XQ AD sasl:1 :{QUERY}"));
    b.peer(&format!("BA XQ AD spam:1 :{QUERY}"));
    b.peer(&format!("BAAAA XQ AD {ROUTING} :{QUERY}"));
    assert!(b.take_link().is_empty());
    assert!(queries(&frames(&mut b)).is_empty());
}

/// The client registers: its server introduces it (`N` from the asking server, with the IP and nick of the check
/// line), and the member is told the check is over (`IauthDone` without `disconnect`). A user from another IP, or
/// another server, ends nothing.
#[test]
fn the_member_hears_when_the_client_registers() {
    let mut leaf = Leaf::default();
    let mut b = dronescan(&mut leaf);
    let key = asked(&mut b);
    answer(&mut b, 0x71, key, "MORE wait");
    b.take_link();
    b.peer("BA N other 2 1767225700 ~drone drone.example +i B]AAAC BAAAB :Other");
    b.peer("Az N drone 1 1767225700 ~drone drone.example +i B]AAAB AzAAB :Drone");
    assert!(queries(&frames(&mut b)).is_empty());
    b.peer("BA N drone 2 1767225700 ~drone drone.example +i B]AAAB BAAAC :Drone");
    let sent: Vec<RemoteRequest> = queries(&frames(&mut b))
        .into_iter()
        .map(|(_, r)| r)
        .collect();
    assert_eq!(sent, [done(key, false)]);
    assert!(b.server.xq.inbound.is_empty());
    // A late reply goes nowhere.
    answer(&mut b, 0x72, key, "OK");
    assert!(!has(&b.take_link(), " XR "));
}

/// A client that registers with another nick (a forced nick, or one it changed to) is still matched by its IP when
/// it is the only client of that IP with a check open on that server.
#[test]
fn a_client_with_another_nick_is_matched_by_its_ip() {
    let mut leaf = Leaf::default();
    let mut b = dronescan(&mut leaf);
    let key = asked(&mut b);
    b.peer("BA N renamed 2 1767225700 ~drone drone.example +i B]AAAB BAAAC :Drone");
    let sent: Vec<RemoteRequest> = queries(&frames(&mut b))
        .into_iter()
        .map(|(_, r)| r)
        .collect();
    assert_eq!(sent, [done(key, false)]);
}

/// Two clients of one IP with checks open: only the one whose nick registers is ended; another nick from that IP
/// cannot tell them apart and ends neither.
#[test]
fn clients_of_one_ip_are_told_apart_by_nick() {
    let mut leaf = Leaf::default();
    let mut b = dronescan(&mut leaf);
    let first = asked(&mut b);
    b.peer("BA XQ AD iauth:6/127.0.0.1/6668 :CHECK twin ~twin 127.0.0.1 drone.example * :Twin");
    let sent = queries(&frames(&mut b));
    let (id, RemoteRequest::Iauth { key: second, .. }) = sent[0].clone() else {
        panic!("{sent:?}");
    };
    ack(&mut b, id, IauthAck::Sent);
    b.peer("BA N nobody 2 1767225700 ~x drone.example +i B]AAAB BAAAC :X");
    assert!(queries(&frames(&mut b)).is_empty(), "ambiguous: neither");
    b.peer("BA N twin 2 1767225700 ~twin drone.example +i B]AAAB BAAAD :Twin");
    let sent: Vec<RemoteRequest> = queries(&frames(&mut b))
        .into_iter()
        .map(|(_, r)| r)
        .collect();
    assert_eq!(sent, [done(second, false)]);
    assert_eq!(
        b.server.xq.inbound.keys().copied().collect::<Vec<_>>(),
        [first]
    );
}

/// The client leaves before registering: iauthd-c sends `DISCONNECT` with the check's routing (its PR #2), and the
/// member is told the client left (`IauthDone` with `disconnect`). A `DISCONNECT` for no open check is dropped.
#[test]
fn the_member_hears_when_the_client_leaves() {
    let mut leaf = Leaf::default();
    let mut b = dronescan(&mut leaf);
    let key = asked(&mut b);
    b.peer(&format!("BA XQ AD {ROUTING} :DISCONNECT"));
    let sent: Vec<RemoteRequest> = queries(&frames(&mut b))
        .into_iter()
        .map(|(_, r)| r)
        .collect();
    assert_eq!(sent, [done(key, true)]);
    assert!(b.server.xq.inbound.is_empty());
    assert!(b.take_link().is_empty(), "nothing goes back to the iauthd");
    b.peer(&format!("BA XQ AD {ROUTING} :DISCONNECT"));
    assert!(queries(&frames(&mut b)).is_empty());
    assert!(b.take_link().is_empty());
}

/// A check without a reply for `TOKEN_IDLE_MS` is forgotten and the member told it is over; each reply restarts the
/// wait. Nothing goes back to the iauthd (ircu2 tells it nothing either: its own timeout ended the check long ago).
#[test]
fn an_idle_check_is_forgotten() {
    use crate::server::border::xquery::TOKEN_IDLE_MS;
    let mut leaf = Leaf::default();
    let mut b = dronescan(&mut leaf);
    let key = asked(&mut b);
    let start = b.now_ms;
    leaf.live_until(&mut b, start + TOKEN_IDLE_MS / 2);
    answer(&mut b, 0x71, key, "MORE wait");
    b.take_link();
    frames(&mut b);
    leaf.live_until(&mut b, start + TOKEN_IDLE_MS + 1_000);
    assert_eq!(b.server.xq.inbound.len(), 1, "the reply restarted the wait");
    leaf.live_until(&mut b, start + TOKEN_IDLE_MS * 3 / 2 + 2_000);
    assert!(b.server.xq.inbound.is_empty());
    let sent: Vec<RemoteRequest> = queries(&frames(&mut b))
        .into_iter()
        .map(|(_, r)| r)
        .collect();
    assert_eq!(sent, [done(key, false)]);
    let lines = b.take_link();
    assert!(!has(&lines, " XR ") && !has(&lines, " 402 "), "{lines:?}");
}

/// The asking server splits from the P10 side: its checks are over.
#[test]
fn the_askers_split_ends_its_checks() {
    let mut leaf = Leaf::default();
    let mut b = dronescan(&mut leaf);
    let key = asked(&mut b);
    b.peer("Az SQ fake.p10.example 0 :gone");
    let until = b.now_ms + 2_000;
    leaf.live_until(&mut b, until);
    assert!(b.server.xq.inbound.is_empty());
    let sent: Vec<RemoteRequest> = queries(&frames(&mut b))
        .into_iter()
        .map(|(_, r)| r)
        .collect();
    assert_eq!(sent, [done(key, false)]);
}

/// The open checks are in the handover blob: a reply after a hot reload still goes back.
#[test]
fn open_checks_survive_a_handover() {
    let mut leaf = Leaf::default();
    let mut b = dronescan(&mut leaf);
    let key = asked(&mut b);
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
    answer(&mut b, 0x71, key, "OK");
    assert_eq!(b.take_link(), [format!("AD XR BA {ROUTING} :OK")]);
}
