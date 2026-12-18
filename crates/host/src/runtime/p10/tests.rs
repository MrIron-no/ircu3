//! The pure parts of the P10 runtime: the gate, the backoff, line limits. The runtime tests (a fake P10 server over
//! loopback, TLS, handover) are `runtime/tests/p10.rs`.

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{NetConfig, NetLink, NetMember, NetRole};
use ircu3_core::p10::{P10Config, ServerNumeric};

use super::*;

fn member(name: &str, id: u32) -> NetMember {
    NetMember {
        id: ServerId(id),
        name: name.into(),
        role: NetRole::Hub,
        votes: 1,
        address: None,
        cert_sha256: vec![format!("{id:064x}")],
        key_sha256: Vec::new(),
        client_address: None,
    }
}

/// A state whose applied config has hub1 and hub2, hub2 the P10 border when `border`.
fn state(border: Option<&str>) -> State {
    let mut s = State::default();
    let mut net = NetConfig {
        version: 1,
        name: "testnet".into(),
        admin_key: [0; 32],
        members: vec![member("hub1", 1), member("hub2", 2)],
        links: vec![NetLink {
            a: "hub1".into(),
            b: "hub2".into(),
        }],
        features: Default::default(),
        limits: Default::default(),
        quorum: Default::default(),
        settings: Default::default(),
        nick_jupes: Vec::new(),
        oper_classes: ircu3_core::oper::default_oper_classes(),
        p10: None,
        registration_checks: Vec::new(),
        sline: None,
        services: Vec::new(),
    };
    net.p10 = border.map(|b| {
        Box::new(P10Config {
            name: "mesh.p10.example".into(),
            numeric: ServerNumeric(7),
            description: "the mesh".into(),
            gateway: b.into(),
            oper_class: "oper".into(),
            uworld: Vec::new(),
            servers: Vec::new(),
            uplinks: vec!["hub.p10.example".into()],
            network_features: false,
            network_time: false,
        })
    });
    s.network = Some(net);
    s
}

#[test]
fn only_the_border_links() {
    assert_eq!(p10_gate(&State::default(), "hub2"), P10Gate::NoBorder);
    assert_eq!(p10_gate(&state(None), "hub2"), P10Gate::NoBorder);
    // A border that is no member is no border.
    assert_eq!(p10_gate(&state(Some("hub9")), "hub2"), P10Gate::NoBorder);
    assert_eq!(
        p10_gate(&state(Some("hub2")), "hub1"),
        P10Gate::OtherBorder("hub2".into())
    );
    assert_eq!(p10_gate(&state(Some("hub2")), "hub2"), P10Gate::Active);
}

#[test]
fn the_backoff_doubles_up_to_connect_freq_and_resets_after_a_stable_link() {
    let mut b = P10Backoff::new(Duration::from_secs(1));
    let cap = Duration::from_secs(5);
    let delays: Vec<u64> = (0..5).map(|_| b.next_delay(cap).as_secs()).collect();
    assert_eq!(delays, [1, 2, 4, 5, 5]);
    // A link that dropped at once (a refused SERVER) does not reset it.
    b.link_ended(Duration::from_secs(1));
    assert_eq!(b.next_delay(cap).as_secs(), 5);
    b.link_ended(P10_STABLE + Duration::from_secs(1));
    assert_eq!(b.next_delay(cap).as_secs(), 1);
    // A cap below the first delay is the delay.
    let mut b = P10Backoff::new(Duration::from_secs(10));
    assert_eq!(b.next_delay(Duration::from_secs(3)).as_secs(), 3);
}

#[test]
fn lines_out_are_one_line_of_at_most_512_bytes() {
    assert_eq!(wire_line("PASS :x"), b"PASS :x\r\n");
    // No smuggled second line.
    assert_eq!(wire_line("AB P #c :hi\r\nAB Q :bye"), b"AB P #c :hi\r\n");
    assert_eq!(wire_line("AB P #c :hi\nQ"), b"AB P #c :hi\r\n");
    let long = "x".repeat(600);
    let out = wire_line(&long);
    assert_eq!(out.len(), 512);
    assert!(out.ends_with(b"\r\n"));
}

#[test]
fn lines_in_are_cut_at_510_bytes_and_decoded_lossily() {
    assert_eq!(received_line(b"AB G !1 x"), "AB G !1 x");
    assert_eq!(received_line(&[b'x'; 600]).len(), MAX_LINE_BODY);
    assert_eq!(received_line(b"\xffok"), "\u{fffd}ok");
}
