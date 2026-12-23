//! Link stage notices (`server/link_notices.rs`): each stage on its mask, in order, after a cut and a heal; a link
//! that keeps failing holds back its lines on `SNO_NETWORK`.

use crate::server::ConnId;
use crate::server::test_mesh::{self, Mesh};
use crate::snomask::{SNO_MESH, SNO_NETWORK, SNO_OLDSNO, SNO_OPERDEFAULT};

/// A registered operator on `hub` (index) with the notice mask `mask`, its output taken.
fn oper(m: &mut Mesh, hub: usize, nick: &str, mask: u32) -> ConnId {
    let conn = m.plain(hub, &format!("192.0.2.{}", 20 + hub), nick);
    m.send(
        conn,
        &format!("OPER global secret\r\nMODE {nick} +s {mask}\r\n"),
    );
    let lines = m.take(conn);
    assert!(test_mesh::has(&lines, " 381 "), "{lines:?}");
    conn
}

/// The link and readiness notices among `conn`'s output, without junctions, breaks and the like.
fn link_notices(m: &mut Mesh, conn: ConnId) -> Vec<String> {
    m.take(conn)
        .iter()
        .filter_map(|l| l.split_once("*** Notice -- "))
        .map(|(_, t)| t.to_string())
        .filter(|t| {
            t.starts_with("Link with")
                || t.starts_with("Handshake with")
                || t.starts_with("Synced from")
                || t.contains(" synced from us: ")
                || t.starts_with("This server is")
        })
        .collect()
}

/// The synced lines are timed in tenths of a second: replaced by `T`, for comparison.
fn untimed(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .map(|l| match l.rfind(" in ") {
            Some(i) if l.ends_with(" s.") => format!("{} in T.", &l[..i]),
            _ => l.clone(),
        })
        .collect()
}

#[test]
fn a_cut_and_a_heal_show_every_stage_on_its_mask() {
    let mut m = Mesh::new(3);
    let all = oper(&mut m, 0, "all", SNO_NETWORK | SNO_OLDSNO | SNO_MESH);
    let net = oper(&mut m, 0, "net", SNO_NETWORK);
    let old = oper(&mut m, 0, "old", SNO_OLDSNO);
    let default = oper(&mut m, 0, "dflt", SNO_OPERDEFAULT);
    m.set_link(0, 1, false);
    m.run(1_000);
    let closed = vec!["Link with hub2.testnet closed.".to_string()];
    assert_eq!(link_notices(&mut m, all), closed);
    assert_eq!(link_notices(&mut m, net), closed);
    assert_eq!(link_notices(&mut m, old), Vec::<String>::new());
    assert_eq!(link_notices(&mut m, default), closed);
    m.set_link(0, 1, true);
    m.run(3_000);
    let lines = untimed(&link_notices(&mut m, all));
    let rules = m.server(0).state().rules_version;
    let protocol = ircu3_node::frame::ProtocolVersion::CURRENT.0;
    assert_eq!(lines.len(), 4, "{lines:?}");
    assert_eq!(
        lines[..2],
        [
            "Link with hub2.testnet established.".to_string(),
            format!(
                "Handshake with hub2.testnet complete: protocol {protocol}, rules {rules}, hub2.testnet is ready."
            ),
        ],
        "{lines:?}"
    );
    let mut synced = lines[2..].to_vec();
    synced.sort();
    assert_eq!(
        synced,
        [
            "Synced from hub2.testnet: 0 events in T.",
            "hub2.testnet synced from us: 0 events in T."
        ],
        "{lines:?}"
    );
    assert_eq!(
        untimed(&link_notices(&mut m, net)),
        ["Synced from hub2.testnet: 0 events in T."]
    );
    assert_eq!(
        link_notices(&mut m, old),
        ["Link with hub2.testnet established."]
    );
    assert_eq!(
        untimed(&link_notices(&mut m, default)),
        [
            "Link with hub2.testnet established.",
            "Synced from hub2.testnet: 0 events in T."
        ]
    );
}

#[test]
fn a_flapping_link_shows_one_close_a_minute_with_the_count() {
    let mut m = Mesh::new(2);
    let op = oper(&mut m, 0, "op", SNO_NETWORK | SNO_OLDSNO | SNO_MESH);
    let flap = |m: &mut Mesh| {
        m.set_link(0, 1, false);
        m.run(500);
        m.set_link(0, 1, true);
        m.run(2_000);
    };
    flap(&mut m);
    let first = link_notices(&mut m, op);
    assert_eq!(first[0], "Link with hub2.testnet closed.", "{first:?}");
    assert!(
        first.len() > 1,
        "the link's stages after the first close: {first:?}"
    );
    for _ in 0..3 {
        flap(&mut m);
    }
    assert_eq!(link_notices(&mut m, op), Vec::<String>::new(), "held back");
    m.run(60_000);
    m.set_link(0, 1, false);
    m.run(500);
    let lines = link_notices(&mut m, op);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(
        lines[0].starts_with("Link with hub2.testnet closed. (3 more in the last "),
        "{lines:?}"
    );
    m.set_link(0, 1, true);
    m.run(2_000);
    let lines = link_notices(&mut m, op);
    assert_eq!(
        lines.first().map(String::as_str),
        Some("Link with hub2.testnet established."),
        "nothing held back any more: {lines:?}"
    );
}
