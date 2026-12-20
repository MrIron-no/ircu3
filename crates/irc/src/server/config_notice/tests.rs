//! Network config notices: a change applied from the log, a dangerous change (also `SNO_OLDSNO`), a config this
//! server refuses, and one notice per server across a mesh, also for a config taken at a heal. The texts of a merge
//! adoption and of a config applied without its event (a snapshot) are `snomask::text::config_changed`'s tests.

use std::collections::BTreeMap;

use ircu3_core::event::{Event, Payload};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Incarnation, ServerId};
use ircu3_core::netconfig::{self, NetConfig};
use ircu3_node::config::Role;
use ircu3_node::frame::{Beacon, Digest, Frame, Hello};
use ircu3_node::io::{Input, LinkId, RequestId};

use super::head12;
use crate::commands::tests::oper::{self as one, ADMIN, H, HUB2, S, T0, notices, peer, server_cfg};
use crate::server::test_mesh::{self, Mesh};
use crate::server::{Server, ServerInput};

/// The notices about network configs among `lines`.
fn config_notices(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter_map(|l| l.split_once("*** Notice -- "))
        .map(|(_, t)| t.to_string())
        .filter(|t| t.starts_with("Network config version") && !t.contains("; members"))
        .collect()
}

/// The head of the chain `server` holds, as notices show it.
fn head(server: &Server) -> String {
    head12(&netconfig::chain_head_id(&server.state().network_chain).expect("a config"))
}

/// An operator with the notice mask `mask` only.
fn oper_with(h: &mut H, id: u64, nick: &str, mask: u32) -> crate::server::ConnId {
    let conn = h.oper(id, nick);
    h.ask(conn, &format!("MODE {nick} +s {mask}"));
    conn
}

#[test]
fn a_config_applied_from_the_log_is_one_line_on_sno_network() {
    let mut h = H::ready(server_cfg());
    let net = oper_with(&mut h, 1, "net", 1024);
    let old = oper_with(&mut h, 2, "old", 1);
    h.take(net);
    h.take(old);
    // The first config: compared with the start-up network, only the nick jupe is new.
    h.set_nick_jupes(1, &["X"]);
    let line = format!(
        "Network config version 1 applied (head {}, proposed at {S}): 1 change",
        head(&h.server)
    );
    assert_eq!(notices(&h.take(net)), vec![line]);
    assert_eq!(notices(&h.take(old)), Vec::<String>::new(), "not dangerous");
    h.set_nick_jupes(2, &["X", "Y", "Z"]);
    let line = format!(
        "Network config version 2 applied (head {}, proposed at {S}): 2 changes",
        head(&h.server)
    );
    assert_eq!(notices(&h.take(net)), vec![line]);
    // A client without the bit gets nothing.
    let user = h.client(3, "user");
    h.set_nick_jupes(3, &[]);
    assert_eq!(notices(&h.take(user)), Vec::<String>::new());
}

/// hub1 and the leaf hub2 (no vote), signed config 1 listing both.
fn with_leaf() -> (H, NetConfig) {
    let mut node = one::node_cfg(2);
    node.network.members[1].role = Role::Leaf;
    let mut h = H::with(node, server_cfg());
    h.advance(300);
    let v1 = h
        .server
        .node()
        .network()
        .to_net_config(1, netconfig::public_key(&ADMIN));
    h.propose(v1.clone());
    (h, v1)
}

#[test]
fn a_dangerous_change_also_goes_to_sno_oldsno() {
    let (mut h, v1) = with_leaf();
    let net = oper_with(&mut h, 1, "net", 1024);
    let old = oper_with(&mut h, 2, "old", 1);
    h.take(net);
    h.take(old);
    let mut v2 = v1.clone();
    v2.version = 2;
    v2.members.retain(|m| m.name != "hub2");
    v2.links.clear();
    h.propose(v2);
    let line = format!(
        "Network config version 2 applied (head {}, proposed at {S}): 2 changes, DANGER: member hub2.testnet removed",
        head(&h.server)
    );
    assert_eq!(notices(&h.take(net)), vec![line.clone()]);
    assert_eq!(notices(&h.take(old)), vec![line]);
    // Several dangerous changes: the first, and how many more.
    let (mut h, v1) = with_leaf();
    let old = oper_with(&mut h, 2, "old", 1);
    h.take(old);
    let mut v2 = v1;
    v2.version = 2;
    v2.admin_key = netconfig::public_key(&[6; 32]);
    v2.members.retain(|m| m.name != "hub2");
    v2.links.clear();
    h.propose(v2);
    let line = format!(
        "Network config version 2 applied (head {}, proposed at {S}): 3 changes, DANGER: admin_key changed, +1 more",
        head(&h.server)
    );
    assert_eq!(notices(&h.take(old)), vec![line]);
}

/// Three hubs; hub2 links and beacons, so its events apply here.
fn linked_to_hub2() -> H {
    let mut h = H::with(one::node_cfg(3), server_cfg());
    h.advance(20);
    h.input(ServerInput::Node(Input::LinkUp {
        link: LinkId(1),
        peer: ServerId(2),
    }));
    h.input(ServerInput::Node(Input::Bytes {
        link: LinkId(1),
        data: ircu3_node::frame::Preamble::ours(ircu3_node::frame::ProtocolRange::BUILD).encode(),
    }));
    h.input(peer(&Frame::Hello(Hello {
        server: ServerId(2),
        incarnation: Incarnation(102),
        max_rules_version: ircu3_core::rules::SUPPORTED_MAX_RULES,
        active_rules_version: 1,
        seq_vector: BTreeMap::new(),
        ready: true,
        pruned: BTreeMap::new(),
        votes: 0,
        lowest_hub: ServerId(u32::MAX),
        branch: None,
        side: None,
    })));
    h.now_ms = 30;
    h.input(peer(&Frame::Digest(Digest::from(Beacon {
        origin: HUB2,
        beacon_no: 1,
        last_seq: 0,
        hlc: hub2_stamp(5),
        frontier: hub2_stamp(5),
        max_rules_version: ircu3_core::rules::SUPPORTED_MAX_RULES,
        view: BTreeMap::new(),
        branch: None,
        offer: None,
        held: Vec::new(),
    }))));
    h.advance(60);
    h
}

fn hub2_stamp(ms: u64) -> Stamp {
    Stamp {
        wall_ms: T0 + ms,
        counter: 0,
        server: ServerId(2),
        incarnation: Incarnation(102),
    }
}

/// hub2's config event number `seq`.
fn from_hub2(seq: u64, config: NetConfig, signature: Vec<u8>) -> ServerInput {
    peer(&Frame::Event(Event {
        origin: HUB2,
        seq,
        stamp: hub2_stamp(55 + seq),
        session: None,
        payload: Payload::NetworkConfig {
            config,
            signature,
            votes: 2,
        },
    }))
}

#[test]
fn a_config_this_server_refuses_goes_to_sno_oldsno_with_the_reason() {
    let mut h = linked_to_hub2();
    let old = oper_with(&mut h, 1, "old", 1);
    let net = oper_with(&mut h, 2, "net", 1024);
    h.take(old);
    h.take(net);
    let key = netconfig::public_key(&ADMIN);
    let config = h.server.node().network().to_net_config(1, key);
    // Signed by another key than the one it names.
    let forged = config.sign(&[9; 32]);
    h.input(from_hub2(1, config, forged));
    assert!(h.server.state().network.is_none());
    assert_eq!(
        notices(&h.take(old)),
        vec![
            "Network config version 1 proposed at hub2.testnet not applied: bad signature"
                .to_string()
        ]
    );
    // Under another admin key than the pinned one.
    let other = h
        .server
        .node()
        .network()
        .to_net_config(2, netconfig::public_key(&[9; 32]));
    let signature = other.sign(&[9; 32]);
    h.input(from_hub2(2, other, signature));
    assert_eq!(
        notices(&h.take(old)),
        vec![
            "Network config version 2 proposed at hub2.testnet not applied: not under the pinned admin key"
                .to_string()
        ]
    );
    assert_eq!(
        notices(&h.take(net)),
        Vec::<String>::new(),
        "SNO_OLDSNO only"
    );
}

/// A registered operator on `hub` (index), its output taken.
fn mesh_oper(m: &mut Mesh, hub: usize, nick: &str) -> crate::server::ConnId {
    let conn = m.plain(hub, &format!("192.0.2.{}", 20 + hub), nick);
    m.send(conn, "OPER global secret\r\n");
    let lines = m.take(conn);
    assert!(test_mesh::has(&lines, " 381 "), "{lines:?}");
    conn
}

fn propose(m: &mut Mesh, hub: usize, config: NetConfig) {
    let version = config.version;
    m.input(
        hub,
        ServerInput::Node(Input::ProposeNetworkConfig {
            request: RequestId(1 << 40 | version),
            signature: config.sign(&test_mesh::ADMIN),
            config,
            expect_head: None,
        }),
    );
    m.run(500);
}

#[test]
fn every_server_notices_its_own_operators_once() {
    let mut m = Mesh::new(3);
    let opers: Vec<_> = (0..3)
        .map(|i| mesh_oper(&mut m, i, &format!("op{i}")))
        .collect();
    let mut v2 = m.server(0).state().network.clone().expect("config 1");
    v2.version = 2;
    v2.nick_jupes = vec!["X".into()];
    propose(&mut m, 0, v2.clone());
    for (i, &o) in opers.iter().enumerate() {
        let line = format!(
            "Network config version 2 applied (head {}, proposed at hub1.testnet): 1 change",
            head(m.server(i))
        );
        assert_eq!(config_notices(&m.take(o)), vec![line], "hub{}", i + 1);
    }
    // hub3 split off: the majority applies config 3, and hub3 takes it at the heal, once (a minority side never
    // proposes, so its chain is an ancestor and the heal merges nothing).
    m.set_link(0, 2, false);
    m.set_link(1, 2, false);
    m.run(3_000);
    for &o in &opers {
        m.take(o);
    }
    let mut v3 = v2;
    v3.version = 3;
    v3.nick_jupes.push("Y".into());
    propose(&mut m, 0, v3);
    for (i, &o) in opers.iter().enumerate().take(2) {
        let line = format!(
            "Network config version 3 applied (head {}, proposed at hub1.testnet): 1 change",
            head(m.server(i))
        );
        assert_eq!(config_notices(&m.take(o)), vec![line], "hub{}", i + 1);
    }
    assert_eq!(config_notices(&m.take(opers[2])), Vec::<String>::new());
    m.set_link(0, 2, true);
    m.set_link(1, 2, true);
    m.run(5_000);
    assert_eq!(
        m.server(2).state().network.as_ref().map(|c| c.version),
        Some(3)
    );
    // hub3 catches up on hub1's config event: applied, as everywhere else.
    let line = format!(
        "Network config version 3 applied (head {}, proposed at hub1.testnet): 1 change",
        head(m.server(2))
    );
    assert_eq!(config_notices(&m.take(opers[2])), vec![line]);
    for &o in &opers[..2] {
        assert_eq!(config_notices(&m.take(o)), Vec::<String>::new());
    }
}
