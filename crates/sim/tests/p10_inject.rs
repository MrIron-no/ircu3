//! The P10 border's batches over the simulated mesh (p10-border.md): with a signed config
//! naming h1 the border, a batch h1 submits (`InjectOp::P10Ops`) applies on every node, a client on another
//! server sees the P10 user; a batch from any other member is refused; and a restart of the border drops the P10 side
//! on every node (`ServerRestarted`), as a P10 SQUIT would. The run is deterministic.

use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::netconfig::{self, NetConfig, NetRole};
use ircu3_core::p10::{ClientNumeric, P10Config, P10Op, ServerFlags, ServerNumeric};
use ircu3_core::state::{AccountMeta, UserModes};
use ircu3_node::config::NodeConfig;
use ircu3_node::io::{InjectOp, Input, Output, RequestId};
use ircu3_sim::{BOOT_MS, InjectOutcome, SimNodeSpec, World, network_config};

const SECRET: [u8; 32] = [7; 32];
const NODES: [&str; 3] = ["h1", "h2", "h3"];
const OURS: ServerNumeric = ServerNumeric(9);
const HUB: ServerNumeric = ServerNumeric(1);
const CAROL: SessionId = SessionId(0xc0ffee);

fn node_config(name: &str, id: u32, net: &ircu3_node::config::NetworkConfig) -> NodeConfig {
    let mut config = NodeConfig::with_defaults(name, ServerId(id), net.clone());
    config.admin_key = Some(netconfig::public_key(&SECRET));
    config
}

fn members() -> Vec<(String, ServerId)> {
    NODES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect()
}

fn links() -> Vec<(String, String)> {
    [("h1", "h2"), ("h1", "h3"), ("h2", "h3")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect()
}

/// h1-h3 fully meshed, with signed config 1 naming h1 the P10 border: h1 a gateway member (no votes), h2 and h3
/// hubs.
fn world(seed: u64) -> World {
    let net = network_config(&members(), &links());
    let specs = members()
        .iter()
        .map(|(name, id)| SimNodeSpec {
            name: name.clone(),
            config: node_config(name, id.0, &net),
        })
        .collect();
    let mut w = World::new(seed, specs, links());
    w.run_for_ms(BOOT_MS + 4_000);
    let mut c: NetConfig = w
        .node("h1")
        .expect("alive")
        .network()
        .to_net_config(1, netconfig::public_key(&SECRET));
    let h1 = c.members.iter_mut().find(|m| m.name == "h1").expect("h1");
    h1.role = NetRole::Gateway;
    h1.votes = 0;
    h1.address = None;
    c.p10 = Some(Box::new(P10Config {
        name: "mesh.example.net".into(),
        numeric: OURS,
        description: "the mesh".into(),
        gateway: "h1".into(),
        oper_class: "oper".into(),
        uworld: Vec::new(),
        servers: Vec::new(),
        uplinks: vec!["hub.p10.example.net".into()],
        network_features: false,
        network_time: false,
    }));
    let request = RequestId(1 << 40);
    w.input(
        "h1",
        Input::ProposeNetworkConfig {
            request,
            signature: c.sign(&SECRET),
            config: c,
            expect_head: None,
        },
    )
    .expect("known node");
    w.run_for_ms(3_000);
    assert!(
        w.outputs_for(request)
            .iter()
            .any(|o| matches!(o, Output::Created { .. })),
        "{:?}",
        w.outputs_for(request)
    );
    for n in NODES {
        assert!(
            w.node(n).expect("alive").is_p10_gateway() == (n == "h1"),
            "{n}"
        );
    }
    w
}

/// The peer's server and carol behind it.
fn link_batch() -> InjectOp {
    InjectOp::P10Ops {
        ops: vec![
            P10Op::Server {
                numeric: HUB,
                name: "hub.p10.example.net".into(),
                uplink: OURS,
                hops: 1,
                start_ts: 1_767_225_000,
                link_ts: 1_767_225_600,
                protocol: 10,
                bursting: true,
                flags: ServerFlags {
                    hub: true,
                    ..ServerFlags::default()
                },
                description: "a P10 hub".into(),
            },
            P10Op::Nick {
                session: CAROL,
                server: HUB,
                numeric: ClientNumeric(0),
                nick: "carol".into(),
                ts: 1_767_225_500,
                ident: "c".into(),
                host: "p10.example.org".into(),
                ip: "198.51.100.7".into(),
                realname: "a P10 user".into(),
                invisible: false,
                oper: false,
                umodes: UserModes::default(),
                account: None,
                account_meta: AccountMeta::default(),
            },
            P10Op::EndOfBurst { numeric: HUB },
        ],
    }
}

fn has_p10_side(w: &World, n: &str) -> bool {
    let state = w.node(n).expect("alive").state();
    state.p10.servers.contains_key(&HUB) && state.users.contains_key(&CAROL)
}

/// The whole scenario; returns the trace hash.
fn scenario(seed: u64) -> [u8; 32] {
    let mut w = world(seed);

    // Any member but the border is refused, and nothing changes.
    let r = w.inject("h2", link_batch()).expect("known node");
    w.run_for_ms(500);
    assert_eq!(
        w.inject_outcome(r),
        Some(InjectOutcome::Refused {
            reason: "not the p10 border".into()
        })
    );
    for n in NODES {
        assert!(w.node(n).expect("alive").state().p10.is_empty(), "{n}");
    }

    // The border's batch applies on every node.
    let r = w.inject("h1", link_batch()).expect("known node");
    w.run_for_ms(1_000);
    assert!(
        matches!(w.inject_outcome(r), Some(InjectOutcome::Confirmed { .. })),
        "{:?}",
        w.outputs_for(r)
    );
    let border = w.node("h1").expect("alive");
    assert_eq!(border.p10_unapplied(), None);
    assert_eq!(border.p10_backlog(), 0);
    for n in NODES {
        assert!(has_p10_side(&w, n), "{n}");
        assert_eq!(
            w.node(n).expect("alive").state().p10.owner,
            Some(w.node("h1").expect("alive").origin()),
            "{n}"
        );
    }

    // A client on h3 sees carol as any user.
    let conn = w.client_open("h3");
    w.client_send(conn, b"NICK dave\r\nUSER dave 0 * :Dave\r\n");
    w.run_for_ms(500);
    w.client_take_lines(conn);
    w.client_send(conn, b"WHOIS carol\r\n");
    w.run_for_ms(500);
    let lines = w.client_take_lines(conn);
    assert!(
        lines
            .iter()
            .any(|l| l.contains(" 311 dave carol c p10.example.org ")),
        "{lines:?}"
    );

    // The border restarts: its link is gone, so every node drops the P10 side.
    let net = w.node("h1").expect("alive").network().clone();
    w.restart("h1", node_config("h1", 1, &net));
    w.run_for_ms(8_000);
    for n in NODES {
        let node = w.node(n).expect("alive");
        assert!(node.state().p10.is_empty(), "{n}");
        assert!(!node.state().users.contains_key(&CAROL), "{n}");
    }
    let lines = {
        w.client_take_lines(conn);
        w.client_send(conn, b"WHOIS carol\r\n");
        w.run_for_ms(500);
        w.client_take_lines(conn)
    };
    assert!(
        lines.iter().any(|l| l.contains(" 401 dave carol ")),
        "{lines:?}"
    );
    w.trace_hash()
}

#[test]
fn border_batches_apply_everywhere_and_a_border_restart_drops_them() {
    scenario(7);
}

#[test]
fn the_p10_scenario_is_deterministic() {
    for seed in [3, 11] {
        assert_eq!(scenario(seed), scenario(seed), "seed {seed}");
    }
}
