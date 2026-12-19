//! Signed network config in the simulator: a majority removes a dead
//! leaf and the survivors converge.

use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::netconfig::{self, NetConfig};
use ircu3_node::config::{NodeConfig, Role};
use ircu3_node::io::{InjectOp, Input, Output, RequestId};
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, network_config, seed_range_capped};

const SECRET: [u8; 32] = [7; 32];
const PROPOSAL: RequestId = RequestId(1 << 40);

/// Hubs a, b, c (ids 1-3) fully meshed; leaf d (id 4) on a and b.
fn topology() -> (Vec<SimNodeSpec>, Vec<(String, String)>) {
    let members: Vec<(String, ServerId)> = ["a", "b", "c", "d"]
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let links: Vec<(String, String)> = [("a", "b"), ("a", "c"), ("b", "c"), ("a", "d"), ("b", "d")]
        .iter()
        .map(|(x, y)| (x.to_string(), y.to_string()))
        .collect();
    let mut net = network_config(&members, &links);
    net.members[3].role = Role::Leaf;
    let specs = members
        .iter()
        .map(|(name, id)| {
            let mut config = NodeConfig::with_defaults(name, *id, net.clone());
            config.admin_key = Some(netconfig::public_key(&SECRET));
            SimNodeSpec {
                name: name.clone(),
                config,
            }
        })
        .collect();
    (specs, links)
}

/// The topology's network without d, as signed config version 1.
fn without_d(specs: &[SimNodeSpec]) -> NetConfig {
    let mut c = specs[0]
        .config
        .network
        .to_net_config(1, netconfig::public_key(&SECRET));
    c.members.retain(|m| m.name != "d");
    c.links.retain(|l| l.a != "d" && l.b != "d");
    c
}

#[test]
fn killed_leaf_is_removed_by_majority_proposal_and_survivors_converge() {
    for seed in seed_range_capped(10) {
        let (specs, links) = topology();
        let proposal = without_d(&specs);
        let mut w = World::new(seed, specs, links);
        w.run_for_ms(BOOT_MS + 5_000);
        for n in ["a", "b", "c", "d"] {
            let snap = w.snapshot(n).expect("alive");
            assert_eq!(
                snap.rules_version,
                ircu3_node::config::DEFAULT_MAX_RULES_VERSION,
                "seed {seed}: {n} not on the default rules"
            );
        }
        let ghost = SessionId(0xd0d0);
        w.inject(
            "d",
            InjectOp::Connect {
                session: ghost,
                nick: "ghost".into(),
                ident: "g".into(),
                host: "d.example".into(),
            },
        )
        .expect("d exists");
        w.run_for_ms(2_000);
        assert!(
            w.snapshot("a")
                .expect("alive")
                .state
                .users
                .contains_key(&ghost),
            "seed {seed}"
        );

        w.kill("d");
        w.run_for_ms(5_000);
        w.input(
            "b",
            Input::ProposeNetworkConfig {
                request: PROPOSAL,
                signature: proposal.sign(&SECRET),
                config: proposal.clone(),
                expect_head: None,
            },
        )
        .expect("b exists");
        w.run_for_ms(10_000);

        let created = w
            .outputs_for(PROPOSAL)
            .iter()
            .any(|o| matches!(o, Output::Created { .. }));
        assert!(
            created,
            "seed {seed}: proposal not accepted: {:?}",
            w.outputs_for(PROPOSAL)
        );
        let first = w.snapshot("a").expect("alive");
        for n in ["a", "b", "c"] {
            let snap = w.snapshot(n).expect("alive");
            assert_eq!(
                snap.state_hash, first.state_hash,
                "seed {seed}: {n} diverged"
            );
            assert_eq!(snap.seq_vector, first.seq_vector, "seed {seed}: {n}");
            assert_eq!(
                snap.state.network.as_ref(),
                Some(&proposal),
                "seed {seed}: {n}"
            );
            assert!(!snap.state.users.contains_key(&ghost), "seed {seed}: {n}");
            assert!(snap.majority, "seed {seed}: {n}");
            assert!(snap.halted.is_none(), "seed {seed}: {n}");
            let node = w.node(n).expect("alive");
            assert_eq!(node.network().members.len(), 3, "seed {seed}: {n}");
            assert!(
                snap.state.excluded.keys().any(|o| o.server == ServerId(4)),
                "seed {seed}: {n}: d not excluded"
            );
        }
    }
}

#[test]
fn proposal_on_minority_side_is_refused() {
    let (specs, links) = topology();
    let proposal = without_d(&specs);
    let mut w = World::new(1, specs, links);
    w.run_for_ms(BOOT_MS + 5_000);
    // c is cut off from a, b and d: it holds 1 of 3 votes.
    w.partition(&[vec!["a".into(), "b".into(), "d".into()], vec!["c".into()]]);
    w.run_for_ms(5_000);
    w.input(
        "c",
        Input::ProposeNetworkConfig {
            request: PROPOSAL,
            signature: proposal.sign(&SECRET),
            config: proposal,
            expect_head: None,
        },
    )
    .expect("c exists");
    w.run_for_ms(100);
    let refused = w.outputs_for(PROPOSAL).iter().find_map(|o| match o {
        Output::Refused { reason, .. } => Some(reason.clone()),
        _ => None,
    });
    assert_eq!(refused.as_deref(), Some("no majority"));
    assert_eq!(w.snapshot("c").expect("alive").state.network, None);
}
