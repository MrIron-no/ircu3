use super::*;
use crate::network::Network;
use crate::sim_backend::SimBackend;
use crate::topology::Role;
use ircu3_node::io::Phase;

async fn started(seed: u64) -> anyhow::Result<SimBackend> {
    let mut net = SimBackend::new(seed);
    net.start(&Topology::quick(), BTreeMap::new()).await?;
    // Let links establish (latency 1-50 ms per hop).
    net.sleep(500).await?;
    Ok(net)
}

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

// ---- node_config_for ----

#[test]
fn node_config_for_quick_has_correct_roles_and_validates() {
    let t = Topology::quick();
    for m in t.members() {
        let cfg = node_config_for(&t, &m.name, &NodeOverrides::default());
        cfg.validate().expect("valid config");
        assert_eq!(cfg.server_name, m.name);
        assert_eq!(cfg.server_id, ServerId(m.id));
        assert_eq!(cfg.network.members.len(), 5);
        assert_eq!(cfg.network.links.len(), t.links().len());
        let me = cfg.network.member_by_name(&m.name).expect("self is member");
        let want = match m.role {
            Role::Hub => node_config::Role::Hub,
            Role::Leaf => node_config::Role::Leaf,
        };
        assert_eq!(me.role, want, "{}", m.name);
        // Addresses live in the dialling nodes' [[peer]] blocks by default.
        assert_eq!(me.address, None);
        assert_eq!(me.cert_sha256, ["0".repeat(64)]);
    }
    let hub = node_config_for(&t, "hub1", &NodeOverrides::default());
    assert_eq!(
        hub.network.hub_ids(),
        [1, 2, 3].map(ServerId).into_iter().collect()
    );
    assert_eq!(
        hub.network.member_by_name("leaf2").map(|m| m.role),
        Some(node_config::Role::Leaf)
    );
}

#[test]
fn signed_addresses_put_every_address_in_the_network_config() {
    let mut t = Topology::quick();
    t.set_signed_addresses(true);
    let configs = node_configs(&t).expect("configs");
    for (name, cfg) in &configs {
        for m in &cfg.network.members {
            assert_eq!(m.address, Some(format!("{}:7000", m.name)), "{name}");
        }
    }
}

#[test]
fn node_configs_give_spares_the_full_network_and_pin_the_admin_key() {
    let mut t = Topology::quick();
    t.set_spare("leaf2", true).expect("member");
    t.set_admin_key(Some([0x11; 32]));
    let configs = node_configs(&t).expect("configs");
    assert_eq!(configs.len(), 5);
    for (name, cfg) in &configs {
        assert_eq!(cfg.admin_key, Some([0x11; 32]), "{name}");
        let want = if name == "leaf2" { 5 } else { 4 };
        assert_eq!(cfg.network.members.len(), want, "{name}");
    }
    assert!(configs["hub1"].network.member_by_name("leaf2").is_none());
    let none = node_configs(&Topology::quick()).expect("configs");
    assert!(none.values().all(|c| c.admin_key.is_none()));
}

#[test]
fn node_config_for_full_has_correct_roles_and_validates() {
    let t = Topology::full();
    let mut hubs = 0;
    let mut leaves = 0;
    for m in t.members() {
        let cfg = node_config_for(&t, &m.name, &NodeOverrides::default());
        cfg.validate().expect("valid config");
        assert_eq!(cfg.network.members.len(), 15);
        match cfg.network.member_by_name(&m.name).map(|x| x.role) {
            Some(node_config::Role::Hub) => hubs += 1,
            Some(node_config::Role::Leaf) => leaves += 1,
            Some(node_config::Role::Service) => panic!("{} is a service", m.name),
            Some(node_config::Role::Gateway) => panic!("{} is a gateway", m.name),
            None => panic!("{} missing", m.name),
        }
        // Each leaf has 3 uplinks; each hub 4 hub peers plus its leaves.
        let degree = cfg.network.neighbours(cfg.server_id).len();
        if m.role == Role::Leaf {
            assert_eq!(degree, 3, "{}", m.name);
        } else {
            assert!(degree >= 4, "{}", m.name);
        }
    }
    assert_eq!((hubs, leaves), (5, 10));
}

#[test]
fn node_config_for_matches_rendered_defaults_and_applies_overrides() {
    let t = Topology::quick();
    let d = node_config_for(&t, "leaf1", &NodeOverrides::default());
    assert_eq!(d.replay_buffer_max_events, 100_000);
    assert_eq!(
        d.max_rules_version,
        ircu3_node::config::DEFAULT_MAX_RULES_VERSION
    );
    assert_eq!(d.ack_timeout_ms, 2000);
    assert_eq!(d.heartbeat_interval_ms, 500);
    assert_eq!(d.reachability_timeout_ms, 2000);
    let o = NodeOverrides {
        max_rules_version: Some(1),
        replay_buffer_max_events: Some(200),
    };
    let c = node_config_for(&t, "leaf1", &o);
    assert_eq!(c.max_rules_version, 1);
    assert_eq!(c.replay_buffer_max_events, 200);
    // Only the named node is affected.
    let other = node_config_for(&t, "hub1", &NodeOverrides::default());
    assert_eq!(other.replay_buffer_max_events, 100_000);
}

#[test]
fn node_config_for_carries_the_checkpoint_knobs() {
    let mut t = Topology::quick();
    let d = node_config_for(&t, "hub1", &NodeOverrides::default());
    assert_eq!(
        (d.checkpoint_interval_ms, d.checkpoint_max_events),
        (
            ircu3_node::config::DEFAULT_CHECKPOINT_INTERVAL_MS,
            ircu3_node::config::DEFAULT_CHECKPOINT_MAX_EVENTS
        )
    );
    t.set_checkpoints(crate::topology::Checkpoints {
        interval_ms: Some(3_000),
        max_events: Some(250),
    });
    let rendered = t.render(&zero_certs(&t)).expect("render");
    let text = &rendered.node_tomls["leaf1"];
    assert!(
        text.contains("[test]\nallow_unreleased_rules = false\ncheckpoint_interval_ms = 3000\ncheckpoint_max_events = 250"),
        "{text}"
    );
    let c = node_config_for(&t, "leaf1", &NodeOverrides::default());
    assert_eq!(
        (c.checkpoint_interval_ms, c.checkpoint_max_events),
        (3_000, 250)
    );
    assert!(!c.allow_unreleased_rules);
}

#[test]
fn node_config_for_carries_unreleased_rules() {
    let mut t = Topology::quick();
    assert!(!node_config_for(&t, "hub1", &NodeOverrides::default()).allow_unreleased_rules);
    // Released rules need no override.
    t.set_unreleased_rules(Some(ircu3_core::rules::SUPPORTED_MAX_RULES));
    let c = node_config_for(&t, "hub1", &NodeOverrides::default());
    assert!(!c.allow_unreleased_rules);
    assert_eq!(c.max_rules_version, ircu3_core::rules::SUPPORTED_MAX_RULES);
    // The highest version this build carries needs it only while it is unreleased.
    let next = ircu3_core::rules::UNRELEASED_MAX_RULES;
    t.set_unreleased_rules(Some(next));
    let c = node_config_for(&t, "hub1", &NodeOverrides::default());
    assert_eq!(
        c.allow_unreleased_rules,
        next > ircu3_core::rules::SUPPORTED_MAX_RULES
    );
    assert_eq!(c.max_rules_version, next);
}

#[test]
#[should_panic(expected = "not a member")]
fn node_config_for_unknown_name_panics() {
    node_config_for(&Topology::quick(), "hub9", &NodeOverrides::default());
}

// ---- shared helpers ----

#[test]
fn complete_groups_adds_rest_and_rejects_bad_names() -> anyhow::Result<()> {
    let all = names(&["a", "b", "c", "d"]);
    assert_eq!(
        complete_groups(&all, vec![names(&["b"])])?,
        vec![names(&["b"]), names(&["a", "c", "d"])]
    );
    assert_eq!(
        complete_groups(&all, vec![names(&["a", "b"]), names(&["c", "d"])])?,
        vec![names(&["a", "b"]), names(&["c", "d"])]
    );
    assert_eq!(complete_groups(&all, vec![vec![]])?, vec![all.clone()]);
    assert!(complete_groups(&all, vec![names(&["x"])]).is_err());
    assert!(complete_groups(&all, vec![names(&["a"]), names(&["a"])]).is_err());
    Ok(())
}

fn agreement(n: u64) -> Agreement {
    Agreement {
        state_hash: format!("h{n}"),
        state: State::default(),
        seq_vector: BTreeMap::new(),
    }
}

#[test]
fn tracker_needs_stable_agreement_over_the_gap() {
    let mut t = ConvergeTracker::new(600);
    assert!(!t.observe(0, Ok(agreement(1))));
    assert!(!t.observe(500, Ok(agreement(1))));
    assert!(t.observe(600, Ok(agreement(1))));
    // A change restarts the window.
    let mut t = ConvergeTracker::new(600);
    assert!(!t.observe(0, Ok(agreement(1))));
    assert!(!t.observe(300, Ok(agreement(2))));
    assert!(!t.observe(800, Ok(agreement(2))));
    assert!(t.observe(900, Ok(agreement(2))));
    // A failing poll restarts it too.
    let mut t = ConvergeTracker::new(600);
    assert!(!t.observe(0, Ok(agreement(1))));
    assert!(!t.observe(100, Err("x".into())));
    assert!(!t.observe(600, Ok(agreement(1))));
    assert!(t.observe(1200, Ok(agreement(1))));
}

#[test]
fn describe_nodes_lists_every_status() {
    let text = describe_nodes(&[
        ("a".into(), NodeStatus::Killed),
        ("b".into(), NodeStatus::Paused),
        ("c".into(), NodeStatus::Unreachable("refused".into())),
    ]);
    assert_eq!(
        text,
        "  a: killed\n  b: paused\n  c: unreachable: refused\n"
    );
}

fn snap_of(net: &SimBackend, node: &str) -> NodeState {
    net.world()
        .and_then(|w| w.snapshot(node))
        .expect("snapshot")
}

fn two(a: &NodeState, b: NodeState) -> Vec<(String, NodeState)> {
    vec![("hub1".into(), a.clone()), ("hub2".into(), b)]
}

#[tokio::test]
async fn converged_view_rules() -> anyhow::Result<()> {
    let net = started(1).await?;
    let a = snap_of(&net, "hub1");
    let b = snap_of(&net, "hub2");
    let none = BTreeSet::new();
    assert!(converged_view(&two(&a, b.clone()), &none).is_ok());
    assert!(converged_view(&[], &none).is_err());

    let mut nr = b.clone();
    nr.ready = false;
    nr.phase = Phase::Joining;
    let e = converged_view(&two(&a, nr), &none);
    assert!(e.expect_err("not ready").contains("hub2 not ready"));

    let mut halted = b.clone();
    halted.halted = Some("unsupported rules version 3".into());
    assert!(converged_view(&two(&a, halted), &none).is_err());

    let mut stalled = b.clone();
    stalled.stalled = true;
    assert!(converged_view(&two(&a, stalled), &none).is_err());

    let o5 = OriginId {
        server: ServerId(5),
        incarnation: a.incarnation,
    };
    let mut other_state = b.clone();
    other_state.state.probes.insert((o5, 7));
    let e = converged_view(&two(&a, other_state), &none);
    assert!(e.expect_err("state differs").contains("state differs"));

    let mut other_hash = b.clone();
    other_hash.state_hash = "ff".into();
    assert!(converged_view(&two(&a, other_hash), &none).is_err());

    let mut sv = b.clone();
    sv.seq_vector.insert(o5, 1);
    assert!(converged_view(&two(&a, sv), &none).is_err());

    // Unplaced events are fine only from killed servers.
    let mut unplaced = a.clone();
    unplaced.unplaced.insert(o5, 2);
    let one = vec![("hub1".to_string(), unplaced)];
    assert!(converged_view(&one, &none).is_err());
    assert!(converged_view(&one, &[ServerId(5)].into_iter().collect()).is_ok());
    Ok(())
}
