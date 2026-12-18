use super::*;
use crate::topology::NodeOverrides;
use ircu3_core::event::Payload;
use ircu3_core::ids::ServerId;

fn quick_net() -> SimBackend {
    SimBackend::new(42)
}

async fn started(seed: u64) -> anyhow::Result<SimBackend> {
    let mut net = SimBackend::new(seed);
    net.start(&Topology::quick(), BTreeMap::new()).await?;
    // Let links establish (latency 1-50 ms per hop).
    net.sleep(500).await?;
    Ok(net)
}

/// The unreleased rules version the activation tests run (`allow_unreleased_rules`).
const NEXT: u16 = ircu3_core::rules::UNRELEASED_MAX_RULES;

/// The quick topology with every member advertising [`NEXT`].
fn unreleased_quick() -> Topology {
    let mut t = Topology::quick();
    t.set_unreleased_rules(Some(NEXT));
    t
}

fn names(v: &[&str]) -> Vec<String> {
    v.iter().map(|s| (*s).to_string()).collect()
}

fn probe(v: u64) -> InjectOp {
    InjectOp::Probe { value: v }
}

fn established(s: &NodeState) -> usize {
    s.links.iter().filter(|l| l.established).count()
}

// ---- SimBackend ----

#[tokio::test]
async fn sim_backend_start_and_converge_quick() -> anyhow::Result<()> {
    let mut net = quick_net();
    assert_eq!(net.label(), "sim seed=42");
    assert!(net.nodes().is_empty());
    net.start(&Topology::quick(), BTreeMap::new()).await?;
    assert_eq!(
        net.nodes(),
        names(&["hub1", "hub2", "hub3", "leaf1", "leaf2"])
    );
    assert!(
        net.start(&Topology::quick(), BTreeMap::new())
            .await
            .is_err(),
        "second start"
    );
    net.sleep(500).await?;
    for (i, node) in net.nodes().iter().enumerate() {
        let r = net.inject(node, probe(i as u64)).await?;
        assert!(r.is_confirmed(), "{node}: {r:?}");
    }
    let report = net.wait_converged(Duration::from_secs(30)).await?;
    assert_eq!(report.nodes, net.nodes());
    assert_eq!(report.states.len(), 5);
    assert_eq!(report.seq_vector.len(), 5);
    assert!(
        report.elapsed_ms >= 600,
        "stability window: {}",
        report.elapsed_ms
    );
    for (name, s) in &report.states {
        assert_eq!(s.state.probes.len(), 5, "{name}");
        assert!(s.ready);
    }
    assert_eq!(net.audit_all().await?.len(), 5);
    net.teardown().await
}

#[tokio::test]
async fn sim_links_follow_topology_roles() -> anyhow::Result<()> {
    let mut net = started(3).await?;
    for (node, degree) in [
        ("hub1", 3),
        ("hub2", 4),
        ("hub3", 3),
        ("leaf1", 2),
        ("leaf2", 2),
    ] {
        let s = net.state(node).await?;
        assert_eq!(established(&s), degree, "{node}: {:?}", s.links);
    }
    Ok(())
}

#[tokio::test]
async fn sim_calls_before_start_or_on_unknown_nodes_fail() -> anyhow::Result<()> {
    let mut net = quick_net();
    assert!(net.state("hub1").await.is_err());
    assert!(net.heal().await.is_err());
    assert!(net.wait_converged(Duration::from_secs(1)).await.is_err());
    net.start(&Topology::quick(), BTreeMap::new()).await?;
    assert!(net.state("nope").await.is_err());
    assert!(net.inject("nope", probe(1)).await.is_err());
    assert!(net.audit("nope", 0).await.is_err());
    assert!(net.kill("nope").await.is_err());
    assert!(net.restart("nope", NodeOverrides::default()).await.is_err());
    assert!(net.pause("nope").await.is_err());
    assert!(net.resume("nope").await.is_err());
    assert!(net.delay("nope", 5).await.is_err());
    assert!(net.set_clock_offset("nope", 5).await.is_err());
    assert!(net.partition(vec![names(&["nope"])]).await.is_err());
    let mut bad = BTreeMap::new();
    bad.insert("nope".to_string(), NodeOverrides::default());
    assert!(
        SimBackend::new(1)
            .start(&Topology::quick(), bad)
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn sim_start_applies_overrides() -> anyhow::Result<()> {
    let mut net = SimBackend::new(5);
    let mut o = BTreeMap::new();
    o.insert(
        "leaf2".to_string(),
        NodeOverrides {
            max_rules_version: Some(1),
            replay_buffer_max_events: None,
        },
    );
    net.start(&Topology::quick(), o).await?;
    assert_eq!(net.state("leaf2").await?.max_rules_version, 1);
    assert_eq!(
        net.state("leaf1").await?.max_rules_version,
        ircu3_node::config::DEFAULT_MAX_RULES_VERSION
    );
    Ok(())
}

#[tokio::test]
async fn sim_partition_isolates_and_heal_reconnects() -> anyhow::Result<()> {
    let mut net = started(7).await?;
    net.partition(vec![names(&["hub1"])]).await?;
    net.sleep(200).await?;
    let s = net.state("hub1").await?;
    assert_eq!(established(&s), 0, "{:?}", s.links);
    // The rest stay connected among themselves.
    assert_eq!(established(&net.state("hub2").await?), 3);

    // A probe on hub1 does not reach the other side.
    assert!(net.inject("hub1", probe(9)).await?.id().is_some());
    net.sleep(500).await?;
    assert_eq!(net.state("hub2").await?.state.probes.len(), 0);

    // Not converged while partitioned: the error lists every node.
    let err = net
        .wait_converged(Duration::from_millis(1500))
        .await
        .expect_err("partitioned")
        .to_string();
    for node in net.nodes() {
        assert!(err.contains(&format!("  {node}: state_hash=")), "{err}");
    }
    assert!(
        err.contains("seq_vector=") && err.contains("unplaced="),
        "{err}"
    );
    assert!(err.contains("sim seed=7"), "{err}");

    // A new partition replaces the old one.
    net.partition(vec![
        names(&["hub1", "hub2", "hub3"]),
        names(&["leaf1", "leaf2"]),
    ])
    .await?;
    net.sleep(500).await?;
    assert_eq!(established(&net.state("hub1").await?), 2);
    assert_eq!(established(&net.state("leaf1").await?), 0);

    net.heal().await?;
    net.sleep(500).await?;
    assert_eq!(established(&net.state("hub1").await?), 3);
    Ok(())
}

#[tokio::test]
async fn sim_kill_and_restart() -> anyhow::Result<()> {
    let mut net = SimBackend::new(11);
    net.start(&unreleased_quick(), BTreeMap::new()).await?;
    net.sleep(500).await?;
    let old = net.state("hub2").await?.incarnation;
    let r = net.inject("hub2", probe(1)).await?;
    let (origin, seq) = r.id().expect("created");
    assert_eq!(
        (origin.server, origin.incarnation, seq),
        (ServerId(2), old, 1)
    );

    net.kill("hub2").await?;
    net.kill("hub2").await?; // idempotent
    assert!(net.state("hub2").await.is_err());
    assert!(net.audit("hub2", 0).await.is_err());
    assert_eq!(
        net.inject("hub2", probe(2)).await?,
        InjectResult::Refused {
            reason: REFUSED_DOWN.into()
        }
    );
    // Pause/resume of a killed node are no-ops.
    net.pause("hub2").await?;
    net.resume("hub2").await?;
    // Killed nodes are excluded from convergence.
    let report = net.wait_converged(Duration::from_secs(10)).await?;
    assert!(!report.nodes.contains(&"hub2".to_string()));
    assert_eq!(report.nodes.len(), 4);

    net.sleep(2_000).await?;
    // The network runs the next rules by now (activated about 2 s after start).
    assert_eq!(net.state("hub1").await?.rules_version, NEXT);
    let released = ircu3_core::rules::SUPPORTED_MAX_RULES;
    net.restart(
        "hub2",
        NodeOverrides {
            max_rules_version: Some(released),
            replay_buffer_max_events: None,
        },
    )
    .await?;
    let s = net.state("hub2").await?;
    assert!(s.incarnation > old, "{:?} > {old:?}", s.incarnation);
    let now_ms = net.world().map(|w| w.now().wall_ms).unwrap_or_default();
    assert_eq!(s.incarnation.0, now_ms.max(old.0 + 1));
    assert_eq!(s.max_rules_version, released);
    // The new incarnation joins first. Joining applies the network's
    // activation, which this config does not support: the node halts.
    assert!(!s.ready, "joining right after the restart");
    net.wait_ready("hub2", Duration::from_secs(10)).await?;
    let s = net.state("hub2").await?;
    let v = NEXT;
    assert_eq!(
        s.halted.as_deref(),
        Some(format!("unsupported rules version {v}").as_str())
    );
    assert_eq!(
        net.inject("hub2", probe(3)).await?,
        InjectResult::Refused {
            reason: format!("halted: unsupported rules version {v}")
        }
    );
    // Restarting a live node kills it first; with the topology's config it joins, does not halt
    // and starts a fresh stream.
    net.restart("hub2", NodeOverrides::default()).await?;
    let s3 = net.state("hub2").await?;
    assert!(s3.incarnation > s.incarnation);
    assert_eq!(s3.max_rules_version, NEXT);
    net.wait_ready("hub2", Duration::from_secs(10)).await?;
    assert_eq!(net.state("hub2").await?.halted, None);
    let r = net.inject("hub2", probe(4)).await?;
    let (o3, seq3) = r.id().expect("created");
    assert_eq!((o3.incarnation, seq3), (s3.incarnation, 1));
    Ok(())
}

#[tokio::test]
async fn sim_pause_and_resume() -> anyhow::Result<()> {
    let mut net = started(13).await?;
    net.pause("leaf1").await?;
    net.pause("leaf1").await?; // idempotent
    assert!(net.state("leaf1").await.is_err());
    assert!(net.audit("leaf1", 0).await.is_err());
    assert_eq!(
        net.inject("leaf1", probe(1)).await?,
        InjectResult::Refused {
            reason: REFUSED_PAUSED.into()
        }
    );
    // Others keep working; the paused node is not part of convergence.
    assert!(net.inject("hub1", probe(2)).await?.is_confirmed());
    let report = net.wait_converged(Duration::from_secs(10)).await?;
    assert!(!report.nodes.contains(&"leaf1".to_string()));

    net.resume("leaf1").await?;
    net.resume("leaf1").await?; // idempotent
    let report = net.wait_converged(Duration::from_secs(10)).await?;
    assert!(report.nodes.contains(&"leaf1".to_string()));
    // Deferred deliveries arrived after resume.
    assert_eq!(net.state("leaf1").await?.state.probes.len(), 1);
    Ok(())
}

#[tokio::test]
async fn sim_audit_keeps_killed_nodes_events() -> anyhow::Result<()> {
    let mut net = started(17).await?;
    net.inject("hub1", probe(1)).await?;
    net.inject("hub1", probe(2)).await?;
    net.inject("leaf2", probe(3)).await?;
    let page = net.audit("hub1", 0).await?;
    assert_eq!(page.next, 2);
    assert_eq!(page.events.len(), 2);
    let tail = net.audit("hub1", 1).await?;
    assert_eq!((tail.next, tail.events.len()), (2, 1));
    assert_eq!(tail.events[0].payload, Payload::Probe { value: 2 });

    net.kill("hub1").await?;
    net.restart("hub1", NodeOverrides::default()).await?;
    let fresh = net.audit("hub1", 0).await?;
    assert_eq!((fresh.next, fresh.events.len()), (0, 0));
    // The restarted node joins before it accepts injections.
    net.wait_ready("hub1", Duration::from_secs(10)).await?;
    assert!(net.inject("hub1", probe(4)).await?.id().is_some());

    let all = net.audit_all().await?;
    let values: BTreeSet<u64> = all
        .iter()
        .filter_map(|e| match e.payload {
            Payload::Probe { value } => Some(value),
            _ => None,
        })
        .collect();
    assert_eq!(values, [1, 2, 3, 4].into_iter().collect());
    Ok(())
}

#[tokio::test]
async fn sim_clock_offset_and_delay() -> anyhow::Result<()> {
    let mut net = started(19).await?;
    net.set_clock_offset("hub3", 5_000).await?;
    let now = net.world().map(|w| w.now().wall_ms).unwrap_or_default();
    net.inject("hub3", probe(1)).await?;
    let ev = net.audit("hub3", 0).await?.events.remove(0);
    assert!(
        ev.stamp.wall_ms >= now + 5_000,
        "{} vs {now}",
        ev.stamp.wall_ms
    );

    // Delay slows delivery but keeps it. The injection is confirmed only once a peer has
    // received the event and acked it, so `inject` itself spans the delay.
    net.delay("leaf1", 1_000).await?;
    let mono = |net: &SimBackend| net.world().map(|w| w.now().mono_ns).unwrap_or_default();
    let before = mono(&net);
    assert!(net.inject("leaf1", probe(2)).await?.is_confirmed());
    assert!(
        mono(&net) - before >= 1_000_000_000,
        "confirmed before the delayed event could reach a peer"
    );
    net.sleep(2_000).await?;
    assert_eq!(net.state("hub1").await?.state.probes.len(), 2);
    // Only the delayed node's egress is slowed (like netem): what it receives is not.
    net.inject("hub1", probe(3)).await?;
    net.sleep(100).await?;
    assert_eq!(net.state("leaf1").await?.state.probes.len(), 3);
    net.delay("leaf1", 0).await?;
    net.wait_converged(Duration::from_secs(10)).await?;
    Ok(())
}

#[tokio::test]
async fn sim_inject_every_op_is_accepted_and_refusals_are_not_err() -> anyhow::Result<()> {
    // Node delivery supports every `InjectOp`, so no op is refused for being unsupported; the
    // refusals left are a down or paused node, and those must come back as `Refused`, never `Err`.
    let mut net = started(23).await?;
    let session: ircu3_core::ids::SessionId = "0123456789abcdef0123456789abcdef".parse()?;
    let ops = [
        InjectOp::Connect {
            session,
            nick: "alice".into(),
            ident: "alice".into(),
            host: "example.net".into(),
        },
        InjectOp::NickChange {
            session,
            nick: "alice2".into(),
        },
        InjectOp::Quit {
            session,
            reason: "bye".into(),
        },
        probe(1),
    ];
    for op in &ops {
        let r = net.inject("hub1", op.clone()).await?;
        assert!(r.is_confirmed(), "{op:?}: {r:?}");
    }
    net.pause("leaf1").await?;
    net.kill("leaf2").await?;
    for op in &ops {
        for (node, reason) in [("leaf1", REFUSED_PAUSED), ("leaf2", REFUSED_DOWN)] {
            let r = net.inject(node, op.clone()).await?;
            assert_eq!(
                r,
                InjectResult::Refused {
                    reason: reason.into()
                },
                "{node} {op:?}"
            );
        }
    }
    Ok(())
}

#[tokio::test]
async fn sim_backend_is_deterministic_per_seed() -> anyhow::Result<()> {
    let mut hashes = Vec::new();
    for _ in 0..2 {
        let mut net = started(29).await?;
        for node in net.nodes() {
            net.inject(&node, probe(1)).await?;
        }
        net.wait_converged(Duration::from_secs(10)).await?;
        hashes.push(net.world().map(World::trace_hash));
    }
    assert_eq!(hashes[0], hashes[1]);
    Ok(())
}

#[tokio::test]
async fn sim_wait_ready_waits_for_join_and_fails_on_timeout() -> anyhow::Result<()> {
    let mut net = started(29).await?;
    assert!(
        net.wait_ready("nope", Duration::from_secs(1))
            .await
            .is_err(),
        "unknown node"
    );
    // Already ready: returns at once, no virtual time passes.
    let mono = |net: &SimBackend| net.world().map(|w| w.now().mono_ns).unwrap_or_default();
    let before = mono(&net);
    net.wait_ready("hub1", Duration::from_secs(1)).await?;
    assert_eq!(mono(&net), before);

    net.restart("leaf1", NodeOverrides::default()).await?;
    assert!(!net.state("leaf1").await?.ready);
    assert_eq!(
        net.inject("leaf1", probe(1)).await?,
        InjectResult::Refused {
            reason: "not ready".into()
        }
    );
    net.wait_ready("leaf1", Duration::from_secs(10)).await?;
    assert!(net.state("leaf1").await?.ready);
    assert!(net.inject("leaf1", probe(2)).await?.is_confirmed());

    // A killed node never becomes ready: Err after the timeout, naming the node.
    net.kill("leaf2").await?;
    let before = mono(&net);
    let err = net
        .wait_ready("leaf2", Duration::from_millis(300))
        .await
        .expect_err("killed")
        .to_string();
    assert!(err.contains("leaf2 not ready"), "{err}");
    assert!(mono(&net) - before >= 300_000_000, "waited the timeout");
    Ok(())
}

#[tokio::test]
async fn sim_fresh_network_activates_the_common_rules() -> anyhow::Result<()> {
    let mut net = SimBackend::new(31);
    net.start(&unreleased_quick(), BTreeMap::new()).await?;
    net.sleep(3_500).await?;
    let report = net.wait_converged(Duration::from_secs(30)).await?;
    for (name, s) in &report.states {
        assert_eq!(s.rules_version, NEXT, "{name}");
        assert_eq!(s.halted, None, "{name}");
    }
    // Exactly one activation, from the lowest member (hub1).
    let acts: Vec<_> = net
        .audit_all()
        .await?
        .into_iter()
        .filter(|e| matches!(e.payload, Payload::ActivateRules { .. }))
        .collect();
    assert_eq!(acts.len(), 1, "{acts:?}");
    assert_eq!(acts[0].origin.server, ServerId(1));
    assert_eq!(acts[0].payload, Payload::ActivateRules { version: NEXT });
    Ok(())
}

#[tokio::test]
async fn sim_member_without_the_next_rules_holds_activation_back() -> anyhow::Result<()> {
    let mut net = SimBackend::new(37);
    let mut o = BTreeMap::new();
    o.insert(
        "leaf2".to_string(),
        NodeOverrides {
            max_rules_version: Some(ircu3_core::rules::SUPPORTED_MAX_RULES),
            replay_buffer_max_events: None,
        },
    );
    net.start(&unreleased_quick(), o).await?;
    net.sleep(4_000).await?;
    let report = net.wait_converged(Duration::from_secs(30)).await?;
    for (name, s) in &report.states {
        assert_eq!(
            s.rules_version,
            ircu3_core::rules::SUPPORTED_MAX_RULES,
            "{name}"
        );
        assert_eq!(s.halted, None, "{name}");
    }
    Ok(())
}

// ---- IRC clients ----

/// A started quick network with every node ready.
async fn irc_net(seed: u64) -> anyhow::Result<SimBackend> {
    let mut net = SimBackend::new(seed);
    net.start(&Topology::quick(), BTreeMap::new()).await?;
    for _ in 0..300 {
        let mut all = true;
        for node in net.nodes() {
            all &= net.state(&node).await?.ready;
        }
        if all {
            return Ok(net);
        }
        net.sleep(100).await?;
    }
    anyhow::bail!("not ready")
}

fn any_has(lines: &[String], needle: &str) -> bool {
    lines.iter().any(|l| l.contains(needle))
}

#[tokio::test]
async fn sim_irc_unknown_client_and_before_start() -> anyhow::Result<()> {
    let mut net = SimBackend::new(1);
    let err = net.irc_lines(ClientId(1)).await.expect_err("not started");
    assert!(!err.to_string().contains("not supported"), "{err}");
    net.start(&Topology::quick(), BTreeMap::new()).await?;
    let err = net.irc_lines(ClientId(1)).await.expect_err("unknown");
    assert!(err.to_string().contains("unknown IRC client"), "{err}");
    assert!(net.irc_send(ClientId(1), "PING x").await.is_err());
    assert!(net.irc_model(ClientId(1)).await.is_err());
    assert!(net.irc_close(ClientId(1)).await.is_err());
    let err = net
        .irc_connect("nope", IrcConnectOpts::new("x"))
        .await
        .expect_err("unknown node");
    assert!(err.to_string().contains("unknown node"), "{err}");
    Ok(())
}

#[tokio::test]
async fn sim_irc_clients_register_with_sasl_and_chat() -> anyhow::Result<()> {
    let mut net = irc_net(5).await?;
    let alice = net
        .irc_connect(
            "hub1",
            IrcConnectOpts::new("alice").sasl("alice", "alice-secret"),
        )
        .await?;
    let lines = net.irc_lines(alice).await?;
    assert!(any_has(&lines, " 903 "), "{lines:?}");
    assert!(any_has(&lines, " 001 alice "), "{lines:?}");
    assert!(net.irc_lines(alice).await?.is_empty(), "drained");

    // A bad password still registers, without an account.
    let mallory = net
        .irc_connect("hub2", IrcConnectOpts::new("mallory").sasl("bob", "wrong"))
        .await?;
    let lines = net.irc_lines(mallory).await?;
    assert!(
        any_has(&lines, " 904 ") && any_has(&lines, " 001 "),
        "{lines:?}"
    );

    let bob = net
        .irc_connect("leaf2", IrcConnectOpts::new("bob").caps())
        .await?;
    net.irc_send(alice, "JOIN #c").await?;
    net.sleep(500).await?;
    net.irc_send(bob, "JOIN #c").await?;
    net.sleep(1_000).await?;
    net.irc_send(alice, "PRIVMSG #c :hello").await?;
    net.sleep(1_000).await?;
    let lines = net.irc_lines(bob).await?;
    assert!(
        lines
            .iter()
            .any(|l| l.contains(":alice!") && l.ends_with("PRIVMSG #c :hello")),
        "{lines:?}"
    );
    // bob negotiated server-time and message-tags.
    assert!(lines.iter().any(|l| l.starts_with('@')), "{lines:?}");
    let model = net.irc_model(bob).await?;
    assert_eq!(model.nick, "bob");
    let members: Vec<&String> = model.channels["#c"].members.keys().collect();
    assert_eq!(members, ["alice", "bob"]);

    // The nick is taken: registration fails.
    let err = net
        .irc_connect("hub3", IrcConnectOpts::new("alice"))
        .await
        .expect_err("nick in use");
    assert!(format!("{err:#}").contains("433"), "{err:#}");

    // Lines containing CR or LF are refused.
    assert!(net.irc_send(bob, "PRIVMSG #c :a\r\nQUIT").await.is_err());

    // Closing drops the client: its server quits it, the others see it.
    net.irc_close(bob).await?;
    assert!(net.irc_lines(bob).await.is_err(), "forgotten");
    net.sleep(1_000).await?;
    let lines = net.irc_lines(alice).await?;
    assert!(
        lines
            .iter()
            .any(|l| l.contains(":bob!") && l.contains(" QUIT ")),
        "{lines:?}"
    );
    Ok(())
}

#[tokio::test]
async fn sim_irc_answers_server_pings() -> anyhow::Result<()> {
    let mut net = irc_net(6).await?;
    let c = net.irc_connect("hub1", IrcConnectOpts::new("idle")).await?;
    // Past the ping timeout (180 s idle): the client answered the server's PING and stays.
    net.sleep(400_000).await?;
    let lines = net.irc_lines(c).await?;
    assert!(lines.iter().any(|l| l.starts_with("PING")), "{lines:?}");
    assert!(!any_has(&lines, "Ping timeout"), "{lines:?}");
    net.irc_send(c, "JOIN #still").await?;
    net.sleep(500).await?;
    assert!(any_has(&net.irc_lines(c).await?, "JOIN #still"));
    Ok(())
}

// ---- signed network config ----

/// Polls `node`'s state (virtual time) until `check` holds.
async fn sim_until(
    net: &mut SimBackend,
    node: &str,
    what: &str,
    check: impl Fn(&NodeState) -> bool,
) -> anyhow::Result<()> {
    for _ in 0..300 {
        if net.state(node).await.is_ok_and(|s| check(&s)) {
            return Ok(());
        }
        net.sleep(100).await?;
    }
    bail!("{node}: never {what}: {:?}", net.state(node).await)
}

fn proposable(s: &NodeState) -> bool {
    s.ready && s.majority
}

#[tokio::test]
async fn sim_spare_starts_down_and_joins_once_added() -> anyhow::Result<()> {
    let mut t = Topology::quick();
    t.set_spare("leaf2", true)?;
    let mut net = SimBackend::new(5);
    net.start(&t, BTreeMap::new()).await?;
    assert_eq!(net.nodes().len(), 5);
    assert!(net.state("leaf2").await.is_err(), "the spare is down");
    sim_until(&mut net, "hub1", "proposable", proposable).await?;
    // Let every member's beacons arrive first.
    net.sleep(2_000).await?;
    // Nobody knows leaf2 yet: hub1 has only its initial links.
    let s = net.state("hub1").await?;
    assert!(
        s.links.iter().all(|l| l.peer != ServerId(102)),
        "{:?}",
        s.links
    );

    let admin = net.network_admin()?;
    let cfg = net.world().expect("world").node("hub1").expect("hub1");
    assert_eq!(cfg.snapshot().state.network, None);
    let all = net.nodes();
    let r = crate::netconfig::propose_members(&mut net, "hub1", &all, 1).await?;
    assert!(r.id().is_some(), "{r:?}");
    net.restart("leaf2", NodeOverrides::default()).await?;
    net.wait_ready("leaf2", Duration::from_secs(30)).await?;
    sim_until(&mut net, "leaf2", "linked to both uplinks", |s| {
        established(s) == 2
    })
    .await?;
    let report = net.wait_converged(Duration::from_secs(30)).await?;
    assert_eq!(report.states.len(), 5);
    for (name, s) in &report.states {
        let c = s.state.network.as_ref().expect("config applied");
        assert_eq!((c.version, c.members.len()), (1, 5), "{name}");
        assert_eq!(c.admin_key, admin.public_key());
    }
    Ok(())
}

#[tokio::test]
async fn sim_proposals_are_refused_by_down_nodes_and_bad_configs() -> anyhow::Result<()> {
    let mut net = started(6).await?;
    sim_until(&mut net, "hub1", "proposable", proposable).await?;
    // Let every member's beacons arrive first.
    net.sleep(2_000).await?;
    let admin = net.network_admin()?;
    let signed = admin.signed(&net.nodes(), 1)?;
    net.kill("hub3").await?;
    assert_eq!(
        net.propose_network_config("hub3", signed.clone()).await?,
        InjectResult::Refused {
            reason: REFUSED_DOWN.into()
        }
    );
    let mut bad = signed.clone();
    bad.signature = hex::encode([0u8; 64]);
    assert_eq!(
        net.propose_network_config("hub1", bad).await?,
        InjectResult::Refused {
            reason: "bad signature".into()
        }
    );
    assert!(net.propose_network_config("nope", signed).await.is_err());
    Ok(())
}

// ---- upgrades ----

/// `(peer, link id)` of every established link of `node`.
async fn link_ids(net: &mut SimBackend, node: &str) -> anyhow::Result<BTreeSet<(ServerId, u64)>> {
    Ok(net
        .state(node)
        .await?
        .links
        .iter()
        .filter(|l| l.established)
        .map(|l| (l.peer, l.link.0))
        .collect())
}

fn with_fault(f: &str) -> UpgradeOpts {
    UpgradeOpts {
        fault: Some(f.to_string()),
        ..UpgradeOpts::default()
    }
}

fn with_max_rules(v: u16) -> UpgradeOpts {
    UpgradeOpts {
        overrides: Some(NodeOverrides {
            max_rules_version: Some(v),
            ..NodeOverrides::default()
        }),
        ..UpgradeOpts::default()
    }
}

const UPGRADE_TIMEOUT: Duration = Duration::from_secs(5);

#[tokio::test]
async fn sim_upgrade_hands_over_without_a_restart() -> anyhow::Result<()> {
    let mut net = started(7).await?;
    net.sleep(3_000).await?;
    let client = net
        .irc_connect("hub1", IrcConnectOpts::new("alice"))
        .await?;
    let before = net.state("hub1").await?;
    let links = link_ids(&mut net, "hub1").await?;
    let report = net
        .upgrade("hub1", UpgradeOpts::default(), UPGRADE_TIMEOUT)
        .await?;
    assert_eq!(report.outcome, UpgradeOutcome::Succeeded);
    assert_eq!((report.node.as_str(), report.freeze_ms), ("hub1", None));
    net.sleep(3_000).await?;
    assert_eq!(net.state("hub1").await?.incarnation, before.incarnation);
    assert_eq!(link_ids(&mut net, "hub1").await?, links);
    assert_eq!(net.irc_closed(client).await?, None);
    net.irc_send(client, "PING :x").await?;
    net.sleep(500).await?;
    let lines = net.irc_lines(client).await?;
    assert!(
        lines.iter().any(|l| l.contains("PONG")),
        "served after the upgrade: {lines:?}"
    );
    // Unknown, killed and paused nodes are refused.
    assert!(
        net.upgrade_start("nope", UpgradeOpts::default())
            .await
            .is_err()
    );
    net.pause("hub2").await?;
    assert!(
        net.upgrade_start("hub2", UpgradeOpts::default())
            .await
            .is_err()
    );
    net.kill("hub3").await?;
    assert!(
        net.upgrade_start("hub3", UpgradeOpts::default())
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn sim_upgrade_faults_are_emulated() -> anyhow::Result<()> {
    let mut net = started(8).await?;
    let client = net.irc_connect("leaf2", IrcConnectOpts::new("bob")).await?;
    for f in crate::network::ROLLBACK_FAULTS {
        let r = net.upgrade("hub1", with_fault(f), UPGRADE_TIMEOUT).await?;
        assert!(
            matches!(&r.outcome, UpgradeOutcome::Failed { phase: Some(p), .. } if p == f),
            "{f}: {r:?}"
        );
    }
    let r = net
        .upgrade(
            "hub1",
            with_fault(crate::network::TAKEOVER_FAULT),
            UPGRADE_TIMEOUT,
        )
        .await?;
    assert_eq!(r.outcome, UpgradeOutcome::Succeeded);
    let r = net
        .upgrade(
            "leaf2",
            with_fault(crate::network::CRASH_FAULT),
            UPGRADE_TIMEOUT,
        )
        .await?;
    assert!(matches!(r.outcome, UpgradeOutcome::Gone { .. }), "{r:?}");
    assert!(net.state("leaf2").await.is_err(), "leaf2 is down");
    assert!(
        net.irc_closed(client).await?.is_some(),
        "its client is gone"
    );
    assert!(
        net.upgrade_start("hub1", with_fault("bogus"))
            .await
            .is_err()
    );
    Ok(())
}

#[tokio::test]
async fn sim_upgrade_with_overrides_raises_the_rules() -> anyhow::Result<()> {
    // Every node starts on the released rules (the topology's are the next ones), so raising to the next is the
    // upgrade.
    let released = ircu3_core::rules::SUPPORTED_MAX_RULES;
    let mut net = SimBackend::new(9);
    let topology = unreleased_quick();
    let start: BTreeMap<String, NodeOverrides> = topology
        .members()
        .into_iter()
        .map(|m| {
            (
                m.name,
                NodeOverrides {
                    max_rules_version: Some(released),
                    replay_buffer_max_events: None,
                },
            )
        })
        .collect();
    net.start(&topology, start).await?;
    net.sleep(500).await?;
    net.sleep(5_000).await?;
    assert_eq!(net.state("hub1").await?.rules_version, released);
    for node in net.nodes() {
        let r = net
            .upgrade(&node, with_max_rules(NEXT), UPGRADE_TIMEOUT)
            .await?;
        assert_eq!(r.outcome, UpgradeOutcome::Succeeded, "{node}");
        assert_eq!(net.state(&node).await?.max_rules_version, NEXT);
    }
    all_on_rules(&mut net, NEXT, 10_000).await?;
    // Below the active rules: refused even with the downgrade override; the node runs on as it was.
    let lower = UpgradeOpts {
        allow_rules_downgrade: true,
        ..with_max_rules(released)
    };
    let r = net.upgrade("hub1", lower, UPGRADE_TIMEOUT).await?;
    assert!(matches!(r.outcome, UpgradeOutcome::Failed { .. }), "{r:?}");
    assert_eq!(net.state("hub1").await?.max_rules_version, NEXT);
    // A restart without overrides keeps none of them (as `restart` always replaces them).
    net.restart("hub1", NodeOverrides::default()).await?;
    assert_eq!(net.state("hub1").await?.max_rules_version, NEXT);
    Ok(())
}

/// Every node on rules `v`, within `ms` of simulated time.
async fn all_on_rules(net: &mut SimBackend, v: u16, ms: u64) -> anyhow::Result<()> {
    for _ in 0..ms / 100 {
        let mut all = true;
        for node in net.nodes() {
            all &= net.state(&node).await?.rules_version == v;
        }
        if all {
            return Ok(());
        }
        net.sleep(100).await?;
    }
    bail!("rules v{v} not active everywhere")
}
