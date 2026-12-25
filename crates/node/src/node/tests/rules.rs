//! Rules activation and the channel inject ops.

use ircu3_core::event::{ChanFlag, ModeChange, UserModeChange};

use super::*;

/// The rules version the activation tests advertise, under `NodeConfig::allow_unreleased_rules` (needed once it is
/// above the released ones); a node held back advertises `INITIAL_RULES`.
const NEXT: u16 = ircu3_core::rules::UNRELEASED_MAX_RULES;

/// A node that advertises [`NEXT`].
fn unreleased(c: &mut NodeConfig) {
    c.allow_unreleased_rules = true;
    c.max_rules_version = NEXT;
}

// ---- Helpers ----

/// Versions of every `ActivateRules` node `n` created.
fn activations(n: &Node) -> Vec<u16> {
    n.own
        .created
        .iter()
        .filter_map(|e| match e.payload {
            Payload::ActivateRules { version } => Some(version),
            _ => None,
        })
        .collect()
}

fn refusal(out: &[Output]) -> Option<String> {
    match out.first() {
        Some(Output::Refused { reason, .. }) => Some(reason.clone()),
        _ => None,
    }
}

/// Ticks every 500 ms from `from` through `to` (inclusive).
fn tick_range(m: &mut Mesh, from: u64, to: u64) {
    let mut ms = from;
    while ms <= to {
        m.tick_all(ms);
        ms += 500;
    }
}

/// A one-member network, Ready by itself; it activates the build's highest rules version, which it advertises by
/// default.
fn ready_node() -> Node {
    let mut n = node(1, 1);
    tick(&mut n, 2_500);
    assert_eq!(
        activations(&n),
        vec![ircu3_core::rules::SUPPORTED_MAX_RULES]
    );
    assert_eq!(
        n.snapshot().rules_version,
        ircu3_core::rules::SUPPORTED_MAX_RULES
    );
    n
}

fn channel_ops() -> Vec<(InjectOp, Payload)> {
    let (s, x) = (sid(1), sid(2));
    vec![
        (
            InjectOp::Register {
                session: s,
                nick: "alice".into(),
                ident: "a".into(),
                host: "h".into(),
                realname: "Alice".into(),
                account: Some("acct".into()),
                invisible: true,
            },
            Payload::UserRegister {
                session: s,
                nick: "alice".into(),
                ident: "a".into(),
                host: "h".into(),
                realname: "Alice".into(),
                account: Some("acct".into()),
                invisible: true,
            },
        ),
        (
            InjectOp::Join {
                session: s,
                channel: "#c".into(),
                key: Some("k".into()),
            },
            Payload::ChannelJoin {
                session: s,
                channel: "#c".into(),
                key: Some("k".into()),
            },
        ),
        (
            InjectOp::Part {
                session: s,
                channel: "#c".into(),
                reason: "bye".into(),
            },
            Payload::ChannelPart {
                session: s,
                channel: "#c".into(),
                reason: "bye".into(),
            },
        ),
        (
            InjectOp::Kick {
                session: s,
                channel: "#c".into(),
                target: x,
                reason: "out".into(),
            },
            Payload::ChannelKick {
                session: s,
                channel: "#c".into(),
                target: x,
                reason: "out".into(),
            },
        ),
        (
            InjectOp::Mode {
                session: s,
                channel: "#c".into(),
                changes: vec![
                    ModeChange::Flag {
                        flag: ChanFlag::Moderated,
                        on: true,
                    },
                    ModeChange::Op {
                        target: x,
                        on: true,
                    },
                ],
            },
            Payload::ChannelMode {
                session: s,
                channel: "#c".into(),
                changes: vec![
                    ModeChange::Flag {
                        flag: ChanFlag::Moderated,
                        on: true,
                    },
                    ModeChange::Op {
                        target: x,
                        on: true,
                    },
                ],
            },
        ),
        (
            InjectOp::Topic {
                session: s,
                channel: "#c".into(),
                text: "hello".into(),
            },
            Payload::ChannelTopic {
                session: s,
                channel: "#c".into(),
                text: "hello".into(),
            },
        ),
        (
            InjectOp::Invite {
                session: s,
                channel: "#c".into(),
                target: x,
            },
            Payload::ChannelInvite {
                session: s,
                channel: "#c".into(),
                target: x,
            },
        ),
        (
            InjectOp::Away {
                session: s,
                message: Some("gone".into()),
            },
            Payload::UserAway {
                session: s,
                message: Some("gone".into()),
            },
        ),
        (
            InjectOp::UserMode {
                session: s,
                changes: vec![UserModeChange::Invisible { on: true }],
            },
            Payload::UserMode {
                session: s,
                changes: vec![UserModeChange::Invisible { on: true }],
            },
        ),
    ]
}

// ---- Activation ----

#[test]
fn no_activation_while_any_member_lacks_support() {
    // hub3 supports only v1: nothing is ever activated.
    let mut m = Mesh::new_with(3, &[(0, 1), (1, 2), (0, 2)], |c| {
        if c.server_id != ServerId(3) {
            unreleased(c);
        } else {
            c.max_rules_version = ircu3_core::rules::INITIAL_RULES;
        }
    });
    m.run();
    tick_range(&mut m, 500, 5_000);
    for (i, n) in m.nodes.iter().enumerate() {
        assert_eq!(activations(n), Vec::<u16>::new(), "node {i}");
        assert_eq!(n.snapshot().rules_version, 1, "node {i}");
        assert_eq!(n.snapshot().halted, None, "node {i}");
    }
}

#[test]
fn activation_is_one_event_from_the_lowest_member() {
    let mut m = Mesh::new_with(3, &[(0, 1), (1, 2), (0, 2)], unreleased);
    m.run();
    tick_range(&mut m, 500, 3_000);
    assert_eq!(activations(&m.nodes[0]), vec![NEXT]);
    assert_eq!(activations(&m.nodes[1]), Vec::<u16>::new());
    for (i, n) in m.nodes.iter().enumerate() {
        assert_eq!(n.snapshot().rules_version, NEXT, "node {i}");
    }
}

#[test]
fn no_activation_within_settle_window() {
    // Before a full reachability timeout has passed since start, beacons from lower members
    // may not have arrived yet: no node activates.
    let mut m = Mesh::new_with(3, &[(0, 1), (1, 2), (0, 2)], unreleased);
    m.run();
    tick_range(&mut m, 500, 1_500);
    for n in &m.nodes {
        assert_eq!(activations(n), Vec::<u16>::new());
        assert_eq!(n.snapshot().rules_version, 1);
    }
    m.tick_all(2_000);
    assert_eq!(activations(&m.nodes[0]), vec![NEXT]);
}

#[test]
fn lowest_reachable_id_activates() {
    // hub1 is cut off from the start (its Hello still arrived, so its support is known).
    let mut m = Mesh::new_with(3, &[(0, 1), (1, 2), (0, 2)], unreleased);
    m.run();
    m.block(0, 1);
    m.block(0, 2);
    // The links to hub1 stay established (until the Ping timeout); they count as reachable until they fall
    // silent (2 x reachability timeout without a byte).
    m.allow_close = true;
    tick_range(&mut m, 500, 3_500);
    assert_eq!(
        activations(&m.nodes[1]),
        Vec::<u16>::new(),
        "hub1 still linked"
    );
    tick_range(&mut m, 4_000, 5_000);
    // hub2 is the lowest reachable member on its side; hub3 sees hub2 and stays quiet. The
    // isolated hub1 is the lowest on its own side and activates too (a harmless duplicate).
    assert_eq!(activations(&m.nodes[1]), vec![NEXT]);
    assert_eq!(activations(&m.nodes[2]), Vec::<u16>::new());
    assert_eq!(activations(&m.nodes[0]), vec![NEXT]);
    for n in &m.nodes {
        assert_eq!(n.snapshot().rules_version, NEXT);
    }
    // Heal: duplicates are harmless; everyone converges (each side partitioned meanwhile, so the heal is a Merge,
    // which takes its settle time).
    m.blocked.clear();
    m.connect(0, 1);
    m.connect(0, 2);
    tick_range(&mut m, 5_500, 20_000);
    m.assert_converged();
}

#[test]
fn linked_lower_peer_suppresses_activation_before_its_beacon() {
    // hub2 has an established link to hub1 but has not heard its beacons (they are dropped):
    // the link alone shows hub1 is there, so hub2 does not activate.
    let mut m = Mesh::new_with(2, &[(0, 1)], unreleased);
    m.run();
    let n2 = &mut m.nodes[1];
    tick(n2, 2_500);
    assert_eq!(reachable(n2), vec![2], "no beacon from hub1 yet");
    assert_eq!(activations(n2), Vec::<u16>::new());
}

#[test]
fn activation_applies_at_same_position_everywhere() {
    let mut m = Mesh::new_with(3, &[(0, 1), (1, 2), (0, 2)], unreleased);
    m.run();
    tick_range(&mut m, 500, 1_500);
    // hub3 creates an event stamped before the activation, but its frames reach the others
    // only after the activation: they rewind across the activation point.
    m.now_ms = 1_900;
    let late = m.nodes[2].handle(
        t(1_900),
        Input::Inject {
            request: RequestId(1),
            op: connect(3, "carol"),
        },
    );
    m.inject_op(1, 1, InjectOp::Probe { value: 1 }, 1_950);
    m.run();
    m.tick_all(2_000);
    assert_eq!(activations(&m.nodes[0]), vec![NEXT]);
    m.absorb(2, late);
    m.run();
    m.inject_op(1, 2, InjectOp::Probe { value: 2 }, 2_100);
    m.run();
    m.assert_converged();
    let act = m.nodes[0]
        .own
        .created
        .iter()
        .find(|e| matches!(e.payload, Payload::ActivateRules { .. }))
        .expect("activation")
        .clone();
    let order = |n: &Node| -> Vec<(OriginId, u64)> {
        n.log
            .events_after(Stamp::ZERO)
            .iter()
            .map(|e| e.id())
            .collect()
    };
    let first = order(&m.nodes[0]);
    assert!(first.contains(&act.id()));
    for (i, n) in m.nodes.iter().enumerate() {
        assert_eq!(order(n), first, "node {i}: same total order");
        assert!(n.log.is_applied(act.origin, act.seq), "node {i}");
        assert_eq!(n.snapshot().rules_version, NEXT, "node {i}");
    }
    // The late event sorts before the activation, the later probe after it.
    let pos = |id: (OriginId, u64)| first.iter().position(|x| *x == id).expect("held");
    assert!(pos((origin(3), 1)) < pos(act.id()));
    assert!(pos((origin(2), 2)) > pos(act.id()));
}

#[test]
fn activation_waits_until_ready_and_retries_each_tick() {
    // A one-member network whose node is still Joining: no activation, however long.
    let mut cfg = NodeConfig::with_defaults("hub1", ServerId(1), network(1));
    unreleased(&mut cfg);
    let mut n = Node::new(cfg, Incarnation(101), t(0)).0;
    assert_eq!(n.phase, Phase::Joining);
    tick(&mut n, 2_500);
    tick(&mut n, 3_000);
    // `JoinGrace` normally fires at 2 s; here the ticks above ran first.
    assert_eq!(activations(&n), Vec::<u16>::new());
    n.handle(
        t(3_100),
        Input::TimerFired {
            timer: TimerId::JoinGrace,
        },
    );
    assert_eq!(n.phase, Phase::Ready);
    tick(&mut n, 3_500);
    assert_eq!(activations(&n), vec![NEXT]);
    tick(&mut n, 4_000);
    assert_eq!(activations(&n), vec![NEXT], "emitted once");
}

#[test]
fn excluded_node_does_not_activate() {
    let mut n = node_with(1, 1, unreleased);
    // Our own origin excluded (e.g. by a peer while we were away): no internal events.
    let ex = Event {
        origin: origin(2),
        seq: 1,
        stamp: stamp_of(2, T0 + 1, 0),
        session: None,
        payload: Payload::Exclude {
            origin: n.me,
            cutoff_seq: 0,
            votes: 1,
            lowest_hub: ServerId(1),
        },
    };
    // Inserted into the log directly (the excluder is not a member of this one-node network).
    n.log.insert(ex);
    assert!(n.log.state().excluded.contains_key(&n.me));
    tick(&mut n, 2_500);
    assert_eq!(activations(&n), Vec::<u16>::new());
}

// ---- Halt ----

fn activate_event(s: u32, seq: u64, version: u16) -> Event {
    Event {
        origin: origin(s),
        seq,
        stamp: stamp_of(s, T0 + 5, u32::try_from(seq - 1).expect("small")),
        session: None,
        payload: Payload::ActivateRules { version },
    }
}

#[test]
fn halt_on_unsupported_version() {
    let mut n = node_with(1, 3, |c| c.max_rules_version = 2);
    establish(&mut n, 1, 2);
    establish(&mut n, 2, 3);
    assert_eq!(n.snapshot().halted, None);
    let out = n.handle(t(20), bytes(1, &Frame::Event(activate_event(2, 1, 3))));
    let snap = n.snapshot();
    assert_eq!(snap.rules_version, 3);
    assert_eq!(snap.halted.as_deref(), Some("unsupported rules version 3"));
    // Still relays and acks.
    assert_eq!(
        forwarded(&out),
        BTreeMap::from([(LinkId(2), vec![(origin(2), 1)])])
    );
    assert!(
        sent_frames(&out)[&LinkId(1)]
            .iter()
            .any(|f| matches!(f, Frame::Ack(a) if a.origin == origin(2) && a.seq == 1))
    );
}

#[test]
fn halted_node_refuses_injections_and_creates_no_events() {
    let mut n = node_with(1, 3, |c| c.max_rules_version = 2);
    establish(&mut n, 1, 2);
    n.handle(t(20), bytes(1, &Frame::Event(activate_event(2, 1, 3))));
    for op in [
        InjectOp::Probe { value: 1 },
        connect(1, "a"),
        channel_ops()[1].0.clone(),
    ] {
        let out = inject(&mut n, 9, op);
        assert_eq!(out.len(), 1);
        assert_eq!(
            refusal(&out).as_deref(),
            Some("halted: unsupported rules version 3")
        );
    }
    for k in 1..=10 {
        let ms = k * 500;
        // hub2 keeps the link alive.
        n.handle(
            t(ms - 10),
            bytes(
                1,
                &Frame::Digest(Digest::from(beacon_at(2, k, 1, ms - 10, ms - 10))),
            ),
        );
        let out = tick(&mut n, ms);
        assert!(
            !out.iter().any(|o| matches!(o, Output::Created { .. })),
            "tick {k}"
        );
        // Still beacons.
        assert!(!sent_beacons(&out).is_empty(), "tick {k}");
    }
    assert!(n.own.created.is_empty());
    // Still serves replays.
    let out = n.handle(t(5_100), bytes(1, &Frame::ReplayRequest(rr(2, 1, 1))));
    assert_eq!(
        forwarded(&out),
        BTreeMap::from([(LinkId(1), vec![(origin(2), 1)])])
    );
}

#[test]
fn supported_activation_does_not_halt() {
    let mut n = node_with(1, 3, |c| c.max_rules_version = 2);
    establish(&mut n, 1, 2);
    n.handle(t(20), bytes(1, &Frame::Event(activate_event(2, 1, 2))));
    let snap = n.snapshot();
    assert_eq!(snap.rules_version, 2);
    assert_eq!(snap.halted, None);
    assert!(refusal(&inject(&mut n, 1, InjectOp::Probe { value: 1 })).is_none());
}

#[test]
fn halt_survives_serde_roundtrip() {
    let mut n = node_with(1, 3, |c| c.max_rules_version = 2);
    establish(&mut n, 1, 2);
    n.handle(t(20), bytes(1, &Frame::Event(activate_event(2, 1, 3))));
    let bin = ircu3_core::encoding::encode(&n);
    let mut back: Node = ircu3_core::encoding::decode(&bin).expect("decode");
    assert_eq!(
        refusal(&inject(&mut back, 1, InjectOp::Probe { value: 1 })).as_deref(),
        Some("halted: unsupported rules version 3")
    );
}

#[test]
fn hot_reload_supporting_the_active_version_lifts_the_rules_halt() {
    let mut n = node_with(1, 3, |c| c.max_rules_version = 2);
    establish(&mut n, 1, 2);
    n.handle(t(20), bytes(1, &Frame::Event(activate_event(2, 1, 3))));
    // A config that still does not support v3 keeps the halt.
    let mut cfg = n.config().clone();
    n.replace_config(cfg.clone());
    assert_eq!(
        n.snapshot().halted.as_deref(),
        Some("unsupported rules version 3")
    );
    // The upgrade the halt asked for lifts it: injections are taken again.
    cfg.max_rules_version = 3;
    n.replace_config(cfg);
    assert_eq!(n.snapshot().halted, None);
    assert!(refusal(&inject(&mut n, 1, InjectOp::Probe { value: 1 })).is_none());
}

#[test]
fn hot_reload_does_not_lift_other_halts() {
    let mut n = node_with(1, 3, |c| c.max_rules_version = 2);
    n.halted = Some("removed from network".into());
    let mut cfg = n.config().clone();
    cfg.max_rules_version = 6;
    n.replace_config(cfg);
    assert_eq!(n.snapshot().halted.as_deref(), Some("removed from network"));
}

// ---- Channel inject ops ----

#[test]
fn each_channel_inject_produces_its_payload() {
    let mut n = ready_node();
    for (k, (op, payload)) in channel_ops().into_iter().enumerate() {
        let out = n.handle(
            t(3_000 + k as u64),
            Input::Inject {
                request: RequestId(k as u64 + 1),
                op,
            },
        );
        let ev = created_event(&out);
        assert_eq!(ev.payload, payload, "op {k}");
        assert_eq!(ev.session, Some((sid(1), Generation(0))), "op {k}");
    }
}

#[test]
fn channel_ops_apply_and_converge() {
    let mut m = Mesh::new(2, &[(0, 1)]);
    m.run();
    tick_range(&mut m, 500, 2_000);
    let ops = channel_ops();
    m.inject_op(0, 1, ops[0].0.clone(), 2_100);
    m.inject_op(0, 2, ops[1].0.clone(), 2_101);
    m.inject_op(0, 3, ops[5].0.clone(), 2_102);
    m.run();
    m.assert_converged();
    let state = m.nodes[1].snapshot().state;
    let chan = &state.channels["#c"];
    assert!(chan.members[&sid(1)].op, "creator is op");
    assert_eq!(chan.topic.as_ref().map(|t| t.text.as_str()), Some("hello"));
    assert!(state.users[&sid(1)].channels.contains("#c"));
}
