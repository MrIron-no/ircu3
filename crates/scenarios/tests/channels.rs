//! Channel scenarios (design), on the simulator and Docker: random channel ops
//! converge, and a channel created on both sides of a fenced split heals as an IRCu burst (a
//! `Merge`): the older TS wins, the newer instance loses its modes, topic and ops, and what each
//! side did during the split (a kick included) stands.
//!
//! The split scenarios use [`split_groups`]: on quick A = {hub1, hub2, leaf1} and
//! B = {hub3, leaf2} as in the design; on full A = {hub1-3, leaf1, leaf4-6, leaf9, leaf10} and
//! B = {hub4, hub5, leaf2, leaf3, leaf7, leaf8}. Side A's events are injected on A's first hub,
//! side B's on B's first hub, so each side's chain is ordered by one node's clock.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{bail, ensure};
use ircu3_core::event::{ChanFlag, ModeChange, Payload};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::rules::DEFAULT_CHANNEL_MODES;
use ircu3_core::state::{Channel, ChannelModes, Membership, State, Topic};
use ircu3_harness::network::InjectOp;
use ircu3_harness::{ConvergedReport, InjectResult};
use ircu3_scenarios::{CONVERGE_TIMEOUT, Ctx, assert_identical_states, scenario, split_groups};

/// The gap between the two sides' creating joins, so the later one is later on any clock.
const SPLIT_GAP_MS: u64 = 1_500;

const OP: Membership = Membership {
    op: true,
    voice: false,
    delayed: false,
};
const PLAIN: Membership = Membership {
    op: false,
    voice: false,
    delayed: false,
};

/// Every node agrees and every node's state keeps the state invariants.
fn assert_converged_with_invariants(report: &ConvergedReport) -> anyhow::Result<()> {
    assert_identical_states(report)?;
    for (name, s) in &report.states {
        let failures = ircu3_sim::state_invariant_failures(&s.state);
        ensure!(failures.is_empty(), "{name}: {failures:?}");
    }
    Ok(())
}

/// Connects `nick` (ident and host derived from it) on `node`; the connect must create an event.
async fn connect(
    ctx: &mut Ctx,
    node: &str,
    session: SessionId,
    nick: &str,
) -> anyhow::Result<InjectResult> {
    inject(
        ctx,
        node,
        InjectOp::Connect {
            session,
            nick: nick.to_string(),
            ident: ident(nick),
            host: host(nick),
        },
    )
    .await
}

fn ident(nick: &str) -> String {
    nick[..1].to_string()
}

fn host(nick: &str) -> String {
    format!("{nick}.example")
}

/// Injects `op` on `node`; fails unless it created an event (confirmed or not).
async fn inject(ctx: &mut Ctx, node: &str, op: InjectOp) -> anyhow::Result<InjectResult> {
    let r = ctx.net.inject(node, op.clone()).await?;
    ensure!(r.id().is_some(), "{op:?} on {node} created no event: {r:?}");
    Ok(r)
}

fn join(session: SessionId, channel: &str) -> InjectOp {
    InjectOp::Join {
        session,
        channel: channel.to_string(),
        key: None,
    }
}

fn mode(session: SessionId, channel: &str, changes: Vec<ModeChange>) -> InjectOp {
    InjectOp::Mode {
        session,
        channel: channel.to_string(),
        changes,
    }
}

fn members(pairs: &[(SessionId, Membership)]) -> BTreeMap<SessionId, Membership> {
    pairs.iter().copied().collect()
}

fn channels_of(state: &State, session: SessionId) -> anyhow::Result<BTreeSet<String>> {
    match state.users.get(&session) {
        Some(u) => Ok(u.channels.clone()),
        None => bail!("user {session} is missing"),
    }
}

const CHANNELS: [&str; 3] = ["#a", "#b", "#C"];

scenario!(
    async fn channel_ops_converge(ctx: &mut Ctx) -> anyhow::Result<()> {
        ctx.start().await?;
        ctx.wait_ready().await?;
        let nodes = ctx.net.nodes();
        // Two users per node, at most eight in all.
        let mut users: Vec<(SessionId, String)> = Vec::new();
        for i in 0..nodes.len().min(4) * 2 {
            let node = nodes[i % nodes.len()].clone();
            let session = ctx.session_id();
            connect(ctx, &node, session, &format!("u{i}")).await?;
            users.push((session, node));
        }
        // Everybody joins a channel first, so the random ops below find members.
        let mut ops: Vec<(String, InjectOp)> = Vec::new();
        for (i, (session, node)) in users.iter().enumerate() {
            ops.push((node.clone(), join(*session, CHANNELS[i % CHANNELS.len()])));
        }
        for _ in 0..60 {
            let pick = |ctx: &mut Ctx, n: usize| (ctx.rng.next_u64() % n as u64) as usize;
            let (session, node) = users[pick(ctx, users.len())].clone();
            let target = users[pick(ctx, users.len())].0;
            let channel = CHANNELS[pick(ctx, CHANNELS.len())].to_string();
            let key = ["k1", "k2"][pick(ctx, 2)].to_string();
            let op = match pick(ctx, 10) {
                0..=2 => InjectOp::Join {
                    session,
                    channel,
                    key: (pick(ctx, 3) == 0).then_some(key),
                },
                3 => InjectOp::Part {
                    session,
                    channel,
                    reason: "bye".into(),
                },
                4 => InjectOp::Kick {
                    session,
                    channel,
                    target,
                    reason: "out".into(),
                },
                5 => mode(session, &channel, vec![ModeChange::Op { target, on: true }]),
                6 => mode(
                    session,
                    &channel,
                    vec![match pick(ctx, 4) {
                        0 => ModeChange::Key(Some(key)),
                        1 => ModeChange::Key(None),
                        2 => ModeChange::Ban {
                            mask: format!("u{}!*@*", pick(ctx, 8)),
                            on: true,
                        },
                        _ => ModeChange::Flag {
                            flag: ChanFlag::InviteOnly,
                            on: pick(ctx, 2) == 0,
                        },
                    }],
                ),
                7 => InjectOp::Topic {
                    session,
                    channel,
                    text: format!("topic {}", pick(ctx, 100)),
                },
                8 => InjectOp::Invite {
                    session,
                    channel,
                    target,
                },
                _ => mode(
                    session,
                    &channel,
                    vec![ModeChange::Op { target, on: false }],
                ),
            };
            ops.push((node, op));
        }
        for (node, op) in ops {
            inject(ctx, &node, op).await?;
        }
        let report = ctx.wait_converged().await?;
        ensure!(
            report.nodes == nodes,
            "not every node converged: {:?}",
            report.nodes
        );
        assert_converged_with_invariants(&report)?;
        let state = &report.states[0].1.state;
        ensure!(
            state.users.len() == users.len(),
            "{} users, expected {}",
            state.users.len(),
            users.len()
        );
        ensure!(!state.channels.is_empty(), "every channel died: {state:?}");
        Ok(())
    }
);

/// The users of a split scenario: alice on side A; bob, friend and victim on side B.
struct Cast {
    a: String,
    b: String,
    alice: SessionId,
    bob: SessionId,
    friend: SessionId,
    victim: SessionId,
}

/// Starts, waits for the default rules version (IRCu split semantics: a split is a `Partition`
/// per side, its heal a `Merge`), connects the cast, waits until every node knows them, then
/// partitions into [`split_groups`] and waits until every node of each side has applied its
/// side's `Partition` ([`wait_fenced`]).
async fn split_setup(ctx: &mut Ctx) -> anyhow::Result<Cast> {
    ctx.start().await?;
    ctx.wait_ready().await?;
    let [side_a, side_b] = split_groups(&ctx.topology);
    let cast = Cast {
        a: side_a[0].clone(),
        b: side_b[0].clone(),
        alice: ctx.session_id(),
        bob: ctx.session_id(),
        friend: ctx.session_id(),
        victim: ctx.session_id(),
    };
    connect(ctx, &cast.a.clone(), cast.alice, "alice").await?;
    for (session, nick) in [
        (cast.bob, "bob"),
        (cast.friend, "friend"),
        (cast.victim, "victim"),
    ] {
        connect(ctx, &cast.b.clone(), session, nick).await?;
    }
    let report = ctx.wait_converged().await?;
    ensure!(
        report.states.iter().all(|(_, s)| s.state.users.len() == 4),
        "the cast did not reach every node"
    );
    ctx.net
        .partition(vec![side_a.clone(), side_b.clone()])
        .await?;
    wait_fenced(ctx, &[side_a, side_b]).await?;
    Ok(cast)
}

/// Waits up to [`CONVERGE_TIMEOUT`] until every node of every side reports `state.side` == the
/// servers of its own side: each side has applied its `Partition`, so events injected from now on
/// lie on that side's branch and the heal is a `Merge` of the side states. Without this wait a
/// side may still be on the common branch when its events are injected (a side leader emits its
/// `Partition` only after `PARTITION_SETTLE_MS`), and the heal outcome would depend on timing.
async fn wait_fenced(ctx: &mut Ctx, sides: &[Vec<String>]) -> anyhow::Result<()> {
    const POLL_MS: u64 = 100;
    let mut ids: Vec<BTreeSet<ServerId>> = Vec::new();
    for side in sides {
        let mut set = BTreeSet::new();
        for node in side {
            set.insert(ctx.net.state(node).await?.server_id);
        }
        ids.push(set);
    }
    let budget = u64::try_from(CONVERGE_TIMEOUT.as_millis()).unwrap_or(u64::MAX);
    let mut waited = 0;
    loop {
        let mut behind = Vec::new();
        for (side, want) in sides.iter().zip(&ids) {
            for node in side {
                let s = ctx.net.state(node).await?;
                if s.state.side.as_ref() != Some(want) {
                    behind.push(format!("{node} side {:?}", s.state.side));
                }
            }
        }
        if behind.is_empty() {
            return Ok(());
        }
        ensure!(
            waited < budget,
            "sides {ids:?} not fenced after {budget} ms: {}",
            behind.join(", ")
        );
        ctx.sleep(POLL_MS).await?;
        waited += POLL_MS;
    }
}

/// Alice joins `#x` on side A and sets +t (new channels have no modes, and B's topic must need an op); returns the
/// join's stamp.
async fn side_a_creates(ctx: &mut Ctx, cast: &Cast) -> anyhow::Result<Stamp> {
    let r = inject(ctx, &cast.a.clone(), join(cast.alice, "#x")).await?;
    let t = ModeChange::Flag {
        flag: ChanFlag::TopicOps,
        on: true,
    };
    inject(ctx, &cast.a.clone(), mode(cast.alice, "#x", vec![t])).await?;
    Ok(ctx.created_event(&r).await?.stamp)
}

/// Side B: bob creates `#x`, friend and victim join, bob ops friend, friend kicks victim, sets
/// +k sekrit and topic "owned". Returns the stamps of bob's join and of the topic.
async fn side_b_takes_over(ctx: &mut Ctx, cast: &Cast) -> anyhow::Result<(Stamp, Stamp)> {
    let b = cast.b.clone();
    let created = inject(ctx, &b, join(cast.bob, "#x")).await?;
    inject(ctx, &b, join(cast.friend, "#x")).await?;
    inject(ctx, &b, join(cast.victim, "#x")).await?;
    let op_friend = ModeChange::Op {
        target: cast.friend,
        on: true,
    };
    inject(ctx, &b, mode(cast.bob, "#x", vec![op_friend])).await?;
    inject(
        ctx,
        &b,
        InjectOp::Kick {
            session: cast.friend,
            channel: "#x".into(),
            target: cast.victim,
            reason: "mine".into(),
        },
    )
    .await?;
    let key = ModeChange::Key(Some("sekrit".into()));
    inject(ctx, &b, mode(cast.friend, "#x", vec![key])).await?;
    let topic = inject(
        ctx,
        &b,
        InjectOp::Topic {
            session: cast.friend,
            channel: "#x".into(),
            text: "owned".into(),
        },
    )
    .await?;
    Ok((
        ctx.created_event(&created).await?.stamp,
        ctx.created_event(&topic).await?.stamp,
    ))
}

/// Heals, waits for every node to converge, checks the invariants and that the heal was a
/// `Merge` of the fenced sides, and returns every node's state by name.
async fn heal_and_converge(ctx: &mut Ctx) -> anyhow::Result<Vec<(String, State)>> {
    ctx.net.heal().await?;
    let report = ctx.wait_converged().await?;
    ensure!(
        report.nodes == ctx.net.nodes(),
        "not every node converged: {:?}",
        report.nodes
    );
    assert_converged_with_invariants(&report)?;
    let audit = ctx.net.audit_all().await?;
    ensure!(
        audit
            .iter()
            .any(|e| matches!(&e.payload, Payload::Merge { sides } if sides.len() >= 2)),
        "the heal was not a Merge of two or more sides"
    );
    Ok(report
        .states
        .iter()
        .map(|(name, s)| (name.clone(), s.state.clone()))
        .collect())
}

/// On every node of `states`: `#x` is the only channel and equals `expected`, and each session
/// of `in_x` is in `#x` only, each of `out` in no channel.
fn ensure_outcome(
    states: &[(String, State)],
    expected: &Channel,
    in_x: &[SessionId],
    out: &[SessionId],
) -> anyhow::Result<()> {
    let only_x = BTreeSet::from(["#x".to_string()]);
    for (node, state) in states {
        ensure!(
            state.channels == BTreeMap::from([("#x".to_string(), expected.clone())]),
            "{node}: channels {:#?}\nexpected #x = {expected:#?}",
            state.channels
        );
        for &s in in_x {
            ensure!(
                channels_of(state, s)? == only_x,
                "{node}: {s} is not (only) in #x"
            );
        }
        for &s in out {
            ensure!(
                channels_of(state, s)?.is_empty(),
                "{node}: {s} is in {:?}",
                channels_of(state, s)?
            );
        }
    }
    Ok(())
}

scenario!(
    async fn split_newer_side_deopped_kick_stands(ctx: &mut Ctx) -> anyhow::Result<()> {
        let cast = split_setup(ctx).await?;
        let a_created = side_a_creates(ctx, &cast).await?;
        ctx.net.sleep(SPLIT_GAP_MS).await?;
        let (b_created, topic_at) = side_b_takes_over(ctx, &cast).await?;
        ensure!(a_created < b_created, "{a_created:?} !< {b_created:?}");
        // While split, each side is fenced (its Partition removed the other side's users) and
        // sees only its own #x: B's takeover holds on B.
        let on_a = ctx.net.state(&cast.a).await?.state;
        ensure!(
            on_a.users.keys().copied().collect::<BTreeSet<_>>() == BTreeSet::from([cast.alice]),
            "side A's users during the split: {:?}",
            on_a.users.keys()
        );
        let a_x = on_a.channels.get("#x");
        ensure!(
            a_x.is_some_and(|c| c.created == a_created
                && c.members == members(&[(cast.alice, OP)])
                && c.modes.topic_ops
                && c.modes.key.is_none()
                && c.topic.is_none()),
            "side A's #x during the split: {a_x:?}"
        );
        let on_b = ctx.net.state(&cast.b).await?.state;
        ensure!(
            on_b.users.keys().copied().collect::<BTreeSet<_>>()
                == BTreeSet::from([cast.bob, cast.friend, cast.victim]),
            "side B's users during the split: {:?}",
            on_b.users.keys()
        );
        let b_x = on_b.channels.get("#x");
        ensure!(
            b_x.is_some_and(|c| c.created == b_created
                && c.members == members(&[(cast.bob, OP), (cast.friend, OP)])
                && c.modes.key.as_deref() == Some("sekrit")
                && c.topic
                    .as_ref()
                    .is_some_and(|t| t.text == "owned" && t.set_at == topic_at)),
            "side B's #x during the split: {b_x:?}"
        );
        let states = heal_and_converge(ctx).await?;

        // The heal is a Merge (IRCu burst): the older TS (A's) wins. B's newer instance loses its
        // modes (+k), its topic and its members' ops; bob and friend stay as plain members (A's
        // #x is neither +i nor +k, so no Net Rider kick). Friend's kick of the victim happened
        // on B's branch while friend was op there, so it stands: the victim is in no channel.
        let expected = Channel {
            name: "#x".into(),
            created: a_created,
            members: members(&[(cast.alice, OP), (cast.bob, PLAIN), (cast.friend, PLAIN)]),
            modes: ChannelModes {
                topic_ops: true,
                ..DEFAULT_CHANNEL_MODES
            },
            topic: None,
            bans: BTreeMap::new(),
            excepts: BTreeMap::new(),
            invites: BTreeSet::new(),
        };
        ensure_outcome(
            &states,
            &expected,
            &[cast.alice, cast.bob, cast.friend],
            &[cast.victim],
        )
    }
);

scenario!(
    async fn split_older_side_keeps_ops(ctx: &mut Ctx) -> anyhow::Result<()> {
        // The mirror: B's chain comes first, A's join 1,500 ms later. B's channel is the older
        // one and its chain stands (the kick of the victim included); A's newer #x loses its +t
        // and alice, whose instance has no key while B's is +k, is kicked as a Net Rider.
        let cast = split_setup(ctx).await?;
        let (b_created, topic_at) = side_b_takes_over(ctx, &cast).await?;
        ctx.net.sleep(SPLIT_GAP_MS).await?;
        let a_joined = side_a_creates(ctx, &cast).await?;
        ensure!(topic_at < a_joined, "{topic_at:?} !< {a_joined:?}");
        let states = heal_and_converge(ctx).await?;

        let expected = Channel {
            name: "#x".into(),
            created: b_created,
            members: members(&[(cast.bob, OP), (cast.friend, OP)]),
            modes: ChannelModes {
                key: Some("sekrit".into()),
                ..DEFAULT_CHANNEL_MODES
            },
            topic: Some(Topic {
                text: "owned".into(),
                set_by: format!("friend!{}@{}", ident("friend"), host("friend")),
                set_at: topic_at,
            }),
            bans: BTreeMap::new(),
            excepts: BTreeMap::new(),
            invites: BTreeSet::new(),
        };
        ensure_outcome(
            &states,
            &expected,
            &[cast.bob, cast.friend],
            &[cast.alice, cast.victim],
        )
    }
);
