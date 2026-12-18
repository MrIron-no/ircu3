//! Client view reconciliation under splits: virtual clients, no protocol.
//!
//! Every 100 ms of virtual time, for each node and each session registered on it, the test projects the view the
//! client should have (`project(state, visible, me)`), renders `diff(shown, target)` (with hints from the events the
//! node inserted since the last step, and the `MODE #c` / `MODE #c b` / `MODE #c e` replies a real client asks for
//! after each `SelfJoin`) into a `ClientModel`, and checks that the model equals the projection, ignored no line, and
//! that every user hidden by a split was announced with `QUIT :*.net *.split`. The world plays the channel-heavy
//! workload under random partitions and link flaps (no crashes), then heals and keeps checking while it settles.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::rules::casefold_rfc1459;
use ircu3_core::state::State;
use ircu3_irc::client_model::{ClientModel, ComparableView};
use ircu3_irc::diff::{ClientLine, DiffCtx, Hints, Netsplit, Prefix, SPLIT_REASON, diff};
use ircu3_irc::render::{RenderCtx, mode_query_replies, render, to_wire};
use ircu3_irc::view::{ShownView, project};
use ircu3_node::config::NodeConfig;
use ircu3_sim::faults::{self, FaultConfig, FaultPlayer};
use ircu3_sim::workload::{self, WorkloadConfig};
use ircu3_sim::{BOOT_MS, SLOW_SUITE_DEFAULT_SEEDS, World, node_specs, seed_range_capped};

const NAMES: [&str; 4] = ["a", "b", "c", "d"];
/// Virtual time between two view steps.
const STEP_MS: u64 = 100;
/// Workload and fault window.
const DURATION_MS: u64 = 10_000;
/// View steps after the final heal, while the mesh settles.
const SETTLE_MS: u64 = 15_000;

/// One virtual client: what it has been shown and what it learnt from the wire.
struct Client {
    shown: ShownView,
    model: ClientModel,
}

/// Totals over a run, to check the property is exercised.
#[derive(Debug, Default)]
struct Stats {
    steps_with_lines: u64,
    self_joins: u64,
    split_quits: u64,
}

struct Views {
    seed: u64,
    /// Per node name, per local session.
    clients: BTreeMap<String, BTreeMap<SessionId, Client>>,
    stats: Stats,
}

fn run_ns(ms: u64) -> u64 {
    BOOT_MS.saturating_add(ms).saturating_mul(1_000_000)
}

fn topology() -> (Vec<ircu3_sim::SimNodeSpec>, Vec<(String, String)>) {
    let members: Vec<(String, ServerId)> = NAMES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let mut links = Vec::new();
    for (i, a) in NAMES.iter().enumerate() {
        for b in &NAMES[i + 1..] {
            links.push((a.to_string(), b.to_string()));
        }
    }
    (node_specs(&members, &links), links)
}

/// A freshly registered client: its own nick, no channels.
fn fresh(state: &State, me: SessionId) -> Client {
    let u = &state.users[&me];
    let shown = ShownView {
        me,
        users: BTreeMap::from([(
            me,
            ircu3_irc::view::shown_user(u, &ircu3_core::rules::settings(state)),
        )]),
        channels: BTreeMap::new(),
    };
    let model = ClientModel::from(&shown);
    Client { shown, model }
}

impl Views {
    fn fail(&self, at_ms: u64, node: &str, me: SessionId, msg: &str, lines: &[ClientLine]) -> ! {
        let mut text = format!(
            "VIEWS FAILURE seed={} t={at_ms}ms node={node} session={}: {msg}\nlines:\n",
            self.seed, me.0
        );
        for l in lines {
            text.push_str(&format!("  {l:?}\n"));
        }
        panic!("{text}");
    }

    /// One view step on every live node at run time `at_ms`.
    fn step(&mut self, world: &mut World, at_ms: u64) {
        for name in world.node_names() {
            let inserted = world.take_inserted(&name);
            let Some(snap) = world.snapshot(&name) else {
                self.clients.remove(&name);
                continue;
            };
            let now_ms = world.node_time(&name).map_or(0, |t| t.wall_ms);
            let hints = Hints::from_events(&inserted);
            let visible: BTreeSet<ServerId> = snap.visible.iter().copied().collect();
            let state = &snap.state;
            let ctx = DiffCtx {
                state,
                visible: &visible,
                hints: &hints,
                now_ms,
                split: Netsplit::Hidden,
            };
            let mut clients = self.clients.remove(&name).unwrap_or_default();
            // Sessions gone from the state (quit, or lost a collision) disconnect.
            clients.retain(|me, _| state.users.contains_key(me));
            let local: Vec<SessionId> = state
                .users
                .iter()
                .filter(|(_, u)| u.owner.server == snap.server_id)
                .map(|(id, _)| *id)
                .collect();
            for me in local {
                let client = clients.entry(me).or_insert_with(|| fresh(state, me));
                let target = project(state, &visible, me).expect("local session is in state");
                let lines = diff(&client.shown, &target, &ctx);
                if !lines.is_empty() {
                    self.stats.steps_with_lines += 1;
                }
                self.feed(at_ms, &name, client, &target, &lines);
                self.check_split_quits(at_ms, &name, &client.shown, &target, &ctx, &lines);
                if client.model.comparable() != ComparableView::from(&target) {
                    self.fail(
                        at_ms,
                        &name,
                        me,
                        &format!(
                            "model != projection\nmodel:  {:?}\ntarget: {:?}\nshown:  {:?}",
                            client.model.comparable(),
                            ComparableView::from(&target),
                            ComparableView::from(&client.shown)
                        ),
                        &lines,
                    );
                }
                client.shown = target;
            }
            self.clients.insert(name, clients);
        }
    }

    /// Renders `lines` (plus the mode query replies after each `SelfJoin`) into the client's model.
    fn feed(
        &mut self,
        at_ms: u64,
        node: &str,
        client: &mut Client,
        target: &ShownView,
        lines: &[ClientLine],
    ) {
        let me = target.me;
        for line in lines {
            let nick = client.model.nick().to_string();
            let rctx = RenderCtx {
                server_name: node,
                nick: &nick,
                caps: [
                    ircu3_irc::caps::Cap::ServerTime,
                    ircu3_irc::caps::Cap::MultiPrefix,
                ]
                .into_iter()
                .collect(),
                actor_server: node,
                topic_server: node,
            };
            let mut wire_lines = render(line, &rctx);
            if let ClientLine::SelfJoin { channel, .. } = line {
                self.stats.self_joins += 1;
                let Some(chan) = target.channels.get(&casefold_rfc1459(channel)) else {
                    self.fail(
                        at_ms,
                        node,
                        me,
                        "SelfJoin of a channel not in target",
                        lines,
                    );
                };
                // A real client asks `MODE #c`, `MODE #c b`, `MODE #c e` after joining; the nick for the replies is
                // the one after the join (unchanged by it).
                wire_lines.extend(mode_query_replies(chan, &rctx, true));
            }
            let wire = to_wire(&wire_lines);
            if !wire.dropped.is_empty() {
                self.fail(
                    at_ms,
                    node,
                    me,
                    &format!("render dropped {:?} for {line:?}", wire.dropped),
                    lines,
                );
            }
            let bad = client.model.feed(&wire.bytes);
            if bad != 0 || client.model.ignored() != 0 {
                self.fail(
                    at_ms,
                    node,
                    me,
                    &format!(
                        "model could not apply {line:?}: {bad} unparsable, {} ignored",
                        client.model.ignored()
                    ),
                    lines,
                );
            }
        }
    }

    /// Every user hidden by a split (gone from the view, still in state on a server not visible) that the client
    /// still shares a channel with, and that no hint removed, got `QUIT :*.net *.split` under its shown nick.
    fn check_split_quits(
        &mut self,
        at_ms: u64,
        node: &str,
        shown: &ShownView,
        target: &ShownView,
        ctx: &DiffCtx,
        lines: &[ClientLine],
    ) {
        for (id, user) in &shown.users {
            if *id == shown.me || target.users.contains_key(id) {
                continue;
            }
            let hidden = ctx
                .state
                .users
                .get(id)
                .is_some_and(|u| !ctx.visible.contains(&u.owner.server));
            if !hidden || ctx.hints.quits.contains_key(id) {
                continue;
            }
            let shares_unhinted = shown.channels.iter().any(|(key, chan)| {
                target.channels.contains_key(key)
                    && chan.members.contains_key(id)
                    && !ctx.hints.parts.contains_key(&(key.clone(), *id))
                    && !ctx.hints.kicks.contains_key(&(key.clone(), *id))
            });
            if !shares_unhinted {
                continue;
            }
            let quit = lines.iter().any(|l| {
                matches!(l, ClientLine::Quit { who: Prefix::User { nick, .. }, reason, .. }
                    if nick == &user.nick && reason == SPLIT_REASON)
            });
            if !quit {
                self.fail(
                    at_ms,
                    node,
                    shown.me,
                    &format!(
                        "{} ({}) hidden by a split without a split QUIT",
                        user.nick, id.0
                    ),
                    lines,
                );
            }
            self.stats.split_quits += 1;
        }
    }
}

/// One seed: the channel-heavy workload and partitions/flaps, a view step every 100 ms, then the final heal and more
/// steps while the mesh settles.
fn run_views(seed: u64) -> Stats {
    let (nodes, links) = topology();
    let names: Vec<String> = NAMES.iter().map(|n| n.to_string()).collect();
    let configs: BTreeMap<String, NodeConfig> = nodes
        .iter()
        .map(|n| (n.name.clone(), n.config.clone()))
        .collect();
    let fault_config = FaultConfig {
        count: 10,
        crashes: false,
        clock_jumps: false,
        ..FaultConfig::default()
    };
    let schedule = faults::generate(seed, &names, &links, DURATION_MS, &fault_config);
    let ops = workload::generate(
        seed,
        &names,
        DURATION_MS,
        &WorkloadConfig::channel_heavy(300),
    );
    let mut world = World::new(seed, nodes, links);
    let mut player = FaultPlayer::new(&schedule);
    let mut ops = ops.into_iter().peekable();
    let mut views = Views {
        seed,
        clients: BTreeMap::new(),
        stats: Stats::default(),
    };
    let mut tick = 0;
    while tick < DURATION_MS {
        tick += STEP_MS;
        // Faults and ops due before this step, faults first on equal times.
        loop {
            let next_fault = player.next_at_ms().filter(|&at| at < tick.min(DURATION_MS));
            let next_op = ops.peek().map(|o| o.at_ms).filter(|&at| at < tick);
            match (next_fault, next_op) {
                (Some(f), o) if o.is_none_or(|o| f <= o) => {
                    world.run_until(run_ns(f));
                    player.play_next(&mut world, &configs);
                }
                (_, Some(_)) => {
                    let op = ops.next().expect("peeked");
                    world.run_until(run_ns(op.at_ms));
                    world
                        .inject(&op.node, op.op)
                        .unwrap_or_else(|e| panic!("workload: {e}"));
                }
                (_, None) => break,
            }
        }
        world.run_until(run_ns(tick));
        views.step(&mut world, tick);
    }
    player.finish(&mut world, &configs);
    while tick < DURATION_MS + SETTLE_MS {
        tick += STEP_MS;
        world.run_until(run_ns(tick));
        views.step(&mut world, tick);
    }
    views.stats
}

#[test]
fn client_views_follow_projection_under_splits() {
    let seeds = seed_range_capped(SLOW_SUITE_DEFAULT_SEEDS);
    let mut total = Stats::default();
    for seed in seeds.clone() {
        let s = run_views(seed);
        total.steps_with_lines += s.steps_with_lines;
        total.self_joins += s.self_joins;
        total.split_quits += s.split_quits;
    }
    if seeds.count() >= 20 {
        assert!(
            total.steps_with_lines > 0 && total.self_joins > 0 && total.split_quits > 0,
            "property not exercised: {total:?}"
        );
    }
}

/// Seeds that once renamed the client onto a nick another still-shown user held (own nick change before other users'
/// renames), leaving later lines ambiguous.
#[test]
fn views_regression_seeds() {
    for seed in [126, 476, 848, 1342, 1829] {
        run_views(seed);
    }
}
