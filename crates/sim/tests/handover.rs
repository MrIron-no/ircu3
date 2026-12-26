//! Hot-reload handover in the simulator (`docs/design/hot-reload.md`): a server encoded with the real handover
//! codec, decoded and restored (`World::handover`) at random ticks continues exactly as if nothing happened.
//!
//! Three fully linked hubs run IRCu's input lag (`WorldOptions::input_lag`). Seeded scripts open clients (plain or
//! with a SASL PLAIN exchange whose response needs two `AUTHENTICATE` chunks), send their bytes in random fragments
//! (so lines are often cut), JOIN, chat in bursts (so lines wait in the input-lag queue), change nicks and quit, and
//! flap links. Each seed runs twice with the same script: once plain, once with one to three handovers of random
//! nodes at random steps (from their own random stream, so the script and the world's randomness are untouched).
//!
//! Checked per seed: equal trace hashes (every delivered input), equal lines and close reasons for every client,
//! equal node state hashes, and byte-identical server blobs at the end. Over all seeds, handovers must have caught a
//! partial line, a SASL exchange in progress and lines waiting in the input-lag queue.

use std::collections::BTreeMap;

use base64::Engine as _;
use ircu3_core::ids::ServerId;
use ircu3_irc::handover;
use ircu3_irc::server::ConnId;
use ircu3_sim::{SimNodeSpec, World, WorldOptions, node_specs, seed_range_capped};
use rand::{RngExt, SeedableRng};
use rand_chacha::ChaCha8Rng;

const NODES: [&str; 3] = ["h1", "h2", "h3"];
/// Default seed cap without `SIM_SEEDS` (acceptance: `SIM_SEEDS=1000`).
const HANDOVER_DEFAULT_SEEDS: u64 = 100;
/// ChaCha stream of the client scripts (the world uses 0, workloads 1, faults 2).
const SCRIPT_STREAM: u64 = 4;
/// ChaCha stream choosing the handovers.
const HANDOVER_STREAM: u64 = 5;
/// Virtual time per script step.
const STEP_MS: u64 = 20;
/// Script steps.
const STEPS: u64 = 250;
/// Polled virtual time after the script, links healed.
const SETTLE_MS: u64 = 4_000;
const MAX_CLIENTS: usize = 9;
/// An account whose PLAIN response needs two `AUTHENTICATE` chunks (over 400 base64 bytes).
const LONG_ACCOUNT: &str = "longpw";

fn long_password() -> String {
    "s3cret-".repeat(45)
}

/// One scripted client.
struct Client {
    conn: ConnId,
    node: String,
    nick: String,
    /// Bytes still to send; sent in random fragments.
    outbox: Vec<u8>,
    /// Bytes sent after the last LF: a line the server holds partially.
    tail: usize,
    /// Messages sent.
    said: u64,
}

/// What one run produced.
#[derive(Debug, PartialEq, Eq)]
struct Outcome {
    trace: [u8; 32],
    /// Every line each client received, and why it closed.
    clients: BTreeMap<u64, (Vec<String>, Option<String>)>,
    state_hashes: BTreeMap<String, String>,
    /// The handover codec's encoding of every server at the end.
    servers: BTreeMap<String, Vec<u8>>,
}

/// What the handovers of one run caught.
#[derive(Debug, Default, Clone, Copy)]
struct Caught {
    handovers: u64,
    partial_lines: u64,
    sasl_in_progress: u64,
    lagged: u64,
    /// Lines the clients received (in the run without handovers).
    received: u64,
}

/// `(step, node)` of each handover.
fn plan(seed: u64) -> Vec<(u64, String)> {
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    rng.set_stream(HANDOVER_STREAM);
    let n = rng.random_range(1..=3);
    let mut plan: Vec<(u64, String)> = (0..n)
        .map(|_| {
            let step = rng.random_range(0..STEPS);
            let node = NODES[rng.random_range(0..NODES.len())].to_string();
            (step, node)
        })
        .collect();
    plan.sort();
    plan
}

fn world(seed: u64) -> World {
    world_with(seed, |_| {})
}

/// `world` with `edit` applied to every node's spec.
fn world_with(seed: u64, edit: impl Fn(&mut SimNodeSpec)) -> World {
    let members: Vec<(String, ServerId)> = NODES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let links: Vec<(String, String)> = [("h1", "h2"), ("h1", "h3"), ("h2", "h3")]
        .iter()
        .map(|(a, b)| (a.to_string(), b.to_string()))
        .collect();
    let mut options = WorldOptions {
        input_lag: true,
        ..WorldOptions::default()
    };
    options
        .accounts
        .insert(LONG_ACCOUNT.to_string(), long_password());
    let mut specs = node_specs(&members, &links);
    specs.iter_mut().for_each(edit);
    World::with_options(seed, specs, links, options)
}

fn run(seed: u64, handovers: &[(u64, String)], rules: u16) -> (Outcome, Caught) {
    let mut w = world_with(seed, |s| s.config.max_rules_version = rules);
    let mut rng = ChaCha8Rng::seed_from_u64(seed);
    rng.set_stream(SCRIPT_STREAM);
    let mut clients: Vec<Client> = Vec::new();
    let mut lines: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let mut caught = Caught::default();
    let mut next_nick = 0u64;
    w.run_for_ms(1_000);
    for step in 0..STEPS {
        for (_, node) in handovers.iter().filter(|(s, _)| *s == step) {
            observe(&w, node, &clients, &mut caught);
            w.handover(node).expect("handover");
        }
        script_step(&mut w, &mut rng, &mut clients, &mut next_nick);
        w.run_for_ms(STEP_MS);
        for c in &clients {
            lines
                .entry(c.conn.0)
                .or_default()
                .extend(w.client_take_lines(c.conn));
        }
        clients.retain(|c| w.client_closed(c.conn).is_none());
    }
    w.heal();
    w.run_for_ms(SETTLE_MS);
    let mut outcome = Outcome {
        trace: [0; 32],
        clients: BTreeMap::new(),
        state_hashes: BTreeMap::new(),
        servers: BTreeMap::new(),
    };
    for (conn, mut got) in lines {
        got.extend(w.client_take_lines(ConnId(conn)));
        let closed = w.client_closed(ConnId(conn)).map(str::to_string);
        outcome.clients.insert(conn, (got, closed));
    }
    for name in NODES {
        let snap = w.snapshot(name).expect("alive");
        outcome
            .state_hashes
            .insert(name.to_string(), snap.state_hash);
        let server = w.server(name).expect("alive");
        let blob = handover::encode(server).expect("encode");
        outcome.servers.insert(name.to_string(), blob);
    }
    outcome.trace = w.trace_hash();
    (outcome, caught)
}

/// Counts what the handover of `node` is about to carry.
fn observe(w: &World, node: &str, clients: &[Client], caught: &mut Caught) {
    caught.handovers += 1;
    let Some(server) = w.server(node) else {
        return;
    };
    for c in clients.iter().filter(|c| c.node == node) {
        let Some(conn) = server.client(c.conn) else {
            continue;
        };
        let queued = conn.queued_bytes();
        if c.tail > 0 && queued >= c.tail {
            caught.partial_lines += 1;
        }
        if queued > c.tail {
            caught.lagged += 1;
        }
        if conn.reg.sasl.in_progress() {
            caught.sasl_in_progress += 1;
        }
    }
}

/// One step of every client's script, and maybe a link flap.
fn script_step(
    w: &mut World,
    rng: &mut ChaCha8Rng,
    clients: &mut Vec<Client>,
    next_nick: &mut u64,
) {
    if clients.len() < MAX_CLIENTS && rng.random_bool(0.15) {
        let node = NODES[rng.random_range(0..NODES.len())].to_string();
        *next_nick += 1;
        let nick = format!("u{next_nick}");
        let conn = w.client_open(&node);
        let register = format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\n");
        let outbox = if rng.random_bool(0.5) {
            let raw = format!("\0{LONG_ACCOUNT}\0{}", long_password());
            let payload = base64::engine::general_purpose::STANDARD.encode(raw);
            assert!(payload.len() > 400 && payload.len() < 800);
            format!(
                "CAP LS 302\r\nCAP REQ :sasl\r\nAUTHENTICATE PLAIN\r\nAUTHENTICATE {}\r\nAUTHENTICATE {}\r\n{register}CAP END\r\nJOIN #h\r\n",
                &payload[..400],
                &payload[400..]
            )
        } else {
            format!("{register}JOIN #h\r\n")
        };
        clients.push(Client {
            conn,
            node,
            nick,
            outbox: outbox.into_bytes(),
            tail: 0,
            said: 0,
        });
    }
    for c in clients.iter_mut() {
        if c.outbox.is_empty() && rng.random_bool(0.2) {
            match rng.random_range(0..10) {
                0..=5 => {
                    for _ in 0..rng.random_range(1..=8) {
                        c.said += 1;
                        let text = format!("PRIVMSG #h :{} says {}\r\n", c.nick, c.said);
                        c.outbox.extend_from_slice(text.as_bytes());
                    }
                }
                6 => {
                    *next_nick += 1;
                    c.nick = format!("u{next_nick}");
                    let text = format!("NICK {}\r\n", c.nick);
                    c.outbox.extend_from_slice(text.as_bytes());
                }
                7 => c
                    .outbox
                    .extend_from_slice(b"JOIN #h2\r\nPRIVMSG #h2 :hi\r\n"),
                8 => c.outbox.extend_from_slice(b"PART #h2\r\n"),
                _ => c.outbox.extend_from_slice(b"QUIT :bye\r\n"),
            }
        }
        if !c.outbox.is_empty() && rng.random_bool(0.6) {
            let n = rng.random_range(1..=c.outbox.len());
            let chunk: Vec<u8> = c.outbox.drain(..n).collect();
            c.tail = match chunk.iter().rposition(|&b| b == b'\n') {
                Some(i) => chunk.len() - i - 1,
                None => c.tail + chunk.len(),
            };
            w.client_send(c.conn, &chunk);
        }
    }
    if rng.random_bool(0.01) {
        let a = rng.random_range(0..NODES.len());
        let b = (a + rng.random_range(1..NODES.len())) % NODES.len();
        w.link_down(NODES[a], NODES[b]);
    }
    if rng.random_bool(0.02) {
        w.heal();
    }
}

#[test]
fn handover_at_random_ticks_leaves_every_trace_identical() {
    let mut total = Caught::default();
    for seed in seed_range_capped(HANDOVER_DEFAULT_SEEDS) {
        let caught = traces_identical(seed, ircu3_node::config::DEFAULT_MAX_RULES_VERSION);
        total.handovers += caught.handovers;
        total.partial_lines += caught.partial_lines;
        total.sasl_in_progress += caught.sasl_in_progress;
        total.lagged += caught.lagged;
        total.received += caught.received;
    }
    eprintln!("handover coverage: {total:?}");
    let seeds = seed_range_capped(HANDOVER_DEFAULT_SEEDS);
    if seeds.end - seeds.start >= 20 {
        assert!(
            total.partial_lines > 0,
            "no handover caught a partial line: {total:?}"
        );
        assert!(
            total.sasl_in_progress > 0,
            "no handover caught a SASL exchange: {total:?}"
        );
        assert!(
            total.lagged > 0,
            "no handover caught the input-lag queue: {total:?}"
        );
    }
}

/// Regression (found by a `SIM_SEEDS=10000` sweep, on rules 1): h2 is hot reloaded while nothing changed since its
/// last view flush; at the heal that follows, one node call releases a held `PRIVMSG` of a user on h1 and applies the
/// user's `QUIT` after it. The reloaded server had no in-order view base (it is not handed over), so its first flush
/// showed the net change and the `QUIT` came before the message; without the reload the message comes first, as in
/// IRCu.
#[test]
fn a_reload_with_no_flush_pending_keeps_a_message_before_its_senders_quit() {
    traces_identical(1_798_171_581, ircu3_core::rules::INITIAL_RULES);
}

/// Runs `seed` without and with its handovers, on rules up to `rules`, and checks that every trace, client line,
/// state and server blob is the same; returns what the handovers caught.
fn traces_identical(seed: u64, rules: u16) -> Caught {
    let (want, _) = run(seed, &[], rules);
    let handovers = plan(seed);
    let (got, mut caught) = run(seed, &handovers, rules);
    assert!(
        got.trace == want.trace,
        "seed {seed}: trace differs after handovers {handovers:?}"
    );
    for (conn, w) in &want.clients {
        assert_eq!(
            got.clients.get(conn),
            Some(w),
            "seed {seed}: client {conn} differs after handovers {handovers:?}"
        );
    }
    assert_eq!(got.clients.len(), want.clients.len(), "seed {seed}");
    assert_eq!(got.state_hashes, want.state_hashes, "seed {seed}");
    assert!(
        got.servers == want.servers,
        "seed {seed}: server blobs differ after handovers {handovers:?}"
    );
    caught.received = want
        .clients
        .values()
        .map(|(l, _)| l.len() as u64)
        .sum::<u64>();
    caught
}

/// `World::handover_with` restores on a new node config, as a hot reload that loads a changed `node.toml`: raising
/// `max_rules_version` on every node activates the higher rules, and a config below the active rules is refused with
/// the node running on unchanged.
#[test]
fn handover_with_a_new_config_raises_the_advertised_rules() {
    // Started held at rules 1; raising every node to the build's highest version is the upgrade.
    let (released, next) = (
        ircu3_core::rules::INITIAL_RULES,
        ircu3_core::rules::SUPPORTED_MAX_RULES,
    );
    let mut w = world_with(2, |s| s.config.max_rules_version = released);
    w.run_for_ms(10_000);
    assert_eq!(w.snapshot("h1").expect("h1").rules_version, released);
    let config = |name: &str, max_rules: u16| {
        let members: Vec<(String, ServerId)> = NODES
            .iter()
            .zip(1u32..)
            .map(|(n, i)| (n.to_string(), ServerId(i)))
            .collect();
        let links: Vec<(String, String)> = [("h1", "h2"), ("h1", "h3"), ("h2", "h3")]
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect();
        let mut spec = node_specs(&members, &links)
            .into_iter()
            .find(|s| s.name == name)
            .expect("spec");
        spec.config.max_rules_version = max_rules;
        spec.config.allow_unreleased_rules = max_rules > ircu3_core::rules::SUPPORTED_MAX_RULES;
        spec.config
    };
    for (i, node) in NODES.iter().enumerate() {
        assert!(
            w.handover_with(node, config(node, next), false)
                .expect("handover")
                > 0
        );
        assert_eq!(w.snapshot(node).expect("node").max_rules_version, next);
        w.run_for_ms(3_000);
        if i + 1 < NODES.len() {
            assert_eq!(
                w.snapshot("h1").expect("h1").rules_version,
                released,
                "after {node}"
            );
        }
    }
    w.run_for_ms(10_000);
    for node in NODES {
        assert_eq!(
            w.snapshot(node).expect("node").rules_version,
            next,
            "{node}"
        );
    }
    let below = w.handover_with("h1", config("h1", released), true);
    assert!(below.is_err(), "below the active rules: {below:?}");
    assert_eq!(w.snapshot("h1").expect("h1").max_rules_version, next);
}

#[test]
fn handover_of_a_killed_or_unknown_node_is_refused() {
    let mut w = world(1);
    assert!(w.handover("nope").is_err());
    w.kill("h2");
    assert!(w.handover("h2").is_err());
    assert!(w.handover("h1").expect("alive") > 0);
}
