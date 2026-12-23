//! Restarts and visibility (docs/testing.md, "Restarts and visibility"): servers that die and come back, alone or
//! together, with Hydra sessions on them and splits in between, must end visible on every node (none of them unseen
//! by a reachable server) and register clients. Two leaves sharing an uplink killed together, a server stranded on a
//! branch, messages across a split heal with the Hydra primary on the far
//! side, and random sequences.

use std::collections::BTreeSet;

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig;
use ircu3_irc::server::{ConnId, ServerOutput};
use ircu3_node::config::{NodeConfig, Role};
use ircu3_node::io::{Input, RequestId};
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, network_config, seed_range_capped};

const SECRET: [u8; 32] = [7; 32];
const PROPOSAL: RequestId = RequestId(1 << 40);
const NODES: [(&str, u32); 6] = [
    ("h1", 1),
    ("h2", 2),
    ("h3", 3),
    ("l1", 101),
    ("l2", 102),
    ("l3", 103),
];

/// Hubs fully meshed; l1 on h1 and h2, l2 on h2 and h3, l3 on h1 and h3 (l1 and l3 share h1).
fn links() -> Vec<(String, String)> {
    [
        ("h1", "h2"),
        ("h1", "h3"),
        ("h2", "h3"),
        ("h1", "l1"),
        ("h2", "l1"),
        ("h2", "l2"),
        ("h3", "l2"),
        ("h3", "l3"),
        ("h1", "l3"),
    ]
    .iter()
    .map(|(a, b)| (a.to_string(), b.to_string()))
    .collect()
}

fn config(name: &str) -> NodeConfig {
    let members: Vec<(String, ServerId)> = NODES
        .iter()
        .map(|(n, i)| (n.to_string(), ServerId(*i)))
        .collect();
    let mut network = network_config(&members, &links());
    for m in &mut network.members {
        if m.name.starts_with('l') {
            m.role = Role::Leaf;
        }
    }
    let id = NODES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, i)| ServerId(*i))
        .expect("a member");
    let mut c = NodeConfig::with_defaults(name, id, network);
    c.admin_key = Some(netconfig::public_key(&SECRET));
    // These tests check IRCu's outcome of a split: the Netsplit right after the Partition, not after the stage 2
    // timer (`lag.rs` and `soft_split.rs` cover the timer).
    c.netsplit_delay_ms = Some(0);
    c
}

/// The topology booted with the signed network config applied.
fn world(seed: u64) -> World {
    let specs = NODES
        .iter()
        .map(|(n, _)| SimNodeSpec {
            name: n.to_string(),
            config: config(n),
        })
        .collect();
    let mut w = World::new(seed, specs, links());
    w.run_for_ms(BOOT_MS + 4_000);
    let net = config("h1")
        .network
        .to_net_config(1, netconfig::public_key(&SECRET));
    w.input(
        "h1",
        Input::ProposeNetworkConfig {
            request: PROPOSAL,
            signature: net.sign(&SECRET),
            config: net,
            expect_head: None,
        },
    )
    .expect("h1 exists");
    w.run_for_ms(1_000);
    for (n, _) in NODES {
        assert!(
            w.snapshot(n).expect("alive").state.network.is_some(),
            "seed {seed}: {n}"
        );
    }
    w
}

fn all() -> BTreeSet<ServerId> {
    NODES.iter().map(|(_, i)| ServerId(*i)).collect()
}

/// Runs until every node sees every server visible, at most `max_ms`; the time taken, or `None`.
fn await_all_visible(w: &mut World, max_ms: u64) -> Option<u64> {
    let all = all();
    let mut waited = 0;
    while waited <= max_ms {
        if NODES.iter().all(|(n, _)| {
            w.snapshot(n).is_some_and(|s| {
                s.visible.iter().copied().collect::<BTreeSet<_>>() == all && s.unseen_by.is_empty()
            })
        }) {
            return Some(waited);
        }
        w.run_for_ms(100);
        waited += 100;
    }
    None
}

/// The visibility warnings (`server/visibility.rs`) every node's host got, as `node: text`.
fn visibility_warnings(w: &World) -> Vec<String> {
    NODES
        .iter()
        .flat_map(|(n, _)| {
            w.host_controls(n).iter().filter_map(move |o| match o {
                ServerOutput::Warning { text } if text.contains("visible to the network") => {
                    Some(format!("{n}: {text}"))
                }
                _ => None,
            })
        })
        .collect()
}

fn visibility(w: &World) -> String {
    NODES
        .iter()
        .map(|(n, _)| {
            let s = w.snapshot(n).expect("alive");
            let node = w.node(n).expect("alive");
            format!(
                "{n}: {:?} mism={} reconf={} rebuilds={} withheld={} loaded={} stalled={} ckpt={} adopt={} snapjoin={} \
                 stranded={} visible={:?} reachable={:?} branch={:?} side={:?} state.side={:?} log_len={}\n",
                s.phase,
                s.counters.snapshot_mismatches,
                s.counters.reentry_conflicts,
                s.counters.history_rebuilds,
                s.counters.fences_withheld,
                s.counters.snapshots_loaded,
                s.stalled,
                s.counters.checkpoints_emitted,
                s.counters.adoptions,
                s.counters.snapshot_joins,
                s.counters.stranded_rejoins,
                s.visible,
                s.reachable,
                node.branch(),
                node.branch_side(),
                s.state.side,
                s.log_len,
            )
        })
        .collect()
}

/// Registers `nick` on `node`: true once `001` arrived within 3 s.
fn registers(w: &mut World, node: &str, nick: &str) -> bool {
    let conn: ConnId = w.client_open(node);
    w.client_send(
        conn,
        format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\n").as_bytes(),
    );
    let mut seen = Vec::new();
    for _ in 0..30 {
        w.run_for_ms(100);
        seen.extend(w.client_take_lines(conn));
        if seen.iter().any(|l| l.contains(" 001 ")) {
            return true;
        }
    }
    false
}

/// Kills l1 and l3 together, restarts them after `down_ms` (`l3_first`: l3 boots first, `stagger_ms` apart), then
/// asserts that every node sees every server and both leaves register clients.
fn kill_both_and_restart(seed: u64, down_ms: u64, l3_first: bool, stagger_ms: u64) {
    let what = format!("seed {seed} down {down_ms} ms l3_first {l3_first} stagger {stagger_ms} ms");
    let mut w = world(seed);
    assert!(
        await_all_visible(&mut w, 5_000).is_some(),
        "{what}: boot\n{}",
        visibility(&w)
    );
    w.kill("l1");
    w.kill("l3");
    w.run_for_ms(down_ms);
    let (first, second) = if l3_first { ("l3", "l1") } else { ("l1", "l3") };
    w.restart(first, config(first));
    w.run_for_ms(stagger_ms);
    w.restart(second, config(second));
    assert!(
        await_all_visible(&mut w, 20_000).is_some(),
        "{what}: not every server visible everywhere\n{}",
        visibility(&w)
    );
    assert!(
        registers(&mut w, "l1", "alice"),
        "{what}: l1 registers no client\n{}",
        visibility(&w)
    );
    assert!(
        registers(&mut w, "l3", "carol"),
        "{what}: l3 registers no client\n{}",
        visibility(&w)
    );
    let warned = visibility_warnings(&w);
    assert!(warned.is_empty(), "{what}: {warned:?}");
}

#[test]
fn two_leaves_on_a_shared_hub_restart_together_and_become_visible() {
    for seed in seed_range_capped(20) {
        for down_ms in [200, 1_500, 3_500, 5_000, 12_000, 30_000] {
            kill_both_and_restart(seed, down_ms, seed % 2 == 0, 0);
        }
    }
}

const HYDRA_CAPS: &str = "undernet.org/hydra message-tags echo-message server-time sasl";

/// A connection on `node` that logs in as carol (SASL PLAIN) with the Hydra capability.
fn hydra_conn(w: &mut World, node: &str) -> ConnId {
    use base64::Engine;
    let c = w.client_open_with(node, Some("192.0.2.9"), true);
    let plain = base64::engine::general_purpose::STANDARD.encode("\0carol\0carol-secret");
    w.client_send(
        c,
        format!(
            "CAP LS 302\r\nCAP REQ :{HYDRA_CAPS}\r\nAUTHENTICATE PLAIN\r\nAUTHENTICATE {plain}\r\n"
        )
        .as_bytes(),
    );
    w.run_for_ms(50);
    c
}

/// The parameters after `HYDRA <sub>` of the first such line.
fn hydra_args(lines: &[String], sub: &str) -> Option<Vec<String>> {
    lines.iter().find_map(|l| {
        let (_, rest) = l.split_once(&format!(" HYDRA {sub}"))?;
        Some(rest.split_whitespace().map(str::to_string).collect())
    })
}

/// carol's Hydra session: primary on `primary_on`, acked standbys on `standbys_on`, all in `#hydra-e2e`. Returns the
/// primary's connection and the standbys'.
fn hydra_session(
    w: &mut World,
    seed: u64,
    primary_on: &str,
    standbys_on: &[&str],
) -> (ConnId, Vec<ConnId>) {
    let primary = hydra_conn(w, primary_on);
    w.client_send(
        primary,
        b"NICK carol\r\nUSER carol 0 * :Carol\r\nCAP END\r\n",
    );
    w.run_for_ms(300);
    w.client_send(primary, b"JOIN #hydra-e2e\r\n");
    w.run_for_ms(500);
    // The session started with the registration.
    let lines = w.client_take_lines(primary);
    let session = hydra_args(&lines, "SESSION").unwrap_or_else(|| panic!("seed {seed}: {lines:?}"));
    let token = hydra_args(&lines, "TOKEN").unwrap_or_else(|| panic!("seed {seed}: {lines:?}"));
    let mut standbys = Vec::new();
    for &node in standbys_on {
        let standby = hydra_conn(w, node);
        w.client_send(
            standby,
            format!("HYDRA ATTACH {} {}\r\nCAP END\r\n", session[0], token[1]).as_bytes(),
        );
        w.run_for_ms(1_000);
        let lines = w.client_take_lines(standby);
        assert!(
            hydra_args(&lines, "STANDBY").is_some(),
            "seed {seed}: {node} {lines:?}"
        );
        standbys.push(standby);
    }
    (primary, standbys)
}

/// [`kill_both_and_restart`] with carol's Hydra session (primary on l1, standbys on l3 and h3) up before the kill.
#[test]
fn two_leaves_with_a_hydra_session_restart_together_and_become_visible() {
    for seed in seed_range_capped(20) {
        for down_ms in [1_500, 5_000, 30_000] {
            let what = format!("seed {seed} down {down_ms} ms");
            let mut w = world(seed);
            hydra_session(&mut w, seed, "l1", &["l3", "h3"]);
            w.run_for_ms(3_000);
            w.kill("l1");
            w.kill("l3");
            w.run_for_ms(down_ms);
            w.restart("l1", config("l1"));
            w.restart("l3", config("l3"));
            assert!(
                await_all_visible(&mut w, 20_000).is_some(),
                "{what}: not every server visible everywhere\n{}",
                visibility(&w)
            );
            assert!(
                registers(&mut w, "l1", "alice"),
                "{what}: l1\n{}",
                visibility(&w)
            );
            assert!(
                registers(&mut w, "l3", "dave"),
                "{what}: l3\n{}",
                visibility(&w)
            );
            let warned = visibility_warnings(&w);
            assert!(warned.is_empty(), "{what}: {warned:?}");
        }
    }
}

/// A Hydra user whose primary is on the far side of a split: carol's primary on h3, standbys on h1 and l2, observer
/// obs on h1, both in `#hydra-e2e`. Split [h1 l3] | [h2 h3 l1 l2] for `split_ms`, then heal. Every 2.5 s both send a
/// channel line. Once obs sees carol again (her netjoin) every line either sends must reach the other.
fn far_primary_split_messages(seed: u64, split_ms: u64) {
    let what = format!("seed {seed} split {split_ms} ms");
    let mut w = world(seed);
    let (primary, _standbys) = hydra_session(&mut w, seed, "h3", &["h1", "l2"]);
    let obs = w.client_open("h1");
    w.client_send(obs, b"NICK obs\r\nUSER obs 0 * :obs\r\nJOIN #hydra-e2e\r\n");
    w.run_for_ms(1_000);
    w.client_take_lines(obs);
    w.client_take_lines(primary);
    let mut obs_seen: Vec<String> = Vec::new();
    let mut carol_seen: Vec<String> = Vec::new();
    let mut sent_after_join: Vec<(String, bool)> = Vec::new();
    let mut joined_at: Option<u64> = None;
    let side_a = vec!["h1".to_string(), "l3".to_string()];
    let side_b: Vec<String> = ["h2", "h3", "l1", "l2"]
        .iter()
        .map(|s| s.to_string())
        .collect();
    let mut t = 0u64;
    let mut n = 0;
    let total_ms = 5_000 + split_ms + 40_000;
    while t < total_ms {
        if t == 5_000 {
            w.partition(&[side_a.clone(), side_b.clone()]);
        }
        if t == 5_000 + split_ms {
            w.heal();
        }
        if t.is_multiple_of(2_500) {
            n += 1;
            let (to_obs, to_carol) = (format!("carol {n}"), format!("obs {n}"));
            w.client_send(
                primary,
                format!("PRIVMSG #hydra-e2e :{to_obs}\r\n").as_bytes(),
            );
            w.client_send(
                obs,
                format!("PRIVMSG #hydra-e2e :{to_carol}\r\n").as_bytes(),
            );
            if joined_at.is_some() {
                sent_after_join.push((to_obs, true));
                sent_after_join.push((to_carol, false));
            }
        }
        w.run_for_ms(100);
        t += 100;
        let lines = w.client_take_lines(obs);
        if t > 5_000 + split_ms
            && joined_at.is_none()
            && lines
                .iter()
                .any(|l| l.contains(":carol!") && l.contains(" JOIN "))
        {
            joined_at = Some(t);
        }
        obs_seen.extend(lines);
        carol_seen.extend(w.client_take_lines(primary));
    }
    let joined_at = joined_at
        .unwrap_or_else(|| panic!("{what}: obs never saw carol rejoin\n{}", visibility(&w)));
    let lost: Vec<&String> = sent_after_join
        .iter()
        .filter(|(text, to_obs)| {
            let seen = if *to_obs { &obs_seen } else { &carol_seen };
            !seen
                .iter()
                .any(|l| l.ends_with(&format!(" PRIVMSG #hydra-e2e :{text}")))
        })
        .map(|(text, _)| text)
        .collect();
    assert!(
        lost.is_empty(),
        "{what}: carol rejoined for obs at {joined_at} ms; lost {lost:?}\n{}",
        visibility(&w)
    );
}

#[test]
fn messages_flow_both_ways_after_a_split_with_the_hydra_primary_on_the_far_side() {
    for seed in seed_range_capped(20) {
        for split_ms in [10_000, 40_000] {
            far_primary_split_messages(seed, split_ms);
        }
    }
}

/// One random run: 2-6 rounds, each either one to three servers (any role) killed together, down for 0.2-30 s and
/// restarted together or staggered, or (with `partitions`) a random two-way partition for 1-30 s, with 2-20 s
/// between rounds; with `hydra`, carol's Hydra session (primary on a leaf, standbys on another leaf and a hub) first.
/// Afterwards every server is visible everywhere and every server registers a client.
fn random_run(seed: u64, hydra: bool, partitions: bool) {
    use rand::{RngExt, SeedableRng};
    let mut rng = rand_chacha::ChaCha8Rng::seed_from_u64(seed ^ 0x5eed);
    let mut w = world(seed);
    let mut log = Vec::new();
    if hydra {
        let leaves = ["l1", "l2", "l3"];
        let p = rng.random_range(0..3);
        let s = (p + rng.random_range(1..3)) % 3;
        let hub = ["h1", "h2", "h3"][rng.random_range(0..3)];
        hydra_session(&mut w, seed, leaves[p], &[leaves[s], hub]);
        log.push(format!(
            "hydra primary {} standbys {} {hub}",
            leaves[p], leaves[s]
        ));
    }
    for _ in 0..rng.random_range(2..7) {
        let gap = rng.random_range(2_000..20_000);
        if partitions && rng.random_bool(0.3) {
            let (mut a, mut b): (Vec<String>, Vec<String>) = (Vec::new(), Vec::new());
            for (n, _) in NODES {
                if rng.random_bool(0.5) {
                    a.push(n.to_string());
                } else {
                    b.push(n.to_string());
                }
            }
            let cut = rng.random_range(1_000..30_000);
            log.push(format!("partition {a:?} | {b:?} for {cut} gap {gap}"));
            if !a.is_empty() && !b.is_empty() {
                w.partition(&[a, b]);
                w.run_for_ms(cut);
                w.heal();
            }
            w.run_for_ms(gap);
            continue;
        }
        let n = rng.random_range(1..4);
        let mut victims: Vec<&str> = Vec::new();
        while victims.len() < n {
            let v = NODES[rng.random_range(0..NODES.len())].0;
            if !victims.contains(&v) {
                victims.push(v);
            }
        }
        let down = rng.random_range(200..30_000);
        let stagger = if rng.random_bool(0.5) {
            0
        } else {
            rng.random_range(0..3_000)
        };
        log.push(format!(
            "kill {victims:?} down {down} stagger {stagger} gap {gap}"
        ));
        for v in &victims {
            w.kill(v);
        }
        w.run_for_ms(down);
        for v in &victims {
            w.restart(v, config(v));
            w.run_for_ms(stagger);
        }
        w.run_for_ms(gap);
    }
    assert!(
        // Heal damping holds the heal of a server cut off again and again for up to `ping_freq` per heal.
        await_all_visible(
            &mut w,
            30_000 + 2 * ircu3_node::config::DEFAULT_PING_FREQ_MS
        )
        .is_some(),
        "seed {seed} {log:?}: not every server visible everywhere\n{}",
        visibility(&w)
    );
    for (i, (n, _)) in NODES.iter().enumerate() {
        assert!(
            registers(&mut w, n, &format!("u{i}")),
            "seed {seed} {log:?}: {n} registers no client\n{}",
            visibility(&w)
        );
    }
    // No warning check here: with a server killed every few seconds a restarted server's merge can be put off again
    // and again, past the warning's grace, which is what the warning is for. The directed cases check it.
}

/// A server stranded on a branch: every hub killed and restarted while the leaves ran on alone, so the hubs joined
/// the leaves' branch by snapshot from outside its side, then a partition that cut h3 off with l1 before the leaves'
/// branch took it in. h3 is left on a branch whose side servers all moved on: no one can take it in or offer its
/// branch at the heal, so it stayed reachable but invisible everywhere, answered `433` to every nick (its own
/// registrations were never applied) and held the heal of the rest. It must take another branch's snapshot and be
/// taken in. Asserts that the scenario strands a server in some seeds, so the path stays exercised.
#[test]
fn a_server_stranded_on_a_branch_rejoins_and_becomes_visible() {
    let mut stranded = 0;
    for seed in seed_range_capped(20) {
        let what = format!("seed {seed}");
        let mut w = world(seed);
        hydra_session(&mut w, seed, "l1", &["l3", "h1"]);
        w.kill("h1");
        w.run_for_ms(26_000);
        w.restart("h1", config("h1"));
        w.run_for_ms(16_000);
        for h in ["h3", "h2", "h1"] {
            w.kill(h);
        }
        w.run_for_ms(15_000);
        for h in ["h3", "h2", "h1"] {
            w.restart(h, config(h));
        }
        w.run_for_ms(3_800);
        let a: Vec<String> = ["h1", "h2", "l2", "l3"]
            .iter()
            .map(|s| s.to_string())
            .collect();
        let b: Vec<String> = ["h3", "l1"].iter().map(|s| s.to_string()).collect();
        w.partition(&[a, b]);
        w.run_for_ms(29_000);
        w.heal();
        w.run_for_ms(11_000);
        assert!(
            await_all_visible(&mut w, 30_000).is_some(),
            "{what}: not every server visible everywhere\n{}",
            visibility(&w)
        );
        for (i, (n, _)) in NODES.iter().enumerate() {
            assert!(
                registers(&mut w, n, &format!("u{i}")),
                "{what}: {n}\n{}",
                visibility(&w)
            );
        }
        stranded += NODES
            .iter()
            .map(|(n, _)| w.snapshot(n).expect("alive").counters.stranded_rejoins)
            .sum::<u64>();
    }
    assert!(stranded > 0, "no seed stranded a server");
}

/// A server stranded on a branch whose only peers are outside their own branch's side. h3 partitions itself off
/// alone, l2 (linked to h2 and h3 only) restarts and joins h3's branch by snapshot from outside its side, then h2, h3
/// and l3 die together: h1 and l1 partition to a branch of their own, and h2, l3 and h3 restart and join it by snapshot
/// from outside its side. l2 is stranded (h3's old incarnation is gone), but both its peers are outside their side, and
/// they cannot be taken in while l2's group stands apart (the leader takes no one in while a heal is held), nor can
/// that heal go on (l2 has no side to offer). l2 must take its peers' snapshot anyway: the branch they are on has a
/// server of its side in reach, whose leader takes l2 in. Before, it waited for a peer inside its side, which only an
/// unrelated periodic checkpoint (10 minutes) brought about. The script of seed 650 of the random runs, played on a
/// few world seeds: where l2 ends up stranded depends on the exact frame timing, so at least one of them must strand
/// it, and every one must end with every server visible.
#[test]
fn a_server_stranded_behind_peers_outside_their_side_rejoins() {
    let mut stranded = Vec::new();
    for seed in 650..=653 {
        if stranded_behind_peers_outside_their_side(seed) {
            stranded.push(seed);
        }
    }
    assert!(
        !stranded.is_empty(),
        "l2 was never stranded: the scenario no longer covers the case"
    );
}

/// The script of [`a_server_stranded_behind_peers_outside_their_side_rejoins`] on world seed `seed`: asserts that
/// every server ends visible everywhere and registers a client; returns whether l2 was stranded.
fn stranded_behind_peers_outside_their_side(seed: u64) -> bool {
    let names = |v: &[&str]| v.iter().map(|s| s.to_string()).collect::<Vec<_>>();
    let mut w = world(seed);
    hydra_session(&mut w, seed, "l2", &["l1", "h3"]);
    w.kill("l2");
    w.run_for_ms(6_194);
    w.restart("l2", config("l2"));
    w.run_for_ms(8_361);
    w.partition(&[names(&["h1", "h2", "l3"]), names(&["h3", "l1", "l2"])]);
    w.run_for_ms(2_957);
    w.heal();
    w.run_for_ms(3_666);
    for (victims, down_ms, stagger_ms, gap_ms) in [
        (["l3", "l1", "l2"], 3_389, 2_561, 4_550),
        (["h2", "l3", "h3"], 8_208, 2_816, 10_487),
    ] {
        for v in victims {
            w.kill(v);
        }
        w.run_for_ms(down_ms);
        for v in victims {
            w.restart(v, config(v));
            w.run_for_ms(stagger_ms);
        }
        w.run_for_ms(gap_ms);
    }
    assert!(
        await_all_visible(&mut w, 30_000).is_some(),
        "seed {seed}: not every server visible everywhere\n{}",
        visibility(&w)
    );
    for (i, (n, _)) in NODES.iter().enumerate() {
        assert!(
            registers(&mut w, n, &format!("u{i}")),
            "seed {seed}: {n} registers no client\n{}",
            visibility(&w)
        );
    }
    w.snapshot("l2").expect("alive").counters.stranded_rejoins > 0
}

/// Random restart sequences of any servers end with every server visible everywhere and registering clients.
#[test]
fn random_restart_sequences_end_with_every_server_visible() {
    for seed in seed_range_capped(20) {
        random_run(seed, false, false);
    }
}

/// [`random_restart_sequences_end_with_every_server_visible`] with partitions between the restarts and a Hydra session
/// on the leaves.
#[test]
fn random_restarts_and_partitions_with_a_hydra_session_end_with_every_server_visible() {
    for seed in seed_range_capped(20) {
        random_run(seed, true, true);
    }
}

#[test]
fn two_leaves_on_a_shared_hub_restart_staggered_and_become_visible() {
    for seed in seed_range_capped(20) {
        for (down_ms, stagger_ms) in [(1_000, 300), (5_000, 1_000), (20_000, 2_500)] {
            kill_both_and_restart(seed, down_ms, seed % 2 == 1, stagger_ms);
        }
    }
}
