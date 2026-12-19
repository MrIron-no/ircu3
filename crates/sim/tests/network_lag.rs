//! Network-wide features under link lag, jitter and loss (`World::impair`), over hubs h1-h3 in a triangle and
//! leaves l1 (on h1 and h2) and l2 (on h2 and h3): a G-line's time to effect, concurrent channel mode and ban changes
//! from both ends of the network, a 1000-member channel split and healed, a signed config proposed while a hub lags,
//! a rules activation, and hot upgrades (handovers with a freeze) of a lagging hub and leaf. Everything converges, no
//! lag below the reachability timeout splits anything, and each scenario prints what it measured.

use std::collections::BTreeSet;

use ircu3_core::event::Payload;
use ircu3_core::ids::ServerId;
use ircu3_core::netconfig;
use ircu3_core::rules;
use ircu3_irc::oper::OperBlock;
use ircu3_irc::server::ConnId;
use ircu3_node::config::{NodeConfig, Role};
use ircu3_node::io::{Input, Output, RequestId};
use ircu3_sim::net::{Impairment, ramped_triangle_ms};
use ircu3_sim::{
    BOOT_MS, SimNodeSpec, World, WorldOptions, mesh_failures, network_config, seed_range_capped,
};

const SECRET: [u8; 32] = [7; 32];
const NODES: [&str; 5] = ["h1", "h2", "h3", "l1", "l2"];

fn links() -> Vec<(String, String)> {
    [
        ("h1", "h2"),
        ("h2", "h3"),
        ("h1", "h3"),
        ("h1", "l1"),
        ("h2", "l1"),
        ("h2", "l2"),
        ("h3", "l2"),
    ]
    .iter()
    .map(|(x, y)| (x.to_string(), y.to_string()))
    .collect()
}

fn config(name: &str, max_rules: u16) -> NodeConfig {
    let members: Vec<(String, ServerId)> = NODES
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.to_string(), ServerId(i)))
        .collect();
    let mut network = network_config(&members, &links());
    for m in &mut network.members {
        if m.name.starts_with('l') {
            m.role = Role::Leaf;
        }
    }
    let id = members
        .iter()
        .find(|(n, _)| n == name)
        .map(|(_, id)| *id)
        .expect("a member");
    let mut c = NodeConfig::with_defaults(name, id, network);
    c.admin_key = Some(netconfig::public_key(&SECRET));
    c.max_rules_version = max_rules;
    c.allow_unreleased_rules = max_rules > rules::SUPPORTED_MAX_RULES;
    c
}

/// The topology with signed config 1 applied, opers allowed `GLINE`.
fn world(seed: u64) -> World {
    world_with(seed, |_| {})
}

/// [`world`] with every node's config edited by `edit`.
fn world_with(seed: u64, edit: impl Fn(&mut NodeConfig)) -> World {
    let specs = NODES
        .iter()
        .map(|n| {
            let mut config = config(n, rules::SUPPORTED_MAX_RULES);
            edit(&mut config);
            SimNodeSpec {
                name: n.to_string(),
                config,
            }
        })
        .collect();
    let options = WorldOptions {
        opers: vec![OperBlock {
            name: "admin".into(),
            password_hash: "secret".into(),
            hosts: vec!["*@*".into()],
            class: "oper".into(),
            scope: None,
            cert_sha256: Vec::new(),
        }],
        config_opercmds: true,
        ..WorldOptions::default()
    };
    let mut w = World::with_options(seed, specs, links(), options);
    w.run_for_ms(BOOT_MS + 4_000);
    propose(&mut w, "h1", 1);
    w.run_for_ms(1_000);
    for n in NODES {
        assert!(w.snapshot(n).expect("alive").state.network.is_some());
    }
    w
}

/// Proposes signed config `version` (the topology's) at `origin`; the request.
fn propose(w: &mut World, origin: &str, version: u64) -> RequestId {
    let net = config("h1", rules::SUPPORTED_MAX_RULES)
        .network
        .to_net_config(version, netconfig::public_key(&SECRET));
    let request = RequestId((1 << 40) + version);
    w.input(
        origin,
        Input::ProposeNetworkConfig {
            request,
            signature: net.sign(&SECRET),
            config: net,
            expect_head: None,
        },
    )
    .expect("known node");
    request
}

fn send(w: &mut World, c: ConnId, text: &str) {
    w.client_send(c, format!("{text}\r\n").as_bytes());
}

/// The lines `c` received, answering `PING`s as a live client does.
fn take(w: &mut World, c: ConnId) -> Vec<String> {
    let lines = w.client_take_lines(c);
    for l in &lines {
        if let Some(arg) = l.strip_prefix("PING ") {
            send(w, c, &format!("PONG {arg}"));
        }
    }
    lines
}

/// A registered client `nick` on `node` from `ip` (the world's address when `None`).
fn client(w: &mut World, node: &str, nick: &str, ip: Option<&str>) -> ConnId {
    let c = w.client_open_from(node, ip);
    send(
        w,
        c,
        &format!("NICK {nick}\r\nUSER {nick} 0 * :Real {nick}"),
    );
    w.run_for_ms(300);
    let lines = w.client_take_lines(c);
    assert!(
        lines.iter().any(|l| l.contains(" 001 ")),
        "{nick}: {lines:?}"
    );
    c
}

fn oper(w: &mut World, node: &str, nick: &str) -> ConnId {
    let c = client(w, node, nick, None);
    send(w, c, "OPER admin secret");
    w.run_for_ms(300);
    assert!(w.client_take_lines(c).iter().any(|l| l.contains(" 381 ")));
    c
}

/// Runs up to `max_ms` until every node is alive, ready and holds the same state; the time that took.
fn converge(w: &mut World, max_ms: u64) -> Option<u64> {
    let mut t = 0;
    while t <= max_ms {
        // A long split under heavy loss (held down by flap damping meanwhile) may heal by adopting a snapshot.
        if mesh_failures(w)
            .iter()
            .all(|f| f.contains("adoptions = ") || f.contains("snapshots_loaded = "))
        {
            return Some(t);
        }
        w.run_for_ms(100);
        t += 100;
    }
    None
}

/// `Partition` and `Merge` events created from `since` on.
fn splits_since(w: &World, since: usize) -> usize {
    w.created_events()[since..]
        .iter()
        .filter(|e| matches!(e.payload, Payload::Partition { .. } | Payload::Merge { .. }))
        .count()
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Profile {
    /// Every link 300-800 ms.
    A,
    /// 1.5 s on what l1 sends.
    B,
    /// 1.5 s each way on l1's links.
    B2,
    /// h2's links oscillating 1-3 s.
    C,
    /// Every link 400 ms with 5% loss.
    D,
}

const PROFILES: [Profile; 5] = [Profile::A, Profile::B, Profile::B2, Profile::C, Profile::D];

fn apply(w: &mut World, p: Profile, t_ms: u64) {
    let lag = |base_ms, jitter_ms, loss_pct| Impairment {
        delay_ms: base_ms,
        jitter_ms,
        loss_pct,
        ..Impairment::default()
    };
    match p {
        Profile::A if t_ms == 0 => {
            for (a, b) in links() {
                w.impair_link(&a, &b, lag(300, 500, 0));
            }
        }
        Profile::B if t_ms == 0 => {
            for hub in ["h1", "h2"] {
                w.impair("l1", hub, lag(1_500, 0, 0));
            }
        }
        Profile::B2 if t_ms == 0 => w.impair_node("l1", lag(1_500, 0, 0)),
        Profile::C if t_ms.is_multiple_of(500) => {
            let base_ms = ramped_triangle_ms(t_ms, 1_000, 3_000, 250, 500);
            w.impair_node("h2", lag(base_ms, 0, 0));
        }
        Profile::D if t_ms == 0 => {
            for (a, b) in links() {
                w.impair_link(&a, &b, lag(400, 0, 5));
            }
        }
        _ => {}
    }
}

/// Runs `ms` under `p` in 50 ms steps from `*t`, calling `each` after every step.
fn run(w: &mut World, p: Profile, t: &mut u64, ms: u64, mut each: impl FnMut(&mut World, u64)) {
    let end = *t + ms;
    while *t < end {
        apply(w, p, *t);
        w.run_for_ms(50);
        *t += 50;
        each(w, *t);
    }
}

// ---- G-lines and channel modes ----

/// Under profile `p`: an operator on h1 G-lines a /24 that holds a client on each leaf, while ops on l1 and h3
/// change `#m`'s modes, bans and ops at the same instant from both ends. The G-line reaches every node and removes
/// both clients; every node converges on one channel state; nothing splits.
fn gline_and_modes(seed: u64, p: Profile) -> (u64, u64) {
    let what = format!("gline/modes {p:?} seed {seed}");
    let mut w = world(seed);
    let op = oper(&mut w, "h1", "op");
    let v1 = client(&mut w, "l1", "vone", Some("203.0.113.7"));
    let v2 = client(&mut w, "l2", "vtwo", Some("203.0.113.8"));
    let alice = client(&mut w, "l1", "alice", None);
    let bob = client(&mut w, "h3", "bob", None);
    let carol = client(&mut w, "l2", "carol", None);
    send(&mut w, alice, "JOIN #m");
    w.run_for_ms(500);
    send(&mut w, bob, "JOIN #m");
    send(&mut w, carol, "JOIN #m");
    w.run_for_ms(500);
    send(&mut w, alice, "MODE #m +o bob");
    w.run_for_ms(1_000);
    let since = w.created_events().len();
    let mut t = 0;
    run(&mut w, p, &mut t, 3_000, |_, _| {});
    let start = t;
    send(&mut w, op, "GLINE !+*@203.0.113.0/24 * 3600 :lag test");
    send(&mut w, alice, "MODE #m +mb-o *!*@evil.example bob");
    send(
        &mut w,
        bob,
        "MODE #m -m+b+vk *!*@other.example carol sekrit",
    );
    send(&mut w, alice, "TOPIC #m :from l1");
    send(&mut w, bob, "TOPIC #m :from h3");
    let mut gline_ms = None;
    run(&mut w, p, &mut t, 20_000, |w, t| {
        for c in [op, alice, bob, carol] {
            take(w, c);
        }
        if gline_ms.is_none()
            && w.client_closed(v1).is_some()
            && w.client_closed(v2).is_some()
            && NODES.iter().all(|n| {
                w.snapshot(n)
                    .is_some_and(|s| s.state.glines.contains_key("*@203.0.113.0/24"))
            })
        {
            gline_ms = Some(t - start);
        }
    });
    w.clear_impairments();
    let settled =
        converge(&mut w, 20_000).unwrap_or_else(|| panic!("{what}: {:?}", mesh_failures(&w)));
    let splits = splits_since(&w, since);
    eprintln!(
        "{what}: G-line everywhere after {gline_ms:?} ms, converged {settled} ms after the lag ended, splits {splits}"
    );
    assert!(gline_ms.is_some(), "{what}: the G-line never took effect");
    assert_eq!(splits, 0, "{what}: split under lag");
    let st = w.snapshot("h1").expect("alive").state;
    let m = st.channels.get("#m").expect("#m");
    assert!(m.bans.contains_key("*!*@evil.example") && m.bans.contains_key("*!*@other.example"));
    (gline_ms.unwrap_or(0), settled)
}

#[test]
fn glines_and_channel_modes_converge_under_lag() {
    for seed in seed_range_capped(2) {
        for p in PROFILES {
            gline_and_modes(seed, p);
        }
    }
}

// ---- A 1000-member channel split and healed ----

/// 1000 clients spread over the five nodes, all in `#big`, under profile `p`: the network splits into
/// [h1 l1] | [h2 h3 l2] for 20 s and heals. An observer on each side sees every member of the other side quit with
/// the split and join again at the heal, once each; every node converges.
fn big_channel(seed: u64, p: Profile, n: usize) {
    let what = format!("big channel {p:?} seed {seed}");
    // The partition below checks what clients see of a netsplit and its netjoin: the Netsplit right after the
    // Partition, not after the stage 2 timer.
    let mut w = world_with(seed, |c| c.netsplit_delay_ms = Some(0));
    let mut on = std::collections::BTreeMap::<&str, usize>::new();
    for i in 0..n {
        let node = NODES[i % NODES.len()];
        let c = w.client_open(node);
        send(
            &mut w,
            c,
            &format!("NICK m{i}\r\nUSER m{i} 0 * :m\r\nJOIN #big"),
        );
        *on.entry(node).or_default() += 1;
        if i % 50 == 49 {
            w.run_for_ms(200);
        }
    }
    let o1 = client(&mut w, "h1", "obsa", None);
    let o3 = client(&mut w, "h3", "obsb", None);
    send(&mut w, o1, "JOIN #big");
    send(&mut w, o3, "JOIN #big");
    assert!(
        converge(&mut w, 30_000).is_some(),
        "{what}: never settled before"
    );
    let members = |w: &World| {
        w.snapshot("h2")
            .and_then(|s| s.state.channels.get("#big").map(|c| c.members.len()))
            .unwrap_or(0)
    };
    assert_eq!(members(&w), n + 2, "{what}");
    let (mut a, mut b) = (Vec::new(), Vec::new());
    let mut t = 0;
    run(&mut w, p, &mut t, 3_000, |w, _| {
        a.extend(take(w, o1));
        b.extend(take(w, o3));
    });
    a.clear();
    b.clear();
    w.partition(&[
        vec!["h1".into(), "l1".into()],
        vec!["h2".into(), "h3".into(), "l2".into()],
    ]);
    run(&mut w, p, &mut t, 20_000, |w, _| {
        a.extend(take(w, o1));
        b.extend(take(w, o3));
    });
    w.heal();
    let healed = t;
    let since_heal = w.created_events().len();
    let mut joined_at = None;
    let far_a = on["h2"] + on["h3"] + on["l2"] + 1;
    let far_b = on["h1"] + on["l1"] + 1;
    run(&mut w, p, &mut t, 90_000, |w, t| {
        a.extend(take(w, o1));
        b.extend(take(w, o3));
        let count =
            |lines: &[String], verb: &str| lines.iter().filter(|l| l.contains(verb)).count();
        if joined_at.is_none() && count(&a, " JOIN ") == far_a && count(&b, " JOIN ") == far_b {
            joined_at = Some(t - healed);
        }
    });
    w.clear_impairments();
    let settled =
        converge(&mut w, 30_000).unwrap_or_else(|| panic!("{what}: {:?}", mesh_failures(&w)));
    a.extend(take(&mut w, o1));
    b.extend(take(&mut w, o3));
    let count = |lines: &[String], verb: &str| {
        let who: Vec<&str> = lines
            .iter()
            .filter(|l| l.contains(verb))
            .filter_map(|l| l.strip_prefix(':')?.split('!').next())
            .collect();
        let unique: BTreeSet<&str> = who.iter().copied().collect();
        (who.len(), unique.len())
    };
    let (qa, ja, qb, jb) = (
        count(&a, " QUIT "),
        count(&a, " JOIN "),
        count(&b, " QUIT "),
        count(&b, " JOIN "),
    );
    eprintln!(
        "{what}: obsa saw {qa:?} quits and {ja:?} joins (far side {far_a}), obsb {qb:?} and {jb:?} (far side {far_b}); \
         all joins seen {joined_at:?} ms after the heal, converged {settled} ms after the lag ended, \
         {} partitions and merges after the heal",
        splits_since(&w, since_heal)
    );
    // Every member of the far side quit with the split and joined again at the heal, exactly once. Under loss
    // (D) a retransmission stall longer than the reachability timeout also hides a server of the observer's own
    // side from its view for a moment: its users quit (`<observer's server> <hidden server>`) and join again, with
    // no `Partition` (views follow what a server hears). Each quit is still paired with a join.
    for ((q, j), far) in [((qa, ja), far_a), ((qb, jb), far_b)] {
        assert_eq!(q, j, "{what}");
        if p == Profile::D {
            assert!(q.1 >= far, "{what}");
        } else {
            assert_eq!(q, (far, far), "{what}");
        }
    }
    assert_eq!(members(&w), n + 2, "{what}");
}

#[test]
fn a_large_channel_splits_and_heals_under_lag() {
    for seed in seed_range_capped(2) {
        for p in [Profile::A, Profile::D] {
            big_channel(seed, p, 200);
        }
    }
}

/// The same with 1000 members and the oscillating hub too: about ten minutes in a release build, so run on demand
/// (`cargo test --release -p ircu3-sim --test network_lag -- --ignored`). Measured: the far side's members are all
/// back about 12 s after the heal under A and D, 41 s under C (the heal's round trips cross the oscillating hub).
#[test]
#[ignore = "slow: 1000 members, about ten minutes in a release build"]
fn a_thousand_member_channel_splits_and_heals_under_lag() {
    for seed in seed_range_capped(1) {
        for p in [Profile::A, Profile::C, Profile::D] {
            big_channel(seed, p, 1_000);
        }
    }
}

// ---- Signed configs and rules activation ----

/// Signed config 2 proposed at h1 under profile `p` (C: h2 lags; B2: leaf l1 lags), and while h2 is black-holed for
/// a minute: it applies on every node (h2 once it hears again), with no split under lag.
fn config_under_lag(seed: u64, p: Option<Profile>) {
    let what = format!("config under {p:?} seed {seed}");
    let mut w = world(seed);
    let since = w.created_events().len();
    let mut t = 0;
    match p {
        Some(p) => run(&mut w, p, &mut t, 3_000, |_, _| {}),
        None => {
            for n in ["h1", "h3", "l1", "l2"] {
                w.blackhole("h2", n);
                w.blackhole(n, "h2");
            }
            w.run_for_ms(10_000);
        }
    }
    let r = propose(&mut w, "h1", 2);
    let start = w.now().mono_ns / 1_000_000;
    let mut applied = std::collections::BTreeMap::new();
    for step in 0..1_200 {
        if let Some(p) = p {
            apply(&mut w, p, t);
            t += 50;
        } else if step == 1_200 - 600 {
            for n in ["h1", "h3", "l1", "l2"] {
                w.release_blackhole("h2", n);
                w.release_blackhole(n, "h2");
            }
        }
        w.run_for_ms(50);
        for n in NODES {
            if !applied.contains_key(n)
                && w.snapshot(n)
                    .is_some_and(|s| s.state.network.as_ref().is_some_and(|c| c.version == 2))
            {
                applied.insert(n, w.now().mono_ns / 1_000_000 - start);
            }
        }
    }
    w.clear_impairments();
    assert!(
        w.outputs_for(r)
            .iter()
            .any(|o| matches!(o, Output::Created { .. })),
        "{what}: {:?}",
        w.outputs_for(r)
    );
    let settled =
        converge(&mut w, 30_000).unwrap_or_else(|| panic!("{what}: {:?}", mesh_failures(&w)));
    let splits = splits_since(&w, since);
    eprintln!(
        "{what}: applied after {applied:?} ms, converged {settled} ms later, splits {splits}"
    );
    assert_eq!(applied.len(), NODES.len(), "{what}: {applied:?}");
    if p.is_some() {
        assert_eq!(splits, 0, "{what}: split under lag");
    }
}

#[test]
fn a_signed_config_applies_while_a_hub_lags() {
    for seed in seed_range_capped(2) {
        for p in [
            Some(Profile::C),
            Some(Profile::B2),
            Some(Profile::A),
            Some(Profile::D),
            None,
        ] {
            config_under_lag(seed, p);
        }
    }
}

// ---- Hot upgrades and rules activation ----

/// Under profile `p`, every node in turn is hot upgraded: frozen for 400 ms (half of the largest freeze
/// `upgrade.max_freeze_ms` may be at the default reachability timeout), handed over to a successor that advertises
/// the next rules version, and resumed. A chat between l1 and h3 goes on throughout: every line arrives exactly once,
/// nothing splits, and once every node advertises it the next rules version activates everywhere.
fn upgrades_under_lag(seed: u64, p: Profile) {
    let what = format!("upgrades {p:?} seed {seed}");
    let mut w = world(seed);
    let alice = client(&mut w, "l1", "alice", None);
    let bob = client(&mut w, "h3", "bob", None);
    send(&mut w, alice, "JOIN #u");
    send(&mut w, bob, "JOIN #u");
    w.run_for_ms(1_000);
    take(&mut w, alice);
    take(&mut w, bob);
    let since = w.created_events().len();
    let mut t = 0;
    run(&mut w, p, &mut t, 3_000, |_, _| {});
    let (mut got_a, mut got_b) = (Vec::new(), Vec::new());
    let mut k = 0;
    let next = rules::UNRELEASED_MAX_RULES;
    for node in ["h1", "l1", "h2", "l2", "h3"] {
        w.pause(node);
        run(&mut w, p, &mut t, 400, |_, _| {});
        assert!(
            w.handover_with(node, config(node, next), false)
                .expect("handover")
                > 0,
            "{what}"
        );
        w.hot_reloaded(node, "next", 400).expect("alive");
        w.resume(node);
        run(&mut w, p, &mut t, 4_000, |w, t| {
            if t.is_multiple_of(500) {
                send(w, alice, &format!("PRIVMSG #u :a{k}"));
                send(w, bob, &format!("PRIVMSG #u :b{k}"));
                k += 1;
            }
            got_a.extend(take(w, alice));
            got_b.extend(take(w, bob));
        });
    }
    let mut activated = None;
    run(&mut w, p, &mut t, 20_000, |w, t| {
        got_a.extend(take(w, alice));
        got_b.extend(take(w, bob));
        if activated.is_none()
            && NODES
                .iter()
                .all(|n| w.snapshot(n).is_some_and(|s| s.rules_version == next))
        {
            activated = Some(t);
        }
    });
    w.clear_impairments();
    let settled =
        converge(&mut w, 20_000).unwrap_or_else(|| panic!("{what}: {:?}", mesh_failures(&w)));
    got_a.extend(take(&mut w, alice));
    got_b.extend(take(&mut w, bob));
    let splits = splits_since(&w, since);
    let count = |lines: &[String], prefix: &str| {
        (0..k)
            .map(|i| {
                let needle = format!("PRIVMSG #u :{prefix}{i}");
                lines.iter().filter(|l| l.ends_with(&needle)).count()
            })
            .collect::<Vec<_>>()
    };
    eprintln!(
        "{what}: {k} lines each way, rules {next} active everywhere at {activated:?} ms, converged {settled} ms after the lag, splits {splits}"
    );
    assert_eq!(splits, 0, "{what}: split during the upgrades");
    assert!(
        count(&got_b, "a").iter().all(|c| *c == 1),
        "{what}: bob {:?}",
        count(&got_b, "a")
    );
    assert!(
        count(&got_a, "b").iter().all(|c| *c == 1),
        "{what}: alice {:?}",
        count(&got_a, "b")
    );
    assert!(activated.is_some(), "{what}: rules {next} never activated");
}

#[test]
fn hot_upgrades_under_lag_keep_every_line_and_activate_the_rules() {
    for seed in seed_range_capped(2) {
        for p in [Profile::A, Profile::B, Profile::C, Profile::D] {
            upgrades_under_lag(seed, p);
        }
    }
}
