//! Beacon digests in the simulator (split-semantics.md Addendum B): the idle per-link overhead of the
//! liveness traffic grows linearly with the number of servers (it used to be quadratic: every origin's beacon,
//! with a full view map, flooded over every link), idle nodes back off to 2 s beacons and stay reachable, and one
//! node's mesh section describes every server.

use ircu3_core::ids::ServerId;
use ircu3_node::config::{NodeConfig, Role};
use ircu3_sim::{BOOT_MS, SimNodeSpec, World, network_config};

/// Hubs h1-h3 fully meshed and `leaves` leaves, leaf `i` linked to two hubs.
fn world(seed: u64, leaves: usize) -> World {
    let mut names: Vec<String> = (1..=3).map(|i| format!("h{i}")).collect();
    names.extend((1..=leaves).map(|i| format!("l{i}")));
    let members: Vec<(String, ServerId)> = names
        .iter()
        .zip(1u32..)
        .map(|(n, i)| (n.clone(), ServerId(i)))
        .collect();
    let mut links: Vec<(String, String)> = vec![
        ("h1".into(), "h2".into()),
        ("h1".into(), "h3".into()),
        ("h2".into(), "h3".into()),
    ];
    for i in 0..leaves {
        let leaf = format!("l{}", i + 1);
        links.push((format!("h{}", i % 3 + 1), leaf.clone()));
        links.push((format!("h{}", (i + 1) % 3 + 1), leaf));
    }
    let mut network = network_config(&members, &links);
    for m in &mut network.members {
        if m.name.starts_with('l') {
            m.role = Role::Leaf;
        }
    }
    let specs = members
        .iter()
        .map(|(name, id)| SimNodeSpec {
            name: name.clone(),
            config: NodeConfig::with_defaults(name, *id, network.clone()),
        })
        .collect();
    World::new(seed, specs, links)
}

/// Bytes `name` sent per link per beacon interval over `window_ms` of an idle network.
fn idle_bytes_per_link_interval(w: &mut World, name: &str, window_ms: u64) -> u64 {
    let before = w.snapshot(name).expect("alive").counters.bytes_sent;
    w.run_for_ms(window_ms);
    let s = w.snapshot(name).expect("alive");
    let links = s.links.iter().filter(|l| l.established).count() as u64;
    let me = s
        .mesh
        .iter()
        .find(|m| m.server == s.server_id)
        .expect("self");
    let interval = me.interval_ms.expect("own interval");
    (s.counters.bytes_sent - before) / links / (window_ms / interval)
}

#[test]
fn idle_overhead_per_link_and_interval_is_linear_in_the_servers() {
    let mut per_server = Vec::new();
    for leaves in [4, 12, 36] {
        let n = 3 + leaves as u64;
        let mut w = world(7, leaves);
        // Boot, rules activation, then quiet into the idle back-off (after 30 s).
        w.run_for_ms(BOOT_MS + 40_000);
        for name in w.node_names() {
            let s = w.snapshot(&name).expect("alive");
            assert_eq!(s.reachable.len() as u64, n, "{name}");
            let me = s
                .mesh
                .iter()
                .find(|m| m.server == s.server_id)
                .expect("self");
            assert_eq!(me.interval_ms, Some(2_000), "{name} backed off");
        }
        for name in ["h1", "l1"] {
            let b = idle_bytes_per_link_interval(&mut w, name, 20_000);
            // An idle entry is under 100 bytes, the hubs' echo maps add a few bytes per server each.
            assert!(
                b <= 120 * n,
                "{name} with {n} servers: {b} bytes per link per interval"
            );
            per_server.push((name, n, b as f64 / n as f64));
        }
        // Still reachable everywhere after the window (stretched timeouts).
        for name in w.node_names() {
            assert_eq!(
                w.snapshot(&name).expect("alive").reachable.len() as u64,
                n,
                "{name}"
            );
        }
    }
    // Linear: the bytes per server per link and interval stay about the same from 7 to 39 servers (quadratic
    // traffic would grow them more than fivefold).
    for name in ["h1", "l1"] {
        let rates: Vec<f64> = per_server
            .iter()
            .filter(|(n, _, _)| *n == name)
            .map(|(_, _, r)| *r)
            .collect();
        let (lo, hi) = rates
            .iter()
            .fold((f64::MAX, 0f64), |(lo, hi), r| (lo.min(*r), hi.max(*r)));
        assert!(hi <= 2.0 * lo, "{name}: bytes per server {per_server:?}");
    }
}

#[test]
fn one_node_hears_the_links_and_states_of_every_server() {
    let mut w = world(3, 6);
    w.run_for_ms(BOOT_MS + 5_000);
    let h1 = w.snapshot("h1").expect("alive");
    assert_eq!(h1.mesh.len(), 9);
    for name in w.node_names() {
        let own = w.snapshot(&name).expect("alive");
        let me = own
            .mesh
            .iter()
            .find(|m| m.server == own.server_id)
            .expect("self");
        let seen = h1
            .mesh
            .iter()
            .find(|m| m.server == own.server_id)
            .expect("heard");
        assert!(seen.reachable, "{name}");
        assert_eq!(seen.links, me.links, "{name}: links");
        assert_eq!(
            seen.state.map(|d| d.hash),
            me.state.map(|d| d.hash),
            "{name}: digest"
        );
        assert_eq!(seen.name.as_deref(), Some(name.as_str()));
    }
    // A leaf goes down: h1 keeps its last links and reports it unreachable within the stretched timeout.
    w.kill("l3");
    w.run_for_ms(10_000);
    let h1 = w.snapshot("h1").expect("alive");
    let l3 = h1
        .mesh
        .iter()
        .find(|m| m.name.as_deref() == Some("l3"))
        .expect("l3");
    assert!(!l3.reachable);
    assert_eq!(l3.links.as_ref().map(Vec::len), Some(2));
}
