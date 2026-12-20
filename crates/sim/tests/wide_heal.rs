//! A heal of more sides than a node keeps prefetched side states for once their offers end (`PREFETCHED_BLOBS`):
//! twelve hubs split into ten groups (nine hubs alone, three together), each side partitioning, then healed at once. The Merge needs every server to hold every side's state (`Split::all_hold`), so the two servers of
//! the shared side that do not produce its offer must keep all ten of them. When the oldest prefetched one was
//! dropped as the bound filled, they fetched it again and dropped another, round after round, and the network never
//! merged. Runs are deterministic per seed.

use ircu3_core::ids::ServerId;
use ircu3_node::split::PREFETCHED_BLOBS;
use ircu3_sim::{BOOT_MS, World, for_each_seed, node_specs, seed_range_capped};

const HUBS: u32 = 12;
/// Hubs on a side of their own; the rest form one side.
const ALONE: u32 = 9;
/// How long the heal may take.
const HEAL_BUDGET_MS: u64 = 60_000;

fn name(i: u32) -> String {
    format!("hub{i}")
}

fn world(seed: u64) -> World {
    let members: Vec<(String, ServerId)> = (1..=HUBS).map(|i| (name(i), ServerId(i))).collect();
    // The shared side is a triangle; every other hub links to two of its hubs.
    let shared = ALONE + 1..=HUBS;
    let mut links: Vec<(String, String)> = shared
        .clone()
        .flat_map(|a| (a + 1..=HUBS).map(move |b| (name(a), name(b))))
        .collect();
    for i in 1..=ALONE {
        links.extend(shared.clone().take(2).map(|j| (name(i), name(j))));
    }
    let mut w = World::new(seed, node_specs(&members, &links), links);
    w.run_for_ms(BOOT_MS + 5_000);
    w
}

#[test]
fn a_heal_of_more_sides_than_the_prefetch_bound_merges() {
    const { assert!(ALONE as usize + 1 > PREFETCHED_BLOBS) };
    for_each_seed(seed_range_capped(4), |seed| {
        let mut w = world(seed);
        let mut groups: Vec<Vec<String>> = (1..=ALONE).map(|i| vec![name(i)]).collect();
        groups.push((ALONE + 1..=HUBS).map(name).collect());
        w.partition(&groups);
        // Long enough for every side to partition.
        w.run_for_ms(30_000);
        for i in 1..=HUBS {
            let s = w.snapshot(&name(i)).expect("alive");
            let side = s.state.side.as_ref().map_or(0, |s| s.len());
            let want = if i <= ALONE {
                1
            } else {
                (HUBS - ALONE) as usize
            };
            assert_eq!(side, want, "seed {seed}: {} did not partition", name(i));
        }
        w.heal();
        let merged = |w: &World| {
            let hash = w.snapshot("hub1").map(|s| s.state_hash);
            (1..=HUBS).all(|i| {
                w.snapshot(&name(i)).is_some_and(|s| {
                    s.state.side.as_ref().map(|s| s.len()) == Some(HUBS as usize)
                        && Some(&s.state_hash) == hash.as_ref()
                })
            })
        };
        let mut waited = 0;
        while waited < HEAL_BUDGET_MS && !merged(&w) {
            w.run_for_ms(1_000);
            waited += 1_000;
        }
        let hash = w.snapshot("hub1").expect("alive").state_hash;
        for i in 1..=HUBS {
            let s = w.snapshot(&name(i)).expect("alive");
            assert_eq!(
                s.state.side.as_ref().map(|s| s.len()),
                Some(HUBS as usize),
                "seed {seed}: {} not merged back",
                name(i)
            );
            assert_eq!(s.state_hash, hash, "seed {seed}: {} diverged", name(i));
        }
    });
}
