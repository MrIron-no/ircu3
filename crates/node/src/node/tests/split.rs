//! Splits on the node (split-semantics.md §4 Node): Partition emission by the side leader,
//! the heal (offers, Merge, blob transfer), branch-scoped delivery and watermark, frontier caps.

use ircu3_core::event::SideRef;
use ircu3_core::merge::SideState;

use crate::frame::{DigestEntry, SnapshotChunk, SnapshotRequest};

use super::*;

/// Every pair of `0..n`.
fn full_edges(n: usize) -> Vec<(usize, usize)> {
    let mut edges = Vec::new();
    for a in 0..n {
        for b in a + 1..n {
            edges.push((a, b));
        }
    }
    edges
}

/// `n` fully meshed nodes (config edited by `edit`), ticked past the settle window.
fn mesh_with(n: u32, edit: impl Fn(&mut NodeConfig)) -> Mesh {
    let mut m = Mesh::new_with(n, &full_edges(n as usize), edit);
    m.run();
    let mut ms = 500;
    while ms <= 2_500 {
        m.tick_all(ms);
        ms += 500;
    }
    m
}

/// `n` fully meshed nodes whose side leaders end a soft split right after the `Partition` (`netsplit_delay_ms`
/// 0): these tests check the IRCu outcome of a split, not the stage 2 timer.
fn full_mesh(n: u32) -> Mesh {
    mesh_with(n, |c| c.netsplit_delay_ms = Some(0))
}

/// Ticks every node every 500 ms after `m.now_ms` for `ms`, checking the frontier caps on every node each time.
fn run_ticks(m: &mut Mesh, ms: u64) {
    let end = m.now_ms + ms;
    let mut at = m.now_ms + 500;
    while at <= end {
        m.tick_all(at);
        for (i, n) in m.nodes.iter().enumerate() {
            check_caps(i, n);
        }
        at += 500;
    }
}

/// The beacon frontier never passes a standing offer's cap or a blob-stalled Merge's.
fn check_caps(i: usize, n: &Node) {
    let Some(f) = n.buffer.last_frontier else {
        return;
    };
    if let Some(cap) = n.split.cap() {
        assert!(
            f <= cap,
            "node {i}: frontier {f:?} above its offer cap {cap:?}"
        );
    }
    if let Some(stall) = n.log.blob_stall() {
        assert!(
            f <= stall.cap,
            "node {i}: frontier {f:?} above the blob stall cap {:?}",
            stall.cap
        );
    }
}

fn cut_between(m: &mut Mesh, a: &[usize], b: &[usize]) {
    for &x in a {
        for &y in b {
            m.disconnect(x, y);
        }
    }
}

fn join_between(m: &mut Mesh, a: &[usize], b: &[usize]) {
    for &x in a {
        for &y in b {
            m.connect(x, y);
        }
    }
    m.run();
}

fn created<'a>(n: &'a Node, f: impl Fn(&Payload) -> bool + 'a) -> Vec<&'a Event> {
    n.own.created.iter().filter(|e| f(&e.payload)).collect()
}

fn partitions(n: &Node) -> Vec<&Event> {
    created(n, |p| matches!(p, Payload::Partition { .. }))
}

fn merges(n: &Node) -> Vec<&Event> {
    created(n, |p| matches!(p, Payload::Merge { .. }))
}

fn servers(v: &[u32]) -> BTreeSet<ServerId> {
    v.iter().map(|&s| ServerId(s)).collect()
}

fn users(n: &Node) -> BTreeSet<String> {
    n.state().users.values().map(|u| u.nick.clone()).collect()
}

fn names(v: &[&str]) -> BTreeSet<String> {
    v.iter().map(|s| s.to_string()).collect()
}

/// hub1, hub2 | hub3, hub4 after both sides partitioned, with a user per node and one more on each side after the
/// split.
fn split_2_2() -> Mesh {
    let mut m = full_mesh(4);
    let at = m.now_ms;
    for (i, nick) in ["u1", "u2", "u3", "u4"].iter().enumerate() {
        m.inject_op(i, 1, connect(i as u8 + 1, nick), at);
    }
    m.run();
    cut_between(&mut m, &[0, 1], &[2, 3]);
    m.inject_op(0, 2, connect(11, "a1"), at);
    m.inject_op(3, 2, connect(14, "b4"), at);
    m.run();
    run_ticks(&mut m, 6_000);
    m
}

#[test]
fn side_leaders_partition_once_with_a_full_cut() {
    let mut m = split_2_2();
    // One Partition per side, by its lowest server; the others emit none.
    let p1 = partitions(&m.nodes[0]);
    let p3 = partitions(&m.nodes[2]);
    assert_eq!(p1.len(), 1);
    assert_eq!(p3.len(), 1);
    assert!(partitions(&m.nodes[1]).is_empty() && partitions(&m.nodes[3]).is_empty());
    let Payload::Partition { side, cut } = &p1[0].payload else {
        unreachable!()
    };
    assert_eq!(side, &servers(&[1, 2]));
    // The cut names every origin the emitter held, the far ones included.
    for s in 1..=4 {
        assert!(cut.contains_key(&origin(s)), "cut lacks hub{s}: {cut:?}");
    }
    // Each side lost the other's users (IRCu `*.net *.split`) and kept its own.
    assert_eq!(users(&m.nodes[0]), names(&["u1", "u2", "a1"]));
    assert_eq!(users(&m.nodes[3]), names(&["u3", "u4", "b4"]));
    for i in [0, 1] {
        assert_eq!(m.nodes[i].branch(), Some(p1[0].id()), "node {i}");
        assert_eq!(m.nodes[i].branch_side(), Some(&servers(&[1, 2])));
        assert_eq!(m.nodes[i].visible(), &servers(&[1, 2]));
    }
    for i in [2, 3] {
        assert_eq!(m.nodes[i].branch(), Some(p3[0].id()), "node {i}");
    }
    // Idempotent: more time adds no Partition.
    run_ticks(&mut m, 5_000);
    assert_eq!(partitions(&m.nodes[0]).len(), 1);
    assert_eq!(partitions(&m.nodes[2]).len(), 1);
}

#[test]
fn a_split_shorter_than_the_settle_time_partitions_nothing() {
    let mut m = full_mesh(3);
    cut_between(&mut m, &[0, 1], &[2]);
    // Unreachable after 2 s, so 1.5 s of settle time pass before the heal.
    run_ticks(&mut m, 3_500);
    join_between(&mut m, &[0, 1], &[2]);
    run_ticks(&mut m, 6_000);
    for n in &m.nodes {
        assert!(partitions(n).is_empty());
        assert_eq!(n.branch(), None);
    }
    m.assert_converged();
}

#[test]
fn heal_merges_both_sides_and_converges() {
    let mut m = split_2_2();
    let received_before = m.received.clone();
    let p_cut = |i: usize| match &partitions(&m.nodes[i])[0].payload {
        Payload::Partition { cut, .. } => cut.clone(),
        _ => unreachable!(),
    };
    let (cut_a, cut_b) = (p_cut(0), p_cut(2));
    // What each side created during the split (live traffic after the heal floods across as usual).
    let (split_a, split_b) = (
        m.nodes[0].log.held_seq_vector(),
        m.nodes[2].log.held_seq_vector(),
    );
    join_between(&mut m, &[0, 1], &[2, 3]);
    // Post-heal traffic on both sides, before the Merge.
    let at = m.now_ms;
    m.inject_op(1, 3, connect(12, "a2"), at);
    m.inject_op(2, 3, connect(13, "b3"), at);
    m.run();
    run_ticks(&mut m, 8_000);
    // hub1 (lowest of all) merged once, over one side state per branch.
    let ms = merges(&m.nodes[0]);
    assert_eq!(ms.len(), 1);
    assert!((1..4).all(|i| merges(&m.nodes[i]).is_empty()));
    let Payload::Merge { sides } = &ms[0].payload else {
        unreachable!()
    };
    let mut refs: Vec<&SideRef> = sides.iter().collect();
    refs.sort_by_key(|r| r.side.first().copied());
    assert_eq!(refs[0].side, servers(&[1, 2]));
    assert_eq!(refs[1].side, servers(&[3, 4]));
    for (i, n) in m.nodes.iter().enumerate() {
        let snap = n.snapshot();
        assert_eq!(snap.counters.merges_applied, 1, "node {i}");
        assert_eq!(n.branch(), Some(ms[0].id()), "node {i}");
        assert_eq!(n.branch_side(), Some(&servers(&[1, 2, 3, 4])), "node {i}");
        assert_eq!(n.visible(), &servers(&[1, 2, 3, 4]), "node {i}");
        assert!(n.log.blob_stall().is_none(), "node {i}");
        assert!(n.split.own_offer().is_none(), "node {i}: offer ended");
        assert!(!n.settling(), "node {i}");
    }
    m.assert_converged();
    assert_eq!(
        users(&m.nodes[0]),
        names(&["u1", "u2", "u3", "u4", "a1", "b4", "a2", "b3"])
    );
    // The side states travelled: every node not producing one fetched it.
    let fetched: u64 = m
        .nodes
        .iter()
        .map(|n| n.snapshot().counters.blobs_fetched)
        .sum();
    assert!(fetched >= 2, "fetched {fetched}");
    // No cross-branch replay: nobody received the other side's split-era events (above its Partition cut and
    // within the Merge's cut).
    let since = m.received_since(&received_before);
    for (i, got) in since.iter().enumerate() {
        let (far, cut, during) = if i < 2 {
            (refs[1], &cut_a, &split_b)
        } else {
            (refs[0], &cut_b, &split_a)
        };
        for (o, seq) in got.keys() {
            if far.side.contains(&o.server) {
                let lo = cut.get(o).copied().unwrap_or(0);
                let hi = far
                    .cut
                    .get(o)
                    .copied()
                    .unwrap_or(0)
                    .min(during.get(o).copied().unwrap_or(0));
                assert!(
                    !(lo < *seq && *seq <= hi),
                    "node {i} received split-era event {o:?}/{seq} (cut {lo}, merge cut {hi})"
                );
            }
        }
    }
}

#[test]
fn far_side_events_are_neither_counted_nor_excluded() {
    // A small replay buffer: the far side holds W back, yet it is not excluded.
    let mut m = mesh_with(4, |c| c.replay_buffer_max_events = 20);
    cut_between(&mut m, &[0, 1], &[2, 3]);
    run_ticks(&mut m, 6_000);
    let base_before = m.nodes[0].log.base_frontier();
    for k in 0..60u64 {
        let at = m.now_ms + 1;
        m.inject_op(0, 100 + k, InjectOp::Probe { value: k }, at);
        m.run();
        if k % 10 == 9 {
            run_ticks(&mut m, 1_000);
        }
    }
    run_ticks(&mut m, 3_000);
    for (i, n) in m.nodes.iter().enumerate() {
        assert!(
            created(n, |p| matches!(p, Payload::Exclude { .. })).is_empty(),
            "node {i} excluded"
        );
    }
    // Side A compacts on: W counts only its own members.
    for i in [0, 1] {
        let n = &m.nodes[i];
        assert!(
            n.log.base_frontier() > base_before,
            "node {i} never compacted"
        );
        assert!(
            n.log.uncompacted_len() <= 40,
            "node {i}: {}",
            n.log.uncompacted_len()
        );
    }
}

#[test]
fn a_restarted_side_member_partitioned_away_is_not_excluded_across_branches() {
    let mut m = split_2_2();
    // Nothing of side B counts at side A: no restart detection across branches either.
    for (i, n) in m.nodes.iter().enumerate() {
        let actions = created(n, |p| {
            matches!(p, Payload::ServerRestarted { .. } | Payload::Exclude { .. })
        });
        assert!(actions.is_empty(), "node {i}: {actions:?}");
    }
    run_ticks(&mut m, 2_000);
}

#[test]
fn a_three_way_split_merges_in_one_event() {
    let mut m = full_mesh(3);
    let at = m.now_ms;
    for i in 0..3 {
        m.inject_op(i, 1, connect(i as u8 + 1, &format!("u{}", i + 1)), at);
    }
    m.run();
    cut_between(&mut m, &[0], &[1, 2]);
    cut_between(&mut m, &[1], &[2]);
    run_ticks(&mut m, 6_000);
    for (i, n) in m.nodes.iter().enumerate() {
        assert_eq!(partitions(n).len(), 1, "node {i}");
        assert_eq!(users(n), names(&[&format!("u{}", i + 1)]));
    }
    join_between(&mut m, &[0], &[1, 2]);
    join_between(&mut m, &[1], &[2]);
    run_ticks(&mut m, 8_000);
    let ms = merges(&m.nodes[0]);
    assert_eq!(ms.len(), 1);
    let Payload::Merge { sides } = &ms[0].payload else {
        unreachable!()
    };
    assert_eq!(sides.len(), 3);
    m.assert_converged();
    assert_eq!(users(&m.nodes[2]), names(&["u1", "u2", "u3"]));
}

#[test]
fn blob_requests_are_served_or_refused_by_hash() {
    let mut n = genesis(node(1, 2));
    establish(&mut n, 1, 2);
    let blob = SideState {
        state: n.state().clone(),
    };
    let hash = blob.hash();
    n.blob_archive.insert(hash, blob.clone());
    let ask = |h: [u8; 32]| {
        bytes(
            1,
            &Frame::SnapshotRequest(SnapshotRequest {
                request_id: crate::split::BLOB_REQUEST_BIT | 5,
                blob: Some(h),
            }),
        )
    };
    let out = n.handle(t(20), ask(hash));
    let frames = &sent_frames(&out)[&LinkId(1)];
    let data: Vec<u8> = frames
        .iter()
        .flat_map(|f| match f {
            Frame::Snapshot(c) => c.data.clone(),
            other => panic!("unexpected {other:?}"),
        })
        .collect();
    assert_eq!(
        ircu3_core::encoding::decode::<SideState>(&data).expect("a side state"),
        blob
    );
    // Unknown: one empty chunk.
    let out = n.handle(t(21), ask([3; 32]));
    assert_eq!(
        sent_frames(&out)[&LinkId(1)],
        vec![Frame::Snapshot(SnapshotChunk {
            request_id: crate::split::BLOB_REQUEST_BIT | 5,
            index: 0,
            total: 0,
            data: Vec::new(),
        })]
    );
}

// ---- "Lost Merge input": a side state held only by its producer ----

/// Node `i` crashes: every link of it goes down (its in-flight frames are dropped). Returns its former peers.
fn crash_node(m: &mut Mesh, i: usize) -> BTreeSet<usize> {
    let peers: BTreeSet<usize> = m
        .wiring
        .iter()
        .filter(|&(&(x, _), _)| x == i)
        .map(|(_, &(y, _))| y)
        .collect();
    for &p in &peers {
        m.disconnect(i, p);
    }
    peers
}

/// Node `i` starts again as incarnation `inc`, Joining, linked to `peers`.
fn restart_node(m: &mut Mesh, i: usize, inc: u64, peers: &BTreeSet<usize>) {
    let cfg = m.nodes[i].cfg.clone();
    m.nodes[i] = Node::new(cfg, Incarnation(inc), t(m.now_ms)).0;
    for &p in peers {
        m.connect(i, p);
    }
    m.run();
}

/// Ticks only the nodes in `alive` every 500 ms for `ms`.
fn ticks_of(m: &mut Mesh, alive: &[usize], ms: u64) {
    let end = m.now_ms + ms;
    let mut at = m.now_ms + 500;
    while at <= end {
        m.now_ms = at;
        for &i in alive {
            let out = tick(&mut m.nodes[i], at);
            m.absorb(i, out);
        }
        m.run();
        at += 500;
    }
}

/// The side state hashes a Merge names.
fn merge_hashes(e: &Event) -> Vec<[u8; 32]> {
    match &e.payload {
        Payload::Merge { sides } => sides.iter().map(|r| r.hash).collect(),
        _ => Vec::new(),
    }
}

/// hub1, hub2 | hub3 after both sides partitioned, a user per node, healed again: no Merge yet.
fn healed_2_1() -> Mesh {
    let mut m = full_mesh(3);
    let at = m.now_ms;
    for (i, nick) in ["u1", "u2", "u3"].iter().enumerate() {
        m.inject_op(i, 1, connect(i as u8 + 1, nick), at);
    }
    m.run();
    cut_between(&mut m, &[0, 1], &[2]);
    run_ticks(&mut m, 6_000);
    assert_eq!(partitions(&m.nodes[2]).len(), 1);
    join_between(&mut m, &[0, 1], &[2]);
    m
}

#[test]
fn a_merge_is_emitted_only_once_every_server_holds_every_side_state() {
    let mut m = healed_2_1();
    let mut waited = 0;
    while merges(&m.nodes[0]).is_empty() {
        run_ticks(&mut m, 500);
        waited += 500;
        assert!(waited <= 10_000, "no Merge");
    }
    let hashes = merge_hashes(merges(&m.nodes[0])[0]);
    assert_eq!(hashes.len(), 2);
    for (i, n) in m.nodes.iter().enumerate() {
        for h in &hashes {
            assert!(
                n.holds_blob(h),
                "node {i} lacks a side state the Merge names"
            );
        }
    }
    // The producer of hub3's side crashes right after the Merge: the others apply it all the same.
    let peers = crash_node(&mut m, 2);
    ticks_of(&mut m, &[0, 1], 3_000);
    for i in [0, 1] {
        let n = &m.nodes[i];
        assert!(n.log.blob_stall().is_none(), "node {i} stalled");
        assert_eq!(n.snapshot().counters.merges_applied, 1, "node {i}");
        assert_eq!(n.branch_side(), Some(&servers(&[1, 2, 3])), "node {i}");
    }
    assert_eq!(users(&m.nodes[0]), names(&["u1", "u2", "u3"]));
    // hub3 restarts empty. Its old side's split-era history is only in the Merge's side state, so it joins by
    // snapshot (the Merge's side states travel with it) and converges.
    restart_node(&mut m, 2, 9_000, &peers);
    run_ticks(&mut m, 10_000);
    assert!(m.nodes[2].ready(), "hub3 never finished joining");
    let c = m.nodes[2].snapshot().counters;
    assert_eq!((c.snapshot_joins, c.snapshot_mismatches), (1, 0));
    m.assert_converged();
}

/// Ticks every node every 500 ms and delivers everything until node 0 has created `merges` Merges; from then on what
/// is sent to node `to` is held and returned, unsent (at most `ms` on).
fn run_until_merge_holding(
    m: &mut Mesh,
    merges_wanted: usize,
    to: usize,
    ms: u64,
) -> Vec<(LinkId, Vec<u8>)> {
    let end = m.now_ms + ms;
    let mut held = Vec::new();
    while held.is_empty() {
        assert!(m.now_ms < end, "no Merge");
        let at = m.now_ms + 500;
        m.now_ms = at;
        for i in 0..m.nodes.len() {
            let out = tick(&mut m.nodes[i], at);
            m.absorb(i, out);
        }
        let merged = merges(&m.nodes[0]).len() >= merges_wanted;
        while let Some((x, link, data)) = m.queue.pop_front() {
            if merged && x == to {
                held.push((link, data));
                continue;
            }
            let out = m.nodes[x].handle(t(at), Input::Bytes { link, data });
            m.absorb(x, out);
        }
    }
    held
}

/// A base conflict after a heal is rebuilt locally. The heal's Merge, once final, pruned the history below its cut,
/// so rule R can no longer rebuild from genesis; it rebuilds from the base right after that Merge, kept for it.
///
/// The conflict: at the next heal, the leader's Merge reaches the producer of a side state it names only after that
/// offer ran out there (the leader heard the offer late over a slow path, and waited until every server held every
/// side state). Its frontier cap gone, the producer had compacted past the offer's cut, folding a later event of its
/// own that the Merge places after itself.
#[test]
fn a_base_conflict_after_a_heal_is_rebuilt_from_the_merges_base() {
    let mut m = healed_2_1();
    run_ticks(&mut m, 20_000);
    assert_eq!(merges(&m.nodes[0]).len(), 1);
    m.assert_converged();
    assert!(
        !m.nodes[2].log.history_complete(),
        "the Merge pruned history"
    );
    // hub3 is cut off again; at the heal, what is sent to it after hub1's Merge is held.
    cut_between(&mut m, &[0, 1], &[2]);
    run_ticks(&mut m, 6_000);
    join_between(&mut m, &[0, 1], &[2]);
    let held = run_until_merge_holding(&mut m, 2, 2, 60_000);
    let offer = m.nodes[2].split.own_offer().expect("hub3's offer stands");
    let (cap, ends_ms) = (
        offer.cap,
        offer.at_ns / 1_000_000 + m.nodes[2].offer_ttl_ms(),
    );
    // hub3 goes on alone: a user connects there, its offer runs out, and it compacts past the offer's cut.
    m.inject_op(2, 50, connect(9, "late"), m.now_ms);
    while m.now_ms < ends_ms + 2_000 {
        m.now_ms += 500;
        let out = tick(&mut m.nodes[2], m.now_ms);
        m.absorb(2, out);
    }
    assert!(m.nodes[2].split.own_offer().is_none(), "the offer ran out");
    assert!(
        m.nodes[2].log.base_frontier() > cap,
        "compacted past the offer's cut"
    );
    for (link, data) in held {
        m.queue.push_back((2, link, data));
    }
    m.run();
    run_ticks(&mut m, 10_000);
    let c = m.nodes[2].snapshot().counters;
    assert!(c.base_conflicts >= 1 && c.history_rebuilds >= 1, "{c:?}");
    assert_eq!((c.adoptions, c.snapshots_loaded), (0, 0), "rebuilt locally");
    m.assert_converged();
    assert_eq!(users(&m.nodes[0]), names(&["u1", "u2", "u3", "late"]));
}

/// Delivers like `Mesh::run`, but drops every side state request sent to node `deaf`: nobody can fetch its offer.
fn run_without_blob_requests_to(m: &mut Mesh, deaf: usize) {
    while let Some((to, link, data)) = m.queue.pop_front() {
        let mut dec = FrameDecoder::new();
        dec.push(&data);
        let mut blob_request = false;
        while let Some(f) = dec.next_frame().expect("valid frame") {
            blob_request |= matches!(
                f,
                Frame::SnapshotRequest(SnapshotRequest { blob: Some(_), .. })
            );
        }
        if to == deaf && blob_request {
            continue;
        }
        let out = m.nodes[to].handle(t(m.now_ms), Input::Bytes { link, data });
        m.absorb(to, out);
    }
}

/// Ticks every node once 500 ms on, delivering with `run_without_blob_requests_to(deaf)`.
fn tick_all_without_blob_requests_to(m: &mut Mesh, deaf: usize) {
    let at = m.now_ms + 500;
    m.now_ms = at;
    for i in 0..m.nodes.len() {
        let out = tick(&mut m.nodes[i], at);
        m.absorb(i, out);
    }
    run_without_blob_requests_to(m, deaf);
}

#[test]
fn no_merge_names_a_side_state_only_a_crashed_producer_held() {
    let mut m = healed_2_1();
    // hub3 offers its side state but serves it to nobody, then crashes.
    let mut waited = 0;
    while m.nodes[2].split.own_offer().is_none() {
        tick_all_without_blob_requests_to(&mut m, 2);
        waited += 500;
        assert!(waited <= 10_000, "hub3 never offered");
    }
    let lost = m.nodes[2]
        .split
        .own_offer()
        .expect("offer")
        .offer
        .side_ref
        .hash;
    for _ in 0..6 {
        tick_all_without_blob_requests_to(&mut m, 2);
    }
    assert!(!m.nodes[0].holds_blob(&lost));
    assert!(
        merges(&m.nodes[0]).is_empty(),
        "hub1 merged while only hub3 held its side state"
    );
    let peers = crash_node(&mut m, 2);
    ticks_of(&mut m, &[0, 1], 20_000);
    for (i, n) in m.nodes.iter().enumerate().take(2) {
        assert!(
            merges(n).iter().all(|e| !merge_hashes(e).contains(&lost)),
            "node {i} merged over the lost side state"
        );
        assert!(n.log.blob_stall().is_none(), "node {i} stalled");
    }
    // hub3 comes back as a new incarnation; the heal goes through and everything converges.
    restart_node(&mut m, 2, 9_000, &peers);
    run_ticks(&mut m, 20_000);
    assert!(m.nodes[2].ready(), "hub3 never finished joining");
    m.assert_converged();
}

#[test]
fn a_stalled_node_supplies_its_own_state_when_it_is_the_missing_side_state() {
    let mut m = split_2_2();
    join_between(&mut m, &[0, 1], &[2, 3]);
    // hub4 is cut off from everyone right before the Merge reaches it, and lost every side state it held (its
    // producer's offer never reached it): it stalls on the Merge with no link to fetch over. Its own state is side
    // B's side state, so only side A's is missing.
    let mut waited = 0;
    while merges(&m.nodes[0]).is_empty() {
        run_ticks(&mut m, 500);
        waited += 500;
        assert!(waited <= 10_000, "no Merge");
    }
    let merge = merges(&m.nodes[0])[0].clone();
    let Payload::Merge { sides } = &merge.payload else {
        unreachable!()
    };
    let side_b = sides
        .iter()
        .find(|r| r.side == servers(&[3, 4]))
        .expect("side B")
        .hash;
    let side_a = sides
        .iter()
        .find(|r| r.side == servers(&[1, 2]))
        .expect("side A")
        .hash;
    // hub4's log again from its base and every event it holds, without the side states and without the Merge.
    let n = &mut m.nodes[3];
    let events: Vec<Event> = n
        .log
        .all_events()
        .into_iter()
        .filter(|e| e.id() != merge.id())
        .collect();
    let rebuilt = ircu3_core::log::Log::from_snapshot(
        n.log.base_state().clone(),
        n.log.base_frontier(),
        n.log.base_seq().clone(),
        n.log.base_fences(),
        events,
    )
    .and_then(|l| l.with_own_server(ServerId(4)))
    .expect("reload");
    n.log = rebuilt;
    n.blob_archive.clear();
    n.split = crate::split::Split::default();
    assert!(n.log.blob_stall().is_none());
    assert!(!n.holds_blob(&side_b));
    // The Merge arrives with nothing to fetch it from.
    n.log.insert(merge.clone());
    let stall = n.log.blob_stall().expect("stalled on the Merge");
    assert_eq!(stall.missing.len(), 2);
    n.sync_split();
    let stall = n.log.blob_stall().expect("still missing side A");
    assert_eq!(stall.missing, vec![side_a]);
    assert!(n.holds_blob(&side_b));
}

/// Delivers like `Mesh::run`, but drops every side state request node `deaf` sends: it cannot fetch a side state.
fn run_without_blob_requests_from(m: &mut Mesh, deaf: usize) {
    while let Some((to, link, data)) = m.queue.pop_front() {
        let from = m.wiring.get(&(to, link)).map(|&(from, _)| from);
        let mut dec = FrameDecoder::new();
        dec.push(&data);
        let mut blob_request = false;
        while let Some(f) = dec.next_frame().expect("valid frame") {
            blob_request |= matches!(
                f,
                Frame::SnapshotRequest(SnapshotRequest { blob: Some(_), .. })
            );
        }
        if from == Some(deaf) && blob_request {
            continue;
        }
        let out = m.nodes[to].handle(t(m.now_ms), Input::Bytes { link, data });
        m.absorb(to, out);
    }
}

/// The P10 handoff fence's evidence that a server applied an event is a frontier from this branch at or past the
/// point where the event's effect enters it. For an event a Merge took in, that is the Merge, not the event's own
/// stamp: hub4 stalls on the Merge without side A's state, so its frontier stays below the Merge, though past side
/// A's events, which it has not applied. Once it has the side state, its frontier passes the Merge and the fence.
#[test]
fn a_frontier_below_the_merge_that_took_an_event_in_does_not_pass_the_handoff_fence() {
    let mut m = split_2_2();
    join_between(&mut m, &[0, 1], &[2, 3]);
    let mut waited = 0;
    while merges(&m.nodes[0]).is_empty() {
        run_ticks(&mut m, 500);
        waited += 500;
        assert!(waited <= 10_000, "no Merge");
    }
    run_ticks(&mut m, 500);
    let merge = merges(&m.nodes[0])[0].clone();
    // a1: side A's own event after the split, which hub4 holds only through side A's state.
    let a1 = created(
        &m.nodes[0],
        |p| matches!(p, Payload::UserConnect { nick, .. } if nick == "a1"),
    )[0]
    .stamp;
    assert!(a1 < merge.stamp);
    // hub4's log again without the side states and the Merge, which then arrives with side A's state lost.
    let n = &mut m.nodes[3];
    let events: Vec<Event> = n
        .log
        .all_events()
        .into_iter()
        .filter(|e| e.id() != merge.id())
        .collect();
    n.log = ircu3_core::log::Log::from_snapshot(
        n.log.base_state().clone(),
        n.log.base_frontier(),
        n.log.base_seq().clone(),
        n.log.base_fences(),
        events,
    )
    .and_then(|l| l.with_own_server(ServerId(4)))
    .expect("reload");
    n.blob_archive.clear();
    n.split = crate::split::Split::default();
    n.log.insert(merge.clone());
    n.sync_split();
    assert!(n.log.blob_stall().is_some());
    let hub4 = n.me;
    for _ in 0..4 {
        let at = m.now_ms + 500;
        m.now_ms = at;
        for i in 0..m.nodes.len() {
            let out = tick(&mut m.nodes[i], at);
            m.absorb(i, out);
        }
        run_without_blob_requests_from(&mut m, 3);
    }
    assert!(m.nodes[3].log.blob_stall().is_some(), "hub4 still stalled");
    let hub1 = &m.nodes[0];
    let (frontier, branch) = hub1.buffer.usable_frontier(hub4).expect("hub4's beacon");
    assert_eq!(branch, hub1.log.branch_id());
    assert!(a1 <= frontier && frontier < merge.stamp, "{frontier:?}");
    assert_eq!(hub1.log.applied_by(a1), merge.stamp);
    assert!(!hub1.p10_fence(hub4, a1).passed);
    m.run();
    run_ticks(&mut m, 2_000);
    assert!(m.nodes[3].log.blob_stall().is_none());
    assert!(m.nodes[0].p10_fence(hub4, a1).passed);
}

// ---- Acks for events a Merge takes in ----

/// hub1, hub2, hub3 fully linked, hub4 linked only to hub3 (its only neighbour). hub4 is split off long enough for
/// both sides to partition, then restarts as a new incarnation linked to hub3: it follows hub1's branch, whose side
/// leaves it out, so its events are foreign there until hub1 (not a neighbour of hub4) takes it in with a Merge.
/// `pre` is made before that Merge; `window` after hub1 took its cut, reaching hub3 before hub1's Merge does, so it
/// is foreign at hub3 when it arrives and above the Merge's cut. Both apply everywhere once the Merge is in, and hub4
/// gets `Confirmed` for both: hub3 acks each once it is no longer foreign there, and nothing before.
#[test]
fn events_a_merge_takes_in_are_acked_to_their_origin() {
    let mut m = Mesh::new(4, &[(0, 1), (0, 2), (1, 2), (2, 3)]);
    m.run();
    run_ticks(&mut m, 2_500);
    cut_between(&mut m, &[2], &[3]);
    run_ticks(&mut m, 6_000);
    assert_eq!(partitions(&m.nodes[0]).len(), 1);
    restart_node(&mut m, 3, 9_000, &BTreeSet::from([2]));
    let me = m.nodes[3].me;
    let (mut pre_seq, mut window_seq) = (None, None);
    let mut waited = 0;
    while window_seq.is_none() {
        assert!(waited <= 30_000, "no Merge took hub4 in");
        let at = m.now_ms + 500;
        m.now_ms = at;
        waited += 500;
        for i in 0..m.nodes.len() {
            let before = merges(&m.nodes[i]).len();
            let out = tick(&mut m.nodes[i], at);
            m.absorb(i, out);
            if i == 0 && merges(&m.nodes[0]).len() > before && pre_seq.is_some() {
                // hub1's Merge is in flight while hub4's next event reaches hub3.
                let in_flight: Vec<_> = m.queue.drain(..).collect();
                m.inject_op(3, 2, connect(42, "window"), at);
                m.run();
                let seq = m.nodes[3].own.next_seq - 1;
                assert!(
                    m.nodes[2].log.foreign_above(me).is_some_and(|n| seq > n),
                    "the window event is not foreign at hub3 before the Merge"
                );
                assert!(!m.acks[3].contains_key(&(me, seq)), "acked while foreign");
                window_seq = Some(seq);
                m.queue.extend(in_flight);
            }
        }
        m.run();
        if pre_seq.is_none() && m.nodes[3].ready() {
            assert!(
                merges(&m.nodes[0]).is_empty(),
                "hub1 merged before hub4 was ready"
            );
            m.inject_op(3, 1, connect(41, "pre"), m.now_ms);
            m.run();
            let seq = m.nodes[3].own.next_seq - 1;
            assert!(
                m.nodes[2].log.foreign_above(me).is_some_and(|n| seq > n),
                "the pre event is not foreign at hub3"
            );
            assert!(
                !m.acks[3].contains_key(&(me, seq)),
                "hub3 acked an event foreign to its branch"
            );
            pre_seq = Some(seq);
        }
    }
    let (pre_seq, window_seq) = (pre_seq.expect("pre"), window_seq.expect("window"));
    let Payload::Merge { sides } = &merges(&m.nodes[0])[0].payload else {
        unreachable!()
    };
    let covered = sides.iter().filter_map(|r| r.cut.get(&me)).max();
    assert!(
        covered.is_none_or(|c| *c < window_seq),
        "the Merge's cut covers the window event"
    );
    run_ticks(&mut m, 8_000);
    m.assert_converged();
    for (i, n) in m.nodes.iter().enumerate() {
        assert!(users(n).contains("window"), "node {i}: {:?}", users(n));
        assert!(users(n).contains("pre"), "node {i}: {:?}", users(n));
    }
    let confirmed: Vec<u64> = m.finals[3]
        .iter()
        .filter(|(ok, _, _)| *ok)
        .map(|(_, _, s)| *s)
        .collect();
    for seq in [pre_seq, window_seq] {
        assert!(
            confirmed.contains(&seq),
            "hub4 never confirmed seq {seq}: {:?}",
            m.finals[3]
        );
        assert_eq!(
            m.acks[3].get(&(me, seq)),
            Some(&1),
            "hub3 acks seq {seq} once"
        );
    }
}

/// hub4 (linked only to hub3) is split off and both sides partition; the link comes back and hub4, still on its own
/// branch, makes `pre`. hub3 never fetches hub4's split-era events (its `Partition` is foreign there), so `pre` waits
/// behind that gap until hub1's Merge covers it and hub3 drops it as covered, acking nothing. hub4 confirms it on
/// applying that Merge, whose cut shows hub1 held it.
#[test]
fn own_events_a_merge_by_another_member_covers_are_confirmed() {
    let mut m = Mesh::new(4, &[(0, 1), (0, 2), (1, 2), (2, 3)]);
    m.run();
    run_ticks(&mut m, 2_500);
    cut_between(&mut m, &[2], &[3]);
    run_ticks(&mut m, 6_000);
    assert_eq!(partitions(&m.nodes[3]).len(), 1);
    join_between(&mut m, &[2], &[3]);
    let at = m.now_ms;
    m.inject_op(3, 1, connect(41, "pre"), at);
    m.run();
    let me = m.nodes[3].me;
    let pre_seq = m.nodes[3].own.next_seq - 1;
    run_ticks(&mut m, 10_000);
    let ms = merges(&m.nodes[0]);
    assert_eq!(ms.len(), 1);
    let Payload::Merge { sides } = &ms[0].payload else {
        unreachable!()
    };
    assert!(sides.iter().any(|r| r.cut.get(&me) >= Some(&pre_seq)));
    m.assert_converged();
    assert!(users(&m.nodes[0]).contains("pre"));
    assert!(!m.acks[3].contains_key(&(me, pre_seq)), "no peer acked it");
    let outcomes: Vec<_> = m.finals[3].iter().filter(|f| f.2 == pre_seq).collect();
    assert_eq!(outcomes, vec![&(true, Some(RequestId(1)), pre_seq)]);
}

/// hub2 alone, linked to hub1, hub3 and hub4, ticked every 500 ms up to `until_ms`. Before each tick at `ms`, the
/// digests `feed(ms)` arrive: per link (link `k` is hub`k`'s) the beacons `(server, sent_ms)`, each the server's
/// beacon number `sent_ms / 500`, stamped when it was sent.
fn hub2_hearing(until_ms: u64, feed: impl Fn(u64) -> Vec<(u64, Vec<(u32, u64)>)>) -> Node {
    let cfg = NodeConfig::with_defaults("hub2", ServerId(2), network(4));
    let mut n = genesis(Node::new(cfg, Incarnation(102), t(0)).0);
    for peer in [1, 3, 4] {
        establish(&mut n, u64::from(peer), peer);
    }
    let mut ms = 500;
    while ms <= until_ms {
        for (link, beacons) in feed(ms) {
            let entries = beacons
                .into_iter()
                .map(|(s, sent)| DigestEntry {
                    beacon: Beacon {
                        hlc: stamp_of(s, T0 + sent, 0),
                        frontier: stamp_of(s, T0 + sent, 0),
                        ..peer_beacon(s, sent / 500, 0)
                    },
                    report: None,
                })
                .collect();
            n.handle(t(ms), bytes(link, &Frame::Digest(Digest { entries })));
        }
        tick(&mut n, ms);
        ms += 500;
    }
    n
}

/// The side of each `Partition` `n` created.
fn partition_sides(n: &Node) -> Vec<BTreeSet<ServerId>> {
    partitions(n)
        .iter()
        .filter_map(|e| match &e.payload {
            Payload::Partition { side, .. } => Some(side.clone()),
            _ => None,
        })
        .collect()
}

/// Up to 10 s every beacon arrives at once on its own link. Then hub2's links stall, and at 12.5 s a burst on hub3's
/// link brings the beacons hub3 and hub4 sent at 10.5 s; hub1's latest here stays the one it sent at 10 s. By
/// arrival hub3 and hub4 are reachable again and hub1 is not, though what hub2 knows of each is from within half a
/// second. hub2 must not partition to {2, 3, 4} on that (hub3 and hub4 would follow such a `Partition` away from
/// hub1); hearing nobody after the burst, it partitions itself off alone.
#[test]
fn a_stale_burst_does_not_split_off_a_server_no_staler_than_the_rest() {
    let n = hub2_hearing(16_000, |ms| {
        if ms <= 10_000 {
            vec![(1, vec![(1, ms)]), (3, vec![(3, ms)]), (4, vec![(4, ms)])]
        } else if ms == 12_500 {
            vec![(3, vec![(3, 10_500), (4, 10_500)])]
        } else {
            Vec::new()
        }
    });
    assert_eq!(partition_sides(&n), vec![servers(&[2])]);
}

/// As above, but the burst at 12.5 s comes on hub1's link (it came up again just before): the beacons hub3 and hub4
/// sent at 12 s, which hub1 relays at once, while its own next beacon, from its next tick, is held up behind a lost
/// segment. hub1's own latest beacon here is the one of 10 s, but what it relayed shows it alive at 12 s, as late as
/// anything hub2 knows of the others: hub2 must not partition to {2, 3, 4}.
#[test]
fn a_server_heard_of_through_what_it_relays_is_not_split_off() {
    let n = hub2_hearing(16_000, |ms| {
        if ms <= 10_000 {
            vec![(1, vec![(1, ms)]), (3, vec![(3, ms)]), (4, vec![(4, ms)])]
        } else if ms == 12_500 {
            vec![(1, vec![(3, 12_000), (4, 12_000)])]
        } else {
            Vec::new()
        }
    });
    assert_eq!(partition_sides(&n), vec![servers(&[2])]);
}
