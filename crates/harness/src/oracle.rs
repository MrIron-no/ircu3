//! Oracle: independently recomputes the expected state from every created event and checks the
//! converged nodes against it.
//!
//! [`Oracle::check`] asserts on the live nodes of a converged run:
//! 1. every ready node has the same `state_hash`;
//! 2. every confirmed `(origin, seq)` is held (`seq <= seq_vector[origin]`) and applied: not cut
//!    off by an exclusion of its origin unless a `Readmit` covers it;
//! 3. if no `Exclude` was ever created, each ready node's state equals [`Oracle::expected_state`]
//!    of its own seq vector, on its own server's branch.
//!
//! # Branches
//!
//! Without a split the expected state is one fold of the events in the log's total order. A
//! split is a `Partition` per side and its heal a `Merge` whose state is `merge::merge_sides_at` of
//! the sides' *states* (docs/design/split-semantics.md), which the audit does not carry. The oracle
//! models the branches from the audit alone:
//! - the expected state of a node on server `S` starts from the last Merge `S`'s branch went
//!   through ([`last_merge`]): `merge_sides_at` of that Merge's side states at its stamp, then its
//!   post-cut events in a fresh `core::Log` following `S`'s branch (`Log::with_own_server`), where
//!   a later `Partition` containing `S` makes the other side's events beyond its cut foreign. With
//!   no such Merge, the `Log` starts from genesis and holds every included event. The events a
//!   Merge subsumes count only through its side states;
//! - every side state a `Merge` names (a `SideRef { side, cut, hash }`) is recomputed the same way
//!   from the audit's events up to `cut`, on a server of `side` (its fork of the history),
//!   recursively for Merges inside it. The result must hash to the `SideRef`'s hash; a side state
//!   no server of the side reproduces is a failure (the Merge's producer offered a state that is
//!   not the fold of audited events). Later Merges in a log are supplied the same side states.
//!
//! This covers 2-way and n-way Merges, checkpoints (single-side Merges, which change nothing),
//! nested partitions and Merges inside a side state, rival Merges, and restarts during a split (a
//! new incarnation is just another origin with its own cut).
//!
//! What it validates: that every node converged on the state its branch's events and Merges
//! produce, that nothing was lost or misordered on the way (delivery, placement inputs, side-state
//! production and transfer), and that Merges were applied to the right side states. It shares the
//! pure core functions (`Log` placement, `apply`, `merge_sides_at`) with the nodes, so the merge
//! *rules* themselves are not checked here: those are covered by the core tables and proptests
//! (`core/tests/merge.rs`, `core/src/log/tests/branch.rs`) and by the sim split suite's independent
//! IRCu oracle (`sim/tests/splits.rs`).

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{anyhow, bail, ensure};
use ircu3_core::encoding;
use ircu3_core::event::{Event, Payload, SideRef};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{OriginId, ServerId};
use ircu3_core::log::{InsertOutcome, Log};
use ircu3_core::merge::{self, SideState};
use ircu3_core::state::State;

use crate::diff;
use crate::network::NodeState;

/// Lines of state diff quoted per mismatching node.
const DIFF_LINES: usize = 20;

/// Every event created during a run (`Network::audit_all`), keyed by id.
#[derive(Debug, Clone, Default)]
pub struct Oracle {
    events: BTreeMap<(OriginId, u64), Event>,
}

/// Where [`Oracle::branch_log`] starts folding.
#[derive(Debug, Clone, Copy)]
enum Start {
    /// From the last Merge of the branch ([`last_merge`]), or genesis if there is none.
    LastMerge,
    /// From genesis, over every event.
    Genesis,
}

/// Side states recomputed by the oracle (by hash), and those being computed (a cycle guard).
#[derive(Default)]
struct SideStates {
    done: BTreeMap<[u8; 32], SideState>,
    /// Side states that could not be reproduced, with why.
    failed: BTreeMap<[u8; 32], String>,
    busy: BTreeSet<[u8; 32]>,
}

/// The Merge `own`'s branch starts from among `events`, with its sides: of the Merges whose sides
/// include `own`, those no other one descends from (no `SideRef` cut of another covers it), the
/// lowest by `(stamp, origin, seq)` (the concurrent-Merge rule: the lowest wins). `None` if no
/// Merge includes `own`.
///
/// Top-down on purpose: a Merge's result depends only on its side states, and the events it
/// subsumes are not part of any branch after it, whether or not a node happens to hold them. A
/// rival Merge that lost (inert where the lower one is held) can still have produced a side
/// state a later Merge names; a fresh log over every event would hold both rivals and judge that
/// later Merge inert (`branch_tests::a_merge_over_a_rival_that_lost`).
fn last_merge<'a>(events: &[&'a Event], own: ServerId) -> Option<(&'a Event, &'a [SideRef])> {
    let merges: Vec<(&Event, &[SideRef])> = events
        .iter()
        .filter_map(|e| match &e.payload {
            Payload::Merge { sides } if sides.iter().any(|r| r.side.contains(&own)) => {
                Some((*e, sides.as_slice()))
            }
            _ => None,
        })
        .collect();
    let descends = |later: &[SideRef], m: &Event| {
        later
            .iter()
            .any(|r| r.cut.get(&m.origin).is_some_and(|&n| n >= m.seq))
    };
    merges
        .iter()
        .filter(|(m, _)| {
            !merges
                .iter()
                .any(|(other, refs)| other.id() != m.id() && descends(refs, m))
        })
        .min_by_key(|(m, _)| (m.stamp, m.origin, m.seq))
        .copied()
}

/// Pointwise max of the cuts of a Merge's sides: what it subsumes.
fn merged_cut(refs: &[SideRef]) -> BTreeMap<OriginId, u64> {
    let mut cut: BTreeMap<OriginId, u64> = BTreeMap::new();
    for r in refs {
        for (&o, &n) in &r.cut {
            let c = cut.entry(o).or_insert(0);
            *c = (*c).max(n);
        }
    }
    cut
}

/// The branch fences (`Partition`, `Merge`) beyond `r.cut` (their own seq above it) that the side's
/// producer may have held when it took the side state (stamp at most `r.max_stamp`, the highest
/// stamp it held) and that involve a server of `r.side`, in key order ([`Oracle::try_side_state`]).
fn fences_beyond_cut<'a>(
    events: &'a BTreeMap<(OriginId, u64), Event>,
    r: &SideRef,
) -> Vec<&'a Event> {
    let mut out: Vec<&Event> = events
        .values()
        .filter(|e| e.seq > r.cut.get(&e.origin).copied().unwrap_or(0) && e.stamp <= r.max_stamp)
        .filter(|e| match &e.payload {
            Payload::Partition { side, .. } => !side.is_disjoint(&r.side),
            Payload::Merge { sides } => sides.iter().any(|x| !x.side.is_disjoint(&r.side)),
            _ => false,
        })
        .collect();
    out.sort_by_key(|e| e.order_key());
    out
}

fn hexes(hashes: &[[u8; 32]]) -> String {
    hashes
        .iter()
        .map(encoding::hex32)
        .collect::<Vec<_>>()
        .join(", ")
}

/// `server/incarnation:seq` per origin of a seq vector, for messages.
fn vector(v: &BTreeMap<OriginId, u64>) -> String {
    v.iter()
        .map(|(o, n)| format!("{}/{}:{n}", o.server.0, o.incarnation.0))
        .collect::<Vec<_>>()
        .join(" ")
}

/// What [`Oracle::check`] found; empty `failures` means the run is correct.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct OracleReport {
    pub failures: Vec<String>,
}

impl OracleReport {
    pub fn is_ok(&self) -> bool {
        self.failures.is_empty()
    }

    /// `Err` listing every failure.
    pub fn into_result(self) -> anyhow::Result<()> {
        if self.failures.is_empty() {
            Ok(())
        } else {
            Err(anyhow!(
                "oracle found {} failure(s):\n{}",
                self.failures.len(),
                self.failures.join("\n")
            ))
        }
    }
}

impl Oracle {
    pub fn from_audit(events: Vec<Event>) -> Oracle {
        Oracle {
            events: events.into_iter().map(|e| (e.id(), e)).collect(),
        }
    }

    pub fn len(&self) -> usize {
        self.events.len()
    }

    pub fn is_empty(&self) -> bool {
        self.events.is_empty()
    }

    /// Whether any `Exclude` was created.
    pub fn has_exclude(&self) -> bool {
        self.events
            .values()
            .any(|e| matches!(e.payload, Payload::Exclude { .. }))
    }

    /// Whether any `Merge` of two or more sides (a heal, not a checkpoint) was created.
    pub fn has_heal(&self) -> bool {
        self.events
            .values()
            .any(|e| matches!(&e.payload, Payload::Merge { sides } if sides.len() >= 2))
    }

    /// Whether any `Readmit` was created.
    pub fn has_readmit(&self) -> bool {
        self.events
            .values()
            .any(|e| matches!(e.payload, Payload::Readmit { .. }))
    }

    /// The state from exactly the events with `seq <= included[origin]`, as a node on server `own`
    /// has it (module docs): a fresh `core::Log` following `own`'s branch, from the last Merge
    /// that branch went through (its state recomputed from the side states it names), or from the
    /// genesis state of a network pinning `admin_root` (`State::genesis`) if there is none. `Err`
    /// if the events do not load or a side state cannot be reproduced.
    pub fn expected_state(
        &self,
        admin_root: Option<[u8; 32]>,
        included: &BTreeMap<OriginId, u64>,
        own: ServerId,
    ) -> anyhow::Result<State> {
        self.expected_state_with(admin_root, included, own, &mut SideStates::default())
    }

    fn expected_state_with(
        &self,
        admin_root: Option<[u8; 32]>,
        included: &BTreeMap<OriginId, u64>,
        own: ServerId,
        sides: &mut SideStates,
    ) -> anyhow::Result<State> {
        let events = self.up_to(included);
        let log = self.branch_log(admin_root, &events, own, Start::LastMerge, sides)?;
        Ok(log.state().clone())
    }

    /// The events with `seq <= included[origin]`.
    fn up_to(&self, included: &BTreeMap<OriginId, u64>) -> Vec<&Event> {
        self.events
            .values()
            .filter(|e| included.get(&e.origin).is_some_and(|&n| e.seq <= n))
            .collect()
    }

    /// A `Log` holding `events`, following `own`'s branch: from `start` (rebuilt at the last
    /// Merge of that branch among them, [`last_merge`], from the oracle's side states; or from
    /// genesis); every Merge it applies is supplied with the oracle's side states too.
    fn branch_log(
        &self,
        admin_root: Option<[u8; 32]>,
        events: &[&Event],
        own: ServerId,
        start: Start,
        sides: &mut SideStates,
    ) -> anyhow::Result<Log> {
        let from = match start {
            Start::LastMerge => last_merge(events, own),
            Start::Genesis => None,
        };
        let (loaded, later) = match from {
            None => (
                Log::from_snapshot(
                    State::genesis(admin_root),
                    Stamp::ZERO,
                    BTreeMap::new(),
                    Vec::new(),
                    events.iter().map(|e| (*e).clone()).collect(),
                ),
                Vec::new(),
            ),
            Some((m, refs)) => {
                let mut blobs = Vec::with_capacity(refs.len());
                for r in refs {
                    blobs.push(self.side_state(admin_root, r.hash, sides)?);
                }
                let mut merged = merge::merge_sides_at(&blobs, Some(m.stamp)).state;
                // As applying the Merge does (`apply_split::take_in`): the side is the sides' servers, which a
                // growth checkpoint's single side state leaves out (the servers it takes in by snapshot).
                if merged.side.is_some() {
                    let servers: BTreeSet<ServerId> =
                        refs.iter().flat_map(|r| r.side.iter().copied()).collect();
                    merged.absent_since.retain(|s, _| !servers.contains(s));
                    merged.side = Some(servers);
                }
                let cut = merged_cut(refs);
                // Pre-cut events are in the side states (subsumed); post-cut ones follow.
                let later: Vec<Event> = events
                    .iter()
                    .filter(|e| {
                        e.id() != m.id() && e.seq > cut.get(&e.origin).copied().unwrap_or(0)
                    })
                    .map(|e| (*e).clone())
                    .collect();
                // The rebuild at a Merge (`Log::from_snapshot` docs): base = the merged state,
                // its cut covered, the Merge the one folded branch fence. The post-cut events go
                // in once the log follows `own`'s branch, which places them after the Merge
                // whatever their stamps (some predate it: created before their origin learnt of
                // the Merge), so the base frontier stays at zero: a node's rebuilt base would
                // already hold those, the oracle's does not.
                (
                    Log::from_snapshot(merged, Stamp::ZERO, cut, vec![m.clone()], Vec::new()),
                    later,
                )
            }
        };
        let mut log = loaded
            .and_then(|log| log.with_own_server(own))
            .map_err(|e| anyhow!("oracle log rejected the audit events: {e:?}"))?;
        for e in later {
            let id = e.id();
            match log.insert(e) {
                InsertOutcome::BelowBase
                | InsertOutcome::BaseConflict { .. }
                | InsertOutcome::KeyCollision => {
                    bail!("{own:?}: oracle log rejected post-Merge event {id:?}")
                }
                _ => {}
            }
        }
        while let Some(stall) = log.blob_stall() {
            for hash in &stall.missing {
                let blob = self.side_state(admin_root, *hash, sides)?;
                log.provide_blob(blob);
            }
            if let Some(still) = log.blob_stall().filter(|s| s.merge == stall.merge) {
                bail!(
                    "{own:?}: the Merge at {:?} still lacks side states {} after the oracle \
                     supplied them",
                    still.merge,
                    hexes(&still.missing)
                );
            }
        }
        Ok(log)
    }

    /// The side state with `hash`, recomputed (memoised in `sides`); see [`Oracle::try_side_state`].
    fn side_state(
        &self,
        admin_root: Option<[u8; 32]>,
        hash: [u8; 32],
        sides: &mut SideStates,
    ) -> anyhow::Result<SideState> {
        if let Some(s) = sides.done.get(&hash) {
            return Ok(s.clone());
        }
        if let Some(e) = sides.failed.get(&hash) {
            bail!("{e}");
        }
        ensure!(
            sides.busy.insert(hash),
            "side state {} depends on itself (a Merge inside its own cut)",
            encoding::hex32(&hash)
        );
        let result = self.try_side_state(admin_root, hash, sides);
        sides.busy.remove(&hash);
        match &result {
            Ok(blob) => {
                sides.done.insert(hash, blob.clone());
            }
            Err(e) => {
                sides.failed.insert(hash, format!("{e:#}"));
            }
        }
        result
    }

    /// For a `SideRef { side, cut, hash }` of a Merge in the audit: the state of the audit's
    /// events up to `cut` on a server of `side` (lowest first), the first that hashes to `hash`.
    ///
    /// A producer's cut is its applied contiguous seq vector (`Log::applied_seq_vector`). A branch
    /// fence can apply out of its origin's order (a Merge is inserted as soon as it arrives; a
    /// fence whose origin's earlier events are foreign, subsumed or not fetched yet is placed at
    /// its own key), and then the producer's state carries it while its cut does not. So if the
    /// events up to `cut` do not reproduce the hash, they are tried again with each branch fence
    /// beyond `cut` the producer may have held ([`fences_beyond_cut`]), then with all of them.
    ///
    /// Each set is folded from its last Merge ([`last_merge`]) and, failing that, from genesis
    /// over every event in it: a producer's log holds what it happened to receive, and a Merge it
    /// held may be inert there (a lower rival it also held, or a Merge that does not name its
    /// branch), which only the fold over every held event sees.
    ///
    /// Whatever matches, the side state is the fold of audited events under the core's rules; a
    /// hash nothing reproduces is a failure.
    fn try_side_state(
        &self,
        admin_root: Option<[u8; 32]>,
        hash: [u8; 32],
        sides: &mut SideStates,
    ) -> anyhow::Result<SideState> {
        let hex = encoding::hex32(&hash);
        let mut refs: Vec<&SideRef> = self
            .events
            .values()
            .filter_map(|e| match &e.payload {
                Payload::Merge { sides } => Some(sides),
                _ => None,
            })
            .flatten()
            .filter(|r| r.hash == hash)
            .collect();
        refs.sort_by(|a, b| (&a.side, &a.cut, a.max_stamp).cmp(&(&b.side, &b.cut, b.max_stamp)));
        refs.dedup_by(|a, b| (&a.side, &a.cut, a.max_stamp) == (&b.side, &b.cut, b.max_stamp));
        ensure!(
            !refs.is_empty(),
            "no Merge in the audit names side state {hex}"
        );
        let mut tried = Vec::new();
        for r in refs {
            tried.push(format!("side {:?}, cut {}", r.side, vector(&r.cut)));
            let base = self.up_to(&r.cut);
            let extra = fences_beyond_cut(&self.events, r);
            let mut sets: Vec<Vec<&Event>> = vec![base.clone()];
            for e in &extra {
                sets.push(base.iter().copied().chain([*e]).collect());
            }
            if extra.len() > 1 {
                sets.push(base.iter().copied().chain(extra.iter().copied()).collect());
            }
            for start in [Start::LastMerge, Start::Genesis] {
                for (i, events) in sets.iter().enumerate() {
                    for &own in &r.side {
                        let log = match self.branch_log(admin_root, events, own, start, sides) {
                            Ok(log) => log,
                            Err(e) => {
                                tried.push(format!("on {own:?} ({start:?}, set {i}): {e:#}"));
                                continue;
                            }
                        };
                        let blob = SideState {
                            state: log.state().clone(),
                        };
                        let got = blob.hash();
                        if got == hash {
                            return Ok(blob);
                        }
                        if i == 0 {
                            tried.push(format!(
                                "on {own:?} ({start:?}): {} (applied {})",
                                encoding::hex32(&got),
                                vector(&log.applied_seq_vector())
                            ));
                        }
                    }
                }
            }
            tried.push(format!(
                "{} branch fence(s) beyond the cut tried",
                extra.len()
            ));
        }
        bail!(
            "side state {hex} named by a Merge is not the state of the audit's events up to its \
             cut on any server of its side; recomputed: {}",
            tried.join("; ")
        )
    }

    /// Checks the live `nodes` (name, `/state`) of a converged run against `confirmed`.
    pub fn check(
        &self,
        nodes: &[(String, NodeState)],
        confirmed: &BTreeSet<(OriginId, u64)>,
    ) -> OracleReport {
        let mut failures = Vec::new();
        let ready: Vec<&(String, NodeState)> = nodes.iter().filter(|(_, s)| s.ready).collect();
        if ready.is_empty() {
            failures.push("no ready node to check".into());
        }
        if let Some((first_name, first)) = ready.first() {
            for (name, s) in &ready[1..] {
                if s.state_hash != first.state_hash {
                    failures.push(format!(
                        "state_hash of {name} {} != {first_name} {}; diff {first_name} vs {name}:\n{}",
                        s.state_hash,
                        first.state_hash,
                        diff::summary(&first.state, &s.state, DIFF_LINES)
                    ));
                }
            }
        }
        for (name, s) in &ready {
            for &(origin, seq) in confirmed {
                let held = s.seq_vector.get(&origin).copied().unwrap_or(0);
                if seq > held {
                    failures.push(format!(
                        "{name}: confirmed event {origin} seq {seq} not held (seq_vector {held})"
                    ));
                    continue;
                }
                if let Some(x) = s.state.excluded.get(&origin)
                    && seq > x.cutoff_seq
                    && seq > x.readmitted_to
                {
                    failures.push(format!(
                        "{name}: confirmed event {origin} seq {seq} lost: excluded beyond cutoff {} \
                         (readmitted to {})",
                        x.cutoff_seq, x.readmitted_to
                    ));
                }
            }
        }
        if !self.has_exclude() {
            let mut sides = SideStates::default();
            for (name, s) in &ready {
                // The genesis root is a node input (its pinned admin key), not an event; the
                // state_hash comparison above catches nodes that disagree on it.
                match self.expected_state_with(
                    s.state.admin_root,
                    &s.seq_vector,
                    s.server_id,
                    &mut sides,
                ) {
                    Ok(expected) if expected != s.state => failures.push(format!(
                        "{name}: state differs from the oracle's (expected vs actual):\n{}",
                        diff::summary(&expected, &s.state, DIFF_LINES)
                    )),
                    Ok(_) => {}
                    Err(e) => failures.push(format!("{name}: {e:#}")),
                }
            }
        }
        OracleReport { failures }
    }
}

#[cfg(test)]
mod branch_tests;

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::{InjectOp, Network};
    use crate::{SimBackend, Topology};
    use std::time::Duration;

    /// A converged quick sim network with a few probes; returns the oracle and live states.
    async fn converged(seed: u64) -> (Oracle, Vec<(String, NodeState)>, BTreeSet<(OriginId, u64)>) {
        let mut net = SimBackend::new(seed);
        net.start(&Topology::quick(), BTreeMap::new())
            .await
            .expect("start");
        let mut confirmed = BTreeSet::new();
        for (i, node) in net.nodes().iter().enumerate() {
            let r = net
                .inject(node, InjectOp::Probe { value: i as u64 })
                .await
                .expect("inject");
            if let crate::InjectResult::Confirmed { origin, seq } = r {
                confirmed.insert((origin, seq));
            }
        }
        let report = net
            .wait_converged(Duration::from_secs(30))
            .await
            .expect("converged");
        let oracle = Oracle::from_audit(net.audit_all().await.expect("audit"));
        (oracle, report.states, confirmed)
    }

    #[tokio::test]
    async fn oracle_passes_on_identical_states() {
        let (oracle, states, confirmed) = converged(1).await;
        assert!(!confirmed.is_empty());
        let report = oracle.check(&states, &confirmed);
        assert!(report.is_ok(), "{:?}", report.failures);
        assert!(report.into_result().is_ok());
    }

    #[tokio::test]
    async fn oracle_detects_missing_confirmed_event() {
        let (oracle, states, mut confirmed) = converged(2).await;
        let (origin, seq) = *confirmed.iter().next().expect("one confirmed");
        confirmed.insert((origin, seq + 1_000));
        let report = oracle.check(&states, &confirmed);
        assert!(!report.is_ok());
        assert!(
            report.failures[0].contains("not held"),
            "{:?}",
            report.failures
        );
    }

    #[tokio::test]
    async fn oracle_detects_hash_mismatch() {
        let (oracle, mut states, confirmed) = converged(3).await;
        let (_, last) = states.last_mut().expect("states");
        last.state_hash = "f".repeat(64);
        last.state
            .nicks
            .insert("ghost".into(), ircu3_core::ids::SessionId(9));
        let report = oracle.check(&states, &confirmed);
        let text = report.failures.join("\n");
        assert!(text.contains("state_hash of"), "{text}");
        assert!(text.contains("nicks: unexpected \"ghost\""), "{text}");
        assert!(text.contains("differs from the oracle"), "{text}");
    }

    #[tokio::test]
    async fn oracle_expected_state_matches_converged_state() {
        let (oracle, states, _) = converged(4).await;
        let (_, s) = &states[0];
        assert_eq!(
            oracle
                .expected_state(s.state.admin_root, &s.seq_vector, s.server_id)
                .expect("expected"),
            s.state
        );
        assert!(!oracle.has_exclude());
        assert!(!oracle.is_empty());
    }

    /// A split and heal on the sim: each side partitions, the heal is a Merge of the
    /// side states, and the oracle reproduces those side states from the audit and agrees with
    /// every node; a one-total-order fold does not.
    #[tokio::test]
    async fn oracle_follows_a_split_and_heal() {
        let mut net = SimBackend::new(5);
        net.start(&Topology::quick(), BTreeMap::new())
            .await
            .expect("start");
        let mut waited = 0;
        while !net.state("hub1").await.expect("state").ready {
            assert!(waited < 30_000, "hub1 not ready");
            net.sleep(100).await.expect("sleep");
            waited += 100;
        }
        let sides = [
            vec!["hub1".to_string(), "leaf1".into()],
            vec!["hub2".into(), "hub3".into(), "leaf2".into()],
        ];
        net.partition(sides.to_vec()).await.expect("partition");
        net.sleep(5_000).await.expect("settle");
        let mut confirmed = BTreeSet::new();
        for (i, node) in sides.iter().flatten().enumerate() {
            let r = net
                .inject(node, InjectOp::Probe { value: i as u64 })
                .await
                .expect("inject");
            if let crate::InjectResult::Confirmed { origin, seq } = r {
                confirmed.insert((origin, seq));
            }
        }
        net.sleep(1_000).await.expect("sleep");
        net.heal().await.expect("heal");
        net.sleep(10_000).await.expect("heal settles");
        let report = net
            .wait_converged(Duration::from_secs(60))
            .await
            .expect("converged");
        let oracle = Oracle::from_audit(net.audit_all().await.expect("audit"));
        let has = |f: fn(&Payload) -> bool| oracle.events.values().any(|e| f(&e.payload));
        assert!(
            has(|p| matches!(p, Payload::Partition { .. })),
            "no Partition"
        );
        assert!(oracle.has_heal(), "no Merge of two sides");
        let result = oracle.check(&report.states, &confirmed);
        assert!(result.is_ok(), "{:?}", result.failures);
        let (_, s) = &report.states[0];
        let total = Log::from_snapshot(
            State::genesis(s.state.admin_root),
            Stamp::ZERO,
            BTreeMap::new(),
            Vec::new(),
            oracle.events.values().cloned().collect(),
        )
        .expect("loads");
        assert_ne!(total.state(), &s.state, "the total-order fold matched");
    }
}
