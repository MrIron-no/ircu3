//! Ordered log: events sorted by stamp, checkpoints every 1,024 events, rewind and replay, compaction.
//!
//! The log is a pure function of (base, held event set): placement of every held event comes
//! from the fence resolution, and `state()` is the fold of `apply` over the placed
//! entries in key order, up to the stall point, skipping inert fences.
//!
//! The resolution's input is every fence event the node has ever held, folded into the base
//! (`base_fences`) or not (§7.10), so compaction never changes the resolution.
//!
//! split-semantics.md §4 "Log", adds branch placement on top (`branch.rs`):
//! `Partition` and `Merge` events decide which events belong to this node's branch. Events of
//! another branch are *foreign*, events whose effect is in an effective Merge's state are
//! *subsumed*: both are held aside (at most `FOREIGN_HOLD_MAX`), never applied. Subsumed events
//! are kept until the Merge is final (compacted), because a concurrent lower Merge can still
//! make it inert. Post-cut events go right after the Merge, whose result does not depend on
//! anything before it, so the Merge is where the log is rebuilt; compacting past it drops the
//! branch log. A Merge applies only with its side states (`provide_blob`); until then it stalls
//! the log like a Readmit with missing events.

mod branch;
mod resolve;
#[cfg(all(test, not(feature = "mutation-arrival-order")))]
mod tests;

use std::collections::{BTreeMap, BTreeSet};
use std::fmt;
use std::ops::Bound;
use std::sync::OnceLock;

use serde::{Deserialize, Serialize};

pub use self::branch::Follow;
use self::branch::{BranchInput, BranchRes, Eff, Slot, place_in, resolve_branch};
use self::resolve::{Resolution, SegStart, insert_conflict, load_conflict, resolve, segment_of};
#[cfg(feature = "mutation-arrival-order")]
use crate::apply::apply;
use crate::apply::apply_with;
use crate::event::{Event, OrderKey, Payload};
use crate::hlc::Stamp;
use crate::ids::{OriginId, ServerId};
use crate::merge::SideState;
use crate::rules;
use crate::state::{InvalidState, State};

/// [`Log::hash`]'s memo of the current state's hash. Derived data: it compares equal to any other and is cloned
/// with the log.
#[derive(Clone, Default)]
struct HashMemo(OnceLock<[u8; 32]>);

impl HashMemo {
    fn clear(&mut self) {
        self.0 = OnceLock::new();
    }
}

impl PartialEq for HashMemo {
    fn eq(&self, _: &Self) -> bool {
        true
    }
}

impl Eq for HashMemo {}

impl fmt::Debug for HashMemo {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("HashMemo")
    }
}

/// At most one base checkpoint per this many applies.
pub const CHECKPOINT_EVERY: u64 = 1024;

/// At most this many foreign and subsumed events (of another branch, or in an
/// unfinalised Merge's state) are held aside. A foreign event only matters if a later Merge
/// places it after itself, i.e. if it was created during the Merge's in-flight window, and a
/// subsumed one only if a concurrent lower Merge wins; both carry the highest stamps, so beyond
/// the cap the lowest-stamped held-aside events are dropped (`LogCounters::foreign_dropped`) and
/// the log no longer holds them. Keeping the highest stamps is order-independent: the held set
/// is always the cap's worth of highest-stamped such events ever inserted. Memory for another
/// branch therefore stays constant however long a split lasts.
pub const FOREIGN_HOLD_MAX: usize = 4096;

/// At most this many Merges whose events left the log (`Log::merge_skeletons`) stay inputs of the
/// concurrent-Merge rule, the highest-stamped kept.
pub const MERGE_SKELETONS_MAX: usize = 64;

/// Event identity `(origin, seq)`.
type EventId = (OriginId, u64);

/// A re-placement of a held event: `(id, old slot, new slot)`.
type Move = (EventId, Slot, Slot);

/// A fence and branch resolution (`Log::resolve_all`), before it is installed.
struct Resolved {
    seg_starts: Vec<SegStart>,
    /// One per segment; the last is the current one.
    segs: Vec<Resolution>,
    inert: BTreeSet<EventId>,
    branch: BranchRes,
}

/// The fence placement of a resolution, installed or not.
#[derive(Clone, Copy)]
struct FenceView<'a> {
    starts: &'a [SegStart],
    earlier: &'a [Resolution],
    current: &'a Resolution,
}

impl<'a> FenceView<'a> {
    fn res(&self, segment: usize) -> &'a Resolution {
        self.earlier.get(segment).unwrap_or(self.current)
    }

    /// The segment the base ends in: after the last folded start, else the first.
    fn governing(&self) -> &'a Resolution {
        self.res(self.starts.iter().filter(|s| s.folded).count())
    }

    /// Fence placement (§7.3 step C) in the event's own segment. (An effective branch fence is placed at its own key
    /// whatever this says, `BranchRes::place`.)
    fn natural(&self, e: &Event) -> Option<OrderKey> {
        self.res(segment_of(self.starts, e.origin, e.seq)).place(e)
    }
}

impl Resolved {
    fn view(&self) -> FenceView<'_> {
        let (current, earlier) = self.segs.split_last().expect("one segment at least");
        FenceView {
            starts: &self.seg_starts,
            earlier,
            current,
        }
    }
}

/// Result of re-placing every held event under a new resolution.
struct Replaced {
    moves: Vec<Move>,
    /// Minimum key whose event or inertness changed.
    min_changed: Option<OrderKey>,
    /// First held event (ascending id) that would land at or below the base; it is not moved.
    below_base: Option<EventId>,
}

/// Why a snapshot cannot be loaded (`Log::from_snapshot`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, thiserror::Error)]
pub enum LoadError {
    #[error("base_fences entry {0:?} is not an Exclude or Readmit")]
    NotFence(EventId),
    #[error("event {0:?} would be placed at or below the base frontier")]
    BelowBase(EventId),
    #[error("fence resolution contradicts the base for origin {origin:?}")]
    BaseConflict { origin: OriginId },
    /// Two events would share a key (equal stamps, never produced by a correct origin).
    #[error("event {0:?} would be placed at the key of another event")]
    KeyCollision(EventId),
    /// The base breaks an invariant `apply` keeps (`State::validate`): it was not produced by
    /// folding events, so nothing in it can be trusted.
    #[error("invalid base: {0}")]
    InvalidBase(InvalidState),
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum InsertOutcome {
    /// Placed at the end and applied.
    Applied,
    /// Placed before the last applied entry; depth = entries re-applied.
    Rewound {
        depth: u64,
    },
    /// Placed, but at/after the stall point (not applied yet).
    Held,
    /// Origin excluded and seq not covered by any effective Readmit (quarantined).
    Unplaced,
    Duplicate,
    /// Own key <= base_frontier and not a duplicate (never in a correct run unless divergent).
    BelowBase,
    /// Fence resolution now contradicts the compacted base.
    BaseConflict {
        origin: OriginId,
    },
    /// The event's key, or the new key of a held event the insert would re-place, equals the
    /// key of a different held event: two events carry the same stamp, which a correct origin
    /// never produces. Not inserted; the log is unchanged. The node treats it as a protocol
    /// violation by the sender and closes the link.
    KeyCollision,
    /// The event belongs to another branch (an origin outside this branch's side,
    /// beyond the Partition's cut). Held aside (bounded, `FOREIGN_HOLD_MAX`), never applied; a
    /// later Merge may place it.
    Foreign,
}

/// `cap` = stamp of the last placed entry with a stamp below `readmit.stamp` (or base_frontier
/// if none). The local frontier must not exceed it. A stamp below `readmit.stamp`, not just a
/// key below `readmit`: a readmit-keyed Readmit `(T, s)` shares its stamp T with entries
/// `(T, s')` on both sides, and a base frontier at T would leave those after it below the base.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct Stall {
    pub readmit: OrderKey,
    pub origin: OriginId,
    pub need_to: u64,
    pub cap: Stamp,
}

/// The first effective Merge (key order) whose side states are not all present. Nothing
/// at or after `merge` is applied until `Log::provide_blob` supplies `missing`. `cap` as for
/// [`Stall`]: the local frontier must not exceed it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct BlobStall {
    pub merge: OrderKey,
    pub missing: Vec<[u8; 32]>,
    pub cap: Stamp,
}

#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct LogCounters {
    pub rewinds: u64,
    pub rewound_events: u64,
    pub events_applied: u64,
    pub duplicates_dropped: u64,
    pub compactions: u64,
    pub excludes_applied: u64,
    pub readmits_applied: u64,
    pub inert_fences: u64,
    pub below_base: u64,
    pub base_conflicts: u64,
    /// Compactions whose fresh resolution differed from the cached one (§7.10.3). Always 0 unless
    /// the resolution is not compaction-stable after all.
    pub resolution_drift: u64,
    /// Inserts that returned `Foreign`.
    #[serde(default)]
    pub foreign: u64,
    /// Held-aside (foreign or subsumed) events dropped by the `FOREIGN_HOLD_MAX` bound.
    #[serde(default)]
    pub foreign_dropped: u64,
    /// Events placed as subsumed by an effective Merge (an insert returns `Duplicate`).
    #[serde(default)]
    pub subsumed: u64,
    /// Merges applied.
    #[serde(default)]
    pub merges_applied: u64,
    /// Branch fences skipped by apply because they are not effective.
    #[serde(default)]
    pub inert_branch_fences: u64,
    /// Applications of a service member's event its grant refused (`service::refusal`; counted again
    /// when a rewind re-applies it).
    #[serde(default)]
    pub service_refused: u64,
}

/// Internal data
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Log {
    base: State,
    base_frontier: Stamp,
    base_seq: BTreeMap<OriginId, u64>,
    entries: BTreeMap<OrderKey, Event>,
    unplaced: BTreeMap<(OriginId, u64), Event>,
    /// One byte string of events in the handover blob (`event_bytes`).
    #[serde(with = "crate::event_bytes::by_id")]
    archive: BTreeMap<(OriginId, u64), Event>,
    /// Placed (`Some(key)`) and unplaced (`None`) events. Not base-only or archived ones.
    index: BTreeMap<(OriginId, u64), Option<OrderKey>>,
    /// Every fence event (Exclude and Readmit) folded into the base, effective or inert
    /// (§7.10.3, §7.10.8). Append-only. Also the effective branch fences folded since
    /// (and including) the last folded Merge, which define the base's branch. Folding a Merge of
    /// two or more sides drops what lies before it (a new fence segment, `resolve.rs`).
    base_fences: BTreeMap<EventId, Event>,
    /// Fence resolution of the current (last) segment; without a Merge of two or more sides the only one (`resolve.rs`). Holds the stall.
    fences: Resolution,
    /// Where each later segment starts (effective Merges of two or more sides, key order).
    #[serde(default)]
    seg_starts: Vec<SegStart>,
    /// The resolutions of the segments before the current one (`seg_starts.len()` of them).
    #[serde(default)]
    seg_earlier: Vec<Resolution>,
    /// Inert fence events: held ones, plus `base_fences` with their latest status (each in its own segment).
    inert: BTreeSet<(OriginId, u64)>,
    /// This node's server; it decides which Partitions this log follows. `None` (until
    /// `with_own_server`): no held branch fence is effective.
    #[serde(default)]
    own: Option<ServerId>,
    /// The snapshot this log was loaded from, whose branch fences are judged as its provider judged them
    /// (`Log::from_snapshot_for`).
    #[serde(default)]
    follow: Option<Follow>,
    /// Branch resolution (`branch.rs`).
    #[serde(default)]
    branch: BranchRes,
    /// Foreign and subsumed events, held aside (at most `FOREIGN_HOLD_MAX`).
    #[serde(default)]
    aside: BTreeMap<EventId, Event>,
    /// Side states of held Merges, by `SideState::hash`.
    #[serde(default)]
    blobs: BTreeMap<[u8; 32], SideState>,
    /// Pointwise max of the cuts of every Merge folded into the base. Events at or below it that are
    /// not in the archive were subsumed, never held: they are not pruned (`pruned`).
    #[serde(default)]
    merge_cover: BTreeMap<OriginId, u64>,
    /// Merges that left the log (folded branch fences dropped when a later Merge folded, and held-aside
    /// Merges a folded Merge covered), kept only as inputs of the concurrent-Merge rule (`branch::valid_merges`).
    /// Which Merge wins among rivals depends on every earlier valid one: a rival that lost to a Merge folded and
    /// dropped since would otherwise turn valid again and beat a later Merge that descends from the winner
    /// (split-semantics.md). At most `MERGE_SKELETONS_MAX`.
    #[serde(default)]
    merge_skeletons: BTreeMap<EventId, Event>,
    /// Held Merges that arrived stamped at or below the base frontier ("late"): everything up to their stamp
    /// was final here when they came, so they cannot make an earlier-decided Merge lose. Such a Merge is valid only if
    /// it conflicts with no valid Merge that is not late and was decided when it came (`late_frontiers`), and it
    /// invalidates none of those (`branch::valid_merges`; split-semantics.md).
    #[serde(default)]
    late_merges: BTreeSet<EventId>,
    /// The base frontier when each late Merge arrived. Only Merges stamped at or below it were final then, so
    /// only those are kept from losing to it; a later-stamped rival was still undecided and the lower Merge wins as
    /// usual (`branch::valid_merges`). A late Merge
    /// without an entry (a log from an earlier build) keeps every Merge from losing to it.
    #[serde(default)]
    late_frontiers: BTreeMap<EventId, Stamp>,
    /// The history from genesis is gone: a final Merge pruned the archive, or the base came from a
    /// snapshot (`from_snapshot` with a non-empty `base_seq`).
    #[serde(default)]
    history_pruned: bool,
    current: State,
    /// The hash of `current`, once computed; cleared whenever `current` changes. Not encoded.
    #[serde(skip)]
    current_hash: HashMemo,
    applied_upto: Option<OrderKey>,
    /// State after applying that key. The base is the implicit checkpoint below all of them.
    checkpoints: BTreeMap<OrderKey, State>,
    /// Entries applied since the last checkpoint (or the base).
    since_checkpoint: u64,
    counters: LogCounters,
    /// Checkpoint interval; lowered by tests to exercise checkpoints with few events.
    #[cfg(test)]
    checkpoint_every: u64,
    /// `FOREIGN_HOLD_MAX`; lowered by tests.
    #[cfg(test)]
    aside_cap: usize,
}

impl Log {
    /// base_frontier = `Stamp::ZERO`, base_seq and base_fences empty.
    ///
    /// Panics if `base.excluded` is not empty: an exclusion needs its Exclude events
    /// (`from_snapshot`'s `base_fences`), or if `base` fails `State::validate`.
    pub fn new(base: State) -> Log {
        Log::from_snapshot(base, Stamp::ZERO, BTreeMap::new(), Vec::new(), Vec::new())
            .expect("a valid base without exclusions always loads")
    }

    /// Bulk load of a snapshot (§7.10.4): indexes every event not covered by `base_seq` (or
    /// already in `base_fences`), resolves once over `base_fences` and the held fences,
    /// rejects a resolution that contradicts the base, then places everything and applies forward
    /// from the base. There is no flip rule: there is no earlier status.
    ///
    /// Inserting the events one by one instead could raise a false `BaseConflict`: a folded
    /// Exclude may be inert only because of a held Exclude, and would flip when that arrives.
    ///
    /// The base is checked first (`State::validate`, `LoadError::InvalidBase`); its exclusions
    /// are checked against the fence resolution by the conflict check.
    ///
    /// `base_fences` may also hold folded branch fences (`Partition`, `Merge`); they are
    /// trusted as effective and define the base's branch. Rebuilding at a final Merge M is
    /// `from_snapshot(state after M, M.stamp, base_seq covering M's cut, [M], later events)`
    /// (what compacting past M leaves). Branch fences are only effective once the own server is
    /// known (`with_own_server`).
    pub fn from_snapshot(
        base: State,
        base_frontier: Stamp,
        base_seq: BTreeMap<OriginId, u64>,
        base_fences: Vec<Event>,
        events: Vec<Event>,
    ) -> Result<Log, LoadError> {
        Log::from_snapshot_up_to(
            rules::SUPPORTED_MAX_RULES,
            base,
            base_frontier,
            base_seq,
            base_fences,
            events,
        )
    }

    /// [`Log::from_snapshot`] validating the base with `State::validate_up_to(max_rules)`: a node running unreleased
    /// rules under its test-only `NodeConfig::allow_unreleased_rules` loads a snapshot of a network at those rules.
    pub fn from_snapshot_up_to(
        max_rules: u16,
        base: State,
        base_frontier: Stamp,
        base_seq: BTreeMap<OriginId, u64>,
        base_fences: Vec<Event>,
        events: Vec<Event>,
    ) -> Result<Log, LoadError> {
        base.validate_up_to(max_rules)
            .map_err(LoadError::InvalidBase)?;
        Log::load(
            None,
            None,
            base,
            base_frontier,
            base_seq,
            base_fences,
            events,
            (BTreeMap::new(), BTreeSet::new(), BTreeMap::new()),
        )
    }

    /// [`Log::from_snapshot_up_to`] followed by [`Log::with_own_server`] in one pass, for the snapshot `provider`
    /// served. Built without its own server first, the log had no effective branch fence: a held Merge that places
    /// events after itself (a snapshot taken before that Merge folded) did not, and those events stamped at or below
    /// the base frontier failed the load with `BelowBase` before the own server could make the Merge effective.
    ///
    /// With `provider` (a snapshot join or an adoption): every branch fence the snapshot holds is judged as
    /// the provider judged it ([`Follow`]), so the log follows the provider's branch and its state is the provider's.
    /// A restarted server's new incarnation was on none of the branches its old incarnation was on; judged for its
    /// own server, the log could follow the old incarnation's branch instead (a Partition leaving the old incarnation
    /// out stays inert there), and the snapshot's end hash did not match (`snapshot_mismatches`, P10 hard run seed
    /// 233). Fences that arrive later are judged for the own server.
    ///
    /// The snapshot does not carry which held Merges came late at the provider (`late_merges`). A held Merge that
    /// would make a folded one lose came late there, or the provider could not have folded that one: it is late here
    /// too (`branch::snapshot_late_merges`).
    #[allow(clippy::too_many_arguments)]
    pub fn from_snapshot_for(
        max_rules: u16,
        base: State,
        base_frontier: Stamp,
        base_seq: BTreeMap<OriginId, u64>,
        base_fences: Vec<Event>,
        events: Vec<Event>,
        own: ServerId,
        provider: Option<ServerId>,
    ) -> Result<Log, LoadError> {
        base.validate_up_to(max_rules)
            .map_err(LoadError::InvalidBase)?;
        let follow = provider.filter(|p| *p != own).map(|server| {
            let mut upto = base_seq.clone();
            for e in base_fences.iter().chain(&events) {
                let v = upto.entry(e.origin).or_insert(0);
                *v = (*v).max(e.seq);
            }
            Follow { server, upto }
        });
        let late = branch::snapshot_late_merges(&base_fences, &events, base_frontier);
        let late_frontiers = late.iter().map(|id| (*id, base_frontier)).collect();
        Log::load(
            Some(own),
            follow,
            base,
            base_frontier,
            base_seq,
            base_fences,
            events,
            (BTreeMap::new(), late, late_frontiers),
        )
    }

    /// Rule R without the history from genesis: this log rebuilt on an earlier base of its own (or of the
    /// snapshot it was loaded from), over `events`, every event it holds since that base. The base, its frontier, seq
    /// vector and folded fences are as that log had them, and `follow` the snapshot provider's judgement it had then;
    /// the own server and the Merges kept for the concurrent-Merge rule are this log's.
    #[allow(clippy::too_many_arguments)]
    pub fn rebuilt_on(
        &self,
        base: State,
        base_frontier: Stamp,
        base_seq: BTreeMap<OriginId, u64>,
        base_fences: Vec<Event>,
        follow: Option<Follow>,
        events: Vec<Event>,
    ) -> Result<Log, LoadError> {
        let mut log = Log::load(
            self.own,
            follow,
            base,
            base_frontier,
            base_seq,
            base_fences,
            events,
            (
                self.merge_skeletons.clone(),
                self.late_merges.clone(),
                self.late_frontiers.clone(),
            ),
        )?;
        log.history_pruned = true;
        log.counters = self.counters;
        Ok(log)
    }

    /// The snapshot whose branch fences this log judges as its provider did (`Log::from_snapshot_for`).
    pub fn follow(&self) -> Option<&Follow> {
        self.follow.as_ref()
    }

    /// Whether a held (not folded) branch fence is still judged as the snapshot provider judged it ([`Follow`]).
    /// This log's branch then rests on its provider's view, which a snapshot does not carry: a node that loaded
    /// one from this log would judge those fences as this node's server and could end up on another branch.
    pub fn judges_for_provider(&self) -> bool {
        let Some(fw) = &self.follow else {
            return false;
        };
        self.entries
            .values()
            .chain(self.unplaced.values())
            .chain(self.aside.values())
            .any(|e| e.is_branch_fence() && fw.upto.get(&e.origin).is_some_and(|&s| e.seq <= s))
    }

    /// The same log, following the branch of server `own`: placement is recomputed.
    /// A node sets this once, right after building or loading its log. The base is not validated again: this log
    /// already accepted it (`from_snapshot_up_to`).
    pub fn with_own_server(self, own: ServerId) -> Result<Log, LoadError> {
        let follow = self.follow.clone();
        self.reload(own, follow)
    }

    fn reload(self, own: ServerId, follow: Option<Follow>) -> Result<Log, LoadError> {
        let events = self.snapshot_events();
        let mut log = Log::load(
            Some(own),
            follow,
            self.base,
            self.base_frontier,
            self.base_seq,
            self.base_fences.into_values().collect(),
            events,
            (self.merge_skeletons, self.late_merges, self.late_frontiers),
        )?;
        log.archive = self.archive;
        log.history_pruned = self.history_pruned;
        for (o, c) in self.merge_cover {
            let v = log.merge_cover.entry(o).or_insert(0);
            *v = (*v).max(c);
        }
        log.blobs = self.blobs;
        log.retain_blobs();
        log.counters = self.counters;
        #[cfg(test)]
        {
            log.checkpoint_every = self.checkpoint_every;
            log.aside_cap = self.aside_cap;
            log.refresh();
        }
        Ok(log)
    }

    #[allow(clippy::too_many_arguments)]
    fn load(
        own: Option<ServerId>,
        follow: Option<Follow>,
        base: State,
        base_frontier: Stamp,
        base_seq: BTreeMap<OriginId, u64>,
        base_fences: Vec<Event>,
        events: Vec<Event>,
        // `merge_skeletons`, `late_merges` and `late_frontiers` carried over (`with_own_server`).
        (merge_skeletons, late_merges, late_frontiers): (
            BTreeMap<EventId, Event>,
            BTreeSet<EventId>,
            BTreeMap<EventId, Stamp>,
        ),
    ) -> Result<Log, LoadError> {
        let history_pruned = !base_seq.is_empty();
        // A decoded base carries no derived indexes: rebuild them once, so every state folded from it has them.
        let mut base = base;
        base.user_index.sync(&base.users);
        let mut log = Log {
            current: base.clone(),
            current_hash: HashMemo::default(),
            base,
            base_frontier,
            base_seq,
            entries: BTreeMap::new(),
            unplaced: BTreeMap::new(),
            archive: BTreeMap::new(),
            index: BTreeMap::new(),
            base_fences: BTreeMap::new(),
            fences: Resolution::default(),
            seg_starts: Vec::new(),
            seg_earlier: Vec::new(),
            inert: BTreeSet::new(),
            own,
            follow,
            branch: BranchRes::default(),
            aside: BTreeMap::new(),
            blobs: BTreeMap::new(),
            merge_cover: BTreeMap::new(),
            merge_skeletons,
            late_merges: BTreeSet::new(),
            late_frontiers: BTreeMap::new(),
            history_pruned,
            applied_upto: None,
            checkpoints: BTreeMap::new(),
            since_checkpoint: 0,
            counters: LogCounters::default(),
            #[cfg(test)]
            checkpoint_every: CHECKPOINT_EVERY,
            #[cfg(test)]
            aside_cap: FOREIGN_HOLD_MAX,
        };
        for e in base_fences {
            if !e.is_fence() && !e.is_branch_fence() {
                return Err(LoadError::NotFence(e.id()));
            }
            if let Payload::Merge { sides } = &e.payload {
                cover(&mut log.merge_cover, sides);
            }
            log.base_fences.insert(e.id(), e);
        }
        for e in events {
            let id = e.id();
            if log.holds(id.0, id.1) || log.base_fences.contains_key(&id) {
                continue;
            }
            if late_merges.contains(&id) {
                log.late_merges.insert(id);
                if let Some(&f) = late_frontiers.get(&id) {
                    log.late_frontiers.insert(id, f);
                }
            }
            // Staged as unplaced; `replacements` moves it to its slot.
            log.index.insert(id, None);
            log.unplaced.insert(id, e);
        }
        let resolved = log
            .resolve_all(None)
            .map_err(|origin| LoadError::BaseConflict { origin })?;
        if let Some(origin) = load_conflict(
            &log.base,
            &log.base_seq,
            &log.merge_cover,
            log.base_frontier,
            resolved.view().governing(),
        ) {
            return Err(LoadError::BaseConflict { origin });
        }
        let replaced = log.replacements(&resolved);
        if let Some(id) = replaced.below_base {
            return Err(LoadError::BelowBase(id));
        }
        if let Some(id) = log.collision(&replaced.moves, None) {
            return Err(LoadError::KeyCollision(id));
        }
        log.commit_moves(replaced.moves);
        log.install(resolved);
        log.evict_aside();
        log.fences.stall = log.compute_stall();
        log.apply_forward();
        Ok(log)
    }

    /// Test hook: re-settles after a test-only field changed.
    #[cfg(test)]
    fn refresh(&mut self) {
        self.evict_aside();
        self.restore_before(OrderKey::new(Stamp::ZERO, 0));
        self.apply_forward();
    }

    /// `Log::new` with a lower checkpoint interval.
    #[cfg(test)]
    #[cfg_attr(feature = "mutation-arrival-order", allow(dead_code))]
    pub(crate) fn with_checkpoint_every(base: State, every: u64) -> Log {
        let mut log = Log::new(base);
        log.checkpoint_every = every;
        log
    }

    #[cfg(test)]
    fn checkpoint_interval(&self) -> u64 {
        self.checkpoint_every
    }

    #[cfg(not(test))]
    fn checkpoint_interval(&self) -> u64 {
        CHECKPOINT_EVERY
    }

    /// Lowers `FOREIGN_HOLD_MAX` for this log.
    #[cfg(test)]
    #[cfg_attr(feature = "mutation-arrival-order", allow(dead_code))]
    pub(crate) fn set_aside_cap(&mut self, cap: usize) {
        self.aside_cap = cap;
        self.evict_aside();
    }

    #[cfg(test)]
    fn aside_limit(&self) -> usize {
        self.aside_cap
    }

    #[cfg(not(test))]
    fn aside_limit(&self) -> usize {
        FOREIGN_HOLD_MAX
    }

    pub fn insert(&mut self, event: Event) -> InsertOutcome {
        #[cfg(feature = "mutation-arrival-order")]
        {
            self.insert_arrival_order(event)
        }
        #[cfg(not(feature = "mutation-arrival-order"))]
        {
            self.insert_ordered(event)
        }
    }

    /// MUTATION: deliberate bug for the mutation check (feature `mutation-arrival-order`).
    /// Dedups, stores and applies in arrival order: no resolution, no rewind.
    #[cfg(feature = "mutation-arrival-order")]
    fn insert_arrival_order(&mut self, event: Event) -> InsertOutcome {
        let (origin, seq) = event.id();
        if self.contains(origin, seq) {
            self.counters.duplicates_dropped += 1;
            return InsertOutcome::Duplicate;
        }
        // MUTATION: applied immediately, whatever its position in the total order.
        self.current_hash.clear();
        apply(&mut self.current, &event);
        self.counters.events_applied += 1;
        let key = event.order_key();
        self.index.insert((origin, seq), Some(key));
        self.entries.insert(key, event);
        InsertOutcome::Applied
    }

    #[cfg_attr(feature = "mutation-arrival-order", allow(dead_code))]
    fn insert_ordered(&mut self, event: Event) -> InsertOutcome {
        let id = event.id();
        if self.holds(id.0, id.1) {
            self.counters.duplicates_dropped += 1;
            return InsertOutcome::Duplicate;
        }
        // Inserts that can change a resolution: fences re-resolve §7.3; branch fences re-resolve
        // the branch (`branch.rs`), and with it the fence segments (`resolve.rs`). Each re-places
        // every held event.
        let resolving = event.is_fence() || event.is_branch_fence();
        let mut changed: Option<OrderKey> = None;
        let mut new_res: Option<Resolved> = None;
        let own = if resolving {
            let resolved = match self.resolve_all(Some(&event)) {
                Ok(r) => r,
                Err(origin) => {
                    self.counters.base_conflicts += 1;
                    return InsertOutcome::BaseConflict { origin };
                }
            };
            if let Some(origin) = insert_conflict(
                &self.base_seq,
                &self.merge_cover,
                &self.base_fences,
                (self.view().governing(), &self.inert),
                (resolved.view().governing(), &resolved.inert),
            ) {
                self.counters.base_conflicts += 1;
                return InsertOutcome::BaseConflict { origin };
            }
            let natural = resolved.view().natural(&event);
            let Ok(own) = self.admit(resolved.branch.place(&event, natural)) else {
                self.counters.below_base += 1;
                return InsertOutcome::BelowBase;
            };
            let replaced = self.replacements(&resolved);
            if let Some((origin, _)) = replaced.below_base {
                self.counters.base_conflicts += 1;
                return InsertOutcome::BaseConflict { origin };
            }
            if self
                .collision(&replaced.moves, own.key().map(|k| (id, k)))
                .is_some()
            {
                return InsertOutcome::KeyCollision;
            }
            changed = replaced.min_changed;
            self.commit_moves(replaced.moves);
            new_res = Some(resolved);
            own
        } else {
            let natural = self.view().natural(&event);
            let Ok(own) = self.admit(self.branch.place(&event, natural)) else {
                self.counters.below_base += 1;
                return InsertOutcome::BelowBase;
            };
            if self.collision(&[], own.key().map(|k| (id, k))).is_some() {
                return InsertOutcome::KeyCollision;
            }
            own
        };
        let origin = event.origin;
        if self.arrives_late(&event) {
            self.late_merges.insert(id);
            self.late_frontiers.insert(id, self.base_frontier);
        }
        match own {
            Slot::Key(k) => {
                lower(&mut changed, Some(k));
                self.index.insert(id, Some(k));
                self.entries.insert(k, event);
            }
            Slot::Unplaced => {
                self.index.insert(id, None);
                self.unplaced.insert(id, event);
            }
            Slot::Foreign | Slot::Subsumed => {
                if own == Slot::Foreign {
                    self.counters.foreign += 1;
                } else {
                    self.counters.subsumed += 1;
                }
                self.index.insert(id, None);
                self.aside.insert(id, event);
            }
        }
        if let Some(resolved) = new_res {
            self.install(resolved);
        }
        self.evict_aside();
        // Only a resolving insert or the arrival of a stalled origin's event can move the stall;
        // any other placed entry before the Readmit only raises its cap.
        let stall_origin = self.fences.stall.map(|s| s.origin);
        if resolving || stall_origin == Some(origin) {
            self.fences.stall = self.compute_stall();
        } else if let (Some(st), Some(k)) = (self.fences.stall.as_mut(), own.key())
            && k.stamp < st.readmit.stamp
        {
            st.cap = st.cap.max(k.stamp);
        }
        let depth = self.settle(changed);
        match own {
            Slot::Key(k) if self.stop_key().is_some_and(|s| k >= s) => InsertOutcome::Held,
            Slot::Key(_) => match depth {
                Some(depth) => InsertOutcome::Rewound { depth },
                None => InsertOutcome::Applied,
            },
            Slot::Unplaced => InsertOutcome::Unplaced,
            Slot::Foreign => InsertOutcome::Foreign,
            Slot::Subsumed => InsertOutcome::Duplicate,
        }
    }

    /// Supplies a Merge's side state. Kept only if a held Merge references its hash
    /// (returns whether it was); a Merge stalled on it then applies.
    pub fn provide_blob(&mut self, blob: SideState) -> bool {
        let hash = blob.hash();
        if self.blobs.contains_key(&hash) || !self.referenced_blobs().contains(&hash) {
            return false;
        }
        let before = self.blob_stall_key();
        self.blobs.insert(hash, blob);
        if before.is_some() && before != self.blob_stall_key() {
            self.apply_forward();
        }
        true
    }

    /// The blob stall, if any.
    pub fn blob_stall(&self) -> Option<BlobStall> {
        let (merge, hashes) = self.blob_stall_merge()?;
        Some(BlobStall {
            merge,
            missing: hashes
                .iter()
                .filter(|h| !self.blobs.contains_key(*h))
                .copied()
                .collect(),
            cap: self.cap_below(merge.stamp),
        })
    }

    /// Hashes of side states held Merges reference that are not present yet.
    pub fn missing_blobs(&self) -> BTreeSet<[u8; 32]> {
        self.referenced_blobs()
            .into_iter()
            .filter(|h| !self.blobs.contains_key(h))
            .collect()
    }

    /// This log's own server (`with_own_server`).
    pub fn own_server(&self) -> Option<ServerId> {
        self.own
    }

    /// The servers of this log's branch after its last effective branch fence
    /// (`None`: never partitioned).
    pub fn branch_side(&self) -> Option<&BTreeSet<ServerId>> {
        self.branch.side.as_ref()
    }

    /// Foreign and subsumed events held aside.
    pub fn aside_len(&self) -> u64 {
        self.aside.len() as u64
    }

    /// The id of the last effective branch fence (`Partition` or `Merge`), folded or held: which branch
    /// this log follows. Every node of a branch reports the same id; `None` while no branch fence is effective
    /// (never partitioned).
    pub fn branch_id(&self) -> Option<(OriginId, u64)> {
        self.branch.eff.last().map(Eff::id)
    }

    /// `Some(n)` if every event of `origin` with `seq > n` is foreign on this branch (it never applies
    /// here unless a later Merge places it), `None` if none is. Delivery wants nothing of `origin` above `n`.
    pub fn foreign_above(&self, origin: OriginId) -> Option<u64> {
        self.branch.foreign_above(origin)
    }

    /// The highest order stamp at which the effect of the event stamped `stamp` can be in this branch's state: its
    /// own stamp, or the stamp of an effective Merge (folded or held) ordered after it that may take it in, either
    /// in a side state (the event is subsumed) or placed right after the Merge (`OrderKey::after_merge`). A node of
    /// this branch whose frontier reached the returned stamp has applied the event; a frontier that only reached the
    /// event's own stamp has not, while the Merge waits for its side states (`BlobStall`) or has not come yet.
    pub fn applied_by(&self, stamp: Stamp) -> Stamp {
        let origin = stamp.origin();
        self.branch
            .eff
            .iter()
            .filter_map(|f| match f {
                Eff::Merge {
                    key, servers, cut, ..
                } if key.stamp > stamp
                    && (servers.contains(&origin.server) || cut.contains_key(&origin)) =>
                {
                    Some(key.stamp)
                }
                _ => None,
            })
            .fold(stamp, Stamp::max)
    }

    /// Per origin, the highest seq subsumed by a held effective Merge (see [`Log::contains`]).
    pub fn subsumed(&self) -> &BTreeMap<OriginId, u64> {
        &self.branch.subsumed
    }

    /// A side state this log holds for a held Merge, by `SideState::hash`.
    pub fn blob(&self, hash: &[u8; 32]) -> Option<&SideState> {
        self.blobs.get(hash)
    }

    /// Every side state this log holds.
    pub fn blobs(&self) -> impl Iterator<Item = &SideState> {
        self.blobs.values()
    }

    /// Per origin, the highest seq `n` such that every seq up to `n` is in `state()`: covered by the base or a held
    /// effective Merge's cut, or placed and applied. Unlike [`Log::held_seq_vector`] it stops at events held but
    /// not applied (foreign, unplaced, or behind a stall), so `state()` is exactly the effect of these events: what a
    /// side state (`SideRef::cut`) of this log covers.
    pub fn applied_seq_vector(&self) -> BTreeMap<OriginId, u64> {
        let origins: BTreeSet<OriginId> = self
            .base_seq
            .keys()
            .copied()
            .chain(self.branch.subsumed.keys().copied())
            .chain(self.index.keys().map(|(o, _)| *o))
            .collect();
        let mut out = BTreeMap::new();
        for o in origins {
            let mut n = self
                .base_seq
                .get(&o)
                .copied()
                .unwrap_or(0)
                .max(self.branch.subsumed.get(&o).copied().unwrap_or(0));
            while self.is_applied(o, n + 1) {
                n += 1;
            }
            if n > 0 {
                out.insert(o, n);
            }
        }
        out
    }

    /// The effective branch fences (folded or held) a cut does not cover, `(origin, seq)` order. A
    /// `Partition` or `SideRef` whose cut leaves out one of them is not recognised as emitted on this branch (its cut
    /// must cover the fence that established the branch, and a later Merge descends from an earlier one only through
    /// its cuts). A node's own cut can leave one out when it holds the fence ahead of its origin's earlier events (a
    /// Merge inserted out of its origin's order, or a range a Merge that turned inert had subsumed), so it waits for
    /// them before it partitions or offers its side state (split-semantics.md).
    pub fn uncovered_fences(&self, cut: &BTreeMap<OriginId, u64>) -> Vec<(OriginId, u64)> {
        let mut out: Vec<(OriginId, u64)> = self
            .branch
            .eff
            .iter()
            .map(Eff::id)
            .filter(|(o, q)| cut.get(o).copied().unwrap_or(0) < *q)
            .collect();
        out.sort();
        out
    }

    /// What the cuts of this branch's held (not folded) effective `Partition`s cover and this log does not
    /// hold, as `(origin, seq)` up to which it is missing, in origin order. Such a Partition can be effective here
    /// before its emitter's past is: a node that never partitioned takes the first Partition holding its server,
    /// whichever fence that Partition's emitter had followed before (a restarted server that rejoined through a third
    /// branch, which relays none of that fence's origin's events), and a node that missed a Partition of its own
    /// branch follows the next one whose cut covers the fence it holds. These events are this branch's past: gap
    /// repair wants them, and [`Log::partition_cut`] keeps them in the past of a Partition of this node's own.
    pub fn unheld_partition_cuts(&self) -> Vec<(OriginId, u64)> {
        let held = self.held_seq_vector();
        let mut out: BTreeMap<OriginId, u64> = BTreeMap::new();
        for eff in &self.branch.eff[self.branch.folded.min(self.branch.eff.len())..] {
            if let Eff::Partition { cut, .. } = eff {
                for (o, c) in cut {
                    if held.get(o).copied().unwrap_or(0) < *c {
                        let v = out.entry(*o).or_insert(0);
                        *v = (*v).max(*c);
                    }
                }
            }
        }
        out.into_iter().collect()
    }

    /// The cut of a `Partition` this node emits now: [`Log::held_seq_vector`], raised to what the cuts of this
    /// branch's held effective `Partition`s cover ([`Log::unheld_partition_cuts`]). Those events are this branch's
    /// past whether or not this node holds them yet, so they stay in the past of the branch it partitions off. With
    /// the held vector alone the new Partition would make them foreign: a branch fence among them that arrives later
    /// is then effective here (it lies before the branch's fences and their cuts cover it) while its origin's events
    /// before it are foreign, and no cut of this node's state could ever cover it again (split-semantics.md, "A cut
    /// never leaves out its branch's past"). The cut is an upper bound on the branch's past, not a claim to hold it:
    /// events at or below it are on the branch and arrive by gap repair, as for any Partition.
    pub fn partition_cut(&self) -> BTreeMap<OriginId, u64> {
        let mut cut = self.held_seq_vector();
        for (o, c) in self.unheld_partition_cuts() {
            let v = cut.entry(o).or_insert(0);
            *v = (*v).max(c);
        }
        cut
    }

    /// The fence and branch resolution over everything held (plus `extra`, the event being inserted).
    ///
    /// 1. The branch (`branch.rs`).
    /// 2. The segments (`resolve.rs`), one per effective Merge of two or more sides plus the first, each
    ///    resolved over the fences of that segment or a later one that the branch up to the segment's end does not
    ///    hold aside (foreign or subsumed). A segment's input does not change when a later start becomes
    ///    effective, so placements before a Merge do not depend on the Merge. Each fence's inert status is its
    ///    status in its own segment. Without a start this is §7.3 over every fence, the branch aside.
    fn resolve_all(&self, extra: Option<&Event>) -> Result<Resolved, OriginId> {
        let extra_fence = extra.filter(|e| e.is_fence());
        let (all, all_inert) = resolve(self.candidates().chain(extra_fence));
        let branch = self.resolve_branch(extra)?;
        let fences: Vec<&Event> = self.candidates().chain(extra_fence).collect();
        let mut seg_starts = Vec::new();
        let mut ends = Vec::new();
        for (i, f) in branch.eff.iter().enumerate() {
            if let Eff::Merge { hashes, .. } = f
                && hashes.iter().collect::<BTreeSet<_>>().len() >= 2
                && let Some(start) = seg_start(&branch.eff, i, i < branch.folded)
            {
                seg_starts.push(start);
                ends.push(i);
            }
        }
        if branch.eff.is_empty() {
            return Ok(Resolved {
                seg_starts,
                segs: vec![all],
                inert: all_inert,
                branch,
            });
        }
        let mut segs = Vec::with_capacity(seg_starts.len() + 1);
        let mut inert = BTreeSet::new();
        for s in 0..=seg_starts.len() {
            let prefix = &branch.eff[..ends.get(s).copied().unwrap_or(branch.eff.len())];
            let inputs = fences.iter().copied().filter(|f| {
                segment_of(&seg_starts, f.origin, f.seq) >= s
                    && !matches!(
                        place_in(prefix, f, Some(f.order_key())),
                        Slot::Foreign | Slot::Subsumed
                    )
            });
            let (res, seg_inert) = resolve(inputs);
            inert.extend(
                seg_inert
                    .into_iter()
                    .filter(|(o, q)| segment_of(&seg_starts, *o, *q) == s),
            );
            segs.push(res);
        }
        Ok(Resolved {
            seg_starts,
            segs,
            inert,
            branch,
        })
    }

    /// The installed fence placement.
    fn view(&self) -> FenceView<'_> {
        FenceView {
            starts: &self.seg_starts,
            earlier: &self.seg_earlier,
            current: &self.fences,
        }
    }

    /// Installs a resolution (its stall is computed afterwards, `compute_stall`).
    fn install(&mut self, resolved: Resolved) {
        let Resolved {
            seg_starts,
            mut segs,
            inert,
            branch,
        } = resolved;
        let mut current = segs.pop().unwrap_or_default();
        current.stall = None;
        self.fences = current;
        self.seg_earlier = segs;
        self.seg_starts = seg_starts;
        self.inert = inert;
        self.set_branch(branch);
    }

    /// The input of branch resolution: the folded and held branch fences, plus `extra`, the event being inserted.
    fn branch_input<'a>(&'a self, extra: Option<&'a Event>) -> BranchInput<'a> {
        let held_events = || {
            self.entries
                .values()
                .chain(self.unplaced.values())
                .chain(self.aside.values())
                .chain(extra)
        };
        BranchInput {
            own: self.own,
            base_side: self.base.side.as_ref(),
            folded: self
                .base_fences
                .values()
                .filter(|e| e.is_branch_fence())
                .collect(),
            skeletons: self.merge_skeletons.values().collect(),
            late: self
                .late_merges
                .iter()
                .map(|id| (*id, self.late_frontiers.get(id).copied()))
                .chain(
                    extra
                        .filter(|e| self.arrives_late(e))
                        .map(|e| (e.id(), Some(self.base_frontier))),
                )
                .collect(),
            held: held_events()
                .filter(|e| e.is_branch_fence())
                .map(|e| (e, Some(e.order_key())))
                .collect(),
            follow: self.follow.as_ref(),
        }
    }

    /// The Merges that would beat a checkpoint this node took now with `cut` (a single-side `Merge` gets a stamp
    /// above every held one): held, folded or left valid Merges that are not effective here and that `cut` does not
    /// cover, with their servers. One whose servers overlap the checkpoint's side conflicts with it and wins. A
    /// query only: nothing in the log changes.
    pub fn checkpoint_rivals(
        &self,
        cut: &BTreeMap<OriginId, u64>,
    ) -> Vec<((OriginId, u64), BTreeSet<ServerId>)> {
        branch::checkpoint_rivals(&self.branch_input(None), &self.branch, cut)
    }

    /// Branch resolution over the folded and held branch fences (plus `extra`, the event being
    /// inserted), then the base check: a held effective fence whose cut is below a folded seq would
    /// make a folded event foreign or post-cut. Branch fences are placed at their own keys (an
    /// Exclude does not unplace them).
    fn resolve_branch(&self, extra: Option<&Event>) -> Result<BranchRes, OriginId> {
        let branch = resolve_branch(self.branch_input(extra))?;
        // A Partition does not change what a folded Merge's state holds (the seqs its cut covers) nor a folded
        // effective branch fence, which keeps its placement: only other folded events above both count. (A Partition
        // emitted before its emitter held a Merge, with an older cut, lands after that Merge: sim scenario
        // flapping_links, where folding the Merge turned it into a false base conflict.)
        let changes_folded = |o: &OriginId, folded: u64, cut: u64| {
            let lo = cut.max(self.merge_cover.get(o).copied().unwrap_or(0));
            (lo + 1..=folded).any(|q| {
                !self
                    .base_fences
                    .get(&(*o, q))
                    .is_some_and(Event::is_branch_fence)
            })
        };
        for f in branch.held_eff() {
            let hit = self.base_seq.iter().find(|(o, folded)| match f {
                Eff::Partition { side, cut, .. } => {
                    !side.contains(&o.server)
                        && changes_folded(o, **folded, cut.get(o).copied().unwrap_or(0))
                }
                Eff::Merge { cut, .. } => **folded > cut.get(o).copied().unwrap_or(0),
            });
            if let Some((o, _)) = hit {
                return Err(*o);
            }
        }
        Ok(branch)
    }

    /// Where a slot puts a held event: `Err(())` if it is a key at or below the base frontier.
    fn admit(&self, slot: Slot) -> Result<Slot, ()> {
        match slot {
            Slot::Key(k) if k.stamp <= self.base_frontier => Err(()),
            s => Ok(s),
        }
    }

    /// The first event (moves in order, then `new`, the event being inserted) whose target key
    /// would be taken once `moves` are committed: by an entry that stays where it is, or by an
    /// earlier target. Only reachable with two events of equal stamps (forged or duplicate).
    fn collision(&self, moves: &[Move], new: Option<(EventId, OrderKey)>) -> Option<EventId> {
        let vacated: BTreeSet<OrderKey> =
            moves.iter().filter_map(|(_, old, _)| old.key()).collect();
        let mut targets: BTreeSet<OrderKey> = BTreeSet::new();
        moves
            .iter()
            .filter_map(|(id, _, to)| to.key().map(|k| (*id, k)))
            .chain(new)
            .find(|(_, k)| {
                (self.entries.contains_key(k) && !vacated.contains(k)) || !targets.insert(*k)
            })
            .map(|(id, _)| id)
    }

    fn held_fences(&self) -> impl Iterator<Item = &Event> {
        self.entries
            .values()
            .chain(self.unplaced.values())
            .chain(self.aside.values())
            .filter(|e| e.is_fence())
    }

    /// Input of `resolve`: every fence event ever held, folded or not.
    fn candidates(&self) -> impl Iterator<Item = &Event> {
        self.base_fences
            .values()
            .filter(|e| e.is_fence())
            .chain(self.held_fences())
    }

    fn held_event(&self, id: &EventId, at: Option<OrderKey>) -> Option<&Event> {
        match at {
            Some(k) => self.entries.get(&k),
            None => self.unplaced.get(id).or_else(|| self.aside.get(id)),
        }
    }

    /// Current slot of a held event; foreign and subsumed events (both held aside) are reported
    /// as `Foreign`, and a move between the two only relabels them.
    fn slot_of(&self, id: &EventId, at: Option<OrderKey>) -> Slot {
        match at {
            Some(k) => Slot::Key(k),
            None if self.unplaced.contains_key(id) => Slot::Unplaced,
            None => Slot::Foreign,
        }
    }

    /// Skipped by apply: an inert fence (§7.3) or a branch fence that is not effective.
    fn is_inert(&self, id: &EventId) -> bool {
        self.inert.contains(id) || self.branch.inert.contains(id)
    }

    /// Re-places every held event under `res` and `branch`. An event that would land at or below
    /// the base is reported in `below_base` and left where it is.
    fn replacements(&self, resolved: &Resolved) -> Replaced {
        let (view, inert, branch) = (resolved.view(), &resolved.inert, &resolved.branch);
        let mut out = Replaced {
            moves: Vec::new(),
            min_changed: None,
            below_base: None,
        };
        for (id, at) in &self.index {
            let Some(e) = self.held_event(id, *at) else {
                continue;
            };
            let old = self.slot_of(id, *at);
            let Ok(mut new) = self.admit(branch.place(e, view.natural(e))) else {
                out.below_base.get_or_insert(*id);
                continue;
            };
            if new == Slot::Subsumed {
                // Held aside like a foreign event.
                new = Slot::Foreign;
            }
            let inert_changed =
                self.is_inert(id) != (inert.contains(id) || branch.inert.contains(id));
            if new != old || inert_changed {
                lower(&mut out.min_changed, old.key());
                lower(&mut out.min_changed, new.key());
            }
            if new != old {
                out.moves.push((*id, old, new));
            }
        }
        out
    }

    fn commit_moves(&mut self, moves: Vec<Move>) {
        let mut taken = Vec::with_capacity(moves.len());
        for (id, old, new) in moves {
            let e = match old {
                Slot::Key(k) => self.entries.remove(&k),
                Slot::Unplaced => self.unplaced.remove(&id),
                Slot::Foreign | Slot::Subsumed => self.aside.remove(&id),
            };
            if let Some(e) = e {
                taken.push((id, new, e));
            }
        }
        for (id, new, e) in taken {
            let prev = match new {
                Slot::Key(k) => self.entries.insert(k, e),
                Slot::Unplaced => self.unplaced.insert(id, e),
                Slot::Foreign | Slot::Subsumed => self.aside.insert(id, e),
            };
            debug_assert!(prev.is_none(), "re-placement of {id:?} overwrote an event");
            self.index.insert(id, new.key());
        }
    }

    /// Drops the lowest-stamped held-aside events beyond the bound (`FOREIGN_HOLD_MAX`).
    fn evict_aside(&mut self) {
        let cap = self.aside_limit();
        if self.aside.len() <= cap {
            return;
        }
        let mut by_stamp: Vec<(Stamp, EventId)> =
            self.aside.values().map(|e| (e.stamp, e.id())).collect();
        by_stamp.sort();
        let excess = by_stamp.len() - cap;
        for (_, id) in by_stamp.into_iter().take(excess) {
            self.aside.remove(&id);
            self.index.remove(&id);
            self.branch.inert.remove(&id);
            self.late_merges.remove(&id);
            self.late_frontiers.remove(&id);
            self.counters.foreign_dropped += 1;
        }
    }

    /// Installs a branch resolution computed before `commit_moves`: inert fences the moves
    /// dropped (subsumed) are no longer held.
    fn set_branch(&mut self, mut branch: BranchRes) {
        branch.inert.retain(|id| self.index.contains_key(id));
        let index = &self.index;
        self.late_merges.retain(|id| index.contains_key(id));
        let late = &self.late_merges;
        self.late_frontiers.retain(|id, _| late.contains(id));
        self.branch = branch;
    }

    /// Hashes referenced by held Merge events.
    fn referenced_blobs(&self) -> BTreeSet<[u8; 32]> {
        self.entries
            .values()
            .chain(self.unplaced.values())
            .chain(self.aside.values())
            .filter_map(|e| match &e.payload {
                Payload::Merge { sides } => Some(sides.iter().map(|r| r.hash)),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// Drops side states no held Merge references.
    fn retain_blobs(&mut self) {
        let referenced = self.referenced_blobs();
        self.blobs.retain(|h, _| referenced.contains(h));
    }

    /// The first held effective Merge (key order) with a side state not present.
    fn blob_stall_merge(&self) -> Option<(OrderKey, &[[u8; 32]])> {
        self.branch.held_eff().iter().find_map(|f| match f {
            Eff::Merge { key, hashes, .. }
                if hashes.iter().any(|h| !self.blobs.contains_key(h)) =>
            {
                Some((*key, hashes.as_slice()))
            }
            _ => None,
        })
    }

    fn blob_stall_key(&self) -> Option<OrderKey> {
        self.blob_stall_merge().map(|(k, _)| k)
    }

    /// Nothing at or after this key is applied: the Readmit stall or the blob stall, whichever
    /// comes first.
    fn stop_key(&self) -> Option<OrderKey> {
        match (self.fences.stall.map(|s| s.readmit), self.blob_stall_key()) {
            (Some(a), Some(b)) => Some(a.min(b)),
            (a, b) => a.or(b),
        }
    }

    /// Stamp of the last placed entry with a stamp below `stamp`, or the base frontier.
    fn cap_below(&self, stamp: Stamp) -> Stamp {
        self.entries
            .range(..OrderKey::new(stamp, 0))
            .next_back()
            .map_or(self.base_frontier, |(k, _)| k.stamp)
    }

    /// Brings `current` up to date after placements changed at or after `changed`: rewinds when
    /// the change (or a new stall) lies at or before the last applied entry, then applies forward
    /// up to the stall. Returns the rewind depth if a checkpoint was restored.
    fn settle(&mut self, changed: Option<OrderKey>) -> Option<u64> {
        let stall_key = self.stop_key();
        let applied = self.applied_upto;
        let mut rewind_to = match (changed, applied) {
            (Some(p), Some(a)) if p <= a => Some(p),
            _ => None,
        };
        if let (Some(s), Some(a)) = (stall_key, applied)
            && a >= s
        {
            rewind_to = Some(rewind_to.map_or(s, |p| p.min(s)));
        }
        let Some(p) = rewind_to else {
            self.apply_forward();
            return None;
        };
        self.restore_before(p);
        let depth = self.apply_forward();
        self.counters.rewinds += 1;
        self.counters.rewound_events += depth;
        Some(depth)
    }

    /// Restores the greatest checkpoint with key < `p`, or the base, and drops later checkpoints.
    fn restore_before(&mut self, p: OrderKey) {
        let restored = self
            .checkpoints
            .range(..p)
            .next_back()
            .map(|(k, s)| (*k, s.clone()));
        self.checkpoints.split_off(&p);
        self.current_hash.clear();
        match restored {
            Some((k, s)) => {
                self.current = s;
                self.applied_upto = Some(k);
            }
            None => {
                self.current = self.base.clone();
                self.applied_upto = None;
            }
        }
        self.since_checkpoint = 0;
    }

    /// Applies every entry after `applied_upto` and before the stall (Readmit or blob). Returns
    /// the count. A checkpoint is taken right after every Merge: its state does not depend on
    /// anything before it, so a rewind to after a Merge never replays the branch before it.
    fn apply_forward(&mut self) -> u64 {
        let stall_key = self.stop_key();
        if let (Some(a), Some(s)) = (self.applied_upto, stall_key)
            && a >= s
        {
            return 0;
        }
        let every = self.checkpoint_interval();
        let Log {
            entries,
            inert,
            branch,
            blobs,
            current,
            current_hash,
            applied_upto,
            checkpoints,
            since_checkpoint,
            counters,
            ..
        } = self;
        let from = applied_upto.map_or(Bound::Unbounded, Bound::Excluded);
        let upper = stall_key.map_or(Bound::Unbounded, Bound::Excluded);
        let mut n = 0;
        for (k, e) in entries.range((from, upper)) {
            current_hash.clear();
            let mut merged = false;
            if inert.contains(&e.id()) {
                counters.inert_fences += 1;
            } else if branch.inert.contains(&e.id()) {
                counters.inert_branch_fences += 1;
            } else {
                if crate::service::refusal(current, e).is_some() {
                    counters.service_refused += 1;
                }
                // Every blob of an effective Merge before the blob stall is present.
                let applied = apply_with(current, e, blobs);
                debug_assert!(
                    applied.is_ok(),
                    "Merge {:?} applied without its blobs",
                    e.id()
                );
                counters.events_applied += 1;
                match e.payload {
                    Payload::Exclude { .. } => counters.excludes_applied += 1,
                    Payload::Readmit { .. } => counters.readmits_applied += 1,
                    Payload::Merge { .. } if applied.is_ok() => {
                        counters.merges_applied += 1;
                        merged = true;
                    }
                    _ => {}
                }
            }
            *applied_upto = Some(*k);
            n += 1;
            *since_checkpoint += 1;
            if *since_checkpoint >= every || merged {
                checkpoints.insert(*k, current.clone());
                *since_checkpoint = 0;
            }
        }
        n
    }

    /// `state` with `e` applied as the log applies it (inert fences skipped, Merges with blobs).
    fn apply_entry(&self, state: &mut State, e: &Event) {
        if !self.is_inert(&e.id()) {
            let _ = apply_with(state, e, &self.blobs);
        }
    }

    /// §7.3 "Stall": the first effective Readmit, in key order, with a covered event not held.
    /// Each segment's Readmits in that segment only.
    fn compute_stall(&self) -> Option<Stall> {
        let mut first: Option<(OrderKey, OriginId, u64)> = None;
        let view = self.view();
        let segments = (0..=self.seg_starts.len()).map(|i| (i, view.res(i)));
        for (i, (x, rs)) in segments.flat_map(|(i, r)| r.readmits.iter().map(move |xr| (i, xr))) {
            let res = view.res(i);
            let cutoff = res.closed.get(x).copied().unwrap_or(0);
            let mut lo = cutoff;
            for (_, to, rid) in rs {
                if *to <= lo {
                    continue;
                }
                if segment_of(&self.seg_starts, rid.0, rid.1) == i
                    && let Some(Some(rkey)) = self.index.get(rid)
                    && first.is_none_or(|(k, _, _)| *rkey < k)
                    && self.missing(*x, lo, *to)
                {
                    first = Some((*rkey, *x, *to));
                }
                lo = *to;
            }
        }
        first.map(|(readmit, origin, need_to)| Stall {
            readmit,
            origin,
            need_to,
            cap: self.cap_below(readmit.stamp),
        })
    }

    /// Whether some seq in `(lo, hi]` of `origin` is not held. A seq a held effective Merge
    /// subsumes is in its state; it is not missing (delivery never fetches it).
    ///
    /// A seq that is foreign here (beyond an effective Partition's cut for an origin outside the side) never
    /// applies on this branch, so it is not missing either: delivery never fetches it.
    fn missing(&self, origin: OriginId, lo: u64, hi: u64) -> bool {
        let hi = self
            .branch
            .foreign_above(origin)
            .map_or(hi, |limit| hi.min(limit));
        let start = lo
            .max(self.base_seq.get(&origin).copied().unwrap_or(0))
            .max(self.branch.subsumed.get(&origin).copied().unwrap_or(0));
        if start >= hi {
            return false;
        }
        let mut held = self.index.range((origin, start + 1)..=(origin, hi)).count() as u64;
        // A branch fence folded into the base above its origin's `base_seq` (folded branch fences need not be
        // contiguous with their origin's base) is held too, as `Log::holds` counts it. Counted missing, a Readmit of
        // the events before a dead incarnation's own Partition (folded) would stall the log for good.
        held += self
            .base_fences
            .range((origin, start + 1)..=(origin, hi))
            .filter(|(id, _)| !self.index.contains_key(id))
            .count() as u64;
        held < hi - start
    }

    /// base_seq coverage, placed, unplaced, foreign (held aside) or archive, or
    /// subsumed by a held effective Merge.
    ///
    /// Base coverage is `seq <= base_seq[origin]`: it assumes contiguous delivery per origin
    /// (delivery hands the log an origin's events in seq order with no gaps below a folded one),
    /// so every seq up to the highest folded one was held and folded. This also covers the
    /// fences kept in `base_fences`. Subsumed coverage is `seq <= cut[origin]` of a held
    /// effective Merge: those events are in its state, so delivery need not fetch them (the log
    /// still keeps any that arrive, until the Merge is final). If that Merge later becomes inert
    /// (a concurrent lower Merge arrives), the range is no longer covered and the node fetches
    /// what it lacks.
    pub fn contains(&self, origin: OriginId, seq: u64) -> bool {
        self.holds(origin, seq) || self.branch.subsumed.get(&origin).is_some_and(|s| seq <= *s)
    }

    /// base_seq coverage, placed, unplaced, held aside or archive: what `insert` dedups against.
    fn holds(&self, origin: OriginId, seq: u64) -> bool {
        self.base_seq.get(&origin).is_some_and(|s| seq <= *s)
            || self.index.contains_key(&(origin, seq))
            || self.archive.contains_key(&(origin, seq))
            || self.base_fences.contains_key(&(origin, seq))
    }

    /// True if the event's effect is in `state()`: covered by `base_seq` (folded into the base),
    /// or placed at or below `applied_upto`. Unplaced events, events held behind a stalled
    /// Readmit and unknown events are not applied.
    pub fn is_applied(&self, origin: OriginId, seq: u64) -> bool {
        if self.base_seq.get(&origin).is_some_and(|s| seq <= *s) {
            return true;
        }
        // A folded effective branch fence not yet contiguous with its origin's base.
        if self
            .base_fences
            .get(&(origin, seq))
            .is_some_and(Event::is_branch_fence)
        {
            return true;
        }
        match (self.index.get(&(origin, seq)), self.applied_upto) {
            (Some(Some(key)), Some(upto)) => *key <= upto,
            _ => false,
        }
    }

    /// Placed, unplaced or archive (not base-only).
    pub fn get(&self, origin: OriginId, seq: u64) -> Option<&Event> {
        let id = (origin, seq);
        match self.index.get(&id) {
            Some(at) => self.held_event(&id, *at),
            None => self.archive.get(&id),
        }
    }

    /// State after the last applied entry.
    pub fn state(&self) -> &State {
        &self.current
    }

    /// `state().hash()`, computed once per change of the state: repeated reads of an unchanged state (every beacon,
    /// every status poll) cost nothing.
    pub fn hash(&self) -> [u8; 32] {
        *self.current_hash.0.get_or_init(|| self.current.hash())
    }

    /// Brings the states' derived indexes (`State::user_index`) back in step with their users where they fell behind:
    /// a log decoded from a handover blob carries none. Cheap when they are in step (a size check per state).
    pub fn sync_derived(&mut self) {
        let states = [&mut self.base, &mut self.current]
            .into_iter()
            .chain(self.checkpoints.values_mut());
        for st in states {
            st.user_index.sync(&st.users);
        }
    }

    pub fn base_state(&self) -> &State {
        &self.base
    }

    pub fn base_frontier(&self) -> Stamp {
        self.base_frontier
    }

    pub fn base_seq(&self) -> &BTreeMap<OriginId, u64> {
        &self.base_seq
    }

    /// Contiguous held, including base coverage and Merge-subsumed coverage.
    pub fn held_seq_vector(&self) -> BTreeMap<OriginId, u64> {
        let origins: BTreeSet<OriginId> = self
            .base_seq
            .keys()
            .copied()
            .chain(self.branch.subsumed.keys().copied())
            .chain(self.index.keys().map(|(o, _)| *o))
            .chain(self.archive.keys().map(|(o, _)| *o))
            .collect();
        let mut out = BTreeMap::new();
        for o in origins {
            let mut n = self
                .base_seq
                .get(&o)
                .copied()
                .unwrap_or(0)
                .max(self.branch.subsumed.get(&o).copied().unwrap_or(0));
            for (_, s) in self
                .index
                .range((o, n + 1)..=(o, u64::MAX))
                .map(|(id, _)| id)
            {
                if *s != n + 1 {
                    break;
                }
                n = *s;
            }
            while self.archive.contains_key(&(o, n + 1))
                || self.base_fences.contains_key(&(o, n + 1))
            {
                n += 1;
            }
            if n > 0 {
                out.insert(o, n);
            }
        }
        out
    }

    /// Highest seq per origin no longer servable. A seq at or below the cut of a folded Merge counts
    /// as servable: if it is not archived, the Merge subsumed it and no node needs it (each takes the Merge).
    pub fn pruned(&self) -> BTreeMap<OriginId, u64> {
        let mut out = BTreeMap::new();
        for (o, top) in &self.base_seq {
            let covered = self.merge_cover.get(o).copied().unwrap_or(0);
            let mut p = *top;
            while p > covered && self.archive.contains_key(&(*o, p)) {
                p -= 1;
            }
            if p > covered {
                out.insert(*o, p);
            }
        }
        out
    }

    /// Per origin, the highest seq this node can no longer replay as an event although it is part of its state:
    /// [`Log::pruned`] plus what a folded Merge covers and the archive dropped, and what a held effective
    /// Merge subsumes that this node never held (another side's split-era events: their effect is in that side's
    /// state only). A peer holding less of an origin cannot catch up by replay from this node and joins by snapshot.
    /// Empty while the history is complete and no held Merge subsumes events this node lacks.
    pub fn horizon(&self) -> BTreeMap<OriginId, u64> {
        let mut out = BTreeMap::new();
        for (o, top) in &self.base_seq {
            let mut p = *top;
            while p > 0
                && (self.archive.contains_key(&(*o, p)) || self.base_fences.contains_key(&(*o, p)))
            {
                p -= 1;
            }
            if p > 0 {
                out.insert(*o, p);
            }
        }
        // "Lost Merge input" (split-semantics.md): a server whose old incarnation was alone on its side restarts
        // empty; nobody can replay that side's history to it, and the Merge is never effective on a log that did
        // not follow one of its sides, so it has to join by snapshot.
        for (o, cover) in &self.branch.subsumed {
            let mut p = *cover;
            while p > self.base_seq.get(o).copied().unwrap_or(0) && self.get(*o, p).is_some() {
                p -= 1;
            }
            if p > self.base_seq.get(o).copied().unwrap_or(0) {
                let v = out.entry(*o).or_insert(0);
                *v = (*v).max(p);
            }
        }
        out
    }

    /// Every event since genesis is still held (placed, unplaced, aside or archived) or subsumed by a folded Merge
    /// whose own history is held: a rebuild from genesis over [`Log::all_events`] gives this log's state (rule R).
    /// False once a final Merge pruned the archive or the base came from a snapshot.
    pub fn history_complete(&self) -> bool {
        !self.history_pruned && self.pruned().is_empty()
    }

    /// Hashes of the side states the held (not yet folded) Merges reference, present or not.
    pub fn referenced_blob_hashes(&self) -> BTreeSet<[u8; 32]> {
        self.referenced_blobs()
    }

    /// Hashes of the side states of the folded Merge that defines the base's branch (if any).
    /// keeps them servable: a node that joined the branch by snapshot from outside its side is not counted for W,
    /// so the Merge can be final before it applied it.
    pub fn base_merge_hashes(&self) -> Vec<[u8; 32]> {
        self.base_fences
            .values()
            .filter_map(|e| match &e.payload {
                Payload::Merge { sides } => Some(sides.iter().map(|r| r.hash)),
                _ => None,
            })
            .flatten()
            .collect()
    }

    /// The stamp of the first effective Merge held at or below `watermark`: compacting to it folds that Merge, and
    /// with it prunes the history its cut covers.
    pub fn first_merge_below(&self, watermark: Stamp) -> Option<Stamp> {
        self.entries
            .iter()
            .take_while(|(k, _)| k.stamp <= watermark)
            .find(|(_, e)| {
                matches!(e.payload, Payload::Merge { .. }) && !self.branch.inert.contains(&e.id())
            })
            .map(|(k, _)| k.stamp)
    }

    /// An effective Merge is held, not yet folded (it is not final).
    pub fn holds_effective_merge(&self) -> bool {
        self.branch
            .held_eff()
            .iter()
            .any(|f| matches!(f, Eff::Merge { .. }))
    }

    pub fn stall(&self) -> Option<Stall> {
        self.fences.stall
    }

    /// max(cutoff, max to_seq of effective Readmits, folded or held); 0 if not excluded.
    pub fn readmit_horizon(&self, origin: OriginId) -> u64 {
        let Some(cutoff) = self.fences.closed.get(&origin) else {
            return 0;
        };
        let log_max = self
            .fences
            .readmits
            .get(&origin)
            .and_then(|rs| rs.iter().map(|(_, to, _)| *to).max())
            .unwrap_or(0);
        (*cutoff).max(log_max)
    }

    pub fn effective_cutoff(&self, origin: OriginId) -> Option<u64> {
        self.fences.closed.get(&origin).copied()
    }

    /// Every fence folded into the base, ascending `(origin, seq)` (`SnapshotData.base_fences`).
    pub fn base_fences(&self) -> Vec<Event> {
        self.base_fences.values().cloned().collect()
    }

    /// Number of fences folded into the base (diagnostics, §7.10.5).
    pub fn base_fences_len(&self) -> u64 {
        self.base_fences.len() as u64
    }

    /// Folds placed entries with key.stamp <= watermark and key < stall.readmit into the base.
    /// With archive = true the folded events go to the archive instead of being dropped.
    /// No-op if watermark <= base_frontier. Takes a base checkpoint. Returns events folded.
    /// Folded fences are also kept in `base_fences` (and archived too with archive = true).
    ///
    /// The new base frontier is the watermark, except that it never reaches a stalled Readmit:
    /// with a stall and `watermark >= stall.readmit.stamp` it is clamped to `stall.cap`. This is
    /// defensive: a node never asks for it, since `W <= F_m <= stall.cap` (§6.1), but tests
    /// compact at arbitrary watermarks. The same holds for a blob-stalled Merge (`BlobStall`).
    ///
    /// Folding an effective Merge M is the rebuild at M. The branch log before M goes,
    /// `base_seq` rises to M's cut (subsumed events are covered from then on), the branch fences
    /// folded before M leave `base_fences` (M alone defines the base's branch), and side states
    /// no held Merge references are dropped. The archive drops every event M's cut
    /// covers (a final Merge is a prune horizon, see [`Log::horizon`]).
    pub fn compact(&mut self, watermark: Stamp, archive: bool) -> u64 {
        #[cfg(feature = "mutation-arrival-order")]
        {
            // MUTATION: compaction only counts.
            let _ = (watermark, archive);
            self.counters.compactions += 1;
            0
        }
        #[cfg(not(feature = "mutation-arrival-order"))]
        {
            self.compact_ordered(watermark, archive, None)
        }
    }

    /// [`Log::compact`], also returning the entries it folded into the base, in order: the events that just became
    /// final (fences and inert entries included; the base state is what applying the effective ones gave). Service
    /// members (service-members.md, `Node::set_final_events`) follow the final history with it.
    pub fn compact_final(&mut self, watermark: Stamp, archive: bool) -> Vec<Event> {
        let mut folded = Vec::new();
        #[cfg(not(feature = "mutation-arrival-order"))]
        self.compact_ordered(watermark, archive, Some(&mut folded));
        #[cfg(feature = "mutation-arrival-order")]
        let _ = (watermark, archive);
        folded
    }

    #[cfg_attr(feature = "mutation-arrival-order", allow(dead_code))]
    fn compact_ordered(
        &mut self,
        watermark: Stamp,
        archive: bool,
        mut collect: Option<&mut Vec<Event>>,
    ) -> u64 {
        if watermark <= self.base_frontier {
            return 0;
        }
        let stall_key = self.stop_key();
        let frontier = match stall_key {
            Some(s) if watermark >= s.stamp => self.cap_below(s.stamp).max(self.base_frontier),
            _ => watermark,
        };
        let folded: Vec<OrderKey> = self
            .entries
            .keys()
            .take_while(|k| k.stamp <= frontier && stall_key.is_none_or(|s| **k < s))
            .copied()
            .collect();
        self.counters.compactions += 1;
        self.base_frontier = self.base_frontier.max(frontier);
        let Some(last) = folded.last().copied() else {
            return 0;
        };

        // The new base is the state right after `last` (every folded entry is applied).
        let new_base = if self.applied_upto == Some(last) {
            self.current.clone()
        } else {
            let (mut s, from) = match self.checkpoints.range(..=last).next_back() {
                Some((k, s)) => (s.clone(), Bound::Excluded(*k)),
                None => (self.base.clone(), Bound::Unbounded),
            };
            for e in self
                .entries
                .range((from, Bound::Included(last)))
                .map(|(_, e)| e)
            {
                self.apply_entry(&mut s, e);
            }
            s
        };
        self.base = new_base;
        let mut folded_fence = false;
        let mut folded_merge = false;
        // Folded branch fences, whose own seq need not be contiguous with their origin's base.
        let mut branch_ids: Vec<EventId> = Vec::new();
        for k in &folded {
            let Some(e) = self.entries.remove(k) else {
                continue;
            };
            if let Some(out) = collect.as_deref_mut() {
                out.push(e.clone());
            }
            let id = e.id();
            self.index.remove(&id);
            if e.is_branch_fence() {
                // A branch fence is placed even when earlier events of its origin are foreign here: a Merge
                // usually comes from another branch, out of its origin's order, and a later own Partition with
                // an older cut makes the events before an effective one foreign. So its seq alone does not say
                // that every earlier one was folded: it raises `base_seq` only when contiguous (below), and
                // `base_fences` (and the archive) hold it meanwhile.
                branch_ids.push(id);
            } else {
                let top = self.base_seq.entry(id.0).or_insert(0);
                *top = (*top).max(id.1);
            }
            if e.is_fence() {
                // Stays a resolution input and keeps its inert status (§7.10.2, §7.10.8).
                folded_fence = true;
                if archive {
                    self.archive.insert(id, e.clone());
                }
                self.base_fences.insert(id, e);
            } else if e.is_branch_fence() && !self.branch.inert.contains(&id) {
                // An effective branch fence defines the base's branch from now on.
                folded_fence = true;
                if let Payload::Merge { sides } = &e.payload {
                    folded_merge = true;
                    let dropped: Vec<EventId> = self
                        .base_fences
                        .iter()
                        .filter(|(_, f)| f.is_branch_fence())
                        .map(|(id, _)| *id)
                        .collect();
                    for id in dropped {
                        if let Some(f) = self.base_fences.remove(&id) {
                            self.keep_skeleton(f);
                        }
                    }
                    // A Merge of two or more sides starts a fence segment (`resolve.rs`): the fences before it
                    // place nothing any more (the base is its state), so they leave the resolution input.
                    if sides.iter().map(|r| r.hash).collect::<BTreeSet<_>>().len() >= 2 {
                        let at = self.branch.eff.iter().position(|f| f.id() == id);
                        let start = at
                            .and_then(|i| seg_start(&self.branch.eff, i, true))
                            .unwrap_or_else(|| SegStart {
                                servers: sides
                                    .iter()
                                    .flat_map(|r| r.side.iter().copied())
                                    .collect(),
                                cut: {
                                    let mut c = BTreeMap::new();
                                    cover(&mut c, sides);
                                    c
                                },
                                folded: true,
                                joined: Vec::new(),
                            });
                        let gone: Vec<EventId> = self
                            .base_fences
                            .keys()
                            .filter(|(o, q)| !start.after(*o, *q))
                            .copied()
                            .collect();
                        for id in gone {
                            self.base_fences.remove(&id);
                            self.inert.remove(&id);
                        }
                    }
                    for (o, c) in sides.iter().flat_map(|r| r.cut.iter()) {
                        let top = self.base_seq.entry(*o).or_insert(0);
                        *top = (*top).max(*c);
                    }
                    cover(&mut self.merge_cover, sides);
                }
                if archive {
                    self.archive.insert(id, e.clone());
                }
                self.base_fences.insert(id, e);
            } else {
                self.inert.remove(&id);
                self.branch.inert.remove(&id);
                if archive {
                    self.archive.insert(id, e);
                }
            }
        }
        branch_ids.sort();
        for (o, q) in branch_ids {
            let top = self.base_seq.entry(o).or_insert(0);
            if *top + 1 == q {
                *top = q;
            }
        }
        if folded_merge {
            // Events held aside that the folded Merge subsumed are covered by `base_seq` now and go.
            // (Unplaced events stay: an unplaced fence is still a resolution input.) A covered fence
            // held aside (an Exclude or Readmit of the other branch) was never a resolution input
            // (`resolve.rs`), so dropping it leaves the resolution unchanged.
            let covered: Vec<EventId> = self
                .aside
                .keys()
                .filter(|(o, q)| self.base_seq.get(o).is_some_and(|top| q <= top))
                .copied()
                .collect();
            for id in covered {
                self.index.remove(&id);
                self.late_frontiers.remove(&id);
                if let Some(e) = self.aside.remove(&id)
                    && !self.late_merges.remove(&id)
                {
                    self.keep_skeleton(e);
                }
                self.inert.remove(&id);
                self.branch.inert.remove(&id);
            }
            // A final Merge is a prune horizon. Its state holds every event at or below its cut, every
            // member of the branch applied it (W >= its stamp), and a node that lacks them joins by snapshot.
            let cover = &self.merge_cover;
            let before = self.archive.len();
            self.archive
                .retain(|(o, q), _| cover.get(o).is_none_or(|c| q > c));
            self.history_pruned |= self.archive.len() < before;
        }
        self.checkpoints.retain(|k, _| *k > last);
        if self.checkpoints.is_empty() {
            self.since_checkpoint = match self.applied_upto {
                Some(a) if a > last => self
                    .entries
                    .range((Bound::Excluded(last), Bound::Included(a)))
                    .count() as u64,
                _ => 0,
            };
        }
        if folded_fence {
            self.reresolve();
            if folded_merge {
                self.retain_blobs();
            }
        } else {
            // Folding moves `base_seq` and possibly the stall's cap; placements cannot change.
            self.fences.stall = self.compute_stall();
        }
        folded.len() as u64
    }

    /// A Merge stamped at or below the base frontier: if it is inserted now, it is late (`late_merges`).
    fn arrives_late(&self, e: &Event) -> bool {
        matches!(e.payload, Payload::Merge { .. }) && e.stamp <= self.base_frontier
    }

    /// Keeps a Merge that leaves the log as a concurrent-Merge input (`merge_skeletons`); anything else is dropped.
    fn keep_skeleton(&mut self, e: Event) {
        if !matches!(e.payload, Payload::Merge { .. }) {
            return;
        }
        self.merge_skeletons.insert(e.id(), e);
        while self.merge_skeletons.len() > MERGE_SKELETONS_MAX {
            let lowest = self
                .merge_skeletons
                .values()
                .map(|e| (e.stamp, e.id()))
                .min()
                .map(|(_, id)| id);
            if let Some(id) = lowest {
                self.merge_skeletons.remove(&id);
            }
        }
    }

    /// Recomputes the resolution after fences were folded. The input set is unchanged (folded
    /// fences move to `base_fences`), so the fresh resolution must equal the cached one. If it
    /// does not, the fresh result still wins (the log stays a function of what a snapshot of it
    /// loads to) and `resolution_drift` counts it; debug builds assert.
    ///
    /// Only the segments from the one the base ends in on are compared; the earlier ones place nothing
    /// held any more (folding a Merge of two or more sides drops the fences before it, see `compact`).
    fn reresolve(&mut self) {
        let (resolved, branch_ok) = match self.resolve_all(None) {
            Ok(r) => (r, true),
            Err(_) => {
                // Keep the branch; re-resolve the fences alone (counted as drift below).
                let (res, inert) = resolve(self.candidates());
                (
                    Resolved {
                        seg_starts: Vec::new(),
                        segs: vec![res],
                        inert,
                        branch: self.branch.clone(),
                    },
                    false,
                )
            }
        };
        let replaced = self.replacements(&resolved);
        // The base now ends in segment `gov`; the segments from there on must be unchanged. A fold only drops
        // starts at the front (an earlier folded Merge leaves `base_fences`), so they are the last ones of both.
        let gov = resolved.seg_starts.iter().filter(|s| s.folded).count();
        let kept = resolved.seg_starts.len() - gov;
        let old: Vec<&Resolution> = (self.seg_starts.len().saturating_sub(kept)
            ..=self.seg_starts.len())
            .map(|i| self.view().res(i))
            .collect();
        let new: Vec<&Resolution> = (gov..=resolved.seg_starts.len())
            .map(|i| resolved.view().res(i))
            .collect();
        let same = |a: &[&Resolution], b: &[&Resolution]| {
            a.len() == b.len()
                && a.iter()
                    .zip(b)
                    .all(|(x, y)| x.closed == y.closed && x.readmits == y.readmits)
        };
        let stable = same(&old, &new)
            && resolved.inert == self.inert
            && branch_ok
            && resolved.branch.inert == self.branch.inert
            && resolved.branch.side == self.branch.side
            && replaced.moves.is_empty()
            && replaced.below_base.is_none();
        debug_assert!(
            stable,
            "compaction changed the fence resolution: closed {:?} -> {:?}, moves {:?}, below base {:?}",
            self.fences.closed,
            resolved.view().current.closed,
            replaced.moves,
            replaced.below_base
        );
        if !stable {
            self.counters.resolution_drift += 1;
        }
        self.commit_moves(replaced.moves);
        self.install(resolved);
        self.fences.stall = self.compute_stall();
        self.settle(replaced.min_changed);
    }

    pub fn prune_archive(&mut self) {
        self.archive.clear();
    }

    /// Placed, key.stamp > stamp, key order.
    pub fn events_after(&self, stamp: Stamp) -> Vec<&Event> {
        let max = Stamp {
            wall_ms: u64::MAX,
            counter: u32::MAX,
            server: ServerId(u32::MAX),
            incarnation: crate::ids::Incarnation(u64::MAX),
        };
        let from = OrderKey {
            stamp,
            sub: u64::MAX,
            tie: max,
        };
        self.entries
            .range((Bound::Excluded(from), Bound::Unbounded))
            .map(|(_, e)| e)
            .collect()
    }

    /// Placed (key order) then unplaced and foreign ((origin, seq) order each).
    pub fn snapshot_events(&self) -> Vec<Event> {
        self.entries
            .values()
            .chain(self.unplaced.values())
            .chain(self.aside.values())
            .cloned()
            .collect()
    }

    /// Placed + unplaced + foreign + archive, (origin, seq) order.
    pub fn all_events(&self) -> Vec<Event> {
        let all: BTreeMap<EventId, &Event> = self
            .entries
            .values()
            .chain(self.unplaced.values())
            .chain(self.aside.values())
            .chain(self.archive.values())
            .map(|e| (e.id(), e))
            .collect();
        all.into_values().cloned().collect()
    }

    /// max(base_frontier, every held stamp).
    pub fn max_stamp(&self) -> Stamp {
        self.entries
            .values()
            .chain(self.unplaced.values())
            .chain(self.aside.values())
            .chain(self.archive.values())
            .map(|e| e.stamp)
            .fold(self.base_frontier, Stamp::max)
    }

    /// Placed + unplaced (the buffer limit counts this; foreign events are bounded apart).
    pub fn uncompacted_len(&self) -> u64 {
        (self.entries.len() + self.unplaced.len()) as u64
    }

    pub fn archive_len(&self) -> u64 {
        self.archive.len() as u64
    }

    pub fn unplaced_counts(&self) -> BTreeMap<OriginId, u64> {
        let mut out = BTreeMap::new();
        for (o, _) in self.unplaced.keys() {
            *out.entry(*o).or_insert(0) += 1;
        }
        out
    }

    pub fn counters(&self) -> LogCounters {
        self.counters
    }
}

/// Raises `acc` to the cuts of a Merge's sides.
/// The fence segment that the effective Merge `eff[i]` starts (`resolve.rs`), with the servers later effective
/// Merges take in (`SegStart::joined`): an event of such a server placed after one of them is after `eff[i]` too,
/// and must be in its segment, or folding a later Merge (which ends the earlier segments) would change the
/// resolution. `None` if `eff[i]` is not a Merge.
fn seg_start(eff: &[Eff], i: usize, folded: bool) -> Option<SegStart> {
    let Some(Eff::Merge { servers, cut, .. }) = eff.get(i) else {
        return None;
    };
    let mut known = servers.clone();
    let mut joined = Vec::new();
    for f in &eff[i + 1..] {
        if let Eff::Merge {
            servers: later,
            cut: later_cut,
            ..
        } = f
        {
            let new: BTreeSet<ServerId> = later.difference(&known).copied().collect();
            if !new.is_empty() {
                known.extend(new.iter().copied());
                joined.push((new, later_cut.clone()));
            }
        }
    }
    Some(SegStart {
        servers: servers.clone(),
        cut: cut.clone(),
        folded,
        joined,
    })
}

fn cover(acc: &mut BTreeMap<OriginId, u64>, sides: &[crate::event::SideRef]) {
    for (o, c) in sides.iter().flat_map(|r| r.cut.iter()) {
        let v = acc.entry(*o).or_insert(0);
        *v = (*v).max(*c);
    }
}

fn lower(acc: &mut Option<OrderKey>, k: Option<OrderKey>) {
    if let Some(k) = k {
        *acc = Some(acc.map_or(k, |a| a.min(k)));
    }
}
