//! Convergence of the ordered log: any delivery order, with duplicates, yields the same state.
//!
//! Cases per property come from `SIM_SEEDS` (default 1000).

use std::collections::BTreeMap;

use ircu3_core::apply::apply;
use ircu3_core::event::{Event, Payload};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::log::{InsertOutcome, Log};
use ircu3_core::rules;
use ircu3_core::state::State;
use proptest::prelude::*;

const LOGS: usize = 4;

fn cases() -> u32 {
    std::env::var("SIM_SEEDS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(1000)
}

/// Origin `i`: servers 1..=3, incarnations 1 and 2 (so restarts and the C6 guard are exercised).
fn origin(i: usize) -> OriginId {
    OriginId {
        server: ServerId((i % 3) as u32 + 1),
        incarnation: Incarnation((i / 3) as u64 + 1),
    }
}

fn sid(n: u8) -> SessionId {
    SessionId(0xfeed_0000_0000_0000_0000_0000_0000_0000 | u128::from(n) << 64 | u128::from(n))
}

/// Small nick pool with RFC 1459 case collisions and a guest-nick collision.
fn nick(n: u8) -> String {
    match n % 6 {
        0 => "alice".into(),
        1 => "ALICE".into(),
        2 => "[bob]".into(),
        3 => "{bob}".into(),
        4 => "carol".into(),
        _ => rules::guest_nick(sid(0)),
    }
}

/// `(origin index, wall step, kind, a, b)`.
type Spec = (usize, u64, u8, u8, u8);

fn arb_specs() -> impl Strategy<Value = (usize, Vec<Spec>)> {
    (
        1usize..=6,
        proptest::collection::vec(
            (0usize..6, 0u64..3, 0u8..9, any::<u8>(), any::<u8>()),
            1..=300,
        ),
    )
}

/// Builds valid per-origin streams: seq from 1, stamps strictly increasing per origin, from one
/// global clock (ties in wall time across origins are common). With `fences`, kinds 7 and 8 are
/// Exclude and Readmit events with arbitrary targets and ranges.
fn build_events(origins: usize, specs: &[Spec], fences: bool) -> Vec<Event> {
    let mut clock = 1u64;
    let mut last: BTreeMap<usize, (u64, u64, u32)> = BTreeMap::new();
    let mut out = Vec::with_capacity(specs.len());
    for &(oi, dw, kind, a, b) in specs {
        let oi = oi % origins;
        let o = origin(oi);
        clock += dw;
        let (seq, wall, counter) = last.entry(oi).or_insert((0, 0, 0));
        *seq += 1;
        if *wall == clock && *seq > 1 {
            *counter += 1;
        } else {
            *counter = 0;
        }
        *wall = clock;
        let s = sid(a % 6);
        let payload = match kind {
            0 => Payload::Probe {
                value: u64::from(a),
            },
            1 | 2 => Payload::UserConnect {
                session: s,
                nick: nick(b),
                ident: "u".into(),
                host: "h.example".into(),
            },
            3 | 4 => Payload::NickChange {
                session: s,
                nick: nick(b),
            },
            5 => Payload::UserQuit {
                session: s,
                reason: "bye".into(),
            },
            6 => Payload::ActivateRules {
                version: u16::from(b % 2) + 1,
            },
            7 if fences => Payload::Exclude {
                origin: origin(usize::from(a) % origins),
                cutoff_seq: u64::from(b % 8),
                votes: u16::from(a % 3),
                lowest_hub: ServerId(u32::from(b % 3) + 1),
            },
            8 if fences => Payload::Readmit {
                origin: origin(usize::from(a) % origins),
                from_seq: u64::from(b % 8) + 1,
                to_seq: u64::from(b % 8) + u64::from(a % 16),
            },
            _ => Payload::ServerRestarted {
                server: ServerId(u32::from(a % 3) + 1),
                old_incarnation: Incarnation(1),
            },
        };
        let session = match &payload {
            Payload::UserConnect { session, .. }
            | Payload::NickChange { session, .. }
            | Payload::UserQuit { session, .. } => Some((*session, Generation(0))),
            _ => None,
        };
        out.push(Event {
            origin: o,
            seq: *seq,
            stamp: Stamp {
                wall_ms: *wall,
                counter: *counter,
                server: o.server,
                incarnation: o.incarnation,
            },
            session,
            payload,
        });
    }
    out
}

/// splitmix64: a tiny deterministic generator for delivery orders.
struct Rng(u64);

impl Rng {
    fn next(&mut self) -> u64 {
        self.0 = self.0.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    }

    fn below(&mut self, n: usize) -> usize {
        (self.next() % n as u64) as usize
    }
}

/// A random permutation of `events` with random duplicates (each event delivered 1–3 times).
fn delivery(events: &[Event], rng: &mut Rng) -> Vec<Event> {
    let mut out: Vec<Event> = Vec::with_capacity(events.len() * 2);
    for e in events {
        let copies = match rng.below(8) {
            0 => 3,
            1 | 2 => 2,
            _ => 1,
        };
        for _ in 0..copies {
            out.push(e.clone());
        }
    }
    for i in (1..out.len()).rev() {
        let j = rng.below(i + 1);
        out.swap(i, j);
    }
    out
}

/// Reference model without fences: fold `apply` over the events sorted by stamp.
fn reference_fold(events: &[Event]) -> State {
    let mut sorted: Vec<&Event> = events.iter().collect();
    sorted.sort_by_key(|e| e.stamp);
    let mut state = State::new();
    for e in sorted {
        apply(&mut state, e);
    }
    state
}

/// Independent reference model for one fence shape: a single `Exclude(X, c)` by an open origin
/// E, followed by Readmits of X by E with growing ranges (all stamps from one causal clock).
///
/// Expected order, written out without the Log's resolution: every event keeps its own stamp,
/// except X's events above c, which take `(R.stamp, seq)` of the earliest Readmit covering them
/// and are left out entirely when no Readmit covers them. The expected state is `apply` folded in
/// that order.
fn build_single_exclude(
    origins: usize,
    specs: &[Spec],
    exclude_at: usize,
    cutoff: u64,
    readmit_every: usize,
) -> (Vec<Event>, State) {
    let x_origin = origin(1);
    let mut clock = 1u64;
    let mut last: BTreeMap<usize, (u64, u64, u32)> = BTreeMap::new();
    let mut out: Vec<Event> = Vec::new();
    let mut emit = |oi: usize, dw: u64, payload: Payload, out: &mut Vec<Event>| {
        clock += dw;
        let o = origin(oi);
        let (seq, wall, counter) = last.entry(oi).or_insert((0, 0, 0));
        *seq += 1;
        if *wall == clock && *seq > 1 {
            *counter += 1;
        } else {
            *counter = 0;
        }
        *wall = clock;
        let session = match &payload {
            Payload::UserConnect { session, .. }
            | Payload::NickChange { session, .. }
            | Payload::UserQuit { session, .. } => Some((*session, Generation(0))),
            _ => None,
        };
        out.push(Event {
            origin: o,
            seq: *seq,
            stamp: Stamp {
                wall_ms: *wall,
                counter: *counter,
                server: o.server,
                incarnation: o.incarnation,
            },
            session,
            payload,
        });
    };
    let x_count = |out: &[Event]| out.iter().filter(|e| e.origin == x_origin).count() as u64;
    let mut cut = None;
    let mut readmitted = 0u64;
    for (i, &(oi, dw, kind, a, b)) in specs.iter().enumerate() {
        // Origins 0 (E) and 1 (X) always exist; X gets a share of the events.
        let oi = if origins <= 2 { oi % 2 } else { oi % origins };
        let s = sid(a % 6);
        let payload = match kind % 7 {
            0 => Payload::Probe {
                value: u64::from(a),
            },
            1 | 2 => Payload::UserConnect {
                session: s,
                nick: nick(b),
                ident: "u".into(),
                host: "h.example".into(),
            },
            3 | 4 => Payload::NickChange {
                session: s,
                nick: nick(b),
            },
            5 => Payload::UserQuit {
                session: s,
                reason: "bye".into(),
            },
            _ => Payload::ActivateRules {
                version: u16::from(b % 2) + 1,
            },
        };
        emit(oi, dw, payload, &mut out);
        if i == exclude_at {
            let c = cutoff.min(x_count(&out));
            cut = Some(c);
            readmitted = c;
            let p = Payload::Exclude {
                origin: x_origin,
                cutoff_seq: c,
                votes: 1,
                lowest_hub: ServerId(1),
            };
            emit(0, 1, p, &mut out);
        } else if cut.is_some() && i % readmit_every == 0 {
            let held = x_count(&out);
            if held > readmitted {
                let p = Payload::Readmit {
                    origin: x_origin,
                    from_seq: readmitted + 1,
                    to_seq: held,
                };
                readmitted = held;
                emit(0, 1, p, &mut out);
            }
        }
    }

    // Expected keys, computed directly from the shape.
    let readmits: Vec<(Stamp, u64)> = out
        .iter()
        .filter_map(|e| match e.payload {
            Payload::Readmit { to_seq, .. } => Some((e.stamp, to_seq)),
            _ => None,
        })
        .collect();
    let mut keyed: Vec<((Stamp, u64), &Event)> = Vec::new();
    for e in &out {
        match cut {
            Some(c) if e.origin == x_origin && e.seq > c => {
                // Readmits are in stamp order with growing ranges: the first covering one is the
                // earliest.
                if let Some((stamp, _)) = readmits.iter().find(|(_, to)| *to >= e.seq) {
                    keyed.push(((*stamp, e.seq), e));
                }
            }
            _ => keyed.push(((e.stamp, 0), e)),
        }
    }
    keyed.sort_by_key(|(k, _)| *k);
    let mut state = State::new();
    for (_, e) in keyed {
        apply(&mut state, e);
    }
    (out, state)
}

fn deliver(events: &[Event], seed: u64, salt: u64) -> Result<Log, TestCaseError> {
    let mut rng = Rng(seed ^ salt.wrapping_mul(0x2545_f491_4f6c_dd1d));
    let mut log = Log::new(State::new());
    let mut seen = std::collections::BTreeSet::new();
    for e in delivery(events, &mut rng) {
        let first = seen.insert(e.id());
        let outcome = log.insert(e);
        prop_assert_eq!(
            first,
            outcome != InsertOutcome::Duplicate,
            "duplicate iff seen before: {:?}",
            outcome
        );
        prop_assert!(
            !matches!(
                outcome,
                InsertOutcome::BelowBase | InsertOutcome::BaseConflict { .. }
            ),
            "{:?}",
            outcome
        );
    }
    Ok(log)
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(cases()))]

    #[test]
    fn any_permutation_with_duplicates_converges(
        (origins, specs) in arb_specs(),
        seed in any::<u64>(),
    ) {
        let events = build_events(origins, &specs, false);
        let expected = reference_fold(&events);
        for i in 0..LOGS {
            let log = deliver(&events, seed, i as u64)?;
            prop_assert_eq!(log.hash(), expected.hash(), "log {} differs from the reference fold", i);
            prop_assert_eq!(log.state(), &expected);
            prop_assert_eq!(log.uncompacted_len(), events.len() as u64);
        }
    }

    /// With Exclude/Readmit fences the resolution is a pure function of the held
    /// event set, so every delivery order converges to what in-order delivery produces.
    #[test]
    fn any_permutation_with_fences_converges(
        (origins, specs) in arb_specs(),
        seed in any::<u64>(),
    ) {
        let events = build_events(origins, &specs, true);
        let mut canonical = Log::new(State::new());
        for e in &events {
            canonical.insert(e.clone());
        }
        for i in 0..LOGS {
            let log = deliver(&events, seed, i as u64)?;
            prop_assert_eq!(log.hash(), canonical.hash(), "log {} differs", i);
            prop_assert_eq!(log.stall(), canonical.stall());
            prop_assert_eq!(log.unplaced_counts(), canonical.unplaced_counts());
            prop_assert_eq!(log.held_seq_vector(), canonical.held_seq_vector());
            prop_assert_eq!(log.snapshot_events(), canonical.snapshot_events());
        }
    }

    /// The Log agrees with the independent single-Exclude model for every delivery order.
    #[test]
    fn single_exclude_matches_reference_model(
        (origins, specs) in arb_specs(),
        exclude_at in any::<prop::sample::Index>(),
        cutoff in 0u64..12,
        readmit_every in 1usize..8,
        seed in any::<u64>(),
    ) {
        let at = exclude_at.index(specs.len());
        let (events, expected) =
            build_single_exclude(origins, &specs, at, cutoff, readmit_every);
        for i in 0..LOGS {
            let log = deliver(&events, seed, i as u64)?;
            prop_assert_eq!(log.stall(), None);
            prop_assert_eq!(log.hash(), expected.hash(), "log {} differs from the model", i);
            prop_assert_eq!(log.state(), &expected);
        }
    }
}
