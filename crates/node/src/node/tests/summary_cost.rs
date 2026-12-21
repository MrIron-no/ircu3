//! The cost of `/summary`: built in place from the live state (`Node::summary`) against the summary of a snapshot,
//! which copies the whole state first.

use ircu3_core::apply::apply;
use ircu3_core::state::State;

use super::*;
use crate::summary::{summarize, summarize_brief};

/// A Ready node of a 10-member network whose state holds `users` users, spread over the members, and `channels`
/// channels, each user in two of them.
pub(super) fn big_node(users: u128, channels: u128) -> Node {
    let mut state = State::new();
    let mut seqs = BTreeMap::new();
    let mut event = |state: &mut State, s: u32, payload: Payload| {
        let seq = seqs.entry(s).or_insert(0u64);
        *seq += 1;
        let e = Event {
            origin: origin(s),
            seq: *seq,
            stamp: Stamp {
                wall_ms: T0 + *seq,
                counter: 0,
                server: ServerId(s),
                incarnation: origin(s).incarnation,
            },
            session: None,
            payload,
        };
        apply(state, &e);
    };
    for i in 0..users {
        let server = 1 + u32::try_from(i % 10).expect("small");
        let session = SessionId(1_000 + i);
        event(
            &mut state,
            server,
            Payload::UserConnect {
                session,
                nick: format!("u{i}"),
                ident: "u".into(),
                host: format!("h{i}.example"),
            },
        );
        for c in [i % channels, (i * 7 + 3) % channels] {
            event(
                &mut state,
                server,
                Payload::ChannelJoin {
                    session,
                    channel: format!("#c{c}"),
                    key: None,
                },
            );
        }
    }
    assert_eq!(state.users.len(), usize::try_from(users).expect("small"));
    let mut n = genesis(node(1, 10));
    n.log = Log::new(state);
    n
}

/// On a large state, the summaries built in place equal those of the snapshot; the brief one takes the users per
/// server from the user index.
#[test]
fn the_brief_summary_of_a_large_state_matches_its_snapshot() {
    let n = big_node(2_000, 800);
    let snap = n.snapshot();
    assert_eq!(snap.state.channels.len(), 800);
    assert_eq!(n.summary(false), summarize_brief(&snap));
    assert_eq!(n.summary(true), summarize(&snap));
    let brief = n.summary(false);
    assert_eq!((brief.user_count, brief.channel_count), (2_000, 800));
    assert!(brief.users.is_empty() && brief.channels.is_empty());
    let per_server: Vec<usize> = brief.servers.iter().map(|s| s.users).collect();
    assert_eq!(per_server, [200; 10]);
    assert!(
        n.state()
            .user_index
            .users_by_owner(&n.state().users)
            .is_some(),
        "counted from the user index"
    );
}

/// Time per `/summary` on a state of 50,000 users and 20,000 channels in a 10-member network, from a snapshot and
/// in place, brief and full; in place both with the state hash known (an unchanged state) and after a change (the
/// hash computed again). `cargo test --release -p ircu3-node --lib -- --ignored --nocapture summary_cost`.
#[test]
#[ignore = "a measurement, not a check"]
// A wall-clock measurement: the clock is the point.
#[allow(clippy::disallowed_types, clippy::disallowed_methods)]
fn summary_cost() {
    use std::hint::black_box;
    use std::time::Instant;
    let mut n = big_node(50_000, 20_000);
    let runs = 20u32;
    let time = |what: &str, f: &mut dyn FnMut()| {
        let start = Instant::now();
        for _ in 0..runs {
            f();
        }
        println!("{what}: {:?}", start.elapsed() / runs);
    };
    // A snapshot used to hash the state twice (its hash and the own mesh entry's digest); the log keeps the hash now.
    time(
        "brief, from a snapshot hashing the state twice",
        &mut || {
            black_box(n.log.state().hash());
            black_box(n.log.state().hash());
            black_box(summarize_brief(&n.snapshot()));
        },
    );
    time("brief, from a snapshot", &mut || {
        black_box(summarize_brief(&n.snapshot()));
    });
    time("full, from a snapshot", &mut || {
        black_box(summarize(&n.snapshot()));
    });
    time("brief, in place", &mut || {
        black_box(n.summary(false));
    });
    time("full, in place", &mut || {
        black_box(n.summary(true));
    });
    time("metrics overview, in place", &mut || {
        black_box(n.overview(false));
    });
    let mut seq = 0;
    let start = Instant::now();
    for _ in 0..runs {
        seq += 1;
        n.log.insert(probe_event(2, seq, seq));
        black_box(n.summary(false));
    }
    println!(
        "brief, in place, after a state change: {:?}",
        start.elapsed() / runs
    );
    let start = Instant::now();
    for _ in 0..runs {
        black_box(n.log.state().hash());
    }
    println!("the state hash alone: {:?}", start.elapsed() / runs);
}
