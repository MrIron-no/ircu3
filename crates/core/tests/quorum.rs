//! Quorum derived from the state (split-semantics.md Addendum A1): suspension of long-absent members,
//! the vote floor, a Merge clearing absence, and `NetworkConfig` apply ignoring the claimed votes.
//!
//! Expected values are written out by hand.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply::apply;
use ircu3_core::event::{Event, Payload};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Incarnation, OriginId, ServerId};
use ircu3_core::merge::{SideState, merge_sides};
use ircu3_core::netconfig::{
    self, ChainEntry, NetConfig, NetFeatures, NetMember, NetQuorum, NetRole, QuorumProof,
};
use ircu3_core::rules;
use ircu3_core::state::State;

/// The rules version the tests check configs at.
const R1: u16 = ircu3_core::rules::INITIAL_RULES;

const SECRET: [u8; 32] = [7; 32];
const HOUR: u64 = 3_600_000;

fn member(id: u32, role: NetRole, votes: u16) -> NetMember {
    NetMember {
        id: ServerId(id),
        name: format!("s{id}"),
        role,
        votes,
        address: Some(format!("s{id}:7000")),
        cert_sha256: vec!["ab".repeat(32)],
        key_sha256: Vec::new(),
        client_address: None,
    }
}

/// Hubs s1-s5 with one vote each and leaf s6 with none.
fn config(version: u64) -> NetConfig {
    let mut members: Vec<NetMember> = (1..=5).map(|i| member(i, NetRole::Hub, 1)).collect();
    members.push(member(6, NetRole::Leaf, 0));
    NetConfig {
        version,
        name: "net".into(),
        admin_key: netconfig::public_key(&SECRET),
        members,
        links: vec![],
        features: NetFeatures::default(),
        limits: Default::default(),
        quorum: NetQuorum::default(),
        settings: Default::default(),
        nick_jupes: Vec::new(),
        oper_classes: ircu3_core::oper::default_oper_classes(),
        p10: None,
        registration_checks: Vec::new(),
        sline: None,
        services: Vec::new(),
    }
}

fn st(server: u32, wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: ServerId(server),
        incarnation: Incarnation(1),
    }
}

fn ev(server: u32, seq: u64, wall_ms: u64, payload: Payload) -> Event {
    Event {
        origin: OriginId {
            server: ServerId(server),
            incarnation: Incarnation(1),
        },
        seq,
        stamp: st(server, wall_ms),
        session: None,
        payload,
    }
}

fn config_event(server: u32, wall_ms: u64, config: &NetConfig, votes: u16) -> Event {
    ev(
        server,
        wall_ms,
        wall_ms,
        Payload::NetworkConfig {
            signature: config.sign(&SECRET),
            config: config.clone(),
            votes,
        },
    )
}

fn partition(server: u32, wall_ms: u64, side: &[u32]) -> Event {
    ev(
        server,
        wall_ms,
        wall_ms,
        Payload::Partition {
            side: side.iter().map(|s| ServerId(*s)).collect(),
            cut: BTreeMap::new(),
        },
    )
}

/// A network running `config(1)`.
fn network() -> State {
    let mut s = State::genesis(Some(netconfig::public_key(&SECRET)));
    apply(&mut s, &config_event(1, 10, &config(1), 0));
    assert_eq!(s.network.as_ref().map(|c| c.version), Some(1));
    s
}

#[test]
fn whole_network_has_quorum() {
    let s = network();
    let q = netconfig::quorum(&s, st(1, 20)).expect("config");
    assert_eq!(q.side_votes, 5);
    assert_eq!(q.eff_total, 5);
    assert!(netconfig::quorum_ok(&s, st(1, 20)));
    assert!(
        netconfig::quorum_ok(&State::new(), st(1, 20)),
        "no config: genesis needs no quorum"
    );
}

/// A minority {1,2} has no quorum until the other members' absence reaches `suspend_ms`, then it has one.
#[test]
fn suspension_boundary() {
    let mut s = network();
    apply(&mut s, &partition(1, 1000, &[1, 2]));
    assert_eq!(
        s.absent_since,
        [3, 4, 5, 6]
            .map(|i| (ServerId(i), st(1, 1000)))
            .into_iter()
            .collect::<BTreeMap<_, _>>()
    );
    let just_before = st(1, 1000 + HOUR - 1);
    let at = st(1, 1000 + HOUR);
    assert_eq!(
        netconfig::quorum(&s, just_before),
        Some(QuorumProof {
            side: [1, 2].map(ServerId).into(),
            side_votes: 2,
            eff_total: 5
        })
    );
    assert!(!netconfig::quorum_ok(&s, just_before));
    assert_eq!(netconfig::quorum(&s, at).map(|q| q.eff_total), Some(2));
    assert!(netconfig::quorum_ok(&s, at));
    // The majority {3,4,5} has quorum from the start.
    let mut m = network();
    apply(&mut m, &partition(3, 1000, &[3, 4, 5, 6]));
    assert!(netconfig::quorum_ok(&m, st(3, 1001)));
}

/// A side holding only the 0-vote leaf never reaches quorum: once everybody else is suspended the effective total
/// is 0, below the floor of 1.
#[test]
fn lone_zero_vote_leaf_never_has_quorum() {
    let mut s = network();
    apply(&mut s, &partition(6, 1000, &[6]));
    for t in [1001, 1000 + HOUR, 1000 + 100 * HOUR] {
        assert!(!netconfig::quorum_ok(&s, st(6, t)), "t={t}");
    }
    assert_eq!(
        netconfig::quorum(&s, st(6, 1000 + HOUR)).map(|q| q.eff_total),
        Some(0)
    );
}

/// A nested partition keeps the earlier absence mark: absence must be continuous, and the first mark is when it began.
#[test]
fn nested_partition_keeps_earliest_absence() {
    let mut s = network();
    apply(&mut s, &partition(1, 1000, &[1, 2, 3]));
    apply(&mut s, &partition(1, 2000, &[1, 2]));
    assert_eq!(s.absent_since[&ServerId(4)], st(1, 1000));
    assert_eq!(s.absent_since[&ServerId(3)], st(1, 2000));
}

/// A Merge clears the absence of every server of a merged side; the votes count again at once.
#[test]
fn merge_clears_absence() {
    let mut a = network();
    let mut b = network();
    apply(&mut a, &partition(1, 1000, &[1, 2]));
    apply(&mut b, &partition(3, 1000, &[3, 4]));
    let out = merge_sides(&[SideState { state: a }, SideState { state: b }]).state;
    // 5 and 6 merged in no side: still absent, since the earliest mark.
    assert_eq!(
        out.absent_since,
        [5, 6]
            .map(|i| (ServerId(i), st(1, 1000).min(st(3, 1000))))
            .into_iter()
            .collect::<BTreeMap<_, _>>()
    );
    let q = netconfig::quorum(&out, st(1, 1000 + 2 * HOUR)).expect("config");
    assert_eq!((q.side_votes, q.eff_total), (4, 4));
}

/// Apply ignores the claimed votes: an inflated claim on a minority is refused, a zero claim on a majority is
/// accepted, and the derived quorum is recorded in the chain.
#[test]
fn apply_ignores_claimed_votes() {
    let mut minority = network();
    apply(&mut minority, &partition(1, 1000, &[1, 2]));
    apply(&mut minority, &config_event(1, 2000, &config(2), 5));
    assert_eq!(minority.network.as_ref().map(|c| c.version), Some(1));

    let mut majority = network();
    apply(&mut majority, &partition(3, 1000, &[3, 4, 5]));
    apply(&mut majority, &config_event(3, 2000, &config(2), 0));
    assert_eq!(majority.network.as_ref().map(|c| c.version), Some(2));
    match majority.network_chain.last() {
        Some(ChainEntry::Signed {
            quorum: Some(q),
            parent: Some(_),
            ..
        }) => {
            assert_eq!(
                q.side,
                BTreeSet::from([ServerId(3), ServerId(4), ServerId(5)])
            );
            assert_eq!((q.side_votes, q.eff_total), (3, 5));
        }
        other => panic!("expected a signed entry with its quorum, got {other:?}"),
    }
    assert_eq!(
        netconfig::verify_chain(&majority.network_chain, R1),
        Ok(majority.network.clone())
    );

    // After an hour the minority's config applies, with any claimed votes.
    apply(&mut minority, &config_event(1, 1000 + HOUR, &config(2), 0));
    assert_eq!(minority.network.as_ref().map(|c| c.version), Some(2));
    assert_eq!(
        netconfig::verify_chain(&minority.network_chain, R1),
        Ok(minority.network.clone())
    );
}

/// A proof that does not hold under its parent (a forged claim) fails `verify_chain`.
#[test]
fn verify_chain_checks_the_quorum_proof() {
    let mut s = network();
    apply(&mut s, &config_event(1, 2000, &config(2), 0));
    let mut chain = s.network_chain.clone();
    if let Some(ChainEntry::Signed {
        quorum: Some(q), ..
    }) = chain.last_mut()
    {
        q.side_votes = 2; // 2 * 2 > 5 fails
    }
    assert_eq!(
        netconfig::verify_chain(&chain, R1).map_err(|e| e.rejection),
        Err(netconfig::Rejection::BadQuorum)
    );
}

#[test]
fn quorum_parameters_check_and_default() {
    let mut c = config(1);
    assert_eq!(
        c.quorum,
        NetQuorum {
            suspend_ms: 3_600_000,
            floor_votes: 1
        }
    );
    c.quorum.suspend_ms = 10 * rules::PARTITION_SETTLE_MS;
    assert_eq!(c.check(), Ok(()));
    c.quorum.suspend_ms -= 1;
    assert_eq!(
        c.check(),
        Err("quorum suspend_ms below 10 x partition_settle_ms")
    );
    // JSON without `quorum` (configs written before it existed) reads the defaults; unknown names are refused.
    let mut v = serde_json::to_value(config(1)).expect("json");
    assert_eq!(
        v["quorum"],
        serde_json::json!({"suspend_ms": 3_600_000, "floor_votes": 1})
    );
    v.as_object_mut().expect("object").remove("quorum");
    assert_eq!(
        serde_json::from_value::<NetConfig>(v.clone()).ok(),
        Some(config(1))
    );
    v["quorum"] = serde_json::json!({"suspend": 1});
    assert!(serde_json::from_value::<NetConfig>(v).is_err());
}

fn kinds(chain: &[ChainEntry]) -> Vec<(u64, bool)> {
    chain
        .iter()
        .map(|e| (e.version(), matches!(e, ChainEntry::Merged { .. })))
        .collect()
}

/// The same config events applied on two branches (here by a branch that never saw the `Partition` leaving s5 and s6
/// out, as a server that was down when the others partitioned it away) derive different quorum proofs, so their
/// `Signed` entries differ. A Merge keeps one entry per config and parent, descendants included, and reconciles
/// nothing: the merged chain is the linear one, with the first branch's proofs where they had the lower id.
#[test]
fn merge_collapses_one_config_applied_on_two_branches() {
    let v2 = config_event(1, 2000, &config(2), 0);
    let mut c3 = config(3);
    c3.nick_jupes = vec!["svc".into()];
    let v3 = config_event(1, 3000, &c3, 0);
    let mut cut = network();
    apply(&mut cut, &partition(1, 1000, &[1, 2, 3, 4]));
    let mut whole = network();
    for s in [&mut cut, &mut whole] {
        apply(s, &v2);
        apply(s, &v3);
    }
    assert_ne!(cut.network_chain[1], whole.network_chain[1]);
    let out = merge_sides(&[
        SideState { state: cut.clone() },
        SideState {
            state: whole.clone(),
        },
    ])
    .state;
    assert_eq!(
        kinds(&out.network_chain),
        [(1, false), (2, false), (3, false)]
    );
    assert_eq!(out.network.as_ref(), Some(&c3));
    assert_eq!(
        netconfig::verify_chain(&out.network_chain, R1),
        Ok(Some(c3.clone()))
    );

    // One branch a config ahead: the other's head collapses onto its ancestor, no Merged entry.
    let mut ahead = whole.clone();
    let c4 = NetConfig {
        version: 4,
        ..c3.clone()
    };
    apply(&mut ahead, &config_event(2, 4000, &c4, 0));
    let out = merge_sides(&[SideState { state: cut.clone() }, SideState { state: ahead }]).state;
    assert_eq!(
        kinds(&out.network_chain),
        [(1, false), (2, false), (3, false), (4, false)]
    );
    assert_eq!(out.network.as_ref(), Some(&c4));
    assert_eq!(
        netconfig::verify_chain(&out.network_chain, R1),
        Ok(Some(c4))
    );

    // Configs that really diverge after the shared ones are still reconciled, one Merged entry above them.
    let mut left = cut.clone();
    let mut right = whole.clone();
    let mut a = config(4);
    a.nick_jupes = vec!["a".into()];
    let mut b = config(4);
    b.nick_jupes = vec!["b".into()];
    apply(&mut left, &config_event(1, 4000, &a, 0));
    apply(&mut right, &config_event(3, 4000, &b, 0));
    let out = merge_sides(&[SideState { state: left }, SideState { state: right }]).state;
    assert_eq!(
        kinds(&out.network_chain),
        [
            (1, false),
            (2, false),
            (3, false),
            (4, false),
            (4, false),
            (5, true)
        ]
    );
    assert!(netconfig::verify_chain(&out.network_chain, R1).is_ok());
}
