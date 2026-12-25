//! Reconciling network config chains that diverged across a split (split-semantics.md Addendum A2): Rule V,
//! additions, links, one-sided and conflicting field changes, key rotation, and the DAG `verify_chain`.
//!
//! Expected values are written out by hand.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply::apply;
use ircu3_core::event::{Event, Payload};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Incarnation, OriginId, ServerId};
use ircu3_core::merge::{SideState, merge_sides};
use ircu3_core::netconfig::{
    self, ChainEntry, ConfigTip, NetConfig, NetFeatures, NetLimits, NetLink, NetMember, NetQuorum,
    NetRole, Rejection, merge_configs,
};
use ircu3_core::rules;
use ircu3_core::state::State;
use proptest::prelude::*;

/// The rules version the tests check configs at.
const R1: u16 = ircu3_core::rules::INITIAL_RULES;

const SECRET: [u8; 32] = [7; 32];
const OTHER: [u8; 32] = [9; 32];
const THIRD: [u8; 32] = [11; 32];
const HOUR: u64 = 3_600_000;

fn member(id: u32, votes: u16) -> NetMember {
    NetMember {
        id: ServerId(id),
        name: format!("s{id}"),
        role: NetRole::Hub,
        votes,
        address: Some(format!("s{id}:7000")),
        cert_sha256: vec!["ab".repeat(32)],
        key_sha256: Vec::new(),
        client_address: None,
    }
}

fn link(a: u32, b: u32) -> NetLink {
    NetLink {
        a: format!("s{a}"),
        b: format!("s{b}"),
    }
}

/// Hubs s1-s5, one vote each, links s1-s2 and s3-s4.
fn ancestor() -> NetConfig {
    NetConfig {
        version: 3,
        name: "net".into(),
        admin_key: netconfig::public_key(&SECRET),
        members: (1..=5).map(|i| member(i, 1)).collect(),
        links: vec![link(1, 2), link(3, 4)],
        features: NetFeatures::default(),
        limits: NetLimits::default(),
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

fn ids(v: &[u32]) -> BTreeSet<ServerId> {
    v.iter().map(|i| ServerId(*i)).collect()
}

fn tip(config: NetConfig, side: &[u32], foreign: &[u32]) -> ConfigTip {
    ConfigTip {
        config,
        side: ids(side),
        foreign: ids(foreign),
    }
}

fn without(mut c: NetConfig, id: u32) -> NetConfig {
    c.members.retain(|m| m.id != ServerId(id));
    c.links
        .retain(|l| l.a != format!("s{id}") && l.b != format!("s{id}"));
    c
}

fn with(mut c: NetConfig, m: NetMember) -> NetConfig {
    c.members.retain(|x| x.id != m.id);
    c.members.push(m);
    c.members.sort_by_key(|m| m.id);
    c
}

fn bumped(mut c: NetConfig, v: u64) -> NetConfig {
    c.version = v;
    c
}

fn member_ids(c: &NetConfig) -> Vec<u32> {
    c.members.iter().map(|m| m.id.0).collect()
}

// ---- Rule V ----

#[test]
fn rule_v_table() {
    // A = {1,2} (2 votes), B = {3,4,5} (3 votes). (A's change, foreign set, B's side, expected member ids)
    type Row = (NetConfig, Vec<u32>, Vec<u32>, Vec<u32>);
    let rows: Vec<Row> = vec![
        // A removes s3 while s3 was outside A: s3 is alive in B, so the removal is discarded.
        (
            without(ancestor(), 3),
            vec![3],
            vec![3, 4, 5],
            vec![1, 2, 3, 4, 5],
        ),
        // A removes its own s1: stands.
        (
            without(ancestor(), 1),
            vec![],
            vec![3, 4, 5],
            vec![2, 3, 4, 5],
        ),
        // A removes s3 while outside A, and s3 is in no merging side (B = {4,5}, s3 dead): stands.
        (
            without(ancestor(), 3),
            vec![3],
            vec![4, 5],
            vec![1, 2, 4, 5],
        ),
    ];
    for (i, (a_cfg, foreign, b_side, expected)) in rows.into_iter().enumerate() {
        let a = tip(bumped(a_cfg, 4), &[1, 2], &foreign);
        let b = tip(bumped(ancestor(), 3), &b_side, &[]);
        let m = merge_configs(&ancestor(), &[a, b], R1);
        assert_eq!(member_ids(&m), expected, "row {i}");
        assert_eq!(m.version, 5, "row {i}: max(4, 3) + 1");
        assert_eq!(m.check(), Ok(()), "row {i}");
    }
}

/// A minority changing a majority member's address while it was away: discarded when the member shows up alive.
#[test]
fn rule_v_discards_foreign_modification() {
    let mut moved = ancestor();
    moved.members[3].address = Some("elsewhere:1".into()); // s4
    let a = tip(bumped(moved, 4), &[1, 2], &[4]);
    let b = tip(ancestor(), &[3, 4, 5], &[]);
    let m = merge_configs(&ancestor(), &[a, b], R1);
    assert_eq!(m.members[3].address.as_deref(), Some("s4:7000"));
}

// ---- Additions ----

#[test]
fn additions_are_kept_and_conflicts_go_to_the_containing_side() {
    let a = tip(bumped(with(ancestor(), member(6, 1)), 4), &[1, 2], &[]);
    let b = tip(bumped(with(ancestor(), member(7, 1)), 4), &[3, 4, 5], &[]);
    assert_eq!(
        member_ids(&merge_configs(&ancestor(), &[a, b], R1)),
        vec![1, 2, 3, 4, 5, 6, 7]
    );

    // s6 added on both sides with different addresses; it joined A, so A's entry wins although B has more votes.
    let mut on_b = member(6, 1);
    on_b.address = Some("b-side:1".into());
    let a = tip(bumped(with(ancestor(), member(6, 1)), 4), &[1, 2, 6], &[]);
    let b = tip(bumped(with(ancestor(), on_b.clone()), 4), &[3, 4, 5], &[]);
    let m = merge_configs(&ancestor(), &[a.clone(), b.clone()], R1);
    assert_eq!(m.members[5].address.as_deref(), Some("s6:7000"));
    // Joined neither: the conflict rule, B's 3 ancestor votes beat A's 2.
    let a = tip(a.config, &[1, 2], &[]);
    let m = merge_configs(&ancestor(), &[a, b], R1);
    assert_eq!(m.members[5].address.as_deref(), Some("b-side:1"));
}

// ---- Links ----

#[test]
fn links_three_way_then_dropped_without_both_ends() {
    let mut a_cfg = ancestor();
    a_cfg.links = vec![link(3, 4), link(1, 5)]; // removed 1-2, added 1-5
    let mut b_cfg = without(ancestor(), 5); // B removes its own s5 (and nothing else)
    b_cfg.links.push(link(2, 4));
    let a = tip(bumped(a_cfg, 4), &[1, 2], &[]);
    let b = tip(bumped(b_cfg, 4), &[3, 4, 5], &[]);
    let m = merge_configs(&ancestor(), &[a, b], R1);
    // 1-2 removed by A; 1-5 added by A but s5 is gone; 2-4 added by B; 3-4 kept.
    let links: Vec<(String, String)> = m.links.iter().map(|l| (l.a.clone(), l.b.clone())).collect();
    assert_eq!(
        links,
        vec![("s2".into(), "s4".into()), ("s3".into(), "s4".into())]
    );
}

// ---- Fields and the conflict rule ----

#[test]
fn one_sided_field_change_is_taken() {
    let mut on = ancestor();
    on.features.ban_exceptions = true;
    on.quorum.suspend_ms = 2 * HOUR;
    on.nick_jupes = vec!["X".into()];
    let a = tip(bumped(on, 4), &[1, 2], &[]);
    let b = tip(ancestor(), &[3, 4, 5], &[]);
    let m = merge_configs(&ancestor(), &[a, b], R1);
    assert!(m.features.ban_exceptions);
    assert_eq!(m.quorum.suspend_ms, 2 * HOUR);
    assert_eq!(m.nick_jupes, vec!["X"]);
}

#[test]
fn conflicting_field_goes_to_more_votes_then_lower_hash() {
    let mut a_cfg = ancestor();
    a_cfg.limits.nicklen = 9;
    let mut b_cfg = ancestor();
    b_cfg.limits.nicklen = 15;
    let a = tip(bumped(a_cfg.clone(), 4), &[1, 2], &[]);
    let b = tip(bumped(b_cfg.clone(), 4), &[3, 4, 5], &[]);
    assert_eq!(merge_configs(&ancestor(), &[a, b], R1).limits.nicklen, 15);
    // Tie (2 votes each: {1,2} vs {3,4}): the lower blake3 of the encoded tip config wins.
    let a = tip(bumped(a_cfg, 4), &[1, 2], &[]);
    let b = tip(bumped(b_cfg, 4), &[3, 4], &[]);
    let lower = if ircu3_core::encoding::canonical_hash(&a.config)
        < ircu3_core::encoding::canonical_hash(&b.config)
    {
        9
    } else {
        15
    };
    assert_eq!(
        merge_configs(&ancestor(), &[a.clone(), b.clone()], R1)
            .limits
            .nicklen,
        lower
    );
    assert_eq!(
        merge_configs(&ancestor(), &[b, a], R1).limits.nicklen,
        lower
    );
}

/// Both sides remove their own hubs so no hub is left: the merge falls back to the strongest tip whole.
#[test]
fn ill_formed_merge_falls_back_to_strongest_tip() {
    let mut a_cfg = ancestor();
    a_cfg.members.retain(|m| m.id.0 >= 3); // A removes its own 1, 2
    let mut b_cfg = ancestor();
    b_cfg.members.retain(|m| m.id.0 <= 2); // B removes its own 3, 4, 5
    b_cfg.links.clear();
    let a = tip(bumped(a_cfg, 4), &[1, 2], &[]);
    let b = tip(bumped(b_cfg.clone(), 6), &[3, 4, 5], &[]);
    let m = merge_configs(&ancestor(), &[a, b], R1);
    assert_eq!(
        m,
        NetConfig {
            version: 7,
            ..b_cfg
        }
    );
}

// ---- Key rotation and the DAG ----

fn st(server: u32, wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: ServerId(server),
        incarnation: Incarnation(1),
    }
}

fn ev(server: u32, wall_ms: u64, payload: Payload) -> Event {
    Event {
        origin: OriginId {
            server: ServerId(server),
            incarnation: Incarnation(1),
        },
        seq: wall_ms,
        stamp: st(server, wall_ms),
        session: None,
        payload,
    }
}

fn signed(server: u32, wall_ms: u64, config: &NetConfig, secret: &[u8; 32]) -> Event {
    ev(
        server,
        wall_ms,
        Payload::NetworkConfig {
            signature: config.sign(secret),
            config: config.clone(),
            votes: 0,
        },
    )
}

fn partition(server: u32, wall_ms: u64, side: &[u32]) -> Event {
    ev(
        server,
        wall_ms,
        Payload::Partition {
            side: ids(side),
            cut: BTreeMap::new(),
        },
    )
}

/// A network on `ancestor()` at version 1, split into A = {1,2} and B = {3,4,5}; an hour later each side has
/// quorum.
fn split() -> (State, State) {
    let mut s = State::genesis(Some(netconfig::public_key(&SECRET)));
    apply(&mut s, &signed(1, 10, &bumped(ancestor(), 1), &SECRET));
    let (mut a, mut b) = (s.clone(), s);
    apply(&mut a, &partition(1, 100, &[1, 2]));
    apply(&mut b, &partition(3, 100, &[3, 4, 5]));
    (a, b)
}

fn merge(sides: Vec<State>) -> State {
    let blobs: Vec<SideState> = sides.into_iter().map(|state| SideState { state }).collect();
    merge_sides(&blobs).state
}

fn runnable(s: &State) -> State {
    State { ..s.clone() }
}

/// Addendum A5 sim scenario in miniature: A adds s6, B removes A's hubs and enables a feature. After the merge:
/// s6 present, A's hubs kept (Rule V), feature on; the chain verifies to the merged config.
#[test]
fn diverged_chains_merge_and_verify() {
    let (mut a, mut b) = split();
    let t = 200 + HOUR;
    apply(
        &mut a,
        &signed(1, t, &bumped(with(ancestor(), member(6, 1)), 2), &SECRET),
    );
    let mut b_cfg = without(without(ancestor(), 1), 2);
    b_cfg.features.ban_exceptions = true;
    apply(&mut b, &signed(3, t, &bumped(b_cfg, 2), &SECRET));
    let b2 = b.network.clone().expect("cfg");
    apply(&mut b, &signed(3, t + 1, &bumped(b2, 3), &SECRET));
    assert_eq!(a.network.as_ref().map(|c| c.version), Some(2));
    assert_eq!(b.network.as_ref().map(|c| c.version), Some(3));

    let out = merge(vec![a.clone(), b.clone()]);
    let net = out.network.clone().expect("merged config");
    assert_eq!(member_ids(&net), vec![1, 2, 3, 4, 5, 6]);
    assert!(net.features.ban_exceptions);
    assert_eq!(net.version, 4);
    assert!(matches!(
        out.network_chain.last(),
        Some(ChainEntry::Merged { version: 4, .. })
    ));
    assert_eq!(
        netconfig::verify_chain(&out.network_chain, R1),
        Ok(Some(net.clone()))
    );
    assert_eq!(runnable(&out).validate(), Ok(()));
    // Order-free.
    assert_eq!(merge(vec![b, a]), out);

    // A config signed after the merge chains on the merged entry; one at or below its version is NotNewer.
    let mut after = out.clone();
    apply(
        &mut after,
        &signed(1, t + 10, &bumped(net.clone(), 4), &SECRET),
    );
    assert_eq!(
        after.network.as_ref().map(|c| c.version),
        Some(4),
        "refused: NotNewer"
    );
    apply(&mut after, &signed(1, t + 11, &bumped(net, 5), &SECRET));
    assert_eq!(after.network.as_ref().map(|c| c.version), Some(5));
    assert_eq!(
        netconfig::verify_chain(&after.network_chain, R1),
        Ok(after.network.clone())
    );
}

/// Nick jupes (IRCu `Jupe { nick }`, network-wide here) ride the config chain: a signed config that sets them is
/// applied (`rules::is_nick_juped`), the chain verifies to it, the state survives its canonical encoding, a later
/// config clears them; across a split a one-sided change is kept by the merge.
#[test]
fn nick_jupes_ride_the_config_chain() {
    let mut s = State::genesis(Some(netconfig::public_key(&SECRET)));
    apply(&mut s, &signed(1, 10, &bumped(ancestor(), 1), &SECRET));
    assert!(!rules::is_nick_juped(&s, "X"));
    let mut juped = bumped(ancestor(), 2);
    juped.nick_jupes = vec!["X".into(), "Bot[1]".into()];
    apply(&mut s, &signed(1, 20, &juped, &SECRET));
    assert!(rules::is_nick_juped(&s, "x"));
    assert!(rules::is_nick_juped(&s, "bot{1}"));
    assert_eq!(
        netconfig::verify_chain(&s.network_chain, R1),
        Ok(Some(juped))
    );
    let bytes = ircu3_core::encoding::encode(&s);
    let back: State = ircu3_core::encoding::decode(&bytes).expect("decode");
    assert_eq!(back, s);
    assert_eq!(back.hash(), s.hash());
    assert_eq!(rules::nick_jupes(&back), ["X", "Bot[1]"]);
    apply(&mut s, &signed(1, 30, &bumped(ancestor(), 3), &SECRET));
    assert!(!rules::is_nick_juped(&s, "X"), "a later config clears them");

    let (mut a, b) = split();
    let mut a_cfg = bumped(ancestor(), 2);
    a_cfg.nick_jupes = vec!["X".into()];
    apply(&mut a, &signed(1, 200 + HOUR, &a_cfg, &SECRET));
    let out = merge(vec![a, b]);
    let net = out.network.clone().expect("merged config");
    assert_eq!(net.nick_jupes, vec!["X"]);
    assert_eq!(
        netconfig::verify_chain(&out.network_chain, R1),
        Ok(Some(net))
    );
}

#[test]
fn sides_without_config_changes_need_no_merged_entry() {
    let (a, b) = split();
    let out = merge(vec![a.clone(), b]);
    assert_eq!(out.network_chain, a.network_chain);
    // One side ahead of the other: its head wins, no merged entry either.
    let (mut a, b) = split();
    apply(
        &mut a,
        &signed(1, 200 + HOUR, &bumped(ancestor(), 2), &SECRET),
    );
    let out = merge(vec![a.clone(), b]);
    assert_eq!(out.network_chain, a.network_chain);
    assert_eq!(out.network, a.network);
}

#[test]
fn key_rotation_on_one_side_is_taken() {
    let (mut a, b) = split();
    let mut rotated = bumped(ancestor(), 2);
    rotated.admin_key = netconfig::public_key(&OTHER);
    apply(&mut a, &signed(1, 200 + HOUR, &rotated, &SECRET));
    apply(
        &mut a,
        &signed(
            1,
            201 + HOUR,
            &bumped(with(rotated.clone(), member(6, 1)), 3),
            &OTHER,
        ),
    );
    let mut b = b;
    apply(
        &mut b,
        &signed(3, 200, &bumped(with(ancestor(), member(7, 1)), 2), &SECRET),
    );
    let out = merge(vec![a, b]);
    let net = out.network.clone().expect("cfg");
    assert_eq!(net.admin_key, netconfig::public_key(&OTHER));
    assert_eq!(member_ids(&net), vec![1, 2, 3, 4, 5, 6, 7]);
    assert_eq!(
        netconfig::verify_chain(&out.network_chain, R1),
        Ok(Some(net.clone()))
    );
    // The next config must be signed by the rotated key.
    let mut next = out.clone();
    apply(
        &mut next,
        &signed(1, 300 + HOUR, &bumped(net.clone(), 5), &SECRET),
    );
    assert_eq!(next.network.as_ref().map(|c| c.version), Some(4));
    apply(&mut next, &signed(1, 301 + HOUR, &bumped(net, 5), &OTHER));
    assert_eq!(next.network.as_ref().map(|c| c.version), Some(5));
}

#[test]
fn key_rotation_on_both_sides_goes_to_the_majority() {
    let (mut a, mut b) = split();
    let mut to_other = bumped(ancestor(), 2);
    to_other.admin_key = netconfig::public_key(&OTHER);
    let mut to_third = bumped(ancestor(), 2);
    to_third.admin_key = netconfig::public_key(&THIRD);
    apply(&mut a, &signed(1, 200 + HOUR, &to_other, &SECRET));
    apply(&mut b, &signed(3, 200, &to_third, &SECRET));
    let out = merge(vec![a, b]);
    assert_eq!(
        out.network.as_ref().map(|c| c.admin_key),
        Some(netconfig::public_key(&THIRD))
    );
}

#[test]
fn tampered_merged_entry_fails_verification() {
    let (mut a, mut b) = split();
    let mut a_cfg = bumped(with(ancestor(), member(6, 1)), 2);
    a_cfg.limits.nicklen = 9;
    let mut b_cfg = bumped(with(ancestor(), member(7, 1)), 2);
    b_cfg.limits.nicklen = 15;
    apply(&mut a, &signed(1, 200 + HOUR, &a_cfg, &SECRET));
    apply(&mut b, &signed(3, 200, &b_cfg, &SECRET));
    let out = merge(vec![a, b]);
    assert_eq!(out.network.as_ref().map(|c| c.limits.nicklen), Some(15));
    let last = out.network_chain.len() - 1;
    let tamper = |f: &dyn Fn(&mut ChainEntry)| {
        let mut chain = out.network_chain.clone();
        f(&mut chain[last]);
        chain
    };
    // Wrong version.
    let chain = tamper(&|e| {
        if let ChainEntry::Merged { version, .. } = e {
            *version = 9;
        }
    });
    assert_eq!(
        netconfig::verify_chain(&chain, R1).map_err(|e| e.rejection),
        Err(Rejection::BadMerge)
    );
    // A parent that is not in the chain.
    let chain = tamper(&|e| {
        if let ChainEntry::Merged { parents, .. } = e {
            parents[1].tip = netconfig::EntryId([0xff; 32]);
        }
    });
    assert_eq!(
        netconfig::verify_chain(&chain, R1).map_err(|e| e.rejection),
        Err(Rejection::BadParent)
    );
    // Duplicate parents.
    let chain = tamper(&|e| {
        if let ChainEntry::Merged { parents, .. } = e {
            parents[1] = parents[0].clone();
        }
    });
    assert_eq!(
        netconfig::verify_chain(&chain, R1).map_err(|e| e.rejection),
        Err(Rejection::BadParent)
    );
    // Swapped sides: the conflict rule now favours A, so the recomputed config no longer is the state's config.
    let chain = tamper(&|e| {
        if let ChainEntry::Merged { parents, .. } = e {
            let first = parents[0].side.clone();
            parents[0].side = std::mem::replace(&mut parents[1].side, first);
        }
    });
    assert_eq!(
        netconfig::verify_chain(&chain, R1).map(|c| c.map(|c| c.limits.nicklen)),
        Ok(Some(9))
    );
    let mut forged = runnable(&out);
    forged.network_chain = chain;
    assert_eq!(
        forged.validate(),
        Err(ircu3_core::state::InvalidState::NetworkChain)
    );
    // Out of canonical order.
    let mut chain = out.network_chain.clone();
    chain.swap(1, 2);
    assert_eq!(
        netconfig::verify_chain(&chain, R1).map_err(|e| e.rejection),
        Err(Rejection::NotCanonical)
    );
    // An entry that is not an ancestor of the head (two heads).
    let mut chain = out.network_chain.clone();
    chain.pop();
    assert_eq!(
        netconfig::verify_chain(&chain, R1).map_err(|e| e.rejection),
        Err(Rejection::NotCanonical)
    );
}

// ---- Properties ----

/// Random tips over `ancestor()`: the five hubs split into sides; each side removes, edits or adds members (a
/// change to a member outside its side is foreign), toggles a feature, sets a nick length or rotates the key.
fn arb_tips() -> impl Strategy<Value = Vec<ConfigTip>> {
    (
        prop::collection::vec(0usize..3, 5),
        prop::collection::vec((0usize..3, 0u8..6, 1u32..9, any::<bool>()), 0..10),
    )
        .prop_map(|(assign, edits)| {
            let mut groups: BTreeMap<usize, Vec<u32>> = BTreeMap::new();
            for (i, g) in assign.iter().enumerate() {
                groups.entry(*g).or_default().push(i as u32 + 1);
            }
            let mut tips: Vec<ConfigTip> = groups
                .values()
                .map(|side| tip(bumped(ancestor(), 4), side, &[]))
                .collect();
            for (n, (t, kind, id, flag)) in edits.into_iter().enumerate() {
                let len = tips.len();
                let t = &mut tips[t % len];
                let outside = !t.side.contains(&ServerId(id)) && id <= 5;
                let c = &mut t.config;
                match kind {
                    0 => {
                        *c = without(c.clone(), id);
                        if outside {
                            t.foreign.insert(ServerId(id));
                        }
                    }
                    1 => {
                        if let Some(m) = c.members.iter_mut().find(|m| m.id == ServerId(id)) {
                            m.address = Some(format!("moved{n}:1"));
                            if outside {
                                t.foreign.insert(ServerId(id));
                            }
                        }
                    }
                    2 => {
                        let mut m = member(id.max(6), 1);
                        m.address = Some(format!("new{n}:1"));
                        *c = with(c.clone(), m);
                    }
                    3 => c.features.ban_exceptions = flag,
                    4 => c.limits.nicklen = 9 + (n as u8 % 7),
                    _ => c.admin_key = netconfig::public_key(&[n as u8; 32]),
                }
                c.version = 4 + n as u64 % 3;
            }
            tips
        })
}

proptest! {
    #![proptest_config(ProptestConfig::with_cases(256))]

    /// Order-independent, always well formed, version max + 1, and no foreign change touches a member that is
    /// alive in a merging side.
    #[test]
    fn merge_configs_properties(tips in arb_tips(), rot in 0usize..3) {
        let base = ancestor();
        let m = merge_configs(&base, &tips, R1);
        let mut rev = tips.clone();
        rev.reverse();
        prop_assert_eq!(&merge_configs(&base, &rev, R1), &m);
        let mut rotated = tips.clone();
        let n = rotated.len();
        rotated.rotate_left(rot % n);
        prop_assert_eq!(&merge_configs(&base, &rotated, R1), &m);
        prop_assert_eq!(m.check(), Ok(()));
        let max = tips.iter().map(|t| t.config.version).max().unwrap_or(0);
        prop_assert_eq!(m.version, max + 1);
        // Members of the ancestor that only foreign tips changed keep their ancestor entry (unless the merge fell
        // back to a whole tip, which every tip's own valid config justifies).
        let all: BTreeSet<ServerId> = tips.iter().flat_map(|t| t.side.iter().copied()).collect();
        let fallback = tips.iter().any(|t| NetConfig { version: m.version, ..t.config.clone() } == m);
        if !fallback {
            for a in &base.members {
                let touched = tips.iter().any(|t| {
                    !t.foreign.contains(&a.id) && t.config.members.iter().find(|x| x.id == a.id) != Some(a)
                });
                if all.contains(&a.id) && !touched {
                    prop_assert_eq!(m.members.iter().find(|x| x.id == a.id), Some(a));
                }
            }
        }
    }
}
