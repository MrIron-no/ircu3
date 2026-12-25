//! Trust in the network config chain: even a compromised mesh member
//! cannot change the network config without the admin's signature. Every root of a chain carries the genesis admin
//! key, a `Merged` entry never reconciles unrelated roots, and a side state (a Merge blob) whose chain is not rooted
//! at the applying state's genesis key changes nothing.

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply::{apply, apply_with};
use ircu3_core::event::{Event, Payload, SideRef};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Incarnation, OriginId, ServerId};
use ircu3_core::merge::{SideState, merge_sides};
use ircu3_core::netconfig::{
    self, ChainEntry, MergeParent, NetConfig, NetFeatures, NetLimits, NetMember, NetQuorum,
    NetRole, Rejection, SignedNetConfig,
};
use ircu3_core::state::{InvalidState, State};

/// The rules version the tests check configs at.
const R1: u16 = ircu3_core::rules::INITIAL_RULES;

const ADMIN: [u8; 32] = [7; 32];
const EVIL: [u8; 32] = [42; 32];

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

fn config(version: u64, key: [u8; 32], members: Vec<NetMember>) -> NetConfig {
    NetConfig {
        version,
        name: "net".into(),
        admin_key: key,
        members,
        links: Vec::new(),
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

fn pinned() -> [u8; 32] {
    netconfig::public_key(&ADMIN)
}

fn legit(version: u64) -> NetConfig {
    config(version, pinned(), (1..=3).map(|i| member(i, 1)).collect())
}

fn entry(c: &NetConfig, secret: &[u8; 32], parent: Option<&ChainEntry>) -> ChainEntry {
    ChainEntry::Signed {
        parent: parent.map(ChainEntry::id),
        signed: SignedNetConfig {
            config: c.clone(),
            signature: c.sign(secret),
            votes: 3,
        },
        quorum: None,
    }
}

/// The reported attack (finding 1): the admin's chain `[l1, l2]`, plus a root `f` self-signed by a member's own key
/// (its name ground so that `id(f) > id(l1)`, keeping `l1` first) and a `Merged` entry over `l2` and `f` that makes
/// `f` the stronger tip (the attacker's own member carries most votes, and the side is the attacker's to write).
/// Returns the chain in canonical order and `f`'s config.
fn foreign_root_chain() -> (Vec<ChainEntry>, NetConfig) {
    let l1 = entry(&legit(1), &ADMIN, None);
    let l2 = entry(&legit(2), &ADMIN, Some(&l1));
    let mut evil_members: Vec<NetMember> = (1..=3).map(|i| member(i, 1)).collect();
    evil_members[2].votes = 60_000;
    evil_members.push(member(9, 1));
    let (f, f_config) = (0u32..)
        .map(|n| {
            let mut c = config(1, netconfig::public_key(&EVIL), evil_members.clone());
            c.name = format!("net{n}");
            (entry(&c, &EVIL, None), c)
        })
        .find(|(e, _)| e.id() > l1.id())
        .expect("some name sorts after l1");
    let mut parents = vec![
        MergeParent {
            tip: l2.id(),
            side: BTreeSet::from([ServerId(1)]),
        },
        MergeParent {
            tip: f.id(),
            side: BTreeSet::from([ServerId(3)]),
        },
    ];
    parents.sort_by_key(|p| p.tip);
    let merged = ChainEntry::Merged {
        parents,
        version: 3,
    };
    let mut chain = vec![l1, f, l2, merged];
    chain.sort_by_key(|e| (e.version(), e.id()));
    (
        chain,
        NetConfig {
            version: 3,
            ..f_config
        },
    )
}

/// A state of the admin's network at `legit(2)`, built by apply from its genesis.
fn honest() -> State {
    let mut s = State::genesis(Some(pinned()));
    for v in 1..=2 {
        let c = legit(v);
        apply(
            &mut s,
            &ev(
                1,
                v,
                Payload::NetworkConfig {
                    signature: c.sign(&ADMIN),
                    config: c,
                    votes: 3,
                },
            ),
        );
    }
    assert_eq!(s.network, Some(legit(2)));
    s
}

fn ev(server: u32, seq: u64, payload: Payload) -> Event {
    Event {
        origin: OriginId {
            server: ServerId(server),
            incarnation: Incarnation(1),
        },
        seq,
        stamp: Stamp {
            wall_ms: 10 * seq,
            counter: 0,
            server: ServerId(server),
            incarnation: Incarnation(1),
        },
        session: None,
        payload,
    }
}

/// The honest state with its chain and config swapped for `chain` (and what it verifies to, if anything).
fn with_chain(chain: Vec<ChainEntry>, network: Option<NetConfig>) -> State {
    State {
        network_chain: chain,
        network,
        ..honest()
    }
}

/// Finding 2: the admin's chain with a forged (unsigned) entry on top that hands the config to the attacker's key.
fn forged_entry_chain() -> (Vec<ChainEntry>, NetConfig) {
    let mut chain = honest().network_chain;
    let mut forged = config(
        3,
        netconfig::public_key(&EVIL),
        vec![member(3, 1), member(9, 1)],
    );
    forged.name = "net".into();
    chain.push(ChainEntry::Signed {
        parent: chain.last().map(ChainEntry::id),
        signed: SignedNetConfig {
            config: forged.clone(),
            signature: vec![0; 64],
            votes: 3,
        },
        quorum: None,
    });
    (chain, forged)
}

/// Finding 1, at the chain: a `Merged` entry over unrelated roots is refused, and so is a parentless entry not
/// signed by the pinned key, wherever it sits in the chain.
#[test]
fn foreign_root_merged_over_the_pinned_chain_is_refused() {
    let (chain, evil) = foreign_root_chain();
    assert_eq!(
        chain[0].signed_config().map(|c| c.admin_key),
        Some(pinned()),
        "the first entry is the admin's: a check of the first root alone passes"
    );
    assert_ne!(
        netconfig::verify_chain(&chain, R1),
        Ok(Some(evil.clone())),
        "the attacker's config must not come out"
    );
    assert_eq!(
        netconfig::verify_chain(&chain, R1).map_err(|e| e.rejection),
        Err(Rejection::BadParent)
    );
    // The foreign root alone under the pinned key: refused at its index.
    let foreign_index = chain
        .iter()
        .position(|e| e.signed_config().is_some_and(|c| c.admin_key != pinned()))
        .expect("foreign root");
    assert_eq!(
        netconfig::verify_chain_rooted(&chain[..=foreign_index], Some(pinned()), R1),
        Err(netconfig::ChainError {
            index: foreign_index,
            rejection: Rejection::WrongRoot,
        })
    );
    // As a state (a snapshot base): `validate` refuses it.
    let state = State {
        ..with_chain(chain, Some(evil))
    };
    assert_eq!(state.validate(), Err(InvalidState::NetworkChain));
}

/// `verify_chain_rooted` accepts the admin's own chain and refuses one rooted at another key, or any root at all
/// when nothing is pinned.
#[test]
fn rooted_verification_needs_the_pinned_key_on_every_root() {
    let s = honest();
    assert_eq!(
        netconfig::verify_chain_rooted(&s.network_chain, Some(pinned()), R1),
        Ok(Some(legit(2)))
    );
    assert_eq!(
        netconfig::verify_chain_rooted(&s.network_chain, None, R1).map_err(|e| e.rejection),
        Err(Rejection::WrongRoot)
    );
    assert_eq!(
        netconfig::verify_chain_rooted(&s.network_chain, Some(netconfig::public_key(&EVIL)), R1)
            .map_err(|e| e.rejection),
        Err(Rejection::WrongRoot)
    );
    assert_eq!(netconfig::verify_chain_rooted(&[], None, R1), Ok(None));
    assert!(s.chain_rooted_at(Some(pinned())));
    assert!(!s.chain_rooted_at(Some(netconfig::public_key(&EVIL))));
}

/// Finding 2: a side state whose chain carries a forged entry does not hand its config to the merge; the merged
/// chain is the admin's and verifies (before, the forged config came out and the chain did not verify, halting
/// every node in `unbacked_network`).
#[test]
fn merge_drops_a_side_chain_with_a_forged_entry() {
    let (chain, evil) = forged_entry_chain();
    let honest = honest();
    let mut forged = with_chain(chain, Some(evil.clone()));
    forged.side = Some(BTreeSet::from([ServerId(3)]));
    let mut ours = honest.clone();
    ours.side = Some(BTreeSet::from([ServerId(1), ServerId(2)]));
    let out = merge_sides(&[SideState { state: ours }, SideState { state: forged }]).state;
    assert_ne!(out.network, Some(evil));
    assert_eq!(out.network, Some(legit(2)));
    assert_eq!(out.network_chain, honest.network_chain);
    assert_eq!(
        netconfig::verify_chain_rooted(&out.network_chain, Some(pinned()), R1),
        Ok(out.network.clone())
    );
}

/// Finding 1 through a merge: a side state carrying the foreign-root chain does not bring the foreign root in.
#[test]
fn merge_drops_a_side_chain_with_a_foreign_root() {
    let (chain, evil) = foreign_root_chain();
    let honest = honest();
    let mut forged = with_chain(chain, Some(evil.clone()));
    forged.side = Some(BTreeSet::from([ServerId(3)]));
    let mut ours = honest.clone();
    ours.side = Some(BTreeSet::from([ServerId(1), ServerId(2)]));
    let out = merge_sides(&[SideState { state: ours }, SideState { state: forged }]).state;
    assert_eq!(out.network, Some(legit(2)));
    assert_eq!(out.network_chain, honest.network_chain);
    assert_eq!(out.admin_root, Some(pinned()));
}

/// Side states of different genesis roots merge to no root (fail closed), not to the smaller one.
#[test]
fn merge_of_different_genesis_roots_keeps_no_root() {
    let mut a = State::genesis(Some(pinned()));
    a.side = Some(BTreeSet::from([ServerId(1)]));
    let mut b = State::genesis(Some(netconfig::public_key(&EVIL)));
    b.side = Some(BTreeSet::from([ServerId(2)]));
    let out = merge_sides(&[SideState { state: a }, SideState { state: b }]).state;
    assert_eq!(out.admin_root, None);
}

/// A Merge whose side state does not carry this state's genesis root or a chain rooted at it is inert: the state is
/// unchanged. A member can emit a checkpoint (a one-side Merge, which takes its side state whole) naming any side
/// state it serves; before, that replaced the config with the attacker's.
#[test]
fn merge_with_a_forged_side_state_is_inert() {
    let (foreign_chain, foreign_config) = foreign_root_chain();
    let (forged_chain, forged_config) = forged_entry_chain();
    let other_genesis = State {
        admin_root: Some(netconfig::public_key(&EVIL)),
        ..honest()
    };
    let cases = [
        (
            "foreign root",
            with_chain(foreign_chain, Some(foreign_config)),
        ),
        (
            "forged entry",
            with_chain(forged_chain, Some(forged_config)),
        ),
        ("unbacked config", with_chain(Vec::new(), Some(legit(9)))),
        ("other genesis", other_genesis),
    ];
    for (name, blob_state) in cases {
        for sides in [1, 2] {
            let before = honest();
            let mut blobs = BTreeMap::new();
            let mut refs = Vec::new();
            let blob = SideState {
                state: blob_state.clone(),
            };
            refs.push(SideRef {
                side: BTreeSet::from([ServerId(3)]),
                cut: BTreeMap::new(),
                max_stamp: Stamp::ZERO,
                hash: blob.hash(),
            });
            blobs.insert(blob.hash(), blob);
            if sides == 2 {
                let ours = SideState {
                    state: before.clone(),
                };
                refs.push(SideRef {
                    side: BTreeSet::from([ServerId(1), ServerId(2)]),
                    cut: BTreeMap::new(),
                    max_stamp: Stamp::ZERO,
                    hash: ours.hash(),
                });
                blobs.insert(ours.hash(), ours);
            }
            let mut s = before.clone();
            let merge = ev(2, 5, Payload::Merge { sides: refs });
            assert_eq!(apply_with(&mut s, &merge, &blobs), Ok(()), "{name}/{sides}");
            assert_eq!(s, before, "{name}/{sides}: inert");
        }
    }
}

/// The honest counterpart: a checkpoint with a side state rooted at the genesis key applies.
#[test]
fn merge_with_a_rooted_side_state_applies() {
    let before = honest();
    let mut next = before.clone();
    let c = legit(3);
    apply(
        &mut next,
        &ev(
            1,
            3,
            Payload::NetworkConfig {
                signature: c.sign(&ADMIN),
                config: c,
                votes: 3,
            },
        ),
    );
    let blob = SideState {
        state: next.clone(),
    };
    let refs = vec![SideRef {
        side: BTreeSet::from([ServerId(1)]),
        cut: BTreeMap::new(),
        max_stamp: Stamp::ZERO,
        hash: blob.hash(),
    }];
    let blobs = BTreeMap::from([(blob.hash(), blob)]);
    let mut s = before;
    assert_eq!(
        apply_with(&mut s, &ev(2, 5, Payload::Merge { sides: refs }), &blobs),
        Ok(())
    );
    assert_eq!(s, next);
}
