//! TLS client certificate fingerprints (rules 2, `rules::TLS_FINGERPRINT_RULES`): `UserTlsFingerprint` records one
//! just before an introduction or after a takeover, the users' fingerprints live in `State::tls_fingerprints`, and on
//! rules 1 none is kept and the state encodes as before.
//!
//! Expected values are written out by hand.

use std::collections::BTreeSet;

use ircu3_core::apply::apply;
use ircu3_core::encoding;
use ircu3_core::event::{Event, Payload};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::merge::{SideState, merge_sides};
use ircu3_core::rules;
use ircu3_core::state::{State, UserModes};

const ALICE: SessionId = SessionId(0xa1);
const BOB: SessionId = SessionId(0xb0);

fn fp(byte: &str) -> String {
    byte.repeat(32)
}

fn o(server: u32) -> OriginId {
    OriginId {
        server: ServerId(server),
        incarnation: Incarnation(1),
    }
}

fn ev(server: u32, wall_ms: u64, session: Option<SessionId>, payload: Payload) -> Event {
    Event {
        origin: o(server),
        seq: wall_ms,
        stamp: Stamp {
            wall_ms,
            counter: 0,
            server: ServerId(server),
            incarnation: Incarnation(1),
        },
        session: session.map(|s| (s, Generation(0))),
        payload,
    }
}

fn introduce(wall_ms: u64, sid: SessionId, nick: &str, tls: bool) -> Event {
    ev(
        1,
        wall_ms,
        Some(sid),
        Payload::UserIntroduce {
            session: sid,
            nick: nick.into(),
            ident: nick.into(),
            host: format!("{nick}.example"),
            ip: "192.0.2.1".into(),
            realname: String::new(),
            account: None,
            umodes: UserModes::default(),
            tls,
            invisible: false,
            account_id: 0,
            account_flags: 0,
        },
    )
}

fn fingerprint(server: u32, wall_ms: u64, sid: SessionId, f: Option<String>) -> Event {
    ev(
        server,
        wall_ms,
        Some(sid),
        Payload::UserTlsFingerprint {
            session: sid,
            fingerprint: f,
        },
    )
}

/// A fresh state at rules version `version` (`ActivateRules`).
fn at_rules(version: u16) -> State {
    let mut s = State::new();
    apply(&mut s, &ev(1, 1, None, Payload::ActivateRules { version }));
    assert_eq!(s.rules_version, version);
    s
}

/// Alice introduced on TLS with her certificate's fingerprint sent first, as her server sends them.
fn with_alice(version: u16) -> State {
    let mut s = at_rules(version);
    apply(&mut s, &fingerprint(1, 9, ALICE, Some(fp("0f"))));
    apply(&mut s, &introduce(10, ALICE, "alice", true));
    s
}

fn of(s: &State, sid: SessionId) -> Option<&str> {
    s.tls_fingerprints.get(&sid).map(String::as_str)
}

#[test]
fn the_form_is_ircu2s_lowercase_sha256_hex() {
    assert!(rules::valid_tls_fingerprint(&fp("0f")));
    assert!(rules::valid_tls_fingerprint(&"0123456789abcdef".repeat(4)));
    assert!(!rules::valid_tls_fingerprint(&fp("0F")));
    assert!(!rules::valid_tls_fingerprint(&fp("0f")[1..]));
    assert!(!rules::valid_tls_fingerprint(&format!("{}0", fp("0f"))));
    assert!(!rules::valid_tls_fingerprint(&"0f:".repeat(32)[..95]));
    assert!(!rules::valid_tls_fingerprint(""));
}

/// Rules 1: `UserTlsFingerprint` changes nothing, before an introduction or after it, so the state is (and encodes
/// as) the one a build without fingerprints holds.
#[test]
fn rules_1_keeps_no_fingerprint() {
    let s = with_alice(1);
    assert!(s.tls_fingerprints.is_empty());
    let mut without = at_rules(1);
    apply(&mut without, &introduce(10, ALICE, "alice", true));
    assert_eq!(s, without);
    assert_eq!(encoding::encode(&s), encoding::encode(&without));
    let mut t = s.clone();
    apply(&mut t, &fingerprint(1, 20, ALICE, Some(fp("1e"))));
    assert_eq!(t, s);
}

/// Rules 2: the fingerprint sent just before the introduction is the user's when the user is created on TLS; for a
/// user not on TLS it is dropped, and a malformed one is never recorded.
#[test]
fn rules_2_keeps_the_fingerprint_sent_before_the_introduction() {
    let mut s = with_alice(2);
    assert_eq!(of(&s, ALICE), Some(fp("0f").as_str()));
    apply(&mut s, &fingerprint(1, 11, BOB, Some(fp("0f"))));
    assert_eq!(
        of(&s, BOB),
        Some(fp("0f").as_str()),
        "recorded for the introduction"
    );
    apply(&mut s, &introduce(12, BOB, "bob", false));
    assert_eq!(of(&s, BOB), None, "bob is not +z");
    let carol = SessionId(0xc0);
    apply(&mut s, &fingerprint(1, 13, carol, Some(fp("0F"))));
    apply(&mut s, &introduce(14, carol, "carol", true));
    assert_eq!(of(&s, carol), None, "malformed");
    // `HydraIntroduce` keeps it as `UserIntroduce` does.
    let dave = SessionId(0xd0);
    apply(&mut s, &fingerprint(1, 15, dave, Some(fp("2d"))));
    apply(
        &mut s,
        &ev(
            1,
            16,
            Some(dave),
            Payload::HydraIntroduce {
                session: dave,
                nick: "dave".into(),
                ident: "dave".into(),
                host: "dave.example".into(),
                ip: "192.0.2.4".into(),
                realname: String::new(),
                account: None,
                umodes: UserModes::default(),
                tls: true,
                invisible: false,
                token_hash: [1; 32],
                uplinks: BTreeSet::new(),
                account_id: 0,
                account_flags: 0,
            },
        ),
    );
    assert_eq!(of(&s, dave), Some(fp("2d").as_str()));
}

/// After a takeover, the owner's server's `UserTlsFingerprint` replaces the fingerprint (`None` clears it); another
/// server's, a malformed one or one for a user without `+z` changes nothing; the entry goes with the user.
#[test]
fn a_takeover_replaces_the_fingerprint() {
    let mut s = with_alice(2);
    apply(&mut s, &fingerprint(1, 20, ALICE, Some(fp("1e"))));
    assert_eq!(of(&s, ALICE), Some(fp("1e").as_str()));
    let before = s.clone();
    apply(&mut s, &fingerprint(2, 21, ALICE, Some(fp("2d"))));
    assert_eq!(s, before, "not the owner's server");
    apply(&mut s, &fingerprint(1, 22, ALICE, Some("1E".repeat(32))));
    assert_eq!(s, before, "malformed");
    apply(&mut s, &fingerprint(1, 23, ALICE, None));
    assert_eq!(of(&s, ALICE), None);

    apply(&mut s, &introduce(24, BOB, "bob", false));
    let before = s.clone();
    apply(&mut s, &fingerprint(1, 25, BOB, Some(fp("0f"))));
    assert_eq!(s, before, "bob is not +z");

    let mut s = with_alice(2);
    apply(
        &mut s,
        &ev(
            1,
            30,
            Some(ALICE),
            Payload::UserQuit {
                session: ALICE,
                reason: "bye".into(),
            },
        ),
    );
    assert!(s.tls_fingerprints.is_empty(), "gone with the user");
}

/// From rules 2 the binary formats carry the fingerprints after the other fields: postcard (snapshots, merge blobs,
/// the state hash) writes the derived fields as before and then the map; the hot-reload MessagePack holds them too.
/// JSON (`GET /state`) never shows them.
#[test]
fn the_encodings_of_a_rules_2_state() {
    let s = with_alice(2);
    let mut empty = s.clone();
    empty.tls_fingerprints.clear();
    let bytes = encoding::encode(&s);
    let fields = encoding::encode(&empty);
    // `fields` ends with the empty map (one zero byte).
    assert_eq!(fields.last(), Some(&0));
    let mut expected = fields[..fields.len() - 1].to_vec();
    expected.extend(encoding::encode(&s.tls_fingerprints));
    assert_eq!(bytes, expected);
    assert_eq!(encoding::decode::<State>(&bytes).as_ref(), Ok(&s));
    assert_ne!(s.hash(), empty.hash());

    let named = rmp_serde::to_vec_named(&s).expect("msgpack");
    let back: State = rmp_serde::from_slice(&named).expect("decode");
    assert_eq!(back, s);

    let text = serde_json::to_string(&s).expect("json");
    assert!(!text.contains(&fp("0f")), "{text}");
    let from_json: State = serde_json::from_str(&text).expect("parse");
    assert_eq!(from_json, empty);
}

/// A merge keeps the fingerprint of each merged user from the side whose record is the newest (here the one that
/// recorded a takeover's fingerprint), and drops one recorded for an introduction that never came.
#[test]
fn a_merge_keeps_each_users_fingerprint() {
    let base = with_alice(2);
    let mut a = base.clone();
    apply(&mut a, &fingerprint(1, 20, ALICE, Some(fp("1e"))));
    apply(&mut a, &fingerprint(1, 21, BOB, Some(fp("2d"))));
    let b = base.clone();
    let merged = merge_sides(&[SideState { state: a }, SideState { state: b }]);
    assert_eq!(
        merged
            .state
            .tls_fingerprints
            .get(&ALICE)
            .map(String::as_str),
        Some(fp("1e").as_str())
    );
    assert!(!merged.state.tls_fingerprints.contains_key(&BOB));
}
