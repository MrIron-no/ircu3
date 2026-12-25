use std::collections::{BTreeMap, BTreeSet};

use proptest::prelude::*;

use super::*;
use crate::hlc::Stamp;
use crate::ids::{Generation, Incarnation, OriginId};
use crate::merge::KillReason;
use crate::netconfig;
use crate::rules;
use crate::state::Exclusion;

// Session ids and their hand-written hex forms:
// A  = 11112222333344445555666677778888
// B  = aaaabbbbccccddddeeeeffff00001111
// B2 = aaaabbbbcccc00000000000000000002
// C  = c0c0c0c0000000000000000000000001
// Y  = ddddeeee000000000000000000000003
const A: SessionId = SessionId(0x1111_2222_3333_4444_5555_6666_7777_8888);
const B: SessionId = SessionId(0xaaaa_bbbb_cccc_dddd_eeee_ffff_0000_1111);
const B2: SessionId = SessionId(0xaaaa_bbbb_cccc_0000_0000_0000_0000_0002);
const C: SessionId = SessionId(0xc0c0_c0c0_0000_0000_0000_0000_0000_0001);
const Y: SessionId = SessionId(0xdddd_eeee_0000_0000_0000_0000_0000_0003);

fn origin(s: u32, i: u64) -> OriginId {
    OriginId {
        server: ServerId(s),
        incarnation: Incarnation(i),
    }
}

const O1: OriginId = OriginId {
    server: ServerId(1),
    incarnation: Incarnation(5),
};

fn stamp_of(o: OriginId, wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: o.server,
        incarnation: o.incarnation,
    }
}

fn ev(o: OriginId, seq: u64, session: Option<(SessionId, Generation)>, payload: Payload) -> Event {
    Event {
        origin: o,
        seq,
        stamp: stamp_of(o, 1000 + seq),
        session,
        payload,
    }
}

fn connect_from(o: OriginId, sid: SessionId, nick: &str) -> Event {
    ev(
        o,
        1,
        Some((sid, Generation(0))),
        Payload::UserConnect {
            session: sid,
            nick: nick.into(),
            ident: "id".into(),
            host: "host.example".into(),
        },
    )
}

fn connect(sid: SessionId, nick: &str) -> Event {
    connect_from(O1, sid, nick)
}

fn nick_change(sid: SessionId, nick: &str) -> Event {
    ev(
        O1,
        2,
        Some((sid, Generation(0))),
        Payload::NickChange {
            session: sid,
            nick: nick.into(),
        },
    )
}

fn quit(sid: SessionId) -> Event {
    ev(
        O1,
        3,
        Some((sid, Generation(0))),
        Payload::UserQuit {
            session: sid,
            reason: "bye".into(),
        },
    )
}

fn restarted(server: u32, old: u64) -> Event {
    ev(
        origin(9, 1),
        4,
        None,
        Payload::ServerRestarted {
            server: ServerId(server),
            old_incarnation: Incarnation(old),
        },
    )
}

fn activate(version: u16) -> Event {
    ev(origin(9, 1), 5, None, Payload::ActivateRules { version })
}

fn run(events: &[Event]) -> State {
    let mut st = State::new();
    for e in events {
        apply(&mut st, e);
    }
    st
}

fn nick_of(st: &State, sid: SessionId) -> &str {
    &st.users.get(&sid).expect("user exists").nick
}

fn nicks(pairs: &[(&str, SessionId)]) -> BTreeMap<String, SessionId> {
    pairs.iter().map(|(k, s)| ((*k).to_owned(), *s)).collect()
}

// ---- UserConnect and nick claims ----

#[test]
fn connect_creates_user_owned_by_origin() {
    let st = run(&[connect(A, "Alice")]);
    assert_eq!(
        st.users.get(&A),
        Some(&User {
            nick: "Alice".into(),
            ident: "id".into(),
            host: "host.example".into(),
            owner: O1,
            generation: Generation(0),
            realname: String::new(),
            account: None,
            away: None,
            channels: BTreeSet::new(),
            invisible: false,
            nick_ts: stamp_of(O1, 1001),
            hydra: None,
            ip: String::new(),
            umodes: Default::default(),
            oper: None,
            silence: Vec::new(),
            resume: None,
            bot: false,
            account_meta: Default::default(),
            connected_ms: stamp_of(O1, 1001).wall_ms,
        })
    );
    assert_eq!(st.nicks, nicks(&[("alice", A)]));
    assert!(st.channels.is_empty());
}

#[test]
fn connect_takes_generation_from_event_session() {
    let mut e = connect(A, "alice");
    e.session = Some((A, Generation(4)));
    let st = run(&[e.clone()]);
    assert_eq!(st.users.get(&A).map(|u| u.generation), Some(Generation(4)));
    e.session = None;
    let st = run(&[e]);
    assert_eq!(st.users.get(&A).map(|u| u.generation), Some(Generation(0)));
}

/// A `UserIntroduce` of `sid` for `nick` by `ident` from `ip`, stamped at `wall_ms` on server `server`.
fn intro_at(server: u32, sid: SessionId, nick: &str, ident: &str, ip: &str, wall_ms: u64) -> Event {
    let o = origin(server, 1);
    Event {
        origin: o,
        seq: wall_ms,
        stamp: stamp_of(o, wall_ms),
        session: Some((sid, Generation(0))),
        payload: Payload::UserIntroduce {
            session: sid,
            nick: nick.into(),
            ident: ident.into(),
            host: "host.example".into(),
            ip: ip.into(),
            realname: String::new(),
            account: None,
            umodes: Default::default(),
            tls: false,
            invisible: false,
            account_id: 0,
            account_flags: 0,
        },
    }
}

/// A `NickChange` of `sid` (introduced by [`intro_at`] on `server`) to `nick`, stamped at `wall_ms`.
fn change_at(server: u32, sid: SessionId, nick: &str, wall_ms: u64) -> Event {
    let o = origin(server, 1);
    Event {
        origin: o,
        seq: wall_ms,
        stamp: stamp_of(o, wall_ms),
        session: Some((sid, Generation(0))),
        payload: Payload::NickChange {
            session: sid,
            nick: nick.into(),
        },
    }
}

fn kills_of(st: &State) -> Vec<(SessionId, KillReason)> {
    st.nick_kills
        .iter()
        .map(|k| (k.session, k.reason.clone()))
        .collect()
}

// ---- Nick collisions (ircu2 `m_nick.c` 408-497) ----

#[test]
fn different_user_newer_registration_is_killed() {
    let st = run(&[
        intro_at(1, A, "alice", "a", "10.0.0.1", 10_000),
        intro_at(2, B, "ALICE", "b", "10.0.0.2", 20_000),
    ]);
    assert_eq!(nick_of(&st, A), "alice");
    assert!(!st.users.contains_key(&B));
    assert_eq!(st.nicks, nicks(&[("alice", A)]));
    assert_eq!(kills_of(&st), vec![(B, KillReason::OverruledByOlderNick)]);
}

#[test]
fn different_user_older_claim_kills_the_holder() {
    // The holder's nick TS is newer than the incoming claim's (an order apply does not prevent).
    let st = run(&[
        intro_at(2, B, "alice", "b", "10.0.0.2", 20_000),
        intro_at(1, A, "Alice", "a", "10.0.0.1", 10_000),
    ]);
    assert_eq!(nick_of(&st, A), "Alice");
    assert!(!st.users.contains_key(&B));
    assert_eq!(st.nicks, nicks(&[("alice", A)]));
    assert_eq!(kills_of(&st), vec![(B, KillReason::OverruledByOlderNick)]);
}

#[test]
fn same_user_and_ip_the_older_is_killed() {
    // The same user name (case-insensitive, `ircd_strcmp`) from the same IP: the user reconnected, the newer wins.
    let st = run(&[
        intro_at(1, A, "alice", "al", "10.0.0.1", 10_000),
        intro_at(2, B, "alice", "AL", "10.0.0.1", 20_000),
    ]);
    assert!(!st.users.contains_key(&A));
    assert_eq!(nick_of(&st, B), "alice");
    assert_eq!(st.nicks, nicks(&[("alice", B)]));
    assert_eq!(kills_of(&st), vec![(A, KillReason::SameUserHost)]);
}

#[test]
fn same_user_older_claim_is_killed() {
    let st = run(&[
        intro_at(2, B, "alice", "al", "10.0.0.1", 20_000),
        intro_at(1, A, "alice", "al", "10.0.0.1", 10_000),
    ]);
    assert!(!st.users.contains_key(&A));
    assert_eq!(nick_of(&st, B), "alice");
    assert_eq!(kills_of(&st), vec![(A, KillReason::SameUserHost)]);
}

#[test]
fn equal_ts_in_seconds_kills_both() {
    // IRCu's nick TS is in seconds: 10.1 s and 10.9 s are the same TS.
    let st = run(&[
        intro_at(1, A, "alice", "a", "10.0.0.1", 10_100),
        intro_at(2, B, "alice", "b", "10.0.0.2", 10_900),
    ]);
    assert!(st.users.is_empty());
    assert!(st.nicks.is_empty());
    assert_eq!(
        kills_of(&st),
        vec![
            (A, KillReason::OverruledByOlderNick),
            (B, KillReason::OverruledByOlderNick),
        ]
    );
    let st = run(&[
        intro_at(1, A, "alice", "a", "10.0.0.1", 10_000),
        intro_at(2, B, "alice", "a", "10.0.0.1", 10_000),
    ]);
    assert!(st.users.is_empty());
    assert_eq!(
        kills_of(&st),
        vec![(A, KillReason::SameUserHost), (B, KillReason::SameUserHost)]
    );
}

#[test]
fn the_ip_not_the_host_decides_differ() {
    // Same user name, same host text, different IP: different users (`m_nick.c` 416-417 compares the IP).
    let st = run(&[
        intro_at(1, A, "alice", "a", "10.0.0.1", 10_000),
        intro_at(2, B, "alice", "a", "10.0.0.2", 20_000),
    ]);
    assert_eq!(nick_of(&st, A), "alice");
    assert_eq!(kills_of(&st), vec![(B, KillReason::OverruledByOlderNick)]);
}

#[test]
fn unknown_ips_are_the_same_address() {
    // `UserConnect` carries no IP: ircu2's all-zero address on both sides, so the user name decides.
    let mut a = connect(A, "alice");
    a.stamp.wall_ms = 10_000;
    let mut b = connect_from(origin(2, 1), B, "alice");
    b.stamp.wall_ms = 20_000;
    let st = run(&[a, b]);
    assert!(!st.users.contains_key(&A));
    assert_eq!(nick_of(&st, B), "alice");
    assert_eq!(kills_of(&st), vec![(A, KillReason::SameUserHost)]);
}

#[test]
fn nick_change_onto_an_older_nick_of_another_user_kills_the_changer() {
    let st = run(&[
        intro_at(1, A, "alice", "a", "10.0.0.1", 10_000),
        intro_at(2, B, "bob", "b", "10.0.0.2", 11_000),
        change_at(2, B, "ALICE", 20_000),
    ]);
    assert_eq!(nick_of(&st, A), "alice");
    assert!(!st.users.contains_key(&B));
    assert_eq!(
        st.nicks,
        nicks(&[("alice", A)]),
        "the changer's old nick is free"
    );
    assert_eq!(kills_of(&st), vec![(B, KillReason::OverruledByOlderNick)]);
}

#[test]
fn nick_change_of_the_same_user_kills_the_older_holder() {
    let st = run(&[
        intro_at(1, A, "alice", "a", "10.0.0.1", 10_000),
        intro_at(2, B, "bob", "a", "10.0.0.1", 11_000),
        change_at(2, B, "alice", 20_000),
    ]);
    assert!(!st.users.contains_key(&A));
    assert_eq!(nick_of(&st, B), "alice");
    assert_eq!(st.users[&B].nick_ts.wall_ms, 20_000);
    assert_eq!(st.nicks, nicks(&[("alice", B)]));
    assert_eq!(kills_of(&st), vec![(A, KillReason::SameUserHost)]);
}

#[test]
fn nick_change_in_the_same_second_kills_both() {
    let st = run(&[
        intro_at(1, A, "alice", "a", "10.0.0.1", 10_000),
        intro_at(2, B, "bob", "b", "10.0.0.2", 10_200),
        change_at(2, B, "alice", 10_400),
    ]);
    assert!(st.users.is_empty());
    assert!(st.nicks.is_empty());
}

#[test]
fn collision_losers_leave_their_channels() {
    let mut st = run(&[intro_at(1, A, "alice", "a", "10.0.0.1", 10_000)]);
    let join = Event {
        payload: Payload::ChannelJoin {
            session: A,
            channel: "#c".into(),
            key: None,
        },
        ..intro_at(1, A, "alice", "a", "10.0.0.1", 10_500)
    };
    apply(&mut st, &join);
    assert!(st.channels.contains_key("#c"));
    apply(&mut st, &intro_at(2, B, "alice", "b", "10.0.0.2", 10_700));
    assert!(st.users.is_empty());
    assert!(st.channels.is_empty(), "the killed user's channel is gone");
}

#[test]
fn guest_like_nicks_are_ordinary_nicks() {
    // No nick is reserved: a 32-hex `Guest-` nick is taken like any other.
    let st = run(&[connect(Y, "Guest-aaaabbbbccccddddeeeeffff00001111")]);
    assert_eq!(nick_of(&st, Y), "Guest-aaaabbbbccccddddeeeeffff00001111");
}

#[test]
fn casefold_brackets_rfc1459() {
    let st = run(&[
        intro_at(1, A, "[Foo]", "a", "10.0.0.1", 10_000),
        intro_at(2, B, "{foo}", "b", "10.0.0.2", 20_000),
    ]);
    assert_eq!(nick_of(&st, A), "[Foo]");
    assert!(!st.users.contains_key(&B));
    assert_eq!(st.nicks.get("{foo}"), Some(&A));
}

#[test]
fn casefold_tilde_caret_and_backslash_pipe_collide() {
    let st = run(&[
        intro_at(1, A, "a~", "a", "10.0.0.1", 10_000),
        intro_at(2, B, "A^", "b", "10.0.0.2", 20_000),
    ]);
    assert!(!st.users.contains_key(&B));
    assert_eq!(st.nicks.get("a^"), Some(&A));
    let st = run(&[
        intro_at(1, A, "x\\y", "a", "10.0.0.1", 10_000),
        intro_at(2, B, "X|Y", "b", "10.0.0.2", 20_000),
    ]);
    assert!(!st.users.contains_key(&B));
    assert_eq!(st.nicks.get("x|y"), Some(&A));
}

#[test]
fn non_ascii_nicks_pass_through_unchanged() {
    let st = run(&[connect(A, "Ünï"), connect(B, "ünï"), connect(C, "ÉCOLE")]);
    assert_eq!(nick_of(&st, A), "Ünï");
    assert_eq!(nick_of(&st, B), "ünï");
    assert_eq!(nick_of(&st, C), "ÉCOLE");
    assert_eq!(st.nicks, nicks(&[("Ünï", A), ("ünï", B), ("École", C)]));
}

#[test]
fn duplicate_session_connect_ignored() {
    let before = run(&[connect(A, "alice")]);
    let mut after = before.clone();
    apply(&mut after, &connect_from(origin(2, 1), A, "bob"));
    assert_eq!(after, before);
}

// ---- NickChange ----

#[test]
fn nick_change_unknown_session_ignored() {
    let before = run(&[connect(A, "alice")]);
    let mut after = before.clone();
    apply(&mut after, &nick_change(B, "bob"));
    assert_eq!(after, before);
}

#[test]
fn nick_change_to_own_nick_in_different_case_updates_display_only() {
    let st = run(&[connect(A, "alice"), nick_change(A, "ALICE")]);
    assert_eq!(nick_of(&st, A), "ALICE");
    assert_eq!(st.nicks, nicks(&[("alice", A)]));
}

#[test]
fn nick_change_frees_old_nick_for_others() {
    let st = run(&[
        connect(A, "alice"),
        nick_change(A, "bob"),
        connect(B, "Alice"),
    ]);
    assert_eq!(nick_of(&st, A), "bob");
    assert_eq!(nick_of(&st, B), "Alice");
    assert_eq!(st.nicks, nicks(&[("alice", B), ("bob", A)]));
}

// ---- UserQuit ----

#[test]
fn quit_frees_nick() {
    let st = run(&[connect(A, "alice"), quit(A), connect(B, "ALICE")]);
    assert!(!st.users.contains_key(&A));
    assert_eq!(nick_of(&st, B), "ALICE");
    assert_eq!(st.nicks, nicks(&[("alice", B)]));
}

#[test]
fn quit_unknown_session_ignored() {
    let before = run(&[connect(A, "alice")]);
    let mut after = before.clone();
    apply(&mut after, &quit(B));
    assert_eq!(after, before);
}

// ---- Generation fence ----

#[test]
fn generation_fence_ignores_stale() {
    let mut c = connect(A, "alice");
    c.session = Some((A, Generation(2)));
    let mut st = run(&[c]);

    let mut stale = nick_change(A, "old");
    stale.session = Some((A, Generation(1)));
    apply(&mut st, &stale);
    assert_eq!(nick_of(&st, A), "alice");

    let mut stale_quit = quit(A);
    stale_quit.session = Some((A, Generation(0)));
    apply(&mut st, &stale_quit);
    assert!(st.users.contains_key(&A));

    let mut same = nick_change(A, "same");
    same.session = Some((A, Generation(2)));
    apply(&mut st, &same);
    assert_eq!(nick_of(&st, A), "same");

    let mut newer = nick_change(A, "newer");
    newer.session = Some((A, Generation(3)));
    apply(&mut st, &newer);
    assert_eq!(nick_of(&st, A), "newer");
    assert_eq!(st.nicks, nicks(&[("newer", A)]));
}

// ---- ServerRestarted (and C6) ----

#[test]
fn server_restarted_removes_only_old_incarnation_users() {
    let st = run(&[
        connect_from(origin(1, 5), A, "a5"),
        connect_from(origin(1, 6), B, "b6"),
        connect_from(origin(1, 7), C, "c7"),
        connect_from(origin(2, 5), B2, "d25"),
        restarted(1, 6),
    ]);
    assert_eq!(st.users.keys().copied().collect::<Vec<_>>(), vec![B2, C]);
    assert_eq!(st.nicks, nicks(&[("c7", C), ("d25", B2)]));
    let want: BTreeMap<ServerId, Incarnation> =
        [(ServerId(1), Incarnation(7))].into_iter().collect();
    assert_eq!(st.restarted, want);
}

#[test]
fn server_restarted_keeps_max_incarnation_and_is_idempotent() {
    let once = run(&[connect_from(origin(1, 5), A, "a"), restarted(1, 6)]);
    let twice = run(&[
        connect_from(origin(1, 5), A, "a"),
        restarted(1, 6),
        restarted(1, 6),
    ]);
    assert_eq!(once, twice);
    let lower_later = run(&[restarted(1, 6), restarted(1, 3)]);
    assert_eq!(
        lower_later.restarted.get(&ServerId(1)),
        Some(&Incarnation(7))
    );
    let higher_later = run(&[restarted(1, 3), restarted(1, 6)]);
    assert_eq!(
        higher_later.restarted.get(&ServerId(1)),
        Some(&Incarnation(7))
    );
}

#[test]
fn server_restarted_max_incarnation_does_not_overflow() {
    let st = run(&[
        connect_from(origin(1, u64::MAX), A, "a"),
        restarted(1, u64::MAX),
    ]);
    assert!(st.users.is_empty());
    assert_eq!(st.restarted.get(&ServerId(1)), Some(&Incarnation(u64::MAX)));
}

#[test]
fn connect_from_old_incarnation_ignored_after_restart() {
    let mut st = run(&[restarted(1, 6)]); // restarted[1] = 7
    apply(&mut st, &connect_from(origin(1, 6), A, "late"));
    apply(&mut st, &connect_from(origin(1, 5), B, "older"));
    assert!(st.users.is_empty());
    assert!(st.nicks.is_empty());
    apply(&mut st, &connect_from(origin(1, 7), C, "current"));
    apply(&mut st, &connect_from(origin(2, 1), B2, "other"));
    assert_eq!(st.users.keys().copied().collect::<Vec<_>>(), vec![B2, C]);
}

#[test]
fn connect_from_any_incarnation_accepted_before_restart() {
    let st = run(&[connect_from(origin(1, 1), A, "a")]);
    assert!(st.users.contains_key(&A));
}

// ---- ActivateRules ----

#[test]
fn activate_rules_takes_max() {
    let mut st = State::new();
    apply(&mut st, &activate(2));
    assert_eq!(st.rules_version, 2);
    apply(&mut st, &activate(1));
    assert_eq!(st.rules_version, 2);
    apply(&mut st, &activate(0));
    assert_eq!(st.rules_version, 2);
    apply(&mut st, &activate(5));
    assert_eq!(st.rules_version, 5);
}

#[test]
fn hash_changes_with_rules_version() {
    let before = State::new();
    let after = run(&[activate(2)]);
    assert_ne!(before.hash(), after.hash());
    let lower = run(&[activate(1)]);
    assert_eq!(before.hash(), lower.hash());
}

#[test]
fn probe_inserts_origin_value() {
    let p = |o: OriginId, v: u64| ev(o, 1, None, Payload::Probe { value: v });
    let st = run(&[p(O1, 7), p(O1, 7), p(origin(2, 1), 7), p(O1, 8)]);
    let want: BTreeSet<(OriginId, u64)> =
        [(O1, 7), (O1, 8), (origin(2, 1), 7)].into_iter().collect();
    assert_eq!(st.probes, want);
}

// ---- Exclude / Readmit ----

const X: OriginId = OriginId {
    server: ServerId(3),
    incarnation: Incarnation(7),
};

fn exclude_ev(by: OriginId, seq: u64, wall: u64, cutoff: u64, votes: u16, hub: u32) -> Event {
    Event {
        origin: by,
        seq,
        stamp: stamp_of(by, wall),
        session: None,
        payload: Payload::Exclude {
            origin: X,
            cutoff_seq: cutoff,
            votes,
            lowest_hub: ServerId(hub),
        },
    }
}

fn readmit_ev(to_seq: u64) -> Event {
    ev(
        origin(1, 5),
        9,
        None,
        Payload::Readmit {
            origin: X,
            from_seq: 1,
            to_seq,
        },
    )
}

#[test]
fn exclude_absent_inserts_entry() {
    let st = run(&[exclude_ev(origin(1, 5), 4, 2000, 10, 2, 1)]);
    assert_eq!(
        st.excluded.get(&X),
        Some(&Exclusion {
            cutoff_seq: 10,
            readmitted_to: 0,
            votes: 2,
            lowest_hub: ServerId(1),
            stamp: Stamp {
                wall_ms: 2000,
                counter: 0,
                server: ServerId(1),
                incarnation: Incarnation(5),
            },
            by: origin(1, 5),
            by_seq: 4,
        })
    );
}

#[test]
fn weaker_exclude_lowers_cutoff_only() {
    let st = run(&[
        exclude_ev(origin(1, 5), 4, 2000, 10, 2, 1),
        exclude_ev(origin(2, 5), 6, 1000, 8, 1, 1), // fewer votes: weaker
    ]);
    let ex = st.excluded.get(&X).expect("excluded");
    assert_eq!(ex.cutoff_seq, 8);
    assert_eq!(
        (ex.votes, ex.lowest_hub, ex.by, ex.by_seq),
        (2, ServerId(1), origin(1, 5), 4)
    );
    assert_eq!(ex.stamp.wall_ms, 2000);
}

#[test]
fn stronger_exclude_replaces_precedence_but_keeps_min_cutoff() {
    let st = run(&[
        exclude_ev(origin(1, 5), 4, 2000, 10, 2, 1),
        exclude_ev(origin(2, 5), 6, 3000, 12, 3, 4), // more votes: stronger
    ]);
    let ex = st.excluded.get(&X).expect("excluded");
    assert_eq!(ex.cutoff_seq, 10);
    assert_eq!(
        (ex.votes, ex.lowest_hub, ex.by, ex.by_seq),
        (3, ServerId(4), origin(2, 5), 6)
    );
    assert_eq!(ex.stamp.wall_ms, 3000);
}

#[test]
fn exclude_tie_on_votes_lower_hub_then_earlier_stamp_wins() {
    let st = run(&[
        exclude_ev(origin(1, 5), 4, 2000, 10, 2, 3),
        exclude_ev(origin(2, 5), 6, 3000, 10, 2, 2), // same votes, lower hub
    ]);
    assert_eq!(st.excluded.get(&X).map(|e| e.by), Some(origin(2, 5)));
    let st = run(&[
        exclude_ev(origin(1, 5), 4, 2000, 10, 2, 2),
        exclude_ev(origin(2, 5), 6, 1000, 10, 2, 2), // same votes and hub, earlier
    ]);
    assert_eq!(st.excluded.get(&X).map(|e| e.by), Some(origin(2, 5)));
    let st = run(&[
        exclude_ev(origin(1, 5), 4, 2000, 10, 2, 2),
        exclude_ev(origin(2, 5), 6, 3000, 10, 2, 2), // later: weaker
    ]);
    assert_eq!(st.excluded.get(&X).map(|e| e.by), Some(origin(1, 5)));
}

#[test]
fn readmit_absent_ignored() {
    let st = run(&[readmit_ev(10)]);
    assert!(st.excluded.is_empty());
}

#[test]
fn readmit_only_raises_and_never_removes() {
    let mut st = run(&[exclude_ev(origin(1, 5), 4, 2000, 3, 2, 1), readmit_ev(10)]);
    assert_eq!(st.excluded.get(&X).map(|e| e.readmitted_to), Some(10));
    apply(&mut st, &readmit_ev(5));
    assert_eq!(st.excluded.get(&X).map(|e| e.readmitted_to), Some(10));
    apply(&mut st, &readmit_ev(12));
    assert_eq!(st.excluded.get(&X).map(|e| e.readmitted_to), Some(12));
    // A later Exclude keeps the entry and its readmit horizon.
    apply(&mut st, &exclude_ev(origin(2, 5), 6, 3000, 20, 3, 1));
    let ex = st.excluded.get(&X).expect("exclusion is permanent");
    assert_eq!((ex.cutoff_seq, ex.readmitted_to, ex.votes), (3, 12, 3));
}

// ---- NetworkConfig ----

use crate::netconfig::{NetConfig, NetRole, TEST_SECRET, public_key, test_config, test_member};

fn netcfg_ev(seq: u64, config: &NetConfig, signature: Vec<u8>, votes: u16) -> Event {
    ev(
        origin(1, 1),
        seq,
        None,
        Payload::NetworkConfig {
            config: config.clone(),
            signature,
            votes,
        },
    )
}

fn signed(seq: u64, config: &NetConfig, votes: u16) -> Event {
    netcfg_ev(seq, config, config.sign(&TEST_SECRET), votes)
}

/// A state whose genesis pins the test admin key.
fn rooted() -> State {
    State::genesis(Some(public_key(&TEST_SECRET)))
}

/// `test_config(version)` without leaf s4.
fn without_leaf(version: u64) -> NetConfig {
    let mut c = test_config(version);
    c.members.retain(|m| m.id != ServerId(4));
    c.links.clear();
    c
}

#[test]
fn network_config_first_use_trusts_the_genesis_admin_root() {
    let mut st = rooted();
    // No current config: votes are not checked.
    apply(&mut st, &signed(1, &test_config(1), 0));
    assert_eq!(st.network, Some(test_config(1)));
}

/// M3: a first config whose key is not the genesis `admin_root` is a no-op everywhere,
/// however well signed (by its own key); with no root pinned, no config ever applies.
#[test]
fn network_config_first_use_needs_the_genesis_admin_root() {
    let other = [9u8; 32];
    let mut rogue = test_config(1);
    rogue.admin_key = public_key(&other);
    let rogue_ev = netcfg_ev(1, &rogue, rogue.sign(&other), 0);
    let mut st = rooted();
    let before = st.clone();
    apply(&mut st, &rogue_ev);
    assert_eq!(st, before);
    let mut unpinned = State::new();
    let before = unpinned.clone();
    apply(&mut unpinned, &rogue_ev);
    apply(&mut unpinned, &signed(2, &test_config(1), 0));
    assert_eq!(unpinned, before);
    // The pinned key still starts the chain afterwards.
    apply(&mut st, &signed(2, &test_config(1), 0));
    assert_eq!(st.network, Some(test_config(1)));
}

#[test]
fn network_config_first_use_needs_valid_signature() {
    let mut st = rooted();
    let c = test_config(1);
    apply(&mut st, &netcfg_ev(1, &c, c.sign(&[9; 32]), 3));
    assert_eq!(st.network, None);
    apply(&mut st, &netcfg_ev(1, &c, vec![0; 64], 3));
    assert_eq!(st.network, None);
}

#[test]
fn network_config_accepts_newer_signed_majority() {
    let mut st = rooted();
    apply(&mut st, &signed(1, &test_config(1), 0));
    apply(&mut st, &signed(2, &without_leaf(2), 2));
    assert_eq!(st.network, Some(without_leaf(2)));
}

#[test]
fn network_config_chain_records_every_accepted_config_with_its_proof() {
    let mut st = rooted();
    assert!(st.network_chain.is_empty());
    let first = signed(1, &test_config(1), 0);
    apply(&mut st, &first);
    // Refused: not newer. Not recorded.
    apply(&mut st, &signed(2, &test_config(1), 3));
    let second = signed(3, &without_leaf(2), 2);
    apply(&mut st, &second);
    let proof = |e: &Event| match &e.payload {
        Payload::NetworkConfig {
            config,
            signature,
            votes,
        } => netconfig::SignedNetConfig {
            config: config.clone(),
            signature: signature.clone(),
            votes: *votes,
        },
        _ => unreachable!("config event"),
    };
    let recorded: Vec<netconfig::SignedNetConfig> = st
        .network_chain
        .iter()
        .filter_map(|e| match e {
            netconfig::ChainEntry::Signed { signed, .. } => Some(signed.clone()),
            netconfig::ChainEntry::Merged { .. } => None,
        })
        .collect();
    assert_eq!(recorded, vec![proof(&first), proof(&second)]);
    assert_eq!(st.network_chain.len(), 2);
    assert_eq!(
        netconfig::verify_chain(&st.network_chain, crate::rules::INITIAL_RULES),
        Ok(st.network.clone())
    );
    assert_eq!(st.validate(), Ok(()));
}

#[test]
fn network_config_rejects_bad_signature() {
    let mut st = rooted();
    apply(&mut st, &signed(1, &test_config(1), 0));
    let next = without_leaf(2);
    let mut sig = next.sign(&TEST_SECRET);
    sig[10] ^= 0x40;
    apply(&mut st, &netcfg_ev(2, &next, sig, 3));
    assert_eq!(st.network, Some(test_config(1)));
}

#[test]
fn network_config_rejects_old_or_equal_version() {
    let mut st = rooted();
    apply(&mut st, &signed(1, &test_config(1), 0));
    apply(&mut st, &signed(1, &test_config(5), 3));
    assert_eq!(st.network, Some(test_config(5)));
    apply(&mut st, &signed(2, &without_leaf(5), 3));
    apply(&mut st, &signed(3, &without_leaf(4), 3));
    assert_eq!(st.network, Some(test_config(5)));
}

#[test]
fn network_config_rejects_new_key_after_first_use() {
    let mut st = rooted();
    apply(&mut st, &signed(1, &test_config(1), 0));
    let other = [9u8; 32];
    let mut rogue = without_leaf(2);
    rogue.admin_key = public_key(&other);
    apply(&mut st, &netcfg_ev(2, &rogue, rogue.sign(&other), 3));
    assert_eq!(st.network, Some(test_config(1)));
    // The current admin may rotate the key; the rotated key then signs the next one.
    apply(&mut st, &signed(3, &rogue, 3));
    assert_eq!(st.network, Some(rogue.clone()));
    let mut next = rogue.clone();
    next.version = 3;
    apply(&mut st, &signed(4, &next, 3));
    assert_eq!(st.network, Some(rogue));
    apply(&mut st, &netcfg_ev(5, &next, next.sign(&other), 3));
    assert_eq!(st.network, Some(next));
}

#[test]
fn network_config_rejects_unsorted_members() {
    let mut st = rooted();
    let mut c = test_config(1);
    c.members.reverse();
    apply(&mut st, &signed(1, &c, 0));
    assert_eq!(st.network, None);
}

#[test]
fn network_config_removes_users_of_removed_servers() {
    let leaf = origin(4, 7);
    let hub = origin(2, 7);
    let mut st = rooted();
    apply(&mut st, &connect_from(leaf, A, "alice"));
    apply(&mut st, &connect_from(hub, B, "bob"));
    apply(
        &mut st,
        &ev(
            leaf,
            2,
            Some((A, Generation(0))),
            Payload::ChannelJoin {
                session: A,
                channel: "#c".into(),
                key: None,
            },
        ),
    );
    apply(&mut st, &signed(1, &test_config(1), 0));
    assert!(st.users.contains_key(&A), "s4 is still a member");
    apply(&mut st, &signed(2, &without_leaf(2), 2));
    assert!(!st.users.contains_key(&A));
    assert!(!st.nicks.contains_key("alice"));
    assert!(!st.channels.contains_key("#c"), "last member left");
    assert!(st.users.contains_key(&B));
    assert_eq!(st.nicks.get("bob"), Some(&B));
}

#[test]
fn network_config_first_use_removes_users_of_non_members() {
    let mut st = rooted();
    apply(&mut st, &connect_from(origin(4, 7), A, "alice"));
    apply(&mut st, &connect_from(origin(9, 7), B, "bob"));
    apply(&mut st, &signed(1, &test_config(1), 0));
    assert!(st.users.contains_key(&A));
    assert!(!st.users.contains_key(&B));
}

#[test]
fn rejected_network_config_leaves_state_untouched() {
    let mut st = rooted();
    apply(&mut st, &connect_from(origin(9, 7), B, "bob"));
    apply(&mut st, &signed(1, &test_config(1), 0));
    apply(&mut st, &connect_from(origin(4, 7), A, "alice"));
    let before = st.clone();
    let next = without_leaf(2);
    apply(&mut st, &netcfg_ev(2, &next, next.sign(&[9; 32]), 3));
    assert_eq!(st, before);
}

#[test]
fn network_config_changes_state_hash() {
    let mut st = rooted();
    let before = st.hash();
    apply(&mut st, &signed(1, &test_config(1), 0));
    assert_ne!(st.hash(), before);
    let mid = st.hash();
    let mut changed = test_config(2);
    changed.members[3] = test_member(4, NetRole::Hub, 1);
    apply(&mut st, &signed(2, &changed, 3));
    assert_ne!(st.hash(), mid);
}

// ---- Membership gating ----

/// A state with `test_config(1)` applied, then `without_leaf(2)`: s4 is removed.
fn leaf_removed() -> State {
    let mut st = rooted();
    apply(&mut st, &signed(1, &test_config(1), 0));
    apply(&mut st, &signed(2, &without_leaf(2), 2));
    assert_eq!(st.network, Some(without_leaf(2)));
    st
}

#[test]
fn removed_origin_connect_ordered_after_config_is_ignored() {
    let mut st = leaf_removed();
    let before = st.clone();
    apply(&mut st, &connect_from(origin(4, 7), A, "alice"));
    assert_eq!(st, before);
    // A member still connects.
    apply(&mut st, &connect_from(origin(2, 7), B, "bob"));
    assert!(st.users.contains_key(&B));
}

#[test]
fn restarted_incarnation_of_removed_server_cannot_add_users() {
    let mut st = leaf_removed();
    apply(
        &mut st,
        &ev(
            origin(4, 8),
            1,
            None,
            Payload::ServerRestarted {
                server: ServerId(4),
                old_incarnation: Incarnation(7),
            },
        ),
    );
    // Its own restart is ignored too: the config already removed its users.
    assert_eq!(st.restarted.get(&ServerId(4)), None);
    let before = st.clone();
    apply(&mut st, &connect_from(origin(4, 8), A, "alice"));
    apply(
        &mut st,
        &ev(
            origin(4, 8),
            2,
            Some((A, Generation(0))),
            Payload::UserRegister {
                session: A,
                nick: "alice".into(),
                ident: "a".into(),
                host: "h".into(),
                realname: "A".into(),
                account: None,
                invisible: false,
            },
        ),
    );
    assert_eq!(st, before);
}

#[test]
fn non_member_events_are_ignored_except_fences() {
    let leaf = origin(4, 7);
    let mut st = rooted();
    apply(&mut st, &signed(1, &test_config(1), 0));
    apply(&mut st, &connect_from(origin(2, 7), B, "bob"));
    let mut st_removed = st.clone();
    apply(&mut st_removed, &signed(2, &without_leaf(2), 2));
    let st = st_removed;
    let ignored = [
        Payload::NickChange {
            session: B,
            nick: "x".into(),
        },
        Payload::ChannelJoin {
            session: B,
            channel: "#c".into(),
            key: None,
        },
        Payload::UserAway {
            session: B,
            message: Some("away".into()),
        },
        Payload::Probe { value: 1 },
        Payload::ActivateRules { version: 2 },
        Payload::NetworkConfig {
            config: without_leaf(3),
            signature: without_leaf(3).sign(&TEST_SECRET),
            votes: 3,
        },
    ];
    for p in ignored {
        let mut s = st.clone();
        apply(&mut s, &ev(leaf, 5, None, p.clone()));
        assert_eq!(s, st, "{p:?} from a non-member");
    }
    // Removals are ignored too: a removed server must not take a member's users away.
    let mut s = st.clone();
    apply(
        &mut s,
        &ev(
            leaf,
            5,
            Some((B, Generation(0))),
            Payload::UserQuit {
                session: B,
                reason: "bye".into(),
            },
        ),
    );
    assert_eq!(s, st, "UserQuit from a non-member");
    let mut s = st.clone();
    apply(
        &mut s,
        &ev(
            leaf,
            5,
            None,
            Payload::ServerRestarted {
                server: ServerId(2),
                old_incarnation: Incarnation(7),
            },
        ),
    );
    assert_eq!(s, st, "ServerRestarted from a non-member");
    // Fences are resolved by the Log from every origin; the state mirrors that resolution.
    let mut s = st.clone();
    apply(&mut s, &exclude_ev(leaf, 5, 2000, 3, 1, 1));
    assert!(s.excluded.contains_key(&X));
}

#[test]
fn removed_server_cannot_block_a_member_by_restarting_it_at_max() {
    // A new incarnation of removed s4 claims member s2 restarted at u64::MAX: applied, that
    // would wipe s2's users and refuse every later connect from s2 for good ([C6]).
    let mut st = rooted();
    apply(&mut st, &signed(1, &test_config(1), 0));
    apply(&mut st, &connect_from(origin(2, 7), B, "bob"));
    apply(&mut st, &signed(2, &without_leaf(2), 2));
    let before = st.clone();
    apply(
        &mut st,
        &ev(
            origin(4, 8),
            1,
            None,
            Payload::ServerRestarted {
                server: ServerId(2),
                old_incarnation: Incarnation(u64::MAX),
            },
        ),
    );
    assert_eq!(st, before);
    apply(&mut st, &connect_from(origin(2, 7), A, "alice"));
    assert!(st.users.contains_key(&A));
}

#[test]
fn non_member_events_apply_before_any_config() {
    let mut st = rooted();
    apply(&mut st, &connect_from(origin(9, 1), A, "alice"));
    assert!(st.users.contains_key(&A));
}

#[test]
fn readded_member_may_connect_again() {
    let mut st = leaf_removed();
    apply(&mut st, &signed(3, &test_config(3), 3));
    apply(&mut st, &connect_from(origin(4, 9), A, "alice"));
    assert!(st.users.contains_key(&A));
}

// ---- Properties ----

const SESSIONS: [SessionId; 5] = [A, B, B2, C, Y];

fn arb_session() -> impl Strategy<Value = SessionId> {
    prop_oneof![
        4 => prop::sample::select(SESSIONS.to_vec()),
        1 => any::<u128>().prop_map(SessionId),
    ]
}

fn arb_origin() -> impl Strategy<Value = OriginId> {
    prop_oneof![
        4 => (1u32..4, 1u64..4).prop_map(|(s, i)| origin(s, i)),
        1 => (any::<u32>(), any::<u64>()).prop_map(|(s, i)| origin(s, i)),
    ]
}

fn arb_nick() -> impl Strategy<Value = String> {
    prop_oneof![
        4 => prop::sample::select(vec![
            "alice", "ALICE", "[x]", "{X}", "a~", "A^", "b\\", "B|", "Ünï", "ünï",
            "Guest-aaaabbbbcccc", "guest-11112222",
        ])
        .prop_map(str::to_owned),
        1 => ".{0,12}",
    ]
}

/// Only introductions, nick changes and quits among `SESSIONS`, with no generation fence, two user names, two IPs
/// and nick TSs a few seconds apart, so every outcome of a collision (either side or both killed) comes up often.
fn arb_nick_churn_event() -> impl Strategy<Value = Event> {
    let session = || prop::sample::select(SESSIONS.to_vec());
    let ident = || prop::sample::select(vec!["a", "b"]);
    let ip = || prop::sample::select(vec!["10.0.0.1", "10.0.0.2"]);
    prop_oneof![
        4 => (session(), arb_nick(), ident(), ip(), 1u32..3, 10_000u64..14_000)
            .prop_map(|(s, n, i, a, server, ms)| intro_at(server, s, &n, i, a, ms)),
        4 => (session(), arb_nick(), 1u32..3, 10_000u64..14_000)
            .prop_map(|(s, n, server, ms)| change_at(server, s, &n, ms)),
        1 => session().prop_map(quit),
    ]
}

fn arb_payload() -> impl Strategy<Value = Payload> {
    prop_oneof![
        any::<u64>().prop_map(|value| Payload::Probe { value }),
        (arb_session(), arb_nick(), ".{0,4}", ".{0,4}").prop_map(|(session, nick, ident, host)| {
            Payload::UserConnect {
                session,
                nick,
                ident,
                host,
            }
        }),
        (arb_session(), arb_nick())
            .prop_map(|(session, nick)| Payload::NickChange { session, nick }),
        (arb_session(), ".{0,4}")
            .prop_map(|(session, reason)| Payload::UserQuit { session, reason }),
        (
            prop_oneof![1u32..4, any::<u32>()],
            prop_oneof![1u64..4, any::<u64>()]
        )
            .prop_map(|(s, i)| Payload::ServerRestarted {
                server: ServerId(s),
                old_incarnation: Incarnation(i),
            }),
        prop_oneof![0u16..4, any::<u16>()].prop_map(|version| Payload::ActivateRules { version }),
        (arb_origin(), any::<u64>(), any::<u16>(), any::<u32>()).prop_map(
            |(origin, cutoff_seq, votes, hub)| Payload::Exclude {
                origin,
                cutoff_seq,
                votes,
                lowest_hub: ServerId(hub),
            }
        ),
        (arb_origin(), any::<u64>(), any::<u64>()).prop_map(|(origin, from_seq, to_seq)| {
            Payload::Readmit {
                origin,
                from_seq,
                to_seq,
            }
        }),
        crate::netconfig::arb_network_config_payload(),
    ]
}

fn arb_event() -> impl Strategy<Value = Event> {
    (
        arb_origin(),
        any::<u64>(),
        any::<u64>(),
        any::<u32>(),
        proptest::option::of((arb_session(), prop_oneof![0u32..3, any::<u32>()])),
        arb_payload(),
    )
        .prop_map(|(o, seq, wall_ms, counter, session, payload)| Event {
            origin: o,
            seq,
            stamp: Stamp {
                wall_ms,
                counter,
                server: o.server,
                incarnation: o.incarnation,
            },
            session: session.map(|(s, g)| (s, Generation(g))),
            payload,
        })
}

/// Random events mixed with connects from servers 1-5 and valid signed configs (members
/// s1-s3, s1-s4 or s1-s5) of random versions, so servers join and leave the network.
fn arb_membership_event() -> impl Strategy<Value = Event> {
    let config = (0usize..3, 1u64..6).prop_map(|(shape, version)| {
        let mut c = test_config(version);
        match shape {
            0 => {
                c.members.retain(|m| m.id != ServerId(4));
                c.links.clear();
            }
            1 => {}
            _ => c.members.push(test_member(5, NetRole::Leaf, 0)),
        }
        signed(version, &c, 3)
    });
    prop_oneof![
        3 => arb_event(),
        3 => (1u32..6, 1u64..4, arb_session(), arb_nick())
            .prop_map(|(s, i, sid, nick)| connect_from(origin(s, i), sid, &nick)),
        1 => (1u32..6, 1u64..4, arb_session()).prop_map(|(s, i, sid)| ev(
            origin(s, i),
            2,
            Some((sid, Generation(0))),
            Payload::NickChange { session: sid, nick: "n".into() },
        )),
        2 => config,
    ]
}

/// Every nick mapping points at an existing user whose casefolded display nick is the key,
/// and every user owns exactly one mapping.
fn nick_index_consistent(st: &State) -> bool {
    st.nicks.len() == st.users.len()
        && st.nicks.iter().all(|(key, sid)| {
            st.users
                .get(sid)
                .is_some_and(|u| rules::casefold_rfc1459(&u.nick) == *key)
        })
}

proptest! {
    #[test]
    fn apply_never_panics(events in prop::collection::vec(arb_event(), 0..64)) {
        let mut st = State::new();
        for e in &events {
            apply(&mut st, e);
        }
        prop_assert!(nick_index_consistent(&st));
        prop_assert!(st.rules_version >= rules::INITIAL_RULES);
        // `State::validate` (snapshot bases) accepts every state apply reaches.
        if st.rules_version <= rules::SUPPORTED_MAX_RULES {
            prop_assert_eq!(st.validate(), Ok(()));
        }
    }

    /// Every payload is idempotent when the same event is applied twice in a row: connect
    /// and nick claims see their own mapping (and the reserved-fallback check depends only on
    /// the nick and session), quit/restart removals and set inserts are idempotent, and
    /// fences take min/max/strictly-stronger.
    #[test]
    fn applying_same_event_twice_equals_once(
        prefix in prop::collection::vec(arb_event(), 0..32),
        e in arb_event(),
    ) {
        let mut once = State::new();
        for p in &prefix {
            apply(&mut once, p);
        }
        apply(&mut once, &e);
        let mut twice = once.clone();
        apply(&mut twice, &e);
        prop_assert_eq!(once, twice);
    }

    /// Collisions never leave a nick held by two sessions or a mapping without its user.
    #[test]
    fn nick_index_consistent_under_nick_churn(
        events in prop::collection::vec(arb_nick_churn_event(), 0..48),
    ) {
        let mut st = State::new();
        for e in &events {
            apply(&mut st, e);
            prop_assert!(nick_index_consistent(&st));
        }
    }

    #[test]
    fn monotone_fields_never_decrease(
        events in prop::collection::vec(arb_event(), 0..64),
    ) {
        let mut st = State::new();
        for e in &events {
            let before = st.clone();
            apply(&mut st, e);
            prop_assert!(st.rules_version >= before.rules_version);
            for (o, ex) in &before.excluded {
                let now = st.excluded.get(o);
                prop_assert!(now.is_some(), "exclusion is permanent");
                if let Some(now) = now {
                    prop_assert!(now.readmitted_to >= ex.readmitted_to);
                    prop_assert!(now.cutoff_seq <= ex.cutoff_seq);
                    prop_assert!(now.precedence() <= ex.precedence());
                }
            }
            for (s, inc) in &before.restarted {
                prop_assert!(st.restarted.get(s).is_some_and(|i| i >= inc));
            }
            if let Some(old) = &before.network {
                let now = st.network.as_ref().map(|n| n.version);
                prop_assert!(now >= Some(old.version), "network version never decreases");
            }
        }
    }

    /// Once a network config applied, after every event no user belongs to a server
    /// outside it: configs remove such users and non-members cannot add any.
    #[test]
    fn no_user_belongs_to_non_member_server(
        events in prop::collection::vec(arb_membership_event(), 0..64),
    ) {
        let mut st = rooted();
        for e in &events {
            apply(&mut st, e);
            if let Some(net) = &st.network {
                let ids = net.member_ids();
                prop_assert!(
                    st.users.values().all(|u| ids.contains(&u.owner.server)),
                    "user of a non-member after {e:?}"
                );
            }
            prop_assert!(nick_index_consistent(&st));
            if st.rules_version <= rules::SUPPORTED_MAX_RULES {
                prop_assert_eq!(st.validate(), Ok(()), "after {:?}", e);
            }
        }
    }

    /// Random `NetworkConfig` payloads (valid or junk signatures, sorted or not) on a
    /// state with users: apply never panics, the config only changes to a well-formed newer
    /// one, and afterwards no user belongs to a server outside it.
    #[test]
    fn network_config_apply_never_panics(
        prefix in prop::collection::vec(arb_event(), 0..16),
        payloads in prop::collection::vec(crate::netconfig::arb_network_config_payload(), 1..12),
    ) {
        let mut st = rooted();
        for p in &prefix {
            apply(&mut st, p);
        }
        for (i, payload) in payloads.into_iter().enumerate() {
            let before = st.network.clone();
            apply(&mut st, &ev(origin(1, 1), 100 + i as u64, None, payload));
            if st.network != before {
                let now = st.network.as_ref().expect("never unset");
                prop_assert!(now.is_well_formed());
                prop_assert!(before.as_ref().is_none_or(|b| now.version > b.version));
                let ids = now.member_ids();
                prop_assert!(st.users.values().all(|u| ids.contains(&u.owner.server)));
            }
            prop_assert!(nick_index_consistent(&st));
            prop_assert_eq!(
                crate::netconfig::verify_chain(&st.network_chain, crate::rules::INITIAL_RULES),
                Ok(st.network.clone())
            );
        }
    }
}
