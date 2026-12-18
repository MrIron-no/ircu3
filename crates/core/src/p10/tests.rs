use std::collections::{BTreeMap, BTreeSet};

use super::strict::*;
use super::*;
use crate::state::ChannelModes;

fn claim<'a>(ts: u64, ident: &'a str, ip: &'a str) -> NickClaim<'a> {
    NickClaim { ts, ident, ip }
}

/// ircu2 `m_nick.c` 446-497: different user@IP: the younger dies; same: the older dies; equal TS: both.
#[test]
fn nick_collision_follows_ms_nick() {
    let cases = [
        // (new ts, old ts, same user@ip, outcome)
        (10, 20, false, Collision::OldDies),
        (20, 10, false, Collision::NewDies),
        (10, 20, true, Collision::NewDies),
        (20, 10, true, Collision::OldDies),
        (15, 15, false, Collision::BothDie),
        (15, 15, true, Collision::BothDie),
    ];
    for (new_ts, old_ts, same, want) in cases {
        let old = claim(old_ts, "user", "10.0.0.1");
        let new = if same {
            claim(new_ts, "USER", "10.0.0.1")
        } else {
            claim(new_ts, "user", "10.0.0.2")
        };
        assert_eq!(nick_collision(new, old), want, "{new_ts} {old_ts} {same}");
    }
    // The user name alone makes them differ (`ircd_strcmp`); `~user` is another user.
    assert_eq!(
        nick_collision(
            claim(20, "~user", "10.0.0.1"),
            claim(10, "user", "10.0.0.1")
        ),
        Collision::NewDies
    );
    // IPs compare as addresses: `::ffff:10.0.0.1` is `10.0.0.1`.
    assert_eq!(
        nick_collision(
            claim(20, "u", "::ffff:10.0.0.1"),
            claim(10, "u", "10.0.0.1")
        ),
        Collision::OldDies
    );
}

/// An unknown IP (ircu2 holds an all-zero address: P10 `AAAAAA`, the border's `""`) is one address, whatever its
/// text: `""`, `0.0.0.0`, `::` and text that is no address are the same, so the border's mirror (which holds
/// `0.0.0.0` for any of them) and apply decide alike.
#[test]
fn unknown_ips_are_one_address() {
    for (a, b) in [
        ("", "0.0.0.0"),
        ("", "::"),
        ("0.0.0.0", "::ffff:0.0.0.0"),
        ("", "not-an-ip"),
        ("bogus", "other-bogus"),
    ] {
        assert!(!differ(claim(1, "u", a), claim(2, "u", b)), "{a:?} {b:?}");
        assert_eq!(
            nick_collision(claim(20, "u", a), claim(10, "u", b)),
            Collision::OldDies,
            "{a:?} {b:?}"
        );
    }
    assert!(differ(claim(1, "u", ""), claim(1, "u", "10.0.0.1")));
    assert!(differ(claim(1, "u", "10.0.0.1"), claim(1, "v", "10.0.0.1")));
    assert!(!differ(
        claim(1, "U", "10.0.0.1"),
        claim(1, "u", "::ffff:10.0.0.1")
    ));
}

/// The two servers of a collision decide alike: what one kills of the other's claim, the other kills of its own.
#[test]
fn nick_collision_is_the_same_decision_from_both_sides() {
    for (a, b) in [(10, 20), (20, 10), (5, 5)] {
        for same in [true, false] {
            let x = claim(a, "u", "10.0.0.1");
            let y = claim(b, "u", if same { "10.0.0.1" } else { "10.0.0.9" });
            let here = nick_collision(x, y);
            let there = nick_collision(y, x);
            let mirrored = match there {
                Collision::NewDies => Collision::OldDies,
                Collision::OldDies => Collision::NewDies,
                Collision::BothDie => Collision::BothDie,
            };
            assert_eq!(here, mirrored, "{a} {b} {same}");
        }
    }
}

fn modes() -> ChannelModes {
    ChannelModes::default()
}

/// `netride_modes` (`m_burst.c` 110-140) and who it kicks (308-318).
#[test]
fn net_ride_table() {
    let key = |k: &str| ChannelModes {
        key: Some(k.into()),
        ..modes()
    };
    assert!(!NetRide::of(&modes(), None).any());
    assert!(
        NetRide::of(&key("x"), None).key_mismatch,
        "our no key is \"\""
    );
    assert!(!NetRide::of(&key("x"), Some("x")).key_mismatch);
    assert!(NetRide::of(&key("X"), Some("x")).key_mismatch, "strcmp");
    let plain = RiderTraits::default();
    let oper = RiderTraits {
        oper: true,
        ..plain
    };
    let i = NetRide::of(
        &ChannelModes {
            invite_only: true,
            ..modes()
        },
        None,
    );
    assert!(i.kicks(plain) && !i.kicks(oper));
    let r = NetRide::of(
        &ChannelModes {
            reg_only: true,
            ..modes()
        },
        None,
    );
    assert!(r.kicks(plain));
    assert!(!r.kicks(RiderTraits {
        account: true,
        ..plain
    }));
    let z = NetRide::of(
        &ChannelModes {
            tls_only: true,
            ..modes()
        },
        None,
    );
    assert!(z.kicks(oper) && !z.kicks(RiderTraits { tls: true, ..plain }));
    let k = NetRide::of(&key("x"), Some("y"));
    assert!(k.kicks(oper), "a key mismatch kicks everyone");
}

fn chan(
    ts: u64,
    modes: ChannelModes,
    members: &[(u8, bool, bool)],
    bans: &[&str],
) -> BurstChannel<u8> {
    BurstChannel {
        ts,
        modes,
        members: members.iter().map(|(k, o, v)| (*k, (*o, *v))).collect(),
        bans: bans.iter().map(|b| (*b).to_owned()).collect(),
    }
}

#[test]
fn older_burst_wipes_our_side_and_kicks_net_riders() {
    let ours = chan(
        200,
        ChannelModes {
            moderated: true,
            ..modes()
        },
        &[(1, true, true), (2, false, false)],
        &["*!*@a"],
    );
    let theirs = chan(
        100,
        ChannelModes {
            invite_only: true,
            ..modes()
        },
        &[(9, true, false)],
        &["*!*@b"],
    );
    let out = burst(&ours, &theirs, |k| {
        Some(RiderTraits {
            oper: *k == 2,
            ..RiderTraits::default()
        })
    });
    assert!(out.wiped && out.net_ride);
    assert_eq!(out.riders, BTreeSet::from([1]));
    assert_eq!(out.channel.ts, 100);
    assert_eq!(out.channel.modes, theirs.modes);
    assert_eq!(
        out.channel.members,
        BTreeMap::from([(2, (false, false)), (9, (true, false))])
    );
    assert_eq!(out.channel.bans, BTreeSet::from(["*!*@b".to_owned()]));
}

#[test]
fn equal_burst_adds_modes_members_and_bans() {
    let ours = chan(
        100,
        ChannelModes {
            key: Some("bbb".into()),
            limit: Some(10),
            private: true,
            ..modes()
        },
        &[(1, true, false)],
        &["*!*@a.example", "*!*@x"],
    );
    let theirs = chan(
        100,
        ChannelModes {
            key: Some("aaa".into()),
            limit: Some(20),
            secret: true,
            ..modes()
        },
        &[(1, false, true), (9, true, false)],
        &["*!*@*.example"],
    );
    let out = burst(&ours, &theirs, |_| Some(RiderTraits::default()));
    assert!(!out.wiped && out.riders.is_empty());
    let m = &out.channel.modes;
    assert_eq!(
        m.key.as_deref(),
        Some("aaa"),
        "smaller key (channel.c 2566-2570)"
    );
    assert_eq!(m.limit, Some(10), "smaller limit (channel.c 2449-2456)");
    assert!(m.secret && !m.private);
    assert_eq!(
        out.channel.members,
        BTreeMap::from([(1, (true, true)), (9, (true, false))])
    );
    assert_eq!(
        out.channel.bans,
        BTreeSet::from(["*!*@*.example".to_owned(), "*!*@x".to_owned()]),
        "the encompassed ban goes"
    );
}

#[test]
fn newer_burst_adds_members_without_status() {
    let ours = chan(
        100,
        ChannelModes {
            invite_only: true,
            ..modes()
        },
        &[(1, true, false)],
        &[],
    );
    let theirs = chan(200, modes(), &[(9, true, true)], &["*!*@b"]);
    let out = burst(&ours, &theirs, |_| Some(RiderTraits::default()));
    assert!(!out.wiped && out.riders.is_empty());
    assert_eq!(out.channel.ts, 100);
    assert_eq!(out.channel.modes, ours.modes);
    assert!(out.channel.bans.is_empty());
    assert_eq!(
        out.channel.members,
        BTreeMap::from([(1, (true, false)), (9, (false, false))])
    );
}

/// `m_burst.c` 233-260: a zannel burst a few seconds older does not deop our side.
#[test]
fn zannel_burst_within_four_seconds_keeps_our_ts() {
    let ours = chan(104, modes(), &[(1, true, false)], &[]);
    let zannel = chan(100, modes(), &[], &[]);
    let out = burst(&ours, &zannel, |_| Some(RiderTraits::default()));
    assert!(!out.wiped);
    assert_eq!(out.channel.members, BTreeMap::from([(1, (true, false))]));
    let far = chan(99, modes(), &[], &[]);
    let out = burst(&ours, &far, |_| Some(RiderTraits::default()));
    assert!(out.wiped, "five seconds older wipes");
    assert_eq!(out.channel.members, BTreeMap::from([(1, (false, false))]));
}

/// `m_create.c` 166-232.
#[test]
fn create_table() {
    let now = 1_000;
    assert_eq!(create(100, 100, now, false), Create::Op, "same TS");
    assert_eq!(
        create(200, 100, now, false),
        Create::Op,
        "older TS corrects ours"
    );
    assert_eq!(
        create(100, 101, now, false),
        Create::NoOp,
        "newer, not bursting"
    );
    assert_eq!(
        create(100, 104, now, true),
        Create::Op,
        "bursting, within 4 s"
    );
    assert_eq!(
        create(100, 105, now, true),
        Create::NoOp,
        "bursting, beyond 4 s"
    );
    let now = 1_000_000;
    assert_eq!(
        create(now, now - TS_LAG_TIME - 1, now, false),
        Create::NoOp,
        "older than a day"
    );
    // 197-216: a stale CREATE from a bursting server is a badop only beyond 4 s past our TS; an older one keeps the
    // op and sets our TS (226-230).
    assert_eq!(
        create(now, now - TS_LAG_TIME - 1, now, true),
        Create::Op,
        "older than a day, bursting, older TS"
    );
    let old = now - TS_LAG_TIME - 10;
    assert_eq!(create(old, old + 4, now, true), Create::Op);
    assert_eq!(create(old, old + 5, now, true), Create::NoOp);
}

#[test]
fn join_mode_and_topic_ts_tables() {
    assert!(join_wipes(100, Some(99)));
    assert!(!join_wipes(100, Some(100)) && !join_wipes(100, Some(101)));
    assert!(!join_wipes(100, None) && !join_wipes(100, Some(0)));
    assert_eq!(mode_ts(100, None), ModeTs::Apply);
    assert_eq!(mode_ts(100, Some(100)), ModeTs::Apply);
    assert_eq!(mode_ts(100, Some(0)), ModeTs::Apply);
    assert_eq!(mode_ts(100, Some(50)), ModeTs::Adopt(50));
    assert_eq!(mode_ts(100, Some(150)), ModeTs::Ignore);
    assert!(topic_accepted(100, None, None, None));
    assert!(topic_accepted(100, Some(50), Some(100), Some(60)));
    assert!(
        !topic_accepted(100, None, Some(150), None),
        "our channel is older"
    );
    assert!(topic_accepted(100, None, Some(50), None));
    assert!(
        !topic_accepted(100, Some(70), None, Some(60)),
        "our topic is newer"
    );
}

#[test]
fn config_check() {
    let ok = P10Config {
        name: "mesh.example.net".into(),
        numeric: ServerNumeric(5),
        description: "the mesh".into(),
        gateway: "gw1".into(),
        oper_class: "oper".into(),
        uworld: vec!["services.example.net".into()],
        servers: vec!["*.example.net".into()],
        uplinks: vec!["hub.example.net".into()],
        network_features: false,
        network_time: false,
    };
    assert_eq!(ok.check(), Ok(()));
    assert!(ok.is_uworld("SERVICES.example.net"));
    assert!(ok.is_uplink("HUB.example.net") && !ok.is_uplink("services.example.net"));
    assert!(ok.server_allowed("hub.EXAMPLE.net") && !ok.server_allowed("hub.other.org"));
    let bad = |f: &dyn Fn(&mut P10Config)| {
        let mut c = ok.clone();
        f(&mut c);
        c.check().is_err()
    };
    assert!(bad(&|c| c.name = "nodot".into()));
    assert!(bad(&|c| c.name = "a b.c".into()));
    assert!(bad(&|c| c.numeric = ServerNumeric(4096)));
    assert!(bad(&|c| c.description = "x".repeat(51)));
    assert!(bad(&|c| c.uworld = vec!["x".into()]));
    assert!(bad(&|c| c.servers = vec!["a b".into()]));
    assert!(bad(&|c| c.uworld = vec!["a.b".into(); 33]));
    assert!(bad(&|c| c.uplinks.clear()));
    assert!(bad(&|c| c.uplinks = vec!["a.example.net".into(); 33]));
    assert!(bad(&|c| c.uplinks = vec!["nodot".into()]));
    assert!(bad(&|c| c.uplinks = vec!["mesh.example.net".into()]));
    assert!(bad(&|c| c.uplinks = vec!["hub.other.org".into()]));
    // The compatibility gate: NETWORK_TIME only together with NETWORK_FEATURES.
    assert!(bad(&|c| c.network_time = true));
    assert!(!bad(&|c| c.network_features = true));
    assert!(!bad(&|c| {
        c.network_features = true;
        c.network_time = true;
    }));
}

/// The gate's keys may be left out of a written `[p10]` table: both off.
#[test]
fn the_gate_defaults_to_off_when_left_out() {
    let c: P10Config = serde_json::from_str(
        r#"{"name":"mesh.example.net","numeric":5,"description":"d","gateway":"gw1","uplinks":["hub.example.net"]}"#,
    )
    .expect("parses");
    assert!(!c.network_features && !c.network_time);
}

#[test]
fn subtree_follows_uplinks() {
    let server = |uplink: u16| ForeignServer {
        name: format!("s{uplink}.example"),
        uplink: ServerNumeric(uplink),
        hops: 1,
        start_ts: 0,
        link_ts: 0,
        protocol: 10,
        bursting: false,
        flags: ServerFlags::default(),
        description: String::new(),
    };
    let mut p = P10State::default();
    p.servers.insert(ServerNumeric(1), server(0));
    p.servers.insert(ServerNumeric(2), server(1));
    p.servers.insert(ServerNumeric(3), server(2));
    p.servers.insert(ServerNumeric(4), server(1));
    p.servers.insert(ServerNumeric(5), server(0));
    let mut sub = p.subtree(ServerNumeric(1));
    sub.sort();
    assert_eq!(sub, [1, 2, 3, 4].map(ServerNumeric));
    assert_eq!(p.subtree(ServerNumeric(3)), [ServerNumeric(3)]);
    assert!(p.subtree(ServerNumeric(9)).is_empty());
}
