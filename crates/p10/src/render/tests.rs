use super::*;
use crate::base64::{ClientNumeric, ServerNumeric};
use crate::parse::{
    AccountArg, BurstMember, ChanMode, Gline, GlineAction, Jupe, NickIntro, ServerFlags,
    ServerIntro, Source, Umodes, parse_server, parse_unregistered,
};
use proptest::prelude::*;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};

fn sn(s: &str) -> ServerNumeric {
    ServerNumeric::parse(s).expect("server numeric")
}

fn cn(s: &str) -> ClientNumeric {
    ClientNumeric::parse(s).expect("client numeric")
}

fn wire(m: &Message) -> String {
    to_wire(m).expect("render")
}

fn srv(s: &str, body: Body) -> Message {
    Message::new(Source::Server(sn(s)), body)
}

fn usr(s: &str, body: Body) -> Message {
    Message::new(Source::User(cn(s)), body)
}

// ---- goldens: the wire forms ircu2 writes ----

#[test]
fn self_server_line() {
    // ircu2 ircd/s_serv.c:131-136 "SERVER %s 1 %Tu %Tu J%s %s%s +%s6 :%s"; p10-border.md §1 "Our SERVER line".
    let m = Message {
        source: None,
        body: Body::Server(ServerIntro {
            name: "mesh.undernet.org".into(),
            hops: 1,
            start_ts: 947_957_852,
            link_ts: 947_957_852,
            bursting: true,
            protocol: 10,
            numeric: sn("AB"),
            capacity: 262_143,
            flags: ServerFlags {
                hub: true,
                ipv6: true,
                ..ServerFlags::default()
            },
            description: "ircu3 mesh".into(),
        }),
    };
    assert_eq!(
        wire(&m),
        "SERVER mesh.undernet.org 1 947957852 947957852 J10 AB]]] +h6 :ircu3 mesh"
    );
    assert_eq!(
        wire(&Message {
            source: None,
            body: Body::Pass {
                password: "secret".into()
            }
        }),
        "PASS :secret"
    );
}

#[test]
fn nick_introduction_golden() {
    // ircu2 ircd/s_serv.c:254-262; P11.md §16 "AB N MrFoo 1 947957852 ~me myhost.example.net +ir foo:42 B]AAAB
    // ABAAA :Mr Foo".
    let m = srv(
        "AB",
        Body::Nick(NickIntro {
            nick: "MrFoo".into(),
            hops: 1,
            ts: 947_957_852,
            user: "~me".into(),
            host: "myhost.example.net".into(),
            umodes: Umodes::from_letters("ir"),
            account: Some(AccountArg {
                name: "foo".into(),
                id: Some(42),
                flags: None,
            }),
            fingerprint: None,
            ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            numeric: cn("ABAAA"),
            realname: "Mr Foo".into(),
        }),
    );
    assert_eq!(
        wire(&m),
        "AB N MrFoo 1 947957852 ~me myhost.example.net +ir foo:42 B]AAAB ABAAA :Mr Foo"
    );
}

#[test]
fn steady_state_goldens() {
    // P11.md §16 steady state, P10 forms.
    assert_eq!(
        wire(&usr(
            "ABAAA",
            Body::Privmsg {
                target: "#foobar".into(),
                text: "hi all".into()
            }
        )),
        "ABAAA P #foobar :hi all"
    );
    assert_eq!(
        wire(&usr(
            "ABAAA",
            Body::Join {
                channels: vec!["#foobar".into()],
                ts: Some(947_957_734)
            }
        )),
        "ABAAA J #foobar 947957734"
    );
    assert_eq!(
        wire(&usr(
            "ABAAA",
            Body::Topic {
                channel: "#foobar".into(),
                chan_ts: Some(947_957_734),
                topic_ts: Some(947_960_000),
                setter: Some("MrFoo".into()),
                text: "new topic".into()
            }
        )),
        "ABAAA T #foobar 947957734 947960000 MrFoo :new topic"
    );
    assert_eq!(
        wire(&usr(
            "ABAAA",
            Body::NickChange {
                nick: "MrBar".into(),
                ts: 947_960_100
            }
        )),
        "ABAAA N MrBar 947960100"
    );
    assert_eq!(
        wire(&usr(
            "ABAAA",
            Body::Quit {
                reason: "Leaving".into()
            }
        )),
        "ABAAA Q :Leaving"
    );
    assert_eq!(wire(&srv("AB", Body::EndOfBurst)), "AB EB");
    assert_eq!(wire(&srv("AB", Body::EobAck)), "AB EA");
    // "%C :%s!%s %s" (ircu2 ircd/m_kill.c:134).
    assert_eq!(
        wire(&srv(
            "AB",
            Body::Kill {
                target: cn("ACAAB"),
                path: "mesh.undernet.org!oper".into(),
                reason: Some("(spam)".into())
            }
        )),
        "AB D ACAAB :mesh.undernet.org!oper (spam)"
    );
    // "%H %C :%s" (ircu2 ircd/m_kick.c:159).
    assert_eq!(
        wire(&srv(
            "AB",
            Body::Kick {
                channel: "#c".into(),
                target: cn("ACAAB"),
                reason: "Net Rider".into()
            }
        )),
        "AB K #c ACAAB :Net Rider"
    );
    // "%C %s %qu %qu" (ircu2 ircd/m_account.c:199-204).
    assert_eq!(
        wire(&srv(
            "AB",
            Body::Account {
                target: cn("ABAAA"),
                account: "foo".into(),
                id: Some(42),
                flags: Some(0)
            }
        )),
        "AB AC ABAAA foo 42 0"
    );
    assert_eq!(wire(&usr("ABAAA", Body::Away { message: None })), "ABAAA A");
    assert_eq!(
        wire(&usr(
            "ABAAA",
            Body::Away {
                message: Some("gone".into())
            }
        )),
        "ABAAA A :gone"
    );
}

#[test]
fn mode_goldens() {
    // P11.md §8.7 and the bounce form (removals first, ircd/channel.c:2025-2032).
    let m = usr(
        "ABAAA",
        Body::Mode {
            channel: "#test".into(),
            changes: vec![
                ChanModeChange {
                    add: true,
                    mode: ChanMode::Flag('t'),
                },
                ChanModeChange {
                    add: true,
                    mode: ChanMode::Key("sekret".into()),
                },
            ],
            ts: Some(1_721_000_000),
        },
    );
    assert_eq!(wire(&m), "ABAAA M #test +tk sekret 1721000000");
    let m = srv(
        "AF",
        Body::Mode {
            channel: "#test".into(),
            changes: vec![
                ChanModeChange {
                    add: false,
                    mode: ChanMode::Flag('m'),
                },
                ChanModeChange {
                    add: false,
                    mode: ChanMode::Op(cn("ABAAA"), None),
                },
            ],
            ts: Some(1_721_000_000),
        },
    );
    assert_eq!(wire(&m), "AF M #test -mo ABAAA 1721000000");
    // An op level below 999 rides on the numeric; 999 is not written (P11.md §8.7).
    let m = usr(
        "ABAAA",
        Body::Mode {
            channel: "#test".into(),
            changes: vec![
                ChanModeChange {
                    add: true,
                    mode: ChanMode::Op(cn("ABAAB"), Some(2)),
                },
                ChanModeChange {
                    add: true,
                    mode: ChanMode::Op(cn("ABAAC"), Some(999)),
                },
            ],
            ts: Some(1_721_000_000),
        },
    );
    assert_eq!(wire(&m), "ABAAA M #test +oo ABAAB:2 ABAAC 1721000000");
}

#[test]
fn gline_and_jupe_goldens() {
    // ircu2 ircd/gline.c:429-434 and ircd/jupe.c:117.
    let m = srv(
        "AF",
        Body::Gline(Gline {
            target: "*".into(),
            force: false,
            action: GlineAction::Activate,
            mask: "*spam@*.example.org".into(),
            expire: Some(3600),
            lastmod: Some(947_958_000),
            lifetime: Some(947_961_600),
            reason: Some("Spam".into()),
        }),
    );
    assert_eq!(
        wire(&m),
        "AF GL * +*spam@*.example.org 3600 947958000 947961600 :Spam"
    );
    let m = srv(
        "AF",
        Body::Jupe(Jupe {
            target: "*".into(),
            active: true,
            server: "juped.example.org".into(),
            expire: 3593,
            lastmod: 955_419_707,
            reason: "reason".into(),
        }),
    );
    assert_eq!(
        wire(&m),
        "AF JU * +juped.example.org 3593 955419707 :reason"
    );
    // ircu2 `sline_burst`: "%c %Tu %Tu %s :%s".
    let m = srv(
        "AZ",
        Body::Sline(crate::parse::Sline {
            active: false,
            lastmod: 1_765_000_000,
            expire: 0,
            types: ircu3_core::sline::SlineTypes(0x0c),
            pattern: "quit (spam)".into(),
        }),
    );
    assert_eq!(wire(&m), "AZ SL - 1765000000 0 LQ :quit (spam)");
}

fn member(num: &str, op: Option<u16>, voice: bool) -> BurstMember {
    BurstMember {
        numeric: cn(num),
        op,
        voice,
    }
}

#[test]
fn burst_line_golden_p11_md_p10_layout() {
    // P11.md §8.1 "The same channel sent on a P10 link" (verified there against send_channel_modes).
    let b = Burst {
        channel: "#test".into(),
        ts: 1_721_000_000,
        modes: Some(BurstModes {
            flags: "tin".into(),
            key: Some("akey".into()),
            ..BurstModes::default()
        }),
        members: vec![
            member("ABAAB", None, false),
            member("AFAAH", None, false),
            member("AFAAC", None, true),
            member("AFAAD", None, true),
            member("ABAAA", Some(0), false),
            member("AFAAE", Some(0), false),
            member("AFAAG", Some(2), false),
            member("ABAAC", Some(1), true),
            member("AFAAF", Some(4), true),
        ],
        bans: vec!["*!*@spam.example.net".into()],
    };
    assert_eq!(
        wire(&srv("AF", Body::Burst(b))),
        "AF B #test 1721000000 +tink akey ABAAB,AFAAH,AFAAC:v,AFAAD,ABAAA:0,AFAAE,AFAAG:2,ABAAC:v1,AFAAF:3 :%*!*@spam.example.net"
    );
}

#[test]
fn burst_without_levels_uses_o_and_vo() {
    // P11.md §8.1: no real op level, so `:o` and `:vo` (ircd/channel.c:1112-1117); P11.md §16
    // "AB B #mychannel 946101324 ABAAA:o".
    let b = Burst {
        channel: "#mychannel".into(),
        ts: 946_101_324,
        modes: None,
        members: vec![member("ABAAA", Some(999), false)],
        bans: vec![],
    };
    assert_eq!(
        wire(&srv("AB", Body::Burst(b))),
        "AB B #mychannel 946101324 ABAAA:o"
    );
    let b = Burst {
        channel: "#c".into(),
        ts: 5,
        modes: None,
        members: vec![
            member("ABAAD", Some(999), true),
            member("ABAAA", None, false),
            member("ABAAB", Some(999), false),
            member("ABAAC", None, true),
        ],
        bans: vec![],
    };
    // Rendering puts members in send_channel_modes's group order.
    assert_eq!(
        wire(&srv("AB", Body::Burst(b))),
        "AB B #c 5 ABAAA,ABAAC:v,ABAAB:o,ABAAD:vo"
    );
}

#[test]
fn pack_burst_single_line_matches_render() {
    let members = vec![
        member("ABAAA", Some(999), false),
        member("ABAAB", None, false),
    ];
    let lines = pack_burst(
        sn("AB"),
        "#c",
        1000,
        &BurstModes {
            flags: "nt".into(),
            limit: Some(5),
            ..BurstModes::default()
        },
        &members,
        &["*!*@a".to_string(), "*!*@b".to_string()],
    );
    assert_eq!(lines.len(), 1);
    assert_eq!(
        wire(&lines[0]),
        "AB B #c 1000 +ntl 5 ABAAB,ABAAA:o :%*!*@a *!*@b"
    );
}

#[test]
fn pack_burst_zannel() {
    // An empty channel without modes: three parameters (m_burst.c:230-232).
    let lines = pack_burst(sn("AB"), "#z", 1000, &BurstModes::default(), &[], &[]);
    assert_eq!(
        lines.iter().map(wire).collect::<Vec<_>>(),
        vec!["AB B #z 1000".to_string()]
    );
}

/// The members a channel with `n` members has: a mix of plain, voiced, opped (some with levels) and both.
fn many_members(n: u32) -> Vec<BurstMember> {
    (0..n)
        .map(|i| BurstMember {
            numeric: ClientNumeric::new(sn("AB"), i).expect("numeric"),
            op: match i % 5 {
                2 => Some(999),
                3 => Some((i % 7) as u16),
                4 => Some(10 + (i % 3) as u16),
                _ => None,
            },
            voice: i % 4 == 1 || i % 5 == 4,
        })
        .collect()
}

#[test]
fn pack_burst_continuation_rules() {
    let members = many_members(300);
    let bans: Vec<String> = (0..40)
        .map(|i| format!("*!*@host{i}.example.net"))
        .collect();
    let modes = BurstModes {
        flags: "nt".into(),
        key: Some("k".into()),
        ..BurstModes::default()
    };
    let lines = pack_burst(sn("AB"), "#big", 1000, &modes, &members, &bans);
    assert!(lines.len() > 3);
    let mut members_back = Vec::new();
    let mut bans_back = Vec::new();
    for (i, m) in lines.iter().enumerate() {
        let w = wire(m);
        // BUFSIZE 512 with CRLF (ircd_defs.h:98).
        assert!(w.len() <= 510, "line {i} is {} bytes", w.len());
        let Body::Burst(b) = parse_server(w.as_bytes()).expect("parse").body else {
            panic!()
        };
        assert_eq!((b.channel.as_str(), b.ts), ("#big", 1000));
        // Only the first line carries the mode block (ircd/channel.c:1056-1063).
        assert_eq!(b.modes.is_some(), i == 0);
        // A continuation line repeats the current specifier on its first member (ircd/channel.c:1079-1082).
        if let Some(first) = b.members.first() {
            let expected = lines[i].clone();
            let Body::Burst(e) = expected.body else {
                panic!()
            };
            assert_eq!(first, &e.members[0]);
        }
        members_back.extend(b.members);
        bans_back.extend(b.bans);
    }
    let canonical = Burst {
        channel: "#big".into(),
        ts: 1000,
        modes: None,
        members,
        bans: vec![],
    }
    .canonical()
    .members;
    assert_eq!(members_back, canonical);
    assert_eq!(bans_back, bans);
}

#[test]
fn pack_burst_fills_lines_like_send_channel_modes() {
    // 100 plain members: each takes 6 bytes (",ABxxx"); a member is added while at least 11 bytes are left
    // (ircd/channel.c:1077), so the first line holds as many as fit with that reserve.
    let members: Vec<BurstMember> = (0..100)
        .map(|i| BurstMember {
            numeric: ClientNumeric::new(sn("AB"), i).expect("n"),
            op: None,
            voice: false,
        })
        .collect();
    let lines = pack_burst(sn("AB"), "#c", 1000, &BurstModes::default(), &members, &[]);
    let head = "AB B #c 1000".len();
    // len after k members = head + 6k; add while 510 - len >= 11.
    let mut k = 0;
    while 510 - (head + 6 * k) >= 11 {
        k += 1;
    }
    let Body::Burst(b) = &lines[0].body else {
        panic!()
    };
    assert_eq!(b.members.len(), k);
    assert_eq!(lines.len(), 2);
}

// ---- proptests: parse(render(m)) == m ----

fn arb_server() -> impl Strategy<Value = ServerNumeric> {
    (0u16..4096).prop_map(|v| ServerNumeric::new(v).expect("server"))
}

fn arb_client() -> impl Strategy<Value = ClientNumeric> {
    (arb_server(), 0u32..262_144).prop_map(|(s, c)| ClientNumeric::new(s, c).expect("client"))
}

fn word() -> impl Strategy<Value = String> {
    "[A-Za-z0-9_.*!@~-]{1,12}"
}

fn text() -> impl Strategy<Value = String> {
    "[ -~]{0,40}"
}

fn chan() -> impl Strategy<Value = String> {
    "#[A-Za-z0-9_.-]{1,15}"
}

fn arb_ip() -> impl Strategy<Value = IpAddr> {
    prop_oneof![
        any::<u32>().prop_map(|v| IpAddr::V4(Ipv4Addr::from(v))),
        (
            any::<u16>(),
            proptest::collection::vec(prop_oneof![Just(0u16), any::<u16>()], 7)
        )
            .prop_map(|(a, rest)| {
                // A non-zero first segment keeps it out of the IPv4-mapped and -compatible ranges.
                let a = a.max(1);
                IpAddr::V6(Ipv6Addr::new(
                    a, rest[0], rest[1], rest[2], rest[3], rest[4], rest[5], rest[6],
                ))
            }),
    ]
}

fn arb_nick() -> impl Strategy<Value = NickIntro> {
    (
        word(),
        1u32..10,
        any::<u32>(),
        (word(), word()),
        "[oiwdkgRxzIc]{0,5}",
        proptest::option::of((
            word(),
            proptest::option::of(any::<u64>()),
            proptest::option::of(any::<u64>()),
        )),
        proptest::option::of(word()),
        arb_ip(),
        arb_client(),
        text(),
    )
        .prop_map(
            |(nick, hops, ts, (user, host), letters, account, fp, ip, numeric, realname)| {
                let mut umodes = Umodes::from_letters(&letters);
                let account = account.map(|(name, id, flags)| AccountArg {
                    name: name.replace(':', ""),
                    // An id-less flags value is written with id 0.
                    id: if flags.is_some() {
                        Some(id.unwrap_or(0))
                    } else {
                        id
                    },
                    flags,
                });
                let account = account.filter(|a| !a.name.is_empty());
                umodes.set('r', account.is_some());
                let fingerprint = fp.filter(|_| umodes.has('z'));
                NickIntro {
                    nick,
                    hops,
                    ts: u64::from(ts),
                    user,
                    host,
                    umodes,
                    account,
                    fingerprint,
                    ip,
                    numeric,
                    realname,
                }
            },
        )
}

fn arb_mode_change() -> impl Strategy<Value = ChanModeChange> {
    (
        any::<bool>(),
        prop_oneof![
            "[psmtinrDRcCuMZ]".prop_map(|s| ChanMode::Flag(s.chars().next().unwrap_or('n'))),
            proptest::option::of(1u32..100_000).prop_map(ChanMode::Limit),
            word().prop_map(ChanMode::Key),
            word().prop_map(ChanMode::Ban),
            (arb_client(), proptest::option::of(0u16..999)).prop_map(|(c, l)| ChanMode::Op(c, l)),
            arb_client().prop_map(ChanMode::Voice),
            word().prop_map(ChanMode::Apass),
            word().prop_map(ChanMode::Upass),
        ],
    )
        .prop_map(|(add, mode)| {
            // `-l` has no argument and `+l` always has one.
            let mode = match mode {
                ChanMode::Limit(_) if !add => ChanMode::Limit(None),
                ChanMode::Limit(None) => ChanMode::Limit(Some(1)),
                m => m,
            };
            ChanModeChange { add, mode }
        })
}

fn arb_burst() -> impl Strategy<Value = Burst> {
    (
        chan(),
        any::<u32>(),
        proptest::option::of((
            "[psmtinrDRcCuMZ]{0,6}",
            proptest::option::of(1u32..1000),
            proptest::option::of(word()),
            proptest::option::of(word()),
            proptest::option::of(word()),
        )),
        proptest::collection::vec(
            (
                arb_client(),
                proptest::option::of(prop_oneof![Just(999u16), 0u16..999]),
                any::<bool>(),
            ),
            0..12,
        ),
        proptest::collection::vec(word(), 0..4),
    )
        .prop_map(|(channel, ts, modes, members, bans)| {
            let modes = modes
                .map(|(flags, limit, key, apass, upass)| BurstModes {
                    flags,
                    limit,
                    key,
                    apass,
                    upass,
                })
                .filter(|m| m != &BurstModes::default());
            Burst {
                channel,
                ts: u64::from(ts),
                modes,
                members: members
                    .into_iter()
                    .map(|(numeric, op, voice)| BurstMember { numeric, op, voice })
                    .collect(),
                bans,
            }
        })
}

fn arb_body() -> impl Strategy<Value = (bool, Body)> {
    // (whether the source must be a server, body)
    prop_oneof![
        arb_nick().prop_map(|n| (true, Body::Nick(n))),
        (word(), any::<u32>()).prop_map(|(nick, ts)| (
            false,
            Body::NickChange {
                nick,
                ts: u64::from(ts)
            }
        )),
        text().prop_map(|reason| (false, Body::Quit { reason })),
        (arb_client(), word(), proptest::option::of("[ -~]{1,20}")).prop_map(
            |(target, path, reason)| (
                false,
                Body::Kill {
                    target,
                    path,
                    reason
                }
            )
        ),
        (word(), any::<u32>(), text()).prop_map(|(server, ts, reason)| (
            false,
            Body::Squit {
                server,
                link_ts: u64::from(ts),
                reason
            }
        )),
        proptest::option::of("[ -~]{1,20}").prop_map(|message| (false, Body::Away { message })),
        (
            arb_client(),
            word(),
            proptest::option::of(any::<u64>()),
            proptest::option::of(any::<u64>())
        )
            .prop_map(|(target, account, id, flags)| (
                true,
                Body::Account {
                    target,
                    account,
                    id: if flags.is_some() {
                        Some(id.unwrap_or(0))
                    } else {
                        id
                    },
                    flags
                }
            )),
        arb_burst().prop_map(|b| (true, Body::Burst(b.canonical()))),
        (proptest::collection::vec(chan(), 1..4), any::<u32>()).prop_map(|(channels, ts)| (
            false,
            Body::Create {
                channels,
                ts: u64::from(ts)
            }
        )),
        (
            proptest::collection::vec(chan(), 1..4),
            proptest::option::of(any::<u32>())
        )
            .prop_map(|(channels, ts)| (
                false,
                Body::Join {
                    channels,
                    ts: ts.map(u64::from)
                }
            )),
        (
            proptest::collection::vec(chan(), 1..4),
            proptest::option::of(text())
        )
            .prop_map(|(channels, reason)| (false, Body::Part { channels, reason })),
        (chan(), arb_client(), text()).prop_map(|(channel, target, reason)| (
            false,
            Body::Kick {
                channel,
                target,
                reason
            }
        )),
        (
            chan(),
            proptest::option::of((
                any::<u32>(),
                proptest::option::of((any::<u32>(), proptest::option::of(word())))
            )),
            text()
        )
            .prop_map(|(channel, ts, text)| {
                let chan_ts = ts.as_ref().map(|t| u64::from(t.0));
                let topic_ts = ts
                    .as_ref()
                    .and_then(|t| t.1.as_ref())
                    .map(|t| u64::from(t.0));
                let setter = ts.and_then(|t| t.1).and_then(|t| t.1);
                (
                    false,
                    Body::Topic {
                        channel,
                        chan_ts,
                        topic_ts,
                        setter,
                        text,
                    },
                )
            }),
        (
            chan(),
            proptest::collection::vec(arb_mode_change(), 1..7),
            proptest::option::of(any::<u32>())
        )
            .prop_map(|(channel, changes, ts)| (
                false,
                Body::Mode {
                    channel,
                    changes,
                    ts: ts.map(u64::from)
                }
            )),
        (chan(), proptest::collection::vec(arb_mode_change(), 1..7))
            .prop_map(|(channel, changes)| (false, Body::Opmode { channel, changes })),
        (chan(), "[ovbklimnt]{1,6}")
            .prop_map(|(channel, letters)| (false, Body::Clearmode { channel, letters })),
        (
            any::<bool>(),
            prop_oneof![
                Just(GlineAction::Activate),
                Just(GlineAction::Deactivate),
                Just(GlineAction::Modify)
            ],
            "[a-z*?]{1,5}@[a-z*.]{1,10}",
            any::<u32>(),
            any::<u32>(),
            proptest::option::of(any::<u32>()),
            proptest::option::of("[ -~]{0,20}"),
        )
            .prop_map(|(force, action, mask, expire, lastmod, lifetime, reason)| (
                true,
                Body::Gline(Gline {
                    target: "*".into(),
                    force,
                    action,
                    mask,
                    expire: Some(u64::from(expire)),
                    lastmod: Some(u64::from(lastmod)),
                    lifetime: lifetime.map(u64::from),
                    reason,
                })
            )),
        (
            any::<bool>(),
            "[a-z.]{1,20}",
            any::<u32>(),
            any::<u32>(),
            text()
        )
            .prop_map(|(active, server, expire, lastmod, reason)| (
                true,
                Body::Jupe(Jupe {
                    target: "*".into(),
                    active,
                    server,
                    expire: u64::from(expire),
                    lastmod: u64::from(lastmod),
                    reason,
                })
            )),
        (any::<u32>(), "[a-z.]{1,20}", proptest::option::of(text())).prop_map(
            |(ts, key, value)| (
                true,
                Body::Config {
                    ts: u64::from(ts),
                    key,
                    value
                }
            )
        ),
        (
            prop_oneof![chan(), arb_client().prop_map(|c| c.to_string())],
            text()
        )
            .prop_map(|(target, text)| (false, Body::Privmsg { target, text })),
        (
            prop_oneof![chan(), arb_client().prop_map(|c| c.to_string())],
            text()
        )
            .prop_map(|(target, text)| (false, Body::Notice { target, text })),
    ]
}

proptest! {
    #[test]
    fn prop_parse_render_round_trip((server_only, body) in arb_body(), s in arb_server(), u in arb_client()) {
        let source = if server_only { Source::Server(s) } else { Source::User(u) };
        let m = Message::new(source, body);
        let w = to_wire(&m).expect("render");
        prop_assert!(w.len() <= 510);
        let back = parse_server(w.as_bytes()).expect("parse");
        prop_assert_eq!(back, m);
    }

    #[test]
    fn prop_server_intro_round_trip(
        name in "[a-z]{1,10}\\.[a-z]{2,5}",
        hops in 1u32..20,
        start in any::<u32>(),
        link in any::<u32>(),
        bursting in any::<bool>(),
        numeric in arb_server(),
        capacity in 0u32..262_144,
        (hub, service, ipv6, tls) in (any::<bool>(), any::<bool>(), any::<bool>(), any::<bool>()),
        description in "[ -~]{1,30}",
        prefixed in any::<bool>(),
    ) {
        let si = ServerIntro {
            name,
            hops,
            start_ts: u64::from(start),
            link_ts: u64::from(link),
            bursting,
            protocol: 10,
            numeric,
            capacity,
            flags: ServerFlags { hub, service, ipv6, tls, other: String::new() },
            description,
        };
        let m = Message { source: prefixed.then_some(Source::Server(numeric)), body: Body::Server(si) };
        let w = to_wire(&m).expect("render");
        let back = if prefixed { parse_server(w.as_bytes()) } else { parse_unregistered(w.as_bytes()) };
        prop_assert_eq!(back.expect("parse"), m);
    }

    #[test]
    fn prop_pack_burst_round_trip(b in arb_burst(), n in 0u32..400, s in arb_server()) {
        // Extra members to force continuation lines.
        let mut members = b.members.clone();
        members.extend(many_members(n));
        let modes = b.modes.clone().unwrap_or_default();
        let lines = pack_burst(s, &b.channel, b.ts, &modes, &members, &b.bans);
        let mut got_members = Vec::new();
        let mut got_bans = Vec::new();
        let mut got_modes = None;
        for (i, line) in lines.iter().enumerate() {
            let w = to_wire(line).expect("render");
            prop_assert!(w.len() <= 510);
            let Body::Burst(back) = parse_server(w.as_bytes()).expect("parse").body else {
                return Err(TestCaseError::fail("not a burst"));
            };
            if i == 0 { got_modes = back.modes.clone(); } else { prop_assert_eq!(&back.modes, &None); }
            got_members.extend(back.members);
            got_bans.extend(back.bans);
        }
        let expect = Burst { channel: b.channel.clone(), ts: b.ts, modes: None, members, bans: vec![] }.canonical();
        prop_assert_eq!(got_members, expect.members);
        prop_assert_eq!(got_bans, b.bans);
        prop_assert_eq!(got_modes, b.modes);
    }
}
