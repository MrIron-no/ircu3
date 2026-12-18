use super::*;
use std::net::Ipv4Addr;

fn ps(raw: &str) -> Message {
    parse_server(raw.as_bytes()).unwrap_or_else(|e| panic!("{raw}: {e:?}"))
}

fn sn(s: &str) -> ServerNumeric {
    ServerNumeric::parse(s).expect("server numeric")
}

fn cn(s: &str) -> ClientNumeric {
    ClientNumeric::parse(s).expect("client numeric")
}

fn err(raw: &str) -> ParseError {
    parse_server(raw.as_bytes()).expect_err(raw)
}

// ---- link setup: P11.md §4.2-§4.7, ircu2 ircd/s_serv.c:131-137, ircd/m_server.c:507-509 ----

#[test]
fn pass_and_self_server() {
    let m = parse_unregistered(b"PASS :secret").expect("pass");
    assert_eq!(m.source, None);
    assert_eq!(
        m.body,
        Body::Pass {
            password: "secret".into()
        }
    );
    // ircu2 main's own SERVER line format, s_serv.c:131-136: "SERVER %s 1 %Tu %Tu J%s %s%s +%s6 :%s".
    let m = parse_unregistered(
        b"SERVER hub.example.net 1 947901540 947958150 J10 AFAD] +h6 :Example hub",
    )
    .expect("server");
    assert_eq!(
        m.body,
        Body::Server(ServerIntro {
            name: "hub.example.net".into(),
            hops: 1,
            start_ts: 947_901_540,
            link_ts: 947_958_150,
            bursting: true,
            protocol: 10,
            numeric: sn("AF"),
            capacity: 255,
            flags: ServerFlags {
                hub: true,
                ipv6: true,
                ..ServerFlags::default()
            },
            description: "Example hub".into(),
        })
    );
}

#[test]
fn introduced_server() {
    // P11.md §16: "AF S services.example.net 2 0 947957585 P10 AZAD] +s :Services".
    let m = ps("AF S services.example.net 2 0 947957585 P10 AZAD] +s :Services");
    assert_eq!(m.source, Some(Source::Server(sn("AF"))));
    let Body::Server(s) = m.body else {
        panic!("server")
    };
    assert_eq!(s.name, "services.example.net");
    assert_eq!(s.hops, 2);
    assert_eq!(s.start_ts, 0);
    assert!(!s.bursting);
    assert!(s.flags.service);
    assert_eq!(s.numeric, sn("AZ"));
}

/// ircu2 `mr_server`/`ms_server` (`ircd/m_server.c`) need `parc >= 8`, the prefix included: seven parameters. The
/// flags are `parv[7]` when it starts with `+`, so they are optional, and a seventh parameter that is the description
/// and starts with `+` is read as flags too.
#[test]
fn server_flags_are_optional() {
    let intro = |raw: &[u8]| match parse_unregistered(raw).expect("server").body {
        Body::Server(s) => s,
        other => panic!("{other:?}"),
    };
    let s = intro(b"SERVER a.example 1 2 3 J10 AB]]] :x");
    assert_eq!(s.flags, ServerFlags::default());
    assert_eq!(s.description, "x");
    let s = intro(b"SERVER a.example 1 2 3 J10 AB]]] hs :x");
    assert_eq!(s.flags, ServerFlags::default());
    assert_eq!(s.description, "x");
    let s = intro(b"SERVER a.example 1 2 3 J10 AB]]] :+h");
    assert!(s.flags.hub);
    assert_eq!(s.description, "+h");
    let m = ps("AF S b.example 2 0 947957585 P10 AZAD] :Services");
    let Body::Server(s) = m.body else {
        panic!("server")
    };
    assert_eq!(s.flags, ServerFlags::default());
    assert_eq!(s.description, "Services");
}

#[test]
fn server_errors() {
    // ircu2 ircd/m_server.c:535 (parc < 8), :567-569 (bogus protocol).
    assert!(matches!(
        parse_unregistered(b"SERVER a 1 2 3 J10 :x"),
        Err(ParseError::Params { .. })
    ));
    assert!(matches!(
        parse_unregistered(b"SERVER a 1 2 3 X10 AB]]] + :x"),
        Err(ParseError::Params { .. })
    ));
    assert!(matches!(
        parse_unregistered(b"SERVER a 1 2 3 J10 AB]] + :x"),
        Err(ParseError::Params { .. })
    ));
}

#[test]
fn unprefixed_lines_other_than_link_setup_are_refused() {
    assert_eq!(
        parse_unregistered(b"NICK foo").expect_err("nick"),
        ParseError::Prefix
    );
    // Error before registration (P11.md §4.8).
    assert_eq!(
        parse_unregistered(b"ERROR :Closing Link: x")
            .expect("error")
            .body,
        Body::Error {
            message: "Closing Link: x".into()
        }
    );
}

#[test]
fn bad_prefixes() {
    assert_eq!(err("ABAA N x 1"), ParseError::BadPrefix("ABAA".into()));
    assert_eq!(err(":foo N x 1"), ParseError::BadPrefix(":foo".into()));
    assert_eq!(err("AB FOO x"), ParseError::UnknownCommand("FOO".into()));
}

// ---- users: P11.md §7 ----

#[test]
fn nick_introduction_golden() {
    // P11.md §7.1 example; umode_str (ircu2 ircd/s_user.c:1327-1377) writes `r account:id:flags`.
    let m =
        ps("AB N Mr_Foo 1 947957852 ~me myhost.example.net +diwr foo:1234:5 B]AAAB ABAAA :Mr Foo");
    assert_eq!(m.source, Some(Source::Server(sn("AB"))));
    assert_eq!(
        m.body,
        Body::Nick(NickIntro {
            nick: "Mr_Foo".into(),
            hops: 1,
            ts: 947_957_852,
            user: "~me".into(),
            host: "myhost.example.net".into(),
            umodes: Umodes::from_letters("iwdr"),
            account: Some(AccountArg {
                name: "foo".into(),
                id: Some(1234),
                flags: Some(5),
            }),
            fingerprint: None,
            ip: IpAddr::V4(Ipv4Addr::new(127, 0, 0, 1)),
            numeric: cn("ABAAA"),
            realname: "Mr Foo".into(),
        })
    );
}

#[test]
fn nick_introduction_without_umodes_and_with_tls_fingerprint() {
    // s_serv.c:254-262: no umode string when the user has none.
    let m = ps("AB N x 1 947957852 u h AAAAAA ABAAB :r");
    let Body::Nick(n) = m.body else { panic!() };
    assert!(n.umodes.is_empty());
    assert_eq!(n.ip, IpAddr::V4(Ipv4Addr::UNSPECIFIED));
    // ircu2 main with NETWORK_FEATURES appends the fingerprint (or `_`) after `+z` (s_user.c:1381-1390), and
    // `r` before it in userModeList order.
    let m = ps("AB N x 1 947957852 u h +irz acct _ B]AAAB ABAAB :r");
    let Body::Nick(n) = m.body else { panic!() };
    assert_eq!(n.account.map(|a| a.name), Some("acct".to_string()));
    assert_eq!(n.fingerprint.as_deref(), Some("_"));
    // Without NETWORK_FEATURES, `+z` has no argument.
    let m = ps("AB N x 1 947957852 u h +iz B]AAAB ABAAB :r");
    let Body::Nick(n) = m.body else { panic!() };
    assert_eq!(n.fingerprint, None);
    assert!(n.umodes.has('z'));
}

#[test]
fn nick_introduction_errors() {
    // ms_nick: a server-originated NICK needs 8 parameters (ircu2 ircd/m_nick.c:298).
    assert!(matches!(
        err("AB N x 1 947957852 u h B]AAAB ABAAB"),
        ParseError::Params { .. }
    ));
    assert!(matches!(
        err("AB N x 1 947957852 u h +r B]AAAB ABAAB :r"),
        ParseError::Params { .. }
    ));
    assert!(matches!(
        err("AB N x 1 947957852 u h B]AA ABAAB :r"),
        ParseError::Params { .. }
    ));
    assert!(matches!(
        err("AB N x 1 947957852 u h +i extra B]AAAB ABAAB :r"),
        ParseError::Params { .. }
    ));
}

#[test]
fn nick_change_quit_kill() {
    // P11.md §16 steady state.
    assert_eq!(
        ps("ABAAA N MrBar 947960100").body,
        Body::NickChange {
            nick: "MrBar".into(),
            ts: 947_960_100
        }
    );
    assert_eq!(
        ps("ABAAA Q :Leaving").body,
        Body::Quit {
            reason: "Leaving".into()
        }
    );
    // P10 KILL: "%C :%s!%s %s" (ircu2 ircd/m_kill.c:134); P11.md §7.7 example.
    assert_eq!(
        ps("AFAAB D ABAAC :hub.example.net!admin.example.net!oper spamming").body,
        Body::Kill {
            target: cn("ABAAC"),
            path: "hub.example.net!admin.example.net!oper".into(),
            reason: Some("spamming".into()),
        }
    );
    // No space: "(No reason supplied)" at the receiver (m_kill.c ms_kill).
    assert_eq!(
        ps("AF D ABAAC :hub.example.net").body,
        Body::Kill {
            target: cn("ABAAC"),
            path: "hub.example.net".into(),
            reason: None,
        }
    );
}

#[test]
fn away_account_and_user_modes() {
    assert_eq!(
        ps("ABAAA A :gone").body,
        Body::Away {
            message: Some("gone".into())
        }
    );
    assert_eq!(ps("ABAAA A").body, Body::Away { message: None });
    assert_eq!(ps("ABAAA A :").body, Body::Away { message: None });
    // "%C %s %qu %qu" (ircu2 ircd/m_account.c:199-204); P11.md §16 "AZ AC ABAAA foo 42 0".
    assert_eq!(
        ps("AZ AC ABAAA foo 42 0").body,
        Body::Account {
            target: cn("ABAAA"),
            account: "foo".into(),
            id: Some(42),
            flags: Some(0),
        }
    );
    assert_eq!(
        ps("AZ AC ABAAA foo").body,
        Body::Account {
            target: cn("ABAAA"),
            account: "foo".into(),
            id: None,
            flags: None,
        }
    );
    // MODE on a non-channel is a user mode change (P11.md §7.3); ircu2 ircd/m_oper.c:232 "%s :+o".
    assert_eq!(
        ps("ABAAA M MrFoo :+o").body,
        Body::UserMode {
            nick: "MrFoo".into(),
            modes: "+o".into()
        }
    );
    assert_eq!(
        ps("AZ OM ABAAA +o").body,
        Body::UserOpmode {
            target: cn("ABAAA"),
            mode: "+o".into()
        }
    );
}

// ---- channels: P11.md §8 ----

fn member(num: &str, op: Option<u16>, voice: bool) -> BurstMember {
    BurstMember {
        numeric: cn(num),
        op,
        voice,
    }
}

#[test]
fn burst_p10_example_from_p11_md() {
    // P11.md §8.1, the P10 layout.
    let m = ps(
        "AF B #test 1721000000 +tink akey ABAAB,AFAAH,AFAAC:v,AFAAD,ABAAA:0,AFAAE,AFAAG:2,ABAAC:v1,AFAAF:3 :%*!*@spam.example.net",
    );
    let Body::Burst(b) = m.body else { panic!() };
    assert_eq!(b.channel, "#test");
    assert_eq!(b.ts, 1_721_000_000);
    assert_eq!(
        b.modes,
        Some(BurstModes {
            flags: "tin".into(),
            key: Some("akey".into()),
            ..BurstModes::default()
        })
    );
    assert_eq!(
        b.members,
        vec![
            member("ABAAB", None, false),
            member("AFAAH", None, false),
            member("AFAAC", None, true),
            member("AFAAD", None, true),
            member("ABAAA", Some(0), false),
            member("AFAAE", Some(0), false),
            member("AFAAG", Some(2), false),
            member("ABAAC", Some(1), true),
            member("AFAAF", Some(4), true),
        ]
    );
    assert_eq!(b.bans, vec!["*!*@spam.example.net".to_string()]);
}

#[test]
fn burst_ms_burst_comment_example() {
    // ircu2 ircd/m_burst.c:178-194 (the ms_burst doc comment).
    let m = ps(
        "A8 B #test 87654321 +ntkAl key secret 123 A8AAG,A8AAC:v,A8AAA:0,A8AAF:2,A8AAD,A8AAB:v1,A8AAE:1 :%ban1 ban2",
    );
    let Body::Burst(b) = m.body else { panic!() };
    assert_eq!(
        b.modes,
        Some(BurstModes {
            flags: "nt".into(),
            limit: Some(123),
            key: Some("key".into()),
            apass: Some("secret".into()),
            upass: None,
        })
    );
    assert_eq!(
        b.members,
        vec![
            member("A8AAG", None, false),
            member("A8AAC", None, true),
            member("A8AAA", Some(0), false),
            member("A8AAF", Some(2), false),
            member("A8AAD", Some(2), false),
            member("A8AAB", Some(1), true),
            member("A8AAE", Some(2), true),
        ]
    );
    assert_eq!(b.bans, vec!["ban1".to_string(), "ban2".to_string()]);
}

#[test]
fn burst_old_style_op_specifiers() {
    // `:o` is MAXOPLEVEL (m_burst.c:447-461); older peers send `:ov` (m_burst.c:458-461).
    let Body::Burst(b) = ps("AB B #c 5 ABAAA:o,ABAAB,ABAAC:ov,ABAAD").body else {
        panic!()
    };
    assert_eq!(
        b.members,
        vec![
            member("ABAAA", Some(999), false),
            member("ABAAB", Some(999), false),
            member("ABAAC", Some(999), true),
            member("ABAAD", Some(999), true),
        ]
    );
    // P11.md §16: "AF B #foobar 947957734 +tinlk 20 akey AZAAA,AFAAA:o :%*!*@*.ban.example".
    let Body::Burst(b) =
        ps("AF B #foobar 947957734 +tinlk 20 akey AZAAA,AFAAA:o :%*!*@*.ban.example").body
    else {
        panic!()
    };
    assert_eq!(b.modes.as_ref().and_then(|m| m.limit), Some(20));
    assert_eq!(
        b.members,
        vec![
            member("AZAAA", None, false),
            member("AFAAA", Some(999), false)
        ]
    );
}

#[test]
fn burst_zannel_and_errors() {
    // An empty channel: exactly three parameters (m_burst.c:230-232).
    let Body::Burst(b) = ps("AB B #empty 1000").body else {
        panic!()
    };
    assert!(b.members.is_empty() && b.modes.is_none() && b.bans.is_empty());
    // m_burst.c:218-222, :288-291, :490-495.
    assert!(matches!(err("AB B foo 1000"), ParseError::Params { .. }));
    assert!(matches!(
        err("AB B #c 1000 +i-n"),
        ParseError::Params { .. }
    ));
    assert!(matches!(
        err("AB B #c 1000 ABAAA:x"),
        ParseError::Params { .. }
    ));
    assert!(matches!(
        err("AB B #c 1000 ABAAA:990,ABAAB:10"),
        ParseError::Params { .. }
    ));
}

#[test]
fn create_join_part_kick_topic() {
    assert_eq!(
        ps("ABAAA C #a,#b 1000").body,
        Body::Create {
            channels: vec!["#a".into(), "#b".into()],
            ts: 1000
        }
    );
    // P11.md §16 "ABAAA J #foobar 947957734"; "J 0" and the timestamp-less services form (P11.md §8.3).
    assert_eq!(
        ps("ABAAA J #foobar 947957734").body,
        Body::Join {
            channels: vec!["#foobar".into()],
            ts: Some(947_957_734)
        }
    );
    assert_eq!(
        ps("ABAAA J 0").body,
        Body::Join {
            channels: vec!["0".into()],
            ts: None
        }
    );
    // "%s :%s" / "%s" (ircu2 ircd/channel.c:3787-3789).
    assert_eq!(
        ps("ABAAA L #a,#b :bye").body,
        Body::Part {
            channels: vec!["#a".into(), "#b".into()],
            reason: Some("bye".into())
        }
    );
    assert_eq!(
        ps("ABAAA L #a").body,
        Body::Part {
            channels: vec!["#a".into()],
            reason: None
        }
    );
    // "%H %C :%s" (ircu2 ircd/m_kick.c:159).
    assert_eq!(
        ps("AF K #c ABAAA :Net Rider").body,
        Body::Kick {
            channel: "#c".into(),
            target: cn("ABAAA"),
            reason: "Net Rider".into()
        }
    );
    // "%H %Tu %Tu %s :%s" (ircu2 ircd/m_topic.c:78); P11.md §16.
    assert_eq!(
        ps("ABAAA T #foobar 947957734 947960000 MrFoo :new topic").body,
        Body::Topic {
            channel: "#foobar".into(),
            chan_ts: Some(947_957_734),
            topic_ts: Some(947_960_000),
            setter: Some("MrFoo".into()),
            text: "new topic".into(),
        }
    );
    assert_eq!(
        ps("ABAAA T #c :t").body,
        Body::Topic {
            channel: "#c".into(),
            chan_ts: None,
            topic_ts: None,
            setter: None,
            text: "t".into(),
        }
    );
}

#[test]
fn channel_modes() {
    // P11.md §8.7 examples (the bounce has removals first, ircd/channel.c:2025-2032).
    assert_eq!(
        ps("ABAAA M #test +tk sekret 1721000000").body,
        Body::Mode {
            channel: "#test".into(),
            changes: vec![
                ChanModeChange {
                    add: true,
                    mode: ChanMode::Flag('t')
                },
                ChanModeChange {
                    add: true,
                    mode: ChanMode::Key("sekret".into())
                },
            ],
            ts: Some(1_721_000_000),
        }
    );
    assert_eq!(
        ps("ABAAA M #test +o ABAAB:2 1721000000").body,
        Body::Mode {
            channel: "#test".into(),
            changes: vec![ChanModeChange {
                add: true,
                mode: ChanMode::Op(cn("ABAAB"), Some(2))
            }],
            ts: Some(1_721_000_000),
        }
    );
    assert_eq!(
        ps("AF M #test -mo ABAAA 1721000000").body,
        Body::Mode {
            channel: "#test".into(),
            changes: vec![
                ChanModeChange {
                    add: false,
                    mode: ChanMode::Flag('m')
                },
                ChanModeChange {
                    add: false,
                    mode: ChanMode::Op(cn("ABAAA"), None)
                },
            ],
            ts: Some(1_721_000_000),
        }
    );
    // `+l` takes an argument, `-l` none; a mode without a timestamp is accepted.
    assert_eq!(
        ps("AF M #c +l-l 10").body,
        Body::Mode {
            channel: "#c".into(),
            changes: vec![
                ChanModeChange {
                    add: true,
                    mode: ChanMode::Limit(Some(10))
                },
                ChanModeChange {
                    add: false,
                    mode: ChanMode::Limit(None)
                },
            ],
            ts: None,
        }
    );
    assert!(matches!(err("AF M #c +o"), ParseError::Params { .. }));
    assert!(matches!(
        err("AF M #c +o ABAAA 5 6"),
        ParseError::Params { .. }
    ));
    // P11.md §16: "AZ OM #foobar -o+v ABAAA ABAAA".
    assert_eq!(
        ps("AZ OM #foobar -o+v ABAAA ABAAA").body,
        Body::Opmode {
            channel: "#foobar".into(),
            changes: vec![
                ChanModeChange {
                    add: false,
                    mode: ChanMode::Op(cn("ABAAA"), None)
                },
                ChanModeChange {
                    add: true,
                    mode: ChanMode::Voice(cn("ABAAA"))
                },
            ],
        }
    );
    assert_eq!(
        ps("AZAAA CM #c ovb").body,
        Body::Clearmode {
            channel: "#c".into(),
            letters: "ovb".into()
        }
    );
}

// ---- network: P11.md §6, §10 ----

#[test]
fn glines_and_jupes() {
    // gline_propagate "* %c%s%s%s %Tu %Tu %Tu :%s" (ircu2 ircd/gline.c:429-434).
    assert_eq!(
        ps("AF GL * +*spam@*.example.org 3600 947958000 947961600 :Spam").body,
        Body::Gline(Gline {
            target: "*".into(),
            force: false,
            action: GlineAction::Activate,
            mask: "*spam@*.example.org".into(),
            expire: Some(3600),
            lastmod: Some(947_958_000),
            lifetime: Some(947_961_600),
            reason: Some("Spam".into()),
        })
    );
    // The lastmod-only form (m_gline.c ms_gline, parc == 4) and the forced prefix.
    assert_eq!(
        ps("AF GL * !-#badchan 947958000").body,
        Body::Gline(Gline {
            target: "*".into(),
            force: true,
            action: GlineAction::Deactivate,
            mask: "#badchan".into(),
            expire: None,
            lastmod: Some(947_958_000),
            lifetime: None,
            reason: None,
        })
    );
    // A third value: the reason when trailing, else the lifetime.
    let Body::Gline(g) = ps("AF GL * +a@b 10 20 :30").body else {
        panic!()
    };
    assert_eq!((g.lifetime, g.reason.as_deref()), (None, Some("30")));
    let Body::Gline(g) = ps("AF GL * a@b 10 20 30").body else {
        panic!()
    };
    assert_eq!(
        (g.action, g.lifetime, g.reason),
        (GlineAction::Modify, Some(30), None)
    );
    // "* %c%s %Tu %Tu :%s" (ircu2 ircd/jupe.c:117); P11.md §10.2.
    assert_eq!(
        ps("AF JU * +juped.example.org 3593 955419707 :reason").body,
        Body::Jupe(Jupe {
            target: "*".into(),
            active: true,
            server: "juped.example.org".into(),
            expire: 3593,
            lastmod: 955_419_707,
            reason: "reason".into(),
        })
    );
    assert!(matches!(
        err("AF JU * juped.example.org 1 2 :r"),
        ParseError::Params { .. }
    ));
    assert_eq!(
        ps("AF CF 1711200000 sasl.mechanisms :PLAIN,EXTERNAL").body,
        Body::Config {
            ts: 1_711_200_000,
            key: "sasl.mechanisms".into(),
            value: Some("PLAIN,EXTERNAL".into())
        }
    );
}

/// `SL` as ircu2's `ms_sline` reads it and `sline_burst` writes it: `<+|-> <lastmod> <expire> <types> :<pattern>`.
#[test]
fn slines() {
    use ircu3_core::sline::SlineTypes;
    assert_eq!(
        ps("AZ SL + 1765000000 0 PC :buy (cheap|free) ([a-z]+)\\.com").body,
        Body::Sline(Sline {
            active: true,
            lastmod: 1_765_000_000,
            expire: 0,
            types: SlineTypes(0x03),
            pattern: "buy (cheap|free) ([a-z]+)\\.com".into(),
        })
    );
    // `-`, `A`, a pattern without spaces need not be trailing; `strtoll` reads leading digits only.
    assert_eq!(
        ps("AZ SL - 12x 1765003600 A spam").body,
        Body::Sline(Sline {
            active: false,
            lastmod: 12,
            expire: 1_765_003_600,
            types: SlineTypes::ALL,
            pattern: "spam".into(),
        })
    );
    // Only the first character of the action counts (`*state`).
    assert!(matches!(
        ps("AZ SL +x 1 0 Q :q").body,
        Body::Sline(Sline { active: true, .. })
    ));
    for bad in [
        "AZ SL * 1 0 A :p",
        "AZ SL + 1 0 X :p",
        "AZ SL + 1 0 A :",
        "AZ SL + 1 0 A",
    ] {
        assert!(matches!(err(bad), ParseError::Params { .. }), "{bad}");
    }
}

#[test]
fn link_management() {
    assert_eq!(ps("AF EB").body, Body::EndOfBurst);
    assert_eq!(ps("AF EA").body, Body::EobAck);
    assert_eq!(
        ps("AF SQ services.example.net 947957585 :Services restarting").body,
        Body::Squit {
            server: "services.example.net".into(),
            link_ts: 947_957_585,
            reason: "Services restarting".into()
        }
    );
    // P11.md §6.2 AsLL ping.
    assert_eq!(
        ps("AF G !1268659458.161 leaf.example.net 1268659458.161").body,
        Body::Ping {
            params: vec![
                "!1268659458.161".into(),
                "leaf.example.net".into(),
                "1268659458.161".into()
            ]
        }
    );
    assert_eq!(
        ps("AB 311 ACAAB Foo ~foo host.example.net * :Foo Bar").body,
        Body::Numeric {
            code: 311,
            target: "ACAAB".into(),
            rest: "Foo ~foo host.example.net * :Foo Bar".into()
        }
    );
    assert_eq!(
        ps("ACAAB W AB :Foo").body,
        Body::Other {
            command: Command::Whois,
            params: vec!["AB".into(), "Foo".into()]
        }
    );
}

#[test]
fn messages() {
    assert_eq!(
        ps("AFAAA P ABAAA :hello").body,
        Body::Privmsg {
            target: "ABAAA".into(),
            text: "hello".into()
        }
    );
    assert_eq!(
        ps("ABAAA O #c :hi").body,
        Body::Notice {
            target: "#c".into(),
            text: "hi".into()
        }
    );
    assert_eq!(
        ps("ABAAA WC #c :ops").body,
        Body::Wallchops {
            channel: "#c".into(),
            text: "ops".into()
        }
    );
    assert_eq!(
        ps("ABAAA I Bob #c 1000").body,
        Body::Invite {
            nick: "Bob".into(),
            channel: "#c".into(),
            ts: Some(1000)
        }
    );
}
