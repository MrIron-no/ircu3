use super::*;
use crate::base64::ServerNumeric;
use crate::mirror::{MChannel, MMember};
use crate::parse::{parse_server, parse_unregistered};
use crate::project::Foreign;
use crate::render::to_wire;
use ircu3_core::event::SilenceChange;
use ircu3_core::p10::ClientNumeric as CoreClient;

const NOW: u64 = 1_800_000_000;

fn sn(s: &str) -> ServerNumeric {
    ServerNumeric::parse(s).expect("server")
}

/// Core's number of a server numeric.
fn csn(s: &str) -> core_p10::ServerNumeric {
    sn(s).core()
}

fn cn(s: &str) -> ClientNumeric {
    ClientNumeric::parse(s).expect("client")
}

/// Sessions 100, 101, ... for new foreign users.
struct Counter(u128);

impl SessionAlloc for Counter {
    fn new_session(&mut self) -> SessionId {
        self.0 += 1;
        SessionId(99 + self.0)
    }
}

struct Link {
    mirror: Mirror,
    numnicks: NumnickTable,
    tr: Translator,
    alloc: Counter,
}

impl Link {
    /// We are AB (mesh.example.net) with mesh user ABAAA "Alice" (session 1); the peer is AF.
    fn new() -> Link {
        let mut l = Link {
            mirror: Mirror::new(sn("AB"), "mesh.example.net"),
            numnicks: NumnickTable::new(),
            tr: Translator::new(),
            alloc: Counter(0),
        };
        let alice = ClientNumeric::parse("ABAAA").expect("alice");
        l.numnicks.insert(SessionId(1), alice);
        l.mirror.apply(
            &parse_server(
                format!("AB N Alice 1 1000 a a.example B]AAAB {alice} :Alice").as_bytes(),
            )
            .expect("n"),
            NOW,
        );
        let fx = l.unreg("SERVER hub.example.net 1 947901540 947958150 J10 AF]]] +h6 :hub");
        assert_eq!(
            fx.ops,
            // The peer's uplink is our own numeric (core's `P10Op::Server`).
            vec![P10Op::Server {
                numeric: csn("AF"),
                name: "hub.example.net".into(),
                uplink: csn("AB"),
                hops: 1,
                start_ts: 947_901_540,
                link_ts: 947_958_150,
                protocol: 10,
                bursting: true,
                flags: core_p10::ServerFlags {
                    hub: true,
                    ipv6: true,
                    ..core_p10::ServerFlags::default()
                },
                description: "hub".into(),
            }]
        );
        l
    }

    fn unreg(&mut self, line: &str) -> Inbound {
        let m = parse_unregistered(line.as_bytes()).expect("parse");
        self.tr
            .translate(&mut self.mirror, &self.numnicks, &mut self.alloc, &m, NOW)
    }

    fn run(&mut self, line: &str) -> Inbound {
        let m = parse_server(line.as_bytes()).unwrap_or_else(|e| panic!("{line}: {e:?}"));
        self.tr
            .translate(&mut self.mirror, &self.numnicks, &mut self.alloc, &m, NOW)
    }
}

fn replies(i: &Inbound) -> Vec<String> {
    i.replies
        .iter()
        .map(|m| to_wire(m).expect("render"))
        .collect()
}

#[test]
fn nick_introduction_maps_to_a_mesh_user() {
    let mut l = Link::new();
    // P11.md §7.1 example.
    let i = l.run(
        "AF N Mr_Foo 1 947957852 ~me myhost.example.net +diwr foo:1234:5 B]AAAB AFAAA :Mr Foo",
    );
    assert_eq!(
        i.ops,
        vec![P10Op::Nick {
            session: SessionId(100),
            server: csn("AF"),
            numeric: CoreClient(0),
            nick: "Mr_Foo".into(),
            ts: 947_957_852,
            ident: "~me".into(),
            host: "myhost.example.net".into(),
            ip: "127.0.0.1".into(),
            invisible: true,
            umodes: UserModes {
                wallops: true,
                deaf: true,
                ..UserModes::default()
            },
            oper: false,
            account: Some("foo".into()),
            account_meta: AccountMeta { id: 1234, flags: 5 },
            realname: "Mr Foo".into(),
        }]
    );
    assert_eq!(l.tr.session_of(cn("AFAAA")), Some(SessionId(100)));
    // An unknown address (AAAAAA) is "" in the mesh (p10-border.md §3 "IP").
    let i = l.run("AF N Bob 1 947957852 b b.example AAAAAA AFAAB :b");
    assert!(matches!(&i.ops[0], P10Op::Nick { ip, .. } if ip.is_empty()));
    // The fingerprint after `+z` (NETWORK_FEATURES) follows the `Nick` as its own op in the batch (core checks its
    // form); `_` is none, and no op follows.
    let fp = "0f".repeat(32);
    let i = l.run(&format!(
        "AF N Tls 1 947957852 t t.example +z {fp} B]AAAB AFAAC :t"
    ));
    match i.ops.as_slice() {
        [
            P10Op::Nick {
                session, umodes, ..
            },
            P10Op::TlsFingerprint {
                session: s,
                fingerprint,
            },
        ] => {
            assert!(umodes.tls);
            assert_eq!((s, fingerprint), (session, &fp));
        }
        ops => panic!("{ops:?}"),
    }
    let i = l.run("AF N Plain 1 947957852 p p.example +z _ B]AAAB AFAAD :p");
    assert!(
        matches!(i.ops.as_slice(), [P10Op::Nick { .. }]),
        "{:?}",
        i.ops
    );
}

#[test]
fn direction_checks() {
    let mut l = Link::new();
    // Our own numerics coming back are a fake direction (P11.md §1.2).
    let i = l.run("ABAAA P #c :hi");
    assert_eq!(i.dropped, Some("fake direction"));
    let i = l.run("AB N Evil 1 1 e e B]AAAB ABAAB :e");
    assert_eq!(i.dropped, Some("fake direction"));
    // Unknown prefixes are dropped, except SQUIT and KILL (parse.c:1187-1196).
    let i = l.run("AXAAA P #c :hi");
    assert_eq!(i.dropped, Some("unknown prefix"));
    let i = l.run("AX D ABAAA :somewhere!oper (bye)");
    assert_eq!(i.dropped, None);
    assert!(
        matches!(&i.ops[0], P10Op::Kill { target, by, .. } if *target == SessionId(1) && *by == P10Source::Server(csn("AF")))
    );
    // A user must be introduced by its own server (ircd/s_user.c:540-546).
    let i = l.run("AF N Odd 1 1 o o B]AAAB AZAAA :o");
    assert_eq!(
        i.dropped,
        Some("nick numeric not on the introducing server")
    );
    assert!(i.ops.is_empty());
    assert_eq!(l.mirror.find_nick("odd"), None);
}

/// A user whose ident or host cannot appear in a client line (core's `ident_ok`/`host_ok`: printable ASCII without
/// blank, `!` or `@`, USERLEN 10, HOSTLEN 63) is refused before the mirror takes it: a protocol violation and a
/// `KILL` toward the peer, no op.
#[test]
fn users_with_unusable_ident_or_host_are_killed() {
    let mut l = Link::new();
    for (ident, host) in [
        ("a!b", "h.example"),
        ("ab", "h@example"),
        ("a\u{7f}b", "h.example"),
    ] {
        let i = l.run(&format!("AF N Bad 1 1000 {ident} {host} B]AAAB AFAAC :bad"));
        assert_eq!(i.dropped, Some("bad ident or host"), "{ident} {host}");
        assert!(i.ops.is_empty());
        assert_eq!(
            replies(&i),
            vec!["AB D AFAAC :mesh.example.net (Bad user name)"]
        );
        assert_eq!(l.mirror.find_nick("bad"), None);
        assert_eq!(l.tr.session_of(cn("AFAAC")), None);
    }
}

/// ircu2 stores a remote user's ident, host and realname cut to `USERLEN`, `HOSTLEN` and `REALLEN`
/// (`s_user.c` 557-561), so a longer one is cut, not refused.
#[test]
fn long_idents_hosts_and_realnames_are_cut() {
    let mut l = Link::new();
    let host = "h".repeat(70);
    let real = "r".repeat(60);
    let i = l.run(&format!(
        "AF N Long 1 1000 elevenchars {host} B]AAAB AFAAC :{real}"
    ));
    assert_eq!(i.dropped, None);
    assert!(replies(&i).is_empty());
    let Some(P10Op::Nick {
        ident,
        host,
        realname,
        ..
    }) = i.ops.first()
    else {
        panic!("{:?}", i.ops);
    };
    assert_eq!(ident, "elevenchar");
    assert_eq!((host.len(), realname.len()), (63, 50));
}

#[test]
fn unknown_numeric_nick_change_is_killed_upstream() {
    // parse.c:1172-1182: "KILL %s :%s (Unknown numeric nick)" when its server is behind the link.
    let mut l = Link::new();
    let i = l.run("AFAAZ N Ghost 1000");
    assert_eq!(i.dropped, Some("unknown prefix"));
    assert_eq!(
        replies(&i),
        vec!["AB D AFAAZ :mesh.example.net (Unknown numeric nick)"]
    );
}

#[test]
fn collision_with_a_mesh_user() {
    let mut l = Link::new();
    // Alice (ABAAA, ts 1000, a@127.0.0.1) meets an older P10 Alice from another user@host: ours loses
    // (ircd/m_nick.c:436-495). The mesh removes Alice by the same rule; the peer is told.
    let i = l.run("AF N alice 1 900 other o.example B]AAAC AFAAA :x");
    assert_eq!(
        replies(&i),
        vec!["AB D ABAAA :mesh.example.net (overruled by older nick)"]
    );
    assert!(matches!(i.ops.as_slice(), [P10Op::Nick { nick, .. }] if nick == "alice"));
    // A younger one loses: killed back toward the peer. The Nick op still goes to the mesh, whose apply refuses
    // it by the same rule; the loser is not mapped. A Quit after it records the kill: should the mesh
    // apply the Nick where Alice is gone after all (an earlier-stamped QUIT of hers arriving late), the user the
    // peer no longer has still goes.
    let mut l = Link::new();
    let i = l.run("AF N ALICE 1 2000 other o.example B]AAAC AFAAA :x");
    assert_eq!(
        replies(&i),
        vec!["AB D AFAAA :mesh.example.net (overruled by older nick)"]
    );
    match i.ops.as_slice() {
        [
            P10Op::Nick { nick, session, .. },
            P10Op::Quit { session: q, reason },
        ] => {
            assert_eq!(nick, "ALICE");
            assert_eq!(q, session);
            assert_eq!(
                reason,
                "Killed (mesh.example.net (overruled by older nick))"
            );
        }
        ops => panic!("{ops:?}"),
    }
    assert_eq!(l.tr.session_of(cn("AFAAA")), None);
    // A changer that loses is killed (ircd/m_nick.c:448-470); the NickChange goes to the mesh, whose apply removes
    // the changer by the same rule, and the kill is recorded after it.
    let i = l.run("AF N Bob 1 3000 b b.example B]AAAD AFAAB :b");
    assert_eq!(i.ops.len(), 1);
    let i = l.run("AFAAB N Alice 3001");
    assert_eq!(
        replies(&i),
        vec!["AB D AFAAB :mesh.example.net (overruled by older nick)"]
    );
    assert_eq!(
        i.ops,
        vec![
            P10Op::NickChange {
                session: SessionId(101),
                nick: "Alice".into(),
                ts: 3001
            },
            P10Op::Quit {
                session: SessionId(101),
                reason: "Killed (mesh.example.net (overruled by older nick))".into(),
            }
        ]
    );
    assert_eq!(l.tr.session_of(cn("AFAAB")), None);
}

#[test]
fn kill_of_a_mesh_user_bounces_a_ghost_kill() {
    // P11.md §7.7: "> AB D ABAAC :hub.example.net!admin.example.net!oper (Ghost 5 Numeric Collided)".
    let mut l = Link::new();
    l.run("AF N Oper 1 900 o o.example B]AAAC AFAAA :o");
    let i = l.run("AFAAA D ABAAA :hub.example.net!oper (spamming)");
    assert_eq!(
        i.ops,
        vec![P10Op::Kill {
            by: P10Source::User(SessionId(100)),
            target: SessionId(1),
            reason: "(spamming)".into(),
        }]
    );
    assert_eq!(
        replies(&i),
        vec!["AB D ABAAA :hub.example.net!oper (Ghost 5 Numeric Collided)"]
    );
    assert!(!l.mirror.users.contains_key(&cn("ABAAA")));
}

#[test]
fn channels_map_with_sessions() {
    let mut l = Link::new();
    l.run("AF N Xavier 1 900 x x.example B]AAAC AFAAA :x");
    l.run("AF N Yves 1 900 y y.example B]AAAC AFAAB :y");
    // P10 members only; our Alice in a peer's BURST is not behind the link and is skipped.
    let i = l.run("AF B #c 1000 +ntkl key 5 AFAAB,ABAAA,AFAAA:o :%*!*@bad");
    assert_eq!(
        i.ops,
        vec![P10Op::Burst {
            channel: "#c".into(),
            ts: 1000,
            modes: ChannelModes {
                no_external: true,
                topic_ops: true,
                limit: Some(5),
                key: Some("key".into()),
                ..ChannelModes::default()
            },
            members: vec![
                BurstMember {
                    session: SessionId(101),
                    op: false,
                    voice: false
                },
                BurstMember {
                    session: SessionId(100),
                    op: true,
                    voice: false
                },
            ],
            bans: vec!["*!*@bad".into()],
        }]
    );
    // MODE with numerics of both sides; A/U have no mesh form.
    let i = l.run("AFAAA M #c +ovA ABAAA AFAAB secret 1000");
    assert_eq!(
        i.ops,
        vec![P10Op::Mode {
            by: P10Source::User(SessionId(100)),
            channel: "#c".into(),
            changes: vec![
                ModeChange::Op {
                    target: SessionId(1),
                    on: true
                },
                ModeChange::Voice {
                    target: SessionId(101),
                    on: true
                },
            ],
            ts: Some(1000),
        }]
    );
    let i = l.run("AFAAA K #c AFAAB :out");
    assert_eq!(
        i.ops,
        vec![P10Op::Kick {
            by: P10Source::User(SessionId(100)),
            channel: "#c".into(),
            target: SessionId(101),
            reason: "out".into()
        }]
    );
    let i = l.run("AFAAB J #a,0,#b 1000");
    assert_eq!(
        i.ops,
        vec![
            P10Op::Join {
                session: SessionId(101),
                channel: "#a".into(),
                ts: Some(1000)
            },
            P10Op::PartAll {
                session: SessionId(101)
            },
            P10Op::Join {
                session: SessionId(101),
                channel: "#b".into(),
                ts: Some(1000)
            },
        ]
    );
    let i = l.run("AFAAB C #x,&local 2000");
    assert_eq!(
        i.ops,
        vec![P10Op::Create {
            session: SessionId(101),
            channel: "#x".into(),
            ts: 2000
        }]
    );
    // P10 invites name the invitee by nick (P11.md §8.11).
    let i = l.run("AFAAA I Alice #c 1000");
    assert_eq!(
        i.ops,
        vec![P10Op::Invite {
            by: SessionId(100),
            target: SessionId(1),
            channel: "#c".into(),
        }]
    );
}

/// ircu2's `ms_invite` (`ircd/m_invite.c:266-285`): an invite to a channel that does not exist goes through (the target
/// gets the line only); one with a TS newer than the channel's, one without a TS while the link is in burst or awaits
/// its burst acknowledgement, and one from a user who is not on the channel and not a channel service are dropped.
#[test]
fn invites_follow_ms_invite() {
    let mut l = Link::new();
    l.run("AF N Xavier 1 900 x x.example B]AAAC AFAAA :x");
    l.run("AF N Yves 1 900 y y.example B]AAAC AFAAB :y");
    l.run("AF N X 1 900 cservice services.example +k B]AAAC AFAAC :X");
    l.run("AF B #c 1000 AFAAA");
    let invite = |by: u128| {
        vec![P10Op::Invite {
            by: SessionId(by),
            target: SessionId(1),
            channel: "#c".into(),
        }]
    };
    // Channel TS: an older or equal one goes through, a newer one is dropped.
    assert_eq!(l.run("AFAAA I Alice #c 999").ops, invite(100));
    assert_eq!(l.run("AFAAA I Alice #c 1000").ops, invite(100));
    let i = l.run("AFAAA I Alice #c 1001");
    assert!(i.ops.is_empty() && i.dropped.is_none(), "{i:?}");
    // No TS: dropped while the peer bursts and until it acknowledges our end of burst.
    assert!(l.run("AFAAA I Alice #c").ops.is_empty());
    l.run("AF EB");
    assert!(l.run("AFAAA I Alice #c").ops.is_empty());
    l.run("AF EA");
    assert_eq!(l.run("AFAAA I Alice #c").ops, invite(100));
    // An inviter not on the channel: dropped, unless it is a channel service (`+k`).
    assert!(l.run("AFAAB I Alice #c 1000").ops.is_empty());
    assert_eq!(l.run("AFAAC I Alice #c 1000").ops, invite(102));
    // No such channel: no TS or membership check.
    assert_eq!(
        l.run("AFAAB I Alice #nowhere 5").ops,
        vec![P10Op::Invite {
            by: SessionId(101),
            target: SessionId(1),
            channel: "#nowhere".into(),
        }]
    );
}

#[test]
fn services_account_opmode_and_policy() {
    let mut l = Link::new();
    l.run("AF S services.example.net 2 0 947957585 P10 AZAD] +s :Services");
    // P11.md §16: "AZ AC ABAAA foo 42 0".
    let i = l.run("AZ AC ABAAA foo 42 0");
    assert_eq!(
        i.ops,
        vec![P10Op::Account {
            by: csn("AZ"),
            target: SessionId(1),
            account: "foo".into(),
            id: 42,
            flags: Some(0)
        }]
    );
    // A rename is refused at the mirror and never reaches the mesh (ircd/m_account.c:133-138).
    assert!(l.run("AZ AC ABAAA bar").ops.is_empty());
    // A user OPMODE (`ms_opmode`): `+o`, `-o`, `+x` from a server, of any user; core checks the U:line.
    let om = |mode| {
        vec![P10Op::UserOpMode {
            by: csn("AZ"),
            target: SessionId(1),
            mode,
        }]
    };
    assert_eq!(l.run("AZ OM ABAAA +o").ops, om(core_p10::UserOpMode::Oper));
    // Only the user's own server applies it: the peer learns of our user's `+o` from our `M` (`send_umode_out`).
    assert!(!l.mirror.users[&cn("ABAAA")].umodes.has('o'));
    assert_eq!(
        l.run("AZ OM ABAAA -o").ops,
        om(core_p10::UserOpMode::Deoper)
    );
    assert_eq!(
        l.run("AZ OM ABAAA +x").ops,
        om(core_p10::UserOpMode::HideHost)
    );
    // Other modes, unknown targets and user sources are not user OPMODEs.
    assert!(l.run("AZ OM ABAAA +w").ops.is_empty());
    assert!(l.run("AZ OM ABAAQ +o").ops.is_empty());
    l.run("AF N Oper 1 900 o o.example B]AAAC AFAAB :o");
    assert!(l.run("AFAAB OM ABAAA +o").ops.is_empty());
    // Global G-lines only. The expiry is relative on the wire, absolute ms for core; the lifetime is
    // absolute on the wire.
    let i = l.run("AF GL * +*spam@*.example.org 3600 947958000 947961600 :Spam");
    assert_eq!(
        i.ops,
        vec![P10Op::Gline {
            by: P10Source::Server(csn("AF")),
            mask: "*spam@*.example.org".into(),
            active: Some(true),
            expire_ms: (NOW + 3600) * 1000,
            lifetime_ms: 947_961_600_000,
            lastmod: 947_958_000,
            reason: "Spam".into(),
        }]
    );
    // A modification by lastmod alone: no expiry, lifetime or reason (0 and "" are "none" for core).
    let i = l.run("AF GL * -*spam@*.example.org 947958001");
    assert_eq!(
        i.ops,
        vec![P10Op::Gline {
            by: P10Source::Server(csn("AF")),
            mask: "*spam@*.example.org".into(),
            active: Some(false),
            expire_ms: 0,
            lifetime_ms: 0,
            lastmod: 947_958_001,
            reason: String::new(),
        }]
    );
    assert!(l.run("AF GL AB +*@x 60 1 :local").ops.is_empty());
    let i = l.run("AF JU * +juped.example.net 600 947958000 :no");
    assert_eq!(
        i.ops,
        vec![P10Op::Jupe {
            by: P10Source::Server(csn("AF")),
            server: "juped.example.net".into(),
            active: true,
            expire_ms: (NOW + 600) * 1000,
            lastmod: 947_958_000,
            reason: "no".into(),
        }]
    );
    // SLINE: there is no P10 spam filter; ignored, for the border to count.
    let i = l.run("AZ SL + 947958000 0 PC :spam (.*)");
    assert!(i.ops.is_empty());
    assert_eq!(i.link, vec![LinkEvent::SlineIgnored]);
    assert_eq!(i.dropped, None);
    // CONFIG is not replicated; the mirror keeps it.
    let i = l.run("AF CF 1711200000 sasl.mechanisms :PLAIN,EXTERNAL");
    assert!(i.ops.is_empty());
    assert!(l.mirror.config.contains_key("sasl.mechanisms"));
}

#[test]
fn user_modes_and_silence_map_to_core_changes() {
    let mut l = Link::new();
    l.run("AF N Xavier 1 900 x x.example B]AAAC AFAAA :x");
    let i = l.run("AFAAA M Xavier +owg-id");
    assert_eq!(
        i.ops,
        vec![P10Op::UserMode {
            session: SessionId(100),
            changes: vec![
                UserModeChange::Oper {
                    grant: OperGrant::Service {
                        class: String::new(),
                        scope: None
                    }
                },
                UserModeChange::Wallops { on: true },
                UserModeChange::Debug { on: true },
                UserModeChange::Invisible { on: false },
                UserModeChange::Deaf { on: false },
            ]
        }]
    );
    // P11.md §7.8: `[+|-][~]mask`, `+` by default.
    let i = l.run("AFAAA U * +*!*@a,-*!*@b,~*!*@c");
    assert_eq!(
        i.ops,
        vec![P10Op::Silence {
            session: SessionId(100),
            changes: vec![
                SilenceChange {
                    mask: "*!*@a".into(),
                    on: true
                },
                SilenceChange {
                    mask: "*!*@b".into(),
                    on: false
                },
                SilenceChange {
                    mask: "~*!*@c".into(),
                    on: true
                },
            ]
        }]
    );
}

#[test]
fn squit_and_end_of_burst() {
    let mut l = Link::new();
    l.run("AF S services.example.net 2 0 947957585 P10 AZAD] +s :Services");
    l.run("AZ N X 2 947957719 cservice services.net +kr X:1 AAAAAA AZAAA :Channel Service");
    let i = l.run("AF EB");
    assert_eq!(i.ops, vec![P10Op::EndOfBurst { numeric: csn("AF") }]);
    assert_eq!(i.link, vec![LinkEvent::PeerEndOfBurst]);
    let i = l.run("AF SQ services.example.net 947957585 :Services restarting");
    assert_eq!(
        i.ops,
        vec![P10Op::Squit {
            numeric: csn("AZ"),
            reason: "Services restarting".into()
        }]
    );
    assert_eq!(l.tr.session_of(cn("AZAAA")), None);
    // A SQUIT of us closes the link: core drops the whole P10 side on a Squit of our own numeric. ircu2's
    // `ms_squit` makes the link the victim, squit by itself: `Received SQUIT <peer> from <peer> :`.
    let i = l.run("AF SQ mesh.example.net 0 :bye");
    assert_eq!(
        i.link,
        vec![
            LinkEvent::ReceivedSquit {
                server: "hub.example.net".into(),
                from: "hub.example.net".into()
            },
            LinkEvent::LinkSquit
        ]
    );
    assert_eq!(
        i.ops,
        vec![P10Op::Squit {
            numeric: csn("AB"),
            reason: "bye".into()
        }]
    );
    assert!(l.tr.is_empty());
    // A server colliding with us is squit back (exit_new_server, P11.md §4.4).
    let i = l.run("AF S mesh.example.net 2 0 947957600 P10 AX]]] + :dup");
    assert_eq!(
        replies(&i),
        vec!["AB SQ mesh.example.net 947957600 :server collides with us"]
    );
    assert!(i.ops.is_empty());
}

#[test]
fn messages_and_link_events() {
    let mut l = Link::new();
    l.run("AF N Xavier 1 900 x x.example B]AAAC AFAAA :x");
    let i = l.run("AFAAA P ABAAA :hello");
    assert_eq!(
        i.messages,
        vec![P10Message::Privmsg {
            from: P10Source::User(SessionId(100)),
            target: MsgTarget::User(SessionId(1)),
            text: "hello".into()
        }]
    );
    let i = l.run("AFAAA O #c :hi");
    assert_eq!(
        i.messages,
        vec![P10Message::Notice {
            from: P10Source::User(SessionId(100)),
            target: MsgTarget::Channel("#c".into()),
            text: "hi".into()
        }]
    );
    // A server's NOTICE/PRIVMSG (GNUWorld's `serverNotice`, `Notice` with no source client) and `$mask`.
    let i = l.run("AF O ABAAA :a server notice");
    assert_eq!(
        i.messages,
        vec![P10Message::Notice {
            from: P10Source::Server(csn("AF")),
            target: MsgTarget::User(SessionId(1)),
            text: "a server notice".into()
        }]
    );
    let i = l.run("AF P #c :to the channel");
    assert!(
        matches!(&i.messages[..], [P10Message::Privmsg { from: P10Source::Server(_), target: MsgTarget::Channel(c), .. }] if c == "#c")
    );
    let i = l.run("AFAAA O $*.example.net :global");
    assert!(
        matches!(&i.messages[..], [P10Message::Notice { from: P10Source::User(_), target: MsgTarget::Mask(m), .. }] if m == "$*.example.net")
    );
    let i = l.run("AFAAA P X@channels.undernet.org :login x y");
    assert!(
        matches!(&i.messages[0], P10Message::Privmsg { target: MsgTarget::Service(s), .. } if s == "X@channels.undernet.org")
    );
    let i = l.run("AF G !1268659458.161 mesh.example.net 1268659458.161");
    assert_eq!(
        i.link,
        vec![LinkEvent::Ping(vec![
            "!1268659458.161".into(),
            "mesh.example.net".into(),
            "1268659458.161".into()
        ])]
    );
    let i = l.run("AF 311 ABAAA Foo ~foo host * :Foo Bar");
    assert_eq!(
        i.link,
        vec![LinkEvent::Numeric {
            from: P10Source::Server(csn("AF")),
            code: 311,
            target: Some(SessionId(1)),
            rest: "Foo ~foo host * :Foo Bar".into()
        }]
    );
    let i = l.run("AFAAA W AB :Alice");
    assert!(
        matches!(&i.link[0], LinkEvent::Query { from: P10Source::User(s), .. } if *s == SessionId(100))
    );
    let i = l.run("AF SE 1800000000");
    assert_eq!(i.link, vec![LinkEvent::Settime { ts: 1_800_000_000 }]);
}

#[test]
fn translator_map_follows_quits() {
    let mut l = Link::new();
    l.run("AF N Xavier 1 900 x x.example B]AAAC AFAAA :x");
    assert_eq!(l.tr.session_of(cn("AFAAA")), Some(SessionId(100)));
    l.run("AFAAA Q :bye");
    assert_eq!(l.tr.session_of(cn("AFAAA")), None);
    assert!(l.tr.is_empty());
}

/// `State::p10` answers projection and diff, and rebuilds the translator's map (handover, restart).
#[test]
fn state_p10_answers_foreign_and_rebuilds_the_translator() {
    let mut p10 = P10State::default();
    let (server, client) = cn("AFAAB").core();
    p10.users.insert(
        SessionId(7),
        core_p10::ForeignUser {
            server,
            numeric: client,
        },
    );
    p10.numerics.insert((server, client), SessionId(7));
    let user = crate::project::tests::mesh_user("x", 1);
    assert_eq!(p10.foreign_numeric(SessionId(7), &user), Some(cn("AFAAB")));
    assert_eq!(p10.foreign_numeric(SessionId(1), &user), None);
    assert_eq!(p10.session_of(cn("AFAAB")), Some(SessionId(7)));
    assert_eq!(p10.session_of(cn("AFAAA")), None);
    let tr = Translator::from_state(&p10);
    assert_eq!(tr.session_of(cn("AFAAB")), Some(SessionId(7)));
    assert_eq!(tr.len(), 1);
}

/// IRCu's burst race (p10-border.md): the peer holds `#c` at an older timestamp than the
/// mesh (the mesh destroyed it when the bursts' collisions killed its members, then took the peer's newer `BURST`).
/// The mesh takes the peer's channel: its timestamp, modes, bans and its own members' ops. Nothing while the
/// timestamps agree, or the mesh's is the older (the diff sends that one).
#[test]
fn a_channel_the_peer_holds_older_is_taken_by_the_mesh() {
    let mut l = Link::new();
    l.run("AF N Bob 1 947957852 b b.example AAAAAA AFAAA :b");
    l.run("AF B #c 1000 +nk key AFAAA:o :%*!*@x.example");
    let mesh = |ts: u64| crate::project::Target {
        channels: BTreeMap::from([(
            "#c".to_string(),
            MChannel {
                name: "#c".into(),
                ts,
                modes: Default::default(),
                members: BTreeMap::from([(
                    cn("AFAAA"),
                    MMember {
                        op: None,
                        voice: false,
                    },
                )]),
                zombies: Default::default(),
                zombie_ops: Default::default(),
                bans: Vec::new(),
                topic: None,
            },
        )]),
        ..Default::default()
    };
    let ops = older_peer_channels(&l.mirror, &mesh(1005), &l.tr);
    assert_eq!(
        ops,
        vec![P10Op::Burst {
            channel: "#c".into(),
            ts: 1000,
            modes: ChannelModes {
                no_external: true,
                key: Some("key".into()),
                ..ChannelModes::default()
            },
            members: vec![BurstMember {
                session: SessionId(100),
                op: true,
                voice: false,
            }],
            bans: vec!["*!*@x.example".into()],
        }]
    );
    assert!(older_peer_channels(&l.mirror, &mesh(1000), &l.tr).is_empty());
    assert!(older_peer_channels(&l.mirror, &mesh(900), &l.tr).is_empty());
}

/// P10 one-pool run: the peer's last member of `#c` leaves and only ours (Alice) is left. The peer may have
/// destroyed `#c` before Alice's `JOIN` reached it, and then created it again from that `JOIN` with nothing else
/// (`m_join.c` 360-372): the mirror takes `#c` as so created, so the diff sends the mesh's modes and ops again. While
/// a member of the peer stays, or with a peer member alone, nothing changes.
#[test]
fn a_channel_left_to_our_members_is_taken_as_created_by_their_join() {
    let mut l = Link::new();
    l.run("AF N Xavier 1 900 x x.example B]AAAC AFAAA :x");
    l.run("AF N Yves 1 900 y y.example B]AAAC AFAAB :y");
    l.run("AFAAA C #c 1000");
    l.run("AFAAB J #c 1000");
    l.run("AFAAA M #c +ntb *!*@bad 1000");
    l.run("AFAAA T #c 1000 1001 :hello");
    let join = parse_server(b"ABAAA J #c 1000").expect("join");
    l.mirror.apply(&join, NOW);
    l.tr.note_sent(&l.mirror, &join);
    l.run("AFAAA M #c +o ABAAA 1000");
    l.run("AFAAA L #c");
    let c = l.mirror.channel("#c").expect("#c").clone();
    assert!(c.modes.flags.contains(&'n') && c.bans.len() == 1 && c.topic.is_some());
    assert!(c.members[&cn("ABAAA")].op.is_some());
    l.run("AFAAB L #c");
    let c = l.mirror.channel("#c").expect("#c");
    assert_eq!(c.ts, 1000);
    assert_eq!(c.modes, crate::mirror::MModes::default());
    assert!(c.bans.is_empty() && c.topic.is_none());
    assert_eq!(
        c.members.keys().copied().collect::<Vec<_>>(),
        vec![cn("ABAAA")]
    );
    assert_eq!(c.members[&cn("ABAAA")], MMember::default());
}

/// The same, but the peer answered a `PING` sent after Alice's `JOIN` before its members left ([`JoinFence`]): it
/// kept `#c` with Alice in it, so the mirror keeps the channel as it was. Taken as created again, the diff sent Alice's
/// op back, which could cross a later change of the peer's (a `CLEARMODE` that took it again) and leave the peer with
/// the op the mesh had lost.
#[test]
fn a_channel_left_to_members_the_peer_had_keeps_its_modes() {
    let mut l = Link::new();
    l.run("AF N Xavier 1 900 x x.example B]AAAC AFAAA :x");
    l.run("AFAAA C #c 1000");
    l.run("AFAAA M #c +n 1000");
    let join = parse_server(b"ABAAA J #c 1000").expect("join");
    l.mirror.apply(&join, NOW);
    l.tr.note_sent(&l.mirror, &join);
    let op = parse_server(b"AB M #c +o ABAAA 1000").expect("op");
    l.mirror.apply(&op, NOW);
    l.tr.note_sent(&l.mirror, &op);
    let token = l.tr.fence_ping(1).expect("a fence for the join");
    assert_eq!(l.tr.fence_ping(2), None, "one fence at a time");
    // Another token answers nothing.
    l.tr.fence_pong("!0.0");
    assert_eq!(l.tr.fence_ping(3), None);
    l.tr.fence_pong(&token);
    assert_eq!(l.tr.fence_ping(4), None, "nothing left to fence");
    l.run("AFAAA L #c");
    let c = l.mirror.channel("#c").expect("#c");
    assert!(c.modes.flags.contains(&'n'));
    assert!(c.members[&cn("ABAAA")].op.is_some());
    // A JOIN after the fence is in flight again.
    let part = parse_server(b"ABAAA L #c").expect("part");
    l.mirror.apply(&part, NOW);
    l.tr.note_sent(&l.mirror, &part);
    l.run("AFAAA J #c 1000");
    l.mirror.apply(&join, NOW);
    l.tr.note_sent(&l.mirror, &join);
    assert!(l.tr.fence_ping(5).is_some());
}

/// Sends `line` of ours: applied to the view, then numbered against the fence, as the border does.
fn send_ours(l: &mut Link, line: &str) {
    let m = parse_server(line.as_bytes()).unwrap_or_else(|e| panic!("{line}: {e:?}"));
    l.mirror.apply(&m, NOW);
    l.tr.note_sent(&l.mirror, &m);
}

/// The peer kills Alice before a fence shows it took her channel changes: it dropped them (their source was gone
/// when they came), so the view takes each back and the diff sends the mesh's state again. Changes the fence shows
/// taken stay, and so do those of a user who left by our own `QUIT`.
#[test]
fn channel_changes_of_a_user_the_peer_removed_first_are_taken_back() {
    let mut l = Link::new();
    l.run("AF N Xavier 1 900 x x.example B]AAAC AFAAA :x");
    l.run("AF N Yves 1 900 y y.example B]AAAC AFAAB :y");
    l.run("AFAAA C #c 1000");
    l.run("AFAAB J #c 1000");
    l.run("AFAAA M #c +ntl 7 1000");
    send_ours(&mut l, "ABAAA J #c 1000");
    l.run("AFAAA M #c +o ABAAA 1000");
    // Taken: the fence's answer comes before the kill.
    send_ours(&mut l, "ABAAA M #c +s 1000");
    let token = l.tr.fence_ping(1).expect("a fence");
    l.tr.fence_pong(&token);
    assert_eq!(l.tr.fence_ping(2), None, "nothing left to fence");
    // Not taken when the peer kills Alice.
    send_ours(&mut l, "ABAAA M #c +mb-tl+v *!*@bad AFAAB 1000");
    send_ours(&mut l, "ABAAA T #c 1000 1002 :ours");
    send_ours(&mut l, "ABAAA K #c AFAAA :out");
    assert!(l.tr.fence_ping(3).is_some(), "channel changes are fenced");
    assert!(
        !l.tr.take_back_crossed(&mut l.mirror),
        "Alice is still there"
    );
    l.run("AFAAB D ABAAA :hub.example.net!y (gone)");
    assert!(l.tr.take_back_crossed(&mut l.mirror));
    let c = l.mirror.channel("#c").expect("#c");
    let flags: String = c.modes.flags.iter().collect();
    assert_eq!(flags, "nst");
    assert_eq!(c.modes.limit, Some(0), "a limit the peer may still hold");
    assert!(c.bans.is_empty());
    assert!(!c.members[&cn("AFAAB")].voice);
    assert!(c.topic.is_none());
    assert!(
        c.members.contains_key(&cn("AFAAA")),
        "the kick is taken back"
    );
    assert!(!l.tr.take_back_crossed(&mut l.mirror), "taken back once");

    // A user that quits by a line of ours: the peer reads its changes before its QUIT.
    l.numnicks.insert(SessionId(2), cn("ABAAB"));
    send_ours(&mut l, "AB N Bob 1 1000 b b.example B]AAAB ABAAB :Bob");
    send_ours(&mut l, "ABAAB J #c 1000");
    l.run("AFAAA M #c +o ABAAB 1000");
    send_ours(&mut l, "ABAAB M #c +i 1000");
    send_ours(&mut l, "ABAAB Q :bye");
    assert!(!l.tr.take_back_crossed(&mut l.mirror));
    assert!(
        l.mirror
            .channel("#c")
            .expect("#c")
            .modes
            .flags
            .contains(&'i')
    );
}
