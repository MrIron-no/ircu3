use super::*;
use crate::line::{MAX_BODY_BYTES, parse};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Incarnation, ServerId};
use ircu3_core::state::Topic;
use std::collections::BTreeSet;

const SERVER: &str = "hub1.test";

fn ctx() -> RenderCtx<'static> {
    RenderCtx {
        server_name: SERVER,
        nick: "me",
        caps: CapSet::EMPTY,
        actor_server: SERVER,
        topic_server: SERVER,
    }
}

/// [`ctx`] with `caps`.
fn with(caps: &[Cap]) -> RenderCtx<'static> {
    RenderCtx {
        caps: caps.iter().copied().collect(),
        ..ctx()
    }
}

fn user(nick: &str) -> Prefix {
    Prefix::User {
        nick: nick.into(),
        ident: format!("~{nick}"),
        host: "h.test".into(),
        account: None,
    }
}

/// Names entries of [`user`] prefixes.
fn entries(members: &[(Membership, String)]) -> Vec<NamesEntry> {
    members
        .iter()
        .map(|(m, n)| NamesEntry {
            status: *m,
            nick: n.clone(),
            ident: format!("~{n}"),
            host: "h.test".into(),
        })
        .collect()
}

fn stamp(wall_ms: u64) -> Stamp {
    Stamp {
        wall_ms,
        counter: 0,
        server: ServerId(1),
        incarnation: Incarnation(1),
    }
}

fn wire(line: &ClientLine, ctx: &RenderCtx) -> Vec<String> {
    let w = to_wire(&render(line, ctx));
    assert!(w.dropped.is_empty(), "dropped: {:?}", w.dropped);
    String::from_utf8(w.bytes)
        .expect("utf8")
        .split_inclusive("\r\n")
        .map(str::to_string)
        .collect()
}

const OP: Membership = Membership {
    op: true,
    voice: false,
    delayed: false,
};
const BOTH: Membership = Membership {
    op: true,
    voice: true,
    delayed: false,
};
const VOICE: Membership = Membership {
    op: false,
    voice: true,
    delayed: false,
};
const PLAIN: Membership = Membership {
    op: false,
    voice: false,
    delayed: false,
};

#[test]
fn simple_commands_golden() {
    let c = ctx();
    assert_eq!(
        wire(
            &ClientLine::Nick {
                who: user("zed"),
                new_nick: "Guest-1".into(),
                at_ms: 0
            },
            &c
        ),
        [":zed!~zed@h.test NICK Guest-1\r\n"]
    );
    assert_eq!(
        wire(
            &ClientLine::Join {
                who: user("bob"),
                channel: "#c".into(),
                account: None,
                realname: String::new(),
                away: None,
                at_ms: 0
            },
            &c
        ),
        [":bob!~bob@h.test JOIN #c\r\n"]
    );
    assert_eq!(
        wire(
            &ClientLine::Part {
                who: user("bob"),
                channel: "#c".into(),
                reason: String::new(),
                at_ms: 0
            },
            &c
        ),
        [":bob!~bob@h.test PART #c\r\n"]
    );
    assert_eq!(
        wire(
            &ClientLine::Part {
                who: user("bob"),
                channel: "#c".into(),
                reason: "see you".into(),
                at_ms: 0
            },
            &c
        ),
        [":bob!~bob@h.test PART #c :see you\r\n"]
    );
    assert_eq!(
        wire(
            &ClientLine::Kick {
                by: Prefix::Server,
                channel: "#d".into(),
                target: "me".into(),
                reason: "Net merge".into(),
                at_ms: 0
            },
            &c
        ),
        [":hub1.test KICK #d me :Net merge\r\n"]
    );
    assert_eq!(
        wire(
            &ClientLine::Quit {
                who: user("bob"),
                reason: "*.net *.split".into(),
                at_ms: 0
            },
            &c
        ),
        [":bob!~bob@h.test QUIT :*.net *.split\r\n"]
    );
    assert_eq!(
        wire(
            &ClientLine::Topic {
                by: Prefix::Server,
                channel: "#d".into(),
                text: "B".into(),
                at_ms: 0
            },
            &c
        ),
        [":hub1.test TOPIC #d :B\r\n"]
    );
    assert_eq!(
        wire(
            &ClientLine::Topic {
                by: user("bob"),
                channel: "#d".into(),
                text: String::new(),
                at_ms: 0
            },
            &c
        ),
        [":bob!~bob@h.test TOPIC #d :\r\n"]
    );
}

/// A server's `TOPIC` comes from [`RenderCtx::topic_server`] (`HIS_BANWHO`, `m_topic.c` `do_settopic`), its `MODE`
/// from [`RenderCtx::actor_server`] (`HIS_MODEWHO`).
#[test]
fn server_topic_and_mode_sources_are_separate() {
    let c = RenderCtx {
        actor_server: "*.undernet.org",
        topic_server: "*.hidden.org",
        ..ctx()
    };
    let topic = ClientLine::Topic {
        by: Prefix::Server,
        channel: "#d".into(),
        text: "B".into(),
        at_ms: 0,
    };
    assert_eq!(wire(&topic, &c), [":*.hidden.org TOPIC #d :B\r\n"]);
    let mode = ClientLine::Mode {
        by: Prefix::Server,
        channel: "#d".into(),
        changes: vec![ShownModeChange::Flag {
            flag: ChanFlag::Moderated,
            on: true,
        }],
        at_ms: 0,
    };
    assert_eq!(wire(&mode, &c), [":*.undernet.org MODE #d +m\r\n"]);
}

#[test]
fn server_time_tag_on_every_line() {
    let c = with(&[Cap::ServerTime]);
    assert_eq!(
        wire(
            &ClientLine::Quit {
                who: user("bob"),
                reason: "bye".into(),
                at_ms: 1_700_000_000_123
            },
            &c
        ),
        ["@time=2023-11-14T22:13:20.123Z :bob!~bob@h.test QUIT :bye\r\n"]
    );
    let lines = wire(&self_join(None, vec![(OP, "me".into())]), &c);
    assert_eq!(lines.len(), 3);
    assert!(
        lines
            .iter()
            .all(|l| l.starts_with("@time=1970-01-01T00:00:05.000Z "))
    );
}

#[test]
fn iso8601_known_dates() {
    assert_eq!(iso8601_ms(0), "1970-01-01T00:00:00.000Z");
    assert_eq!(iso8601_ms(951_782_400_000), "2000-02-29T00:00:00.000Z");
    assert_eq!(iso8601_ms(1_709_251_199_999), "2024-02-29T23:59:59.999Z");
    assert_eq!(iso8601_ms(4_102_444_800_000), "2100-01-01T00:00:00.000Z");
}

fn self_join(topic: Option<Topic>, members: Vec<(Membership, String)>) -> ClientLine {
    ClientLine::SelfJoin {
        who: user("me"),
        channel: "#c".into(),
        secret: false,
        private: false,
        topic,
        members: entries(&members),
        account: None,
        realname: String::new(),
        at_ms: 5_000,
    }
}

#[test]
fn self_join_golden_with_topic() {
    let topic = Topic {
        text: "hello world".into(),
        set_by: "bob!~bob@h.test".into(),
        set_at: stamp(1_700_000_000_999),
    };
    let members = vec![
        (PLAIN, "me".into()),
        (BOTH, "bob".into()),
        (VOICE, "carol".into()),
    ];
    assert_eq!(
        wire(&self_join(Some(topic.clone()), members.clone()), &ctx()),
        [
            ":me!~me@h.test JOIN #c\r\n",
            ":hub1.test 332 me #c :hello world\r\n",
            ":hub1.test 333 me #c bob 1700000000\r\n",
            ":hub1.test 353 me = #c :me @bob +carol\r\n",
            ":hub1.test 366 me #c :End of /NAMES list.\r\n",
        ]
    );
    let mp = with(&[Cap::MultiPrefix]);
    assert_eq!(
        wire(&self_join(Some(topic), members), &mp)[3],
        ":hub1.test 353 me = #c :me @+bob +carol\r\n"
    );
}

#[test]
fn self_join_channel_symbols() {
    for (secret, private, sym) in [(false, false, '='), (false, true, '*'), (true, false, '@')] {
        let line = ClientLine::SelfJoin {
            who: user("me"),
            channel: "#c".into(),
            secret,
            private,
            topic: None,
            members: entries(&[(OP, "me".into()), (PLAIN, "x".into())]),
            account: None,
            realname: String::new(),
            at_ms: 0,
        };
        assert_eq!(
            wire(&line, &ctx())[1],
            format!(":hub1.test 353 me {sym} #c :@me x\r\n")
        );
    }
}

#[test]
fn names_split_to_fit_512() {
    let members: Vec<(Membership, String)> = (0..200)
        .map(|i| (if i % 3 == 0 { OP } else { PLAIN }, format!("nick{i:05}")))
        .collect();
    let lines = render(&self_join(None, members.clone()), &ctx());
    let names: Vec<&IrcLine> = lines.iter().filter(|l| l.command == "353").collect();
    assert!(names.len() > 1);
    let mut seen = Vec::new();
    for l in &names {
        let bytes = l.format().expect("format");
        assert!(bytes.len() <= MAX_BODY_BYTES);
        seen.extend(l.params[3].split(' ').map(str::to_string));
    }
    // Every line but the last is full: the next name would not have fitted.
    for l in &names[..names.len() - 1] {
        assert!(l.format().expect("format").len() > MAX_BODY_BYTES - 16);
    }
    let expected: Vec<String> = members
        .iter()
        .map(|(m, n)| format!("{}{n}", status_prefix(*m, false)))
        .collect();
    assert_eq!(seen, expected);
}

#[test]
fn mode_golden_and_grouping() {
    let line = ClientLine::Mode {
        by: Prefix::Server,
        channel: "#d".into(),
        changes: vec![
            ShownModeChange::Op {
                nick: "a1".into(),
                on: false,
            },
            ShownModeChange::Key {
                key: "k".into(),
                on: false,
            },
            ShownModeChange::Voice {
                nick: "b".into(),
                on: true,
            },
            ShownModeChange::Flag {
                flag: ChanFlag::Moderated,
                on: true,
            },
            ShownModeChange::Limit(None),
            ShownModeChange::Limit(Some(7)),
        ],
        at_ms: 0,
    };
    // ircu2 `modebuf_flush_int` (`channel.c` 1632-1960): `-` with the flags (`-l` among them) then the parameter
    // modes, `+` likewise, then the removals' parameters and the additions'.
    assert_eq!(
        wire(&line, &ctx()),
        [":hub1.test MODE #d -lok+mvl a1 k b 7\r\n"]
    );
}

/// Lines as ircu2's `modebuf_flush_int` (`channel.c` 1632-1960) builds them: within each sign the flags in its
/// table's order (`psmtinrDRcCuMZ`, then `l` for `-l`), then the parameter modes in the order given, then the local
/// `d`/`z`; removals before additions; the removals' parameters before the additions'.
#[test]
fn mode_lines_follow_ircu2_modebuf_layout() {
    use ShownModeChange as C;
    let flag = |flag, on| C::Flag { flag, on };
    let line = |changes| ClientLine::Mode {
        by: user("op"),
        channel: "#c".into(),
        changes,
        at_ms: 0,
    };
    // `MODE #c +imv x`.
    assert_eq!(
        wire(
            &line(vec![
                flag(ChanFlag::InviteOnly, true),
                flag(ChanFlag::Moderated, true),
                C::Voice {
                    nick: "x".into(),
                    on: true
                },
            ]),
            &ctx()
        ),
        [":op!~op@h.test MODE #c +miv x\r\n"]
    );
    // `MODE #c +lk 30 key`.
    assert_eq!(
        wire(
            &line(vec![
                C::Limit(Some(30)),
                C::Key {
                    key: "key".into(),
                    on: true
                },
            ]),
            &ctx()
        ),
        [":op!~op@h.test MODE #c +lk 30 key\r\n"]
    );
    // `MODE #c +ov a b`.
    assert_eq!(
        wire(
            &line(vec![
                C::Op {
                    nick: "a".into(),
                    on: true
                },
                C::Voice {
                    nick: "b".into(),
                    on: true
                },
            ]),
            &ctx()
        ),
        [":op!~op@h.test MODE #c +ov a b\r\n"]
    );
    // Every kind: `-` flags, `l`, parameter modes, local `d`; `+` flags, parameter modes, local `z`.
    assert_eq!(
        wire(
            &line(vec![
                C::Op {
                    nick: "a".into(),
                    on: false
                },
                flag(ChanFlag::TopicOps, true),
                C::Derived {
                    mode: DerivedMode::TlsInsecure,
                    on: true
                },
                C::Limit(None),
                C::Ban {
                    mask: "*!*@x".into(),
                    on: true
                },
                flag(ChanFlag::NoExternal, false),
                flag(ChanFlag::Private, false),
                C::Derived {
                    mode: DerivedMode::WasDelJoins,
                    on: false
                },
                flag(ChanFlag::Secret, true),
            ]),
            &ctx()
        ),
        [":op!~op@h.test MODE #c -pnlod+stbz a *!*@x\r\n"]
    );
}

#[test]
fn mode_packs_at_most_six_params_per_line() {
    let mut changes: Vec<ShownModeChange> = (0..8)
        .map(|i| ShownModeChange::Op {
            nick: format!("n{i}"),
            on: true,
        })
        .collect();
    changes.insert(
        3,
        ShownModeChange::Flag {
            flag: ChanFlag::Secret,
            on: true,
        },
    );
    let line = ClientLine::Mode {
        by: user("op"),
        channel: "#d".into(),
        changes,
        at_ms: 0,
    };
    assert_eq!(
        wire(&line, &ctx()),
        [
            ":op!~op@h.test MODE #d +soooooo n0 n1 n2 n3 n4 n5\r\n",
            ":op!~op@h.test MODE #d +oo n6 n7\r\n",
        ]
    );
}

#[test]
fn mode_lines_split_on_length() {
    let changes: Vec<ShownModeChange> = (0..6)
        .map(|i| ShownModeChange::Ban {
            mask: format!("*!*@{}{i}", "h".repeat(100)),
            on: true,
        })
        .collect();
    let lines = render(
        &ClientLine::Mode {
            by: Prefix::Server,
            channel: "#d".into(),
            changes,
            at_ms: 0,
        },
        &ctx(),
    );
    // ircu2's budget of `BUFSIZE - 200` bytes of parameters (`channel.c` 1752, 1803-1823): two masks fit, a third is
    // saved for the next line.
    let per_line: Vec<usize> = lines.iter().map(|l| l.params.len() - 2).collect();
    assert_eq!(per_line, [2, 2, 2]);
    let total: usize = lines.iter().map(|l| l.params.len() - 2).sum();
    assert_eq!(total, 6);
    for l in &lines {
        assert!(l.format().expect("format").len() <= MAX_BODY_BYTES);
    }
}

#[test]
fn mode_drops_unsendable_params() {
    let line = ClientLine::Mode {
        by: Prefix::Server,
        channel: "#d".into(),
        changes: vec![
            ShownModeChange::Ban {
                mask: "bad mask".into(),
                on: true,
            },
            ShownModeChange::Key {
                key: String::new(),
                on: true,
            },
            ShownModeChange::Ban {
                mask: ":x".into(),
                on: true,
            },
            ShownModeChange::Ban {
                mask: "a\r\nQUIT".into(),
                on: true,
            },
            ShownModeChange::Ban {
                mask: "*!*@ok".into(),
                on: true,
            },
        ],
        at_ms: 0,
    };
    assert_eq!(wire(&line, &ctx()), [":hub1.test MODE #d +b *!*@ok\r\n"]);
}

#[test]
fn hostile_free_text_renders_as_one_line() {
    let hostile = "x\r\nPRIVMSG #c :owned\r\n\0";
    let cases = vec![
        ClientLine::Topic {
            by: user("bob"),
            channel: "#c".into(),
            text: hostile.into(),
            at_ms: 0,
        },
        ClientLine::Kick {
            by: user("bob"),
            channel: "#c".into(),
            target: "me".into(),
            reason: hostile.into(),
            at_ms: 0,
        },
        ClientLine::Part {
            who: user("bob"),
            channel: "#c".into(),
            reason: hostile.into(),
            at_ms: 0,
        },
        ClientLine::Quit {
            who: user("bob"),
            reason: hostile.into(),
            at_ms: 0,
        },
        self_join(
            Some(Topic {
                text: hostile.into(),
                set_by: "evil\r\nx".into(),
                set_at: stamp(0),
            }),
            vec![(OP, "me".into())],
        ),
    ];
    for line in cases {
        let w = to_wire(&render(&line, &ctx()));
        assert!(w.dropped.is_empty());
        let text = String::from_utf8(w.bytes).expect("utf8");
        for l in text.split_inclusive("\r\n") {
            assert_eq!(l.matches('\n').count(), 1, "{l:?}");
            assert!(!l.contains('\0'));
            assert!(!l.contains("PRIVMSG #c") || l.contains("x  PRIVMSG #c :owned"));
            let parsed = parse(l.as_bytes()).expect("parse");
            assert_ne!(parsed.command, "PRIVMSG");
        }
        // The hostile setter is left out (no 333); the topic still is one 332 line.
        assert!(!text.contains(" 333 "));
    }
}

#[test]
fn long_reason_is_cut_to_fit() {
    let line = ClientLine::Quit {
        who: user("bob"),
        reason: "r".repeat(2_000),
        at_ms: 0,
    };
    let w = to_wire(&render(&line, &ctx()));
    assert!(w.dropped.is_empty());
    // The ':' is always written (as IRCu), so the reason fills the line exactly.
    assert_eq!(w.bytes.len(), MAX_BODY_BYTES);
}

#[test]
fn malformed_nick_drops_line_without_panic() {
    let line = ClientLine::Nick {
        who: user("bad nick"),
        new_nick: "x".into(),
        at_ms: 0,
    };
    let w = to_wire(&render(&line, &ctx()));
    assert!(w.bytes.is_empty());
    assert_eq!(w.dropped.len(), 1);
    assert_eq!(w.dropped[0].1, FormatError::BadPrefix);

    // A KICK of a nick that fails the local rules is skipped before formatting.
    let line = ClientLine::Kick {
        by: Prefix::Server,
        channel: "#c".into(),
        target: "a b".into(),
        reason: "r".into(),
        at_ms: 0,
    };
    assert_eq!(render(&line, &ctx()), Vec::new());
}

#[test]
fn status_like_peer_nicks_are_never_rendered() {
    // NAMES leaves out `@eve` and `+eve`, which a client would read as channel status.
    let lines = wire(
        &self_join(
            None,
            vec![
                (OP, "me".into()),
                (PLAIN, "@eve".into()),
                (PLAIN, "+eve".into()),
                (OP, "eve".into()),
            ],
        ),
        &ctx(),
    );
    assert_eq!(lines[1], ":hub1.test 353 me = #c :@me @eve\r\n");
    // Lines whose subject is such a nick are not sent.
    for line in [
        ClientLine::Join {
            who: user("@eve"),
            channel: "#c".into(),
            account: None,
            realname: String::new(),
            away: None,
            at_ms: 0,
        },
        ClientLine::Nick {
            who: user("eve"),
            new_nick: "@eve".into(),
            at_ms: 0,
        },
        ClientLine::Nick {
            who: user("+eve"),
            new_nick: "eve".into(),
            at_ms: 0,
        },
        ClientLine::Kick {
            by: user("op"),
            channel: "#c".into(),
            target: "@eve".into(),
            reason: "r".into(),
            at_ms: 0,
        },
    ] {
        assert!(to_wire(&render(&line, &ctx())).bytes.is_empty(), "{line:?}");
    }
    // MODE drops the status change of such a nick and keeps the rest.
    let line = ClientLine::Mode {
        by: user("op"),
        channel: "#c".into(),
        changes: vec![
            ShownModeChange::Op {
                nick: "@eve".into(),
                on: true,
            },
            ShownModeChange::Voice {
                nick: "eve".into(),
                on: true,
            },
        ],
        at_ms: 0,
    };
    assert_eq!(
        wire(&line, &ctx()),
        vec![":op!~op@h.test MODE #c +v eve\r\n".to_string()]
    );
    // As an actor, such a user is shown as the server.
    let line = ClientLine::Kick {
        by: user("@eve"),
        channel: "#c".into(),
        target: "me".into(),
        reason: "r".into(),
        at_ms: 0,
    };
    assert_eq!(
        wire(&line, &ctx()),
        vec![":hub1.test KICK #c me :r\r\n".to_string()]
    );
    assert_eq!(user_prefix("@eve", "~e", "h"), None);
    assert_eq!(user_prefix("+eve", "~e", "h"), None);
}

#[test]
fn names_skip_unsendable_nicks() {
    let lines = wire(
        &self_join(
            None,
            vec![
                (OP, "me".into()),
                (PLAIN, "a b".into()),
                (PLAIN, "c\nd".into()),
            ],
        ),
        &ctx(),
    );
    assert_eq!(lines[1], ":hub1.test 353 me = #c :@me\r\n");
}

#[test]
fn mode_query_replies_golden() {
    let chan = ShownChannel {
        name: "#c".into(),
        created: stamp(1_700_000_000_500),
        members: Default::default(),
        modes: ChannelModes {
            no_external: true,
            topic_ops: true,
            key: Some("kk".into()),
            limit: Some(5),
            ..ChannelModes::default()
        },
        topic: None,
        bans: BTreeSet::from(["*!*@b".to_string()]),
        excepts: BTreeSet::from(["*!*@e".to_string()]),
        was_deljoins: false,
        tls_insecure: false,
    };
    let w = to_wire(&mode_query_replies(&chan, &ctx(), true));
    assert_eq!(
        String::from_utf8(w.bytes).expect("utf8"),
        ":hub1.test 324 me #c +tnlk 5 kk\r\n\
         :hub1.test 329 me #c 1700000000\r\n\
         :hub1.test 367 me #c *!*@b\r\n\
         :hub1.test 368 me #c :End of Channel Ban List\r\n\
         :hub1.test 348 me #c *!*@e\r\n\
         :hub1.test 349 me #c :End of Channel Exception List\r\n"
    );
    assert_eq!(
        mode_string(&chan.modes, false),
        ("+tnlk".to_string(), vec!["5".to_string(), "*".to_string()])
    );
}

#[test]
fn status_prefixes() {
    assert_eq!(status_prefix(BOTH, true), "@+");
    assert_eq!(status_prefix(BOTH, false), "@");
    assert_eq!(status_prefix(VOICE, false), "+");
    assert_eq!(status_prefix(PLAIN, true), "");
}

fn prefix_of(nick: &str, ident: &str, host: &str) -> Prefix {
    Prefix::plain(nick, ident, host)
}

#[test]
fn user_prefix_accepts_ordinary_and_ipv6_hosts() {
    assert_eq!(
        user_prefix("bob", "~b", "h.test").as_deref(),
        Some("bob!~b@h.test")
    );
    // Hosts are peer IPs, so IPv6 colons are fine (a leading ':' is prefixed with "0" by the server).
    assert_eq!(
        user_prefix("bob", "~b", "0::1").as_deref(),
        Some("bob!~b@0::1")
    );
    assert_eq!(
        user_prefix("[a]`^{}|-_\\", "~x", "1.2.3.4").as_deref(),
        Some("[a]`^{}|-_\\!~x@1.2.3.4")
    );
}

#[test]
fn user_prefix_refuses_forgeable_parts() {
    let bad = [
        // Nick carrying a fake identity: `:alice!~a@trusted!x@y` or `:alice@trusted!x@y`.
        ("alice!~a@trusted", "~x", "h"),
        ("alice@trusted", "~x", "h"),
        ("a!b", "~x", "h"),
        ("a@b", "~x", "h"),
        // ':' anywhere in the nick.
        (":alice", "~x", "h"),
        ("al:ice", "~x", "h"),
        ("!alice", "~x", "h"),
        ("@alice", "~x", "h"),
        // Ident/host shifting the split points.
        ("bob", "~b@evil", "h"),
        ("bob", "~b!x", "h"),
        ("bob", "~b", "h@x"),
        ("bob", "~b", "h!x"),
        // Empty parts, spaces and control characters.
        ("", "~b", "h"),
        ("bob", "", "h"),
        ("bob", "~b", ""),
        ("b ob", "~b", "h"),
        ("bob", "~b", "h x"),
        ("bob\r\nQUIT", "~b", "h"),
        ("bob", "~b\0", "h"),
    ];
    for (n, i, h) in bad {
        assert_eq!(user_prefix(n, i, h), None, "{n:?} {i:?} {h:?}");
    }
}

#[test]
fn forged_prefix_drops_every_line_kind() {
    for who in [
        prefix_of("alice!~a@trusted", "~x", "h"),
        prefix_of(":alice", "~x", "h"),
        prefix_of("bob", "~b@trusted", "h"),
        prefix_of("bob", "~b", "h!trusted"),
    ] {
        let lines = [
            ClientLine::Nick {
                who: who.clone(),
                new_nick: "x".into(),
                at_ms: 0,
            },
            ClientLine::Join {
                who: who.clone(),
                channel: "#c".into(),
                account: None,
                realname: String::new(),
                away: None,
                at_ms: 0,
            },
            ClientLine::Part {
                who: who.clone(),
                channel: "#c".into(),
                reason: "bye now".into(),
                at_ms: 0,
            },
            ClientLine::Kick {
                by: who.clone(),
                channel: "#c".into(),
                target: "me".into(),
                reason: "r".into(),
                at_ms: 0,
            },
            ClientLine::Quit {
                who: who.clone(),
                reason: "gone".into(),
                at_ms: 0,
            },
            ClientLine::Topic {
                by: who.clone(),
                channel: "#c".into(),
                text: "t".into(),
                at_ms: 0,
            },
            ClientLine::Mode {
                by: who.clone(),
                channel: "#c".into(),
                changes: vec![ShownModeChange::Flag {
                    flag: ChanFlag::Moderated,
                    on: true,
                }],
                at_ms: 0,
            },
        ];
        for line in &lines {
            for server_time in [false, true] {
                let c = if server_time {
                    with(&[Cap::ServerTime])
                } else {
                    ctx()
                };
                let rendered = render(line, &c);
                let w = to_wire(&rendered);
                let sent = String::from_utf8(w.bytes.clone()).expect("utf8");
                // An actor with a nick failing the local rules is shown as the server; anything else is dropped.
                let masked = matches!(
                    line,
                    ClientLine::Kick { .. } | ClientLine::Topic { .. } | ClientLine::Mode { .. }
                ) && matches!(&who, Prefix::User { nick, .. } if !is_valid_nick(nick));
                if masked {
                    assert!(sent.contains(&format!(":{SERVER} ")), "{sent:?}");
                    assert!(!sent.contains("trusted"), "{sent:?}");
                    continue;
                }
                assert!(w.bytes.is_empty(), "{line:?} sent {:?}", w.bytes);
                assert_eq!(w.dropped.len(), rendered.len());
                assert!(
                    w.dropped.iter().all(|(_, e)| *e == FormatError::BadPrefix),
                    "{:?}",
                    w.dropped
                );
                // The dropped line does not carry the forged identity.
                for (l, _) in &w.dropped {
                    assert!(!l.prefix.as_deref().unwrap_or("").contains("trusted"));
                }
            }
        }
    }
}

#[test]
fn forged_self_join_prefix_drops_only_the_join() {
    let line = ClientLine::SelfJoin {
        who: prefix_of("me!~x@trusted", "~me", "h"),
        channel: "#c".into(),
        secret: false,
        private: false,
        topic: None,
        members: entries(&[(OP, "me".into())]),
        account: None,
        realname: String::new(),
        at_ms: 0,
    };
    let w = to_wire(&render(&line, &ctx()));
    assert_eq!(w.dropped.len(), 1);
    assert_eq!(w.dropped[0].0.command, "JOIN");
    assert_eq!(w.dropped[0].1, FormatError::BadPrefix);
}

// ---- golden lines per capability ----

fn logged_in(nick: &str, account: &str) -> Prefix {
    Prefix::User {
        nick: nick.into(),
        ident: format!("~{nick}"),
        host: "h.test".into(),
        account: Some(account.into()),
    }
}

fn join_of(who: Prefix, away: Option<&str>) -> ClientLine {
    ClientLine::Join {
        who,
        channel: "#c".into(),
        account: Some("acct".into()),
        realname: "Real Bob".into(),
        away: away.map(str::to_string),
        at_ms: 0,
    }
}

#[test]
fn join_plain_extended_and_with_away_notify() {
    let line = join_of(user("bob"), Some("lunch"));
    assert_eq!(wire(&line, &ctx()), [":bob!~bob@h.test JOIN #c\r\n"]);
    assert_eq!(
        wire(&line, &with(&[Cap::ExtendedJoin])),
        [":bob!~bob@h.test JOIN #c acct :Real Bob\r\n"]
    );
    assert_eq!(
        wire(&line, &with(&[Cap::AwayNotify])),
        [
            ":bob!~bob@h.test JOIN #c\r\n",
            ":bob!~bob@h.test AWAY :lunch\r\n"
        ]
    );
    let logged_out = ClientLine::Join {
        who: user("bob"),
        channel: "#c".into(),
        account: None,
        realname: "Real Bob".into(),
        away: None,
        at_ms: 0,
    };
    assert_eq!(
        wire(&logged_out, &with(&[Cap::ExtendedJoin, Cap::AwayNotify])),
        [":bob!~bob@h.test JOIN #c * :Real Bob\r\n"]
    );
}

#[test]
fn self_join_extended_and_userhost_in_names() {
    let line = ClientLine::SelfJoin {
        who: user("me"),
        channel: "#c".into(),
        secret: false,
        private: false,
        topic: None,
        members: entries(&[(OP, "me".into()), (BOTH, "bob".into())]),
        account: None,
        realname: "Me".into(),
        at_ms: 0,
    };
    assert_eq!(
        wire(
            &line,
            &with(&[Cap::ExtendedJoin, Cap::UserhostInNames, Cap::MultiPrefix])
        ),
        [
            ":me!~me@h.test JOIN #c * :Me\r\n",
            ":hub1.test 353 me = #c :@me!~me@h.test @+bob!~bob@h.test\r\n",
            ":hub1.test 366 me #c :End of /NAMES list.\r\n",
        ]
    );
}

#[test]
fn account_and_away_lines_only_with_their_caps() {
    let account = ClientLine::Account {
        who: user("bob"),
        account: Some("acct".into()),
        at_ms: 0,
    };
    assert!(wire(&account, &ctx()).is_empty());
    assert_eq!(
        wire(&account, &with(&[Cap::AccountNotify])),
        [":bob!~bob@h.test ACCOUNT acct\r\n"]
    );
    let logout = ClientLine::Account {
        who: user("bob"),
        account: None,
        at_ms: 0,
    };
    assert_eq!(
        wire(&logout, &with(&[Cap::AccountNotify])),
        [":bob!~bob@h.test ACCOUNT *\r\n"]
    );
    let away = ClientLine::Away {
        who: user("bob"),
        message: Some("gone fishing".into()),
        at_ms: 0,
    };
    assert!(wire(&away, &ctx()).is_empty());
    assert_eq!(
        wire(&away, &with(&[Cap::AwayNotify])),
        [":bob!~bob@h.test AWAY :gone fishing\r\n"]
    );
    let back = ClientLine::Away {
        who: user("bob"),
        message: None,
        at_ms: 0,
    };
    assert_eq!(
        wire(&back, &with(&[Cap::AwayNotify])),
        [":bob!~bob@h.test AWAY\r\n"]
    );
}

fn host_change(me: bool) -> ClientLine {
    ClientLine::HostChange {
        who: user(if me { "me" } else { "bob" }),
        ident: if me { "~me".into() } else { "~bob".into() },
        host: "acct.users.test".into(),
        me,
        rejoin: vec![
            crate::diff::Rejoin {
                channel: "#c".into(),
                status: BOTH,
            },
            crate::diff::Rejoin {
                channel: "#d".into(),
                status: PLAIN,
            },
        ],
        account: Some("acct".into()),
        realname: "Real".into(),
        away: Some("afk".into()),
        at_ms: 0,
    }
}

#[test]
fn host_change_is_chghost_or_registered_quit_and_rejoin() {
    assert_eq!(
        wire(&host_change(false), &with(&[Cap::Chghost])),
        [":bob!~bob@h.test CHGHOST ~bob acct.users.test\r\n"]
    );
    // IRCu's hide_hostmask without chghost: QUIT :Registered, then per channel the JOIN and the status MODE.
    assert_eq!(
        wire(&host_change(false), &ctx()),
        [
            ":bob!~bob@h.test QUIT :Registered\r\n",
            ":bob!~bob@acct.users.test JOIN #c\r\n",
            ":hub1.test MODE #c +ov bob bob\r\n",
            ":bob!~bob@acct.users.test JOIN #d\r\n",
        ]
    );
    assert_eq!(
        wire(
            &host_change(false),
            &with(&[Cap::ExtendedJoin, Cap::AwayNotify])
        ),
        [
            ":bob!~bob@h.test QUIT :Registered\r\n",
            ":bob!~bob@acct.users.test JOIN #c acct :Real\r\n",
            ":bob!~bob@acct.users.test AWAY :afk\r\n",
            ":hub1.test MODE #c +ov bob bob\r\n",
            ":bob!~bob@acct.users.test JOIN #d acct :Real\r\n",
            ":bob!~bob@acct.users.test AWAY :afk\r\n",
        ]
    );
}

#[test]
fn own_host_change_is_396_and_rejoins_without_quit_or_mode() {
    assert_eq!(
        wire(&host_change(true), &ctx()),
        [
            ":hub1.test 396 me acct.users.test :is now your hidden host\r\n",
            ":me!~me@acct.users.test JOIN #c\r\n",
            ":me!~me@acct.users.test JOIN #d\r\n",
        ]
    );
    assert_eq!(
        wire(&host_change(true), &with(&[Cap::Chghost])),
        [":me!~me@h.test CHGHOST ~me acct.users.test\r\n"]
    );
}

#[test]
fn account_tag_on_lines_from_logged_in_users() {
    let quit = ClientLine::Quit {
        who: logged_in("bob", "acct"),
        reason: "bye".into(),
        at_ms: 0,
    };
    assert_eq!(wire(&quit, &ctx()), [":bob!~bob@h.test QUIT :bye\r\n"]);
    let tagged = "@account=acct :bob!~bob@h.test QUIT :bye\r\n";
    assert_eq!(wire(&quit, &with(&[Cap::AccountTag])), [tagged]);
    // IRCu's `msg_tag_wants_account`: message-tags clients get it too.
    assert_eq!(wire(&quit, &with(&[Cap::MessageTags])), [tagged]);
    // Not on lines from the server.
    let mode = ClientLine::Mode {
        by: Prefix::Server,
        channel: "#c".into(),
        changes: vec![ShownModeChange::Flag {
            flag: ChanFlag::Moderated,
            on: true,
        }],
        at_ms: 0,
    };
    assert_eq!(
        wire(&mode, &with(&[Cap::AccountTag])),
        [":hub1.test MODE #c +m\r\n"]
    );
}

#[test]
fn new_channel_modes_and_derived_ones_in_mode_and_324() {
    let flags = [
        ChanFlag::RegOnly,
        ChanFlag::DelJoins,
        ChanFlag::Registered,
        ChanFlag::NoColour,
        ChanFlag::NoCtcp,
        ChanFlag::NoPartMsgs,
        ChanFlag::ModerateNoReg,
        ChanFlag::TlsOnly,
    ];
    let line = ClientLine::Mode {
        by: user("bob"),
        channel: "#c".into(),
        changes: flags
            .iter()
            .map(|&flag| ShownModeChange::Flag { flag, on: true })
            .chain([
                ShownModeChange::Derived {
                    mode: DerivedMode::WasDelJoins,
                    on: false,
                },
                ShownModeChange::Derived {
                    mode: DerivedMode::TlsInsecure,
                    on: true,
                },
            ])
            .collect(),
        at_ms: 0,
    };
    assert_eq!(
        wire(&line, &ctx()),
        [":bob!~bob@h.test MODE #c -d+rDRcCuMZz\r\n"]
    );
    let mut chan = ShownChannel {
        name: "#c".into(),
        created: stamp(1_700_000_000_000),
        members: Default::default(),
        modes: ChannelModes {
            no_external: true,
            reg_only: true,
            registered: true,
            no_colour: true,
            no_ctcp: true,
            no_part_msgs: true,
            moderate_noreg: true,
            tls_only: true,
            ..ChannelModes::default()
        },
        topic: None,
        bans: BTreeSet::new(),
        excepts: BTreeSet::new(),
        was_deljoins: true,
        tls_insecure: false,
    };
    assert_eq!(channel_mode_string(&chan, true).0, "+nrdRcCuMZ");
    chan.tls_insecure = true;
    assert_eq!(channel_mode_string(&chan, true).0, "+nrdRcCuMz");
    chan.modes.del_joins = true;
    chan.was_deljoins = false;
    assert_eq!(channel_mode_string(&chan, true).0, "+nrDRcCuMz");
    assert_eq!(mode_string(&chan.modes, true).0, "+nrDRcCuMZ");
}
