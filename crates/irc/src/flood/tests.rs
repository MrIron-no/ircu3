//! Fake-clock tests of the flood limiters: every `now` is an explicit number of seconds.

use super::*;

fn user(n: u128) -> TargetKey {
    TargetKey::user(SessionId(n))
}

#[test]
fn target_keys_are_distinct_and_never_zero() {
    assert_ne!(user(1), user(2));
    assert_ne!(TargetKey::channel("#a"), TargetKey::channel("#b"));
    assert_ne!(user(1).0, 0);
    assert_eq!(TargetKey::channel("#a"), TargetKey::channel("#a"));
}

#[test]
fn a_new_connection_has_ten_free_targets() {
    let now = 1_000;
    let mut t = Targets::at_connect(now);
    for n in 0..10 {
        assert_eq!(
            t.check(user(n), now, false),
            TargetCheck::Allowed,
            "target {n}"
        );
    }
    // The 11th: next free target at now + 128; 128 < 128 + 8, so 439 with the two-second bump.
    assert_eq!(
        t.check(user(10), now, false),
        TargetCheck::TooFast { wait: 130 }
    );
    assert_eq!(
        t.check(user(11), now, false),
        TargetCheck::TooFast { wait: 132 }
    );
}

/// ircu2 `check_target_limit_quiet`: the verdict without the `439` and its two-second penalty.
#[test]
fn a_quiet_check_refuses_without_the_penalty() {
    let now = 1_000;
    let mut t = Targets::at_connect(now);
    for n in 0..10 {
        assert_eq!(t.check(user(n), now, false), TargetCheck::Allowed);
    }
    let next = t.next_target();
    assert_eq!(t.check_quiet(user(10), now, false), TargetCheck::Refused);
    assert_eq!(t.next_target(), next);
    assert_eq!(
        t.check_quiet(user(10), now, true),
        TargetCheck::Allowed,
        "invited"
    );
    assert_eq!(
        t.check(user(10), now, false),
        TargetCheck::TooFast { wait: 130 }
    );
}

#[test]
fn recent_targets_are_free_and_move_to_the_front() {
    let now = 0;
    let mut t = Targets::at_connect(now);
    for n in 0..10 {
        assert_eq!(t.check(user(n), now, false), TargetCheck::Allowed);
    }
    for n in (0..10).rev() {
        assert_eq!(
            t.check(user(n), now, false),
            TargetCheck::Allowed,
            "known {n}"
        );
    }
    assert_eq!(t.recent()[0], user(0).0);
    assert_eq!(t.recent()[1], user(1).0);
}

#[test]
fn a_free_target_is_regained_every_target_delay() {
    let mut now = 0;
    let mut t = Targets::at_connect(now);
    for n in 0..10 {
        t.check(user(n), now, false);
    }
    assert!(matches!(
        t.check(user(100), now, false),
        TargetCheck::TooFast { .. }
    ));
    // Two seconds of debt from the refusal: free again at 130.
    now = 129;
    assert!(matches!(
        t.check(user(100), now, false),
        TargetCheck::TooFast { .. }
    ));
    now = 132;
    assert_eq!(t.check(user(100), now, false), TargetCheck::Allowed);
    assert!(matches!(
        t.check(user(101), now, false),
        TargetCheck::TooFast { .. }
    ));
}

#[test]
fn deep_debt_is_refused_silently() {
    let now = 0;
    let mut t = Targets::with_next_target(now + TARGET_DELAY + 7);
    assert_eq!(
        t.check(user(1), now, false),
        TargetCheck::TooFast {
            wait: TARGET_DELAY + 9
        }
    );
    // Now 137 seconds in debt: no more replies, and no more debt.
    assert_eq!(t.check(user(1), now, false), TargetCheck::Refused);
    assert_eq!(t.next_target(), now + TARGET_DELAY + 9);
}

#[test]
fn idle_time_saves_at_most_maxtargets_free_targets() {
    // As IRCu: the floor applies after the first new target is paid, so a long-idle client has one more.
    let mut t = Targets::with_next_target(0);
    let now = 1_000_000;
    for n in 0..=MAXTARGETS as u128 {
        assert_eq!(t.check(user(n), now, false), TargetCheck::Allowed, "{n}");
    }
    assert!(matches!(
        t.check(user(999), now, false),
        TargetCheck::TooFast { .. }
    ));
}

#[test]
fn an_invited_channel_is_free_without_a_free_target() {
    let now = 0;
    let mut t = Targets::with_next_target(now + 10);
    let chan = TargetKey::channel("#x");
    assert_eq!(t.check(chan, now, true), TargetCheck::Allowed);
    // Not recorded, and no debt added.
    assert_eq!(t.next_target(), now + 10);
    assert!(matches!(
        t.check(chan, now, false),
        TargetCheck::TooFast { .. }
    ));
}

#[test]
fn a_sender_is_added_in_the_reserved_half() {
    let now = 0;
    let mut t = Targets::at_connect(now);
    t.check(user(1), now, false);
    t.add(user(50));
    assert_eq!(t.recent()[0], user(1).0);
    assert_eq!(t.recent()[RESERVEDTARGETS], user(50).0);
    // Already known: nothing moves.
    t.add(user(1));
    assert_eq!(t.recent()[RESERVEDTARGETS], user(50).0);
    t.add(user(51));
    assert_eq!(t.recent()[RESERVEDTARGETS], user(51).0);
    assert_eq!(t.recent()[RESERVEDTARGETS + 1], user(50).0);
    // Replying costs nothing, even without free targets.
    let mut broke = Targets::with_next_target(now + 50);
    broke.add(user(7));
    assert_eq!(broke.check(user(7), now, false), TargetCheck::Allowed);
    assert_eq!(broke.next_target(), now + 50);
}

#[test]
fn free_targets_count_whole_delays() {
    let t = Targets::with_next_target(100);
    assert_eq!(t.free_at(100), 0);
    assert_eq!(t.free_at(101), 1);
    assert_eq!(t.free_at(99 + TARGET_DELAY), 1);
    assert_eq!(t.free_at(100 + TARGET_DELAY), 2);
    assert!(t.delayed(1, 0));
    assert!(!t.delayed(1, 100 + TARGET_DELAY));
    assert!(!t.delayed(0, 0));
}

#[test]
fn two_quick_nick_changes_then_one_per_thirty_seconds() {
    let mut now = 1_000;
    let mut n = NickDelay::at_connect(now - 5);
    assert_eq!(n.check(now), Ok(()));
    assert_eq!(n.check(now), Ok(()));
    assert_eq!(n.check(now), Err(32));
    assert_eq!(n.check(now), Err(34));
    now += 34;
    assert_eq!(n.check(now), Ok(()));
    assert_eq!(n.check(now), Err(32));
}

#[test]
fn too_fast_numerics_use_ircu_text() {
    let l = err_targettoofast("srv", "me", "bob", 130);
    assert_eq!(
        String::from_utf8(l.format().expect("format")).expect("utf8"),
        ":srv 439 me bob :Target change too fast. Please wait 130 seconds.\r\n"
    );
    let l = err_nicktoofast("srv", "me", "newnick", 32);
    assert_eq!(
        String::from_utf8(l.format().expect("format")).expect("utf8"),
        ":srv 438 me newnick :Nick change too fast. Please wait 32 seconds.\r\n"
    );
}

// ---- receive queue and input lag ----

#[test]
fn recvq_flood_splits_tag_sections_from_bodies() {
    assert_eq!(recvq_flood(b""), (0, 0));
    assert_eq!(recvq_flood(b"PING x\r\n"), (8, 0));
    // `@a=1 ` is five tag bytes; the body keeps its terminator.
    assert_eq!(recvq_flood(b"@a=1 PING x\r\n"), (8, 5));
    // Only a leading `@` opens a tag section, also after a bare LF.
    assert_eq!(recvq_flood(b"X @a\n@bb Y\n"), (7, 4));
    // An unfinished tag section is all tags.
    assert_eq!(recvq_flood(b"PING\r\n@abc"), (6, 4));
    // A tag section ended by a line terminator: that terminator is not body (the LF after it is).
    assert_eq!(recvq_flood(b"@abc\r\nX\n"), (3, 5));
}

#[test]
fn state_penalty_is_half_a_second_per_further_change_rounded_up() {
    assert_eq!(
        [0, 1, 2, 3, 9, 20].map(state_penalty),
        [0, 0, 1, 1, 4, 10],
        "JOIN 0,#a..#j (ten parts, ten joins) adds ten seconds"
    );
}

#[test]
fn penalty_is_two_seconds_plus_params_and_tags() {
    assert_eq!(penalty(b"PING"), 2);
    assert_eq!(penalty(b"PRIVMSG #c :hi"), 2);
    let long = format!("PRIVMSG #c :{}", "x".repeat(400));
    // Params: "#c :" + 400 = 404 bytes, 404 / 120 = 3.
    assert_eq!(penalty(long.as_bytes()), 5);
    // A command alone counts its own length (IRCu): never enough for a second.
    assert_eq!(penalty(b"LUSERS"), 2);
    let tagged = format!("@+x={} TAGMSG #c", "y".repeat(1100));
    // Tags: "@+x=" + 1100 + " " = 1105 bytes, / 512 = 2.
    assert_eq!(penalty(tagged.as_bytes()), 4);
    // A prefix and spaces are skipped.
    let prefixed = format!("  :me!u@h PRIVMSG #c :{}", "z".repeat(236));
    assert_eq!(penalty(prefixed.as_bytes()), 4);
}

mod conn_input {
    //! The receive queue and input lag of a [`ClientConn`], with a fake clock.

    use crate::config::FloodConfig;
    use crate::conn::{ClientConn, ConnCtx, ConnEvent, PeerInfo};

    const SEC: u64 = 1_000_000_000;
    const T0: u64 = 1_000 * SEC;
    const CTX: ConnCtx<'static> = ConnCtx {
        server_name: "irc.example.net",
        sasl_plain: true,
        sasl_external: false,
        sasl_relay: None,
        flood: FloodConfig::IRCU,
        class: crate::config::ClassLimits::default_for(&FloodConfig::IRCU),
        nicklen: 12,
        resume: false,
        resume_plaintext: false,
        caps: crate::config::CapToggles::ALL_ON,
        nick_jupes: &[],
        features: ircu3_core::netconfig::NetFeatures {
            ban_exceptions: false,
            setname: false,
            bot_mode: false,
            monitor: false,
            standard_replies: false,
            sts: false,
            opmode: false,
        },
        sts: None,
    };

    fn conn() -> ClientConn {
        ClientConn::new(
            PeerInfo {
                ip: "192.0.2.7".into(),
                tls: false,
                cert_sha256: None,
                ..PeerInfo::default()
            },
            T0,
        )
    }

    /// Registers `c` as `nick` at `T0` (two lines: four seconds of lag).
    fn registered(nick: &str) -> ClientConn {
        let mut c = conn();
        let ev = c.on_bytes(
            format!("NICK {nick}\r\nUSER u 0 * :R\r\n").as_bytes(),
            T0,
            &CTX,
        );
        let generation = ev
            .iter()
            .find_map(|e| match e {
                ConnEvent::ReadyToRegister { generation, .. } => Some(*generation),
                _ => None,
            })
            .expect("ready");
        let welcome = crate::conn::WelcomeCtx {
            server_name: "irc.example.net",
            network: "net",
            version: "v",
            created: "now",
            user_modes: "i",
            chan_modes: "nt",
            chan_modes_with_param: "",
            features: ircu3_core::netconfig::NetFeatures {
                ban_exceptions: false,
                ..Default::default()
            },
            nicklen: 12,
            lusers: crate::conn::Lusers::default(),
            motd: None,
        };
        let session = ircu3_core::ids::SessionId(1);
        assert!(
            !c.complete_registration(generation, nick, session, &welcome)
                .is_empty()
        );
        c
    }

    /// The commands dispatched to the server, in order.
    fn commands(events: &[ConnEvent]) -> Vec<String> {
        events
            .iter()
            .filter_map(|e| match e {
                ConnEvent::Command(l) => Some(l.params.first().cloned().unwrap_or_default()),
                _ => None,
            })
            .collect()
    }

    fn lines(n: std::ops::Range<u32>) -> String {
        n.map(|i| format!("PRIVMSG #c :{i}\r\n")).collect()
    }

    #[test]
    fn a_burst_of_five_lines_then_one_per_two_seconds() {
        let mut c = conn();
        // Fresh connection: five lines (10 seconds of lag), the rest wait.
        let ev = c.on_bytes(lines(0..8).as_bytes(), T0, &CTX);
        let unregistered = ev
            .iter()
            .filter(|e| matches!(e, ConnEvent::Send(_)))
            .count();
        assert_eq!(unregistered, 1, "one merged 451 send: {ev:?}");
        assert_eq!(c.queued_bytes(), 3 * "PRIVMSG #c :0\r\n".len());

        let mut c = registered("alice");
        // Registration took four seconds of lag: three more lines now.
        let ev = c.on_bytes(lines(0..10).as_bytes(), T0, &CTX);
        assert_eq!(commands(&ev), vec!["#c", "#c", "#c"]);
        // Then a line whenever the lag drops under ten seconds: one per two seconds.
        assert_eq!(commands(&c.on_sweep(T0 + SEC, &CTX)).len(), 1);
        assert!(commands(&c.on_sweep(T0 + 2 * SEC, &CTX)).is_empty());
        assert_eq!(commands(&c.on_sweep(T0 + 3 * SEC, &CTX)).len(), 1);
        // Once the lag is gone the rest goes as a new burst.
        assert_eq!(commands(&c.on_sweep(T0 + 14 * SEC, &CTX)).len(), 5);
        assert_eq!(c.queued_bytes(), 0);
    }

    #[test]
    fn lagged_lines_and_a_partial_line_survive_the_handover_codec() {
        let mut c = registered("alice");
        let mut burst = lines(0..10);
        burst.push_str("PRIVMSG #c :par");
        let ev = c.on_bytes(burst.as_bytes(), T0, &CTX);
        assert_eq!(commands(&ev).len(), 3);
        assert!(c.queued_bytes() > 0);
        let blob = crate::handover::encode(&c).expect("encode");
        let mut back: ClientConn = crate::handover::decode(&blob).expect("decode");
        assert_eq!(back.queued_bytes(), c.queued_bytes());
        for (at, data) in [
            (T0 + SEC, &b"tial\r\n"[..]),
            (T0 + 3 * SEC, b""),
            (T0 + 30 * SEC, b""),
        ] {
            let want = if data.is_empty() {
                c.on_sweep(at, &CTX)
            } else {
                c.on_bytes(data, at, &CTX)
            };
            let got = if data.is_empty() {
                back.on_sweep(at, &CTX)
            } else {
                back.on_bytes(data, at, &CTX)
            };
            assert_eq!(got, want);
        }
        assert_eq!(c.queued_bytes(), 0);
        assert_eq!(
            crate::handover::encode(&back).expect("encode"),
            crate::handover::encode(&c).expect("encode")
        );
    }

    #[test]
    fn new_data_does_not_move_lag_back() {
        let mut c = registered("alice");
        assert_eq!(
            commands(&c.on_bytes(lines(0..5).as_bytes(), T0, &CTX)).len(),
            3
        );
        // New data a second later does not reset the lag (`since` only moves up to now): one more line.
        let ev = c.on_bytes(b"PRIVMSG #d :x\r\n", T0 + SEC, &CTX);
        assert_eq!(commands(&ev), vec!["#c"]);
        // After a quiet minute a new burst is answered at once.
        let mut c = registered("bob");
        let ev = c.on_bytes(lines(0..5).as_bytes(), T0 + 60 * SEC, &CTX);
        assert_eq!(commands(&ev).len(), 5);
    }

    #[test]
    fn long_lines_cost_more() {
        let mut c = registered("alice");
        let long = format!("PRIVMSG #c :{}\r\n", "x".repeat(400));
        // 4 s registration + 5 s per long line: the second one waits.
        let ev = c.on_bytes(format!("{long}{long}").as_bytes(), T0, &CTX);
        assert_eq!(commands(&ev).len(), 2);
        let ev = c.on_bytes(long.as_bytes(), T0, &CTX);
        assert!(commands(&ev).is_empty());
    }

    #[test]
    fn without_the_throttle_every_line_is_processed_at_once() {
        let ctx = ConnCtx {
            flood: FloodConfig {
                client_throttle: false,
                ..FloodConfig::IRCU
            },
            ..CTX
        };
        let mut c = registered("alice");
        let ev = c.on_bytes(lines(0..30).as_bytes(), T0, &ctx);
        assert_eq!(commands(&ev).len(), 30);
    }

    #[test]
    fn more_than_client_flood_unprocessed_body_bytes_is_excess_flood() {
        let mut c = registered("alice");
        // 1024 body bytes queued: still fine (IRCu closes only above the limit).
        let mut data = lines(0..3);
        let fill = 1024 - data.len() - "PRIVMSG #c :\r\n".len();
        data.push_str(&format!("PRIVMSG #c :{}\r\n", "y".repeat(fill)));
        assert_eq!(data.len(), 1024);
        let ev = c.on_bytes(data.as_bytes(), T0, &CTX);
        assert!(!ev.iter().any(|e| matches!(e, ConnEvent::Close(_))));
        // A full receive queue: one more byte without a newline is too much.
        let mut c = registered("bob");
        c.on_bytes(lines(0..3).as_bytes(), T0, &CTX);
        let queued = c.queued_bytes();
        assert_eq!(queued, 0, "three lines fit in the lag");
        let ev = c.on_bytes("z".repeat(1025).as_bytes(), T0, &CTX);
        assert_eq!(ev, vec![ConnEvent::Close("Excess Flood".into())]);
        // Closed: further input is ignored.
        assert!(c.on_bytes(b"PING x\r\n", T0, &CTX).is_empty());
    }

    #[test]
    fn a_paste_of_lines_over_client_flood_is_excess_flood_even_unthrottled() {
        let ctx = ConnCtx {
            flood: FloodConfig {
                client_throttle: false,
                ..FloodConfig::IRCU
            },
            ..CTX
        };
        let mut c = registered("alice");
        // As IRCu: the limit is checked right after the read, before any line is processed.
        let ev = c.on_bytes(lines(0..100).as_bytes(), T0, &ctx);
        assert_eq!(ev, vec![ConnEvent::Close("Excess Flood".into())]);
    }

    #[test]
    fn tag_sections_have_their_own_limit() {
        let mut c = registered("alice");
        // One maximal tagged line (8191 tag bytes) is within CLIENT_TAG_FLOOD and costs no body budget.
        let tags = format!("@+a={} ", "t".repeat(8191 - 5));
        assert_eq!(tags.len(), 8191);
        let ev = c.on_bytes(format!("{tags}TAGMSG #c\r\n").as_bytes(), T0, &CTX);
        assert!(
            !ev.iter().any(|e| matches!(e, ConnEvent::Close(_))),
            "{ev:?}"
        );
        // Two such lines queued at once are over it.
        let mut c = registered("bob");
        let line = format!("{tags}TAGMSG #c\r\n");
        let ev = c.on_bytes(format!("{line}{line}").as_bytes(), T0, &CTX);
        assert_eq!(ev, vec![ConnEvent::Close("Excess Flood".into())]);
        // A tag limit of 0 disables it.
        let ctx = ConnCtx {
            flood: FloodConfig {
                client_tag_flood: 0,
                ..FloodConfig::IRCU
            },
            ..CTX
        };
        let mut c = registered("carol");
        let ev = c.on_bytes(format!("{line}{line}").as_bytes(), T0, &ctx);
        assert!(!ev.iter().any(|e| matches!(e, ConnEvent::Close(_))));
    }

    #[test]
    fn a_partial_line_counts_and_waits_for_its_newline() {
        let mut c = registered("alice");
        let ev = c.on_bytes(b"PRIVMSG #c :par", T0, &CTX);
        assert!(commands(&ev).is_empty());
        let ev = c.on_bytes(b"tial\r\n", T0, &CTX);
        assert_eq!(commands(&ev), vec!["#c"]);
    }

    // ---- the throttle and classes ----

    /// ircu3's defaults: the throttle instead of the kill.
    const THROTTLE: ConnCtx<'static> = ConnCtx {
        flood: FloodConfig::DEFAULT,
        ..CTX
    };

    fn gates(events: &[ConnEvent]) -> Vec<bool> {
        events
            .iter()
            .filter_map(|e| match e {
                ConnEvent::ReadGate { paused } => Some(*paused),
                _ => None,
            })
            .collect()
    }

    fn closed(events: &[ConnEvent]) -> Option<&str> {
        events.iter().find_map(|e| match e {
            ConnEvent::Close(r) => Some(r.as_str()),
            _ => None,
        })
    }

    #[test]
    fn over_the_limit_pauses_reading_and_half_drained_resumes_it() {
        let mut c = registered("alice");
        // 1024 queued body bytes are within the limit (IRCu closes only above it).
        let mut data = lines(0..3);
        let fill = 1024 - data.len() - "PRIVMSG #c :\r\n".len();
        data.push_str(&format!("PRIVMSG #c :{}\r\n", "y".repeat(fill)));
        let ev = c.on_bytes(data.as_bytes(), T0, &THROTTLE);
        assert_eq!(gates(&ev), Vec::<bool>::new());
        // A paste over it: paused, not closed; the first lines still run.
        let mut c = registered("bob");
        let ev = c.on_bytes(lines(0..100).as_bytes(), T0, &THROTTLE);
        assert_eq!(gates(&ev), vec![true]);
        assert_eq!(closed(&ev), None);
        assert_eq!(commands(&ev).len(), 3);
        assert!(c.throttled());
        // Drained one line per two seconds; resumed exactly once, at or under half the limit.
        let mut resumed = Vec::new();
        for s in 1..=200 {
            let ev = c.on_sweep(T0 + s * SEC, &THROTTLE);
            assert_eq!(closed(&ev), None, "{s}");
            if !gates(&ev).is_empty() {
                resumed.push((s, gates(&ev), c.queued_bytes()));
            }
        }
        assert_eq!(resumed.len(), 1, "{resumed:?}");
        let (_, g, queued) = &resumed[0];
        assert_eq!(g, &vec![false]);
        assert!(*queued <= 512 && *queued > 490, "{queued}");
        assert!(!c.throttled());
    }

    #[test]
    fn more_than_the_hard_cap_while_paused_is_excess_flood() {
        let mut c = registered("alice");
        let ev = c.on_bytes(lines(0..100).as_bytes(), T0, &THROTTLE);
        assert_eq!(gates(&ev), vec![true]);
        // A host that keeps reading: two reads of slack, then Excess Flood.
        let chunk = "z".repeat(crate::flood::CLIENT_READ_BUF);
        assert_eq!(closed(&c.on_bytes(chunk.as_bytes(), T0, &THROTTLE)), None);
        let ev = c.on_bytes(chunk.as_bytes(), T0, &THROTTLE);
        assert_eq!(ev, vec![ConnEvent::Close("Excess Flood".into())]);
        assert_eq!(crate::flood::hard_cap(1024), 1024 + 2 * 16 * 1024);
    }

    #[test]
    fn a_throttle_lasting_throttle_max_secs_is_excess_flood() {
        let ctx = ConnCtx {
            flood: FloodConfig {
                throttle_max_secs: 30,
                ..FloodConfig::DEFAULT
            },
            ..CTX
        };
        let mut c = registered("alice");
        // Lines that wait for nothing but cannot run: one long partial line over the limit never drains.
        let ev = c.on_bytes("x".repeat(2_000).as_bytes(), T0, &ctx);
        assert_eq!(gates(&ev), vec![true]);
        assert_eq!(closed(&c.on_sweep(T0 + 29 * SEC, &ctx)), None);
        assert_eq!(
            c.on_sweep(T0 + 30 * SEC, &ctx),
            vec![ConnEvent::Close("Excess Flood".into())]
        );
    }

    #[test]
    fn no_ping_and_no_ping_timeout_while_throttled() {
        let ctx = ConnCtx {
            class: crate::config::ClassLimits {
                maxflood: 1024,
                pingfreq_secs: 2,
            },
            ..THROTTLE
        };
        let mut c = registered("alice");
        c.on_bytes("x".repeat(2_000).as_bytes(), T0, &ctx);
        assert!(c.throttled());
        for s in 1..60 {
            assert_eq!(c.on_sweep(T0 + s * SEC, &ctx), vec![], "{s}");
        }
        // Not throttled, the class's ping frequency applies: PING after 2 s, the timeout after 4 s.
        let mut c = registered("bob");
        assert_eq!(c.on_sweep(T0 + SEC, &ctx), vec![]);
        let ev = c.on_sweep(T0 + 2 * SEC, &ctx);
        assert!(
            matches!(&ev[..], [ConnEvent::Send(l)] if l[0].command == "PING"),
            "{ev:?}"
        );
        assert_eq!(c.on_sweep(T0 + 3 * SEC, &ctx), vec![]);
        assert_eq!(
            c.on_sweep(T0 + 4 * SEC, &ctx),
            vec![ConnEvent::Close("Ping timeout".into())]
        );
    }

    /// IRCu `parse.c` 985: an operator is charged for `MFLG_SLOW` commands (all but GLINE, SLINE, CAP,
    /// AUTHENTICATE, CONFIG); `[flood] oper_lag_exempt` exempts it entirely (the old operator lag exemption).
    #[test]
    fn operators_are_charged_input_lag_unless_exempted() {
        let mut c = registered("alice");
        c.is_oper = true;
        // Registration took four seconds: three charged lines run now.
        let ev = c.on_bytes(lines(0..8).as_bytes(), T0, &CTX);
        assert_eq!(commands(&ev).len(), 3);
        // CAP costs an operator nothing, but must still wait its turn behind the queued lines.
        let mut c = registered("bob");
        c.is_oper = true;
        let caps: String = (0..20).map(|_| "CAP LIST\r\n").collect();
        let ev = c.on_bytes(caps.as_bytes(), T0, &CTX);
        let replies = ev
            .iter()
            .filter(|e| matches!(e, ConnEvent::Send(_)))
            .count();
        assert!(replies > 0, "{ev:?}");
        assert_eq!(c.queued_bytes(), 0, "every CAP ran at once");
        // A non-operator's CAP is charged.
        let mut c = registered("carol");
        c.on_bytes(caps.as_bytes(), T0, &CTX);
        assert!(c.queued_bytes() > 0);
        // oper_lag_exempt: nothing is charged.
        let mut c = registered("dave");
        c.is_oper = true;
        c.lag_exempt = true;
        let ev = c.on_bytes(lines(0..8).as_bytes(), T0, &CTX);
        assert_eq!(commands(&ev).len(), 8);
    }

    /// IRCu `ExemptThrottle`: a class whose `maxflood` exceeds `CLIENT_FLOOD` has no input lag; its own `maxflood`
    /// is the receive-queue limit.
    #[test]
    fn a_class_above_client_flood_is_exempt_from_lag_not_from_its_limit() {
        let ctx = ConnCtx {
            class: crate::config::ClassLimits {
                maxflood: 4096,
                pingfreq_secs: 90,
            },
            ..CTX
        };
        let mut c = registered("alice");
        let ev = c.on_bytes(lines(0..100).as_bytes(), T0, &ctx);
        assert_eq!(commands(&ev).len(), 100);
        let ev = c.on_bytes("x".repeat(4097).as_bytes(), T0, &ctx);
        assert_eq!(ev, vec![ConnEvent::Close("Excess Flood".into())]);
        // At CLIENT_FLOOD exactly the lag applies.
        let ctx = ConnCtx {
            class: crate::config::ClassLimits {
                maxflood: 1024,
                pingfreq_secs: 90,
            },
            ..CTX
        };
        let mut c = registered("bob");
        assert_eq!(
            commands(&c.on_bytes(lines(0..10).as_bytes(), T0, &ctx)).len(),
            3
        );
    }

    /// A promoted Hydra primary starts in debt: its next line waits the full lag.
    #[test]
    fn a_connection_in_debt_waits_the_full_lag() {
        let mut c = registered("alice");
        c.start_in_debt(T0 + 100 * SEC);
        assert!(commands(&c.on_bytes(lines(0..1).as_bytes(), T0 + 100 * SEC, &CTX)).is_empty());
        assert!(commands(&c.on_sweep(T0 + 100 * SEC, &CTX)).is_empty());
        assert_eq!(commands(&c.on_sweep(T0 + 101 * SEC, &CTX)).len(), 1);
    }

    #[test]
    fn the_paused_state_survives_the_handover_codec() {
        let mut c = registered("alice");
        c.on_bytes(lines(0..100).as_bytes(), T0, &THROTTLE);
        assert!(c.throttled());
        let blob = serde_json::to_vec(&c).expect("encode");
        let back: ClientConn = serde_json::from_slice(&blob).expect("decode");
        assert!(back.throttled());
        // A blob of an older build has no such field: not throttled.
        let mut v = serde_json::to_value(&c).expect("json");
        let o = v.as_object_mut().expect("object");
        assert!(o.remove("throttled_since").is_some());
        assert!(o.remove("is_oper").is_some());
        let old: ClientConn = serde_json::from_value(v).expect("decode");
        assert!(!old.throttled());
    }
}
