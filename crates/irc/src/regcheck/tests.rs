use super::*;

fn run(name: &str, kind: CheckKind, hold: CheckHold, on_unreachable: OnUnreachable) -> CheckRun {
    CheckRun {
        name: name.into(),
        kind,
        server: "svc.example.net".into(),
        key: 7,
        route: Route::Unreachable,
        ack: None,
        hold,
        on_unreachable,
        escalated: false,
        status: Status::Waiting,
        deadline: 100,
        timed_out: false,
        nick_wanted: false,
    }
}

fn one(r: CheckRun) -> ConnChecks {
    ConnChecks {
        runs: vec![r],
        considered: Vec::new(),
        ready: true,
    }
}

#[test]
fn replies_parse_as_iauthd_c_matches_them() {
    assert_eq!(CheckReply::parse("OK"), Some(CheckReply::Ok(None)));
    assert_eq!(
        CheckReply::parse("OK welcome"),
        Some(CheckReply::Ok(Some("welcome".into())))
    );
    assert_eq!(
        CheckReply::parse("NO Connection limit exceeded from 1.2.3.4"),
        Some(CheckReply::No(
            "Connection limit exceeded from 1.2.3.4".into()
        ))
    );
    assert_eq!(
        CheckReply::parse("NO "),
        Some(CheckReply::No(String::new()))
    );
    assert_eq!(
        CheckReply::parse("MORE visit https://x"),
        Some(CheckReply::More("visit https://x".into()))
    );
    assert_eq!(
        CheckReply::parse("AGAIN try again"),
        Some(CheckReply::Again("try again".into()))
    );
    // iauthd-c's "Unexpected XR reply": no space after the word, lower case, anything else.
    for other in ["NO", "OKAY", "ok", "MORE", "AGAIN", "", "SASL x"] {
        assert_eq!(CheckReply::parse(other), None, "{other:?}");
    }
    assert!(CheckReply::Ok(None).is_final());
    assert!(CheckReply::No(String::new()).is_final());
    assert!(!CheckReply::More(String::new()).is_final());
    assert!(!CheckReply::Again(String::new()).is_final());
}

/// `NICK <nick>` (ircu2 PR #97's iauth `f`): not final; the first word is the nick, as `f` reads its first parameter;
/// without one the nick is empty (`f`'s missing nickname).
#[test]
fn nick_replies_parse() {
    let nick = |n: &str| Some(CheckReply::Nick(n.into()));
    assert_eq!(CheckReply::parse("NICK Buddha"), nick("Buddha"));
    assert_eq!(CheckReply::parse("NICK Buddha extra"), nick("Buddha"));
    assert_eq!(CheckReply::parse("NICK "), nick(""));
    assert_eq!(CheckReply::parse("NICK"), nick(""));
    assert_eq!(CheckReply::parse("NICKS a"), None);
    assert!(!CheckReply::Nick("a".into()).is_final());
}

/// ircu2 PR #97: a forced nick that cannot be used keeps the check holding registration, even after its `OK` (which
/// is counted and told as usual), until a usable forced nick is applied; meanwhile the check may send another `NICK`.
/// The check's timeout still applies: a soft hold is released at its deadline, a hard one is not.
#[test]
fn a_forced_nick_that_cannot_be_used_holds_until_another_is_applied() {
    let mut stats = CheckStatsMap::new();
    let mut c = one(run(
        "v",
        CheckKind::Verify,
        CheckHold::Soft,
        OnUnreachable::Accept,
    ));
    assert_eq!(
        c.on_reply(7, "NICK 1bad", &mut stats),
        vec![Action::ForceNick {
            key: 7,
            nick: "1bad".into()
        }]
    );
    c.nick_failed(7);
    assert!(!c.settled());
    assert_eq!(
        c.on_reply(7, "OK fine", &mut stats),
        vec![Action::Notice("fine".into())]
    );
    assert_eq!(stats["v"].ok, 1);
    assert!(
        !c.settled(),
        "OK does not release a check waiting for a nick"
    );
    // After the OK only another NICK counts.
    assert_eq!(c.on_reply(7, "NO late", &mut stats), vec![]);
    assert_eq!(
        c.on_reply(7, "NICK good", &mut stats),
        vec![Action::ForceNick {
            key: 7,
            nick: "good".into()
        }]
    );
    c.nick_applied();
    assert!(c.settled());
    // Settled, a further NICK is ignored.
    assert_eq!(c.on_reply(7, "NICK again", &mut stats), vec![]);

    // The soft timeout releases a check still waiting for a nick; a hard hold keeps waiting.
    for (hold, settled) in [(CheckHold::Soft, true), (CheckHold::Hard, false)] {
        let mut c = one(run("t", CheckKind::Custom, hold, OnUnreachable::Accept));
        c.on_reply(7, "OK", &mut stats);
        c.nick_failed(7);
        assert_eq!(c.next_deadline(), Some(100));
        c.on_time(100, &mut stats);
        assert_eq!(c.settled(), settled, "{hold:?}");
    }
    // A forced nick applied for one check releases another still waiting for one (the client has its forced nick).
    let mut a = run(
        "a",
        CheckKind::Custom,
        CheckHold::Soft,
        OnUnreachable::Accept,
    );
    a.status = Status::Released;
    a.nick_wanted = true;
    let mut c = one(a);
    assert!(!c.settled());
    c.nick_applied();
    assert!(c.settled());
}

#[test]
fn auth_notices_are_raw() {
    assert_eq!(
        auth_notice("Please verify").format().expect("formats"),
        b"NOTICE AUTH :*** Please verify\r\n"
    );
}

#[test]
fn ok_releases_and_no_rejects() {
    let mut stats = CheckStatsMap::new();
    let mut c = one(run(
        "limits",
        CheckKind::Dronecheck,
        CheckHold::Soft,
        OnUnreachable::Accept,
    ));
    assert!(!c.settled());
    // A dronecheck's OK text is an account stamp: ignored, no notice.
    assert_eq!(c.on_reply(7, "OK Alice", &mut stats), vec![]);
    assert!(c.settled());
    // Once released, later replies change nothing.
    assert_eq!(c.on_reply(7, "NO late", &mut stats), vec![]);
    assert_eq!(stats["limits"].ok, 1);
    assert_eq!(stats["limits"].no, 0);

    let mut c = one(run(
        "limits",
        CheckKind::Dronecheck,
        CheckHold::Soft,
        OnUnreachable::Accept,
    ));
    assert_eq!(
        c.on_reply(7, "NO Connection limit exceeded from 10.0.0.1", &mut stats),
        vec![Action::Reject(
            "Connection limit exceeded from 10.0.0.1".into()
        )]
    );
    assert_eq!(
        c.on_reply(7, "NO ", &mut stats),
        vec![Action::Reject(REASON_DEFAULT_NO.into())]
    );
    assert_eq!(stats["limits"].no, 2);
    // A reply for another key, or one that does not parse, is ignored.
    assert_eq!(c.on_reply(8, "NO x", &mut stats), vec![]);
    assert_eq!(c.on_reply(7, "WHAT", &mut stats), vec![]);
}

#[test]
fn custom_and_verify_ok_text_is_told() {
    let mut stats = CheckStatsMap::new();
    for kind in [CheckKind::Verify, CheckKind::Custom] {
        let mut c = one(run("v", kind, CheckHold::Soft, OnUnreachable::Accept));
        assert_eq!(
            c.on_reply(7, "OK verified", &mut stats),
            vec![Action::Notice("verified".into())]
        );
        assert!(c.settled());
    }
}

#[test]
fn more_and_again_tell_and_keep_holding() {
    let mut stats = CheckStatsMap::new();
    let mut c = one(run(
        "d",
        CheckKind::Dronecheck,
        CheckHold::Soft,
        OnUnreachable::Accept,
    ));
    assert_eq!(
        c.on_reply(7, "MORE wait", &mut stats),
        vec![Action::Notice("wait".into())]
    );
    assert_eq!(
        c.on_reply(7, "AGAIN again", &mut stats),
        vec![Action::Notice("again".into())]
    );
    assert!(!c.settled());
    // A dronecheck stays soft after MORE: its timeout releases it.
    c.on_time(100, &mut stats);
    assert!(c.settled());
    assert_eq!(stats["d"].more, 1);
    assert_eq!(stats["d"].again, 1);
    assert_eq!(stats["d"].timeout, 1);
}

/// iauthd-c PR #2: a verify check's `MORE` turns its soft hold into a hard one; only a reply releases it then.
#[test]
fn verify_more_escalates_to_a_hard_hold() {
    let mut stats = CheckStatsMap::new();
    let mut c = one(run(
        "verify",
        CheckKind::Verify,
        CheckHold::Soft,
        OnUnreachable::Accept,
    ));
    c.on_reply(7, "MORE Please verify at https://example.net", &mut stats);
    c.on_time(1_000, &mut stats);
    assert!(!c.settled(), "a hard hold outlives its timeout");
    assert_eq!(stats["verify"].timeout, 1);
    // Counted once.
    c.on_time(2_000, &mut stats);
    assert_eq!(stats["verify"].timeout, 1);
    assert_eq!(
        c.on_reply(7, "OK Thanks", &mut stats),
        vec![Action::Notice("Thanks".into())]
    );
    assert!(c.settled());
}

#[test]
fn soft_and_hard_holds_at_their_timeout() {
    let mut stats = CheckStatsMap::new();
    let mut soft = one(run(
        "s",
        CheckKind::Custom,
        CheckHold::Soft,
        OnUnreachable::Accept,
    ));
    assert_eq!(soft.next_deadline(), Some(100));
    soft.on_time(99, &mut stats);
    assert!(!soft.settled());
    soft.on_time(100, &mut stats);
    assert!(soft.settled());
    assert_eq!(soft.next_deadline(), None);
    // A NO after the timeout still rejects while the client registers (iauthd-c keeps the request).
    assert_eq!(
        soft.on_reply(7, "NO late", &mut stats),
        vec![Action::Reject("late".into())]
    );

    let mut hard = one(run(
        "h",
        CheckKind::Custom,
        CheckHold::Hard,
        OnUnreachable::Accept,
    ));
    hard.on_time(1_000, &mut stats);
    assert!(!hard.settled());
    hard.on_reply(7, "OK", &mut stats);
    assert!(hard.settled());
}

#[test]
fn unreachable_accepts_or_rejects() {
    let mut stats = CheckStatsMap::new();
    let mut c = one(run(
        "a",
        CheckKind::Dronecheck,
        CheckHold::Hard,
        OnUnreachable::Accept,
    ));
    assert_eq!(c.on_unreachable(7, &mut stats), vec![]);
    assert!(c.settled());
    let mut c = one(run(
        "r",
        CheckKind::Dronecheck,
        CheckHold::Soft,
        OnUnreachable::Reject,
    ));
    assert_eq!(
        c.on_unreachable(7, &mut stats),
        vec![Action::Reject(REASON_UNREACHABLE.into())]
    );
    assert_eq!(stats["a"].unreachable, 1);
    assert_eq!(stats["r"].unreachable, 1);
}

#[test]
fn settled_only_once_ready() {
    let mut c = ConnChecks::default();
    assert!(c.is_empty());
    assert!(!c.settled());
    c.ready = true;
    assert!(c.settled(), "no checks: nothing holds");
}

#[test]
fn disabled_checks_are_marked() {
    let check = |name: &str| RegCheck {
        name: name.into(),
        server: "s.example.net".into(),
        kind: CheckKind::Dronecheck,
        hold: CheckHold::Soft,
        timeout_ms: 1,
        wait_for_sasl: true,
        on_unreachable: OnUnreachable::Accept,
        query: None,
    };
    let checks = [check("a"), check("b")];
    let e = enabled(&checks, &["b".to_string(), "zz".to_string()]);
    assert_eq!(
        e.iter()
            .map(|(c, on)| (c.name.as_str(), *on))
            .collect::<Vec<_>>(),
        [("a", true), ("b", false)]
    );
}
