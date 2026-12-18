//! `set_user_mode` against ircu2 `s_user.c` 1024-1300 (cases written out by hand from the source).

use super::*;
use ircu3_core::event::UserModeChange as C;

fn words(s: &str) -> Vec<String> {
    s.split(' ').map(str::to_string).collect()
}

fn set(before: Flags, modes: &str) -> Outcome {
    set_user_mode(before, 0, &words(modes), true, false, OperOnly::IRCU)
}

fn oper() -> Flags {
    Flags {
        oper: true,
        ..Flags::default()
    }
}

/// One row per mode letter: what a plain client and an operator get for `+<letter>`, as the `221` string.
#[test]
fn each_mode_letter_as_a_client_and_as_an_operator() {
    // (modes, plain client's 221, operator's 221)
    let table = [
        ("+i", "+i", "+oi"),
        ("+w", "+w", "+ow"),
        ("+s", "+", "+os"),
        ("+d", "+d", "+od"),
        ("+k", "+", "+o"),
        ("+g", "+", "+og"),
        ("+r acct", "+", "+o"),
        ("+R", "+R", "+oR"),
        ("+x", "+x", "+ox"),
        ("+z", "+", "+o"),
        ("+I", "+I", "+oI"),
        ("+c", "+c", "+oc"),
        ("+o", "+", "+o"),
    ];
    for (modes, plain, op) in table {
        let a = set(Flags::default(), modes);
        assert_eq!(a.after.to_mode_string(), plain, "client {modes}");
        assert!(a.unknown.is_empty(), "{modes}");
        let b = set(oper(), modes);
        assert!(b.unknown.is_empty(), "{modes}");
        assert_eq!(b.after.to_mode_string(), op, "operator {modes}");
    }
}

/// `O` is no mode (no local operators): `501` for client and operator alike, `-O` does not de-oper.
#[test]
fn capital_o_is_unknown() {
    for before in [Flags::default(), oper()] {
        for modes in ["+O", "-O"] {
            let out = set(before, modes);
            assert_eq!(out.unknown, vec!['O'], "{modes}");
            assert_eq!(out.after.oper, before.oper, "{modes}");
        }
    }
}

/// Every flag set lists in `userModeList` order `o i w s d k g R x z I c` (`r` is never listed; no `O`).
#[test]
fn the_221_string_follows_user_mode_list_order() {
    let all = Flags {
        oper: true,
        invisible: true,
        wallops: true,
        servnotice: true,
        deaf: true,
        chserv: true,
        debug: true,
        block_unauth: true,
        hidden_host: true,
        tls: true,
        hide_idle: true,
        common_chans: true,
        bot: false,
    };
    assert_eq!(all.to_mode_string(), "+oiwsdkgRxzIc");
    assert_eq!(Flags::default().to_mode_string(), "+");
    assert_eq!(umode_change(&Flags::default(), &all), "+oiwsdkgRxzIc");
    assert_eq!(umode_change(&all, &Flags::default()), "-oiwsdkgRxzIc");
}

#[test]
fn removals_and_what_cannot_be_removed() {
    let set_all = Flags {
        invisible: true,
        wallops: true,
        deaf: true,
        chserv: true,
        block_unauth: true,
        hidden_host: true,
        tls: true,
        hide_idle: true,
        common_chans: true,
        ..Flags::default()
    };
    let out = set(set_all, "-iwdkRxzIc");
    // `-k` is allowed (only setting it is refused); there is no `-x` and no `-z`.
    assert_eq!(out.after.to_mode_string(), "+xz");
    assert_eq!(umode_change(&set_all, &out.after), "-iwdkRIc");
    assert_eq!(
        replicated_changes(&set_all, &out.after),
        vec![
            C::Invisible { on: false },
            C::Wallops { on: false },
            C::Deaf { on: false },
            C::ChServ { on: false },
            C::BlockUnauth { on: false },
            C::HideIdle { on: false },
            C::CommonChans { on: false },
        ]
    );
}

#[test]
fn plus_x_needs_host_hiding() {
    let off = set_user_mode(
        Flags::default(),
        0,
        &words("+x"),
        false,
        false,
        OperOnly::IRCU,
    );
    assert_eq!(off.after, Flags::default());
    assert!(off.unknown.is_empty());
    let on = set(Flags::default(), "+x");
    assert!(on.after.hidden_host);
    assert_eq!(
        replicated_changes(&Flags::default(), &on.after),
        vec![C::HiddenHost { on: true }]
    );
}

/// `+r` and `+z` consume the next word (`s_user.c` 1153-1170): in `+r acct +i` the word `acct` is `+r`'s (never
/// parsed as letters) and `+i` still applies.
#[test]
fn plus_r_and_plus_z_consume_their_word() {
    let out = set(Flags::default(), "+r acct +i");
    assert_eq!(out.after.to_mode_string(), "+i");
    assert!(out.unknown.is_empty(), "acct is not parsed as letters");
    let out = set(Flags::default(), "+z deadbeef +w");
    assert_eq!(out.after.to_mode_string(), "+w");
    assert!(out.unknown.is_empty());
    // `-r`/`-z` take no word.
    let out = set(Flags::default(), "-rz +i");
    assert_eq!(out.after.to_mode_string(), "+i");
}

#[test]
fn unknown_letters_answer_501_each_in_order() {
    let out = set(Flags::default(), "+iqXy");
    assert_eq!(out.unknown, vec!['q', 'X', 'y']);
    assert_eq!(out.after.to_mode_string(), "+i");
}

/// `+s <mask>` (`crate::oper::set_user_mode`): an operator's mask is kept, `008` follows a given mask.
#[test]
fn server_notice_mask_for_an_operator() {
    let out = set_user_mode(oper(), 0, &words("+s 1024"), true, false, OperOnly::IRCU);
    assert!(out.after.servnotice);
    assert_eq!(out.snomask, 1024);
    assert!(out.show_snomask);
    let out = set_user_mode(oper(), 0, &words("+s"), true, false, OperOnly::IRCU);
    assert_eq!(out.snomask, SNO_OPERDEFAULT);
    assert!(!out.show_snomask);
    let out = set_user_mode(
        Flags::default(),
        0,
        &words("+s 1024"),
        true,
        false,
        OperOnly::IRCU,
    );
    assert!(!out.after.servnotice, "HIS_SNOTICES_OPER_ONLY");
    assert_eq!(out.snomask, 0);
}

#[test]
fn replicated_changes_leave_out_local_and_oper_modes() {
    let after = Flags {
        oper: true,
        servnotice: true,
        tls: true,
        ..Flags::default()
    };
    assert!(replicated_changes(&Flags::default(), &after).is_empty());
}

/// `m_user.c`: a decimal mode with bit 8 is `+i`, bit 4 `+w`; a `+` string goes through `set_user_mode`; anything
/// else is ignored. A TLS connection starts with `+z`.
#[test]
fn registration_flags_from_user_mode() {
    let table = [
        ("0", false, "+"),
        ("8", false, "+i"),
        ("4", false, "+w"),
        ("12", false, "+iw"),
        ("99999999999999999999999", false, "+iw"),
        ("+ix", false, "+ix"),
        ("+iwdRxIcsgko", false, "+iwdRxIc"),
        ("+i-i", false, "+"),
        ("*", false, "+"),
        ("i", false, "+"),
        ("0", true, "+z"),
        ("8", true, "+iz"),
    ];
    for (mode, tls, want) in table {
        assert_eq!(
            registration_flags(mode, tls, true).to_mode_string(),
            want,
            "{mode} tls={tls}"
        );
    }
    assert_eq!(registration_flags("+x", false, false).to_mode_string(), "+");
}

/// `+x` and account changes are hinted (the last stamp per session); other modes and payloads are not.
#[test]
fn host_change_hints_name_plus_x_and_account_events() {
    use ircu3_core::event::{Event, Payload};
    use ircu3_core::hlc::Stamp;
    use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
    let ev = |wall_ms: u64, sid: u128, payload: Payload| Event {
        origin: OriginId {
            server: ServerId(1),
            incarnation: Incarnation(1),
        },
        seq: wall_ms,
        stamp: Stamp {
            wall_ms,
            counter: 0,
            server: ServerId(1),
            incarnation: Incarnation(1),
        },
        session: Some((SessionId(sid), Generation(0))),
        payload,
    };
    let events = [
        ev(
            1,
            1,
            Payload::UserMode {
                session: SessionId(1),
                changes: vec![C::Invisible { on: true }, C::HiddenHost { on: true }],
            },
        ),
        ev(
            2,
            2,
            Payload::UserMode {
                session: SessionId(2),
                changes: vec![C::Deaf { on: true }],
            },
        ),
        ev(
            3,
            3,
            Payload::UserAccount {
                session: SessionId(3),
                account: "carol".into(),
                id: 0,
                flags: None,
            },
        ),
        ev(
            4,
            1,
            Payload::UserAccount {
                session: SessionId(1),
                account: "alice".into(),
                id: 0,
                flags: None,
            },
        ),
    ];
    let hints = host_change_hints(&events);
    assert_eq!(
        hints.into_iter().collect::<Vec<_>>(),
        vec![(SessionId(1), 4), (SessionId(3), 3)]
    );
}

/// IRCv3 bot mode (<https://ircv3.net/specs/extensions/bot-mode>): `B` is a mode a client sets and
/// clears itself only while the network has `features.bot_mode`; without it IRCu's `501` (IRCu has no `B`). Listed
/// after IRCu's letters in `221`, replicated as `UserModeChange::Bot`.
#[test]
fn bot_mode_only_with_the_network_feature() {
    let off = set_user_mode(
        Flags::default(),
        0,
        &words("+B"),
        true,
        false,
        OperOnly::IRCU,
    );
    assert_eq!(off.unknown, vec!['B']);
    assert!(!off.after.bot);
    let on = set_user_mode(
        Flags::default(),
        0,
        &words("+iB"),
        true,
        true,
        OperOnly::IRCU,
    );
    assert!(on.unknown.is_empty());
    assert_eq!(on.after.to_mode_string(), "+iB");
    assert_eq!(umode_change(&Flags::default(), &on.after), "+iB");
    assert_eq!(
        replicated_changes(&Flags::default(), &on.after),
        vec![C::Invisible { on: true }, C::Bot { on: true }]
    );
    let cleared = set_user_mode(on.after, 0, &words("-B"), true, true, OperOnly::IRCU);
    assert_eq!(umode_change(&on.after, &cleared.after), "-B");
    assert_eq!(registration_flags("+B", false, true).to_mode_string(), "+");
}

/// `s_user.c` 1218-1226: `HIS_SNOTICES_OPER_ONLY` and `HIS_DEBUG_OPER_ONLY` keep a client from newly setting `+s` and
/// `+g`; switched off, a client may set them (a client's notice mask is limited to `SNO_USER`).
#[test]
fn oper_only_features_follow_the_settings() {
    let open = OperOnly {
        snotices: false,
        debug: false,
    };
    let out = set_user_mode(Flags::default(), 0, &words("+sg 1"), true, false, open);
    assert_eq!(out.after.to_mode_string(), "+sg");
    assert_eq!(out.snomask, 1);
    let out = set_user_mode(
        Flags::default(),
        0,
        &words("+sg 1"),
        true,
        false,
        OperOnly::IRCU,
    );
    assert_eq!(out.after.to_mode_string(), "+");
    assert_eq!(out.snomask, 0);
}
