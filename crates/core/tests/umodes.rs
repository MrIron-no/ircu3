//! User modes, host hiding and accounts: `+k` channel services cannot be kicked or
//! deopped by a channel operator (ircu2 `m_kick.c` 133-135, `channel.c` 3241-3256), the displayed host
//! (`s_user.c` `hide_hostmask` 961-975) follows `+x` and the account whenever either arrives, bans keep matching the
//! real host and IP of a hidden user (`find_ban`), and the receiver-side user mode helpers (`s_user.c`
//! `should_block_unauth_user` 833-841, `ircd_relay.c` `commonchans_drop` 460-468).
//!
//! Expected values are written out by hand from the ircu2 sources cited per test.

use ircu3_core::apply::apply;
use ircu3_core::event::{Event, ModeChange, Payload, UserModeChange};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::netconfig::NetSettings;
use std::collections::BTreeMap;

use ircu3_core::rules;
use ircu3_core::state::{State, UserModes};

const ALICE: SessionId = SessionId(0xa1);
const BOB: SessionId = SessionId(0xb0);
const SVC: SessionId = SessionId(0x5c);

fn o(server: u32) -> OriginId {
    OriginId {
        server: ServerId(server),
        incarnation: Incarnation(1),
    }
}

fn ev(server: u32, wall_ms: u64, session: SessionId, payload: Payload) -> Event {
    Event {
        origin: o(server),
        seq: wall_ms,
        stamp: Stamp {
            wall_ms,
            counter: 0,
            server: ServerId(server),
            incarnation: Incarnation(1),
        },
        session: Some((session, Generation(0))),
        payload,
    }
}

fn introduce(sid: SessionId, nick: &str, ip: &str, account: Option<&str>) -> Event {
    ev(
        1,
        10,
        sid,
        Payload::UserIntroduce {
            account_id: 0,
            account_flags: 0,
            session: sid,
            nick: nick.into(),
            ident: "~id".into(),
            host: format!("{nick}.example.com"),
            ip: ip.into(),
            realname: "r".into(),
            account: account.map(str::to_owned),
            umodes: UserModes::default(),
            tls: false,
            invisible: false,
        },
    )
}

fn user_mode(wall: u64, sid: SessionId, changes: Vec<UserModeChange>) -> Event {
    ev(
        1,
        wall,
        sid,
        Payload::UserMode {
            session: sid,
            changes,
        },
    )
}

fn join(wall: u64, sid: SessionId) -> Event {
    ev(
        1,
        wall,
        sid,
        Payload::ChannelJoin {
            session: sid,
            channel: "#c".into(),
            key: None,
        },
    )
}

fn chan_mode(wall: u64, sid: SessionId, changes: Vec<ModeChange>) -> Event {
    ev(
        1,
        wall,
        sid,
        Payload::ChannelMode {
            session: sid,
            channel: "#c".into(),
            changes,
        },
    )
}

fn kick(wall: u64, sid: SessionId, target: SessionId) -> Event {
    ev(
        1,
        wall,
        sid,
        Payload::ChannelKick {
            session: sid,
            channel: "#c".into(),
            target,
            reason: "out".into(),
        },
    )
}

fn run(mut s: State, events: &[Event]) -> State {
    for e in events {
        apply(&mut s, e);
    }
    s
}

/// `#c` with ALICE (op) and SVC (`+k`, opped and voiced).
fn service_channel() -> State {
    let mut events = vec![
        introduce(ALICE, "alice", "192.0.2.1", None),
        introduce(SVC, "X", "192.0.2.2", None),
        user_mode(11, SVC, vec![UserModeChange::ChServ { on: true }]),
    ];
    events.extend([
        join(20, ALICE),
        join(21, SVC),
        chan_mode(
            22,
            ALICE,
            vec![
                ModeChange::Op {
                    target: SVC,
                    on: true,
                },
                ModeChange::Voice {
                    target: SVC,
                    on: true,
                },
            ],
        ),
    ]);
    run(State::new(), &events)
}

fn member(s: &State, sid: SessionId) -> Option<(bool, bool)> {
    s.channels["#c"].members.get(&sid).map(|m| (m.op, m.voice))
}

/// `m_kick.c` 133-135: `if (IsChannelService(who)) return send_reply(sptr, ERR_ISCHANSERVICE, …)`; `channel.c`
/// 3241-3256: a client's `-o` of a `+k` user is skipped (only `MODE_DEL | MODE_CHANOP`; `-v` and `+o` go through), a
/// forced one (OPMODE) goes through with a notice.
#[test]
fn channel_services_cannot_be_kicked_or_deopped_by_a_chanop() {
    let s = service_channel();
    assert_eq!(member(&s, SVC), Some((true, true)));

    let kicked = run(s.clone(), &[kick(30, ALICE, SVC)]);
    assert_eq!(member(&kicked, SVC), Some((true, true)), "KICK refused");

    let deop = run(
        s.clone(),
        &[chan_mode(
            30,
            ALICE,
            vec![
                ModeChange::Op {
                    target: SVC,
                    on: false,
                },
                ModeChange::Voice {
                    target: SVC,
                    on: false,
                },
            ],
        )],
    );
    assert_eq!(
        member(&deop, SVC),
        Some((true, false)),
        "-o skipped, -v applied"
    );

    let forced = run(
        s.clone(),
        &[ev(
            1,
            30,
            ALICE,
            Payload::OperMode {
                session: ALICE,
                channel: "#c".into(),
                changes: vec![ModeChange::Op {
                    target: SVC,
                    on: false,
                }],
            },
        )],
    );
    // OPMODE needs the OPMODE privilege: ALICE is no operator, so nothing changes either way.
    assert_eq!(member(&forced, SVC), Some((true, true)));

    // Once SVC drops +k, it can be deopped and kicked.
    let plain = run(
        s,
        &[
            user_mode(29, SVC, vec![UserModeChange::ChServ { on: false }]),
            chan_mode(
                30,
                ALICE,
                vec![ModeChange::Op {
                    target: SVC,
                    on: false,
                }],
            ),
            kick(31, ALICE, SVC),
        ],
    );
    assert_eq!(member(&plain, SVC), None);
}

/// A forced deop (`MODE_PARSE_FORCE`, OPMODE by an operator) of a `+k` user goes through (`channel.c` 3245-3249).
#[test]
fn opmode_may_deop_a_channel_service() {
    let mut s = service_channel();
    s = run(
        s,
        &[
            user_mode(
                25,
                ALICE,
                vec![UserModeChange::Oper {
                    grant: ircu3_core::oper::OperGrant::Service {
                        class: "oper".into(),
                        scope: None,
                    },
                }],
            ),
            ev(
                1,
                30,
                ALICE,
                Payload::OperMode {
                    session: ALICE,
                    channel: "#c".into(),
                    changes: vec![ModeChange::Op {
                        target: SVC,
                        on: false,
                    }],
                },
            ),
        ],
    );
    assert_eq!(member(&s, SVC), Some((false, true)));
}

/// `hide_hostmask`: `<account>.<HIDDEN_HOST>` once both `+x` and the account are there, in either order (`+x` then a
/// later login via `UserAccount`, or a login then `+x`); `+x` alone or an account alone shows the real host.
#[test]
fn displayed_host_follows_plus_x_and_the_account_in_either_order() {
    let settings = NetSettings::default();
    let shown = |s: &State| rules::displayed_host(&s.users[&ALICE], &settings).into_owned();

    let s = run(
        State::new(),
        &[introduce(ALICE, "alice", "192.0.2.1", None)],
    );
    assert_eq!(shown(&s), "alice.example.com");
    let x = run(
        s.clone(),
        &[user_mode(
            11,
            ALICE,
            vec![UserModeChange::HiddenHost { on: true }],
        )],
    );
    assert_eq!(shown(&x), "alice.example.com", "+x without an account");
    let x_then_login = run(
        x,
        &[ev(
            1,
            12,
            ALICE,
            Payload::UserAccount {
                session: ALICE,
                account: "Alice".into(),
                id: 0,
                flags: None,
            },
        )],
    );
    assert_eq!(shown(&x_then_login), "Alice.users.undernet.org");

    let login = run(
        s,
        &[ev(
            1,
            12,
            ALICE,
            Payload::UserAccount {
                session: ALICE,
                account: "Alice".into(),
                id: 0,
                flags: None,
            },
        )],
    );
    assert_eq!(shown(&login), "alice.example.com", "an account without +x");
    let login_then_x = run(
        login,
        &[user_mode(
            13,
            ALICE,
            vec![UserModeChange::HiddenHost { on: true }],
        )],
    );
    assert_eq!(shown(&login_then_x), "Alice.users.undernet.org");
    assert_eq!(
        login_then_x.users[&ALICE].host, "alice.example.com",
        "the real host is kept"
    );
    let custom = NetSettings {
        hidden_host: "users.example.org".into(),
        ..NetSettings::default()
    };
    assert_eq!(
        rules::displayed_host(&login_then_x.users[&ALICE], &custom),
        "Alice.users.example.org"
    );
}

/// `find_ban` on a hidden user (`+x` and an account): a ban on the displayed host, the real host, the IP, a CIDR
/// covering it and `<account>.<HIDDEN_HOST>` all match; others do not.
#[test]
fn bans_match_the_real_host_ip_cidr_and_hidden_host_of_a_hidden_user() {
    let settings = NetSettings::default();
    let s = run(
        State::new(),
        &[
            introduce(ALICE, "alice", "192.0.2.77", Some("Alice")),
            user_mode(11, ALICE, vec![UserModeChange::HiddenHost { on: true }]),
        ],
    );
    let user = &s.users[&ALICE];
    let cases = [
        ("*!*@Alice.users.undernet.org", true),
        ("*!*@*.users.undernet.org", true),
        ("*!*@alice.example.com", true),
        ("*!~id@*.example.com", true),
        ("*!*@192.0.2.77", true),
        ("*!*@192.0.2.0/24", true),
        ("*!*@192.0.2.*", true),
        ("alice!*@*", true),
        ("*!*@192.0.3.0/24", false),
        ("*!*@bob.example.com", false),
        ("*!*@Bob.users.undernet.org", false),
        ("bob!*@*", false),
    ];
    for (mask, want) in cases {
        let mut chan = ircu3_core::state::Channel {
            name: "#c".into(),
            created: Stamp::ZERO,
            members: BTreeMap::new(),
            modes: Default::default(),
            topic: None,
            bans: BTreeMap::new(),
            excepts: BTreeMap::new(),
            invites: Default::default(),
        };
        chan.bans.insert(
            rules::casefold_rfc1459(mask),
            ircu3_core::state::ListEntry {
                mask: mask.into(),
                set_by: "op".into(),
                set_at: Stamp::ZERO,
            },
        );
        assert_eq!(
            rules::is_banned_v2(&chan, user, &settings, false),
            want,
            "{mask}"
        );
    }
}

/// `should_block_unauth_user` (`s_user.c` 833-841): the target has `+R`, the source is not the target, not a channel
/// service, not an operator, and has no account.
#[test]
fn block_unauth_follows_should_block_unauth_user() {
    let s = run(
        State::new(),
        &[
            introduce(ALICE, "alice", "192.0.2.1", None),
            introduce(BOB, "bob", "192.0.2.2", None),
            user_mode(11, BOB, vec![UserModeChange::BlockUnauth { on: true }]),
        ],
    );
    let blocks = |s: &State, from: SessionId, to: SessionId| {
        rules::blocks_unauth(from, &s.users[&from], to, &s.users[&to])
    };
    assert!(blocks(&s, ALICE, BOB), "no account");
    assert!(!blocks(&s, BOB, ALICE), "target without +R");
    assert!(!blocks(&s, BOB, BOB), "to oneself");
    let logged_in = run(
        s.clone(),
        &[ev(
            1,
            12,
            ALICE,
            Payload::UserAccount {
                session: ALICE,
                account: "alice".into(),
                id: 0,
                flags: None,
            },
        )],
    );
    assert!(!blocks(&logged_in, ALICE, BOB), "with an account");
    let service = run(
        s.clone(),
        &[user_mode(
            12,
            ALICE,
            vec![UserModeChange::ChServ { on: true }],
        )],
    );
    assert!(!blocks(&service, ALICE, BOB), "a channel service");
    let oper = run(
        s,
        &[user_mode(
            12,
            ALICE,
            vec![UserModeChange::Oper {
                grant: ircu3_core::oper::OperGrant::Service {
                    class: "helper".into(),
                    scope: None,
                },
            }],
        )],
    );
    assert!(!blocks(&oper, ALICE, BOB), "an operator, local too");
}

/// `commonchans_drop` (`ircd_relay.c` 460-468, `has_common_channel` 438-452): the target has `+c`, the source is not
/// the target, not a channel service nor an operator, and shares no channel with it where the source's join is not
/// delayed.
#[test]
fn common_chans_follows_commonchans_drop() {
    let s = run(
        State::new(),
        &[
            introduce(ALICE, "alice", "192.0.2.1", None),
            introduce(BOB, "bob", "192.0.2.2", None),
            user_mode(11, BOB, vec![UserModeChange::CommonChans { on: true }]),
        ],
    );
    let drops = |s: &State, from: SessionId, to: SessionId| rules::common_chans_drop(s, from, to);
    assert!(drops(&s, ALICE, BOB), "no common channel");
    assert!(!drops(&s, BOB, ALICE), "target without +c");
    assert!(!drops(&s, BOB, BOB), "to oneself");
    let shared = run(s.clone(), &[join(20, BOB), join(21, ALICE)]);
    assert!(!drops(&shared, ALICE, BOB), "a common channel");
    let delayed = run(
        s.clone(),
        &[
            join(20, BOB),
            chan_mode(
                21,
                BOB,
                vec![ModeChange::Flag {
                    flag: ircu3_core::event::ChanFlag::DelJoins,
                    on: true,
                }],
            ),
            join(22, ALICE),
        ],
    );
    assert!(
        delayed.channels["#c"].members[&ALICE].delayed,
        "fixture: a delayed join"
    );
    assert!(
        drops(&delayed, ALICE, BOB),
        "the source's delayed join does not count"
    );
    let service = run(
        s,
        &[user_mode(
            12,
            ALICE,
            vec![UserModeChange::ChServ { on: true }],
        )],
    );
    assert!(!drops(&service, ALICE, BOB), "a channel service");
}
