//! Receiver-side delivery filters, one table per filter: who of a channel gets a channel message of
//! each kind (`send.c` `sendcmdto_channel_butone` 997-1006: `SKIP_DEAF`, `SKIP_NONOPS`, `SKIP_NONVOICES`), and whether
//! a private message reaches its target (`ircd_relay.c` `server_relay_private_*`: `+R`, SILENCE, `+c`).

use ircu3_core::apply::apply;
use ircu3_core::event::{Event, ModeChange, Payload, SilenceChange, UserModeChange};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::state::{State, UserModes};
use ircu3_node::io::MsgKind;

use super::{channel_recipient, private_recipient};

const OP: SessionId = SessionId(1);
const VOICE: SessionId = SessionId(2);
const PLAIN: SessionId = SessionId(3);
const DEAF_OP: SessionId = SessionId(4);
const OUTSIDER: SessionId = SessionId(5);

fn ev(seq: u64, session: SessionId, payload: Payload) -> Event {
    Event {
        origin: OriginId {
            server: ServerId(1),
            incarnation: Incarnation(1),
        },
        seq,
        stamp: Stamp {
            wall_ms: 1_000 + seq,
            counter: 0,
            server: ServerId(1),
            incarnation: Incarnation(1),
        },
        session: Some((session, Generation(0))),
        payload,
    }
}

/// `#c`: OP (op), VOICE (voiced), PLAIN, DEAF_OP (op, `+d`); OUTSIDER on no channel. All of server 1.
fn state() -> State {
    let mut s = State::new();
    let mut seq = 0;
    let mut run = |s: &mut State, session, payload| {
        seq += 1;
        apply(s, &ev(seq, session, payload));
    };
    for (sid, nick) in [
        (OP, "op"),
        (VOICE, "voice"),
        (PLAIN, "plain"),
        (DEAF_OP, "deaf"),
        (OUTSIDER, "out"),
    ] {
        let payload = Payload::UserIntroduce {
            account_id: 0,
            account_flags: 0,
            session: sid,
            nick: nick.into(),
            ident: "~u".into(),
            host: format!("{nick}.example"),
            ip: format!("192.0.2.{}", sid.0),
            realname: "r".into(),
            account: None,
            umodes: UserModes::default(),
            tls: false,
            invisible: false,
        };
        run(&mut s, sid, payload);
        if sid != OUTSIDER {
            let join = Payload::ChannelJoin {
                session: sid,
                channel: "#c".into(),
                key: None,
            };
            run(&mut s, sid, join);
        }
    }
    let changes = vec![
        ModeChange::Voice {
            target: VOICE,
            on: true,
        },
        ModeChange::Op {
            target: DEAF_OP,
            on: true,
        },
    ];
    let mode = Payload::ChannelMode {
        session: OP,
        channel: "#c".into(),
        changes,
    };
    run(&mut s, OP, mode);
    let deaf = Payload::UserMode {
        session: DEAF_OP,
        changes: vec![UserModeChange::Deaf { on: true }],
    };
    run(&mut s, DEAF_OP, deaf);
    s
}

/// Who of `#c` gets each kind (the sender is excluded by the caller).
#[test]
fn channel_recipients_table() {
    let s = state();
    assert!(s.users[&DEAF_OP].umodes.deaf);
    let members = [OP, VOICE, PLAIN, DEAF_OP];
    let table: [(MsgKind, [bool; 4]); 5] = [
        (MsgKind::Privmsg, [true, true, true, false]),
        (MsgKind::Notice, [true, true, true, false]),
        (MsgKind::Tagmsg, [true, true, true, false]),
        (MsgKind::Wallchops, [true, false, false, false]),
        (MsgKind::Wallvoices, [true, true, false, false]),
    ];
    for (kind, want) in table {
        let got = members.map(|m| channel_recipient(&s, kind, "#c", m));
        assert_eq!(got, want, "{kind:?}");
    }
}

fn with(s: &State, session: SessionId, payload: Payload) -> State {
    let mut s = s.clone();
    apply(&mut s, &ev(1_000, session, payload));
    s
}

fn umode(s: &State, session: SessionId, change: UserModeChange) -> State {
    with(
        s,
        session,
        Payload::UserMode {
            session,
            changes: vec![change],
        },
    )
}

fn silence(s: &State, session: SessionId, mask: &str) -> State {
    with(
        s,
        session,
        Payload::UserSilence {
            session,
            changes: vec![SilenceChange {
                mask: mask.into(),
                on: true,
            }],
        },
    )
}

/// Private messages to PLAIN from OUTSIDER (no account, no shared channel) and from OP (a shared channel), per target
/// setting: (PRIVMSG/NOTICE from OUTSIDER, TAGMSG from OUTSIDER, PRIVMSG from OP).
#[test]
fn private_recipients_table() {
    let base = state();
    let account = |s: &State| {
        with(
            s,
            OUTSIDER,
            Payload::UserAccount {
                session: OUTSIDER,
                account: "acct".into(),
                id: 0,
                flags: None,
            },
        )
    };
    let plus_r = umode(&base, PLAIN, UserModeChange::BlockUnauth { on: true });
    let plus_c = umode(&base, PLAIN, UserModeChange::CommonChans { on: true });
    let cases: Vec<(&str, State, [bool; 3])> = vec![
        ("nothing set", base.clone(), [true, true, true]),
        ("+R", plus_r.clone(), [false, true, false]),
        (
            "+R, sender with an account",
            account(&plus_r),
            [true, true, false],
        ),
        ("+c", plus_c.clone(), [false, false, true]),
        (
            "silence the outsider",
            silence(&base, PLAIN, "out!*@*"),
            [false, false, true],
        ),
        (
            "silence everyone",
            silence(&base, PLAIN, "*!*@*"),
            [false, false, false],
        ),
        (
            "silence the outsider's IP",
            silence(&base, PLAIN, "*!*@192.0.2.0/24"),
            [false, false, false],
        ),
        (
            "+d is for channels only",
            umode(&base, PLAIN, UserModeChange::Deaf { on: true }),
            [true, true, true],
        ),
    ];
    for (what, s, want) in cases {
        let got = [
            private_recipient(&s, MsgKind::Privmsg, OUTSIDER, PLAIN)
                && private_recipient(&s, MsgKind::Notice, OUTSIDER, PLAIN),
            private_recipient(&s, MsgKind::Tagmsg, OUTSIDER, PLAIN),
            private_recipient(&s, MsgKind::Privmsg, OP, PLAIN),
        ];
        assert_eq!(got, want, "{what}");
    }
}

/// `+R` does not block an operator, nor a message to oneself; the target's own `+c` does not drop its own messages.
#[test]
fn private_recipient_exemptions() {
    let s = umode(&state(), PLAIN, UserModeChange::BlockUnauth { on: true });
    let s = umode(&s, PLAIN, UserModeChange::CommonChans { on: true });
    assert!(private_recipient(&s, MsgKind::Privmsg, PLAIN, PLAIN));
    let s = umode(
        &s,
        OUTSIDER,
        UserModeChange::Oper {
            grant: ircu3_core::oper::OperGrant::Service {
                class: "helper".into(),
                scope: None,
            },
        },
    );
    assert!(private_recipient(&s, MsgKind::Privmsg, OUTSIDER, PLAIN));
}
