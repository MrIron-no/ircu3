//! Global bans: the G-line lifecycle of ircu2 `gline.c` (`gline_add` 518-660,
//! `gline_modify` 818-985, `gliter` 88-104) and the jupe lifecycle of `jupe.c` (`jupe_add` 134-177,
//! `jupe_activate`/`jupe_deactivate` 179-290, `jupe_find` 292-311), applied on event stamps.
//!
//! Expected values are written out by hand from the ircu2 sources cited per row; they are never derived from the code
//! under test.

use ircu3_core::apply::apply;
use ircu3_core::event::{Event, Payload, UserModeChange};
use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{Generation, Incarnation, OriginId, ServerId, SessionId};
use ircu3_core::rules;
use ircu3_core::state::{State, UserModes};

const OPER: SessionId = SessionId(0xa1);
const VICTIM: SessionId = SessionId(0xb0);
const DAY: u64 = 86_400_000;
const T0: u64 = 1_000_000_000;

fn ev(wall_ms: u64, session: SessionId, payload: Payload) -> Event {
    let stamp = Stamp {
        wall_ms,
        counter: 0,
        server: ServerId(1),
        incarnation: Incarnation(1),
    };
    Event {
        origin: OriginId {
            server: ServerId(1),
            incarnation: Incarnation(1),
        },
        seq: wall_ms,
        stamp,
        session: Some((session, Generation(0))),
        payload,
    }
}

fn introduce(wall: u64, sid: SessionId, nick: &str, ip: &str) -> Event {
    ev(
        wall,
        sid,
        Payload::UserIntroduce {
            account_id: 0,
            account_flags: 0,
            session: sid,
            nick: nick.into(),
            ident: nick.into(),
            host: format!("{nick}.example"),
            ip: ip.into(),
            realname: format!("{nick} real"),
            account: None,
            umodes: UserModes::default(),
            tls: false,
            invisible: false,
        },
    )
}

/// A state with a global operator (IRCu's defaults: `GLINE`, `JUPE`) and a user at 198.51.100.7.
fn base() -> State {
    let mut s = State::new();
    for e in [
        introduce(T0 - 10, OPER, "oper", "192.0.2.1"),
        ev(
            T0 - 9,
            OPER,
            Payload::UserMode {
                session: OPER,
                changes: vec![UserModeChange::Oper {
                    grant: ircu3_core::oper::OperGrant::Service {
                        class: "oper".into(),
                        scope: None,
                    },
                }],
            },
        ),
    ] {
        apply(&mut s, &e);
    }
    s
}

/// A `GlineSet`; `active` `None` is a modify without `+`/`-` (IRCu `GLINE_MODIFY`).
fn gline(
    wall: u64,
    mask: &str,
    reason: &str,
    expire: u64,
    lifetime: u64,
    active: impl Into<Option<bool>>,
) -> Event {
    ev(
        wall,
        OPER,
        Payload::GlineSet {
            session: OPER,
            mask: mask.into(),
            reason: reason.into(),
            expire_ms: expire,
            lifetime_ms: lifetime,
            active: active.into(),
        },
    )
}

fn run(mut s: State, events: &[Event]) -> State {
    for e in events {
        apply(&mut s, e);
    }
    s
}

/// One row: events applied after [`base`], then what the record of `*@bad.example` is (`None`: no record) as
/// `(expire, lifetime, active, reason, lastmod)`.
type Row = (
    &'static str,
    Vec<Event>,
    Option<(u64, u64, bool, &'static str, u64)>,
);

#[test]
fn gline_lifecycle_follows_gline_c() {
    let m = "*@bad.example";
    let rows: Vec<Row> = vec![
        // gline_add 590-598: the expiry must be after now and within GLINE_MAX_EXPIRE (7 days).
        (
            "add",
            vec![gline(T0, m, "spam", T0 + DAY, 0, true)],
            Some((T0 + DAY, T0 + DAY, true, "spam", T0)),
        ),
        (
            "add: expiry not after now",
            vec![gline(T0, m, "spam", T0, 0, true)],
            None,
        ),
        (
            "add: expiry past 7 days",
            vec![gline(T0, m, "spam", T0 + 7 * DAY + 1, 0, true)],
            None,
        ),
        (
            "add: exactly 7 days",
            vec![gline(T0, m, "spam", T0 + 7 * DAY, 0, true)],
            Some((T0 + 7 * DAY, T0 + 7 * DAY, true, "spam", T0)),
        ),
        // mo_gline 615-619: a new G-line needs a reason and an expiry (else ERR_NOSUCHGLINE).
        (
            "add: no reason",
            vec![gline(T0, m, "", T0 + DAY, 0, true)],
            None,
        ),
        (
            "add: no expiry",
            vec![gline(T0, m, "spam", 0, 0, true)],
            None,
        ),
        // gline_add 600-601: no lifetime given → the expiry; a given lifetime is kept.
        (
            "add: lifetime given",
            vec![gline(T0, m, "spam", T0 + DAY, T0 + 3 * DAY, true)],
            Some((T0 + DAY, T0 + 3 * DAY, true, "spam", T0)),
        ),
        // `-mask` with an expiry and reason adds a deactivated G-line (mo_gline 650: flags without GLINE_ACTIVE).
        (
            "add deactivated",
            vec![gline(T0, m, "spam", T0 + DAY, 0, false)],
            Some((T0 + DAY, T0 + DAY, false, "spam", T0)),
        ),
        // gline_modify 902-910: deactivating keeps expiry and reason, bumps lastmod.
        (
            "deactivate",
            vec![
                gline(T0, m, "spam", T0 + DAY, 0, true),
                gline(T0 + 5, m, "", 0, 0, false),
            ],
            Some((T0 + DAY, T0 + DAY, false, "spam", T0 + 5)),
        ),
        (
            "reactivate",
            vec![
                gline(T0, m, "spam", T0 + DAY, 0, true),
                gline(T0 + 5, m, "", 0, 0, false),
                gline(T0 + 6, m, "", 0, 0, true),
            ],
            Some((T0 + DAY, T0 + DAY, true, "spam", T0 + 6)),
        ),
        // gline_modify 860-869: a modify without `+`/`-` (GLINE_MODIFY) changes no activity, so a deactivation or an
        // activation made meanwhile elsewhere stays.
        (
            "modify keeps a deactivation",
            vec![
                gline(T0, m, "spam", T0 + DAY, 0, true),
                gline(T0 + 5, m, "", 0, 0, false),
                gline(T0 + 6, m, "flood", 0, 0, None),
            ],
            Some((T0 + DAY, T0 + DAY, false, "flood", T0 + 6)),
        ),
        (
            "modify keeps an activation",
            vec![
                gline(T0, m, "spam", T0 + DAY, 0, false),
                gline(T0 + 5, m, "", 0, 0, true),
                gline(T0 + 6, m, "", T0 + 2 * DAY, 0, None),
            ],
            Some((T0 + 2 * DAY, T0 + 2 * DAY, true, "spam", T0 + 6)),
        ),
        // gline_modify 878-880: nothing to change keeps lastmod.
        (
            "modify alone changes nothing",
            vec![
                gline(T0, m, "spam", T0 + DAY, 0, false),
                gline(T0 + 5, m, "", 0, 0, None),
            ],
            Some((T0 + DAY, T0 + DAY, false, "spam", T0)),
        ),
        // m_gline.c ms_gline 275-277: a modify of a G-line that does not exist is an activation.
        (
            "modify of a missing G-line adds it active",
            vec![gline(T0, m, "spam", T0 + DAY, 0, None)],
            Some((T0 + DAY, T0 + DAY, true, "spam", T0)),
        ),
        // gline_modify 875-880: no change at all keeps lastmod.
        (
            "no change",
            vec![
                gline(T0, m, "spam", T0 + DAY, 0, true),
                gline(T0 + 5, m, "SPAM", T0 + DAY, 0, true),
            ],
            Some((T0 + DAY, T0 + DAY, true, "spam", T0)),
        ),
        // gline_modify 846-866: a later expiry raises the lifetime to it; a lifetime never shrinks.
        (
            "extend expiry",
            vec![
                gline(T0, m, "spam", T0 + DAY, 0, true),
                gline(T0 + 5, m, "", T0 + 2 * DAY, 0, true),
            ],
            Some((T0 + 2 * DAY, T0 + 2 * DAY, true, "spam", T0 + 5)),
        ),
        (
            "shorten expiry, lifetime kept",
            vec![
                gline(T0, m, "spam", T0 + 2 * DAY, 0, true),
                gline(T0 + 5, m, "", T0 + DAY, 0, true),
            ],
            Some((T0 + DAY, T0 + 2 * DAY, true, "spam", T0 + 5)),
        ),
        (
            "lifetime only grows",
            vec![
                gline(T0, m, "spam", T0 + DAY, T0 + 3 * DAY, true),
                gline(T0 + 5, m, "", 0, T0 + 2 * DAY, true),
            ],
            Some((T0 + DAY, T0 + 3 * DAY, true, "spam", T0)),
        ),
        // gline_modify 836-842: a bad expiry drops the whole change.
        (
            "modify: bad expiry",
            vec![
                gline(T0, m, "spam", T0 + DAY, 0, true),
                gline(T0 + 5, m, "other", T0 + 8 * DAY, 0, false),
            ],
            Some((T0 + DAY, T0 + DAY, true, "spam", T0)),
        ),
        // gline_modify 869-873: a new reason.
        (
            "new reason",
            vec![
                gline(T0, m, "spam", T0 + DAY, 0, true),
                gline(T0 + 5, m, "flood", 0, 0, true),
            ],
            Some((T0 + DAY, T0 + DAY, true, "flood", T0 + 5)),
        ),
        // gliter 88-99: past its lifetime the record is forgotten (here at the next GlineSet).
        (
            "lifetime passed",
            vec![
                gline(T0, m, "spam", T0 + DAY, 0, true),
                gline(T0 + DAY, "*@other.example", "x", T0 + 2 * DAY, 0, true),
            ],
            None,
        ),
        // A lifetime past the expiry keeps the expired, inactive record; it may not be activated (gline_modify 889:
        // "can't activate an expired G-line") but a new expiry revives it.
        (
            "expired record kept, activation refused",
            vec![
                gline(T0, m, "spam", T0 + DAY, T0 + 5 * DAY, true),
                gline(T0 + 2 * DAY, m, "", 0, 0, false),
                gline(T0 + 2 * DAY + 1, m, "", 0, 0, true),
            ],
            Some((T0 + DAY, T0 + 5 * DAY, true, "spam", T0)),
        ),
        (
            "expired record revived by a new expiry",
            vec![
                gline(T0, m, "spam", T0 + DAY, T0 + 5 * DAY, false),
                gline(T0 + 2 * DAY, m, "", T0 + 3 * DAY, 0, true),
            ],
            Some((T0 + 3 * DAY, T0 + 5 * DAY, true, "spam", T0 + 2 * DAY)),
        ),
    ];
    for (name, events, want) in rows {
        let s = run(base(), &events);
        let got = s.glines.get(m).map(|g| {
            (
                g.expire_ms,
                g.lifetime_ms,
                g.active,
                g.reason.as_str(),
                g.lastmod.wall_ms,
            )
        });
        assert_eq!(got, want, "{name}");
    }
}

/// gliter 88-92: an expired record unchanged for 30 days goes even within its lifetime.
#[test]
fn gline_month_rule() {
    let m = "*@bad.example";
    let s = run(
        base(),
        &[gline(T0, m, "spam", T0 + DAY, T0 + 7 * DAY, true)],
    );
    let g = &s.glines[m];
    assert!(rules::gline_alive(g, T0 + 6 * DAY));
    let mut long = g.clone();
    long.lifetime_ms = T0 + 100 * DAY;
    assert!(rules::gline_alive(&long, T0 + 30 * DAY));
    assert!(!rules::gline_alive(&long, T0 + 32 * DAY));
}

/// do_gline (gline.c 309-341): an add, an activation and an expiry extension enforce; a deactivated or expired
/// G-line does not, and an expired one does not refuse a registration either (on the event's stamp).
#[test]
fn gline_enforcement_and_expiry() {
    let m = "*@198.51.100.0/24";
    let with_victim = run(base(), &[introduce(T0, VICTIM, "victim", "198.51.100.7")]);
    let s = run(
        with_victim.clone(),
        &[gline(T0 + 1, m, "spam", T0 + DAY, 0, false)],
    );
    assert!(s.users.contains_key(&VICTIM), "inactive: kept");
    let s = run(s, &[gline(T0 + 2, m, "", 0, 0, true)]);
    assert!(!s.users.contains_key(&VICTIM), "activated: removed");
    // Refused while active; accepted once expired (the record is still kept: lifetime).
    let s = run(
        base(),
        &[gline(T0, m, "spam", T0 + DAY, T0 + 3 * DAY, true)],
    );
    let again = run(
        s.clone(),
        &[introduce(T0 + 1, VICTIM, "victim", "198.51.100.7")],
    );
    assert!(!again.users.contains_key(&VICTIM));
    let later = run(s, &[introduce(T0 + DAY, VICTIM, "victim", "198.51.100.7")]);
    assert!(
        later.users.contains_key(&VICTIM),
        "expired G-line does not refuse"
    );
}

/// jupe.c `jupe_add` 152-159, `jupe_activate` 211-218, `jupe_deactivate` 262-270: the notices name the operator
/// that made the change (`cli_name(sptr)` under `HIS_SNOTICES`), so the replicated record keeps its nick: every
/// server renders the same name.
#[test]
fn jupe_keeps_its_setter() {
    let srv = "evil.example.net";
    let s = run(base(), &[jupe(T0, srv, "no", T0 + DAY, true)]);
    assert_eq!(s.jupes[srv].set_by, "oper");
    let renamed = ev(
        T0 + 1,
        OPER,
        Payload::NickChange {
            session: OPER,
            nick: "boss".into(),
        },
    );
    let s = run(s, &[renamed, jupe(T0 + 2, srv, "", 0, false)]);
    assert_eq!(s.jupes[srv].set_by, "boss", "the last change's operator");
    assert!(!s.jupes[srv].active);
}

/// One row: events, then the jupe as `(expire, active, reason, lastmod)` (`None`: none).
type JupeRow = (
    &'static str,
    Vec<Event>,
    Option<(u64, bool, &'static str, u64)>,
);

fn jupe(wall: u64, server: &str, reason: &str, expire: u64, active: bool) -> Event {
    ev(
        wall,
        OPER,
        Payload::JupeSet {
            session: OPER,
            server: server.into(),
            reason: reason.into(),
            expire_ms: expire,
            active,
        },
    )
}

/// jupe.c: `jupe_add` 145-150 (expiry in `(0, JUPE_MAX_EXPIRE]`), `jupe_activate`/`jupe_deactivate` (activity and
/// lastmod only), `jupe_find` 300-306 (expired jupes freed, then a new one may be added).
#[test]
fn jupe_lifecycle_follows_jupe_c() {
    let srv = "evil.example.net";
    let rows: Vec<JupeRow> = vec![
        (
            "add",
            vec![jupe(T0, srv, "no", T0 + DAY, true)],
            Some((T0 + DAY, true, "no", T0)),
        ),
        ("add: no expiry", vec![jupe(T0, srv, "no", T0, true)], None),
        (
            "add: past 7 days",
            vec![jupe(T0, srv, "no", T0 + 7 * DAY + 1, true)],
            None,
        ),
        (
            "deactivate keeps expiry and reason",
            vec![
                jupe(T0, srv, "no", T0 + DAY, true),
                jupe(T0 + 5, srv, "other", T0 + 2 * DAY, false),
            ],
            Some((T0 + DAY, false, "no", T0 + 5)),
        ),
        (
            "expired jupe replaced",
            vec![
                jupe(T0, srv, "no", T0 + DAY, true),
                jupe(T0 + DAY, srv, "again", T0 + 2 * DAY, true),
            ],
            Some((T0 + 2 * DAY, true, "again", T0 + DAY)),
        ),
    ];
    for (name, events, want) in rows {
        let s = run(base(), &events);
        let got = s
            .jupes
            .get(srv)
            .map(|j| (j.expire_ms, j.active, j.reason.as_str(), j.lastmod.wall_ms));
        assert_eq!(got, want, "{name}");
        if let Some(j) = s.jupes.get(srv) {
            assert_eq!(rules::jupe_active(j, j.expire_ms - 1), j.active);
            assert!(!rules::jupe_active(j, j.expire_ms));
        }
    }
}
