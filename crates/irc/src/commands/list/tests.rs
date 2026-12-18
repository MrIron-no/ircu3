//! `LIST` tests: the filter parser ([`param_parse`]), then LIST on the `query` harness
//! ([`crate::commands::tests::query`]).

use super::*;
use crate::commands::tests::query::*;
use crate::server::ConnId;
use ircu3_core::event::ChanFlag;
use ircu3_core::ids::SessionId;
use ircu3_node::io::InjectOp;

#[test]
fn list_shows_channels_with_counts_and_topics() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (_, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.inject(InjectOp::Topic {
        session: sa,
        channel: "#c".into(),
        text: "the topic".into(),
    });
    h.join(sb, "#d");
    assert_eq!(
        h.ask(a, "LIST"),
        vec![
            format!(":{S} 321 alice Channel :Users  Name"),
            format!(":{S} 322 alice #c 2 :the topic"),
            format!(":{S} 322 alice #d 1 :"),
            format!(":{S} 323 alice :End of /LIST"),
        ]
    );
}

#[test]
fn list_hides_secret_and_private_channels_from_outsiders() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    h.join(sa, "#s");
    h.flag(sa, "#s", ChanFlag::Secret);
    h.join(sa, "#p");
    h.flag(sa, "#p", ChanFlag::Private);
    h.join(sa, "#pub");
    assert_eq!(codes(&h.ask(b, "LIST")), vec!["321", "322", "323"]);
    assert!(has(&h.ask(b, "LIST"), " 322 bob #pub 1 :"));
    assert_eq!(codes(&h.ask(b, "LIST #s,#p")), vec!["321", "323"]);
    // Members see them.
    assert_eq!(
        codes(&h.ask(a, "LIST")),
        vec!["321", "322", "322", "322", "323"]
    );
}

#[test]
fn list_named_channels() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.join(sa, "#c");
    h.join(sa, "#d");
    let lines = h.ask(a, "LIST #D,#nowhere");
    assert_eq!(codes(&lines), vec!["321", "322", "323"], "{lines:?}");
    assert!(has(&lines, " 322 alice #d 1 :"));
}

#[test]
fn list_counts_only_visible_members() {
    let (mut h, _p, a, _) = with_peer();
    assert!(has(&h.ask(a, "LIST"), " 322 alice #c 2 :"));
    split(&mut h);
    assert!(has(&h.ask(a, "LIST"), " 322 alice #c 1 :"));
}

/// alice in #a1 (3 users), #a2 (1), #b (2, topic set at T+1 s), created at 0.1 s steps.
fn list_world() -> (H, ConnId) {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.register(SessionId(10), "u1", None);
    h.register(SessionId(11), "u2", None);
    h.join(sa, "#a1");
    h.join(SessionId(10), "#a1");
    h.join(SessionId(11), "#a1");
    h.join(sa, "#a2");
    h.join(sa, "#b");
    h.join(SessionId(10), "#b");
    h.inject(InjectOp::Topic {
        session: sa,
        channel: "#b".into(),
        text: "bee".into(),
    });
    h.take(a);
    (h, a)
}

fn listed(lines: &[String]) -> Vec<String> {
    lines
        .iter()
        .filter(|l| l.contains(" 322 "))
        .map(|l| l.split(' ').nth(3).expect("channel").to_string())
        .collect()
}

/// The LIST filter table, over the client.
#[test]
fn list_filters() {
    let (mut h, a) = list_world();
    // Every channel and topic is less than a minute old.
    let table: [(&str, &[&str]); 13] = [
        ("LIST", &["#a1", "#a2", "#b"]),
        ("LIST >1", &["#a1", "#b"]),
        ("LIST <3", &["#a2", "#b"]),
        ("LIST >1,<3", &["#b"]),
        ("LIST >1 <3", &["#b"]),
        ("LIST #a*", &["#a1", "#a2"]),
        ("LIST !#a*", &["#b"]),
        ("LIST C<1", &["#a1", "#a2", "#b"]),
        ("LIST C>1", &[]),
        ("LIST T<1", &["#b"]),
        ("LIST T>1", &[]),
        ("LIST ?", &[]),
        ("LIST #?", &["#b"]),
    ];
    for (cmd, want) in table {
        let lines = h.ask(a, cmd);
        assert_eq!(listed(&lines), want, "{cmd}: {lines:?}");
        assert!(lines[0].contains(" 321 "), "{cmd}");
        assert!(lines.last().expect("323").contains(" 323 "), "{cmd}");
    }
    // A creation or topic time given as a Unix time.
    let created = T0_SECS + 1;
    assert_eq!(
        listed(&h.ask(a, &format!("LIST C>{created}"))),
        Vec::<String>::new()
    );
    assert_eq!(listed(&h.ask(a, "LIST C>80000000")).len(), 3);
}

#[test]
fn list_bad_parameters_answer_the_usage() {
    let (mut h, a) = list_world();
    for cmd in [
        "LIST x",
        "LIST <",
        "LIST S",
        "LIST #a*,#b*",
        "LIST STOP",
        "LIST #a1 #b",
    ] {
        let lines = h.ask(a, cmd);
        assert_eq!(codes(&lines), vec!["334"; 12], "{cmd}: {lines:?}");
    }
    let lines = h.ask(a, "LIST x");
    assert_eq!(
        lines[0],
        format!(":{S} 334 alice :Usage: \x02/QUOTE LIST\x02 \x1fparameters\x1f")
    );
    assert_eq!(
        lines[11],
        format!(
            ":{S} 334 alice :Example: LIST <3,>1,C<10,T>0,#a*  ; 2 users, younger than 10 min., topic set., starts with #a"
        )
    );
    // Insane limits answer 321 and 323 only.
    assert_eq!(codes(&h.ask(a, "LIST <2,>1")), vec!["321", "323"]);
}

#[test]
fn list_pages_at_sweeps_and_stops() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let topic = "t".repeat(150);
    for i in 0..300 {
        let channel = format!("#c{i:03}");
        h.join(sa, &channel);
        h.inject(InjectOp::Topic {
            session: sa,
            channel,
            text: topic.clone(),
        });
    }
    h.take(a);
    let first = h.ask(a, "LIST");
    let n1 = count(&first, "322");
    assert!(n1 > 0 && n1 < 300, "first step only: {n1}");
    assert_eq!(count(&first, "323"), 0);
    // The rest comes at the sweeps.
    let mut total = n1;
    let mut ended = false;
    for _ in 0..10 {
        h.advance(h.now_ms + 1_000);
        let lines = h.take(a);
        total += count(&lines, "322");
        if count(&lines, "323") == 1 {
            ended = true;
            break;
        }
    }
    assert!(ended);
    assert_eq!(total, 300);
    // LIST STOP ends a listing with 323 and nothing more.
    let first = h.ask(a, "LIST");
    assert!(count(&first, "322") < 300);
    assert_eq!(
        h.ask(a, "LIST STOP"),
        vec![format!(":{S} 323 alice :End of /LIST")]
    );
    h.advance(h.now_ms + 2_000);
    assert_eq!(count(&h.take(a), "322"), 0, "stopped");
    // A new LIST while listing: 323 for the old one, then the new answer.
    h.ask(a, "LIST");
    let lines = h.ask(a, "LIST #c001");
    assert_eq!(codes(&lines), vec!["323", "321", "322", "323"], "{lines:?}");
}

#[test]
fn list_default_param() {
    let mut cfg = open_cfg();
    cfg.default_list_param = Some(">1".into());
    let mut h = H::ready_with(cfg);
    let (a, sa) = h.client(1, "alice");
    h.register(SessionId(10), "u1", None);
    h.join(sa, "#one");
    h.join(sa, "#two");
    h.join(SessionId(10), "#two");
    assert_eq!(listed(&h.ask(a, "LIST")), vec!["#two"]);
    // Parameters replace the default.
    assert_eq!(listed(&h.ask(a, "LIST <5")), vec!["#one", "#two"]);
    // A bad default lists everything.
    let mut cfg = open_cfg();
    cfg.default_list_param = Some("bogus".into());
    let mut h = H::ready_with(cfg);
    let (a, sa) = h.client(1, "alice");
    h.join(sa, "#one");
    assert_eq!(listed(&h.ask(a, "LIST")), vec!["#one"]);
}

const NOW: i64 = 1_767_225_600;

fn parse(p: &str, permit: bool) -> (Lparam, ListArgs) {
    let mut args = ListArgs::init();
    let r = param_parse(p, &mut args, permit, false, NOW);
    (r, args)
}

/// The filter table of `m_list.c` `param_parse`.
#[test]
fn filter_table() {
    let init = ListArgs::init();
    let cases: Vec<(&str, Lparam, ListArgs)> = vec![
        (
            "<5",
            Lparam::Success,
            ListArgs {
                max_users: 5,
                ..init.clone()
            },
        ),
        (
            ">2",
            Lparam::Success,
            ListArgs {
                min_users: 2,
                ..init.clone()
            },
        ),
        (
            "<5,>2",
            Lparam::Success,
            ListArgs {
                max_users: 5,
                min_users: 2,
                ..init.clone()
            },
        ),
        (
            "<5 >2",
            Lparam::Success,
            ListArgs {
                max_users: 5,
                min_users: 2,
                ..init.clone()
            },
        ),
        // C<10: created less than 10 minutes ago, so after now - 600.
        (
            "C<10",
            Lparam::Success,
            ListArgs {
                min_time: NOW - 600,
                ..init.clone()
            },
        ),
        (
            "c>10",
            Lparam::Success,
            ListArgs {
                max_time: NOW - 600,
                ..init.clone()
            },
        ),
        (
            "T<5",
            Lparam::Success,
            ListArgs {
                min_topic_time: NOW - 300,
                topic_limits: true,
                ..init.clone()
            },
        ),
        (
            "t>0",
            Lparam::Success,
            ListArgs {
                max_topic_time: NOW,
                topic_limits: true,
                ..init.clone()
            },
        ),
        // 80000000 and more are times, direction kept.
        (
            "C>1700000000",
            Lparam::Success,
            ListArgs {
                min_time: 1_700_000_000,
                ..init.clone()
            },
        ),
        (
            "#a*",
            Lparam::Success,
            ListArgs {
                wildcard: "#a*".into(),
                ..init.clone()
            },
        ),
        (
            "!#A*,>1",
            Lparam::Success,
            ListArgs {
                wildcard: "#a*".into(),
                negate_wildcard: true,
                min_users: 1,
                ..init.clone()
            },
        ),
        // IRCu's own example: `T>0` after `C<10` in one parameter sets only the topic requirement.
        (
            "<3,>1,C<10,T>0,#a*",
            Lparam::Success,
            ListArgs {
                max_users: 3,
                min_users: 1,
                min_time: NOW - 600,
                topic_limits: true,
                wildcard: "#a*".into(),
                ..init.clone()
            },
        ),
        // After `C`, a `<` filter of the same parameter is a creation time.
        (
            "C>10,<5",
            Lparam::Success,
            ListArgs {
                max_time: NOW - 600,
                min_time: NOW - 300,
                ..init.clone()
            },
        ),
        (
            "?",
            Lparam::Success,
            ListArgs {
                wildcard: "?".into(),
                ..init.clone()
            },
        ),
        ("#chan", Lparam::Channel, init.clone()),
        ("#a,#b", Lparam::Channel, init.clone()),
    ];
    for (p, want_r, want) in cases {
        let (r, args) = parse(p, true);
        assert_eq!((r, &args), (want_r, &want), "{p}");
    }
    for bad in [
        "", "x", "<", "<x", "<5x", "C", "C5", "T=5", "S", "M", "STOP", "a*", "#a*,#b*", "!x*",
    ] {
        assert_eq!(parse(bad, true).0, Lparam::Error, "{bad:?}");
    }
    // A channel name is only accepted as the single parameter.
    assert_eq!(parse("#chan", false).0, Lparam::Error);
}

#[test]
fn sanity_and_strtol() {
    assert!(ListArgs::init().sane());
    let (_, a) = parse("<2,>1", true);
    assert!(!a.sane(), "max_users must exceed min_users + 1");
    let (_, a) = parse("<3,>1", true);
    assert!(a.sane());
    assert_eq!(strtol_u32("4294967296"), 0);
    assert_eq!(strtol_u32("99999999999999999999"), u32::MAX);
}

#[test]
fn usage_is_ircu_byte_for_byte() {
    assert_eq!(USAGE.len(), 12);
    assert_eq!(
        USAGE[2],
        " \u{2}<\u{2}\u{1f}max_users\u{1f}    ; Show all channels with less than \u{1f}max_users\u{1f}."
    );
    assert!(USAGE[8].ends_with(". "));
}

/// `m_list.c` 256-275: `S` and `M` are taken from an operator holding `LIST_CHAN`, with no trailing garbage.
#[test]
fn operator_filters_need_list_chan() {
    let mut args = ListArgs::init();
    assert_eq!(
        param_parse("S,M", &mut args, true, true, NOW),
        Lparam::Success
    );
    assert!(args.show_secret && args.show_modes);
    for bad in ["Sx", "Mx", "S<"] {
        let mut args = ListArgs::init();
        assert_eq!(
            param_parse(bad, &mut args, true, true, NOW),
            Lparam::Error,
            "{bad}"
        );
    }
}

/// LIST for operators (`m_list.c` 171-176, 256-275, 414; `hash.c` `list_next_channels`): `S` lists secret channels
/// and `M` their modes to an operator holding `LIST_CHAN`, who may also name a secret channel; the usage of any
/// operator lists `S` and `M`.
mod operators {
    use crate::commands::tests::oper::{H, has, server_cfg};

    #[test]
    fn list_chan_shows_secret_channels_and_modes() {
        let mut h = H::ready(server_cfg());
        let a = h.client(1, "alice");
        let u = h.client(2, "user");
        let o = h.oper(3, "op");
        let hp = h.client(4, "help");
        assert!(has(&h.ask(hp, "OPER helper secret"), " 381 "));
        h.ask(a, "JOIN #s");
        h.ask(a, "MODE #s +slk 5 key");
        h.ask(a, "TOPIC #s :hush");
        assert!(!has(&h.ask(u, "LIST"), " 322 "));
        assert!(!has(&h.ask(o, "LIST"), " 322 "), "not without S");
        let lines = h.ask(o, "LIST S");
        assert!(has(&lines, " 322 op #s 1 :hush"), "{lines:?}");
        let lines = h.ask(o, "LIST S,M");
        let entry = lines.iter().find(|l| l.contains(" 322 ")).expect("322");
        assert!(entry.contains(" 322 op #s 1 +s"), "{entry}");
        assert!(entry.ends_with("lk 5 * :hush"), "{entry}");
        // A named secret channel.
        assert!(has(&h.ask(o, "LIST #s"), " 322 op #s 1 :hush"));
        assert!(!has(&h.ask(u, "LIST #s"), " 322 "));
        assert!(!has(&h.ask(hp, "LIST #s"), " 322 "), "no LIST_CHAN");
        // Usage: 12 lines, 14 for any operator; S is refused without LIST_CHAN.
        let lines = h.ask(u, "LIST S");
        assert_eq!(lines.iter().filter(|l| l.contains(" 334 ")).count(), 12);
        let lines = h.ask(hp, "LIST S");
        assert_eq!(lines.len(), 14, "{lines:?}");
        assert!(lines[11].ends_with(" 334 help : \x02S\x02             ; Show secret channels."));
        assert!(lines[12].ends_with(" 334 help : \x02M\x02             ; Show channel modes."));
        assert!(lines[13].contains(" 334 help :Example: "));
    }
}
