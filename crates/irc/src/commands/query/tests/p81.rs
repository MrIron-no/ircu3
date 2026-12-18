//! WHOX, WHOIS wildcards/idle/TLS, LIST filters and paging, WHOWAS, ADMIN, INFO, TIME, HELP.

use super::*;
use crate::config::AdminInfo;

/// `T0` in Unix seconds.
const T0_SECS: u64 = T0 / 1000;

// ---- WHOX ----

/// alice (conn 1, TLS, op in `#c`), bob (conn 2, plain, in `#c`).
fn whox_pair(cfg: ServerConfig) -> (H, ConnId, ConnId) {
    let mut h = H::ready_with(cfg);
    let (a, sa) = h.client_tls(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.take(a);
    h.take(b);
    (h, a, b)
}

/// The WHOX field-order table: each field alone, then all of them in IRCu's order whatever order they are asked in.
#[test]
fn whox_fields_in_ircu_order() {
    let (mut h, a, _) = whox_pair(open_cfg());
    h.advance(h.now_ms + 7_000);
    let field = |h: &mut H, f: &str| -> String {
        let lines = h.ask(a, &format!("WHO alice %{f}"));
        assert_eq!(codes(&lines), vec!["354", "315"], "{f}: {lines:?}");
        lines[0]
            .strip_prefix(&format!(":{S} 354 alice "))
            .expect("354")
            .to_string()
    };
    let table = [
        ("t", "0"),
        ("c", "#c"),
        ("u", "~alice"),
        ("i", "192.0.2.1"),
        ("h", "192.0.2.1"),
        ("s", S),
        ("n", "alice"),
        ("f", "H@z"),
        ("d", "0"),
        ("l", "7"),
        ("a", "0"),
        ("o", "n/a"),
        ("r", ":Real alice"),
    ];
    for (f, want) in table {
        assert_eq!(field(&mut h, f), want, "field {f}");
    }
    let all = "0 #c ~alice 192.0.2.1 192.0.2.1 hub1.testnet alice H@z 0 7 0 n/a :Real alice";
    assert_eq!(field(&mut h, "tcuihsnfdlaor"), all);
    assert_eq!(field(&mut h, "ROALDFNSHIUCT"), all);
    // The query type: up to three digits after the `,`.
    assert_eq!(field(&mut h, "tn,4567"), "456 alice");
    assert_eq!(field(&mut h, "tn,x"), "0 alice");
    // `%` without a known field is the default reply.
    let lines = h.ask(a, "WHO alice %z");
    assert_eq!(codes(&lines), vec!["352", "315"], "{lines:?}");
}

#[test]
fn whox_flags_show_every_status_and_remote_fields_are_placeholders() {
    let (mut h, _p, a, sa) = with_peer();
    // alice created #c (op); voice her too.
    h.mode(
        sa,
        "#c",
        vec![ModeChange::Voice {
            target: sa,
            on: true,
        }],
    );
    let lines = h.ask(a, "WHO #c %nfil");
    assert!(has(&lines, " 354 alice 192.0.2.1 alice H@+ 0"), "{lines:?}");
    // A remote user: HIDDEN_IP, no idle time.
    assert!(has(&lines, " 354 alice 127.0.0.1 far H 0"), "{lines:?}");
    // The default reply keeps the highest status only (no multi-prefix).
    assert!(has(&h.ask(a, "WHO #c"), " alice H@ :0 "));
}

#[test]
fn whox_idle_of_others_is_hidden_with_his() {
    let (mut h, a, b) = whox_pair(ServerConfig::new(S, "testnet"));
    h.advance(h.now_ms + 5_000);
    let lines = h.ask(a, "WHO #c %nl");
    assert!(has(&lines, " 354 alice alice 5"), "own idle: {lines:?}");
    assert!(
        has(&lines, " 354 alice bob 0"),
        "HIS_WHO_SERVERNAME hides others': {lines:?}"
    );
    let _ = b;
}

#[test]
fn whox_budget_follows_the_field_count() {
    // 60 field letters: 2048 / 64 = 32, so 33 replies, then 416.
    let (mut h, a, _) = crowd(40);
    let fields = "n".repeat(60);
    let lines = h.ask(a, &format!("WHO * %{fields}"));
    assert_eq!(count(&lines, "354"), 33, "{lines:?}");
    assert_eq!(count(&lines, "416"), 1);
}

#[test]
fn who_ip_selector_matches_local_addresses() {
    let (mut h, a, _) = whox_pair(open_cfg());
    h.register(SessionId(500), "remote", None);
    let lines = h.ask(a, "WHO 192.0.2.2 i%n");
    assert_eq!(lines[0], format!(":{S} 354 alice bob"), "{lines:?}");
    assert_eq!(count(&h.ask(a, "WHO 192.0.2.0/24 i%n"), "354"), 2);
    assert_eq!(count(&h.ask(a, "WHO 192.0.* i%n"), "354"), 2);
    // Not an IP mask: the selector matches nothing.
    assert_eq!(count(&h.ask(a, "WHO bob i%n"), "354"), 0);
}

// ---- WHOIS ----

#[test]
fn whois_wildcards_follow_ircu_visibility() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.register(SessionId(10), "bob", None);
    h.register(SessionId(11), "bonnie", None);
    h.register(SessionId(12), "bert", None);
    // bert is +i and shares no channel: not found by a mask, but by nick.
    h.inject(InjectOp::UserMode {
        session: SessionId(12),
        changes: vec![UserModeChange::Invisible { on: true }],
    });
    // bonnie is only on a secret channel alice is not on.
    h.join(SessionId(11), "#hidden");
    h.flag(SessionId(11), "#hidden", ChanFlag::Secret);
    let lines = h.ask(a, "WHOIS b*");
    let users: Vec<&str> = lines
        .iter()
        .filter(|l| l.contains(" 311 "))
        .map(|l| l.split(' ').nth(3).expect("nick"))
        .collect();
    assert_eq!(users, vec!["bob"], "{lines:?}");
    assert!(has(&lines, " 318 alice b* :End of /WHOIS list."));
    // Sharing a channel shows bert and bonnie.
    h.join(sa, "#hidden");
    h.join(sa, "#x");
    h.join(SessionId(12), "#x");
    let lines = h.ask(a, "WHOIS b**");
    assert_eq!(count(&lines, "311"), 3, "{lines:?}");
    // A mask nobody matches is 401 (collapsed).
    assert!(has(&h.ask(a, "WHOIS z**"), " 401 alice z* :No such nick"));
}

#[test]
fn whois_more_than_three_masks_is_416() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let lines = h.ask(a, "WHOIS a*,b*,c*,d*,alice");
    let tail: Vec<&String> = lines.iter().rev().take(2).collect();
    assert_eq!(
        tail,
        [
            &format!(":{S} 318 alice a*,b*,c*,d* :End of /WHOIS list."),
            &format!(
                ":{S} 416 alice a*,b*,c*,d* :Too many lines in the output, restrict your query"
            ),
        ]
    );
    assert_eq!(count(&lines, "311"), 1, "alice by a*: {lines:?}");
}

#[test]
fn whois_stops_at_50_users() {
    let (mut h, a, _) = crowd(60);
    let lines = h.ask(a, "WHOIS u*");
    assert_eq!(count(&lines, "311"), 51, "IRCu stops once more than 50");
    assert!(has(&lines, " 416 alice u* :Too many lines"));
}

#[test]
fn whois_idle_and_signon_for_local_users() {
    let mut h = H::ready_with(ServerConfig::new(S, "testnet"));
    let (a, _) = h.client(1, "alice");
    let opened = h.now_ms;
    let (b, _) = h.client(2, "bob");
    h.advance(h.now_ms + 30_000);
    // HIS_WHOIS_IDLETIME: own idle time only, or with two parameters.
    assert_eq!(count(&h.ask(a, "WHOIS bob"), "317"), 0);
    let signon = T0_SECS + opened / 1000;
    let lines = h.ask(a, "WHOIS alice");
    let idle = format!(" 317 alice alice 30 {signon} :seconds idle, signon time");
    assert!(has(&lines, &idle), "{lines:?}");
    // HIS_REMOTE: `WHOIS bob bob` asks bob's server, which shows the idle time.
    let lines = h.ask(a, "WHOIS x bob");
    assert!(has(&lines, " 317 alice bob 30 "), "{lines:?}");
    // PRIVMSG resets the idle time; NOTICE does not (IRCu's FEAT_IDLE_FROM_MSG).
    h.send(b, "PRIVMSG alice :hi");
    h.advance(h.now_ms + 4_000);
    h.send(b, "NOTICE alice :hi");
    assert!(has(&h.ask(a, "WHOIS bob bob"), " 317 alice bob 4 "));
    // HIS_REMOTE: the first parameter is replaced by the second, which must be a user.
    assert_eq!(
        h.ask(a, "WHOIS bob nobody"),
        vec![
            format!(":{S} 401 alice nobody :No such nick"),
            format!(":{S} 318 alice nobody :End of /WHOIS list."),
        ]
    );
}

#[test]
fn whois_secure_connection() {
    let mut h = H::ready();
    let (a, _) = h.client_tls(1, "alice");
    let (b, _) = h.client(2, "bob");
    h.client_tls(3, "carol");
    assert!(has(
        &h.ask(a, "WHOIS carol"),
        " 671 alice carol :is using a secure connection"
    ));
    let lines = h.ask(b, "WHOIS carol");
    assert!(
        has(&lines, " 671 bob carol :is using a secure connection"),
        "{lines:?}"
    );
    assert!(!has(&lines, "secure network path"));
    // 671 comes after 301 and before 330 and 317.
    let lines = h.ask(b, "WHOIS alice");
    let c = codes(&lines);
    assert_eq!(c, vec!["311", "312", "671", "317", "318"], "{lines:?}");
    assert_eq!(count(&h.ask(a, "WHOIS bob"), "671"), 0);
}

#[test]
fn whois_remote_users_have_no_local_lines() {
    let (mut h, _p, a, _) = with_peer();
    let lines = h.ask(a, "WHOIS far far");
    assert_eq!(codes(&lines), vec!["311", "319", "312", "318"], "{lines:?}");
}

// ---- LIST ----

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

// ---- WHOWAS ----

#[test]
fn whowas_after_nick_change_and_quit() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    h.advance(h.now_ms + 1_000);
    h.send(b, "AWAY :lunch");
    h.send(b, "NICK robert");
    let changed = T0_SECS + h.now_ms / 1000;
    let lines = h.ask(a, "WHOWAS bob");
    assert_eq!(
        lines,
        vec![
            format!(":{S} 314 alice bob ~bob 192.0.2.2 * :Real bob"),
            format!(
                ":{S} 312 alice bob {S} :{}",
                crate::commands::common::ctime(changed as i64)
            ),
            format!(":{S} 301 alice bob :lunch"),
            format!(":{S} 369 alice bob :End of WHOWAS"),
        ]
    );
    h.advance(h.now_ms + 2_000);
    h.send(b, "QUIT :bye");
    h.advance(h.now_ms + 100);
    let lines = h.ask(a, "WHOWAS robert,bob,ROBERT,,nobody 5");
    assert_eq!(
        codes(&lines),
        vec!["314", "312", "301", "314", "312", "301", "406", "369"],
        "{lines:?}"
    );
    assert!(has(&lines, " 406 alice nobody :There was no such nickname"));
    assert!(has(&lines, " 369 alice robert,bob,nobody :End of WHOWAS"));
}

#[test]
fn whowas_count_server_and_errors() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (_, sb) = h.client(2, "bob");
    for nick in ["x1", "bob", "x2", "bob"] {
        h.inject(InjectOp::NickChange {
            session: sb,
            nick: nick.into(),
        });
    }
    // bob, x1, bob, x2 given up: two entries for bob, newest first.
    assert_eq!(count(&h.ask(a, "WHOWAS bob"), "314"), 2);
    assert_eq!(count(&h.ask(a, "WHOWAS bob 1"), "314"), 1);
    // The count covers the query; each further nick still gets one entry.
    assert_eq!(count(&h.ask(a, "WHOWAS bob,x1,x2 1"), "314"), 3);
    assert_eq!(count(&h.ask(a, "WHOWAS bob 0"), "314"), 2, "0: no limit");
    assert_eq!(
        h.ask(a, "WHOWAS bob 1 hub1.testnet"),
        vec![format!(
            ":{S} 481 alice :Permission Denied: Insufficient privileges"
        )]
    );
    assert_eq!(count(&h.ask(a, "WHOWAS bob 1 :"), "314"), 1);
    assert_eq!(
        h.ask(a, "WHOWAS"),
        vec![format!(":{S} 431 alice :No nickname given")]
    );
}

#[test]
fn whowas_records_split_quits_and_hides_servers_with_his() {
    let (mut h, _p, a, _) = with_peer();
    split(&mut h);
    let lines = h.ask(a, "WHOWAS far");
    assert!(
        has(&lines, " 314 alice far ~far far.example * :Far Away"),
        "{lines:?}"
    );
    assert!(has(&lines, " 312 alice far hub2.testnet :"), "{lines:?}");
    // HIS_WHOIS_SERVERNAME names the hidden server.
    h.server.set_his(HisConfig::ircu("testnet"));
    assert!(has(&h.ask(a, "WHOWAS far"), " 312 alice far *.testnet :"));
}

// ---- ADMIN / INFO / TIME / HELP ----

#[test]
fn admin_shows_the_admin_block() {
    let mut cfg = open_cfg();
    cfg.admin = AdminInfo {
        location1: "Testnet hub 1".into(),
        location2: "Somewhere".into(),
        contact: "admin@testnet.example".into(),
    };
    let mut h = H::ready_with(cfg);
    let (a, _) = h.client(1, "alice");
    let want = vec![
        format!(":{S} 256 alice :Administrative info about {S}"),
        format!(":{S} 257 alice :Testnet hub 1"),
        format!(":{S} 258 alice :Somewhere"),
        format!(":{S} 259 alice :admin@testnet.example"),
    ];
    assert_eq!(h.ask(a, "ADMIN"), want);
    assert_eq!(h.ask(a, "ADMIN hub1.*"), want);
    assert_eq!(
        h.ask(a, "ADMIN hub2.testnet"),
        vec![format!(
            ":{S} 481 alice :Permission Denied: Insufficient privileges"
        )]
    );
}

#[test]
fn info_lists_the_text_and_dates() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let lines = h.ask(a, "INFO");
    assert_eq!(lines[0], format!(":{S} 371 alice :IRC --"));
    let n = lines.len();
    assert_eq!(n, crate::commands::info::INFO_TEXT.len() + 3);
    assert!(lines[n - 3].starts_with(&format!(
        ":{S} 371 alice :Birth Date: at startup, compile # ircu3-"
    )));
    assert_eq!(
        lines[n - 2],
        format!(":{S} 371 alice :On-line since Thu Jan  1 00:00:00 2026")
    );
    assert_eq!(lines[n - 1], format!(":{S} 374 alice :End of /INFO list."));
    assert_eq!(
        h.ask(a, &format!("INFO {S}")),
        vec![format!(
            ":{S} 481 alice :Permission Denied: Insufficient privileges"
        )]
    );
}

#[test]
fn time_answers_391_and_remote_forms_follow_his() {
    let mut h = H::ready_with(ServerConfig::new(S, "testnet"));
    let (a, _) = h.client(1, "alice");
    h.advance(h.now_ms + 3_000);
    let now = T0_SECS + h.now_ms / 1000;
    let want = vec![format!(
        ":{S} 391 alice {S} {now} 0 :Thursday January 1 2026 -- 00:00 +00:00"
    )];
    assert_eq!(h.ask(a, "TIME"), want);
    // HIS_REMOTE: any server form is operator-only.
    assert_eq!(
        h.ask(a, &format!("TIME {S}")),
        vec![format!(
            ":{S} 481 alice :Permission Denied: Insufficient privileges"
        )]
    );
    h.server.set_his(HisConfig::off("testnet"));
    assert_eq!(h.ask(a, &format!("TIME {S}")), want);
    assert_eq!(h.ask(a, "TIME alice"), want, "a nick names its server");
    assert_eq!(h.ask(a, "TIME hub*"), want);
    assert_eq!(
        h.ask(a, "TIME nowhere"),
        vec![format!(":{S} 402 alice nowhere :No such server")]
    );
}

#[test]
fn help_lists_the_commands() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let lines = h.ask(a, "HELP");
    assert_eq!(lines.len(), crate::commands::help::HELP_COMMANDS.len());
    assert_eq!(lines[0], format!(":{S} NOTICE alice :PRIVMSG"));
    assert!(lines.contains(&format!(":{S} NOTICE alice :WHOWAS")));
}

#[test]
fn whox_is_advertised() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert!(has(&h.ask(a, "VERSION"), " WHOX "));
}
