//! `WHO` tests, on the `query` harness ([`crate::commands::tests::query`]).

use crate::commands::tests::query::*;
use crate::config::ServerConfig;
use crate::server::ConnId;
use ircu3_core::event::{ChanFlag, ModeChange};
use ircu3_core::ids::SessionId;

#[test]
fn who_channel_lists_members_with_flags() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (_, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    h.away(sb, "gone");
    let mut lines = h.ask(a, "WHO #c");
    let end = lines.pop();
    lines.sort();
    assert_eq!(
        lines,
        vec![
            format!(":{S} 352 alice #c alice 192.0.2.1 {S} alice H@ :0 Real alice"),
            format!(":{S} 352 alice #c bob 192.0.2.2 {S} bob G :0 Real bob"),
        ]
    );
    assert_eq!(end, Some(format!(":{S} 315 alice #c :End of /WHO list.")));
}

#[test]
fn who_flags_follow_multi_prefix() {
    let mut h = H::ready();
    let (a, sa) = h.client_caps(1, "alice", Some("multi-prefix"));
    let (b, _) = h.client(2, "bob");
    h.join(sa, "#c");
    h.mode(
        sa,
        "#c",
        vec![ModeChange::Voice {
            target: sa,
            on: true,
        }],
    );
    let lines = h.ask(a, "WHO #c");
    assert!(has(&lines, " alice H@+ :0 "), "{lines:?}");
    let lines = h.ask(b, "WHO #c");
    assert!(has(&lines, " alice H@ :0 "), "{lines:?}");
}

#[test]
fn who_secret_channel_only_for_members() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    h.join(sa, "#s");
    h.flag(sa, "#s", ChanFlag::Secret);
    assert_eq!(
        h.ask(b, "WHO #s"),
        vec![format!(":{S} 315 bob #s :End of /WHO list.")]
    );
    assert_eq!(codes(&h.ask(a, "WHO #s")), vec!["352", "315"]);
}

#[test]
fn who_private_channel_lists_visible_members_to_outsiders() {
    // IRCu's SEE_CHANNEL only checks +s.
    let mut h = H::ready();
    let (_, sa) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    h.join(sa, "#p");
    h.flag(sa, "#p", ChanFlag::Private);
    let lines = h.ask(b, "WHO #p");
    assert!(has(&lines, " 352 bob #p alice "), "{lines:?}");
}

#[test]
fn who_channel_hides_invisible_members_from_outsiders() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (c, sc) = h.client(3, "carol");
    let (d, _) = h.client(4, "dave");
    h.join(sa, "#c");
    h.join(sc, "#c");
    h.invisible(c);
    let lines = h.ask(d, "WHO #c");
    assert!(has(&lines, " alice "), "{lines:?}");
    assert!(!has(&lines, " carol "), "{lines:?}");
    let lines = h.ask(a, "WHO #c");
    assert!(has(&lines, " carol "), "member sees all: {lines:?}");
    let lines = h.ask(c, "WHO #c");
    assert!(has(&lines, " carol "), "self: {lines:?}");
}

#[test]
fn who_nick_shows_a_public_channel_or_star() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    let (_, sb) = h.client(2, "bob");
    assert_eq!(
        h.ask(a, "WHO bob"),
        vec![
            format!(":{S} 352 alice * bob 192.0.2.2 {S} bob H :0 Real bob"),
            format!(":{S} 315 alice bob :End of /WHO list."),
        ]
    );
    h.join(sb, "#s");
    h.flag(sb, "#s", ChanFlag::Secret);
    h.join(sb, "#pub");
    let lines = h.ask(a, "WHO BOB");
    assert!(has(&lines, " 352 alice #pub bob "), "{lines:?}");
    assert!(has(&lines, " 315 alice BOB "), "{lines:?}");
}

#[test]
fn who_mask_matches_nick_user_host_and_server() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    h.client(2, "bob");
    h.register(SessionId(50), "zed", None);
    let nicks = |lines: &[String]| -> Vec<String> {
        let mut n: Vec<String> = lines
            .iter()
            .filter(|l| l.contains(" 352 "))
            .filter_map(|l| l.split(' ').nth(7).map(str::to_string))
            .collect();
        n.sort();
        n
    };
    assert_eq!(nicks(&h.ask(a, "WHO b*")), vec!["bob"]);
    assert_eq!(nicks(&h.ask(a, "WHO *.EXAMPLE")), vec!["zed"]);
    assert_eq!(nicks(&h.ask(a, "WHO al*")), vec!["alice"]);
    assert_eq!(nicks(&h.ask(a, "WHO hub1.*")), vec!["alice", "bob", "zed"]);
    assert_eq!(nicks(&h.ask(a, "WHO nomatch*")), Vec::<String>::new());
    let lines = h.ask(a, "WHO *.EXAMPLE");
    assert!(has(&lines, " 315 alice *.EXAMPLE :End of /WHO list."));
}

#[test]
fn who_without_mask_lists_visible_users_and_hides_invisible_strangers() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, _) = h.client(2, "bob");
    let (c, sc) = h.client(3, "carol");
    h.invisible(b);
    h.invisible(c);
    h.join(sa, "#c");
    h.join(sc, "#c");
    for query in ["WHO", "WHO *", "WHO 0"] {
        let lines = h.ask(a, query);
        assert!(has(&lines, " alice H"), "{query}: {lines:?}");
        assert!(!has(&lines, " bob "), "{query}: {lines:?}");
        assert!(
            has(&lines, " 352 alice #c carol "),
            "shares #c: {query}: {lines:?}"
        );
        assert_eq!(
            lines.last().expect("315"),
            &format!(":{S} 315 alice * :End of /WHO list.")
        );
        assert_eq!(lines.len(), 3, "each user once: {lines:?}");
    }
    // Invisible users see themselves.
    assert!(has(&h.ask(b, "WHO"), " bob "));
}

#[test]
fn who_list_shows_each_user_once() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    h.join(sa, "#c");
    h.join(sa, "#d");
    let lines = h.ask(a, "WHO #c,#d,alice");
    assert_eq!(codes(&lines), vec!["352", "315"], "{lines:?}");
    assert!(has(&lines, " 315 alice #c,#d,alice "));
}

#[test]
fn who_flags_mark_tls_clients_with_z() {
    let mut h = H::ready();
    let (a, sa) = h.client_tls(1, "alice");
    let (_, sb) = h.client(2, "bob");
    h.join(sa, "#c");
    h.join(sb, "#c");
    let lines = h.ask(a, "WHO #c");
    assert!(has(&lines, " alice H@z :0 "), "{lines:?}");
    assert!(has(&lines, " bob H :0 "), "{lines:?}");
    let lines = h.ask(a, "WHO alice");
    assert!(has(&lines, " alice H@z :0 "), "{lines:?}");
}

#[test]
fn who_output_is_capped_with_416() {
    // IRCu: a budget of 2048 / (7 + 4) = 186, spent while it is not negative: 187 replies at most, and 416 once a
    // reply was refused or the budget hit exactly -1.
    let (mut h, a, _) = crowd(200);
    let lines = h.ask(a, "WHO");
    assert_eq!(count(&lines, "352"), 187);
    let tail = &lines[lines.len() - 2..];
    assert_eq!(
        tail,
        [
            format!(":{S} 416 alice * :Too many lines in the output, restrict your query"),
            format!(":{S} 315 alice * :End of /WHO list."),
        ]
    );
    let lines = h.ask(a, "WHO u*");
    assert_eq!(count(&lines, "352"), 187);
    assert!(has(&lines, " 416 alice u* :Too many lines"), "mask echoed");
}

#[test]
fn who_output_at_the_budget_edge() {
    let (mut h, a, _) = crowd(185);
    let lines = h.ask(a, "WHO");
    assert_eq!(count(&lines, "352"), 186);
    assert_eq!(count(&lines, "416"), 0);
    // As IRCu, exactly 187 replies spend the budget to -1: 416 although nothing was left out.
    let (mut h, a, _) = crowd(186);
    let lines = h.ask(a, "WHO");
    assert_eq!(count(&lines, "352"), 187);
    assert_eq!(count(&lines, "416"), 1);
}

#[test]
fn who_own_channel_is_not_capped() {
    let (mut h, a, sa) = crowd(200);
    h.join(sa, "#big");
    for i in 0..200 {
        h.join(SessionId(1_000 + i), "#big");
    }
    let lines = h.ask(a, "WHO #big");
    assert_eq!(count(&lines, "352"), 201);
    assert_eq!(count(&lines, "416"), 0);
    // An outsider's listing of the same channel is capped.
    let (b, _) = h.client(2, "bob");
    let lines = h.ask(b, "WHO #big");
    assert_eq!(count(&lines, "352"), 187);
    assert_eq!(count(&lines, "416"), 1);
}

#[test]
fn who_realname_selector() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    h.client(2, "bob");
    // Without the `r` selector the realname is not matched.
    let lines = h.ask(a, "WHO *bob");
    assert_eq!(codes(&lines), vec!["352", "315"], "nick match: {lines:?}");
    let lines = h.ask(a, "WHO Real*");
    assert_eq!(codes(&lines), vec!["315"], "{lines:?}");
    let lines = h.ask(a, "WHO Real*b* r");
    assert!(has(&lines, " bob H :0 Real bob"), "{lines:?}");
    assert_eq!(codes(&lines), vec!["352", "315"]);
}

#[test]
fn who_hides_split_users() {
    let (mut h, _p, a, _) = with_peer();
    let lines = h.ask(a, "WHO #c");
    assert!(
        has(&lines, " 352 alice #c ~far far.example hub2.testnet far H "),
        "remote and visible: {lines:?}"
    );
    assert!(has(&lines, " far H :1 Far Away"), "hops 1: {lines:?}");
    split(&mut h);
    for query in ["WHO #c", "WHO far", "WHO", "WHO *.example"] {
        let lines = h.ask(a, query);
        assert!(
            !lines
                .iter()
                .any(|l| l.contains(" 352 ") && l.contains("far")),
            "{query}: {lines:?}"
        );
        assert_eq!(codes(&lines).last().map(String::as_str), Some("315"));
    }
}

#[test]
fn who_account_and_nick_selectors() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    h.register(SessionId(50), "zed", Some("Acct1"));
    assert_eq!(codes(&h.ask(a, "WHO acct1")), vec!["315"]);
    let lines = h.ask(a, "WHO ACCT* a");
    assert_eq!(codes(&lines), vec!["352", "315"], "{lines:?}");
    assert!(has(&lines, " zed H :0 Real zed"));
    // `n` alone: the host no longer matches.
    assert_eq!(codes(&h.ask(a, "WHO zed.example n")), vec!["315"]);
    assert_eq!(codes(&h.ask(a, "WHO zed.example h")), vec!["352", "315"]);
}

#[test]
fn his_who_hides_server_and_hop_count() {
    let (mut h, _p, a, _) = with_peer_hidden();
    let lines = h.ask(a, "WHO #c");
    assert!(
        has(
            &lines,
            " 352 alice #c ~far far.example *.testnet far H :3 Far Away"
        ),
        "{lines:?}"
    );
    assert!(
        has(
            &lines,
            " 352 alice #c alice 192.0.2.1 *.testnet alice H@ :0 Real alice"
        ),
        "self: {lines:?}"
    );
    // The `s` selector is ignored: nothing is left to match on.
    let lines = h.ask(a, "WHO hub2* s");
    assert_eq!(codes(&lines), vec!["315"], "{lines:?}");
    let lines = h.ask(a, "WHO *.testnet");
    assert_eq!(codes(&lines), vec!["315"], "{lines:?}");
}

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
        ("u", "alice"),
        ("i", "192.0.2.1"),
        ("h", "192.0.2.1"),
        ("s", S),
        ("n", "alice"),
        ("f", "H@z"),
        ("d", "0"),
        ("l", "7"),
        ("a", "0"),
        // `whocmds.c` 91-97: a user listed by nick has a channel only with no fields or `c` or `f` among them, so
        // `%o` alone is `n/a` (with them, a channel operator's oplevel: `MAXOPLEVEL`, 999, without OPLEVELS).
        ("o", "n/a"),
        ("r", ":Real alice"),
    ];
    for (f, want) in table {
        assert_eq!(field(&mut h, f), want, "field {f}");
    }
    let all = "0 #c alice 192.0.2.1 192.0.2.1 hub1.testnet alice H@z 0 7 0 999 :Real alice";
    assert_eq!(field(&mut h, "tcuihsnfdlaor"), all);
    assert_eq!(field(&mut h, "ROALDFNSHIUCT"), all);
    // The query type: up to three digits after the `,`.
    assert_eq!(field(&mut h, "tn,4567"), "456 alice");
    assert_eq!(field(&mut h, "tn,x"), "0 alice");
    // bob is no channel operator of `#c`.
    let lines = h.ask(a, "WHO bob %no");
    assert_eq!(lines[0], format!(":{S} 354 alice bob n/a"), "{lines:?}");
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

// ---- Replicated IP and user modes, on the `oper` harness ----

mod v6 {
    use crate::commands::tests::oper::{H, has, server_cfg};
    use crate::server::{ConnId, ServerInput};
    use ircu3_node::io::{InjectOp, Input, RequestId};

    /// Log `conn`'s user in to `account` (`UserAccount`, as SASL after registration does).
    fn login(h: &mut H, conn: ConnId, account: &str) {
        let session = h.server.session_of(conn).expect("registered");
        h.input(ServerInput::Node(Input::Inject {
            request: RequestId(1 << 41 | session.0 as u64),
            op: InjectOp::Account {
                session,
                account: account.into(),
                id: 0,
                flags: None,
            },
        }));
        h.take(conn);
    }

    /// `whocmds.c` 130-137 and `m_who.c` 421-427: `%i` is the user's IP, `HIDDEN_IP` for a hidden host (`+x` with an
    /// account) unless the asker is an operator; `%h` and the `h` selector show and match the displayed host, an
    /// operator's also the real one; the `i` selector skips a hidden user for others.
    #[test]
    fn whox_ip_and_host_follow_host_hiding() {
        let mut h = H::ready(server_cfg());
        let a = h.client(1, "alice");
        let b = h.client(2, "bob");
        let o = h.oper(3, "op");
        assert!(has(
            &h.ask(a, "WHO bob %nih"),
            " 354 alice 192.0.2.2 192.0.2.2 bob"
        ));
        login(&mut h, b, "Bob");
        h.ask(b, "MODE bob +x");
        let lines = h.ask(a, "WHO bob %nih");
        assert!(
            has(&lines, " 354 alice 127.0.0.1 Bob.users.undernet.org bob"),
            "{lines:?}"
        );
        let lines = h.ask(o, "WHO bob %nih");
        assert!(
            has(&lines, " 354 op 192.0.2.2 Bob.users.undernet.org bob"),
            "{lines:?}"
        );
        let lines = h.ask(a, "WHO bob");
        assert!(
            has(&lines, " 352 alice * bob Bob.users.undernet.org "),
            "{lines:?}"
        );
        // Selectors: the real host and IP match for an operator only.
        assert!(!has(&h.ask(a, "WHO 192.0.2.2 h"), " 352 "));
        assert!(has(&h.ask(o, "WHO 192.0.2.2 h"), " 352 op * bob "));
        assert!(!has(&h.ask(a, "WHO 192.0.2.2 i"), " 352 "));
        assert!(has(&h.ask(o, "WHO 192.0.2.2 i"), " 352 op * bob "));
        assert!(has(
            &h.ask(a, "WHO *.users.undernet.org h"),
            " 352 alice * bob "
        ));
    }

    /// ircu2 PR #98: an operator holding `WHOX` sees with `e` the real host in the host field (`352` and `%h`), and the
    /// query is logged as `x` is; for anyone else, `e` is ignored.
    #[test]
    fn who_e_shows_the_real_host_to_operators() {
        let mut h = H::ready(server_cfg());
        let a = h.client(1, "alice");
        let b = h.client(2, "bob");
        let o = h.oper(3, "op");
        login(&mut h, b, "Bob");
        h.ask(b, "MODE bob +x");
        let hidden = "Bob.users.undernet.org";
        let lines = h.ask(o, "WHO bob e");
        assert!(has(&lines, " 352 op * bob 192.0.2.2 "), "{lines:?}");
        let lines = h.ask(o, "WHO bob e%nuh");
        assert!(has(&lines, " 354 op bob 192.0.2.2 bob"), "{lines:?}");
        assert_eq!(
            h.logs,
            [
                "op!op@192.0.2.3 WHO bob e".to_string(),
                "op!op@192.0.2.3 WHO bob e%nuh".to_string(),
            ]
        );
        // Without `e`, an operator sees the displayed host, and nothing is logged.
        assert!(has(&h.ask(o, "WHO bob %h"), &format!(" 354 op {hidden}")));
        // Not an operator: ignored.
        assert!(has(
            &h.ask(a, "WHO bob e%h"),
            &format!(" 354 alice {hidden}")
        ));
        assert_eq!(h.logs.len(), 2);
        // `x` is logged too.
        h.ask(o, "WHO * x");
        assert_eq!(
            h.logs.last().map(String::as_str),
            Some("op!op@192.0.2.3 WHO * x")
        );
    }

    /// `whocmds.c` 227-237: `%l` is a local user's idle time when `HIS_WHO_SERVERNAME` lets it through (to oneself
    /// or an operator here) and the user has no `+I` (or is the asker, or the asker an operator).
    #[test]
    fn whox_idle_follows_his_and_plus_i() {
        let mut h = H::ready(server_cfg());
        let a = h.client(1, "alice");
        let b = h.client(2, "bob");
        let o = h.oper(3, "op");
        h.advance(h.now_ms + 5_000);
        assert!(has(&h.ask(a, "WHO bob %nl"), " 354 alice bob 0"), "HIS");
        assert!(has(&h.ask(o, "WHO bob %nl"), " 354 op bob 5"));
        assert!(has(&h.ask(b, "WHO bob %nl"), " 354 bob bob 5"));
        h.ask(b, "MODE bob +I");
        assert!(has(&h.ask(o, "WHO bob %nl"), " 354 op bob 5"), "operator");
        assert!(has(&h.ask(b, "WHO bob %nl"), " 354 bob bob 5"), "oneself");
        h.server.set_his(crate::config::HisConfig::off("testnet"));
        assert!(has(&h.ask(a, "WHO bob %nl"), " 354 alice bob 0"), "+I");
    }
}

// ---- Selectors `o`, `d`, `x` and operator privileges, on the `oper` harness ----

mod selectors {
    use crate::commands::tests::oper::{H, S, has, server_cfg};
    use crate::server::ConnId;

    /// The nicks of the `352` replies, sorted.
    fn nicks(lines: &[String]) -> Vec<String> {
        let mut n: Vec<String> = lines
            .iter()
            .filter(|l| l.contains(" 352 "))
            .filter_map(|l| l.split(' ').nth(7).map(str::to_string))
            .collect();
        n.sort();
        n
    }

    /// A client that opered as `helper` (no `UNLIMIT_QUERY`, `SEE_CHAN` or `LIST_CHAN`).
    pub(crate) fn helper(h: &mut H, id: u64, nick: &str) -> ConnId {
        let conn = h.client(id, nick);
        assert!(has(&h.ask(conn, "OPER helper secret"), " 381 "));
        conn
    }

    /// `m_who.c` 152-155, 321, 368, 435: `o` keeps the users the asker sees as operators (`SeeOper`), in every pass.
    #[test]
    fn who_oper_selector_lists_operators() {
        let mut h = H::ready(server_cfg());
        let a = h.client(1, "alice");
        let o = h.oper(2, "op");
        h.client(3, "bob");
        h.ask(a, "JOIN #c");
        h.ask(o, "JOIN #c");
        assert_eq!(nicks(&h.ask(a, "WHO #c o")), vec!["op"]);
        assert_eq!(nicks(&h.ask(a, "WHO * o")), vec!["op"]);
        assert_eq!(nicks(&h.ask(a, "WHO al* o")), Vec::<String>::new());
        assert_eq!(nicks(&h.ask(a, "WHO op,bob o")), vec!["op"]);
        assert_eq!(nicks(&h.ask(a, "WHO *")), vec!["alice", "bob", "op"]);
    }

    /// `m_who.c` 330-340 and `whocmds.c` 190-199: listing the channel, a delayed (`+D`) member is listed only with the
    /// `d` selector (or to itself), flagged `<`.
    #[test]
    fn who_hides_delayed_members_without_d() {
        let mut h = H::ready(server_cfg());
        let a = h.client(1, "alice");
        let b = h.client(2, "bob");
        let c = h.client(3, "carol");
        h.ask(a, "JOIN #d");
        h.ask(a, "MODE #d +D");
        h.ask(b, "JOIN #d");
        assert_eq!(nicks(&h.ask(a, "WHO #d")), vec!["alice"]);
        let lines = h.ask(a, "WHO #d d");
        assert_eq!(nicks(&lines), vec!["alice", "bob"]);
        assert!(has(&lines, " 352 alice #d bob 192.0.2.2 "), "{lines:?}");
        assert!(has(&lines, " bob H< :3 "), "{lines:?}");
        assert!(has(&h.ask(a, "WHO #d d%nf"), " 354 alice bob H<"));
        // The member itself is listed with its flag.
        let lines = h.ask(b, "WHO #d");
        assert_eq!(nicks(&lines), vec!["alice", "bob"]);
        assert!(has(&lines, " 352 bob #d bob 192.0.2.2 "), "{lines:?}");
        assert!(has(&lines, " bob H< :0 "), "{lines:?}");
        // Listed by nick, its first public channel is the delayed one (`whocmds.c` 91-97 skips only zombies); a mask
        // lists it to the other members (`m_who.c` 392-433 goes through every member of the asker's channels).
        let lines = h.ask(c, "WHO bob");
        assert!(has(&lines, " 352 carol #d bob "), "{lines:?}");
        assert!(has(&lines, " bob H< :3 "), "{lines:?}");
        assert!(has(&h.ask(c, "WHO bob %cnf"), " 354 carol #d bob H<"));
        let lines = h.ask(a, "WHO b*");
        assert!(has(&lines, " 352 alice #d bob "), "{lines:?}");
        assert!(has(&lines, " bob H< :3 "), "{lines:?}");
        // Revealed by a message, the member is listed as any other.
        h.ask(b, "PRIVMSG #d :hi");
        let lines = h.ask(a, "WHO #d");
        assert_eq!(nicks(&lines), vec!["alice", "bob"]);
        assert!(has(&lines, " bob H :3 "), "{lines:?}");
    }

    /// `whocmds.h` `SEE_USER`: with `x` (an operator holding `WHOX`), `SHOW_INVIS` reveals this server's `+i` users
    /// and `SHOW_ALL_INVIS` every `+i` user; without `x`, `+i` strangers stay hidden.
    #[test]
    fn who_x_shows_invisible_users_to_operators() {
        let mut h = H::ready(server_cfg());
        let a = h.client(1, "alice");
        let o = h.oper(2, "op");
        let u = h.client(3, "user");
        h.ask(a, "MODE alice +i");
        assert_eq!(nicks(&h.ask(o, "WHO *")), vec!["op", "user"]);
        assert_eq!(nicks(&h.ask(o, "WHO * x")), vec!["alice", "op", "user"]);
        assert_eq!(
            nicks(&h.ask(u, "WHO * x")),
            vec!["op", "user"],
            "no operator"
        );
        let hp = helper(&mut h, 4, "help");
        assert_eq!(
            nicks(&h.ask(hp, "WHO * x")),
            vec!["alice", "help", "op", "user"]
        );
        // A channel listed by an outsider.
        h.ask(a, "JOIN #c");
        assert_eq!(nicks(&h.ask(o, "WHO #c")), Vec::<String>::new());
        assert_eq!(nicks(&h.ask(o, "WHO #c x")), vec!["alice"]);
    }

    /// `whocmds.h` `SEE_CHANNEL`: with `x`, `SEE_CHAN` lists a `+s` channel's members to an operator outside it.
    #[test]
    fn who_x_lists_secret_channels_with_see_chan() {
        let mut h = H::ready(server_cfg());
        let a = h.client(1, "alice");
        let o = h.oper(2, "op");
        let hp = helper(&mut h, 3, "help");
        h.ask(a, "JOIN #s");
        h.ask(a, "MODE #s +s");
        assert_eq!(nicks(&h.ask(o, "WHO #s")), Vec::<String>::new());
        assert_eq!(nicks(&h.ask(o, "WHO #s x")), vec!["alice"]);
        assert_eq!(nicks(&h.ask(hp, "WHO #s x")), Vec::<String>::new());
    }

    /// `whocmds.h` `SHOW_MORE`: `UNLIMIT_QUERY` lifts the output budget (and so `416`).
    #[test]
    fn who_budget_is_lifted_by_unlimit_query() {
        let mut h = H::ready(server_cfg());
        let o = h.oper(1, "op");
        let hp = helper(&mut h, 2, "help");
        for i in 3..12 {
            h.client(i, &format!("u{i}"));
        }
        // 480 field letters: a budget of 2048 / 484 = 4, so five replies.
        let query = format!("WHO * %n{}", "z".repeat(479));
        let lines = h.ask(hp, &query);
        assert_eq!(lines.iter().filter(|l| l.contains(" 354 ")).count(), 5);
        assert!(has(&lines, " 416 help "), "{lines:?}");
        let lines = h.ask(o, &query);
        assert_eq!(lines.iter().filter(|l| l.contains(" 354 ")).count(), 11);
        assert!(!has(&lines, " 416 "), "{lines:?}");
        assert!(has(&lines, &format!(":{S} 315 op * ")), "{lines:?}");
    }
}

/// `whocmds.c` 91-97: without a shared channel to report, `do_who` looks for one only when the reply shows it (the
/// default reply, `%c` or `%f`); otherwise the oplevel field has no channel and is `n/a`.
#[test]
fn whox_oplevel_of_a_user_by_nick_needs_the_channel_or_flags_field() {
    let (mut h, a, _) = whox_pair(open_cfg());
    let reply = |h: &mut H, q: &str| -> String {
        let lines = h.ask(a, q);
        assert_eq!(codes(&lines), vec!["354", "315"], "{q}: {lines:?}");
        lines[0]
            .strip_prefix(&format!(":{S} 354 alice "))
            .expect("354")
            .to_string()
    };
    assert_eq!(reply(&mut h, "WHO alice %no"), "alice n/a");
    assert_eq!(reply(&mut h, "WHO alice %tnao,5"), "5 alice 0 n/a");
    assert_eq!(reply(&mut h, "WHO alice %co"), "#c 999");
    assert_eq!(reply(&mut h, "WHO alice %fo"), "H@z 999");
    // Listed by channel, the channel is the one asked for.
    let lines = h.ask(a, "WHO #c %no");
    assert!(
        has(&lines, &format!(":{S} 354 alice alice 999")),
        "{lines:?}"
    );
}

/// `whocmds.c` 91-92: a channel service (`+k`) listed without a shared channel shows none: `*`, and no channel
/// status in its flags. Listed by channel it shows that channel as anyone does.
#[test]
fn who_channel_service_by_nick_shows_no_channel() {
    use ircu3_core::event::{Payload, UserModeChange};
    let (mut h, mut p, a, _) = with_peer();
    p.event(
        &mut h,
        Payload::UserMode {
            session: FAR,
            changes: vec![UserModeChange::ChServ { on: true }],
        },
    );
    p.live_until(&mut h, 800);
    assert!(h.server.state().users[&FAR].umodes.chserv);
    let lines = h.ask(a, "WHO far");
    assert!(
        has(
            &lines,
            &format!(":{S} 352 alice * ~far far.example hub2.testnet far H :1 Far Away")
        ),
        "{lines:?}"
    );
    let lines = h.ask(a, "WHO far %cnf");
    assert_eq!(lines[0], format!(":{S} 354 alice * far H"), "{lines:?}");
    let lines = h.ask(a, "WHO #c %cnf");
    assert!(
        has(&lines, &format!(":{S} 354 alice #c far H")),
        "{lines:?}"
    );
}
