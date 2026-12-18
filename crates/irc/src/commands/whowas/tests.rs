//! `WHOWAS` tests, on the `query` harness ([`crate::commands::tests::query`]).

use crate::commands::tests::query::*;
use crate::config::HisConfig;
use ircu3_node::io::InjectOp;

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
            format!(":{S} 314 alice bob bob 192.0.2.2 * :Real bob"),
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

// ---- Hidden hosts (`whowas.c` `add_history` 275-276, `m_whowas.c` 138-147) ----

mod v6 {
    use crate::commands::tests::oper::{H, S, has, server_cfg};
    use crate::line::IrcLine;
    use crate::server::Asker;

    fn codes(lines: &[String]) -> Vec<&str> {
        lines.iter().filter_map(|l| l.split(' ').nth(1)).collect()
    }

    fn text(lines: &[IrcLine]) -> Vec<String> {
        lines
            .iter()
            .map(|l| String::from_utf8(l.format().expect("format")).expect("utf-8"))
            .collect()
    }

    /// The entry of a hidden user (`+x` with an account) keeps the hidden host for `314` and the real host for `338`,
    /// which operators alone get (`<user>@<realhost> <untracked>`, after `314`): after a nick change and a quit, and
    /// in the remote answer (`remote_report`, as the mesh and P10 queries run it).
    #[test]
    fn hidden_hosts_stay_hidden_and_operators_get_338() {
        let mut h = H::ready(server_cfg());
        let a = h.client(1, "alice");
        let b = h.client(2, "bob");
        let o = h.oper(3, "op");
        h.hide_host(b, "Bob");
        h.ask(b, "NICK robert");
        h.send(b, "QUIT :bye");
        h.advance(h.now_ms + 100);
        for nick in ["bob", "robert"] {
            let lines = h.ask(a, &format!("WHOWAS {nick}"));
            let user = format!(":{S} 314 alice {nick} bob Bob.users.undernet.org * :Real bob");
            assert!(has(&lines, &user), "{lines:?}");
            assert!(!has(&lines, "192.0.2.2"), "{lines:?}");
            assert_eq!(codes(&lines), ["314", "312", "369"], "{lines:?}");
            let lines = h.ask(o, &format!("WHOWAS {nick}"));
            let actually = format!(
                ":{S} 338 op {nick} bob@192.0.2.2 <untracked> :Actual user@host, Actual IP"
            );
            assert!(has(&lines, &actually), "{lines:?}");
            assert_eq!(codes(&lines), ["314", "338", "312", "369"], "{lines:?}");
        }
        let user = Asker {
            nick: "far".into(),
            session: None,
            oper: None,
            conn: None,
        };
        let lines = text(&crate::commands::whowas::remote_report(
            &h.server, &user, "bob", "1",
        ));
        assert!(
            has(&lines, " 314 far bob bob Bob.users.undernet.org "),
            "{lines:?}"
        );
        assert!(!has(&lines, "192.0.2.2"), "{lines:?}");
        let oper = Asker {
            oper: h.server.oper_of(o),
            ..user
        };
        let lines = text(&crate::commands::whowas::remote_report(
            &h.server, &oper, "bob", "1",
        ));
        assert!(
            has(&lines, " 338 far bob bob@192.0.2.2 <untracked> "),
            "{lines:?}"
        );
    }

    /// A user who is not hidden has no `338`, for operators either (`realhost` is only kept for `HasHiddenHost`).
    #[test]
    fn plain_users_have_no_338() {
        let mut h = H::ready(server_cfg());
        let o = h.oper(3, "op");
        let b = h.client(2, "bob");
        h.ask(b, "MODE bob +x");
        h.send(b, "QUIT :bye");
        h.advance(h.now_ms + 100);
        let lines = h.ask(o, "WHOWAS bob");
        assert!(
            has(&lines, " 314 op bob bob 192.0.2.2 * :Real bob"),
            "{lines:?}"
        );
        assert_eq!(codes(&lines), ["314", "312", "369"], "{lines:?}");
    }
}
