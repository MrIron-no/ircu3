//! `WHOIS` tests, on the `query` harness ([`crate::commands::tests::query`]).

use crate::commands::tests::query::*;
use crate::config::ServerConfig;
use ircu3_core::event::{ChanFlag, ModeChange, UserModeChange};
use ircu3_core::ids::SessionId;
use ircu3_node::io::InjectOp;

#[test]
fn whois_shows_user_channels_server_away_and_account() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let acct = SessionId(50);
    h.register(acct, "acct", Some("Account1"));
    h.join(sa, "#c");
    h.join(acct, "#c");
    h.join(acct, "#d");
    h.mode(
        sa,
        "#c",
        vec![ModeChange::Voice {
            target: acct,
            on: true,
        }],
    );
    h.away(acct, "out to lunch");
    let lines = h.ask(a, "WHOIS acct");
    assert_eq!(
        lines,
        vec![
            format!(":{S} 311 alice acct ~acct acct.example * :Real acct"),
            format!(":{S} 319 alice acct :+#c @#d "),
            format!(":{S} 312 alice acct {S} :ircu3 mesh server"),
            format!(":{S} 301 alice acct :out to lunch"),
            format!(":{S} 330 alice acct Account1 :is logged in as"),
            format!(":{S} 318 alice acct :End of /WHOIS list."),
        ]
    );
}

#[test]
fn whois_minimal_user_has_no_optional_lines() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    h.client(2, "bob");
    let lines = h.ask(a, "WHOIS BOB");
    // bob is this server's client: `317` (HIS_WHOIS_IDLETIME is off here).
    assert_eq!(codes(&lines), vec!["311", "312", "317", "318"], "{lines:?}");
    assert!(has(&lines, " 311 alice bob bob 192.0.2.2 * :Real bob"));
    assert!(has(&lines, " 318 alice BOB :End of /WHOIS list."));
}

#[test]
fn whois_hides_secret_and_private_channels_from_outsiders() {
    let mut h = H::ready();
    let (a, sa) = h.client(1, "alice");
    let (b, sb) = h.client(2, "bob");
    h.join(sb, "#s");
    h.flag(sb, "#s", ChanFlag::Secret);
    h.join(sb, "#p");
    h.flag(sb, "#p", ChanFlag::Private);
    h.join(sb, "#pub");
    let lines = h.ask(a, "WHOIS bob");
    assert!(has(&lines, " 319 alice bob :@#pub "), "{lines:?}");
    h.join(sa, "#s");
    let lines = h.ask(a, "WHOIS bob");
    assert!(has(&lines, "@#s "), "shared: {lines:?}");
    assert!(!has(&lines, "#p "), "{lines:?}");
    // The user sees all of their own channels.
    let lines = h.ask(b, "WHOIS bob");
    assert!(has(&lines, "#p ") && has(&lines, "#s "), "{lines:?}");
}

#[test]
fn whois_unknown_nick_is_401() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        h.ask(a, "WHOIS nobody"),
        vec![
            format!(":{S} 401 alice nobody :No such nick"),
            format!(":{S} 318 alice nobody :End of /WHOIS list."),
        ]
    );
}

#[test]
fn whois_several_nicks() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    h.client(2, "bob");
    let lines = h.ask(a, "WHOIS bob,nobody,alice");
    assert_eq!(
        codes(&lines),
        vec!["311", "312", "317", "401", "311", "312", "317", "318"],
        "{lines:?}"
    );
    assert!(has(&lines, " 318 alice bob,nobody,alice :"));
}

#[test]
fn whois_server_form_uses_the_second_parameter() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    h.client(2, "bob");
    let lines = h.ask(a, "WHOIS bob bob");
    assert_eq!(codes(&lines), vec!["311", "312", "317", "318"], "{lines:?}");
    let lines = h.ask(a, &format!("WHOIS {S} bob"));
    assert_eq!(codes(&lines), vec!["311", "312", "317", "318"], "{lines:?}");
    // A target that is neither a user nor a server: IRCu's `hunt_server` answers `402` and nothing else.
    assert_eq!(
        h.ask(a, "WHOIS nowhere.example bob"),
        vec![format!(":{S} 402 alice nowhere.example :No such server")]
    );
}

#[test]
fn whois_without_nick_is_431() {
    let mut h = H::ready();
    let (a, _) = h.client(1, "alice");
    assert_eq!(
        h.ask(a, "WHOIS"),
        vec![format!(":{S} 431 alice :No nickname given")]
    );
}

#[test]
fn whois_remote_user_names_its_server_and_split_is_401() {
    let (mut h, _p, a, _) = with_peer();
    let lines = h.ask(a, "WHOIS far");
    assert!(
        has(&lines, " 311 alice far ~far far.example * :Far Away"),
        "{lines:?}"
    );
    assert!(has(&lines, " 319 alice far :#c "), "{lines:?}");
    assert!(has(&lines, " 312 alice far hub2.testnet :"), "{lines:?}");
    split(&mut h);
    assert_eq!(
        h.ask(a, "WHOIS far"),
        vec![
            format!(":{S} 401 alice far :No such nick"),
            format!(":{S} 318 alice far :End of /WHOIS list."),
        ]
    );
}

#[test]
fn his_whois_names_the_hidden_server_for_others_only() {
    let (mut h, _p, a, _) = with_peer_hidden();
    let lines = h.ask(a, "WHOIS far");
    assert!(
        has(
            &lines,
            &format!(":{S} 312 alice far *.testnet :The testnet Underworld")
        ),
        "{lines:?}"
    );
    let lines = h.ask(a, "WHOIS alice");
    assert!(
        has(
            &lines,
            &format!(":{S} 312 alice alice {S} :ircu3 mesh server")
        ),
        "self: {lines:?}"
    );
}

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

/// The signon time is the replicated connect time (`User::connected_ms`, whole seconds, truncated), the value the P10
/// gateway's `N` line carries: never recomputed from the server's own clocks, so every query, whichever server answers
/// it, shows the same value.
#[test]
fn whois_signon_is_the_replicated_connect_time() {
    use crate::server::{ConnId, PeerInfo, ServerInput};
    let mut h = H::ready_with(ServerConfig::new(S, "testnet"));
    h.advance(1_900);
    let conn = ConnId(1);
    h.input(ServerInput::ClientOpen {
        conn,
        peer: PeerInfo {
            ip: "192.0.2.1".into(),
            ..PeerInfo::default()
        },
    });
    // The connection opens in one second, registers in the next.
    h.advance(2_100);
    h.send(conn, "NICK alice");
    h.send(conn, "USER alice 0 * :Real alice");
    let sid = h.server.session_of(conn).expect("registered");
    let connected_ms = h.server.state().users[&sid].connected_ms;
    assert_eq!(connected_ms, T0 + 2_100);
    let signon = connected_ms / 1000;
    for at in [2_600, 3_050, 7_999] {
        h.advance(at);
        let lines = h.ask(conn, "WHOIS alice");
        assert!(
            lines.iter().any(|l| l.contains(&format!(
                " 317 alice alice {} {signon} :seconds idle, signon time",
                at / 1000 - 2
            ))),
            "{lines:?}"
        );
    }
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

// ---- `do_whois` with replicated user modes, on the `oper` harness ----

mod v6 {
    use crate::commands::tests::oper::{H, S, has, server_cfg};
    use crate::server::{ConnId, ServerInput};
    use ircu3_node::io::{InjectOp, Input, RequestId};

    fn ready() -> H {
        H::ready(server_cfg())
    }

    fn codes(lines: &[String]) -> Vec<&str> {
        lines.iter().filter_map(|l| l.split(' ').nth(1)).collect()
    }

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

    /// `m_whois.c` 245-249: `+I` hides `317` even in the two-parameter form, except from the user itself and
    /// operators; `HIS_WHOIS_IDLETIME` still keeps it from the one-parameter form.
    #[test]
    fn plus_i_hides_idle_time_but_not_from_oneself_or_operators() {
        let mut h = ready();
        let a = h.client(1, "alice");
        let b = h.client(2, "bob");
        let o = h.oper(3, "op");
        assert!(has(&h.ask(a, "WHOIS bob bob"), " 317 alice bob "));
        assert!(!has(&h.ask(a, "WHOIS bob"), " 317 "), "HIS_WHOIS_IDLETIME");
        h.ask(b, "MODE bob +I");
        assert!(!has(&h.ask(a, "WHOIS bob bob"), " 317 "), "+I");
        assert!(has(&h.ask(b, "WHOIS bob"), " 317 bob bob "), "oneself");
        assert!(has(&h.ask(o, "WHOIS bob"), " 317 op bob "), "operator");
    }

    /// `m_whois.c` 232-238: a hidden host (`+x` with an account) shows in `311`; `338` gives the real user@host and IP
    /// to operators and the user itself only.
    #[test]
    fn hidden_host_shows_338_to_operators_and_oneself() {
        let mut h = ready();
        let a = h.client(1, "alice");
        let b = h.client(2, "bob");
        let o = h.oper(3, "op");
        login(&mut h, b, "Bob");
        h.ask(b, "MODE bob +x");
        let lines = h.ask(a, "WHOIS bob");
        let user = format!(":{S} 311 alice bob bob Bob.users.undernet.org * :Real bob");
        assert!(has(&lines, &user), "{lines:?}");
        assert!(!has(&lines, " 338 "), "{lines:?}");
        let actually = " 338 op bob bob@192.0.2.2 192.0.2.2 :Actual user@host, Actual IP";
        let lines = h.ask(o, "WHOIS bob");
        assert!(has(&lines, actually), "{lines:?}");
        // Order: 311 312 330 338 317 (operators see the idle time).
        assert_eq!(codes(&lines), ["311", "312", "330", "338", "317", "318"]);
        assert!(has(&h.ask(b, "WHOIS bob"), " 338 bob bob bob@192.0.2.2 "));
    }

    /// `m_whois.c` 172-187: `-` marks a deaf user's channels; `<` a delayed join, except about oneself.
    #[test]
    fn channel_prefixes_follow_do_whois() {
        let mut h = ready();
        let a = h.client(1, "alice");
        let b = h.client(2, "bob");
        h.ask(a, "JOIN #d");
        h.ask(a, "MODE #d +D");
        h.ask(b, "JOIN #d");
        h.ask(b, "JOIN #v");
        h.ask(b, "MODE bob +d");
        let lines = h.ask(a, "WHOIS bob");
        assert!(has(&lines, " 319 alice bob :-<#d -@#v"), "{lines:?}");
        let lines = h.ask(b, "WHOIS bob");
        assert!(has(&lines, " 319 bob bob :-#d -@#v"), "{lines:?}");
    }
}
