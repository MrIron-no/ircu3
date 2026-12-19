//! The IRCv3 draft's rules (`draft/hydra`, here `undernet.org/hydra`) that the other Hydra tests do not cover: the cap
//! only over TLS and with the standby limit as its value, the caps a session cannot drop, the account that cannot
//! change, operator status across a promotion, and `echo-message` on every connection of a session.

use super::*;

/// The `label` tag of a line, if any.
fn label_of(line: &str) -> Option<&str> {
    let tags = line.strip_prefix('@')?.split(' ').next()?;
    tags.split(';').find_map(|t| t.strip_prefix("label="))
}

#[test]
fn the_cap_is_offered_only_over_tls_with_the_standby_limit() {
    let mut m = Mesh::new(3);
    let c = m.open_tls(0, IP, false);
    m.send(c, "CAP LS 302\r\n");
    let lines = m.take(c);
    assert!(!has(&lines, "undernet.org/hydra"), "{lines:?}");
    m.send(c, &format!("CAP REQ :{HYDRA_CAPS}\r\n"));
    assert!(has(&m.take(c), " NAK "));
    // Registered on plaintext, its HYDRA commands fail NEED_CAPS, and an attach cannot even be asked.
    m.send(c, "NICK plain\r\nUSER p 0 * :p\r\nCAP END\r\n");
    m.take(c);
    m.send(c, "HYDRA LIST\r\n");
    assert!(has(&m.take(c), "FAIL HYDRA NEED_CAPS"));
    let c = m.open(0, IP);
    m.send(c, "CAP LS 302\r\n");
    let lines = m.take(c);
    assert!(has(&lines, " undernet.org/hydra=standbys=3 "), "{lines:?}");
}

#[test]
fn session_connections_cannot_drop_the_required_caps() {
    let (mut m, alice, standby, _bob, _e) = setup();
    for conn in [alice, standby] {
        for req in ["-undernet.org/hydra", "-message-tags", "-echo-message"] {
            m.send(conn, &format!("CAP REQ :{req}\r\n"));
            let lines = m.take(conn);
            assert!(
                has(&lines, &format!("CAP alice NAK :{req}")),
                "{req}: {lines:?}"
            );
        }
        m.send(conn, "CAP REQ :-server-time\r\n");
        assert!(has(&m.take(conn), "CAP alice ACK :-server-time"));
    }
    // A connection outside a session may (with the caps but not logged in, it started none).
    let bob = m.open(2, "198.51.100.7");
    m.send(
        bob,
        &format!("CAP REQ :{HYDRA_CAPS}\r\nNICK carol\r\nUSER c 0 * :c\r\nCAP END\r\n"),
    );
    assert!(has(&m.take(bob), "FAIL HYDRA ACCOUNT_REQUIRED"));
    m.send(bob, "CAP REQ :-message-tags\r\n");
    assert!(has(&m.take(bob), "ACK :-message-tags"));
}

#[test]
fn the_account_of_a_session_cannot_change() {
    let (mut m, alice, standby, _bob, e) = setup();
    let b64 = BASE64.encode(format!("\0other\0{PASSWORD}"));
    m.send(
        alice,
        &format!("AUTHENTICATE PLAIN\r\nAUTHENTICATE {b64}\r\n"),
    );
    let lines = m.take(alice);
    assert!(has(&lines, " 907 alice "), "{lines:?}");
    m.send(standby, "AUTHENTICATE PLAIN\r\n");
    let lines = m.take(standby);
    assert!(has(&lines, "FAIL AUTHENTICATE NOT_PRIMARY"), "{lines:?}");
    let sid: SessionId = e.session.parse().expect("sid");
    for hub in 0..3 {
        assert_eq!(
            m.server(hub).state().users[&sid].account.as_deref(),
            Some("acct")
        );
    }
}

/// A promotion keeps operator status only if the new primary's connection matches the operator entry's address
/// restriction; otherwise the client is told `MODE <nick> -o`.
#[test]
fn a_promotion_drops_an_operator_whose_address_restriction_fails() {
    for (standby_ip, keeps) in [("203.0.113.77", false), (IP, true)] {
        let mut m = Mesh::with(3, |_, cfg| {
            cfg.hydra_ip_check = false;
            let mut here = oper_block("here", false);
            here.hosts = vec![format!("*@{IP}")];
            cfg.opers.push(here);
        });
        let alice = m.hydra_client(0, "alice", "acct");
        m.send(alice, "OPER here secret\r\n");
        m.run(50);
        assert!(m.server(0).is_oper(alice));
        let e = m.started(alice);
        m.run(100);
        let (standby, lines) = m.attach_from(1, standby_ip, "acct", &e.session, &e.token);
        assert!(has(&lines, "HYDRA STANDBY "), "{lines:?}");
        m.run(200);
        m.take(standby);
        m.drop_conn(alice);
        m.run(500);
        let lines = m.take(standby);
        assert!(has(&lines, "HYDRA PRIMARY "), "{lines:?}");
        assert_eq!(m.server(1).is_oper(standby), keeps, "{standby_ip}");
        assert_eq!(has(&lines, " MODE alice :-o"), !keeps, "{lines:?}");
    }
}

/// `echo-message` reaches every connection of the session that negotiated it, with the same `msgid`; only the
/// sending connection gets the `label`.
#[test]
fn echoes_reach_every_connection_with_one_msgid_and_the_label_only_on_the_sender() {
    let (mut m, alice, standby, bob, _e) = setup();
    for conn in [alice, standby] {
        m.send(conn, "CAP REQ :echo-message batch labeled-response\r\n");
        assert!(has(&m.take(conn), " ACK "));
    }
    m.send(alice, "@label=x1 PRIVMSG #c :echoed\r\n");
    m.run(100);
    let (a, s) = (m.take(alice), m.take(standby));
    let line_a = a
        .iter()
        .find(|l| l.contains("PRIVMSG #c :echoed"))
        .unwrap_or_else(|| panic!("{a:?}"));
    let line_s = s
        .iter()
        .find(|l| l.contains("PRIVMSG #c :echoed"))
        .unwrap_or_else(|| panic!("{s:?}"));
    assert_eq!(label_of(line_a), Some("x1"), "{line_a}");
    assert_eq!(label_of(line_s), None, "{line_s}");
    let id = msgid(&a, "PRIVMSG #c :echoed");
    assert!(id.is_some());
    assert_eq!(id, msgid(&s, "PRIVMSG #c :echoed"));
    assert!(has(&m.take(bob), "PRIVMSG #c :echoed"));
}

/// State changes shown to the connections of a session carry a message id, the same on every connection (whichever
/// server shows it), so the client applies each once; a client outside a Hydra session gets none.
#[test]
fn state_changes_carry_one_msgid_on_every_connection() {
    let (mut m, alice, standby, bob, _e) = setup();
    let watcher = m.plain(0, "198.51.100.8", "dave");
    m.send(watcher, "CAP REQ :message-tags\r\nJOIN #c\r\n");
    m.run(200);
    for c in [alice, standby, bob, watcher] {
        m.take(c);
    }
    m.send(bob, "TOPIC #c :changed\r\n");
    m.run(100);
    m.send(bob, "NICK robert\r\n");
    m.run(100);
    m.send(bob, "PART #c :bye\r\n");
    m.run(200);
    let (a, s, w) = (m.take(alice), m.take(standby), m.take(watcher));
    let mut ids = BTreeSet::new();
    for needle in [" TOPIC #c :changed", " NICK robert", " PART #c :bye"] {
        let id = msgid(&a, needle);
        assert!(
            id.as_deref().is_some_and(|i| i.starts_with('v')),
            "{needle}: {a:?}"
        );
        assert_eq!(id, msgid(&s, needle), "{needle}: {s:?}");
        assert!(ids.insert(id), "{needle}: distinct ids");
        assert!(has(&w, needle), "{needle}: {w:?}");
        assert_eq!(msgid(&w, needle), None, "{needle}: {w:?}");
    }
}

/// Changes that reach the standby's server in one read (its links lagged) and the primary's one by one are shown the
/// same on both connections, line for line and id for id: each change in turn, as ircu2 relays them.
#[test]
fn changes_in_one_read_show_the_same_lines_and_ids_as_one_by_one() {
    let (mut m, alice, standby, bob, _e) = setup();
    m.send(alice, "MODE #c +o bob\r\n");
    m.run(100);
    m.take(alice);
    m.take(standby);
    m.pause(2, 1);
    m.pause(0, 1);
    m.send(
        bob,
        "MODE #c +m\r\nMODE #c -m\r\nTOPIC #c :one\r\nTOPIC #c :two\r\nNICK robert\r\nPART #c :bye\r\n",
    );
    m.run(5);
    let standby_server = m.server(1).state().clone();
    m.resume_in_one_read(2, 1);
    m.resume(0, 1);
    m.run(200);
    assert!(
        standby_server.users.values().any(|u| u.nick == "bob"),
        "the standby's server took the changes in one read"
    );
    let (a, s) = (m.take(alice), m.take(standby));
    // Each line without its `time` tag (an unhinted line is stamped with the local time).
    let strip = |lines: &[String]| -> Vec<String> {
        lines
            .iter()
            .map(|l| {
                let Some(rest) = l.strip_prefix('@') else {
                    return l.clone();
                };
                let (tags, line) = rest.split_once(' ').expect("tagged line");
                let kept: Vec<&str> = tags
                    .split(';')
                    .filter(|t| !t.starts_with("time="))
                    .collect();
                format!("@{} {line}", kept.join(";"))
            })
            .collect()
    };
    let needles = [
        " MODE #c +m",
        " MODE #c -m",
        " TOPIC #c :one",
        " TOPIC #c :two",
        " NICK robert",
        " PART #c :bye",
    ];
    for needle in needles {
        assert!(msgid(&a, needle).is_some(), "{needle}: {a:?}");
    }
    assert_eq!(strip(&a), strip(&s));
    assert_eq!(a.len(), needles.len(), "{a:?}");
}
