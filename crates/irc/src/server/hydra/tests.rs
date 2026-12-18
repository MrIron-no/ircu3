//! Hydra's client protocol over a small mesh of real `Server`s (`server::test_mesh`), driven over client bytes.

use std::collections::BTreeSet;

use base64::Engine;
use base64::engine::general_purpose::STANDARD as BASE64;
use ircu3_core::ids::ServerId;

use super::*;
use crate::config::ServerConfig;
use crate::conn::PeerInfo;
use crate::server::ServerInput;
use crate::server::test_mesh::*;

/// A `HYDRA` line other than the `HYDRA SERVERS` advice (which follows visibility changes) among `lines`.
fn notified(lines: &[String]) -> bool {
    lines
        .iter()
        .any(|l| l.contains("HYDRA ") && !l.contains(" HYDRA SERVERS"))
}

/// The `msgid` tag of the first line containing `needle`.
fn msgid(lines: &[String], needle: &str) -> Option<String> {
    let line = lines.iter().find(|l| l.contains(needle))?;
    let tags = line.strip_prefix('@')?.split(' ').next()?;
    tags.split(';')
        .find_map(|t| t.strip_prefix("msgid=").map(str::to_string))
}

/// alice (account `acct`) on hub1 as a Hydra primary in `#c` with bob (hub3) there too; a standby attached on hub2
/// and acknowledged. Returns (mesh, alice, standby, bob, enabled).
fn setup() -> (Mesh, ConnId, ConnId, ConnId, Started) {
    setup_on(Mesh::new(3))
}

/// [`setup`] with server 1 (alice's) a leaf: hubs hub2 and hub3.
fn setup_leaf() -> (Mesh, ConnId, ConnId, ConnId, Started) {
    setup_on(Mesh::with_leaves(3, &[0]))
}

fn setup_on(mut m: Mesh) -> (Mesh, ConnId, ConnId, ConnId, Started) {
    let alice = m.hydra_client(0, "alice", "acct");
    let bob = m.plain(2, "198.51.100.2", "bob");
    m.send(alice, "JOIN #c\r\n");
    m.send(bob, "JOIN #c\r\n");
    m.run(100);
    let e = m.started(alice);
    m.run(100);
    let (standby, lines) = m.attach(1, &e);
    assert!(has(&lines, " 001 alice "), "{lines:?}");
    assert!(has(&lines, "HYDRA STANDBY 0 "), "{lines:?}");
    m.run(200);
    let h = m.session(0, &e.session).expect("hydra");
    assert_eq!(h.standbys.len(), 1);
    assert!(h.standbys.values().all(|s| s.acked), "acked by the owner");
    m.take(alice);
    m.take(bob);
    m.take(standby);
    (m, alice, standby, bob, e)
}

/// The lines of registering a connection on `hub` from `ip` that negotiated `caps` (and logged in as `account`, if
/// any), as `nick`.
fn register_with(
    m: &mut Mesh,
    hub: usize,
    ip: &str,
    caps: &str,
    account: Option<&str>,
    nick: &str,
) -> (ConnId, Vec<String>) {
    let c = match account {
        Some(account) => m.login(hub, ip, caps, account),
        None => {
            let c = m.open(hub, ip);
            m.send(c, &format!("CAP LS 302\r\nCAP REQ :{caps}\r\n"));
            m.take(c);
            c
        }
    };
    m.send(
        c,
        &format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nCAP END\r\n"),
    );
    m.run(50);
    let lines = m.take(c);
    assert!(has(&lines, &format!(" 001 {nick} ")), "{lines:?}");
    (c, lines)
}

/// The index of the line ending the welcome burst (`376`, or `422` without a MOTD).
fn end_of_welcome(lines: &[String]) -> usize {
    lines
        .iter()
        .position(|l| l.contains(" 376 ") || l.contains(" 422 "))
        .unwrap_or_else(|| panic!("no end of the welcome burst: {lines:?}"))
}

/// A connection with the Hydra caps that logged in with SASL starts a Hydra session at registration: right after the
/// welcome burst `HYDRA SESSION`, `HYDRA PRIMARY`, `HYDRA TOKEN` and `HYDRA SERVERS`, and the connection is the
/// primary.
#[test]
fn registration_starts_a_session_after_the_welcome_burst() {
    let mut m = Mesh::new(3);
    let (alice, lines) = register_with(&mut m, 0, IP, HYDRA_CAPS, Some("acct"), "alice");
    let end = end_of_welcome(&lines);
    let session = hydra_args(&lines, "SESSION").expect("session");
    let expected = [
        format!("HYDRA SESSION {} 0 {}", session[0], session[2]),
        "HYDRA PRIMARY 0".to_string(),
        "HYDRA TOKEN 0 0.".to_string(),
        "HYDRA SERVERS ".to_string(),
    ];
    for (i, needle) in expected.iter().enumerate() {
        assert!(
            lines[end + 1 + i].contains(needle.as_str()),
            "{needle} at {}: {lines:?}",
            end + 1 + i
        );
    }
    let e = m.started(alice);
    let sid: SessionId = e.session.parse().expect("sid");
    assert_eq!(m.server(0).session_of(alice), Some(sid));
    assert_eq!(proto::token_generation(&e.token), Some(0));
    // Every server holds the user as a Hydra session from its introduction.
    for hub in 0..3 {
        let h = m.session(hub, &e.session).expect("hydra session");
        assert_eq!(h.primary.to_string(), e.attach, "hub{}", hub + 1);
        assert_eq!(h.ip, IP);
        assert!(proto::token_matches(&e.token, &h.token_hash));
    }
    let info = m.server(0).clients();
    let me = info.iter().find(|c| c.conn == alice).expect("listed");
    assert_eq!(me.hydra_role.as_deref(), Some("primary"));
    assert_eq!(me.hydra_generation, Some(0));
    // `ENABLE` is no subcommand.
    m.send(alice, "HYDRA ENABLE\r\n");
    assert!(has(&m.take(alice), "FAIL HYDRA UNKNOWN_SUBCOMMAND"));
}

/// A connection with the Hydra cap that cannot start a session gets `FAIL HYDRA <code>` right after the welcome burst
/// and goes on as an ordinary connection.
#[test]
fn registration_that_cannot_start_a_session_fails_after_the_welcome_burst() {
    let mut m = Mesh::new(3);
    let cases = [
        (
            "no account",
            HYDRA_CAPS,
            None,
            "FAIL HYDRA ACCOUNT_REQUIRED :You must be logged in with SASL",
        ),
        (
            "no message-tags",
            "undernet.org/hydra echo-message",
            Some("acct"),
            "FAIL HYDRA NEED_CAPS",
        ),
        (
            "no echo-message",
            "undernet.org/hydra message-tags",
            Some("acct"),
            "FAIL HYDRA NEED_CAPS :The undernet.org/hydra, message-tags and echo-message capabilities are required",
        ),
    ];
    for (i, (name, caps, account, fail)) in cases.into_iter().enumerate() {
        let nick = format!("n{i}");
        let (c, lines) = register_with(&mut m, 0, &format!("198.51.100.{i}"), caps, account, &nick);
        let end = end_of_welcome(&lines);
        assert!(lines[end + 1].contains(fail), "{name}: {lines:?}");
        assert!(!has(&lines, " HYDRA SESSION "), "{name}: {lines:?}");
        assert_eq!(m.server(0).hydra_role_of(c), None, "{name}");
        // An ordinary connection: it joins and talks, and has no Hydra session.
        m.send(
            c,
            "JOIN #plain\r\nHYDRA LIST\r\nHYDRA HANDOFF\r\nHYDRA REKEY\r\n",
        );
        let lines = m.take(c);
        assert!(has(&lines, &format!(":{nick}!")), "{name}: {lines:?}");
        assert_eq!(
            lines
                .iter()
                .filter(|l| l.contains("FAIL HYDRA NOT_ENABLED"))
                .count(),
            3,
            "{name}: {lines:?}"
        );
    }
    // Without the cap nothing Hydra happens at registration, and `HYDRA` needs the cap.
    let plain = m.plain(0, "198.51.100.9", "plain");
    m.send(plain, "HYDRA LIST\r\n");
    assert!(has(&m.take(plain), "FAIL HYDRA NEED_CAPS"));
    // Unknown and missing subcommands; ATTACH once registered.
    let c = m.hydra_client(0, "sub", "acct");
    m.send(c, "HYDRA FROB\r\nHYDRA\r\nHYDRA ATTACH a b\r\n");
    let lines = m.take(c);
    assert!(has(&lines, "FAIL HYDRA UNKNOWN_SUBCOMMAND"), "{lines:?}");
    assert!(has(&lines, "FAIL HYDRA INVALID_PARAMS"), "{lines:?}");
    assert!(has(&lines, " 462 "), "{lines:?}");
}

/// The account's session limit: the sixth session's registration fails `TOO_MANY_SESSIONS` and goes on as an
/// ordinary connection; another account is not limited.
#[test]
fn too_many_sessions_per_account() {
    let mut m = Mesh::new(3);
    for i in 0..rules::MAX_HYDRA_SESSIONS_PER_ACCOUNT {
        m.hydra_client(0, &format!("u{i}"), "acct");
    }
    m.run(100);
    let (c, lines) = register_with(&mut m, 1, IP, HYDRA_CAPS, Some("acct"), "u9");
    let end = end_of_welcome(&lines);
    assert!(
        lines[end + 1].contains("FAIL HYDRA TOO_MANY_SESSIONS"),
        "{lines:?}"
    );
    assert_eq!(m.server(1).hydra_role_of(c), None);
    let (_, lines) = register_with(&mut m, 1, IP, HYDRA_CAPS, Some("other"), "o1");
    assert!(has(&lines, " HYDRA SESSION "), "{lines:?}");
}

/// A server without a signed network config cannot host a session: `NOT_ELIGIBLE`.
#[test]
fn registration_on_a_server_that_cannot_host_a_session_fails_not_eligible() {
    let mut m = Mesh::unconfigured(2);
    let (c, lines) = register_with(&mut m, 0, IP, HYDRA_CAPS, Some("acct"), "alice");
    let end = end_of_welcome(&lines);
    assert!(
        lines[end + 1].contains("FAIL HYDRA NOT_ELIGIBLE :This server cannot host a Hydra session"),
        "{lines:?}"
    );
    assert_eq!(m.server(0).hydra_role_of(c), None);
}

/// A leaf cut off from both its hubs reaches none of the hubs a session started there would depend on:
/// `NOT_REACHABLE`, until a hub is back.
#[test]
fn registration_on_a_leaf_without_a_reachable_hub_fails_not_reachable() {
    let mut m = Mesh::with_leaves(3, &[0]);
    m.set_link(0, 1, false);
    m.set_link(0, 2, false);
    m.run(1_000);
    let (c, lines) = register_with(&mut m, 0, IP, HYDRA_CAPS, Some("acct"), "alice");
    let end = end_of_welcome(&lines);
    assert!(
        lines[end + 1].contains("FAIL HYDRA NOT_REACHABLE"),
        "{lines:?}"
    );
    assert_eq!(m.server(0).hydra_role_of(c), None);
    m.set_link(0, 1, true);
    m.run(6_000);
    let (_, lines) = register_with(&mut m, 0, IP, HYDRA_CAPS, Some("acct"), "bob");
    assert!(has(&lines, " HYDRA SESSION "), "{lines:?}");
}

#[test]
fn attach_bursts_the_view_and_announces_the_standby() {
    let mut m = Mesh::new(3);
    let alice = m.hydra_client(0, "alice", "acct");
    let bob = m.plain(2, "198.51.100.2", "bob");
    m.send(alice, "JOIN #c\r\nTOPIC #c :hello\r\n");
    m.run(100);
    m.send(bob, "JOIN #c\r\n");
    m.run(100);
    let e = m.started(alice);
    m.run(100);
    m.take(bob);
    let (standby, lines) = m.attach(1, &e);
    // 001-005 with the session's nick, no LUSERS/MOTD, then the view, then HYDRA STANDBY.
    let pos = |needle: &str| lines.iter().position(|l| l.contains(needle));
    assert!(pos(" 001 alice ").is_some(), "{lines:?}");
    assert!(pos(" 005 alice ").is_some(), "{lines:?}");
    assert!(
        pos(" 251 ").is_none() && pos(" 422 ").is_none(),
        "{lines:?}"
    );
    let join = pos(" JOIN #c").expect("burst join");
    assert!(pos(" 332 alice #c :hello").is_some(), "{lines:?}");
    assert!(
        lines
            .iter()
            .any(|l| l.contains(" 353 ") && l.contains("bob") && l.contains("alice")),
        "{lines:?}"
    );
    let standby_at = pos("HYDRA STANDBY 0 ").expect("announced");
    assert!(join < standby_at);
    let args = hydra_args(&lines, "STANDBY").expect("args");
    let h = m.session(1, &e.session).expect("hydra");
    assert!(h.standbys.keys().any(|a| a.to_string() == args[1]));
    // The ack from hub1 makes it eligible; LIST from either connection shows both attachments.
    m.run(200);
    for conn in [alice, standby] {
        m.send(conn, "HYDRA LIST\r\n");
        let lines = m.take(conn);
        let rows: Vec<&String> = lines
            .iter()
            .filter(|l| l.contains("HYDRA LIST 0 "))
            .collect();
        assert_eq!(rows.len(), 2, "{lines:?}");
        assert!(
            rows[0].ends_with(&format!("{} PRIMARY hub1.testnet", e.attach)),
            "{rows:?}"
        );
        assert!(
            rows[1].ends_with(&format!("{} STANDBY hub2.testnet ELIGIBLE", args[1])),
            "{rows:?}"
        );
        assert!(has(&lines, "HYDRA LISTEND 0"));
    }
    let info = m.server(1).clients();
    let s = info.iter().find(|c| c.conn == standby).expect("listed");
    assert_eq!(
        (s.hydra_role.as_deref(), s.hydra_generation, s.registered),
        (Some("standby"), Some(0), true)
    );
    // IPcheck counts the standby's connection.
    let ip: std::net::IpAddr = IP.parse().expect("ip");
    assert_eq!(m.server(1).ipcheck.connected(ip), 1);
    // Bob saw nothing of the attach.
    assert_eq!(m.take(bob), Vec::<String>::new());
}

#[test]
fn attach_failures_answer_fail_and_close() {
    let (mut m, alice, standby, _bob, e) = setup();
    let check = |m: &mut Mesh, conn: ConnId, lines: &[String], code: &str| {
        assert!(
            has(lines, &format!("FAIL HYDRA {code}")),
            "{code}: {lines:?}"
        );
        assert!(has(lines, "ERROR :Closing Link"), "{code}: {lines:?}");
        assert!(m.closed.contains_key(&conn), "{code}: closed");
        assert!(!has(lines, " 001 "), "{code}");
    };
    // Without echo-message (an attach needs every cap of the session).
    let c = m.login(2, IP, "undernet.org/hydra message-tags", "acct");
    m.send(
        c,
        &format!("HYDRA ATTACH {} {}\r\nCAP END\r\n", e.session, e.token),
    );
    m.run(300);
    let lines = m.take(c);
    check(&mut m, c, &lines, "NEED_CAPS");
    // On the primary's server.
    let (c, lines) = m.attach(0, &e);
    check(&mut m, c, &lines, "PRIMARY_SERVER");
    // A second attachment on hub2.
    let (c, lines) = m.attach(1, &e);
    check(&mut m, c, &lines, "ALREADY_ATTACHED");
    // Wrong token, malformed session, unknown session, another account, another address.
    let bad = format!("0.{}", "0".repeat(64));
    for _ in 0..2 {
        let (c, lines) = m.attach_from(2, IP, "acct", &e.session, &bad);
        check(&mut m, c, &lines, "INVALID_TOKEN");
    }
    let (c, lines) = m.attach_from(2, IP, "acct", "nope", &e.token);
    check(&mut m, c, &lines, "INVALID_PARAMS");
    let (c, lines) = m.attach_from(2, IP, "acct", &"0".repeat(32), &e.token);
    check(&mut m, c, &lines, "UNKNOWN_SESSION");
    let (c, lines) = m.attach_from(2, IP, "other", &e.session, &e.token);
    check(&mut m, c, &lines, "ACCOUNT_MISMATCH");
    let (c, lines) = m.attach_from(2, "203.0.113.9", "acct", &e.session, &e.token);
    check(&mut m, c, &lines, "IP_MISMATCH");
    // Without an account; without message-tags.
    let c = m.open(2, IP);
    m.send(
        c,
        &format!(
            "CAP REQ :{HYDRA_CAPS}\r\nHYDRA ATTACH {} {}\r\nCAP END\r\n",
            e.session, e.token
        ),
    );
    let lines = m.take(c);
    check(&mut m, c, &lines, "ACCOUNT_REQUIRED");
    let c = m.login(2, IP, "undernet.org/hydra", "acct");
    m.send(
        c,
        &format!("HYDRA ATTACH {} {}\r\nCAP END\r\n", e.session, e.token),
    );
    let lines = m.take(c);
    check(&mut m, c, &lines, "NEED_CAPS");
    // The account has used its attach attempts on hub3 (5 in a burst).
    let (c, lines) = m.attach(2, &e);
    check(&mut m, c, &lines, "RATE_LIMITED");
    // The first standby and the primary are unaffected.
    assert!(!m.closed.contains_key(&standby) && !m.closed.contains_key(&alice));
    m.run(12_100);
    let (c, lines) = m.attach(2, &e);
    assert!(has(&lines, "HYDRA STANDBY 0 "), "refilled: {lines:?}");
    assert!(!m.closed.contains_key(&c));
}

#[test]
fn ip_check_can_be_turned_off() {
    let mut m = Mesh::with(3, |_, cfg| cfg.hydra_ip_check = false);
    let alice = m.hydra_client(0, "alice", "acct");
    let e = m.started(alice);
    m.run(100);
    let (_, lines) = m.attach_from(1, "203.0.113.9", "acct", &e.session, &e.token);
    assert!(has(&lines, "HYDRA STANDBY 0 "), "{lines:?}");
    // The attachment carries the session's address.
    m.run(100);
    let h = m.session(0, &e.session).expect("hydra");
    assert_eq!(h.ip, IP);
}

#[test]
fn too_many_standbys() {
    let mut m = Mesh::new(5);
    let alice = m.hydra_client(0, "alice", "acct");
    let e = m.started(alice);
    m.run(100);
    for hub in 1..=3 {
        let (_, lines) = m.attach(hub, &e);
        assert!(has(&lines, "HYDRA STANDBY"), "hub{}: {lines:?}", hub + 1);
        m.run(100);
    }
    let (c, lines) = m.attach(4, &e);
    assert!(has(&lines, "FAIL HYDRA TOO_MANY_STANDBYS"), "{lines:?}");
    assert!(m.closed.contains_key(&c));
}

#[test]
fn standbys_may_send_only_ping_pong_cap_quit_and_hydra() {
    let (mut m, _alice, standby, bob, _e) = setup();
    m.send(
        standby,
        "PRIVMSG #c :hi\r\nJOIN #d\r\nNICK other\r\nOPER global secret\r\nPING x\r\nPONG y\r\nCAP LIST\r\nPING z other.example\r\n",
    );
    let lines = m.take(standby);
    for cmd in ["PRIVMSG", "JOIN", "NICK", "OPER"] {
        assert!(
            has(&lines, &format!("FAIL {cmd} NOT_PRIMARY")),
            "{cmd}: {lines:?}"
        );
    }
    assert!(has(&lines, "PONG"), "{lines:?}");
    assert!(has(&lines, "CAP alice LIST"), "{lines:?}");
    assert!(!has(&lines, "FAIL PING"), "{lines:?}");
    m.run(100);
    assert_eq!(m.take(bob), Vec::<String>::new(), "nothing reached bob");
    // Primary-only HYDRA subcommands.
    m.send(standby, "HYDRA HANDOFF\r\nHYDRA REKEY\r\n");
    let lines = m.take(standby);
    assert_eq!(
        lines
            .iter()
            .filter(|l| l.contains("FAIL HYDRA NOT_PRIMARY"))
            .count(),
        2,
        "{lines:?}"
    );
}

#[test]
fn lines_pipelined_behind_an_attach_wait_for_it() {
    let (mut m, _alice, _standby, _bob, e) = setup();
    // A second standby on another server, with commands in the attach's read: they run once attached (a standby's
    // PRIVMSG is NOT_PRIMARY, then the PING is answered), not answered 451.
    let conn = m.login(2, IP, HYDRA_CAPS, "acct");
    m.send(
        conn,
        &format!(
            "HYDRA ATTACH {} {}\r\nCAP END\r\nPRIVMSG #c :early\r\nPING x\r\n",
            e.session, e.token
        ),
    );
    m.run(300);
    let lines = m.take(conn);
    assert!(!has(&lines, " 451 "), "{lines:?}");
    let at = |needle: &str| {
        lines
            .iter()
            .position(|l| l.contains(needle))
            .unwrap_or_else(|| panic!("no {needle}: {lines:?}"))
    };
    assert!(
        at(" 001 alice ") < at("FAIL PRIVMSG NOT_PRIMARY"),
        "{lines:?}"
    );
    assert!(at("FAIL PRIVMSG NOT_PRIMARY") < at("PONG"), "{lines:?}");
}

#[test]
fn standbys_mirror_the_view_and_deliveries() {
    let (mut m, alice, standby, bob, e) = setup();
    m.send(
        bob,
        "PRIVMSG #c :to the channel\r\nPRIVMSG alice :to alice\r\n",
    );
    m.run(100);
    let (a, s) = (m.take(alice), m.take(standby));
    for needle in ["PRIVMSG #c :to the channel", "PRIVMSG alice :to alice"] {
        let (ma, ms) = (msgid(&a, needle), msgid(&s, needle));
        assert!(ma.is_some(), "{needle}: {a:?}");
        assert_eq!(ma, ms, "{needle}: same msgid on both connections");
    }
    // Alice's own channel message reaches bob once, and is echoed to both her connections with one msgid.
    m.send(alice, "PRIVMSG #c :from alice\r\n");
    m.run(100);
    assert_eq!(
        m.take(bob)
            .iter()
            .filter(|l| l.contains("PRIVMSG #c :from alice"))
            .count(),
        1
    );
    let (a, s) = (m.take(alice), m.take(standby));
    assert!(msgid(&a, "PRIVMSG #c :from alice").is_some(), "{a:?}");
    assert_eq!(
        msgid(&a, "PRIVMSG #c :from alice"),
        msgid(&s, "PRIVMSG #c :from alice")
    );
    // View changes reach the standby too: alice joins #d, carol joins #c, the topic changes.
    m.send(alice, "JOIN #d\r\n");
    m.send(bob, "TOPIC #c :new topic\r\n");
    let carol = m.plain(2, "198.51.100.3", "carol");
    m.send(carol, "JOIN #c\r\n");
    m.run(200);
    let s = m.take(standby);
    assert!(has(&s, ":alice!") && has(&s, "JOIN #d"), "{s:?}");
    assert!(has(&s, "TOPIC #c :new topic"), "{s:?}");
    assert!(has(&s, ":carol!") && has(&s, "JOIN #c"), "{s:?}");
    // WHOIS from hub3 shows the primary's server; the standby's server shows no local details of its standby.
    m.send(bob, "WHOIS alice\r\n");
    let w = m.take(bob);
    assert!(has(&w, " 312 bob alice hub1.testnet "), "{w:?}");
    let sid: SessionId = e.session.parse().expect("sid");
    assert!(!m.server(1).local_users().contains_key(&sid));
    assert!(m.server(0).local_users().contains_key(&sid));
}

#[test]
fn quit_on_a_standby_detaches_it() {
    let (mut m, alice, standby, bob, e) = setup();
    m.send(standby, "QUIT :bye\r\n");
    m.run(200);
    assert!(m.closed.contains_key(&standby));
    let h = m.session(0, &e.session).expect("still a session");
    assert!(h.standbys.is_empty());
    assert!(!m.closed.contains_key(&alice));
    assert!(!has(&m.take(bob), "QUIT"), "observers see nothing");
    // A closed socket detaches as well.
    let (standby, _) = m.attach(1, &e);
    m.run(200);
    assert_eq!(m.session(0, &e.session).expect("hydra").standbys.len(), 1);
    m.drop_conn(standby);
    m.run(200);
    assert!(m.session(0, &e.session).expect("hydra").standbys.is_empty());
}

#[test]
fn quit_on_the_primary_ends_the_session() {
    let (mut m, alice, standby, bob, e) = setup();
    m.send(alice, "QUIT :done\r\n");
    m.run(200);
    let s = m.take(standby);
    assert!(has(&s, "HYDRA DETACHED SESSION_ENDED"), "{s:?}");
    assert!(has(&s, "ERROR :Closing Link"), "{s:?}");
    assert!(m.closed.contains_key(&standby));
    assert!(has(&m.take(bob), ":alice!"), "bob sees the quit");
    assert!(m.session(2, &e.session).is_none());
    let sid: SessionId = e.session.parse().expect("sid");
    assert!(!m.server(2).state().users.contains_key(&sid));
}

/// The primary's connection goes without QUIT (`how`): the standby on hub2 takes over, observers see no QUIT.
fn handoff_on(how: impl FnOnce(&mut Mesh, ConnId)) {
    let (mut m, alice, standby, bob, e) = setup();
    how(&mut m, alice);
    m.run(200);
    let s = m.take(standby);
    let primary = hydra_args(&s, "PRIMARY").unwrap_or_else(|| panic!("{s:?}"));
    assert_eq!(primary, vec!["1"]);
    let token = hydra_args(&s, "TOKEN").expect("new token");
    assert_eq!(token[0], "1");
    assert_eq!(proto::token_generation(&token[1]), Some(1));
    let b = m.take(bob);
    assert!(!has(&b, "QUIT") && !has(&b, "PART"), "{b:?}");
    let sid: SessionId = e.session.parse().expect("sid");
    for hub in 0..3 {
        let u = &m.server(hub).state().users[&sid];
        assert_eq!(u.owner.server, ServerId(2), "hub{}", hub + 1);
        assert_eq!(u.generation.0, 1);
        assert!(proto::token_matches(
            &token[1],
            &u.hydra.as_ref().expect("hydra").token_hash
        ));
    }
    // The new primary speaks; bob hears it; WHOIS names hub2.
    m.send(standby, "PRIVMSG #c :still here\r\n");
    m.run(100);
    let b = m.take(bob);
    assert!(
        has(&b, ":alice!") && has(&b, "PRIVMSG #c :still here"),
        "{b:?}"
    );
    m.send(bob, "WHOIS alice\r\n");
    assert!(has(&m.take(bob), " 312 bob alice hub2.testnet "));
    // The old token is stale now.
    let (c, lines) = m.attach(2, &e);
    assert!(has(&lines, "FAIL HYDRA STALE_TOKEN"), "{lines:?}");
    assert!(m.closed.contains_key(&c));
    // The new one attaches.
    let e2 = Started {
        token: token[1].clone(),
        ..e
    };
    m.run(12_100);
    let (_, lines) = m.attach(2, &e2);
    assert!(has(&lines, "HYDRA STANDBY 1 "), "{lines:?}");
}

#[test]
fn handoff_when_the_primary_socket_closes() {
    handoff_on(|m, alice| m.drop_conn(alice));
}

#[test]
fn handoff_on_primary_ping_timeout() {
    handoff_on(|m, alice| {
        let _ = alice;
        // Everyone but alice answers the server's pings.
        for _ in 0..8 {
            m.run(30_000);
            let others: Vec<ConnId> = m
                .conn_hub
                .keys()
                .copied()
                .filter(|c| *c != alice && !m.closed.contains_key(c))
                .collect();
            for c in others {
                m.send(c, "PONG :x\r\n");
            }
        }
        assert_eq!(
            m.closed.get(&alice).map(String::as_str),
            Some("Ping timeout")
        );
    });
}

#[test]
fn without_an_eligible_standby_a_closed_primary_quits() {
    let mut m = Mesh::new(3);
    let alice = m.hydra_client(0, "alice", "acct");
    let bob = m.plain(2, "198.51.100.2", "bob");
    m.send(alice, "JOIN #c\r\n");
    m.send(bob, "JOIN #c\r\n");
    let _ = m.started(alice);
    m.run(100);
    m.take(bob);
    m.drop_conn(alice);
    m.run(200);
    assert!(has(&m.take(bob), ":alice!"), "quit as today");
}

#[test]
fn voluntary_handoff_keeps_the_old_primary_as_standby() {
    let (mut m, alice, standby, bob, e) = setup();
    let new_attach = m
        .session(0, &e.session)
        .expect("hydra")
        .standbys
        .keys()
        .next()
        .copied()
        .expect("one");
    m.send(alice, "HYDRA HANDOFF\r\n");
    m.run(200);
    let a = m.take(alice);
    assert_eq!(
        hydra_args(&a, "STANDBY"),
        Some(vec!["1".to_string(), e.attach.clone()]),
        "{a:?}"
    );
    let s = m.take(standby);
    assert_eq!(hydra_args(&s, "PRIMARY"), Some(vec!["1".to_string()]));
    assert!(hydra_args(&s, "TOKEN").is_some());
    assert!(!has(&m.take(bob), "QUIT"));
    let h = m.session(2, &e.session).expect("hydra");
    assert_eq!(h.primary, new_attach);
    assert_eq!(
        h.standbys.keys().map(|a| a.to_string()).collect::<Vec<_>>(),
        vec![e.attach.clone()]
    );
    m.run(200);
    assert!(
        m.session(2, &e.session)
            .expect("hydra")
            .standbys
            .values()
            .all(|s| s.acked),
        "the new owner acknowledged the old primary"
    );
    // The old primary is a standby now.
    m.send(alice, "PRIVMSG #c :x\r\n");
    assert!(has(&m.take(alice), "FAIL PRIVMSG NOT_PRIMARY"));
    // And back, naming the attachment.
    m.send(standby, &format!("HYDRA HANDOFF {}\r\n", e.attach));
    m.run(200);
    assert_eq!(
        hydra_args(&m.take(alice), "PRIMARY"),
        Some(vec!["2".to_string()])
    );
    assert!(hydra_args(&m.take(standby), "STANDBY").is_some());
}

#[test]
fn handoff_failures() {
    let mut m = Mesh::new(3);
    let alice = m.hydra_client(0, "alice", "acct");
    let e = m.started(alice);
    m.send(alice, "HYDRA HANDOFF\r\n");
    assert!(has(&m.take(alice), "FAIL HYDRA NO_STANDBY"));
    m.send(alice, "HYDRA HANDOFF junk\r\n");
    assert!(has(&m.take(alice), "FAIL HYDRA INVALID_PARAMS"));
    m.send(alice, "HYDRA HANDOFF 9:9/9\r\n");
    assert!(has(&m.take(alice), "FAIL HYDRA UNKNOWN_ATTACHMENT"));
    m.send(alice, &format!("HYDRA HANDOFF {}\r\n", e.attach));
    assert!(
        has(&m.take(alice), "FAIL HYDRA UNKNOWN_ATTACHMENT"),
        "the primary itself"
    );
    m.run(100);
    let (_, lines) = m.attach(1, &e);
    let attach = hydra_args(&lines, "STANDBY").expect("standby")[1].clone();
    // A standby on a server that is not visible is not eligible.
    m.run(200);
    m.set_link(0, 1, false);
    m.set_link(1, 2, false);
    m.run(1_000);
    assert!(!m.server(0).visible().contains(&ServerId(2)));
    m.send(alice, &format!("HYDRA HANDOFF {attach}\r\n"));
    assert!(has(&m.take(alice), "FAIL HYDRA NOT_ELIGIBLE"));
    m.send(alice, "HYDRA HANDOFF\r\n");
    assert!(has(&m.take(alice), "FAIL HYDRA NO_STANDBY"));
}

#[test]
fn rekey_rotates_the_token() {
    let (mut m, alice, _standby, _bob, e) = setup();
    m.send(alice, "HYDRA REKEY\r\n");
    let lines = m.take(alice);
    let token = hydra_args(&lines, "TOKEN").expect("token");
    assert_eq!(token[0], "0");
    assert_ne!(token[1], e.token);
    m.run(200);
    let (_, lines) = m.attach(2, &e);
    assert!(
        has(&lines, "FAIL HYDRA INVALID_TOKEN"),
        "the old token: {lines:?}"
    );
    let e2 = Started {
        token: token[1].clone(),
        ..e
    };
    let (_, lines) = m.attach(2, &e2);
    assert!(has(&lines, "HYDRA STANDBY 0 "), "{lines:?}");
}

#[test]
fn reconcile_detaches_attachments_without_a_connection() {
    let (mut m, _alice, standby, _bob, e) = setup();
    // The connection disappears without the server's close path (as after a crash-style restore).
    m.server_mut(1).conns.remove(&standby);
    m.server_mut(1).dirty = true;
    m.run(300);
    assert!(m.session(0, &e.session).expect("hydra").standbys.is_empty());
}

#[test]
fn a_session_owned_here_without_its_primary_connection_is_handed_off() {
    let (mut m, alice, standby, bob, _e) = setup();
    m.server_mut(0).conns.remove(&alice);
    m.server_mut(0).dirty = true;
    m.run(300);
    assert_eq!(
        hydra_args(&m.take(standby), "PRIMARY"),
        Some(vec!["1".to_string()])
    );
    assert!(!has(&m.take(bob), "QUIT"));
}

/// No suspended state: a lost lease holds the primary's lines silently; when it holds again
/// they run in order, with no notification either way.
#[test]
fn lease_loss_holds_lines_silently_and_releases_them() {
    let (mut m, alice, standby, bob, _e) = setup();
    // hub2 (an acked standby's server) is cut off and the lease does not hold.
    m.set_link(0, 1, false);
    m.set_link(1, 2, false);
    m.run(1_000);
    assert!(!m.server(0).visible().contains(&ServerId(2)));
    m.server_mut(0).lease_override = Some(false);
    m.send(alice, "PRIVMSG #c :one\r\nPRIVMSG #c :two\r\n");
    let a = m.take(alice);
    assert!(!notified(&a), "held silently: {a:?}");
    m.run(200);
    assert!(!has(&m.take(bob), "one"), "buffered");
    // The lease holds again: the buffered commands run in order, silently.
    m.server_mut(0).lease_override = Some(true);
    m.run(300);
    let a = m.take(alice);
    assert!(!notified(&a), "{a:?}");
    m.run(200);
    let b = m.take(bob);
    let one = b.iter().position(|l| l.contains("PRIVMSG #c :one"));
    let two = b.iter().position(|l| l.contains("PRIVMSG #c :two"));
    assert!(one.is_some() && one < two, "{b:?}");
    let _ = standby;
}

/// Regression (one-way drops): every acked server is visible here, but that only says hub1 hears them. If they
/// stopped hearing hub1 they partition it off and promote, so without the lease commands wait (let them run).
#[test]
fn lease_loss_holds_even_while_every_acked_server_is_visible() {
    let (mut m, alice, _standby, bob, _e) = setup();
    assert!(m.server(0).visible().contains(&ServerId(2)));
    m.server_mut(0).lease_override = Some(false);
    m.send(alice, "PRIVMSG #c :held\r\n");
    assert!(!notified(&m.take(alice)));
    m.run(100);
    assert!(!has(&m.take(bob), "held"));
    m.server_mut(0).lease_override = Some(true);
    m.run(300);
    assert!(!notified(&m.take(alice)));
    m.run(100);
    assert!(has(&m.take(bob), "PRIVMSG #c :held"));
}

/// A Hydra session no server ever acknowledged a standby of can be promoted nowhere: its commands never wait for the
/// lease.
#[test]
fn lease_does_not_hold_a_session_without_acked_standbys() {
    let mut m = Mesh::new(3);
    let alice = m.hydra_client(0, "alice", "acct");
    let bob = m.plain(2, "198.51.100.2", "bob");
    m.send(alice, "JOIN #c\r\n");
    m.send(bob, "JOIN #c\r\n");
    m.run(100);
    let e = m.started(alice);
    m.run(100);
    assert!(
        m.session(0, &e.session)
            .is_some_and(|h| h.acked_servers.is_empty())
    );
    m.take(alice);
    m.server_mut(0).lease_override = Some(false);
    m.send(alice, "PRIVMSG #c :fine\r\n");
    m.run(5_000);
    assert!(!has(&m.take(alice), "DETACHED"), "never killed");
    assert!(has(&m.take(bob), "PRIVMSG #c :fine"));
    assert!(!m.closed.contains_key(&alice));
}

/// The isolation grace: a lease lost for longer than twice the node's reachability timeout plus its partition settle
/// time (8.2 s here) kills the primary: `HYDRA DETACHED ISOLATED`, then the ordinary close, which hands the
/// session off to the visible acked standby (bob sees no QUIT). Its held line is dropped. Shorter than the grace,
/// nothing happens (above).
#[test]
fn a_lease_lost_past_the_grace_kills_the_primary_and_hands_off() {
    let (mut m, alice, standby, bob, _e) = setup();
    m.server_mut(0).lease_override = Some(false);
    m.send(alice, "PRIVMSG #c :lost\r\n");
    m.run(7_500);
    assert!(!has(&m.take(alice), "DETACHED"), "within the grace");
    assert!(!m.closed.contains_key(&alice));
    m.run(1_000);
    let a = m.take(alice);
    assert_eq!(
        hydra_args(&a, "DETACHED"),
        Some(vec!["ISOLATED".to_string()]),
        "{a:?}"
    );
    assert!(m.closed.contains_key(&alice));
    m.run(300);
    let s = m.take(standby);
    assert_eq!(
        hydra_args(&s, "PRIMARY"),
        Some(vec!["1".to_string()]),
        "{s:?}"
    );
    let b = m.take(bob);
    assert!(!has(&b, "lost"), "{b:?}");
    assert!(
        !b.iter()
            .any(|l| l.starts_with(":alice!") && l.contains(" QUIT ")),
        "{b:?}"
    );
}

#[test]
fn demotion_discards_buffered_commands() {
    let (mut m, alice, _standby, bob, e) = setup();
    // A second standby, on hub3.
    let (third, lines) = m.attach(2, &e);
    assert!(has(&lines, "HYDRA STANDBY 0 "), "{lines:?}");
    m.run(200);
    // hub2 (which acked a standby) is cut off and the lease does not hold: commands wait.
    m.set_link(0, 1, false);
    m.set_link(1, 2, false);
    m.run(1_000);
    m.server_mut(0).lease_override = Some(false);
    m.send(alice, "PRIVMSG #c :lost\r\n");
    assert!(!notified(&m.take(alice)));
    // A voluntary handoff to hub3's standby demotes alice: the buffer goes.
    m.send(alice, "HYDRA HANDOFF\r\n");
    m.run(300);
    let a = m.take(alice);
    assert!(hydra_args(&a, "STANDBY").is_some(), "{a:?}");
    assert!(!has(&a, "HYDRA PRIMARY"), "{a:?}");
    assert_eq!(m.server(0).counters().hydra_dropped, 1);
    assert!(hydra_args(&m.take(third), "PRIMARY").is_some());
    m.server_mut(0).lease_override = Some(true);
    m.run(500);
    assert!(!has(&m.take(bob), "lost"));
}

#[test]
fn hydra_state_survives_a_handover() {
    let (mut m, _alice, standby, _bob, _e) = setup();
    let blob = crate::handover::encode(m.server(1)).expect("encode");
    let back: Server = crate::handover::decode(&blob).expect("decode");
    assert_eq!(back.hydra.seed, m.server(1).hydra.seed);
    assert!(back.hydra_seed_set());
    assert_eq!(
        back.conns[&standby].hydra_role(),
        m.server(1).conns[&standby].hydra_role()
    );
    let _ = &mut m;
}

/// Final rule: a primary on a leaf holds the lease while a hub of its domain confirms it. Cut off from
/// every hub, it lapses (before any `Partition`: settle 4 s) and commands wait silently; back within the isolation
/// grace, they run and nothing is killed (a brief lease blip).
#[test]
fn the_node_lease_lapses_when_a_leaf_primary_is_isolated() {
    let (mut m, alice, _standby, bob, _e) = setup_leaf();
    assert!(m.server(0).lease_valid(), "hub2 and hub3 confirm leaf hub1");
    m.set_link(0, 1, false);
    m.set_link(0, 2, false);
    // Past the lease, before any Partition (settle 4 s).
    m.run(3_500);
    assert!(!m.server(0).lease_valid(), "no hub confirms hub1");
    assert!(!m.server(0).visible().contains(&ServerId(2)));
    m.send(alice, "PRIVMSG #c :while isolated\r\n");
    assert!(!notified(&m.take(alice)));
    m.set_link(0, 1, true);
    m.set_link(0, 2, true);
    m.run(5_000);
    assert!(m.server(0).lease_valid());
    let a = m.take(alice);
    assert!(!notified(&a), "{a:?}");
    assert!(!m.closed.contains_key(&alice));
    assert!(has(&m.take(bob), "PRIVMSG #c :while isolated"));
}

/// A primary on a hub of its current side needs no lease: no side that promotes can leave a hub out, so isolating it
/// suspends nothing.
#[test]
fn a_hub_primary_needs_no_lease() {
    let (mut m, alice, _standby, bob, _e) = setup();
    let carol = m.plain(0, "198.51.100.3", "carol");
    m.send(carol, "JOIN #c\r\n");
    m.run(200);
    m.take(carol);
    m.set_link(0, 1, false);
    m.set_link(0, 2, false);
    m.run(3_500);
    assert!(m.server(0).lease_valid(), "hub1 is a hub of its side");
    m.send(alice, "PRIVMSG #c :alone but fine\r\n");
    m.run(6_000);
    assert!(!notified(&m.take(alice)), "never held, never killed");
    m.run(100);
    assert!(has(&m.take(carol), "PRIVMSG #c :alone but fine"));
    assert!(!has(&m.take(bob), "alone but fine"), "cut off");
}

// ---- and the final rule: splits ----

/// Leaf failure: leaf hub1 (the primary's server) is cut off from hub2 and hub3, which keep every hub. In the window
/// before their `Partition`, bob on hub3 still sees alice (her eligible standby on hub2 is visible) and is told
/// nothing; their `Partition` promotes the standby, which gets `HYDRA PRIMARY 1` and a token and speaks; bob never
/// sees a QUIT. On hub1 the `Partition` keeps the session with its primary, but its side holds no hub of the domain
/// while the acked standby is outside: the primary is killed at once (`HYDRA DETACHED ISOLATED`) and, with no visible
/// standby, quits on hub1's branch (carol there sees the quit). After the heal the higher generation wins: every
/// server holds one alice, owned by hub2.
#[test]
fn a_leaf_failure_promotes_the_standby_with_no_quit_on_the_keeping_side() {
    let (mut m, alice, standby, bob, e) = setup_leaf();
    let sid: SessionId = e.session.parse().expect("sid");
    let carol = m.plain(0, "198.51.100.3", "carol");
    m.send(carol, "JOIN #c\r\n");
    m.run(200);
    for c in [alice, standby, bob, carol] {
        m.take(c);
    }
    m.set_link(0, 1, false);
    m.set_link(0, 2, false);
    // The window: hub3 stops seeing hub1 well before its Partition applies.
    m.run(1_000);
    {
        let s = m.server(2);
        assert!(!s.visible().contains(&ServerId(1)));
        assert_eq!(
            s.state().users[&sid].owner.server,
            ServerId(1),
            "no Partition yet"
        );
        let shown = s.conns[&bob].conn.shown.as_ref().expect("bob's view");
        assert!(
            shown.channels["#c"].members.contains_key(&sid),
            "alice still shown to bob"
        );
        assert!(s.is_visible(sid), "alice still reachable for bob's queries");
    }
    // (carol, on hub1, does leave bob's view.)
    let b = m.take(bob);
    assert!(!b.iter().any(|l| l.starts_with(":alice!")), "{b:?}");
    m.run(4_000);
    let b = m.take(bob);
    assert!(
        !b.iter()
            .any(|l| l.starts_with(":alice!") && (l.contains(" QUIT ") || l.contains(" JOIN "))),
        "bob saw alice quit or join: {b:?}"
    );
    let u = m.server(2).state().users[&sid].clone();
    assert_eq!(
        (u.owner.server, u.generation.0),
        (ServerId(2), 1),
        "promoted by the Partition"
    );
    let s = m.take(standby);
    assert_eq!(
        hydra_args(&s, "PRIMARY"),
        Some(vec!["1".to_string()]),
        "{s:?}"
    );
    let token = hydra_args(&s, "TOKEN").unwrap_or_else(|| panic!("{s:?}"));
    assert_eq!(token[0], "1");
    m.send(standby, "PRIVMSG #c :via hub2\r\n");
    m.run(200);
    let b = m.take(bob);
    assert!(
        b.iter()
            .any(|l| l.starts_with(":alice!") && l.ends_with("PRIVMSG #c :via hub2")),
        "{b:?}"
    );
    // hub1: its own Partition cut it off from every hub of the domain with the acked standby outside: killed.
    let a = m.take(alice);
    assert_eq!(
        hydra_args(&a, "DETACHED"),
        Some(vec!["ISOLATED".to_string()]),
        "{a:?}"
    );
    assert!(m.closed.contains_key(&alice));
    assert!(
        !m.server(0).state().users.contains_key(&sid),
        "quit on hub1's branch"
    );
    let c = m.take(carol);
    assert!(
        c.iter()
            .any(|l| l.starts_with(":alice!") && l.contains(" QUIT ")),
        "{c:?}"
    );
    // Heal: one alice everywhere, owned by hub2; bob never sees alice quit.
    m.set_link(0, 1, true);
    m.set_link(0, 2, true);
    m.run(6_000);
    let hashes: BTreeSet<[u8; 32]> = (0..3).map(|i| m.server(i).state().hash()).collect();
    assert_eq!(hashes.len(), 1, "equal state after the heal");
    let st = m.server(0).state();
    assert_eq!(st.users[&sid].owner.server, ServerId(2));
    assert_eq!(st.users.values().filter(|u| u.nick == "alice").count(), 1);
    let lines = m.take(bob);
    assert!(
        !lines
            .iter()
            .any(|l| l.starts_with(":alice!") && l.contains(" QUIT ")),
        "{lines:?}"
    );
}

/// Hub split: hub1 (a hub, the primary's server) is cut off from hub2 and hub3. No migration: hub1 keeps the session
/// and alice keeps talking there without a suspension (carol hears her); hub2 and hub3 remove her as an ordinary
/// split user: bob sees her split `QUIT` and the standby on hub2 is told `HYDRA DETACHED SPLIT`. At the heal she
/// reappears for bob (`JOIN`), at generation 0 owned by hub1, and the client attaches a standby on hub2 again with
/// its token.
#[test]
fn a_hub_split_keeps_the_session_with_its_primary() {
    let (mut m, alice, standby, bob, e) = setup();
    let sid: SessionId = e.session.parse().expect("sid");
    let carol = m.plain(0, "198.51.100.3", "carol");
    m.send(carol, "JOIN #c\r\n");
    m.run(200);
    for c in [alice, standby, bob, carol] {
        m.take(c);
    }
    m.set_link(0, 1, false);
    m.set_link(0, 2, false);
    m.run(5_000);
    assert!(!m.server(1).state().users.contains_key(&sid));
    assert!(!m.server(2).state().users.contains_key(&sid));
    let s = m.take(standby);
    assert_eq!(
        hydra_args(&s, "DETACHED"),
        Some(vec!["SPLIT".to_string()]),
        "{s:?}"
    );
    assert!(m.closed.contains_key(&standby));
    let b = m.take(bob);
    assert!(
        b.iter()
            .any(|l| l.starts_with(":alice!") && l.ends_with("QUIT :hub3.testnet hub1.testnet")),
        "{b:?}"
    );
    let u = m.server(0).state().users[&sid].clone();
    assert_eq!((u.owner.server, u.generation.0), (ServerId(1), 0));
    m.send(alice, "PRIVMSG #c :on my side\r\n");
    let a = m.take(alice);
    assert!(!has(&a, "DETACHED"), "{a:?}");
    assert!(!has(&a, "DETACHED"), "{a:?}");
    m.run(100);
    assert!(has(&m.take(carol), "PRIVMSG #c :on my side"));
    // Heal: back for bob, the same session at generation 0, and a standby attaches on hub2 again.
    m.set_link(0, 1, true);
    m.set_link(0, 2, true);
    m.run(6_000);
    let hashes: BTreeSet<[u8; 32]> = (0..3).map(|i| m.server(i).state().hash()).collect();
    assert_eq!(hashes.len(), 1, "equal state after the heal");
    let u = m.server(2).state().users[&sid].clone();
    assert_eq!((u.owner.server, u.generation.0), (ServerId(1), 0));
    let b = m.take(bob);
    assert!(
        b.iter()
            .any(|l| l.starts_with(":alice!") && l.contains(" JOIN ")),
        "{b:?}"
    );
    let (again, lines) = m.attach(1, &e);
    assert!(has(&lines, "HYDRA STANDBY 0 "), "{lines:?}");
    m.run(200);
    assert!(
        m.session(0, &e.session)
            .is_some_and(|h| h.standbys.values().any(|s| s.acked))
    );
    m.take(again);
}

/// Hub split cutting off the standby's server hub2: the primary's side (hub1 + hub3) keeps the session without the
/// far standby; hub2's Partition removes the session (its primary is outside) and its standby connection gets
/// `HYDRA DETACHED SPLIT`. bob on hub3 sees nothing and alice keeps talking.
#[test]
fn a_partition_cutting_off_the_standby_keeps_the_primary() {
    let (mut m, alice, standby, bob, e) = setup();
    let sid: SessionId = e.session.parse().expect("sid");
    m.set_link(0, 1, false);
    m.set_link(1, 2, false);
    m.run(5_000);
    let u = m.server(0).state().users[&sid].clone();
    assert_eq!((u.owner.server, u.generation.0), (ServerId(1), 0));
    assert!(u.hydra.as_ref().is_some_and(|h| h.standbys.is_empty()));
    assert!(!m.server(1).state().users.contains_key(&sid));
    let s = m.take(standby);
    assert_eq!(
        hydra_args(&s, "DETACHED"),
        Some(vec!["SPLIT".to_string()]),
        "{s:?}"
    );
    assert!(!has(&m.take(bob), " QUIT "));
    m.send(alice, "PRIVMSG #c :still primary\r\n");
    m.run(200);
    assert!(has(&m.take(bob), "PRIVMSG #c :still primary"));
}

/// `HYDRA SERVERS` advice and `NOT_REACHABLE` attaches.
mod advice;
/// The rules of the IRCv3 draft not covered above: TLS only, the cap's value and locks, the fixed account,
/// operators across a promotion, echoes.
mod draft;
/// labeled-response on a Hydra session.
mod label;
/// Resume (resume.md) over the same mesh.
mod resume;
