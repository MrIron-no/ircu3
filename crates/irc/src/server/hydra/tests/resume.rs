//! Resume's client protocol (resume.md, `undernet.org/resume` = `draft/resume-0.6`) over the Hydra tests' mesh of
//! real `Server`s: the cap and tokens, `RESUME` on the same and on another server (observers see nothing), the
//! replay order, every `FAIL` code, `BRB` and its expiry, holds on disconnect, operators and Hydra sessions.

use super::*;

const CAP: &str = "undernet.org/resume";
const ALICE_IP: &str = "192.0.2.20";
const BOB_IP: &str = "198.51.100.2";

/// Three hubs with resume on (plaintext allowed, short holds), `tweak` per hub after that.
fn rmesh_with(tweak: impl Fn(usize, &mut ServerConfig)) -> Mesh {
    Mesh::with(3, |i, cfg| {
        cfg.resume.enabled = true;
        cfg.resume.tls_only = false;
        cfg.resume.hold_secs = 5;
        cfg.resume.brb_secs = 7;
        cfg.connexit_notices = true;
        tweak(i, cfg);
    })
}

fn rmesh() -> Mesh {
    rmesh_with(|_, _| {})
}

/// The token of the first `RESUME TOKEN <token>` line.
fn token_in(lines: &[String]) -> Option<String> {
    lines.iter().find_map(|l| {
        let rest = l.split_once(" RESUME TOKEN ")?.1;
        Some(rest.to_string())
    })
}

/// The command (or numeric) of a server line, after any tags and the prefix.
fn verb(line: &str) -> &str {
    let line = match line.strip_prefix('@') {
        Some(rest) => rest.split_once(' ').map_or("", |(_, r)| r),
        None => line,
    };
    let line = match line.strip_prefix(':') {
        Some(rest) => rest.split_once(' ').map_or("", |(_, r)| r),
        None => line,
    };
    line.split(' ').next().unwrap_or("")
}

impl Mesh {
    /// Open a connection over TLS or not.
    fn open_as(&mut self, hub: usize, ip: &str, tls: bool) -> ConnId {
        self.next_conn += 1;
        let conn = ConnId(self.next_conn);
        self.conn_hub.insert(conn, hub);
        self.input(
            hub,
            ServerInput::ClientOpen {
                conn,
                peer: PeerInfo {
                    ip: ip.to_string(),
                    tls,
                    ..PeerInfo::default()
                },
            },
        );
        conn
    }

    /// A registered client that negotiated `undernet.org/resume` (`extra`: more caps): the connection and its token.
    fn resume_client(&mut self, hub: usize, nick: &str, extra: &str) -> (ConnId, String) {
        let conn = self.open_as(hub, ALICE_IP, false);
        self.send(
            conn,
            &format!(
                "CAP LS 302\r\nNICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nCAP REQ :{CAP}{extra}\r\nCAP END\r\n"
            ),
        );
        self.run(50);
        let lines = self.take(conn);
        assert!(has(&lines, " 001 "), "{lines:?}");
        let token = token_in(&lines).unwrap_or_else(|| panic!("no token: {lines:?}"));
        (conn, token)
    }

    /// A new connection on `hub` that negotiates the cap and sends `RESUME <token>` before `CAP END`, as the spec's
    /// example; its lines after the next flush, and its own token.
    fn resume_on(&mut self, hub: usize, token: &str) -> (ConnId, Vec<String>, String) {
        self.resume_from(hub, ALICE_IP, token)
    }

    /// [`Mesh::resume_on`] from a connection of `ip`.
    fn resume_from(&mut self, hub: usize, ip: &str, token: &str) -> (ConnId, Vec<String>, String) {
        let conn = self.open_as(hub, ip, false);
        self.send(
            conn,
            &format!(
                "CAP LS 302\r\nNICK backup\r\nUSER d 0 * :d\r\nCAP REQ :{CAP}\r\nRESUME {token}\r\nCAP END\r\n"
            ),
        );
        self.run(50);
        let lines = self.take(conn);
        let mine = token_in(&lines).unwrap_or_else(|| panic!("no token: {lines:?}"));
        (conn, lines, mine)
    }

    /// [`Mesh::login`] with `undernet.org/resume` among `caps`: the connection and its token.
    fn login_token(&mut self, hub: usize, ip: &str, caps: &str, account: &str) -> (ConnId, String) {
        let conn = self.open_as(hub, ip, true);
        self.send(conn, &format!("CAP LS 302\r\nCAP REQ :{caps} sasl\r\n"));
        let token = token_in(&self.take(conn)).expect("token");
        let b64 = BASE64.encode(format!("\0{account}\0{PASSWORD}"));
        self.send(
            conn,
            &format!("AUTHENTICATE PLAIN\r\nAUTHENTICATE {b64}\r\n"),
        );
        assert!(has(&self.take(conn), " 903 "));
        (conn, token)
    }

    fn sid_of(&self, hub: usize, nick: &str) -> SessionId {
        self.server(hub).find_user(nick).expect("user")
    }
}

/// alice (hub1, resumable) and bob (hub3) in `#c`; returns (mesh, alice, alice's token, bob).
fn setup_resume(m: &mut Mesh) -> (ConnId, String, ConnId) {
    let (alice, token) = m.resume_client(0, "alice", "");
    let bob = m.plain(2, BOB_IP, "bob");
    m.send(alice, "JOIN #c\r\n");
    m.send(bob, "JOIN #c\r\n");
    m.run(100);
    m.take(alice);
    m.take(bob);
    (alice, token, bob)
}

/// No line about alice leaving or joining reached `lines`.
fn quiet_about_alice(lines: &[String]) -> bool {
    !lines.iter().any(|l| {
        l.starts_with(":alice!") && [" QUIT", " JOIN", " PART"].iter().any(|v| l.contains(v))
    })
}

#[test]
fn cap_offer_and_tokens() {
    // Off by default: not listed.
    let mut off = Mesh::new(3);
    let c = off.open_as(0, ALICE_IP, true);
    off.send(c, "CAP LS 302\r\n");
    assert!(!has(&off.take(c), CAP));
    // TLS only by default: listed on TLS, not on plaintext.
    let mut m = rmesh_with(|_, cfg| cfg.resume.tls_only = true);
    let plain = m.open_as(0, ALICE_IP, false);
    m.send(plain, "CAP LS 302\r\n");
    assert!(!has(&m.take(plain), CAP));
    let tls = m.open_as(0, ALICE_IP, true);
    m.send(tls, "CAP LS 302\r\n");
    assert!(has(&m.take(tls), CAP));
    // The token comes with the ACK, before registration; its hash reaches every server once registered.
    m.send(tls, &format!("CAP REQ :{CAP}\r\n"));
    let lines = m.take(tls);
    assert!(has(&lines, &format!("CAP * ACK :{CAP}")), "{lines:?}");
    let token = token_in(&lines).expect("token");
    assert_eq!(token.len(), 64);
    m.send(tls, "NICK alice\r\nUSER a 0 * :a\r\nCAP END\r\n");
    m.run(100);
    let sid = m.sid_of(0, "alice");
    for hub in 0..3 {
        let r = m.server(hub).state().users[&sid]
            .resume
            .clone()
            .expect("resumable");
        assert_eq!(r.token_hash, crate::resume::token_hash(&token));
        assert!(r.tls);
        assert_eq!(r.hold_ms, 5_000);
    }
    // Dropping the cap drops the token.
    m.send(tls, &format!("CAP REQ :-{CAP}\r\n"));
    m.run(100);
    assert_eq!(m.server(1).state().users[&sid].resume, None);
}

#[test]
fn resume_on_the_same_server_after_a_drop() {
    let mut m = rmesh();
    let (alice, token, bob) = setup_resume(&mut m);
    let sid = m.sid_of(0, "alice");
    m.drop_conn(alice);
    m.run(100);
    let held = m.server(1).state().users[&sid]
        .resume
        .clone()
        .expect("resumable");
    assert!(held.held.is_some(), "held everywhere");
    let (c2, lines, mine) = m.resume_on(0, &token);
    assert_eq!(verb(&lines[0]), "CAP");
    assert!(
        has(&lines, ":hub1.testnet RESUME SUCCESS alice"),
        "{lines:?}"
    );
    assert!(has(&lines, " 001 alice "), "{lines:?}");
    assert!(has(&lines, ":alice!alice@192.0.2.20 JOIN #c"), "{lines:?}");
    assert!(has(&lines, " 353 alice = #c :"), "{lines:?}");
    assert_eq!(m.server(0).session_of(c2), Some(sid));
    for hub in 0..3 {
        let u = &m.server(hub).state().users[&sid];
        assert_eq!(u.nick, "alice");
        assert_eq!(u.generation.0, 1);
        assert_eq!(
            u.resume.as_ref().map(|r| (r.token_hash, r.held.is_some())),
            Some((crate::resume::token_hash(&mine), false)),
            "the new connection's token is the session's"
        );
    }
    m.run(200);
    assert!(quiet_about_alice(&m.take(bob)));
    // Alice speaks through the new connection.
    m.send(c2, "PRIVMSG #c :back\r\n");
    m.run(50);
    assert!(has(
        &m.take(bob),
        ":alice!alice@192.0.2.20 PRIVMSG #c :back"
    ));
    assert_eq!(m.server(0).counters().resumes, 1);
    // The old token is gone.
    let (_, lines, _) = m.resume_on(1, &token);
    assert!(has(&lines, "FAIL RESUME INVALID_TOKEN"), "{lines:?}");
}

#[test]
fn resume_on_another_server_moves_the_session_silently() {
    let mut m = rmesh();
    let (alice, token, bob) = setup_resume(&mut m);
    let sid = m.sid_of(0, "alice");
    m.drop_conn(alice);
    m.run(100);
    let (c2, lines, _) = m.resume_on(1, &token);
    assert!(
        has(&lines, ":hub2.testnet RESUME SUCCESS alice"),
        "{lines:?}"
    );
    assert!(has(&lines, "JOIN #c"), "{lines:?}");
    for hub in 0..3 {
        let u = &m.server(hub).state().users[&sid];
        assert_eq!(u.owner.server, ServerId(2));
        assert_eq!(u.host, "192.0.2.20", "the old visible host");
    }
    m.send(c2, "PRIVMSG #c :from hub2\r\n");
    m.run(200);
    let b = m.take(bob);
    assert!(quiet_about_alice(&b), "{b:?}");
    assert!(has(&b, "PRIVMSG #c :from hub2"), "{b:?}");
    // WHOIS from bob names hub2 now.
    m.send(bob, "WHOIS alice\r\n");
    assert!(has(&m.take(bob), " 312 bob alice hub2.testnet "));
}

/// The client resumes before its old connection noticed anything (the spec's recommended order): the old
/// connection is closed without a QUIT, on the same server and on another.
#[test]
fn resume_while_the_old_connection_is_alive() {
    for hub in [0, 1] {
        let mut m = rmesh();
        let (alice, token, bob) = setup_resume(&mut m);
        let (c2, lines, _) = m.resume_on(hub, &token);
        assert!(has(&lines, "RESUME SUCCESS alice"), "{lines:?}");
        m.run(100);
        let old = m.take(alice);
        assert!(has(&old, "ERROR :Closing Link: alice"), "{old:?}");
        assert!(has(&old, "(Session resumed)"), "{old:?}");
        assert!(m.closed.contains_key(&alice));
        assert!(m.server(0).client(alice).is_none());
        assert!(quiet_about_alice(&m.take(bob)), "hub {hub}");
        m.send(c2, "PRIVMSG #c :hi\r\n");
        m.run(50);
        assert!(has(&m.take(bob), "PRIVMSG #c :hi"));
    }
}

/// The replay after `RESUME SUCCESS`, in the spec's order: the registration burst (001-005, LUSERS, MOTD), the own
/// modes as a MODE from the client itself, then per channel JOIN, 332/333, 353/366.
#[test]
fn replay_order() {
    let mut m = rmesh();
    let (alice, token, _bob) = setup_resume(&mut m);
    m.send(alice, "MODE alice +i\r\nTOPIC #c :the topic\r\nJOIN #d\r\n");
    m.run(100);
    m.drop_conn(alice);
    m.run(100);
    let (_, lines, _) = m.resume_on(0, &token);
    let verbs: Vec<&str> = lines.iter().map(|l| verb(l)).collect();
    let at = |v: &str| {
        verbs
            .iter()
            .position(|x| *x == v)
            .unwrap_or_else(|| panic!("{v} in {lines:?}"))
    };
    let success = lines
        .iter()
        .position(|l| l.contains("RESUME SUCCESS alice"))
        .expect("success");
    let order = [
        success,
        at("001"),
        at("002"),
        at("003"),
        at("004"),
        at("005"),
        at("251"),
        at("422"),
        at("MODE"),
    ];
    assert!(order.windows(2).all(|w| w[0] < w[1]), "{lines:?}");
    assert!(
        has(&lines, ":alice!alice@192.0.2.20 MODE alice :+i"),
        "{lines:?}"
    );
    // Per channel: JOIN, topic (only #c has one), NAMES, end of NAMES.
    let rest: Vec<&str> = verbs[at("MODE") + 1..].to_vec();
    assert_eq!(
        rest,
        vec!["JOIN", "332", "333", "353", "366", "JOIN", "353", "366"],
        "{lines:?}"
    );
    assert!(!has(&lines, " 900 "), "no account line");
}

#[test]
fn invalid_token_then_registration_continues() {
    let mut m = rmesh();
    let c = m.open_as(0, ALICE_IP, false);
    m.send(
        c,
        &format!("CAP LS 302\r\nNICK carol\r\nUSER c 0 * :c\r\nCAP REQ :{CAP}\r\nRESUME nonsense\r\nCAP END\r\n"),
    );
    m.run(50);
    let lines = m.take(c);
    assert!(
        has(
            &lines,
            ":hub1.testnet FAIL RESUME INVALID_TOKEN :Cannot resume connection, token is not valid"
        ),
        "{lines:?}"
    );
    assert!(has(&lines, " 001 carol "), "{lines:?}");
    // After registration RESUME is refused.
    m.send(c, "RESUME nonsense\r\n");
    assert!(has(
        &m.take(c),
        "FAIL RESUME REGISTRATION_IS_COMPLETED :Cannot resume connection, connection registration has completed"
    ));
}

#[test]
fn lines_wait_for_the_resume_answer() {
    let mut m = rmesh();
    let (alice, token, bob) = setup_resume(&mut m);
    m.drop_conn(alice);
    m.run(100);
    let c = m.open_as(1, ALICE_IP, false);
    // JOIN right behind RESUME: it waits and runs as alice once resumed.
    m.send(
        c,
        &format!(
            "CAP LS 302\r\nCAP REQ :{CAP}\r\nRESUME {token}\r\nCAP END\r\nPRIVMSG #c :queued\r\n"
        ),
    );
    m.run(100);
    let lines = m.take(c);
    assert!(has(&lines, "RESUME SUCCESS alice"), "{lines:?}");
    assert!(!has(&lines, " 451 "), "{lines:?}");
    assert!(has(
        &m.take(bob),
        ":alice!alice@192.0.2.20 PRIVMSG #c :queued"
    ));
}

#[test]
fn cannot_resume_codes() {
    // Without the cap.
    let mut m = rmesh();
    let c = m.open_as(0, ALICE_IP, false);
    m.send(c, "RESUME abc\r\n");
    assert!(has(
        &m.take(c),
        "FAIL RESUME CANNOT_RESUME :Cannot resume connection, the undernet.org/resume capability is required"
    ));
    // Too many attempts (3 allowed).
    let c = m.open_as(0, ALICE_IP, false);
    m.send(c, &format!("CAP REQ :{CAP}\r\n"));
    for _ in 0..3 {
        m.send(c, "RESUME bad\r\n");
        assert!(has(&m.take(c), "FAIL RESUME INVALID_TOKEN"));
    }
    m.send(c, "RESUME bad\r\n");
    assert!(has(
        &m.take(c),
        "FAIL RESUME CANNOT_RESUME :Cannot resume connection, too many attempts"
    ));
    // The TLS policy: hub2 offers resume on TLS only and refuses a session whose connection was plaintext.
    let mut m = rmesh_with(|i, cfg| cfg.resume.tls_only = i == 2);
    let (alice, token) = m.resume_client(0, "alice", "");
    m.drop_conn(alice);
    m.run(100);
    let c = m.open_as(1, ALICE_IP, true);
    m.send(c, &format!("CAP REQ :{CAP}\r\nRESUME {token}\r\n"));
    let lines = m.take(c);
    assert!(
        has(
            &lines,
            "FAIL RESUME CANNOT_RESUME :Cannot resume connection, the session was not connected with TLS"
        ),
        "{lines:?}"
    );
}

/// `sasl_first`: a session with an account needs SASL before `RESUME` (`SASL_FIRST`), as the same account
/// (`INVALID_TOKEN` otherwise); the client authenticates and retries on the same connection.
#[test]
fn sasl_first_policy() {
    let mut m = rmesh_with(|_, cfg| cfg.resume.sasl_first = true);
    let (alice, token) = m.login_token(0, ALICE_IP, CAP, "acct");
    m.send(alice, "NICK alice\r\nUSER a 0 * :a\r\nCAP END\r\n");
    m.drop_conn(alice);
    m.run(100);
    let c = m.open_as(1, ALICE_IP, true);
    m.send(
        c,
        &format!("CAP LS 302\r\nCAP REQ :{CAP} sasl\r\nRESUME {token}\r\n"),
    );
    let lines = m.take(c);
    assert!(
        has(
            &lines,
            "FAIL RESUME SASL_FIRST :Cannot resume connection, authenticate with SASL first"
        ),
        "{lines:?}"
    );
    // Logged in as another account: the token is "not valid" (its validity for another account is not revealed).
    let other = m.login(1, ALICE_IP, CAP, "other");
    m.send(other, &format!("RESUME {token}\r\n"));
    assert!(has(&m.take(other), "FAIL RESUME INVALID_TOKEN"));
    // The same account: resumed.
    let b64 = BASE64.encode(format!("\0acct\0{PASSWORD}"));
    m.send(c, &format!("AUTHENTICATE PLAIN\r\nAUTHENTICATE {b64}\r\n"));
    m.send(c, &format!("RESUME {token}\r\nCAP END\r\n"));
    m.run(50);
    let lines = m.take(c);
    assert!(has(&lines, "RESUME SUCCESS alice"), "{lines:?}");
}

/// Without the policy a SASL login on the new connection is disregarded: the session keeps its own account.
#[test]
fn without_sasl_first_the_new_login_is_disregarded() {
    let mut m = rmesh();
    let (alice, token) = m.resume_client(0, "alice", "");
    let sid = m.sid_of(0, "alice");
    m.drop_conn(alice);
    m.run(100);
    let c = m.login(1, ALICE_IP, CAP, "someone");
    m.send(c, &format!("RESUME {token}\r\nCAP END\r\n"));
    m.run(50);
    assert!(has(&m.take(c), "RESUME SUCCESS alice"));
    assert_eq!(m.server(1).state().users[&sid].account, None);
}

#[test]
fn brb_holds_with_the_reason_as_away_and_expires_with_it_as_quit() {
    let mut m = rmesh();
    let (alice, _token, bob) = setup_resume(&mut m);
    let sid = m.sid_of(0, "alice");
    m.send(alice, "BRB :Software updates\r\n");
    let lines = m.take(alice);
    assert!(has(&lines, ":hub1.testnet BRB 7"), "{lines:?}");
    assert!(m.closed.contains_key(&alice));
    m.run(100);
    let u = &m.server(2).state().users[&sid];
    assert_eq!(u.away.as_deref(), Some("Software updates"));
    assert!(quiet_about_alice(&m.take(bob)));
    m.send(bob, "WHOIS alice\r\n");
    assert!(has(&m.take(bob), " 301 bob alice :Software updates"));
    // The window closes: QUIT with the reason, from the hold's expiry.
    m.run(7_500);
    let b = m.take(bob);
    assert!(
        has(&b, ":alice!alice@192.0.2.20 QUIT :Quit: Software updates"),
        "{b:?}"
    );
    for hub in 0..3 {
        assert!(!m.server(hub).state().users.contains_key(&sid));
    }
}

#[test]
fn brb_then_resume_restores_the_away_state() {
    let mut m = rmesh();
    let (alice, token, bob) = setup_resume(&mut m);
    let sid = m.sid_of(0, "alice");
    m.send(alice, "AWAY :lunch\r\nBRB :brb\r\n");
    m.run(100);
    assert_eq!(m.server(1).state().users[&sid].away.as_deref(), Some("brb"));
    let (_, lines, _) = m.resume_on(2, &token);
    assert!(has(&lines, "RESUME SUCCESS alice"), "{lines:?}");
    m.run(8_000);
    assert_eq!(
        m.server(1).state().users[&sid].away.as_deref(),
        Some("lunch")
    );
    assert!(quiet_about_alice(&m.take(bob)));
}

#[test]
fn cannot_brb() {
    let mut m = rmesh();
    let plain = m.plain(0, BOB_IP, "plain");
    m.send(plain, "BRB :x\r\n");
    assert!(has(
        &m.take(plain),
        ":hub1.testnet FAIL BRB CANNOT_BRB :BRB is not supported"
    ));
    let (alice, _) = m.resume_client(0, "alice", "");
    m.send(alice, "BRB\r\n");
    assert!(has(&m.take(alice), " 461 alice BRB "));
    let mut off = Mesh::new(3);
    let c = off.plain(0, BOB_IP, "carol");
    off.send(c, "BRB :x\r\n");
    assert!(has(&off.take(c), "FAIL BRB CANNOT_BRB"));
}

/// A lost connection is held for `hold_secs` (no QUIT meanwhile), then expires with the close reason.
#[test]
fn hold_on_disconnect_and_expiry() {
    let mut m = rmesh();
    let (alice, _token, bob) = setup_resume(&mut m);
    let sid = m.sid_of(0, "alice");
    m.drop_conn(alice);
    m.run(4_000);
    assert!(quiet_about_alice(&m.take(bob)));
    assert!(m.server(2).state().users.contains_key(&sid));
    m.run(1_500);
    let b = m.take(bob);
    assert!(
        has(&b, ":alice!alice@192.0.2.20 QUIT :Connection closed"),
        "{b:?}"
    );
    assert!(!m.server(0).state().users.contains_key(&sid));
}

#[test]
fn quit_and_clients_without_the_cap_are_not_held() {
    let mut m = rmesh();
    let (alice, _token, bob) = setup_resume(&mut m);
    m.send(alice, "QUIT :bye\r\n");
    m.run(100);
    assert!(has(&m.take(bob), "QUIT :Quit: bye"));
    let carol = m.plain(0, ALICE_IP, "carol");
    m.send(carol, "JOIN #c\r\n");
    m.run(100);
    m.take(bob);
    m.drop_conn(carol);
    m.run(100);
    assert!(has(
        &m.take(bob),
        ":carol!carol@192.0.2.20 QUIT :Connection closed"
    ));
    // `hold_on_disconnect` off: the session quits.
    let mut m = rmesh_with(|_, cfg| cfg.resume.hold_on_disconnect = false);
    let (alice, _token, bob) = setup_resume(&mut m);
    m.drop_conn(alice);
    m.run(100);
    assert!(has(&m.take(bob), "QUIT :Connection closed"));
}

impl Mesh {
    /// Open a connection with `peer`'s address, TLS state and certificate.
    fn open_peer(&mut self, hub: usize, peer: PeerInfo) -> ConnId {
        self.next_conn += 1;
        let conn = ConnId(self.next_conn);
        self.conn_hub.insert(conn, hub);
        self.input(hub, ServerInput::ClientOpen { conn, peer });
        conn
    }

    /// A registered resumable client logged in as `account` over `peer`: the connection and its token.
    fn resume_login(
        &mut self,
        hub: usize,
        nick: &str,
        account: &str,
        peer: PeerInfo,
    ) -> (ConnId, String) {
        let conn = self.open_peer(hub, peer);
        self.send(conn, &format!("CAP LS 302\r\nCAP REQ :{CAP} sasl\r\n"));
        let token = token_in(&self.take(conn)).expect("token");
        let b64 = BASE64.encode(format!("\0{account}\0{PASSWORD}"));
        self.send(
            conn,
            &format!("AUTHENTICATE PLAIN\r\nAUTHENTICATE {b64}\r\n"),
        );
        assert!(has(&self.take(conn), " 903 "));
        self.send(
            conn,
            &format!("NICK {nick}\r\nUSER {nick} 0 * :{nick}\r\nCAP END\r\n"),
        );
        self.run(50);
        assert!(has(&self.take(conn), " 001 "));
        (conn, token)
    }

    /// `RESUME <token>` on `hub` over `peer`, logged in first as `account` if given: the connection and its lines.
    fn resume_as(
        &mut self,
        hub: usize,
        token: &str,
        account: Option<&str>,
        peer: PeerInfo,
    ) -> (ConnId, Vec<String>) {
        let conn = self.open_peer(hub, peer);
        self.send(conn, &format!("CAP LS 302\r\nCAP REQ :{CAP} sasl\r\n"));
        if let Some(account) = account {
            let b64 = BASE64.encode(format!("\0{account}\0{PASSWORD}"));
            self.send(
                conn,
                &format!("AUTHENTICATE PLAIN\r\nAUTHENTICATE {b64}\r\n"),
            );
        }
        self.send(
            conn,
            &format!("NICK backup\r\nUSER d 0 * :d\r\nRESUME {token}\r\nCAP END\r\n"),
        );
        self.run(50);
        let lines = self.take(conn);
        (conn, lines)
    }
}

fn peer(ip: &str, tls: bool, cert: Option<&str>) -> PeerInfo {
    PeerInfo {
        ip: ip.to_string(),
        tls,
        cert_sha256: cert.map(str::to_string),
        ..PeerInfo::default()
    }
}

/// A session holding an operator grant resumes only on a connection that completed
/// SASL as the session's account, whatever `sasl_first` says: without a login `SASL_FIRST`, as another account
/// `INVALID_TOKEN`; an operator session without an account cannot be resumed at all.
#[test]
fn an_operator_session_resumes_only_after_sasl_as_its_account() {
    let mut m = rmesh();
    let (alice, token) = m.resume_login(0, "alice", "acct", peer(ALICE_IP, false, None));
    m.send(alice, "OPER global secret\r\n");
    m.run(50);
    assert!(m.server(0).is_oper(alice));
    m.drop_conn(alice);
    m.run(100);
    let (_, lines) = m.resume_as(0, &token, None, peer(ALICE_IP, false, None));
    assert!(has(&lines, "FAIL RESUME SASL_FIRST"), "{lines:?}");
    let (_, lines) = m.resume_as(0, &token, Some("other"), peer(ALICE_IP, false, None));
    assert!(has(&lines, "FAIL RESUME INVALID_TOKEN"), "{lines:?}");
    let (c, lines) = m.resume_as(0, &token, Some("acct"), peer(ALICE_IP, false, None));
    assert!(has(&lines, "RESUME SUCCESS alice"), "{lines:?}");
    assert!(m.server(0).is_oper(c));
    // Without an account no login can match.
    let (bob, token) = m.resume_client(0, "bob", "");
    m.send(bob, "OPER global secret\r\n");
    m.run(50);
    m.drop_conn(bob);
    m.run(100);
    let (_, lines) = m.resume_as(0, &token, Some("acct"), peer(ALICE_IP, false, None));
    assert!(has(&lines, "FAIL RESUME CANNOT_RESUME"), "{lines:?}");
}

/// An `OPER` grant of an entry that requires a client certificate survives a
/// resume only when the new connection presents one of the entry's certificates; otherwise the client is de-opered
/// (`MODE -o`, as IRCu shows a de-oper).
#[test]
fn a_certificate_operator_needs_the_certificate_to_stay_operator() {
    let cert = "ab".repeat(32);
    for (presented, keeps) in [(None, false), (Some(cert.as_str()), true)] {
        let mut m = rmesh_with(|_, cfg| {
            let mut tls = oper_block("tlsop", false);
            tls.cert_sha256 = vec!["ab".repeat(32)];
            cfg.opers.push(tls);
        });
        let (alice, token) = m.resume_login(0, "alice", "acct", peer(ALICE_IP, true, Some(&cert)));
        m.send(alice, "OPER tlsop secret\r\n");
        m.run(50);
        assert!(m.server(0).is_oper(alice));
        m.drop_conn(alice);
        m.run(100);
        let (c, lines) = m.resume_as(0, &token, Some("acct"), peer(ALICE_IP, true, presented));
        assert!(has(&lines, "RESUME SUCCESS alice"), "{lines:?}");
        assert_eq!(m.server(0).is_oper(c), keeps, "{presented:?}");
        assert_eq!(has(&lines, " MODE alice :-o"), !keeps, "{lines:?}");
    }
}

/// A session on TLS (`+z`) is not taken over by a plaintext connection, so `+z` and
/// what `+Z` channels admit cannot go stale.
#[test]
fn a_tls_session_is_not_resumed_over_plaintext() {
    let mut m = rmesh();
    let (alice, token) = m.resume_login(0, "alice", "acct", peer(ALICE_IP, true, None));
    m.drop_conn(alice);
    m.run(100);
    let (_, lines) = m.resume_as(1, &token, Some("acct"), peer(ALICE_IP, false, None));
    assert!(
        has(
            &lines,
            "FAIL RESUME CANNOT_RESUME :Cannot resume connection, the session is connected with TLS"
        ),
        "{lines:?}"
    );
    let (_, lines) = m.resume_as(1, &token, Some("acct"), peer(ALICE_IP, true, None));
    assert!(has(&lines, "RESUME SUCCESS alice"), "{lines:?}");
}

/// The replay's own MODE lists the replicated user modes too, as `221` does: `+z` of a TLS session and `+d` set by
/// the client, beside the connection's `+i`.
#[test]
fn replay_mode_lists_the_replicated_user_modes() {
    let mut m = rmesh();
    let (alice, token) = m.resume_login(0, "alice", "acct", peer(ALICE_IP, true, None));
    m.send(alice, "MODE alice +id\r\n");
    m.run(100);
    m.drop_conn(alice);
    m.run(100);
    let (_, lines) = m.resume_as(1, &token, Some("acct"), peer(ALICE_IP, true, None));
    assert!(has(&lines, "RESUME SUCCESS alice"), "{lines:?}");
    assert!(has(&lines, " MODE alice :+idz"), "{lines:?}");
}

impl Mesh {
    /// A registered Hydra primary logged in as `acct` over `peer`, opered as `oper` if given: the
    /// connection and its session.
    fn hydra_primary(&mut self, peer: PeerInfo, oper: Option<&str>) -> (ConnId, Started) {
        let conn = self.open_peer(0, peer);
        self.send(
            conn,
            &format!("CAP LS 302\r\nCAP REQ :{HYDRA_CAPS} sasl\r\n"),
        );
        let b64 = BASE64.encode(format!("\0acct\0{PASSWORD}"));
        self.send(
            conn,
            &format!("AUTHENTICATE PLAIN\r\nAUTHENTICATE {b64}\r\n"),
        );
        self.send(conn, "NICK alice\r\nUSER alice 0 * :alice\r\nCAP END\r\n");
        self.run(50);
        assert!(has(&self.take(conn), " 001 "));
        if let Some(name) = oper {
            self.send(conn, &format!("OPER {name} secret\r\n"));
            self.run(50);
            assert!(self.server(0).is_oper(conn));
        }
        let e = self.started(conn);
        self.run(100);
        (conn, e)
    }

    /// `HYDRA ATTACH` on `hub` over `peer` (logged in as `acct`): the connection and its lines.
    fn attach_peer(&mut self, hub: usize, peer: PeerInfo, e: &Started) -> (ConnId, Vec<String>) {
        let conn = self.open_peer(hub, peer);
        self.send(
            conn,
            &format!("CAP LS 302\r\nCAP REQ :{HYDRA_CAPS} sasl\r\n"),
        );
        let b64 = BASE64.encode(format!("\0acct\0{PASSWORD}"));
        self.send(
            conn,
            &format!("AUTHENTICATE PLAIN\r\nAUTHENTICATE {b64}\r\n"),
        );
        self.send(
            conn,
            &format!("HYDRA ATTACH {} {}\r\nCAP END\r\n", e.session, e.token),
        );
        self.run(300);
        let lines = self.take(conn);
        (conn, lines)
    }
}

/// Every attachment is on TLS: a plaintext connection is not offered the cap, so its attach fails `NEED_CAPS`, and no
/// promotion can leave `+z` (and what `+Z` channels admit) on a plaintext primary.
#[test]
fn a_plaintext_connection_cannot_attach() {
    let mut m = Mesh::with(3, |_, _| {});
    let (_alice, e) = m.hydra_primary(peer(IP, true, None), None);
    let (c, lines) = m.attach_peer(1, peer(IP, false, None), &e);
    assert!(has(&lines, "FAIL HYDRA NEED_CAPS"), "{lines:?}");
    assert!(m.closed.contains_key(&c));
    let (_, lines) = m.attach_peer(1, peer(IP, true, None), &e);
    assert!(has(&lines, "HYDRA STANDBY "), "{lines:?}");
}

/// A Hydra promotion keeps a certificate-bound `OPER` grant only when the new
/// primary presents one of the entry's certificates; otherwise it is de-opered (`MODE -o`).
#[test]
fn a_promotion_keeps_a_certificate_operator_only_with_the_certificate() {
    let cert = "ab".repeat(32);
    for (presented, keeps) in [(None, false), (Some(cert.as_str()), true)] {
        let mut m = Mesh::with(3, |_, cfg| {
            let mut tls = oper_block("tlsop", false);
            tls.cert_sha256 = vec!["ab".repeat(32)];
            cfg.opers.push(tls);
        });
        let (alice, e) = m.hydra_primary(peer(IP, true, Some(&cert)), Some("tlsop"));
        let (standby, lines) = m.attach_peer(1, peer(IP, true, presented), &e);
        assert!(has(&lines, "HYDRA STANDBY "), "{lines:?}");
        m.run(200);
        m.take(standby);
        m.drop_conn(alice);
        m.run(500);
        let lines = m.take(standby);
        assert!(has(&lines, "HYDRA PRIMARY "), "{lines:?}");
        assert_eq!(m.server(1).is_oper(standby), keeps, "{presented:?}");
        assert_eq!(has(&lines, " MODE alice :-o"), !keeps, "{lines:?}");
        let sid: SessionId = e.session.parse().expect("sid");
        assert_eq!(
            m.server(2).state().users[&sid].oper.is_some(),
            keeps,
            "replicated"
        );
    }
}

/// Three hubs advertising rules `max_rules` (above the released version through `allow_unreleased_rules`), run until
/// every hub runs it.
fn mesh_at_rules(max_rules: u16) -> Mesh {
    mesh_at_rules_with(max_rules, |_, _| {})
}

/// [`mesh_at_rules`] with `tweak` per hub.
fn mesh_at_rules_with(max_rules: u16, tweak: impl Fn(usize, &mut ServerConfig)) -> Mesh {
    let mut m = Mesh::build_all(
        3,
        &[],
        tweak,
        |_, n| {
            n.allow_unreleased_rules = max_rules > ircu3_core::rules::SUPPORTED_MAX_RULES;
            n.max_rules_version = max_rules;
        },
        true,
    );
    for _ in 0..40 {
        if (0..3).all(|i| m.server(i).state().rules_version == max_rules) {
            return m;
        }
        m.run(250);
    }
    panic!("rules {max_rules} not activated");
}

/// Rules 2: the introduction carries the primary's certificate fingerprint; a promotion to a standby with another
/// certificate replicates the new one (`UserTlsFingerprint`) to every server, and one without a certificate clears
/// it. On rules 1 no fingerprint is replicated at all.
#[test]
fn a_promotion_replicates_the_new_certificate_fingerprint() {
    let (first, second) = ("0a".repeat(32), "0b".repeat(32));
    let mut m = mesh_at_rules(2);
    let (alice, e) = m.hydra_primary(peer(IP, true, Some(&first)), None);
    let sid: SessionId = e.session.parse().expect("sid");
    let fp = |m: &Mesh, i: usize| m.server(i).state().tls_fingerprints.get(&sid).cloned();
    assert_eq!(fp(&m, 2), Some(first.clone()));
    let (standby, lines) = m.attach_peer(1, peer(IP, true, Some(&second)), &e);
    assert!(has(&lines, "HYDRA STANDBY "), "{lines:?}");
    m.run(200);
    m.drop_conn(alice);
    m.run(500);
    assert!(has(&m.take(standby), "HYDRA PRIMARY "));
    for i in 0..3 {
        assert_eq!(fp(&m, i), Some(second.clone()), "hub{}", i + 1);
    }
    // Back to a connection without a certificate: the fingerprint goes. The attach takes the new primary's token.
    let token = m.hydra_seen[&standby].token.clone().expect("new token");
    let e = Started {
        token: token[1].clone(),
        ..e
    };
    let (third, lines) = m.attach_peer(2, peer(IP, true, None), &e);
    assert!(has(&lines, "HYDRA STANDBY "), "{lines:?}");
    m.run(200);
    m.drop_conn(standby);
    m.run(500);
    assert!(has(&m.take(third), "HYDRA PRIMARY "));
    for i in 0..3 {
        assert_eq!(fp(&m, i), None, "hub{}", i + 1);
    }

    let mut m = mesh_at_rules(1);
    let (alice, e) = m.hydra_primary(peer(IP, true, Some(&first)), None);
    let sid: SessionId = e.session.parse().expect("sid");
    assert_eq!(
        m.server(2).state().tls_fingerprints.get(&sid).cloned(),
        None
    );
    let (standby, _) = m.attach_peer(1, peer(IP, true, Some(&second)), &e);
    m.run(200);
    m.drop_conn(alice);
    m.run(500);
    assert!(has(&m.take(standby), "HYDRA PRIMARY "));
    assert_eq!(
        m.server(2).state().tls_fingerprints.get(&sid).cloned(),
        None
    );
}

/// Rules 2: a `RESUME` on another server from a connection with another certificate replicates its fingerprint.
#[test]
fn a_resume_replicates_the_new_certificate_fingerprint() {
    let (first, second) = ("0a".repeat(32), "0b".repeat(32));
    let mut m = mesh_at_rules_with(2, |_, cfg| {
        cfg.resume.enabled = true;
        cfg.resume.tls_only = false;
    });
    let alice = m.open_peer(0, peer(ALICE_IP, true, Some(&first)));
    m.send(
        alice,
        &format!(
            "CAP LS 302\r\nNICK alice\r\nUSER alice 0 * :alice\r\nCAP REQ :{CAP}\r\nCAP END\r\n"
        ),
    );
    m.run(50);
    let token = token_in(&m.take(alice)).expect("token");
    let sid = m.sid_of(0, "alice");
    m.run(100);
    assert_eq!(
        m.server(2).state().tls_fingerprints.get(&sid).cloned(),
        Some(first)
    );
    m.drop_conn(alice);
    m.run(100);
    let conn = m.open_peer(1, peer("203.0.113.9", true, Some(&second)));
    m.send(
        conn,
        &format!(
            "CAP LS 302\r\nNICK backup\r\nUSER d 0 * :d\r\nCAP REQ :{CAP}\r\nRESUME {token}\r\nCAP END\r\n"
        ),
    );
    m.run(50);
    assert!(has(&m.take(conn), "RESUME SUCCESS alice"));
    m.run(100);
    for i in 0..3 {
        assert_eq!(
            m.server(i).state().tls_fingerprints.get(&sid).cloned(),
            Some(second.clone()),
            "hub{}",
            i + 1
        );
    }
}

/// A promotion to a standby with the same certificate keeps the fingerprint.
#[test]
fn a_promotion_with_the_same_certificate_keeps_the_fingerprint() {
    let cert = "0a".repeat(32);
    let mut m = mesh_at_rules(2);
    let (alice, e) = m.hydra_primary(peer(IP, true, Some(&cert)), None);
    let sid: SessionId = e.session.parse().expect("sid");
    let (standby, _) = m.attach_peer(1, peer(IP, true, Some(&cert)), &e);
    m.run(200);
    m.drop_conn(alice);
    m.run(500);
    assert!(has(&m.take(standby), "HYDRA PRIMARY "));
    for i in 0..3 {
        assert_eq!(
            m.server(i).state().tls_fingerprints.get(&sid).cloned(),
            Some(cert.clone())
        );
    }
}

/// The server that resumed a session replicates the new connection's address (`UserAddress`), so every server's
/// G-lines and bans match where the user is.
#[test]
fn a_resume_replicates_the_new_address() {
    let mut m = Mesh::with(3, |_, cfg| {
        cfg.resume.enabled = true;
        cfg.resume.tls_only = false;
    });
    let (alice, token) = m.resume_client(0, "alice", "");
    let sid = m.sid_of(0, "alice");
    assert_eq!(m.server(2).state().users[&sid].ip, ALICE_IP);
    m.drop_conn(alice);
    m.run(100);
    let (_, lines, _) = m.resume_from(1, "203.0.113.9", &token);
    assert!(has(&lines, "RESUME SUCCESS alice"), "{lines:?}");
    m.run(100);
    let u = &m.server(2).state().users[&sid];
    assert_eq!(u.ip, "203.0.113.9");
    assert_eq!(u.host, "203.0.113.9", "the host is the address here");
}

/// A Hydra promotion with `hydra_ip_check` off replicates the new primary's address, as a resume does.
#[test]
fn a_promotion_replicates_the_new_address() {
    let mut m = Mesh::with(3, |_, cfg| cfg.hydra_ip_check = false);
    let (alice, e) = m.hydra_primary(peer(IP, true, None), None);
    let (standby, lines) = m.attach_peer(1, peer("203.0.113.77", true, None), &e);
    assert!(has(&lines, "HYDRA STANDBY "), "{lines:?}");
    m.run(200);
    m.drop_conn(alice);
    m.run(500);
    assert!(has(&m.take(standby), "HYDRA PRIMARY "));
    let sid: SessionId = e.session.parse().expect("sid");
    let u = &m.server(2).state().users[&sid];
    assert_eq!(
        (u.ip.as_str(), u.host.as_str()),
        ("203.0.113.77", "203.0.113.77")
    );
}

/// The resuming connection passes the admission a registration would (G-lines and
/// `[[client]]` blocks, class and `maxlinks`), refused with the same lines, and the session stays held.
#[test]
fn a_resume_passes_admission() {
    let mut m = rmesh_with(|i, cfg| {
        if i == 2 {
            cfg.clients = vec![crate::config::ClientBlock {
                class: None,
                username: None,
                host: None,
                ip: Some("192.0.2.0/24".into()),
                password_hash: None,
                maxlinks: 10,
                port: 0,
            }];
        }
    });
    let (alice, token) = m.resume_client(0, "alice", "");
    let sid = m.sid_of(0, "alice");
    m.drop_conn(alice);
    m.run(100);
    let (c, _lines, _) = m.resume_from(1, "203.0.113.9", &token);
    let closed = m.closed.get(&c).cloned().unwrap_or_default();
    assert!(
        closed.contains("No Authorization - use another server"),
        "{closed:?}"
    );
    let user = &m.server(0).state().users[&sid];
    assert!(
        user.resume.as_ref().is_some_and(|r| r.held.is_some()),
        "still held"
    );
    assert_eq!(user.owner.server, ServerId(1));
    // From an admitted address the resume goes through.
    let c = m.open_as(1, "192.0.2.7", false);
    m.send(
        c,
        &format!("CAP LS 302\r\nCAP REQ :{CAP}\r\nRESUME {token}\r\nCAP END\r\n"),
    );
    m.run(50);
    assert!(has(&m.take(c), "RESUME SUCCESS alice"));
}

/// A Hydra primary whose connection drops without an eligible standby is held (not quit) when it negotiated resume;
/// `RESUME` makes the new connection the primary with a fresh Hydra token.
#[test]
fn hydra_primary_without_standby_is_held_and_resumed() {
    let mut m = rmesh();
    let (alice, token) = m.login_token(0, IP, &format!("{HYDRA_CAPS} {CAP}"), "acct");
    m.send(alice, "NICK alice\r\nUSER a 0 * :a\r\nCAP END\r\n");
    m.take(alice);
    let e = m.started(alice);
    let sid: SessionId = e.session.parse().expect("sid");
    m.drop_conn(alice);
    m.run(500);
    assert!(
        m.server(1).state().users[&sid]
            .resume
            .as_ref()
            .is_some_and(|r| r.held.is_some()),
        "held, not quit"
    );
    let c2 = m.login(1, IP, &format!("{HYDRA_CAPS} {CAP}"), "acct");
    m.send(c2, &format!("RESUME {token}\r\nCAP END\r\n"));
    m.run(300);
    let lines = m.take(c2);
    assert!(has(&lines, "RESUME SUCCESS alice"), "{lines:?}");
    assert!(has(&lines, "HYDRA PRIMARY 1"), "{lines:?}");
    assert!(
        hydra_args(&lines, "TOKEN").is_some_and(|t| t[0] == "1"),
        "{lines:?}"
    );
    let h = m.session(2, &e.session).expect("hydra");
    assert_eq!(h.primary.origin.server, ServerId(2));
}

/// The index of the first line containing `needle`.
fn at(lines: &[String], needle: &str) -> usize {
    lines
        .iter()
        .position(|l| l.contains(needle))
        .unwrap_or_else(|| panic!("no {needle}: {lines:?}"))
}

/// `HYDRA PRIMARY`, `TOKEN` and `SERVERS` of a resumed session are not part of the replay: untagged, after the resume
/// batch has ended, `PRIMARY` before `TOKEN`.
#[test]
fn hydra_lines_of_a_resume_follow_the_batch() {
    let mut m = rmesh();
    let caps = format!("{HYDRA_CAPS} {CAP} batch");
    let (alice, token) = m.login_token(0, IP, &caps, "acct");
    m.send(
        alice,
        "NICK alice\r\nUSER a 0 * :a\r\nCAP END\r\nJOIN #c\r\n",
    );
    m.run(50);
    m.take(alice);
    let e = m.started(alice);
    m.drop_conn(alice);
    m.run(500);
    let c2 = m.login(1, IP, &caps, "acct");
    m.send(c2, &format!("RESUME {token}\r\nCAP END\r\n"));
    m.run(500);
    let lines = m.take(c2);
    let open = at(&lines, " BATCH +");
    let reference = lines[open]
        .split(" BATCH +")
        .nth(1)
        .and_then(|r| r.split(' ').next())
        .expect("reference")
        .to_string();
    let close = at(&lines, &format!(" BATCH -{reference}"));
    assert!(at(&lines, " JOIN #c") < close, "{lines:?}");
    // As at the start of a session: `HYDRA SESSION <sid> <gen> <attach-id>` first, so a client that lost its state can
    // attach standbys again, then the role and the new token.
    let session = format!("HYDRA SESSION {} 1 ", e.session);
    for sub in [
        session.as_str(),
        "HYDRA PRIMARY 1",
        "HYDRA TOKEN 1 ",
        "HYDRA SERVERS",
    ] {
        let i = at(&lines, sub);
        assert!(i > close, "{sub} after the batch: {lines:?}");
        assert!(!lines[i].starts_with('@'), "{sub} untagged: {lines:?}");
    }
    assert!(at(&lines, &session) < at(&lines, "HYDRA PRIMARY 1"));
    assert!(at(&lines, "HYDRA PRIMARY 1") < at(&lines, "HYDRA TOKEN 1 "));
    let attach = lines[at(&lines, &session)]
        .rsplit(' ')
        .next()
        .expect("attach-id");
    assert_ne!(
        attach, e.attach,
        "the resumed primary is a new attachment: {lines:?}"
    );
}

/// A resumed Hydra session's `HYDRA SESSION` is the very first line after its resume batch ends, nothing between them:
/// neither the channel traffic that queued while the replay waited nor a `PING` that fell due meanwhile; `PRIMARY`
/// and `TOKEN` follow at once. A client decides from that line whether it resumed a Hydra session.
#[test]
fn hydra_session_is_the_first_line_after_the_resume_batch() {
    let mut m = rmesh();
    let caps = format!("{HYDRA_CAPS} {CAP} batch");
    let (alice, token) = m.login_token(0, IP, &caps, "acct");
    m.send(
        alice,
        "NICK alice\r\nUSER a 0 * :a\r\nCAP END\r\nJOIN #c\r\n",
    );
    let bob = m.plain(2, BOB_IP, "bob");
    m.send(bob, "JOIN #c\r\n");
    m.run(100);
    let e = m.started(alice);
    m.drop_conn(alice);
    m.run(500);
    // hub2 holds its view flushes: the resume's replay waits for the flush, bob's message queues behind it and the
    // resuming connection's PING falls due (the default class pings after 90 s of silence).
    let out = m.server_mut(1).hold_views(true);
    m.absorb(1, out);
    let c2 = m.login(1, IP, &caps, "acct");
    m.send(c2, &format!("RESUME {token}\r\nCAP END\r\n"));
    m.run(100);
    m.send(bob, "PRIVMSG #c :queued\r\n");
    m.run(91_000);
    let out = m.server_mut(1).hold_views(false);
    m.absorb(1, out);
    m.run(100);
    let lines = m.take(c2);
    assert!(has(&lines, "RESUME SUCCESS alice"), "{lines:?}");
    assert!(
        lines.iter().any(|l| verb(l) == "PING"),
        "a PING fell due: {lines:?}"
    );
    let close = at(&lines, " BATCH -");
    for (i, needle) in [
        format!("HYDRA SESSION {} 1 ", e.session),
        "HYDRA PRIMARY 1".to_string(),
        "HYDRA TOKEN 1 ".to_string(),
    ]
    .iter()
    .enumerate()
    {
        assert!(
            lines[close + 1 + i].contains(needle.as_str()),
            "{needle} at {}: {lines:?}",
            close + 1 + i
        );
    }
    assert!(at(&lines, "PRIVMSG #c :queued") > close + 3, "{lines:?}");
}

/// alice (hub1) as a Hydra primary that negotiated resume, with an acknowledged standby on hub2, bob (hub3) and alice
/// in `#c`: (alice, her resume token, the standby, bob, the session).
fn brb_setup(m: &mut Mesh) -> (ConnId, String, ConnId, ConnId, Started) {
    let caps = format!("{HYDRA_CAPS} {CAP}");
    let (alice, token) = m.login_token(0, IP, &caps, "acct");
    m.send(
        alice,
        "NICK alice\r\nUSER a 0 * :a\r\nCAP END\r\nJOIN #c\r\n",
    );
    let bob = m.plain(2, BOB_IP, "bob");
    m.send(bob, "JOIN #c\r\n");
    m.run(100);
    let e = m.started(alice);
    m.run(100);
    let (standby, lines) = m.attach(1, &e);
    assert!(has(&lines, "HYDRA STANDBY 0 "), "{lines:?}");
    m.run(300);
    let h = m.session(0, &e.session).expect("hydra");
    assert!(h.standbys.values().all(|s| s.acked), "acked");
    m.take(alice);
    m.take(standby);
    m.take(bob);
    (alice, token, standby, bob, e)
}

/// `BRB` holds a session with a standby instead of promoting it: the standby stays attached, keeps mirroring and
/// still cannot send; a `RESUME` takes the session at the next generation and detaches the standby (`REMOVED`).
#[test]
fn brb_with_a_standby_holds_and_a_resume_detaches_the_standby() {
    let mut m = rmesh();
    let (alice, token, standby, bob, e) = brb_setup(&mut m);
    let sid: SessionId = e.session.parse().expect("sid");
    m.send(alice, "BRB :updates\r\n");
    assert!(has(&m.take(alice), "BRB 7"));
    m.run(2_000);
    assert!(m.closed.contains_key(&alice));
    let s = m.take(standby);
    assert!(!notified(&s), "no promotion: {s:?}");
    assert!(!m.closed.contains_key(&standby));
    for hub in 0..3 {
        let u = &m.server(hub).state().users[&sid];
        assert_eq!(u.owner.server, ServerId(1), "hub{}", hub + 1);
        assert_eq!(u.generation.0, 0);
        assert!(u.resume.as_ref().is_some_and(|r| r.held.is_some()));
        assert_eq!(u.hydra.as_ref().map(|h| h.standbys.len()), Some(1));
    }
    assert!(quiet_about_alice(&m.take(bob)));
    m.send(bob, "PRIVMSG #c :still there?\r\n");
    m.send(standby, "PRIVMSG #c :yes\r\n");
    m.run(100);
    let s = m.take(standby);
    assert!(has(&s, "PRIVMSG #c :still there?"), "{s:?}");
    assert!(has(&s, "FAIL PRIVMSG NOT_PRIMARY"), "{s:?}");
    assert!(!has(&m.take(bob), ":yes"));
    // The standby's server cannot be promoted by HANDOFF either: only a primary may send it.
    m.send(standby, "HYDRA HANDOFF\r\n");
    assert!(has(&m.take(standby), "FAIL HYDRA NOT_PRIMARY"));
    let c = m.login(2, IP, &format!("{HYDRA_CAPS} {CAP}"), "acct");
    m.send(c, &format!("RESUME {token}\r\nCAP END\r\n"));
    m.run(500);
    let lines = m.take(c);
    assert!(has(&lines, "RESUME SUCCESS alice"), "{lines:?}");
    assert!(has(&lines, "HYDRA PRIMARY 1"), "{lines:?}");
    assert!(hydra_args(&lines, "TOKEN").is_some_and(|t| t[0] == "1"));
    assert!(has(&m.take(standby), "HYDRA DETACHED REMOVED"));
    assert!(m.closed.contains_key(&standby));
    let h = m.session(0, &e.session).expect("hydra");
    assert_eq!(h.primary.origin.server, ServerId(3));
    assert!(h.standbys.is_empty());
    assert!(quiet_about_alice(&m.take(bob)));
}

/// A `RESUME` on the standby's own server detaches it the same way.
#[test]
fn a_resume_on_the_standbys_server_detaches_it() {
    let mut m = rmesh();
    let (alice, token, standby, _bob, _e) = brb_setup(&mut m);
    m.send(alice, "BRB :away\r\n");
    m.run(500);
    let c = m.login(1, IP, &format!("{HYDRA_CAPS} {CAP}"), "acct");
    m.send(c, &format!("RESUME {token}\r\nCAP END\r\n"));
    m.run(500);
    let lines = m.take(c);
    assert!(has(&lines, "HYDRA PRIMARY 1"), "{lines:?}");
    let s = m.take(standby);
    assert!(has(&s, "HYDRA DETACHED REMOVED"), "{s:?}");
    assert!(m.closed.contains_key(&standby));
    assert!(!m.closed.contains_key(&c));
}

/// A `BRB` hold that expires ends the session: the standby is told `SESSION_ENDED`, observers see the quit.
#[test]
fn brb_with_a_standby_expires_into_session_ended() {
    let mut m = rmesh();
    let (alice, _token, standby, bob, e) = brb_setup(&mut m);
    m.send(alice, "BRB :gone\r\n");
    m.run(9_000);
    assert!(has(&m.take(standby), "HYDRA DETACHED SESSION_ENDED"));
    assert!(m.closed.contains_key(&standby));
    assert!(has(&m.take(bob), ":alice!"));
    let sid: SessionId = e.session.parse().expect("sid");
    assert!(!m.server(2).state().users.contains_key(&sid));
}

/// A held session is never promoted, not even when its owner's server is lost while a standby elsewhere is eligible:
/// it is held as an orphan instead.
#[test]
fn a_held_session_is_not_promoted_when_its_server_is_cut_off() {
    let mut m = Mesh::build(3, &[0], |_, cfg| {
        cfg.resume.enabled = true;
        cfg.resume.hold_secs = 30;
        cfg.resume.brb_secs = 30;
    });
    let (alice, _token, standby, _bob, e) = brb_setup(&mut m);
    m.send(alice, "BRB :away\r\n");
    m.run(500);
    m.set_link(0, 1, false);
    m.set_link(0, 2, false);
    m.run(8_000);
    assert!(!notified(&m.take(standby)), "no promotion");
    let sid: SessionId = e.session.parse().expect("sid");
    let u = &m.server(1).state().users[&sid];
    assert_eq!(u.generation.0, 0);
    assert!(u.resume.as_ref().and_then(|r| r.held.as_ref()).is_some());
}

/// With `batch` negotiated, the replay after `RESUME SUCCESS` is one `draft/resume-0.6` batch (spec "Resume Batch"):
/// the registration burst, the own MODE and the channels' JOIN/topic/NAMES all inside it, closed after the view burst.
#[test]
fn replay_is_one_resume_batch_with_batch() {
    let mut m = rmesh();
    let (alice, token, _bob) = setup_resume(&mut m);
    m.send(alice, "MODE alice +i\r\nTOPIC #c :the topic\r\n");
    m.run(100);
    m.drop_conn(alice);
    m.run(100);
    let conn = m.open_as(0, "203.0.113.9", false);
    m.send(
        conn,
        &format!(
            "CAP LS 302\r\nNICK backup\r\nUSER d 0 * :d\r\nCAP REQ :{CAP} batch\r\nRESUME {token}\r\nCAP END\r\n"
        ),
    );
    m.run(50);
    let lines = m.take(conn);
    let success = lines
        .iter()
        .position(|l| l.contains("RESUME SUCCESS alice"))
        .expect("success");
    assert!(!lines[success].starts_with('@'), "{lines:?}");
    let open = &lines[success + 1];
    let reference = open
        .strip_prefix(":hub1.testnet BATCH +")
        .and_then(|r| r.strip_suffix(" draft/resume-0.6"))
        .unwrap_or_else(|| panic!("batch open after success: {lines:?}"))
        .to_string();
    let close = lines
        .iter()
        .position(|l| *l == format!(":hub1.testnet BATCH -{reference}"))
        .unwrap_or_else(|| panic!("batch close: {lines:?}"));
    let inside = &lines[success + 2..close];
    let tag = format!("@batch={reference} ");
    assert!(inside.iter().all(|l| l.starts_with(&tag)), "{lines:?}");
    let verbs: Vec<&str> = inside.iter().map(|l| verb(l)).collect();
    for v in ["001", "005", "422", "MODE", "JOIN", "332", "353", "366"] {
        assert!(verbs.contains(&v), "{v} in the batch: {lines:?}");
    }
    assert_eq!(verbs.last(), Some(&"366"), "{lines:?}");
    // Nothing after the close carries the batch.
    assert!(!lines[close + 1..].iter().any(|l| l.contains(&tag)));
}

/// Without `batch` the same replay comes without framing (as `replay_order` shows).
#[test]
fn replay_without_batch_has_no_batch_lines() {
    let mut m = rmesh();
    let (alice, token, _bob) = setup_resume(&mut m);
    m.drop_conn(alice);
    m.run(100);
    let (_, lines, _) = m.resume_on(0, &token);
    assert!(!lines.iter().any(|l| l.contains("BATCH")), "{lines:?}");
    assert!(!lines.iter().any(|l| l.contains("batch=")), "{lines:?}");
}

/// A resumed connection that did not negotiate the cap is the primary but sees no `HYDRA` line at all, not even
/// the advice.
#[test]
fn a_resumed_primary_without_the_cap_sees_no_hydra_lines() {
    let mut m = Mesh::with(3, |_, cfg| {
        cfg.resume.enabled = true;
        cfg.resume.hold_secs = 5;
    });
    let (alice, token) = m.login_token(0, IP, &format!("{HYDRA_CAPS} {CAP}"), "acct");
    m.send(alice, "NICK alice\r\nUSER a 0 * :a\r\nCAP END\r\n");
    m.take(alice);
    let e = m.started(alice);
    m.drop_conn(alice);
    m.run(300);
    let c = m.login(1, IP, &format!("{CAP} message-tags"), "acct");
    m.send(c, &format!("RESUME {token}\r\nCAP END\r\n"));
    m.run(500);
    let lines = m.take(c);
    assert!(has(&lines, "RESUME SUCCESS alice"), "{lines:?}");
    // Membership changes would advise a primary with the cap again.
    let other = m.plain(2, "198.51.100.9", "other");
    m.send(other, "QUIT\r\n");
    m.run(500);
    let lines = [lines, m.take(c)].concat();
    assert!(!has(&lines, "HYDRA"), "{lines:?}");
    let h = m.session(2, &e.session).expect("still a Hydra session");
    assert_eq!(h.primary.origin.server, ServerId(2));
}
