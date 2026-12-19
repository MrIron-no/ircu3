//! Nick collisions of registrations racing on two servers, as clients see them: the log orders the two
//! introductions and the later one collides with the earlier as an ircu2 server's `NICK` from another server would
//! (`m_nick.c` 408-497). The loser's own client gets `436` and `ERROR :Closing Link`, the others its
//! `QUIT :Killed (<server> (<reason>))`. Over a mesh of real servers (`server::test_mesh`) whose link lags while
//! both register.

use crate::server::ConnId;
use crate::server::test_mesh::{Mesh, has};

/// Two hubs whose link may lag for a second and a half without either one losing sight of the other.
fn slow_mesh() -> Mesh {
    Mesh::build_all(
        2,
        &[],
        |_, _| {},
        |_, node| {
            node.reachability_timeout_ms = 3_000;
        },
        true,
    )
}

/// A client registering `nick` as user `ident` from `ip` on `hub` (no caps), its lines taken.
fn register(m: &mut Mesh, hub: usize, ip: &str, ident: &str, nick: &str) -> ConnId {
    let conn = m.open(hub, ip);
    m.send(
        conn,
        &format!("NICK {nick}\r\nUSER {ident} 0 * :{nick}\r\n"),
    );
    let lines = m.take(conn);
    assert!(lines.iter().any(|l| l.contains(" 001 ")), "{lines:?}");
    conn
}

/// `alice` registers on hub1 and, `gap_ms` later and before hub2 heard of her, another `alice` on hub2, which carol
/// (hub2) sees join `#c`. Returns (hub1's alice, hub2's alice, carol) once the link caught up, carol's lines taken
/// up to then.
fn race(m: &mut Mesh, gap_ms: u64, second: (&str, &str)) -> (ConnId, ConnId, ConnId) {
    let carol = register(m, 1, "198.51.100.3", "carol", "carol");
    m.send(carol, "JOIN #c\r\n");
    m.run(300);
    m.take(carol);
    m.pause(0, 1);
    let first = register(m, 0, "198.51.100.1", "al", "alice");
    m.run(gap_ms);
    let (ip, ident) = second;
    let other = register(m, 1, ip, ident, "alice");
    m.send(other, "JOIN #c\r\n");
    m.run(100);
    m.take(other);
    m.take(carol);
    m.resume(0, 1);
    m.run(500);
    (first, other, carol)
}

fn closed_by_collision(lines: &[String], server: &str, reason: &str) -> bool {
    has(lines, " 436 alice alice :Nickname collision KILL")
        && has(
            lines,
            &format!("ERROR :Closing Link: alice by {server} (Killed (*.testnet ({reason})))"),
        )
}

/// Another user (other IP and user name) registers the same nick a second and more later: the newer one is killed
/// "overruled by older nick" (`m_nick.c` 436, 446-447); the older keeps it.
#[test]
fn the_newer_of_two_users_is_killed() {
    let mut m = slow_mesh();
    let (first, other, carol) = race(&mut m, 1_500, ("198.51.100.2", "bo"));
    let lines = m.take(other);
    assert!(
        closed_by_collision(&lines, "hub2.testnet", "overruled by older nick"),
        "{lines:?}"
    );
    let lines = m.take(carol);
    assert!(
        has(
            &lines,
            ":alice!bo@198.51.100.2 QUIT :Killed (*.testnet (overruled by older nick))"
        ),
        "{lines:?}"
    );
    assert!(m.take(first).is_empty());
    m.send(first, "WHOIS alice\r\n");
    assert!(has(&m.take(first), " 311 alice alice al "));
    for hub in 0..2 {
        let state = m.server(hub).state();
        assert_eq!(
            state.users.values().filter(|u| u.nick == "alice").count(),
            1
        );
    }
}

/// The same user name from the same IP: the user reconnected elsewhere, so the older one is killed "nick collision
/// from same user@host" and the newer keeps the nick.
#[test]
fn the_older_of_the_same_user_is_killed() {
    let mut m = slow_mesh();
    let (first, other, carol) = race(&mut m, 1_500, ("198.51.100.1", "al"));
    let lines = m.take(first);
    assert!(
        closed_by_collision(&lines, "hub1.testnet", "nick collision from same user@host"),
        "{lines:?}"
    );
    assert!(m.take(other).is_empty());
    assert!(m.take(carol).is_empty(), "carol never saw the older one");
    for hub in 0..2 {
        let state = m.server(hub).state();
        assert_eq!(
            state.users.values().filter(|u| u.nick == "alice").count(),
            1
        );
    }
}

/// Both in the same second (IRCu's nick TS is in seconds): both are killed (`m_nick.c` 476-495).
#[test]
fn both_are_killed_in_the_same_second() {
    let mut m = slow_mesh();
    let (first, other, carol) = race(&mut m, 0, ("198.51.100.2", "bo"));
    assert!(closed_by_collision(
        &m.take(first),
        "hub1.testnet",
        "overruled by older nick"
    ));
    assert!(closed_by_collision(
        &m.take(other),
        "hub2.testnet",
        "overruled by older nick"
    ));
    assert!(has(
        &m.take(carol),
        ":alice!bo@198.51.100.2 QUIT :Killed (*.testnet (overruled by older nick))"
    ));
    for hub in 0..2 {
        assert!(
            m.server(hub)
                .state()
                .users
                .values()
                .all(|u| u.nick != "alice")
        );
    }
}

/// A Hydra session is one user whatever its connections: when it loses a collision (here hub3's alice, another user,
/// took the nick a second and more earlier while hub3's links lagged), the kill ends the whole session as an operator
/// `KILL` does (hydra.md): the primary gets `436` and `ERROR :Closing Link`, the standby `HYDRA DETACHED
/// SESSION_ENDED`.
#[test]
fn a_hydra_session_that_loses_a_collision_ends_on_every_connection() {
    let mut m = Mesh::build_all(
        3,
        &[],
        |_, _| {},
        |_, node| {
            node.reachability_timeout_ms = 3_000;
        },
        true,
    );
    m.pause(0, 2);
    m.pause(1, 2);
    let older = register(&mut m, 2, "198.51.100.9", "x", "alice");
    m.run(1_500);
    let primary = m.hydra_client(0, "alice", "acct");
    let started = m.started(primary);
    m.run(100);
    let (standby, lines) = m.attach(1, &started);
    assert!(has(&lines, "HYDRA STANDBY 0 "), "{lines:?}");
    m.run(200);
    m.take(primary);
    m.take(standby);
    m.resume(0, 2);
    m.resume(1, 2);
    m.run(500);
    let lines = m.take(primary);
    assert!(
        closed_by_collision(&lines, "hub1.testnet", "overruled by older nick"),
        "{lines:?}"
    );
    let lines = m.take(standby);
    assert!(has(&lines, " HYDRA DETACHED SESSION_ENDED"), "{lines:?}");
    assert!(m.closed.contains_key(&standby), "{lines:?}");
    assert!(m.take(older).is_empty());
    for hub in 0..3 {
        let state = m.server(hub).state();
        assert_eq!(
            state.users.values().filter(|u| u.nick == "alice").count(),
            1
        );
        assert!(
            state.users.values().all(|u| u.hydra.is_none()),
            "no session left"
        );
    }
}
