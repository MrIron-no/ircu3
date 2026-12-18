//! `HYDRA SERVERS` advice (hydra.md "HYDRA SERVERS advice"): sent to the primary after `HYDRA SESSION` and
//! `HYDRA PRIMARY`, re-sent when it changes, client addresses only; and `FAIL HYDRA NOT_REACHABLE` for an attach a
//! server cannot serve from its view of a split.

use super::*;

/// Every `HYDRA SERVERS` advice in `lines`, in order.
fn advices(lines: &[String]) -> Vec<Vec<String>> {
    lines
        .iter()
        .filter_map(|l| {
            let mut words = l.split(' ').skip_while(|w| *w != "HYDRA");
            words.next()?;
            (words.next()? == "SERVERS").then(|| words.map(str::to_string).collect())
        })
        .collect()
}

fn sorted(mut v: Vec<String>) -> Vec<String> {
    v.sort();
    v
}

fn addrs(ids: &[u32]) -> Vec<String> {
    sorted(ids.iter().map(|&i| client_addr(i)).collect())
}

#[test]
fn the_primary_is_advised_at_registration_and_again_on_every_change() {
    let mut m = Mesh::new(4);
    let alice = m.login(0, IP, HYDRA_CAPS, "acct");
    m.send(alice, "NICK alice\r\nUSER alice 0 * :alice\r\nCAP END\r\n");
    m.run(100);
    let lines = m.take(alice);
    let session_at = lines.iter().position(|l| l.contains(" HYDRA SESSION "));
    let servers_at = lines.iter().position(|l| l.contains(" HYDRA SERVERS"));
    assert!(
        session_at.is_some() && servers_at > session_at,
        "SERVERS after SESSION: {lines:?}"
    );
    let a = advices(&lines);
    assert_eq!(a.len(), 1, "{lines:?}");
    // Every other hub, client addresses only (never a server name), its own server excluded.
    assert_eq!(sorted(a[0].clone()), addrs(&[2, 3, 4]));
    assert!(a[0].iter().all(|x| !x.contains("hub")), "{a:?}");
    let e = Started {
        session: hydra_args(&lines, "SESSION").expect("session")[0].clone(),
        attach: String::new(),
        token: hydra_args(&lines, "TOKEN").expect("token")[1].clone(),
    };
    // Nothing changed: no new advice.
    m.run(1_000);
    assert!(advices(&m.take(alice)).is_empty());
    // A standby attaches on the first advised server: re-advised without it; the standby is never advised.
    let first = a[0][0].clone();
    let hub = (2..=4)
        .find(|&i| client_addr(i) == first)
        .expect("advised hub") as usize
        - 1;
    let (standby, lines) = m.attach(hub, &e);
    assert!(has(&lines, "HYDRA STANDBY 0 "), "{lines:?}");
    m.run(200);
    assert!(advices(&m.take(standby)).is_empty());
    let a = advices(&m.take(alice));
    assert_eq!(a.len(), 1, "{a:?}");
    let mut expect: Vec<u32> = vec![2, 3, 4];
    expect.retain(|&i| client_addr(i) != first);
    assert_eq!(sorted(a[0].clone()), addrs(&expect));
    // The standby goes: advised again with its server.
    m.send(standby, "QUIT :bye\r\n");
    m.run(300);
    let a = advices(&m.take(alice));
    assert_eq!(a.len(), 1, "{a:?}");
    assert_eq!(sorted(a[0].clone()), addrs(&[2, 3, 4]));
}

#[test]
fn advice_follows_visibility_and_can_be_empty() {
    let mut m = Mesh::new(3);
    let alice = m.hydra_client(0, "alice", "acct");
    m.started(alice);
    m.run(100);
    m.take(alice);
    // hub3 split off (hub1 and hub2 stay together): hub3 is no longer advised.
    m.set_link(0, 2, false);
    m.set_link(1, 2, false);
    m.run(5_000);
    let a = advices(&m.take(alice));
    assert_eq!(a.last(), Some(&vec![client_addr(2)]), "{a:?}");
    // hub2 too: nothing to advise, an empty `HYDRA SERVERS`.
    m.set_link(0, 1, false);
    m.run(5_000);
    let lines = m.take(alice);
    assert!(
        lines.iter().any(|l| l.ends_with(" HYDRA SERVERS")),
        "empty advice: {lines:?}"
    );
    // Heal: both advised again.
    m.set_link(0, 1, true);
    m.set_link(0, 2, true);
    m.set_link(1, 2, true);
    m.run(6_000);
    let a = advices(&m.take(alice));
    assert_eq!(a.last().cloned().map(sorted), Some(addrs(&[2, 3])), "{a:?}");
}

#[test]
fn a_promoted_standby_is_advised_after_its_primary_line() {
    let (mut m, _alice, standby, _bob, _e) = setup_leaf();
    // Leaf hub1 fails: hub2's standby is promoted; hub1 is gone and hub2 holds the primary, so only hub3 is left.
    m.set_link(0, 1, false);
    m.set_link(0, 2, false);
    m.run(5_000);
    let s = m.take(standby);
    let primary_at = s.iter().position(|l| l.contains(" HYDRA PRIMARY 1"));
    let servers_at = s.iter().position(|l| l.contains(" HYDRA SERVERS"));
    assert!(
        primary_at.is_some() && servers_at > primary_at,
        "SERVERS after PRIMARY: {s:?}"
    );
    assert_eq!(advices(&s).last(), Some(&vec![client_addr(3)]), "{s:?}");
}

/// The dev-network report: after a leaf failure the client tried the cut-off old leaf with the new
/// generation's token and got `INVALID_TOKEN` every second. That server cannot reach the session's new generation:
/// `NOT_REACHABLE`, and the same attach succeeds after the heal. A genuinely wrong token stays `INVALID_TOKEN`, and
/// another account learns nothing (`ACCOUNT_MISMATCH` comes first).
#[test]
fn an_attach_the_server_cannot_reach_fails_not_reachable_until_the_heal() {
    let (mut m, alice, standby, _bob, e) = setup_leaf();
    m.set_link(0, 1, false);
    m.set_link(0, 2, false);
    m.run(5_000);
    let s = m.take(standby);
    let token = hydra_args(&s, "TOKEN").unwrap_or_else(|| panic!("{s:?}"));
    assert_eq!(token[0], "1");
    let new = Started {
        session: e.session.clone(),
        attach: String::new(),
        token: token[1].clone(),
    };
    assert!(m.closed.contains_key(&alice), "the old primary was killed");
    // hub1 (cut off, the session gone on its branch) cannot reach it.
    let (c, lines) = m.attach(0, &new);
    assert!(has(&lines, "FAIL HYDRA NOT_REACHABLE"), "{lines:?}");
    assert!(m.closed.contains_key(&c));
    // An unknown session on hub1 is NOT_REACHABLE too while it is cut off (its answer depends on its view only).
    let (_, lines) = m.attach_from(0, IP, "acct", &"0".repeat(32), &new.token);
    assert!(has(&lines, "FAIL HYDRA NOT_REACHABLE"), "{lines:?}");
    // On the whole side: a later generation than hub3 knows can only come from another branch, but another account
    // is refused first; a wrong token of the current generation is INVALID_TOKEN.
    let later = format!("7.{}", "0".repeat(64));
    let (_, lines) = m.attach_from(2, IP, "other", &e.session, &later);
    assert!(has(&lines, "FAIL HYDRA ACCOUNT_MISMATCH"), "{lines:?}");
    let (_, lines) = m.attach_from(2, IP, "acct", &e.session, &later);
    assert!(has(&lines, "FAIL HYDRA NOT_REACHABLE"), "{lines:?}");
    let wrong = format!("1.{}", "0".repeat(64));
    let (_, lines) = m.attach_from(2, IP, "acct", &e.session, &wrong);
    assert!(has(&lines, "FAIL HYDRA INVALID_TOKEN"), "{lines:?}");
    // Heal: the same token attaches on hub1.
    m.set_link(0, 1, true);
    m.set_link(0, 2, true);
    m.run(6_000);
    let (c, lines) = m.attach(0, &new);
    assert!(has(&lines, "HYDRA STANDBY 1 "), "{lines:?}");
    assert!(!m.closed.contains_key(&c));
}

/// The client addresses reach clients only through `HYDRA SERVERS`: no server-info command shows them, to a plain
/// user or to an operator, and a standby is never advised.
#[test]
fn client_addresses_are_shown_only_in_the_advice() {
    let (mut m, alice, standby, bob, _e) = setup();
    m.send(bob, "OPER global secret\r\n");
    m.run(100);
    for conn in [bob, alice] {
        m.take(conn);
        m.send(
            conn,
            "LINKS\r\nMAP\r\nLUSERS\r\nADMIN\r\nINFO\r\nVERSION\r\nSTATS c\r\nSTATS l\r\nSTATS u\r\nSTATS f\r\n\
             WHOIS alice\r\nWHOIS bob\r\nTRACE\r\nHYDRA LIST\r\n",
        );
        m.run(300);
        let lines = m.take(conn);
        assert!(lines.len() > 10, "{lines:?}");
        assert!(
            lines.iter().all(|l| !l.contains(":6697")),
            "client address leaked: {lines:?}"
        );
    }
    assert!(advices(&m.take(standby)).is_empty());
}
