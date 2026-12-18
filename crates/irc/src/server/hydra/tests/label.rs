//! labeled-response on a Hydra session: the primary is the requester; a standby mirrors the
//! effects unlabeled; a standby's own refused command is answered labeled; a held primary's labeled command is
//! answered once, when its buffer runs.

use super::*;

/// The `label` tag of a line, if any.
fn label_of(line: &str) -> Option<&str> {
    let tags = line.strip_prefix('@')?.split(' ').next()?;
    tags.split(';').find_map(|t| t.strip_prefix("label="))
}

/// `setup` with `batch labeled-response` enabled on alice's primary and standby.
fn labeled_setup() -> (Mesh, ConnId, ConnId, ConnId) {
    let (mut m, alice, standby, bob, _e) = setup();
    for conn in [alice, standby] {
        m.send(conn, "CAP REQ :batch labeled-response\r\n");
        let lines = m.take(conn);
        assert!(has(&lines, " ACK "), "{lines:?}");
    }
    (m, alice, standby, bob)
}

#[test]
fn the_primary_gets_the_labeled_batch_and_the_standby_a_plain_mirror() {
    let (mut m, alice, standby, bob) = labeled_setup();
    m.send(alice, "@label=pj JOIN #d\r\n");
    m.run(200);
    let a = m.take(alice);
    assert!(
        a.first()
            .is_some_and(|l| label_of(l) == Some("pj") && l.contains(" BATCH +")),
        "{a:?}"
    );
    assert!(a.last().is_some_and(|l| l.contains(" BATCH -")), "{a:?}");
    let s = m.take(standby);
    assert!(has(&s, "JOIN #d"), "the standby mirrors the join: {s:?}");
    assert!(
        !s.iter()
            .any(|l| l.contains("label=") || l.contains("batch=")),
        "{s:?}"
    );
    assert!(!has(&m.take(bob), "label="));
}

#[test]
fn a_standbys_refused_command_is_answered_labeled() {
    let (mut m, _alice, standby, _bob) = labeled_setup();
    m.send(standby, "@label=sb PRIVMSG #c :hi\r\n");
    let s = m.take(standby);
    assert_eq!(s.len(), 1, "{s:?}");
    assert_eq!(label_of(&s[0]), Some("sb"));
    assert!(s[0].contains("FAIL PRIVMSG NOT_PRIMARY"), "{s:?}");
}

#[test]
fn a_held_primarys_labeled_command_is_answered_once_when_it_runs() {
    let (mut m, alice, _standby, bob) = labeled_setup();
    m.set_link(0, 1, false);
    m.set_link(1, 2, false);
    m.run(1_000);
    m.server_mut(0).lease_override = Some(false);
    m.send(alice, "@label=held PRIVMSG #c :later\r\n");
    let a = m.take(alice);
    assert!(!notified(&a), "held silently: {a:?}");
    assert!(!a.iter().any(|l| l.contains("label=")), "{a:?}");
    m.server_mut(0).lease_override = Some(true);
    m.run(500);
    let a = m.take(alice);
    let labeled: Vec<&String> = a.iter().filter(|l| l.contains("label=held")).collect();
    assert_eq!(labeled.len(), 1, "{a:?}");
    // A Hydra connection has `echo-message`: the labeled answer is the echo.
    assert!(labeled[0].contains("PRIVMSG #c :later"), "{a:?}");
    assert!(has(&m.take(bob), "PRIVMSG #c :later"));
}
