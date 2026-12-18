//! The soft split as clients see it (split-semantics.md, "Soft split"): a server cut off by a `Partition` stays
//! shown until the `Netsplit`, what it sends meanwhile is held and replayed in order at the heal, and the `Netsplit`
//! quits its users with the split reason. Over a mesh of real servers (`server::test_mesh`) whose links can lag.

use ircu3_core::ids::ServerId;

use crate::config::HisConfig;
use crate::server::ConnId;
use crate::server::test_mesh::{Mesh, has};

/// Three hubs whose reachability timeout (1 s) is longer than the partition settle time (300 ms), so a link that
/// lags for 1.7 s gets its far side partitioned off while it stays up (the link idle timeout is 2 s). The
/// `Netsplit` is held back (`netsplit_delay_ms`), so the cut-off server stays soft until the heal. The message gap
/// and dependency timeouts (200 and 500 ms) are far shorter than the heal takes, so a held message would be lost
/// if they applied to it. `his` turns IRCu's head-in-sand on.
fn soft_mesh(his: bool) -> Mesh {
    Mesh::build_all(
        3,
        &[],
        |_, cfg| {
            if his {
                cfg.his = HisConfig::ircu("testnet");
            }
        },
        |_, node| {
            node.reachability_timeout_ms = 1_000;
            node.partition_settle_ms = 300;
            node.netsplit_delay_ms = Some(u64::MAX);
            node.msg_gap_timeout_ms = 200;
            node.msg_dep_timeout_ms = 500;
        },
        true,
    )
}

/// alice on hub1 and carol on hub3, both in `#c`, their lines taken.
fn alice_and_carol(m: &mut Mesh) -> (ConnId, ConnId) {
    let alice = m.plain(0, "198.51.100.1", "alice");
    let carol = m.plain(2, "198.51.100.3", "carol");
    m.send(alice, "JOIN #c\r\n");
    m.send(carol, "JOIN #c\r\n");
    m.run(300);
    m.take(alice);
    m.take(carol);
    (alice, carol)
}

/// hub3's links lag for 1.7 s: hub1 and hub2 partition it off (and it them), and nothing of the lag reaches anyone.
fn lag_hub3(m: &mut Mesh) {
    m.pause(0, 2);
    m.pause(1, 2);
    m.run(1_700);
    for (hub, cut) in [(0, 3), (1, 3), (2, 1)] {
        assert!(
            m.server(hub)
                .state()
                .soft_split
                .contains_key(&ServerId(cut)),
            "hub{} holds hub{cut} soft",
            hub + 1
        );
    }
}

fn end_lag(m: &mut Mesh) {
    m.resume(0, 2);
    m.resume(1, 2);
}

/// The command and parameters of `line`, without its prefix and trailing `:`.
fn shape(line: &str) -> String {
    let rest = line
        .strip_prefix(':')
        .map_or(line, |l| l.split_once(' ').map_or("", |(_, r)| r));
    rest.replacen(" :", " ", 1)
}

/// A server cut off by a `Partition` (no `Netsplit`) shows clients on either side no `QUIT`; what each side sent
/// to the other meanwhile (carol's `NICK` and messages, alice's message to carol) is held and comes at the heal, in
/// order: the `NICK` first, then the messages with the new prefix. The heal renders those changes and nothing else
/// (no netjoin).
#[test]
fn a_lag_that_heals_shows_no_split_and_replays_in_order() {
    let mut m = soft_mesh(false);
    let (alice, carol) = alice_and_carol(&mut m);
    m.pause(0, 2);
    m.pause(1, 2);
    m.send(
        carol,
        "NICK carol2\r\nPRIVMSG alice :one\r\nPRIVMSG #c :two\r\n",
    );
    m.send(alice, "PRIVMSG carol :three\r\n");
    assert_eq!(m.take(alice), Vec::<String>::new(), "accepted, no 401");
    let lines = m.take(carol);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with(":carol!"), "{lines:?}");
    assert_eq!(shape(&lines[0]), "NICK carol2");
    m.run(1_700);
    assert!(m.server(0).state().soft_split.contains_key(&ServerId(3)));
    assert_eq!(
        m.take(alice),
        Vec::<String>::new(),
        "no QUIT across the Partition"
    );
    assert_eq!(
        m.take(carol),
        Vec::<String>::new(),
        "no QUIT across the Partition"
    );
    // The lag ends: what it held back arrives, and waits for the heal.
    end_lag(&mut m);
    m.run(100);
    assert_eq!(m.take(alice), Vec::<String>::new(), "held until the heal");
    assert_eq!(m.take(carol), Vec::<String>::new(), "held until the heal");
    m.run(6_000);
    assert!(m.server(0).state().soft_split.is_empty(), "healed");
    let lines = m.take(alice);
    assert_eq!(
        lines.iter().map(|l| shape(l)).collect::<Vec<_>>(),
        ["NICK carol2", "PRIVMSG alice one", "PRIVMSG #c two"],
        "{lines:?}"
    );
    assert!(lines[0].starts_with(":carol!"), "{lines:?}");
    assert!(lines[1].starts_with(":carol2!"), "{lines:?}");
    assert!(lines[2].starts_with(":carol2!"), "{lines:?}");
    let lines = m.take(carol);
    assert_eq!(
        lines.iter().map(|l| shape(l)).collect::<Vec<_>>(),
        ["PRIVMSG carol2 three"],
        "{lines:?}"
    );
    assert!(lines[0].starts_with(":alice!"), "{lines:?}");
}

/// During the soft split the cut-off server's users answer as before: WHOIS, WHO, NAMES and LUSERS show them, and
/// MAP still lists their server.
#[test]
fn soft_users_answer_queries() {
    let mut m = soft_mesh(false);
    let (alice, _) = alice_and_carol(&mut m);
    lag_hub3(&mut m);
    m.take(alice);
    m.send(alice, "WHOIS carol\r\n");
    let lines = m.take(alice);
    assert!(has(&lines, " 311 alice carol "), "{lines:?}");
    assert!(has(&lines, " 312 alice carol hub3.testnet "), "{lines:?}");
    m.send(alice, "WHO #c\r\n");
    let lines = m.take(alice);
    assert!(has(&lines, " 352 alice #c carol "), "{lines:?}");
    m.send(alice, "NAMES #c\r\n");
    let lines = m.take(alice);
    assert!(
        lines
            .iter()
            .any(|l| l.contains(" 353 ") && l.contains("carol")),
        "{lines:?}"
    );
    m.send(alice, "LUSERS\r\n");
    let lines = m.take(alice);
    assert!(
        lines
            .iter()
            .any(|l| l.contains(" 251 ") && l.contains("on 3 servers")),
        "{lines:?}"
    );
    m.send(alice, "PRIVMSG carol :still there?\r\n");
    assert_eq!(m.take(alice), Vec::<String>::new(), "no 401");
}

/// The `Netsplit` ends the soft split: the cut-off server's users quit with the split reason (`*.net *.split`
/// under head-in-sand), and operators see the `Net break`, then and not at the `Partition`.
#[test]
fn the_netsplit_quits_soft_users_with_the_split_reason() {
    let mut m = soft_mesh(true);
    let (alice, _) = alice_and_carol(&mut m);
    let oper = m.plain(0, "198.51.100.9", "oper");
    m.send(oper, "OPER global secret\r\n");
    m.run(100);
    let lines = m.take(oper);
    assert!(has(&lines, " 381 "), "{lines:?}");
    lag_hub3(&mut m);
    assert_eq!(m.take(alice), Vec::<String>::new());
    let notices = m.take(oper);
    assert!(!has(&notices, "Net break"), "{notices:?}");
    // The Netsplit is no longer held back on hub1's side.
    for hub in [0, 1] {
        let mut cfg = m.server(hub).node.config().clone();
        cfg.netsplit_delay_ms = Some(0);
        m.server_mut(hub).node.replace_config(cfg);
    }
    m.run(200);
    assert!(m.server(0).state().soft_split.is_empty());
    let lines = m.take(alice);
    assert_eq!(lines.len(), 1, "{lines:?}");
    assert!(lines[0].starts_with(":carol!"), "{lines:?}");
    assert_eq!(shape(&lines[0]), "QUIT *.net *.split");
    let notices = m.take(oper);
    assert!(
        has(&notices, "Net break: hub1.testnet hub3.testnet"),
        "{notices:?}"
    );
}
