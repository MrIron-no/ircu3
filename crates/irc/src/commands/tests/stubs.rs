//! The commands of IRCu's `msgtab` (`parse.c`) that ircu3 answers without implementing them, on the `oper` harness
//! ([`super::oper`]): IRCu's `m_not_oper` (`481`) for a client that is not an operator, IRCu's `m_ignore` (no reply)
//! for the server-to-server and services commands a client may not send, and `421` for the commands ircu3 does not port (see
//! `docs/ircu-differences.md`).

use super::oper::*;
use crate::commands::find;

/// IRCu's `msgtab` sends a client that is not an operator to `m_not_oper` for these.
const OPER_ONLY: [&str; 14] = [
    "CLEARMODE",
    "CLOSE",
    "CONNECT",
    "DIE",
    "GET",
    "JUPE",
    "KILL",
    "PRIVS",
    "REHASH",
    "RESET",
    "RESTART",
    "SET",
    "SQUIT",
    "WALLUSERS",
];

/// IRCu's `m_ignore` for a client (operators too): server-to-server and services commands. `XQUERY` is `mo_xquery`
/// for an operator in IRCu, which ircu3 does not port: `421` there.
const IGNORED: [&str; 13] = [
    "ACCOUNT",
    "BURST",
    "CONFIG",
    "CREATE",
    "DESTRUCT",
    "END_OF_BURST",
    "EOB_ACK",
    "ERROR",
    "POST",
    "RPONG",
    "SLINE",
    "XQUERY",
    "XREPLY",
];

/// The not-ported list: not ported, `421` (IRCu: `m_not_oper`/`mo_*` for SETTIME, RPING, UPING and ASLL, `m_ignore` for DESYNCH,
/// `m_proto`, `m_hash`).
const NOT_PORTED: [&str; 7] = [
    "ASLL", "DESYNCH", "HASH", "PROTO", "RPING", "SETTIME", "UPING",
];

/// Commands.
const FROM_V6: [&str; 6] = [
    "CNOTICE",
    "CPRIVMSG",
    "SILENCE",
    "USERIP",
    "WALLCHOPS",
    "WALLVOICES",
];

fn e481(nick: &str) -> Vec<String> {
    vec![format!(
        ":{S} 481 {nick} :Permission Denied: Insufficient privileges"
    )]
}

fn e421(nick: &str, command: &str) -> Vec<String> {
    vec![format!(":{S} 421 {nick} {command} :Unknown command")]
}

#[test]
fn every_command_is_registered() {
    for c in OPER_ONLY
        .iter()
        .chain(&FROM_V6)
        .chain(&IGNORED)
        .chain(&["TRACE", "STATS", "GLINE"])
    {
        assert!(find(c).is_some(), "{c}");
    }
    for c in NOT_PORTED {
        assert!(find(c).is_none(), "{c}");
    }
}

#[test]
fn oper_only_commands_answer_481_to_users() {
    let mut h = H::ready(server_cfg());
    let c = h.client(2, "carol");
    for cmd in OPER_ONLY {
        assert_eq!(h.ask(c, &format!("{cmd} x :y")), e481("carol"), "{cmd}");
    }
}

#[test]
fn server_and_services_commands_are_ignored() {
    let mut h = H::ready(server_cfg());
    let a = h.oper(1, "alice");
    let c = h.client(2, "carol");
    h.take(a);
    for cmd in IGNORED {
        assert_eq!(
            h.ask(c, &format!("{cmd} x :y")),
            Vec::<String>::new(),
            "{cmd}"
        );
        let want = if cmd == "XQUERY" {
            e421("alice", cmd)
        } else {
            Vec::new()
        };
        assert_eq!(h.ask(a, &format!("{cmd} x :y")), want, "{cmd}");
    }
}

#[test]
fn unported_commands_answer_421() {
    let mut h = H::ready(server_cfg());
    let a = h.oper(1, "alice");
    let c = h.client(2, "carol");
    h.take(a);
    for cmd in NOT_PORTED {
        assert_eq!(
            h.ask(c, &format!("{cmd} x :y")),
            e421("carol", cmd),
            "{cmd}"
        );
        assert_eq!(
            h.ask(a, &format!("{cmd} x :y")),
            e421("alice", cmd),
            "{cmd}"
        );
    }
}

/// `m_trace`: `481` under `HIS_TRACE` (on by default); the listing itself is `trace/tests.rs`'s.
#[test]
fn trace_is_481_under_his_trace() {
    let mut h = H::ready(server_cfg());
    let c = h.client(2, "carol");
    assert_eq!(h.ask(c, "TRACE"), e481("carol"));
}
