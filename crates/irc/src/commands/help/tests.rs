//! `HELP` tests, on the `query` harness ([`crate::commands::tests::query`]).

use super::*;
use crate::commands::find;
use crate::commands::tests::query::*;

/// IRCu's `msgtab` (`parse.c` 111-690), in its order.
const MSGTAB: [&str; 78] = [
    "PRIVMSG",
    "NICK",
    "NOTICE",
    "TAGMSG",
    "WALLCHOPS",
    "WALLVOICES",
    "CPRIVMSG",
    "CNOTICE",
    "JOIN",
    "MODE",
    "BURST",
    "CREATE",
    "DESTRUCT",
    "QUIT",
    "PART",
    "TOPIC",
    "INVITE",
    "KICK",
    "WALLOPS",
    "WALLUSERS",
    "DESYNCH",
    "PING",
    "PONG",
    "ERROR",
    "KILL",
    "USER",
    "AWAY",
    "ISON",
    "SERVER",
    "SQUIT",
    "WHOIS",
    "WHO",
    "WHOWAS",
    "LIST",
    "NAMES",
    "USERHOST",
    "USERIP",
    "TRACE",
    "PASS",
    "LUSERS",
    "TIME",
    "SETTIME",
    "RPING",
    "RPONG",
    "OPER",
    "CONNECT",
    "MAP",
    "VERSION",
    "STATS",
    "LINKS",
    "ADMIN",
    "HELP",
    "INFO",
    "MOTD",
    "CLOSE",
    "SILENCE",
    "GLINE",
    "SLINE",
    "JUPE",
    "OPMODE",
    "CLEARMODE",
    "UPING",
    "END_OF_BURST",
    "EOB_ACK",
    "HASH",
    "REHASH",
    "RESTART",
    "DIE",
    "PROTO",
    "SET",
    "RESET",
    "GET",
    "PRIVS",
    "ACCOUNT",
    "ASLL",
    "WEBIRC",
    "XQUERY",
    "XREPLY",
];

/// Answered by the connection itself (`conn.rs`), not [`crate::commands::COMMANDS`].
const CONNECTION: [&str; 7] = [
    "PING",
    "PONG",
    "USER",
    "PASS",
    "WEBIRC",
    "CAP",
    "AUTHENTICATE",
];

/// `m_ignore` for a client ([`crate::commands::ignore`]) or `m_registered` (`SERVER`).
const NOT_FOR_CLIENTS: [&str; 14] = [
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
    "SERVER",
    "SLINE",
    "XQUERY",
    "XREPLY",
];

/// Every command of IRCu's `msgtab` a client can use here, in `msgtab` order, then IRCu's `CAP` and `AUTHENTICATE`
/// (after `XREPLY` in `msgtab`).
#[test]
fn help_lists_every_implemented_command_in_msgtab_order() {
    let mut want: Vec<&str> = MSGTAB
        .iter()
        .copied()
        .filter(|c| (find(c).is_some() || CONNECTION.contains(c)) && !NOT_FOR_CLIENTS.contains(c))
        .collect();
    want.extend(["CAP", "AUTHENTICATE"]);
    assert_eq!(HELP_COMMANDS.to_vec(), want);
}

#[test]
fn help_lists_the_commands() {
    use crate::commands::tests::oper;
    let mut h = oper::H::ready(oper::server_cfg());
    let a = h.client(1, "alice");
    let lines = h.ask(a, "HELP");
    assert_eq!(lines.len(), HELP_COMMANDS.len());
    assert_eq!(lines[0], format!(":{S} NOTICE alice :PRIVMSG"));
    assert!(lines.contains(&format!(":{S} NOTICE alice :WHOWAS")));
    assert!(lines.contains(&format!(":{S} NOTICE alice :WALLCHOPS")));
}
