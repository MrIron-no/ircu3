//! `HELP` — IRCu `m_help.c` `m_help` (line 100): a `NOTICE` per command, in IRCu's command table order (the
//! commands a client can use here; IRCu lists its whole table).

use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};

/// HELP's command list: IRCu's `msgtab` order, the commands a client can use here (not the server-to-server and
/// services commands IRCu lists too, nor the ones ircu3 does not port).
pub(crate) const HELP_COMMANDS: [&str; 61] = [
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
    "QUIT",
    "PART",
    "TOPIC",
    "INVITE",
    "KICK",
    "WALLOPS",
    "WALLUSERS",
    "PING",
    "PONG",
    "KILL",
    "USER",
    "AWAY",
    "ISON",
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
    "JUPE",
    "OPMODE",
    "CLEARMODE",
    "REHASH",
    "RESTART",
    "DIE",
    "SET",
    "RESET",
    "GET",
    "PRIVS",
    "WEBIRC",
    "CAP",
    "AUTHENTICATE",
];

/// `HELP`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, _line: &IrcLine) {
    let lines = help(server, conn);
    server.reply(conn, lines);
}

/// `HELP` (IRCu's `m_help`): `:<server> NOTICE <nick> :<command>` per command.
fn help(server: &Server, conn: ConnId) -> Vec<IrcLine> {
    let (s, nick) = (server.config().server_name.as_str(), server.nick_of(conn));
    HELP_COMMANDS
        .iter()
        .map(|cmd| {
            let mut line = IrcLine {
                prefix: Some(s.to_string()),
                command: "NOTICE".to_string(),
                params: vec![nick.to_string()],
                ..IrcLine::default()
            };
            numeric::push_text(&mut line, cmd);
            line
        })
        .collect()
}

#[cfg(test)]
mod tests;
