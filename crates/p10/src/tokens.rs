//! The P10 command table: long names and tokens from ircu2 `include/msg.h` (P11.md §3).
//!
//! On a server link commands are sent as tokens; the receiver accepts the token or the long name
//! (`ircd/parse.c:1276-1281` tries the token tree, then the name tree).

/// A command that can appear on a P10 server link.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Command {
    Privmsg,
    Whois,
    Whowas,
    Nick,
    Server,
    Topic,
    Invite,
    Version,
    Quit,
    Squit,
    Kill,
    Info,
    Links,
    Stats,
    Error,
    Away,
    Connect,
    Ping,
    Pong,
    Oper,
    Pass,
    Wallops,
    Wallusers,
    Desynch,
    Time,
    Settime,
    Rping,
    Rpong,
    Names,
    Admin,
    Trace,
    Notice,
    Tagmsg,
    Wallchops,
    Wallvoices,
    Join,
    Part,
    Lusers,
    Motd,
    Mode,
    Kick,
    Silence,
    Gline,
    Sline,
    Burst,
    Uping,
    Create,
    Destruct,
    EndOfBurst,
    EobAck,
    Proto,
    Jupe,
    Opmode,
    Clearmode,
    Account,
    Asll,
    Privs,
    Xquery,
    Xreply,
    Config,
    Hash,
}

/// (command, long name, token): `include/msg.h`.
const TABLE: &[(Command, &str, &str)] = &[
    (Command::Privmsg, "PRIVMSG", "P"),
    (Command::Whois, "WHOIS", "W"),
    (Command::Whowas, "WHOWAS", "X"),
    (Command::Nick, "NICK", "N"),
    (Command::Server, "SERVER", "S"),
    (Command::Topic, "TOPIC", "T"),
    (Command::Invite, "INVITE", "I"),
    (Command::Version, "VERSION", "V"),
    (Command::Quit, "QUIT", "Q"),
    (Command::Squit, "SQUIT", "SQ"),
    (Command::Kill, "KILL", "D"),
    (Command::Info, "INFO", "F"),
    (Command::Links, "LINKS", "LI"),
    (Command::Stats, "STATS", "R"),
    (Command::Error, "ERROR", "Y"),
    (Command::Away, "AWAY", "A"),
    (Command::Connect, "CONNECT", "CO"),
    (Command::Ping, "PING", "G"),
    (Command::Pong, "PONG", "Z"),
    (Command::Oper, "OPER", "OPER"),
    (Command::Pass, "PASS", "PA"),
    (Command::Wallops, "WALLOPS", "WA"),
    (Command::Wallusers, "WALLUSERS", "WU"),
    (Command::Desynch, "DESYNCH", "DS"),
    (Command::Time, "TIME", "TI"),
    (Command::Settime, "SETTIME", "SE"),
    (Command::Rping, "RPING", "RI"),
    (Command::Rpong, "RPONG", "RO"),
    (Command::Names, "NAMES", "E"),
    (Command::Admin, "ADMIN", "AD"),
    (Command::Trace, "TRACE", "TR"),
    (Command::Notice, "NOTICE", "O"),
    (Command::Tagmsg, "TAGMSG", "TM"),
    (Command::Wallchops, "WALLCHOPS", "WC"),
    (Command::Wallvoices, "WALLVOICES", "WV"),
    (Command::Join, "JOIN", "J"),
    (Command::Part, "PART", "L"),
    (Command::Lusers, "LUSERS", "LU"),
    (Command::Motd, "MOTD", "MO"),
    (Command::Mode, "MODE", "M"),
    (Command::Kick, "KICK", "K"),
    (Command::Silence, "SILENCE", "U"),
    (Command::Gline, "GLINE", "GL"),
    (Command::Sline, "SLINE", "SL"),
    (Command::Burst, "BURST", "B"),
    (Command::Uping, "UPING", "UP"),
    (Command::Create, "CREATE", "C"),
    (Command::Destruct, "DESTRUCT", "DE"),
    (Command::EndOfBurst, "END_OF_BURST", "EB"),
    (Command::EobAck, "EOB_ACK", "EA"),
    (Command::Proto, "PROTO", "PROTO"),
    (Command::Jupe, "JUPE", "JU"),
    (Command::Opmode, "OPMODE", "OM"),
    (Command::Clearmode, "CLEARMODE", "CM"),
    (Command::Account, "ACCOUNT", "AC"),
    (Command::Asll, "ASLL", "LL"),
    (Command::Privs, "PRIVS", "PR"),
    (Command::Xquery, "XQUERY", "XQ"),
    (Command::Xreply, "XREPLY", "XR"),
    (Command::Config, "CONFIG", "CF"),
    (Command::Hash, "HASH", "HASH"),
];

impl Command {
    /// Every command, in table order.
    pub fn all() -> impl Iterator<Item = Command> {
        TABLE.iter().map(|(c, _, _)| *c)
    }

    /// The token sent on server links.
    pub fn token(self) -> &'static str {
        TABLE
            .iter()
            .find(|(c, _, _)| *c == self)
            .map(|(_, _, t)| *t)
            .unwrap_or("")
    }

    /// The long name (`MSG_*`).
    pub fn name(self) -> &'static str {
        TABLE
            .iter()
            .find(|(c, _, _)| *c == self)
            .map(|(_, n, _)| *n)
            .unwrap_or("")
    }

    /// A token or a long name, as `parse_server` accepts them: tokens first, case-sensitive (msg trees are built
    /// from the literal strings). `None` for anything else, including the client-only commands.
    pub fn from_wire(s: &str) -> Option<Command> {
        TABLE
            .iter()
            .find(|(_, _, t)| *t == s)
            .or_else(|| TABLE.iter().find(|(_, n, _)| *n == s))
            .map(|(c, _, _)| *c)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn tokens_golden_from_msg_h() {
        // ircu2 include/msg.h:51-392 (MSG_* / TOK_* pairs).
        let cases = [
            ("PRIVMSG", "P"),
            ("NICK", "N"),
            ("SERVER", "S"),
            ("SQUIT", "SQ"),
            ("KILL", "D"),
            ("ERROR", "Y"),
            ("PING", "G"),
            ("PONG", "Z"),
            ("PASS", "PA"),
            ("NOTICE", "O"),
            ("JOIN", "J"),
            ("PART", "L"),
            ("MODE", "M"),
            ("KICK", "K"),
            ("BURST", "B"),
            ("CREATE", "C"),
            ("DESTRUCT", "DE"),
            ("END_OF_BURST", "EB"),
            ("EOB_ACK", "EA"),
            ("OPMODE", "OM"),
            ("CLEARMODE", "CM"),
            ("ACCOUNT", "AC"),
            ("GLINE", "GL"),
            ("JUPE", "JU"),
            ("CONFIG", "CF"),
            ("XQUERY", "XQ"),
            ("XREPLY", "XR"),
            ("SILENCE", "U"),
            ("WALLCHOPS", "WC"),
            ("WALLVOICES", "WV"),
        ];
        for (name, token) in cases {
            let c = Command::from_wire(name).expect(name);
            assert_eq!(c.token(), token, "{name}");
            assert_eq!(Command::from_wire(token), Some(c), "{token}");
            assert_eq!(c.name(), name);
        }
    }

    #[test]
    fn every_command_resolves_by_token_and_name() {
        for c in Command::all() {
            assert_eq!(Command::from_wire(c.token()), Some(c), "{c:?}");
            assert_eq!(Command::from_wire(c.name()), Some(c), "{c:?}");
        }
    }

    #[test]
    fn client_only_commands_are_unknown() {
        // P11.md §3: USER, ISON, LIST, WHO, CPRIVMSG ... are not part of the protocol.
        for s in [
            "USER", "ISON", "LIST", "H", "WHO", "CP", "CPRIVMSG", "p", "nick", "",
        ] {
            assert_eq!(Command::from_wire(s), None, "{s}");
        }
    }
}
