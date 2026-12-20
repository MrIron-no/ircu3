//! Helpers shared by several command files: the channel commands' asker context ([`Ctx`]) and lookups, the
//! user commands' reply names, IRCu's `hunt_server_cmd` (`s_user.c`) for the `<server>` forms of queries, and IRCu's
//! date formats (`s_misc.c` `myctime` and `date`).

use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::rules::{casefold_rfc1459, mask_matches_folded};
use ircu3_core::state::Channel;

use crate::line::{IrcLine, sanitize_text, truncate_to_fit};
use crate::numeric;
use crate::remote::{P10Query, RemoteRequest, ServerQuery};
use crate::server::{ConnId, Server};

// ---- channel commands (JOIN, PART, KICK, TOPIC, INVITE, MODE #chan) ----

/// Who is asking: the numerics' server name and nick, and the client's session (in the state).
pub(crate) struct Ctx {
    pub(crate) server: String,
    pub(crate) nick: String,
    pub(crate) me: SessionId,
}

impl Ctx {
    /// `None` if `conn` has no session or its session is missing from the state (frozen view): nothing is answered.
    pub(crate) fn of(server: &Server, conn: ConnId) -> Option<Ctx> {
        let me = server.session_of(conn)?;
        server.state().users.get(&me)?;
        Some(Ctx {
            server: server.config().server_name.clone(),
            nick: server.nick_of(conn).to_string(),
            me,
        })
    }

    /// `:<server> <code> <nick> <tokens…> :<text>`.
    pub(crate) fn text(&self, code: &str, tokens: &[&str], text: &str) -> IrcLine {
        let tokens = tokens.iter().map(|t| t.to_string()).collect();
        let mut line = numeric::numeric(&self.server, code, &self.nick, tokens);
        numeric::push_text(&mut line, text);
        line
    }

    /// `461 <command> :Not enough parameters` (`MODE +k` is sent as two words).
    pub(crate) fn need_more_params(&self, command: &str) -> IrcLine {
        numeric::err_needmoreparams(&self.server, &self.nick, command)
    }

    pub(crate) fn no_such_channel(&self, name: &str) -> IrcLine {
        numeric::err_nosuchchannel(&self.server, &self.nick, name)
    }

    pub(crate) fn no_such_nick(&self, nick: &str) -> IrcLine {
        numeric::err_nosuchnick(&self.server, &self.nick, nick)
    }

    pub(crate) fn not_on_channel(&self, name: &str) -> IrcLine {
        numeric::err_notonchannel(&self.server, &self.nick, name)
    }

    pub(crate) fn chanop_needed(&self, name: &str) -> IrcLine {
        numeric::err_chanoprivsneeded(&self.server, &self.nick, name)
    }
}

/// The channel `name` as the client may see it ([`Server::channel_visible_to`]): one held only by split-hidden users
/// does not exist (`403`). A `+s` channel the client is not on exists here (IRCu); TOPIC hides it itself.
pub(crate) fn find_channel<'a>(
    server: &'a Server,
    me: SessionId,
    name: &str,
) -> Option<&'a Channel> {
    server.channel_visible_to(me, &casefold_rfc1459(name))
}

pub(crate) fn is_op(chan: &Channel, session: SessionId) -> bool {
    chan.members.get(&session).is_some_and(|m| m.op)
}

/// Untrusted free text cleaned and cut to `max` bytes.
pub(crate) fn clean(text: &str, max: usize) -> String {
    truncate_to_fit(&sanitize_text(text), max).to_string()
}

/// Comma-separated list items (empty items dropped, as `ircd_strtok`).
pub(crate) fn split_list(list: &str) -> Vec<&str> {
    list.split(',').filter(|s| !s.is_empty()).collect()
}

// ---- user commands (NICK, AWAY, MODE <nick>, PRIVMSG, NOTICE, TAGMSG) ----

/// The server name and the nick replies to `conn` address.
pub(crate) fn names(server: &Server, conn: ConnId) -> (String, String) {
    (
        server.config().server_name.clone(),
        server.nick_of(conn).to_string(),
    )
}

// ---- `<server>` targets (ADMIN, INFO, LINKS, LUSERS, MOTD, TIME, VERSION, WHOIS, WHOWAS) ----

/// Where a query with a `<server>` parameter goes (IRCu's `HUNTED_*`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) enum Hunted {
    /// Answer here.
    Me,
    /// Another server: the query goes there ([`hunt_query`], [`crate::remote`]).
    Remote(ServerId),
    /// A P10 server (named by itself or by one of its users): the P10 border asks it over its link
    /// ([`Server::p10_query`], p10-border.md §4.5).
    P10(String),
    /// The reply (`402` or `481`) is all.
    Refused(IrcLine),
}

/// IRCu's `hunt_server_cmd` for a local user: no target is this server; `must_be_oper` refuses any target with
/// `481` unless the client is an operator on this server; a target without `*` is this server's name, a visible mesh
/// server's name, a visible user's nick (its server) or a P10 server's name, in that order; a target with `*` the
/// first mesh server name matching it, else the first P10 server name matching it; else `402`.
pub(crate) fn hunt_server(server: &Server, conn: ConnId, to: &str, must_be_oper: bool) -> Hunted {
    let (s, nick) = (&server.config().server_name, server.nick_of(conn));
    if to.is_empty() {
        return Hunted::Me;
    }
    if must_be_oper && !server.is_oper(conn) {
        return Hunted::Refused(numeric::err_noprivileges(s, nick));
    }
    let me = server.node().origin().server;
    let mut servers = std::iter::once(me).chain(
        server
            .linked_servers()
            .iter()
            .copied()
            .filter(|id| *id != me),
    );
    let found = if to.contains('*') {
        // ircu2's `find_match_server` matches every server it knows; the mesh's come first here, then the P10
        // side's (the peer and the servers behind it).
        let mask = casefold_rfc1459(&collapse_stars(to));
        let matches = |name: &str| mask_matches_folded(&mask, &casefold_rfc1459(name));
        match servers.find(|id| matches(&server.server_name_of(*id))) {
            Some(id) => Some(id),
            None => {
                let state = server.state();
                if let Some(p) = state.p10.servers.values().find(|p| matches(&p.name)) {
                    return Hunted::P10(p.name.clone());
                }
                None
            }
        }
    } else {
        // This server, then the mesh's servers, before any user or P10 server: a P10 name never shadows a mesh
        // server's (the border also refuses such names).
        let folded = casefold_rfc1459(to);
        match servers.find(|id| casefold_rfc1459(&server.server_name_of(*id)) == folded) {
            Some(id) => Some(id),
            None => {
                if let Some(sid) = server.find_user(to) {
                    let state = server.state();
                    if let Some(name) = state
                        .p10
                        .user(sid)
                        .and_then(|f| state.p10.servers.get(&f.server))
                        .map(|s| s.name.clone())
                    {
                        // A P10 user's server answers (p10-border.md §4.5).
                        return Hunted::P10(name);
                    }
                    state.users.get(&sid).map(|u| u.owner.server)
                } else if let Some(s) = server.p10_server_named(to) {
                    return Hunted::P10(s.name.clone());
                } else {
                    None
                }
            }
        }
    };
    match found {
        None => Hunted::Refused(numeric::err_nosuchserver(s, nick, to)),
        Some(id) if id == me => Hunted::Me,
        Some(id) => Hunted::Remote(id),
    }
}

/// IRCu's `hunt_server_cmd` for this server's client `conn` with a [`ServerQuery`]: `true` when the query is to be
/// answered here. A refusal (`402`, `481`) is sent; a target on another server is sent `query` over the mesh's query
/// frames ([`Server::remote_query`]): its answer, or `402 <to>` when it fails or times out, follows.
pub(crate) fn hunt_query(
    server: &mut Server,
    conn: ConnId,
    to: &str,
    must_be_oper: bool,
    query: ServerQuery,
) -> bool {
    match hunt_server(server, conn, to, must_be_oper) {
        Hunted::Me => true,
        Hunted::Refused(line) => {
            server.reply(conn, vec![line]);
            false
        }
        Hunted::P10(name) => {
            server.p10_query(conn, &name, P10Query::Server(query));
            false
        }
        Hunted::Remote(id) => {
            let asker = server.asker(conn);
            if let Some(session) = asker.session {
                let request = RemoteRequest::Server {
                    session,
                    nick: asker.nick,
                    query,
                };
                server.remote_query(conn, id, to, &request);
            }
            false
        }
    }
}

fn collapse_stars(mask: &str) -> String {
    let mut out = String::with_capacity(mask.len());
    for c in mask.chars() {
        if !(c == '*' && out.ends_with('*')) {
            out.push(c);
        }
    }
    out
}

/// The first parameter, or `""`.
pub(crate) fn first(p: &[String]) -> &str {
    p.first().map_or("", String::as_str)
}

// ---- dates (INFO, TIME, WHOWAS) ----

const WEEKDAYS: [&str; 7] = [
    "Sunday",
    "Monday",
    "Tuesday",
    "Wednesday",
    "Thursday",
    "Friday",
    "Saturday",
];
const MONTHS: [&str; 12] = [
    "January",
    "February",
    "March",
    "April",
    "May",
    "June",
    "July",
    "August",
    "September",
    "October",
    "November",
    "December",
];

/// A UTC time broken down: (year, month 1–12, day, hour, minute, second, weekday 0 = Sunday).
fn civil(unix: i64) -> (i64, usize, i64, i64, i64, i64, usize) {
    let days = unix.div_euclid(86_400);
    let secs = unix.rem_euclid(86_400);
    // Howard Hinnant's days-to-civil.
    let z = days + 719_468;
    let era = z.div_euclid(146_097);
    let doe = z.rem_euclid(146_097);
    let yoe = (doe - doe / 1460 + doe / 36_524 - doe / 146_096) / 365;
    let doy = doe - (365 * yoe + yoe / 4 - yoe / 100);
    let mp = (5 * doy + 2) / 153;
    let d = doy - (153 * mp + 2) / 5 + 1;
    let m = if mp < 10 { mp + 3 } else { mp - 9 };
    let y = yoe + era * 400 + i64::from(m <= 2);
    let weekday = (days + 4).rem_euclid(7);
    (
        y,
        usize::try_from(m).unwrap_or(1),
        d,
        secs / 3600,
        secs % 3600 / 60,
        secs % 60,
        usize::try_from(weekday).unwrap_or(0),
    )
}

/// IRCu's `myctime` (C's `ctime` without the newline), in UTC: `Thu Jan  1 00:00:00 2026`.
pub(crate) fn ctime(unix: i64) -> String {
    let (y, m, d, hh, mm, ss, wd) = civil(unix);
    format!(
        "{} {} {d:2} {hh:02}:{mm:02}:{ss:02} {y}",
        &WEEKDAYS[wd][..3],
        &MONTHS[m - 1][..3]
    )
}

/// IRCu's `date`, in UTC: `Thursday January 1 2026 -- 00:00 +00:00`.
pub(crate) fn date(unix: i64) -> String {
    let (y, m, d, hh, mm, _, wd) = civil(unix);
    format!(
        "{} {} {d} {y} -- {hh:02}:{mm:02} +00:00",
        WEEKDAYS[wd],
        MONTHS[m - 1]
    )
}

// ---- stubs ----

/// `421 <command> :Unknown command`: a command not implemented (yet), as [`super::dispatch`] answers one it does not
/// know.
pub(crate) fn not_implemented(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let reply = numeric::err_unknowncommand(
        &server.config().server_name,
        server.nick_of(conn),
        &line.command,
    );
    server.reply(conn, vec![reply]);
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn dates_are_ircu_shaped() {
        // 2026-01-01T00:00:00Z, a Thursday.
        assert_eq!(ctime(1_767_225_600), "Thu Jan  1 00:00:00 2026");
        assert_eq!(
            date(1_767_225_600),
            "Thursday January 1 2026 -- 00:00 +00:00"
        );
        // 2026-12-12T13:05:09Z, a Saturday.
        let t = 1_767_225_600 + 345 * 86_400 + 13 * 3600 + 5 * 60 + 9;
        assert_eq!(ctime(t), "Sat Dec 12 13:05:09 2026");
        assert_eq!(date(t), "Saturday December 12 2026 -- 13:05 +00:00");
        assert_eq!(ctime(0), "Thu Jan  1 00:00:00 1970");
        //  (leap day), a Thursday.
        assert_eq!(ctime(1_709_164_800), "Thu Feb 29 00:00:00 2024");
    }
}
