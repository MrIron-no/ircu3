//! `NAMES` — IRCu `m_names.c` `m_names` (line 212). Answered from the merged state with the query visibility rules ([`super::query`]).
//!
//! Delayed joins (`+D`, `do_names` 161-165): a delayed member is left out of the names of everyone but
//! itself; `NAMES -D` lists only the delayed members (but the client itself) in `355 RPL_DELNAMREPLY` lines.
//!
//! `NAMES [-D] <channel>[,…] <server>` is IRCu's `hunt_server_cmd` with `MustBeOper`: `481` for anyone but an
//! operator (even naming this server), `402` for a server that does not exist, else answered here or by that server
//! ([`crate::remote::ServerQuery::Names`], [`remote_report`]) as it sees the channels.

use std::collections::BTreeSet;

use ircu3_core::rules::casefold_rfc1459;
use ircu3_core::state::Channel;

use crate::commands::common::hunt_query;
use crate::commands::query::Query;
use crate::line::{FormatError, IrcLine, sanitize_text};
use crate::numeric::{self};
use crate::remote::ServerQuery;
use crate::server::{Asker, ConnId, Server};

/// `NAMES`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let p = &line.params;
    let delayed = p.first().is_some_and(|f| f.eq_ignore_ascii_case("-D"));
    let rest = if delayed { &p[1..] } else { &p[..] };
    if let [list, to, ..] = rest {
        let query = ServerQuery::Names {
            list: list.clone(),
            delayed,
        };
        if !hunt_query(server, conn, to, true, query) {
            return;
        }
    }
    let lines = Query::new(server, conn).names(p);
    server.reply(conn, lines);
}

/// `NAMES [-D] <list> <server>` of another server's user, aimed at this server.
pub(crate) fn remote_report(
    server: &Server,
    asker: &Asker,
    list: &str,
    delayed: bool,
) -> Vec<IrcLine> {
    let mut p = Vec::new();
    if delayed {
        p.push("-D".to_string());
    }
    p.push(list.to_string());
    Query::for_asker(server, asker).names(&p)
}

impl<'a> Query<'a> {
    // ---- NAMES ----

    /// `NAMES [-D] [<channel>[,<channel>…]]`, IRCu's `m_names`: no channel answers `366 *`; `0` lists every channel
    /// the client may see, then the users in none of them (`353 * *`).
    fn names(&self, p: &[String]) -> Vec<IrcLine> {
        let (p, delayed) = match p.first() {
            Some(flag) if flag.eq_ignore_ascii_case("-D") => (&p[1..], true),
            _ => (p, false),
        };
        let Some(list) = p.first().filter(|l| !l.is_empty()) else {
            return vec![numeric::rpl_endofnames(self.s, self.nick, "*")];
        };
        let mut out = Vec::new();
        // Each channel (casefolded) and `0` answered once.
        let mut done = BTreeSet::new();
        for item in list.split(',') {
            let everything = item.is_empty() || item.starts_with('0');
            let key = if everything {
                "0".to_string()
            } else {
                casefold_rfc1459(item)
            };
            if !done.insert(key) {
                continue;
            }
            if everything {
                out.extend(self.names_everything(delayed));
            } else if let Some(chan) = self.channel(item).filter(|c| self.show_channel(c)) {
                out.extend(self.names_channel(chan, delayed));
                out.push(numeric::rpl_endofnames(self.s, self.nick, &chan.name));
            } else {
                out.push(numeric::rpl_endofnames(self.s, self.nick, item));
            }
        }
        out
    }

    /// `353` lines of `chan`: every member for a member, the members not `+i` for others; never another's delayed
    /// join. With `delayed` (`NAMES -D`): `355` lines of the delayed members but the client itself.
    fn names_channel(&self, chan: &Channel, delayed: bool) -> Vec<IrcLine> {
        let symbol = if chan.modes.secret {
            '@'
        } else if chan.modes.private {
            '*'
        } else {
            '='
        };
        let all = self.is_member(chan);
        // `userhost-in-names` (IRCu's `m_names`): `nick!user@host`, the displayed host.
        let uhnames = self
            .conn
            .and_then(|c| self.server.client(c))
            .is_some_and(|c| c.caps().has(crate::caps::Cap::UserhostInNames));
        let settings = ircu3_core::rules::settings(self.server.state());
        let names = self
            .members(chan)
            .filter(|(id, _, _)| all || self.plainly_visible(*id))
            .filter(|(id, _, m)| (m.delayed && Some(*id) != self.me) == delayed)
            .map(|(_, user, m)| {
                let host = ircu3_core::rules::displayed_host(user, &settings);
                match crate::render::user_prefix(&user.nick, &user.ident, &host).filter(|_| uhnames)
                {
                    Some(full) => format!("{}{full}", self.prefix(m)),
                    None => format!("{}{}", self.prefix(m), user.nick),
                }
            })
            .collect();
        self.pack_names(symbol, &chan.name, names, delayed)
    }

    /// `NAMES 0` (`NAMES -D 0`: `delayed`).
    fn names_everything(&self, delayed: bool) -> Vec<IrcLine> {
        let mut out = Vec::new();
        for chan in self.channels().filter(|c| self.show_channel(c)) {
            out.extend(self.names_channel(chan, delayed));
        }
        let server = self.server;
        let state = server.state();
        let rest: Vec<String> = state
            .users
            .iter()
            .filter(|(id, _)| self.seen(**id) && self.plainly_visible(**id))
            .filter(|(_, user)| {
                !user
                    .channels
                    .iter()
                    .filter_map(|key| state.channels.get(key))
                    .any(|chan| self.show_channel(chan))
            })
            .map(|(_, user)| user.nick.clone())
            .collect();
        if !rest.is_empty() {
            out.extend(self.pack_names('*', "*", rest, false));
        }
        out.push(numeric::rpl_endofnames(self.s, self.nick, "*"));
        out
    }

    /// `353 <symbol> <channel> :<name> <name>…` (`355` with `delayed`) over as many lines as fit 512 bytes; at least one
    /// line.
    fn pack_names(
        &self,
        symbol: char,
        channel: &str,
        names: Vec<String>,
        delayed: bool,
    ) -> Vec<IrcLine> {
        let make = |names: &str| {
            if delayed {
                numeric::rpl_delnamreply(self.s, self.nick, symbol, channel, names)
            } else {
                numeric::rpl_namreply(self.s, self.nick, symbol, channel, names)
            }
        };
        let fits = |names: &str| make(names).format() != Err(FormatError::TooLong);
        let mut out = Vec::new();
        let mut cur = String::new();
        for name in names.iter().map(|n| sanitize_text(n)) {
            let candidate = if cur.is_empty() {
                name.clone()
            } else {
                format!("{cur} {name}")
            };
            if cur.is_empty() || fits(&candidate) {
                cur = candidate;
            } else {
                out.push(make(&cur));
                cur = name;
            }
        }
        out.push(make(&cur));
        out
    }
}

#[cfg(test)]
mod tests;
