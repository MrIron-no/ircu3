//! `USERHOST` — IRCu `m_userhost.c` `m_userhost` (line 114). Answered from the merged state with the query visibility rules ([`super::query`]).
//!
//! An entry is `userhost_formatter`'s `<nick>[*]=<+|-><user>@<host>`: `*` for an operator the client may see as one
//! (`SeeOper`), `-` when away, and the displayed host (`<account>.<hidden host>` for `+x` with an account) for anyone
//! but the user itself, operators included (`m_userhost.c` 102-108: "Do not *EVER* change this to give opers the real
//! host").

use ircu3_core::rules;

use crate::commands::query::Query;
use crate::line::IrcLine;
use crate::numeric::{self};
use crate::server::{ConnId, Server};

/// USERHOST looks at this many nicks (IRCu).
const USERHOST_MAX: usize = numeric::USERHOST_MAX_ENTRIES;

/// `USERHOST`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let lines = Query::new(server, conn).userhost(&line.params);
    server.reply(conn, lines);
}

impl<'a> Query<'a> {
    /// `USERHOST <nick> [<nick>…]`: `302` with an entry per user found among the first five nicks.
    fn userhost(&self, p: &[String]) -> Vec<IrcLine> {
        if p.is_empty() {
            return self.need_more_params("USERHOST");
        }
        let settings = rules::settings(self.server.state());
        let entries: Vec<String> = p
            .iter()
            .flat_map(|param| param.split(' '))
            .filter(|nick| !nick.is_empty())
            .take(USERHOST_MAX)
            .filter_map(|nick| self.find(nick))
            .map(|(id, u)| {
                let host = if Some(id) == self.me {
                    u.host.as_str().into()
                } else {
                    rules::displayed_host(u, &settings)
                };
                numeric::userhost_entry(
                    &u.nick,
                    self.sees_oper(id),
                    u.away.is_some(),
                    &u.ident,
                    &host,
                )
            })
            .collect();
        numeric::rpl_userhost(self.s, self.nick, &entries)
    }
}

#[cfg(test)]
mod tests;
