//! `ISON` — IRCu `m_ison.c` `m_ison` (line 112). Answered from the merged state with the query visibility rules ([`super::query`]).

use crate::commands::query::Query;
use crate::line::IrcLine;
use crate::numeric::{self};
use crate::server::{ConnId, Server};

/// `ISON`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let lines = Query::new(server, conn).ison(&line.params);
    server.reply(conn, lines);
}

impl<'a> Query<'a> {
    /// `ISON <nick> [<nick>…]` (nicks in any parameter, space-separated): `303` with the nicks online.
    fn ison(&self, p: &[String]) -> Vec<IrcLine> {
        if p.is_empty() {
            return self.need_more_params("ISON");
        }
        let online: Vec<String> = p
            .iter()
            .flat_map(|param| param.split(' '))
            .filter_map(|nick| self.find(nick))
            .map(|(_, user)| user.nick.clone())
            .collect();
        numeric::rpl_ison(self.s, self.nick, &online)
    }
}

#[cfg(test)]
mod tests;
