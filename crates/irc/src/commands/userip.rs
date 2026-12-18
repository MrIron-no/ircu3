//! `USERIP <nick>[ <nick>…]` — IRCu `m_userip.c` `m_userip` (line 116): a USERHOST with the users' IP addresses
//! (`340`).
//!
//! The IP is replicated (`User.ip`), so a user of any server is answered. `461` without a parameter; `340:<entry> …` for the users found
//! among the first five nicks, as `send_user_info`. An entry is `userip_formatter`'s `<nick>[*]=<+|-><user>@<ip>`:
//! `*` for an operator the client may see as one (`SeeOper`), `-` when away, and IRCu's `HIDDEN_IP` (`127.0.0.1` by
//! default) for a hidden user (`+x` with an account) other than the client itself, to operators too (`m_userip.c`
//! 102-108: "Do not *EVER* change this to give opers the real IP"). A user whose IP is unknown shows `HIDDEN_IP`.

use ircu3_core::ipmask;
use ircu3_core::rules;

use crate::commands::query::Query;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server};

/// `340 RPL_USERIP`.
pub(crate) const RPL_USERIP: &str = "340";

/// `USERIP`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let lines = Query::new(server, conn).userip(&line.params);
    server.reply(conn, lines);
}

impl<'a> Query<'a> {
    /// `USERIP <nick> [<nick>…]`: `340` with an entry per user found among the first five nicks.
    fn userip(&self, p: &[String]) -> Vec<IrcLine> {
        if p.is_empty() {
            return self.need_more_params("USERIP");
        }
        let state = self.server.state();
        let settings = rules::settings(state);
        let entries: Vec<String> = p
            .iter()
            .flat_map(|param| param.split(' '))
            .filter(|nick| !nick.is_empty())
            .take(numeric::USERHOST_MAX_ENTRIES)
            .filter_map(|nick| self.find(nick))
            .map(|(id, u)| {
                let hidden = u.umodes.hidden_host && u.account.is_some() && Some(id) != self.me;
                let ip = match ipmask::parse_addr(&u.ip) {
                    Some(addr) if !hidden => ipmask::ntoa(&addr),
                    _ => settings.hidden_ip.clone(),
                };
                numeric::userhost_entry(
                    &u.nick,
                    self.sees_oper(id),
                    u.away.is_some(),
                    &u.ident,
                    &ip,
                )
            })
            .collect();
        let mut line = numeric::numeric(self.s, RPL_USERIP, self.nick, Vec::new());
        numeric::push_text(&mut line, &entries.join(" "));
        vec![line]
    }
}

#[cfg(test)]
mod tests;
