//! `WHOWAS` — IRCu `m_whowas.c` `m_whowas` (line 110), from this server's history ([`crate::whowas`]).
//!
//! `WHOWAS <nick> <count> <server>` is operator-only in IRCu (`hunt_server_cmd` with `MustBeOper`): `481`; for an
//! operator `402` for a target that does not exist, else answered here or from that server's history over the mesh
//! ([`crate::remote`], at most 20 entries). Head-in-sand: `312` names the hidden server. A hidden user's entry
//! (`+x` with an account) shows the hidden host in `314`; operators also get `338 <nick> <user>@<realhost>
//! <untracked>` after it (`m_whowas.c` 138-147).

use std::collections::BTreeSet;

use ircu3_core::rules::casefold_rfc1459;

use crate::commands::common::{ctime, hunt_query};
use crate::commands::query::Query;
use crate::line::IrcLine;
use crate::numeric::{self};
use crate::remote::ServerQuery;
use crate::server::{Asker, ConnId, Server};

/// `WHOWAS`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let p = &line.params;
    if let (Some(list), Some(count), Some(to)) = (p.first(), p.get(1), p.get(2)) {
        let query = ServerQuery::Whowas {
            list: list.clone(),
            count: count.clone(),
        };
        if !hunt_query(server, conn, to, true, query) {
            return;
        }
    }
    let lines = Query::new(server, conn).whowas(p);
    server.reply(conn, lines);
}

/// IRCu's `m_whowas` here for another server's user `asker` (`WHOWAS <list> <count> <this server>`): at most 20
/// entries (`!MyConnect`).
pub(crate) fn remote_report(
    server: &Server,
    asker: &Asker,
    list: &str,
    count: &str,
) -> Vec<IrcLine> {
    let max = atoi(count).min(20);
    Query::for_asker(server, asker).whowas_list(list, max)
}

impl<'a> Query<'a> {
    // ---- WHOWAS ----

    /// `WHOWAS <nick>[,<nick>…] [<count> [<server>]]` (IRCu's `m_whowas`): per entry of this server's history, newest
    /// first, `314`, `312` (the server and the time the nick was given up) and `301` if the user was away; `406` for a
    /// nick with none. A count of 1 or more caps the entries of the whole query (each further nick still shows its
    /// newest entry, as IRCu's hash walk does for a nick alone in its bucket). The server form is operator-only:
    /// `481` (checked by [`handle`]). Nicks are deduplicated first (IRCu's `canonize`), and `369` names the
    /// deduplicated list.
    fn whowas(&self, p: &[String]) -> Vec<IrcLine> {
        let Some(first) = p.first() else {
            return vec![numeric::err_nonicknamegiven(self.s, self.nick)];
        };
        let max = p.get(1).map_or(-1, |c| atoi(c));
        self.whowas_list(first, max)
    }

    /// The WHOWAS answer for the nick list `first`, `max` entries at most (`max` < 1: all).
    fn whowas_list(&self, first: &str, max: i64) -> Vec<IrcLine> {
        let list = canonize(first);
        // IRCu checks `IsOper` here; every ircu3 operator is network-wide.
        let hide_server = self.server.config().his.whois_servername && !self.oper;
        let mut out = Vec::new();
        let mut cur = 0i64;
        for nick in list.split(',').filter(|n| !n.is_empty()) {
            let mut found = 0;
            for e in self.server.whowas().lookup(nick) {
                out.push(numeric::rpl_whowasuser(
                    self.s,
                    self.nick,
                    &e.name,
                    &e.username,
                    &e.hostname,
                    &e.realname,
                ));
                // `m_whowas.c` 146-147: the real host of a user that was hidden, to operators only.
                if let Some(realhost) = e.realhost.as_deref().filter(|_| self.oper) {
                    out.push(numeric::rpl_whoisactually(
                        self.s,
                        self.nick,
                        &e.name,
                        &e.username,
                        realhost,
                        "<untracked>",
                    ));
                }
                let his = &self.server.config().his;
                let server = if hide_server {
                    his.servername.as_str()
                } else {
                    e.servername.as_str()
                };
                out.push(numeric::rpl_whoisserver(
                    self.s,
                    self.nick,
                    &e.name,
                    server,
                    &ctime(e.logoff),
                ));
                if let Some(away) = &e.away {
                    out.push(numeric::rpl_away(self.s, self.nick, &e.name, away));
                }
                cur += 1;
                found += 1;
                if max >= 1 && cur >= max {
                    break;
                }
            }
            if found == 0 {
                out.push(numeric::err_wasnosuchnick(self.s, self.nick, nick));
            }
        }
        out.push(numeric::rpl_endofwhowas(self.s, self.nick, &list));
        out
    }
}

/// IRCu's `canonize`: the comma list without empty or repeated (casefolded) items, in first-seen order.
fn canonize(list: &str) -> String {
    let mut seen = BTreeSet::new();
    list.split(',')
        .filter(|item| !item.is_empty() && seen.insert(casefold_rfc1459(item)))
        .collect::<Vec<_>>()
        .join(",")
}

/// C's `atoi`: optional leading whitespace and sign, then digits; 0 when there are none. Saturates instead of
/// overflowing.
fn atoi(s: &str) -> i64 {
    let s = s.trim_start();
    let (neg, digits) = match s.as_bytes().first() {
        Some(b'-') => (true, &s[1..]),
        Some(b'+') => (false, &s[1..]),
        _ => (false, s),
    };
    let mut v: i64 = 0;
    for d in digits.bytes().take_while(u8::is_ascii_digit) {
        v = v.saturating_mul(10).saturating_add(i64::from(d - b'0'));
    }
    if neg { -v } else { v }
}

#[cfg(test)]
mod tests;
