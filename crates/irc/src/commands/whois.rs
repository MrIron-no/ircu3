//! `WHOIS` — IRCu `m_whois.c` `m_whois` (line 361), `ms_whois` (line 459) and `do_whois` (line 132). Answered from
//! the merged state with the query visibility rules ([`super::query`]).
//!
//! Up to three wildcard masks per query (`416` beyond, IRCu's `do_wilds` visibility), at most 50 users (`416`).
//! `WHOIS <server|nick> <nick>[,…]` is IRCu's `hunt_server_cmd` (`402` for a target that does not exist): aimed at
//! this server it is answered here; aimed at another one it becomes a remote query ([`crate::remote`]) answered there
//! as `ms_whois` (no wildcards), its lines forwarded, `402` when it times out. Only the user's own server knows the
//! connection details: `317` (idle, signon) and `320` (WebIRC) come from it, so they are seen in the remote form
//! (`/whois nick nick`) or for this server's users. Head-in-sand: `312` names the hidden server for anyone but the
//! client itself; `HIS_WHOIS_IDLETIME` keeps `317` to the user itself and the two-parameter form; `+I` hides it from
//! all but the user and operators; `HIS_REMOTE` makes `WHOIS <x> <nick>` aim at `<nick>` (`401` if no such user).

use std::collections::BTreeMap;

use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::rules::{self, casefold_rfc1459, mask_matches_folded};
use ircu3_core::state::User;

use crate::commands::common::{Hunted, hunt_server};
use crate::commands::query::{Query, SERVER_INFO, err_querytoolong};
use crate::commands::who::whox::ircd_ntoa;
use crate::line::IrcLine;
use crate::numeric::{self};
use crate::remote::{P10Query, RemoteRequest};
use crate::server::{Asker, ConnId, LocalUser, Server};

/// IRCu's `MAX_WHOIS_LINES`: users one WHOIS shows at most.
pub(crate) const MAX_WHOIS_LINES: usize = 50;
/// Wildcard masks one WHOIS takes at most (IRCu's `wildscount`).
const MAX_WHOIS_WILDS: usize = 3;
/// `do_whois`'s `320` text for a WebIRC block without a description.
const UNSPECIFIED_WEBIRC: &str = "(unspecified WebIRC proxy)";

/// Where a WHOIS of this server's client goes.
enum Route {
    /// The lines answering it here.
    Here(Vec<IrcLine>),
    /// The two-parameter form aimed at another server: `target` as given (for a `402`), `list` the nicks.
    Remote {
        to: ServerId,
        target: String,
        list: String,
    },
    /// The two-parameter form aimed at a P10 server (p10-border.md §4.5).
    P10 { server: String, list: String },
}

/// `WHOIS`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let route = Query::new(server, conn).whois(&line.params);
    match route {
        Route::Here(lines) => server.reply(conn, lines),
        Route::Remote { to, target, list } => {
            let asker = server.asker(conn);
            let Some(session) = asker.session else {
                return;
            };
            let request = RemoteRequest::Whois {
                session,
                nick: asker.nick,
                list,
            };
            server.remote_query(conn, to, &target, &request);
        }
        Route::P10 { server: name, list } => {
            server.p10_query(conn, &name, P10Query::Whois { list });
        }
    }
}

/// IRCu's `ms_whois` here for another server's user `asker`: `WHOIS <this server> <list>`.
pub(crate) fn remote_report(server: &Server, asker: &Asker, list: &str) -> Vec<IrcLine> {
    Query::for_asker(server, asker).whois_list(list, 3, false)
}

/// [`remote_report`] on the P10 border, with the connection details (`317`, `320`) of other members' users that
/// their servers gave (`RemoteRequest::WhoisIdle`): shown as if they were this server's users.
pub(crate) fn remote_report_with(
    server: &Server,
    asker: &Asker,
    list: &str,
    connected: &BTreeMap<SessionId, LocalUser>,
) -> Vec<IrcLine> {
    let mut query = Query::for_asker(server, asker);
    for (id, user) in connected {
        query.local.entry(*id).or_insert_with(|| user.clone());
    }
    query.whois_list(list, 3, false)
}

impl<'a> Query<'a> {
    // ---- WHOIS ----

    /// `WHOIS [<server>] <nick>[,<nick>…]` (IRCu's `m_whois`). With two parameters the second is the list; the first
    /// names a server or a user whose server answers (`402` if none: IRCu's `hunt_server`), and with `HIS_REMOTE` (not
    /// for operators) it is replaced by the second (`/whois nick nick`), `401` if no such user.
    fn whois(&self, p: &[String]) -> Route {
        let Some(first) = p.first() else {
            return Route::Here(vec![numeric::err_nonicknamegiven(self.s, self.nick)]);
        };
        let parc = p.len() + 1;
        if parc <= 2 {
            return Route::Here(self.whois_list(first, parc, true));
        }
        let second = p[1].as_str();
        let mut target = first.as_str();
        if self.his.remote {
            if self.find(second).is_none() {
                return Route::Here(vec![
                    numeric::err_nosuchnick(self.s, self.nick, second),
                    numeric::rpl_endofwhois(self.s, self.nick, second),
                ]);
            }
            target = second;
        }
        let Some(conn) = self.conn else {
            return Route::Here(Vec::new());
        };
        match hunt_server(self.server, conn, target, false) {
            Hunted::Me => Route::Here(self.whois_list(second, parc, true)),
            Hunted::Remote(to) => Route::Remote {
                to,
                target: target.to_string(),
                list: second.to_string(),
            },
            Hunted::Refused(line) => Route::Here(vec![line]),
            Hunted::P10(name) => Route::P10 {
                server: name,
                list: second.to_string(),
            },
        }
    }

    /// The nick list of a WHOIS answered here: per nick, the user's replies ([`Query::whois_user`]) or, for a mask
    /// with `*`/`?` when `wilds` (`m_whois`; `ms_whois` takes every nick literally), those of every user it may see
    /// ([`Query::whois_wilds`]); `401` when none. More than three masks, or 50 users, end the list with `416`. One
    /// `318` for the list.
    pub(crate) fn whois_list(&self, list: &str, parc: usize, wilds_allowed: bool) -> Vec<IrcLine> {
        let mut out = Vec::new();
        let (mut total, mut wilds) = (0usize, 0usize);
        // IRCu ends the reply text where the current nick ends when it stops early (`ircd_strtok` cut the list there).
        let mut cut = None;
        let mut pos = 0usize;
        for raw in list.split(',') {
            let end = pos + raw.len();
            pos = end + 1;
            if raw.is_empty() {
                continue;
            }
            let nick = collapse(raw);
            let found = if wilds_allowed && nick.contains(['*', '?']) {
                wilds += 1;
                if wilds > MAX_WHOIS_WILDS {
                    cut = Some(end);
                    out.push(err_querytoolong(self.s, self.nick, &list[..end]));
                    break;
                }
                self.whois_wilds(&nick, total, parc, &mut out)
            } else {
                match self.find(&nick) {
                    Some((id, user)) => {
                        out.extend(self.whois_user(id, user, parc));
                        1
                    }
                    None => 0,
                }
            };
            if found == 0 {
                out.push(numeric::err_nosuchnick(self.s, self.nick, &nick));
            }
            total += found;
            if total >= MAX_WHOIS_LINES {
                cut = Some(end);
                out.push(err_querytoolong(self.s, self.nick, &list[..end]));
                break;
            }
        }
        let end = cut.map_or(list, |end| &list[..end]);
        out.push(numeric::rpl_endofwhois(self.s, self.nick, end));
        out
    }

    /// IRCu's `do_wilds`: every user matching `mask` this client may see: one not `+i` on no channel or on a channel
    /// that is not `+s`, or anyone sharing a channel with the client. Stops once `count` plus the users found pass
    /// [`MAX_WHOIS_LINES`]. Returns the number found.
    fn whois_wilds(&self, mask: &str, count: usize, parc: usize, out: &mut Vec<IrcLine>) -> usize {
        let folded = casefold_rfc1459(mask);
        let server = self.server;
        let state = server.state();
        let mut found = 0;
        for (&id, user) in &state.users {
            if !self.seen(id) || !mask_matches_folded(&folded, &casefold_rfc1459(&user.nick)) {
                continue;
            }
            let invis = Some(id) != self.me && user.invisible;
            let show = (!invis && user.channels.is_empty())
                || user
                    .channels
                    .iter()
                    .filter_map(|key| state.channels.get(key))
                    .any(|chan| (!invis && !chan.modes.secret) || self.is_member(chan));
            if !show {
                continue;
            }
            out.extend(self.whois_user(id, user, parc));
            found += 1;
            if count + found > MAX_WHOIS_LINES {
                break;
            }
        }
        found
    }

    /// The `319` entries of `user` (`do_whois` 147-199): none for a channel service (`+k`); channels the asker may
    /// see (`ShowChannel`; the `&`-channel exceptions of 157-171 never apply, there are no `&` channels). Prefixes:
    /// `-` for a deaf user, then `<` for a delayed join (not about oneself), else `@` or `+` (the highest only).
    fn whois_channels(&self, id: SessionId, user: &User) -> Vec<String> {
        if user.umodes.chserv {
            return Vec::new();
        }
        let server = self.server;
        let myself = Some(id) == self.me;
        user.channels
            .iter()
            .filter_map(|key| server.state().channels.get(key))
            .filter(|chan| self.show_channel(chan))
            .map(|chan| {
                let m = chan.members.get(&id).copied().unwrap_or_default();
                let mut entry = String::new();
                if user.umodes.deaf {
                    entry.push('-');
                }
                if m.delayed && !myself {
                    entry.push('<');
                } else if m.op {
                    entry.push('@');
                } else if m.voice {
                    entry.push('+');
                }
                entry.push_str(&chan.name);
                entry
            })
            .collect()
    }

    /// IRCu's `do_whois`: `311`, `319`, `312`, `301`, `671`, `313`, `330`, `338`, `317`, `320`, in that order;
    /// ircu3's `335` (bot mode) after `313`.
    fn whois_user(&self, id: SessionId, user: &User, parc: usize) -> Vec<IrcLine> {
        let (s, nick, target) = (self.s, self.nick, user.nick.as_str());
        let state = self.server.state();
        let settings = rules::settings(state);
        let shown_host = rules::displayed_host(user, &settings);
        let myself = Some(id) == self.me;
        let mut out = vec![numeric::rpl_whoisuser(
            s,
            nick,
            target,
            &user.ident,
            &shown_host,
            &user.realname,
        )];
        let channels = self.whois_channels(id, user);
        out.extend(numeric::rpl_whoischannels(s, nick, target, &channels));
        // HIS_WHOIS_SERVERNAME: the hidden name and info, except about the client itself.
        let his = &self.his;
        let (name, info) = if his.whois_servername && !myself {
            (his.servername.clone(), his.serverinfo.as_str())
        } else {
            let (name, info) = self.server.user_server(id, user);
            (name, info.unwrap_or(SERVER_INFO))
        };
        out.push(numeric::rpl_whoisserver(s, nick, target, &name, info));
        if let Some(away) = &user.away {
            out.push(numeric::rpl_away(s, nick, target, away));
        }
        let local = self.local.get(&id);
        if self.uses_tls(id) {
            // No ` (secure network path)`: every mesh link is TLS (numeric::rpl_whoissecure).
            out.push(numeric::rpl_whoissecure(s, nick, target));
        }
        if self.sees_oper(id) {
            out.push(numeric::rpl_whoisoperator(s, nick, target));
        }
        // IRCv3 bot mode: `335 <target>:is a Bot on <network>` after IRCu's `313`.
        if user.bot && rules::features(state).bot_mode {
            out.push(numeric::rpl_whoisbot(
                s,
                nick,
                target,
                &self.server.config().network_name,
            ));
        }
        if let Some(account) = &user.account {
            out.push(numeric::rpl_whoisaccount(s, nick, target, account));
        }
        // `HasHiddenHost` (`+x` with an account): the real user@host and IP, to operators and the user itself.
        if *shown_host != user.host && (self.oper || myself) {
            let ip = user.ip.parse().map_or_else(|_| user.ip.clone(), ircd_ntoa);
            out.push(numeric::rpl_whoisactually(
                s,
                nick,
                target,
                &user.ident,
                &user.host,
                &ip,
            ));
        }
        // `MyConnect(acptr)`: only the user's own server knows the idle time and WebIRC gateway.
        if let Some(l) = local {
            if (!his.whois_idletime || myself || self.oper || parc >= 3)
                && (!user.umodes.hide_idle || myself || self.oper)
            {
                out.push(numeric::rpl_whoisidle(s, nick, target, l.idle, l.signon));
            }
            if let Some(webirc) = &l.webirc
                && ((parc >= 3 && !his.webirc) || myself || self.oper)
            {
                let description = webirc.description.as_deref().unwrap_or(UNSPECIFIED_WEBIRC);
                out.push(numeric::rpl_whoiswebirc(s, nick, target, description));
            }
        }
        out
    }

    /// IRCu `IsTLS`: the replicated `+z`, or this server's client's connection.
    fn uses_tls(&self, id: SessionId) -> bool {
        self.local.get(&id).is_some_and(|l| l.tls)
            || self
                .server
                .state()
                .users
                .get(&id)
                .is_some_and(|u| u.umodes.tls)
    }
}

/// IRCu's `collapse`: runs of `*` become one.
fn collapse(mask: &str) -> String {
    let mut out = String::with_capacity(mask.len());
    for c in mask.chars() {
        if !(c == '*' && out.ends_with('*')) {
            out.push(c);
        }
    }
    out
}

#[cfg(test)]
mod tests;
