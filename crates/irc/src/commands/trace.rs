//! `TRACE [<target> [<server>]]` — IRCu `m_trace.c` `m_trace`/`mo_trace` (lines 304, 332) and `do_trace` (line 105):
//! this server's connections, or another server's.
//!
//! `481` under `HIS_TRACE` (on by default) for a client that is not an operator. Without a target the asker's own
//! server is traced; a target naming another server (or a user of another server) is traced there: `200 Link
//! <version>. <target> <server>` here, then that server's answer over the query frames (`server/remote.rs`); a
//! `<server>` that is no server is `402`.
//!
//! The local listing (`do_trace`): every connection of this server matching the target (all of them when the target
//! is this server or absent): unregistered clients `203 ???? default <name>`, operators `204 Oper default
//! <nick>[<user>@<ip>] <idle>`, users `205 User default …` (invisible users only to operators unless named, as IRCu),
//! mesh links `206 Serv default 1S <users>C <server> *!*@<me> 0 0` (ircu3 keeps no per-link times); an operator
//! tracing the whole server also gets `209 Class default <count>`; then `262 :End of TRACE`. ircu3 has no connection
//! classes (`default`). A remote asker that is no operator gets only `262` for a listing of a whole server.

use ircu3_core::rules::{casefold_rfc1459, mask_matches_folded};

use crate::line::IrcLine;
use crate::numeric::{self, raw_reply};
use crate::remote::RemoteRequest;
use crate::server::{Asker, ConnId, Server};

/// `TRACE`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let asker = server.asker(conn);
    let s = server.config().server_name.clone();
    if server.his_for(conn).trace {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &asker.nick)]);
        return;
    }
    let me = server.node().origin().server;
    let target = line.params.first().filter(|t| !t.is_empty());
    let Some(target) = target else {
        let lines = report(server, &asker, None);
        server.reply(conn, lines);
        return;
    };
    let toward = match line.params.get(1).filter(|t| !t.is_empty()) {
        Some(to) => match server.find_server(to) {
            Some(id) => Some(id),
            None => {
                server.reply(conn, vec![numeric::err_nosuchserver(&s, &asker.nick, to)]);
                return;
            }
        },
        None => server.find_server(target).or_else(|| {
            let sid = server.find_user(target)?;
            server.state().users.get(&sid).map(|u| u.owner.server)
        }),
    };
    match toward {
        Some(id) if id != me => {
            let Some(session) = asker.session else {
                return;
            };
            let name = server.server_name_of(id);
            let body = format!("Link {}. {target} {name}", server.config().version);
            let link = raw_reply(&s, numeric::RPL_TRACELINK, &asker.nick, &body);
            server.reply(conn, vec![link]);
            let request = RemoteRequest::Trace {
                session,
                nick: asker.nick.clone(),
                target: target.clone(),
            };
            server.remote_query(conn, id, &name, &request);
        }
        _ => {
            let lines = report(server, &asker, Some(target));
            server.reply(conn, lines);
        }
    }
}

/// IRCu `match`: `mask` matches `name` (case-insensitive wildcards).
fn matches(mask: &str, name: &str) -> bool {
    mask_matches_folded(&casefold_rfc1459(mask), &casefold_rfc1459(name))
}

/// `do_trace`'s listing of this server for `asker`, aimed at `target` (see the module docs).
pub(crate) fn report(server: &Server, asker: &Asker, target: Option<&str>) -> Vec<IrcLine> {
    let s = server.config().server_name.clone();
    let n = asker.nick.as_str();
    let doall = target.is_none_or(|t| matches(t, &s));
    let wilds = target.is_none_or(|t| t.contains('*') || t.contains('?'));
    let dow = wilds || doall;
    let mut out = Vec::new();
    if dow && !asker.is_local() && !asker.is_oper() {
        out.push(numeric::rpl_traceend(&s, n));
        return out;
    }
    let tname = target.unwrap_or("");
    let shown = |name: &str| {
        if !doall && wilds && !matches(tname, name) {
            return false;
        }
        dow || casefold_rfc1459(tname) == casefold_rfc1459(name)
    };
    let state = server.state();
    let now = server.now_secs();
    let mut users = 0usize;
    for info in server.clients() {
        let Some(client) = server.client(info.conn) else {
            continue;
        };
        let name = info.nick.clone().unwrap_or_default();
        let Some(user) = info
            .session
            .filter(|_| info.registered)
            .and_then(|sid| state.users.get(&sid))
        else {
            if shown(&name) {
                let name = if name.is_empty() { "*" } else { &name };
                let body = format!("???? default {name}");
                out.push(raw_reply(&s, numeric::RPL_TRACEUNKNOWN, n, &body));
            }
            continue;
        };
        users += 1;
        let is_oper = server.is_oper(info.conn);
        let me = asker.conn == Some(info.conn);
        if user.invisible && dow && !(asker.is_local() && asker.is_oper()) && !is_oper && !me {
            continue;
        }
        if !shown(&user.nick) {
            continue;
        }
        let visible =
            (asker.is_oper() && (asker.is_local() || !(dow && user.invisible))) || !dow || is_oper;
        if !visible {
            continue;
        }
        let idle =
            now.saturating_sub(i64::try_from(client.last_rx_mono / 1_000_000_000).unwrap_or(0));
        let kind = if is_oper { "Oper" } else { "User" };
        let code = if is_oper {
            numeric::RPL_TRACEOPERATOR
        } else {
            numeric::RPL_TRACEUSER
        };
        let body = format!(
            "{kind} default {}[{}@{}] {idle}",
            user.nick, user.ident, info.ip
        );
        out.push(raw_reply(&s, code, n, &body));
    }
    let me = server.node().origin().server;
    for peer in server.node().linked_peers() {
        let name = server.server_name_of(peer);
        if !shown(&name) {
            continue;
        }
        let clients = state
            .users
            .values()
            .filter(|u| u.owner.server == peer)
            .count();
        let body = format!(
            "Serv default 1S {clients}C {name} *!*@{} 0 0",
            server.server_name_of(me)
        );
        out.push(raw_reply(&s, numeric::RPL_TRACESERVER, n, &body));
    }
    if asker.is_oper() && doall && users > 0 {
        let body = format!("Class default {users}");
        out.push(raw_reply(&s, numeric::RPL_TRACECLASS, n, &body));
    }
    out.push(numeric::rpl_traceend(&s, n));
    out
}

#[cfg(test)]
mod tests;
