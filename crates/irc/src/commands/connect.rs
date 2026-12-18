//! `CONNECT <server> [<port> [<remote>]]` — IRCu `m_connect.c` `mo_connect` (line 124): link this server (or
//! `<remote>`) to `<server>`.
//!
//! Operator-only (`m_not_oper`'s `481`); `461` without a server. The remote form (three parameters): `402` for an
//! unknown `<remote>`, `481` unless the operator holds `CONNECT` and its scope covers `<remote>` (operator classes:
//! where the link is made; the privilege since a security fix);
//! another server is asked over the query frames (`server/remote.rs`) and answers with its own notices. Here
//! ([`connect_here`]): `481` unless the operator holds `CONNECT` with a scope covering this server (checked again
//! here for a remote asker), else as IRCu's notices: a server
//! that is not one of this server's links in the network config is `Connect: Host <server> not listed in ircd.conf`;
//! one directly linked already `Connect: Server <server> already exists from <server>`; a port that is not a number
//! `Connect: Invalid port number` (a valid port is accepted and ignored: the mesh dials the member's configured
//! address); else the `LinkDial` (ends a `SQUIT` hold-down; the lower id dials) and `*** Connecting
//! to <server>.`, or `*** Connection to <server> failed: <reason>` when the node refuses it. The membership never
//! changes.

use ircu3_core::oper::Target;
use ircu3_core::privs::Priv;

use crate::commands::common::names;
use crate::line::IrcLine;
use crate::numeric;
use crate::remote::RemoteRequest;
use crate::server::{Asker, ConnId, Server, server_notice};

/// `CONNECT`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let (s, nick) = names(server, conn);
    let asker = server.asker(conn);
    if !asker.is_oper() {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &nick)]);
        return;
    }
    let Some(target) = line.params.first().filter(|p| !p.is_empty()) else {
        server.reply(
            conn,
            vec![numeric::err_needmoreparams(&s, &nick, "CONNECT")],
        );
        return;
    };
    let port = line.params.get(1).cloned();
    if let Some(remote) = line.params.get(2) {
        let Some(id) = server.find_server(remote) else {
            server.reply(conn, vec![numeric::err_nosuchserver(&s, &nick, remote)]);
            return;
        };
        if !asker.may(Priv::Connect, Target::Server(id)) {
            server.reply(conn, vec![numeric::err_noprivileges(&s, &nick)]);
            return;
        }
        if id != server.node().origin().server {
            let Some(session) = asker.session else {
                return;
            };
            let request = RemoteRequest::Connect {
                session,
                nick: nick.clone(),
                server: target.clone(),
                port,
            };
            let name = server.server_name_of(id);
            server.remote_query(conn, id, &name, &request);
            return;
        }
    }
    let lines = connect_here(server, &asker, target, port.as_deref());
    server.reply(conn, lines);
}

/// `mo_connect` on this server for `asker` (see the module docs): the notices to send.
pub(crate) fn connect_here(
    server: &mut Server,
    asker: &Asker,
    target: &str,
    port: Option<&str>,
) -> Vec<IrcLine> {
    let s = server.config().server_name.clone();
    let notice = |text: String| server_notice(&s, &asker.nick, &text);
    let me = server.node().origin().server;
    if !asker.may(Priv::Connect, Target::Server(me)) {
        return vec![numeric::err_noprivileges(&s, &asker.nick)];
    }
    let peer = server
        .find_server(target)
        .filter(|id| *id != me && server.node().network().neighbours(me).contains(id));
    let Some(peer) = peer else {
        return vec![notice(format!(
            "Connect: Host {target} not listed in ircd.conf"
        ))];
    };
    let name = server.server_name_of(peer);
    if server.node().linked_peers().contains(&peer) {
        return vec![notice(format!(
            "Connect: Server {target} already exists from {name}"
        ))];
    }
    if let Some(p) = port
        && p != "0"
        && p.parse::<u16>().map_or(true, |p| p == 0)
    {
        return vec![notice("Connect: Invalid port number".to_string())];
    }
    let lines = vec![notice(format!("*** Connecting to {name}."))];
    server.link_control(asker.conn, peer, &name, None);
    lines
}

#[cfg(test)]
mod tests;
