//! `WALLOPS :<text>` — IRCu `m_wallops.c` `mo_wallops` (line 114), and the delivery WALLUSERS shares (`send.c`
//! `sendwallto_group_butone`).
//!
//! Operator-only (`481` otherwise, IRCu's `m_not_oper`), `461` without text. The message goes
//! network-wide (the broadcast `MsgKind::Wallops`) and every server delivers it to its own clients
//! ([`deliver_wall`]). Recipients: `:<nick>!<user>@<host> WALLOPS :*
//! <text>` to every client with `+w` that is an operator under IRCu's `HIS_WALLOPS` (on by default), the sender
//! included. WALLUSERS (`$ <text>`) goes to every `+w` client.

use ircu3_node::io::{MsgKind, MsgTarget};

use crate::line::IrcLine;
use crate::numeric;
use crate::server::{CannotSend, ConnId, Server};

/// `WALLOPS`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    wall(server, conn, line, MsgKind::Wallops);
}

/// WALLOPS and WALLUSERS (`mo_wallops`, `mo_wallusers`): the checks, then the broadcast or the local
/// delivery.
pub(crate) fn wall(server: &mut Server, conn: ConnId, line: &IrcLine, kind: MsgKind) {
    let command = if kind == MsgKind::Wallops {
        "WALLOPS"
    } else {
        "WALLUSERS"
    };
    let s = server.config().server_name.clone();
    let nick = server.nick_of(conn).to_string();
    // WALLUSERS reaches every user of the network: the operator's scope must cover it.
    let allowed = match kind {
        MsgKind::Wallusers => server
            .oper_of(conn)
            .is_some_and(|o| o.covers(ircu3_core::oper::Target::Network)),
        _ => server.is_oper(conn),
    };
    if !allowed {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &nick)]);
        return;
    }
    let Some(text) = line.params.first().filter(|t| !t.is_empty()) else {
        server.reply(conn, vec![numeric::err_needmoreparams(&s, &nick, command)]);
        return;
    };
    let sent = server.submit_message(
        conn,
        MsgTarget::Broadcast,
        kind,
        text.clone(),
        Default::default(),
    );
    if let Err(e) = sent
        && !matches!(e, CannotSend::TargetLimited | CannotSend::Held)
    {
        server.reply(conn, vec![e.reply(&s, &nick, command)]);
    }
}

/// `:<prefix> WALLOPS :<* or $> <text>` to this server's recipients of `kind` (`sendwallto_group_butone`): `+w`
/// clients, operators only for WALLOPS under `HIS_WALLOPS`.
pub(crate) fn deliver_wall(server: &mut Server, prefix: &str, kind: MsgKind, text: &str) {
    let marker = if kind == MsgKind::Wallops { '*' } else { '$' };
    let mut out = IrcLine {
        prefix: Some(prefix.to_string()),
        command: "WALLOPS".to_string(),
        ..IrcLine::default()
    };
    numeric::push_text(&mut out, &format!("{marker} {text}"));
    let opers_only = kind == MsgKind::Wallops && server.config().his.wallops;
    let targets: Vec<ConnId> = server
        .clients()
        .into_iter()
        .filter(|c| c.registered)
        .map(|c| c.conn)
        .filter(|&c| server.local_modes(c).wallops && (!opers_only || server.is_oper(c)))
        .collect();
    for target in targets {
        server.reply(target, vec![out.clone()]);
    }
}

#[cfg(test)]
mod tests;
