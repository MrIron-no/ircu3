//! `PRIVS [<nick>…]` — IRCu `m_privs.c` `mo_privs` (line 48): lists operators' privileges.
//!
//! Operator-only (`m_not_oper`'s `481`). Without a parameter the asker's own privileges; otherwise every nick in the
//! parameters (each split at spaces, as IRCu's `ircd_strtok`): `401` for one that is not a visible user, else `270
//! <nick> :<privileges>` (`client_report_privs`: IRCu's names in `privtab` order, nothing for a non-operator). The
//! privileges are those of the operator's class as the network config defines it now (operator classes, resolved live;
//! none while its class is gone). The grant is replicated (`User::oper`), so a remote user's are
//! answered here (IRCu forwards the query to the user's server, which answers with its own name).

use ircu3_core::ids::SessionId;
use ircu3_core::privs::Privs;

use crate::commands::common::names;
use crate::line::IrcLine;
use crate::numeric;
use ircu3_core::rules;

use crate::oper::oper_grant;
use crate::server::{ConnId, Server};

/// `PRIVS`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let (s, nick) = names(server, conn);
    if !server.is_oper(conn) {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &nick)]);
        return;
    }
    let mut lines = Vec::new();
    if line.params.iter().all(|p| p.trim().is_empty())
        && let Some(me) = server.session_of(conn)
    {
        let privs = privs_of(server, me);
        lines.extend(numeric::rpl_privs(&s, &nick, &nick, &names_of(privs)));
    }
    for name in line
        .params
        .iter()
        .flat_map(|p| p.split(' '))
        .filter(|n| !n.is_empty())
    {
        match server.find_user(name) {
            None => lines.push(numeric::err_nosuchnick(&s, &nick, name)),
            Some(sid) => {
                let target = server.state().users[&sid].nick.clone();
                let privs = privs_of(server, sid);
                lines.extend(numeric::rpl_privs(&s, &nick, &target, &names_of(privs)));
            }
        }
    }
    server.reply(conn, lines);
}

/// The privileges of `session`, resolved live from its replicated grant, else from that of this server's client.
fn privs_of(server: &Server, session: SessionId) -> Privs {
    let state = server.state();
    oper_grant(state.users.get(&session))
        .map_or(Privs::NONE, |g| rules::grant_authority(state, g).privs)
}

fn names_of(privs: Privs) -> Vec<String> {
    privs.iter().map(|p| p.name().to_string()).collect()
}

#[cfg(test)]
mod tests;
