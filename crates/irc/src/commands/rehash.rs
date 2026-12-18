//! `REHASH [m|l|s|q]` — IRCu `m_rehash.c` `mo_rehash` (line 105): reload the server's configuration.
//!
//! Operator-only (`m_not_oper`'s `481`), needs `PRIV_REHASH` with a scope covering this server (`481`). `REHASH` answers `382
//! node.toml :Rehashing`, notices `<nick> is rehashing Server config file` (`SNO_OLDSNO`) and asks the host to reload
//! ([`ServerOutput::Rehash`]): the ircd shell re-reads node.toml (MOTD, `[his]`, `[[oper]]`, `[[client]]`,
//! `[caps]`, …) and answers `ServerInput::Reconfigure`; what `SET` changed is replaced, as IRCu re-reads its `F:` lines.
//! The node settings (mesh, network) are not reloaded: they change by a restart or a hot-reload upgrade. `REHASH m`
//! (`382 :Flushing MOTD cache`) reloads the MOTD only; `REHASH l` (`382 :Reopening log files`) has nothing to do (the
//! shell logs to its standard error); `REHASH s` (`382 :Reloading TLS files`) is not supported yet and says so with
//! IRCu's `382 :TLS reload failed` and notice; `q` (IRCu: keep the resolver) is a plain REHASH.

use ircu3_core::privs::Priv;

use crate::commands::common::names;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::{ConnId, Server, ServerOutput};
use crate::snomask::{SNO_OLDSNO, text};

/// What `382` names as the config file.
pub(crate) const CONFIG_FILE: &str = "node.toml";

/// `REHASH`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    let (s, nick) = names(server, conn);
    if !server.may_here(conn, Priv::Rehash) {
        server.reply(conn, vec![numeric::err_noprivileges(&s, &nick)]);
        return;
    }
    let explicit = |text: &str| numeric::text_reply(&s, numeric::RPL_REHASHING, &nick, &[], text);
    match line.params.first().and_then(|p| p.chars().next()) {
        Some('m') => {
            server.reply(conn, vec![explicit("Flushing MOTD cache")]);
            server.host_control(ServerOutput::Rehash { motd_only: true });
            return;
        }
        Some('l') => {
            server.reply(conn, vec![explicit("Reopening log files")]);
            return;
        }
        Some('s') => {
            server.reply(conn, vec![explicit("Reloading TLS files")]);
            server.snotice(SNO_OLDSNO, "TLS reload failed");
            server.reply(conn, vec![explicit("TLS reload failed")]);
            return;
        }
        _ => {}
    }
    server.reply(conn, vec![numeric::rpl_rehashing(&s, &nick, CONFIG_FILE)]);
    server.snotice(SNO_OLDSNO, &text::rehashing(&nick));
    server.host_control(ServerOutput::Rehash { motd_only: false });
}

#[cfg(test)]
mod tests;
