//! `MONITOR <+|-> <target>[,<target>…]`, `MONITOR C`, `MONITOR L`, `MONITOR S` — IRCv3 `MONITOR`
//! (<https://ircv3.net/specs/extensions/monitor>),. No ircu2 branch has it, so it is opt-in: only while
//! the signed network config has `features.monitor` (`005 MONITOR=100`), else `421`.
//!
//! - `+`: adds each nick (a target that is not a valid nick is skipped) and answers `730` (online, as
//!   `nick!user@host`) and `731` (offline) for them; past [`MAX_MONITOR`] entries `734 <limit> <targets> :Monitor list
//!   is full.` with the targets not added, and those are not answered.
//! - `-`: removes each nick, no reply. `C`: clears the list, no reply.
//! - `L`: `732` with the list (comma-separated, as many lines as needed), then `733 :End of MONITOR list`.
//! - `S`: `730`/`731` for every entry.
//! - `461` without a subcommand, or `+`/`-` without targets; an unknown subcommand is ignored.
//!
//! The list and the notifications when a nick comes online or goes offline: `server/monitor.rs`. Local, no event.

use ircu3_core::rules::casefold_rfc1459;

use crate::commands::common::{names, not_implemented};
use crate::conn::is_valid_nick;
use crate::isupport::MAX_MONITOR;
use crate::line::IrcLine;
use crate::numeric;
use crate::server::monitor::{ERR_MONLISTFULL, RPL_ENDOFMONLIST, RPL_MONLIST, comma_list};
use crate::server::{ConnId, Server};

/// `733`'s text (the spec's).
pub(crate) const END_OF_MONLIST: &str = "End of MONITOR list";
/// `734`'s text (the spec's).
pub(crate) const MONLIST_FULL: &str = "Monitor list is full.";

/// `MONITOR`.
pub(crate) fn handle(server: &mut Server, conn: ConnId, line: &IrcLine) {
    if !server.monitor_enabled() {
        not_implemented(server, conn, line);
        return;
    }
    let (s, me) = names(server, conn);
    let Some(sub) = line.params.first().filter(|p| !p.is_empty()) else {
        server.reply(conn, vec![numeric::err_needmoreparams(&s, &me, "MONITOR")]);
        return;
    };
    let targets: Vec<String> = line
        .params
        .get(1)
        .map(|t| {
            t.split(',')
                .filter(|n| !n.is_empty())
                .map(str::to_string)
                .collect()
        })
        .unwrap_or_default();
    match sub.as_str() {
        "+" | "-" if targets.is_empty() => {
            server.reply(conn, vec![numeric::err_needmoreparams(&s, &me, "MONITOR")]);
        }
        "+" => add(server, conn, &s, &me, &targets),
        "-" => {
            if let Some(list) = server.monitor_list_mut(conn) {
                for t in &targets {
                    list.remove(t);
                }
            }
        }
        "C" | "c" => {
            if let Some(list) = server.monitor_list_mut(conn) {
                list.clear();
            }
        }
        "L" | "l" => {
            let nicks = server
                .monitor_list(conn)
                .map(|l| l.nicks())
                .unwrap_or_default();
            let mut lines = comma_list(&s, RPL_MONLIST, &me, &[], &nicks);
            let mut end = numeric::numeric(&s, RPL_ENDOFMONLIST, &me, Vec::new());
            numeric::push_text(&mut end, END_OF_MONLIST);
            lines.push(end);
            server.reply(conn, lines);
        }
        "S" | "s" => {
            let nicks = server
                .monitor_list(conn)
                .map(|l| l.nicks())
                .unwrap_or_default();
            let lines = server.monitor_status_lines(&me, &nicks);
            server.reply(conn, lines);
        }
        _ => {}
    }
}

/// `MONITOR + <targets>`.
fn add(server: &mut Server, conn: ConnId, s: &str, me: &str, targets: &[String]) {
    let Some(list) = server.monitor_list(conn) else {
        return;
    };
    let mut room = MAX_MONITOR.saturating_sub(list.len());
    let mut added: Vec<String> = Vec::new();
    let mut refused = Vec::new();
    for t in targets.iter().filter(|t| is_valid_nick(t)) {
        let folded = casefold_rfc1459(t);
        let present = list.contains(t) || added.iter().any(|a| casefold_rfc1459(a) == folded);
        if !refused.is_empty() || (!present && room == 0) {
            refused.push(t.clone());
            continue;
        }
        if !present {
            room -= 1;
        }
        added.push(t.clone());
    }
    let online: Vec<bool> = added
        .iter()
        .map(|t| server.monitor_online(t).is_some())
        .collect();
    if let Some(list) = server.monitor_list_mut(conn) {
        for (t, on) in added.iter().zip(online) {
            list.add(t, on);
        }
    }
    let mut lines = server.monitor_status_lines(me, &added);
    if !refused.is_empty() {
        let mut full = numeric::numeric(
            s,
            ERR_MONLISTFULL,
            me,
            vec![MAX_MONITOR.to_string(), refused.join(",")],
        );
        numeric::push_text(&mut full, MONLIST_FULL);
        lines.push(full);
    }
    server.reply(conn, lines);
}

#[cfg(test)]
mod tests;
