//! IRCv3 `MONITOR` (<https://ircv3.net/specs/extensions/monitor>): each connection's monitor list
//! (kept per connection, like IRCu's per-client state; carried by a hot-reload handover) and the `730`/`731`
//! notifications when a monitored nick comes online or goes offline. Opt-in: only while the signed network config has
//! `features.monitor`; the command is `commands/monitor.rs`.
//!
//! A nick is online when a user the server's clients can see ([`Server::find_user`]: split-hidden users are offline)
//! holds it, `+i` or not (as `ISON`). The notifications follow each view flush: the online state of every monitored
//! nick against the one last told, so a nick change reports the old nick offline and the new one online, a quit or a
//! split offline, a registration or a heal online.

use std::collections::BTreeMap;

use ircu3_core::rules::{self, casefold_rfc1459};
use serde::{Deserialize, Serialize};

use crate::line::{FormatError, IrcLine, Trailing, sanitize_text};
use crate::numeric::numeric;
use crate::render::user_prefix;

use super::{ConnId, Server};

/// `730 RPL_MONONLINE`.
pub(crate) const RPL_MONONLINE: &str = "730";
/// `731 RPL_MONOFFLINE`.
pub(crate) const RPL_MONOFFLINE: &str = "731";
/// `732 RPL_MONLIST`.
pub(crate) const RPL_MONLIST: &str = "732";
/// `733 RPL_ENDOFMONLIST`.
pub(crate) const RPL_ENDOFMONLIST: &str = "733";
/// `734 ERR_MONLISTFULL`.
pub(crate) const ERR_MONLISTFULL: &str = "734";

/// One connection's monitor list: by casefolded nick, the nick as given and whether it was last told online.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct MonitorList {
    entries: BTreeMap<String, Entry>,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Entry {
    nick: String,
    online: bool,
}

impl MonitorList {
    pub(crate) fn len(&self) -> usize {
        self.entries.len()
    }

    pub(crate) fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Add `nick` (told online or not as `online`); already present, only its state is refreshed.
    pub(crate) fn add(&mut self, nick: &str, online: bool) {
        self.entries
            .entry(casefold_rfc1459(nick))
            .and_modify(|e| e.online = online)
            .or_insert_with(|| Entry {
                nick: nick.to_string(),
                online,
            });
    }

    pub(crate) fn contains(&self, nick: &str) -> bool {
        self.entries.contains_key(&casefold_rfc1459(nick))
    }

    pub(crate) fn remove(&mut self, nick: &str) {
        self.entries.remove(&casefold_rfc1459(nick));
    }

    pub(crate) fn clear(&mut self) {
        self.entries.clear();
    }

    /// The nicks as given, in casefolded order.
    pub(crate) fn nicks(&self) -> Vec<String> {
        self.entries.values().map(|e| e.nick.clone()).collect()
    }
}

/// `:<server> <code> <nick> [<tokens>…] :<item>,<item>…`, split over lines of at most 512 bytes. No items: no line.
pub(crate) fn comma_list(
    server: &str,
    code: &str,
    nick: &str,
    tokens: &[String],
    items: &[String],
) -> Vec<IrcLine> {
    let make = |text: &str| {
        let mut line = numeric(server, code, nick, tokens.to_vec());
        line.params.push(text.to_string());
        line.trailing = Trailing::Always;
        line
    };
    let too_long = |text: &str| make(text).format() == Err(FormatError::TooLong);
    let mut out = Vec::new();
    let mut cur = String::new();
    for item in items.iter().map(|i| sanitize_text(i)) {
        let candidate = if cur.is_empty() {
            item.to_string()
        } else {
            format!("{cur},{item}")
        };
        if !too_long(&candidate) {
            cur = candidate;
            continue;
        }
        if too_long(&item) {
            continue;
        }
        if !cur.is_empty() {
            out.push(make(&cur));
        }
        cur = item.to_string();
    }
    if !cur.is_empty() {
        out.push(make(&cur));
    }
    out
}

impl Server {
    /// `MONITOR` is available: the network's `features.monitor`.
    pub(crate) fn monitor_enabled(&self) -> bool {
        rules::features(self.node.state()).monitor
    }

    /// The monitor list of `conn`.
    pub(crate) fn monitor_list(&self, conn: ConnId) -> Option<&MonitorList> {
        self.conns.get(&conn).map(|c| &c.monitor)
    }

    pub(crate) fn monitor_list_mut(&mut self, conn: ConnId) -> Option<&mut MonitorList> {
        self.conns.get_mut(&conn).map(|c| &mut c.monitor)
    }

    /// `nick`'s `730` form if a visible user holds it: `<nick>!<user>@<displayed host>` with the nick as the user
    /// has it.
    pub(crate) fn monitor_online(&self, nick: &str) -> Option<String> {
        let sid = self.find_user(nick)?;
        let state = self.node.state();
        let user = state.users.get(&sid)?;
        let settings = rules::settings(state);
        let host = rules::displayed_host(user, &settings);
        user_prefix(&user.nick, &user.ident, &host)
    }

    /// `730` and `731` for `nicks` as they are now: online ones with their prefix, the others as given.
    pub(crate) fn monitor_status_lines(&self, me: &str, nicks: &[String]) -> Vec<IrcLine> {
        let s = &self.cfg.server_name;
        let mut online = Vec::new();
        let mut offline = Vec::new();
        for nick in nicks {
            match self.monitor_online(nick) {
                Some(prefix) => online.push(prefix),
                None => offline.push(nick.clone()),
            }
        }
        let mut lines = comma_list(s, RPL_MONONLINE, me, &[], &online);
        lines.extend(comma_list(s, RPL_MONOFFLINE, me, &[], &offline));
        lines
    }

    /// After a view flush: tell each registered client with a monitor list the nicks whose online state changed since
    /// it was last told (`730` for those now online, then `731` for those now offline).
    pub(super) fn monitor_flush(&mut self) {
        if !self.monitor_enabled() {
            return;
        }
        let conns: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|(_, c)| !c.monitor.is_empty() && c.conn.session.is_some())
            .map(|(id, _)| *id)
            .collect();
        for conn in conns {
            let Some(client) = self.conns.get(&conn) else {
                continue;
            };
            let me = client.conn.target().to_string();
            let mut now_online = Vec::new();
            let mut now_offline = Vec::new();
            let mut changed = Vec::new();
            for (folded, e) in &client.monitor.entries {
                let prefix = self.monitor_online(&e.nick);
                match (&prefix, e.online) {
                    (Some(p), false) => {
                        now_online.push(p.clone());
                        changed.push((folded.clone(), true));
                    }
                    (None, true) => {
                        now_offline.push(e.nick.clone());
                        changed.push((folded.clone(), false));
                    }
                    _ => {}
                }
            }
            if changed.is_empty() {
                continue;
            }
            if let Some(c) = self.conns.get_mut(&conn) {
                for (folded, online) in changed {
                    if let Some(e) = c.monitor.entries.get_mut(&folded) {
                        e.online = online;
                    }
                }
            }
            let s = self.cfg.server_name.clone();
            let mut lines = comma_list(&s, RPL_MONONLINE, &me, &[], &now_online);
            lines.extend(comma_list(&s, RPL_MONOFFLINE, &me, &[], &now_offline));
            self.send_lines(conn, &lines);
        }
    }
}
