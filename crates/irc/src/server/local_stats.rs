//! What this server counts for `STATS l`, `m`, `t` and `w` (ircu2 `s_stats.c` `stats_links`, `stats_commands`,
//! `s_misc.c` `tstats`, `userload.c`): traffic per connection and per link, command use, connection totals and the
//! userload averages. Counted from the server's inputs and outputs ([`Server::count_input`],
//! [`Server::count_outputs`]): bytes as the host is handed them and hands them over, lines for clients and P10 links,
//! and for mesh links the chunks of bytes (the transport's reads and writes, not frames).
//!
//! The counters live with the server and travel in the hot-reload blob; ircu2 keeps them for the process's life.

use std::collections::BTreeMap;

use ircu3_node::io::{Input, LinkId, Output};
use serde::{Deserialize, Serialize};

use super::{ConnId, Server, ServerInput, ServerOutput};
use crate::p10link::{P10Input, P10LinkId, P10Output};

/// Traffic in one direction of one connection or link.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Traffic {
    /// Lines (clients, P10 links) or chunks of bytes (mesh links).
    pub(crate) msgs: u64,
    pub(crate) bytes: u64,
}

impl Traffic {
    fn add(&mut self, msgs: u64, bytes: usize) {
        self.msgs = self.msgs.saturating_add(msgs);
        self.bytes = self.bytes.saturating_add(bytes as u64);
    }
}

/// One server link (a mesh peer or the P10 peer): its name, since when it is up (unix seconds), its traffic.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LinkStat {
    pub(crate) name: String,
    pub(crate) since: i64,
    pub(crate) sent: Traffic,
    pub(crate) received: Traffic,
}

/// One client connection's traffic.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct ConnStat {
    pub(crate) sent: Traffic,
    pub(crate) received: Traffic,
}

/// A command's use (ircu2 `struct Message` `count`, `bytes`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct CommandUse {
    pub(crate) count: u64,
    pub(crate) bytes: u64,
}

/// Totals since the server started (ircu2 `struct ServerStatistics`): those of closed connections and links, the
/// live ones are added when reported.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Totals {
    /// Client connections accepted (`is_ac`).
    pub(crate) accepts: u64,
    /// Commands no handler knows (`is_unco`: `421`).
    pub(crate) unknown_commands: u64,
    /// P10 lines from a source the tree's copy does not know (`is_unpf`), dropped without a notice.
    #[serde(default)]
    pub(crate) unknown_prefixes: u64,
    /// P10 lines from one of our own users or servers, coming back over the link (`is_wrdi`), dropped without a
    /// notice.
    #[serde(default)]
    pub(crate) wrong_direction: u64,
    /// Client bytes sent and received (`is_cbs`, `is_cbr`) and seconds connected (`is_cti`).
    pub(crate) client_sent: u64,
    pub(crate) client_received: u64,
    pub(crate) client_secs: u64,
    /// The same for server links (`is_sbs`, `is_sbr`, `is_sti`).
    pub(crate) server_sent: u64,
    pub(crate) server_received: u64,
    pub(crate) server_secs: u64,
}

/// Connection-seconds of one minute or hour (ircu2 `struct current_load_st`).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Load {
    /// ircu2's "local clients" (those from `DOMAINNAME`; ircu3 has none): this server's clients.
    pub(crate) local: u64,
    /// ircu2's "total clients" (this server's): ircu3 counts the network's users here.
    pub(crate) clients: u64,
    /// This server's clients and server links.
    pub(crate) conns: u64,
}

impl Load {
    fn scaled(self, secs: u64) -> Load {
        Load {
            local: self.local.saturating_mul(secs),
            clients: self.clients.saturating_mul(secs),
            conns: self.conns.saturating_mul(secs),
        }
    }

    fn plus(self, o: Load) -> Load {
        Load {
            local: self.local.saturating_add(o.local),
            clients: self.clients.saturating_add(o.clients),
            conns: self.conns.saturating_add(o.conns),
        }
    }

    fn minus(self, o: Load) -> Load {
        Load {
            local: self.local.saturating_sub(o.local),
            clients: self.clients.saturating_sub(o.clients),
            conns: self.conns.saturating_sub(o.conns),
        }
    }
}

/// ircu2's userload (`userload.c` `update_load`): connection-seconds per minute for the last 60 minutes and per hour
/// for the last 72 hours, by unix time.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct Userload {
    /// Unix seconds of the last update (0: never).
    last: u64,
    /// The load since then.
    current: Load,
    /// Connection-seconds of the minute in progress (`cspm_sum`) and of the last 60 minutes (`csph_sum`).
    minute_sum: Load,
    hour_sum: Load,
    /// The completed minutes (`cspm`) and hours (`csph`), and their next slots.
    minutes: Vec<Load>,
    hours: Vec<Load>,
    m_index: usize,
    h_index: usize,
}

impl Default for Userload {
    fn default() -> Userload {
        Userload {
            last: 0,
            current: Load::default(),
            minute_sum: Load::default(),
            hour_sum: Load::default(),
            minutes: vec![Load::default(); 60],
            hours: vec![Load::default(); 72],
            m_index: 0,
            h_index: 0,
        }
    }
}

impl Userload {
    /// The load is `load` from `now` (unix seconds) on; the time since the last update counts at the load then.
    pub(crate) fn update(&mut self, now: u64, load: Load) {
        if self.last == 0 || now < self.last || self.minutes.len() != 60 || self.hours.len() != 72 {
            let fresh = Userload::default();
            *self = Userload {
                last: now,
                current: load,
                ..fresh
            };
            return;
        }
        // More than three days without an update: nothing of before is left to average.
        if now - self.last > 72 * 3600 {
            *self = Userload::default();
            self.update(now, load);
            return;
        }
        while now / 60 > self.last / 60 {
            let minute_end = (self.last / 60 + 1) * 60;
            self.minute_sum = self
                .minute_sum
                .plus(self.current.scaled(minute_end - self.last));
            self.hour_sum = self
                .hour_sum
                .plus(self.minute_sum)
                .minus(self.minutes[self.m_index]);
            self.minutes[self.m_index] = self.minute_sum;
            self.m_index += 1;
            if self.m_index == 60 {
                self.m_index = 0;
                self.hours[self.h_index] = self.hour_sum;
                self.h_index = (self.h_index + 1) % 72;
            }
            self.minute_sum = Load::default();
            self.last = minute_end;
        }
        self.minute_sum = self.minute_sum.plus(self.current.scaled(now - self.last));
        self.last = now;
        self.current = load;
    }

    /// `calc_load`'s table: per kind (local clients, total clients, total connections) the last minute's and the
    /// last hour's average in tenths, and the averages of the last three days (today, yesterday, the day before).
    pub(crate) fn report(&self) -> [[u64; 5]; 3] {
        let last_m = (self.m_index + 59) % 60;
        let minute = self.minutes[last_m];
        let pick = |l: Load, k: usize| [l.local, l.clients, l.conns][k];
        let mut out = [[0u64; 5]; 3];
        for (k, row) in out.iter_mut().enumerate() {
            row[0] = (pick(minute, k) + 3) / 6;
            row[1] = (pick(self.hour_sum, k) + 180) / 360;
            let mut h = self.h_index;
            for day in 0..3 {
                let mut sum = 43_200u64;
                for _ in 0..24 {
                    h = (h + 71) % 72;
                    sum = sum.saturating_add(pick(self.hours[h], k));
                }
                row[2 + day] = sum / 86_400;
            }
        }
        out
    }
}

/// Everything [`Server`] counts for STATS.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LocalStats {
    pub(crate) commands: BTreeMap<String, CommandUse>,
    pub(crate) mesh_links: BTreeMap<LinkId, LinkStat>,
    pub(crate) p10_links: BTreeMap<P10LinkId, LinkStat>,
    pub(crate) conns: BTreeMap<ConnId, ConnStat>,
    pub(crate) totals: Totals,
    pub(crate) userload: Userload,
}

/// Lines in `data` (its line ends).
fn lines(data: &[u8]) -> u64 {
    data.iter().filter(|b| **b == b'\n').count() as u64
}

impl Server {
    /// Count `input` before it is handled.
    pub(super) fn count_input(&mut self, input: &ServerInput) {
        let now = self.now_unix();
        match input {
            ServerInput::ClientOpen { .. } => {
                self.local_stats.totals.accepts = self.local_stats.totals.accepts.saturating_add(1);
            }
            ServerInput::ClientBytes { conn, data } => {
                let s = self.local_stats.conns.entry(*conn).or_default();
                s.received.add(lines(data), data.len());
                self.local_stats.totals.client_received = self
                    .local_stats
                    .totals
                    .client_received
                    .saturating_add(data.len() as u64);
            }
            ServerInput::Node(Input::LinkUp { link, peer }) => {
                let name = self.server_name_of(*peer);
                self.local_stats.mesh_links.insert(
                    *link,
                    LinkStat {
                        name,
                        since: now,
                        ..LinkStat::default()
                    },
                );
            }
            ServerInput::Node(Input::Bytes { link, data }) => {
                if let Some(l) = self.local_stats.mesh_links.get_mut(link) {
                    l.received.add(1, data.len());
                }
                self.local_stats.totals.server_received = self
                    .local_stats
                    .totals
                    .server_received
                    .saturating_add(data.len() as u64);
            }
            ServerInput::Node(Input::LinkDown { link }) => {
                if let Some(l) = self.local_stats.mesh_links.remove(link) {
                    self.local_stats.totals.server_secs = self
                        .local_stats
                        .totals
                        .server_secs
                        .saturating_add(now.saturating_sub(l.since).max(0) as u64);
                }
            }
            ServerInput::P10(P10Input::LinkUp { link, info })
            | ServerInput::P10(P10Input::Adopted { link, info, .. }) => {
                self.local_stats
                    .p10_links
                    .entry(*link)
                    .or_insert_with(|| LinkStat {
                        name: info.name.clone(),
                        since: now,
                        ..LinkStat::default()
                    });
            }
            ServerInput::P10(P10Input::Line { link, line }) => {
                if let Some(l) = self.local_stats.p10_links.get_mut(link) {
                    l.received.add(1, line.len() + 2);
                }
                self.local_stats.totals.server_received = self
                    .local_stats
                    .totals
                    .server_received
                    .saturating_add(line.len() as u64 + 2);
            }
            ServerInput::P10(P10Input::LinkDown { link, .. }) => {
                if let Some(l) = self.local_stats.p10_links.remove(link) {
                    self.local_stats.totals.server_secs = self
                        .local_stats
                        .totals
                        .server_secs
                        .saturating_add(now.saturating_sub(l.since).max(0) as u64);
                }
            }
            _ => {}
        }
    }

    /// Count what the server hands the host.
    pub(super) fn count_outputs(&mut self, out: &[ServerOutput]) {
        for o in out {
            match o {
                ServerOutput::ClientSend { conn, data, .. } => {
                    let s = self.local_stats.conns.entry(*conn).or_default();
                    s.sent.add(lines(data), data.len());
                    self.local_stats.totals.client_sent = self
                        .local_stats
                        .totals
                        .client_sent
                        .saturating_add(data.len() as u64);
                }
                ServerOutput::Node(Output::Send { link, data }) => {
                    if let Some(l) = self.local_stats.mesh_links.get_mut(link) {
                        l.sent.add(1, data.len());
                    }
                    self.local_stats.totals.server_sent = self
                        .local_stats
                        .totals
                        .server_sent
                        .saturating_add(data.len() as u64);
                }
                ServerOutput::P10(P10Output::Send { link, line }) => {
                    if let Some(l) = self.local_stats.p10_links.get_mut(link) {
                        l.sent.add(1, line.len() + 2);
                    }
                    self.local_stats.totals.server_sent = self
                        .local_stats
                        .totals
                        .server_sent
                        .saturating_add(line.len() as u64 + 2);
                }
                _ => {}
            }
        }
    }

    /// A command a registered client sent, as the command table dispatched it (`known`: a handler answered it, else
    /// `421`).
    pub(super) fn count_command(&mut self, command: &str, bytes: usize, known: bool) {
        if !known {
            self.local_stats.totals.unknown_commands =
                self.local_stats.totals.unknown_commands.saturating_add(1);
            return;
        }
        let c = self
            .local_stats
            .commands
            .entry(command.to_string())
            .or_default();
        c.count = c.count.saturating_add(1);
        c.bytes = c.bytes.saturating_add(bytes as u64);
    }

    /// The client `conn`, open since `first_secs` (monotonic seconds), is gone: its time counts in the totals.
    pub(super) fn count_closed(&mut self, conn: ConnId, first_secs: i64) {
        self.local_stats.conns.remove(&conn);
        let now = crate::flood::secs(self.now.mono_ns);
        self.local_stats.totals.client_secs = self
            .local_stats
            .totals
            .client_secs
            .saturating_add(now.saturating_sub(first_secs).max(0) as u64);
    }

    /// The load now: this server's clients, the network's users, this server's clients and links.
    pub(crate) fn load_now(&self) -> Load {
        let l = self.lusers();
        let links = self.local_stats.mesh_links.len() + self.local_stats.p10_links.len();
        Load {
            local: l.local_clients,
            clients: l.users + l.invisible,
            conns: l.local_clients + links as u64,
        }
    }

    /// Bring the userload up to now (at every sweep and before `STATS w`).
    pub(super) fn userload_tick(&mut self) {
        let now = self.now_unix().max(0) as u64;
        let load = self.load_now();
        self.local_stats.userload.update(now, load);
    }

    pub(crate) fn local_stats(&self) -> &LocalStats {
        &self.local_stats
    }

    /// This server's client connections, registered or not.
    pub(crate) fn local_conns(&self) -> impl Iterator<Item = (ConnId, &crate::conn::ClientConn)> {
        self.conns.iter().map(|(id, c)| (*id, &c.conn))
    }

    /// The connection class `conn` is in (`None`: the default class).
    pub(crate) fn client_class(&self, conn: ConnId) -> Option<&str> {
        self.conns.get(&conn).and_then(|c| c.class.as_deref())
    }

    /// For how many seconds `conn` has been open, if it is a connection of this server.
    pub(crate) fn conn_open_secs(&self, conn: ConnId) -> Option<u64> {
        let now = crate::flood::secs(self.now.mono_ns);
        self.conns
            .get(&conn)
            .map(|c| now.saturating_sub(c.first_secs).max(0) as u64)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn load(n: u64) -> Load {
        Load {
            local: n,
            clients: n,
            conns: n,
        }
    }

    /// A constant load reads back as itself: the last minute and hour in tenths, the day as whole users (ircu2's
    /// rounding: 43200 added before dividing by a day's seconds).
    #[test]
    fn a_constant_load_averages_to_itself() {
        let mut u = Userload::default();
        let t0 = 1_000_000 * 60;
        u.update(t0, load(5));
        for m in 1..=120 {
            u.update(t0 + m * 60, load(5));
        }
        let r = u.report();
        assert_eq!(r[0][0], 50, "{r:?}");
        assert_eq!(r[0][1], 50, "{r:?}");
        // One full hour stored of the day: 5 * 3600 + 43200 over 86400.
        assert_eq!(r[0][2], (5 * 3600 + 43_200) / 86_400);
    }

    /// The last minute is what it was: 10 clients for half of it, none for the other half.
    #[test]
    fn a_minute_averages_its_seconds() {
        let mut u = Userload::default();
        let t0 = 1_000_000 * 60;
        u.update(t0, load(10));
        u.update(t0 + 30, load(0));
        u.update(t0 + 60, load(0));
        assert_eq!(u.report()[1][0], 50);
    }

    #[test]
    fn line_counts() {
        assert_eq!(lines(b"a\r\nb\r\n"), 2);
        assert_eq!(lines(b"partial"), 0);
    }
}
