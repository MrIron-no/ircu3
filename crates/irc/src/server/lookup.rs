//! DNS, ident and `WEBIRC` of the server's connections (see [`crate::lookup`]), as ircu2's `s_auth.c` and
//! `m_webirc.c` run them.
//!
//! - **Start** (`start_auth`): with DNS on, a loopback peer takes the server's name as its host (no query, no notice);
//!   any other peer gets `*** Looking up your hostname`. With ident on, `*** Checking Ident`. Registration is held and
//!   one [`ServerOutput::LookupRequest`] goes out. A peer address that is not an IP (test hosts) is not looked up.
//!   A connection whose address came from a proxy ([`crate::conn::PeerInfo::proxied`]) gets no ident query (and no
//!   `*** Checking Ident`): its user name keeps the `~` while ident is on.
//! - **Answers**: each kind is taken once, for the current attempt only; its notice goes out at once. When both are
//!   in, the host (a confirmed name) and the user name (a `USERID`) are applied and registration is released.
//! - **Cap**: a connection being looked up takes one slot (DNS and ident together) until both answers are in, the
//!   timeout, an accepted `WEBIRC` or its close. With [`crate::lookup::LookupConfig::max_inflight`] slots taken, a
//!   new connection is not looked up: it gets the start notices and a timeout's at once (`lookups_skipped`), and
//!   registers with its IP and a `~` user name. The count is cached but derived from the connections (recounted at
//!   restore), never handed over by itself.
//! - **Timeout** (`auth_timeout_callback`): at the sweep after [`crate::lookup::LookupConfig::timeout_ms`],
//!   `*** No ident response` if ident is still out, then `*** Couldn't look up your hostname` if DNS is, a
//!   [`ServerOutput::LookupCancel`], and registration goes on.
//! - **`WEBIRC`** `<password> <ident> <hostname> <ip>` (`m_webirc`): ircu3 has no WebIRC ports, so it is accepted on
//!   any client connection, but only before `USER` and only once (later: closed with `Use a different port`, ircu2's
//!   answer on a port that is no WebIRC port). Fewer than four parameters: `461`. An empty IP: closed `WEBIRC needs IP
//!   address`. Otherwise registration is held and the host checks password and peer address
//!   ([`ServerOutput::WebircRequest`]): refused, the connection is closed `WEBIRC not authorized`; accepted, an invalid
//!   host name or IP closes it `WEBIRC invalid spoof` (`auth_spoof_user`), the IP registry moves the connection from
//!   the gateway's address to the given one (throttled: closed as at connect), lookups still running are cancelled
//!   without notices, and the connection takes the IP, the host and a trusted user name (the `USER` name without
//!   `~`). The ident parameter is ignored, as ircu2 does.

use std::net::IpAddr;

use serde::{Deserialize, Serialize};

use super::{Client, ConnId, MS, Server, ServerOutput, conn_ctx_of};
use crate::conn::{IdentSource, host_from_ip};
use crate::flood::Targets;
use crate::ipcheck::{Admission, REASON_THROTTLED};
use crate::lookup::{
    LookupRequest, LookupResult, REASON_WEBIRC_REFUSED, REASON_WEBIRC_SPOOF, Report, WebircInfo,
    WebircRequest, WebircResult, clean_username, dns_outcome, valid_hostname,
};

/// Lookups and `WEBIRC` of one connection.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(crate) struct LookupState {
    /// The last request attempt (lookup or `WEBIRC`) of this connection; answers to others are ignored.
    attempt: u64,
    /// The lookup in progress, if any.
    lookup: Option<Lookup>,
    webirc: Webirc,
}

/// A lookup in progress.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct Lookup {
    attempt: u64,
    started_mono: u64,
    dns_pending: bool,
    ident_pending: bool,
    /// A confirmed DNS name, once in.
    host: Option<String>,
    /// A cleaned `USERID`, once in.
    ident: Option<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
enum Webirc {
    #[default]
    None,
    /// The host is checking `attempt`; `hostname` and `ip` are the client's; `secure`: the gateway gave the IRCv3
    /// WEBIRC option `secure` (the client is on TLS to the gateway).
    Pending {
        attempt: u64,
        hostname: String,
        ip: String,
        #[serde(default)]
        secure: bool,
    },
    Accepted(WebircInfo),
}

impl LookupState {
    /// A lookup is in progress: the connection takes a slot of `max_inflight`.
    fn in_flight(&self) -> bool {
        self.lookup.is_some()
    }

    pub(crate) fn webirc(&self) -> Option<&WebircInfo> {
        match &self.webirc {
            Webirc::Accepted(info) => Some(info),
            _ => None,
        }
    }

    /// Registration must wait.
    fn holds(&self) -> bool {
        self.lookup.is_some() || matches!(self.webirc, Webirc::Pending { .. })
    }

    pub(super) fn next_attempt(&mut self) -> u64 {
        self.attempt += 1;
        self.attempt
    }
}

impl Server {
    /// A connection opened: start its DNS and ident lookups as [`crate::lookup::LookupConfig`] says.
    pub(super) fn start_lookup(&mut self, conn: ConnId) {
        let cfg = self.cfg.lookup;
        let now = self.now.mono_ns;
        let server_name = self.cfg.server_name.clone();
        debug_assert_eq!(self.lookups_in_flight, self.count_lookups());
        let full = self.lookups_in_flight >= cfg.max_inflight;
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        if !cfg.ident {
            // ircu2 `s_auth.c` 528-545: without `DoIdentLookups` no `~` is prepended; the cleaned `USER` name stays.
            c.conn.set_ident_source(IdentSource::Trusted);
        }
        // A proxied address (PROXY header, CF-Connecting-IP): the TCP peer is the proxy, so no ident query; the user
        // name stays unverified (`~`) while ident lookups are on (ircu2 `feat/proxy-protocol`).
        let ident = cfg.ident && !c.conn.peer.proxied;
        let Ok(ip) = c.conn.peer.ip.parse::<IpAddr>() else {
            return;
        };
        let mut lines = Vec::new();
        let mut dns = false;
        if cfg.dns {
            if ip.to_canonical().is_loopback() {
                c.conn.set_host(&server_name);
            } else {
                lines.push(Report::DoDns.line());
                dns = true;
            }
        }
        if ident {
            lines.push(Report::DoId.line());
        }
        if (dns || ident) && full {
            // Over the cap: what a timeout would say (`lookup_timeouts`), at once; nothing holds registration.
            if ident {
                lines.push(Report::FailId.line());
            }
            if dns {
                lines.push(Report::FailDns.line());
            }
            self.counters.lookups_skipped += 1;
        } else if dns || ident {
            let attempt = c.lookup.next_attempt();
            c.lookup.lookup = Some(Lookup {
                attempt,
                started_mono: now,
                dns_pending: dns,
                ident_pending: ident,
                host: None,
                ident: None,
            });
            self.lookups_in_flight += 1;
            let peer = &c.conn.peer;
            let request = LookupRequest {
                ip,
                local_ip: peer.local_ip.parse().ok(),
                local_port: peer.local_port,
                remote_port: peer.port,
                dns,
                ident,
            };
            self.out.push(ServerOutput::LookupRequest {
                conn,
                attempt,
                request,
            });
            self.sync_hold(conn);
        }
        self.send_lines(conn, &lines);
    }

    pub(super) fn on_lookup_result(&mut self, conn: ConnId, attempt: u64, result: LookupResult) {
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let Some(l) = c.lookup.lookup.as_mut().filter(|l| l.attempt == attempt) else {
            return;
        };
        let mut mismatch = None;
        let report = match result {
            LookupResult::Dns { hostname, addrs } => {
                if !l.dns_pending {
                    return;
                }
                l.dns_pending = false;
                let Ok(ip) = c.conn.peer.ip.parse::<IpAddr>() else {
                    return;
                };
                let (report, host) = dns_outcome(ip, hostname.as_deref(), &addrs);
                l.host = host;
                if report == Report::IpMismatch {
                    // IRCu `auth_dns_callback`: `IP# Mismatch: <ip> != <name>[<first address>]`.
                    let name = hostname.unwrap_or_default();
                    let first = addrs.first().map(ToString::to_string).unwrap_or_default();
                    mismatch = Some(crate::snomask::text::ip_mismatch(
                        &c.conn.peer.ip,
                        &name,
                        &first,
                    ));
                }
                report
            }
            LookupResult::Ident { user } => {
                if !l.ident_pending {
                    return;
                }
                l.ident_pending = false;
                l.ident = user.map(|u| clean_username(&u)).filter(|u| !u.is_empty());
                if l.ident.is_some() {
                    Report::FinId
                } else {
                    Report::FailId
                }
            }
        };
        let done = !l.dns_pending && !l.ident_pending;
        if let Some(text) = mismatch {
            self.snotice(crate::snomask::SNO_IPMISMATCH, &text);
        }
        self.send_lines(conn, &[report.line()]);
        if done {
            self.finish_lookup(conn);
        }
    }

    /// Lookups past their timeout give up (IRCu `auth_timeout_callback`).
    pub(super) fn lookup_timeouts(&mut self) {
        let limit = self.cfg.lookup.timeout_ms.saturating_mul(MS);
        let now = self.now.mono_ns;
        let expired: Vec<ConnId> = self
            .conns
            .iter()
            .filter(|(_, c)| {
                c.lookup
                    .lookup
                    .as_ref()
                    .is_some_and(|l| now.saturating_sub(l.started_mono) >= limit)
            })
            .map(|(&id, _)| id)
            .collect();
        for conn in expired {
            let Some(l) = self.conns.get(&conn).and_then(|c| c.lookup.lookup.clone()) else {
                continue;
            };
            let mut lines = Vec::new();
            if l.ident_pending {
                lines.push(Report::FailId.line());
            }
            if l.dns_pending {
                lines.push(Report::FailDns.line());
            }
            self.send_lines(conn, &lines);
            self.out.push(ServerOutput::LookupCancel {
                conn,
                attempt: l.attempt,
            });
            self.finish_lookup(conn);
        }
    }

    /// Apply what the lookup found and release registration if nothing else holds it.
    fn finish_lookup(&mut self, conn: ConnId) {
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let Some(l) = c.lookup.lookup.take() else {
            return;
        };
        self.lookups_in_flight -= 1;
        if let Some(host) = &l.host {
            c.conn.set_host(host);
        }
        if let Some(ident) = l.ident {
            c.conn.set_ident_source(IdentSource::Ident(ident));
        }
        self.sync_hold(conn);
    }

    /// Connections with a lookup in progress, counted from their state.
    pub(super) fn count_lookups(&self) -> usize {
        self.conns.values().filter(|c| c.lookup.in_flight()).count()
    }

    /// `client` was forgotten: free its slot if it was being looked up (the host aborts the lookup).
    pub(super) fn lookup_left(&mut self, client: &Client) {
        if client.lookup.in_flight() {
            self.lookups_in_flight -= 1;
        }
    }

    /// Hold `conn`'s registration exactly while a lookup or a `WEBIRC` check is in progress.
    fn sync_hold(&mut self, conn: ConnId) {
        let ctx = conn_ctx_of(
            &self.cfg,
            self.node.state(),
            &self.sasl_relay,
            self.conns.get(&conn),
        );
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let hold = c.lookup.holds();
        let events = c.conn.set_hold(hold, &ctx);
        self.conn_events(conn, events);
    }

    /// A well-formed `WEBIRC <password> <ident> <hostname> <ip>` from an unregistered client (order and shape were
    /// checked by the connection, which holds registration from that line on): ask the host to authorize it.
    pub(super) fn webirc(&mut self, conn: ConnId, params: &[String]) {
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        if params.len() < 4 || c.lookup.webirc != Webirc::None {
            return;
        }
        let attempt = c.lookup.next_attempt();
        // IRCv3 WEBIRC options (space-separated `key[=value]`); ircu2's WEBIRC has none.
        let secure = params
            .get(4)
            .is_some_and(|o| o.split(' ').any(|f| f == "secure"));
        c.lookup.webirc = Webirc::Pending {
            attempt,
            hostname: params[2].clone(),
            ip: params[3].clone(),
            secure,
        };
        let request = WebircRequest {
            peer_ip: c.conn.peer.ip.clone(),
            password: params[0].clone(),
        };
        self.out.push(ServerOutput::WebircRequest {
            conn,
            attempt,
            request,
        });
        self.sync_hold(conn);
    }

    pub(super) fn on_webirc_result(&mut self, conn: ConnId, attempt: u64, result: WebircResult) {
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        let Webirc::Pending {
            attempt: pending,
            hostname,
            ip,
            secure,
        } = &c.lookup.webirc
        else {
            return;
        };
        if *pending != attempt {
            return;
        }
        let (hostname, ip, secure) = (hostname.clone(), ip.clone(), *secure);
        let description = match result {
            WebircResult::Refused => {
                self.close_conn(conn, REASON_WEBIRC_REFUSED);
                return;
            }
            WebircResult::Authorized { description } => description,
        };
        let Some(addr) = ip
            .parse::<IpAddr>()
            .ok()
            .filter(|_| valid_hostname(&hostname))
        else {
            self.close_conn(conn, REASON_WEBIRC_SPOOF);
            return;
        };
        if !self.webirc_ipcheck(conn, addr) {
            self.counters.throttled += 1;
            self.snotice(
                crate::snomask::SNO_THROTTLE,
                &crate::snomask::text::throttled(&addr.to_string()),
            );
            self.close_conn(conn, REASON_THROTTLED);
            return;
        }
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        if let Some(l) = c.lookup.lookup.take() {
            self.lookups_in_flight -= 1;
            self.out.push(ServerOutput::LookupCancel {
                conn,
                attempt: l.attempt,
            });
        }
        let gateway_ip = c.conn.peer.ip.clone();
        let ip_text = addr.to_canonical().to_string();
        c.conn.set_peer_ip(&ip_text);
        c.conn.set_host(&if hostname.starts_with(':') {
            host_from_ip(&hostname)
        } else {
            hostname
        });
        c.conn.set_ident_source(IdentSource::Trusted);
        // The TLS session and certificate are the gateway's, not the client's. The client is on TLS (`+z`, and
        // offered Hydra) only when the gateway says so (`secure`) over a TLS link of its own.
        c.conn.peer.cert_sha256 = None;
        if !secure {
            c.conn.drop_tls();
        }
        c.lookup.webirc = Webirc::Accepted(WebircInfo {
            gateway_ip,
            description,
        });
        self.sync_hold(conn);
    }

    /// Move `conn` in the IP registry from the gateway's address to `ip` (IRCu `auth_spoof_user`). `false`: `ip` is
    /// throttled (the gateway's count is released either way).
    fn webirc_ipcheck(&mut self, conn: ConnId, ip: IpAddr) -> bool {
        let now = self.now_secs();
        let Some(c) = self.conns.get_mut(&conn) else {
            return false;
        };
        if let Some(gateway) = c.ipchecked.take() {
            self.ipcheck
                .disconnect(gateway, &c.targets, c.first_secs, now, &self.cfg.ipcheck);
        }
        match self
            .ipcheck
            .local_connect(ip, now, self.started_secs, &self.cfg.ipcheck)
        {
            Admission::Refused => false,
            Admission::Counted { next_target } => {
                c.ipchecked = Some(ip);
                c.targets = Targets::at_connect(now);
                if let Some(next) = next_target {
                    c.targets.set_next_target(next);
                }
                true
            }
            Admission::Exempt => true,
        }
    }
}

#[cfg(test)]
mod tests;
