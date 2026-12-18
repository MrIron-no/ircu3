//! IRCu's target-change and nick-change throttling for the server's clients (see [`crate::flood`]), and its IP
//! registry (see [`crate::ipcheck`]): a connection from an address reconnecting too fast is refused with
//! `ERROR :Your host is trying to (re)connect too fast -- throttled` before it is a client; a counted connection
//! starts with the free targets its address has left, gets IRCu's `on .. ca .. ft ..` notice after the welcome
//! burst, and leaves its targets to the address when it closes.
//!
//! Hooks, as IRCu places them:
//! - PRIVMSG/NOTICE/TAGMSG to a user, and to a `+n` channel ([`Server::submit_message`], after the `401`/`404`
//!   checks); a message that passes also clears the channel's delayed target.
//! - INVITE, after the other checks and before `341`.
//! - JOIN of a channel the client is not on: with no free target the join still goes ahead (IRCu's default
//!   `JOIN_TARGET` off), without a `439` or a penalty, but the channel becomes a *delayed target*: until the client messages it, a PART drops its
//!   reason when the client still has no free target, and a QUIT drops its message when the delayed targets are not
//!   yet paid for (`m_part.c`, `m_quit.c`).
//! - NICK of a registered client, after the `433`/`437` checks: `438`, and the old nick is bounced back to the client.
//! - A private message delivered to a local client records the sender among the recipient's recent targets.
//!
//! IRCu also clears a delayed target when the member is opped or voiced; here it stays until the client messages the
//! channel, parts it or leaves it otherwise.

use std::collections::{BTreeSet, VecDeque};
use std::net::IpAddr;

use ircu3_core::ids::SessionId;
use ircu3_core::rules::casefold_rfc1459;

use super::{Admitted, Client, ConnId, PeerInfo, RateBucket, Server, ServerOutput, notice};
use crate::conn::ClientConn;
use crate::flood::{
    NickDelay, REASON_EXCESS_FLOOD, TargetCheck, TargetKey, Targets, err_nicktoofast,
    err_targettoofast, secs,
};
use crate::ipcheck::{Admission, EXPIRE_INTERVAL_SECS, REASON_THROTTLED};
use crate::line::IrcLine;
use crate::oper::LocalModes;
use crate::render::user_prefix;
use crate::snomask::{SNO_THROTTLE, text};

impl Server {
    /// The client line `command` of `conn` made `changes` replicated state changes (ops submitted for it): charge them
    /// as input lag ([`ClientConn::charge_state_changes`]).
    pub(super) fn charge_state_changes(&mut self, conn: ConnId, command: &str, changes: u64) {
        if changes < 2 {
            return;
        }
        let ctx = super::conn_ctx_of(
            &self.cfg,
            self.node.state(),
            &self.sasl_relay,
            self.conns.get(&conn),
        );
        if let Some(c) = self.conns.get_mut(&conn) {
            c.conn.charge_state_changes(command, changes, &ctx);
        }
    }

    /// A connection from `ip` was accepted (IRCu `IPcheck_local_connect` in `add_connection`): record what the IP
    /// registry admits, or count and announce a refusal.
    pub(super) fn client_admit(&mut self, conn: ConnId, ip: IpAddr) {
        if self.conns.contains_key(&conn) || self.admitted.contains_key(&conn) {
            return;
        }
        let now = self.now_secs();
        let admitted =
            match self
                .ipcheck
                .local_connect(ip, now, self.started_secs, &self.cfg.ipcheck)
            {
                Admission::Refused => {
                    self.throttled_notice(ip);
                    return;
                }
                Admission::Counted { next_target } => Admitted {
                    ip: Some(ip),
                    next_target,
                },
                Admission::Exempt => Admitted {
                    ip: None,
                    next_target: None,
                },
            };
        self.admitted.insert(conn, admitted);
    }

    /// Whether [`ServerInput::ClientAdmit`](super::ServerInput::ClientAdmit) admitted `conn` and it has not opened
    /// or been abandoned since.
    pub fn is_admitted(&self, conn: ConnId) -> bool {
        self.admitted.contains_key(&conn)
    }

    /// How many connections from `ip`'s address the IP registry counts.
    pub fn ipcheck_connected(&self, ip: IpAddr) -> u16 {
        self.ipcheck.connected(ip)
    }

    /// An admitted connection ended before it opened: IRCu `IPcheck_disconnect` of a client that never registered.
    pub(super) fn client_abandoned(&mut self, conn: ConnId) {
        if let Some(Admitted { ip: Some(ip), .. }) = self.admitted.remove(&conn) {
            let now = self.now_secs();
            self.ipcheck
                .disconnect(ip, &Targets::at_connect(now), now, now, &self.cfg.ipcheck);
        }
    }

    /// Releases every pending admission (a restored server: their connections stayed with the predecessor).
    pub(super) fn release_admissions(&mut self) {
        let conns: Vec<ConnId> = self.admitted.keys().copied().collect();
        for conn in conns {
            self.client_abandoned(conn);
        }
    }

    /// A throttled connection from `ip`: counted and announced to operators.
    fn throttled_notice(&mut self, ip: IpAddr) {
        self.counters.throttled += 1;
        self.snotice(SNO_THROTTLE, &text::throttled(&ip.to_string()));
    }

    /// A client connection opened: IRCu's IP registry admits it (with the free targets its address has left) or
    /// refuses it as throttled, unless it was admitted at accept already. An address that is not an IP (test hosts)
    /// is not checked.
    pub(super) fn client_open(&mut self, conn: ConnId, peer: PeerInfo) {
        if self.conns.contains_key(&conn) {
            return;
        }
        // A service member (service-members.md) and a gateway member (p10-border.md) take no clients.
        if !self.takes_clients() {
            let (what, role) = if self.is_service() {
                ("a service", "service member")
            } else {
                ("a gateway", "gateway member")
            };
            self.client_abandoned(conn);
            self.out.push(ServerOutput::ClientSend {
                conn,
                data: format!(
                    "ERROR :Closing Link: this server is {what} and takes no clients\r\n"
                )
                .into_bytes(),
                burst: false,
            });
            self.out.push(ServerOutput::ClientClose {
                conn,
                error: format!("{role}: no clients"),
            });
            return;
        }
        let now = self.now_secs();
        let mut targets = Targets::at_connect(now);
        let mut ipchecked = None;
        if let Some(admitted) = self.admitted.remove(&conn) {
            ipchecked = admitted.ip;
            if let Some(next) = admitted.next_target {
                targets.set_next_target(next);
            }
        } else if let Ok(ip) = peer.ip.parse::<IpAddr>() {
            match self
                .ipcheck
                .local_connect(ip, now, self.started_secs, &self.cfg.ipcheck)
            {
                Admission::Refused => {
                    self.throttled_notice(ip);
                    self.out.push(ServerOutput::ClientSend {
                        conn,
                        data: format!("ERROR :{REASON_THROTTLED}\r\n").into_bytes(),
                        burst: false,
                    });
                    self.out.push(ServerOutput::ClientClose {
                        conn,
                        error: REASON_THROTTLED.to_string(),
                    });
                    return;
                }
                Admission::Counted { next_target } => {
                    ipchecked = Some(ip);
                    if let Some(next) = next_target {
                        targets.set_next_target(next);
                    }
                }
                Admission::Exempt => {}
            }
        }
        let mono = self.now.mono_ns;
        self.conns.insert(
            conn,
            Client {
                conn: ClientConn::new(peer, mono),
                reg_request: None,
                rate: RateBucket::full(self.cfg.msg_burst, mono),
                targets,
                nick_delay: NickDelay::at_connect(now),
                delayed_targets: BTreeSet::new(),
                ipchecked,
                first_secs: now,
                lookup: Default::default(),
                last_secs: now,
                listing: None,
                modes: LocalModes::default(),
                oper_check: None,
                held: VecDeque::new(),
                hydra: None,
                quit_requested: false,
                resume: Default::default(),
                pass: Default::default(),
                monitor: Default::default(),
                class: None,
                promoted_mono: None,
                view_held: false,
                oper_failures: 0,
                checks: Default::default(),
            },
        );
    }

    /// `conn` registered: IRCu `IPcheck_connect_succeeded`, the targets its address left and the registry notice.
    pub(super) fn ipcheck_registered(&mut self, conn: ConnId) {
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        let Some(ip) = c.ipchecked else {
            return;
        };
        let Some(welcome) = self.ipcheck.connect_succeeded(ip, &self.cfg.ipcheck) else {
            return;
        };
        let nick = c.conn.target().to_string();
        if let (Some(targets), Some(c)) = (welcome.targets, self.conns.get_mut(&conn)) {
            c.targets.set_recent(targets);
        }
        let line = notice(&self.cfg.server_name, &nick, &welcome.notice);
        self.send_lines(conn, &[line]);
    }

    /// `client` is gone: IRCu `IPcheck_disconnect`.
    pub(super) fn ipcheck_left(&mut self, client: &Client) {
        if let Some(ip) = client.ipchecked {
            let now = self.now_secs();
            self.ipcheck.disconnect(
                ip,
                &client.targets,
                client.first_secs,
                now,
                &self.cfg.ipcheck,
            );
        }
    }

    /// Forget stale addresses every [`EXPIRE_INTERVAL_SECS`].
    pub(super) fn ipcheck_expire(&mut self) {
        let now = self.now_secs();
        if now >= self.next_ipcheck_expire {
            self.ipcheck.expire(now);
            self.next_ipcheck_expire = now + EXPIRE_INTERVAL_SECS;
        }
    }

    /// The current time in IRCu's whole seconds.
    pub(crate) fn now_secs(&self) -> i64 {
        secs(self.now.mono_ns)
    }

    /// IRCu `check_target_limit` for `conn` sending to (or joining) `key`, named `name` in the `439`. `true`: refused
    /// (the `439`, if any, has been sent).
    pub(crate) fn target_limited(
        &mut self,
        conn: ConnId,
        key: TargetKey,
        name: &str,
        invited: bool,
    ) -> bool {
        // Operators are not exempt: IRCu's `check_target_limit` has no exemption for them (operator lag exemption's was
        // reversed by the user).
        let now = self.now_secs();
        let Some(c) = self.conns.get_mut(&conn) else {
            return true;
        };
        match c.targets.check(key, now, invited) {
            TargetCheck::Allowed => false,
            TargetCheck::Refused => true,
            TargetCheck::TooFast { wait } => {
                let line = err_targettoofast(&self.cfg.server_name, c.conn.target(), name, wait);
                self.send_lines(conn, &[line]);
                true
            }
        }
    }

    /// IRCu `add_target`: `from` sent a private message to the local client `conn`.
    pub(crate) fn add_target(&mut self, conn: ConnId, from: SessionId) {
        if let Some(c) = self.conns.get_mut(&conn) {
            c.targets.add(TargetKey::user(from));
        }
    }

    /// JOIN of `channel` (as the client wrote it) by `conn`, which is not on it: spends a target, or marks the channel
    /// a delayed target when none is free (the join goes ahead either way, as IRCu with `JOIN_TARGET` off). The check
    /// is IRCu's `check_target_limit_quiet` (`m_join.c` `check_target_join`): no `439` and no penalty.
    pub(crate) fn join_target(&mut self, conn: ConnId, channel: &str, invited: bool) {
        let folded = casefold_rfc1459(channel);
        let now = self.now_secs();
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        match c
            .targets
            .check_quiet(TargetKey::channel(&folded), now, invited)
        {
            TargetCheck::Allowed => c.delayed_targets.remove(&folded),
            TargetCheck::Refused | TargetCheck::TooFast { .. } => c.delayed_targets.insert(folded),
        };
    }

    /// `conn` sent a message that reached `folded`: its delayed target there is paid for.
    pub(crate) fn clear_delayed_target(&mut self, conn: ConnId, folded: &str) {
        if let Some(c) = self.conns.get_mut(&conn) {
            c.delayed_targets.remove(folded);
        }
    }

    /// PART of `channel` (display name) by `conn`: `true` if the part reason must be dropped because the channel is
    /// still a delayed target and no target is free now (IRCu `m_part`, which spends one if it is).
    pub(crate) fn part_target_limited(&mut self, conn: ConnId, channel: &str) -> bool {
        let folded = casefold_rfc1459(channel);
        let delayed = self
            .conns
            .get_mut(&conn)
            .is_some_and(|c| c.delayed_targets.remove(&folded));
        delayed && self.target_limited(conn, TargetKey::channel(&folded), channel, false)
    }

    /// QUIT of `conn`: `true` if its message must be dropped because the channels it joined without a free target
    /// (and is still on) are not yet paid for (IRCu `m_quit`, which spends nothing).
    pub(crate) fn quit_target_limited(&self, conn: ConnId) -> bool {
        let Some(c) = self.conns.get(&conn) else {
            return false;
        };
        let Some(session) = c.conn.session else {
            return false;
        };
        let state = self.node.state();
        let pending = c
            .delayed_targets
            .iter()
            .filter(|folded| {
                state
                    .channels
                    .get(*folded)
                    .is_some_and(|ch| ch.members.contains_key(&session))
            })
            .count();
        c.targets
            .delayed(i64::try_from(pending).unwrap_or(i64::MAX), self.now_secs())
    }

    /// NICK change of the registered client `conn` to `wanted` (as it asked): `true` if refused, after sending `438`
    /// and the client's own nick back (`:old!u@h NICK old`), as IRCu.
    pub(crate) fn nick_change_too_fast(&mut self, conn: ConnId, wanted: &str) -> bool {
        let now = self.now_secs();
        let Some(c) = self.conns.get_mut(&conn) else {
            return true;
        };
        let Err(wait) = c.nick_delay.check(now) else {
            return false;
        };
        let nick = c.conn.target().to_string();
        let mut lines = vec![err_nicktoofast(&self.cfg.server_name, &nick, wanted, wait)];
        if let Some(prefix) = c
            .conn
            .ident()
            .and_then(|ident| user_prefix(&nick, ident, c.conn.host()))
        {
            lines.push(IrcLine {
                prefix: Some(prefix),
                command: "NICK".to_string(),
                params: vec![nick],
                ..IrcLine::default()
            });
        }
        self.send_lines(conn, &lines);
        true
    }

    /// The throttle of `conn` started (`paused`) or ended ([`crate::conn::ConnEvent::ReadGate`]). A connection that
    /// would be one throttled connection too many from its address (`max_throttled_per_ip`, an IPv6 /64 counting as
    /// one address) or on this server (`max_throttled_percent` of `max_clients`) is closed `Excess Flood` instead,
    /// as IRCu closes every flooder; else the host is told to stop (or resume) reading it.
    pub(super) fn read_gate(&mut self, conn: ConnId, paused: bool) {
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        if paused {
            let key = ip_key(&c.conn.peer.ip);
            let throttled = self.conns.values().filter(|o| o.conn.throttled());
            let (mut total, mut same_ip) = (0usize, 0usize);
            for o in throttled {
                total += 1;
                if ip_key(&o.conn.peer.ip) == key {
                    same_ip += 1;
                }
            }
            let flood = &self.cfg.flood;
            let per_ip = usize::try_from(flood.max_throttled_per_ip).unwrap_or(usize::MAX);
            if same_ip > per_ip || total > flood.max_throttled() {
                self.close_conn(conn, REASON_EXCESS_FLOOD);
                self.flush_views();
                return;
            }
        }
        self.out.push(ServerOutput::ClientReadGate { conn, paused });
    }

    /// Reading `conn` is paused by the flood throttle: after a handover the host pauses it again.
    pub fn read_paused(&self, conn: ConnId) -> bool {
        self.conns.get(&conn).is_some_and(|c| c.conn.throttled())
    }

    /// The SendQ of `conn`: its class's ([`crate::config::ConnClass::sendq`]; the default class before admission).
    pub fn client_sendq(&self, conn: ConnId) -> usize {
        self.cfg
            .class_sendq(self.conns.get(&conn).and_then(|c| c.class.as_deref()))
    }
}

/// The address a peer counts under for `max_throttled_per_ip`: IPv4 as is (also IPv4-mapped), IPv6 cut to its /64;
/// anything else (test hosts) as written.
fn ip_key(ip: &str) -> String {
    match ip.parse::<IpAddr>().map(|ip| ip.to_canonical()) {
        Ok(IpAddr::V4(v4)) => v4.to_string(),
        Ok(IpAddr::V6(v6)) => {
            std::net::Ipv6Addr::from(u128::from(v6) & !u128::from(u64::MAX)).to_string() + "/64"
        }
        Err(_) => ip.to_string(),
    }
}

#[cfg(test)]
mod tests;
