//! Bans on this server (see [`crate::bans`]):
//!
//! Bans are always network-wide: no local G-lines, no local
//! (de)activation, no `Kill` blocks. Per-server configuration is admission (`[[client]]`) and capacity only.
//!
//! - **Registration** ([`Server::admit`], before a `UserIntroduce` or a Hydra attach is submitted): IRCu's order of
//!   `s_auth.c` `check_auth_finished` 548-554 and `preregister_user` 712-753: G-lines (active global ones: `465
//!   :<reason>.`, `ERROR … (G-lined)`), then `Client` blocks (when any is configured: no match is `No Authorization -
//!   use another server` with an `SNO_UNAUTH` notice; more connections from the address than the block's `maxlinks`
//!   is `Too many connections from your host` with `SNO_TOOMANY`; a block's password is checked by the host like an
//!   `OPER` password, a mismatch answering `464` and closing `Bad Password`). An admitted client joins the block's
//!   connection class (`[[class]]`; the default class without one, or without blocks); a class at its
//!   `maxlinks` refuses with IRCu's `Sorry, your connection class is full - try again later or try another server`
//!   and `SNO_TOOMANY`. Hydra standbys attach and `RESUME`s take over through the same checks
//!   ([`Server::admit_as`], with the session's user name and realname). Without `[[client]]` blocks every connection is admitted, as before (the ircd's
//!   `max_clients_per_ip` still caps connections at accept).
//! - **G-lines' victims** here ([`Server::close_glined`], after a view flush): a client whose session a G-line
//!   removed (a `GlineSet` or a merge) gets IRCu's `do_gline` lines, `465 :<reason>` and `ERROR :Closing Link: …
//!   (G-lined (<reason>))`, and is closed at once.
//! - **Server notices** (`SNO_GLINE`, `SNO_AUTO` for reasons starting `AUTO`; jupes `SNO_NETWORK`): every node
//!   derives IRCu's `adding`/`modifying`/`activating`/`deactivating` texts from the replicated G-lines and jupes it
//!   observes and names the setter (the record's `set_by`) by nick (`HIS_SNOTICES`) or its server. An expiry is
//!   silent, as IRCu's (`gline.c` `gliter`).

use std::collections::BTreeMap;

use ircu3_core::glines::Glines;
use ircu3_core::state::{Gline, User};

use super::{Client, ConnId, Server};
use crate::bans::{self, SeenGline, candidate, text};
use crate::config::DEFAULT_CLASS;
use crate::conn::ConnState;
use crate::numeric;
use crate::oper::OperRequest;
use crate::snomask::{SNO_AUTO, SNO_GLINE, SNO_NETWORK, SNO_TOOMANY, SNO_UNAUTH};

/// Close reason of a client whose connection class is full (IRCu `s_auth.c` 736-738).
pub const REASON_CLASS_FULL: &str =
    "Sorry, your connection class is full - try again later or try another server";

/// A connection's pending `Client` block password check (`OperRequest` attempt), and whether it passed.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub(crate) struct PassCheck {
    pub(crate) attempt: Option<u64>,
    pub(crate) passed: bool,
}

/// Why [`Server::admit`] refused a connection.
enum Refusal {
    Gline(String),
    NoAuth,
    TooMany,
    /// The client's class is full (`maxlinks`).
    ClassFull(String),
    BadPassword,
    /// The password is being checked: the registration waits.
    Waiting,
    /// The block's password must be checked: `(password, hash)`.
    CheckPassword(String, String),
}

impl Server {
    /// The connection's identity so far: `(ident, host, ip, realname)`.
    fn identity_of(c: &Client) -> (String, String, String, String) {
        let ident = c.conn.ident().unwrap_or("").to_string();
        let realname = c
            .conn
            .reg
            .user
            .as_ref()
            .map_or_else(String::new, |u| u.realname.clone());
        (
            ident,
            c.conn.host().to_string(),
            c.conn.peer.ip.clone(),
            realname,
        )
    }

    /// The reason of an active G-line at wall time `now_ms` that matches `user`.
    pub(crate) fn gline_reason_for(&self, user: &User, now_ms: u64) -> Option<String> {
        self.node
            .state()
            .glines
            .find_user(user, now_ms)
            .map(|(_, g)| g.reason.clone())
    }

    /// The registration checks (see the module docs). `false`: the connection was refused (and closed), or waits for
    /// its password check.
    pub(super) fn admit(&mut self, conn: ConnId) -> bool {
        self.admit_as(conn, None)
    }

    /// [`Server::admit`] for a connection taking over `session` (a `RESUME`, a Hydra attach): the session's user
    /// name and realname with the connection's own host and address.
    pub(super) fn admit_as(
        &mut self,
        conn: ConnId,
        session: Option<ircu3_core::ids::SessionId>,
    ) -> bool {
        let Some(c) = self.conns.get(&conn) else {
            return false;
        };
        let (mut ident, host, ip, mut realname) = Self::identity_of(c);
        if let Some(u) = session.and_then(|s| self.node.state().users.get(&s)) {
            ident.clone_from(&u.ident);
            realname.clone_from(&u.realname);
        }
        let now = self.now.wall_ms;
        let mut class = DEFAULT_CLASS.to_string();
        let refusal = (|| {
            let who = candidate(&ident, &host, &ip, &realname);
            if let Some(reason) = self.gline_reason_for(&who, now) {
                return Some(Refusal::Gline(reason));
            }
            if self.cfg.clients.is_empty() {
                return self.class_full(conn, &class);
            }
            let Some(block) = bans::find_client_block(
                &self.cfg.clients,
                c.conn.peer.local_port,
                &ident,
                &host,
                &ip,
            ) else {
                return Some(Refusal::NoAuth);
            };
            let from_ip = self.conns.values().filter(|o| o.conn.peer.ip == ip).count();
            if from_ip > block.maxlinks as usize {
                return Some(Refusal::TooMany);
            }
            if let Some(name) = &block.class {
                class.clone_from(name);
            }
            if let Some(full) = self.class_full(conn, &class) {
                return Some(full);
            }
            match &block.password_hash {
                Some(_) if c.pass.passed => None,
                Some(_) if c.pass.attempt.is_some() => Some(Refusal::Waiting),
                Some(hash) => match c.conn.password() {
                    None => Some(Refusal::BadPassword),
                    Some(password) => {
                        Some(Refusal::CheckPassword(password.to_string(), hash.clone()))
                    }
                },
                None => None,
            }
        })();
        let Some(refusal) = refusal else {
            // IRCu `attach_conf`: the client joins its class (its limits apply from now on).
            if let Some(c) = self.conns.get_mut(&conn) {
                c.class = Some(class);
            }
            return true;
        };
        self.refuse(conn, refusal);
        false
    }

    /// IRCu `attach_conf` (`s_conf.c` 687-689): the class `name` already holds its `maxlinks` clients (other than
    /// `conn`) on this server.
    fn class_full(&self, conn: ConnId, name: &str) -> Option<Refusal> {
        let max = self.cfg.class(Some(name)).maxlinks;
        if max == 0 {
            return None;
        }
        let in_class = self
            .conns
            .iter()
            .filter(|(id, o)| **id != conn && o.class.as_deref() == Some(name))
            .count();
        (in_class >= max as usize).then(|| Refusal::ClassFull(name.to_string()))
    }

    fn refuse(&mut self, conn: ConnId, refusal: Refusal) {
        let s = self.cfg.server_name.clone();
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        let target = c.conn.target().to_string();
        let client = format!(
            "{target}[{}@{}]",
            c.conn.ident().unwrap_or(""),
            c.conn.host()
        );
        match refusal {
            Refusal::Waiting => {}
            Refusal::CheckPassword(password, password_hash) => {
                let attempt = c.lookup.next_attempt();
                c.pass.attempt = Some(attempt);
                self.out.push(super::ServerOutput::OperRequest {
                    conn,
                    attempt,
                    request: OperRequest {
                        password,
                        password_hash,
                    },
                });
            }
            Refusal::Gline(reason) => {
                let line = numeric::err_yourebannedcreep(&s, &target, &format!("{reason}."));
                self.send_lines(conn, &[line]);
                self.close_conn(conn, "G-lined");
            }
            Refusal::NoAuth => {
                self.snotice(
                    SNO_UNAUTH,
                    &format!("Unauthorized connection from {client}."),
                );
                self.close_conn(conn, "No Authorization - use another server");
            }
            Refusal::TooMany => {
                let ip = c.conn.peer.ip.clone();
                let shown = format!("{target}[{}@{ip}]", c.conn.ident().unwrap_or(""));
                self.snotice(
                    SNO_TOOMANY,
                    &format!("Too many connections from same IP for {shown}."),
                );
                self.close_conn(conn, "Too many connections from your host");
            }
            Refusal::ClassFull(class) => {
                // IRCu `s_auth.c` 730-738.
                let shown = format!(
                    "{target}[{}@{}]",
                    c.conn.ident().unwrap_or(""),
                    c.conn.peer.ip
                );
                self.snotice(
                    SNO_TOOMANY,
                    &format!("Too many connections in class {class} for {shown}."),
                );
                self.close_conn(conn, REASON_CLASS_FULL);
            }
            Refusal::BadPassword => {
                self.send_lines(conn, &[numeric::err_passwdmismatch(&s, &target)]);
                self.close_conn(conn, "Bad Password");
            }
        }
    }

    /// The node refused a registration because a G-line matched meanwhile (`g-lined`): refused as [`Server::admit`]
    /// does.
    pub(super) fn refuse_glined(&mut self, conn: ConnId) {
        let Some(c) = self.conns.get(&conn) else {
            return;
        };
        let (ident, host, ip, realname) = Self::identity_of(c);
        let who = candidate(&ident, &host, &ip, &realname);
        let reason = self
            .gline_reason_for(&who, self.now.wall_ms)
            .unwrap_or_else(|| "G-lined".to_string());
        self.refuse(conn, Refusal::Gline(reason));
    }

    /// The host's answer to a `Client` block password check; `false` if `attempt` is no such check (an `OPER`'s).
    pub(super) fn pass_result(
        &mut self,
        conn: ConnId,
        attempt: u64,
        result: crate::oper::OperResult,
    ) -> bool {
        let Some(c) = self.conns.get_mut(&conn) else {
            return false;
        };
        if c.pass.attempt != Some(attempt) {
            return false;
        }
        c.pass.attempt = None;
        if result != crate::oper::OperResult::Match {
            self.refuse(conn, Refusal::BadPassword);
            return true;
        }
        c.pass.passed = true;
        if let Some(event) = self.conns.get(&conn).and_then(|c| c.conn.pending_ready()) {
            self.conn_events(conn, vec![event]);
        }
        true
    }

    /// Close the clients whose session a global G-line removed (see the module docs).
    pub(super) fn close_glined(&mut self) {
        let now = self.now.wall_ms;
        let state = self.node.state();
        let victims: Vec<(ConnId, String)> = self
            .conns
            .iter()
            .filter(|(_, c)| c.conn.state == ConnState::Registered && !c.is_standby())
            .filter(|(_, c)| {
                c.conn
                    .session
                    .is_some_and(|s| !state.users.contains_key(&s))
            })
            .filter_map(|(&id, c)| {
                let (ident, host, ip, realname) = Self::identity_of(c);
                let who = candidate(&ident, &host, &ip, &realname);
                let (_, g) = state.glines.find_user(&who, now)?;
                Some((id, g.reason.clone()))
            })
            .collect();
        for (conn, reason) in victims {
            self.close_gline_victim(conn, &reason);
        }
    }

    /// IRCu `do_gline` for one client: `465 :<reason>`, the `G-line active for` notice, `ERROR` and the close; the
    /// session (if still there) quits `G-lined (<reason>)` and does not hand off.
    fn close_gline_victim(&mut self, conn: ConnId, reason: &str) {
        let s = self.cfg.server_name.clone();
        let Some(c) = self.conns.get_mut(&conn) else {
            return;
        };
        c.quit_requested = true;
        let target = c.conn.target().to_string();
        let shown = format!(
            "{target}[{}@{}]",
            c.conn.ident().unwrap_or(""),
            c.conn.peer.ip
        );
        self.send_lines(conn, &[numeric::err_yourebannedcreep(&s, &target, reason)]);
        self.snotice(SNO_GLINE, &text::gline_active_for(&shown));
        self.close_conn(conn, &crate::diff::gline_reason(reason));
    }

    /// Who a G-line or jupe notice names (`gline_add` 608-611): the operator's nick under `HIS_SNOTICES`, else its
    /// server.
    fn notice_who(&self, nick: &str, server: ircu3_core::ids::ServerId) -> String {
        if self.cfg.his.snotices {
            nick.to_string()
        } else {
            self.server_name_of(server)
        }
    }

    /// Compare the replicated G-lines and jupes with the last observation and notice what changed (see the module
    /// docs).
    pub(super) fn observe_bans(&mut self) {
        let mut notices: Vec<(u32, String)> = Vec::new();
        self.observe_glines(&mut notices);
        let state = self.node.state();
        for (key, j) in &state.jupes {
            let who = self.notice_who(&j.set_by, j.lastmod.server);
            match self.bans.seen_jupes.get(key) {
                None => notices.push((
                    SNO_NETWORK,
                    text::jupe_adding(&who, &j.server, j.expire_ms / 1000, &j.reason),
                )),
                Some((lastmod, active)) if *lastmod != j.lastmod && *active != j.active => {
                    let what = if j.active {
                        "activating"
                    } else {
                        "deactivating"
                    };
                    notices.push((
                        SNO_NETWORK,
                        text::jupe_changing(&who, what, &j.server, j.expire_ms / 1000, &j.reason),
                    ));
                }
                _ => {}
            }
        }
        self.bans.seen_jupes = state
            .jupes
            .iter()
            .map(|(k, j)| (k.clone(), (j.lastmod, j.active)))
            .collect();
        for (bits, t) in notices {
            self.snotice(bits, &t);
        }
    }

    /// The G-line half of [`Server::observe_bans`]: the notices for the G-lines added or changed since the last
    /// observation, in key order, after which the observation equals the replicated G-lines again.
    ///
    /// Only the keys changed since the version last observed are examined ([`Glines::changed_since`]); every G-line
    /// is compared once when that is unknown (the first observation after a start or a hot reload, or more changes
    /// than the journal keeps). Records unchanged since the last observation are equal to it, so either way the
    /// notices are those of comparing every G-line.
    fn observe_glines(&mut self, notices: &mut Vec<(u32, String)>) {
        let mut seen = std::mem::take(&mut self.bans.seen);
        let glines = &self.node.state().glines;
        let who = |g: &Gline| self.notice_who(&g.set_by, g.lastmod.server);
        let version = observe_glines(&mut seen, self.bans.version, glines, who, notices);
        self.bans.version = version;
        self.bans.seen = seen;
    }

    /// An active BADCHAN G-line matches the channel `name`.
    pub(crate) fn badchan_in_force(&self, name: &str) -> bool {
        let now = self.now.wall_ms;
        self.node.state().glines.find_channel(name, now).is_some()
    }

    /// The wall-clock time of the current `handle` call, in milliseconds.
    pub(crate) fn now_ms(&self) -> u64 {
        self.now.wall_ms
    }
}

/// [`Server::observe_glines`] on `seen`, last made equal to the G-lines at `version` (0: unknown), with `who` naming
/// a G-line's setter: pushes the notices to `notices` and returns the version `seen` now equals.
fn observe_glines(
    seen: &mut BTreeMap<String, SeenGline>,
    version: u64,
    glines: &Glines,
    who: impl Fn(&Gline) -> String,
    notices: &mut Vec<(u32, String)>,
) -> u64 {
    let known = (version != 0)
        .then(|| glines.changed_since(version))
        .flatten();
    let changed: Vec<&String> = match &known {
        Some(keys) => {
            let mut changed = Vec::with_capacity(keys.len());
            for key in keys {
                match glines.get_key_value(&**key) {
                    Some((key, _)) => changed.push(key),
                    None => {
                        seen.remove(&**key);
                    }
                }
            }
            changed
        }
        None => full_compare(seen, glines),
    };
    for key in changed {
        let Some(g) = glines.get(key) else {
            continue;
        };
        match seen.get(key) {
            None => notices.push((
                gline_mask_bits(&g.reason),
                text::gline_adding(
                    &who(g),
                    g.active,
                    g.badchan,
                    &bans::gline_mask(g),
                    g.expire_ms / 1000,
                    &g.reason,
                ),
            )),
            Some(old) if old.lastmod != g.lastmod => notices.push(modify_notice(&who(g), old, g)),
            // The same `lastmod` (a merge may pick another record of the same change): observed silently.
            Some(_) => {}
        }
        seen.insert(key.clone(), seen_of(g));
    }
    glines.version()
}

/// What [`Server::observe_bans`] remembers of `g`.
fn seen_of(g: &Gline) -> SeenGline {
    SeenGline {
        lastmod: g.lastmod,
        active: g.active,
        expire_ms: g.expire_ms,
        lifetime_ms: g.lifetime_ms,
        reason: g.reason.clone(),
    }
}

/// `old` is what [`seen_of`] makes of `g`.
fn seen_equals(old: &SeenGline, g: &Gline) -> bool {
    old.lastmod == g.lastmod
        && old.active == g.active
        && old.expire_ms == g.expire_ms
        && old.lifetime_ms == g.lifetime_ms
        && old.reason == g.reason
}

/// Every G-line compared with `seen` in one ordered pass: the keys gone are dropped from `seen`, and the keys of
/// `glines` whose record differs from what `seen` holds are returned in key order.
fn full_compare<'a>(seen: &mut BTreeMap<String, SeenGline>, glines: &'a Glines) -> Vec<&'a String> {
    let mut changed = Vec::new();
    let mut gone = Vec::new();
    let mut old = seen.iter().peekable();
    for (key, g) in glines.iter() {
        while let Some((k, _)) = old.next_if(|(k, _)| *k < key) {
            gone.push(k.clone());
        }
        match old.next_if(|(k, _)| *k == key) {
            Some((_, o)) if seen_equals(o, g) => {}
            _ => changed.push(key),
        }
    }
    gone.extend(old.map(|(k, _)| k.clone()));
    for key in gone {
        seen.remove(&key);
    }
    changed
}

/// The `modifying` notice of a G-line observed as `old` and now `g` (`gline_modify`'s notice).
fn modify_notice(who: &str, old: &SeenGline, g: &Gline) -> (u32, String) {
    let activity = (old.active != g.active).then_some(if g.active {
        " globally activating G-line"
    } else {
        " globally deactivating G-line"
    });
    let changes = text::modify_changes(
        activity,
        (old.expire_ms != g.expire_ms).then_some(g.expire_ms / 1000),
        (old.lifetime_ms != g.lifetime_ms).then_some(g.lifetime_ms / 1000),
        (old.reason != g.reason).then_some(g.reason.as_str()),
    );
    let bits = if g.reason.to_ascii_uppercase().starts_with("AUTO")
        && old.reason.to_ascii_uppercase().starts_with("AUTO")
    {
        SNO_AUTO
    } else {
        SNO_GLINE
    };
    (
        bits,
        text::gline_modifying(who, g.badchan, &bans::gline_mask(g), &changes),
    )
}

/// `SNO_AUTO` for a reason starting with `AUTO` (IRCu `ircd_strncmp(reason, "AUTO", 4)`), else `SNO_GLINE`.
pub(crate) fn gline_mask_bits(reason: &str) -> u32 {
    if reason
        .get(..4)
        .is_some_and(|p| p.eq_ignore_ascii_case("AUTO"))
    {
        SNO_AUTO
    } else {
        SNO_GLINE
    }
}

#[cfg(test)]
mod tests;
