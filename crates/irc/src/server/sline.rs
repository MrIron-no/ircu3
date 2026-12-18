//! S-lines on this server (ircu2 `ircd/sline.c`; the regex and the hold queue's records
//! are [`crate::sline`], the replicated patterns `ircu3_core::sline`):
//!
//! - **On** while the signed config has an `[sline]` table (ircu2's `sline_is_enabled`). Operators are exempt
//!   (`IsAnOper`).
//! - **The spam filter** is the service member whose grant holds the `sline` scope (`service::spam_filter`): it sets
//!   the S-lines (`ServiceAct::Sline`) and answers the verdicts. There is none on the P10 side.
//! - **Messages** (`P`/`C`): a PRIVMSG, NOTICE or TAGMSG (empty text, as ircu2's `relay_*_tagmsg` check `""`) to a
//!   user or a channel, WALLCHOPS and WALLVOICES, checked by [`Server::sline_hold`] after every other check of
//!   `Server::submit_message` and before it is submitted, as ircu2's `relay_*` check after theirs. CPRIVMSG/CNOTICE,
//!   WALLOPS, WALLUSERS and directed `nick@server` messages are not checked (ircu2 checks a directed message only
//!   when the service is local, which a mesh server never is). A match is held and the spam filter is asked; only
//!   the captures are sent, not the text. Without a spam filter, or when the query cannot go out, the message is
//!   delivered at once (ircu2's fail-open branches). The hold queue has no limit, as ircu2's has none.
//! - **Verdicts:** `YES` delivers the message as ircu2's `sline_release_*` does (checked again: the sender may still
//!   send to the target, the target does not silence it; `301` for an away user then, never for a NOTICE); `NO`
//!   blocks it with `401 <nick>` or `404 <#channel>` (`sline_block_message`, for a NOTICE too). No verdict within
//!   `hold_timeout` blocks while `hold_timeout_block` is set, else delivers (`sline_hold_timeout_callback`, which runs
//!   every 10 s; here at the deadline). A spam filter found unreachable after the message was held (the query frame's
//!   acknowledgement, or its loss) delivers.
//! - **Part and quit reasons** (`L`/`Q`, [`Server::sline_strips`]): matched locally, no query; a matching PART
//!   reason is dropped (`m_part.c` 138), a matching QUIT makes the quit `Signed off` when the user is on a channel
//!   (`m_quit.c` 113-121).
//! - **Transport** ([`Server::verdict_route`], shared with the registration checks): a directed mesh query to the
//!   spam filter, [`RemoteRequest::Spam`], acknowledged with an [`IauthAck`]; the verdict comes back as a
//!   [`RemoteRequest::SpamReply`] query, accepted only from the member asked.
//! - **Notices** (`SNO_GLINE`, as ircu2's `sline_add`/`sline_modify`): every node derives them from the replicated
//!   S-lines it observes; a pattern this node cannot compile is shown with type `I` and an extra notice saying why.
//! - **Handover:** the held messages, their tokens and counters are in the blob ([`crate::sline::SlineHolds`]); a
//!   verdict after a hot reload finds its message. The compiled patterns are rebuilt.

use std::collections::BTreeMap;

use ircu3_core::ids::{OriginId, SessionId};
use ircu3_core::sline::{SlineConfig, SlineTypes};
use ircu3_node::io::{Input, MsgKind, MsgTarget};

use super::{CannotSend, ConnId, MS, Pending, Server};
use crate::conn::ConnState;
use crate::line::IrcLine;
use crate::numeric;
use crate::regcheck::Route;
use crate::remote::{IauthAck, RemoteReply, RemoteRequest, SpamTarget};
use crate::sline::{Held, SeenSline, text, verdict};
use crate::snomask::SNO_GLINE;

impl Server {
    /// The `[sline]` table while S-lines are on (the table in the signed config).
    pub(crate) fn sline_config(&self) -> Option<&SlineConfig> {
        let state = self.node.state();
        state.network.as_ref()?.sline.as_ref()
    }

    /// Where a verdict of the server named `server` comes from, if it can be asked now: a service member, by a
    /// directed mesh query to it; a P10 server of the replicated state, through the gateway member hosting the P10
    /// border, by query frame. `None`: neither (ircu2's `FindServer` failing). Registration checks and S-line verdicts
    /// both route by it.
    pub(super) fn verdict_route(&self, server: &str) -> Option<Route> {
        let state = self.node.state();
        if let Some(m) = state.network.as_ref().and_then(|n| n.service_named(server)) {
            return Some(Route::Service { member: m.id });
        }
        if self.p10_config().is_none() || self.p10_server_named(server).is_none() {
            return None;
        }
        let border = self.node.p10_gateway()?;
        Some(Route::Remote { border })
    }

    /// This server's S-line counters (`STATS s`).
    pub fn sline_counters(&self) -> crate::sline::SlineCounters {
        self.slines.counters
    }

    /// Messages held on this server now, waiting for the spam filter's verdict.
    pub fn slines_held(&self) -> usize {
        self.slines.held.len()
    }

    /// The spam filter's name (the member holding the `sline` scope), if there is one.
    pub(crate) fn spam_filter_name(&self) -> Option<String> {
        let net = self.node.state().network.as_ref()?;
        ircu3_core::service::spam_filter(net).map(|m| m.name.clone())
    }

    /// ircu2 `sline_check_privmsg`/`sline_check_chanmsg` for a message `conn` (`session`) is about to submit:
    /// `true` when it is held now (the verdict decides), `false` to deliver it at once.
    pub(super) fn sline_hold(
        &mut self,
        conn: ConnId,
        session: SessionId,
        target: &MsgTarget,
        kind: MsgKind,
        text: &str,
        tags: &BTreeMap<String, String>,
    ) -> bool {
        let types = match (target, kind) {
            (MsgTarget::User(_), MsgKind::Privmsg | MsgKind::Notice | MsgKind::Tagmsg) => {
                SlineTypes::PRIVATE
            }
            (
                MsgTarget::Channel(_),
                MsgKind::Privmsg
                | MsgKind::Notice
                | MsgKind::Tagmsg
                | MsgKind::Wallchops
                | MsgKind::Wallvoices,
            ) => SlineTypes::CHANNEL,
            _ => return false,
        };
        let Some(cfg) = self.sline_config().cloned() else {
            return false;
        };
        if self.is_oper(conn) {
            return false;
        }
        let now = self.now.wall_ms;
        let found = self
            .slines
            .matcher
            .check(&self.node.state().slines, types, text, now);
        let Some((pattern, captures)) = found else {
            return false;
        };
        self.slines.counters.hits += 1;
        *self.slines.hits.entry(pattern).or_default() += 1;
        let Some(server) = self.spam_filter_name() else {
            return false;
        };
        let Some(route @ Route::Service { member }) = self.verdict_route(&server) else {
            return false;
        };
        let state = self.node.state();
        let (display, spam_target) = match target {
            MsgTarget::User(sid) => (
                state
                    .users
                    .get(sid)
                    .map_or_else(String::new, |u| u.nick.clone()),
                SpamTarget::User(*sid),
            ),
            MsgTarget::Channel(key) => {
                let name = state
                    .channels
                    .get(key)
                    .map_or_else(|| key.clone(), |c| c.name.clone());
                (name.clone(), SpamTarget::Channel(name))
            }
            _ => return false,
        };
        let token = self.slines.token();
        let deadline = self.now.mono_ns.saturating_add(
            u64::from(cfg.hold_timeout)
                .saturating_mul(1000)
                .saturating_mul(MS),
        );
        let mut held = Held {
            conn,
            session,
            target: target.clone(),
            display,
            kind,
            text: text.to_string(),
            tags: tags.clone(),
            deadline,
            route,
            ack: None,
        };
        let id = self.alloc_check_request();
        self.pending.insert(id, Pending::SpamAck { token });
        held.ack = Some(id);
        self.slines.held.insert(token, held);
        let payload = RemoteRequest::Spam {
            key: token,
            server,
            sender: session,
            target: spam_target,
            captures,
        }
        .encode();
        self.node_input(Input::Query {
            id,
            to: member,
            payload,
        });
        self.slines.counters.held += 1;
        self.p10_wake(deadline);
        true
    }

    /// ircu2 `sline_check_pattern_bool` for a part (`L`) or quit (`Q`) reason of `conn`: an S-line in force matches
    /// it (counted). Operators are exempt; nothing is asked.
    pub(crate) fn sline_strips(&mut self, conn: ConnId, types: SlineTypes, reason: &str) -> bool {
        if self.sline_config().is_none() || self.is_oper(conn) {
            return false;
        }
        let now = self.now.wall_ms;
        let found = self
            .slines
            .matcher
            .check(&self.node.state().slines, types, reason, now);
        let Some((pattern, _)) = found else {
            return false;
        };
        self.slines.counters.hits += 1;
        *self.slines.hits.entry(pattern).or_default() += 1;
        true
    }

    /// The spam filter's reply `text` to held message `token`, from `from`. Only the member the hold was sent to
    /// counts; neither `YES` nor `NO` is ignored, as ircu2's `sline_xreply_handler`.
    pub(super) fn spam_reply(&mut self, from: OriginId, token: u64, text: &str) {
        let Some(h) = self.slines.held.get(&token) else {
            return;
        };
        let expected = match h.route {
            Route::Unreachable => None,
            Route::Remote { border } | Route::Service { member: border } => Some(border),
        };
        if Some(from.server) != expected {
            return;
        }
        let Some(yes) = verdict(text) else {
            return;
        };
        let Some(h) = self.slines.held.remove(&token) else {
            return;
        };
        let c = &mut self.slines.counters;
        if yes {
            c.accepted += 1;
            c.released += 1;
            self.sline_release(h);
        } else {
            c.rejected += 1;
            c.blocked += 1;
            self.sline_block(&h);
        }
        self.flush_views();
    }

    /// The spam filter's acknowledgement of held message `token` (`payload`: an [`IauthAck`]): anything but `Sent`
    /// means it will not answer.
    pub(super) fn spam_ack(&mut self, token: u64, payload: &[u8]) {
        if let Some(h) = self.slines.held.get_mut(&token) {
            h.ack = None;
        }
        if IauthAck::decode(payload) != Some(IauthAck::Sent) {
            self.spam_unreachable(token);
        }
    }

    /// The spam filter of held message `token` cannot be asked (it refused, or the query frame was lost): deliver,
    /// as ircu2 delivers when the spam filter is not linked.
    pub(super) fn spam_unreachable(&mut self, token: u64) {
        let Some(h) = self.slines.held.remove(&token) else {
            return;
        };
        self.slines.counters.released += 1;
        self.sline_release(h);
        self.flush_views();
    }

    /// Every sweep (and early wake-up): held messages past their deadline are blocked (`hold_timeout_block`) or
    /// delivered; the next deadline arms a wake-up.
    pub(super) fn slines_tick(&mut self) {
        if self.slines.held.is_empty() {
            return;
        }
        let now = self.now.mono_ns;
        let due: Vec<u64> = self
            .slines
            .held
            .iter()
            .filter(|(_, h)| h.deadline <= now)
            .map(|(t, _)| *t)
            .collect();
        let block = self.sline_config().is_none_or(|c| c.hold_timeout_block);
        for token in &due {
            let Some(h) = self.slines.held.remove(token) else {
                continue;
            };
            self.spam_forget(*token, &h);
            self.slines.counters.timeouts += 1;
            if block {
                self.slines.counters.blocked += 1;
                self.sline_block(&h);
            } else {
                self.slines.counters.released += 1;
                self.sline_release(h);
            }
        }
        if let Some(next) = self.slines.next_deadline() {
            self.p10_wake(next);
        }
        if !due.is_empty() {
            self.flush_views();
        }
    }

    /// `conn` is gone: its held messages go (ircu2 `sline_cleanup_client`), and the spam filter is told.
    pub(super) fn slines_left(&mut self, conn: ConnId) {
        let gone: Vec<u64> = self
            .slines
            .held
            .iter()
            .filter(|(_, h)| h.conn == conn)
            .map(|(t, _)| *t)
            .collect();
        for token in gone {
            if let Some(h) = self.slines.held.remove(&token) {
                self.spam_forget(token, &h);
            }
        }
    }

    /// The spam filter no longer needs to answer held message `token`.
    fn spam_forget(&mut self, token: u64, h: &Held) {
        let to = match h.route {
            Route::Unreachable => return,
            Route::Remote { border } => border,
            Route::Service { member } => member,
        };
        let id = self.alloc_check_request();
        self.pending.insert(id, Pending::CheckNote);
        let payload = RemoteRequest::SpamDone { key: token }.encode();
        self.node_input(Input::Query { id, to, payload });
    }

    /// ircu2 `sline_release_privmsg`/`sline_release_chanmsg`: the sender is still here and may still send to the
    /// target (a user that does not silence it, a channel it can speak on), then the message goes out as it would
    /// have; `301` for a PRIVMSG or TAGMSG to an away user. Otherwise it is dropped silently.
    fn sline_release(&mut self, h: Held) {
        let Some(c) = self.conns.get(&h.conn) else {
            return;
        };
        if c.conn.state != ConnState::Registered || c.conn.session != Some(h.session) {
            return;
        }
        if self.can_send(h.session, &h.target).is_err() {
            return;
        }
        match &h.target {
            MsgTarget::User(dest) => {
                if self.user_filters(h.session, *dest, h.kind, false).is_err() {
                    return;
                }
                if h.kind != MsgKind::Notice
                    && let Some(u) = self.node.state().users.get(dest)
                    && let Some(away) = u.away.clone()
                {
                    let nick = u.nick.clone();
                    let line = numeric::rpl_away(
                        &self.cfg.server_name,
                        self.nick_of(h.conn),
                        &nick,
                        &away,
                    );
                    self.send_lines(h.conn, &[line]);
                }
            }
            MsgTarget::Channel(folded) => {
                let folded = folded.clone();
                self.reveal_before_message(h.conn, h.session, &folded);
            }
            _ => return,
        }
        self.node_input(Input::SendMessage {
            from: h.session,
            target: h.target,
            kind: h.kind,
            text: h.text,
            tags: h.tags,
        });
    }

    /// ircu2 `sline_block_message`: `401 <nick>` for a private message, `404 <#channel>` for a channel one.
    fn sline_block(&mut self, h: &Held) {
        let Some(c) = self.conns.get(&h.conn) else {
            return;
        };
        if c.conn.state != ConnState::Registered || c.conn.session != Some(h.session) {
            return;
        }
        let why = match h.target {
            MsgTarget::User(_) => CannotSend::NoSuchNick,
            _ => CannotSend::CannotSendToChan,
        };
        let line = why.reply(&self.cfg.server_name, self.nick_of(h.conn), &h.display);
        self.send_lines(h.conn, &[line]);
    }

    /// A spam verdict message of the mesh's query frames from `from` (`RemoteRequest::Spam*`) on a server that is
    /// not the spam filter (the spam filter's own are `server/service.rs`'s): a verdict is taken, a request is
    /// answered unreachable; `false` for any other request.
    pub(super) fn on_spam_query(
        &mut self,
        from: OriginId,
        id: ircu3_node::io::RequestId,
        request: &RemoteRequest,
    ) -> bool {
        let reply = match request {
            RemoteRequest::Spam { .. } => IauthAck::Unreachable.encode(),
            RemoteRequest::SpamReply { key, text } => {
                self.spam_reply(from, *key, text);
                RemoteReply::default().encode()
            }
            RemoteRequest::SpamDone { .. } => RemoteReply::default().encode(),
            _ => return false,
        };
        self.node_input(Input::QueryReply {
            to: from,
            id,
            payload: reply,
        });
        true
    }

    /// Compare the replicated S-lines with the last observation: compile what is new, notice what changed (ircu2's
    /// `sline_add` and `sline_modify` texts, by the server that set it), and why a new pattern is invalid here.
    /// An expiry is silent.
    pub(super) fn observe_slines(&mut self) {
        let state = self.node.state();
        if state.slines.is_empty() && self.slines.seen.is_empty() {
            return;
        }
        let failed = self.slines.matcher.sync(&state.slines);
        let mut notices = Vec::new();
        for (p, s) in &state.slines {
            match self.slines.seen.get(p) {
                None => {
                    let types = if self.slines.matcher.is_invalid(p) {
                        "I".to_string()
                    } else {
                        s.types.letters()
                    };
                    notices.push(text::adding(&s.set_by, p, &types, s.expire));
                }
                Some(old) if old.lastmod != s.lastmod => {
                    let what = match (old.active, s.active) {
                        (false, true) => "activating",
                        (true, false) => "deactivating",
                        _ => "updating",
                    };
                    let types = if old.types == s.types {
                        s.types.letters()
                    } else {
                        format!("{} -> {}", old.types.letters(), s.types.letters())
                    };
                    let extra = if old.expire != s.expire {
                        format!(" changing expire time to {}", s.expire)
                    } else if s.active && s.expire > 0 {
                        format!(" expiring at {}", s.expire)
                    } else {
                        String::new()
                    };
                    notices.push(text::modifying(&s.set_by, what, p, &types, &extra));
                }
                _ => {}
            }
        }
        for (p, why) in failed {
            if !self.slines.seen.contains_key(&p) {
                notices.push(text::invalid(&p, &why));
            }
        }
        self.slines.seen = state
            .slines
            .iter()
            .map(|(p, s)| {
                let seen = SeenSline {
                    lastmod: s.lastmod,
                    active: s.active,
                    types: s.types,
                    expire: s.expire,
                };
                (p.clone(), seen)
            })
            .collect();
        for t in notices {
            self.snotice(SNO_GLINE, &t);
        }
    }

    /// `STATS s` (ircu2 `sline_stats`): `240 <lastmod> <expire> <count> <types> :<pattern>` per active S-line (`I`
    /// for one this server cannot compile), then the settings and the counters as `240 S :…` lines; ircu3 adds the
    /// messages on hold now.
    pub(crate) fn slines_report(&self, s: &str, n: &str) -> Vec<IrcLine> {
        let mut out = Vec::new();
        for (p, l) in &self.node.state().slines {
            if !l.active {
                continue;
            }
            let types = if self.slines.matcher.invalid_now(p) {
                "I".to_string()
            } else {
                l.types.letters()
            };
            let count = self.slines.hits.get(p).copied().unwrap_or(0);
            let lastmod = ircu3_core::p10::strict::ts_of(l.lastmod).to_string();
            out.push(numeric::text_reply(
                s,
                numeric::RPL_STATSSLINE,
                n,
                &[&lastmod, &l.expire.to_string(), &count.to_string(), &types],
                p,
            ));
        }
        let line = |text: &str| numeric::text_reply(s, numeric::RPL_STATSSLINE, n, &["S"], text);
        let cfg = self.sline_config();
        out.push(line(&format!(
            "S-line enabled: {}",
            if cfg.is_some() { "yes" } else { "no" }
        )));
        if let Some(cfg) = cfg {
            out.push(line(&format!(
                "spamfilter server configured: {}",
                self.spam_filter_name().as_deref().unwrap_or("none")
            )));
            out.push(line(&format!("hold timeout: {}", cfg.hold_timeout)));
            out.push(line(&format!(
                "hold timeout block: {}",
                if cfg.hold_timeout_block { "yes" } else { "no" }
            )));
        }
        let c = self.slines.counters;
        out.push(line("--- S-line Summary ---"));
        out.push(line(&format!("S-line Hits: {}", c.hits)));
        out.push(line(&format!("Messages Held: {}", c.held)));
        out.push(line(&format!("Messages Released: {}", c.released)));
        out.push(line(&format!("Messages Blocked: {}", c.blocked)));
        out.push(line(&format!("XREPLY Accepted: {}", c.accepted)));
        out.push(line(&format!("XREPLY Rejected: {}", c.rejected)));
        out.push(line(&format!("Timeout Expired: {}", c.timeouts)));
        out.push(line(&format!(
            "Messages On Hold: {}",
            self.slines.held.len()
        )));
        if self.node.is_p10_gateway() {
            out.push(line(&format!("P10 S-lines Ignored: {}", c.p10_ignored)));
        }
        out
    }
}
