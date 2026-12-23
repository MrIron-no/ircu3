//! Node outputs, view flushes and message deliveries (see the [`super`] module docs).

use std::collections::{BTreeMap, BTreeSet};

use ircu3_core::apply::apply;
use ircu3_core::event::{Event, Payload};
use ircu3_core::ids::{ServerId, SessionId};
use ircu3_core::merge::{SideState, merge_sides_at};
use ircu3_core::p10::P10Op;
use ircu3_core::rules::{self, casefold_rfc1459};
use ircu3_core::state::{Membership, State, User};
use ircu3_node::io::{Message, MsgKind, MsgTarget, Output, RequestId};

use super::{
    ConnId, MAX_HINT_EVENTS, MAX_PENDING_MERGES, MAX_VIEW_STEPS, MS, Queued, QueuedInvite, Server,
    ServerOutput, is_server_request,
};
use crate::caps::Cap;
use crate::conn::ConnState;
use crate::diff::{DiffCtx, Hints, Netsplit, ReasonHint, diff};
use crate::line::{IrcLine, Trailing};
use crate::numeric;
use crate::render::{RenderCtx, iso8601_ms, render_all, user_prefix};
use crate::view::scope::{Narrow, Narrowed, Scope};
use crate::view::{ShownView, project};

use super::hydra::{DETACHED_SESSION_ENDED, HydraRole};
use super::oper::{AppliedKill, applied_kills_in};

impl Server {
    /// Route node outputs: server-request answers are consumed, everything else goes to the host.
    pub(super) fn node_outputs(&mut self, outputs: Vec<Output>) {
        let mut created: Vec<(RequestId, Event)> = Vec::new();
        let mut refused = Vec::new();
        let mut delivered = Vec::new();
        let mut queries = Vec::new();
        // Where this call's events start among the P10 border's steps (`Server::p10_observe`).
        let mut p10_call = None;
        let mut config = super::config_notice::ConfigCall::default();
        // Where this call's events start among those kept for the next flush (`Output::Deliver::before` counts from it).
        let call_start = self.step_events.len();
        for o in outputs {
            match o {
                // Remote operator queries (`server/remote.rs`): handled after the loop; foreign ones go up.
                Output::Query { .. } | Output::QueryReply { .. } | Output::QueryTimeout { .. } => {
                    queries.push(o);
                }
                Output::Created {
                    request: Some(r),
                    event,
                    ..
                } if is_server_request(r) => {
                    self.p10_created(r, &event);
                    created.push((r, event));
                }
                Output::Confirmed {
                    request: Some(r), ..
                }
                | Output::ConfirmTimeout {
                    request: Some(r), ..
                } if is_server_request(r) => {}
                Output::Refused { request, reason } if is_server_request(request) => {
                    refused.push((request, reason));
                }
                Output::StateChanged {
                    ref inserted,
                    full,
                    in_order,
                } => {
                    self.views_full |= full;
                    self.keep_steps(inserted, in_order && !full);
                    // A service act with a source pseudo-user is shown as that pseudo-user's event (its KILL, KICK,
                    // MODE, TOPIC and INVITE come from it, to clients and to the P10 side alike).
                    let shown: std::borrow::Cow<'_, [Event]> = if inserted
                        .iter()
                        .any(|e| matches!(e.presented(), std::borrow::Cow::Owned(_)))
                    {
                        inserted
                            .iter()
                            .map(|e| e.presented().into_owned())
                            .collect()
                    } else {
                        std::borrow::Cow::Borrowed(inserted)
                    };
                    self.add_hints(&shown);
                    self.adopt_accounts(inserted);
                    self.queue_invites(&shown);
                    self.notice_reloads(inserted);
                    config.inserted(inserted);
                    p10_call = self.p10_observe(inserted, &shown, in_order && !full);
                    self.dirty = true;
                    self.out.push(ServerOutput::Node(o));
                }
                Output::VisibilityChanged { .. } => {
                    self.dirty = true;
                    self.out.push(ServerOutput::Node(o));
                }
                Output::NetworkChanged { .. } => {
                    config.changed = true;
                    self.out.push(ServerOutput::Node(o));
                }
                Output::HeldMessagesDropped {
                    server,
                    dropped,
                    cap_bytes,
                } => {
                    self.notice_held_dropped(server, dropped, cap_bytes);
                    self.out.push(ServerOutput::Node(o));
                }
                Output::Deliver {
                    ref message,
                    before,
                } => {
                    self.p10_delivered(message, p10_call.as_ref(), before);
                    if self.is_service() {
                        self.service_deliver(message);
                    }
                    delivered.push((message.clone(), before));
                    self.out.push(ServerOutput::Node(o));
                }
                o => self.out.push(ServerOutput::Node(o)),
            }
        }
        self.check_ready();
        self.notice_config(config);
        self.notice_mesh_notes();
        for (message, before) in delivered {
            // Released before an event of this call (`before`), else after all of them.
            let kept = self.step_events.len();
            let step = self.views_in_order.then(|| {
                before
                    .and_then(|b| usize::try_from(b).ok())
                    .map_or(kept, |b| call_start.saturating_add(b).min(kept))
            });
            self.queue_delivery(message, step);
        }
        for (r, event) in created {
            self.label_answer(r, true, |s| s.on_created(r, &event));
        }
        for (r, reason) in refused {
            self.label_answer(r, false, |s| s.on_refused(r, &reason));
        }
        for o in queries {
            let ours = match &o {
                Output::Query { from, id, payload } => self.on_query(*from, *id, payload),
                Output::QueryReply { id, payload, .. } => self.on_query_reply(*id, payload),
                Output::QueryTimeout { id } => self.on_query_timeout(*id),
                _ => false,
            };
            if !ours {
                self.out.push(ServerOutput::Node(o));
            }
        }
    }

    /// IRCu's account rules: a `UserAccount` among `inserted` gave a user of this server its account (fixed from now on): its
    /// connections answer `AUTHENTICATE` with `907` (ircu2 `m_sasl.c` 165-166, `FLAG_ACCOUNT`).
    fn adopt_accounts(&mut self, inserted: &[Event]) {
        for event in inserted {
            let Payload::UserAccount { session, .. } = &event.payload else {
                continue;
            };
            let Some(account) = self
                .node
                .state()
                .users
                .get(session)
                .and_then(|u| u.account.clone())
            else {
                continue;
            };
            let conns: Vec<ConnId> = self
                .conns
                .iter()
                .filter(|(_, c)| c.conn.session == Some(*session))
                .map(|(id, _)| *id)
                .collect();
            for conn in conns {
                if let Some(c) = self.conns.get_mut(&conn) {
                    c.conn.adopt_account(&account);
                }
            }
        }
    }

    /// Keep `inserted` as diff hints, up to [`MAX_HINT_EVENTS`]; past that the next flush diffs without hints.
    pub(super) fn add_hints(&mut self, inserted: &[Event]) {
        if self.hints_overflow {
            return;
        }
        if self.hint_events.len() + inserted.len() > MAX_HINT_EVENTS {
            self.hint_events = Vec::new();
            self.hints_overflow = true;
            self.views_full = true;
            return;
        }
        self.hint_events.extend(inserted.iter().cloned());
    }

    /// Keep `inserted`, as applied, for the next flush to show one by one ([`Server::flush_diffs`]) while every
    /// `StateChanged` since the last flush was `in_order` and the steps stay within [`MAX_VIEW_STEPS`]; else that flush
    /// shows the net change.
    fn keep_steps(&mut self, inserted: &[Event], in_order: bool) {
        if !self.views_in_order {
            return;
        }
        let steps: usize = self
            .step_events
            .iter()
            .chain(inserted)
            .map(step_count)
            .sum();
        if !in_order || steps > MAX_VIEW_STEPS {
            self.views_in_order = false;
            self.step_events = Vec::new();
            return;
        }
        self.step_events.extend(inserted.iter().cloned());
    }

    /// Queue the invites in `inserted` that apply let through (see the module docs): for the invited client if it is
    /// local, and for the local channel operators with `invite-notify` (IRCu's `m_invite`).
    pub(super) fn queue_invites(&mut self, inserted: &[Event]) {
        for e in inserted {
            match &e.payload {
                Payload::ChannelInvite {
                    session,
                    channel,
                    target,
                } => self.queue_invite(e, *session, channel, *target, false),
                // A service member's server invites as the server (`SERVER_SENDER`).
                Payload::ServiceAct {
                    act: ircu3_core::event::ServiceAct::Invite { channel, target },
                    ..
                } => self.queue_invite(e, super::border::SERVER_SENDER, channel, *target, false),
                // A P10 user's `I` (GNUWorld's X): ircu2's `ms_invite` sends `INVITE` to a local target, also when
                // the channel does not exist (`ircd/m_invite.c:266-273`).
                Payload::P10Ops { ops } => {
                    for op in ops {
                        if let ircu3_core::p10::P10Op::Invite {
                            by,
                            target,
                            channel,
                        } = op
                        {
                            self.queue_invite(e, *by, channel, *target, true);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    /// Queue one invite of `e` from `from`, if apply let it through (`target` is in the channel's invite list), or,
    /// with `without_channel`, if the channel does not exist (the line alone, with the name as given).
    fn queue_invite(
        &mut self,
        e: &Event,
        from: SessionId,
        channel: &str,
        target: SessionId,
        without_channel: bool,
    ) {
        let name = match self.node.state().channels.get(&casefold_rfc1459(channel)) {
            Some(c) if c.invites.contains(&target) => c.name.clone(),
            None if without_channel => channel.to_string(),
            _ => return,
        };
        let invite = QueuedInvite {
            origin: e.origin.server,
            from,
            target,
            channel: name,
        };
        if self.invites.len() >= self.cfg.max_queued_deliveries {
            self.invites.pop_front();
            self.counters.dropped_deliveries += 1;
        }
        self.invites.push_back(invite);
    }

    /// Queue a node delivery. Visibility is decided on `origin.server` (authenticated by the mesh), and the sender
    /// (`from`, unvalidated) must also be a user on a visible server, unless the P10 border names a P10 server as the
    /// sender (`border::TAG_P10_SERVER`): then the prefix is that server's name. `step`: its place among the events
    /// kept for the next flush (`Queued::step`).
    pub(super) fn queue_delivery(&mut self, message: Message, step: Option<usize>) {
        // A gateway member's server notice for every server (`server/notices.rs`): never a message to clients.
        if message.tags.contains_key(super::notices::TAG_SNOTICE) {
            self.network_snotice(&message);
            return;
        }
        let visible = self.node.shown();
        if !visible.contains(&message.origin.server) {
            self.counters.dropped_hidden += 1;
            return;
        }
        // A service member's server message (no pseudo-user), within its grant.
        match self.service_server_source(&message) {
            Some(Ok(prefix)) => {
                if self.deliveries.len() >= self.cfg.max_queued_deliveries {
                    self.deliveries.pop_front();
                    self.counters.dropped_deliveries += 1;
                }
                self.deliveries.push_back(Queued {
                    message,
                    prefix,
                    at_release: None,
                    step,
                    user_prefix: false,
                });
                return;
            }
            Some(Err(())) => {
                self.counters.dropped_deliveries += 1;
                return;
            }
            None => {}
        }
        match self.p10_server_source(&message) {
            Some(Ok(prefix)) => {
                if self.deliveries.len() >= self.cfg.max_queued_deliveries {
                    self.deliveries.pop_front();
                    self.counters.dropped_deliveries += 1;
                }
                self.deliveries.push_back(Queued {
                    message,
                    prefix,
                    at_release: None,
                    step,
                    user_prefix: false,
                });
                return;
            }
            Some(Err(())) => {
                self.counters.dropped_deliveries += 1;
                return;
            }
            None => {}
        }
        // A sender that a later event of the same node call removed (a `QUIT` right behind its `PRIVMSG`) is
        // rendered as it was when the node released the message, as IRCu delivers what was sent before the `QUIT`.
        let state = self.node.state();
        let at_release = self.node.at_release(&message);
        let Some(sender) = state
            .users
            .get(&message.from)
            .or_else(|| at_release.and_then(|a| a.sender.as_ref()))
        else {
            self.counters.dropped_deliveries += 1;
            return;
        };
        if !visible.contains(&sender.owner.server) {
            self.counters.dropped_hidden += 1;
            return;
        }
        let settings = ircu3_core::rules::settings(state);
        let host = ircu3_core::rules::displayed_host(sender, &settings);
        let Some(prefix) = user_prefix(&sender.nick, &sender.ident, &host) else {
            self.counters.dropped_deliveries += 1;
            return;
        };
        let at_release = at_release.cloned().map(Box::new);
        if self.deliveries.len() >= self.cfg.max_queued_deliveries {
            self.deliveries.pop_front();
            self.counters.dropped_deliveries += 1;
        }
        self.deliveries.push_back(Queued {
            message,
            prefix,
            at_release,
            step,
            user_prefix: true,
        });
    }

    /// Bring every registered client's view up to date, then send queued deliveries (see the module docs).
    pub(super) fn flush_views(&mut self) {
        if self.views_held {
            return;
        }
        let now = self.now.mono_ns;
        let has_clients = self
            .conns
            .values()
            .any(|c| c.conn.state == ConnState::Registered);
        if !self.ready() {
            // Not settling-deferred: a deferral starts afresh once the node is Ready again.
            self.settling_since = None;
            if !has_clients {
                self.hint_events.clear();
                self.hints_overflow = false;
                self.views_full = true;
                self.views_base = None;
                self.views_in_order = false;
                self.step_events = Vec::new();
                for q in &mut self.deliveries {
                    q.step = None;
                }
            }
            return;
        }
        match flush_gate(
            self.node.settling(),
            &mut self.settling_since,
            now,
            self.cfg.settle_defer_ms.saturating_mul(MS),
        ) {
            Gate::Defer => return,
            Gate::Flush => {}
        }
        self.hydra_reconcile();
        self.resume_reconcile();
        self.announce_reload();
        if self.dirty {
            self.dirty = false;
            self.observe_whowas();
            let events = std::mem::take(&mut self.hint_events);
            let steps = std::mem::take(&mut self.step_events);
            let in_order = std::mem::replace(&mut self.views_in_order, true);
            self.observe_mesh(&events);
            self.sync_deopered();
            self.observe_bans();
            self.observe_slines();
            self.hints_overflow = false;
            if has_clients {
                self.flush_diffs(&events, in_order.then_some(steps));
                self.sync_user_opmodes(&events);
                self.close_glined();
                self.monitor_flush();
            } else {
                self.views_base = None;
            }
        }
        self.hydra_announce();
        while let Some(q) = self.deliveries.pop_front() {
            self.deliver(&q, None);
        }
        while let Some(i) = self.invites.pop_front() {
            self.send_invite(&i);
        }
        self.hydra_resume();
    }

    /// `:inviter INVITE <target> :<#chan>` to the invited client, and `:inviter INVITE <target> <#chan>` to the
    /// channel operators of this server with `invite-notify` that are shown the channel (IRCu's `m_invite`, the
    /// inviter's own connection excepted), if the origin and the inviter are visible now.
    fn send_invite(&mut self, i: &QueuedInvite) {
        let visible = self.node.shown();
        if !visible.contains(&i.origin) {
            self.counters.dropped_hidden += 1;
            return;
        }
        let (prefix, account) = if i.from == super::border::SERVER_SENDER {
            // A service member's server-sourced invite: from its name (IRCu has no server INVITE).
            (self.server_name_of(i.origin), None)
        } else {
            let Some(from) = self.node.state().users.get(&i.from) else {
                self.counters.dropped_deliveries += 1;
                return;
            };
            if !visible.contains(&from.owner.server) {
                self.counters.dropped_hidden += 1;
                return;
            }
            let settings = ircu3_core::rules::settings(self.node.state());
            let host = ircu3_core::rules::displayed_host(from, &settings);
            let Some(prefix) = user_prefix(&from.nick, &from.ident, &host) else {
                self.counters.dropped_deliveries += 1;
                return;
            };
            (prefix, from.account.clone())
        };
        let target_nick = self
            .node
            .state()
            .users
            .get(&i.target)
            .map(|u| u.nick.clone());
        if let Some((&conn, c)) = self
            .by_session
            .get(&i.target)
            .and_then(|id| Some((id, self.conns.get(id)?)))
            .filter(|(_, c)| c.conn.state == ConnState::Registered)
        {
            let mut line = IrcLine {
                prefix: Some(prefix.clone()),
                command: "INVITE".to_string(),
                params: vec![c.conn.target().to_string()],
                ..IrcLine::default()
            };
            numeric::push_text(&mut line, &i.channel);
            server_tags(
                &mut line,
                c.conn.caps(),
                account.as_deref(),
                self.now.wall_ms,
            );
            self.send_lines(conn, &[line]);
        }
        let Some(target_nick) = target_nick else {
            return;
        };
        let key = casefold_rfc1459(&i.channel);
        let notify: Vec<(ConnId, IrcLine)> = self
            .conns
            .iter()
            .filter(|(_, c)| {
                c.conn.state == ConnState::Registered
                    && c.conn.caps().has(Cap::InviteNotify)
                    && c.conn.session.is_some_and(|s| s != i.from && s != i.target)
            })
            .filter(|(_, c)| {
                c.conn
                    .shown
                    .as_ref()
                    .and_then(|v| v.channels.get(&key).map(|ch| (v.me, ch)))
                    .is_some_and(|(me, ch)| ch.members.get(&me).is_some_and(|m| m.op))
            })
            .map(|(&id, c)| {
                let mut line = IrcLine {
                    prefix: Some(prefix.clone()),
                    command: "INVITE".to_string(),
                    params: vec![target_nick.clone(), i.channel.clone()],
                    ..IrcLine::default()
                };
                server_tags(
                    &mut line,
                    c.conn.caps(),
                    account.as_deref(),
                    self.now.wall_ms,
                );
                (id, line)
            })
            .collect();
        for (id, line) in notify {
            self.send_lines(id, &[line]);
        }
    }

    /// Adds to `hints` what the `Merge`s among `events` (and those still waiting for their side states) tell
    /// clients: `merge::merge_sides` of their blobs is recomputed for its kills and Net Riders, which the state does
    /// not keep. A Merge whose blobs this node does not hold yet waits (at most [`MAX_PENDING_MERGES`]) for a later
    /// flush; a checkpoint (one side) merges nothing. Returns whether any merge of two or more sides was added: the
    /// flush is then a netjoin burst ([`ServerOutput::ClientSend::burst`]).
    fn merge_hints(&mut self, events: &[Event], hints: &mut Hints) -> bool {
        let mut merges = std::mem::take(&mut self.pending_merges);
        merges.extend(
            events
                .iter()
                .filter(|e| match &e.payload {
                    Payload::Merge { sides } => sides.len() >= 2,
                    _ => false,
                })
                .cloned(),
        );
        let mut burst = false;
        for e in merges {
            let Payload::Merge { sides } = &e.payload else {
                continue;
            };
            let blobs: Option<Vec<SideState>> = sides
                .iter()
                .map(|r| self.node.side_state(&r.hash).cloned())
                .collect();
            let Some(blobs) = blobs else {
                if self.pending_merges.len() >= MAX_PENDING_MERGES {
                    self.pending_merges.remove(0);
                }
                self.pending_merges.push(e);
                continue;
            };
            // At the Merge's stamp, as apply did: G-lines enforced at the merge are its users' quit reasons.
            let outcome = merge_sides_at(&blobs, Some(e.stamp));
            let reasons: BTreeMap<String, String> = self
                .node
                .state()
                .glines
                .iter()
                .map(|(k, g)| (k.clone(), g.reason.clone()))
                .collect();
            hints.add_merge_with_glines(
                &outcome,
                e.stamp.wall_ms,
                &self.cfg.his.servername,
                &reasons,
            );
            burst = true;
        }
        burst
    }

    /// Client-facing names of every server a split quit may name (`HIS_NETSPLIT` off), as of `state`.
    fn split_names(&self, state: &State) -> BTreeMap<ServerId, String> {
        let servers: BTreeSet<ServerId> = self
            .node
            .network()
            .members
            .iter()
            .map(|m| m.id)
            .chain(state.users.values().map(|u| u.owner.server))
            .collect();
        servers
            .into_iter()
            .map(|id| (id, self.server_name_of(id)))
            .collect()
    }

    /// Bring every registered client's view up to date with the state (see the module docs, "in-order views").
    /// `steps`: the events inserted since the last flush as the log applied them, when each was applied in turn at the
    /// end of the log (`StateChanged::in_order`); `events` are the same as shown (`Event::presented`), or more.
    pub(super) fn flush_diffs(&mut self, events: &[Event], steps: Option<Vec<Event>>) {
        let mut out = FlushOut::default();
        match self.view_steps(steps) {
            Some((mut base, steps, starts)) => {
                if steps.is_empty() {
                    self.flush_step(Some(&base), &[], None, &mut out);
                }
                for (i, (event, part)) in steps.into_iter().enumerate() {
                    self.deliver_until(&base, &starts, i, &mut out);
                    apply(&mut base, &event);
                    let shown = event.presented().into_owned();
                    self.flush_step(Some(&base), std::slice::from_ref(&shown), part, &mut out);
                }
                debug_assert!(
                    base == *self.node.state(),
                    "the stepped view base left the node state"
                );
                self.views_base = Some(base);
            }
            None => {
                self.flush_step(None, events, None, &mut out);
                self.views_base = Some(self.node.state().clone());
            }
        }
        self.flush_send(out);
    }

    /// The base to step the views through, the steps (an event, or one op of a P10 batch of several with its index)
    /// and the index of each event's first step, if this flush shows its events one by one: every event since the last
    /// flush was applied in turn at the end of the log, the shown servers are those of the last flush, and no event is
    /// a heal, a split or a burst (`is_net_change`), nor are there more than [`MAX_VIEW_STEPS`]. Else the flush shows
    /// the net change.
    fn view_steps(&mut self, steps: Option<Vec<Event>>) -> Option<(State, Vec<Step>, Vec<usize>)> {
        let steps = steps?;
        let base = self.views_base.as_ref()?;
        if self.views_full
            || !self.pending_merges.is_empty()
            || self.views_visible.as_ref() != Some(self.node.shown())
            || steps.iter().any(|e| is_net_change(base, e))
            || steps.iter().map(step_count).sum::<usize>() > MAX_VIEW_STEPS
        {
            return None;
        }
        let base = self.views_base.take()?;
        let starts = steps
            .iter()
            .scan(0, |next, e| {
                let start = *next;
                *next += step_count(e);
                Some(start)
            })
            .collect();
        Some((base, split_steps(steps), starts))
    }

    /// In a flush that shows its events one by one, about to show step `step`: deliver the queued messages that came
    /// before it (`Queued::step`, an event's index, whose first step `starts` gives), in their order, from `base`, the
    /// state the views were just brought to. Their lines go to `out`, after the steps before. The first message
    /// without a place, and what follows it, is delivered after the views.
    fn deliver_until(&mut self, base: &State, starts: &[usize], step: usize, out: &mut FlushOut) {
        while let Some(q) = self.deliveries.front() {
            let Some(at) = q.step else {
                return;
            };
            if starts.get(at).copied().unwrap_or(usize::MAX) > step {
                return;
            }
            let Some(q) = self.deliveries.pop_front() else {
                return;
            };
            // Sent as one: nothing captured by a labeled command now; `flush_send` sends the lines in their place.
            let window = self.label_window_suspend();
            let mark = self.out.len();
            self.deliver(&q, Some(base));
            self.labels_restore(window);
            let sent: Vec<ServerOutput> = self.out.drain(mark..).collect();
            for o in sent {
                match o {
                    ServerOutput::ClientSend { conn, data, .. } => out.message(conn, data),
                    o => self.out.push(o),
                }
            }
        }
    }

    /// One pass of the view flush over every client: the change from what it was shown to the projection of `base`
    /// (the node state if `None`), explained by `events` (the hints, kills and Hydra ids). `part`: the op's index when
    /// `events` is one op of a P10 batch of several. The lines, kills and ends go to `out`.
    fn flush_step(
        &mut self,
        base: Option<&State>,
        events: &[Event],
        part: Option<u32>,
        out: &mut FlushOut,
    ) {
        let mut hints = Hints::from_events(events);
        out.burst |= self.merge_hints(events, &mut hints);
        let state = base.unwrap_or_else(|| self.node.state());
        {
            // IRCu's `HIS_KILLWHO`: the killer is the HIS server name.
            let killwho = self.cfg.his.killwho;
            let his = self.cfg.his.servername.clone();
            hints.resolve_kills(|by| {
                if killwho {
                    return his.clone();
                }
                state
                    .users
                    .get(&by)
                    .map_or_else(|| his.clone(), |u| u.nick.clone())
            });
        }
        // Users a nick collision removed (a claim in the log, a P10 `NICK`, a merge): IRCu's kill.
        hints.add_nick_kills(state, self.now.wall_ms, &self.cfg.his.servername);
        // Operator kills quit their victims with IRCu's reason; their own clients are closed below.
        let kills: BTreeMap<SessionId, AppliedKill> = applied_kills_in(state, events)
            .into_iter()
            .map(|k| (k.target, k))
            .collect();
        for k in kills.values() {
            let reason = self.kill_quit_reason(k);
            hints.quits.insert(
                k.target,
                ReasonHint {
                    reason,
                    at_ms: k.at_ms,
                },
            );
        }
        // `OPMODE`/`CLEARMODE` come from the server under `HIS_MODEWHO`, else from the operator.
        if self.cfg.his.modewho {
            hints.hide_oper_modes();
        }
        let names = if self.cfg.his.netsplit {
            BTreeMap::new()
        } else {
            self.split_names(state)
        };
        let visible = self.node.shown();
        // C1: narrowed to what the events name unless the state may have changed by more (`view::scope`).
        let nick_kills = state.nick_kills.recorded();
        let full = std::mem::take(&mut self.views_full)
            || self.views_visible.as_ref() != Some(visible)
            || self.views_nick_kills != nick_kills;
        if full {
            self.views_visible = Some(visible.clone());
            self.views_nick_kills = nick_kills;
        }
        let scope = if full { None } else { Scope::of_events(events) };
        let mut narrow = scope.as_ref().map(|s| Narrow::new(state, visible, s));
        let ctx = DiffCtx {
            state,
            visible,
            hints: &hints,
            now_ms: self.now.wall_ms,
            split: if self.cfg.his.netsplit {
                Netsplit::Hidden
            } else {
                Netsplit::Named {
                    local: &self.cfg.server_name,
                    names: &names,
                }
            },
        };
        let actor_server = if self.cfg.his.modewho {
            &self.cfg.his.servername
        } else {
            &self.cfg.server_name
        };
        let topic_server = if self.cfg.his.banwho {
            &self.cfg.his.servername
        } else {
            &self.cfg.server_name
        };
        let held_views = self.hydra_held_views();
        // Message ids on the changes shown to Hydra connections (`hydra::view_ids`).
        let anchors = super::hydra::view_ids::Anchors::of_events(events).with_part(part);
        let render_ids = |lines: &[crate::diff::ClientLine],
                          rctx: &RenderCtx,
                          views: &[&crate::view::ShownView]| {
            let nicks = super::hydra::view_ids::nicks_of(views);
            lines
                .iter()
                .flat_map(|l| {
                    let mut wire = crate::render::render(l, rctx);
                    anchors.tag(&nicks, l, &mut wire);
                    wire
                })
                .collect::<Vec<_>>()
        };
        for (&id, client) in &mut self.conns {
            let hydra_primary = matches!(client.hydra_role(), Some(HydraRole::Primary(_)));
            let ids = client.hydra.is_some() && client.conn.caps().has(Cap::MessageTags);
            if held_views.contains(&id) {
                client.view_held = true;
                continue;
            }
            let was_held = std::mem::take(&mut client.view_held);
            let c = &mut client.conn;
            let (ConnState::Registered, Some(me)) = (c.state, c.session) else {
                continue;
            };
            let narrowed = match (narrow.as_mut(), c.shown.as_ref()) {
                (Some(n), Some(shown)) if c.ghost_since.is_none() && !was_held => n.narrow(shown),
                _ => Narrowed::Full,
            };
            match narrowed {
                Narrowed::Unchanged => {
                    #[cfg(debug_assertions)]
                    if let Some(shown) = &c.shown {
                        let (lines, target) = whole_flush(state, visible, shown, &ctx);
                        debug_assert_eq!((lines, target.as_ref()), (None, Some(shown)));
                    }
                    continue;
                }
                Narrowed::Partial(p) => {
                    #[cfg(debug_assertions)]
                    let whole = c
                        .shown
                        .as_ref()
                        .map(|shown| whole_flush(state, visible, shown, &ctx));
                    let lines = (p.shown != p.target).then(|| diff(&p.shown, &p.target, &ctx));
                    if let Some(lines) = &lines {
                        let rctx = RenderCtx {
                            server_name: &self.cfg.server_name,
                            nick: c.target(),
                            caps: c.caps().enabled(),
                            actor_server,
                            topic_server,
                        };
                        let wire = if ids {
                            render_ids(lines, &rctx, &[&p.shown, &p.target])
                        } else {
                            render_all(lines, &rctx)
                        };
                        out.send(id, wire);
                    }
                    if let Some(shown) = c.shown.as_mut() {
                        p.patch(shown);
                    }
                    #[cfg(debug_assertions)]
                    if let Some((whole_lines, target)) = whole {
                        debug_assert_eq!(lines, whole_lines, "narrowed diff of {me:?}");
                        debug_assert_eq!(c.shown, target, "narrowed view of {me:?}");
                    }
                    continue;
                }
                Narrowed::Full => {}
            }
            let Some(target) = project(state, visible, me) else {
                // Lost a nick collision: closed below, at once (IRCu's KILL), not left frozen.
                if let Some(reason) = hints
                    .kills
                    .get(&me)
                    .filter(|_| !state.users.contains_key(&me))
                {
                    out.kill(id, reason.clone());
                } else if let Some(k) = kills.get(&me).filter(|_| !state.users.contains_key(&me)) {
                    out.oper_kill(id, k.clone());
                } else if (hints.partition.is_some() || !hints.netsplit.is_empty()) && hydra_primary
                {
                    // This side's Partition or Netsplit ended the Hydra session: told at once, not left frozen. (A
                    // Partition keeps every session whose owner is on its side, so this is a
                    // safety net.)
                    out.end(id);
                }
                c.ghost_since.get_or_insert(self.now.mono_ns);
                continue;
            };
            c.ghost_since = None;
            // A first burst (an attach, a resume) shows what the session already had: no ids.
            let ids = ids && c.shown.is_some();
            let shown = c.shown.take().unwrap_or_else(|| bare_view(&target));
            let nick = target.users.get(&me).map(|u| u.nick.clone());
            if let Some(nick) = &nick {
                c.reg.nick = Some(nick.clone());
            }
            if shown != target {
                let lines = diff(&shown, &target, &ctx);
                let rctx = RenderCtx {
                    server_name: &self.cfg.server_name,
                    nick: c.target(),
                    caps: c.caps().enabled(),
                    actor_server,
                    topic_server,
                };
                let wire = if ids {
                    render_ids(&lines, &rctx, &[&shown, &target])
                } else {
                    render_all(&lines, &rctx)
                };
                out.send(id, wire);
            }
            c.shown = Some(target);
        }
    }

    /// Send what the passes of a view flush gathered in `out`, each connection's lines at once, then close the
    /// connections whose sessions were killed and end the Hydra sessions that ended.
    fn flush_send(&mut self, out: FlushOut) {
        let FlushOut {
            sends,
            killed,
            oper_killed,
            ended,
            burst,
        } = out;
        let resuming: BTreeSet<ConnId> = self.resume_batch_conns().into_iter().collect();
        // Messages delivered between the passes to a connection whose view lines go into a labeled response or a
        // resume batch: sent after those, as the messages delivered after the views are.
        let mut late: Vec<(ConnId, Vec<u8>)> = Vec::new();
        for (id, pieces) in sends {
            // A labeled command's capture waiting for this flush, and a resume replay's batch, take these lines.
            let restore = self.label_flush_open(id);
            let batch = resuming.contains(&id) && self.resume_batch_flush_open(id);
            if restore.is_some() || batch {
                let mut lines = Vec::new();
                for piece in pieces {
                    match piece {
                        Piece::View(view) => lines.extend(view),
                        Piece::Message(data) => late.push((id, data)),
                    }
                }
                self.send_lines_as(id, &lines, burst);
            } else {
                for piece in pieces {
                    match piece {
                        Piece::View(view) => self.send_lines_as(id, &view, burst),
                        Piece::Message(data) => self.send_bytes(id, data),
                    }
                }
            }
            if batch {
                self.resume_batch_close(id);
            }
            if let Some(previous) = restore {
                self.labels_restore(previous);
            }
        }
        // A resume whose view burst is empty (no channels) closes its batch too.
        for id in resuming {
            if self.conns.get(&id).is_some_and(|c| c.conn.shown.is_some()) {
                self.resume_batch_close(id);
            }
        }
        // Hydra roles right after the burst: a resumed session's `HYDRA SESSION` is the first line after its batch,
        // before anything else this flush sends the connection (hydra.md "Resume").
        self.hydra_announce();
        self.label_flushed();
        for (id, data) in late {
            self.send_bytes(id, data);
        }
        for (id, reason) in killed {
            self.kill_conn(id, &reason);
        }
        for (id, kill) in oper_killed {
            self.close_killed(id, &kill);
        }
        for id in ended {
            self.hydra_detached(id, DETACHED_SESSION_ENDED);
        }
    }

    /// Send one queued delivery to its recipients as the views are shown now (see the module docs on late joiners).
    /// `at`: the state at the message's place, which the views were just brought to, in a flush that shows its events
    /// one by one; else the node state.
    pub(super) fn deliver(&mut self, q: &Queued, at: Option<&State>) {
        // The sender's prefix as it was at the message's place (its nick before a later `NICK`).
        let renamed;
        let q = match at
            .filter(|_| q.user_prefix)
            .and_then(|state| Some((state, state.users.get(&q.message.from)?)))
            .and_then(|(state, u)| {
                let settings = rules::settings(state);
                user_prefix(&u.nick, &u.ident, &rules::displayed_host(u, &settings))
            }) {
            Some(prefix) if prefix != q.prefix => {
                renamed = Queued {
                    prefix,
                    ..q.clone()
                };
                &renamed
            }
            _ => q,
        };
        let m = &q.message;
        // service-members.md: a broadcast from a service's pseudo-user reaches users only within the
        // service's grant (`wallops` for WALLOPS, `broadcast` for the rest), as every receiver checks alike.
        let server_sourced = m.from == super::border::SERVER_SENDER
            && self
                .node
                .state()
                .network
                .as_ref()
                .is_some_and(|n| n.is_service(m.origin.server));
        // The sender as the state has it, or as it was when the message was released if it is gone since. At the
        // message's place the state has it.
        let state = at.unwrap_or_else(|| self.node.state());
        let stepped = at.is_some();
        let sender = if stepped {
            state.users.get(&m.from).or_else(|| q.departed_sender())
        } else {
            q.departed_sender().or_else(|| state.users.get(&m.from))
        };
        let sender_service = if server_sourced {
            Some(m.origin.server)
        } else {
            sender.and_then(|u| {
                let net = state.network.as_ref()?;
                net.is_service(u.owner.server).then_some(u.owner.server)
            })
        };
        if m.target == MsgTarget::Broadcast
            && let Some(service) = sender_service
        {
            let scope = if m.kind == MsgKind::Wallops {
                ircu3_core::service::Scope::Wallops
            } else {
                ircu3_core::service::Scope::Broadcast
            };
            if service != m.origin.server || !self.service_may(service, scope) {
                self.counters.dropped_deliveries += 1;
                return;
            }
        }
        // WALLOPS/WALLUSERS: this server's `+w` clients (`commands/wallops.rs`).
        if m.target == MsgTarget::Broadcast
            && matches!(m.kind, MsgKind::Wallops | MsgKind::Wallusers)
        {
            crate::commands::wallops::deliver_wall(self, &q.prefix, m.kind, &m.text);
            return;
        }
        // `$mask` (`border::TAG_MASK`): from the P10 side only from the border's origin, as a P10 server source,
        // or a service's; from a mesh user only of an operator, sent by its own server,
        // whose scope covers this server (ircu2 `ms_privmsg`: `'$' == *name && IsOper(sptr)`; `commands/relay.rs`).
        // A tagged broadcast of anyone else reaches nobody.
        if m.target == MsgTarget::Broadcast
            && matches!(m.kind, MsgKind::Privmsg | MsgKind::Notice)
            && let Some(mask) = m.tags.get(super::border::TAG_MASK)
        {
            let by_service = sender_service.is_some_and(|s| s == m.origin.server);
            let me = self.node.origin().server;
            let by_operator = sender.is_some_and(|u| {
                u.owner.server == m.origin.server
                    && rules::oper_authority(state, u)
                        .is_some_and(|a| a.covers(ircu3_core::oper::Target::Server(me)))
            });
            if self.is_from_p10_gateway(m) || by_service || by_operator {
                self.deliver_masked(q, mask);
            } else {
                self.counters.dropped_deliveries += 1;
            }
            return;
        }
        // WALLCHOPS/WALLVOICES go to a channel only (`msg_shape_ok`); WALLOPS/WALLUSERS and the broadcast target are
        // delivered above or reach nobody here.
        let wall = matches!(m.kind, MsgKind::Wallchops | MsgKind::Wallvoices);
        if matches!(m.kind, MsgKind::Wallops | MsgKind::Wallusers)
            || m.target == MsgTarget::Broadcast
        {
            return;
        }
        // IRCu's `sendcmdto_channel_butone`: WALLCHOPS/WALLVOICES are rendered `NOTICE @<#chan> :<@ or +> <text>`.
        let wall_q;
        let q = if wall {
            let marker = if m.kind == MsgKind::Wallchops {
                '@'
            } else {
                '+'
            };
            let mut message = m.clone();
            message.kind = MsgKind::Notice;
            message.text = format!("{marker} {}", m.text);
            wall_q = Queued {
                message,
                prefix: q.prefix.clone(),
                at_release: q.at_release.clone(),
                step: q.step,
                user_prefix: q.user_prefix,
            };
            &wall_q
        } else {
            q
        };
        let at = if wall { "@" } else { "" };
        // `echo-message` (IRCu's `ircd_relay.c`): the sender's own connections with the cap get the message too, its
        // target as the sender named it (the channel, the recipient's nick).
        let echo = |c: &super::Client| {
            c.conn.state == ConnState::Registered
                && c.conn.session == Some(m.from)
                && c.conn.caps().has(Cap::EchoMessage)
        };
        // A member of this server that a later event of the node call that released the message removed from the
        // channel (a `KICK`) or whose status it changed gets the message as it was a member then (at the message's
        // place, the state has its membership then).
        let members_then = q
            .at_release
            .as_ref()
            .filter(|_| !stepped)
            .and_then(|a| a.members.as_ref());
        // (conn, the target as that client names it, an echo)
        let mut recipients: Vec<(ConnId, String, bool)> = match &m.target {
            MsgTarget::Channel(key) => self
                .conns
                .iter()
                .filter(|(_, c)| {
                    c.conn.state == ConnState::Registered && c.conn.session != Some(m.from)
                })
                .filter_map(|(&id, c)| {
                    let to = c.conn.session?;
                    let shown = c.conn.shown.as_ref().and_then(|v| v.channels.get(key));
                    let name = match members_then.and_then(|then| then.get(&to)) {
                        Some(&then) => {
                            if !member_recipient(state, m.kind, to, then) {
                                return None;
                            }
                            shown
                                .map(|s| s.name.clone())
                                .or_else(|| state.channels.get(key).map(|ch| ch.name.clone()))
                                .unwrap_or_else(|| key.clone())
                        }
                        None => {
                            if !channel_recipient(state, m.kind, key, to) {
                                return None;
                            }
                            shown?.name.clone()
                        }
                    };
                    Some((id, format!("{at}{name}"), false))
                })
                .collect(),
            MsgTarget::User(sid) | MsgTarget::Directed { user: sid, .. } => self
                .by_session
                .get(sid)
                .and_then(|id| Some((*id, self.conns.get(id)?)))
                .filter(|(_, c)| c.conn.state == ConnState::Registered)
                .filter(|_| private_recipient_from(state, m.kind, m.from, sender, *sid))
                .map(|(id, c)| (id, c.conn.target().to_string(), false))
                .into_iter()
                .collect(),
            MsgTarget::Broadcast => Vec::new(),
        };
        let echo_target = match &m.target {
            MsgTarget::Channel(key) => state.channels.get(key).map(|c| format!("{at}{}", c.name)),
            MsgTarget::User(sid) => state.users.get(sid).map(|u| u.nick.clone()),
            // ircu2's `relay_directed_message` echoes the target as written (`X@channels.undernet.org`).
            MsgTarget::Directed { name, .. } => Some(name.clone()),
            MsgTarget::Broadcast => None,
        };
        if let Some(target) = echo_target {
            recipients.extend(
                self.conns
                    .iter()
                    .filter(|(_, c)| echo(c))
                    .map(|(&id, _)| (id, target.clone(), true)),
            );
        }
        let account = sender.and_then(|u| u.account.clone());
        // IRCv3 bot mode: the `bot` tag on a bot's messages, while the network has the feature.
        let bot = rules::features(state).bot_mode && sender.is_some_and(|u| u.bot);
        let m = &q.message;
        for (id, target, echoed) in recipients {
            let Some(c) = self.conns.get(&id) else {
                continue;
            };
            let caps = c.conn.caps().enabled();
            if m.kind == MsgKind::Tagmsg && !caps.contains(Cap::MessageTags) {
                continue;
            }
            let line = delivery_line(q, &target, caps, account.as_deref(), bot, true);
            let bytes = match line.format() {
                Ok(b) => Ok(b),
                // Malformed client tags from a peer: deliver without them.
                Err(_) => delivery_line(q, &target, caps, account.as_deref(), bot, false).format(),
            };
            match bytes {
                Ok(data) => {
                    self.send_bytes(id, data);
                    // IRCu `add_target`: replying to the sender costs the recipient no free target.
                    if matches!(m.target, MsgTarget::User(_))
                        && !echoed
                        && m.from != super::border::SERVER_SENDER
                    {
                        self.add_target(id, m.from);
                    }
                }
                Err(_) => self.counters.dropped_deliveries += 1,
            }
        }
    }

    /// A `$mask` broadcast to this server's matching clients, the mask as written as its target. The sender's own
    /// connections with `echo-message` get it once, as the echo (`relay_masked_message`), whether they match or not.
    fn deliver_masked(&mut self, q: &Queued, mask: &str) {
        let from = q.message.from;
        let account = q
            .departed_sender()
            .or_else(|| self.node.state().users.get(&from))
            .and_then(|u| u.account.clone());
        let echo = |c: &super::Client| {
            c.conn.state == ConnState::Registered
                && c.conn.session == Some(from)
                && c.conn.caps().has(Cap::EchoMessage)
        };
        let mut recipients: Vec<ConnId> = self
            .mask_recipients(mask)
            .into_iter()
            .filter(|id| !self.conns.get(id).is_some_and(echo))
            .collect();
        recipients.extend(
            self.conns
                .iter()
                .filter(|(_, c)| echo(c))
                .map(|(&id, _)| id),
        );
        for id in recipients {
            let Some(c) = self.conns.get(&id) else {
                continue;
            };
            let caps = c.conn.caps().enabled();
            match delivery_line(q, mask, caps, account.as_deref(), false, false).format() {
                Ok(data) => self.send_bytes(id, data),
                Err(_) => self.counters.dropped_deliveries += 1,
            }
        }
    }

    pub(super) fn send_lines(&mut self, conn: ConnId, lines: &[IrcLine]) {
        self.send_lines_as(conn, lines, false);
    }

    /// [`Server::send_lines`]; `burst` marks a net merge's flush ([`ServerOutput::ClientSend::burst`]). Lines for a
    /// connection whose labeled command is being answered go into its capture; lines of a resume replay carry its
    /// batch tag (`server/label.rs`).
    fn send_lines_as(&mut self, conn: ConnId, lines: &[IrcLine], burst: bool) {
        if lines.is_empty() {
            return;
        }
        let batch = self.label_batch_scope(conn).map(str::to_string);
        let mut formatted = Vec::with_capacity(lines.len());
        for line in lines {
            let result = match &batch {
                Some(r) => {
                    let mut line = line.clone();
                    line.tags.insert("batch".to_string(), Some(r.clone()));
                    line.format()
                }
                None => line.format(),
            };
            match result {
                Ok(bytes) => formatted.push(bytes),
                Err(_) => self.counters.dropped_lines += 1,
            }
        }
        if formatted.is_empty() || self.label_capture(conn, &formatted) {
            return;
        }
        self.out.push(ServerOutput::ClientSend {
            conn,
            data: formatted.concat(),
            burst,
        });
    }

    /// One formatted line to `conn`, through a labeled command's capture like [`Server::send_lines`].
    pub(super) fn send_bytes(&mut self, conn: ConnId, data: Vec<u8>) {
        if self.label_capture(conn, std::slice::from_ref(&data)) {
            return;
        }
        self.out.push(ServerOutput::ClientSend {
            conn,
            data,
            burst: false,
        });
    }

    /// The session of `conn` lost a nick collision (ircu2 `m_nick.c` 488-497): `436`, then
    /// `ERROR :Closing Link: <nick> by <servername> (<reason>)`, and the connection closes. The session is already gone
    /// from the state: nothing to quit. The killer is `&me` (`m_nick.c` 495), which `exit_client` names as itself:
    /// `cli_name(IsServer(killer) ? &his : killer)` (`s_misc.c` 433-435) takes the HIS name only for another server
    /// (`IsServer` is `STAT_SERVER`, `client.h` 566; `&me` is `STAT_ME`, `ircd.c` 779). The reason keeps the HIS name
    /// (`Killed (<HIS servername> (…))`, `m_nick.c` 495-496).
    pub(super) fn kill_conn(&mut self, conn: ConnId, reason: &str) {
        let Some(client) = self.conns.get(&conn) else {
            return;
        };
        let nick = client.conn.target().to_string();
        let server = &self.cfg.server_name;
        let mut error = IrcLine {
            command: "ERROR".to_string(),
            ..IrcLine::default()
        };
        numeric::push_text(
            &mut error,
            &format!("Closing Link: {nick} by {server} ({reason})"),
        );
        let lines = [numeric::err_nickcollision(server, &nick, &nick), error];
        self.send_lines(conn, &lines);
        self.drop_conn(conn, reason, Some(reason));
    }
}

/// Whether a flush may run now.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Gate {
    Flush,
    Defer,
}

/// Settling deferral: defer while `settling`, but not longer than `max_defer_ns` since deferral started.
pub(crate) fn flush_gate(
    settling: bool,
    since: &mut Option<u64>,
    now: u64,
    max_defer_ns: u64,
) -> Gate {
    if !settling {
        *since = None;
        return Gate::Flush;
    }
    let start = *since.get_or_insert(now);
    if now.saturating_sub(start) >= max_defer_ns {
        Gate::Flush
    } else {
        Gate::Defer
    }
}

/// One step of a view flush (or of the P10 border's outbound) that shows its events one by one: an event as applied,
/// and the index of its op when it is one op of a P10 batch of several.
pub(super) type Step = (Event, Option<u32>);

/// `events` as steps: each event, a P10 batch of several ops split into one step per op (apply applies a batch's ops
/// one after another with the same event context, so the result is the same).
pub(super) fn split_steps(events: Vec<Event>) -> Vec<Step> {
    let mut split = Vec::with_capacity(events.len());
    for e in events {
        match &e.payload {
            Payload::P10Ops { ops } if ops.len() > 1 => {
                for (i, op) in ops.iter().enumerate() {
                    let one = Event {
                        payload: Payload::P10Ops {
                            ops: vec![op.clone()],
                        },
                        ..e.clone()
                    };
                    split.push((one, u32::try_from(i).ok()));
                }
            }
            _ => split.push((e, None)),
        }
    }
    split
}

/// What a connection is sent by one view flush, in order.
enum Piece {
    /// View lines of the flush's passes.
    View(Vec<IrcLine>),
    /// A delivered message's formatted line, delivered between two passes ([`Server::deliver_until`]).
    Message(Vec<u8>),
}

/// What the passes of one view flush gathered for [`Server::flush_send`].
#[derive(Default)]
struct FlushOut {
    /// Each connection's lines, in the order the passes and the deliveries between them made them.
    sends: BTreeMap<ConnId, Vec<Piece>>,
    /// Connections whose session lost a nick collision, with the kill reason.
    killed: Vec<(ConnId, String)>,
    /// Connections whose session an operator (or a server) killed.
    oper_killed: Vec<(ConnId, AppliedKill)>,
    /// Hydra primaries whose session this side's `Partition` or `Netsplit` ended.
    ended: Vec<ConnId>,
    /// The flush carries a net merge ([`ServerOutput::ClientSend::burst`]).
    burst: bool,
}

impl FlushOut {
    fn send(&mut self, conn: ConnId, lines: Vec<IrcLine>) {
        let pieces = self.sends.entry(conn).or_default();
        match pieces.last_mut() {
            Some(Piece::View(view)) => view.extend(lines),
            _ => pieces.push(Piece::View(lines)),
        }
    }

    fn message(&mut self, conn: ConnId, data: Vec<u8>) {
        self.sends
            .entry(conn)
            .or_default()
            .push(Piece::Message(data));
    }

    fn kill(&mut self, conn: ConnId, reason: String) {
        if !self.closes(conn) {
            self.killed.push((conn, reason));
        }
    }

    fn oper_kill(&mut self, conn: ConnId, kill: AppliedKill) {
        if !self.closes(conn) {
            self.oper_killed.push((conn, kill));
        }
    }

    fn end(&mut self, conn: ConnId) {
        if !self.closes(conn) {
            self.ended.push(conn);
        }
    }

    /// An earlier pass already closes or ends `conn`.
    fn closes(&self, conn: ConnId) -> bool {
        self.killed.iter().any(|(c, _)| *c == conn)
            || self.oper_killed.iter().any(|(c, _)| *c == conn)
            || self.ended.contains(&conn)
    }
}

/// The steps `e` takes in a view flush that shows its events one by one: one per op of a P10 batch, else one.
pub(super) fn step_count(e: &Event) -> usize {
    match &e.payload {
        Payload::P10Ops { ops } => ops.len().max(1),
        _ => 1,
    }
}

/// Whether `e`, applied to `base`, is a change a view flush shows as a whole (as IRCu shows a netjoin or a burst), not
/// step by step: a heal (`Merge`), a split (`Partition`, `Netsplit`), and a P10 server's link, burst, end of burst or
/// split, or any P10 batch while a P10 server is still bursting (ircu2 `IsBurst`).
pub(super) fn is_net_change(base: &State, e: &Event) -> bool {
    match &e.payload {
        Payload::Merge { .. } | Payload::Partition { .. } | Payload::Netsplit { .. } => true,
        Payload::P10Ops { ops } => {
            base.p10.servers.values().any(|s| s.bursting)
                || ops.iter().any(|op| {
                    matches!(
                        op,
                        P10Op::Server { .. }
                            | P10Op::Squit { .. }
                            | P10Op::EndOfBurst { .. }
                            | P10Op::Burst { .. }
                    )
                })
        }
        _ => false,
    }
}

/// A view showing only the client itself: the starting point when nothing was shown yet.
fn bare_view(target: &ShownView) -> ShownView {
    ShownView {
        me: target.me,
        users: target
            .users
            .get(&target.me)
            .map(|u| BTreeMap::from([(target.me, u.clone())]))
            .unwrap_or_default(),
        channels: BTreeMap::new(),
    }
}

/// IRCu's `CLIENTTAGDENY` (`FEAT_CLIENTTAGDENY`, default `*`, as `005` advertises): the client-only (`+`) tags relayed.
/// A comma-separated list: `*` denies every one, then `-<name>` entries allow names back; without `*` the names listed
/// are denied (ircu2 `msg_tag.c` `clienttagdeny_rebuild`).
pub const CLIENTTAGDENY: &str = "*";

/// Whether the client-only tag `key` may be relayed under the deny list `deny` (ircu2's `msg_tag_client_allowed`).
pub fn client_tag_allowed(deny: &str, key: &str) -> bool {
    let Some(name) = key.strip_prefix('+').filter(|n| !n.is_empty()) else {
        return false;
    };
    // A vendor prefix is matched as given (ircu2's `clienttag_lookup_name` only strips the `+`).
    let mut deny_all = false;
    let mut names: Vec<&str> = Vec::new();
    for entry in deny.split(',').map(str::trim).filter(|e| !e.is_empty()) {
        if entry == "*" {
            deny_all = true;
        } else if let Some(n) = entry.strip_prefix('-') {
            if deny_all {
                names.push(n.trim_start_matches('+'));
            }
        } else if !deny_all {
            names.push(entry.trim_start_matches('+'));
        }
    }
    let listed = names.iter().any(|n| n.eq_ignore_ascii_case(name));
    if deny_all { listed } else { !listed }
}

/// Tags of a server-built line from a user to one client: `time` with `server-time`, `account` with `account-tag` or
/// `message-tags` when the sender is logged in (IRCu's `msg_tag_format`).
fn server_tags(
    line: &mut IrcLine,
    caps: &crate::caps::CapNegotiator,
    account: Option<&str>,
    now_ms: u64,
) {
    if caps.has(Cap::ServerTime) {
        line.tags
            .insert("time".to_string(), Some(iso8601_ms(now_ms)));
    }
    if let Some(a) = account.filter(|a| {
        (caps.has(Cap::AccountTag) || caps.has(Cap::MessageTags)) && crate::render::is_token(a)
    }) {
        line.tags.insert("account".to_string(), Some(a.to_string()));
    }
}

/// Whether the member `to` of the channel `key` gets a channel message of `kind`, by the state (ircu2 `send.c`
/// `sendcmdto_channel_butone` 997-1006): it skips deaf users (`+d`, `SKIP_DEAF`), and WALLCHOPS goes to channel
/// operators only (`SKIP_NONOPS`), WALLVOICES to operators and voiced members (`SKIP_NONVOICES`). The sender and the
/// view are checked by the caller.
pub(crate) fn channel_recipient(state: &State, kind: MsgKind, key: &str, to: SessionId) -> bool {
    if state.users.get(&to).is_some_and(|u| u.umodes.deaf) {
        return false;
    }
    let member = || {
        state
            .channels
            .get(key)
            .and_then(|c| c.members.get(&to))
            .copied()
    };
    match kind {
        MsgKind::Wallchops => member().is_some_and(|m| m.op),
        MsgKind::Wallvoices => member().is_some_and(|m| m.op || m.voice),
        _ => true,
    }
}

/// [`channel_recipient`] for `to` with the status `member` it had in the channel when the message was released.
fn member_recipient(state: &State, kind: MsgKind, to: SessionId, member: Membership) -> bool {
    if state.users.get(&to).is_some_and(|u| u.umodes.deaf) {
        return false;
    }
    match kind {
        MsgKind::Wallchops => member.op,
        MsgKind::Wallvoices => member.op || member.voice,
        _ => true,
    }
}

/// Whether the target `to` gets a private message of `kind` from `from`, checked again at the target's server
/// (ircu2 `ircd_relay.c` `server_relay_private_message`/`_notice`/`_tagmsg`): it is dropped when `to` has `+R`
/// and `from` no account (not for TAGMSG), when `to` silences `from` (`is_silenced`), or when `to` has `+c` and
/// shares no channel with `from` (`commonchans_drop`).
#[cfg(test)]
pub(crate) fn private_recipient(
    state: &State,
    kind: MsgKind,
    from: SessionId,
    to: SessionId,
) -> bool {
    private_recipient_from(state, kind, from, state.users.get(&from), to)
}

/// [`private_recipient`] for the sender `source`: the state's user `from`, or the one a later event removed, as it
/// was when its message was released. Of such a departed sender, `+c` counts the channels it was on then.
pub(crate) fn private_recipient_from(
    state: &State,
    kind: MsgKind,
    from: SessionId,
    source: Option<&User>,
    to: SessionId,
) -> bool {
    let (Some(source), Some(dest)) = (source, state.users.get(&to)) else {
        return true;
    };
    let common_chans_drop = if state.users.contains_key(&from) {
        rules::common_chans_drop(state, from, to)
    } else {
        departed_common_chans_drop(source, from, dest, to)
    };
    !((kind != MsgKind::Tagmsg && rules::blocks_unauth(from, source, to, dest))
        || rules::is_silenced(source, dest, &rules::settings(state))
        || common_chans_drop)
}

/// `rules::common_chans_drop` for a sender no longer in the state: the channels it was on when its message was
/// released (whether its join was delayed there is not kept: any shared channel counts).
fn departed_common_chans_drop(
    source: &User,
    source_id: SessionId,
    dest: &User,
    dest_id: SessionId,
) -> bool {
    dest.umodes.common_chans
        && source_id != dest_id
        && !source.umodes.chserv
        && source.oper.is_none()
        && source.channels.is_disjoint(&dest.channels)
}

/// The wire line of a delivery to one client with `caps`, from a sender logged in as `account`; `bot`: the sender is
/// a bot (IRCv3 bot mode: the valueless `bot` tag, "only sent to users who have requested the `message-tags`
/// capability").
fn delivery_line(
    q: &Queued,
    target: &str,
    caps: crate::caps::CapSet,
    account: Option<&str>,
    bot: bool,
    client_tags: bool,
) -> IrcLine {
    let tags_cap = caps.contains(Cap::MessageTags);
    let time_cap = caps.contains(Cap::ServerTime);
    let m = &q.message;
    let command = match m.kind {
        MsgKind::Privmsg => "PRIVMSG",
        MsgKind::Notice => "NOTICE",
        MsgKind::Tagmsg => "TAGMSG",
        // Rendered as NOTICEs by `deliver`; renders WALLOPS/WALLUSERS itself.
        MsgKind::Wallchops => "WALLCHOPS",
        MsgKind::Wallvoices => "WALLVOICES",
        MsgKind::Wallops => "WALLOPS",
        MsgKind::Wallusers => "WALLUSERS",
    };
    let mut line = IrcLine {
        prefix: Some(q.prefix.clone()),
        command: command.to_string(),
        params: vec![target.to_string()],
        trailing: Trailing::Auto,
        ..IrcLine::default()
    };
    if let Some(a) = account
        .filter(|a| (tags_cap || caps.contains(Cap::AccountTag)) && crate::render::is_token(a))
    {
        line.tags.insert("account".to_string(), Some(a.to_string()));
    }
    if tags_cap {
        if bot {
            line.tags.insert("bot".to_string(), None);
        }
        line.tags.insert("msgid".to_string(), Some(m.msgid()));
        if client_tags {
            for (k, v) in m
                .tags
                .iter()
                .filter(|(k, _)| client_tag_allowed(CLIENTTAGDENY, k))
            {
                let v = (!v.is_empty()).then(|| v.clone());
                line.tags.insert(k.clone(), v);
            }
        }
    }
    if time_cap {
        line.tags
            .insert("time".to_string(), Some(iso8601_ms(m.stamp.wall_ms)));
    }
    if m.kind != MsgKind::Tagmsg {
        numeric::push_text(&mut line, &m.text);
    }
    line
}

/// Merge adjacent sends to the same connection.
pub(super) fn coalesce(out: Vec<ServerOutput>) -> Vec<ServerOutput> {
    let mut merged: Vec<ServerOutput> = Vec::with_capacity(out.len());
    for o in out {
        if let (
            Some(ServerOutput::ClientSend {
                conn: prev,
                data,
                burst: prev_burst,
            }),
            ServerOutput::ClientSend {
                conn,
                data: more,
                burst,
            },
        ) = (merged.last_mut(), &o)
            && prev == conn
            && prev_burst == burst
        {
            data.extend_from_slice(more);
            continue;
        }
        merged.push(o);
    }
    merged
}

/// Debug builds: the whole flush of the client shown `shown` (its lines, if its view changed, and its projection),
/// which every narrowed flush must equal.
#[cfg(debug_assertions)]
fn whole_flush(
    state: &State,
    visible: &BTreeSet<ServerId>,
    shown: &ShownView,
    ctx: &DiffCtx,
) -> (Option<Vec<crate::diff::ClientLine>>, Option<ShownView>) {
    let target = project(state, visible, shown.me);
    let lines = target
        .as_ref()
        .filter(|t| *t != shown)
        .map(|t| diff(shown, t, ctx));
    (lines, target)
}

#[cfg(test)]
mod tests;
