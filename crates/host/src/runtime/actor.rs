//! The actor's loop: commands in, server outputs carried out (links, clients, timers, node requests), and the
//! actor's view of each connection ([`LinkEntry`]).

use std::sync::atomic::Ordering;

use ircu3_core::ids::{OriginId, ServerId};
use ircu3_core::netconfig;
use ircu3_irc::sasl::AuthResult;
use ircu3_irc::server::{ConnId, ServerInput, ServerOutput, ServerTimer};
#[cfg(feature = "test-control")]
use ircu3_node::config::NetworkConfig;
use ircu3_node::io::{Input, LinkId, Output, RequestId};
use tokio::sync::{mpsc, oneshot};
use tracing::{debug, info, warn};

use super::{
    Actor, ActorExit, Command, ConnSide, FreezeError, FrozenActor, InjectOutcome, LinkCtl,
    LinkEntry, LinkPorts, MeshLink, NetworkHead, OperControl, PendingInject, REASON_MAX_SENDQ,
    Timers, host_request, wait_shutdown,
};
#[cfg(feature = "test-control")]
use super::{DroppedLink, REASON_DROPPED};
#[cfg(feature = "test-control")]
use crate::trace::Direction;

impl LinkEntry {
    pub(super) fn new(ports: LinkPorts) -> LinkEntry {
        LinkEntry {
            writer: Some(ports.writer),
            queued: ports.queued,
            ctl: Some(ports.ctl),
            parked: None,
            burst_grace: false,
            ws: None,
        }
    }

    /// [`LinkEntry::enqueue`] for a client with SendQ `max_sendq`. A net merge's burst
    /// (`ServerOutput::ClientSend::burst`, split-semantics.md §4) may fill the queue up to twice
    /// `max_sendq`, and so may whatever follows it until the queue is back at or under
    /// `max_sendq`.
    pub(super) fn enqueue_client(
        &mut self,
        data: Vec<u8>,
        max_sendq: usize,
        burst: bool,
    ) -> Result<(), usize> {
        if self.queued.load(Ordering::Relaxed) <= max_sendq {
            self.burst_grace = false;
        }
        self.burst_grace |= burst;
        let limit = if self.burst_grace {
            max_sendq.saturating_mul(2)
        } else {
            max_sendq
        };
        self.enqueue(data, limit)
    }

    /// `Close` or `Abort` (a parked connection: `Abort` closes it, `Close` waits for the
    /// successor, which flushes and closes).
    pub(super) fn signal(&mut self, ctl: LinkCtl) {
        if self.parked.is_some() {
            if matches!(ctl, LinkCtl::Abort) {
                self.parked = None;
            }
            return;
        }
        if let Some(tx) = &self.ctl {
            let _ = tx.send(ctl);
        }
    }

    /// Hands `data` to the task unless that would queue more than `limit` bytes; on overflow
    /// nothing is queued and the bytes already queued are returned. A closed entry (no writer)
    /// silently drops `data`. A parked connection takes everything (its successor applies the
    /// limit).
    pub(super) fn enqueue(&mut self, data: Vec<u8>, limit: usize) -> Result<(), usize> {
        let Some(writer) = &self.writer else {
            return Ok(());
        };
        if let Some(parked) = &mut self.parked {
            parked.queued.fetch_add(data.len(), Ordering::Relaxed);
            parked.unsent.extend_from_slice(&data);
            return Ok(());
        }
        let queued = self.queued.load(Ordering::Relaxed);
        if queued.saturating_add(data.len()) > limit {
            return Err(queued);
        }
        self.queued.fetch_add(data.len(), Ordering::Relaxed);
        // A closed channel means the task is ending; it reports the connection down.
        let _ = writer.send(data);
        Ok(())
    }
}

/// The member name of `id` in `net`, or `#<id>` for a server that is no member.
#[cfg(feature = "test-control")]
fn peer_name(net: &NetworkConfig, id: ServerId) -> String {
    net.member_by_id(id)
        .map_or_else(|| format!("#{}", id.0), |m| m.name.clone())
}

impl Actor {
    pub(super) async fn run(
        mut self,
        mut timers: Timers<ServerTimer>,
        mut rx: mpsc::Receiver<Command>,
    ) -> ActorExit {
        let mut shutdown = self.shutdown.clone();
        loop {
            while self.auth_tasks.try_join_next().is_some() {}
            while self.resumed.try_join_next().is_some() {}
            let cmd = tokio::select! {
                () = wait_shutdown(&mut shutdown) => break,
                cmd = rx.recv() => match cmd {
                    Some(cmd) => cmd,
                    None => break,
                },
                timer = timers.expired() => {
                    let input = match timer {
                        ServerTimer::Node(timer) => ServerInput::Node(Input::TimerFired { timer }),
                        ServerTimer::Sweep => ServerInput::Sweep,
                    };
                    self.feed(input, &mut timers);
                    continue;
                }
            };
            let Command::Freeze { deadline, reply } = cmd else {
                self.on_command(cmd, &mut timers);
                continue;
            };
            match self.park_all(deadline).await {
                Ok(()) => {
                    if reply.send(Ok(())).is_ok() {
                        let frozen = FrozenActor {
                            actor: self,
                            timers,
                            rx,
                        };
                        return ActorExit::Frozen(Box::new(frozen));
                    }
                    // Nobody waits for the frozen state: carry on.
                    self.resume_parked();
                }
                Err(e) => {
                    let _ = reply.send(Err(e));
                }
            }
        }
        // Tasks the actor started report their end over `rx`: do not block them.
        drop(rx);
        // Every link the node still knows about goes down with the actor.
        let open: Vec<LinkId> = self.links.keys().copied().collect();
        for link in open {
            if let Some(mut entry) = self.links.remove(&link) {
                entry.io.signal(LinkCtl::Abort);
                #[cfg(feature = "test-control")]
                self.tracer.link_down(link, "shutdown");
                self.counts.down.fetch_add(1, Ordering::Relaxed);
                let input = ServerInput::Node(Input::LinkDown { link });
                let _ = self.server.handle(self.clock.now(), input);
            }
        }
        // So does every P10 link.
        let open: Vec<_> = self.p10.links.keys().copied().collect();
        for link in open {
            if let Some(mut conn) = self.p10.links.remove(&link) {
                conn.io.signal(LinkCtl::Abort);
                let reason = "shutdown".to_string();
                let input =
                    ServerInput::P10(ircu3_irc::p10link::P10Input::LinkDown { link, reason });
                let _ = self.server.handle(self.clock.now(), input);
            }
        }
        // Client tasks see their writer and control channel close and say goodbye on their own.
        self.clients.clear();
        self.auth_tasks.abort_all();
        while self.resumed.join_next().await.is_some() {}
        debug!("actor stopped");
        ActorExit::Stopped
    }

    pub(super) fn on_command(&mut self, cmd: Command, timers: &mut Timers<ServerTimer>) {
        match cmd {
            Command::LinkUp {
                peer,
                ends,
                ports,
                reply,
            } => {
                if !self.keep_crossed_dial(peer, ends.side) {
                    info!(
                        peer = peer.0,
                        dir = ends.side.as_str(),
                        remote = %ends.remote,
                        "duplicate link refused: the link the lower id dialled stays"
                    );
                    // Dropping `reply` ends the link task, which closes the connection.
                    return;
                }
                let link = LinkId(self.next_link);
                self.next_link += 1;
                if reply.send(link).is_err() {
                    return;
                }
                let mesh = MeshLink {
                    io: LinkEntry::new(ports),
                    peer,
                    closing: None,
                    ends: ends.clone(),
                };
                self.links.insert(link, mesh);
                info!(
                    link = link.0,
                    peer = peer.0,
                    dir = ends.side.as_str(),
                    remote = %ends.remote,
                    "link up"
                );
                #[cfg(feature = "test-control")]
                {
                    let name = peer_name(&self.network.borrow(), peer);
                    self.tracer.link_up(link, name, &ends);
                }
                self.counts.up.fetch_add(1, Ordering::Relaxed);
                self.feed_node(Input::LinkUp { link, peer }, timers);
            }
            Command::Linked { peer, reply } => {
                let up = self
                    .links
                    .values()
                    .any(|m| m.peer == peer && m.io.writer.is_some());
                let _ = reply.send(up);
            }
            Command::DialFailed { peer, step, error } => {
                self.feed_node(Input::DialFailed { peer, step, error }, timers);
            }
            Command::DialCleared { peer } => {
                self.feed_node(Input::DialCleared { peer }, timers);
            }
            Command::Goodbye { reply } => {
                self.feed_node(Input::Shutdown, timers);
                // Each link flushes what is queued (the goodbye last) and closes; the node learns of each from its
                // task as usual.
                for entry in self.links.values_mut() {
                    entry.io.writer = None;
                    entry.closing = Some("closed by node: shutdown".into());
                    entry.io.signal(LinkCtl::Close);
                }
                let _ = reply.send(());
            }
            Command::LinkDown { link, reason } => {
                // Already reported if the actor killed the link itself.
                if let Some(entry) = self.links.remove(&link) {
                    let reason = entry.closing.unwrap_or(reason);
                    info!(link = link.0, %reason, "link down");
                    self.link_down(link, &reason, timers);
                }
            }
            #[cfg(feature = "test-control")]
            Command::DropLinks { peer, reply } => {
                let mut dropped = Vec::new();
                for (link, entry) in &mut self.links {
                    // A link already closing goes down by itself.
                    if entry.io.writer.is_none() {
                        continue;
                    }
                    let name = peer_name(&self.network.borrow(), entry.peer);
                    if peer.as_ref().is_some_and(|p| *p != name) {
                        continue;
                    }
                    info!(link = link.0, peer = %name, "dropping link (test control)");
                    entry.io.writer = None;
                    entry.closing = Some(REASON_DROPPED.into());
                    entry.io.signal(LinkCtl::Abort);
                    dropped.push(DroppedLink {
                        link: link.0,
                        peer: name,
                    });
                }
                let _ = reply.send(dropped);
            }
            Command::Bytes { link, data } => {
                // Bytes still in flight from a link the node closed are dropped.
                if self.links.get(&link).is_some_and(|e| e.io.writer.is_some()) {
                    #[cfg(feature = "test-control")]
                    self.tracer.observe(link, Direction::Received, &data);
                    self.feed_node(Input::Bytes { link, data }, timers);
                }
            }
            Command::Inject { op, reply, created } => {
                let request = self.pending_request(reply, created);
                self.feed_node(Input::Inject { request, op }, timers);
            }
            Command::ProposeNetwork {
                config,
                signature,
                expect_head,
                reply,
                created,
            } => {
                let request = self.pending_request(reply, created);
                let input = Input::ProposeNetworkConfig {
                    request,
                    config: *config,
                    signature,
                    expect_head,
                };
                self.feed_node(input, timers);
            }
            Command::Snapshot { reply } => {
                let _ = reply.send(self.server.node().snapshot());
            }
            Command::Overview { lists, reply } => {
                let _ = reply.send(self.server.node().overview(lists));
            }
            Command::Lookup { query, reply } => {
                let node = self.server.node();
                let cfg = node.config();
                let answer = crate::admin::lookup::answer(
                    node.state(),
                    cfg.server_id,
                    &cfg.server_name,
                    &query,
                );
                let _ = reply.send(answer);
            }
            Command::NetworkChain { reply } => {
                let _ = reply.send(self.server.node().state().network_chain.clone());
            }
            Command::NetworkHead { reply } => {
                let state = self.server.node().state();
                let head = netconfig::chain_head_id(&state.network_chain)
                    .zip(state.network.clone())
                    .map(|(head, config)| NetworkHead { head, config });
                let _ = reply.send(head);
            }
            Command::Audit { since, reply } => {
                let _ = reply.send(self.server.node().audit(since));
            }
            Command::Reconfigure { mut cfg, motd_only } => {
                info!(motd_only, "rehash: client-facing settings reloaded");
                cfg.flood.max_clients = self.client_limits.max_clients;
                self.feed(ServerInput::Reconfigure { cfg, motd_only }, timers);
            }
            Command::ClientAdmit { conn, ip, reply } => {
                self.feed(ServerInput::ClientAdmit { conn, ip }, timers);
                let admitted = self.server.is_admitted(conn);
                if !admitted {
                    debug!(conn = conn.0, %ip, "client throttled at accept");
                }
                // The connection is gone already (shutdown): it does not stay counted.
                if reply.send(admitted).is_err() && admitted {
                    self.feed(ServerInput::ClientAbandoned { conn }, timers);
                }
            }
            Command::ClientAbandoned { conn } => {
                self.feed(ServerInput::ClientAbandoned { conn }, timers);
            }
            Command::ClientUp {
                conn,
                peer,
                ports,
                ws,
            } => {
                debug!(conn = conn.0, ip = %peer.ip, tls = peer.tls, ?ws, "client connected");
                let mut entry = LinkEntry::new(ports);
                entry.ws = ws.map(crate::ws::Codec::new);
                self.clients.insert(conn, entry);
                self.feed(ServerInput::ClientOpen { conn, peer }, timers);
            }
            Command::ClientBytes { conn, data } => self.client_bytes(conn, data, timers),
            Command::ClientDown { conn } => {
                // Already reported if the actor dropped the client itself.
                if self.clients.remove(&conn).is_some() {
                    debug!(conn = conn.0, "client disconnected");
                    self.cancel_auth(conn);
                    self.cancel_lookup(conn);
                    self.cancel_webirc(conn);
                    self.cancel_oper(conn);
                    self.feed(ServerInput::ClientClosed { conn }, timers);
                }
            }
            Command::AuthDone {
                conn,
                attempt,
                result,
            } => {
                if self
                    .auth_inflight
                    .get(&conn)
                    .is_some_and(|a| a.attempt == attempt)
                {
                    self.auth_inflight.remove(&conn);
                }
                // The connection treats such an answer as a failure (`904`); the log says why (IRCu's account rules, ircu2's
                // iauth refuses an account longer than ACCOUNTLEN, `s_auth.c` 2363-2366).
                if let AuthResult::Success { account, .. } = &result
                    && !ircu3_irc::conn::valid_account(account)
                {
                    warn!(
                        conn = conn.0,
                        account = %account.escape_debug(),
                        "auth backend returned an invalid account name (at most {} of [A-Za-z0-9-_.[]\\`^{{}}|]); login refused",
                        ircu3_irc::conn::ACCOUNTLEN
                    );
                }
                let input = ServerInput::AuthResult {
                    conn,
                    attempt,
                    result,
                };
                self.feed(input, timers);
            }
            Command::LookupDone {
                conn,
                attempt,
                result,
            } => {
                if let Some(l) = self.lookup_inflight.get_mut(&conn)
                    && l.attempt == attempt
                {
                    l.remaining = l.remaining.saturating_sub(1);
                    if l.remaining == 0 {
                        self.lookup_inflight.remove(&conn);
                    }
                }
                let input = ServerInput::LookupResult {
                    conn,
                    attempt,
                    result,
                };
                self.feed(input, timers);
            }
            Command::WebircDone {
                conn,
                attempt,
                result,
            } => {
                if self
                    .webirc_inflight
                    .get(&conn)
                    .is_some_and(|w| w.attempt == attempt)
                {
                    self.webirc_inflight.remove(&conn);
                }
                let input = ServerInput::WebircResult {
                    conn,
                    attempt,
                    result,
                };
                self.feed(input, timers);
            }
            Command::AccountLookupDone { id, result } => {
                self.feed(ServerInput::AccountLookupResult { id, result }, timers);
            }
            Command::OperDone {
                conn,
                attempt,
                result,
            } => {
                if self
                    .oper_inflight
                    .get(&conn)
                    .is_some_and(|o| o.attempt == attempt)
                {
                    self.oper_inflight.remove(&conn);
                }
                let input = ServerInput::OperResult {
                    conn,
                    attempt,
                    result,
                };
                self.feed(input, timers);
            }
            Command::Clients { reply } => {
                let _ = reply.send(self.server.clients());
            }
            Command::Lusers { reply } => {
                let _ = reply.send(self.server.lusers());
            }
            Command::P10(c) => self.on_p10(c, timers),
            // Handled by `run` (it parks asynchronously).
            Command::Freeze { reply, .. } => {
                let _ = reply.send(Err(FreezeError::Stopped));
            }
            #[cfg(test)]
            Command::Panic => panic!("injected actor panic"),
        }
    }

    /// Crossed dials (both ends list each other in `[[peer]]` and dialled at once): whether a new link to `peer`,
    /// on our `side`, is kept. Each end keeps the link the lower `ServerId` dialled, so both keep the same one: a new
    /// link the higher id dialled is refused when a live link the lower id dialled exists; a new link the lower id
    /// dialled closes a live one the higher id dialled ("duplicate link"). Links of the same direction are not
    /// rivals (a redial while the old link is not yet known dead): both stay, as before.
    /// Bytes from client `conn`: to the server, through the WebSocket decoder for a WebSocket client (whose Pongs
    /// and Close are queued back, under the client's SendQ like any output).
    fn client_bytes(&mut self, conn: ConnId, data: Vec<u8>, timers: &mut Timers<ServerTimer>) {
        let max_sendq = self.server.client_sendq(conn);
        // Bytes from a client the server is closing are dropped.
        let Some(entry) = self.clients.get_mut(&conn).filter(|e| e.writer.is_some()) else {
            return;
        };
        let data = match entry.ws.as_mut() {
            None => data,
            Some(ws) => {
                let out = ws.decoder.decode(&data);
                if !out.reply.is_empty()
                    && entry.enqueue_client(out.reply, max_sendq, false).is_err()
                {
                    warn!(
                        conn = conn.0,
                        limit = max_sendq,
                        "{REASON_MAX_SENDQ}; dropping client"
                    );
                    entry.signal(LinkCtl::Abort);
                    self.clients.remove(&conn);
                    self.cancel_auth(conn);
                    self.cancel_lookup(conn);
                    self.cancel_webirc(conn);
                    self.cancel_oper(conn);
                    self.feed(ServerInput::ClientSendqExceeded { conn }, timers);
                    return;
                }
                if let Some(end) = out.end {
                    // As if the peer had closed: the task writes what is queued (the Close), then ends and reports
                    // the client down.
                    debug!(conn = conn.0, ?end, "WebSocket client closing");
                    entry.writer = None;
                    entry.signal(LinkCtl::Close);
                }
                out.lines
            }
        };
        if !data.is_empty() {
            self.feed(ServerInput::ClientBytes { conn, data }, timers);
        }
    }

    fn keep_crossed_dial(&mut self, peer: ServerId, side: ConnSide) -> bool {
        let me = self.server.node().origin().server;
        let by_lower = |side: ConnSide| match side {
            ConnSide::Dial => me < peer,
            ConnSide::Accept => peer < me,
        };
        let new = by_lower(side);
        let rivals: Vec<LinkId> = self
            .links
            .iter()
            .filter(|(_, m)| {
                m.peer == peer && m.io.writer.is_some() && by_lower(m.ends.side) != new
            })
            .map(|(&link, _)| link)
            .collect();
        if rivals.is_empty() {
            return true;
        }
        if !new {
            return false;
        }
        for link in rivals {
            if let Some(entry) = self.links.get_mut(&link) {
                info!(
                    link = link.0,
                    peer = peer.0,
                    "closing duplicate link: the lower id's dial wins"
                );
                entry.io.writer = None;
                entry.closing = Some("duplicate link: the lower id's dial wins".into());
                entry.io.signal(LinkCtl::Close);
            }
        }
        true
    }

    /// A new host request id whose final word goes to `reply`.
    fn pending_request(
        &mut self,
        reply: oneshot::Sender<InjectOutcome>,
        created: oneshot::Sender<(OriginId, u64)>,
    ) -> RequestId {
        let request = host_request(self.next_request);
        self.next_request += 1;
        self.pending.insert(
            request,
            PendingInject {
                reply,
                created: Some(created),
            },
        );
        request
    }

    /// Feeds `LinkDown` for `link`, whose entry is already removed; `reason` is traced.
    pub(super) fn link_down(
        &mut self,
        link: LinkId,
        reason: &str,
        timers: &mut Timers<ServerTimer>,
    ) {
        #[cfg(feature = "test-control")]
        self.tracer.link_down(link, reason);
        #[cfg(not(feature = "test-control"))]
        let _ = reason;
        self.counts.down.fetch_add(1, Ordering::Relaxed);
        self.feed_node(Input::LinkDown { link }, timers);
    }

    fn feed_node(&mut self, input: Input, timers: &mut Timers<ServerTimer>) {
        self.feed(ServerInput::Node(input), timers);
    }

    pub(super) fn feed(&mut self, input: ServerInput, timers: &mut Timers<ServerTimer>) {
        let outputs = self.server.handle(self.clock.now(), input);
        self.apply(outputs, timers);
        // The state may have made this node the P10 border, or no longer.
        self.update_p10_gate();
    }

    pub(super) fn apply(&mut self, outputs: Vec<ServerOutput>, timers: &mut Timers<ServerTimer>) {
        let mut overflowed_links = Vec::new();
        let mut overflowed_clients = Vec::new();
        let mut overflowed_p10 = Vec::new();
        let mut cancelled_auth = Vec::new();
        for out in outputs {
            match out {
                ServerOutput::Node(out) => self.apply_node(out, timers, &mut overflowed_links),
                ServerOutput::ClientSend { conn, data, burst } => {
                    let Some(entry) = self.clients.get_mut(&conn) else {
                        continue;
                    };
                    // A WebSocket client gets each line as a frame.
                    let data = match entry.ws.as_mut() {
                        Some(ws) => ws.encoder.encode(&data),
                        None => data,
                    };
                    if data.is_empty() {
                        continue;
                    }
                    // The client's class's SendQ (IRCu `get_sendq`).
                    let max_sendq = self.server.client_sendq(conn);
                    if let Err(queued) = entry.enqueue_client(data, max_sendq, burst) {
                        warn!(
                            conn = conn.0,
                            queued,
                            limit = max_sendq,
                            "{REASON_MAX_SENDQ}; dropping client"
                        );
                        entry.signal(LinkCtl::Abort);
                        self.clients.remove(&conn);
                        overflowed_clients.push(conn);
                    }
                }
                ServerOutput::ClientReadGate { conn, paused } => {
                    if let Some(entry) = self.clients.get_mut(&conn) {
                        debug!(conn = conn.0, paused, "client read gate");
                        entry.signal(if paused {
                            LinkCtl::PauseRead
                        } else {
                            LinkCtl::ResumeRead
                        });
                    }
                }
                ServerOutput::ClientClose { conn, error } => {
                    if let Some(entry) = self.clients.get_mut(&conn) {
                        debug!(conn = conn.0, %error, "closing client");
                        // A WebSocket client's `ERROR` is followed by a Close.
                        if entry.ws.is_some() && entry.writer.is_some() {
                            let close = crate::ws::close_frame(crate::ws::CLOSE_NORMAL);
                            let _ = entry.enqueue(close, usize::MAX);
                        }
                        // Dropping the writer lets the task drain what is queued.
                        entry.writer = None;
                        entry.signal(LinkCtl::Close);
                    }
                }
                ServerOutput::AuthRequest {
                    conn,
                    attempt,
                    request,
                } => self.spawn_auth(conn, attempt, request),
                ServerOutput::AuthCancel { conn, attempt } => {
                    if self
                        .auth_inflight
                        .get(&conn)
                        .is_some_and(|a| a.attempt == attempt)
                    {
                        self.cancel_auth(conn);
                    }
                    cancelled_auth.push((conn, attempt));
                }
                ServerOutput::SetSweep { at_mono_ns } => {
                    timers.set(ServerTimer::Sweep, self.clock.deadline(at_mono_ns));
                }
                ServerOutput::LookupRequest {
                    conn,
                    attempt,
                    request,
                } => self.spawn_lookup(conn, attempt, request),
                ServerOutput::LookupCancel { conn, attempt } => {
                    if self
                        .lookup_inflight
                        .get(&conn)
                        .is_some_and(|l| l.attempt == attempt)
                    {
                        self.cancel_lookup(conn);
                    }
                }
                ServerOutput::WebircRequest {
                    conn,
                    attempt,
                    request,
                } => self.spawn_webirc(conn, attempt, request),
                ServerOutput::OperRequest {
                    conn,
                    attempt,
                    request,
                } => self.spawn_oper(conn, attempt, request),
                ServerOutput::AccountLookup { id, name } => self.spawn_account_lookup(id, name),
                ServerOutput::Rehash { motd_only } => {
                    let _ = self.controls.send(OperControl::Rehash { motd_only });
                }
                ServerOutput::Restart { by } => {
                    info!(%by, "RESTART by an operator");
                    let _ = self.controls.send(OperControl::Restart { by });
                }
                ServerOutput::Die { by } => {
                    info!(%by, "DIE by an operator");
                    let _ = self.controls.send(OperControl::Die { by });
                }
                ServerOutput::Warning { text } => warn!("{text}"),
                ServerOutput::Log { text } => info!(target: "ircu3::log", "{text}"),
                // The ircd never runs a service member (`ircu3-service` hosts those).
                ServerOutput::Service(event) => warn!(?event, "service event on an ircd: ignored"),
                ServerOutput::P10(out) => {
                    if let Some(link) = self.apply_p10(out) {
                        overflowed_p10.push(link);
                    }
                }
            }
        }
        for link in overflowed_links {
            self.link_down(link, "write queue overflow", timers);
        }
        for link in overflowed_p10 {
            let reason = super::p10::REASON_P10_SENDQ.to_string();
            self.feed_p10(
                ircu3_irc::p10link::P10Input::LinkDown { link, reason },
                timers,
            );
        }
        for conn in overflowed_clients {
            self.cancel_auth(conn);
            self.cancel_lookup(conn);
            self.cancel_webirc(conn);
            self.cancel_oper(conn);
            self.feed(ServerInput::ClientSendqExceeded { conn }, timers);
        }
        // A cancelled request is still answered: the connection waits for it before it starts
        // another one.
        for (conn, attempt) in cancelled_auth {
            let result = AuthResult::Failure;
            let input = ServerInput::AuthResult {
                conn,
                attempt,
                result,
            };
            self.feed(input, timers);
        }
    }

    fn apply_node(
        &mut self,
        out: Output,
        timers: &mut Timers<ServerTimer>,
        overflowed: &mut Vec<LinkId>,
    ) {
        match out {
            Output::Send { link, data } => {
                let Some(entry) = self.links.get_mut(&link) else {
                    return;
                };
                #[cfg(feature = "test-control")]
                if entry.io.writer.is_some() {
                    self.tracer.observe(link, Direction::Sent, &data);
                }
                // A missing writer means the node closed the link (data is dropped).
                if let Err(queued) = entry.io.enqueue(data, self.limits.max_queued_bytes) {
                    warn!(
                        link = link.0,
                        queued,
                        limit = self.limits.max_queued_bytes,
                        "link write queue overflow; dropping link"
                    );
                    entry.io.signal(LinkCtl::Abort);
                    self.links.remove(&link);
                    overflowed.push(link);
                }
            }
            Output::Close { link, reason } => {
                if let Some(entry) = self.links.get_mut(&link) {
                    info!(link = link.0, %reason, "closing link");
                    // Dropping the writer lets the task drain what is queued.
                    entry.io.writer = None;
                    entry.closing = Some(format!("closed by node: {reason}"));
                    entry.io.signal(LinkCtl::Close);
                }
            }
            Output::SetTimer { timer, at_mono_ns } => {
                timers.set(ServerTimer::Node(timer), self.clock.deadline(at_mono_ns));
            }
            Output::Created {
                request,
                origin,
                seq,
                ..
            } => {
                debug!(%origin, seq, "event created");
                let waiter = request.and_then(|r| self.pending.get_mut(&r));
                if let Some(tx) = waiter.and_then(|p| p.created.take()) {
                    let _ = tx.send((origin, seq));
                }
            }
            Output::Confirmed {
                request,
                origin,
                seq,
            } => self.resolve(request, InjectOutcome::Confirmed { origin, seq }),
            Output::ConfirmTimeout {
                request,
                origin,
                seq,
            } => self.resolve(request, InjectOutcome::ConfirmTimeout { origin, seq }),
            Output::Refused { request, reason } => {
                self.resolve(Some(request), InjectOutcome::Refused { reason });
            }
            // The server renders these for its clients.
            Output::Deliver { .. }
            | Output::VisibilityChanged { .. }
            | Output::HeldMessagesDropped { .. }
            | Output::StateChanged { .. }
            // Only service members (`ircu3-service`) turn final events on.
            | Output::Finalized { .. }
            | Output::FinalReset { .. } => {}
            Output::NetworkChanged { config } => {
                info!(members = config.members.len(), "network config changed");
                self.transport.set_network(&config);
                self.network.send_replace(config);
            }
            // Remote queries: the irc layer answers them once it sends them (/); nothing does yet.
            Output::Query { from, id, .. } => {
                debug!(%from, id = id.0, "remote query not answered by this build");
            }
            Output::QueryReply { from, id, .. } => {
                debug!(%from, id = id.0, "unclaimed remote query reply");
            }
            Output::QueryTimeout { id } => debug!(id = id.0, "remote query timed out"),
            //  `LinkDial`: the dial loop is not woken early; the node let its hold-down go, so the loop's next
            // redial (at most `BACKOFF_MAX` away) links.
            Output::Dial { peer } => info!(peer = peer.0, "link dial requested"),
            // The dial loop of `peer`, if this server dials it, opens a second connection (`runtime/dialer.rs`).
            Output::ProbeDial { peer } => {
                info!(peer = peer.0, "link silent; probe dial requested");
                let _ = self.probes.send(peer);
            }
        }
    }

    /// Delivers the first final result for `request`; later ones (e.g. a `Confirmed` after a
    /// `ConfirmTimeout`) find no waiter.
    fn resolve(&mut self, request: Option<RequestId>, outcome: InjectOutcome) {
        if let Some(waiter) = request.and_then(|r| self.pending.remove(&r)) {
            let _ = waiter.reply.send(outcome);
        }
    }
}
