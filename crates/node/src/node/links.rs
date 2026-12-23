//! Links and the Hello exchange: link up, bytes and frame dispatch, Hello and Hello updates, the join after a
//! restart (`restart.rs`), replay requests, and sending on links (`send`, `broadcast`, `close`).

use ircu3_core::ids::ServerId;

use crate::frame::{Frame, FrameDecoder, Hello, Preamble, ProtocolVersion, ReplayRequest};
use crate::io::{LinkId, Output, Phase, TimerId};
use crate::mesh::LinkKnown;
use crate::replay;

use super::renegotiation::Renegotiation;
use super::{Link, Node};

impl Node {
    pub(super) fn on_link_up(&mut self, link: LinkId, peer: ServerId) {
        debug_assert!(
            !self.links.contains_key(&link),
            "LinkUp reuses existing {link:?}"
        );
        if peer == self.me.server || self.network.member_by_id(peer).is_none() {
            self.note_link_refused(peer, "unknown server");
            self.out.push(Output::Close {
                link,
                reason: "unknown server".into(),
            });
            return;
        }
        if self.is_stopping() {
            self.note_link_refused(peer, "shutting down");
            self.out.push(Output::Close {
                link,
                reason: "shutting down".into(),
            });
            return;
        }
        if self.is_held_down(peer) {
            self.counters.links_held_down += 1;
            self.note_link_refused(peer, "held down");
            self.out.push(Output::Close {
                link,
                reason: "held down".into(),
            });
            return;
        }
        self.links.insert(
            link,
            Link {
                peer,
                decoder: FrameDecoder::awaiting_preamble(),
                hello: None,
                last_rx_mono_ns: self.now.mono_ns,
                up_mono_ns: self.now.mono_ns,
                up_wall_ms: self.now.wall_ms,
                established_wall_ms: None,
                known: LinkKnown::default(),
                told_pruned: std::collections::BTreeMap::new(),
                behind_since_mono_ns: None,
                relayed_wall_ms: 0,
                renegotiation: Default::default(),
                stages: Default::default(),
                msg_positions: None,
            },
        );
        // Both ends send their preamble first; the Hello follows once the peer's preamble settled the version.
        self.out.push(Output::Send {
            link,
            data: Preamble::ours(self.protocols).encode(),
        });
    }

    /// The peer's preamble: the link speaks the highest protocol version both builds speak from now on, and this
    /// node's Hello goes out in it. Without a common version the link is closed, naming both ranges.
    fn on_preamble(&mut self, link: LinkId, preamble: &Preamble) {
        match self.protocols.negotiate(preamble.protocols) {
            Ok(version) => {
                if let Some(l) = self.links.get_mut(&link) {
                    l.decoder.set_version(version);
                    l.renegotiation = Renegotiation::told_in_preamble(self.protocols);
                }
                // Hello carries the sender's reachable hub votes as of now.
                self.liveness.recompute(
                    self.now.mono_ns,
                    self.started_mono_ns,
                    self.me.server,
                    self.cfg.reachability_timeout_ms,
                );
                self.send_hello(link);
            }
            Err(mismatch) => {
                self.counters.protocol_mismatches += 1;
                self.close(
                    link,
                    format!("{mismatch} (peer build {:?})", preamble.build),
                );
            }
        }
    }

    pub(super) fn on_bytes(&mut self, link: LinkId, data: &[u8]) {
        self.counters.bytes_received += data.len() as u64;
        let Some(l) = self.links.get_mut(&link) else {
            return;
        };
        l.last_rx_mono_ns = self.now.mono_ns;
        l.decoder.push(data);
        // Stops once the link is gone (closed by a frame or by a decode error).
        while let Some(l) = self.links.get_mut(&link) {
            if l.decoder.version().is_none() {
                match l.decoder.next_preamble() {
                    Ok(Some(preamble)) => self.on_preamble(link, &preamble),
                    Ok(None) => break,
                    Err(e) => {
                        self.close(link, e.to_string());
                        break;
                    }
                }
                continue;
            }
            match l.decoder.next_frame() {
                Ok(Some(frame)) => self.on_frame(link, frame),
                Ok(None) => break,
                Err(e) => {
                    self.close(link, e.to_string());
                    break;
                }
            }
        }
    }

    fn on_frame(&mut self, link: LinkId, frame: Frame) {
        let Some(l) = self.links.get_mut(&link) else {
            return;
        };
        match (l.hello.is_some(), frame) {
            (false, Frame::Hello(h)) => {
                if h.server == l.peer {
                    self.on_hello(link, h);
                } else {
                    self.close(link, "hello server mismatch".into());
                }
            }
            (false, _) => self.close(link, "expected hello".into()),
            (true, Frame::Hello(h)) => self.on_hello_update(link, h),
            (true, Frame::Bye(b)) => {
                // A server that shuts down is split off for the clients as soon as this side partitioned it off
                // (`Node::emit_netsplit`); any other goodbye only closes the link.
                if b.reason == super::link_ctl::BYE_SHUTDOWN
                    && let Some(h) = l.hello.as_ref()
                {
                    let (server, incarnation) = (h.server, h.incarnation);
                    self.split.note_bye(server, incarnation);
                }
                self.close(link, format!("peer bye: {}", b.reason));
            }
            (true, Frame::Event(ev)) => self.on_event(link, ev),
            (true, Frame::Digest(d)) => self.on_digest(link, d),
            (true, Frame::ReplayRequest(req)) => self.on_replay_request(link, &req),
            (true, Frame::Ack(a)) => {
                self.note_link_ack(link, &a);
                self.on_ack(a);
            }
            (true, Frame::SnapshotRequest(r)) => self.on_snapshot_request(link, &r),
            (true, Frame::Snapshot(c)) => self.on_snapshot_chunk(link, c),
            (true, Frame::Message(m)) => self.on_message(link, m),
            (true, Frame::Query(q)) => self.on_query_frame(link, q),
            (true, Frame::QueryReply(r)) => self.on_query_reply_frame(link, r),
            (true, Frame::Echo(e)) => self.on_echo(link, &e),
            (true, Frame::Protocol(p)) => self.on_protocol_frame(link, p),
            (true, Frame::MsgPositions(p)) => {
                l.msg_positions = Some(p);
                self.on_msg_positions();
            }
        }
    }

    /// The peer's Hello on a link without one (`on_hello`). Restart detection
    /// (step 3) runs at tick.
    fn on_hello(&mut self, link: LinkId, h: Hello) {
        // Flap damping holds the peer's links down for the incarnation whose links failed; its Hello tells which one
        // this is (an operator's hold refused the link as it came up already).
        if self.flap_held(h.server, h.incarnation) {
            self.counters.links_held_down += 1;
            self.close(link, "held down".into());
            return;
        }
        // Step 2 before step 1 only to avoid cloning `h`; neither reads the other. The direct
        // Hello is the one source that may raise the peer's incarnation without an event.
        self.liveness.note_hello(h.server, h.incarnation);
        self.rules
            .note(h.server, h.incarnation, h.max_rules_version);
        self.split
            .note_hello(h.server, h.incarnation, h.branch, self.now.mono_ns);
        self.split.forget_bye(h.server);
        let missing =
            replay::missing_for_peer(&self.log, self.delivery.seq_vector(), &h.seq_vector, |o| {
                self.replay_limit(h.branch, h.side.as_ref(), o)
            });
        let ready = h.ready;
        self.note_handshake(link, &h, &missing);
        // Step 1: the link is established.
        let peer = h.server;
        if let Some(l) = self.links.get_mut(&link) {
            l.hello = Some(h);
            l.established_wall_ms = Some(self.now.wall_ms);
        }
        // From now on every message this node takes as new is relayed on the link: its positions as of now tell the
        // peer exactly what it will never get here (`msgbuf.rs`, "Peer positions").
        if self
            .link_version(link)
            .is_some_and(ProtocolVersion::carries_msg_positions)
        {
            self.send_msg_positions(link);
        }
        self.link_down_since.remove(&peer);
        self.dials.remove(&peer);
        self.supersede_silent_links(link, peer);
        // A joining node raises its join target, an adopting node retries its fetch on every
        // new ready peer. A node Ready only by `JoinGrace` first checks it was not a join.
        if ready {
            self.rejoin_if_genesis_behind(link);
            self.on_ready_peer(link);
        }
        // Step 5: replay what the peer lacks. Anything created or accepted from now on is
        // flooded on this link as usual, so the peer misses nothing in between.
        for e in missing {
            self.send(link, &Frame::Event(e));
        }
        self.maybe_finish_join();
    }

    /// A second Hello on an established link. The one legal case is a readiness update, with the same server and
    /// incarnation: a peer that was joining when the link came up sends a fresh Hello once it is Ready (design
    /// §7.10.10), and a peer Ready only by `JoinGrace` that went back to `Joining` (`rejoin_if_genesis_behind`) sends
    /// one with `ready = false`. It replaces the stored Hello; a ready one counts as a new ready peer. No replay is due
    /// (everything since the first Hello was flooded). Anything else closes the link with "duplicate hello".
    fn on_hello_update(&mut self, link: LinkId, h: Hello) {
        let Some(l) = self.links.get_mut(&link) else {
            return;
        };
        let update = l.hello.as_ref().is_some_and(|old| {
            h.server == old.server && h.incarnation == old.incarnation && h.ready != old.ready
        });
        if !update {
            self.close(link, "duplicate hello".into());
            return;
        }
        let Some(l) = self.links.get_mut(&link) else {
            return;
        };
        self.rules
            .note(h.server, h.incarnation, h.max_rules_version);
        let ready = h.ready;
        l.hello = Some(h);
        if ready {
            self.rejoin_if_genesis_behind(link);
            self.on_ready_peer(link);
        }
        self.maybe_finish_join();
    }

    /// A genesis that was a join (seen on a long-running network). `JoinGrace` makes a node that saw
    /// no ready peer Ready on the genesis log: right for the first start of a network, wrong for a member that merely
    /// could not link yet, such as an external member started before the signed config adding it (no member links to
    /// a server outside its config). Its genesis is then not the network's: it holds the initial rules and no config
    /// while the network has moved on, and once the network pruned (final Merges, growth checkpoints) replay cannot bring it the
    /// history, so it stayed Ready on its own state for good, its peers never took it into their branch side.
    ///
    /// The first ready peer such a node meets decides. If that peer is ahead of anything a genesis could hold (a
    /// higher active rules version: a lone node cannot activate, every member must advertise first; or a prune
    /// horizon above what this node holds, which replay cannot bring), the node goes back to `Joining`, tells its peers with a fresh Hello
    /// (`ready = false`), and joins from that peer as a restarted node would (by replay, or by snapshot when pruned;
    /// its own events are re-entered). It never takes the genesis path again (`JoinGrace` has fired): it stays
    /// `Joining` until it caught up with a ready peer. A first ready peer that is not ahead is another genesis of the
    /// same network starting: the two merge by replay as before.
    ///
    /// A node that joined from a ready peer may have joined from such a genesis before that one met a ready peer (a
    /// server restarted alone in a split is Ready by grace; at the heal another restarted server links to it first,
    /// joins on its genesis log and is Ready before any other Hello comes): `joined_on_genesis`, a join whose ready
    /// peers advertised no other server's events (`joined_network_history`). Every ready peer that
    /// can no longer replay what this node lacks (a prune horizon above what it holds) sends it back the same way. A
    /// peer that can replay it does not: replay brings the history, and one that is not ahead does not end the check,
    /// as it may be another such genesis.
    fn rejoin_if_genesis_behind(&mut self, link: LinkId) {
        if self.phase != Phase::Ready {
            return;
        }
        let Some(h) = self.links.get(&link).and_then(|l| l.hello.as_ref()) else {
            self.genesis_by_grace = false;
            return;
        };
        let pruned_beyond = h
            .pruned
            .iter()
            .any(|(o, p)| *o != self.me && self.delivery.contig(*o) < *p);
        let ahead = if self.genesis_by_grace {
            self.genesis_by_grace = false;
            h.active_rules_version > self.log.state().rules_version || pruned_beyond
        } else {
            self.joined_on_genesis && pruned_beyond
        };
        if !ahead {
            return;
        }
        self.counters.genesis_rejoins += 1;
        self.phase = Phase::Joining;
        // Every link got the LinkUp Hello saying ready (established or not yet), and `finish_join` will send each a
        // ready one again: each must see the not-ready one in between, or that would be a duplicate.
        let links: Vec<LinkId> = self.links.keys().copied().collect();
        for l in links {
            self.send_hello(l);
        }
    }

    /// The Hello stored on `link` says ready: a joining node takes it into its join target, an
    /// adopting node retries its fetch.
    fn on_ready_peer(&mut self, link: LinkId) {
        match self.phase {
            Phase::Joining => self.join_on_ready_hello(link),
            Phase::Adopting => self.try_fetch(),
            Phase::Ready => {}
        }
    }

    /// Design §7.10.10: raises the join target to the ready peer's seq vector and wants every
    /// origin still below it from that peer (its Hello replay normally delivers them first; the
    /// want is the gap-repair backstop).
    fn join_on_ready_hello(&mut self, link: LinkId) {
        let Some(l) = self.links.get(&link) else {
            return;
        };
        let Some(h) = l.hello.as_ref() else {
            return;
        };
        let seq_vector = h.seq_vector.clone();
        // The peer can no longer replay some of what this node lacks (a final Merge pruned it): join from
        // its snapshot (the latest checkpoint and what followed) instead.
        let behind = h
            .pruned
            .iter()
            .any(|(o, p)| *o != self.me && self.delivery.contig(*o) < *p);
        let peer = l.peer;
        self.restart.on_ready_hello(self.me, &seq_vector);
        if behind && !self.snapshot_join {
            self.snapshot_join = true;
            self.rebase.start(Some(peer));
        }
        if self.snapshot_join {
            self.try_fetch();
            return;
        }
        for (origin, upto) in self.restart.lagging(self.delivery.seq_vector()) {
            self.want_events(origin, upto, Some(link));
        }
    }

    /// A joining node that saw a ready peer and holds everything up to the join target becomes
    /// Ready (checked after every Hello, ingest and tick).
    pub(super) fn maybe_finish_join(&mut self) {
        if self.phase == Phase::Joining && !self.snapshot_join && self.join_caught_up() {
            self.finish_join();
        }
    }

    /// The join target is reached: what the ready peers still linked advertised, and at least one must be linked. A
    /// ready peer that went away (it crashed) may have advertised events of its own, or of a dead incarnation, that no
    /// other server ever received; counted for good, the node would stay `Joining`. Events a later linked peer holds
    /// reach the node as usual.
    ///
    /// Events foreign to the branch the node's log is on (`Log::foreign_above`) do not count: it never wants them (no
    /// cross-branch replay), and a peer of another branch advertises them all. A restarted server that takes its
    /// previous incarnation's Partition from the replay is on that branch; counted, the other branches' events kept it
    /// `Joining` for good, and since a joining node makes no offer, every heal waited for its branch. A Merge that
    /// places them later raises the limit, and gap repair fetches them as on any node of the branch.
    fn join_caught_up(&self) -> bool {
        let contig = self.delivery.seq_vector();
        let ready: Vec<&Hello> = self
            .links
            .values()
            .filter_map(|l| l.hello.as_ref())
            .filter(|h| h.ready)
            .collect();
        !ready.is_empty()
            && ready.iter().all(|h| {
                h.seq_vector.iter().all(|(o, &seq)| {
                    let seq = self.log.foreign_above(*o).map_or(seq, |l| seq.min(l));
                    *o == self.me || contig.get(o).copied().unwrap_or(0) >= seq
                })
            })
    }

    /// `TimerId::JoinGrace`: a node still joining that never saw a ready peer starts at genesis
    /// (its log is the empty genesis log it joined on). Once a ready peer was seen it keeps
    /// waiting until caught up.
    pub(super) fn on_join_grace(&mut self) {
        if self.phase == Phase::Joining && !self.restart.seen_ready() {
            self.finish_join();
            self.genesis_by_grace = true;
        }
    }

    /// Joining → Ready: the clock moves above every held stamp, so no own
    /// event sorts below what this node already holds, and every link gets a fresh Hello with
    /// `ready = true` (links that came up while joining carried `ready = false`). The reachable set is
    /// recomputed first: a node Ready by `JoinGrace` before its first beacon tick would otherwise not count
    /// even itself, and refuse proposals with "no majority" until that tick.
    pub(super) fn finish_join(&mut self) {
        self.liveness.recompute(
            self.now.mono_ns,
            self.started_mono_ns,
            self.me.server,
            self.cfg.reachability_timeout_ms,
        );
        self.phase = Phase::Ready;
        self.genesis_by_grace = false;
        self.joined_on_genesis = self.restart.seen_ready() && !self.joined_network_history();
        self.hlc.observe(&self.log.max_stamp());
        let links: Vec<LinkId> = self.links.keys().copied().collect();
        for link in links {
            self.send_hello(link);
        }
    }

    /// Whether a linked ready peer this node joined from advertises events of a server other than its own and this
    /// one: its history is the network's, not a genesis. A node Ready only by `JoinGrace` started from an empty log
    /// and met no ready peer, so it holds events of its own server only (and those of nodes that joined from it, which
    /// are not Ready before it). Only a join onto such a log is checked as the genesis is (`joined_on_genesis`,
    /// `rejoin_if_genesis_behind`). A node that joined the network's history is not: another branch's prune horizon
    /// beyond what it holds is normal after a split (that branch's Merges subsumed ranges it never fetched, its
    /// incarnations restarted there), and sent back to `Joining` it took a snapshot of another branch, outside that
    /// branch's side, while its own branch lost a server, and no heal could name both.
    fn joined_network_history(&self) -> bool {
        self.links
            .values()
            .filter_map(|l| l.hello.as_ref())
            .filter(|h| h.ready)
            .any(|h| {
                h.seq_vector
                    .iter()
                    .any(|(o, n)| *n > 0 && o.server != h.server && o.server != self.me.server)
            })
    }

    /// Serves a peer's gap request from the log. The range is clamped to this
    /// node's contiguous seq for the origin and capped at `replay::MAX_REPLAY_BATCH` events.
    ///
    /// A joining peer that asks for events below this node's prune horizon (`Log::horizon`) can only join by
    /// snapshot, and learns that from the `pruned` of a Hello. If the Hello this node sent it did not name them yet (a
    /// final Merge folded the history between that Hello and the request), it would ask in vain for good, `Joining`:
    /// the link is closed, so the peer's next one carries the current horizon. A request the Hello already covered
    /// (such as a dead incarnation's tail the peer wants anyway) is answered as before: the peer knows, and closing
    /// would only take this node out of its join target.
    fn on_replay_request(&mut self, link: LinkId, req: &ReplayRequest) {
        let contig = self.delivery.contig(req.origin);
        let joining = self
            .links
            .get(&link)
            .and_then(|l| l.hello.as_ref())
            .is_some_and(|h| !h.ready);
        let told = self
            .links
            .get(&link)
            .and_then(|l| l.told_pruned.get(&req.origin))
            .copied()
            .unwrap_or(0);
        if joining
            && req.from_seq > told
            && req.from_seq <= contig
            && self.log.get(req.origin, req.from_seq.max(1)).is_none()
            && self
                .log
                .horizon()
                .get(&req.origin)
                .is_some_and(|p| req.from_seq <= *p)
        {
            self.close(link, "replay below the prune horizon".into());
            return;
        }
        for e in replay::serve(&self.log, req, contig) {
            self.send(link, &Frame::Event(e));
        }
    }

    /// Sends this node's Hello on `link` and records the prune horizon it told the peer.
    fn send_hello(&mut self, link: LinkId) {
        let hello = self.hello();
        if let Some(l) = self.links.get_mut(&link) {
            l.told_pruned.clone_from(&hello.pruned);
        }
        self.send(link, &Frame::Hello(hello));
    }

    pub(super) fn hello(&self) -> Hello {
        let (votes, lowest_hub) = self.liveness.votes(&self.network.votes());
        Hello {
            server: self.me.server,
            incarnation: self.me.incarnation,
            max_rules_version: self.cfg.max_rules_version,
            active_rules_version: self.log.state().rules_version,
            seq_vector: self.delivery.seq_vector().clone(),
            ready: self.phase == Phase::Ready,
            // What this node can no longer replay; a joining peer behind it joins by snapshot.
            pruned: self.log.horizon(),
            votes,
            lowest_hub,
            branch: self.log.branch_id(),
            side: self.log.branch_side().cloned(),
        }
    }

    /// Established links, ascending.
    pub(super) fn established(&self) -> Vec<LinkId> {
        self.links
            .iter()
            .filter(|(_, l)| l.hello.is_some())
            .map(|(&link, _)| link)
            .collect()
    }

    /// Sends a gap request returned by `Delivery` and (re-)arms its `GapRetry` timer.
    pub(super) fn send_gap_request(&mut self, req: Option<(LinkId, ReplayRequest)>) {
        let Some((link, req)) = req else {
            return;
        };
        let origin = req.origin;
        self.send(link, &Frame::ReplayRequest(req));
        self.counters.gap_requests += 1;
        let at_mono_ns = self
            .now
            .mono_ns
            .saturating_add(self.cfg.gap_retry_ms.saturating_mul(1_000_000));
        self.out.push(Output::SetTimer {
            timer: TimerId::GapRetry { origin },
            at_mono_ns,
        });
    }

    /// Sends `frame` on `link` in the link's protocol version. Nothing is sent before the version is negotiated:
    /// only a Hello can be due then (a join finishing), and the peer's preamble sends a fresh one. Nor on a link in a
    /// version this build does not speak (see `link_version`).
    pub(super) fn send(&mut self, link: LinkId, frame: &Frame) {
        let Some(version) = self.link_version(link) else {
            return;
        };
        self.out.push(Output::Send {
            link,
            data: frame.encode_as(version),
        });
    }

    /// Sends to every established link except `except`, in ascending `LinkId`, each in its protocol version (the
    /// frame is encoded once per version).
    pub(super) fn broadcast(&mut self, frame: &Frame, except: Option<LinkId>) {
        let mut encoded: Vec<(ProtocolVersion, Vec<u8>)> = Vec::new();
        for (&link, l) in &self.links {
            if l.hello.is_none() || Some(link) == except {
                continue;
            }
            let Some(version) = l.send_version().filter(|v| v.is_spoken()) else {
                continue;
            };
            let data = match encoded.iter().find(|(v, _)| *v == version) {
                Some((_, data)) => data.clone(),
                None => {
                    let data = frame.encode_as(version);
                    encoded.push((version, data.clone()));
                    data
                }
            };
            self.out.push(Output::Send { link, data });
        }
    }

    /// The protocol version this node encodes `link`'s frames at (`Link::send_version`); `None` for a link that is
    /// gone, still awaits the preamble, or was handed over from a build in a version this one does not speak (it
    /// closes at the next bytes it receives).
    pub(super) fn link_version(&self, link: LinkId) -> Option<ProtocolVersion> {
        self.links
            .get(&link)
            .and_then(Link::send_version)
            .filter(|v| v.is_spoken())
    }

    /// The protocol version of the last frame read on `link` (`FrameDecoder::version`).
    pub(super) fn link_received_version(&self, link: LinkId) -> Option<ProtocolVersion> {
        self.links.get(&link).and_then(|l| l.decoder.version())
    }

    /// A frame of a server this node never knew as a member (`known_servers`). It closes `link` ("unknown origin")
    /// only on a Ready node whose membership is settled: it runs a signed config, or it pins no admin key (no signed
    /// config can ever replace its start-up network). Otherwise the membership comes from the unsigned start-up
    /// `network.toml`, which may predate a signed config adding a member:
    /// - joining or adopting, the node learns that member only from the replay or the snapshot it is waiting for,
    ///   while the member's events and beacons already flow on the same links. Closing then would also lose the
    ///   snapshot fetch in flight, and the next link would close the same way, for good (the activation campaign's
    ///   restarted leaf, the "unknown origin" loop);
    /// - Ready on its own genesis (`JoinGrace` fired before it could link), it learns the network's config only from
    ///   the heal that merges it in, which needs its links to stay up. Closing them left it for good on a branch of
    ///   its own, on the unsigned file and invisible to the network.
    ///
    /// The frame is dropped with the link kept and counted (`unknown_origin_dropped`); a dropped event is fetched
    /// again by gap repair once the node joined (see `join_from_snapshot`), or comes with the merged side state.
    pub(super) fn unknown_origin(&mut self, link: LinkId) {
        let settled = self.applied_network.is_some() || self.cfg.admin_key.is_none();
        if self.phase == Phase::Ready && settled {
            self.close(link, "unknown origin".into());
        } else {
            self.counters.unknown_origin_dropped += 1;
        }
    }

    /// Closes `link`. A no-op for a link that is already gone, so several violations found in
    /// one input (e.g. a batch of released events from the same link) yield a single `Close`.
    pub(super) fn close(&mut self, link: LinkId, reason: String) {
        let Some(l) = self.links.remove(&link) else {
            return;
        };
        self.note_link_gone(&l);
        self.note_link_closed(&l, Some(&reason));
        self.delivery.on_link_down(link);
        self.rebase.on_link_down(link);
        self.out.push(Output::Close { link, reason });
        self.on_fetch_link_lost(link);
    }
}
