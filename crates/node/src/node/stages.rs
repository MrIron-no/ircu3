//! The stages of a link and of this node's readiness, for its operators ([`MeshNote`], [`Node::take_mesh_notes`]).
//!
//! A link goes through these stages, each noted once per link (a new link to the same peer starts over):
//! - **Refused**: this node closed it before the peer's Hello, or refused it as it came up (an unknown server, a
//!   hold-down, no common protocol version, a Hello timeout, …).
//! - **Established**: the peer's Hello arrived and was accepted (the handshake is complete): the protocol version the
//!   link speaks, the peer's active rules version and whether it is ready.
//! - **Synced from the peer**: this node holds everything the peer's Hello said it held, as a joining node's join
//!   target counts it (`join_caught_up`): every origin up to the Hello's seq, this node's own left out, and events
//!   foreign to this node's branch only as far as the branch takes them. With the events this node lacked at the
//!   handshake and the time since.
//! - **Synced to the peer**: the peer holds everything this node replayed to it at the handshake (what it lacked):
//!   the peer acked the last replayed event of every origin on this link, or the frontier of its latest usable beacon
//!   reached the newest replayed event's stamp (it then holds every event stamped at or below it). A link that
//!   replayed nothing is synced both ways right after the handshake.
//! - **Protocol switched**: an in-band renegotiation moved the link to another protocol version.
//! - **Closed**: the established link went away, with the reason this node closed it for; `None` when the shell
//!   reported the connection gone (`Input::LinkDown`).
//!
//! And the node: **Ready** when its phase becomes `Ready` (a join, or a snapshot adopted), **NotReady** when it leaves
//! `Ready` or halts.
//!
//! The notes are not events: nothing of them enters the log or crosses the mesh. A link handed over by a build
//! without them has no stage pending, so an upgrade notes nothing again.

use std::collections::BTreeMap;

use ircu3_core::hlc::Stamp;
use ircu3_core::ids::{OriginId, ServerId};
use serde::{Deserialize, Serialize};

use super::{Link, Node};
use crate::frame::{Ack, Hello, ProtocolVersion};
use crate::io::{LinkId, Phase};

/// A stage of one of this node's links, or of its readiness, for its operators (module docs).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub enum MeshNote {
    /// The link to `peer` was closed (or refused) before its handshake completed.
    LinkRefused { peer: ServerId, reason: String },
    /// The peer's Hello arrived: the link speaks `protocol`, the peer runs rules version `rules_version` and is ready
    /// (or still joining).
    LinkEstablished {
        peer: ServerId,
        protocol: u16,
        rules_version: u16,
        peer_ready: bool,
    },
    /// This node holds everything `peer`'s Hello said it held: `events` it lacked at the handshake, `ms` after it.
    SyncedFrom {
        peer: ServerId,
        events: u64,
        ms: u64,
    },
    /// `peer` holds the `events` this node replayed to it at the handshake, `ms` after it.
    SyncedTo {
        peer: ServerId,
        events: u64,
        ms: u64,
    },
    /// The established link to `peer` moved to `protocol` (in-band renegotiation).
    ProtocolSwitched { peer: ServerId, protocol: u16 },
    /// The established link to `peer` went away: closed by this node for `reason`, or `None`: the connection was
    /// reported gone.
    LinkClosed {
        peer: ServerId,
        reason: Option<String>,
    },
    /// The node became Ready, `ms` after it started or last stopped being ready, with established links to `servers`
    /// servers; `alone`: no ready peer answered in time and it started on its own log (`JoinGrace`).
    Ready { servers: u64, ms: u64, alone: bool },
    /// The node stopped being ready: it rejoins, adopts a snapshot, or halted (`reason`).
    NotReady { reason: String },
}

/// The stages still pending on one link, and when they were reached.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub(super) struct LinkStages {
    /// Waiting to hold what the peer's Hello said it held: the events this node lacked then, and the monotonic time
    /// of the handshake.
    #[serde(default)]
    from: Option<(u64, u64)>,
    /// Waiting for the peer to hold what this node replayed to it.
    #[serde(default)]
    to: Option<SyncTo>,
    /// The protocol version last noted for the link; `None` before the handshake and for a link handed over by a
    /// build without it (taken silently at the next call).
    #[serde(default)]
    protocol: Option<ProtocolVersion>,
    /// Wall times (ms) this node synced from the peer and the peer from this node.
    #[serde(default)]
    pub(super) synced_from_ms: Option<u64>,
    #[serde(default)]
    pub(super) synced_to_ms: Option<u64>,
}

/// What a link's replay at the handshake sent the peer.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
struct SyncTo {
    events: u64,
    since_mono_ns: u64,
    /// Per origin, the highest seq replayed whose ack has not come yet.
    owed: BTreeMap<OriginId, u64>,
    /// The newest replayed event's stamp.
    newest: Stamp,
}

impl Node {
    /// The notes of the last [`Node::handle`] call (module docs), in the order they happened; taken once. Every call
    /// starts with none, so notes nobody takes do not pile up.
    pub fn take_mesh_notes(&mut self) -> Vec<MeshNote> {
        std::mem::take(&mut self.notes)
    }

    /// The handshake of `link` completed with `h`; `replayed` is what this node sends the peer for it.
    pub(super) fn note_handshake(
        &mut self,
        link: LinkId,
        h: &Hello,
        replayed: &[ircu3_core::event::Event],
    ) {
        let lacked = self.lacking(h);
        let now = self.now.mono_ns;
        let Some(l) = self.links.get_mut(&link) else {
            return;
        };
        let protocol = l.send_version();
        let mut owed: BTreeMap<OriginId, u64> = BTreeMap::new();
        for e in replayed {
            let top = owed.entry(e.origin).or_default();
            *top = (*top).max(e.seq);
        }
        l.stages = LinkStages {
            from: Some((lacked, now)),
            to: Some(SyncTo {
                events: replayed.len() as u64,
                since_mono_ns: now,
                owed,
                newest: replayed
                    .iter()
                    .map(|e| e.stamp)
                    .max()
                    .unwrap_or(Stamp::ZERO),
            }),
            protocol,
            synced_from_ms: None,
            synced_to_ms: None,
        };
        self.notes.push(MeshNote::LinkEstablished {
            peer: h.server,
            protocol: protocol.map_or(0, |v| v.0),
            rules_version: h.active_rules_version,
            peer_ready: h.ready,
        });
    }

    /// The peer of `link` acked `a`: an ack of the last event of an origin replayed to it settles that origin.
    pub(super) fn note_link_ack(&mut self, link: LinkId, a: &Ack) {
        if let Some(to) = self.links.get_mut(&link).and_then(|l| l.stages.to.as_mut())
            && to.owed.get(&a.origin).is_some_and(|&top| a.seq >= top)
        {
            to.owed.remove(&a.origin);
        }
    }

    /// `gone` was removed: closed by this node for `reason`, or reported down (`None`).
    pub(super) fn note_link_closed(&mut self, gone: &Link, reason: Option<&str>) {
        let peer = gone.peer;
        self.notes.push(match (gone.hello.is_some(), reason) {
            (true, reason) => MeshNote::LinkClosed {
                peer,
                reason: reason.map(str::to_string),
            },
            (false, Some(reason)) => MeshNote::LinkRefused {
                peer,
                reason: reason.to_string(),
            },
            (false, None) => MeshNote::LinkRefused {
                peer,
                reason: "connection closed during the handshake".into(),
            },
        });
    }

    /// A link to `peer` refused as it came up, for `reason`.
    pub(super) fn note_link_refused(&mut self, peer: ServerId, reason: &str) {
        self.notes.push(MeshNote::LinkRefused {
            peer,
            reason: reason.to_string(),
        });
    }

    /// Events `h`'s sender held that this node lacks, as [`Node::holds_hello`] counts them.
    fn lacking(&self, h: &Hello) -> u64 {
        h.seq_vector
            .iter()
            .filter(|(o, _)| **o != self.me)
            .map(|(o, &seq)| {
                let seq = self.log.foreign_above(*o).map_or(seq, |l| seq.min(l));
                seq.saturating_sub(self.delivery.contig(*o))
            })
            .sum()
    }

    /// This node holds everything `h` said its sender held (the join target's rule, `join_caught_up`).
    pub(super) fn holds_hello(&self, h: &Hello) -> bool {
        self.lacking(h) == 0
    }

    /// End of every `handle`: the link stages reached in the call, and the node's readiness against `phase_before`
    /// and `halted_before` (module docs).
    pub(super) fn note_stages(&mut self, phase_before: Phase, halted_before: bool) {
        let now = self.now;
        let mut notes = Vec::new();
        let mut done_from = Vec::new();
        let mut done_to = Vec::new();
        for (&link, l) in &self.links {
            let Some(h) = l.hello.as_ref() else {
                continue;
            };
            if let Some((events, since)) = l.stages.from
                && self.holds_hello(h)
            {
                notes.push(MeshNote::SyncedFrom {
                    peer: l.peer,
                    events,
                    ms: now.mono_ns.saturating_sub(since) / 1_000_000,
                });
                done_from.push(link);
            }
            if let Some(to) = &l.stages.to {
                let origin = OriginId {
                    server: h.server,
                    incarnation: h.incarnation,
                };
                let covered = to.owed.is_empty()
                    || self
                        .buffer
                        .usable_frontier(origin)
                        .is_some_and(|(f, _)| f != Stamp::ZERO && f >= to.newest);
                if covered {
                    notes.push(MeshNote::SyncedTo {
                        peer: l.peer,
                        events: to.events,
                        ms: now.mono_ns.saturating_sub(to.since_mono_ns) / 1_000_000,
                    });
                    done_to.push(link);
                }
            }
        }
        for link in done_from {
            if let Some(l) = self.links.get_mut(&link) {
                l.stages.from = None;
                l.stages.synced_from_ms = Some(now.wall_ms);
            }
        }
        for link in done_to {
            if let Some(l) = self.links.get_mut(&link) {
                l.stages.to = None;
                l.stages.synced_to_ms = Some(now.wall_ms);
            }
        }
        for l in self.links.values_mut().filter(|l| l.hello.is_some()) {
            let Some(version) = l.send_version() else {
                continue;
            };
            match l.stages.protocol.replace(version) {
                Some(before) if before != version => notes.push(MeshNote::ProtocolSwitched {
                    peer: l.peer,
                    protocol: version.0,
                }),
                _ => {}
            }
        }
        self.notes.extend(notes);
        self.note_readiness(phase_before, halted_before);
    }

    fn note_readiness(&mut self, phase_before: Phase, halted_before: bool) {
        let now = self.now.mono_ns;
        if self.phase == Phase::Ready && phase_before != Phase::Ready {
            let since = self.unready_since_mono_ns.unwrap_or(self.started_mono_ns);
            let linked: std::collections::BTreeSet<ServerId> = self
                .links
                .values()
                .filter(|l| l.hello.is_some())
                .map(|l| l.peer)
                .collect();
            self.notes.push(MeshNote::Ready {
                servers: linked.len() as u64,
                ms: now.saturating_sub(since) / 1_000_000,
                alone: self.genesis_by_grace,
            });
            self.unready_since_mono_ns = None;
        } else if self.phase != Phase::Ready && phase_before == Phase::Ready {
            self.unready_since_mono_ns = Some(now);
            self.notes.push(MeshNote::NotReady {
                reason: match self.phase {
                    Phase::Adopting => "adopting a snapshot".into(),
                    _ => "rejoining the network".into(),
                },
            });
        }
        if let Some(reason) = self.halted.as_deref()
            && !halted_before
        {
            self.notes.push(MeshNote::NotReady {
                reason: format!("halted: {reason}"),
            });
        }
    }
}
