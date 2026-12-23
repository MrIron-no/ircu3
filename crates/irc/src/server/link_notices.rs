//! Server notices of this node's link stages and readiness (`ircu3_node::node::MeshNote`), as the node notes them
//! in each call. Like IRCu's `sendto_opmask_butone`, each one goes to this server's clients only; the host also logs
//! the readiness lines ([`ServerOutput::Log`](super::ServerOutput::Log)), as clients register only once the server
//! is ready.
//!
//! | Stage | Mask | Text |
//! |---|---|---|
//! | handshake refused, or the link lost before it | `SNO_NETWORK` | `Link with <server> refused: <reason>.` |
//! | handshake complete | `SNO_OLDSNO` | `Link with <server> established.` |
//! | handshake complete, details | `SNO_MESH` | `Handshake with <server> complete: protocol <p>, rules <r>, <server> is ready.` |
//! | this server synced from the peer | `SNO_NETWORK` | `Synced from <server>: <n> events in <t> s.` |
//! | the peer synced from this server | `SNO_MESH` | `<server> synced from us: <n> events in <t> s.` |
//! | protocol switch | `SNO_MESH` | `Link with <server> now on protocol <p>.` |
//! | link closed | `SNO_NETWORK` | `Link with <server> closed[: <reason>].` |
//! | this server ready | `SNO_NETWORK` | `This server is ready: joined with <n> linked servers in <t> s.` |
//! | this server not ready | `SNO_NETWORK` | `This server is no longer ready: <reason>.` |
//!
//! **Flapping.** A link that keeps failing must not flood the default mask: per peer, at most one refused or closed
//! line per [`QUIET_MS`]. The ones within that time are held back and counted, and the next line shown says how
//! many: `Link with <server> closed: Ping timeout. (3 more in the last 75 s)`. While some are held back, and the time
//! has not passed, the peer's other link lines are held back too (uncounted), so a link that comes and goes shows
//! one close and nothing else until it settles.

use ircu3_core::ids::ServerId;
use ircu3_node::node::MeshNote;

use super::Server;
use crate::snomask::{SNO_MESH, SNO_NETWORK, SNO_OLDSNO, text};

/// The least time between two refused or closed lines for the same peer (module docs).
pub(super) const QUIET_MS: u64 = 60_000;

/// The link lines held back for one peer (module docs).
#[derive(Debug, Clone, Copy, Default)]
pub(super) struct Quiet {
    /// Monotonic time (ns) of the last refused or closed line shown.
    shown_mono_ns: u64,
    /// Refused or closed lines held back since.
    held: u32,
}

impl Server {
    /// The notices of the notes the last node call took (module docs).
    pub(super) fn notice_mesh_notes(&mut self) {
        for note in self.node.take_mesh_notes() {
            self.notice_mesh_note(&note);
        }
    }

    fn notice_mesh_note(&mut self, note: &MeshNote) {
        let name = |s: &Server, peer: ServerId| s.server_name_of(peer);
        match note {
            MeshNote::LinkRefused { peer, reason } => {
                let t = text::link_refused(&name(self, *peer), reason);
                self.notice_link_end(*peer, &t);
            }
            MeshNote::LinkClosed { peer, reason } => {
                let t = text::link_closed(&name(self, *peer), reason.as_deref());
                self.notice_link_end(*peer, &t);
            }
            MeshNote::LinkEstablished {
                peer,
                protocol,
                rules_version,
                peer_ready,
            } => {
                if self.link_quiet(*peer) {
                    return;
                }
                let server = name(self, *peer);
                self.snotice(SNO_OLDSNO, &text::link_established(&server));
                let t = text::link_handshake(&server, *protocol, *rules_version, *peer_ready);
                self.snotice(SNO_MESH, &t);
            }
            MeshNote::SyncedFrom { peer, events, ms } => {
                if !self.link_quiet(*peer) {
                    let t = text::synced_from(&name(self, *peer), *events, *ms);
                    self.snotice(SNO_NETWORK, &t);
                }
            }
            MeshNote::SyncedTo { peer, events, ms } => {
                if !self.link_quiet(*peer) {
                    let t = text::synced_to(&name(self, *peer), *events, *ms);
                    self.snotice(SNO_MESH, &t);
                }
            }
            MeshNote::ProtocolSwitched { peer, protocol } => {
                if !self.link_quiet(*peer) {
                    let t = text::link_protocol(&name(self, *peer), *protocol);
                    self.snotice(SNO_MESH, &t);
                }
            }
            MeshNote::Ready { servers, ms, alone } => {
                self.ready_line(&text::server_ready(*servers, *ms, *alone));
            }
            MeshNote::NotReady { reason } => {
                self.ready_line(&text::server_not_ready(reason));
            }
        }
    }

    /// Whether `peer`'s link lines are held back now: some refused or closed line was, within [`QUIET_MS`].
    fn link_quiet(&self, peer: ServerId) -> bool {
        let now = self.now.mono_ns;
        self.link_quiet.get(&peer).is_some_and(|q| {
            q.held > 0 && now.saturating_sub(q.shown_mono_ns) < QUIET_MS * 1_000_000
        })
    }

    /// A refused or closed line `t` for `peer`, on `SNO_NETWORK` unless one was shown within [`QUIET_MS`].
    fn notice_link_end(&mut self, peer: ServerId, t: &str) {
        let now = self.now.mono_ns;
        let quiet_ns = QUIET_MS * 1_000_000;
        // Forget peers whose last line is long past and held nothing back.
        self.link_quiet
            .retain(|_, q| q.held > 0 || now.saturating_sub(q.shown_mono_ns) < quiet_ns);
        let q = self.link_quiet.entry(peer).or_default();
        let since = now.saturating_sub(q.shown_mono_ns);
        if q.shown_mono_ns != 0 && since < quiet_ns {
            q.held += 1;
            return;
        }
        let line = if q.held > 0 {
            format!("{t}{}", text::held_back(q.held, since / 1_000_000))
        } else {
            t.to_string()
        };
        // Monotonic 0 is the start of time in tests; never let it read as "no line shown yet".
        *q = Quiet {
            shown_mono_ns: now.max(1),
            held: 0,
        };
        self.snotice(SNO_NETWORK, &line);
    }

    /// A readiness line: a server notice on `SNO_NETWORK`, and the same text for the host's log (a server that has
    /// just started has no client yet to see that it became ready).
    fn ready_line(&mut self, t: &str) {
        self.snotice(SNO_NETWORK, t);
        self.log_info(t.to_string());
    }
}
