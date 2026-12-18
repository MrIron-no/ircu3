//! What this server does when it is hot reloaded.
//!
//! **Hot reload notice** (hot-reload.md "Server notice"): once adopted, the host passes
//! [`ServerInput::HotReloaded`](super::ServerInput::HotReloaded); when the node is Ready this server emits a
//! `ServerReloaded` event, and every server that applies it notices its operators (`SNO_NETWORK`,
//! `<server> hot reloaded (<build>, frozen <n> ms)`, unless `reload_notices` is off there). An event older than
//! [`RELOAD_NOTICE_MAX_AGE_MS`] when it arrives (a heal after a long split) is not noticed.

use ircu3_core::event::{Event, Payload};
use ircu3_node::io::{InjectOp, Input};

use super::{Pending, Server};
use crate::snomask::{SNO_NETWORK, text};

/// A `ServerReloaded` stamped longer ago than this (wall clock) when it is inserted here is not noticed.
pub const RELOAD_NOTICE_MAX_AGE_MS: u64 = 60_000;

impl Server {
    /// A hot reload waiting for the node to be Ready (see the module docs). Called at each view flush while the node
    /// is Ready.
    pub(super) fn announce_reload(&mut self) {
        let Some((build, freeze_ms)) = self.pending_reload.take() else {
            return;
        };
        self.background(InjectOp::Reloaded { build, freeze_ms });
    }

    /// The `ServerReloaded` events among `inserted` (fresh ones only): notices (see the module docs).
    pub(super) fn notice_reloads(&mut self, inserted: &[Event]) {
        let now = self.now.wall_ms;
        for e in inserted {
            if let Payload::ServerReloaded { build, freeze_ms } = &e.payload
                && e.stamp.wall_ms.saturating_add(RELOAD_NOTICE_MAX_AGE_MS) >= now
            {
                let name = self.server_name_of(e.origin.server);
                self.notice_reload(&name, build, *freeze_ms);
            }
        }
    }

    fn notice_reload(&mut self, server: &str, build: &str, freeze_ms: u64) {
        if self.cfg.reload_notices {
            self.snotice(SNO_NETWORK, &text::hot_reloaded(server, build, freeze_ms));
        }
    }

    /// Submit an op of the server's own; a refusal is a warning for the host's log.
    fn background(&mut self, op: InjectOp) {
        let request = self.alloc_request();
        self.pending.insert(request, Pending::Background);
        self.node_input(Input::Inject { request, op });
    }
}
