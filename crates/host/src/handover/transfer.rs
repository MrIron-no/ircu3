//! Turning an exported runtime's transport handles into descriptors that can cross to another process, and back.
//!
//! The descriptors travel in one fixed order ([`FdLayout`]): the listeners (by [`ListenerRecord::handle`]), then the
//! admin listener if there is one, then every connection (by its record's `handle`). A kTLS connection's
//! `KtlsHandoff` goes into its record: the traffic secrets were recorded at export, plaintext the stream had already
//! taken off the socket is appended to `unread` (it comes first for the successor), and a pending KeyUpdate answer is
//! flagged. Plain TCP descriptors are the connection as they are.
//!
//! The exporting process keeps its own copies of the descriptors ([`Detached::fds`]: sending duplicates them), so a
//! handover that fails before `Commit` can [`attach`] them again and resume.

use std::collections::BTreeMap;
use std::io;
use std::os::fd::OwnedFd;

use ircu3_platform::KtlsHandoff;
use serde::{Deserialize, Serialize};

use super::state::{HandoverState, ListenerRecord, TransportKind};
use crate::runtime::{ConnStream, Handles};

/// How many descriptors of each kind travel, in order.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct FdLayout {
    pub listeners: u32,
    pub admin: bool,
    pub streams: u32,
}

impl FdLayout {
    pub fn total(&self) -> usize {
        self.listeners as usize + usize::from(self.admin) + self.streams as usize
    }
}

/// An exported runtime as descriptors.
pub struct Detached {
    /// In [`FdLayout`] order.
    pub fds: Vec<OwnedFd>,
    pub layout: FdLayout,
}

/// Why the handles cannot leave the process.
#[derive(Debug, thiserror::Error)]
pub enum DetachError {
    /// A connection runs TLS in userspace (`[upgrade] enabled = false`): only plaintext connections (and kTLS ones)
    /// can be handed to another process. The handles come back untouched.
    #[error(
        "{count} connection(s) use TLS in userspace (upgrade.enabled=false): only plaintext and kTLS connections can be handed over"
    )]
    Userspace { count: usize, handles: Box<Handles> },
    #[error("cannot take a descriptor out of a connection: {0}")]
    Io(#[from] io::Error),
}

/// Takes the descriptors out of `handles` (and the admin listener's, if any) and completes `state`'s records with
/// what kTLS connections hand over besides their descriptor (see the module docs).
pub fn detach(
    state: &mut HandoverState,
    handles: Handles,
    admin: Option<OwnedFd>,
) -> Result<Detached, DetachError> {
    let count = handles
        .streams
        .iter()
        .filter(|s| s.transport_kind() == TransportKind::Rustls)
        .count();
    if count > 0 {
        return Err(DetachError::Userspace {
            count,
            handles: Box::new(handles),
        });
    }
    let Handles {
        streams,
        mesh_listener,
        client_listeners,
        p10_listener,
    } = handles;
    let mut fds = Vec::with_capacity(3 + client_listeners.len() + streams.len());
    let listeners = 1 + client_listeners.len() + usize::from(p10_listener.is_some());
    fds.push(OwnedFd::from(mesh_listener.into_std()?));
    for l in client_listeners {
        fds.push(OwnedFd::from(l.into_std()?));
    }
    if let Some(l) = p10_listener {
        fds.push(OwnedFd::from(l.into_std()?));
    }
    let has_admin = admin.is_some();
    fds.extend(admin);
    let mut handoffs = BTreeMap::new();
    let stream_count = streams.len();
    for (handle, stream) in streams.into_iter().enumerate() {
        let (fd, handoff) = stream.into_fd()?;
        fds.push(fd);
        if let Some(h) = handoff {
            handoffs.insert(u32::try_from(handle).unwrap_or(u32::MAX), h);
        }
    }
    for c in &mut state.clients {
        if let Some(h) = handoffs.remove(&c.handle) {
            complete(&mut c.unread, &mut c.key_update_pending, h);
        }
    }
    for l in &mut state.links {
        if let Some(h) = handoffs.remove(&l.handle) {
            complete(&mut l.unread, &mut l.key_update_pending, h);
        }
    }
    for l in &mut state.p10_links {
        if let Some(h) = handoffs.remove(&l.handle) {
            complete(&mut l.unread, &mut l.key_update_pending, h);
        }
    }
    Ok(Detached {
        fds,
        layout: FdLayout {
            listeners: u32::try_from(listeners).unwrap_or(u32::MAX),
            admin: has_admin,
            streams: u32::try_from(stream_count).unwrap_or(u32::MAX),
        },
    })
}

/// A record's share of a kTLS handoff: buffered plaintext comes before what the record had not handed over yet.
fn complete(unread: &mut Vec<u8>, key_update_pending: &mut bool, handoff: KtlsHandoff) {
    let KtlsHandoff {
        buffered,
        key_update_pending: pending,
        ..
    } = handoff;
    if !buffered.is_empty() {
        let mut all = buffered;
        all.append(unread);
        *unread = all;
    }
    *key_update_pending |= pending;
}

/// Handed-over descriptors made into listeners and connections again.
pub struct Attached {
    /// Every listener with its record, in record order.
    pub listeners: Vec<(ListenerRecord, std::net::TcpListener)>,
    pub admin: Option<std::net::TcpListener>,
    /// Indexed by the records' `handle`.
    pub streams: Vec<ConnStream>,
}

/// Why handed-over descriptors do not fit their state.
#[derive(Debug, thiserror::Error)]
pub enum AttachError {
    #[error("expected {expected} descriptors, got {got}")]
    Count { expected: usize, got: usize },
    #[error("the state has {records} listener records, the layout {layout}")]
    Listeners { records: usize, layout: u32 },
    #[error("no record for connection handle {0}")]
    NoRecord(u32),
    #[error("connection handle {handle}: {error}")]
    Stream { handle: u32, error: io::Error },
    #[error(transparent)]
    Io(#[from] io::Error),
}

/// Rebuilds the listeners and connections of `state` from `fds` (in `layout` order). Needs a tokio runtime (the
/// connections are registered with it; the listeners are returned non-blocking, as std listeners).
pub fn attach(
    state: &HandoverState,
    layout: FdLayout,
    fds: Vec<OwnedFd>,
) -> Result<Attached, AttachError> {
    if fds.len() != layout.total() {
        return Err(AttachError::Count {
            expected: layout.total(),
            got: fds.len(),
        });
    }
    if state.listeners.len() != layout.listeners as usize {
        return Err(AttachError::Listeners {
            records: state.listeners.len(),
            layout: layout.listeners,
        });
    }
    let mut fds = fds.into_iter();
    let mut by_handle: Vec<Option<std::net::TcpListener>> = Vec::new();
    for fd in fds.by_ref().take(layout.listeners as usize) {
        let l = std::net::TcpListener::from(fd);
        l.set_nonblocking(true)?;
        by_handle.push(Some(l));
    }
    let mut listeners = Vec::new();
    for record in &state.listeners {
        let l = usize::try_from(record.handle)
            .ok()
            .and_then(|i| by_handle.get_mut(i))
            .and_then(Option::take)
            .ok_or(AttachError::Listeners {
                records: state.listeners.len(),
                layout: layout.listeners,
            })?;
        listeners.push((record.clone(), l));
    }
    let admin = match layout.admin {
        true => {
            let l = std::net::TcpListener::from(fds.next().ok_or(AttachError::Count {
                expected: layout.total(),
                got: 0,
            })?);
            l.set_nonblocking(true)?;
            Some(l)
        }
        false => None,
    };
    let mut kinds = BTreeMap::new();
    for c in &state.clients {
        kinds.insert(
            c.handle,
            (c.transport, c.secrets.clone(), c.key_update_pending),
        );
    }
    for l in &state.links {
        kinds.insert(
            l.handle,
            (l.transport, l.secrets.clone(), l.key_update_pending),
        );
    }
    for l in &state.p10_links {
        kinds.insert(
            l.handle,
            (l.transport, l.secrets.clone(), l.key_update_pending),
        );
    }
    let mut streams = Vec::with_capacity(layout.streams as usize);
    for (i, fd) in fds.enumerate() {
        let handle = u32::try_from(i).unwrap_or(u32::MAX);
        let (kind, secrets, key_update_pending) =
            kinds.remove(&handle).ok_or(AttachError::NoRecord(handle))?;
        let handoff = secrets.map(|secrets| KtlsHandoff {
            secrets,
            buffered: Vec::new(),
            key_update_pending,
        });
        let stream = ConnStream::from_fd(fd, kind, handoff)
            .map_err(|error| AttachError::Stream { handle, error })?;
        streams.push(stream);
    }
    Ok(Attached {
        listeners,
        admin,
        streams,
    })
}
