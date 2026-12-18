//! Client connections of the runtime: client listeners, accepting (TLS or plaintext) and one
//! client task per connection pumping bytes between the socket and the actor (see the parent
//! module's docs for the accounting and limits).
//!
//! **Admission** (IRCu `add_connection` in `s_bsd.c`) happens before a connection costs a TLS
//! handshake, in this order, each refusal closing the connection at once:
//! 0. A listener with a `mask` (`[[port]]`, IRCu's `Port` `mask`) closes a TCP peer outside it before reading a byte.
//! 1. Concurrent caps, counted from accept until the connection closes ([`ClientShared::take_slots`]): one of
//!    [`ClientLimits::max_clients`], at most [`ClientLimits::max_clients_per_ip`] per IPv4 address or IPv6 /64 and
//!    [`ClientLimits::max_clients_per_48`] per IPv6 /48.
//! 2. Listeners with a handshake (TLS, WebSocket), held until it ends ([`ClientShared::take_handshake`]): one of
//!    [`ClientLimits::max_handshakes`] and at most [`ClientLimits::max_handshakes_per_ip`] per address or /64.
//! 3. IRCu's IP registry (`IPcheck_local_connect`; [`Command::ClientAdmit`] to the actor): a host reconnecting too
//!    fast is refused; a plaintext IRC connection is told `ERROR :Your host is trying to (re)connect too fast --
//!    throttled` first, a TLS or WebSocket one is just closed (there is no session to say it in yet).
//! 4. TLS: the ClientHello must start within [`ClientLimits::first_byte_timeout`] and the handshake (TLS, then the
//!    WebSocket upgrade) end within `CLIENT_HANDSHAKE_TIMEOUT` of accept; a failure gives the IP registry its count
//!    back ([`Command::ClientAbandoned`]).
//!
//! All of it runs on the address the connection comes from: [`admit`] takes that address as an argument. A listener
//! that learns the real client address only from the connection itself runs a bounded pre-admission phase first
//! (`preamble.rs`, ircu2 `feat/proxy-protocol`): it holds one of [`ClientLimits::max_handshakes`] (not the per-address
//! cap: its TCP peer is the proxy, which carries many clients), and then steps 1 to 3 run on the real address, so
//! IPcheck and the caps count the client, not the proxy:
//! - `proxy = "yes"`: a PROXY protocol header within `PROXY_HEADER_TIMEOUT` of accept, before anything else (the TLS
//!   ClientHello included); anything else closes the connection without a word, as do a throttled address and a
//!   failed TLS handshake (nothing may be written before the header, and a proxy's peer cannot read plaintext).
//! - `proxy = "cloudflare"` (WebSocket): the TLS handshake (if any) and the upgrade request, whose
//!   `CF-Connecting-IP` is the address; IPcheck waits for it (ircu2 defers it the same way). A refusal is a `400`.
//!
//! WebSocket listeners answer the upgrade (`crate::ws`) before the connection is handed to the actor, which frames
//! and unframes its bytes from then on (`ClientUp::ws`).

use std::collections::BTreeMap;
use std::net::IpAddr;
use std::os::fd::AsFd;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use ircu3_irc::server::{ConnId, PeerInfo};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{Semaphore, mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio_rustls::TlsAcceptor;
use tracing::{debug, warn};

use super::admission::first_byte;
use super::pump::{self, Guard, LinkCtl, Parked, PumpState};
use super::{
    Command, ConnStream, accept_unless_paused, channels, read_failed, wait_shutdown, write_failed,
};
use crate::config::{ListenerOptions, ProxyMode};
use crate::tls::peer_cert_sha256;
use crate::ws;

mod preamble;

/// Default [`ClientLimits::max_clients`].
pub const DEFAULT_MAX_CLIENTS: usize = ircu3_irc::config::DEFAULT_MAX_CLIENTS;
/// Default [`ClientLimits::max_clients_per_ip`].
pub const DEFAULT_MAX_CLIENTS_PER_IP: usize = crate::config::DEFAULT_MAX_CLIENTS_PER_IP;
/// Default [`ClientLimits::max_clients_per_48`].
pub const DEFAULT_MAX_CLIENTS_PER_48: usize = crate::config::DEFAULT_MAX_CLIENTS_PER_48;
/// Default [`ClientLimits::max_handshakes`].
pub const DEFAULT_MAX_HANDSHAKES: usize = crate::config::DEFAULT_MAX_HANDSHAKES;
/// Default [`ClientLimits::max_handshakes_per_ip`].
pub const DEFAULT_MAX_HANDSHAKES_PER_IP: usize = crate::config::DEFAULT_MAX_HANDSHAKES_PER_IP;
/// Default [`ClientLimits::first_byte_timeout`].
pub const DEFAULT_FIRST_BYTE_TIMEOUT: Duration = Duration::from_secs(3);
/// Last line a client gets when the server shuts down.
const SHUTDOWN_ERROR: &[u8] = b"ERROR :Closing Link: (Server shutting down)\r\n";
/// On shutdown, a client's queued data gets this long to drain before the final `ERROR`.
const CLIENT_SHUTDOWN_FLUSH: Duration = Duration::from_millis(500);
/// Upper bound for a client's TLS handshake, from accept (the first byte included).
const CLIENT_HANDSHAKE_TIMEOUT: Duration = Duration::from_secs(10);
/// How long a refused plaintext connection gets to take its `ERROR` line.
const REFUSAL_WRITE_TIMEOUT: Duration = Duration::from_secs(1);
/// The most read from a client socket at once (the flood throttle's hard cap counts on it).
const CLIENT_READ_BUF: usize = ircu3_irc::flood::CLIENT_READ_BUF;

/// Default [`ClientLimits::tcp_user_timeout`]: 180 seconds on Linux, none elsewhere (unsupported).
pub const DEFAULT_TCP_USER_TIMEOUT: Option<Duration> = if cfg!(target_os = "linux") {
    Some(Duration::from_secs(180))
} else {
    None
};

/// Per-client limits. The SendQ is the client's class's (`Server::client_sendq`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ClientLimits {
    /// `TCP_USER_TIMEOUT` of client sockets (Linux; `[flood] tcp_user_timeout_secs`): a peer that stops
    /// acknowledging what is written to it is dropped after this long, which also covers a client whose reading is
    /// paused by the flood throttle. `None`: the kernel's default.
    pub tcp_user_timeout: Option<Duration>,
    /// A single write (or the flush after `ClientClose`) taking longer drops the client.
    pub write_timeout: Duration,
    /// Client connections open at once over all client listeners (TLS handshakes included); further ones are
    /// dropped at accept.
    pub max_clients: usize,
    /// Client connections from one IPv4 address or one IPv6 /64 open at once (over all listeners, TLS handshakes
    /// included); further ones from there are dropped at accept.
    pub max_clients_per_ip: usize,
    /// Client connections from one IPv6 /48 open at once; further ones from there are dropped at accept.
    pub max_clients_per_48: usize,
    /// TLS handshakes in progress at once over all listeners; further TLS connections are dropped at accept.
    pub max_handshakes: usize,
    /// TLS handshakes in progress at once from one IPv4 address or one IPv6 /64.
    pub max_handshakes_per_ip: usize,
    /// A TLS connection that sends nothing (no ClientHello) this long after accept is dropped.
    pub first_byte_timeout: Duration,
}

impl Default for ClientLimits {
    fn default() -> Self {
        ClientLimits {
            tcp_user_timeout: DEFAULT_TCP_USER_TIMEOUT,
            write_timeout: Duration::from_secs(30),
            max_clients: DEFAULT_MAX_CLIENTS,
            max_clients_per_ip: DEFAULT_MAX_CLIENTS_PER_IP,
            max_clients_per_48: DEFAULT_MAX_CLIENTS_PER_48,
            max_handshakes: DEFAULT_MAX_HANDSHAKES,
            max_handshakes_per_ip: DEFAULT_MAX_HANDSHAKES_PER_IP,
            first_byte_timeout: DEFAULT_FIRST_BYTE_TIMEOUT,
        }
    }
}

/// A bound client listener: TLS with `tls`, plaintext without; `options` for WebSocket, proxies and a mask.
pub struct ClientListener {
    pub listener: TcpListener,
    pub tls: Option<TlsAcceptor>,
    pub options: ListenerOptions,
}

impl ClientListener {
    /// A listener without options (an IRC listener, TLS with `tls`).
    #[cfg_attr(not(test), allow(dead_code))]
    pub fn new(listener: TcpListener, tls: Option<TlsAcceptor>) -> ClientListener {
        ClientListener {
            listener,
            tls,
            options: ListenerOptions::default(),
        }
    }
}

/// How a client task's main phase ended.
enum ClientEnd {
    /// Peer closed, I/O error, write stall or overflow: drop the connection now.
    Drop,
    /// The server closed the client: flush what is queued, then close.
    Flush,
    /// Shutdown (or the actor is gone): flush briefly, then send a final `ERROR`.
    Shutdown,
    /// The actor is gone and everything queued was written: send the final `ERROR`.
    Drained,
    /// Hand the connection back (hot reload).
    Park(oneshot::Sender<Parked>),
}

/// A connection through its preamble (`preamble.rs`), ready for the actor.
struct Ready {
    stream: ConnStream,
    peer: PeerInfo,
    /// The client's slot permits.
    slots: Guard,
    /// WebSocket: how lines travel.
    ws: Option<ws::Mode>,
    /// Bytes read after the WebSocket upgrade request (the client's first frames).
    unread: Vec<u8>,
}

/// Registers a client connection with the actor and pumps bytes until it ends, then reports
/// `ClientDown`. Its slot permits live as long as the connection, wherever its task runs (they move with a parked
/// connection).
async fn run_client(
    cmd: mpsc::Sender<Command>,
    conn: ConnId,
    ready: Ready,
    limits: ClientLimits,
    shutdown: watch::Receiver<bool>,
) {
    let Ready {
        stream,
        peer,
        slots,
        ws,
        unread,
    } = ready;
    let (ports, task) = channels(0);
    if cmd
        .send(Command::ClientUp {
            conn,
            peer,
            ports,
            ws,
        })
        .await
        .is_err()
    {
        return;
    }
    let state = task.pump(stream, Vec::new(), unread, Some(slots));
    pump_client(cmd, conn, state, limits, shutdown, false, ws).await;
}

/// Pumps bytes of client `conn` until it ends, then reports `ClientDown`; returns without a
/// report once parked (the connection lives on). `paused`: reading starts paused by the flood
/// throttle (a thawed or adopted connection the server holds throttled; given here rather than
/// as a [`LinkCtl::PauseRead`], which could lose the race against bytes already waiting). `ws`: a WebSocket
/// connection (its final `ERROR` goes out framed, followed by a Close).
pub(super) async fn pump_client(
    cmd: mpsc::Sender<Command>,
    conn: ConnId,
    mut state: PumpState,
    limits: ClientLimits,
    mut shutdown: watch::Receiver<bool>,
    mut paused: bool,
    ws: Option<ws::Mode>,
) {
    // `paused` is kept across an abandoned freeze.
    loop {
        let (mut reader, mut writer, mut ctl, guard) = pump::split(state, CLIENT_READ_BUF);
        let gate = reader.gate(paused);
        let what = format!("client {}", conn.0);
        // `Some(true)` once the actor dropped the writer and everything queued was written.
        let ended = {
            let write = writer.run(limits.write_timeout);
            tokio::pin!(write);
            let read = reader.run(&cmd, |data| Command::ClientBytes { conn, data });
            tokio::pin!(read);
            let end = loop {
                break tokio::select! {
                    // The writer closes when the server closed the client (with a `Close`), or when
                    // the actor dropped it on its way out (shutdown): then everything queued was
                    // written.
                    r = &mut write => match (r, ctl.try_recv()) {
                        (Ok(()), Err(mpsc::error::TryRecvError::Disconnected)) => ClientEnd::Drained,
                        (Ok(()), _) => ClientEnd::Drop,
                        (Err(e), _) => {
                            write_failed(&what, e);
                            ClientEnd::Drop
                        }
                    },
                    r = &mut read => {
                        read_failed(&what, r);
                        ClientEnd::Drop
                    }
                    ctl = ctl.recv() => match ctl {
                        Some(LinkCtl::Close) => ClientEnd::Flush,
                        Some(LinkCtl::Abort) => ClientEnd::Drop,
                        Some(LinkCtl::Park(reply)) => ClientEnd::Park(reply),
                        Some(LinkCtl::PauseRead) => {
                            paused = true;
                            gate.send_replace(true);
                            continue;
                        }
                        Some(LinkCtl::ResumeRead) => {
                            paused = false;
                            gate.send_replace(false);
                            continue;
                        }
                        None => ClientEnd::Shutdown,
                    },
                    () = wait_shutdown(&mut shutdown) => ClientEnd::Shutdown,
                };
            };
            match end {
                ClientEnd::Drop => Ok(None),
                ClientEnd::Drained => Ok(Some(true)),
                ClientEnd::Park(reply) => Err(reply),
                ClientEnd::Flush => tokio::select! {
                    r = tokio::time::timeout(limits.write_timeout, &mut write) => {
                        if r.is_err() {
                            debug!(conn = conn.0, "flush after close stalled; dropping client");
                        }
                        Ok(None)
                    }
                    Some(LinkCtl::Park(reply)) = ctl.recv() => Err(reply),
                    () = wait_shutdown(&mut shutdown) => Ok(None),
                },
                // The actor stops on shutdown and drops the writer, ending `write` once drained.
                ClientEnd::Shutdown => Ok(tokio::time::timeout(CLIENT_SHUTDOWN_FLUSH, &mut write)
                    .await
                    .ok()
                    .map(|r| r.is_ok())),
            }
        };
        match ended {
            Err(reply) => {
                let parked = pump::park(reader, writer, ctl, guard);
                match pump::hand_over(reply, parked) {
                    None => return,
                    // The freeze was abandoned: carry on.
                    Some(back) => state = back,
                }
            }
            Ok(drained) => {
                if drained == Some(true) {
                    let last = match ws {
                        None => SHUTDOWN_ERROR.to_vec(),
                        Some(mode) => {
                            let mut f = ws::Encoder::frame_line_once(mode, SHUTDOWN_ERROR);
                            f.extend_from_slice(&ws::close_frame(ws::CLOSE_GOING_AWAY));
                            f
                        }
                    };
                    writer.write_final(&last, CLIENT_SHUTDOWN_FLUSH).await;
                }
                writer.shutdown(CLIENT_SHUTDOWN_FLUSH).await;
                let _ = cmd.send(Command::ClientDown { conn }).await;
                drop(guard);
                return;
            }
        }
    }
}

/// Shared by every client listener of a runtime.
#[derive(Clone)]
pub(super) struct ClientShared {
    pub(super) cmd: mpsc::Sender<Command>,
    /// Source of [`ConnId`]s: monotonic from 1, never reused by the runtime.
    pub(super) next_conn: Arc<AtomicU64>,
    /// One permit per open client connection.
    pub(super) slots: Arc<Semaphore>,
    /// Open client connections per IPv4 address or IPv6 /64.
    pub(super) per_ip: IpSlots,
    /// Open client connections per IPv6 /48.
    pub(super) per_48: IpSlots,
    /// One permit per TLS handshake in progress.
    pub(super) handshakes: Arc<Semaphore>,
    /// TLS handshakes in progress per IPv4 address or IPv6 /64.
    pub(super) handshakes_per_ip: IpSlots,
    pub(super) limits: ClientLimits,
    /// Hand every TLS connection to the kernel at the end of its handshake (`[upgrade] enabled`).
    pub(super) ktls: bool,
    /// Client connections accepted and not yet handed to the actor: admission and TLS handshake in progress (a
    /// handover's drain waits for them).
    pub(super) handshaking: Arc<AtomicUsize>,
    /// `websocket_allowed_origins` (empty: any `Origin`).
    pub(super) allowed_origins: Arc<Vec<String>>,
}

impl ClientShared {
    /// Shared state for client listeners under `limits`, sending to `cmd`, numbering connections from `next_conn`.
    pub(super) fn new(
        cmd: mpsc::Sender<Command>,
        next_conn: Arc<AtomicU64>,
        limits: ClientLimits,
        ktls: bool,
    ) -> ClientShared {
        ClientShared {
            cmd,
            next_conn,
            slots: Arc::new(Semaphore::new(limits.max_clients)),
            per_ip: IpSlots::default(),
            per_48: IpSlots::per_48(),
            handshakes: Arc::new(Semaphore::new(limits.max_handshakes)),
            handshakes_per_ip: IpSlots::default(),
            limits,
            ktls,
            handshaking: Arc::new(AtomicUsize::new(0)),
            allowed_origins: Arc::default(),
        }
    }

    /// The slots a connection from `ip` holds while it is open, unless a cap is reached (the reason).
    pub(super) fn take_slots(&self, ip: IpAddr) -> Result<Guard, &'static str> {
        let ip_slot = self
            .per_ip
            .try_acquire(ip, self.limits.max_clients_per_ip)
            .ok_or("too many clients from this address")?;
        let net_slot = self
            .per_48
            .try_acquire(ip, self.limits.max_clients_per_48)
            .ok_or("too many clients from this /48")?;
        let permit = self
            .slots
            .clone()
            .try_acquire_owned()
            .map_err(|_| "too many clients")?;
        Ok(Box::new((permit, ip_slot, net_slot)))
    }

    /// The slots of an adopted connection (hot reload): counted, never refused.
    pub(super) fn adopt_slots(&self, ip: Option<IpAddr>) -> Guard {
        let ip_slot = ip.and_then(|ip| self.per_ip.try_acquire(ip, usize::MAX));
        let net_slot = ip.and_then(|ip| self.per_48.try_acquire(ip, usize::MAX));
        let permit = self.slots.clone().try_acquire_owned().ok();
        Box::new((permit, ip_slot, net_slot))
    }

    /// What a connection whose address arrives in-band (a proxy listener) holds until it has that address: one of
    /// [`ClientLimits::max_handshakes`], unless they are all taken. Not counted per address: the TCP peer is the
    /// proxy, which carries many clients (the per-address caps apply to the real address afterwards).
    pub(super) fn take_preamble(&self) -> Result<Guard, &'static str> {
        let permit = self
            .handshakes
            .clone()
            .try_acquire_owned()
            .map_err(|_| "too many handshakes")?;
        Ok(Box::new(permit))
    }

    /// The slots a TLS handshake from `ip` holds until it ends, unless a cap is reached (the reason).
    pub(super) fn take_handshake(&self, ip: IpAddr) -> Result<Guard, &'static str> {
        let ip_slot = self
            .handshakes_per_ip
            .try_acquire(ip, self.limits.max_handshakes_per_ip)
            .ok_or("too many TLS handshakes from this address")?;
        let permit = self
            .handshakes
            .clone()
            .try_acquire_owned()
            .map_err(|_| "too many TLS handshakes")?;
        Ok(Box::new((permit, ip_slot)))
    }
}

/// What [`admit`] lets through: the slots the connection holds while open, and those of its handshake.
pub(super) struct Admitted {
    slots: Guard,
    handshake: Option<Guard>,
}

/// Admission of a connection from `ip` (steps 1 and 2 of the module docs): the caps, counted from now on.
/// `handshake`: the connection starts with a handshake (TLS, WebSocket). The IP registry (step 3) follows in the
/// connection's task. A listener whose clients' real address arrives in-band (a proxy) calls this once it has that
/// address.
pub(super) fn admit(
    shared: &ClientShared,
    ip: IpAddr,
    handshake: bool,
) -> Result<Admitted, &'static str> {
    let slots = shared.take_slots(ip)?;
    let handshake = if handshake {
        Some(shared.take_handshake(ip)?)
    } else {
        None
    };
    Ok(Admitted { slots, handshake })
}

/// IRCu's IP registry on `conn` from `ip` (step 3): whether the actor admits it. A runtime that stopped admits
/// nothing.
async fn ipcheck(cmd: &mpsc::Sender<Command>, conn: ConnId, ip: IpAddr) -> bool {
    let (reply, verdict) = oneshot::channel();
    if cmd
        .send(Command::ClientAdmit { conn, ip, reply })
        .await
        .is_err()
    {
        return false;
    }
    verdict.await.unwrap_or(false)
}

/// Counts one client TLS handshake in progress while it lives.
struct Handshaking(Arc<AtomicUsize>);

impl Handshaking {
    fn new(count: &Arc<AtomicUsize>) -> Handshaking {
        count.fetch_add(1, Ordering::SeqCst);
        Handshaking(count.clone())
    }
}

impl Drop for Handshaking {
    fn drop(&mut self) {
        self.0.fetch_sub(1, Ordering::SeqCst);
    }
}

/// Counts open connections per IPv4 address and per IPv6 /64 (one host usually gets a whole /64), or, made with
/// [`IpSlots::per_48`], per IPv6 /48 (IPv4 is not counted there). IPv4-mapped IPv6 addresses count as their IPv4
/// address.
#[derive(Clone)]
pub(super) struct IpSlots {
    map: Arc<Mutex<BTreeMap<IpAddr, usize>>>,
    /// The IPv6 prefix length counted; IPv4 only with 64 (per host).
    v6_prefix: u32,
}

impl Default for IpSlots {
    fn default() -> IpSlots {
        IpSlots {
            map: Arc::default(),
            v6_prefix: 64,
        }
    }
}

/// The address `ip` is counted under in slots of IPv6 prefix `v6_prefix`: IPv4 as is (also when IPv4-mapped) for
/// per-host slots and not at all otherwise, IPv6 cut to the prefix.
fn ip_key(ip: IpAddr, v6_prefix: u32) -> Option<IpAddr> {
    match ip.to_canonical() {
        IpAddr::V4(v4) => (v6_prefix == 64).then_some(IpAddr::V4(v4)),
        IpAddr::V6(v6) => {
            let mask = !(u128::MAX >> v6_prefix);
            Some(IpAddr::V6((u128::from(v6) & mask).into()))
        }
    }
}

/// One open connection from `ip`'s address or prefix; released on drop. `key` is `None` when not counted.
pub(super) struct IpSlot {
    slots: IpSlots,
    key: Option<IpAddr>,
}

impl IpSlots {
    /// Slots per IPv6 /48; IPv4 connections are not counted (always get a slot).
    pub(super) fn per_48() -> IpSlots {
        IpSlots {
            map: Arc::default(),
            v6_prefix: 48,
        }
    }

    /// A slot for `ip` unless its address or prefix already has `max` connections open.
    pub(super) fn try_acquire(&self, ip: IpAddr, max: usize) -> Option<IpSlot> {
        let Some(ip) = ip_key(ip, self.v6_prefix) else {
            return Some(IpSlot {
                slots: self.clone(),
                key: None,
            });
        };
        let mut map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        let n = map.entry(ip).or_insert(0);
        if *n >= max {
            if *n == 0 {
                map.remove(&ip);
            }
            return None;
        }
        *n += 1;
        Some(IpSlot {
            slots: self.clone(),
            key: Some(ip),
        })
    }

    #[cfg(test)]
    fn open(&self, ip: IpAddr) -> usize {
        let map = self.map.lock().unwrap_or_else(|e| e.into_inner());
        ip_key(ip, self.v6_prefix)
            .and_then(|k| map.get(&k).copied())
            .unwrap_or(0)
    }

    #[cfg(test)]
    fn tracked(&self) -> usize {
        self.map.lock().unwrap_or_else(|e| e.into_inner()).len()
    }
}

impl Drop for IpSlot {
    fn drop(&mut self) {
        let Some(key) = self.key else {
            return;
        };
        let mut map = self.slots.map.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(n) = map.get_mut(&key) {
            *n -= 1;
            if *n == 0 {
                map.remove(&key);
            }
        }
    }
}

/// Runs a client's TLS handshake; with `ktls` the kernel takes the connection over at its end (a failed install
/// drops the connection; `ircu3_platform::stats` counts it). Returns the stream and the SHA-256 of the client's
/// certificate, if it presented one (SASL EXTERNAL, WHO `z`).
async fn tls_accept(
    acceptor: &TlsAcceptor,
    tcp: TcpStream,
    ktls: bool,
) -> std::io::Result<(ConnStream, Option<String>)> {
    if ktls {
        let hs = ircu3_platform::accept_ktls(acceptor.config(), tcp)
            .await
            .inspect_err(|e| {
                if matches!(e, ircu3_platform::KtlsError::Install(_)) {
                    warn!(error = %e, "kTLS install failed; client connection dropped");
                }
            })?;
        let cert_sha256 = peer_cert_sha256(hs.peer_certificates.as_deref());
        return Ok((ConnStream::Ktls(hs.stream), cert_sha256));
    }
    let stream = acceptor.accept(tcp).await?;
    let cert_sha256 = peer_cert_sha256(stream.get_ref().1.peer_certificates());
    Ok((tokio_rustls::TlsStream::from(stream).into(), cert_sha256))
}

/// The TLS handshake of a connection that passed admission: its first byte within `first_byte_timeout`, then
/// [`tls_accept`]. An error is the reason, for the log.
async fn tls_handshake(
    acceptor: &TlsAcceptor,
    tcp: TcpStream,
    ktls: bool,
    first_byte_timeout: Duration,
) -> Result<(ConnStream, Option<String>), String> {
    if !first_byte(&tcp, first_byte_timeout).await {
        return Err("sent nothing in time".into());
    }
    tls_accept(acceptor, tcp, ktls)
        .await
        .map_err(|e| e.to_string())
}

/// Accepts IRC clients (TLS when `tls` is given, as `options` say) and runs a client task for each that passes
/// admission (the module docs).
pub(super) async fn client_accept_loop(
    listener: Arc<TcpListener>,
    tls: Option<TlsAcceptor>,
    options: Arc<ListenerOptions>,
    shared: ClientShared,
    mut shutdown: watch::Receiver<bool>,
    mut paused: watch::Receiver<bool>,
) {
    let mut conns = JoinSet::new();
    let handshake = tls.is_some() || options.websocket;
    loop {
        let Some(accepted) = accept_unless_paused(&listener, &mut paused, &mut shutdown).await
        else {
            break;
        };
        while conns.try_join_next().is_some() {}
        let (tcp, from) = match accepted {
            Ok(a) => a,
            Err(e) => {
                warn!(error = %e, "client accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let peer_ip = from.ip().to_canonical();
        if !options.mask.is_empty() && !options.mask.iter().any(|m| m.contains(peer_ip)) {
            debug!(%from, "not in the listener's mask; dropping connection");
            continue;
        }
        // The address admission counts: the TCP peer, unless a proxy tells the real one later (the module docs).
        let early = match options.proxy {
            ProxyMode::No => admit(&shared, peer_ip, handshake).map(preamble::Early::Admitted),
            ProxyMode::Protocol | ProxyMode::Cloudflare => {
                shared.take_preamble().map(preamble::Early::Pending)
            }
        };
        let early = match early {
            Ok(e) => e,
            Err(why) => {
                debug!(%from, "{why}; dropping connection");
                continue;
            }
        };
        let conn = ConnId(shared.next_conn.fetch_add(1, Ordering::Relaxed));
        let accepted = preamble::Accepted {
            conn,
            tcp,
            from,
            early,
            tls: tls.clone(),
            options: options.clone(),
        };
        conns.spawn(serve_client(accepted, shared.clone(), shutdown.clone()));
    }
    drop(listener);
    while conns.join_next().await.is_some() {}
}

/// One accepted connection: its preamble (the module docs), then its client task.
async fn serve_client(
    accepted: preamble::Accepted,
    shared: ClientShared,
    mut shutdown: watch::Receiver<bool>,
) {
    let handshaking = Handshaking::new(&shared.handshaking);
    let (conn, from) = (accepted.conn, accepted.from);
    let _ = accepted.tcp.set_nodelay(true);
    if let Some(timeout) = shared.limits.tcp_user_timeout
        && let Err(e) = ircu3_platform::set_tcp_user_timeout(accepted.tcp.as_fd(), timeout)
    {
        debug!(%from, error = %e, "TCP_USER_TIMEOUT not set");
    }
    let deadline = tokio::time::Instant::now() + CLIENT_HANDSHAKE_TIMEOUT;
    // Set once the IP registry counted the connection: a later failure gives the count back.
    let mut ipchecked = false;
    let ready = tokio::select! {
        r = tokio::time::timeout_at(deadline, preamble::run(accepted, &shared, &mut ipchecked)) => {
            r.unwrap_or_else(|_| Err("handshake timed out".into()))
        }
        () = wait_shutdown(&mut shutdown) => Err("shutdown".into()),
    };
    let ready = match ready {
        Ok(r) => r,
        Err(why) => {
            debug!(%from, "client dropped before it opened: {why}");
            if ipchecked {
                let _ = shared.cmd.send(Command::ClientAbandoned { conn }).await;
            }
            return;
        }
    };
    drop(handshaking);
    run_client(shared.cmd, conn, ready, shared.limits, shutdown).await;
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ip_slots_cap_each_address_and_free_on_drop() {
        let slots = IpSlots::default();
        let a: IpAddr = "192.0.2.1".parse().expect("ip");
        let b: IpAddr = "2001:db8::1".parse().expect("ip");
        let a_mapped: IpAddr = "::ffff:192.0.2.1".parse().expect("ip");
        let first = slots.try_acquire(a, 2).expect("1st");
        let second = slots
            .try_acquire(a_mapped, 2)
            .expect("2nd, mapped is the same address");
        assert!(slots.try_acquire(a, 2).is_none(), "3rd over the cap");
        assert_eq!(slots.open(a), 2);
        let other = slots
            .try_acquire(b, 2)
            .expect("another address has its own cap");
        drop(first);
        assert_eq!(slots.open(a), 1);
        let third = slots.try_acquire(a, 2).expect("freed slot");
        drop((second, third, other));
        assert_eq!(slots.tracked(), 0, "no entries left behind");
        assert!(slots.try_acquire(a, 0).is_none());
        assert_eq!(slots.tracked(), 0, "a refused zero cap leaves no entry");
    }

    #[test]
    fn ip_slots_count_ipv6_per_64_and_mapped_ipv4_as_ipv4() {
        let slots = IpSlots::default();
        let ip = |s: &str| -> IpAddr { s.parse().expect("ip") };
        let first = slots.try_acquire(ip("2001:db8:1:2::1"), 2).expect("1st");
        let second = slots
            .try_acquire(ip("2001:db8:1:2:ffff:eeee:dddd:cccc"), 2)
            .expect("2nd in the same /64");
        assert!(
            slots.try_acquire(ip("2001:db8:1:2::99"), 2).is_none(),
            "the /64 is full"
        );
        assert_eq!(slots.open(ip("2001:db8:1:2::abcd")), 2);
        let other = slots
            .try_acquire(ip("2001:db8:1:3::1"), 2)
            .expect("the next /64 has its own cap");
        // IPv4-mapped addresses are IPv4: each address on its own, not grouped by a /64.
        let v4a = slots.try_acquire(ip("::ffff:192.0.2.1"), 1).expect("v4");
        let v4b = slots
            .try_acquire(ip("::ffff:192.0.2.2"), 1)
            .expect("another IPv4 address in the same ::ffff:0:0/96");
        assert!(slots.try_acquire(ip("192.0.2.1"), 1).is_none());
        assert_eq!(slots.tracked(), 4);
        drop((first, second, other, v4a, v4b));
        assert_eq!(slots.tracked(), 0);
    }

    #[test]
    fn ip_slots_per_48_count_ipv6_only() {
        let slots = IpSlots::per_48();
        let ip = |s: &str| -> IpAddr { s.parse().expect("ip") };
        let a = slots.try_acquire(ip("2001:db8:1:2::1"), 2).expect("1st");
        let b = slots
            .try_acquire(ip("2001:db8:1:ffff::1"), 2)
            .expect("2nd: another /64 of the same /48");
        assert!(
            slots.try_acquire(ip("2001:db8:1:3::1"), 2).is_none(),
            "the /48 is full"
        );
        let other = slots
            .try_acquire(ip("2001:db8:2::1"), 2)
            .expect("the next /48 has its own cap");
        // IPv4 is not counted per /48.
        let v4: Vec<_> = (0..5)
            .map(|_| slots.try_acquire(ip("192.0.2.1"), 2).expect("IPv4"))
            .collect();
        assert_eq!(slots.tracked(), 2);
        drop((a, b, other, v4));
        assert_eq!(slots.tracked(), 0);
    }

    #[test]
    fn take_slots_applies_the_per_address_per_48_and_overall_caps() {
        let (cmd, _rx) = mpsc::channel(1);
        let limits = ClientLimits {
            max_clients: 3,
            max_clients_per_ip: 2,
            max_clients_per_48: 2,
            max_handshakes: 2,
            max_handshakes_per_ip: 1,
            ..ClientLimits::default()
        };
        let shared = ClientShared::new(cmd, Arc::new(AtomicU64::new(1)), limits, false);
        let ip = |s: &str| -> IpAddr { s.parse().expect("ip") };
        let a1 = shared.take_slots(ip("192.0.2.1")).expect("1");
        let a2 = shared.take_slots(ip("192.0.2.1")).expect("2");
        assert_eq!(
            shared.take_slots(ip("192.0.2.1")).err(),
            Some("too many clients from this address")
        );
        let _v6 = shared.take_slots(ip("2001:db8:1:1::1")).expect("v6");
        assert_eq!(
            shared.take_slots(ip("192.0.2.2")).err(),
            Some("too many clients")
        );
        drop(a1);
        let _v6b = shared
            .take_slots(ip("2001:db8:1:2::1"))
            .expect("the freed slot, from another /64 of the same /48");
        drop(a2);
        assert_eq!(
            shared.take_slots(ip("2001:db8:1:3::1")).err(),
            Some("too many clients from this /48")
        );
        let h1 = shared.take_handshake(ip("192.0.2.9")).expect("handshake");
        assert_eq!(
            shared.take_handshake(ip("192.0.2.9")).err(),
            Some("too many TLS handshakes from this address")
        );
        let _h2 = shared.take_handshake(ip("192.0.2.10")).expect("handshake");
        assert_eq!(
            shared.take_handshake(ip("192.0.2.11")).err(),
            Some("too many TLS handshakes")
        );
        drop(h1);
        shared
            .take_handshake(ip("192.0.2.9"))
            .expect("freed handshake slot");
    }
}

/// A line-based IRC client for tests over any stream.
#[cfg(test)]
pub(crate) mod test_client {
    use std::net::SocketAddr;

    use base64::Engine as _;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    use tokio::net::TcpStream;

    use super::*;
    use crate::runtime::BoxedStream;

    /// How long a test waits for any one line.
    pub const LINE_WAIT: Duration = Duration::from_secs(10);

    pub struct TestClient {
        stream: BoxedStream,
        buf: Vec<u8>,
        /// Every line received so far.
        pub seen: Vec<String>,
    }

    /// An IRC client acceptor with a fresh self-signed certificate, for [`TestClient::tls`].
    pub fn tls_acceptor() -> TlsAcceptor {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ECDSA_P256_SHA256).expect("keygen");
        let cert = rcgen::CertificateParams::new(vec!["irc.test".to_string()])
            .expect("params")
            .self_signed(&key)
            .expect("self-sign");
        let der = rustls::pki_types::CertificateDer::from(cert.der().to_vec());
        let key = rustls::pki_types::PrivateKeyDer::try_from(key.serialize_der()).expect("pkcs8");
        crate::tls::client_acceptor(vec![der], key).expect("acceptor")
    }

    /// A test client's view of the server certificate: any is trusted, signatures are checked.
    #[derive(Debug)]
    struct TrustAnyServer(rustls::crypto::WebPkiSupportedAlgorithms);

    impl rustls::client::danger::ServerCertVerifier for TrustAnyServer {
        fn verify_server_cert(
            &self,
            _end_entity: &rustls::pki_types::CertificateDer<'_>,
            _intermediates: &[rustls::pki_types::CertificateDer<'_>],
            _server_name: &rustls::pki_types::ServerName<'_>,
            _ocsp_response: &[u8],
            _now: rustls::pki_types::UnixTime,
        ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        }

        fn verify_tls12_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls12_signature(message, cert, dss, &self.0)
        }

        fn verify_tls13_signature(
            &self,
            message: &[u8],
            cert: &rustls::pki_types::CertificateDer<'_>,
            dss: &rustls::DigitallySignedStruct,
        ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
            rustls::crypto::verify_tls13_signature(message, cert, dss, &self.0)
        }

        fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
            self.0.supported_schemes()
        }
    }

    /// The command (or numeric) of a server line: the token after the prefix.
    pub fn command(line: &str) -> &str {
        let mut words = line.split(' ');
        let first = words.next().unwrap_or_default();
        if first.starts_with(':') || first.starts_with('@') {
            // Tags, then prefix: skip both when present.
            let second = words.next().unwrap_or_default();
            if first.starts_with('@') && second.starts_with(':') {
                return words.next().unwrap_or_default();
            }
            return second;
        }
        first
    }

    impl TestClient {
        pub fn new(stream: BoxedStream) -> TestClient {
            TestClient {
                stream,
                buf: Vec::new(),
                seen: Vec::new(),
            }
        }

        pub async fn plain(addr: SocketAddr) -> TestClient {
            let tcp = TcpStream::connect(addr).await.expect("connect client");
            TestClient::new(Box::new(tcp))
        }

        /// A client over TLS to a listener with [`tls_acceptor`] (any server certificate is trusted).
        pub async fn tls(addr: SocketAddr) -> TestClient {
            let provider = Arc::new(rustls::crypto::aws_lc_rs::default_provider());
            let config = rustls::ClientConfig::builder_with_provider(provider.clone())
                .with_safe_default_protocol_versions()
                .expect("versions")
                .dangerous()
                .with_custom_certificate_verifier(Arc::new(TrustAnyServer(
                    provider.signature_verification_algorithms,
                )))
                .with_no_client_auth();
            let tcp = TcpStream::connect(addr).await.expect("connect client");
            let name = rustls::pki_types::ServerName::try_from("irc.test").expect("name");
            let stream = tokio_rustls::TlsConnector::from(Arc::new(config))
                .connect(name, tcp)
                .await
                .expect("client TLS handshake");
            TestClient::new(Box::new(stream))
        }

        pub async fn send(&mut self, line: &str) {
            let data = format!("{line}\r\n");
            self.stream_write(data.as_bytes()).await;
        }

        /// Writes `data` as is, in one write.
        pub async fn stream_write(&mut self, data: &[u8]) {
            self.stream.write_all(data).await.expect("client write");
        }

        /// The next line, `None` at end of stream; panics after [`LINE_WAIT`].
        pub async fn line(&mut self) -> Option<String> {
            loop {
                if let Some(end) = self.buf.iter().position(|&b| b == b'\n') {
                    let raw: Vec<u8> = self.buf.drain(..=end).collect();
                    let line = String::from_utf8_lossy(&raw)
                        .trim_end_matches(['\r', '\n'])
                        .to_string();
                    self.seen.push(line.clone());
                    return Some(line);
                }
                let mut chunk = [0u8; 4096];
                let n = tokio::time::timeout(LINE_WAIT, self.stream.read(&mut chunk))
                    .await
                    .unwrap_or_else(|_| panic!("no line within {LINE_WAIT:?}: {:?}", self.seen))
                    .unwrap_or(0);
                if n == 0 {
                    return None;
                }
                self.buf.extend_from_slice(&chunk[..n]);
            }
        }

        /// Skips lines until one whose command is `cmd`; answers `PING`s on the way.
        pub async fn expect(&mut self, cmd: &str) -> String {
            loop {
                let Some(line) = self.line().await else {
                    panic!("closed while waiting for {cmd}: {:?}", self.seen);
                };
                if command(&line) == cmd {
                    return line;
                }
                if command(&line) == "PING" {
                    let token = line.split_once(" :").map_or("", |(_, t)| t).to_string();
                    self.send(&format!("PONG :{token}")).await;
                }
            }
        }

        /// Sends `NICK`/`USER` and waits for `001`.
        pub async fn register(&mut self, nick: &str) -> String {
            self.send(&format!("NICK {nick}")).await;
            self.send(&format!("USER {nick} 0 * :{nick} test")).await;
            self.expect("001").await
        }

        /// SASL PLAIN for `account`/`password`; returns the final numeric (`903` or `904`).
        pub async fn sasl_plain(&mut self, account: &str, password: &str) -> String {
            self.send("CAP LS 302").await;
            self.expect("CAP").await;
            self.send("CAP REQ :sasl").await;
            let ack = self.expect("CAP").await;
            assert!(ack.contains(" ACK "), "{ack}");
            self.send("AUTHENTICATE PLAIN").await;
            self.expect("AUTHENTICATE").await;
            let payload = base64::engine::general_purpose::STANDARD
                .encode(format!("{account}\0{account}\0{password}"));
            self.send(&format!("AUTHENTICATE {payload}")).await;
            loop {
                let line = self.line().await.expect("open during SASL");
                if matches!(command(&line), "903" | "904") {
                    return line;
                }
            }
        }

        /// Reads until end of stream (panics after [`LINE_WAIT`] per line); returns the lines.
        pub async fn closed(&mut self) -> Vec<String> {
            let mut rest = Vec::new();
            while let Some(line) = self.line().await {
                rest.push(line);
            }
            rest
        }
    }

    /// A WebSocket IRC client for tests: the upgrade, then one masked frame per line it sends, one line per data
    /// frame it gets.
    pub struct WsClient {
        stream: BoxedStream,
        buf: Vec<u8>,
        /// Every line received so far.
        pub seen: Vec<String>,
        /// Control frames received so far: `(opcode, payload)`.
        pub control: Vec<(u8, Vec<u8>)>,
        /// The opcode of the data frames received (1 text, 2 binary).
        pub data_opcodes: Vec<u8>,
    }

    /// The test frames' mask.
    pub const MASK: [u8; 4] = [0xA1, 0x05, 0x7E, 0x3C];

    /// An upgrade request with `extra` header lines (each ending in CRLF).
    pub fn upgrade_request(extra: &str) -> String {
        format!(
            "GET /irc HTTP/1.1\r\nHost: irc.testnet\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\
             Sec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n{extra}\r\n"
        )
    }

    impl WsClient {
        /// Sends the upgrade request (with `extra` headers) on `stream`; the client and the answer's head, or the
        /// answer's head if it is no `101` (or the stream closed: empty).
        pub async fn upgrade(
            mut stream: BoxedStream,
            extra: &str,
        ) -> Result<(WsClient, String), String> {
            stream
                .write_all(upgrade_request(extra).as_bytes())
                .await
                .expect("write upgrade");
            let mut buf = Vec::new();
            let end = loop {
                if let Some(end) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                    break end;
                }
                let mut chunk = [0u8; 1024];
                let n = tokio::time::timeout(LINE_WAIT, stream.read(&mut chunk))
                    .await
                    .expect("no upgrade answer in time")
                    .unwrap_or(0);
                if n == 0 {
                    return Err(String::from_utf8_lossy(&buf).into_owned());
                }
                buf.extend_from_slice(&chunk[..n]);
            };
            let head = String::from_utf8_lossy(&buf[..end]).into_owned();
            if !head.starts_with("HTTP/1.1 101 ") {
                return Err(head);
            }
            let rest = buf.split_off(end + 4);
            let client = WsClient {
                stream,
                buf: rest,
                seen: Vec::new(),
                control: Vec::new(),
                data_opcodes: Vec::new(),
            };
            Ok((client, head))
        }

        /// Connects to `addr` and upgrades.
        pub async fn plain(addr: SocketAddr, extra: &str) -> (WsClient, String) {
            let tcp = TcpStream::connect(addr).await.expect("connect client");
            WsClient::upgrade(Box::new(tcp), extra)
                .await
                .unwrap_or_else(|head| panic!("upgrade refused: {head:?}"))
        }

        /// `line` as one masked text frame.
        pub async fn send(&mut self, line: &str) {
            let f = crate::ws::client_frame(true, 0x1, line.as_bytes(), MASK);
            self.raw(&f).await;
        }

        /// Writes `data` as is.
        pub async fn raw(&mut self, data: &[u8]) {
            self.stream.write_all(data).await.expect("client write");
        }

        /// The next frame, `None` at end of stream; panics after [`LINE_WAIT`].
        pub async fn frame(&mut self) -> Option<(u8, Vec<u8>)> {
            loop {
                let (frames, _) = crate::ws::server_frames(&self.buf);
                if let Some(first) = frames.into_iter().next() {
                    let len = frame_len(&self.buf);
                    self.buf.drain(..len);
                    return Some(first);
                }
                let mut chunk = [0u8; 4096];
                let n = tokio::time::timeout(LINE_WAIT, self.stream.read(&mut chunk))
                    .await
                    .unwrap_or_else(|_| panic!("no frame within {LINE_WAIT:?}: {:?}", self.seen))
                    .unwrap_or(0);
                if n == 0 {
                    return None;
                }
                self.buf.extend_from_slice(&chunk[..n]);
            }
        }

        /// The next line (data frame), `None` at end of stream; control frames are recorded on the way, a Close
        /// ends the stream.
        pub async fn line(&mut self) -> Option<String> {
            loop {
                let (op, payload) = self.frame().await?;
                if op & 0x08 != 0 {
                    self.control.push((op, payload));
                    if op == 0x8 {
                        return None;
                    }
                    continue;
                }
                self.data_opcodes.push(op);
                let line = String::from_utf8_lossy(&payload).into_owned();
                assert!(!line.contains('\n'), "one line per frame: {line:?}");
                self.seen.push(line.clone());
                return Some(line);
            }
        }

        /// Skips lines until one whose command is `cmd`; answers `PING`s on the way.
        pub async fn expect(&mut self, cmd: &str) -> String {
            loop {
                let Some(line) = self.line().await else {
                    panic!("closed while waiting for {cmd}: {:?}", self.seen);
                };
                if command(&line) == cmd {
                    return line;
                }
                if command(&line) == "PING" {
                    let token = line.split_once(" :").map_or("", |(_, t)| t).to_string();
                    self.send(&format!("PONG :{token}")).await;
                }
            }
        }

        /// Sends `NICK`/`USER` and waits for `001`.
        pub async fn register(&mut self, nick: &str) -> String {
            self.send(&format!("NICK {nick}")).await;
            self.send(&format!("USER {nick} 0 * :{nick} test")).await;
            self.expect("001").await
        }

        /// Reads until end of stream; returns the lines.
        pub async fn closed(&mut self) -> Vec<String> {
            let mut rest = Vec::new();
            while let Some(line) = self.line().await {
                rest.push(line);
            }
            rest
        }
    }

    /// The length of the complete server frame at the start of `buf`.
    fn frame_len(buf: &[u8]) -> usize {
        let (len, at) = match buf[1] & 0x7F {
            126 => (usize::from(u16::from_be_bytes([buf[2], buf[3]])), 4),
            127 => {
                let mut b = [0u8; 8];
                b.copy_from_slice(&buf[2..10]);
                (usize::try_from(u64::from_be_bytes(b)).expect("len"), 10)
            }
            n => (usize::from(n), 2),
        };
        at + len
    }

    /// A PROXY v1 header from `ip:port`.
    pub fn proxy_v1(ip: &str, port: u16) -> Vec<u8> {
        let family = if ip.contains(':') { "TCP6" } else { "TCP4" };
        let dst = if ip.contains(':') { "::1" } else { "127.0.0.1" };
        format!("PROXY {family} {ip} {dst} {port} 6667\r\n").into_bytes()
    }

    /// A PROXY v2 header: `PROXY` from `src` (IPv4), or `LOCAL` without one.
    pub fn proxy_v2(src: Option<([u8; 4], u16)>) -> Vec<u8> {
        let mut b = b"\r\n\r\n\0\r\nQUIT\n".to_vec();
        match src {
            None => b.extend_from_slice(&[0x20, 0x00, 0, 0]),
            Some((ip, port)) => {
                b.extend_from_slice(&[0x21, 0x11, 0, 12]);
                b.extend_from_slice(&ip);
                b.extend_from_slice(&[127, 0, 0, 1]);
                b.extend_from_slice(&port.to_be_bytes());
                b.extend_from_slice(&6667u16.to_be_bytes());
            }
        }
        b
    }

    #[test]
    fn command_skips_tags_and_prefix() {
        assert_eq!(command(":srv 001 nick :hi"), "001");
        assert_eq!(command("@time=x :a!b@c PRIVMSG #x :y"), "PRIVMSG");
        assert_eq!(command("PING :srv"), "PING");
        assert_eq!(command("ERROR :bye"), "ERROR");
    }
}
