//! Mesh link tasks and the mesh acceptor: accepting (paused while frozen), pumping a link's bytes until it ends or
//! parks, and why it ended.

use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use ircu3_core::ids::ServerId;
use ircu3_node::config::NetworkConfig;
use ircu3_node::io::LinkId;
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::{mpsc, oneshot, watch};
use tokio::task::JoinSet;
use tokio::time::Instant;
use tracing::{debug, info, warn};

use super::admission::{KnownSources, MESH_FIRST_BYTE_TIMEOUT, MeshAdmission, first_byte};
use super::{
    ACCEPT_TIMEOUT, Authenticated, CLOSE_FLUSH_TIMEOUT, Command, ConnEnds, ConnSide, ConnTrace,
    LinkCtl, LinkLimits, Parked, PumpState, READ_BUF, Transport, channels, pump, wait_shutdown,
};

/// The next connection on `listener`, accepted only while not `paused` (a frozen runtime leaves
/// new connections in the backlog); `None` on shutdown.
pub(super) async fn accept_unless_paused(
    listener: &TcpListener,
    paused: &mut watch::Receiver<bool>,
    shutdown: &mut watch::Receiver<bool>,
) -> Option<io::Result<(TcpStream, SocketAddr)>> {
    loop {
        tokio::select! {
            r = paused.wait_for(|&p| !p) => {
                if r.is_err() {
                    return None;
                }
            }
            () = wait_shutdown(shutdown) => return None,
        }
        tokio::select! {
            r = listener.accept() => return Some(r),
            () = wait_shutdown(shutdown) => return None,
            r = paused.wait_for(|&p| p) => {
                if r.is_err() {
                    return None;
                }
            }
        }
    }
}

/// Registers a connection with the actor and pumps bytes until it ends, then reports `LinkDown`
/// with the reason it ended. If the task is parked (hot reload), the connection lives on
/// elsewhere: this waits until it ends there (or shutdown), so a dial loop does not redial a
/// link that is still up.
pub(super) async fn run_link(
    cmd: mpsc::Sender<Command>,
    conn: Authenticated,
    peer: ServerId,
    ends: ConnEnds,
    limits: LinkLimits,
    mut shutdown: watch::Receiver<bool>,
) {
    let (ports, task) = channels(0);
    let (reply, link) = oneshot::channel();
    let up = Command::LinkUp {
        peer,
        ends,
        ports,
        reply,
    };
    if cmd.send(up).await.is_err() {
        return;
    }
    // The answer may never come: see `dialer::linked`.
    let link = tokio::select! {
        r = link => r,
        () = wait_shutdown(&mut shutdown) => return,
    };
    let Ok(link) = link else {
        return;
    };
    // Dropped when the connection ends, wherever its task runs by then.
    let (alive, ended) = oneshot::channel::<()>();
    let state = task.pump(conn.stream, Vec::new(), Vec::new(), Some(Box::new(alive)));
    if pump_link(cmd, link, state, limits, shutdown.clone()).await {
        tokio::select! {
            _ = ended => {}
            () = wait_shutdown(&mut shutdown) => {}
        }
    }
}

/// How a pump's main phase stopped.
enum Stop {
    /// The connection ended (the reason); `graceful` once everything queued was written.
    End {
        reason: String,
        graceful: bool,
    },
    /// Close: flush what is queued, then end.
    Flush,
    Park(oneshot::Sender<Parked>),
}

impl Stop {
    fn end(reason: impl Into<String>) -> Stop {
        Stop::End {
            reason: reason.into(),
            graceful: false,
        }
    }
}

/// Pumps bytes of `link` until it ends, then reports `LinkDown` with the reason it ended; true
/// if it was parked instead (no `LinkDown`: the connection lives on).
pub(super) async fn pump_link(
    cmd: mpsc::Sender<Command>,
    link: LinkId,
    mut state: PumpState,
    limits: LinkLimits,
    mut shutdown: watch::Receiver<bool>,
) -> bool {
    let reason = loop {
        let (mut reader, mut writer, mut ctl, guard) = pump::split(state, READ_BUF);
        let stop = {
            let write = writer.run(limits.write_timeout);
            tokio::pin!(write);
            let read = reader.run(&cmd, |data| Command::Bytes { link, data });
            tokio::pin!(read);
            let stop = loop {
                break tokio::select! {
                    r = &mut write => match r {
                        Ok(()) => Stop::End { reason: "closed".into(), graceful: true },
                        Err(e) => Stop::end(write_failed(&format!("link {}", link.0), e)),
                    },
                    r = &mut read => Stop::end(read_failed(&format!("link {}", link.0), r)),
                    ctl = ctl.recv() => match ctl {
                        Some(LinkCtl::Close) => Stop::Flush,
                        Some(LinkCtl::Abort) => Stop::end("aborted"),
                        Some(LinkCtl::Park(reply)) => Stop::Park(reply),
                        // The flood throttle is for clients: a mesh link is never gated.
                        Some(LinkCtl::PauseRead | LinkCtl::ResumeRead) => continue,
                        None => Stop::end("runtime stopped"),
                    },
                    () = wait_shutdown(&mut shutdown) => Stop::end("shutdown"),
                };
            };
            match stop {
                // The node closed the link: give queued data `CLOSE_FLUSH_TIMEOUT` to drain in total.
                Stop::Flush => tokio::select! {
                    r = tokio::time::timeout(CLOSE_FLUSH_TIMEOUT, &mut write) => match r {
                        Ok(Ok(())) => Stop::End { reason: "closed".into(), graceful: true },
                        Ok(Err(_)) => Stop::end("closed"),
                        Err(_) => {
                            warn!(link = link.0, "flush after close stalled; dropping link");
                            Stop::end("closed; flush stalled")
                        }
                    },
                    Some(LinkCtl::Park(reply)) = ctl.recv() => Stop::Park(reply),
                    () = wait_shutdown(&mut shutdown) => Stop::end("closed"),
                },
                stop => stop,
            }
        };
        match stop {
            Stop::Park(reply) => {
                let parked = pump::park(reader, writer, ctl, guard);
                match pump::hand_over(reply, parked) {
                    None => return true,
                    // The freeze was abandoned: carry on.
                    Some(back) => state = back,
                }
            }
            Stop::End { reason, graceful } => {
                if graceful {
                    writer.shutdown(CLOSE_FLUSH_TIMEOUT).await;
                }
                drop(guard);
                break reason;
            }
            Stop::Flush => break "closed".to_string(),
        }
    };
    let _ = cmd.send(Command::LinkDown { link, reason }).await;
    false
}

/// Logs a failed write of `what` and returns the reason it ended.
pub(super) fn write_failed(what: &str, e: pump::WriteError) -> String {
    match e {
        pump::WriteError::Io(e) => {
            debug!(%what, error = %e, "write failed");
            format!("write error: {e}")
        }
        pump::WriteError::Stalled => {
            warn!(%what, "write stalled; dropping connection");
            "write stalled".to_string()
        }
    }
}

/// Logs why reading `what` ended and returns the reason.
pub(super) fn read_failed(what: &str, end: pump::ReadEnd) -> String {
    match end {
        pump::ReadEnd::Eof => "eof".to_string(),
        pump::ReadEnd::Error(e)
            if ircu3_platform::KtlsClosed::of(&e)
                == Some(&ircu3_platform::KtlsClosed::KeyUpdate) =>
        {
            // kTLS on a kernel that cannot rekey (`upgrade.allow_old_kernel`): closed cleanly.
            info!(
                %what,
                ktls_keyupdate_closed = ircu3_platform::stats().keyupdate_closed,
                "TLS key update not supported; connection closed"
            );
            "TLS key update not supported".to_string()
        }
        pump::ReadEnd::Error(e) => {
            debug!(%what, error = %e, "read failed");
            format!("read error: {e}")
        }
        pump::ReadEnd::Stopped => "runtime stopped".to_string(),
    }
}

/// A member without a network config asked for the signed chain (`crate::bootstrap`, ALPN
/// [`crate::bootstrap::ALPN`]); the transport authenticated it against the current pins. Answers
/// with the node's chain and closes: no link is set up, whether or not it is a link neighbour.
async fn serve_bootstrap(
    cmd: &mpsc::Sender<Command>,
    mut conn: Authenticated,
    from: SocketAddr,
    network: &watch::Receiver<NetworkConfig>,
) {
    if network.borrow().member_by_name(&conn.peer).is_none() {
        info!(%from, peer = %conn.peer, "refused bootstrap: not a member");
        return;
    }
    let (reply, chain) = oneshot::channel();
    if cmd.send(Command::NetworkChain { reply }).await.is_err() {
        return;
    }
    let Ok(chain) = chain.await else {
        return;
    };
    let served = tokio::time::timeout(
        ACCEPT_TIMEOUT,
        crate::bootstrap::serve(&mut conn.stream, &chain),
    )
    .await;
    match served {
        Ok(Ok(())) => info!(
            %from,
            peer = %conn.peer,
            entries = chain.len(),
            "served the network config chain to a bootstrapping member"
        ),
        Ok(Err(e)) => info!(%from, peer = %conn.peer, error = %e, "bootstrap reply failed"),
        Err(_) => info!(%from, peer = %conn.peer, "bootstrap reply timed out"),
    }
}

/// Accepts connections and runs a link for each authenticated member that is a link neighbour
/// of `me` in the network `network` publishes when the handshake completes; any other peer (a
/// member this server has no configured link to, or no member at all) is closed. A member that
/// asks for the network config chain instead ([`crate::bootstrap::ALPN`]) is answered and closed. Connections are
/// admitted before their handshake by source address (`known`; `runtime/admission.rs`).
#[allow(clippy::too_many_arguments)]
pub(super) async fn accept_loop(
    listener: Arc<TcpListener>,
    transport: Arc<dyn Transport>,
    me: ServerId,
    network: watch::Receiver<NetworkConfig>,
    cmd: mpsc::Sender<Command>,
    limits: LinkLimits,
    trace: ConnTrace,
    mut shutdown: watch::Receiver<bool>,
    mut paused: watch::Receiver<bool>,
    known: watch::Receiver<KnownSources>,
) {
    let mut admission = MeshAdmission::default();
    let mut conns = JoinSet::new();
    loop {
        let Some(accepted) = accept_unless_paused(&listener, &mut paused, &mut shutdown).await
        else {
            break;
        };
        while conns.try_join_next().is_some() {}
        let (tcp, from) = match accepted {
            Ok(a) => a,
            Err(e) => {
                // E.g. out of file descriptors: do not spin.
                warn!(error = %e, "accept failed");
                tokio::time::sleep(Duration::from_millis(100)).await;
                continue;
            }
        };
        let source = from.ip().to_canonical();
        let members = known.borrow().get(&source).copied().unwrap_or(0);
        let ticket = match admission.admit(source, members) {
            Ok(t) => t,
            Err(why) => {
                debug!(%from, "{why}; dropping connection");
                continue;
            }
        };
        let unknown = ticket.unknown_token();
        let (transport, network, cmd, trace, mut shutdown) = (
            transport.clone(),
            network.clone(),
            cmd.clone(),
            trace.clone(),
            shutdown.clone(),
        );
        let task = conns.spawn(async move {
            let ends = ConnEnds {
                side: ConnSide::Accept,
                local: tcp.local_addr().ok(),
                remote: from.to_string(),
            };
            trace.connect(None, &ends, None);
            let since = Instant::now();
            let handshake = async {
                if !first_byte(&tcp, MESH_FIRST_BYTE_TIMEOUT).await {
                    return Err(io::Error::new(
                        io::ErrorKind::TimedOut,
                        "sent nothing in time",
                    ));
                }
                transport.accept(tcp).await
            };
            let auth = tokio::select! {
                r = tokio::time::timeout(ACCEPT_TIMEOUT, handshake) => r,
                () = wait_shutdown(&mut shutdown) => return,
            };
            drop(ticket);
            let conn = match auth {
                Ok(Ok(conn)) => conn,
                Ok(Err(e)) => {
                    info!(%from, error = %e, "rejected connection");
                    let error = e.to_string();
                    trace.handshake_failed(None, &ends, "handshake", &error, since.elapsed());
                    return;
                }
                Err(_) => {
                    info!(%from, "connection did not authenticate in time");
                    trace.handshake_failed(None, &ends, "handshake", "timed out", since.elapsed());
                    return;
                }
            };
            trace.handshake(&conn.peer, &ends, conn.tls.as_ref(), since.elapsed());
            if conn.tls.as_ref().and_then(|t| t.alpn.as_deref()) == Some(crate::bootstrap::ALPN) {
                serve_bootstrap(&cmd, conn, from, &network).await;
                return;
            }
            let admitted = {
                let net = network.borrow();
                match net.member_by_name(&conn.peer) {
                    None => Err("not a member"),
                    Some(m) if !net.neighbours(me).contains(&m.id) => Err("not a link neighbour"),
                    Some(m) => Ok(m.id),
                }
            };
            let peer = match admitted {
                Ok(peer) => peer,
                Err(why) => {
                    info!(%from, peer = %conn.peer, "rejected connection: {why}");
                    let name = Some(conn.peer.as_str());
                    trace.handshake_failed(name, &ends, "admit", why, since.elapsed());
                    return;
                }
            };
            run_link(cmd, conn, peer, ends, limits, shutdown).await;
        });
        if let Some(token) = unknown {
            admission.spawned(token, task);
        }
    }
    drop(listener);
    while conns.join_next().await.is_some() {}
}
