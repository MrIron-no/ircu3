//! [`ConnStream`]: the byte stream of one client or mesh connection, as the pump reads and writes it.
//!
//! A concrete enum rather than a boxed trait object, so a handover can tell how the bytes travel and take the
//! descriptor (and, for kTLS, the traffic secrets) out of it: plain TCP, kernel TLS (`[upgrade] enabled`, the
//! default on Linux: every TLS connection is handed to the kernel at the end of its handshake) or TLS in userspace
//! (rustls, only while upgrades are off: such a connection can only move within one process).

use std::io;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::task::{Context, Poll};

use ircu3_platform::{KtlsHandoff, KtlsStream, TrafficSecrets};
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

use crate::handover::state::TransportKind;

/// One connection's byte stream.
pub enum ConnStream {
    Plain(TcpStream),
    Ktls(KtlsStream),
    Rustls(Box<tokio_rustls::TlsStream<TcpStream>>),
    /// An in-memory pipe (tests only).
    #[cfg(test)]
    Pipe(super::BoxedStream),
}

impl ConnStream {
    /// How the connection's bytes travel, for the handover records.
    pub fn transport_kind(&self) -> TransportKind {
        match self {
            ConnStream::Plain(_) => TransportKind::Plain,
            ConnStream::Ktls(k) if k.secrets().is_tls13() => TransportKind::KtlsTls13,
            ConnStream::Ktls(_) => TransportKind::KtlsTls12,
            ConnStream::Rustls(_) => TransportKind::Rustls,
            #[cfg(test)]
            ConnStream::Pipe(_) => TransportKind::Plain,
        }
    }

    /// The socket's descriptor (none for a test pipe), for probes while it is not read (the flood throttle's
    /// [`ircu3_platform::peer_closed`]) and socket options.
    pub fn raw_fd(&self) -> Option<RawFd> {
        match self {
            ConnStream::Plain(tcp) => Some(tcp.as_raw_fd()),
            ConnStream::Ktls(k) => Some(k.get_ref().as_raw_fd()),
            ConnStream::Rustls(tls) => Some(tls.get_ref().0.as_raw_fd()),
            #[cfg(test)]
            ConnStream::Pipe(_) => None,
        }
    }

    /// The kTLS traffic secrets (current generation), for the handover records.
    pub fn ktls_secrets(&self) -> Option<TrafficSecrets> {
        match self {
            ConnStream::Ktls(k) => Some(k.secrets().clone()),
            _ => None,
        }
    }

    /// Gives up the connection so it can move to another process: its descriptor and, for kTLS, what the successor
    /// needs besides ([`ConnStream::from_fd`]). Nothing is written. TLS in userspace cannot leave the process
    /// (`Unsupported`).
    pub fn into_fd(self) -> io::Result<(OwnedFd, Option<KtlsHandoff>)> {
        match self {
            ConnStream::Plain(tcp) => Ok((OwnedFd::from(tcp.into_std()?), None)),
            ConnStream::Ktls(k) => {
                let (fd, handoff) = k.into_parts()?;
                Ok((fd, Some(handoff)))
            }
            ConnStream::Rustls(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a TLS connection in userspace cannot leave the process",
            )),
            #[cfg(test)]
            ConnStream::Pipe(_) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "an in-memory pipe has no descriptor",
            )),
        }
    }

    /// Takes on a connection handed over as a descriptor: `kind` says how its bytes travel; kTLS needs the
    /// `handoff` (traffic secrets). Needs a tokio runtime.
    pub fn from_fd(
        fd: OwnedFd,
        kind: TransportKind,
        handoff: Option<KtlsHandoff>,
    ) -> io::Result<ConnStream> {
        match (kind, handoff) {
            (TransportKind::Plain, _) => {
                let std = std::net::TcpStream::from(fd);
                std.set_nonblocking(true)?;
                Ok(ConnStream::Plain(TcpStream::from_std(std)?))
            }
            (TransportKind::KtlsTls12 | TransportKind::KtlsTls13, Some(handoff)) => {
                Ok(ConnStream::Ktls(KtlsStream::from_parts(fd, handoff)?))
            }
            (TransportKind::KtlsTls12 | TransportKind::KtlsTls13, None) => Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "a kTLS connection came without its traffic secrets",
            )),
            (TransportKind::Rustls, _) => Err(io::Error::new(
                io::ErrorKind::Unsupported,
                "a TLS connection in userspace cannot cross processes",
            )),
        }
    }
}

impl From<TcpStream> for ConnStream {
    fn from(tcp: TcpStream) -> ConnStream {
        ConnStream::Plain(tcp)
    }
}

impl From<KtlsStream> for ConnStream {
    fn from(k: KtlsStream) -> ConnStream {
        ConnStream::Ktls(k)
    }
}

impl From<tokio_rustls::TlsStream<TcpStream>> for ConnStream {
    fn from(tls: tokio_rustls::TlsStream<TcpStream>) -> ConnStream {
        ConnStream::Rustls(Box::new(tls))
    }
}

impl AsyncRead for ConnStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ConnStream::Plain(s) => Pin::new(s).poll_read(cx, buf),
            ConnStream::Ktls(s) => Pin::new(s).poll_read(cx, buf),
            ConnStream::Rustls(s) => Pin::new(s.as_mut()).poll_read(cx, buf),
            #[cfg(test)]
            ConnStream::Pipe(s) => Pin::new(s).poll_read(cx, buf),
        }
    }
}

impl AsyncWrite for ConnStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.get_mut() {
            ConnStream::Plain(s) => Pin::new(s).poll_write(cx, data),
            ConnStream::Ktls(s) => Pin::new(s).poll_write(cx, data),
            ConnStream::Rustls(s) => Pin::new(s.as_mut()).poll_write(cx, data),
            #[cfg(test)]
            ConnStream::Pipe(s) => Pin::new(s).poll_write(cx, data),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ConnStream::Plain(s) => Pin::new(s).poll_flush(cx),
            ConnStream::Ktls(s) => Pin::new(s).poll_flush(cx),
            ConnStream::Rustls(s) => Pin::new(s.as_mut()).poll_flush(cx),
            #[cfg(test)]
            ConnStream::Pipe(s) => Pin::new(s).poll_flush(cx),
        }
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        match self.get_mut() {
            ConnStream::Plain(s) => Pin::new(s).poll_shutdown(cx),
            ConnStream::Ktls(s) => Pin::new(s).poll_shutdown(cx),
            ConnStream::Rustls(s) => Pin::new(s.as_mut()).poll_shutdown(cx),
            #[cfg(test)]
            ConnStream::Pipe(s) => Pin::new(s).poll_shutdown(cx),
        }
    }
}
