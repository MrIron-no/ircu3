//! Builds other than Linux (macOS for development): no kTLS, pidfd or systemd. Those calls return
//! [`io::ErrorKind::Unsupported`] (`sd_notify` reports "not run by systemd" while `NOTIFY_SOCKET` is unset) and
//! [`probe`](ktls::probe) reports no kTLS. Descriptor passing, the monotonic clock and spawning with an inherited
//! descriptor are plain POSIX and shared with Linux, so plaintext handovers work here too.

use std::io;

#[path = "linux/clock.rs"]
pub mod clock;
#[path = "linux/fdpass.rs"]
pub mod fdpass;
#[path = "linux/proc.rs"]
mod proc_unix;

fn unsupported(what: &str) -> io::Error {
    io::Error::new(io::ErrorKind::Unsupported, format!("{what} needs Linux"))
}

pub mod proc {
    use std::io;
    use std::time::Duration;

    pub use super::proc_unix::spawn_with_fd;

    /// Linux only.
    pub fn pidfd_wait(_pid: u32, _timeout: Duration) -> io::Result<bool> {
        Err(super::unsupported("pidfd_wait"))
    }
}

pub mod sock {
    use std::io;
    use std::os::fd::{BorrowedFd, RawFd};
    use std::time::Duration;

    /// `TCP_USER_TIMEOUT` is Linux only.
    pub fn set_tcp_user_timeout(_fd: BorrowedFd<'_>, _timeout: Duration) -> io::Result<()> {
        Err(super::unsupported("TCP_USER_TIMEOUT"))
    }

    /// No read-closed readiness (`POLLRDHUP`) here: a peer closing is never reported (`Ok(false)`). A paused client
    /// socket is then bounded only by the throttle's limits (`throttle_max_secs` and the caps).
    pub fn peer_closed(_fd: RawFd) -> io::Result<bool> {
        Ok(false)
    }
}

pub mod notify {
    use std::io;
    use std::os::fd::BorrowedFd;
    use std::time::Duration;

    /// `Ok(false)` without `NOTIFY_SOCKET`; systemd notification needs Linux otherwise.
    pub fn sd_notify(state: &str) -> io::Result<bool> {
        sd_notify_with_fds(state, &[])
    }

    /// As [`sd_notify`].
    pub fn sd_notify_with_fds(_state: &str, _fds: &[BorrowedFd<'_>]) -> io::Result<bool> {
        if std::env::var_os("NOTIFY_SOCKET").is_none() {
            return Ok(false);
        }
        Err(super::unsupported("sd_notify"))
    }

    /// As [`sd_notify`].
    pub fn sd_notify_barrier(_timeout: Duration) -> io::Result<bool> {
        sd_notify_with_fds("BARRIER=1", &[])
    }

    /// As [`sd_notify`].
    pub fn sd_notify_main_pid(_pid: u32, _timeout: Duration) -> io::Result<bool> {
        sd_notify_with_fds("MAINPID=", &[])
    }
}

pub mod ktls {
    //! kTLS stand-ins: [`KtlsStream`] cannot be constructed here, so its I/O methods are unreachable.

    use std::fmt;
    use std::io;
    use std::os::fd::OwnedFd;
    use std::pin::Pin;
    use std::sync::Arc;
    use std::task::{Context, Poll};

    use rustls::pki_types::{CertificateDer, ServerName};
    use rustls::{CipherSuite, ClientConfig, ProtocolVersion, ServerConfig};
    use serde::{Deserialize, Serialize};
    use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
    use tokio::net::TcpStream;

    use crate::caps::Caps;
    use crate::secrets::TrafficSecrets;

    /// No kTLS outside Linux.
    pub fn probe() -> Caps {
        Caps {
            ktls: false,
            rekey: false,
            kernel: None,
            tls_module: false,
            detail: Some("kTLS needs Linux".into()),
        }
    }

    pub struct Handshaken {
        pub stream: KtlsStream,
        pub version: ProtocolVersion,
        pub suite: CipherSuite,
        pub peer_certificates: Option<Vec<CertificateDer<'static>>>,
        pub alpn: Option<Vec<u8>>,
    }

    #[derive(Debug)]
    pub enum KtlsError {
        Handshake(io::Error),
        Install(io::Error),
    }

    impl fmt::Display for KtlsError {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                KtlsError::Handshake(e) => write!(f, "TLS handshake failed: {e}"),
                KtlsError::Install(e) => write!(f, "kTLS install failed: {e}"),
            }
        }
    }

    impl std::error::Error for KtlsError {}

    impl From<KtlsError> for io::Error {
        fn from(e: KtlsError) -> io::Error {
            match e {
                KtlsError::Handshake(e) | KtlsError::Install(e) => e,
            }
        }
    }

    /// Linux only.
    pub async fn accept_ktls(
        _config: &Arc<ServerConfig>,
        _tcp: TcpStream,
    ) -> Result<Handshaken, KtlsError> {
        Err(KtlsError::Install(super::unsupported("kTLS")))
    }

    /// Linux only.
    pub async fn connect_ktls(
        _config: &Arc<ClientConfig>,
        _name: ServerName<'static>,
        _tcp: TcpStream,
    ) -> Result<Handshaken, KtlsError> {
        Err(KtlsError::Install(super::unsupported("kTLS")))
    }

    #[derive(Debug, Clone, PartialEq, Eq)]
    pub enum KtlsClosed {
        KeyUpdate,
        Alert(u8),
        Protocol(String),
    }

    impl fmt::Display for KtlsClosed {
        fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
            match self {
                KtlsClosed::KeyUpdate => write!(f, "TLS key update not supported"),
                KtlsClosed::Alert(d) => write!(f, "TLS alert {d}"),
                KtlsClosed::Protocol(m) => write!(f, "TLS protocol error: {m}"),
            }
        }
    }

    impl std::error::Error for KtlsClosed {}

    impl KtlsClosed {
        pub fn of(e: &io::Error) -> Option<&KtlsClosed> {
            e.get_ref()
                .and_then(|inner| inner.downcast_ref::<KtlsClosed>())
        }
    }

    #[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
    pub struct KtlsHandoff {
        pub secrets: TrafficSecrets,
        #[serde(default)]
        pub buffered: Vec<u8>,
        #[serde(default)]
        pub key_update_pending: bool,
    }

    /// Never constructed outside Linux.
    #[derive(Debug)]
    pub struct KtlsStream {
        never: std::convert::Infallible,
    }

    impl KtlsStream {
        /// Linux only.
        pub fn from_parts(_fd: OwnedFd, _handoff: KtlsHandoff) -> io::Result<KtlsStream> {
            Err(super::unsupported("kTLS"))
        }

        pub fn into_parts(self) -> io::Result<(OwnedFd, KtlsHandoff)> {
            match self.never {}
        }

        pub fn secrets(&self) -> &TrafficSecrets {
            match self.never {}
        }

        pub fn get_ref(&self) -> &TcpStream {
            match self.never {}
        }

        pub fn set_rekey(&mut self, _rekey: bool) {
            match self.never {}
        }
    }

    impl AsyncRead for KtlsStream {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            match self.never {}
        }
    }

    impl AsyncWrite for KtlsStream {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &[u8],
        ) -> Poll<io::Result<usize>> {
            match self.never {}
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.never {}
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            match self.never {}
        }
    }
}
