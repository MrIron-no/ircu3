//! Kernel TLS: installing it at the end of a rustls handshake and the record layer around it.
//!
//! The `ktls` crate is not used: its `config_ktls_*` consume the connection and drop the traffic secrets (a
//! KeyUpdate needs them, and rustls's `KernelConnection`, which keeps them, cannot leave the process), and its
//! stream treats every non-data record as fatal. Installing is three `setsockopt` calls (`TCP_ULP`, `TLS_TX`,
//! `TLS_RX`) with the crypto structs of `linux/tls.h`; the rest is the record handling below.
//!
//! - **Reads** use `recvmsg` with a `TLS_GET_RECORD_TYPE` control buffer, so a non-data record comes back with its
//!   type instead of failing with `EIO`: application data is returned, `close_notify` is end of stream, any other
//!   alert ends the connection ([`KtlsClosed::Alert`]), a TLS 1.3 KeyUpdate is followed (below), a
//!   NewSessionTicket is ignored.
//! - **KeyUpdate** (kernel ≥ 6.14 pauses decryption after it): the next receive secret is derived
//!   (HKDF-Expand-Label "traffic upd") and installed with `TLS_RX`; if the peer set `update_requested`, our own
//!   KeyUpdate is sent (under the old key) before our next write and `TLS_TX` moves on. Where the kernel cannot
//!   rekey ([`crate::Caps::rekey`] false) the connection is closed cleanly instead ([`KtlsClosed::KeyUpdate`],
//!   counted as `ktls_keyupdate_closed`).
//! - **Shutdown** sends a `close_notify` alert (`TLS_SET_RECORD_TYPE`), then shuts the TCP write side.
//! - **Handover**: [`KtlsStream::into_parts`] gives up the descriptor (the kernel keeps keys and sequence numbers)
//!   with what the next process needs ([`KtlsHandoff`]); [`KtlsStream::from_parts`] takes it on.

use std::fmt;
use std::io;
use std::mem::size_of;
use std::os::fd::{AsRawFd, OwnedFd, RawFd};
use std::pin::Pin;
use std::sync::{Arc, OnceLock};
use std::task::{Context, Poll, ready};

use rustls::pki_types::{CertificateDer, ServerName};
use rustls::{
    CipherSuite, ClientConfig, Connection, ConnectionTrafficSecrets, ProtocolVersion, ServerConfig,
};
use serde::{Deserialize, Serialize};
use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::TcpStream;
use zeroize::Zeroize;

use crate::caps::{Caps, KernelVersion, REKEY_MIN_KERNEL};
use crate::cork::Cork;
use crate::secrets::{RecordKeys, SecretLog, TLS12, TLS13, TrafficSecrets};
use crate::stats::{self, bump};

const SOL_TLS: libc::c_int = 282;
const TLS_TX: libc::c_int = 1;
const TLS_RX: libc::c_int = 2;
const TLS_SET_RECORD_TYPE: libc::c_int = 1;
const TLS_GET_RECORD_TYPE: libc::c_int = 2;
const CIPHER_AES_GCM_128: u16 = 51;
const CIPHER_AES_GCM_256: u16 = 52;
const CIPHER_CHACHA20_POLY1305: u16 = 54;

const CONTENT_ALERT: u8 = 21;
const CONTENT_HANDSHAKE: u8 = 22;
const CONTENT_APPLICATION_DATA: u8 = 23;
const HANDSHAKE_NEW_SESSION_TICKET: u8 = 4;
const HANDSHAKE_KEY_UPDATE: u8 = 24;
const ALERT_CLOSE_NOTIFY: u8 = 0;
/// Largest TLS record plaintext: reads into smaller buffers go through a scratch buffer, so a record never has to
/// be split by the kernel.
const MAX_PLAINTEXT: usize = 16 * 1024;
/// Largest post-handshake handshake message we buffer (a NewSessionTicket is far smaller).
const MAX_HANDSHAKE_MESSAGE: usize = 64 * 1024;

// ---------------------------------------------------------------------------------------------------- crypto info

#[repr(C)]
#[derive(Clone, Copy)]
struct InfoHeader {
    version: u16,
    cipher_type: u16,
}

#[repr(C)]
struct AesGcm128 {
    info: InfoHeader,
    iv: [u8; 8],
    key: [u8; 16],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

#[repr(C)]
struct AesGcm256 {
    info: InfoHeader,
    iv: [u8; 8],
    key: [u8; 32],
    salt: [u8; 4],
    rec_seq: [u8; 8],
}

#[repr(C)]
struct Chacha20Poly1305 {
    info: InfoHeader,
    iv: [u8; 12],
    key: [u8; 32],
    rec_seq: [u8; 8],
}

/// The AEADs the kernel takes over.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Aead {
    AesGcm128,
    AesGcm256,
    Chacha20Poly1305,
}

impl Aead {
    fn of(suite: CipherSuite) -> Option<Aead> {
        use CipherSuite as S;
        match suite {
            S::TLS13_AES_128_GCM_SHA256
            | S::TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256
            | S::TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256 => Some(Aead::AesGcm128),
            S::TLS13_AES_256_GCM_SHA384
            | S::TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384
            | S::TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384 => Some(Aead::AesGcm256),
            S::TLS13_CHACHA20_POLY1305_SHA256
            | S::TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256
            | S::TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256 => Some(Aead::Chacha20Poly1305),
            _ => None,
        }
    }
}

/// A `tls12_crypto_info_*` struct for one direction. Wiped on drop.
enum CryptoInfo {
    AesGcm128(AesGcm128),
    AesGcm256(AesGcm256),
    Chacha20Poly1305(Chacha20Poly1305),
}

impl CryptoInfo {
    /// The struct for `aead` with record `key`, 12-byte `iv` (for AES-GCM: 4-byte salt, then 8-byte explicit IV)
    /// and next record sequence number `seq`.
    fn new(version: u16, aead: Aead, key: &[u8], iv: &[u8], seq: u64) -> io::Result<CryptoInfo> {
        let bad = || io::Error::new(io::ErrorKind::InvalidInput, "key or IV of the wrong length");
        let iv: &[u8; 12] = iv.try_into().map_err(|_| bad())?;
        let rec_seq = seq.to_be_bytes();
        let mut salt = [0u8; 4];
        salt.copy_from_slice(&iv[..4]);
        let mut explicit = [0u8; 8];
        explicit.copy_from_slice(&iv[4..]);
        Ok(match aead {
            Aead::AesGcm128 => CryptoInfo::AesGcm128(AesGcm128 {
                info: InfoHeader {
                    version,
                    cipher_type: CIPHER_AES_GCM_128,
                },
                iv: explicit,
                key: key.try_into().map_err(|_| bad())?,
                salt,
                rec_seq,
            }),
            Aead::AesGcm256 => CryptoInfo::AesGcm256(AesGcm256 {
                info: InfoHeader {
                    version,
                    cipher_type: CIPHER_AES_GCM_256,
                },
                iv: explicit,
                key: key.try_into().map_err(|_| bad())?,
                salt,
                rec_seq,
            }),
            Aead::Chacha20Poly1305 => CryptoInfo::Chacha20Poly1305(Chacha20Poly1305 {
                info: InfoHeader {
                    version,
                    cipher_type: CIPHER_CHACHA20_POLY1305,
                },
                iv: *iv,
                key: key.try_into().map_err(|_| bad())?,
                rec_seq,
            }),
        })
    }

    fn from_rustls(
        version: u16,
        suite: CipherSuite,
        (seq, secrets): &(u64, ConnectionTrafficSecrets),
    ) -> io::Result<CryptoInfo> {
        let unsupported = || {
            io::Error::new(
                io::ErrorKind::Unsupported,
                format!("cipher suite {suite:?} is not supported by kTLS"),
            )
        };
        let aead = Aead::of(suite).ok_or_else(unsupported)?;
        let (key, iv) = match secrets {
            ConnectionTrafficSecrets::Aes128Gcm { key, iv }
            | ConnectionTrafficSecrets::Aes256Gcm { key, iv }
            | ConnectionTrafficSecrets::Chacha20Poly1305 { key, iv } => (key.as_ref(), iv.as_ref()),
            _ => return Err(unsupported()),
        };
        CryptoInfo::new(version, aead, key, iv, *seq)
    }

    /// Installs it as the `dir` (`TLS_TX` / `TLS_RX`) state of `fd`.
    fn install(&self, fd: RawFd, dir: libc::c_int) -> io::Result<()> {
        let (ptr, len) = match self {
            CryptoInfo::AesGcm128(i) => {
                (i as *const _ as *const libc::c_void, size_of::<AesGcm128>())
            }
            CryptoInfo::AesGcm256(i) => {
                (i as *const _ as *const libc::c_void, size_of::<AesGcm256>())
            }
            CryptoInfo::Chacha20Poly1305(i) => (
                i as *const _ as *const libc::c_void,
                size_of::<Chacha20Poly1305>(),
            ),
        };
        // SAFETY: `ptr` points to a live `repr(C)` struct of `len` bytes laid out as `linux/tls.h` defines it.
        let rc = unsafe { libc::setsockopt(fd, SOL_TLS, dir, ptr, len as libc::socklen_t) };
        if rc != 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(())
    }
}

impl Drop for CryptoInfo {
    fn drop(&mut self) {
        match self {
            CryptoInfo::AesGcm128(i) => {
                i.key.zeroize();
                i.iv.zeroize();
                i.salt.zeroize();
            }
            CryptoInfo::AesGcm256(i) => {
                i.key.zeroize();
                i.iv.zeroize();
                i.salt.zeroize();
            }
            CryptoInfo::Chacha20Poly1305(i) => {
                i.key.zeroize();
                i.iv.zeroize();
            }
        }
    }
}

// ---------------------------------------------------------------------------------------------------- syscalls

/// Attaches the `tls` upper layer protocol to a connected TCP socket.
fn set_ulp(fd: RawFd) -> io::Result<()> {
    let name = b"tls";
    // SAFETY: `name` is valid for `name.len()` bytes during the call.
    let rc = unsafe {
        libc::setsockopt(
            fd,
            libc::SOL_TCP,
            libc::TCP_ULP,
            name.as_ptr().cast(),
            name.len() as libc::socklen_t,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// The socket's upper layer protocol (`"tls"` once kTLS is installed, empty without one).
pub(crate) fn tcp_ulp(fd: RawFd) -> io::Result<String> {
    let mut buf = [0u8; 16];
    let mut len = buf.len() as libc::socklen_t;
    // SAFETY: `buf` and `len` are valid for the duration of the call and `len` holds the buffer size.
    let rc = unsafe {
        libc::getsockopt(
            fd,
            libc::SOL_TCP,
            libc::TCP_ULP,
            buf.as_mut_ptr().cast(),
            &mut len,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    let name = &buf[..(len as usize).min(buf.len())];
    let end = name.iter().position(|&b| b == 0).unwrap_or(name.len());
    Ok(String::from_utf8_lossy(&name[..end]).into_owned())
}

/// Control buffer for one `TLS_*_RECORD_TYPE` byte (aligned like `cmsghdr`).
#[repr(C, align(8))]
struct RecordTypeCmsg([u8; 64]);

/// Sends `data` as one record of content type `record_type`.
fn send_record(fd: RawFd, record_type: u8, data: &[u8]) -> io::Result<usize> {
    let mut control = RecordTypeCmsg([0; 64]);
    let mut iov = libc::iovec {
        iov_base: data.as_ptr() as *mut libc::c_void,
        iov_len: data.len(),
    };
    // SAFETY: an all-zero msghdr is valid; the pointers set below outlive the sendmsg call and the control buffer
    // is large enough for one cmsg carrying one byte (CMSG_SPACE(1) <= 64).
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = libc::CMSG_SPACE(1) as _;
        let cmsg = libc::CMSG_FIRSTHDR(&msg);
        (*cmsg).cmsg_level = SOL_TLS;
        (*cmsg).cmsg_type = TLS_SET_RECORD_TYPE;
        (*cmsg).cmsg_len = libc::CMSG_LEN(1) as _;
        *libc::CMSG_DATA(cmsg) = record_type;
        let n = libc::sendmsg(fd, &msg, libc::MSG_NOSIGNAL);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        Ok(n as usize)
    }
}

/// Receives (part of) one record into `buf`: (bytes, content type). Data without a type cmsg is application data.
fn recv_record(fd: RawFd, buf: &mut [u8]) -> io::Result<(usize, u8)> {
    let mut control = RecordTypeCmsg([0; 64]);
    let mut iov = libc::iovec {
        iov_base: buf.as_mut_ptr().cast(),
        iov_len: buf.len(),
    };
    // SAFETY: an all-zero msghdr is valid; the pointers set below outlive the recvmsg call; cmsgs are only read
    // within `msg_controllen` as the kernel set it, through the CMSG_* accessors.
    unsafe {
        let mut msg: libc::msghdr = std::mem::zeroed();
        msg.msg_iov = &mut iov;
        msg.msg_iovlen = 1;
        msg.msg_control = control.0.as_mut_ptr().cast();
        msg.msg_controllen = control.0.len() as _;
        let n = libc::recvmsg(fd, &mut msg, 0);
        if n < 0 {
            return Err(io::Error::last_os_error());
        }
        let mut record_type = CONTENT_APPLICATION_DATA;
        let mut cmsg = libc::CMSG_FIRSTHDR(&msg);
        while !cmsg.is_null() {
            if (*cmsg).cmsg_level == SOL_TLS && (*cmsg).cmsg_type == TLS_GET_RECORD_TYPE {
                record_type = *libc::CMSG_DATA(cmsg);
            }
            cmsg = libc::CMSG_NXTHDR(&msg, cmsg);
        }
        Ok((n as usize, record_type))
    }
}

// ---------------------------------------------------------------------------------------------------- probe

/// The kernel's kTLS capabilities: whether the `tls` ULP attaches to a loopback TCP socket and takes TLS 1.3
/// ChaCha20-Poly1305 and AES-GCM keys, and whether a second `TLS_TX` install (a rekey) is accepted on a kernel
/// ≥ [`REKEY_MIN_KERNEL`]. Creates and closes two loopback connections.
pub fn probe() -> Caps {
    let kernel = std::fs::read_to_string("/proc/sys/kernel/osrelease")
        .ok()
        .and_then(|r| KernelVersion::parse(&r));
    let tls_module = std::path::Path::new("/sys/module/tls").exists();
    let (ktls, rekey, detail) = match functional_probe() {
        Err(e) => {
            let hint = if tls_module {
                ""
            } else {
                "; the tls module is not loaded (modprobe tls)"
            };
            (false, false, Some(format!("{e}{hint}")))
        }
        Ok(second_tx) => match (kernel, second_tx) {
            (Some(k), _) if k < REKEY_MIN_KERNEL => (
                true,
                false,
                Some(format!("kernel {k} < {REKEY_MIN_KERNEL}: no kTLS rekey")),
            ),
            (_, Err(e)) => (
                true,
                false,
                Some(format!("kTLS rekey (second TLS_TX) refused: {e}")),
            ),
            (Some(_), Ok(())) => (true, true, None),
            (None, Ok(())) => (true, false, Some("unknown kernel release".into())),
        },
    };
    Caps {
        ktls,
        rekey,
        kernel,
        tls_module,
        detail,
    }
}

/// `Ok(second TLS_TX install result)` if kTLS works at all.
fn functional_probe() -> Result<io::Result<()>, String> {
    let listener =
        std::net::TcpListener::bind("127.0.0.1:0").map_err(|e| format!("loopback: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("loopback: {e}"))?;
    let client = std::net::TcpStream::connect(addr).map_err(|e| format!("loopback: {e}"))?;
    let (server, _) = listener.accept().map_err(|e| format!("loopback: {e}"))?;
    let install = |fd: RawFd, aead: Aead, key: &[u8]| -> Result<(), String> {
        set_ulp(fd).map_err(|e| format!("TCP_ULP tls: {e}"))?;
        for dir in [TLS_TX, TLS_RX] {
            CryptoInfo::new(TLS13, aead, key, &[0; 12], 0)
                .and_then(|i| i.install(fd, dir))
                .map_err(|e| format!("kTLS {aead:?} key install: {e}"))?;
        }
        Ok(())
    };
    install(client.as_raw_fd(), Aead::Chacha20Poly1305, &[1; 32])?;
    install(server.as_raw_fd(), Aead::AesGcm128, &[1; 16])?;
    Ok(
        CryptoInfo::new(TLS13, Aead::Chacha20Poly1305, &[2; 32], &[0; 12], 0)
            .and_then(|i| i.install(client.as_raw_fd(), TLS_TX)),
    )
}

/// [`probe`], once per process.
pub(crate) fn caps() -> &'static Caps {
    static CAPS: OnceLock<Caps> = OnceLock::new();
    CAPS.get_or_init(probe)
}

// ---------------------------------------------------------------------------------------------------- handshake

/// A finished handshake whose connection the kernel now encrypts.
pub struct Handshaken {
    pub stream: KtlsStream,
    pub version: ProtocolVersion,
    pub suite: CipherSuite,
    /// The peer's certificate chain, if it presented one.
    pub peer_certificates: Option<Vec<CertificateDer<'static>>>,
    pub alpn: Option<Vec<u8>>,
}

impl fmt::Debug for Handshaken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Handshaken")
            .field("version", &self.version)
            .field("suite", &self.suite)
            .finish_non_exhaustive()
    }
}

/// Why [`accept_ktls`] / [`connect_ktls`] failed.
#[derive(Debug)]
pub enum KtlsError {
    /// The TLS handshake failed (as with plain rustls).
    Handshake(io::Error),
    /// The handshake succeeded, but the kernel did not take the connection over (counted as `install_failed`).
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

impl std::error::Error for KtlsError {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            KtlsError::Handshake(e) | KtlsError::Install(e) => Some(e),
        }
    }
}

impl From<KtlsError> for io::Error {
    fn from(e: KtlsError) -> io::Error {
        match e {
            KtlsError::Handshake(e) => e,
            KtlsError::Install(e) => io::Error::new(e.kind(), KtlsError::Install(e)),
        }
    }
}

/// Runs the server side of a TLS handshake on `tcp` with `config` and hands the connection to the kernel. The
/// config is cloned to capture this connection's secrets (`enable_secret_extraction` and a key log are set on the
/// clone); everything else is used as given.
pub async fn accept_ktls(
    config: &Arc<ServerConfig>,
    tcp: TcpStream,
) -> Result<Handshaken, KtlsError> {
    let log = Arc::new(SecretLog::default());
    let mut cfg = (**config).clone();
    cfg.enable_secret_extraction = true;
    cfg.key_log = log.clone();
    let tls = tokio_rustls::TlsAcceptor::from(Arc::new(cfg))
        .accept(Cork::new(tcp))
        .await
        .map_err(KtlsError::Handshake)?;
    let (cork, conn) = tls.into_inner();
    install(cork.into_inner(), Connection::Server(conn), &log)
}

/// Runs the client side of a TLS handshake with `name` on `tcp` and hands the connection to the kernel (see
/// [`accept_ktls`]).
pub async fn connect_ktls(
    config: &Arc<ClientConfig>,
    name: ServerName<'static>,
    tcp: TcpStream,
) -> Result<Handshaken, KtlsError> {
    let log = Arc::new(SecretLog::default());
    let mut cfg = (**config).clone();
    cfg.enable_secret_extraction = true;
    cfg.key_log = log.clone();
    let tls = tokio_rustls::TlsConnector::from(Arc::new(cfg))
        .connect(name, Cork::new(tcp))
        .await
        .map_err(KtlsError::Handshake)?;
    let (cork, conn) = tls.into_inner();
    install(cork.into_inner(), Connection::Client(conn), &log)
}

fn install(tcp: TcpStream, conn: Connection, log: &SecretLog) -> Result<Handshaken, KtlsError> {
    let result = install_inner(&tcp, conn, log);
    match result {
        Ok((secrets, buffered, version, suite, peer_certificates, alpn)) => {
            bump(&stats::INSTALLED);
            Ok(Handshaken {
                stream: KtlsStream::new(tcp, secrets, buffered),
                version,
                suite,
                peer_certificates,
                alpn,
            })
        }
        Err(e) => {
            bump(&stats::INSTALL_FAILED);
            Err(KtlsError::Install(e))
        }
    }
}

type Installed = (
    TrafficSecrets,
    Vec<u8>,
    ProtocolVersion,
    CipherSuite,
    Option<Vec<CertificateDer<'static>>>,
    Option<Vec<u8>>,
);

fn install_inner(tcp: &TcpStream, mut conn: Connection, log: &SecretLog) -> io::Result<Installed> {
    let other = |m: &str| io::Error::other(m.to_string());
    let version = conn
        .protocol_version()
        .ok_or_else(|| other("no protocol version"))?;
    let suite = conn
        .negotiated_cipher_suite()
        .ok_or_else(|| other("no cipher suite"))?
        .suite();
    let wire = match version {
        ProtocolVersion::TLSv1_3 => TLS13,
        ProtocolVersion::TLSv1_2 => TLS12,
        v => {
            return Err(io::Error::new(
                io::ErrorKind::Unsupported,
                format!("{v:?} is not supported by kTLS"),
            ));
        }
    };
    let peer_certificates = conn
        .peer_certificates()
        .map(|c| c.iter().map(|c| c.clone().into_owned()).collect());
    let alpn = conn.alpn_protocol().map(<[u8]>::to_vec);
    // Plaintext rustls already decrypted (none in practice: the cork stops reads at the Finished record).
    let mut buffered = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        match io::Read::read(&mut conn.reader(), &mut chunk) {
            Ok(0) => break,
            Ok(n) => buffered.extend_from_slice(&chunk[..n]),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => break,
            Err(e) => return Err(e),
        }
    }
    let is_server = matches!(conn, Connection::Server(_));
    let secrets = if wire == TLS13 {
        let (client, server) = log
            .take()
            .ok_or_else(|| other("TLS 1.3 traffic secrets were not logged"))?;
        if is_server {
            TrafficSecrets::tls13(suite, &server, &client)
        } else {
            TrafficSecrets::tls13(suite, &client, &server)
        }
    } else {
        TrafficSecrets::tls12(suite)
    };
    let extracted = conn
        .dangerous_extract_secrets()
        .map_err(|e| io::Error::other(format!("extracting secrets: {e}")))?;
    let tx = CryptoInfo::from_rustls(wire, suite, &extracted.tx)?;
    let rx = CryptoInfo::from_rustls(wire, suite, &extracted.rx)?;
    drop(extracted);
    let fd = tcp.as_raw_fd();
    set_ulp(fd)?;
    tx.install(fd, TLS_TX)?;
    rx.install(fd, TLS_RX)?;
    Ok((secrets, buffered, version, suite, peer_certificates, alpn))
}

// ---------------------------------------------------------------------------------------------------- stream

/// Why a kTLS connection ended other than by end of stream (the inner error of an [`io::Error`]).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum KtlsClosed {
    /// The peer sent a TLS 1.3 KeyUpdate and this kernel cannot install new keys: closed cleanly.
    KeyUpdate,
    /// The peer sent a fatal alert (its description code).
    Alert(u8),
    /// The peer broke the protocol (an unexpected record or message), or rekeying failed.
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
    fn to_io(&self) -> io::Error {
        let kind = match self {
            KtlsClosed::KeyUpdate | KtlsClosed::Alert(_) => io::ErrorKind::ConnectionAborted,
            KtlsClosed::Protocol(_) => io::ErrorKind::InvalidData,
        };
        io::Error::new(kind, self.clone())
    }

    /// The kTLS close reason inside `e`, if it is one.
    pub fn of(e: &io::Error) -> Option<&KtlsClosed> {
        e.get_ref()
            .and_then(|inner| inner.downcast_ref::<KtlsClosed>())
    }
}

/// What a kTLS connection needs besides its descriptor to carry on in another process. Serialisable.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct KtlsHandoff {
    pub secrets: TrafficSecrets,
    /// Plaintext already taken off the socket and not yet read: it comes first.
    #[serde(default)]
    pub buffered: Vec<u8>,
    /// The peer asked for a KeyUpdate and ours is not sent yet (it goes before the next write).
    #[serde(default)]
    pub key_update_pending: bool,
}

/// A TCP connection whose TLS records the kernel encrypts and decrypts (see the module docs).
pub struct KtlsStream {
    tcp: TcpStream,
    secrets: TrafficSecrets,
    aead: Option<Aead>,
    /// Whether a peer KeyUpdate is followed (`false`: clean close).
    rekey: bool,
    /// Plaintext ahead of the socket, from `pos`.
    buffered: Vec<u8>,
    pos: usize,
    scratch: Vec<u8>,
    /// Bytes of an incomplete post-handshake handshake message.
    handshake: Vec<u8>,
    /// close_notify or TCP end of stream seen.
    read_closed: bool,
    /// The connection is over (every later read and write fails with it).
    failed: Option<KtlsClosed>,
    /// Our KeyUpdate is owed to the peer.
    key_update_pending: bool,
    close_notify_sent: bool,
}

impl fmt::Debug for KtlsStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("KtlsStream")
            .field("fd", &self.tcp.as_raw_fd())
            .field("secrets", &self.secrets)
            .field("rekey", &self.rekey)
            .finish_non_exhaustive()
    }
}

impl KtlsStream {
    fn new(tcp: TcpStream, secrets: TrafficSecrets, buffered: Vec<u8>) -> KtlsStream {
        KtlsStream {
            aead: Aead::of(secrets.cipher_suite()),
            tcp,
            secrets,
            rekey: caps().rekey,
            buffered,
            pos: 0,
            scratch: Vec::new(),
            handshake: Vec::new(),
            read_closed: false,
            failed: None,
            key_update_pending: false,
            close_notify_sent: false,
        }
    }

    /// Takes on a kTLS connection handed over by another process (or task): `fd` must already carry kTLS state.
    /// Needs a tokio runtime.
    pub fn from_parts(fd: OwnedFd, handoff: KtlsHandoff) -> io::Result<KtlsStream> {
        let ulp = tcp_ulp(fd.as_raw_fd())?;
        if ulp != "tls" {
            return Err(io::Error::new(
                io::ErrorKind::InvalidInput,
                format!("descriptor has no kTLS state (TCP_ULP {ulp:?})"),
            ));
        }
        let std = std::net::TcpStream::from(fd);
        std.set_nonblocking(true)?;
        let tcp = TcpStream::from_std(std)?;
        let KtlsHandoff {
            secrets,
            buffered,
            key_update_pending,
        } = handoff;
        let mut s = KtlsStream::new(tcp, secrets, buffered);
        s.key_update_pending = key_update_pending;
        Ok(s)
    }

    /// Gives up the connection for a handover: its descriptor (kTLS state, keys and sequence numbers stay in the
    /// kernel) and what the successor needs ([`KtlsStream::from_parts`]). Nothing is sent.
    pub fn into_parts(self) -> io::Result<(OwnedFd, KtlsHandoff)> {
        let KtlsStream {
            tcp,
            secrets,
            mut buffered,
            pos,
            key_update_pending,
            ..
        } = self;
        buffered.drain(..pos.min(buffered.len()));
        let fd = OwnedFd::from(tcp.into_std()?);
        Ok((
            fd,
            KtlsHandoff {
                secrets,
                buffered,
                key_update_pending,
            },
        ))
    }

    /// The connection's traffic secrets (current generation).
    pub fn secrets(&self) -> &TrafficSecrets {
        &self.secrets
    }

    /// The TCP socket (addresses, options). Reading or writing it directly bypasses the record handling.
    pub fn get_ref(&self) -> &TcpStream {
        &self.tcp
    }

    /// Whether a peer's KeyUpdate is followed (default: [`crate::Caps::rekey`]) or ends the connection.
    pub fn set_rekey(&mut self, rekey: bool) {
        self.rekey = rekey;
    }

    fn fail(&mut self, why: KtlsClosed) -> io::Error {
        let e = why.to_io();
        self.failed = Some(why);
        e
    }

    /// Handles one record that is not application data.
    fn on_control(&mut self, record_type: u8, data: &[u8]) -> io::Result<()> {
        match record_type {
            CONTENT_ALERT => match data {
                [_, ALERT_CLOSE_NOTIFY] => {
                    self.read_closed = true;
                    Ok(())
                }
                [_, desc] => Err(self.fail(KtlsClosed::Alert(*desc))),
                _ => Err(self.fail(KtlsClosed::Protocol("malformed alert".into()))),
            },
            CONTENT_HANDSHAKE => {
                self.handshake.extend_from_slice(data);
                if self.handshake.len() > MAX_HANDSHAKE_MESSAGE {
                    return Err(
                        self.fail(KtlsClosed::Protocol("handshake message too long".into()))
                    );
                }
                while self.handshake.len() >= 4 {
                    let h = &self.handshake;
                    let len = usize::from(h[1]) << 16 | usize::from(h[2]) << 8 | usize::from(h[3]);
                    if h.len() < 4 + len {
                        break;
                    }
                    let msg: Vec<u8> = self.handshake.drain(..4 + len).collect();
                    match (msg[0], &msg[4..]) {
                        (HANDSHAKE_KEY_UPDATE, &[request]) if request <= 1 => {
                            self.on_key_update(request == 1)?;
                        }
                        (HANDSHAKE_NEW_SESSION_TICKET, _) => {}
                        (t, _) => {
                            return Err(self.fail(KtlsClosed::Protocol(format!(
                                "unexpected handshake message {t}"
                            ))));
                        }
                    }
                }
                Ok(())
            }
            t => Err(self.fail(KtlsClosed::Protocol(format!("unexpected record type {t}")))),
        }
    }

    /// The peer moved its sending key on; it may ask us to do the same.
    fn on_key_update(&mut self, update_requested: bool) -> io::Result<()> {
        if !self.secrets.is_tls13() {
            return Err(self.fail(KtlsClosed::Protocol("KeyUpdate outside TLS 1.3".into())));
        }
        if !self.rekey {
            bump(&stats::KEYUPDATE_CLOSED);
            // Our sending key is still good: say goodbye properly.
            if !self.close_notify_sent {
                let fd = self.tcp.as_raw_fd();
                let sent = self.tcp.try_io(Interest::WRITABLE, || {
                    send_record(fd, CONTENT_ALERT, &[1, ALERT_CLOSE_NOTIFY])
                });
                self.close_notify_sent = sent.is_ok();
            }
            return Err(self.fail(KtlsClosed::KeyUpdate));
        }
        let installed = self
            .secrets
            .next_rx()
            .map_err(|e| io::Error::other(e.to_string()))
            .and_then(|keys| self.install_keys(&keys, TLS_RX));
        if let Err(e) = installed {
            return Err(self.fail(KtlsClosed::Protocol(format!("receive rekey failed: {e}"))));
        }
        bump(&stats::RX_REKEYED);
        if update_requested && !self.key_update_pending {
            self.key_update_pending = true;
            // Best effort now; otherwise before our next write (RFC 8446 §4.6.3 allows either).
            self.try_send_key_update()?;
        }
        Ok(())
    }

    fn install_keys(&self, keys: &RecordKeys, dir: libc::c_int) -> io::Result<()> {
        let aead = self
            .aead
            .ok_or_else(|| io::Error::other("cipher suite without kTLS AEAD"))?;
        CryptoInfo::new(TLS13, aead, &keys.key, &keys.iv, 0)?.install(self.tcp.as_raw_fd(), dir)
    }

    /// Sends our KeyUpdate (under the current key), then installs the next sending key. `Ok(false)`: the socket is
    /// not writable now; still pending.
    fn try_send_key_update(&mut self) -> io::Result<bool> {
        let fd = self.tcp.as_raw_fd();
        // KeyUpdate, length 1, update_not_requested.
        let msg = [HANDSHAKE_KEY_UPDATE, 0, 0, 1, 0];
        match self.tcp.try_io(Interest::WRITABLE, || {
            send_record(fd, CONTENT_HANDSHAKE, &msg)
        }) {
            Ok(n) if n == msg.len() => {}
            Ok(_) => return Err(self.fail(KtlsClosed::Protocol("partial KeyUpdate record".into()))),
            Err(e) if e.kind() == io::ErrorKind::WouldBlock => return Ok(false),
            Err(e) => return Err(e),
        }
        let installed = self
            .secrets
            .next_tx()
            .map_err(|e| io::Error::other(e.to_string()))
            .and_then(|keys| self.install_keys(&keys, TLS_TX));
        if let Err(e) = installed {
            return Err(self.fail(KtlsClosed::Protocol(format!("send rekey failed: {e}"))));
        }
        bump(&stats::TX_REKEYED);
        self.key_update_pending = false;
        Ok(true)
    }

    /// Sends `close_notify` (once).
    fn poll_close_notify(&mut self, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let fd = self.tcp.as_raw_fd();
        while !self.close_notify_sent {
            ready!(self.tcp.poll_write_ready(cx))?;
            match self.tcp.try_io(Interest::WRITABLE, || {
                send_record(fd, CONTENT_ALERT, &[1, ALERT_CLOSE_NOTIFY])
            }) {
                Ok(_) => self.close_notify_sent = true,
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => {}
                Err(e) => return Poll::Ready(Err(e)),
            }
        }
        Poll::Ready(Ok(()))
    }
}

impl AsyncRead for KtlsStream {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        loop {
            if let Some(why) = &this.failed {
                return Poll::Ready(Err(why.to_io()));
            }
            if this.pos < this.buffered.len() {
                let n = (this.buffered.len() - this.pos).min(buf.remaining());
                buf.put_slice(&this.buffered[this.pos..this.pos + n]);
                this.pos += n;
                if this.pos == this.buffered.len() {
                    this.buffered.clear();
                    this.pos = 0;
                }
                return Poll::Ready(Ok(()));
            }
            if this.read_closed || buf.remaining() == 0 {
                return Poll::Ready(Ok(()));
            }
            if this.key_update_pending {
                this.try_send_key_update()?;
            }
            ready!(this.tcp.poll_read_ready(cx))?;
            let fd = this.tcp.as_raw_fd();
            let direct = buf.remaining() >= MAX_PLAINTEXT;
            let result = if direct {
                let dst = buf.initialize_unfilled();
                this.tcp.try_io(Interest::READABLE, || recv_record(fd, dst))
            } else {
                this.scratch.resize(MAX_PLAINTEXT, 0);
                let dst = &mut this.scratch[..];
                this.tcp.try_io(Interest::READABLE, || recv_record(fd, dst))
            };
            match result {
                Err(e) if e.kind() == io::ErrorKind::WouldBlock => continue,
                Err(e) if e.kind() == io::ErrorKind::Interrupted => continue,
                Err(e) => return Poll::Ready(Err(e)),
                Ok((0, _)) => {
                    // TCP end of stream without close_notify.
                    this.read_closed = true;
                    return Poll::Ready(Ok(()));
                }
                Ok((n, CONTENT_APPLICATION_DATA)) => {
                    if direct {
                        buf.advance(n);
                    } else {
                        let take = n.min(buf.remaining());
                        buf.put_slice(&this.scratch[..take]);
                        this.buffered.extend_from_slice(&this.scratch[take..n]);
                    }
                    return Poll::Ready(Ok(()));
                }
                Ok((n, record_type)) => {
                    let data = if direct {
                        buf.initialize_unfilled()[..n].to_vec()
                    } else {
                        this.scratch[..n].to_vec()
                    };
                    this.on_control(record_type, &data)?;
                }
            }
        }
    }
}

impl AsyncWrite for KtlsStream {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        data: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        if let Some(why) = &this.failed {
            return Poll::Ready(Err(why.to_io()));
        }
        while this.key_update_pending {
            ready!(this.tcp.poll_write_ready(cx))?;
            this.try_send_key_update()?;
        }
        Pin::new(&mut this.tcp).poll_write(cx, data)
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().tcp).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        if this.failed.is_none() {
            ready!(this.poll_close_notify(cx))?;
        }
        Pin::new(&mut this.tcp).poll_shutdown(cx)
    }
}

#[cfg(test)]
mod tests;
