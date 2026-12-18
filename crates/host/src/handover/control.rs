//! The control protocol between an upgrading ircd and its successor (`docs/design/hot-reload.md`, "Handover
//! protocol"), over the Unix stream socket the old process hands the new one as descriptor
//! [`HANDOVER_FD`] (`IRCU3_HANDOVER_FD`).
//!
//! ```text
//! new → old   Hello{control_ver, formats, build, pid}
//! old → new   Offer{..}                       | Refuse{reason}
//! new → old   Accept                          | Decline{reason}
//!             (old drains and freezes)
//! old → new   Blob{len, sha256} + chunks, Fds{count} + descriptors, Sent{..}
//! new → old   Ready                           | Abort{reason}
//! old → new   Commit                          | Abort{reason}
//! ```
//!
//! Framing: every frame is a kind byte, a big-endian `u32` length and the payload. Kind [`FRAME_MSG`] carries one
//! [`Msg`] as JSON, kind [`FRAME_CHUNK`] a piece of the state blob (at most [`CHUNK`] bytes). Descriptors follow a
//! [`Msg::Fds`] directly, in `SCM_RIGHTS` messages of at most 253 (`ircu3_platform::send_fds`), with nothing else
//! written in between.
//!
//! [`Control`] is blocking (descriptor passing needs a blocking socket); async code runs it on a blocking thread.

use std::io::{self, Read, Write};
use std::os::fd::{AsFd, BorrowedFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use super::transfer::FdLayout;

/// Version of this protocol. A successor speaking another one is refused.
pub const CONTROL_VERSION: u32 = 1;
/// The descriptor number the successor finds the control socket at.
pub const HANDOVER_FD: RawFd = 3;
/// Names the control socket's descriptor in the successor's environment.
pub const ENV_HANDOVER_FD: &str = "IRCU3_HANDOVER_FD";
/// Test-control builds only: a fault the successor injects (`Fault`).
pub const ENV_FAULT: &str = "IRCU3_HANDOVER_FAULT";
/// Largest piece of the blob per frame.
pub const CHUNK: usize = 1 << 20;
/// Largest JSON message accepted.
const MAX_MSG: usize = 1 << 20;

pub const FRAME_MSG: u8 = 1;
pub const FRAME_CHUNK: u8 = 2;

/// What the old process offers its successor.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Offer {
    /// The blob format it will send (`HANDOVER_FORMAT`).
    pub format: u32,
    pub build: String,
    pub pid: u32,
    pub server_id: u32,
    pub server_name: String,
    pub network: String,
    /// The rules version the network runs.
    pub rules_active: u16,
    /// The `max_rules_version` this server advertised to its peers.
    pub rules_max_advertised: u16,
    /// The operator allows a `max_rules_version` below the advertised one (`ircd upgrade --allow-rules-downgrade`).
    pub allow_rules_downgrade: bool,
    /// The upgrade's id (`POST /upgrade`), reported by the successor's `/upgrade/status`.
    pub upgrade_id: String,
}

/// What follows the blob and the descriptors.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Sent {
    /// SHA-256 of the blob, hex.
    pub blob_sha256: String,
    /// `State::hash_hex` of the exported node.
    pub node_state_hash: String,
    /// Monotonic time the freeze began (the old runtime's clock).
    pub frozen_at_mono_ns: u64,
    /// How the descriptors were laid out.
    pub layout: FdLayout,
}

/// One control message.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "msg", rename_all = "snake_case")]
pub enum Msg {
    Hello {
        control_ver: u32,
        /// Blob formats the successor reads (inclusive).
        formats: (u32, u32),
        build: String,
        pid: u32,
    },
    Offer(Offer),
    Refuse {
        reason: String,
    },
    Accept,
    Decline {
        reason: String,
    },
    /// The blob follows in `FRAME_CHUNK` frames.
    Blob {
        len: u64,
    },
    /// `count` descriptors follow.
    Fds {
        count: u32,
    },
    Sent(Sent),
    Ready,
    Abort {
        reason: String,
    },
    Commit,
}

impl Msg {
    pub fn name(&self) -> &'static str {
        match self {
            Msg::Hello { .. } => "Hello",
            Msg::Offer(_) => "Offer",
            Msg::Refuse { .. } => "Refuse",
            Msg::Accept => "Accept",
            Msg::Decline { .. } => "Decline",
            Msg::Blob { .. } => "Blob",
            Msg::Fds { .. } => "Fds",
            Msg::Sent(_) => "Sent",
            Msg::Ready => "Ready",
            Msg::Abort { .. } => "Abort",
            Msg::Commit => "Commit",
        }
    }
}

/// Why a control exchange failed.
#[derive(Debug, thiserror::Error)]
pub enum ControlError {
    #[error("the other process closed the control socket")]
    Eof,
    #[error("no answer within {0:?}")]
    Timeout(Duration),
    #[error("control socket: {0}")]
    Io(io::Error),
    #[error("protocol error: {0}")]
    Protocol(String),
}

impl ControlError {
    fn from_io(e: io::Error, timeout: Option<Duration>) -> ControlError {
        match e.kind() {
            // A peer killed with unread data in the socket resets it on Linux instead of closing it:
            // that is the same event (the other process is gone) as an orderly EOF.
            io::ErrorKind::UnexpectedEof
            | io::ErrorKind::ConnectionReset
            | io::ErrorKind::BrokenPipe => ControlError::Eof,
            io::ErrorKind::WouldBlock | io::ErrorKind::TimedOut => {
                ControlError::Timeout(timeout.unwrap_or_default())
            }
            _ => ControlError::Io(e),
        }
    }
}

/// SHA-256 of `blob`, hex.
pub fn sha256_hex(blob: &[u8]) -> String {
    hex::encode(Sha256::digest(blob))
}

/// One end of the control socket (blocking).
pub struct Control {
    sock: UnixStream,
}

impl Control {
    pub fn new(sock: UnixStream) -> io::Result<Control> {
        sock.set_nonblocking(false)?;
        Ok(Control { sock })
    }

    /// The successor's end, inherited at [`HANDOVER_FD`].
    pub fn inherited(fd: RawFd) -> io::Result<Control> {
        let fd: OwnedFd = ircu3_platform::take_inherited_fd(fd)?;
        Control::new(UnixStream::from(fd))
    }

    /// Read timeout for what follows. macOS refuses `SO_RCVTIMEO` (`EINVAL`) once the peer has closed; the read
    /// then reports the end of the stream by itself, so a failure here is ignored.
    fn set_timeout(&self, timeout: Option<Duration>) {
        let _ = self.sock.set_read_timeout(timeout);
    }

    pub fn send(&mut self, msg: &Msg) -> Result<(), ControlError> {
        let json = serde_json::to_vec(msg).map_err(|e| ControlError::Protocol(e.to_string()))?;
        self.frame(FRAME_MSG, &json)
    }

    fn frame(&mut self, kind: u8, payload: &[u8]) -> Result<(), ControlError> {
        let len = u32::try_from(payload.len())
            .map_err(|_| ControlError::Protocol("frame too large".into()))?;
        let mut header = [0u8; 5];
        header[0] = kind;
        header[1..].copy_from_slice(&len.to_be_bytes());
        let mut w = &self.sock;
        w.write_all(&header)
            .and_then(|()| w.write_all(payload))
            .map_err(|e| ControlError::from_io(e, None))
    }

    /// The next frame, waiting at most `timeout` (`None`: no limit) for it to begin.
    fn read_frame(
        &mut self,
        timeout: Option<Duration>,
        max: usize,
    ) -> Result<(u8, Vec<u8>), ControlError> {
        self.set_timeout(timeout);
        let mut header = [0u8; 5];
        let mut r = &self.sock;
        r.read_exact(&mut header)
            .map_err(|e| ControlError::from_io(e, timeout))?;
        let len = u32::from_be_bytes([header[1], header[2], header[3], header[4]]) as usize;
        if len > max {
            return Err(ControlError::Protocol(format!(
                "frame of {len} bytes (at most {max})"
            )));
        }
        let mut payload = vec![0; len];
        r.read_exact(&mut payload)
            .map_err(|e| ControlError::from_io(e, timeout))?;
        Ok((header[0], payload))
    }

    /// The next message, waiting at most `timeout`.
    pub fn recv(&mut self, timeout: Option<Duration>) -> Result<Msg, ControlError> {
        let (kind, payload) = self.read_frame(timeout, MAX_MSG)?;
        if kind != FRAME_MSG {
            return Err(ControlError::Protocol(format!(
                "expected a message frame, got kind {kind}"
            )));
        }
        serde_json::from_slice(&payload).map_err(|e| ControlError::Protocol(e.to_string()))
    }

    /// Sends `blob`: [`Msg::Blob`], then its chunks.
    pub fn send_blob(&mut self, blob: &[u8]) -> Result<(), ControlError> {
        self.send(&Msg::Blob {
            len: blob.len() as u64,
        })?;
        for chunk in blob.chunks(CHUNK) {
            self.frame(FRAME_CHUNK, chunk)?;
        }
        Ok(())
    }

    /// Receives the `len` blob bytes announced by a [`Msg::Blob`].
    pub fn recv_blob(
        &mut self,
        len: u64,
        timeout: Option<Duration>,
    ) -> Result<Vec<u8>, ControlError> {
        let len =
            usize::try_from(len).map_err(|_| ControlError::Protocol("blob too large".into()))?;
        let mut blob = Vec::with_capacity(len);
        while blob.len() < len {
            let (kind, payload) = self.read_frame(timeout, CHUNK)?;
            if kind != FRAME_CHUNK {
                return Err(ControlError::Protocol(format!(
                    "expected a blob chunk, got frame kind {kind}"
                )));
            }
            if blob.len() + payload.len() > len {
                return Err(ControlError::Protocol("blob longer than announced".into()));
            }
            blob.extend_from_slice(&payload);
        }
        Ok(blob)
    }

    /// Sends `fds`: [`Msg::Fds`], then the descriptors.
    pub fn send_fds(&mut self, fds: &[BorrowedFd<'_>]) -> Result<(), ControlError> {
        let count = u32::try_from(fds.len())
            .map_err(|_| ControlError::Protocol("too many descriptors".into()))?;
        self.send(&Msg::Fds { count })?;
        ircu3_platform::send_fds(self.sock.as_fd(), fds).map_err(|e| ControlError::from_io(e, None))
    }

    /// Receives the `count` descriptors announced by a [`Msg::Fds`].
    pub fn recv_fds(
        &mut self,
        count: u32,
        timeout: Option<Duration>,
    ) -> Result<Vec<OwnedFd>, ControlError> {
        self.set_timeout(timeout);
        ircu3_platform::recv_fds(self.sock.as_fd(), count as usize)
            .map_err(|e| ControlError::from_io(e, timeout))
    }

    /// Waits for the next message, failing on anything but one `want` accepts.
    pub fn expect<T>(
        &mut self,
        timeout: Option<Duration>,
        what: &str,
        want: impl FnOnce(Msg) -> Result<T, Msg>,
    ) -> Result<T, ControlError> {
        let msg = self.recv(timeout)?;
        want(msg).map_err(|other| {
            ControlError::Protocol(format!("expected {what}, got {}", describe(&other)))
        })
    }
}

/// A message for an error text: its name, and the reason of a refusal.
pub fn describe(msg: &Msg) -> String {
    match msg {
        Msg::Refuse { reason } | Msg::Decline { reason } | Msg::Abort { reason } => {
            format!("{}: {reason}", msg.name())
        }
        other => other.name().to_string(),
    }
}

/// Faults the successor can be told to inject (test-control builds, `IRCU3_HANDOVER_FAULT`).
#[cfg(any(test, feature = "test-control"))]
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Fault {
    /// Exit right after sending `Hello`.
    CrashAfterHello,
    /// Exit after receiving part of the descriptors.
    CrashMidFds,
    /// Never send `Ready`.
    HangBeforeReady,
    /// Flip a byte of the received blob (the checksum then fails: `Abort`).
    CorruptBlob,
    /// Answer the offer with `Decline`.
    Decline,
    /// Exit right after receiving `Commit`.
    CrashAfterCommit,
    /// SIGKILL the old process right after sending `Ready` (stopped with SIGSTOP just before, so it cannot commit).
    KillOldAfterReady,
}

#[cfg(any(test, feature = "test-control"))]
impl Fault {
    pub const ALL: [(&'static str, Fault); 7] = [
        ("crash_after_hello", Fault::CrashAfterHello),
        ("crash_mid_fds", Fault::CrashMidFds),
        ("hang_before_ready", Fault::HangBeforeReady),
        ("corrupt_blob", Fault::CorruptBlob),
        ("decline", Fault::Decline),
        ("crash_after_commit", Fault::CrashAfterCommit),
        ("kill_old_after_ready", Fault::KillOldAfterReady),
    ];

    pub fn parse(name: &str) -> Option<Fault> {
        Fault::ALL.iter().find(|(n, _)| *n == name).map(|&(_, f)| f)
    }

    pub fn name(self) -> &'static str {
        Fault::ALL
            .iter()
            .find(|(_, f)| *f == self)
            .map_or("?", |(n, _)| n)
    }
}

#[cfg(test)]
mod tests {

    #[test]
    fn a_reset_or_broken_pipe_counts_as_the_peer_closing() {
        for kind in [
            io::ErrorKind::UnexpectedEof,
            io::ErrorKind::ConnectionReset,
            io::ErrorKind::BrokenPipe,
        ] {
            assert!(
                matches!(
                    ControlError::from_io(io::Error::from(kind), None),
                    ControlError::Eof
                ),
                "{kind:?}"
            );
        }
        assert!(matches!(
            ControlError::from_io(io::Error::from(io::ErrorKind::PermissionDenied), None),
            ControlError::Io(_)
        ));
    }

    use std::os::fd::AsRawFd;

    use super::*;

    fn pair() -> (Control, Control) {
        let (a, b) = UnixStream::pair().expect("socketpair");
        (
            Control::new(a).expect("control"),
            Control::new(b).expect("control"),
        )
    }

    const WAIT: Option<Duration> = Some(Duration::from_secs(5));

    fn offer() -> Offer {
        Offer {
            format: 1,
            build: "ircd 0.1.0".into(),
            pid: 42,
            server_id: 1,
            server_name: "hub1".into(),
            network: "testnet".into(),
            rules_active: 3,
            rules_max_advertised: 4,
            allow_rules_downgrade: false,
            upgrade_id: "u1".into(),
        }
    }

    #[test]
    fn messages_round_trip_in_order() {
        let (mut old, mut new) = pair();
        let msgs = vec![
            Msg::Hello {
                control_ver: CONTROL_VERSION,
                formats: (1, 1),
                build: "ircd 0.1.0".into(),
                pid: 7,
            },
            Msg::Offer(offer()),
            Msg::Refuse {
                reason: "busy".into(),
            },
            Msg::Accept,
            Msg::Decline {
                reason: "identity".into(),
            },
            Msg::Sent(Sent {
                blob_sha256: sha256_hex(b"x"),
                node_state_hash: "ab".into(),
                frozen_at_mono_ns: 9,
                layout: FdLayout {
                    listeners: 2,
                    admin: true,
                    streams: 3,
                },
            }),
            Msg::Ready,
            Msg::Abort {
                reason: "checksum".into(),
            },
            Msg::Commit,
        ];
        for m in &msgs {
            new.send(m).expect("send");
        }
        for m in &msgs {
            assert_eq!(&old.recv(WAIT).expect("recv"), m);
        }
    }

    #[test]
    fn a_blob_crosses_in_chunks_and_keeps_its_checksum() {
        let (mut old, mut new) = pair();
        let blob: Vec<u8> = (0..CHUNK * 2 + 123).map(|i| (i % 251) as u8).collect();
        let sum = sha256_hex(&blob);
        let sender = {
            let blob = blob.clone();
            std::thread::spawn(move || {
                old.send_blob(&blob).expect("send");
                old
            })
        };
        let Msg::Blob { len } = new.recv(WAIT).expect("announce") else {
            panic!("expected Blob");
        };
        let got = new.recv_blob(len, WAIT).expect("blob");
        sender.join().expect("join");
        assert_eq!(got.len(), blob.len());
        assert_eq!(sha256_hex(&got), sum);
    }

    #[test]
    fn descriptors_follow_their_announcement() {
        let (mut old, mut new) = pair();
        let (r, w) = UnixStream::pair().expect("pair to pass");
        let count = ircu3_platform::MAX_FDS_PER_MESSAGE + 3;
        let fds: Vec<BorrowedFd<'_>> = (0..count).map(|_| w.as_fd()).collect();
        std::thread::scope(|s| {
            s.spawn(|| {
                old.send_fds(&fds).expect("send");
                old.send(&Msg::Ready).expect("after");
            });
            let Msg::Fds { count: n } = new.recv(WAIT).expect("announce") else {
                panic!("expected Fds");
            };
            assert_eq!(n as usize, count);
            let got = new.recv_fds(n, WAIT).expect("fds");
            assert_eq!(got.len(), count);
            assert!(got.iter().all(|f| f.as_raw_fd() != w.as_raw_fd()));
            assert_eq!(new.recv(WAIT).expect("next"), Msg::Ready);
            let mut sock = UnixStream::from(got.into_iter().next().expect("one"));
            sock.write_all(b"hi").expect("write");
        });
        let mut buf = [0u8; 2];
        (&r).read_exact(&mut buf).expect("read");
        assert_eq!(&buf, b"hi");
    }

    #[test]
    fn eof_timeout_and_garbage_are_errors() {
        let (mut old, new) = pair();
        let e = old
            .recv(Some(Duration::from_millis(50)))
            .expect_err("nothing sent");
        assert!(matches!(e, ControlError::Timeout(_)), "{e}");
        drop(new);
        let e = old.recv(WAIT).expect_err("closed");
        assert!(matches!(e, ControlError::Eof), "{e:?}");

        let (mut old, mut new) = pair();
        new.frame(FRAME_MSG, b"{not json").expect("frame");
        assert!(matches!(old.recv(WAIT), Err(ControlError::Protocol(_))));
        new.frame(FRAME_CHUNK, b"data").expect("frame");
        assert!(matches!(old.recv(WAIT), Err(ControlError::Protocol(_))));
        let mut raw = &new.sock;
        raw.write_all(&[FRAME_MSG, 0xff, 0xff, 0xff, 0xff])
            .expect("huge header");
        assert!(matches!(old.recv(WAIT), Err(ControlError::Protocol(_))));
    }

    #[test]
    fn expect_names_what_came_instead() {
        let (mut old, mut new) = pair();
        new.send(&Msg::Decline {
            reason: "rules version 4 was advertised".into(),
        })
        .expect("send");
        let e = old
            .expect(WAIT, "Accept", |m| match m {
                Msg::Accept => Ok(()),
                other => Err(other),
            })
            .expect_err("declined");
        assert_eq!(
            e.to_string(),
            "protocol error: expected Accept, got Decline: rules version 4 was advertised"
        );
    }

    #[test]
    fn faults_parse_by_name() {
        for (name, fault) in Fault::ALL {
            assert_eq!(Fault::parse(name), Some(fault));
            assert_eq!(fault.name(), name);
        }
        assert_eq!(Fault::parse("explode"), None);
    }
}
