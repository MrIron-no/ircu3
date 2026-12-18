//! Platform layer: the only home for OS-specific and unsafe code (hot reload, `docs/design/hot-reload.md`).
//!
//! - **kTLS** (Linux): [`probe`] reports whether the kernel can take over TLS records ([`Caps`]);
//!   [`accept_ktls`] / [`connect_ktls`] run a rustls handshake and hand the socket to the kernel at its end
//!   ([`KtlsStream`]), keeping the TLS 1.3 traffic secrets ([`TrafficSecrets`]) so a peer's KeyUpdate can be
//!   followed (kernel ≥ 6.14) and so a handover can carry them to the next process ([`KtlsStream::into_parts`],
//!   [`KtlsStream::from_parts`]).
//! - **Descriptor passing** ([`send_fds`], [`recv_fds`]: `SCM_RIGHTS` over a Unix stream socket), the shared
//!   monotonic clock ([`monotonic_raw_ns`]) and spawning a successor with an inherited descriptor
//!   ([`spawn_with_fd`]) work on every Unix, so a plaintext handover can be tested on macOS.
//! - **pidfd** ([`pidfd_wait`]) and **systemd notification** ([`sd_notify`], [`sd_notify_with_fds`],
//!   [`sd_notify_barrier`] and [`sd_notify_main_pid`], which hands the main pid to a successor) are Linux only; the
//!   effective user id ([`effective_uid`], for file ownership checks) works on every Unix.
//! - **Client flood throttle** (Linux): [`set_tcp_user_timeout`] and [`peer_closed`] (read-closed readiness), so a
//!   client socket that is not being read still notices its peer going away. Elsewhere the first is `Unsupported`
//!   and the second never reports a close.
//!
//! Elsewhere (`unsupported.rs`) the Linux-only calls return [`std::io::ErrorKind::Unsupported`] and [`probe`]
//! reports no kTLS.

mod caps;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod cork;
#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
mod secrets;
mod stats;
mod user;

#[cfg(target_os = "linux")]
mod linux;
#[cfg(not(target_os = "linux"))]
mod unsupported;

#[cfg(target_os = "linux")]
use linux as imp;
#[cfg(not(target_os = "linux"))]
use unsupported as imp;

pub use caps::{Caps, KernelVersion, REKEY_MIN_KERNEL};
pub use imp::clock::monotonic_raw_ns;
pub use imp::fdpass::{MAX_FDS_PER_MESSAGE, recv_fds, send_fds, take_inherited_fd};
pub use imp::ktls::{
    Handshaken, KtlsClosed, KtlsError, KtlsHandoff, KtlsStream, accept_ktls, connect_ktls, probe,
};
pub use imp::notify::{sd_notify, sd_notify_barrier, sd_notify_main_pid, sd_notify_with_fds};
pub use imp::proc::{pidfd_wait, spawn_with_fd};
pub use imp::sock::{peer_closed, set_tcp_user_timeout};
pub use secrets::{SecretError, TLS12, TLS13, TrafficSecrets};
pub use stats::{KtlsStats, stats};
pub use user::effective_uid;
