//! Process-wide kTLS counters.

use std::sync::atomic::{AtomicU64, Ordering};

pub(crate) static INSTALLED: AtomicU64 = AtomicU64::new(0);
pub(crate) static INSTALL_FAILED: AtomicU64 = AtomicU64::new(0);
pub(crate) static RX_REKEYED: AtomicU64 = AtomicU64::new(0);
pub(crate) static TX_REKEYED: AtomicU64 = AtomicU64::new(0);
pub(crate) static KEYUPDATE_CLOSED: AtomicU64 = AtomicU64::new(0);

/// kTLS events of this process so far.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct KtlsStats {
    /// Connections handed to the kernel at the end of their handshake.
    pub installed: u64,
    /// Handshakes that finished but whose kTLS install failed (the connection was dropped).
    pub install_failed: u64,
    /// Peer KeyUpdates followed with a new receive key.
    pub rx_rekeyed: u64,
    /// Our own KeyUpdates (answering `update_requested`) with a new send key.
    pub tx_rekeyed: u64,
    /// Connections closed because a peer's KeyUpdate could not be followed (kernel < 6.14):
    /// `ktls_keyupdate_closed`.
    pub keyupdate_closed: u64,
}

/// The counters so far.
pub fn stats() -> KtlsStats {
    let get = |c: &AtomicU64| c.load(Ordering::Relaxed);
    KtlsStats {
        installed: get(&INSTALLED),
        install_failed: get(&INSTALL_FAILED),
        rx_rekeyed: get(&RX_REKEYED),
        tx_rekeyed: get(&TX_REKEYED),
        keyupdate_closed: get(&KEYUPDATE_CLOSED),
    }
}

#[cfg_attr(not(target_os = "linux"), allow(dead_code))]
pub(crate) fn bump(c: &AtomicU64) {
    c.fetch_add(1, Ordering::Relaxed);
}
