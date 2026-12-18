//! Joining a network from a seed peer instead of a copied `network.toml` (docs/design/seed-bootstrap.md).
//!
//! The protocol, the checks, the choice among seeds and the cache file are `ircu3_bootstrap`'s, shared with service
//! members; everything it exports is re-exported here. This module adds the ircd's side: [`run`] loads the node's
//! mesh certificate (refusing a key file others can read) before bootstrapping, and [`keep_cache`] follows the
//! running node's chain. The seed side is `runtime/link.rs` (`serve_bootstrap`) and `tls.rs` (the ALPN).

use anyhow::Context;
pub use ircu3_bootstrap::*;
use ircu3_core::ids::ServerId;

use crate::runtime::RuntimeHandle;
use crate::tls;

// The names the unit tests use through `super::*`.
#[cfg(test)]
use {
    ircu3_core::netconfig::{self, ChainEntry, ChainError},
    rustls::pki_types::{CertificateDer, PrivateKeyDer, ServerName},
    std::io,
    std::path::Path,
    std::sync::Arc,
    tokio::io::AsyncWriteExt,
};

/// Rewrites the cache of a seed-mode node (`mode`) from the running node's chain when [`refreshed`] says so, so the
/// next start pins the members of the config the node runs now.
pub async fn keep_cache(handle: &RuntimeHandle, mode: &SeedMode, name: &str, id: ServerId) {
    let Ok(chain) = handle.network_chain().await else {
        return;
    };
    keep_cache_with(&chain, mode, name, id);
}

/// Bootstraps from `plan`'s seeds until one yields a verified config, then writes the cache.
pub async fn run(plan: &SeedPlan) -> anyhow::Result<Cache> {
    tls::check_key_mode(&plan.key)?;
    let (chain, key) = tls::load_pem(&plan.cert, &plan.key)?;
    let own_cert = tls::peer_cert_sha256(Some(&chain)).context("no certificate")?;
    let own_key = tls::peer_key_sha256(Some(&chain)).context("not a certificate")?;
    let connector = connector(chain, key)
        .with_context(|| format!("{} / {}", plan.cert.display(), plan.key.display()))?;
    let own = CertHashes {
        cert_sha256: &own_cert,
        key_sha256: &own_key,
    };
    run_with(plan, None, &connector, own).await
}

#[cfg(test)]
mod tests;
