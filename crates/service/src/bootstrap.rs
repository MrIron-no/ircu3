//! Joining from a seed (docs/design/seed-bootstrap.md), as the ircd does: a `service.toml` without `network_config`
//! pins `network_admin_key` and names `[[seed]]` members. [`run`] fetches the signed network config chain from them
//! and adopts it only when it verifies under the admin key, lists this member as a service with its id and the
//! certificate it presents, and the seed's certificate is a member's pin; then it writes the cache. A running service
//! keeps the cache current with a [`NetworkCache`] ([`crate::Runner::keep_network_cache`]), so a restart works while
//! the seeds are down.
//!
//! The protocol, the checks and the cache file are `ircu3_bootstrap`'s, shared with the ircd.

use std::path::Path;

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{ChainEntry, NetRole};

pub use ircu3_bootstrap::{
    ALPN, CACHE_REFRESH, Cache, Refusal, Seed, SeedMember, SeedMode, SeedPlan, serve,
};

use crate::config::ConfigError;

/// This member's TLS identity and the joiner's connector for `plan`, with the SHA-256 of its certificate and of its
/// public key.
fn connector(
    plan: &SeedPlan,
) -> Result<(tokio_rustls::TlsConnector, (String, String)), ConfigError> {
    let (chain, key) = crate::tls::load_identity(&plan.cert, &plan.key)
        .map_err(|e| ConfigError::Bootstrap(e.to_string()))?;
    let own = (
        ircu3_bootstrap::peer_cert_sha256(Some(&chain)).unwrap_or_default(),
        ircu3_bootstrap::peer_key_sha256(Some(&chain)).unwrap_or_default(),
    );
    let connector = ircu3_bootstrap::connector(chain, key).map_err(|e| {
        ConfigError::Bootstrap(format!(
            "{} / {}: {e:#}",
            plan.cert.display(),
            plan.key.display()
        ))
    })?;
    Ok((connector, own))
}

/// Bootstraps from `plan`'s seeds until a round yields a verified config, then writes the cache. Rounds that verify
/// nothing are logged and retried with backoff (1 s, doubling to 30 s): the admin may not have signed this member in
/// yet. Wrap it in a timeout to give up earlier. Errors: the certificate or key cannot be loaded, or the cache cannot
/// be written.
pub async fn run(plan: &SeedPlan) -> Result<Cache, ConfigError> {
    let (connector, own) = connector(plan)?;
    let own = ircu3_bootstrap::CertHashes {
        cert_sha256: &own.0,
        key_sha256: &own.1,
    };
    ircu3_bootstrap::run_with(plan, Some(NetRole::Service), &connector, own)
        .await
        .map_err(|e| ConfigError::Bootstrap(format!("{e:#}")))
}

/// One round over every seed of `plan`, nothing written: the verified cache, or why each seed failed.
pub async fn attempt(plan: &SeedPlan) -> Result<Cache, Vec<String>> {
    let (connector, own) = connector(plan).map_err(|e| vec![e.to_string()])?;
    let own = ircu3_bootstrap::CertHashes {
        cert_sha256: &own.0,
        key_sha256: &own.1,
    };
    ircu3_bootstrap::attempt_as(plan, Some(NetRole::Service), &connector, own).await
}

/// The network cache of a service member started from a seed: rewritten from the chain the member runs whenever that
/// is newer than the file and still lists the member (the ircd's rule). From
/// [`crate::ServiceConfig::network_cache`]; the runner calls [`NetworkCache::keep`] when the config changes and every
/// [`CACHE_REFRESH`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetworkCache {
    mode: SeedMode,
    name: String,
    id: ServerId,
}

impl NetworkCache {
    /// The cache `mode` names, of member `name` with id `id`.
    pub fn new(mode: SeedMode, name: &str, id: ServerId) -> NetworkCache {
        NetworkCache {
            mode,
            name: name.to_string(),
            id,
        }
    }

    /// The cache file.
    pub fn path(&self) -> &Path {
        &self.mode.cache
    }

    /// Rewrites the cache from `chain` (`State::network_chain`) if it is newer and verifies; returns whether it did.
    /// Failures to read or write the file are logged.
    pub fn keep(&self, chain: &[ChainEntry]) -> bool {
        ircu3_bootstrap::keep_cache_with(chain, &self.mode, &self.name, self.id)
    }
}
