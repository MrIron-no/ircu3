//! A `node.toml` without `network_config` (docs/design/seed-bootstrap.md): the node pins only `network_admin_key`
//! and names `[[seed]]` members to fetch the signed network config from (`crate::bootstrap`). The verified config is
//! kept in `network_cache` (default `network-cache.json` next to node.toml); [`load`] builds the node's config from
//! that file, so a start that finds it needs no seed. [`seed_plan`] says whether a start must bootstrap first.
//!
//! ```toml
//! network_admin_key = "<64 hex digits>"
//! network_cache = "/var/lib/ircu3/network-cache.json"   # optional
//!
//! [[seed]]
//! address = "hub1.example.net:7000"
//! name = "hub1"                                          # optional: the member the seed must authenticate as
//! ```
//!
//! Every verified seed becomes a dial peer (`[[peer]] name = <member>, address = <seed address>`) unless a
//! `[[peer]]` already names that member: a leaf dials its seeds, so no hub needs a `[[peer]]` for it. A seed is
//! matched to its member by its `name`, else by the member it authenticated as when the cache was written; a seed
//! added later without `name` is not dialled until the cache is written again from it (logged).

use std::path::{Path, PathBuf};

use ircu3_core::ids::ServerId;
use ircu3_node::config::NetworkConfig;
use serde::Deserialize;

use super::{
    ConfigError, IrcdConfig, NodeFile, PeerEntry, admin_key, build, check_profile_keys, parse, read,
};
use crate::bootstrap::{Cache, Joiner, check_seeds, verify_chain_for};
use crate::launch::Profile;

#[cfg(test)]
use ircu3_bootstrap::DEFAULT_CACHE;
pub use ircu3_bootstrap::{Seed, SeedMode, SeedPlan};

/// One `[[seed]]` of `node.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
pub(super) struct SeedEntry {
    address: String,
    name: Option<String>,
}

fn invalid(path: &Path, field: &str, reason: impl Into<String>) -> ConfigError {
    ConfigError::Invalid {
        path: path.to_path_buf(),
        field: field.to_string(),
        reason: reason.into(),
    }
}

/// With `network_config`, `[[seed]]` and `network_cache` have no meaning: refused rather than ignored.
pub(super) fn refuse_seed_keys(node_path: &Path, f: &NodeFile) -> Result<(), ConfigError> {
    let field = if !f.seed.is_empty() {
        "seed"
    } else if f.network_cache.is_some() {
        "network_cache"
    } else {
        return Ok(());
    };
    Err(invalid(
        node_path,
        field,
        "only for a node without network_config (it bootstraps from a seed); remove one or the other",
    ))
}

/// `network_cache`, a relative path resolved against the directory of node.toml.
fn cache_path(node_path: &Path, f: &NodeFile) -> PathBuf {
    ircu3_bootstrap::cache_path(node_path, f.network_cache.as_deref())
}

/// `network_admin_key`, required without `network_config`: it is the only trust anchor.
fn required_admin_key(node_path: &Path, f: &NodeFile) -> Result<[u8; 32], ConfigError> {
    admin_key(node_path, f)?.ok_or_else(|| {
        invalid(
            node_path,
            "network_admin_key",
            "required without network_config: the signed network config fetched from a seed is verified against it",
        )
    })
}

/// The `[[seed]]` entries, checked: `host:port` addresses, no address twice.
fn seeds(node_path: &Path, f: &NodeFile) -> Result<Vec<Seed>, ConfigError> {
    let out: Vec<Seed> = f
        .seed
        .iter()
        .map(|s| Seed {
            address: s.address.clone(),
            name: s.name.clone(),
        })
        .collect();
    check_seeds(&out).map_err(|e| invalid(node_path, e.field, e.reason))?;
    Ok(out)
}

/// The bootstrap the node at `path` must run before [`super::load`] can succeed: `Some` for a node.toml without
/// `network_config` whose cache file does not exist yet.
pub fn seed_plan(path: &Path, profile: Profile) -> Result<Option<SeedPlan>, ConfigError> {
    let text = read(path)?;
    let f: NodeFile = parse(path, &text)?;
    check_profile_keys(path, &text, profile)?;
    if f.network_config.is_some() {
        return Ok(None);
    }
    let admin_key = required_admin_key(path, &f)?;
    let seeds = seeds(path, &f)?;
    let cache = cache_path(path, &f);
    if cache.exists() {
        return Ok(None);
    }
    if seeds.is_empty() {
        return Err(invalid(
            path,
            "network_config",
            format!(
                "required unless node.toml names a [[seed]] to fetch the network config from (or {} holds it)",
                cache.display()
            ),
        ));
    }
    Ok(Some(SeedPlan {
        server_name: f.server_name,
        server_id: ServerId(f.server_id),
        admin_key,
        cert: f.cert,
        key: f.key,
        cache,
        seeds,
    }))
}

/// [`super::load`] for a node.toml without `network_config`: the network is the head of the verified cache, and
/// every seed matched to a member is dialled.
pub(super) fn load(
    node_path: &Path,
    mut f: NodeFile,
    profile: Profile,
) -> Result<IrcdConfig, ConfigError> {
    let admin_key = required_admin_key(node_path, &f)?;
    let seeds = seeds(node_path, &f)?;
    let cache_file = cache_path(node_path, &f);
    let cache = match Cache::read(&cache_file) {
        Ok(Some(c)) => c,
        Ok(None) => {
            return Err(invalid(
                node_path,
                "network_cache",
                format!(
                    "{}: no network config yet; ircd fetches it from a [[seed]] when it starts",
                    cache_file.display()
                ),
            ));
        }
        Err(e) => {
            return Err(invalid(
                node_path,
                "network_cache",
                format!("{}: cannot read: {e}", cache_file.display()),
            ));
        }
    };
    let me = Joiner {
        name: &f.server_name,
        id: ServerId(f.server_id),
        cert_sha256: None,
    };
    let head = verify_chain_for(&cache.chain, &admin_key, &me).map_err(|e| {
        invalid(
            node_path,
            "network_cache",
            format!(
                "{}: {e}; delete it to bootstrap from a seed again",
                cache_file.display()
            ),
        )
    })?;
    let network = NetworkConfig::from(&head);
    for seed in &seeds {
        let Some(name) = seed
            .name
            .as_deref()
            .or_else(|| cache.seed_name(&seed.address))
        else {
            tracing::warn!(
                seed = %seed.address,
                "seed not verified when the network cache was written and has no name; not dialled"
            );
            continue;
        };
        if name == f.server_name || f.peer.iter().any(|p| p.name == name) {
            continue;
        }
        f.peer.push(PeerEntry {
            name: name.to_string(),
            address: Some(seed.address.clone()),
        });
    }
    let mut cfg = build(node_path, &cache_file, f, network, profile)?;
    cfg.seed_mode = Some(SeedMode {
        cache: cache_file,
        admin_key,
    });
    Ok(cfg)
}

#[cfg(test)]
mod tests;
