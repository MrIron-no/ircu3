//! The service member's config file (`service.toml`, node.toml-like): who it is, its TLS identity, the network
//! config it starts from, the admin key the signed configs must carry, and where its hubs are.
//!
//! ```toml
//! server_name = "x.undernet.org"     # its member name (role "service" in the network config)
//! server_id = 900
//! network_config = "network.toml"    # relative to this file
//! cert = "certs/x.crt"
//! key = "certs/x.key"
//! network_admin_key = "…64 hex…"
//!
//! [[peer]]                           # a hub's address when the network config gives none
//! name = "hub1.undernet.org"
//! address = "hub1.undernet.org:7000"
//! ```
//!
//! Or, as a `node.toml` may, without `network_config`: the signed network config is fetched from a seed and verified
//! against `network_admin_key` ([`crate::bootstrap`]), and kept in `network_cache` (default `network-cache.json`
//! next to service.toml). Every verified seed becomes a dial peer, as a `[[peer]]` for the member it authenticated as,
//! unless a `[[peer]]` already names that member.
//!
//! ```toml
//! network_admin_key = "…64 hex…"     # required in this form
//! network_cache = "/var/lib/x/network-cache.json"   # optional
//!
//! [[seed]]
//! address = "hub1.undernet.org:7000"
//! name = "hub1.undernet.org"         # optional: the member the seed must authenticate as
//! ```

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use ircu3_bootstrap::{Cache, Joiner, Seed, SeedMode, SeedPlan};
use ircu3_core::ids::ServerId;
use ircu3_node::config::{LinkSpec, Member, NetworkConfig, NodeConfig, Role};
use serde::Deserialize;

use crate::bootstrap::NetworkCache;

/// A loaded service config.
#[derive(Debug, Clone)]
pub struct ServiceConfig {
    pub node: NodeConfig,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// Dial addresses by member name for members the network config gives none: the `[[peer]]` entries and, without
    /// `network_config`, the verified seeds.
    pub peers: BTreeMap<String, String>,
    /// Without `network_config`: where the verified network config is kept, and the admin key it is verified
    /// against ([`ServiceConfig::network_cache`]).
    pub seed_mode: Option<SeedMode>,
}

/// Why a config did not load.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{path}: {what}")]
    Read { path: String, what: String },
    #[error("{path}: {what}")]
    Invalid { path: String, what: String },
    /// The bootstrap from a seed could not run: the certificate or key did not load, or the cache was not written.
    #[error("bootstrap from a seed: {0}")]
    Bootstrap(String),
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct File {
    server_name: String,
    server_id: u32,
    /// The network's start-up member list; absent: bootstrap from `[[seed]]`.
    #[serde(default)]
    network_config: Option<PathBuf>,
    /// Without `network_config`: where the verified network config is kept.
    #[serde(default)]
    network_cache: Option<PathBuf>,
    /// Without `network_config`: the members to fetch the signed network config from.
    #[serde(default)]
    seed: Vec<SeedEntry>,
    cert: PathBuf,
    key: PathBuf,
    #[serde(default)]
    network_admin_key: Option<String>,
    #[serde(default)]
    max_rules_version: Option<u16>,
    #[serde(default)]
    allow_unreleased_rules: bool,
    #[serde(default)]
    peer: Vec<PeerEntry>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerEntry {
    name: String,
    address: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct SeedEntry {
    address: String,
    #[serde(default)]
    name: Option<String>,
}

/// The parts of `network.toml` a service needs (the rest, the signing tables, is ignored).
#[derive(Deserialize)]
struct NetworkFile {
    network: NetworkHead,
    #[serde(default)]
    member: Vec<Member>,
    #[serde(default)]
    link: Vec<LinkSpec>,
}

#[derive(Deserialize)]
struct NetworkHead {
    name: String,
    #[serde(default = "rfc1459")]
    casemapping: String,
}

fn rfc1459() -> String {
    "rfc1459".into()
}

/// Parses `network.toml` text (`[network]`, `[[member]]`, `[[link]]`).
pub fn parse_network(path: &Path, text: &str) -> Result<NetworkConfig, ConfigError> {
    let f: NetworkFile = toml::from_str(text).map_err(|e| ConfigError::Invalid {
        path: path.display().to_string(),
        what: e.to_string(),
    })?;
    Ok(NetworkConfig {
        name: f.network.name,
        casemapping: f.network.casemapping,
        members: f.member,
        links: f.link,
    })
}

fn read(p: &Path) -> Result<String, ConfigError> {
    std::fs::read_to_string(p).map_err(|e| ConfigError::Read {
        path: p.display().to_string(),
        what: e.to_string(),
    })
}

fn parse_file(path: &Path, text: &str) -> Result<File, ConfigError> {
    toml::from_str(text).map_err(|e| ConfigError::Invalid {
        path: path.display().to_string(),
        what: e.to_string(),
    })
}

/// An invalid key of the file at `path`, worded as the ircd's config errors.
fn invalid_field(path: &Path, field: &str, reason: impl std::fmt::Display) -> ConfigError {
    ConfigError::Invalid {
        path: path.display().to_string(),
        what: format!("invalid field {field}: {reason}"),
    }
}

/// The checked seed keys of a file without `network_config`.
struct SeedKeys {
    admin_key: [u8; 32],
    seeds: Vec<Seed>,
    cache: PathBuf,
}

impl File {
    /// With `network_config`, `[[seed]]` and `network_cache` have no meaning: refused rather than ignored.
    fn refuse_seed_keys(&self, path: &Path) -> Result<(), ConfigError> {
        let field = if !self.seed.is_empty() {
            "seed"
        } else if self.network_cache.is_some() {
            "network_cache"
        } else {
            return Ok(());
        };
        Err(invalid_field(
            path,
            field,
            "only for a service without network_config (it bootstraps from a seed); remove one or the other",
        ))
    }

    fn admin_key(&self, path: &Path) -> Result<Option<[u8; 32]>, ConfigError> {
        self.network_admin_key
            .as_ref()
            .map(|digits| {
                let mut key = [0u8; 32];
                hex::decode_to_slice(digits, &mut key).map_err(|_| {
                    invalid_field(path, "network_admin_key", "must be 64 hex digits")
                })?;
                Ok(key)
            })
            .transpose()
    }

    /// `network_admin_key` (required: the only trust anchor), the `[[seed]]` entries and the cache path.
    fn seed_keys(&self, path: &Path) -> Result<SeedKeys, ConfigError> {
        let admin_key = self.admin_key(path)?.ok_or_else(|| {
            invalid_field(
                path,
                "network_admin_key",
                "required without network_config: the signed network config fetched from a seed is verified against it",
            )
        })?;
        let seeds: Vec<Seed> = self
            .seed
            .iter()
            .map(|s| Seed {
                address: s.address.clone(),
                name: s.name.clone(),
            })
            .collect();
        ircu3_bootstrap::check_seeds(&seeds).map_err(|e| invalid_field(path, e.field, e.reason))?;
        Ok(SeedKeys {
            admin_key,
            seeds,
            cache: ircu3_bootstrap::cache_path(path, self.network_cache.as_deref()),
        })
    }
}

/// The error for a file without `network_config`, `[[seed]]` or a cache.
fn nothing_to_start_from(path: &Path, cache: &Path) -> ConfigError {
    invalid_field(
        path,
        "network_config",
        format!(
            "required unless service.toml names a [[seed]] to fetch the network config from (or {} holds it)",
            cache.display()
        ),
    )
}

impl ServiceConfig {
    /// Loads `service.toml` at `path` and the network config it names, or, without `network_config`, the verified
    /// network cache. Never contacts a seed: with no cache yet this fails ([`ServiceConfig::load_or_bootstrap`]
    /// fetches it first).
    pub fn load(path: &Path) -> Result<ServiceConfig, ConfigError> {
        let text = read(path)?;
        let dir = path.parent().unwrap_or(Path::new("."));
        let f = parse_file(path, &text)?;
        let Some(network_config) = f.network_config.clone() else {
            return ServiceConfig::load_cached(path, dir, f);
        };
        f.refuse_seed_keys(path)?;
        let net_path = dir.join(network_config);
        let network = parse_network(&net_path, &read(&net_path)?)?;
        ServiceConfig::build(path, dir, f, network, None)
    }

    /// The bootstrap `service.toml` at `path` needs before [`ServiceConfig::load`] can succeed: `Some` without
    /// `network_config` and with no cache file yet.
    pub fn seed_plan(path: &Path) -> Result<Option<SeedPlan>, ConfigError> {
        let text = read(path)?;
        let dir = path.parent().unwrap_or(Path::new("."));
        let f = parse_file(path, &text)?;
        if f.network_config.is_some() {
            return Ok(None);
        }
        let keys = f.seed_keys(path)?;
        if keys.cache.exists() {
            return Ok(None);
        }
        if keys.seeds.is_empty() {
            return Err(nothing_to_start_from(path, &keys.cache));
        }
        Ok(Some(SeedPlan {
            server_name: f.server_name,
            server_id: ServerId(f.server_id),
            admin_key: keys.admin_key,
            cert: dir.join(f.cert),
            key: dir.join(f.key),
            cache: keys.cache,
            seeds: keys.seeds,
        }))
    }

    /// [`ServiceConfig::load`], after fetching the network config from a seed when `service.toml` has no
    /// `network_config` and there is no cache yet ([`crate::bootstrap::run`]: it retries until a seed yields a
    /// verified config, so wrap it in a timeout to give up earlier). With a cache, no seed is contacted.
    pub async fn load_or_bootstrap(path: &Path) -> Result<ServiceConfig, ConfigError> {
        if let Some(plan) = ServiceConfig::seed_plan(path)? {
            crate::bootstrap::run(&plan).await?;
        }
        ServiceConfig::load(path)
    }

    /// Parses `service.toml` text against `network` (paths relative to `dir`). Without `network_config`, `network`
    /// stands for the verified network config and every `[[seed]]` with a `name` becomes a dial peer.
    pub fn parse(
        path: &Path,
        dir: &Path,
        text: &str,
        network: NetworkConfig,
    ) -> Result<ServiceConfig, ConfigError> {
        let f = parse_file(path, text)?;
        if f.network_config.is_some() {
            f.refuse_seed_keys(path)?;
            return ServiceConfig::build(path, dir, f, network, None);
        }
        let keys = f.seed_keys(path)?;
        ServiceConfig::build(path, dir, f, network, Some((keys, None)))
    }

    /// The keeper of the network cache, for a service started without `network_config`
    /// ([`crate::Runner::keep_network_cache`]).
    pub fn network_cache(&self) -> Option<NetworkCache> {
        self.seed_mode
            .clone()
            .map(|mode| NetworkCache::new(mode, &self.node.server_name, self.node.server_id))
    }

    /// [`ServiceConfig::load`] without `network_config`: the network is the head of the verified cache.
    fn load_cached(path: &Path, dir: &Path, f: File) -> Result<ServiceConfig, ConfigError> {
        let keys = f.seed_keys(path)?;
        let cache = match Cache::read(&keys.cache) {
            Ok(Some(c)) => c,
            Ok(None) if keys.seeds.is_empty() => {
                return Err(nothing_to_start_from(path, &keys.cache));
            }
            Ok(None) => {
                return Err(invalid_field(
                    path,
                    "network_cache",
                    format!(
                        "{}: no network config yet; the service fetches it from a [[seed]] when it starts",
                        keys.cache.display()
                    ),
                ));
            }
            Err(e) => {
                return Err(invalid_field(
                    path,
                    "network_cache",
                    format!("{}: cannot read: {e}", keys.cache.display()),
                ));
            }
        };
        let me = Joiner {
            name: &f.server_name,
            id: ServerId(f.server_id),
            cert_sha256: None,
        };
        let head =
            ircu3_bootstrap::verify_chain_for(&cache.chain, &keys.admin_key, &me).map_err(|e| {
                invalid_field(
                    path,
                    "network_cache",
                    format!(
                        "{}: {e}; delete it to bootstrap from a seed again",
                        keys.cache.display()
                    ),
                )
            })?;
        let network = NetworkConfig::from(&head);
        ServiceConfig::build(path, dir, f, network, Some((keys, Some(cache))))
    }

    /// The config of `f` on `network`; `seed` for a file without `network_config`: its keys and the cache the
    /// network came from (the members its seeds authenticated as).
    fn build(
        path: &Path,
        dir: &Path,
        f: File,
        network: NetworkConfig,
        seed: Option<(SeedKeys, Option<Cache>)>,
    ) -> Result<ServiceConfig, ConfigError> {
        let invalid = |what: String| ConfigError::Invalid {
            path: path.display().to_string(),
            what,
        };
        match network.member_by_name(&f.server_name) {
            Some(m) if m.role == Role::Service && m.id == ServerId(f.server_id) => {}
            Some(_) => {
                return Err(invalid(format!(
                    "{:?} is not a service member with id {} in the network config",
                    f.server_name, f.server_id
                )));
            }
            None => return Err(invalid(format!("{:?} is no member", f.server_name))),
        }
        let mut node = NodeConfig::with_defaults(&f.server_name, ServerId(f.server_id), network);
        if let Some(v) = f.max_rules_version {
            node.max_rules_version = v;
        }
        node.allow_unreleased_rules = f.allow_unreleased_rules;
        if let Some(k) = f.network_admin_key {
            let mut key = [0u8; 32];
            hex::decode_to_slice(&k, &mut key)
                .map_err(|_| invalid("network_admin_key is not 64 hex digits".into()))?;
            node.admin_key = Some(key);
        }
        node.validate().map_err(|e| invalid(e.to_string()))?;
        let mut peers: BTreeMap<String, String> =
            f.peer.into_iter().map(|p| (p.name, p.address)).collect();
        let seed_mode = seed.map(|(keys, cache)| {
            for s in &keys.seeds {
                let Some(name) = s
                    .name
                    .as_deref()
                    .or_else(|| cache.as_ref().and_then(|c| c.seed_name(&s.address)))
                else {
                    tracing::warn!(
                        seed = %s.address,
                        "seed not verified when the network cache was written and has no name; not dialled"
                    );
                    continue;
                };
                if name != f.server_name && !peers.contains_key(name) {
                    peers.insert(name.to_string(), s.address.clone());
                }
            }
            SeedMode {
                cache: keys.cache,
                admin_key: keys.admin_key,
            }
        });
        Ok(ServiceConfig {
            node,
            cert: dir.join(f.cert),
            key: dir.join(f.key),
            peers,
            seed_mode,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETWORK: &str = r#"
[network]
name = "testnet"

[[member]]
name = "hub1"
id = 1
role = "hub"
cert_sha256 = "1111111111111111111111111111111111111111111111111111111111111111"

[[member]]
name = "x.example.net"
id = 900
role = "service"
cert_sha256 = "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"

[[link]]
a = "x.example.net"
b = "hub1"

[[service]]
member = "x.example.net"
scopes = ["pseudo"]
"#;

    const SERVICE: &str = r#"
server_name = "x.example.net"
server_id = 900
network_config = "network.toml"
cert = "x.crt"
key = "x.key"
network_admin_key = "0707070707070707070707070707070707070707070707070707070707070707"

[[peer]]
name = "hub1"
address = "hub1.example.net:7000"
"#;

    #[test]
    fn loads_a_service_config() {
        let p = Path::new("/etc/x/service.toml");
        let net = parse_network(Path::new("/etc/x/network.toml"), NETWORK).expect("network");
        let c = ServiceConfig::parse(p, Path::new("/etc/x"), SERVICE, net.clone()).expect("parses");
        assert_eq!(c.node.server_id, ServerId(900));
        assert_eq!(
            c.node.max_rules_version,
            ircu3_core::rules::SUPPORTED_MAX_RULES
        );
        assert_eq!(c.cert, PathBuf::from("/etc/x/x.crt"));
        assert_eq!(c.peers["hub1"], "hub1.example.net:7000");
        // Not a service member: refused.
        let hub = SERVICE.replace("x.example.net", "hub1").replace("900", "1");
        assert!(ServiceConfig::parse(p, Path::new("/etc/x"), &hub, net).is_err());
        assert!(c.seed_mode.is_none());
        assert!(c.network_cache().is_none());
    }

    /// `SERVICE` without `network_config`, with `extra` appended.
    fn seed_form(extra: &str) -> String {
        format!(
            "{}{extra}",
            SERVICE.replace("network_config = \"network.toml\"\n", "")
        )
    }

    fn parse_err(text: &str) -> String {
        let net = parse_network(Path::new("/etc/x/network.toml"), NETWORK).expect("network");
        ServiceConfig::parse(
            Path::new("/etc/x/service.toml"),
            Path::new("/etc/x"),
            text,
            net,
        )
        .expect_err("refused")
        .to_string()
    }

    #[test]
    fn the_seed_form_takes_the_keys_of_node_toml() {
        let net = parse_network(Path::new("/etc/x/network.toml"), NETWORK).expect("network");
        let text = seed_form(
            "\n[[seed]]\naddress = \"10.0.0.1:7000\"\nname = \"hub1\"\n\n[[seed]]\naddress = \"10.0.0.2:7000\"\n",
        );
        let c = ServiceConfig::parse(
            Path::new("/etc/x/service.toml"),
            Path::new("/etc/x"),
            &text,
            net.clone(),
        )
        .expect("parses");
        let mode = c.seed_mode.clone().expect("seed mode");
        assert_eq!(mode.cache, PathBuf::from("/etc/x/network-cache.json"));
        assert_eq!(mode.admin_key, [7; 32]);
        assert_eq!(c.network_cache().expect("keeper").path(), mode.cache);
        // A `[[peer]]` for the member wins over its seed.
        assert_eq!(c.peers["hub1"], "hub1.example.net:7000");
        // Without it the seed is dialled; `network_cache` is relative to service.toml.
        let text = text
            .replace(
                "[[peer]]\nname = \"hub1\"\naddress = \"hub1.example.net:7000\"\n",
                "",
            )
            .replace("cert =", "network_cache = \"state/cache.json\"\ncert =");
        let c = ServiceConfig::parse(
            Path::new("/etc/x/service.toml"),
            Path::new("/etc/x"),
            &text,
            net,
        )
        .expect("parses");
        assert_eq!(c.peers["hub1"], "10.0.0.1:7000");
        assert_eq!(
            c.seed_mode.expect("seed mode").cache,
            PathBuf::from("/etc/x/state/cache.json")
        );
    }

    #[test]
    fn seed_keys_are_refused_as_in_node_toml() {
        let e = parse_err(&format!("{SERVICE}\n[[seed]]\naddress = \"hub1:7000\"\n"));
        assert!(
            e.contains("invalid field seed: only for a service without network_config"),
            "{e}"
        );
        let e = parse_err(&SERVICE.replace("cert =", "network_cache = \"c.json\"\ncert ="));
        assert!(e.contains("invalid field network_cache: only for"), "{e}");
        let no_key = seed_form("\n[[seed]]\naddress = \"hub1:7000\"\n").replace(
            "network_admin_key = \"0707070707070707070707070707070707070707070707070707070707070707\"\n",
            "",
        );
        let e = parse_err(&no_key);
        assert!(
            e.contains("invalid field network_admin_key: required without network_config"),
            "{e}"
        );
        let e = parse_err(&seed_form("\n[[seed]]\naddress = \"hub1\"\n"));
        assert!(
            e.contains("invalid field seed.address: \"hub1\" is not host:port"),
            "{e}"
        );
        let e = parse_err(&seed_form(
            "\n[[seed]]\naddress = \"hub1:7000\"\n\n[[seed]]\naddress = \"hub1:7000\"\n",
        ));
        assert!(e.contains("is listed twice"), "{e}");
        let e = parse_err(&seed_form(
            "\n[[seed]]\naddress = \"hub1:7000\"\nname = \"\"\n",
        ));
        assert!(
            e.contains("invalid field seed.name: must not be empty"),
            "{e}"
        );
    }

    #[test]
    fn without_network_config_a_seed_or_a_cache_is_needed() {
        let dir = std::env::temp_dir().join(format!("ircu3-service-config-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("service.toml");
        std::fs::write(&path, seed_form("")).expect("write");
        let e = ServiceConfig::load(&path)
            .expect_err("nothing to start from")
            .to_string();
        assert!(
            e.contains(
                "invalid field network_config: required unless service.toml names a [[seed]]"
            ),
            "{e}"
        );
        assert!(ServiceConfig::seed_plan(&path).is_err());
        std::fs::write(&path, seed_form("\n[[seed]]\naddress = \"hub1:7000\"\n")).expect("write");
        let e = ServiceConfig::load(&path)
            .expect_err("no cache")
            .to_string();
        assert!(e.contains("no network config yet"), "{e}");
        let plan = ServiceConfig::seed_plan(&path)
            .expect("plan")
            .expect("a bootstrap");
        assert_eq!(plan.cache, dir.join("network-cache.json"));
        assert_eq!(plan.cert, dir.join("x.crt"));
        // A cache that does not verify is refused, naming the file.
        std::fs::write(&plan.cache, "{\"chain\": []}").expect("write");
        let e = ServiceConfig::load(&path)
            .expect_err("empty chain")
            .to_string();
        assert!(
            e.contains("delete it to bootstrap from a seed again"),
            "{e}"
        );
        assert!(ServiceConfig::seed_plan(&path).expect("plan").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
