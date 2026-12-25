//! Signed network configs for scenarios.
//!
//! Each started backend has a network admin key: Docker draws a fresh one per cluster from the
//! OS random number generator, the sim derives one from its seed ([`sim_admin_secret`]), so a
//! seed still fully determines a run. Its public key is rendered into every `node.toml` as
//! `network_admin_key` (`Topology::set_admin_key`). [`NetworkAdmin`] (from
//! `Network::network_admin`) builds and signs the config of any subset of the topology's
//! members with the backend's real certificate fingerprints; `Network::propose_network_config`
//! hands the signed config to a node (Docker: `POST /network-config`, the same JSON `ircd network
//! sign` writes). [`propose_members`] does both.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::{Context, ensure};
use ircu3_core::netconfig::{self, NetConfig, NetFeatures};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::network::{InjectResult, Network};
use crate::topology::Topology;

/// A network config with the admin's signature: the body of ircd's `POST /network-config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SignedNetConfig {
    pub config: NetConfig,
    /// ed25519 signature of `config.signing_bytes()`, 128 lowercase hex digits.
    pub signature: String,
}

impl SignedNetConfig {
    pub fn signature_bytes(&self) -> anyhow::Result<Vec<u8>> {
        hex::decode(&self.signature).context("signature is not hex")
    }
}

/// A backend's network admin: its secret key, its topology and every member's certificate
/// fingerprint.
#[derive(Debug, Clone)]
pub struct NetworkAdmin {
    secret: [u8; 32],
    topology: Topology,
    fingerprints: BTreeMap<String, String>,
}

impl NetworkAdmin {
    pub fn new(
        secret: [u8; 32],
        topology: Topology,
        fingerprints: BTreeMap<String, String>,
    ) -> NetworkAdmin {
        NetworkAdmin {
            secret,
            topology,
            fingerprints,
        }
    }

    pub fn public_key(&self) -> [u8; 32] {
        netconfig::public_key(&self.secret)
    }

    /// Config `version` of the network of `members` (any of the topology's members, spares
    /// included, and its service member) and the links between them, administered by this admin's key. A service
    /// member named brings its grant (`Topology::set_service`) and the registration checks sent to it
    /// (`Topology::set_service_checks`).
    pub fn config(&self, members: &[String], version: u64) -> anyhow::Result<NetConfig> {
        let keep: BTreeSet<String> = members.iter().cloned().collect();
        ensure!(!keep.is_empty(), "a network config needs members");
        let network = self.topology.member_network(&keep, &self.fingerprints)?;
        let mut config = network.to_net_config(version, self.public_key());
        config.services = self
            .topology
            .service()
            .filter(|g| keep.contains(&g.member))
            .cloned()
            .into_iter()
            .collect();
        if !config.services.is_empty() {
            config.registration_checks = self.topology.service_checks().to_vec();
        }
        // The gateway members of `Topology::set_gateways` bring the `[p10]` table: a gateway member needs one.
        if self
            .topology
            .gateway_members()
            .iter()
            .any(|g| keep.contains(g))
        {
            config.p10 = self.topology.p10().cloned().map(Box::new);
        }
        Ok(config)
    }

    /// The admin's secret key: the harness's test key, for signing configs by hand (`ircd network sign --key`).
    pub fn secret(&self) -> [u8; 32] {
        self.secret
    }

    /// Signs `config` with this admin's key.
    pub fn sign(&self, config: NetConfig) -> SignedNetConfig {
        let signature = hex::encode(config.sign(&self.secret));
        SignedNetConfig { config, signature }
    }

    /// [`NetworkAdmin::config`], signed.
    pub fn signed(&self, members: &[String], version: u64) -> anyhow::Result<SignedNetConfig> {
        Ok(self.sign(self.config(members, version)?))
    }

    /// [`NetworkAdmin::signed`] with `features` switched on or off (configs from `signed` have every feature off).
    pub fn signed_with_features(
        &self,
        members: &[String],
        version: u64,
        features: NetFeatures,
    ) -> anyhow::Result<SignedNetConfig> {
        let mut config = self.config(members, version)?;
        config.features = features;
        Ok(self.sign(config))
    }
}

/// The sim's admin secret for `seed`: SHA-256 of a fixed label and the seed.
pub fn sim_admin_secret(seed: u64) -> [u8; 32] {
    let mut h = Sha256::new();
    h.update(b"ircu3 sim network admin key");
    h.update(seed.to_be_bytes());
    h.finalize().into()
}

/// A fresh admin secret from the OS random number generator.
/// Env var: path of a network admin secret key file (64 hex digits, as `ircd network keygen
/// --out` writes; mode 0600) to use instead of a fresh random key, so configs for a running
/// `irc-up` network can also be signed by hand (`ircd network sign --key <file>`), e.g. to add a
/// server outside Docker.
pub const ADMIN_KEY_ENV: &str = "IRCU3_ADMIN_KEY";

/// The admin secret from the file named by `IRCU3_ADMIN_KEY`, or a fresh random one when unset.
pub fn admin_secret_from_env() -> anyhow::Result<[u8; 32]> {
    match std::env::var(ADMIN_KEY_ENV)
        .ok()
        .filter(|v| !v.trim().is_empty())
    {
        Some(path) => read_admin_secret(std::path::Path::new(path.trim())),
        None => random_admin_secret(),
    }
}

/// Reads an admin secret key file: 64 hex digits; refused when group or others can access it.
pub fn read_admin_secret(path: &std::path::Path) -> anyhow::Result<[u8; 32]> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)
            .map_err(|e| anyhow::anyhow!("{}: cannot read: {e}", path.display()))?
            .permissions()
            .mode();
        anyhow::ensure!(
            mode & 0o077 == 0,
            "{}: admin key file is accessible by group or others (mode {:o}); chmod 600 it",
            path.display(),
            mode & 0o777
        );
    }
    let text = std::fs::read_to_string(path)
        .map_err(|e| anyhow::anyhow!("{}: cannot read: {e}", path.display()))?;
    let bytes = hex::decode(text.trim())
        .map_err(|e| anyhow::anyhow!("{}: not hex: {e}", path.display()))?;
    bytes
        .try_into()
        .map_err(|_| anyhow::anyhow!("{}: expected 64 hex digits", path.display()))
}

pub fn random_admin_secret() -> anyhow::Result<[u8; 32]> {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|e| anyhow::anyhow!("OS random number generator: {e}"))?;
    Ok(secret)
}

/// Signs config `version` of the network of `members` with `net`'s admin key and proposes it on
/// `node`.
pub async fn propose_members(
    net: &mut dyn Network,
    node: &str,
    members: &[String],
    version: u64,
) -> anyhow::Result<InjectResult> {
    let signed = net.network_admin()?.signed(members, version)?;
    net.propose_network_config(node, signed).await
}

#[cfg(test)]
mod admin_key_file_tests {
    use super::*;

    #[test]
    fn reads_a_0600_key_file_and_refuses_open_ones() {
        let dir = std::env::temp_dir().join(format!("ircu3-admin-key-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("dir");
        let path = dir.join("admin.key");
        std::fs::write(&path, format!("{}\n", "ab".repeat(32))).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o644)).expect("chmod");
            assert!(read_admin_secret(&path).is_err());
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(0o600)).expect("chmod");
        }
        assert_eq!(read_admin_secret(&path).expect("read"), [0xab; 32]);
        std::fs::write(&path, "abcd\n").expect("write");
        assert!(read_admin_secret(&path).is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::backend_common::zero_certs;

    fn admin() -> NetworkAdmin {
        let t = Topology::quick();
        let fingerprints = zero_certs(&t)
            .into_iter()
            .enumerate()
            .map(|(i, (name, _))| (name, format!("{i:x}").repeat(64)))
            .collect();
        NetworkAdmin::new([4; 32], t, fingerprints)
    }

    fn names(v: &[&str]) -> Vec<String> {
        v.iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn config_of_a_member_subset_is_well_formed_and_signed() {
        let a = admin();
        let signed = a
            .signed(&names(&["hub1", "hub2", "hub3", "leaf2"]), 1)
            .expect("signed");
        let c = &signed.config;
        assert_eq!(c.version, 1);
        assert_eq!(c.admin_key, netconfig::public_key(&[4; 32]));
        let ids: Vec<u32> = c.members.iter().map(|m| m.id.0).collect();
        assert_eq!(ids, [1, 2, 3, 102]);
        assert_eq!(c.members[3].cert_sha256, ["4".repeat(64)]);
        // The hub mesh plus leaf2's two uplinks.
        assert_eq!(c.links.len(), 5);
        assert!(c.links.iter().all(|l| l.a != "leaf1" && l.b != "leaf1"));
        assert_eq!(c.check(), Ok(()));
        let sig = signed.signature_bytes().expect("hex");
        assert_eq!(
            netconfig::accepts(None, c, &sig, 0, ircu3_core::rules::INITIAL_RULES),
            Ok(())
        );
        assert_eq!(signed.signature.len(), 128);
    }

    #[test]
    fn features_are_off_unless_asked_for_and_signed() {
        let a = admin();
        let members = names(&["hub1", "hub2"]);
        let off = a.signed(&members, 1).expect("signed");
        assert_eq!(off.config.features, NetFeatures::default());
        let on = a
            .signed_with_features(
                &members,
                1,
                NetFeatures {
                    ban_exceptions: true,
                    ..NetFeatures::default()
                },
            )
            .expect("signed");
        assert!(on.config.features.ban_exceptions);
        let sig = on.signature_bytes().expect("hex");
        assert_eq!(
            netconfig::accepts(None, &on.config, &sig, 0, ircu3_core::rules::INITIAL_RULES),
            Ok(())
        );
        let v = serde_json::to_value(&on).expect("json");
        assert_eq!(v["config"]["features"]["ban_exceptions"], true);
    }

    /// `Topology::set_gateways`: a config with a gateway member carries the `[p10]` table and passes the signed
    /// config's checks; one without a gateway member has none.
    #[test]
    fn gateway_members_bring_the_p10_table() {
        let mut t = Topology::quick();
        t.set_gateways(Some(crate::topology::GatewaySetup::services(2, "pw")))
            .expect("gateways");
        let fingerprints = zero_certs(&t)
            .into_iter()
            .enumerate()
            .map(|(i, (name, _))| (name, format!("{:x}", i % 16).repeat(64)))
            .collect();
        let a = NetworkAdmin::new([4; 32], t.clone(), fingerprints);
        let all: Vec<String> = t.members().into_iter().map(|m| m.name).collect();
        let c = a.config(&all, 1).expect("config");
        let p10 = c.p10.as_deref().expect("p10 table");
        assert_eq!(
            (p10.gateway.as_str(), p10.uplinks.as_slice()),
            ("gw1", ["services.testnet".to_string()].as_slice())
        );
        assert_eq!(c.check(), Ok(()));
        let gw = c.members.iter().find(|m| m.name == "gw2").expect("gw2");
        assert_eq!(gw.role, netconfig::NetRole::Gateway);
        assert_eq!(gw.votes, 0);
        // gw2 links to every hub.
        let hubs: Vec<&str> = c
            .links
            .iter()
            .filter(|l| l.b == "gw2")
            .map(|l| l.a.as_str())
            .collect();
        assert_eq!(hubs, ["hub1", "hub2", "hub3"]);
        let none = a
            .config(&names(&["hub1", "hub2", "hub3"]), 1)
            .expect("config");
        assert!(none.p10.is_none());
    }

    #[test]
    fn unknown_or_no_members_are_errors() {
        let a = admin();
        assert!(a.config(&names(&["hub9"]), 1).is_err());
        assert!(a.config(&[], 1).is_err());
    }

    #[test]
    fn sim_secret_is_per_seed_and_random_secrets_differ() {
        assert_eq!(sim_admin_secret(1), sim_admin_secret(1));
        assert_ne!(sim_admin_secret(1), sim_admin_secret(2));
        let (x, y) = (
            random_admin_secret().expect("rng"),
            random_admin_secret().expect("rng"),
        );
        assert_ne!(x, y);
    }

    #[test]
    fn signed_config_json_has_the_ircd_shape() {
        let signed = admin().signed(&names(&["hub1"]), 2).expect("signed");
        let v = serde_json::to_value(&signed).expect("json");
        let keys: Vec<&String> = v.as_object().expect("object").keys().collect();
        assert_eq!(keys, ["config", "signature"]);
        assert_eq!(v["config"]["version"], 2);
        assert_eq!(v["config"]["admin_key"].as_str().map(str::len), Some(64));
        let back: SignedNetConfig = serde_json::from_value(v).expect("parse");
        assert_eq!(back, signed);
    }
}
