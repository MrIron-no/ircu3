//! The files `just irc-up` writes for an external service member (`Topology::set_service`, `IRCU3_SERVICE`): a
//! process linking `ircu3-service` runs outside Docker and joins the test network with them.
//!
//! Everything goes to one stable directory ([`files_dir`], `<artifacts dir>/irc-up`, default
//! `tests-output/irc-up`), overwritten by every run: the member's certificate and key, the `network.toml` the
//! members started with (the service starts with it too), the signed network config carrying its grant (the body of
//! ircd's `POST /network-config`, as `ircd network sign` writes it), the harness's network admin key (to sign
//! further configs), a ready `service.toml` for `ircu3_service::ServiceConfig`, and [`SERVICE_JSON`] describing all
//! of it, written last.

use std::collections::BTreeMap;
use std::path::{Path, PathBuf};

use anyhow::Context;
use serde::{Deserialize, Serialize};

use crate::certs::MemberCert;
use crate::netconfig::SignedNetConfig;

/// The JSON file describing the service member and its files, written last (a reader that sees it sees the rest).
pub const SERVICE_JSON: &str = "service.json";
/// The `service.toml` for `ircu3_service::ServiceConfig::load`.
pub const SERVICE_TOML: &str = "service.toml";
/// The `network.toml` the members started with (`service.toml`'s `network_config`).
pub const NETWORK_TOML: &str = "network.toml";
/// The signed network config with the service's grant (`{"config": …, "signature": …}`).
pub const SIGNED_CONFIG: &str = "network-config.json";
/// The network admin secret key: 64 hex digits, mode 0600 (`ircd network sign --key`).
pub const ADMIN_KEY: &str = "admin.key";

/// The directory the files go to: `<artifacts dir>/irc-up` (`IRCU3_ARTIFACTS_DIR`, default `tests-output`).
pub fn files_dir(artifacts: &Path) -> PathBuf {
    artifacts.join("irc-up")
}

/// What the network gives the service member, as [`write_files`] takes it.
#[derive(Debug, Clone)]
pub struct ServiceSetup<'a> {
    pub run_id: &'a str,
    pub name: &'a str,
    pub id: u32,
    pub cert: &'a MemberCert,
    /// The `network.toml` the members started with.
    pub network_toml: &'a str,
    /// The signed config the harness proposed, with the service's grant.
    pub signed: &'a SignedNetConfig,
    /// The network admin's secret key.
    pub admin_secret: [u8; 32],
    /// Each hub's mesh address as the host reaches it, by hub name.
    pub hubs: &'a BTreeMap<String, String>,
    /// `max_rules_version` when the network runs another than the default (`IRCU3_MAX_RULES`), and whether it is
    /// unreleased.
    pub max_rules: Option<(u16, bool)>,
    /// Each node's addresses as the host reaches them, by node name.
    pub nodes: BTreeMap<String, NodeAddrs>,
    /// The admin UI and fault control base URL (`http://127.0.0.1:8090`).
    pub ui_url: String,
}

/// A node's addresses as the host reaches them.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeAddrs {
    /// The TLS and the plaintext IRC client listener (`host:port`).
    pub tls: String,
    pub plain: String,
    /// The admin API's base URL (`Authorization: Bearer <the harness admin token>`, `crate::admin_auth`), e.g. for
    /// `POST /network-config`.
    pub admin: String,
}

/// [`SERVICE_JSON`]: every path is absolute.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceInfo {
    /// The Docker run id (containers `ircu3-<run_id>-<node>`).
    pub run_id: String,
    /// The service member's name (its certificate's SAN) and server id.
    pub name: String,
    pub id: u32,
    /// Its grant's scopes and nick globs.
    pub scopes: Vec<String>,
    pub nicks: Vec<String>,
    /// Its certificate and key (PEM; self-signed, as every member's: the network config pins certificates).
    pub cert: PathBuf,
    pub key: PathBuf,
    /// The pins the mesh checks instead of a CA: SHA-256 of each member's certificate DER, by member name.
    pub pins: BTreeMap<String, String>,
    /// The `network.toml` the members started with: what the service starts with (`service_toml`'s
    /// `network_config`).
    pub network_toml: PathBuf,
    /// The signed network config carrying the grant, as proposed (the version below); configs a test signs next need
    /// a higher version.
    pub signed_config: PathBuf,
    pub config_version: u64,
    /// The network admin secret key file (the harness's test key) and its public key, both 64 hex digits.
    pub admin_key: PathBuf,
    pub admin_public_key: String,
    /// Each hub's mesh address as the host reaches it, by hub name.
    pub hubs: BTreeMap<String, String>,
    /// A `service.toml` for `ircu3_service::ServiceConfig::load`, filled in for this network.
    pub service_toml: PathBuf,
    /// Each node's client addresses and admin API as the host reaches them.
    pub nodes: BTreeMap<String, NodeAddrs>,
    /// The admin UI (mesh map); the fault control is `faults` (`POST <faults>/partition`, `/heal`, `/delay`).
    pub dashboard: String,
    pub faults: String,
}

/// `service.toml` text for `ircu3_service::ServiceConfig` (paths relative to its directory).
pub fn service_toml(
    name: &str,
    id: u32,
    admin_public_key: &[u8; 32],
    hubs: &BTreeMap<String, String>,
    max_rules: Option<(u16, bool)>,
) -> String {
    let q = |s: &str| toml::Value::String(s.to_string()).to_string();
    let mut out = String::new();
    out.push_str(&format!("server_name = {}\n", q(name)));
    out.push_str(&format!("server_id = {id}\n"));
    out.push_str(&format!("network_config = {}\n", q(NETWORK_TOML)));
    out.push_str(&format!("cert = {}\n", q(&format!("{name}.crt"))));
    out.push_str(&format!("key = {}\n", q(&format!("{name}.key"))));
    out.push_str(&format!(
        "network_admin_key = {}\n",
        q(&hex::encode(admin_public_key))
    ));
    if let Some((version, unreleased)) = max_rules {
        out.push_str(&format!("max_rules_version = {version}\n"));
        if unreleased {
            out.push_str("allow_unreleased_rules = true\n");
        }
    }
    for (hub, address) in hubs {
        out.push_str(&format!(
            "\n[[peer]]\nname = {}\naddress = {}\n",
            q(hub),
            q(address)
        ));
    }
    out
}

/// Writes the service member's files to `dir` (created if needed; files of an earlier run overwritten) and returns
/// what [`SERVICE_JSON`] says, written last.
pub fn write_files(dir: &Path, setup: &ServiceSetup<'_>) -> anyhow::Result<ServiceInfo> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let dir = dir
        .canonicalize()
        .with_context(|| format!("resolving {}", dir.display()))?;
    // A reader polling for the JSON must not see the last run's.
    remove_info(&dir)?;
    let cert = dir.join(format!("{}.crt", setup.name));
    let key = dir.join(format!("{}.key", setup.name));
    write(&cert, setup.cert.cert_pem.as_bytes(), 0o644)?;
    write(&key, setup.cert.key_pem.as_bytes(), 0o600)?;
    let network_toml = dir.join(NETWORK_TOML);
    write(&network_toml, setup.network_toml.as_bytes(), 0o644)?;
    let signed_config = dir.join(SIGNED_CONFIG);
    let json = serde_json::to_vec_pretty(setup.signed).context("serializing the signed config")?;
    write(&signed_config, &json, 0o644)?;
    let admin_key = dir.join(ADMIN_KEY);
    write(
        &admin_key,
        format!("{}\n", hex::encode(setup.admin_secret)).as_bytes(),
        0o600,
    )?;
    let public = setup.signed.config.admin_key;
    let service_toml_path = dir.join(SERVICE_TOML);
    let text = service_toml(setup.name, setup.id, &public, setup.hubs, setup.max_rules);
    write(&service_toml_path, text.as_bytes(), 0o644)?;
    let grant = setup
        .signed
        .config
        .services
        .iter()
        .find(|g| g.member == setup.name)
        .with_context(|| format!("the signed config has no grant for {:?}", setup.name))?;
    let info = ServiceInfo {
        run_id: setup.run_id.to_string(),
        name: setup.name.to_string(),
        id: setup.id,
        scopes: grant.scopes.iter().map(|s| s.name().to_string()).collect(),
        nicks: grant.nicks.clone(),
        cert,
        key,
        pins: setup
            .signed
            .config
            .members
            .iter()
            // The harness pins certificates (`cert_sha256`, one per member).
            .filter_map(|m| m.cert_sha256.first().map(|p| (m.name.clone(), p.clone())))
            .collect(),
        network_toml,
        signed_config,
        config_version: setup.signed.config.version,
        admin_key,
        admin_public_key: hex::encode(public),
        hubs: setup.hubs.clone(),
        service_toml: service_toml_path,
        nodes: setup.nodes.clone(),
        dashboard: format!("{}/", setup.ui_url),
        faults: format!("{}/_fault", setup.ui_url),
    };
    let json = serde_json::to_vec_pretty(&info).context("serializing service.json")?;
    let tmp = dir.join(format!("{SERVICE_JSON}.tmp"));
    write(&tmp, &json, 0o644)?;
    let path = dir.join(SERVICE_JSON);
    std::fs::rename(&tmp, &path).with_context(|| format!("writing {}", path.display()))?;
    Ok(info)
}

/// Removes [`SERVICE_JSON`] from `dir` (at teardown: the network it describes is gone); absent is fine.
pub fn remove_info(dir: &Path) -> anyhow::Result<()> {
    let path = dir.join(SERVICE_JSON);
    match std::fs::remove_file(&path) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => {
            Err(e).with_context(|| format!("removing {}", path.display()))
        }
        _ => Ok(()),
    }
}

fn write(path: &Path, data: &[u8], mode: u32) -> anyhow::Result<()> {
    // Replace, so that the mode of a new file applies (a key must never be readable by others, even briefly).
    let _ = std::fs::remove_file(path);
    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(mode);
    }
    #[cfg(not(unix))]
    let _ = mode;
    let mut file = options
        .open(path)
        .with_context(|| format!("creating {}", path.display()))?;
    std::io::Write::write_all(&mut file, data)
        .with_context(|| format!("writing {}", path.display()))
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::certs::generate_member_cert;
    use crate::netconfig::NetworkAdmin;
    use crate::topology::{SERVICE_ID, Topology, service_from};

    fn setup_network() -> (
        Topology,
        BTreeMap<String, MemberCert>,
        String,
        SignedNetConfig,
    ) {
        let mut t = Topology::quick();
        let grant = service_from(Some("x.testnet"), None, Some("X,Y*"))
            .expect("valid")
            .expect("service");
        t.set_service(Some(grant)).expect("service");
        let certs: BTreeMap<String, MemberCert> = t
            .certified_names()
            .into_iter()
            .map(|name| {
                let cert = generate_member_cert(&name);
                (name, cert)
            })
            .collect();
        let rendered = t.render(&certs).expect("render");
        let fingerprints = certs
            .iter()
            .map(|(n, c)| (n.clone(), c.sha256_hex.clone()))
            .collect();
        let admin = NetworkAdmin::new([5; 32], t.clone(), fingerprints);
        let names = t.certified_names();
        let signed = admin.signed(&names, 1).expect("signed");
        (t, certs, rendered.network_toml, signed)
    }

    fn hubs() -> BTreeMap<String, String> {
        (1..=3)
            .map(|i| (format!("hub{i}"), format!("127.0.0.1:{}", 30699 + i)))
            .collect()
    }

    #[test]
    fn service_toml_names_the_member_its_files_and_the_hubs() {
        let text = service_toml("x.testnet", SERVICE_ID, &[1; 32], &hubs(), None);
        assert!(text.starts_with("server_name = \"x.testnet\"\nserver_id = 1001\n"));
        assert!(text.contains("network_config = \"network.toml\"\n"));
        assert!(text.contains("cert = \"x.testnet.crt\"\nkey = \"x.testnet.key\"\n"));
        assert!(text.contains(&format!("network_admin_key = \"{}\"", "01".repeat(32))));
        assert!(text.contains("[[peer]]\nname = \"hub2\"\naddress = \"127.0.0.1:30701\"\n"));
        assert!(!text.contains("max_rules_version"));
        let text = service_toml("x.testnet", SERVICE_ID, &[1; 32], &hubs(), Some((9, true)));
        assert!(text.contains("max_rules_version = 9\nallow_unreleased_rules = true\n"));
    }

    /// The files load as `ircu3-service` loads them: the config, the network with the member as a service, the hub
    /// addresses, and a TLS identity from the certificate and key.
    #[test]
    fn written_files_start_a_service() {
        let (_, certs, network_toml, signed) = setup_network();
        let dir = std::env::temp_dir().join(format!("ircu3-service-files-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let nodes = BTreeMap::from([(
            "hub1".to_string(),
            NodeAddrs {
                tls: "127.0.0.1:6697".into(),
                plain: "127.0.0.1:6667".into(),
                admin: "http://127.0.0.1:8167".into(),
            },
        )]);
        let setup = ServiceSetup {
            run_id: "0badf00d",
            name: "x.testnet",
            id: SERVICE_ID,
            cert: &certs["x.testnet"],
            network_toml: &network_toml,
            signed: &signed,
            admin_secret: [5; 32],
            hubs: &hubs(),
            max_rules: None,
            nodes,
            ui_url: "http://127.0.0.1:8090".into(),
        };
        let info = write_files(&dir, &setup).expect("write");
        // Twice: a second run overwrites the first.
        let info = {
            let again = write_files(&dir, &setup).expect("rewrite");
            assert_eq!(again, info);
            again
        };
        let read: ServiceInfo =
            serde_json::from_slice(&std::fs::read(dir.join(SERVICE_JSON)).expect("service.json"))
                .expect("parse");
        assert_eq!(read, info);
        assert_eq!((info.name.as_str(), info.id), ("x.testnet", SERVICE_ID));
        assert_eq!(info.nicks, ["X", "Y*"]);
        assert!(info.scopes.contains(&"pseudo".to_string()));
        assert_eq!(info.config_version, 1);
        assert_eq!(info.pins["x.testnet"], certs["x.testnet"].sha256_hex);
        assert_eq!(info.pins.len(), 6);
        assert_eq!(info.faults, "http://127.0.0.1:8090/_fault");
        assert!(info.cert.is_absolute() && info.service_toml.is_absolute());
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            for path in [&info.key, &info.admin_key] {
                let mode = std::fs::metadata(path).expect("file").permissions().mode();
                assert_eq!(mode & 0o777, 0o600, "{}", path.display());
            }
        }
        // The admin key file is what the harness reads with IRCU3_ADMIN_KEY.
        assert_eq!(
            crate::netconfig::read_admin_secret(&info.admin_key).expect("key"),
            [5; 32]
        );
        let back: SignedNetConfig =
            serde_json::from_slice(&std::fs::read(&info.signed_config).expect("signed config"))
                .expect("parse");
        assert_eq!(back, signed);
        assert_eq!(back.config.check(), Ok(()));

        let cfg =
            ircu3_service::ServiceConfig::load(&info.service_toml).expect("service.toml loads");
        assert_eq!(cfg.node.server_name, "x.testnet");
        assert_eq!(cfg.node.server_id.0, SERVICE_ID);
        assert_eq!(cfg.node.admin_key, Some(back.config.admin_key));
        assert_eq!(cfg.peers, hubs());
        assert_eq!(cfg.cert, info.cert);
        let me = cfg
            .node
            .network
            .member_by_name("x.testnet")
            .expect("member");
        assert_eq!(me.role, ircu3_node::config::Role::Service);
        ircu3_service::tls::TlsConnector::load(&cfg.node.network, &cfg.cert, &cfg.key)
            .expect("TLS identity");

        remove_info(&dir).expect("remove");
        assert!(!dir.join(SERVICE_JSON).exists());
        remove_info(&dir).expect("absent is fine");
        let _ = std::fs::remove_dir_all(&dir);
    }
}
