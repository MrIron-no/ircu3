//! The network admin's tools for the signed network config:
//! `ircd network keygen`, `ircd network sign`, `ircd network export` and `ircd network diff`, and the signed config
//! file format that `POST /network-config` takes.
//!
//! - **Admin key**: an ed25519 key pair. The 32-byte secret key is kept in a file as 64 hex
//!   digits (whitespace around them ignored); the public key goes into every member's
//!   `node.toml` as `network_admin_key`. [`read_secret`] refuses a secret key file with any
//!   group or other permission bit (`mode & 0o077`), as ssh does for private keys.
//! - **Signed config** ([`SignedConfig`], JSON): `{"config": <NetConfig>, "signature": "<128 hex
//!   digits>"}`. `config` is derived from a `network.toml` with
//!   `NetworkConfig::to_net_config(version, public key)` plus the optional `[features]` table of
//!   `network.toml` (`ban_exceptions = true` enables channel `+e`; the IRCv3 extras of: `setname`,
//!   `bot_mode`, `monitor`, `standard_replies`, `sts`; `opmode`, the client OPMODE of operator classes; every feature is
//!   off when absent), the optional
//!   `[limits]` table (`nicklen = 1..=15`, IRCu's `NICKLEN`, default 12), the optional `[quorum]` table
//!   (`suspend_ms`, `floor_votes`) and the optional
//!   `[settings]` table (`host_hiding` (true), `hidden_host` (`users.undernet.org`),
//!   `hidden_ip` (`127.0.0.1`), IRCu's `HOST_HIDING`, `HIDDEN_HOST`, `HIDDEN_IP`) and the optional
//!   `[jupe]` table (`nick = "a,b"` or a list: the network's nick jupes, IRCu's
//!   `Jupe { nick }` blocks; none when absent) and the optional `[oper_class.<name>]` tables (`privs =
//!   ["kill", …]` IRCu privilege names, `scope = "network"` or member names; the operator classes, resolved live by
//!   every server; without any, the default classes `helper`, `oper` and `admin`) and the optional `[p10]` table
//!   (the P10 link: `name`, `numeric`, `description`, `gateway`, `uplinks`, `oper_class`, `uworld`, `servers`;
//!   none when absent), and the optional `[[registration.check]]`, `[sline]` and `[[service]]` tables. A complete,
//!   commented example is `examples/network.toml`. `signature` is the ed25519 signature of its canonical encoding (`NetConfig::sign`).
//! - **Export** ([`to_network_toml`]): every config has a `network.toml` that signs back to it (version and admin
//!   key aside), so a network's running config can replace a stale local file. Comments are not kept.

use std::fs;
use std::io::Write;
use std::path::Path;

use anyhow::{Context, bail, ensure};
use ircu3_core::netconfig::{self, NetConfig};
use serde::{Deserialize, Serialize};

use crate::config;

/// A network config with the admin's signature; the body of `POST /network-config`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct SignedConfig {
    pub config: NetConfig,
    /// ed25519 signature of `config.signing_bytes()`, 128 hex digits.
    pub signature: String,
}

impl SignedConfig {
    /// The signature bytes; `Err` if `signature` is not 128 hex digits.
    pub fn signature_bytes(&self) -> anyhow::Result<Vec<u8>> {
        let bytes = hex::decode(self.signature.trim()).context("signature is not hex")?;
        ensure!(bytes.len() == 64, "signature is not 64 bytes");
        Ok(bytes)
    }
}

/// A fresh secret key from the operating system's random number generator.
pub fn generate_secret() -> anyhow::Result<[u8; 32]> {
    let mut secret = [0u8; 32];
    getrandom::fill(&mut secret).map_err(|e| anyhow::anyhow!("OS random number generator: {e}"))?;
    Ok(secret)
}

/// `keygen` output without `--out`: the secret and the public key, one per line.
pub fn keygen_text(secret: &[u8; 32]) -> String {
    format!(
        "secret {}\npublic {}\n",
        hex::encode(secret),
        hex::encode(netconfig::public_key(secret))
    )
}

/// Writes `secret` as 64 hex digits to a new file at `path`, readable by its owner only (mode
/// 0600 on Unix). Refuses to overwrite an existing file; a file it created but could not write is
/// removed again.
pub fn write_secret(path: &Path, secret: &[u8; 32]) -> anyhow::Result<()> {
    let mut options = fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .with_context(|| format!("{}: cannot create", path.display()))?;
    let written = file
        .write_all(format!("{}\n", hex::encode(secret)).as_bytes())
        .and_then(|()| file.sync_all());
    if let Err(e) = written {
        drop(file);
        let _ = fs::remove_file(path);
        return Err(e).with_context(|| format!("{}: cannot write", path.display()));
    }
    Ok(())
}

/// Reads a secret key file (64 hex digits). Like ssh with private keys, refuses a file with any
/// group or other permission bit (`mode & 0o077`).
pub fn read_secret(path: &Path) -> anyhow::Result<[u8; 32]> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = fs::metadata(path)
            .with_context(|| format!("{}: cannot read", path.display()))?
            .permissions()
            .mode();
        if mode & 0o077 != 0 {
            bail!(
                "{}: secret key file is accessible by group or others (mode {:o}); chmod 600 it",
                path.display(),
                mode & 0o777
            );
        }
    }
    let text =
        fs::read_to_string(path).with_context(|| format!("{}: cannot read", path.display()))?;
    let mut secret = [0u8; 32];
    hex::decode_to_slice(text.trim(), &mut secret)
        .map_err(|_| anyhow::anyhow!("{}: not 64 hex digits", path.display()))?;
    Ok(secret)
}

/// Signs the network described by the `network.toml` at `path` as config `version` with
/// `secret`, with the file's `[features]` (all off when absent), `[limits]` and `[settings]` (IRCu's defaults
/// when absent), `[jupe] nick` (the nick jupes; none when absent) and the `[oper_class.<name>]` tables (operator classes;
/// the default classes helper, oper and admin when there are none). Pins are lowercased; the config must pass `NetConfig::check`.
pub fn sign_file(path: &Path, version: u64, secret: &[u8; 32]) -> anyhow::Result<SignedConfig> {
    let text =
        fs::read_to_string(path).with_context(|| format!("{}: cannot read", path.display()))?;
    let config = net_config_from_toml(path, &text, version, netconfig::public_key(secret))?;
    sign(config, secret).with_context(|| path.display().to_string())
}

/// The config the `network.toml` text describes, as config `version` whose next config `admin_key` must sign: the
/// members, links and every optional table (see the module docs), pins lowercased. Not checked: [`sign`] does that.
/// `path` is used in error messages only.
pub fn net_config_from_toml(
    path: &Path,
    text: &str,
    version: u64,
    admin_key: [u8; 32],
) -> anyhow::Result<NetConfig> {
    let network = config::parse_network(path, text)?;
    let mut config = network.to_net_config(version, admin_key);
    config.features = config::parse_network_features(path, text)?;
    config.limits = config::parse_network_limits(path, text)?;
    config.quorum = config::parse_network_quorum(path, text)?;
    config.settings = config::parse_network_settings(path, text)?;
    config.nick_jupes = config::parse_network_nick_jupes(path, text)?;
    config.oper_classes = config::parse_network_oper_classes(path, text)?;
    config.p10 = config::parse_network_p10(path, text)?.map(Box::new);
    config.registration_checks = config::parse_network_registration_checks(path, text)?;
    config.sline = config::parse_network_sline(path, text)?;
    config.services = config::parse_network_services(path, text)?;
    for m in &mut config.members {
        for pin in m.cert_sha256.iter_mut().chain(m.key_sha256.iter_mut()) {
            *pin = pin.to_ascii_lowercase();
        }
    }
    Ok(config)
}

/// `config` as `network.toml` text that [`net_config_from_toml`] reads back as exactly `config` (given its version
/// and admin key, which the file does not carry): every member with its votes written out, every link, and every
/// optional table that is not at its default. Comments and layout of a hand-written file are not kept. `Err` if the
/// config cannot be written losslessly (an operator class scoped to a server that is no member, privileges no
/// longer known), which a config that passed `NetConfig::check` never is.
pub fn to_network_toml(config: &NetConfig) -> anyhow::Result<String> {
    use std::fmt::Write as _;
    use toml::Value;

    let text = |s: &str| Value::String(s.to_owned()).to_string();
    let list = |items: &[String]| {
        Value::Array(items.iter().cloned().map(Value::String).collect()).to_string()
    };
    let mut out = format!(
        "# The network config of {}, version {}, exported.\n# The next config must be signed by admin key {}.\n\n",
        config.name,
        config.version,
        hex::encode(config.admin_key)
    );
    let _ = writeln!(out, "[network]\nname = {}", text(&config.name));
    out.push_str("casemapping = \"rfc1459\"\n");
    for m in &config.members {
        let role = match m.role {
            netconfig::NetRole::Hub => "hub",
            netconfig::NetRole::Leaf => "leaf",
            netconfig::NetRole::Service => "service",
            netconfig::NetRole::Gateway => "gateway",
        };
        let _ = write!(
            out,
            "\n[[member]]\nname = {}\nid = {}\nrole = \"{role}\"\n",
            text(&m.name),
            m.id.0
        );
        if let Some(address) = &m.address {
            let _ = writeln!(out, "address = {}", text(address));
        }
        for (key, pins) in [
            ("cert_sha256", &m.cert_sha256),
            ("key_sha256", &m.key_sha256),
        ] {
            match pins.as_slice() {
                [] => {}
                [one] => {
                    let _ = writeln!(out, "{key} = {}", text(one));
                }
                many => {
                    let _ = writeln!(out, "{key} = {}", list(many));
                }
            }
        }
        let _ = writeln!(out, "votes = {}", m.votes);
        if let Some(address) = &m.client_address {
            let _ = writeln!(out, "client_address = {}", text(address));
        }
    }
    for l in &config.links {
        let _ = write!(out, "\n[[link]]\na = {}\nb = {}\n", text(&l.a), text(&l.b));
    }
    if config.features != netconfig::NetFeatures::default() {
        out.push_str(&table("features", &config.features)?);
    }
    if config.limits != netconfig::NetLimits::default() {
        out.push_str(&table("limits", &config.limits)?);
    }
    if config.quorum != netconfig::NetQuorum::default() {
        out.push_str(&table("quorum", &config.quorum)?);
    }
    if config.settings != netconfig::NetSettings::default() {
        out.push_str(&table("settings", &config.settings)?);
    }
    if !config.nick_jupes.is_empty() {
        let _ = write!(out, "\n[jupe]\nnick = {}\n", list(&config.nick_jupes));
    }
    if config.oper_classes != ircu3_core::oper::default_oper_classes() {
        if config.oper_classes.is_empty() {
            // An empty table: no class at all (no table: the default classes).
            out.push_str("\n[oper_class]\n");
        }
        for class in &config.oper_classes {
            let privs: Vec<String> = class
                .privs
                .iter()
                .map(|p| p.name().to_ascii_lowercase())
                .collect();
            let scope = match &class.scope {
                ircu3_core::oper::OperScope::Network => text("network"),
                ircu3_core::oper::OperScope::Servers(ids) => {
                    let names = ids
                        .iter()
                        .map(|&id| {
                            config.member(id).map(|m| m.name.clone()).with_context(|| {
                                format!("oper_class {}: server {} is no member", class.name, id.0)
                            })
                        })
                        .collect::<anyhow::Result<Vec<String>>>()?;
                    list(&names)
                }
            };
            let _ = write!(
                out,
                "\n[oper_class.{}]\nprivs = {}\nscope = {scope}\n",
                class.name,
                list(&privs)
            );
        }
    }
    if let Some(p10) = &config.p10 {
        out.push_str(&table("p10", p10.as_ref())?);
    }
    for check in &config.registration_checks {
        out.push_str(&table("[registration.check]", check)?);
    }
    if let Some(sline) = &config.sline {
        out.push_str(&table("sline", sline)?);
    }
    for grant in &config.services {
        out.push_str(&table("[service]", grant)?);
    }
    let back = net_config_from_toml(
        Path::new("network.toml"),
        &out,
        config.version,
        config.admin_key,
    )
    .context("the exported network.toml does not read back")?;
    ensure!(
        back == *config,
        "the network config cannot be written as network.toml without loss"
    );
    Ok(out)
}

/// `value` as the `network.toml` table `[name]` (`[[name]]` for an entry of an array of tables, `name` given as
/// `[name]`), through its human-readable serde form, the one the parser reads.
fn table<T: Serialize>(name: &str, value: &T) -> anyhow::Result<String> {
    Ok(format!("\n[{name}]\n{}", toml::to_string(value)?))
}

/// The current time in Unix milliseconds: the version `ircd network sign` gives a config by default.
pub fn unix_millis() -> anyhow::Result<u64> {
    let since = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .context("the system clock is before 1970")?;
    u64::try_from(since.as_millis()).context("the system clock is out of range")
}

/// The version to sign a config as: `version` when given (an explicit override), else `now_ms`, the signing
/// time in Unix milliseconds. With `current`, the version of the config the network runs now, refuses a version
/// that is not above it, as every node would: for the signing time that means this machine's clock is behind the
/// one that signed the current config.
pub fn signing_version(
    now_ms: u64,
    version: Option<u64>,
    current: Option<u64>,
) -> anyhow::Result<u64> {
    let chosen = version.unwrap_or(now_ms);
    ensure!(chosen >= 1, "version must be at least 1");
    match (version, current) {
        (Some(v), Some(c)) if v <= c => {
            bail!("--version {v} is not above the current config's version {c}")
        }
        (None, Some(c)) if now_ms <= c => bail!(
            "the signing time {now_ms} (Unix milliseconds) is not above the current config's version {c}: \
             this machine's clock is behind the one that signed it; correct the clock, or pass \
             --version <n> with n above {c}"
        ),
        _ => Ok(chosen),
    }
}

/// The version of the newest config in the file at `path`: a chain document (`GET /network-chain`, a node's
/// network cache), the running config (`GET /network-config`) or one signed config as `ircd network sign` writes it;
/// `None` for an empty chain. Only the versions are read: nothing is verified (`ircd network verify` does that).
pub fn current_version(path: &Path) -> anyhow::Result<Option<u64>> {
    let bytes = fs::read(path).with_context(|| format!("{}: cannot read", path.display()))?;
    if let Some(running) = running_config(&bytes).with_context(|| path.display().to_string())? {
        return Ok(Some(running.config.version));
    }
    let chain =
        crate::netverify::parse_chain(&bytes).with_context(|| path.display().to_string())?;
    Ok(chain.iter().map(netconfig::ChainEntry::version).max())
}

/// `GET /network-config`'s answer: the running config and the id of its chain head.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RunningConfig {
    /// The chain head id, 64 lowercase hex digits.
    #[serde(with = "entry_hex")]
    pub head: netconfig::EntryId,
    pub version: u64,
    pub config: NetConfig,
}

mod entry_hex {
    use ircu3_core::netconfig::EntryId;
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(id: &EntryId, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&hex::encode(id.0))
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<EntryId, D::Error> {
        let text = String::deserialize(d)?;
        let mut id = [0u8; 32];
        hex::decode_to_slice(&text, &mut id)
            .map_err(|_| serde::de::Error::custom("head is not 64 hex digits"))?;
        Ok(EntryId(id))
    }
}

/// `bytes` as a [`RunningConfig`] if they are one (JSON with a `head`); `Err` if they look like one but are not.
fn running_config(bytes: &[u8]) -> anyhow::Result<Option<RunningConfig>> {
    let value: serde_json::Value = serde_json::from_slice(bytes).context("not JSON")?;
    if value.get("head").is_none() {
        return Ok(None);
    }
    let running: RunningConfig =
        serde_json::from_value(value).context("not a running network config")?;
    ensure!(
        running.version == running.config.version,
        "version {} is not the config's version {}",
        running.version,
        running.config.version
    );
    Ok(Some(running))
}

/// A network config read from a JSON document, and the id of its chain head when the document names one.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ConfigDoc {
    pub config: NetConfig,
    pub head: Option<netconfig::EntryId>,
}

/// The config in a JSON document: the running config (`GET /network-config`), the head of a chain document
/// (`GET /network-chain`, a network cache; the chain must verify, `netconfig::verify_chain` at the highest rules
/// version this build applies, though not against an
/// admin key: `ircd network verify` does that), a signed config (`ircd network sign`) or a bare config (`NetConfig`
/// JSON).
pub fn config_from_json(bytes: &[u8]) -> anyhow::Result<ConfigDoc> {
    if let Some(running) = running_config(bytes)? {
        return Ok(ConfigDoc {
            config: running.config,
            head: Some(running.head),
        });
    }
    let value: serde_json::Value = serde_json::from_slice(bytes).context("not JSON")?;
    if value.get("chain").is_some() || value.get("signature").is_some() {
        let chain = crate::netverify::parse_chain(bytes)?;
        let config = netconfig::verify_chain(&chain, ircu3_core::rules::SUPPORTED_MAX_RULES)?
            .context("the chain is empty: no network config has been signed yet")?;
        let head = if value.get("chain").is_some() {
            netconfig::chain_head_id(&chain)
        } else {
            None
        };
        return Ok(ConfigDoc { config, head });
    }
    let config: NetConfig = serde_json::from_value(value).context(
        "neither a running config ({\"head\", \"version\", \"config\"}), a chain ({\"chain\": [..]}), a signed \
         config ({\"config\", \"signature\"}) nor a network config",
    )?;
    Ok(ConfigDoc { config, head: None })
}

/// One side of `ircd network diff`: a JSON document ([`config_from_json`]) or `network.toml` text.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiffSide {
    Config(Box<NetConfig>),
    Toml {
        path: std::path::PathBuf,
        text: String,
    },
}

impl DiffSide {
    /// The side in `bytes` read from `path`: `network.toml` when the name ends in `.toml` or the bytes are not
    /// JSON, else a JSON document.
    pub fn read(path: &Path, bytes: &[u8]) -> anyhow::Result<DiffSide> {
        let json = serde_json::from_slice::<serde_json::Value>(bytes).is_ok();
        if path.extension().is_some_and(|e| e == "toml") || !json {
            let text = String::from_utf8(bytes.to_vec())
                .with_context(|| format!("{}: not UTF-8 text", path.display()))?;
            return Ok(DiffSide::Toml {
                path: path.to_path_buf(),
                text,
            });
        }
        let doc = config_from_json(bytes).with_context(|| path.display().to_string())?;
        Ok(DiffSide::Config(Box::new(doc.config)))
    }

    /// The config; `network.toml` carries neither a version nor an admin key, so a TOML side takes them from
    /// `other` (zero without it).
    fn config(&self, other: Option<&NetConfig>) -> anyhow::Result<NetConfig> {
        match self {
            DiffSide::Config(c) => Ok(c.as_ref().clone()),
            DiffSide::Toml { path, text } => net_config_from_toml(
                path,
                text,
                other.map_or(0, |c| c.version),
                other.map_or([0; 32], |c| c.admin_key),
            ),
        }
    }
}

/// `ircd network diff old new`: the difference from `old` to `new`.
pub fn diff_sides(old: &DiffSide, new: &DiffSide) -> anyhow::Result<crate::netdiff::ConfigDiff> {
    let pinned = match new {
        DiffSide::Config(c) => Some(c.as_ref()),
        DiffSide::Toml { .. } => None,
    };
    let old = old.config(pinned)?;
    let new = new.config(Some(&old))?;
    Ok(crate::netdiff::diff(&old, &new))
}

/// Signs `config` with `secret`. `config.admin_key` is the key that must sign the *next* config,
/// so it need not be `secret`'s public key (a key rotation). Refuses a config that is not well
/// formed at the highest rules version this build applies (`NetConfig::check_at`) or has version 0; a network still
/// on an earlier rules version refuses what only a later one accepts when the config is posted.
pub fn sign(config: NetConfig, secret: &[u8; 32]) -> anyhow::Result<SignedConfig> {
    ensure!(config.version >= 1, "version must be at least 1");
    if let Err(why) = config.check_at(ircu3_core::rules::SUPPORTED_MAX_RULES) {
        bail!("invalid network config: {why}");
    }
    if let Err(why) = config.check_member_names() {
        bail!("invalid network config: {why}");
    }
    let signature = hex::encode(config.sign(secret));
    Ok(SignedConfig { config, signature })
}

#[cfg(test)]
mod tests {
    use super::*;

    const NETWORK_TOML: &str = r#"
[network]
name = "testnet"
casemapping = "rfc1459"

[[member]]
name = "hub2"
id = 2
role = "hub"
address = "hub2:7000"
cert_sha256 = "BBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBBB"

[[member]]
name = "hub1"
id = 1
role = "hub"
address = "hub1:7000"
cert_sha256 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa"

[[member]]
name = "leaf1"
id = 101
role = "leaf"
address = "leaf1:7000"
cert_sha256 = "cccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccccc"
key_sha256 = ["DDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDDD", "eeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeeee"]
votes = 2

[[link]]
a = "hub1"
b = "hub2"

[[link]]
a = "hub1"
b = "leaf1"
"#;

    fn tmp() -> tempdir::Dir {
        tempdir::Dir::new()
    }

    /// A throwaway directory under the system temp dir, removed on drop.
    mod tempdir {
        use std::path::{Path, PathBuf};

        pub struct Dir(PathBuf);

        impl Dir {
            pub fn new() -> Dir {
                let mut bytes = [0u8; 8];
                getrandom::fill(&mut bytes).expect("rng");
                let dir =
                    std::env::temp_dir().join(format!("ircd-netadmin-{}", hex::encode(bytes)));
                std::fs::create_dir(&dir).expect("mkdir");
                Dir(dir)
            }

            pub fn path(&self) -> &Path {
                &self.0
            }
        }

        impl Drop for Dir {
            fn drop(&mut self) {
                let _ = std::fs::remove_dir_all(&self.0);
            }
        }
    }

    #[test]
    fn generated_secrets_differ_and_keygen_prints_both_keys() {
        let a = generate_secret().expect("secret");
        let b = generate_secret().expect("secret");
        assert_ne!(a, b);
        let text = keygen_text(&a);
        let lines: Vec<&str> = text.lines().collect();
        assert_eq!(lines.len(), 2, "{text}");
        assert_eq!(lines[0], format!("secret {}", hex::encode(a)));
        assert_eq!(
            lines[1],
            format!("public {}", hex::encode(netconfig::public_key(&a)))
        );
    }

    #[test]
    fn secret_file_round_trips_and_is_owner_only() {
        let dir = tmp();
        let path = dir.path().join("admin.key");
        let secret = [9u8; 32];
        write_secret(&path, &secret).expect("write");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let mode = fs::metadata(&path).expect("meta").permissions().mode();
            assert_eq!(mode & 0o777, 0o600);
        }
        assert_eq!(read_secret(&path).expect("read"), secret);
        // Never overwrites.
        assert!(write_secret(&path, &[1; 32]).is_err());
        assert_eq!(read_secret(&path).expect("read"), secret);
    }

    #[cfg(unix)]
    #[test]
    fn secret_with_group_or_other_permissions_is_refused() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tmp();
        let path = dir.path().join("admin.key");
        write_secret(&path, &[9; 32]).expect("write");
        // Like ssh: any group or other bit at all.
        for mode in [0o644, 0o640, 0o604, 0o620, 0o602, 0o610, 0o601, 0o660] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
            let e = format!("{:#}", read_secret(&path).expect_err("too open"));
            assert!(e.contains("accessible by group or others"), "{mode:o}: {e}");
            assert!(e.contains(&format!("{mode:o}")), "{mode:o}: {e}");
        }
        for mode in [0o600, 0o400] {
            fs::set_permissions(&path, fs::Permissions::from_mode(mode)).expect("chmod");
            assert_eq!(read_secret(&path).expect("read"), [9; 32], "{mode:o}");
        }
    }

    #[test]
    fn malformed_secret_is_refused() {
        let dir = tmp();
        let path = dir.path().join("admin.key");
        write_secret(&path, &[9; 32]).expect("write");
        fs::write(&path, "abc\n").expect("overwrite");
        let e = format!("{:#}", read_secret(&path).expect_err("short"));
        assert!(e.contains("64 hex digits"), "{e}");
        let missing = dir.path().join("nope");
        assert!(read_secret(&missing).is_err());
    }

    #[test]
    fn sign_file_derives_a_verifiable_config() {
        let dir = tmp();
        let path = dir.path().join("network.toml");
        fs::write(&path, NETWORK_TOML).expect("write");
        let secret = [5u8; 32];
        let signed = sign_file(&path, 3, &secret).expect("sign");
        let c = &signed.config;
        assert_eq!(c.version, 3);
        assert_eq!(c.name, "testnet");
        assert_eq!(c.admin_key, netconfig::public_key(&secret));
        // Sorted by id, fingerprints lowercased, effective votes.
        let ids: Vec<u32> = c.members.iter().map(|m| m.id.0).collect();
        assert_eq!(ids, [1, 2, 101]);
        assert_eq!(c.members[1].cert_sha256, ["b".repeat(64)]);
        assert!(c.members[1].key_sha256.is_empty());
        // Both kinds, a list of key pins.
        assert_eq!(c.members[2].cert_sha256, ["c".repeat(64)]);
        assert_eq!(c.members[2].key_sha256, ["d".repeat(64), "e".repeat(64)]);
        assert_eq!(c.members[0].votes, 1);
        assert_eq!(c.members[2].votes, 2);
        assert_eq!(c.links.len(), 2);
        let sig = signed.signature_bytes().expect("sig");
        assert!(c.verify(&c.admin_key, &sig));
        // A first config may take any version from 1.
        assert_eq!(
            netconfig::accepts(None, c, &sig, 0, ircu3_core::rules::INITIAL_RULES),
            Ok(())
        );
    }

    #[test]
    fn signing_version_is_the_signing_time_unless_overridden() {
        let now = 1_765_000_000_123;
        assert_eq!(signing_version(now, None, None).expect("auto"), now);
        assert_eq!(
            signing_version(now, None, Some(now - 1)).expect("auto"),
            now
        );
        assert_eq!(signing_version(now, Some(7), None).expect("override"), 7);
        assert_eq!(signing_version(now, Some(7), Some(6)).expect("override"), 7);
        // The signing machine's clock is behind the one that signed the current config.
        for current in [now, now + 1] {
            let e = format!(
                "{:#}",
                signing_version(now, None, Some(current)).expect_err("behind")
            );
            assert!(
                e.contains(&format!("not above the current config's version {current}")),
                "{e}"
            );
            assert!(e.contains("--version"), "{e}");
        }
        let e = format!(
            "{:#}",
            signing_version(now, Some(6), Some(6)).expect_err("override")
        );
        assert!(
            e.contains("--version 6 is not above the current config's version 6"),
            "{e}"
        );
        assert!(
            signing_version(0, None, None).is_err(),
            "a clock at the epoch"
        );
    }

    #[test]
    fn unix_millis_is_after_2025() {
        assert!(unix_millis().expect("clock") > 1_735_689_600_000);
    }

    /// `--current` takes what `ircd network verify` takes: a chain document or one signed config.
    #[test]
    fn current_version_reads_a_chain_or_a_signed_config() {
        let dir = tmp();
        let toml = dir.path().join("network.toml");
        fs::write(&toml, NETWORK_TOML).expect("write");
        let signed = sign_file(&toml, 1_765_000_000_000, &[5; 32]).expect("sign");
        let one = dir.path().join("signed.json");
        fs::write(&one, serde_json::to_string(&signed).expect("json")).expect("write");
        assert_eq!(
            current_version(&one).expect("signed"),
            Some(1_765_000_000_000)
        );

        let next = sign_file(&toml, 1_765_000_000_500, &[5; 32]).expect("sign");
        let entries = |configs: &[&SignedConfig]| {
            netconfig::linear_chain(
                configs
                    .iter()
                    .map(|s| netconfig::SignedNetConfig {
                        config: s.config.clone(),
                        signature: s.signature_bytes().expect("sig"),
                        votes: 4,
                    })
                    .collect(),
            )
        };
        let chain = dir.path().join("chain.json");
        let doc = serde_json::json!({ "chain": entries(&[&signed, &next]) });
        fs::write(&chain, doc.to_string()).expect("write");
        assert_eq!(
            current_version(&chain).expect("chain"),
            Some(1_765_000_000_500)
        );

        fs::write(&chain, r#"{"chain": []}"#).expect("write");
        assert_eq!(current_version(&chain).expect("empty"), None);
        fs::write(&chain, "{}").expect("write");
        assert!(current_version(&chain).is_err());
        assert!(current_version(&dir.path().join("missing.json")).is_err());
    }

    /// Member addresses are optional: signed when given, left out of the config (and its JSON) when not.
    #[test]
    fn sign_file_takes_member_addresses_when_given() {
        let dir = tmp();
        let path = dir.path().join("network.toml");
        fs::write(&path, NETWORK_TOML).expect("write");
        let with = sign_file(&path, 1, &[5; 32]).expect("sign");
        assert_eq!(with.config.members[0].address.as_deref(), Some("hub1:7000"));
        let bare = NETWORK_TOML.replace("address = \"hub1:7000\"\n", "");
        fs::write(&path, bare).expect("write");
        let without = sign_file(&path, 1, &[5; 32]).expect("sign without hub1's address");
        assert_eq!(without.config.members[0].address, None);
        assert_eq!(
            without.config.members[1].address.as_deref(),
            Some("hub2:7000")
        );
        let sig = without.signature_bytes().expect("sig");
        assert_eq!(
            netconfig::accepts(
                None,
                &without.config,
                &sig,
                0,
                ircu3_core::rules::INITIAL_RULES
            ),
            Ok(())
        );
        let bad = NETWORK_TOML.replace("address = \"hub1:7000\"", "address = \"hub1\"");
        fs::write(&path, bad).expect("write");
        let e = format!(
            "{:#}",
            sign_file(&path, 1, &[5; 32]).expect_err("bad address")
        );
        assert!(e.contains("host:port"), "{e}");
    }

    /// `client_address` (hydra.md "HYDRA SERVERS advice") is optional per member, signed when given and checked.
    #[test]
    fn sign_file_takes_member_client_addresses_when_given() {
        let dir = tmp();
        let path = dir.path().join("network.toml");
        let text = NETWORK_TOML.replace(
            "address = \"leaf1:7000\"\n",
            "address = \"leaf1:7000\"\nclient_address = \"irc.leaf1.example.net:6697\"\n",
        );
        fs::write(&path, &text).expect("write");
        let signed = sign_file(&path, 1, &[5; 32]).expect("sign");
        let leaf1 = signed
            .config
            .member(ircu3_core::ids::ServerId(101))
            .expect("leaf1");
        assert_eq!(
            leaf1.client_address.as_deref(),
            Some("irc.leaf1.example.net:6697")
        );
        assert!(signed.config.members[0].client_address.is_none());
        let sig = signed.signature_bytes().expect("sig");
        assert_eq!(
            netconfig::accepts(
                None,
                &signed.config,
                &sig,
                0,
                ircu3_core::rules::INITIAL_RULES
            ),
            Ok(())
        );
        fs::write(&path, text.replace(":6697\"", "\"")).expect("write");
        let e = format!(
            "{:#}",
            sign_file(&path, 1, &[5; 32]).expect_err("bad client address")
        );
        assert!(e.contains("client_address"), "{e}");
    }

    #[test]
    fn signed_config_json_round_trips() {
        let dir = tmp();
        let path = dir.path().join("network.toml");
        fs::write(&path, NETWORK_TOML).expect("write");
        let signed = sign_file(&path, 1, &[5; 32]).expect("sign");
        let json = serde_json::to_string(&signed).expect("json");
        let back: SignedConfig = serde_json::from_str(&json).expect("parse");
        assert_eq!(back, signed);
        let sig = back.signature_bytes().expect("sig");
        assert_eq!(
            netconfig::accepts(
                None,
                &back.config,
                &sig,
                0,
                ircu3_core::rules::INITIAL_RULES
            ),
            Ok(())
        );
        let v: serde_json::Value = serde_json::from_str(&json).expect("value");
        assert_eq!(v["signature"].as_str().map(str::len), Some(128));
    }

    #[test]
    fn features_come_from_the_network_file() {
        let dir = tmp();
        let path = dir.path().join("network.toml");
        fs::write(&path, NETWORK_TOML).expect("write");
        let off = sign_file(&path, 1, &[5; 32]).expect("sign");
        assert!(!off.config.features.ban_exceptions, "off when absent");
        fs::write(
            &path,
            format!("{NETWORK_TOML}\n[features]\nban_exceptions = true\n"),
        )
        .expect("write");
        let on = sign_file(&path, 1, &[5; 32]).expect("sign");
        assert!(on.config.features.ban_exceptions);
        let sig = on.signature_bytes().expect("sig");
        assert!(on.config.verify(&on.config.admin_key, &sig));
        assert_ne!(on.signature, off.signature);
        fs::write(
            &path,
            format!("{NETWORK_TOML}\n[features]\nban_exception = true\n"),
        )
        .expect("write");
        let e = format!("{:#}", sign_file(&path, 1, &[5; 32]).expect_err("typo"));
        assert!(e.contains("ban_exception"), "{e}");
    }

    /// `[settings]` (IRCu's `HOST_HIDING`, `HIDDEN_HOST`, `HIDDEN_IP`), IRCu's defaults when absent;
    /// unknown names and invalid values are refused.
    #[test]
    fn settings_come_from_the_network_file() {
        let dir = tmp();
        let path = dir.path().join("network.toml");
        fs::write(&path, NETWORK_TOML).expect("write");
        let default = sign_file(&path, 1, &[5; 32]).expect("sign");
        assert!(default.config.settings.host_hiding);
        assert_eq!(default.config.settings.hidden_host, "users.undernet.org");
        assert_eq!(default.config.settings.hidden_ip, "127.0.0.1");
        fs::write(
            &path,
            format!(
                "{NETWORK_TOML}\n[settings]\nhost_hiding = false\nhidden_host = \"users.example.org\"\n\
                 hidden_ip = \"0::1\"\n"
            ),
        )
        .expect("write");
        let set = sign_file(&path, 1, &[5; 32]).expect("sign");
        assert!(!set.config.settings.host_hiding);
        assert_eq!(set.config.settings.hidden_host, "users.example.org");
        assert_eq!(set.config.settings.hidden_ip, "0::1");
        let sig = set.signature_bytes().expect("sig");
        assert!(set.config.verify(&set.config.admin_key, &sig));
        assert_ne!(set.signature, default.signature);
        for (bad, needle) in [
            ("hidden_hosts = \"x\"", "hidden_hosts"),
            ("hidden_host = \"\"", "hidden_host"),
            ("hidden_host = \"two words\"", "hidden_host"),
            ("hidden_ip = \"not-an-ip\"", "hidden_ip"),
        ] {
            fs::write(&path, format!("{NETWORK_TOML}\n[settings]\n{bad}\n")).expect("write");
            let e = format!("{:#}", sign_file(&path, 1, &[5; 32]).expect_err(bad));
            assert!(e.contains(needle), "{bad}: {e}");
        }
    }

    #[test]
    fn limits_come_from_the_network_file() {
        let dir = tmp();
        let path = dir.path().join("network.toml");
        fs::write(&path, NETWORK_TOML).expect("write");
        let default = sign_file(&path, 1, &[5; 32]).expect("sign");
        assert_eq!(default.config.limits.nicklen, 12, "IRCu's default");
        fs::write(&path, format!("{NETWORK_TOML}\n[limits]\nnicklen = 15\n")).expect("write");
        let long = sign_file(&path, 1, &[5; 32]).expect("sign");
        assert_eq!(long.config.limits.nicklen, 15);
        let sig = long.signature_bytes().expect("sig");
        assert!(long.config.verify(&long.config.admin_key, &sig));
        fs::write(&path, format!("{NETWORK_TOML}\n[limits]\nnicklen = 16\n")).expect("write");
        let e = format!(
            "{:#}",
            sign_file(&path, 1, &[5; 32]).expect_err("above MAXNICKLEN")
        );
        assert!(e.contains("nicklen"), "{e}");
    }

    /// A gateway member on hub1, for a `[p10]` table.
    const GATEWAY_TOML: &str = r#"
[[member]]
name = "gw1"
id = 201
role = "gateway"
cert_sha256 = "dddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddddd"

[[link]]
a = "gw1"
b = "hub1"
"#;

    /// `[p10]` becomes the config's P10 border table; without it there is none.
    #[test]
    fn the_p10_table_comes_from_the_network_file() {
        let dir = tmp();
        let path = dir.path().join("network.toml");
        fs::write(&path, NETWORK_TOML).expect("write");
        assert_eq!(
            sign_file(&path, 1, &[5; 32]).expect("sign").config.p10,
            None
        );
        fs::write(
            &path,
            format!(
                "{NETWORK_TOML}{GATEWAY_TOML}\n[p10]\nname = \"mesh.testnet\"\nnumeric = 1\n\
                 description = \"the mesh\"\ngateway = \"gw1\"\nuworld = [\"services.testnet\"]\n\
                 servers = [\"services.testnet\"]\nuplinks = [\"services.testnet\"]\n"
            ),
        )
        .expect("write");
        let signed = sign_file(&path, 1, &[5; 32]).expect("sign");
        let p10 = signed.config.p10.as_deref().expect("p10");
        assert_eq!(p10.name, "mesh.testnet");
        assert_eq!(p10.numeric, ircu3_core::p10::ServerNumeric(1));
        assert_eq!(p10.gateway, "gw1");
        assert_eq!(p10.oper_class, "oper");
        assert_eq!(p10.uworld, ["services.testnet"]);
        assert_eq!(p10.servers, ["services.testnet"]);
        assert_eq!(p10.uplinks, ["services.testnet"]);
        let gw = signed
            .config
            .members
            .iter()
            .find(|m| m.name == "gw1")
            .expect("gw1");
        assert_eq!(gw.role, ircu3_core::netconfig::NetRole::Gateway);
        assert_eq!(gw.votes, 0);
        let sig = signed.signature_bytes().expect("sig");
        assert!(signed.config.verify(&signed.config.admin_key, &sig));
        // The JSON body of `POST /network-config` carries it.
        let json = serde_json::to_string(&signed).expect("json");
        let back: SignedConfig = serde_json::from_str(&json).expect("parse");
        assert_eq!(back, signed);
        // A gateway that is no gateway member, or a table without uplinks, is refused at signing.
        let text = fs::read_to_string(&path).expect("read");
        for (from, to) in [
            ("gateway = \"gw1\"", "gateway = \"hub1\""),
            ("uplinks = [\"services.testnet\"]", "uplinks = []"),
        ] {
            fs::write(&path, text.replace(from, to)).expect("write");
            assert!(sign_file(&path, 1, &[5; 32]).is_err(), "{to}");
        }
    }

    /// `[jupe] nick` becomes the config's nick jupes (IRCu's `Jupe { nick }`, network-wide); `NetConfig::check`
    /// refuses a bad one.
    #[test]
    fn nick_jupes_come_from_the_network_file() {
        let dir = tmp();
        let path = dir.path().join("network.toml");
        fs::write(&path, NETWORK_TOML).expect("write");
        let default = sign_file(&path, 1, &[5; 32]).expect("sign");
        assert!(default.config.nick_jupes.is_empty());
        fs::write(
            &path,
            format!("{NETWORK_TOML}\n[jupe]\nnick = \"X,Bot[1]\"\n"),
        )
        .expect("write");
        let juped = sign_file(&path, 1, &[5; 32]).expect("sign");
        assert_eq!(juped.config.nick_jupes, vec!["X", "Bot[1]"]);
        let sig = juped.signature_bytes().expect("sig");
        assert!(juped.config.verify(&juped.config.admin_key, &sig));
        fs::write(
            &path,
            format!("{NETWORK_TOML}\n[jupe]\nnick = \"{}\"\n", "n".repeat(16)),
        )
        .expect("write");
        let e = format!("{:#}", sign_file(&path, 1, &[5; 32]).expect_err("too long"));
        assert!(e.contains("nick jupe"), "{e}");
    }

    /// `[oper_class.<name>]`: signed into the config (member names as ids); the default classes without
    /// any table; a class scoped to a non-member is not signed.
    #[test]
    fn oper_classes_come_from_the_network_file() {
        use ircu3_core::ids::ServerId;
        use ircu3_core::oper::{OperScope, default_oper_classes};
        use ircu3_core::privs::Priv;
        let dir = tmp();
        let path = dir.path().join("network.toml");
        fs::write(&path, NETWORK_TOML).expect("write");
        let plain = sign_file(&path, 1, &[5; 32]).expect("sign");
        assert_eq!(plain.config.oper_classes, default_oper_classes());
        fs::write(
            &path,
            format!(
                "{NETWORK_TOML}\n[oper_class.netadmin]\nprivs = [\"kill\", \"set\"]\nscope = \"network\"\n\
                 [oper_class.leafops]\nprivs = [\"kill\"]\nscope = [\"leaf1\", \"hub1\"]\n"
            ),
        )
        .expect("write");
        let signed = sign_file(&path, 1, &[5; 32]).expect("sign");
        let c = &signed.config.oper_classes;
        assert_eq!(c.len(), 2);
        assert_eq!(c[0].name, "leafops");
        assert_eq!(
            c[0].scope,
            OperScope::Servers(vec![ServerId(1), ServerId(101)])
        );
        assert!(c[1].privs.has(Priv::Set) && c[1].scope == OperScope::Network);
        let sig = signed.signature_bytes().expect("sig");
        assert!(signed.config.verify(&signed.config.admin_key, &sig));
        fs::write(
            &path,
            format!("{NETWORK_TOML}\n[oper_class.x]\nprivs = []\nscope = [\"elsewhere\"]\n"),
        )
        .expect("write");
        let e = format!(
            "{:#}",
            sign_file(&path, 1, &[5; 32]).expect_err("non-member")
        );
        assert!(
            e.contains("oper_class.x.scope") && e.contains("not a member"),
            "{e}"
        );
    }

    #[test]
    fn bad_signature_text_is_an_error() {
        let dir = tmp();
        let path = dir.path().join("network.toml");
        fs::write(&path, NETWORK_TOML).expect("write");
        let mut signed = sign_file(&path, 1, &[5; 32]).expect("sign");
        signed.signature = "zz".into();
        assert!(signed.signature_bytes().is_err());
        signed.signature = "ab".repeat(10);
        assert!(signed.signature_bytes().is_err());
    }

    #[test]
    fn invalid_configs_are_not_signed() {
        let dir = tmp();
        let path = dir.path().join("network.toml");
        fs::write(&path, NETWORK_TOML).expect("write");
        let e = format!("{:#}", sign_file(&path, 0, &[5; 32]).expect_err("v0"));
        assert!(e.contains("version"), "{e}");
        let no_hub = NETWORK_TOML.replace("role = \"hub\"", "role = \"leaf\"");
        fs::write(&path, no_hub).expect("write");
        let e = format!("{:#}", sign_file(&path, 1, &[5; 32]).expect_err("no hub"));
        assert!(e.contains("no hub"), "{e}");
        assert!(sign_file(&dir.path().join("missing.toml"), 1, &[5; 32]).is_err());
    }

    /// A member may be named by its full DNS name; a name that is no DNS host name, or one that is another member's
    /// client-visible name, is not signed.
    #[test]
    fn member_names_are_dns_names_at_signing() {
        let dir = tmp();
        let path = dir.path().join("network.toml");
        let dotted = NETWORK_TOML.replace("\"leaf1\"", "\"Oslo.NO.EU.UnderNet.org\"");
        fs::write(&path, &dotted).expect("write");
        let signed = sign_file(&path, 1, &[5; 32]).expect("dotted member name");
        let oslo = signed
            .config
            .member(ircu3_core::ids::ServerId(101))
            .expect("member");
        assert_eq!(oslo.name, "Oslo.NO.EU.UnderNet.org");
        assert_eq!(signed.config.client_name(oslo), "Oslo.NO.EU.UnderNet.org");
        for (bad, why) in [
            ("leaf_1", "not a DNS host name"),
            ("hub1.testnet", "another member's"),
        ] {
            fs::write(
                &path,
                NETWORK_TOML.replace("\"leaf1\"", &format!("\"{bad}\"")),
            )
            .expect("write");
            let e = format!("{:#}", sign_file(&path, 1, &[5; 32]).expect_err(bad));
            assert!(e.contains(why), "{bad}: {e}");
        }
    }

    /// `ircu3-core`'s frozen signed config (`netconfig.rs`, `config_encoding_is_frozen`): every field away from its
    /// default.
    const FROZEN_CONFIG_BYTES: &str = "05036e6574ea4a6c63e29c520abef5507b132ec5f9954776aebebe7b92421eea691446d22c06010273310001010773313a373030300140616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261620000020273320001010773323a373030300140616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261620000030273330001010773333a373030300140616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261620000040273340100010773343a373030300140616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261626162616261620001146972632e6578616d706c652e6f72673a3636393705027835020000014063646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364024064636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463646364636463406365636563656365636563656365636563656365636563656365636563656365636563656365636563656365636563656365636563656365636563656365636500060267360300000140656665666566656665666566656665666566656665666566656665666566656665666566656665666566656665666566656665666566656665666566656665660000030273310273340278350273310267360273317e0f80bab70302001175736572732e6578616d706c652e6f726707302e302e302e300201580b556e6465726e65745b315d040561646d696ef1bdf5fa05000668656c706572b180a00800046f706572f1bda5fa0100067a6c6f63616c80010102010401106d6573682e6578616d706c652e6e65740908746865206d657368026736046f706572011473657276696365732e6578616d706c652e6e657400011473657276696365732e6578616d706c652e6e6574010101066c696d6974731563636f6e74726f6c2e756e6465726e65742e6f726700008827010000011e000102783581802001015804000002046f7065720561646d696e";

    fn frozen_config() -> NetConfig {
        let bytes = hex::decode(FROZEN_CONFIG_BYTES).expect("hex");
        let config: NetConfig = ircu3_core::encoding::decode(&bytes).expect("decodes");
        assert_eq!(config.check(), Ok(()));
        config
    }

    /// `to_network_toml` then `net_config_from_toml` with the config's version and key gives the config back.
    fn assert_round_trips(config: &NetConfig) -> String {
        let text = to_network_toml(config).expect("exports");
        let back =
            net_config_from_toml(Path::new("x.toml"), &text, config.version, config.admin_key)
                .expect("reads back");
        assert_eq!(&back, config, "{text}");
        text
    }

    /// The frozen config sets every field: each optional table is written and read back exactly.
    #[test]
    fn the_frozen_config_round_trips_through_network_toml() {
        let config = frozen_config();
        let text = assert_round_trips(&config);
        for table in [
            "[network]",
            "[[member]]",
            "[[link]]",
            "[features]",
            "[limits]",
            "[quorum]",
            "[settings]",
            "[jupe]",
            "[oper_class.zlocal]",
            "[p10]",
            "[[registration.check]]",
            "[sline]",
            "[[service]]",
        ] {
            assert!(text.contains(&format!("\n{table}\n")), "{table}: {text}");
        }
        assert!(text.contains("scope = [\"s1\", \"s4\"]"), "{text}");
        // JSON (the admin API's form) is lossless as well.
        let json = serde_json::to_string(&config).expect("json");
        assert_eq!(
            serde_json::from_str::<NetConfig>(&json).expect("parse"),
            config
        );
    }

    /// Every config of every chain in the cross-language vectors exports losslessly.
    #[test]
    fn every_vector_config_round_trips_through_network_toml() {
        let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("testdata/netchain");
        let mut seen = 0;
        for entry in fs::read_dir(&dir).expect("vectors") {
            let path = entry.expect("entry").path();
            let Ok(chain) = crate::netverify::parse_chain(&fs::read(&path).expect("read")) else {
                continue;
            };
            let Ok(Some(head)) = netconfig::verify_chain(&chain, ircu3_core::rules::INITIAL_RULES)
            else {
                continue;
            };
            for config in chain
                .iter()
                .filter_map(netconfig::ChainEntry::signed_config)
                .chain([&head])
            {
                assert_round_trips(config);
                seen += 1;
            }
        }
        assert!(seen > 50, "{seen} configs");
    }

    /// The defaults leave their tables out; a file's own text signs to the same config after an export.
    #[test]
    fn a_signed_file_exports_to_an_equivalent_file() {
        let dir = tmp();
        let path = dir.path().join("network.toml");
        fs::write(&path, NETWORK_TOML).expect("write");
        let signed = sign_file(&path, 7, &[5; 32]).expect("sign");
        let text = assert_round_trips(&signed.config);
        for absent in ["[features]", "[quorum]", "[oper_class", "[p10]", "[jupe]"] {
            assert!(!text.contains(absent), "{absent}: {text}");
        }
        // Votes are written out; pins as one string or a list.
        assert!(
            text.contains("votes = 1\n") && text.contains("votes = 2\n"),
            "{text}"
        );
        assert!(text.contains(&format!(
            "key_sha256 = [\"{}\", \"{}\"]",
            "d".repeat(64),
            "e".repeat(64)
        )));
        fs::write(&path, &text).expect("write");
        assert_eq!(sign_file(&path, 7, &[5; 32]).expect("sign export"), signed);
    }

    /// Corner cases: no operator class at all (an empty table, not the defaults), a member without any address,
    /// values that need quoting. Read back unchecked: losslessness does not depend on validity.
    #[test]
    fn corner_cases_round_trip() {
        let mut config = frozen_config();
        config.oper_classes.clear();
        config.members[0].address = None;
        config.settings.hidden_host = "users.\"quoted\"\\.org".into();
        config.nick_jupes = vec!["a\\b".into(), "[x]".into()];
        let text = assert_round_trips(&config);
        assert!(text.contains("\n[oper_class]\n"), "{text}");
    }

    /// An operator class scoped to a server that is no member cannot be written as names.
    #[test]
    fn a_config_that_cannot_be_written_is_an_error() {
        let mut config = frozen_config();
        config.oper_classes[3].scope =
            ircu3_core::oper::OperScope::Servers(vec![ircu3_core::ids::ServerId(77)]);
        let e = format!("{:#}", to_network_toml(&config).expect_err("no member 77"));
        assert!(e.contains("server 77 is no member"), "{e}");
    }

    /// `[quorum]` (`suspend_ms`, `floor_votes`) is signed into the config; the defaults when absent, unknown keys
    /// refused, and `NetConfig::check` bounds `suspend_ms`.
    #[test]
    fn quorum_comes_from_the_network_file() {
        let dir = tmp();
        let path = dir.path().join("network.toml");
        fs::write(&path, NETWORK_TOML).expect("write");
        let default = sign_file(&path, 1, &[5; 32]).expect("sign");
        assert_eq!(default.config.quorum, netconfig::NetQuorum::default());
        fs::write(
            &path,
            format!("{NETWORK_TOML}\n[quorum]\nsuspend_ms = 7200000\nfloor_votes = 2\n"),
        )
        .expect("write");
        let set = sign_file(&path, 1, &[5; 32]).expect("sign");
        assert_eq!(
            set.config.quorum,
            netconfig::NetQuorum {
                suspend_ms: 7_200_000,
                floor_votes: 2
            }
        );
        let sig = set.signature_bytes().expect("sig");
        assert!(set.config.verify(&set.config.admin_key, &sig));
        for (bad, needle) in [
            ("floor_vote = 2", "floor_vote"),
            ("suspend_ms = 1", "suspend_ms"),
        ] {
            fs::write(&path, format!("{NETWORK_TOML}\n[quorum]\n{bad}\n")).expect("write");
            let e = format!("{:#}", sign_file(&path, 1, &[5; 32]).expect_err(bad));
            assert!(e.contains(needle), "{bad}: {e}");
        }
    }

    fn vector(name: &str) -> Vec<u8> {
        fs::read(
            Path::new(env!("CARGO_MANIFEST_DIR"))
                .join("testdata/netchain")
                .join(name),
        )
        .expect("vector")
    }

    /// A chain document gives its (verified) head config and head id, the same `cases.json` records for it.
    #[test]
    fn config_from_json_takes_every_document_form() {
        let cases: serde_json::Value =
            serde_json::from_slice(&vector("cases.json")).expect("cases");
        let case = cases["cases"]
            .as_array()
            .expect("cases")
            .iter()
            .find(|c| c["file"] == "rotation.json")
            .expect("rotation");
        let doc = config_from_json(&vector("rotation.json")).expect("chain");
        assert_eq!(
            doc.head.map(|h| hex::encode(h.0)),
            case["head_id"].as_str().map(str::to_owned)
        );
        assert_eq!(doc.config.version, case["head_version"]);

        // The running config, as `GET /network-config` answers.
        let running = RunningConfig {
            head: doc.head.expect("head"),
            version: doc.config.version,
            config: doc.config.clone(),
        };
        let bytes = serde_json::to_vec(&running).expect("json");
        assert_eq!(config_from_json(&bytes).expect("running"), doc);
        let dir = tmp();
        let path = dir.path().join("running.json");
        fs::write(&path, &bytes).expect("write");
        assert_eq!(
            current_version(&path).expect("version"),
            Some(doc.config.version)
        );
        let mut wrong = serde_json::to_value(&running).expect("json");
        wrong["version"] = 1.into();
        assert!(config_from_json(wrong.to_string().as_bytes()).is_err());
        wrong["head"] = "xyz".into();
        assert!(config_from_json(wrong.to_string().as_bytes()).is_err());

        // A signed config, and a bare config: no head.
        let toml = dir.path().join("network.toml");
        fs::write(&toml, NETWORK_TOML).expect("write");
        let signed = sign_file(&toml, 5, &[5; 32]).expect("sign");
        let doc = config_from_json(&serde_json::to_vec(&signed).expect("json")).expect("signed");
        assert_eq!(
            (doc.config.clone(), doc.head),
            (signed.config.clone(), None)
        );
        let bare =
            config_from_json(&serde_json::to_vec(&signed.config).expect("json")).expect("bare");
        assert_eq!(bare, doc);

        // An empty chain has no config; a tampered one does not verify.
        let e = format!(
            "{:#}",
            config_from_json(br#"{"chain": []}"#).expect_err("empty")
        );
        assert!(e.contains("no network config has been signed yet"), "{e}");
        assert!(config_from_json(&vector("tampered-cert.json")).is_err());
        assert!(config_from_json(b"{}").is_err());
        assert!(config_from_json(b"not json").is_err());
    }

    /// `ircd network diff`: a `network.toml` side takes the version and admin key of the other side, so only real
    /// changes show.
    #[test]
    fn diff_sides_compares_a_file_with_a_running_config() {
        let dir = tmp();
        let toml = dir.path().join("network.toml");
        fs::write(&toml, NETWORK_TOML).expect("write");
        let running = sign_file(&toml, 5, &[5; 32]).expect("sign").config;
        let json = serde_json::to_vec(&running).expect("json");
        let running_side = DiffSide::read(Path::new("running.json"), &json).expect("json side");
        let file_side = DiffSide::read(&toml, NETWORK_TOML.as_bytes()).expect("toml side");
        assert!(matches!(file_side, DiffSide::Toml { .. }));
        let d = diff_sides(&running_side, &file_side).expect("diff");
        assert!(d.is_empty(), "{d:?}");
        let d = diff_sides(&file_side, &running_side).expect("diff");
        assert!(d.is_empty(), "{d:?}");

        let edited = NETWORK_TOML.replace("address = \"leaf1:7000\"", "address = \"leaf1:7001\"");
        let edited_side = DiffSide::read(Path::new("edited"), edited.as_bytes()).expect("not JSON");
        let d = diff_sides(&running_side, &edited_side).expect("diff");
        let paths: Vec<&str> = d.changes.iter().map(|c| c.path.as_str()).collect();
        assert_eq!(paths, ["members[leaf1].address"]);
        // Two files: no version or key on either side.
        let d = diff_sides(&file_side, &edited_side).expect("diff");
        assert_eq!(d.changes.len(), 1, "{d:?}");
        let broken = DiffSide::read(&toml, b"[network]\n").expect("read");
        assert!(diff_sides(&running_side, &broken).is_err());
    }
}
