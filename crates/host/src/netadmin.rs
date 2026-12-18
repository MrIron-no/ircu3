//! The network admin's tools for the signed network config:
//! `ircd network keygen` and `ircd network sign`, and the signed config file format that
//! `POST /network-config` takes.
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
//!   `[limits]` table (`nicklen = 1..=15`, IRCu's `NICKLEN`, default 12) and the optional
//!   `[settings]` table (`host_hiding` (true), `hidden_host` (`users.undernet.org`),
//!   `hidden_ip` (`127.0.0.1`), IRCu's `HOST_HIDING`, `HIDDEN_HOST`, `HIDDEN_IP`) and the optional
//!   `[jupe]` table (`nick = "a,b"` or a list: the network's nick jupes, IRCu's
//!   `Jupe { nick }` blocks; none when absent) and the optional `[oper_class.<name>]` tables (`privs =
//!   ["kill", …]` IRCu privilege names, `scope = "network"` or member names; the operator classes, resolved live by
//!   every server; without any, the default classes `helper`, `oper` and `admin`) and the optional `[p10]` table
//!   (the P10 link: `name`, `numeric`, `description`, `gateway`, `uplinks`, `oper_class`, `uworld`, `servers`;
//!   none when absent), and the optional `[[registration.check]]`, `[sline]` and `[[service]]` tables. A complete,
//!   commented example is `examples/network.toml`. `signature` is the ed25519 signature of its canonical encoding (`NetConfig::sign`).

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
    let network = config::parse_network(path, &text)?;
    let mut config = network.to_net_config(version, netconfig::public_key(secret));
    config.features = config::parse_network_features(path, &text)?;
    config.limits = config::parse_network_limits(path, &text)?;
    config.settings = config::parse_network_settings(path, &text)?;
    config.nick_jupes = config::parse_network_nick_jupes(path, &text)?;
    config.oper_classes = config::parse_network_oper_classes(path, &text)?;
    config.p10 = config::parse_network_p10(path, &text)?.map(Box::new);
    config.registration_checks = config::parse_network_registration_checks(path, &text)?;
    config.sline = config::parse_network_sline(path, &text)?;
    config.services = config::parse_network_services(path, &text)?;
    for m in &mut config.members {
        for pin in m.cert_sha256.iter_mut().chain(m.key_sha256.iter_mut()) {
            *pin = pin.to_ascii_lowercase();
        }
    }
    sign(config, secret).with_context(|| path.display().to_string())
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
/// network cache) or one signed config as `ircd network sign` writes it; `None` for an empty chain. Only the
/// versions are read: nothing is verified (`ircd network verify` does that).
pub fn current_version(path: &Path) -> anyhow::Result<Option<u64>> {
    let bytes = fs::read(path).with_context(|| format!("{}: cannot read", path.display()))?;
    let chain =
        crate::netverify::parse_chain(&bytes).with_context(|| path.display().to_string())?;
    Ok(chain.iter().map(netconfig::ChainEntry::version).max())
}

/// Signs `config` with `secret`. `config.admin_key` is the key that must sign the *next* config,
/// so it need not be `secret`'s public key (a key rotation). Refuses a config that is not well
/// formed or has version 0.
pub fn sign(config: NetConfig, secret: &[u8; 32]) -> anyhow::Result<SignedConfig> {
    ensure!(config.version >= 1, "version must be at least 1");
    if let Err(why) = config.check() {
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
        assert_eq!(netconfig::accepts(None, c, &sig, 0), Ok(()));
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
        assert_eq!(netconfig::accepts(None, &without.config, &sig, 0), Ok(()));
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
        assert_eq!(netconfig::accepts(None, &signed.config, &sig, 0), Ok(()));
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
        assert_eq!(netconfig::accepts(None, &back.config, &sig, 0), Ok(()));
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
}
