//! What `just irc-up` with `IRCU3_GATEWAY` writes for a P10 server to link to its gateway: `gnuworld.env`, the
//! settings `contrib/gnuworld-link` takes (`docker compose --env-file`), and the files to sign the next network config
//! by hand (moving the P10 link to another gateway): the admin key, the network as `network.toml` with its `[p10]`
//! table, and the signed config the network runs.

use std::path::{Path, PathBuf};

use anyhow::Context;

use crate::netconfig::SignedNetConfig;
use crate::topology::GatewaySetup;

/// The env file `contrib/gnuworld-link` reads (mode 0600: it holds the link password).
pub const GNUWORLD_ENV: &str = "gnuworld.env";
/// The network admin secret key: 64 hex digits, mode 0600 (`ircd network sign --key`).
pub const ADMIN_KEY: &str = "admin.key";
/// The network with every member's certificate pin and the `[p10]` table: `ircd network sign`'s input.
pub const NETWORK_TOML: &str = "network.toml";
/// The signed config the network runs (`{"config": …, "signature": …}`).
pub const SIGNED_CONFIG: &str = "network-config.json";

/// Where the files go: `<irc-up files dir>/gateway`.
pub fn dir(files: &Path) -> PathBuf {
    files.join("gateway")
}

/// The contents of [`GNUWORLD_ENV`]: GNUWorld dials the first gateway (`setup.p10.gateway`, its alias on the run's
/// Docker network `network`) on `p10_listen`, as the P10 server the gateways accept, with the link password; and
/// the GNUWorld build that pairs with the gateway (`GNUWORLD_NEW_IRCU_FEATURES`, `[p10] network_features`).
pub fn gnuworld_env(network: &str, setup: &GatewaySetup) -> String {
    format!(
        "# contrib/gnuworld-link settings for the irc-up gateway (docker compose --env-file <this file>).\n\
         IRCU3_NET={network}\n\
         GW_UPLINK_HOST={}\n\
         GW_UPLINK_PORT={}\n\
         GW_UPLINK_PASSWORD={}\n\
         GW_TLS=no\n\
         GW_SERVER_NAME={}\n\
         # The GNUWorld build that pairs with the gateway: NEW_IRCU_FEATURES = [p10] network_features.\n\
         GNUWORLD_NEW_IRCU_FEATURES={}\n",
        setup.p10.gateway,
        setup.link.port,
        setup.link.password,
        setup.link.name,
        u8::from(setup.p10.network_features)
    )
}

/// Writes the files to `dir` (created): [`GNUWORLD_ENV`] and [`ADMIN_KEY`] owner-only. Returns the env file's path.
pub fn write(
    dir: &Path,
    network: &str,
    setup: &GatewaySetup,
    network_toml: &str,
    signed: &SignedNetConfig,
    admin_secret: [u8; 32],
) -> anyhow::Result<PathBuf> {
    std::fs::create_dir_all(dir).with_context(|| format!("creating {}", dir.display()))?;
    let env = dir.join(GNUWORLD_ENV);
    write_file(&env, gnuworld_env(network, setup).as_bytes(), 0o600)?;
    write_file(
        &dir.join(ADMIN_KEY),
        format!("{}\n", hex::encode(admin_secret)).as_bytes(),
        0o600,
    )?;
    write_file(&dir.join(NETWORK_TOML), network_toml.as_bytes(), 0o644)?;
    let json = serde_json::to_vec_pretty(signed).context("serializing the signed config")?;
    write_file(&dir.join(SIGNED_CONFIG), &json, 0o644)?;
    Ok(env)
}

/// Removes what [`write`] wrote (the link password and the admin key must not outlive the run).
pub fn remove(dir: &Path) {
    for f in [GNUWORLD_ENV, ADMIN_KEY, NETWORK_TOML, SIGNED_CONFIG] {
        let _ = std::fs::remove_file(dir.join(f));
    }
}

fn write_file(path: &Path, data: &[u8], mode: u32) -> anyhow::Result<()> {
    // Replace, so that the mode of a new file applies from its first byte.
    let _ = std::fs::remove_file(path);
    #[cfg(unix)]
    {
        use std::io::Write;
        use std::os::unix::fs::OpenOptionsExt;
        let mut f = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(mode)
            .open(path)
            .with_context(|| format!("creating {}", path.display()))?;
        f.write_all(data)
            .with_context(|| format!("writing {}", path.display()))
    }
    #[cfg(not(unix))]
    {
        let _ = mode;
        std::fs::write(path, data).with_context(|| format!("writing {}", path.display()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_env_file_names_the_first_gateway_and_the_link() {
        let setup = GatewaySetup::services(2, "pw");
        let env = gnuworld_env("ircu3-abcd1234", &setup);
        for line in [
            "IRCU3_NET=ircu3-abcd1234",
            "GW_UPLINK_HOST=gw1",
            "GW_UPLINK_PORT=4400",
            "GW_UPLINK_PASSWORD=pw",
            "GW_TLS=no",
            "GW_SERVER_NAME=services.testnet",
            "GNUWORLD_NEW_IRCU_FEATURES=0",
        ] {
            assert!(env.lines().any(|l| l == line), "{line}: {env}");
        }
    }

    #[cfg(unix)]
    #[test]
    fn secrets_are_owner_only_and_removed() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ircu3-gateway-link-{}", std::process::id()));
        let setup = GatewaySetup::services(1, "pw");
        let t = crate::topology::Topology::quick();
        let admin = crate::netconfig::NetworkAdmin::new(
            [4; 32],
            t.clone(),
            crate::backend_common::zero_certs(&t)
                .into_keys()
                .map(|n| (n, "0".repeat(64)))
                .collect(),
        );
        let signed = admin.signed(&["hub1".to_string()], 1).expect("signed");
        let env = write(&dir, "net", &setup, "[network]\n", &signed, [4; 32]).expect("write");
        for f in [env.clone(), dir.join(ADMIN_KEY)] {
            let mode = std::fs::metadata(&f).expect("written").permissions().mode();
            assert_eq!(mode & 0o777, 0o600, "{}", f.display());
        }
        assert!(dir.join(SIGNED_CONFIG).is_file() && dir.join(NETWORK_TOML).is_file());
        remove(&dir);
        assert!(!env.exists() && !dir.join(ADMIN_KEY).exists());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
