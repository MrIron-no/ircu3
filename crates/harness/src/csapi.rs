//! The real cservice-api as the test networks' policy service, opt-in (`IRCU3_POLICY=cservice-api`; the default is
//! the fake `policyd`): each Docker cluster runs Postgres, Redis and cservice-api (image `ircu3-csapi:test`, built
//! from a cservice-api checkout by `contrib/cservice-api/Dockerfile`) on its network, and every member's `[policy]`
//! points at cservice-api's IRC listener (`https://cservice-api:8443/irc`, its certificate pinned). cservice-api pins
//! the members' mesh certificates, runs its migrations on the fresh database at start (`database.auto_migration`),
//! and the harness then seeds GNUWorld rows for [`seed_accounts`].
//!
//! The pins ([`Pins`]) are either static (`irc.member_pins`, every member of the topology) or, when the topology
//! gives its members a `network_chain_token` ([`PinMode::Chain`], [`CHAIN_TOKEN`]), the members of the network's
//! signed config: cservice-api fetches `GET /network-chain` from every member's admin API (by IP: the admin API only
//! serves an IP literal `Host`) with that token and verifies it against the network admin key
//! (`irc.network_admin_key`). It then accepts no member until a config has been signed and applied.
//!
//! The accounts are policyd's ([`crate::policyd::test_accounts`]: same names, passwords, `dave`'s TOTP secret, `eve`
//! suspended; ids offset by [`ID_OFFSET`], as cservice-api's own `Admin` is id 1) and two that only cservice-api
//! has: `opal`, a CService admin whose PLAIN login carries an operator grant (`irc.oper_grants`), and `frank`, with
//! a registered client certificate ([`cert_account_cert`]) and CERTONLY.

use std::collections::{BTreeMap, HashMap};
use std::sync::OnceLock;
use std::time::Duration;

use anyhow::{Context, bail};
use base64::Engine as _;
use base64::engine::general_purpose::STANDARD as BASE64;
use bollard::models::{ContainerCreateBody, EndpointSettings, HostConfig, NetworkingConfig};
use serde_json::json;
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};

use crate::certs::{MemberCert, generate_member_cert};
use crate::docker::TarEntry;
use crate::topology::PolicySection;

/// Env var choosing the test networks' policy service: `policyd` (default) or `cservice-api`.
pub const POLICY_ENV: &str = "IRCU3_POLICY";
/// Env var naming the cservice-api image (default [`DEFAULT_IMAGE`]).
pub const IMAGE_ENV: &str = "IRCU3_CSAPI_IMAGE";
/// The private tag `just csapi-build` builds.
pub const DEFAULT_IMAGE: &str = "ircu3-csapi:test";
/// cservice-api's database and throttle store (the images of its docker-compose.yml).
pub const POSTGRES_IMAGE: &str = "postgres:15-alpine";
pub const REDIS_IMAGE: &str = "valkey/valkey:7.2-alpine";
/// Container name suffixes and network aliases.
pub const HOST: &str = "cservice-api";
pub const DB_HOST: &str = "csapi-db";
pub const REDIS_HOST: &str = "csapi-redis";
/// cservice-api's IRC listener (`irc.listen`).
pub const PORT: u16 = 8443;
/// Where the harness puts cservice-api's config and certificate (the image creates it).
pub const CONFIG_DIR: &str = "/etc/cservice-api";
/// Database name, user and password (test-only).
pub const DB_NAME: &str = "cservice";
/// The seeded accounts' ids are policyd's plus this.
pub const ID_OFFSET: u32 = 100;
/// The account whose PLAIN login carries an operator grant, its password, CService admin level and the class.
pub const OPER_ACCOUNT: (&str, &str) = ("opal", "opal-secret");
pub const OPER_ADMIN_LEVEL: u32 = 1000;
pub const OPER_CLASS: &str = "oper";
/// The account with a registered client certificate and CERTONLY, and its password.
pub const CERT_ACCOUNT: (&str, &str) = ("frank", "frank-secret");
/// GNUWorld user flags (cservice-api `db/types/flags/user.go`).
pub const FLAG_SUSPENDED: u16 = 0x0001;
pub const FLAG_TOTP: u16 = 0x0400;
pub const FLAG_CERT_ONLY: u16 = 0x1000;
/// The MD5 salt of the seeded passwords (GNUWorld: 8 characters, then `md5(salt || password)` in hex).
const SALT: &str = "ircu3tst";
/// The SNI the certificate login client sends (ircd does not check it).
const SNI: &str = "ircu3.test";
/// Env var choosing where the cservice-api suite's pins come from: `chain` (default) or `static`.
pub const PINS_ENV: &str = "IRCU3_CSAPI_PINS";
/// The members' `network_chain_token` in chain mode (16-256 printable characters, not the admin token).
pub const CHAIN_TOKEN: &str = "ircu3-harness-network-chain-token";
/// cservice-api's `irc.network_chain.refresh_seconds` in chain mode (its minimum).
pub const CHAIN_REFRESH_SECONDS: u32 = 10;

/// Where cservice-api's member pins come from.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PinMode {
    /// The signed network config chain, fetched from the members (`irc.network_admin_key`).
    Chain,
    /// Every member of the topology (`irc.member_pins`).
    Static,
}

/// The pin mode from the value of `IRCU3_CSAPI_PINS`: chain when unset or blank.
pub fn pin_mode_from(value: Option<&str>) -> anyhow::Result<PinMode> {
    match value.map(str::trim) {
        None | Some("" | "chain") => Ok(PinMode::Chain),
        Some("static") => Ok(PinMode::Static),
        Some(other) => bail!("{PINS_ENV}={other:?}: expected chain or static"),
    }
}

/// The pin mode `IRCU3_CSAPI_PINS` selects (for the cservice-api suite; a topology without a chain token is static).
pub fn pin_mode() -> anyhow::Result<PinMode> {
    pin_mode_from(std::env::var(PINS_ENV).ok().as_deref())
}

/// The `GET /network-chain` URL of the member at `ip`.
pub fn chain_url(ip: &str) -> String {
    format!("http://{ip}:{}/network-chain", crate::topology::ADMIN_PORT)
}

/// cservice-api's member pins.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Pins {
    /// `irc.member_pins`: `(member, cert_sha256)`.
    Static(Vec<(String, String)>),
    /// `irc.network_admin_key` and `irc.network_chain`: the admin's public key and the members' chain URLs.
    Chain {
        admin_key: [u8; 32],
        urls: Vec<String>,
    },
}

/// The test networks' policy service.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PolicyBackend {
    /// The fake policyd (crates/harness/src/policyd.rs), from the ircd image.
    Policyd,
    /// cservice-api with Postgres and Redis.
    CserviceApi,
}

/// The policy service from the value of `IRCU3_POLICY`: policyd when unset or blank.
pub fn policy_backend_from(value: Option<&str>) -> anyhow::Result<PolicyBackend> {
    match value.map(str::trim) {
        None | Some("" | "policyd") => Ok(PolicyBackend::Policyd),
        Some("cservice-api") => Ok(PolicyBackend::CserviceApi),
        Some(other) => bail!("{POLICY_ENV}={other:?}: expected policyd or cservice-api"),
    }
}

/// The policy service `IRCU3_POLICY` selects.
pub fn policy_backend() -> anyhow::Result<PolicyBackend> {
    policy_backend_from(std::env::var(POLICY_ENV).ok().as_deref())
}

/// The cservice-api image from the value of `IRCU3_CSAPI_IMAGE`.
pub fn image_from(value: Option<&str>) -> String {
    match value.map(str::trim) {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => DEFAULT_IMAGE.to_string(),
    }
}

/// The cservice-api image `IRCU3_CSAPI_IMAGE` names.
pub fn image() -> String {
    image_from(std::env::var(IMAGE_ENV).ok().as_deref())
}

/// Whether the Docker daemon has `image`.
pub async fn image_present(image: &str) -> anyhow::Result<bool> {
    let docker = crate::docker::connect().await?;
    match docker
        .inspect_image(
            image,
            None::<bollard::query_parameters::InspectImageOptions>,
        )
        .await
    {
        Ok(_) => Ok(true),
        Err(bollard::errors::Error::DockerResponseServerError {
            status_code: 404, ..
        }) => Ok(false),
        Err(e) => Err(e).with_context(|| format!("inspecting image {image}")),
    }
}

/// The members' `[policy]`: cservice-api's IRC listener, whose certificate has SHA-256 `pin`.
pub fn policy_section(pin: &str) -> PolicySection {
    PolicySection {
        endpoints: vec![format!("https://{HOST}:{PORT}/irc")],
        server_cert_sha256: pin.to_string(),
    }
}

/// `frank`'s client certificate, one per process: the seed registers it, the tests' client presents it.
pub fn cert_account_cert() -> &'static MemberCert {
    static CERT: OnceLock<MemberCert> = OnceLock::new();
    CERT.get_or_init(|| generate_member_cert(CERT_ACCOUNT.0))
}

/// One seeded GNUWorld user.
#[derive(Clone, PartialEq, Eq)]
pub struct SeedAccount {
    pub name: String,
    pub id: u32,
    /// Plaintext test password (stored MD5-salted, as GNUWorld does).
    pub password: String,
    /// `users.flags`.
    pub flags: u16,
    /// Base32 TOTP secret (`users.totp_key`), with [`FLAG_TOTP`].
    pub totp_secret: Option<String>,
    /// A registered client certificate (`users_fingerprints`).
    pub cert_sha256: Option<String>,
    /// Access on channel `*`, the CService admin level.
    pub admin_level: Option<u32>,
}

impl std::fmt::Debug for SeedAccount {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SeedAccount")
            .field("name", &self.name)
            .field("id", &self.id)
            .field("flags", &self.flags)
            .finish_non_exhaustive()
    }
}

/// policyd's accounts, then `opal` (admin) and `frank` (certificate `cert_sha256`, CERTONLY).
pub fn seed_accounts(cert_sha256: &str) -> Vec<SeedAccount> {
    let mut accounts: Vec<SeedAccount> = crate::policyd::test_accounts()
        .into_iter()
        .map(|p| SeedAccount {
            flags: if p.suspended { FLAG_SUSPENDED } else { 0 }
                | if p.totp_secret.is_some() {
                    FLAG_TOTP
                } else {
                    0
                },
            name: p.name,
            id: ID_OFFSET + p.id,
            password: p.password,
            totp_secret: p.totp_secret,
            cert_sha256: p.cert_sha256,
            admin_level: None,
        })
        .collect();
    let next = accounts.iter().map(|a| a.id).max().unwrap_or(ID_OFFSET) + 1;
    accounts.push(SeedAccount {
        name: OPER_ACCOUNT.0.to_string(),
        id: next,
        password: OPER_ACCOUNT.1.to_string(),
        flags: 0,
        totp_secret: None,
        cert_sha256: None,
        admin_level: Some(OPER_ADMIN_LEVEL),
    });
    accounts.push(SeedAccount {
        name: CERT_ACCOUNT.0.to_string(),
        id: next + 1,
        password: CERT_ACCOUNT.1.to_string(),
        flags: FLAG_CERT_ONLY,
        totp_secret: None,
        cert_sha256: Some(cert_sha256.to_string()),
        admin_level: None,
    });
    accounts
}

/// `s` as an SQL string literal.
pub fn sql_literal(s: &str) -> String {
    format!("'{}'", s.replace('\'', "''"))
}

/// The SQL that seeds `accounts` into cservice-api's migrated database, in one transaction.
pub fn seed_sql(accounts: &[SeedAccount]) -> String {
    let salt = sql_literal(SALT);
    let mut sql = String::from("BEGIN;\n");
    let users: Vec<String> = accounts
        .iter()
        .map(|a| {
            format!(
                "({}, {}, {salt} || md5({salt} || {}), 1, {}, {}, 0)",
                a.id,
                sql_literal(&a.name),
                sql_literal(&a.password),
                a.flags,
                sql_literal(a.totp_secret.as_deref().unwrap_or_default()),
            )
        })
        .collect();
    sql.push_str(&format!(
        "INSERT INTO users (id, user_name, password, language_id, flags, totp_key, last_updated) VALUES\n{};\n",
        users.join(",\n")
    ));
    // cservice-api's admin level lookup joins users_lastseen; a trigger may already have added the rows.
    let lastseen: Vec<String> = accounts
        .iter()
        .map(|a| format!("({}, 0, 0)", a.id))
        .collect();
    sql.push_str(&format!(
        "INSERT INTO users_lastseen (user_id, last_seen, last_updated) VALUES {} ON CONFLICT DO NOTHING;\n",
        lastseen.join(", ")
    ));
    for a in accounts {
        if let Some(fp) = &a.cert_sha256 {
            sql.push_str(&format!(
                "INSERT INTO users_fingerprints (user_id, fingerprint, added_ts, added_by) VALUES ({}, {}, 0, 'ircu3-harness');\n",
                a.id,
                sql_literal(&fp.replace(':', "").to_ascii_lowercase())
            ));
        }
        if let Some(level) = a.admin_level {
            sql.push_str(&format!(
                "INSERT INTO levels (channel_id, user_id, access, last_updated) SELECT id, {}, {level}, 0 FROM channels WHERE name = '*';\n",
                a.id
            ));
            // GNUWorld checks an admin's IP restrictions and rejects one without any: let every address in.
            sql.push_str(&format!(
                "INSERT INTO ip_restrict (user_id, added, added_by, type, value, expiry) VALUES ({0}, 0, {0}, 1, '0.0.0.0/0', 0), ({0}, 0, {0}, 1, '::/0', 0);\n",
                a.id
            ));
        }
    }
    sql.push_str("COMMIT;\n");
    sql
}

/// cservice-api's `config.yml` (JSON, which YAML reads): the cluster's database and Redis, the IRC listener with
/// mutual TLS pinning `pins`, the operator grant for [`OPER_ADMIN_LEVEL`]; mail and telemetry off.
pub fn config(pins: &Pins) -> serde_json::Value {
    let mut cfg = json!({
        "service": {"mail": {"enabled": false}},
        "telemetry": {"enabled": false},
        "database": {
            "host": DB_HOST, "port": 5432, "username": DB_NAME, "password": DB_NAME, "name": DB_NAME,
            "auto_migration": true,
        },
        "redis": {"host": REDIS_HOST, "port": 6379},
        "irc": {
            "listen": format!(":{PORT}"),
            "auth_mode": "mtls",
            "tls": {
                "cert_file": format!("{CONFIG_DIR}/{HOST}.crt"),
                "key_file": format!("{CONFIG_DIR}/{HOST}.key"),
            },
            "oper_grants": [{"min_admin_level": OPER_ADMIN_LEVEL, "class": OPER_CLASS, "scope": "global"}],
            // Every test client connects from the Docker host's one address; the per-account limit stays
            // cservice-api's default.
            "throttle": {"account_max_failures": 5, "ip_max_failures": 100_000},
        },
    });
    let irc = &mut cfg["irc"];
    match pins {
        Pins::Static(pins) => {
            irc["member_pins"] = pins
                .iter()
                .map(|(name, pin)| json!({"name": name, "cert_sha256": pin}))
                .collect();
        }
        Pins::Chain { admin_key, urls } => {
            irc["network_admin_key"] = json!(hex::encode(admin_key));
            irc["network_chain"] = json!({
                "urls": urls,
                "token": CHAIN_TOKEN,
                "refresh_seconds": CHAIN_REFRESH_SECONDS,
            });
        }
    }
    cfg
}

/// The files cservice-api gets under [`CONFIG_DIR`]: `config.yml` and the listener's certificate and key.
pub fn config_entries(cert: &MemberCert, pins: &Pins) -> anyhow::Result<Vec<TarEntry>> {
    Ok(vec![
        TarEntry::File {
            path: "config.yml".to_string(),
            mode: 0o600,
            data: serde_json::to_vec_pretty(&config(pins)).context("cservice-api config")?,
        },
        TarEntry::File {
            path: format!("{HOST}.crt"),
            mode: 0o644,
            data: cert.cert_pem.as_bytes().to_vec(),
        },
        TarEntry::File {
            path: format!("{HOST}.key"),
            mode: 0o600,
            data: cert.key_pem.as_bytes().to_vec(),
        },
    ])
}

/// A container on `network` under `alias`, labelled with the run, nothing published.
fn body(image: &str, network: &str, run_id: &str, alias: &str) -> ContainerCreateBody {
    ContainerCreateBody {
        image: Some(image.to_string()),
        hostname: Some(alias.to_string()),
        labels: Some(HashMap::from([(
            "ircu3.run_id".to_string(),
            run_id.to_string(),
        )])),
        host_config: Some(HostConfig {
            network_mode: Some(network.to_string()),
            ..Default::default()
        }),
        networking_config: Some(NetworkingConfig {
            endpoints_config: Some(HashMap::from([(
                network.to_string(),
                EndpointSettings {
                    aliases: Some(vec![alias.to_string()]),
                    ..Default::default()
                },
            )])),
        }),
        ..Default::default()
    }
}

/// The Postgres container.
pub fn db_body(network: &str, run_id: &str) -> ContainerCreateBody {
    ContainerCreateBody {
        env: Some(vec![
            format!("POSTGRES_DB={DB_NAME}"),
            format!("POSTGRES_USER={DB_NAME}"),
            format!("POSTGRES_PASSWORD={DB_NAME}"),
        ]),
        ..body(POSTGRES_IMAGE, network, run_id, DB_HOST)
    }
}

/// The Redis container.
pub fn redis_body(network: &str, run_id: &str) -> ContainerCreateBody {
    body(REDIS_IMAGE, network, run_id, REDIS_HOST)
}

/// The cservice-api container from `image`.
pub fn api_body(image: &str, network: &str, run_id: &str) -> ContainerCreateBody {
    ContainerCreateBody {
        cmd: Some(vec![
            "-config".to_string(),
            format!("{CONFIG_DIR}/config.yml"),
        ]),
        ..body(image, network, run_id, HOST)
    }
}

/// The cluster's cservice-api containers.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Containers {
    pub db: String,
    pub redis: String,
    pub api: String,
    /// The seed, run once the API is up.
    pub seed: String,
    /// The IRC listener's certificate.
    pub cert: MemberCert,
    /// Every member's pin, for static pins.
    pub member_pins: Vec<(String, String)>,
    /// The network admin's public key in chain mode: the config is written once the members' IPs are known.
    pub chain_root: Option<[u8; 32]>,
}

/// The outcome of [`sasl_with_cert`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertLogin {
    /// The SASL result numeric (`903`, `904`, ...).
    pub outcome: String,
    /// The account of `900`, if logged in.
    pub account: Option<String>,
    /// Whether `001` followed `CAP END`.
    pub registered: bool,
    /// Every line received.
    pub lines: Vec<String>,
}

/// Registers `nick` over TLS at `addr` presenting `cert` as the client certificate, authenticating with SASL
/// `mechanism` and `response` (sent base64, `+` when empty) before `CAP END`; waits for `001`.
pub async fn sasl_with_cert(
    addr: &str,
    cert: &MemberCert,
    nick: &str,
    mechanism: &str,
    response: &str,
    timeout: Duration,
) -> anyhow::Result<CertLogin> {
    tokio::time::timeout(timeout, async {
        let tcp = tokio::net::TcpStream::connect(addr)
            .await
            .with_context(|| format!("connecting to {addr}"))?;
        let connector = crate::irc_client::tls_connector_with_cert(
            crate::irc_client::TlsVersion::Any,
            Some(cert),
        )?;
        let name = rustls::pki_types::ServerName::try_from(SNI).context("SNI")?;
        let tls = connector
            .connect(name, tcp)
            .await
            .with_context(|| format!("TLS handshake with {addr}"))?;
        let (rd, mut wr) = tokio::io::split(tls);
        let mut rd = BufReader::new(rd).lines();
        let mut send = async |line: String| -> anyhow::Result<()> {
            wr.write_all(format!("{line}\r\n").as_bytes())
                .await
                .with_context(|| format!("sending {line:?}"))
        };
        send("CAP REQ :sasl".to_string()).await?;
        send(format!("NICK {nick}")).await?;
        send(format!("USER {nick} 0 * :{nick}")).await?;
        let mut login = CertLogin {
            outcome: String::new(),
            account: None,
            registered: false,
            lines: Vec::new(),
        };
        while let Some(line) = rd.next_line().await.context("reading")? {
            login.lines.push(line.clone());
            let words: Vec<&str> = line.split(' ').collect();
            let command = if line.starts_with(':') {
                words.get(1).copied().unwrap_or_default()
            } else {
                words.first().copied().unwrap_or_default()
            };
            match command {
                "PING" => send(line.replacen("PING", "PONG", 1)).await?,
                "CAP" if words.get(3) == Some(&"ACK") => {
                    send(format!("AUTHENTICATE {mechanism}")).await?;
                }
                "CAP" if words.get(3) == Some(&"NAK") => bail!("sasl capability refused: {line}"),
                "AUTHENTICATE" if words.get(1) == Some(&"+") => {
                    let payload = if response.is_empty() {
                        "+".to_string()
                    } else {
                        BASE64.encode(response)
                    };
                    send(format!("AUTHENTICATE {payload}")).await?;
                }
                "900" => login.account = words.get(4).map(|a| a.to_string()),
                "903" | "904" | "905" | "906" | "907" | "908" => {
                    login.outcome = command.to_string();
                    send("CAP END".to_string()).await?;
                }
                "001" => {
                    login.registered = true;
                    break;
                }
                "ERROR" => break,
                _ => {}
            }
        }
        Ok(login)
    })
    .await
    .with_context(|| format!("certificate login at {addr} within {timeout:?}"))?
}

/// `(member, cert_sha256)` of every member, for `irc.member_pins`.
pub fn member_pins(certs: &BTreeMap<String, MemberCert>) -> Vec<(String, String)> {
    certs
        .iter()
        .map(|(name, c)| (name.clone(), c.sha256_hex.clone()))
        .collect()
}

#[cfg(test)]
mod tests;
