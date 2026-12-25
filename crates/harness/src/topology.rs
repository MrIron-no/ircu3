//! Topology generation (`quick`, `full`) and network/node config rendering.

use std::collections::{BTreeMap, BTreeSet};
use std::sync::OnceLock;

use anyhow::{Context, bail, ensure};
use argon2::{Algorithm, Argon2, Params, PasswordHasher, Version};
use serde::{Deserialize, Serialize};

use ircu3_core::regcheck::{CheckHold, CheckKind, OnUnreachable, RegCheck};
use ircu3_core::service::{Scope, ServiceGrant};

use crate::certs::MemberCert;

/// Network name written to `network.toml`.
pub const NETWORK_NAME: &str = "testnet";
/// Case mapping written to `network.toml`.
pub const CASEMAPPING: &str = "rfc1459";
/// Mesh port every member listens on.
pub const MESH_PORT: u16 = 7000;
/// Admin HTTP port every member listens on.
pub const ADMIN_PORT: u16 = 8080;
/// TLS IRC client port every member listens on.
pub const CLIENT_TLS_PORT: u16 = 6697;
/// Plaintext IRC client port every member listens on. Test-only: harness-rendered configs enable
/// it so test clients need no TLS; production configs leave `client_listen_plain` unset.
pub const CLIENT_PLAIN_PORT: u16 = 6667;
/// SASL test accounts `(name, password)`: the harness's policy service knows them (`crate::policyd::test_accounts`,
/// and cservice-api seeded from it); a member's SASL backend is that service (`Topology::set_policy`). Test-only
/// credentials.
pub const TEST_ACCOUNTS: [(&str, &str); 3] = [
    ("alice", "alice-secret"),
    ("bob", "bob-secret"),
    ("carol", "carol-secret"),
];
/// The operator `(name, password)` rendered into every member's `node.toml` as an `[[oper]]` entry with hosts
/// `*@*` and class [`TEST_OPER_CLASS`] (password as an argon2id PHC string with cheap test parameters). Test-only
/// credentials.
pub const TEST_OPER: (&str, &str) = ("admin", "admin-secret");
/// The operator class of [`TEST_OPER`]'s entry: the default `oper` class of the signed network config (operator classes;
/// IRCu's global operator privileges, network-wide).
pub const TEST_OPER_CLASS: &str = "oper";
/// Path of the network config inside a container.
pub const NETWORK_CONFIG_PATH: &str = "/etc/ircu3/network.toml";
/// Directory holding certificates and keys inside a container.
pub const CERT_DIR: &str = "/etc/ircu3/certs";

/// Name of the tap member (`Topology::set_tap`).
pub const TAP_NAME: &str = "tap";
/// Server id of the tap member: above every leaf id.
pub const TAP_ID: u32 = 1000;
/// Environment variable naming the hub `just irc-up` adds a tap member to.
pub const TAP_ENV: &str = "IRCU3_TAP";

/// Server id of the external service member (`Topology::set_service`): above every leaf id and the tap's.
pub const SERVICE_ID: u32 = 1001;
/// Environment variable naming the service member `just irc-up` adds for a service process run outside Docker.
pub const SERVICE_ENV: &str = "IRCU3_SERVICE";
/// Environment variable: the service member's scopes, comma-separated ([`DEFAULT_SERVICE_SCOPES`] when unset).
pub const SERVICE_SCOPES_ENV: &str = "IRCU3_SERVICE_SCOPES";
/// Environment variable: the nick globs its pseudo-users may take, comma-separated (`*` when unset).
pub const SERVICE_NICKS_ENV: &str = "IRCU3_SERVICE_NICKS";
/// Environment variable: the user mode letters its pseudo-users may carry (empty when unset).
pub const SERVICE_UMODES_ENV: &str = "IRCU3_SERVICE_UMODES";
/// Environment variable: the most pseudo-users the service member may have at once (1 to
/// `ircu3_core::service::MAX_PSEUDO_USERS`; the grant's default when unset).
pub const SERVICE_MAX_PSEUDO_USERS_ENV: &str = "IRCU3_SERVICE_MAX_PSEUDO_USERS";
/// Environment variable: `[test] netsplit_delay_ms` for every node of `irc_up` (test-control builds): how long a soft
/// split lasts before clients see the netsplit (0: at once). Unset: the stage 2 timer (twice `ping_freq`, 180 s).
pub const NETSPLIT_DELAY_ENV: &str = "IRCU3_NETSPLIT_DELAY_MS";

/// The `[test] netsplit_delay_ms` an `IRCU3_NETSPLIT_DELAY_MS` value asks for: `None` when unset or blank.
pub fn netsplit_delay_from(value: Option<&str>) -> anyhow::Result<Option<u64>> {
    match value.map(str::trim).filter(|v| !v.is_empty()) {
        None => Ok(None),
        Some(v) => v
            .parse()
            .map(Some)
            .with_context(|| format!("{NETSPLIT_DELAY_ENV}={v}: expected milliseconds")),
    }
}
/// Environment variable: the operator classes its `OPMODE +o` may give (scope `user.opmode`), comma-separated, the
/// first the default; `oper` when unset and that scope is granted.
pub const SERVICE_OPER_CLASS_ENV: &str = "IRCU3_SERVICE_OPER_CLASS";
/// Environment variable: the registration check kinds sent to the service member, comma-separated (`dronecheck`,
/// `verify`); none when unset.
pub const SERVICE_CHECKS_ENV: &str = "IRCU3_SERVICE_CHECKS";
/// The scopes of the service member's grant unless `IRCU3_SERVICE_SCOPES` names others.
pub const DEFAULT_SERVICE_SCOPES: &str =
    "pseudo,server.notice,channel.mode,channel.opmode,channel.clearmode,wallops";

/// `IRCU3_HIS=off`: `irc_up` renders `[his]` all off (MAP, LINKS, WHO and WHOIS show the mesh's servers) for
/// debugging; unset, empty or `on` keeps IRCu's head-in-sand defaults ([`his_from`]).
pub const HIS_ENV: &str = "IRCU3_HIS";

/// The `[his]` an `IRCU3_HIS` value asks for: `None` (unset, empty, `on`) for IRCu's defaults, `off` for
/// [`HisEntry::OFF`].
pub fn his_from(value: Option<&str>) -> anyhow::Result<Option<HisEntry>> {
    match value.map(str::trim).unwrap_or_default() {
        "" | "on" => Ok(None),
        "off" => Ok(Some(HisEntry::OFF)),
        other => bail!("{HIS_ENV}={other}: expected on or off"),
    }
}

/// Applies `IRCU3_SERVICE_UMODES` (`umodes`) and `IRCU3_SERVICE_OPER_CLASS` (`oper_classes`, comma-separated, the
/// first the default) to `grant`. Unset or blank values leave the grant as it is, except that a grant with scope
/// `user.opmode` and no class gets IRCu's `oper` class (the scope requires one). Fails on a mode letter that cannot be
/// granted and on a class named twice; whether the classes exist is the signed config's check.
/// Applies `IRCU3_SERVICE_MAX_PSEUDO_USERS` (`value`) to `grant`: unset or blank keeps the grant's default. Fails on a
/// value that is not a number from 1 to `ircu3_core::service::MAX_PSEUDO_USERS`.
pub fn service_max_pseudo_users(
    grant: &mut ServiceGrant,
    value: Option<&str>,
) -> anyhow::Result<()> {
    let Some(v) = value.map(str::trim).filter(|v| !v.is_empty()) else {
        return Ok(());
    };
    let max = ircu3_core::service::MAX_PSEUDO_USERS;
    let n: u16 = v
        .parse()
        .ok()
        .filter(|n| (1..=max).contains(n))
        .with_context(|| {
            format!("{SERVICE_MAX_PSEUDO_USERS_ENV}={v}: expected a number from 1 to {max}")
        })?;
    grant.max_pseudo_users = n;
    Ok(())
}

pub fn service_extras(
    grant: &mut ServiceGrant,
    umodes: Option<&str>,
    oper_classes: Option<&str>,
) -> anyhow::Result<()> {
    let umodes = umodes.map(str::trim).unwrap_or_default();
    if let Some(c) = umodes
        .chars()
        .find(|c| !ircu3_core::service::GRANTABLE_UMODES.contains(*c))
    {
        bail!(
            "{SERVICE_UMODES_ENV}: user mode {c:?} cannot be granted (grantable: {})",
            ircu3_core::service::GRANTABLE_UMODES
        );
    }
    let mut letters: Vec<char> = umodes.chars().collect();
    letters.sort_unstable();
    letters.dedup();
    grant.umodes = letters.into_iter().collect();
    let mut classes: Vec<String> = Vec::new();
    for class in oper_classes
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|c| !c.is_empty())
    {
        ensure!(
            !classes.iter().any(|c| c == class),
            "{SERVICE_OPER_CLASS_ENV}: class {class:?} named twice"
        );
        classes.push(class.to_string());
    }
    if classes.is_empty() && grant.scopes.has(Scope::UserOpmode) {
        classes.push("oper".to_string());
    }
    grant.oper_classes = classes;
    Ok(())
}

/// The registration checks `IRCU3_SERVICE_CHECKS` (`kinds`, comma-separated) asks for, sent to `grant`'s service
/// member (`server` = its name): one per kind, named after it (`dronecheck`, `verify`), with the defaults otherwise
/// (a soft hold of `DEFAULT_TIMEOUT_MS`, sent after SASL, an unreachable service accepts). Unset or blank: none.
/// Fails on an unknown kind, on `custom` (it needs a query template) and for a grant without `query.answer` (the
/// service could not answer).
pub fn service_checks(grant: &ServiceGrant, kinds: Option<&str>) -> anyhow::Result<Vec<RegCheck>> {
    let mut checks: Vec<RegCheck> = Vec::new();
    for name in kinds
        .unwrap_or_default()
        .split(',')
        .map(str::trim)
        .filter(|k| !k.is_empty())
    {
        let kind = match name {
            "dronecheck" => CheckKind::Dronecheck,
            "verify" => CheckKind::Verify,
            "custom" => bail!("{SERVICE_CHECKS_ENV}: kind custom needs a query template"),
            other => {
                bail!("{SERVICE_CHECKS_ENV}: unknown check kind {other:?} (dronecheck, verify)")
            }
        };
        if checks.iter().any(|c| c.kind == kind) {
            continue;
        }
        checks.push(RegCheck {
            name: name.to_string(),
            server: grant.member.clone(),
            kind,
            hold: CheckHold::Soft,
            timeout_ms: ircu3_core::regcheck::DEFAULT_TIMEOUT_MS,
            wait_for_sasl: true,
            on_unreachable: OnUnreachable::Accept,
            query: None,
        });
    }
    ensure!(
        checks.is_empty() || grant.has(Scope::QueryAnswer),
        "{SERVICE_CHECKS_ENV}: the service grant needs scope query.answer ({SERVICE_SCOPES_ENV})"
    );
    Ok(checks)
}

/// The hub named by an `IRCU3_TAP` value; empty means no tap.
pub fn tap_from(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|v| !v.is_empty())
        .map(str::to_string)
}

/// The grant of the service member that `IRCU3_SERVICE` (`name`), `IRCU3_SERVICE_SCOPES` (`scopes`, comma-separated
/// names; [`DEFAULT_SERVICE_SCOPES`] when unset; empty: none) and `IRCU3_SERVICE_NICKS` (`nicks`, comma-separated
/// globs; `*` when unset) ask for, with the other grant fields at their defaults. `None` when `name` is unset or
/// blank. Fails on an unknown scope name.
pub fn service_from(
    name: Option<&str>,
    scopes: Option<&str>,
    nicks: Option<&str>,
) -> anyhow::Result<Option<ServiceGrant>> {
    let Some(name) = name.map(str::trim).filter(|n| !n.is_empty()) else {
        return Ok(None);
    };
    let list = |v: &str| -> Vec<String> {
        v.split(',')
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(str::to_string)
            .collect()
    };
    let mut granted = Vec::new();
    for scope in list(scopes.unwrap_or(DEFAULT_SERVICE_SCOPES)) {
        granted.push(
            Scope::from_name(&scope)
                .with_context(|| format!("{SERVICE_SCOPES_ENV}: unknown scope {scope:?}"))?,
        );
    }
    Ok(Some(ServiceGrant {
        nicks: list(nicks.unwrap_or("*")),
        ..ServiceGrant::new(name, &granted)
    }))
}

/// Env var of `irc_up`: the number of gateway members to add (`Topology::set_gateways`); unset, empty or `0`: none.
pub const GATEWAY_ENV: &str = "IRCU3_GATEWAY";
/// Env var of `irc_up`: `p10` renders `[sasl] backend = "p10"` on every ircd (`Topology::set_sasl_p10`), so SASL
/// logins are relayed to the P10 services through the gateway; unset or `policy`: the policy service.
pub const SASL_ENV: &str = "IRCU3_SASL";
/// Server ids of the gateway members of [`Topology::set_gateways`]: `gw<n>` has id `GATEWAY_ID_BASE + n`. Gateway
/// members carry no users, so their ids are no P10 numerics.
pub const GATEWAY_ID_BASE: u32 = 1010;
/// Most gateway members [`Topology::set_gateways`] adds.
pub const MAX_GATEWAYS: u32 = 9;
/// The mesh's P10 server name in the `[p10]` table [`Topology::set_gateways`] renders.
pub const P10_NAME: &str = "mesh.testnet";
/// The mesh's P10 numeric (`AB`): member `id` is the P10 server `P10_NUMERIC + id`, the Hydra server
/// `P10_NUMERIC + 1023`.
pub const P10_NUMERIC: u16 = 1;
/// The description of the mesh's P10 servers.
pub const P10_DESCRIPTION: &str = "ircu3 mesh";
/// The P10 server a harness gateway accepts by default: GNUWorld's name in `contrib/gnuworld-link`.
pub const P10_SERVICES: &str = "services.testnet";
/// The `p10_listen` port of a harness gateway (ircu2's usual server port).
pub const P10_PORT: u16 = 4400;
/// Address ranges a harness gateway accepts its P10 server from: the private ranges Docker networks use.
pub const P10_ACCEPT_FROM: [&str; 3] = ["172.16.0.0/12", "10.0.0.0/8", "192.168.0.0/16"];

/// Env var of `irc_up`: `1` turns `[p10] network_features` on, for a GNUWorld built with `NEW_IRCU_FEATURES`
/// (`contrib/gnuworld-link`, `GNUWORLD_NEW_IRCU_FEATURES=1`); unset or `0`: off, for GNUWorld as shipped.
pub const P10_FEATURES_ENV: &str = "IRCU3_P10_NETWORK_FEATURES";

/// Whether an `IRCU3_P10_NETWORK_FEATURES` value turns the gate on: `1` yes; unset, empty or `0` no; else an error.
pub fn p10_features_from(value: Option<&str>) -> anyhow::Result<bool> {
    match value.map(str::trim) {
        None | Some("") | Some("0") => Ok(false),
        Some("1") => Ok(true),
        Some(other) => bail!("{P10_FEATURES_ENV}={other:?}: expected 0 or 1"),
    }
}

/// The gateway count an `IRCU3_GATEWAY` value asks for: unset, empty or `0` is none. Fails on anything but a number
/// up to [`MAX_GATEWAYS`].
pub fn gateways_from(value: Option<&str>) -> anyhow::Result<u32> {
    match value.map(str::trim) {
        None | Some("") => Ok(0),
        Some(v) => {
            let n: u32 = v
                .parse()
                .with_context(|| format!("{GATEWAY_ENV}={v:?}: expected a number of gateways"))?;
            ensure!(
                n <= MAX_GATEWAYS,
                "{GATEWAY_ENV}={n}: at most {MAX_GATEWAYS} gateway members"
            );
            Ok(n)
        }
    }
}

/// Whether an `IRCU3_SASL` value asks for the P10 relay: `p10` is yes; unset, empty or `policy` no. Fails on
/// anything else.
pub fn sasl_p10_from(value: Option<&str>) -> anyhow::Result<bool> {
    match value.map(str::trim) {
        None | Some("") | Some("policy") => Ok(false),
        Some("p10") => Ok(true),
        Some(other) => bail!("{SASL_ENV}={other:?}: expected p10 or policy"),
    }
}

/// The name of gateway member `n` (1-based) of [`Topology::set_gateways`].
pub fn gateway_name(n: u32) -> String {
    format!("gw{n}")
}

/// Largest hub id (hubs use 1..=99).
const MAX_HUB_ID: u32 = 99;
/// Leaf ids start at `LEAF_ID_BASE + 1`.
const LEAF_ID_BASE: u32 = 100;
/// Largest leaf id (leaves use 101..=999).
const MAX_LEAF_ID: u32 = 999;

const DEFAULT_REPLAY_BUFFER_MAX_EVENTS: u64 = 100_000;
const DEFAULT_MAX_RULES_VERSION: u16 = ircu3_node::config::DEFAULT_MAX_RULES_VERSION;
const DEFAULT_ACK_TIMEOUT_MS: u64 = 2000;
const DEFAULT_HEARTBEAT_INTERVAL_MS: u64 = 500;
const DEFAULT_REACHABILITY_TIMEOUT_MS: u64 = 2000;

/// A member's role in the mesh.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Role {
    /// Fully meshed core server.
    Hub,
    /// Edge server linked to a subset of hubs.
    Leaf,
}

/// A member's role in `network.toml`: a [`Role`], `service` for the external service member
/// (`Topology::set_service`: zero votes, no addresses, linked to hubs; it runs outside the harness on
/// `ircu3-service`), or `gateway` for a leaf made the P10 border's host (`Topology::set_gateway`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum MemberRole {
    Hub,
    Leaf,
    Service,
    Gateway,
}

impl From<Role> for MemberRole {
    fn from(role: Role) -> MemberRole {
        match role {
            Role::Hub => MemberRole::Hub,
            Role::Leaf => MemberRole::Leaf,
        }
    }
}

impl PartialEq<Role> for MemberRole {
    fn eq(&self, other: &Role) -> bool {
        *self == MemberRole::from(*other)
    }
}

/// A mesh member: name, server id and role.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Member {
    /// `hub<id>` or `leaf<id - 100>`.
    pub name: String,
    /// Server id: hubs 1..=99, leaves 101..=999.
    pub id: u32,
    /// Hub or leaf.
    pub role: Role,
}

/// Per-node overrides of `node.toml` defaults.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct NodeOverrides {
    /// Overrides `max_rules_version` (default `ircu3_node::config::DEFAULT_MAX_RULES_VERSION`).
    pub max_rules_version: Option<u16>,
    /// Overrides `replay_buffer_max_events` (default 100000).
    pub replay_buffer_max_events: Option<u64>,
}

/// A test-network topology: `hubs` fully meshed hubs plus `leaves` leaves,
/// each linked to `uplinks` hubs.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Topology {
    hubs: u32,
    leaves: u32,
    uplinks: u32,
    overrides: BTreeMap<String, NodeOverrides>,
    /// Majority vote weights set with `set_votes`, keyed by member name.
    votes: BTreeMap<String, u16>,
    /// Members rendered without the plaintext client listener (`set_plaintext_clients`).
    no_plaintext: BTreeSet<String>,
    /// Members outside the initial network (`set_spare`).
    spares: BTreeSet<String>,
    /// ed25519 public key rendered as `network_admin_key` into every `node.toml`.
    admin_key: Option<[u8; 32]>,
    /// The hub the tap member links to (`set_tap`).
    tap: Option<String>,
    /// The external service member's grant (`set_service`); its `member` is the member's name.
    service: Option<ServiceGrant>,
    /// Registration checks sent to the service member (`set_service_checks`).
    service_checks: Vec<RegCheck>,
    /// Rules every member runs, released or not (`set_unreleased_rules`).
    unreleased_rules: Option<u16>,
    /// Checkpoint knobs rendered into every `node.toml`'s `[test]` (`set_checkpoints`).
    checkpoints: Checkpoints,
    /// The netsplit switch rendered into every `node.toml`'s `[test]` (`set_netsplit_delay`).
    netsplit_delay_ms: Option<u64>,
    /// Session resumption on every member (`set_resume`).
    resume: Option<ResumeSection>,
    /// Member addresses in network.toml and signed configs (`set_signed_addresses`) instead of `[[peer]]`.
    signed_addresses: bool,
    /// Members that join from a seed instead of a network.toml (`set_seed_join`).
    seed_joins: BTreeSet<String>,
    /// Public client addresses (`host:port`) by member name (`set_client_addresses`); a member not named gets
    /// `<name>:6697` (its TLS client port inside the test network).
    client_addresses: BTreeMap<String, String>,
    /// `[his]` of every member (`set_his`): all off by default, so the suites see the mesh's servers.
    his: Option<HisEntry>,
    /// The policy service every member uses as its SASL backend (`set_policy`); none: SASL is not offered.
    policy: Option<PolicySection>,
    /// `network_chain_token` of every member (`set_network_chain_token`): the read-only token of `GET /network-chain`.
    network_chain_token: Option<String>,
    /// A P10 link accepted by one member (`set_p10_link`): its `p10_listen`, `[[p10_link]]` and password file.
    p10_link: Option<(String, P10LinkSection)>,
    /// Leaves rendered as gateway members (`set_gateway`).
    gateways: BTreeSet<String>,
    /// Gateway members `gw1..` linked to every hub, the P10 server they accept and the `[p10]` table
    /// (`set_gateways`).
    gateway_setup: Option<GatewaySetup>,
    /// `[sasl] backend = "p10"` on every ircd instead of the policy service (`set_sasl_p10`).
    sasl_p10: bool,
}

/// The gateway members of [`Topology::set_gateways`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GatewaySetup {
    /// How many: `gw1` to `gw<count>`, 1 to [`MAX_GATEWAYS`].
    pub count: u32,
    /// The P10 server every one of them accepts (only the one `p10.gateway` names takes it).
    pub link: P10LinkSection,
    /// The `[p10]` table of network.toml and of the signed configs naming the gateways.
    pub p10: ircu3_core::p10::P10Config,
}

impl GatewaySetup {
    /// `count` gateway members accepting `link`, with the `[p10]` table the harness uses: the mesh as [`P10_NAME`]
    /// with numeric [`P10_NUMERIC`], `gw1` the gateway, and `link.name` its only uplink and a uworld server.
    pub fn new(count: u32, link: P10LinkSection) -> GatewaySetup {
        let p10 = ircu3_core::p10::P10Config {
            name: P10_NAME.to_string(),
            numeric: ircu3_core::p10::ServerNumeric(P10_NUMERIC),
            description: P10_DESCRIPTION.to_string(),
            gateway: gateway_name(1),
            oper_class: TEST_OPER_CLASS.to_string(),
            uworld: vec![link.name.clone()],
            servers: Vec::new(),
            uplinks: vec![link.name.clone()],
            network_features: false,
            network_time: false,
        };
        GatewaySetup { count, link, p10 }
    }

    /// [`GatewaySetup::new`] for GNUWorld as `contrib/gnuworld-link` runs it: [`P10_SERVICES`] on [`P10_PORT`] from
    /// the private address ranges, in plaintext, with `password`. `[p10] network_features` stays off, matching a
    /// GNUWorld built as shipped (`NEW_IRCU_FEATURES` undefined); turn it on for one built with it.
    pub fn services(count: u32, password: &str) -> GatewaySetup {
        GatewaySetup::new(
            count,
            P10LinkSection {
                name: P10_SERVICES.to_string(),
                password: password.to_string(),
                accept_from: P10_ACCEPT_FROM.iter().map(|s| s.to_string()).collect(),
                port: P10_PORT,
            },
        )
    }
}

/// One P10 server a member accepts (`Topology::set_p10_link`, p10-border.md): rendered as `p10_listen =
/// "0.0.0.0:<port>"`, a plaintext `[[p10_link]]` accepting `name` from `accept_from`, and the link password in
/// [`P10_PASSWORD_FILE`]. Only the member the signed config names as the border uses it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct P10LinkSection {
    /// The P10 server's name (its `SERVER` line).
    pub name: String,
    pub password: String,
    /// IP masks the P10 server may connect from.
    pub accept_from: Vec<String>,
    /// The port of `p10_listen`.
    pub port: u16,
}

/// Where a member with a P10 link keeps the link password (owner-only).
pub const P10_PASSWORD_FILE: &str = "/etc/ircu3/p10.pass";

/// `[[p10_link]]` of `node.toml` (`crates/host/src/config/p10.rs`).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct P10LinkEntry {
    pub name: String,
    pub accept_from: Vec<String>,
    pub password_file: String,
    pub tls: bool,
    pub allow_plaintext: bool,
}

/// A file a member container gets under `/etc/ircu3/` besides its configs and certificate (`path` relative to it).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ExtraFile {
    pub path: String,
    pub mode: u32,
    pub data: Vec<u8>,
}

/// Rendered config files for a topology.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RenderedTopology {
    /// Contents of `/etc/ircu3/network.toml` of every member that is not a spare: the initial
    /// network, without spares and their links.
    pub network_toml: String,
    /// `network.toml` with every member, spares included: what a spare starts with (it knows the
    /// network it is going to join). Equals `network_toml` without spares.
    pub full_network_toml: String,
    /// Contents of `/etc/ircu3/node.toml`, keyed by member name.
    pub node_tomls: BTreeMap<String, String>,
    /// Names of the spares.
    pub spares: BTreeSet<String>,
    /// Members joining from a seed (`Topology::set_seed_join`): they get no `network.toml`.
    pub seed_joins: BTreeSet<String>,
    /// Files beyond the configs and certificates, by member (`Topology::set_p10_link`'s password file).
    pub extra_files: BTreeMap<String, Vec<ExtraFile>>,
    /// Gateway members (`Topology::set_gateway`): their entry of `node_tomls` is a `gateway.toml`.
    pub gateways: BTreeSet<String>,
}

impl RenderedTopology {
    /// The name of member `name`'s config file under `/etc/ircu3/`: `gateway.toml` for a gateway member, else
    /// `node.toml`.
    pub fn config_file_for(&self, name: &str) -> &'static str {
        if self.gateways.contains(name) {
            GATEWAY_CONFIG_FILE
        } else {
            NODE_CONFIG_FILE
        }
    }

    /// The `network.toml` member `name` gets: the full one for a spare, else the initial one.
    pub fn network_toml_for(&self, name: &str) -> &str {
        if self.spares.contains(name) {
            &self.full_network_toml
        } else {
            &self.network_toml
        }
    }
}

/// `network.toml` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkConfig {
    /// `[network]` table.
    pub network: NetworkSection,
    /// `[[member]]` entries.
    pub member: Vec<MemberEntry>,
    /// `[[link]]` entries.
    pub link: Vec<LinkEntry>,
    /// `[jupe]` table: the nick jupes `ircd network sign` puts into a signed config (rendered empty).
    #[serde(default)]
    pub jupe: JupeSection,
    /// `[[service]]` grants (`Topology::set_service`): read by `ircd network sign`, not at a node's start (a grant
    /// takes effect with the signed config carrying it). Rendered only when there is one.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub service: Vec<ServiceGrant>,
    /// `[registration]` table with the `[[registration.check]]` entries (`Topology::set_service_checks`): read by
    /// `ircd network sign`. Rendered only when there is one.
    #[serde(default, skip_serializing_if = "RegistrationSection::is_empty")]
    pub registration: RegistrationSection,
    /// `[p10]` table (`Topology::set_gateways`): read by `ircd network sign`, not at a node's start (the border opens
    /// with the signed config carrying it). Rendered only when there is one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p10: Option<ircu3_core::p10::P10Config>,
}

/// `[registration]` table of `network.toml`.
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct RegistrationSection {
    /// `[[registration.check]]` entries.
    #[serde(default)]
    pub check: Vec<RegCheck>,
}

impl RegistrationSection {
    fn is_empty(&self) -> bool {
        self.check.is_empty()
    }
}

/// `[jupe]` table of `network.toml` (IRCu's `Jupe { nick }` blocks, network-wide).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct JupeSection {
    /// Nicks no client may take.
    #[serde(default)]
    pub nick: Vec<String>,
}

/// `[network]` table of `network.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkSection {
    /// Network name.
    pub name: String,
    /// IRC case mapping.
    pub casemapping: String,
}

/// `[[member]]` entry of `network.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct MemberEntry {
    /// Member name.
    pub name: String,
    /// Server id.
    pub id: u32,
    /// Hub, leaf or service.
    pub role: MemberRole,
    /// Mesh address `<name>:7000` in the signed config, rendered only with
    /// [`Topology::set_signed_addresses`]; by default the dialling nodes' `[[peer]]` blocks carry it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
    /// SHA-256 of the member's certificate DER, 64 lowercase hex.
    pub cert_sha256: String,
    /// Majority vote weight; rendered only when it differs from the role default (1 hub, 0
    /// leaf).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub votes: Option<u16>,
    /// Public client address suggested to Hydra clients (`Topology::client_address`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_address: Option<String>,
}

/// `[[link]]` entry of `network.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LinkEntry {
    /// One endpoint's member name.
    pub a: String,
    /// The other endpoint's member name.
    pub b: String,
}

/// `node.toml` document.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeConfig {
    /// This server's name.
    pub server_name: String,
    /// This server's id.
    pub server_id: u32,
    /// Path of `network.toml`; `None` for a member joining from a seed.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_config: Option<String>,
    /// Mesh listen address.
    pub mesh_listen: String,
    /// Admin HTTP listen address; `None` disables the admin listener.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_listen: Option<String>,
    /// Admin API bearer token (ircd requires one for a non-loopback `admin_listen`;
    /// [`crate::admin_auth::admin_token`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub admin_token: Option<String>,
    /// The read-only token of `GET /network-chain` (only next to `admin_token`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_chain_token: Option<String>,
    /// TLS IRC client listen address; `None` disables it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_listen: Option<String>,
    /// Plaintext IRC client listen address (test-only); `None` disables it.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_listen_plain: Option<String>,
    /// Certificate path.
    pub cert: String,
    /// Private key path.
    pub key: String,
    /// Replay buffer capacity in events.
    pub replay_buffer_max_events: u64,
    /// Highest rules version this build supports.
    pub max_rules_version: u16,
    /// Ack timeout in milliseconds.
    pub ack_timeout_ms: u64,
    /// Heartbeat interval in milliseconds.
    pub heartbeat_interval_ms: u64,
    /// Reachability timeout in milliseconds.
    pub reachability_timeout_ms: u64,
    /// The pinned network admin key (64 hex digits); `None` leaves it unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_admin_key: Option<String>,
    /// Log every mesh frame (only `test-control` builds of ircd accept it); `None` leaves it
    /// unset.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub trace_frames: Option<bool>,
    /// IRCu's `CONNEXIT_NOTICES` (client connect/exit server notices); `None` keeps IRCu's default (off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub connexit_notices: Option<bool>,
    /// IRCu's `CONFIG_OPERCMDS` (global `GLINE`/`JUPE`, `OPMODE`, `CLEARMODE`); `None` keeps IRCu's default (off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub config_opercmds: Option<bool>,
    /// Client connections from one IPv4 address or IPv6 /64; `None` keeps ircd's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_clients_per_ip: Option<usize>,
    /// Client connections from one IPv6 /48; `None` keeps ircd's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_clients_per_48: Option<usize>,
    /// Client TLS handshakes in progress from one address; `None` keeps ircd's default.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub max_handshakes_per_ip: Option<usize>,
    /// Client flood protection (`[flood]`); `None` keeps IRCu's defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub flood: Option<FloodSection>,
    /// IRCu's IP registry (`[ipcheck]`); `None` keeps IRCu's defaults.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ipcheck: Option<IpCheckSection>,
    /// DNS and ident lookups (`[lookup]`); `None` keeps IRCu's defaults (both on).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lookup: Option<LookupSection>,
    /// The policy service as the SASL backend (`[policy]`); without it SASL is not offered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub policy: Option<PolicySection>,
    /// The SASL backend when it is not the policy service (`[sasl]`, `Topology::set_sasl_p10`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub sasl: Option<SaslSection>,
    /// Operators (`[[oper]]`).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub oper: Vec<OperEntry>,
    /// Head-in-sand (`[his]`); `None` keeps IRCu's defaults (servers hidden).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub his: Option<HisEntry>,
    /// Hot reload (`[upgrade]`); `None` keeps ircd's defaults (on for Linux, refusing kernels < 6.14).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub upgrade: Option<UpgradeSection>,
    /// Session resumption (`[resume]`); `None` keeps ircd's default (off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub resume: Option<ResumeSection>,
    /// Test-only switches (`[test]`, `test-control` builds only); `None` leaves them off.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub test: Option<TestSection>,
    /// The members this node dials (`[[peer]]`, [`Topology::peers`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub peer: Vec<PeerEntry>,
    /// The seeds of a member joining from a seed (`[[seed]]`, [`Topology::set_seed_join`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seed: Vec<SeedEntry>,
    /// Where P10 servers connect to ([`Topology::set_p10_link`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub p10_listen: Option<String>,
    /// The P10 link the member accepts ([`Topology::set_p10_link`]).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub p10_link: Vec<P10LinkEntry>,
    /// Extra client listeners (`[[port]]`): WebSocket ports on the leaves under `IRCU3_WS_PORTS=1`.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub port: Vec<PortEntry>,
}

impl NodeConfig {
    /// Drops what `ircu3-gateway` refuses: client listeners and limits, the SASL backend, operators, lookups, flood and
    /// IP registry settings, session resumption and their notices. A gateway takes no clients.
    pub fn strip_client_settings(&mut self) {
        self.client_listen = None;
        self.client_listen_plain = None;
        self.connexit_notices = None;
        self.config_opercmds = None;
        self.max_clients_per_ip = None;
        self.max_clients_per_48 = None;
        self.max_handshakes_per_ip = None;
        self.flood = None;
        self.ipcheck = None;
        self.lookup = None;
        self.policy = None;
        self.sasl = None;
        self.oper = Vec::new();
        self.resume = None;
        self.port = Vec::new();
        if let Some(upgrade) = &mut self.upgrade
            && upgrade.binary.as_deref() == Some(IMAGE_IRCD_NEXT)
        {
            upgrade.binary = Some(IMAGE_GATEWAY_NEXT.to_string());
        }
    }
}

/// `[sasl]` table of `node.toml`: the SASL backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SaslSection {
    /// `policy`, `service` or `p10`.
    pub backend: String,
}

/// `[[port]]` entry of `node.toml`: an extra client listener.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PortEntry {
    pub address: String,
    #[serde(default)]
    pub tls: bool,
    #[serde(default)]
    pub websocket: bool,
}

/// Env var: `1` adds a WebSocket listener over TLS (`WSS_PORT`) and a plain one (`WS_PORT`) on every leaf.
pub const WS_PORTS_ENV: &str = "IRCU3_WS_PORTS";
/// Container port of the WebSocket-over-TLS listener under `IRCU3_WS_PORTS=1`.
pub const WSS_PORT: u16 = 6443;
/// Container port of the plain WebSocket listener under `IRCU3_WS_PORTS=1`.
pub const WS_PORT: u16 = 6080;

/// Whether `IRCU3_WS_PORTS=1` is set.
pub fn ws_ports_enabled() -> bool {
    std::env::var(WS_PORTS_ENV).is_ok_and(|v| v == "1")
}

fn ws_port_entries(role: Role) -> Vec<PortEntry> {
    if role != Role::Leaf || !ws_ports_enabled() {
        return Vec::new();
    }
    vec![
        PortEntry {
            address: format!("0.0.0.0:{WSS_PORT}"),
            tls: true,
            websocket: true,
        },
        PortEntry {
            address: format!("0.0.0.0:{WS_PORT}"),
            tls: false,
            websocket: true,
        },
    ]
}

/// `[[seed]]` entry of `node.toml`: a member to fetch the signed network config from.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct SeedEntry {
    /// `<name>:7000`.
    pub address: String,
}

/// `[[peer]]` entry of `node.toml`: a member this node dials.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PeerEntry {
    /// Member name.
    pub name: String,
    /// `<name>:7000`, unless the signed config carries the member's address ([`Topology::set_signed_addresses`]).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<String>,
}

/// `[resume]` table of `node.toml` (resume.md).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct ResumeSection {
    pub enabled: bool,
    /// Offer it on TLS connections only.
    pub tls_only: bool,
    /// Seconds a lost connection's session is held.
    pub hold_secs: u64,
    /// Seconds `BRB` holds a session.
    pub brb_secs: u64,
}

impl ResumeSection {
    /// Resume on for test networks: plaintext connections too (the test clients' default port), 30 s holds.
    pub fn test() -> ResumeSection {
        ResumeSection {
            enabled: true,
            tls_only: false,
            hold_secs: 30,
            brb_secs: 30,
        }
    }

    /// The server settings it renders to.
    pub fn config(self) -> ircu3_irc::config::ResumeConfig {
        ircu3_irc::config::ResumeConfig {
            enabled: self.enabled,
            tls_only: self.tls_only,
            hold_secs: self.hold_secs,
            brb_secs: self.brb_secs,
            ..ircu3_irc::config::ResumeConfig::default()
        }
    }
}

/// `[test]` table of `node.toml` (only `test-control` builds of ircd accept a switch turned on).
#[derive(Debug, Clone, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct TestSection {
    /// Lets `max_rules_version` name unreleased rules (`Topology::set_unreleased_rules`).
    #[serde(default)]
    pub allow_unreleased_rules: bool,
    /// Time checkpoints every this many ms (`Topology::set_checkpoints`); `None`: ircd's default (10 min).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_interval_ms: Option<u64>,
    /// A checkpoint once the log and archive hold this many events; `None`: ircd's default (50 000).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub checkpoint_max_events: Option<u64>,
    /// A soft split ends this long after its `Partition` (`Topology::set_netsplit_delay`); `None`: the stage 2 timer.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub netsplit_delay_ms: Option<u64>,
}

/// Test-only checkpoint knobs (`[test] checkpoint_interval_ms`/`checkpoint_max_events`, `test-control` builds of ircd
/// only), so a scenario can make growth checkpoints frequent on both backends.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct Checkpoints {
    pub interval_ms: Option<u64>,
    pub max_events: Option<u64>,
}

impl Checkpoints {
    /// From the environment: `IRCU3_CHECKPOINT_MS` (or the older sim-only name `IRCU3_SIM_CHECKPOINT_MS`) and
    /// `IRCU3_CHECKPOINT_MAX_EVENTS`; unset or unparsable keys stay `None`.
    pub fn from_env() -> Checkpoints {
        let var = |k: &str| std::env::var(k).ok().and_then(|v| v.trim().parse().ok());
        Checkpoints {
            interval_ms: var("IRCU3_CHECKPOINT_MS").or_else(|| var("IRCU3_SIM_CHECKPOINT_MS")),
            max_events: var("IRCU3_CHECKPOINT_MAX_EVENTS"),
        }
    }

    fn is_set(self) -> bool {
        self.interval_ms.is_some() || self.max_events.is_some()
    }
}

/// `[upgrade]` table of `node.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeSection {
    /// The binary a hot reload starts (absolute path); `None`: the running one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub binary: Option<String>,
    /// Run kTLS (upgrades on) on a kernel without kTLS rekey (< 6.14); `None` refuses such kernels.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub allow_old_kernel: Option<bool>,
}

/// The ircd binary of the Docker image, the one the entrypoint starts.
pub const IMAGE_IRCD: &str = "/usr/local/bin/ircd";
/// The image's second build of the same code, with another build id (`docker/Dockerfile`).
pub const IMAGE_IRCD_NEXT: &str = "/usr/local/bin/ircd-next";
/// The gateway binary of the Docker image, which the entrypoint starts when the container has a `gateway.toml`.
pub const IMAGE_GATEWAY: &str = "/usr/local/bin/ircu3-gateway";
/// The image's second build of the gateway, with another build id.
pub const IMAGE_GATEWAY_NEXT: &str = "/usr/local/bin/ircu3-gateway-next";

/// The config file of an ircd member, under `/etc/ircu3/`.
pub const NODE_CONFIG_FILE: &str = "node.toml";
/// The config file of a gateway member (`ircu3-gateway`), under `/etc/ircu3/`.
pub const GATEWAY_CONFIG_FILE: &str = "gateway.toml";

/// The `[upgrade]` table of every test node: upgrades stay on (every TLS connection runs on kTLS), and the
/// Docker VMs and CI runners (Linux 6.8 to 6.11) are allowed although they cannot rekey (a peer's TLS 1.3
/// KeyUpdate closes that connection; test clients never send one). A hot reload starts [`IMAGE_IRCD_NEXT`]
/// while the entrypoint starts [`IMAGE_IRCD`], so a node's first upgrade changes binaries; the Docker backend
/// rewrites `binary` before every upgrade so that each one switches (`Network::upgrade_start`).
pub fn test_upgrade_section() -> UpgradeSection {
    UpgradeSection {
        binary: Some(IMAGE_IRCD_NEXT.to_string()),
        allow_old_kernel: Some(true),
    }
}

/// `[his]` of `node.toml`: the head-in-sand flags. Test networks render them all `false` ([`HisEntry::OFF`]) so MAP,
/// LINKS, WHO and WHOIS show the mesh's servers.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct HisEntry {
    pub whois_servername: bool,
    pub who_servername: bool,
    pub who_hopcount: bool,
    pub map: bool,
    pub links: bool,
    pub whois_idletime: bool,
    pub remote: bool,
}

impl HisEntry {
    /// Nothing hidden.
    pub const OFF: HisEntry = HisEntry {
        whois_servername: false,
        who_servername: false,
        who_hopcount: false,
        map: false,
        links: false,
        whois_idletime: false,
        remote: false,
    };
}

/// `[flood]` table of `node.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct FloodSection {
    /// IRCu's per-command input lag; `None` keeps it on.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_throttle: Option<bool>,
}

/// The `[flood]` table of every test node: scripted clients send many lines at one instant and
/// wait seconds at most for the answers, so IRCu's input lag is off (the receive-queue limits
/// stay; the flood limits are tested in the irc crate).
pub fn test_flood_section() -> FloodSection {
    FloodSection {
        client_throttle: Some(false),
    }
}

/// `[ipcheck]` table of `node.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct IpCheckSection {
    /// Addresses never throttled.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub except: Vec<String>,
}

/// `max_clients_per_ip` and `max_clients_per_48` of every test node: every test client connects from the test
/// host's address.
pub const TEST_MAX_CLIENTS_PER_ADDRESS: usize = 4096;
/// `max_handshakes_per_ip` of every test node.
pub const TEST_MAX_HANDSHAKES_PER_ADDRESS: usize = 64;

/// The `[ipcheck]` table of every test node: every test client connects from the test host's
/// address, so IRCu's reconnect throttling exempts all addresses.
pub fn test_ipcheck_section() -> IpCheckSection {
    IpCheckSection {
        except: vec!["0.0.0.0/0".to_string(), "::/0".to_string()],
    }
}

/// `[lookup]` table of `node.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct LookupSection {
    pub dns: bool,
    pub ident: bool,
}

/// The `[lookup]` table of every test node: containers have no PTR records and run no identd, so DNS and ident
/// would only make every registration wait out IRCu's 9 s timeout.
pub fn test_lookup_section() -> LookupSection {
    LookupSection {
        dns: false,
        ident: false,
    }
}

/// The network alias of the harness's policy service (`policyd`) in a Docker test network.
pub const POLICYD_HOST: &str = "policyd";

/// `[policy]` table of `node.toml`: the policy service as the SASL backend.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct PolicySection {
    /// Base URLs, e.g. `https://policyd:8443/irc`.
    pub endpoints: Vec<String>,
    /// SHA-256 of the service's certificate (64 hex digits).
    pub server_cert_sha256: String,
}

impl PolicySection {
    /// The harness's policyd at [`POLICYD_HOST`], whose certificate has SHA-256 `pin`.
    pub fn policyd(pin: &str) -> PolicySection {
        PolicySection {
            endpoints: vec![format!(
                "https://{POLICYD_HOST}:{}{}",
                crate::policyd::POLICYD_PORT,
                crate::policyd::BASE_PATH
            )],
            server_cert_sha256: pin.to_string(),
        }
    }
}

/// `[[oper]]` entry of `node.toml`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct OperEntry {
    pub name: String,
    /// argon2id PHC string of the password.
    pub password_hash: String,
    /// `user@host` masks.
    pub hosts: Vec<String>,
    /// The operator class granted.
    pub class: String,
}

/// The `[[oper]]` entry for [`TEST_OPER`] (any host), hashed once per process.
pub fn test_oper_entries() -> Vec<OperEntry> {
    static ENTRIES: OnceLock<Vec<OperEntry>> = OnceLock::new();
    ENTRIES
        .get_or_init(|| {
            let (name, password) = TEST_OPER;
            vec![OperEntry {
                name: name.to_string(),
                password_hash: test_password_hash(&format!("oper-{name}"), password),
                hosts: vec!["*@*".to_string()],
                class: TEST_OPER_CLASS.to_string(),
            }]
        })
        .clone()
}

/// argon2id parameters of the test password hashes: the minimum memory (8 KiB) and one pass, so
/// rendering and every `OPER` check stay fast. Never use them for real passwords.
const TEST_HASH_M_COST: u32 = 8;
const TEST_HASH_T_COST: u32 = 1;

/// The argon2id PHC string of `password` with the cheap test parameters and a fixed salt
/// derived from `name` (deterministic, so rendered configs are stable).
fn test_password_hash(name: &str, password: &str) -> String {
    let params = Params::new(TEST_HASH_M_COST, TEST_HASH_T_COST, 1, None).expect("valid params");
    Argon2::new(Algorithm::Argon2id, Version::V0x13, params)
        .hash_password_with_salt(password.as_bytes(), format!("ircu3-test-{name}").as_bytes())
        .expect("argon2id hash")
        .to_string()
}

impl Topology {
    /// 3 fully meshed hubs + 2 leaves, each linked to 2 hubs.
    pub fn quick() -> Self {
        Self::custom(3, 2, 2).expect("quick topology is valid")
    }

    /// 5 fully meshed hubs + 10 leaves, each linked to 3 hubs.
    pub fn full() -> Self {
        Self::custom(5, 10, 3).expect("full topology is valid")
    }

    /// `hubs` fully meshed hubs + `leaves` leaves, each linked to `uplinks` hubs.
    ///
    /// Fails if there are no hubs, more than 99 hubs or 899 leaves, more uplinks
    /// than hubs, or leaves with zero uplinks.
    pub fn custom(hubs: u32, leaves: u32, uplinks: u32) -> anyhow::Result<Self> {
        ensure!(hubs >= 1, "topology needs at least one hub");
        ensure!(
            hubs <= MAX_HUB_ID,
            "topology has {hubs} hubs but hub ids only go up to {MAX_HUB_ID}"
        );
        ensure!(
            leaves <= MAX_LEAF_ID - LEAF_ID_BASE,
            "topology has {leaves} leaves but leaf ids only go up to {MAX_LEAF_ID}"
        );
        ensure!(
            uplinks <= hubs,
            "uplinks ({uplinks}) must not exceed hubs ({hubs}): a leaf cannot link to the same hub twice"
        );
        ensure!(
            leaves == 0 || uplinks >= 1,
            "uplinks must be at least 1 when there are leaves, or leaves would be isolated"
        );
        Ok(Self {
            hubs,
            leaves,
            uplinks,
            overrides: BTreeMap::new(),
            votes: BTreeMap::new(),
            no_plaintext: BTreeSet::new(),
            spares: BTreeSet::new(),
            admin_key: None,
            tap: None,
            service: None,
            service_checks: Vec::new(),
            unreleased_rules: None,
            checkpoints: Checkpoints::default(),
            netsplit_delay_ms: None,
            resume: None,
            signed_addresses: false,
            seed_joins: BTreeSet::new(),
            client_addresses: BTreeMap::new(),
            his: Some(HisEntry::OFF),
            policy: None,
            network_chain_token: None,
            p10_link: None,
            gateways: BTreeSet::new(),
            gateway_setup: None,
            sasl_p10: false,
        })
    }

    /// Makes the leaf called `name` a gateway member (or a plain leaf again): `network.toml` and signed configs give
    /// it role `gateway`, no `address` and no `client_address`. A leaf links to hubs only, as a gateway must. It runs
    /// `ircu3-gateway` on `gateway.toml` ([`GATEWAY_CONFIG_FILE`]), rendered without client-facing settings: it takes
    /// no clients, and hosts the P10 border of a signed config naming it `p10.gateway`.
    pub fn set_gateway(&mut self, name: &str, on: bool) -> anyhow::Result<()> {
        ensure!(
            self.members()
                .iter()
                .any(|m| m.name == name && m.role == Role::Leaf && m.name != TAP_NAME),
            "cannot make {name:?} a gateway: not a leaf of this topology"
        );
        if on {
            self.gateways.insert(name.to_string());
        } else {
            self.gateways.remove(name);
        }
        Ok(())
    }

    /// `name` is a gateway member (`set_gateway` or `set_gateways`).
    pub fn is_gateway(&self, name: &str) -> bool {
        self.gateways.contains(name) || self.gateway_members().iter().any(|g| g == name)
    }

    /// Adds `setup.count` gateway members (`None`: none), as a P10 gateway runs in production: `gw1`, `gw2`, … with
    /// ids [`GATEWAY_ID_BASE`]` + n`, role `gateway`, zero votes, no `address` and no `client_address`, each linked to
    /// every hub and dialling them. Each runs `ircu3-gateway` on a `gateway.toml` that accepts `setup.link` on
    /// `p10_listen` (password in [`P10_PASSWORD_FILE`]), and `setup.p10` is the `[p10]` table of network.toml and of
    /// every signed config [`crate::netconfig::NetworkAdmin`] builds with a gateway member: the first gateway carries
    /// the link, the others are standbys. Fails on a count of 0 or above [`MAX_GATEWAYS`], or on a `[p10]` table that
    /// names no gateway member of the setup.
    pub fn set_gateways(&mut self, setup: Option<GatewaySetup>) -> anyhow::Result<()> {
        if let Some(s) = &setup {
            ensure!(
                (1..=MAX_GATEWAYS).contains(&s.count),
                "gateway members: {} is not in 1..={MAX_GATEWAYS}",
                s.count
            );
            ensure!(
                (1..=s.count).any(|n| gateway_name(n) == s.p10.gateway),
                "p10 gateway {:?} is not one of the gateway members gw1..gw{}",
                s.p10.gateway,
                s.count
            );
        }
        self.gateway_setup = setup;
        Ok(())
    }

    /// The gateway members of [`set_gateways`](Self::set_gateways), and what they run.
    pub fn gateway_setup(&self) -> Option<&GatewaySetup> {
        self.gateway_setup.as_ref()
    }

    /// The names of the gateway members of [`set_gateways`](Self::set_gateways), `gw1` first.
    pub fn gateway_members(&self) -> Vec<String> {
        let count = self.gateway_setup.as_ref().map_or(0, |s| s.count);
        (1..=count).map(gateway_name).collect()
    }

    /// The `[p10]` table of [`set_gateways`](Self::set_gateways), if any.
    pub fn p10(&self) -> Option<&ircu3_core::p10::P10Config> {
        self.gateway_setup.as_ref().map(|s| &s.p10)
    }

    /// The `p10_listen` port of member `name`, if it accepts a P10 link (`set_gateways` or `set_p10_link`).
    pub fn p10_port(&self, name: &str) -> Option<u16> {
        self.p10_link_of(name).map(|l| l.port)
    }

    /// The P10 link member `name` accepts, if any.
    fn p10_link_of(&self, name: &str) -> Option<&P10LinkSection> {
        if let Some((member, link)) = &self.p10_link
            && member == name
        {
            return Some(link);
        }
        self.gateway_setup
            .as_ref()
            .filter(|_| self.gateway_members().iter().any(|g| g == name))
            .map(|s| &s.link)
    }

    /// Every ircd relays SASL to the P10 services through the gateway (`[sasl] backend = "p10"`, operating.md
    /// "Choosing the SASL backend") instead of using the policy service: `[policy]` is then not rendered.
    pub fn set_sasl_p10(&mut self, on: bool) {
        self.sasl_p10 = on;
    }

    pub fn sasl_p10(&self) -> bool {
        self.sasl_p10
    }

    /// The `network.toml` role of member `m`.
    fn member_role(&self, m: &Member) -> MemberRole {
        if self.is_gateway(&m.name) {
            MemberRole::Gateway
        } else {
            m.role.into()
        }
    }

    /// Makes the member called `name` a spare (or a regular member again): it has a
    /// certificate, a `node.toml` and (in Docker) a container, but it is not part of the initial
    /// network. The other members' `network.toml` leaves it and its links out; its own lists
    /// every member. Backends do not start spares; a spare joins once a signed network config
    /// adds it and it is started with `Network::restart`.
    pub fn set_spare(&mut self, name: &str, spare: bool) -> anyhow::Result<()> {
        if !self.members().iter().any(|m| m.name == name) {
            bail!("cannot make {name:?} a spare: not a member of this topology");
        }
        if spare {
            self.spares.insert(name.to_string());
        } else {
            self.spares.remove(name);
        }
        Ok(())
    }

    /// Makes the member called `name` join from a seed (docs/design/seed-bootstrap.md), or not: its `node.toml` has
    /// no `network_config` but a `[[seed]]` per link neighbour (`<hub>:7000`), it gets no `network.toml`, it dials
    /// its neighbours itself (its verified seeds), and no other member lists it as a `[[peer]]`. Meant for a spare:
    /// it can only start once a signed config lists it.
    pub fn set_seed_join(&mut self, name: &str, on: bool) -> anyhow::Result<()> {
        if !self.members().iter().any(|m| m.name == name) {
            bail!("cannot make {name:?} join from a seed: not a member of this topology");
        }
        if on {
            self.seed_joins.insert(name.to_string());
        } else {
            self.seed_joins.remove(name);
        }
        Ok(())
    }

    pub fn is_seed_join(&self, name: &str) -> bool {
        self.seed_joins.contains(name)
    }

    pub fn is_spare(&self, name: &str) -> bool {
        self.spares.contains(name)
    }

    /// The spares, sorted.
    pub fn spares(&self) -> Vec<String> {
        self.spares.iter().cloned().collect()
    }

    /// Whether `name` is the tap (`set_tap`): a member of the initial network whose container
    /// is created but left idle until `just s2s-tap` starts it, so that the viewer sees its whole
    /// join.
    pub fn is_idle(&self, name: &str) -> bool {
        self.tap.is_some() && name == TAP_NAME
    }

    /// Whether backends start `name` with the network: neither a spare nor idle.
    pub fn starts_at_boot(&self, name: &str) -> bool {
        !self.is_spare(name) && !self.is_idle(name)
    }

    /// Members created but not started with the network (spares and the idle tap), sorted.
    pub fn not_started(&self) -> Vec<String> {
        let mut names: Vec<String> = self
            .members()
            .into_iter()
            .map(|m| m.name)
            .filter(|n| !self.starts_at_boot(n))
            .collect();
        names.sort();
        names
    }

    /// Members of the initial network: every member but the spares, in `members` order.
    pub fn initial_members(&self) -> Vec<Member> {
        self.members()
            .into_iter()
            .filter(|m| !self.is_spare(&m.name))
            .collect()
    }

    /// Links of the initial network: `links` without those of spares.
    pub fn initial_links(&self) -> Vec<(String, String)> {
        self.links()
            .into_iter()
            .filter(|(a, b)| !self.is_spare(a) && !self.is_spare(b))
            .collect()
    }

    /// Adds (`Some(hub)`) or removes (`None`) the tap member [`TAP_NAME`]: a leaf with id
    /// [`TAP_ID`] and no votes, linked only to `hub`, whose `node.toml` has `trace_frames = true`.
    /// It is a normal member (it acks and pings like any peer), there to watch the mesh traffic
    /// of `hub`, but idle ([`is_idle`](Self::is_idle)): backends do not start it. Fails unless
    /// `hub` is a hub of this topology that is not a spare.
    pub fn set_tap(&mut self, hub: Option<&str>) -> anyhow::Result<()> {
        if let Some(hub) = hub {
            let is_hub = self
                .members()
                .iter()
                .any(|m| m.name == hub && m.role == Role::Hub && m.name != TAP_NAME);
            ensure!(
                is_hub && !self.is_spare(hub),
                "the tap needs a hub of this topology to link to, not {hub:?}"
            );
        }
        self.tap = hub.map(str::to_string);
        Ok(())
    }

    /// The hub the tap member links to, if there is one.
    pub fn tap(&self) -> Option<&str> {
        self.tap.as_deref()
    }

    /// Adds (`Some(grant)`) or removes (`None`) the external service member named `grant.member`: role `service`, id
    /// [`SERVICE_ID`], no votes and no addresses, linked to every hub, with `grant` as its `[[service]]` in
    /// network.toml and in signed configs naming it (`crate::netconfig::NetworkAdmin`). It has a certificate
    /// ([`certified_members`](Self::certified_members)) but is no ircd: it is not in [`members`](Self::members), gets
    /// no node.toml or container, and no member dials it (it dials the hubs). Fails on a name that is not a host
    /// name or that a member has, or on a grant `NetConfig::check` refuses.
    pub fn set_service(&mut self, grant: Option<ServiceGrant>) -> anyhow::Result<()> {
        if let Some(g) = &grant {
            let name = g.member.as_str();
            ensure!(
                !name.is_empty()
                    && name.parse::<std::net::IpAddr>().is_err()
                    && name
                        .chars()
                        .all(|c| c.is_ascii_alphanumeric() || c == '.' || c == '-'),
                "service member name {name:?} is not a host name"
            );
            ensure!(
                !self.members().iter().any(|m| m.name == name),
                "service member name {name:?} is already a member of this topology"
            );
            g.check()
                .map_err(|e| anyhow::anyhow!("service grant for {name:?}: {e}"))?;
        }
        if grant.is_none() {
            self.service_checks.clear();
        }
        self.service = grant;
        Ok(())
    }

    /// Sets the registration checks of network.toml (`[[registration.check]]`) and of signed configs naming the
    /// service member (`crate::netconfig::NetworkAdmin`), e.g. from [`service_checks`]. Fails without a service member
    /// or on checks `regcheck::check_all` refuses. Removing the service member removes them.
    pub fn set_service_checks(&mut self, checks: Vec<RegCheck>) -> anyhow::Result<()> {
        ensure!(
            checks.is_empty() || self.service.is_some(),
            "registration checks for a service member need one"
        );
        ircu3_core::regcheck::check_all(&checks)
            .map_err(|e| anyhow::anyhow!("registration checks: {e}"))?;
        self.service_checks = checks;
        Ok(())
    }

    /// The registration checks sent to the service member (`set_service_checks`).
    pub fn service_checks(&self) -> &[RegCheck] {
        &self.service_checks
    }

    /// The external service member's grant, if there is one (`set_service`).
    pub fn service(&self) -> Option<&ServiceGrant> {
        self.service.as_ref()
    }

    /// The external service member's name (`set_service`), if there is one; its id is [`SERVICE_ID`].
    pub fn service_name(&self) -> Option<&str> {
        self.service.as_ref().map(|g| g.member.as_str())
    }

    /// The service member's links `(hub, service)`, one per hub in id order; empty without one.
    pub fn service_links(&self) -> Vec<(String, String)> {
        let Some(g) = &self.service else {
            return Vec::new();
        };
        (1..=self.hubs)
            .map(|id| (hub_name(id), g.member.clone()))
            .collect()
    }

    /// The name of every member that needs a certificate: [`members`](Self::members), then the service member.
    pub fn certified_names(&self) -> Vec<String> {
        self.members()
            .into_iter()
            .map(|m| m.name)
            .chain(self.service_name().map(str::to_string))
            .collect()
    }

    /// Runs every member with rules up to `version`: each `node.toml` gets `max_rules_version = version` unless a
    /// node's overrides name another, and, for a version this build does not release (above
    /// `rules::SUPPORTED_MAX_RULES`, e.g. `rules::UNRELEASED_MAX_RULES`), `[test] allow_unreleased_rules = true` (only
    /// `test-control` builds of ircd accept it). `None` renders neither.
    pub fn set_unreleased_rules(&mut self, version: Option<u16>) {
        self.unreleased_rules = version;
    }

    pub fn unreleased_rules(&self) -> Option<u16> {
        self.unreleased_rules
    }

    /// The `[his]` table of every member: [`HisEntry::OFF`] by default (test networks show their servers); `None`
    /// renders no table, so ircd runs IRCu's head-in-sand defaults (MAP and LINKS hidden from non-operators, server
    /// names hidden in WHOIS and WHO, …), as the interactive `irc_up` network does.
    pub fn set_his(&mut self, his: Option<HisEntry>) {
        self.his = his;
    }

    /// Every member uses `policy` (the harness's policyd, or cservice-api) as its SASL backend: `[policy]` is rendered.
    /// `None` (the default) renders no SASL backend: ircd then offers no `sasl` capability, as ircu2 without its SASL
    /// server. Docker clusters always set one.
    pub fn set_policy(&mut self, policy: Option<PolicySection>) {
        self.policy = policy;
    }

    /// Every member's `network_chain_token` (ircd: the token that reaches `GET /network-chain` and nothing else).
    /// `None` (the default) renders none. With cservice-api as the policy service, a token makes it take its member
    /// pins from the signed network config chain it fetches with it (`crate::csapi`).
    pub fn set_network_chain_token(&mut self, token: Option<String>) {
        self.network_chain_token = token;
    }

    pub fn network_chain_token(&self) -> Option<&str> {
        self.network_chain_token.as_deref()
    }

    /// Member `member` accepts the P10 server `link` describes (`None`: no member does). The signed config still has
    /// to name the member the border (its `p10` table) before it takes the link. Only a gateway member
    /// ([`Topology::set_gateway`]) runs P10 links: rendering fails for another member.
    pub fn set_p10_link(&mut self, link: Option<(&str, P10LinkSection)>) -> anyhow::Result<()> {
        if let Some((member, _)) = &link
            && !self.members().iter().any(|m| m.name == *member)
        {
            bail!("cannot give {member:?} a P10 link: not a member of this topology");
        }
        self.p10_link = link.map(|(m, s)| (m.to_string(), s));
        Ok(())
    }

    /// The topology's rules are above what this build releases: `node.toml` needs `[test] allow_unreleased_rules`.
    fn allow_unreleased(&self) -> bool {
        self.unreleased_rules
            .is_some_and(|v| v > ircu3_core::rules::SUPPORTED_MAX_RULES)
    }

    /// Renders the checkpoint knobs into every `node.toml`'s `[test]` table (only `test-control` builds of ircd accept
    /// them); the sim parses the same keys. `Checkpoints::default()` renders neither.
    pub fn set_checkpoints(&mut self, checkpoints: Checkpoints) {
        self.checkpoints = checkpoints;
    }

    pub fn checkpoints(&self) -> Checkpoints {
        self.checkpoints
    }

    /// Renders `[test] netsplit_delay_ms` into every `node.toml` (only `test-control` builds of ircd accept it): a soft
    /// split ends `ms` after its `Partition` (0: at once) instead of after twice `ping_freq`, so scenarios that check
    /// what clients see of a netsplit need not wait for the stage 2 timer. `None` renders nothing.
    pub fn set_netsplit_delay(&mut self, ms: Option<u64>) {
        self.netsplit_delay_ms = ms;
    }

    /// Renders `[resume]` (session resumption, resume.md) into every `node.toml`; `None` leaves
    /// ircd's default (off).
    pub fn set_resume(&mut self, resume: Option<ResumeSection>) {
        self.resume = resume;
    }

    pub fn resume(&self) -> Option<ResumeSection> {
        self.resume
    }

    /// Where dial addresses live. Off (the default): network.toml and signed configs carry no member address, and
    /// each dialling node's `[[peer]]` names it (`<name>:7000`), so a leaf learns no hub address. On: every member's
    /// address is in network.toml (and signed configs), visible to every node, and `[[peer]]` names only the member.
    pub fn set_signed_addresses(&mut self, on: bool) {
        self.signed_addresses = on;
    }

    pub fn signed_addresses(&self) -> bool {
        self.signed_addresses
    }

    /// The mesh address of member `name`.
    fn mesh_address(name: &str) -> String {
        format!("{name}:{MESH_PORT}")
    }

    /// The public client addresses (`NetMember::client_address`, hydra.md "HYDRA SERVERS advice") rendered into
    /// network.toml and signed configs, by member name: what a Hydra primary's `HYDRA SERVERS` advice lists. The Docker
    /// backend sets the host's published TLS ports when ports are fixed (`IRCU3_PORT_BASE`); a member not named here
    /// gets `<name>:6697`, its TLS client port inside the test network (the sim's equivalent).
    pub fn set_client_addresses(&mut self, addresses: BTreeMap<String, String>) {
        self.client_addresses = addresses;
    }

    /// The client address rendered for member `name`.
    pub fn client_address(&self, name: &str) -> String {
        self.client_addresses
            .get(name)
            .cloned()
            .unwrap_or_else(|| format!("{name}:{CLIENT_TLS_PORT}"))
    }

    /// The members `name` dials (its `[[peer]]` list): as ircd always did, the lower id of each link dials, so a
    /// hub lists the hubs and leaves with higher ids and a leaf lists nobody; a gateway member lists its hubs (it has
    /// no address to be dialled at). Spares included (a peer that is not
    /// yet a member is dialled once a signed config adds it). A member joining from a seed (`set_seed_join`) dials
    /// every neighbour instead and is dialled by nobody. In `links` order.
    pub fn peers(&self, name: &str) -> Vec<String> {
        let ids: BTreeMap<String, u32> =
            self.members().into_iter().map(|m| (m.name, m.id)).collect();
        let id = |n: &str| ids.get(n).copied().unwrap_or(u32::MAX);
        self.links()
            .into_iter()
            .filter_map(|(a, b)| {
                // A gateway member dials its hubs (it has no address); otherwise the lower id dials.
                let (lo, hi) = match (self.is_gateway(&a), self.is_gateway(&b)) {
                    (true, false) => (a, b),
                    (false, true) => (b, a),
                    _ if id(&a) < id(&b) => (a, b),
                    _ => (b, a),
                };
                if self.is_seed_join(name) {
                    return if lo == name {
                        Some(hi)
                    } else {
                        (hi == name).then_some(lo)
                    };
                }
                (lo == name && !self.is_seed_join(&hi)).then_some(hi)
            })
            .collect()
    }

    /// Every `(dialler, peer)` pair of the `[[peer]]` lists, in `members` order: the dial set backends follow.
    pub fn dial_pairs(&self) -> Vec<(String, String)> {
        self.members()
            .into_iter()
            .flat_map(|m| {
                self.peers(&m.name)
                    .into_iter()
                    .map(move |p| (m.name.clone(), p))
            })
            .collect()
    }

    /// Sets the network admin public key rendered into every `node.toml` as
    /// `network_admin_key` (the key a first signed network config must carry).
    pub fn set_admin_key(&mut self, key: Option<[u8; 32]>) {
        self.admin_key = key;
    }

    pub fn admin_key(&self) -> Option<[u8; 32]> {
        self.admin_key
    }

    /// The network of the members named in `keep` (and the links between two of them), as the
    /// node sees it, with `fingerprints[name]` as each member's `cert_sha256`. The source of
    /// signed network configs (`crate::netconfig`). Fails on a name that is not a member or has
    /// no fingerprint.
    pub fn member_network(
        &self,
        keep: &BTreeSet<String>,
        fingerprints: &BTreeMap<String, String>,
    ) -> anyhow::Result<ircu3_node::config::NetworkConfig> {
        use ircu3_node::config as node;
        let members = self.members();
        let names = self.certified_names();
        for name in keep {
            ensure!(
                names.contains(name),
                "{name:?} is not a member of this topology"
            );
        }
        let mut out = Vec::new();
        for m in members.iter().filter(|m| keep.contains(&m.name)) {
            let cert = fingerprints
                .get(&m.name)
                .with_context(|| format!("no certificate fingerprint for {:?}", m.name))?;
            let gateway = self.is_gateway(&m.name);
            out.push(node::Member {
                name: m.name.clone(),
                id: ircu3_core::ids::ServerId(m.id),
                role: match self.member_role(m) {
                    MemberRole::Hub => node::Role::Hub,
                    MemberRole::Leaf => node::Role::Leaf,
                    MemberRole::Service => node::Role::Service,
                    MemberRole::Gateway => node::Role::Gateway,
                },
                address: (self.signed_addresses && !gateway).then(|| Self::mesh_address(&m.name)),
                cert_sha256: vec![cert.clone()],
                key_sha256: Vec::new(),
                votes: self.non_default_votes(m),
                client_address: (!gateway).then(|| self.client_address(&m.name)),
            });
        }
        // The service member: no votes, no addresses (nobody dials it, it takes no clients).
        if let Some(name) = self.service_name().filter(|n| keep.contains(*n)) {
            let cert = fingerprints
                .get(name)
                .with_context(|| format!("no certificate fingerprint for {name:?}"))?;
            out.push(node::Member {
                name: name.to_string(),
                id: ircu3_core::ids::ServerId(SERVICE_ID),
                role: node::Role::Service,
                address: None,
                cert_sha256: vec![cert.clone()],
                key_sha256: Vec::new(),
                votes: None,
                client_address: None,
            });
        }
        Ok(node::NetworkConfig {
            name: NETWORK_NAME.to_string(),
            casemapping: CASEMAPPING.to_string(),
            members: out,
            links: self
                .links()
                .into_iter()
                .chain(self.service_links())
                .filter(|(a, b)| keep.contains(a) && keep.contains(b))
                .map(|(a, b)| node::LinkSpec { a, b })
                .collect(),
        })
    }

    /// Sets the `node.toml` overrides for the member called `name`.
    pub fn set_overrides(&mut self, name: &str, overrides: NodeOverrides) -> anyhow::Result<()> {
        if !self.members().iter().any(|m| m.name == name) {
            bail!("cannot set overrides for {name:?}: not a member of this topology");
        }
        self.overrides.insert(name.to_string(), overrides);
        Ok(())
    }

    /// The overrides of the member called `name` (default if none were set).
    pub fn overrides(&self, name: &str) -> NodeOverrides {
        self.overrides.get(name).copied().unwrap_or_default()
    }

    /// Sets the majority vote weight of the member called `name` (default: 1 for a hub, 0 for a
    /// leaf). `network.toml` carries a `votes` key only for weights that differ from the default.
    pub fn set_votes(&mut self, name: &str, votes: u16) -> anyhow::Result<()> {
        if !self.members().iter().any(|m| m.name == name) {
            bail!("cannot set votes for {name:?}: not a member of this topology");
        }
        self.votes.insert(name.to_string(), votes);
        Ok(())
    }

    /// Enables (the default) or disables the plaintext client listener (6667) of the member
    /// called `name`. Disabled, its `node.toml` has no `client_listen_plain`, as in a production
    /// config.
    pub fn set_plaintext_clients(&mut self, name: &str, enabled: bool) -> anyhow::Result<()> {
        if !self.members().iter().any(|m| m.name == name) {
            bail!("cannot set plaintext clients for {name:?}: not a member of this topology");
        }
        if enabled {
            self.no_plaintext.remove(name);
        } else {
            self.no_plaintext.insert(name.to_string());
        }
        Ok(())
    }

    /// All members: hubs in id order, then leaves in id order, then the tap (if any), then the gateway members of
    /// `set_gateways`.
    pub fn members(&self) -> Vec<Member> {
        let hubs = (1..=self.hubs).map(|id| Member {
            name: hub_name(id),
            id,
            role: Role::Hub,
        });
        let leaves = (1..=self.leaves).map(|n| Member {
            name: leaf_name(n),
            id: LEAF_ID_BASE + n,
            role: Role::Leaf,
        });
        let tap = self.tap.as_ref().map(|_| Member {
            name: TAP_NAME.to_string(),
            id: TAP_ID,
            role: Role::Leaf,
        });
        // Gateway members are leaves here: they link to hubs only; `member_role` renders them as gateways.
        let count = self.gateway_setup.as_ref().map_or(0, |s| s.count);
        let gateways = (1..=count).map(|n| Member {
            name: gateway_name(n),
            id: GATEWAY_ID_BASE + n,
            role: Role::Leaf,
        });
        hubs.chain(leaves).chain(tap).chain(gateways).collect()
    }

    /// All links as `(a, b)` member-name pairs: the hub full mesh, then each
    /// leaf's uplinks. Leaf with 0-based index `i` links to hubs
    /// `((i + k) mod hubs) + 1` for `k in 0..uplinks`; uplinks are `(hub, leaf)`. Then the
    /// tap's one link `(hub, tap)`, then `(hub, gw)` for every hub and gateway member of `set_gateways`.
    pub fn links(&self) -> Vec<(String, String)> {
        let mut links = Vec::new();
        for i in 1..=self.hubs {
            for j in (i + 1)..=self.hubs {
                links.push((hub_name(i), hub_name(j)));
            }
        }
        for i in 0..self.leaves {
            for k in 0..self.uplinks {
                let hub = ((i + k) % self.hubs) + 1;
                links.push((hub_name(hub), leaf_name(i + 1)));
            }
        }
        if let Some(hub) = &self.tap {
            links.push((hub.clone(), TAP_NAME.to_string()));
        }
        for gw in self.gateway_members() {
            for i in 1..=self.hubs {
                links.push((hub_name(i), gw.clone()));
            }
        }
        links
    }

    /// Renders the initial and the full `network.toml` (see [`RenderedTopology`]) and every
    /// member's `node.toml`. `certs` must hold a certificate for every member, keyed by member
    /// name.
    pub fn render(&self, certs: &BTreeMap<String, MemberCert>) -> anyhow::Result<RenderedTopology> {
        let members = self.members();
        let mut entries = Vec::with_capacity(members.len() + 1);
        for m in &members {
            let cert = certs
                .get(&m.name)
                .with_context(|| format!("no certificate for member {:?}", m.name))?;
            let gateway = self.is_gateway(&m.name);
            entries.push(MemberEntry {
                name: m.name.clone(),
                id: m.id,
                role: self.member_role(m),
                address: (self.signed_addresses && !gateway).then(|| Self::mesh_address(&m.name)),
                cert_sha256: cert.sha256_hex.clone(),
                votes: self.non_default_votes(m),
                client_address: (!gateway).then(|| self.client_address(&m.name)),
            });
        }
        if let Some(name) = self.service_name() {
            let cert = certs
                .get(name)
                .with_context(|| format!("no certificate for member {name:?}"))?;
            entries.push(MemberEntry {
                name: name.to_string(),
                id: SERVICE_ID,
                role: MemberRole::Service,
                address: None,
                cert_sha256: cert.sha256_hex.clone(),
                votes: None,
                client_address: None,
            });
        }
        let services: Vec<ServiceGrant> = self.service.iter().cloned().collect();
        let registration = RegistrationSection {
            check: self.service_checks.clone(),
        };
        let service_links = self.service_links();
        let section = NetworkSection {
            name: NETWORK_NAME.to_string(),
            casemapping: CASEMAPPING.to_string(),
        };
        let links = |links: Vec<(String, String)>| {
            links.into_iter().map(|(a, b)| LinkEntry { a, b }).collect()
        };
        let initial = NetworkConfig {
            network: section.clone(),
            member: entries
                .iter()
                .filter(|e| !self.is_spare(&e.name))
                .cloned()
                .collect(),
            link: links(
                self.initial_links()
                    .into_iter()
                    .chain(
                        service_links
                            .iter()
                            .filter(|(hub, _)| !self.is_spare(hub))
                            .cloned(),
                    )
                    .collect(),
            ),
            jupe: JupeSection::default(),
            service: services.clone(),
            registration: registration.clone(),
            p10: self.p10().cloned(),
        };
        let full = NetworkConfig {
            network: section,
            member: entries,
            link: links(self.links().into_iter().chain(service_links).collect()),
            jupe: JupeSection::default(),
            service: services,
            registration,
            p10: self.p10().cloned(),
        };
        let network_toml = toml::to_string(&initial).context("serializing network.toml")?;
        let full_network_toml = toml::to_string(&full).context("serializing network.toml")?;

        let mut node_tomls = BTreeMap::new();
        let mut extra_files = BTreeMap::new();
        for m in &members {
            let overrides = self.overrides.get(&m.name).copied().unwrap_or_default();
            let node = NodeConfig {
                server_name: m.name.clone(),
                server_id: m.id,
                network_config: (!self.is_seed_join(&m.name))
                    .then(|| NETWORK_CONFIG_PATH.to_string()),
                mesh_listen: format!("0.0.0.0:{MESH_PORT}"),
                admin_listen: Some(format!("0.0.0.0:{ADMIN_PORT}")),
                admin_token: Some(crate::admin_auth::admin_token()),
                network_chain_token: self.network_chain_token.clone(),
                client_listen: Some(format!("0.0.0.0:{CLIENT_TLS_PORT}")),
                client_listen_plain: (!self.no_plaintext.contains(&m.name))
                    .then(|| format!("0.0.0.0:{CLIENT_PLAIN_PORT}")),
                cert: format!("{CERT_DIR}/{}.crt", m.name),
                key: format!("{CERT_DIR}/{}.key", m.name),
                replay_buffer_max_events: overrides
                    .replay_buffer_max_events
                    .unwrap_or(DEFAULT_REPLAY_BUFFER_MAX_EVENTS),
                max_rules_version: overrides
                    .max_rules_version
                    .or(self.unreleased_rules)
                    .unwrap_or(DEFAULT_MAX_RULES_VERSION),
                ack_timeout_ms: DEFAULT_ACK_TIMEOUT_MS,
                heartbeat_interval_ms: DEFAULT_HEARTBEAT_INTERVAL_MS,
                reachability_timeout_ms: DEFAULT_REACHABILITY_TIMEOUT_MS,
                network_admin_key: self.admin_key.map(hex::encode),
                trace_frames: (m.name == TAP_NAME && self.tap.is_some()).then_some(true),
                connexit_notices: Some(true),
                // Test networks let `TEST_OPER` use the operator commands IRCu gates on it (the global GLINE).
                config_opercmds: Some(true),
                // Every test client connects from the test host's address (as for `[ipcheck]`).
                max_clients_per_ip: Some(TEST_MAX_CLIENTS_PER_ADDRESS),
                max_clients_per_48: Some(TEST_MAX_CLIENTS_PER_ADDRESS),
                max_handshakes_per_ip: Some(TEST_MAX_HANDSHAKES_PER_ADDRESS),
                flood: Some(test_flood_section()),
                ipcheck: Some(test_ipcheck_section()),
                lookup: Some(test_lookup_section()),
                policy: (!self.sasl_p10).then(|| self.policy.clone()).flatten(),
                sasl: self.sasl_p10.then(|| SaslSection {
                    backend: "p10".to_string(),
                }),
                oper: test_oper_entries(),
                his: self.his,
                upgrade: Some(test_upgrade_section()),
                resume: self.resume,
                test: (self.allow_unreleased()
                    || self.checkpoints.is_set()
                    || self.netsplit_delay_ms.is_some())
                .then(|| TestSection {
                    allow_unreleased_rules: self.allow_unreleased(),
                    checkpoint_interval_ms: self.checkpoints.interval_ms,
                    checkpoint_max_events: self.checkpoints.max_events,
                    netsplit_delay_ms: self.netsplit_delay_ms,
                }),
                peer: if self.is_seed_join(&m.name) {
                    Vec::new()
                } else {
                    self.peers(&m.name)
                        .into_iter()
                        .map(|p| PeerEntry {
                            address: (!self.signed_addresses).then(|| Self::mesh_address(&p)),
                            name: p,
                        })
                        .collect()
                },
                seed: if self.is_seed_join(&m.name) {
                    self.peers(&m.name)
                        .into_iter()
                        .map(|p| SeedEntry {
                            address: Self::mesh_address(&p),
                        })
                        .collect()
                } else {
                    Vec::new()
                },
                p10_listen: None,
                p10_link: Vec::new(),
                port: ws_port_entries(m.role),
            };
            let mut node = node;
            if self.is_gateway(&m.name) {
                node.strip_client_settings();
            }
            if let Some(link) = self.p10_link_of(&m.name) {
                let member = &m.name;
                ensure!(
                    self.is_gateway(member),
                    "{member:?} has a P10 link but is not a gateway member (Topology::set_gateway): only \
                     ircu3-gateway runs P10 links"
                );
                node.p10_listen = Some(format!("0.0.0.0:{}", link.port));
                node.p10_link = vec![P10LinkEntry {
                    name: link.name.clone(),
                    accept_from: link.accept_from.clone(),
                    password_file: P10_PASSWORD_FILE.to_string(),
                    tls: false,
                    allow_plaintext: true,
                }];
                extra_files.insert(
                    m.name.clone(),
                    vec![ExtraFile {
                        path: P10_PASSWORD_FILE
                            .trim_start_matches("/etc/ircu3/")
                            .to_string(),
                        mode: 0o600,
                        data: format!("{}\n", link.password).into_bytes(),
                    }],
                );
            }
            let text = toml::to_string(&node)
                .with_context(|| format!("serializing node.toml for {:?}", m.name))?;
            node_tomls.insert(m.name.clone(), text);
        }
        Ok(RenderedTopology {
            network_toml,
            full_network_toml,
            node_tomls,
            spares: self.spares.clone(),
            seed_joins: self.seed_joins.clone(),
            extra_files,
            gateways: self
                .gateways
                .iter()
                .cloned()
                .chain(self.gateway_members())
                .collect(),
        })
    }
}

impl Topology {
    /// The weight set for `m` with `set_votes`, unless it equals the role default.
    fn non_default_votes(&self, m: &Member) -> Option<u16> {
        let default = match m.role {
            Role::Hub => 1,
            Role::Leaf => 0,
        };
        self.votes.get(&m.name).copied().filter(|&v| v != default)
    }
}

fn hub_name(id: u32) -> String {
    format!("hub{id}")
}

fn leaf_name(n: u32) -> String {
    format!("leaf{n}")
}

#[cfg(test)]
mod tests {
    use std::collections::BTreeSet;

    use super::*;
    use crate::certs::generate_member_cert;
    use ircu3_core::service::Scopes;

    fn certs_for(topology: &Topology) -> BTreeMap<String, MemberCert> {
        topology
            .members()
            .into_iter()
            .map(|m| {
                let cert = generate_member_cert(&m.name);
                (m.name, cert)
            })
            .collect()
    }

    fn pair(a: &str, b: &str) -> (String, String) {
        (a.to_string(), b.to_string())
    }

    fn unordered(link: &(String, String)) -> (String, String) {
        if link.0 <= link.1 {
            link.clone()
        } else {
            (link.1.clone(), link.0.clone())
        }
    }

    fn assert_well_formed(t: &Topology) {
        let members = t.members();
        let names: BTreeSet<_> = members.iter().map(|m| m.name.clone()).collect();
        let ids: BTreeSet<_> = members.iter().map(|m| m.id).collect();
        assert_eq!(names.len(), members.len(), "member names must be unique");
        assert_eq!(ids.len(), members.len(), "member ids must be unique");
        let links = t.links();
        let distinct: BTreeSet<_> = links.iter().map(unordered).collect();
        assert_eq!(distinct.len(), links.len(), "links must not repeat");
        for (a, b) in &links {
            assert_ne!(a, b, "self link");
            assert!(names.contains(a), "link endpoint {a} is not a member");
            assert!(names.contains(b), "link endpoint {b} is not a member");
        }
    }

    #[test]
    fn quick_has_5_members_and_7_links() {
        let t = Topology::quick();
        assert_eq!(t.members().len(), 5);
        assert_eq!(t.links().len(), 7);
        assert_well_formed(&t);
    }

    #[test]
    fn full_has_15_members_and_40_links() {
        let t = Topology::full();
        assert_eq!(t.members().len(), 15);
        assert_eq!(t.links().len(), 40);
        assert_well_formed(&t);
    }

    #[test]
    fn quick_members_have_expected_names_ids_and_roles() {
        let members = Topology::quick().members();
        let got: Vec<_> = members
            .iter()
            .map(|m| (m.name.as_str(), m.id, m.role))
            .collect();
        assert_eq!(
            got,
            vec![
                ("hub1", 1, Role::Hub),
                ("hub2", 2, Role::Hub),
                ("hub3", 3, Role::Hub),
                ("leaf1", 101, Role::Leaf),
                ("leaf2", 102, Role::Leaf),
            ]
        );
    }

    #[test]
    fn full_leaf_names_run_leaf1_to_leaf10() {
        let members = Topology::full().members();
        let leaves: Vec<_> = members
            .iter()
            .filter(|m| m.role == Role::Leaf)
            .map(|m| (m.name.clone(), m.id))
            .collect();
        let expected: Vec<_> = (1..=10).map(|n| (format!("leaf{n}"), 100 + n)).collect();
        assert_eq!(leaves, expected);
    }

    #[test]
    fn hubs_are_fully_meshed() {
        let links: BTreeSet<_> = Topology::full().links().iter().map(unordered).collect();
        for i in 1..=5 {
            for j in (i + 1)..=5 {
                assert!(links.contains(&pair(&format!("hub{i}"), &format!("hub{j}"))));
            }
        }
    }

    #[test]
    fn leaf_uplinks_follow_modulo_rule() {
        let t = Topology::full();
        let links: BTreeSet<_> = t.links().iter().map(unordered).collect();
        let (hubs, uplinks) = (5u32, 3u32);
        for i in 0..10u32 {
            let leaf = format!("leaf{}", i + 1);
            let mut expected: BTreeSet<String> = BTreeSet::new();
            for k in 0..uplinks {
                expected.insert(format!("hub{}", ((i + k) % hubs) + 1));
            }
            let actual: BTreeSet<String> = links
                .iter()
                .filter_map(|(a, b)| {
                    if *a == leaf {
                        Some(b.clone())
                    } else if *b == leaf {
                        Some(a.clone())
                    } else {
                        None
                    }
                })
                .collect();
            assert_eq!(actual, expected, "uplinks of {leaf}");
        }
    }

    #[test]
    fn quick_leaf_uplinks_are_exact() {
        let links: BTreeSet<_> = Topology::quick().links().iter().map(unordered).collect();
        // leaf1 (i=0): hub1, hub2. leaf2 (i=1): hub2, hub3.
        assert!(links.contains(&unordered(&pair("leaf1", "hub1"))));
        assert!(links.contains(&unordered(&pair("leaf1", "hub2"))));
        assert!(links.contains(&unordered(&pair("leaf2", "hub2"))));
        assert!(links.contains(&unordered(&pair("leaf2", "hub3"))));
    }

    #[test]
    fn custom_with_one_hub() {
        let t = Topology::custom(1, 3, 1).expect("valid topology");
        assert_eq!(t.members().len(), 4);
        assert_eq!(
            t.links(),
            vec![
                pair("hub1", "leaf1"),
                pair("hub1", "leaf2"),
                pair("hub1", "leaf3")
            ]
        );
        assert_well_formed(&t);
    }

    #[test]
    fn custom_with_no_leaves() {
        let t = Topology::custom(4, 0, 0).expect("valid topology");
        assert_eq!(t.members().len(), 4);
        assert_eq!(t.links().len(), 6);
        assert_well_formed(&t);
    }

    #[test]
    fn custom_uplinks_equal_to_hubs_links_every_hub() {
        let t = Topology::custom(3, 4, 3).expect("valid topology");
        assert_eq!(t.links().len(), 3 + 4 * 3);
        assert_well_formed(&t);
    }

    #[test]
    fn custom_rejects_uplinks_greater_than_hubs() {
        let err = Topology::custom(2, 3, 3).expect_err("uplinks > hubs must fail");
        let msg = err.to_string();
        assert!(msg.contains("uplinks (3)"), "{msg}");
        assert!(msg.contains("hubs (2)"), "{msg}");
    }

    #[test]
    fn custom_rejects_zero_hubs() {
        let err = Topology::custom(0, 0, 0).expect_err("zero hubs must fail");
        assert!(err.to_string().contains("at least one hub"), "{err}");
    }

    #[test]
    fn custom_rejects_zero_uplinks_with_leaves() {
        let err = Topology::custom(2, 1, 0).expect_err("leaves without uplinks must fail");
        assert!(err.to_string().contains("uplinks"), "{err}");
    }

    #[test]
    fn custom_rejects_too_many_hubs_or_leaves() {
        assert!(Topology::custom(99, 0, 0).is_ok());
        assert!(Topology::custom(100, 0, 0).is_err());
        assert!(Topology::custom(1, 899, 1).is_ok());
        assert!(Topology::custom(1, 900, 1).is_err());
    }

    #[test]
    fn rendered_network_toml_parses_and_roundtrips() {
        let t = Topology::quick();
        let certs = certs_for(&t);
        let rendered = t.render(&certs).expect("render");
        let parsed: NetworkConfig = toml::from_str(&rendered.network_toml).expect("parse");
        assert_eq!(parsed.network.name, "testnet");
        assert_eq!(parsed.network.casemapping, "rfc1459");
        assert_eq!(parsed.member.len(), 5);
        assert_eq!(parsed.link.len(), 7);
        for (entry, member) in parsed.member.iter().zip(t.members()) {
            assert_eq!(entry.name, member.name);
            assert_eq!(entry.id, member.id);
            assert_eq!(entry.role, member.role);
            assert_eq!(entry.address, None, "addresses are in [[peer]] by default");
            assert_eq!(
                entry.client_address,
                Some(format!("{}:6697", member.name)),
                "client addresses default to the in-network TLS port"
            );
            assert_eq!(entry.cert_sha256, certs[&member.name].sha256_hex);
        }
        let links: Vec<_> = parsed
            .link
            .iter()
            .map(|l| (l.a.clone(), l.b.clone()))
            .collect();
        assert_eq!(links, t.links());
        let reserialized = toml::to_string(&parsed).expect("serialize");
        assert_eq!(reserialized, rendered.network_toml);
    }

    #[test]
    fn rendered_network_toml_uses_design_reference_layout() {
        let t = Topology::custom(2, 0, 0).expect("valid topology");
        let certs = certs_for(&t);
        let rendered = t.render(&certs).expect("render");
        let expected = format!(
            "[network]\n\
             name = \"testnet\"\n\
             casemapping = \"rfc1459\"\n\
             \n\
             [[member]]\n\
             name = \"hub1\"\n\
             id = 1\n\
             role = \"hub\"\n\
             cert_sha256 = \"{}\"\n\
             client_address = \"hub1:6697\"\n\
             \n\
             [[member]]\n\
             name = \"hub2\"\n\
             id = 2\n\
             role = \"hub\"\n\
             cert_sha256 = \"{}\"\n\
             client_address = \"hub2:6697\"\n\
             \n\
             [[link]]\n\
             a = \"hub1\"\n\
             b = \"hub2\"\n\
             \n\
             [jupe]\n\
             nick = []\n",
            certs["hub1"].sha256_hex, certs["hub2"].sha256_hex
        );
        assert_eq!(rendered.network_toml, expected);
    }

    #[test]
    fn votes_are_rendered_only_when_not_the_role_default() {
        let mut t = Topology::quick();
        t.set_votes("hub1", 1).expect("hub1 is a member");
        t.set_votes("hub2", 3).expect("hub2 is a member");
        t.set_votes("leaf1", 0).expect("leaf1 is a member");
        t.set_votes("leaf2", 2).expect("leaf2 is a member");
        let rendered = t.render(&certs_for(&t)).expect("render");
        assert_eq!(rendered.network_toml.matches("votes = ").count(), 2);
        let parsed: NetworkConfig = toml::from_str(&rendered.network_toml).expect("parse");
        let votes: Vec<(String, Option<u16>)> = parsed
            .member
            .iter()
            .map(|m| (m.name.clone(), m.votes))
            .collect();
        assert_eq!(
            votes,
            vec![
                ("hub1".to_string(), None),
                ("hub2".to_string(), Some(3)),
                ("hub3".to_string(), None),
                ("leaf1".to_string(), None),
                ("leaf2".to_string(), Some(2)),
            ]
        );
        assert!(t.set_votes("leaf3", 1).is_err());
    }

    #[test]
    fn rendered_leaf_role_is_lowercase_leaf() {
        let t = Topology::quick();
        let rendered = t.render(&certs_for(&t)).expect("render");
        assert!(rendered.network_toml.contains("role = \"leaf\""));
    }

    /// `set_gateway`: a leaf renders as role `gateway` without addresses, in network.toml and in signed configs; a
    /// hub cannot be one.
    #[test]
    fn a_gateway_leaf_renders_without_addresses() {
        let mut t = Topology::quick();
        t.set_signed_addresses(true);
        assert!(t.set_gateway("hub1", true).is_err());
        assert!(t.set_gateway("nobody", true).is_err());
        t.set_gateway("leaf1", true).expect("leaf1");
        assert!(t.is_gateway("leaf1") && !t.is_gateway("leaf2"));
        let rendered = t.render(&certs_for(&t)).expect("render");
        let net: NetworkConfig = toml::from_str(&rendered.network_toml).expect("parse");
        let entry = |name: &str| {
            net.member
                .iter()
                .find(|m| m.name == name)
                .cloned()
                .expect("member")
        };
        let gw = entry("leaf1");
        assert_eq!(gw.role, MemberRole::Gateway);
        assert_eq!((gw.address, gw.client_address), (None, None));
        let leaf = entry("leaf2");
        assert_eq!(leaf.role, MemberRole::Leaf);
        assert!(leaf.address.is_some() && leaf.client_address.is_some());
        let fingerprints: BTreeMap<String, String> = certs_for(&t)
            .into_iter()
            .map(|(name, c)| (name, c.sha256_hex))
            .collect();
        let keep: BTreeSet<String> = t.members().into_iter().map(|m| m.name).collect();
        let signed = t.member_network(&keep, &fingerprints).expect("network");
        let m = signed.member_by_name("leaf1").expect("leaf1");
        assert_eq!(m.role, ircu3_node::config::Role::Gateway);
        assert_eq!(
            (m.address.as_deref(), m.client_address.as_deref()),
            (None, None)
        );
        t.set_gateway("leaf1", false).expect("leaf1");
        assert!(!t.is_gateway("leaf1"));
    }

    /// `set_p10_link`: the gateway member gets `p10_listen`, a plaintext `[[p10_link]]` and the password file in a
    /// `gateway.toml` without client settings; nobody else.
    #[test]
    fn a_p10_link_renders_on_its_member_only() {
        let mut t = Topology::quick();
        assert!(
            t.set_p10_link(Some((
                "nobody",
                P10LinkSection {
                    name: "services.testnet".into(),
                    password: "pw".into(),
                    accept_from: vec![],
                    port: 4400,
                },
            )))
            .is_err()
        );
        t.set_p10_link(Some((
            "leaf1",
            P10LinkSection {
                name: "services.testnet".into(),
                password: "pw".into(),
                accept_from: vec!["172.16.0.0/12".into()],
                port: 4400,
            },
        )))
        .expect("leaf1");
        // Only a gateway member runs P10 links.
        let e = t.render(&certs_for(&t)).expect_err("leaf1 is no gateway");
        assert!(e.to_string().contains("not a gateway member"), "{e:#}");
        t.set_gateway("leaf1", true).expect("gateway");
        let rendered = t.render(&certs_for(&t)).expect("render");
        assert_eq!(rendered.config_file_for("leaf1"), GATEWAY_CONFIG_FILE);
        assert_eq!(rendered.config_file_for("hub1"), NODE_CONFIG_FILE);
        let node: NodeConfig = toml::from_str(&rendered.node_tomls["leaf1"]).expect("parse");
        assert_eq!(node.p10_listen.as_deref(), Some("0.0.0.0:4400"));
        assert_eq!(
            node.p10_link,
            [P10LinkEntry {
                name: "services.testnet".into(),
                accept_from: vec!["172.16.0.0/12".into()],
                password_file: P10_PASSWORD_FILE.into(),
                tls: false,
                allow_plaintext: true,
            }]
        );
        assert_eq!(
            rendered.extra_files["leaf1"],
            [ExtraFile {
                path: "p10.pass".into(),
                mode: 0o600,
                data: b"pw\n".to_vec(),
            }]
        );
        assert!(!rendered.node_tomls["hub1"].contains("p10"));
        assert!(!rendered.extra_files.contains_key("hub1"));
        // The gateway's config has no client-facing settings, and upgrades to the gateway's other build.
        for key in [
            "client_listen",
            "policy",
            "oper",
            "lookup",
            "flood",
            "ipcheck",
            "port",
        ] {
            assert!(
                !rendered.node_tomls["leaf1"].contains(key),
                "{key}: {}",
                rendered.node_tomls["leaf1"]
            );
        }
        assert_eq!(
            node.upgrade.and_then(|u| u.binary).as_deref(),
            Some(IMAGE_GATEWAY_NEXT)
        );
    }

    /// `set_gateways`: gateway members `gw1`, `gw2` after the leaves, linked to every hub and dialling them, each with
    /// a `gateway.toml` accepting the P10 link and its password file; network.toml has the `[p10]` table.
    #[test]
    fn gateway_members_link_to_every_hub_and_accept_the_p10_link() {
        let mut t = Topology::quick();
        assert!(
            t.set_gateways(Some(GatewaySetup::services(0, "pw")))
                .is_err()
        );
        let mut other = GatewaySetup::services(1, "pw");
        other.p10.gateway = "gw2".into();
        assert!(t.set_gateways(Some(other)).is_err());
        t.set_gateways(Some(GatewaySetup::services(2, "pw")))
            .expect("gateways");
        assert_well_formed(&t);
        let names: Vec<String> = t.members().into_iter().map(|m| m.name).collect();
        assert_eq!(
            names,
            ["hub1", "hub2", "hub3", "leaf1", "leaf2", "gw1", "gw2"]
        );
        assert_eq!(t.gateway_members(), ["gw1", "gw2"]);
        assert!(t.is_gateway("gw1") && t.is_gateway("gw2") && !t.is_gateway("leaf1"));
        assert_eq!(
            t.members().iter().find(|m| m.name == "gw2").map(|m| m.id),
            Some(GATEWAY_ID_BASE + 2)
        );
        // The gateway dials its hubs; no hub dials it.
        assert_eq!(t.peers("gw1"), ["hub1", "hub2", "hub3"]);
        assert!(!t.peers("hub1").contains(&"gw1".to_string()));
        assert_eq!(t.p10_port("gw2"), Some(P10_PORT));
        assert_eq!(t.p10_port("hub1"), None);

        let rendered = t.render(&certs_for(&t)).expect("render");
        let net: NetworkConfig = toml::from_str(&rendered.network_toml).expect("parse");
        let p10 = net.p10.as_ref().expect("[p10]");
        assert_eq!(p10.name, P10_NAME);
        assert_eq!(p10.numeric, ircu3_core::p10::ServerNumeric(P10_NUMERIC));
        assert_eq!(p10.gateway, "gw1");
        assert_eq!(p10.uplinks, [P10_SERVICES]);
        // Off, as a GNUWorld built as shipped expects.
        assert!(!p10.network_features && !p10.network_time);
        assert!(rendered.network_toml.contains("[p10]"));
        let gw = net.member.iter().find(|m| m.name == "gw1").expect("gw1");
        assert_eq!(gw.role, MemberRole::Gateway);
        assert_eq!((gw.address.as_deref(), gw.votes), (None, None));
        for name in ["gw1", "gw2"] {
            assert_eq!(rendered.config_file_for(name), GATEWAY_CONFIG_FILE);
            let node: NodeConfig = toml::from_str(&rendered.node_tomls[name]).expect("parse");
            assert_eq!(node.p10_listen.as_deref(), Some("0.0.0.0:4400"));
            assert_eq!(node.p10_link.len(), 1);
            assert_eq!(node.p10_link[0].name, P10_SERVICES);
            assert_eq!(node.p10_link[0].accept_from, P10_ACCEPT_FROM);
            assert!(node.client_listen.is_none() && node.policy.is_none());
            let peers: Vec<&str> = node.peer.iter().map(|p| p.name.as_str()).collect();
            assert_eq!(peers, ["hub1", "hub2", "hub3"]);
            assert_eq!(rendered.extra_files[name][0].data, b"pw\n");
        }
        t.set_gateways(None).expect("none");
        assert_eq!(t.members().len(), 5);
    }

    /// `set_sasl_p10`: every ircd renders `[sasl] backend = "p10"` and no `[policy]`; the gateway neither.
    #[test]
    fn sasl_p10_replaces_the_policy_service() {
        let mut t = Topology::quick();
        t.set_gateways(Some(GatewaySetup::services(1, "pw")))
            .expect("gateways");
        t.set_policy(Some(PolicySection::policyd(&"a".repeat(64))));
        let rendered = t.render(&certs_for(&t)).expect("render");
        let hub: NodeConfig = toml::from_str(&rendered.node_tomls["hub1"]).expect("parse");
        assert!(hub.policy.is_some() && hub.sasl.is_none());
        t.set_sasl_p10(true);
        let rendered = t.render(&certs_for(&t)).expect("render");
        let hub: NodeConfig = toml::from_str(&rendered.node_tomls["hub1"]).expect("parse");
        assert_eq!(hub.policy, None);
        assert_eq!(hub.sasl.map(|s| s.backend).as_deref(), Some("p10"));
        assert!(rendered.node_tomls["hub1"].contains("[sasl]\nbackend = \"p10\""));
        assert!(!rendered.node_tomls["gw1"].contains("sasl"));
    }

    #[test]
    fn gateway_and_sasl_env_values_parse() {
        assert_eq!(gateways_from(None).expect("unset"), 0);
        assert_eq!(gateways_from(Some(" ")).expect("blank"), 0);
        assert_eq!(gateways_from(Some("2")).expect("two"), 2);
        assert!(gateways_from(Some("x")).is_err());
        assert!(gateways_from(Some("10")).is_err());
        assert!(!sasl_p10_from(None).expect("unset"));
        assert!(!sasl_p10_from(Some("policy")).expect("policy"));
        assert!(sasl_p10_from(Some("p10")).expect("p10"));
        assert!(sasl_p10_from(Some("service")).is_err());
        assert!(!p10_features_from(None).expect("unset"));
        assert!(!p10_features_from(Some("0")).expect("0"));
        assert!(p10_features_from(Some("1")).expect("1"));
        assert!(p10_features_from(Some("yes")).is_err());
    }

    #[test]
    fn node_toml_for_each_member_references_own_cert_and_id() {
        let t = Topology::full();
        let rendered = t.render(&certs_for(&t)).expect("render");
        assert_eq!(rendered.node_tomls.len(), 15);
        for member in t.members() {
            let text = &rendered.node_tomls[&member.name];
            let node: NodeConfig = toml::from_str(text).expect("parse node.toml");
            assert_eq!(node.server_name, member.name);
            assert_eq!(node.server_id, member.id);
            assert_eq!(
                node.network_config.as_deref(),
                Some("/etc/ircu3/network.toml")
            );
            assert_eq!(node.mesh_listen, "0.0.0.0:7000");
            assert_eq!(node.admin_listen.as_deref(), Some("0.0.0.0:8080"));
            assert_eq!(node.client_listen.as_deref(), Some("0.0.0.0:6697"));
            assert_eq!(node.client_listen_plain.as_deref(), Some("0.0.0.0:6667"));
            assert_eq!(node.cert, format!("/etc/ircu3/certs/{}.crt", member.name));
            assert_eq!(node.key, format!("/etc/ircu3/certs/{}.key", member.name));
            assert_eq!(toml::to_string(&node).expect("serialize"), *text);
        }
    }

    /// With the harness's policyd every member renders `[policy]` (the production SASL backend); without one no SASL
    /// backend at all (configured `[[account]]` entries are gone: ircd refuses them).
    #[test]
    fn a_policy_service_is_the_only_sasl_backend() {
        let mut t = Topology::quick();
        let pin = "ab".repeat(32);
        t.set_policy(Some(PolicySection::policyd(&pin)));
        let rendered = t.render(&certs_for(&t)).expect("render");
        for member in t.members() {
            let text = &rendered.node_tomls[&member.name];
            assert!(!text.contains("[[account]]"), "{text}");
            assert!(
                text.contains(&format!(
                    "[policy]\nendpoints = [\"https://policyd:8443/irc\"]\nserver_cert_sha256 = \"{pin}\"\n"
                )),
                "{text}"
            );
            let node: NodeConfig = toml::from_str(text).expect("parse node.toml");
            assert_eq!(node.policy, Some(PolicySection::policyd(&pin)));
        }
        t.set_policy(None);
        let rendered = t.render(&certs_for(&t)).expect("render");
        for text in rendered.node_tomls.values() {
            assert!(!text.contains("[policy]"), "{text}");
            assert!(!text.contains("[[account]]"), "{text}");
        }
    }

    #[test]
    fn node_toml_uses_design_reference_layout_and_defaults() {
        let t = Topology::quick();
        let rendered = t.render(&certs_for(&t)).expect("render");
        let expected = "server_name = \"hub1\"\n\
                        server_id = 1\n\
                        network_config = \"/etc/ircu3/network.toml\"\n\
                        mesh_listen = \"0.0.0.0:7000\"\n\
                        admin_listen = \"0.0.0.0:8080\"\n\
                        admin_token = \"harness-unit-test-admin-token\"\n\
                        client_listen = \"0.0.0.0:6697\"\n\
                        client_listen_plain = \"0.0.0.0:6667\"\n\
                        cert = \"/etc/ircu3/certs/hub1.crt\"\n\
                        key = \"/etc/ircu3/certs/hub1.key\"\n\
                        replay_buffer_max_events = 100000\n\
                        max_rules_version = 2\n\
                        ack_timeout_ms = 2000\n\
                        heartbeat_interval_ms = 500\n\
                        reachability_timeout_ms = 2000\n\
                        connexit_notices = true\n\
                        config_opercmds = true\n\
                        max_clients_per_ip = 4096\n\
                        max_clients_per_48 = 4096\n\
                        max_handshakes_per_ip = 64\n\
                        \n\
                        [flood]\n\
                        client_throttle = false\n\
                        \n\
                        [ipcheck]\n\
                        except = [\"0.0.0.0/0\", \"::/0\"]\n\
                        \n\
                        [lookup]\n\
                        dns = false\n\
                        ident = false\n\
                        \n\
                        [[oper]]\n\
                        name = \"admin\"\n\
                        password_hash = \"ADMIN\"\n\
                        hosts = [\"*@*\"]\n\
                        class = \"oper\"\n\
                        \n\
                        [his]\n\
                        whois_servername = false\n\
                        who_servername = false\n\
                        who_hopcount = false\n\
                        map = false\n\
                        links = false\n\
                        whois_idletime = false\n\
                        remote = false\n\
                        \n\
                        [upgrade]\n\
                        binary = \"/usr/local/bin/ircd-next\"\n\
                        allow_old_kernel = true\n\
                        \n\
                        [[peer]]\n\
                        name = \"hub2\"\n\
                        address = \"hub2:7000\"\n\
                        \n\
                        [[peer]]\n\
                        name = \"hub3\"\n\
                        address = \"hub3:7000\"\n\
                        \n\
                        [[peer]]\n\
                        name = \"leaf1\"\n\
                        address = \"leaf1:7000\"\n";
        let phc = |n: &str, p: &str| test_password_hash(n, p);
        let expected = expected.replace("ADMIN", &phc("oper-admin", "admin-secret"));
        assert_eq!(rendered.node_tomls["hub1"], expected);
    }

    /// The lower id of each link dials: hubs list the higher hubs and their leaves, leaves list nobody; the dial
    /// pairs are exactly the links.
    #[test]
    fn peers_are_rendered_on_the_dialling_side() {
        let mut t = Topology::quick();
        t.set_tap(Some("hub2")).expect("tap");
        assert_eq!(t.peers("hub1"), ["hub2", "hub3", "leaf1"]);
        assert_eq!(t.peers("hub2"), ["hub3", "leaf1", "leaf2", TAP_NAME]);
        assert_eq!(t.peers("hub3"), ["leaf2"]);
        assert!(t.peers("leaf1").is_empty() && t.peers(TAP_NAME).is_empty());
        let pairs: BTreeSet<_> = t.dial_pairs().iter().map(unordered).collect();
        let links: BTreeSet<_> = t.links().iter().map(unordered).collect();
        assert_eq!(pairs, links);
        assert_eq!(t.dial_pairs().len(), t.links().len());
    }

    /// By default member addresses are only in the dialling nodes' [[peer]] blocks (a leaf learns no hub
    /// address); with signed addresses they are in network.toml and [[peer]] names the member only.
    #[test]
    fn addresses_render_in_peer_blocks_or_in_the_network() {
        let mut t = Topology::quick();
        for signed in [false, true] {
            t.set_signed_addresses(signed);
            let rendered = t.render(&certs_for(&t)).expect("render");
            let net: NetworkConfig = toml::from_str(&rendered.network_toml).expect("parse");
            for m in &net.member {
                let want = signed.then(|| format!("{}:7000", m.name));
                assert_eq!(m.address, want, "signed {signed}");
            }
            for m in t.members() {
                let node: NodeConfig =
                    toml::from_str(&rendered.node_tomls[&m.name]).expect("parse");
                let peers: Vec<(String, Option<String>)> =
                    node.peer.into_iter().map(|p| (p.name, p.address)).collect();
                let want: Vec<(String, Option<String>)> = t
                    .peers(&m.name)
                    .into_iter()
                    .map(|p| {
                        let a = (!signed).then(|| format!("{p}:7000"));
                        (p, a)
                    })
                    .collect();
                assert_eq!(peers, want, "{} signed {signed}", m.name);
            }
            // No leaf's files name a hub address.
            if !signed {
                for leaf in ["leaf1", "leaf2"] {
                    for text in [&rendered.node_tomls[leaf], rendered.network_toml_for(leaf)] {
                        assert!(!text.contains("hub1:7000"), "{leaf}: {text}");
                    }
                }
            }
        }
    }

    #[test]
    fn the_test_oper_hashes_its_password() {
        let entries = test_oper_entries();
        assert_eq!(entries.len(), 1);
        let (entry, (name, password)) = (&entries[0], TEST_OPER);
        assert_eq!(entry.name, name);
        assert!(
            entry
                .password_hash
                .starts_with("$argon2id$v=19$m=8,t=1,p=1$"),
            "{}",
            entry.password_hash
        );
        let hash = argon2::PasswordHash::new(&entry.password_hash).expect("PHC");
        argon2::PasswordVerifier::verify_password(&Argon2::default(), password.as_bytes(), &hash)
            .unwrap_or_else(|e| panic!("{name}: {e}"));
        assert!(
            argon2::PasswordVerifier::verify_password(&Argon2::default(), b"wrong", &hash).is_err()
        );
        // Hashed once: the same strings every call.
        assert_eq!(test_oper_entries(), entries);
    }

    #[test]
    fn plaintext_clients_can_be_disabled_per_member() {
        let mut t = Topology::quick();
        t.set_plaintext_clients("leaf2", false).expect("member");
        assert!(t.set_plaintext_clients("nope", false).is_err());
        let rendered = t.render(&certs_for(&t)).expect("render");
        for m in t.members() {
            let node: NodeConfig = toml::from_str(&rendered.node_tomls[&m.name]).expect("parse");
            let want = (m.name != "leaf2").then(|| "0.0.0.0:6667".to_string());
            assert_eq!(node.client_listen_plain, want, "{}", m.name);
            assert_eq!(node.client_listen.as_deref(), Some("0.0.0.0:6697"));
        }
        t.set_plaintext_clients("leaf2", true).expect("member");
        let rendered = t.render(&certs_for(&t)).expect("render");
        assert!(rendered.node_tomls["leaf2"].contains("client_listen_plain"));
    }

    #[test]
    fn overrides_apply_to_named_node_only() {
        let mut t = Topology::quick();
        t.set_overrides(
            "leaf2",
            NodeOverrides {
                max_rules_version: Some(1),
                replay_buffer_max_events: Some(50),
            },
        )
        .expect("leaf2 is a member");
        let rendered = t.render(&certs_for(&t)).expect("render");
        for member in t.members() {
            let node: NodeConfig =
                toml::from_str(&rendered.node_tomls[&member.name]).expect("parse node.toml");
            if member.name == "leaf2" {
                assert_eq!(node.max_rules_version, 1);
                assert_eq!(node.replay_buffer_max_events, 50);
            } else {
                assert_eq!(
                    node.max_rules_version,
                    ircu3_node::config::DEFAULT_MAX_RULES_VERSION
                );
                assert_eq!(node.replay_buffer_max_events, 100_000);
            }
        }
    }

    #[test]
    fn partial_override_keeps_other_default() {
        let mut t = Topology::quick();
        t.set_overrides(
            "hub3",
            NodeOverrides {
                max_rules_version: Some(1),
                replay_buffer_max_events: None,
            },
        )
        .expect("hub3 is a member");
        let rendered = t.render(&certs_for(&t)).expect("render");
        let node: NodeConfig = toml::from_str(&rendered.node_tomls["hub3"]).expect("parse");
        assert_eq!(node.max_rules_version, 1);
        assert_eq!(node.replay_buffer_max_events, 100_000);
    }

    #[test]
    fn unreleased_rules_render_the_test_key_and_the_rules_default() {
        let mut t = Topology::quick();
        let rendered = t.render(&certs_for(&t)).expect("render");
        assert!(!rendered.node_tomls["hub1"].contains("[test]"));
        // Released rules render no `[test]` key: a release build runs them.
        t.set_unreleased_rules(Some(ircu3_core::rules::SUPPORTED_MAX_RULES));
        let rendered = t.render(&certs_for(&t)).expect("render");
        let node: NodeConfig = toml::from_str(&rendered.node_tomls["hub1"]).expect("parse");
        assert_eq!(node.test, None);
        assert_eq!(
            node.max_rules_version,
            ircu3_core::rules::SUPPORTED_MAX_RULES
        );
        // A version past the released ones (rendering does not check it is one this build carries).
        let next = ircu3_core::rules::SUPPORTED_MAX_RULES + 1;
        t.set_unreleased_rules(Some(next));
        assert_eq!(t.unreleased_rules(), Some(next));
        t.set_overrides(
            "leaf2",
            NodeOverrides {
                max_rules_version: Some(1),
                replay_buffer_max_events: None,
            },
        )
        .expect("member");
        let rendered = t.render(&certs_for(&t)).expect("render");
        for m in t.members() {
            let text = &rendered.node_tomls[&m.name];
            let node: NodeConfig = toml::from_str(text).expect("parse");
            assert_eq!(
                node.test,
                Some(TestSection {
                    allow_unreleased_rules: true,
                    ..TestSection::default()
                }),
                "{}",
                m.name
            );
            assert!(
                text.contains("[test]\nallow_unreleased_rules = true"),
                "{text}"
            );
            // The topology's rules are every node's default; a node's override still wins.
            let want = if m.name == "leaf2" { 1 } else { next };
            assert_eq!(node.max_rules_version, want, "{}", m.name);
        }
        t.set_unreleased_rules(None);
        let rendered = t.render(&certs_for(&t)).expect("render");
        let node: NodeConfig = toml::from_str(&rendered.node_tomls["hub1"]).expect("parse");
        assert_eq!(node.test, None);
        assert_eq!(
            node.max_rules_version,
            ircu3_node::config::DEFAULT_MAX_RULES_VERSION
        );
    }

    #[test]
    fn overrides_for_unknown_member_are_rejected() {
        let mut t = Topology::quick();
        let err = t
            .set_overrides("leaf3", NodeOverrides::default())
            .expect_err("leaf3 is not in quick");
        assert!(err.to_string().contains("leaf3"), "{err}");
    }

    #[test]
    fn render_without_cert_for_member_fails() {
        let t = Topology::quick();
        let mut certs = certs_for(&t);
        certs.remove("hub2");
        let err = t.render(&certs).expect_err("missing cert must fail");
        assert!(err.to_string().contains("hub2"), "{err}");
    }

    #[test]
    fn spares_are_left_out_of_the_initial_network_only() {
        let mut t = Topology::quick();
        assert!(t.set_spare("leaf9", true).is_err());
        t.set_spare("leaf2", true).expect("member");
        assert!(t.is_spare("leaf2"));
        assert_eq!(t.spares(), ["leaf2"]);
        let initial: Vec<String> = t.initial_members().into_iter().map(|m| m.name).collect();
        assert_eq!(initial, ["hub1", "hub2", "hub3", "leaf1"]);
        assert_eq!(t.members().len(), 5);
        assert!(
            t.initial_links()
                .iter()
                .all(|(a, b)| a != "leaf2" && b != "leaf2")
        );
        assert_eq!(t.initial_links().len(), 5);
        assert_eq!(t.links().len(), 7);

        let certs = certs_for(&t);
        let rendered = t.render(&certs).expect("render");
        let initial: NetworkConfig = toml::from_str(&rendered.network_toml).expect("parse");
        let names: Vec<&str> = initial.member.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["hub1", "hub2", "hub3", "leaf1"]);
        assert_eq!(initial.link.len(), 5);
        let full: NetworkConfig = toml::from_str(&rendered.full_network_toml).expect("parse");
        assert_eq!(full.member.len(), 5);
        assert_eq!(full.link.len(), 7);
        // The spare has a node.toml; it gets the full network.toml, everyone else the initial.
        assert!(rendered.node_tomls.contains_key("leaf2"));
        assert_eq!(
            rendered.network_toml_for("leaf2"),
            rendered.full_network_toml
        );
        assert_eq!(rendered.network_toml_for("hub1"), rendered.network_toml);

        t.set_spare("leaf2", false).expect("member");
        let rendered = t.render(&certs).expect("render");
        assert_eq!(rendered.network_toml, rendered.full_network_toml);
    }

    #[test]
    fn a_seed_joining_member_dials_its_seeds_and_nobody_dials_it() {
        let mut t = Topology::quick();
        t.set_spare("leaf2", true).expect("member");
        assert!(t.set_seed_join("nope", true).is_err());
        let dialling: Vec<String> = t
            .dial_pairs()
            .into_iter()
            .filter(|(_, p)| p == "leaf2")
            .map(|(d, _)| d)
            .collect();
        assert_eq!(dialling.len(), 2, "its uplinks dial it by default");
        t.set_seed_join("leaf2", true).expect("member");
        assert!(t.is_seed_join("leaf2"));
        for hub in &dialling {
            assert!(t.peers(hub).iter().all(|p| p != "leaf2"), "{hub}");
        }
        let uplinks = t.peers("leaf2");
        assert_eq!(uplinks, dialling);
        assert!(t.dial_pairs().iter().all(|(_, p)| p != "leaf2"));

        let rendered = t.render(&certs_for(&t)).expect("render");
        assert!(rendered.seed_joins.contains("leaf2"));
        let node: NodeConfig = toml::from_str(&rendered.node_tomls["leaf2"]).expect("parse");
        assert_eq!(node.network_config, None);
        assert!(node.peer.is_empty());
        let seeds: Vec<String> = node.seed.iter().map(|s| s.address.clone()).collect();
        let expected: Vec<String> = uplinks.iter().map(|u| format!("{u}:7000")).collect();
        assert_eq!(seeds, expected);
        let hub: NodeConfig = toml::from_str(&rendered.node_tomls[&dialling[0]]).expect("parse");
        assert!(hub.peer.iter().all(|p| p.name != "leaf2"));
        assert!(hub.seed.is_empty());
    }

    #[test]
    fn admin_key_is_rendered_into_every_node_toml() {
        let mut t = Topology::quick();
        let rendered = t.render(&certs_for(&t)).expect("render");
        assert!(!rendered.node_tomls["hub1"].contains("network_admin_key"));
        t.set_admin_key(Some([0xab; 32]));
        assert_eq!(t.admin_key(), Some([0xab; 32]));
        let rendered = t.render(&certs_for(&t)).expect("render");
        for m in t.members() {
            let node: NodeConfig = toml::from_str(&rendered.node_tomls[&m.name]).expect("parse");
            assert_eq!(node.network_admin_key, Some("ab".repeat(32)), "{}", m.name);
        }
    }

    #[test]
    fn the_network_chain_token_is_rendered_into_every_node_toml() {
        let mut t = Topology::quick();
        let rendered = t.render(&certs_for(&t)).expect("render");
        assert!(!rendered.node_tomls["hub1"].contains("network_chain_token"));
        t.set_network_chain_token(Some("chain-token-for-tests".into()));
        assert_eq!(t.network_chain_token(), Some("chain-token-for-tests"));
        let rendered = t.render(&certs_for(&t)).expect("render");
        for m in t.members() {
            let node: NodeConfig = toml::from_str(&rendered.node_tomls[&m.name]).expect("parse");
            assert_eq!(
                node.network_chain_token.as_deref(),
                Some("chain-token-for-tests"),
                "{}",
                m.name
            );
            assert!(
                node.admin_token.is_some(),
                "ircd needs the admin token next to it"
            );
        }
    }

    #[test]
    fn member_network_takes_the_named_members_and_their_links() {
        let t = Topology::quick();
        let certs = certs_for(&t);
        let fingerprints: BTreeMap<String, String> = certs
            .iter()
            .map(|(n, c)| (n.clone(), c.sha256_hex.clone()))
            .collect();
        let keep: BTreeSet<String> = ["hub1", "hub2", "leaf1"].map(String::from).into();
        let net = t.member_network(&keep, &fingerprints).expect("network");
        let names: Vec<&str> = net.members.iter().map(|m| m.name.as_str()).collect();
        assert_eq!(names, ["hub1", "hub2", "leaf1"]);
        assert_eq!(
            net.members[2].cert_sha256,
            [certs["leaf1"].sha256_hex.clone()]
        );
        assert_eq!(net.members[2].id, ircu3_core::ids::ServerId(101));
        // hub1-hub2, plus leaf1's uplinks to hub1 and hub2.
        assert_eq!(net.links.len(), 3);
        let unknown: BTreeSet<String> = ["hub9".to_string()].into();
        assert!(t.member_network(&unknown, &fingerprints).is_err());
    }

    #[test]
    fn tap_is_a_zero_vote_leaf_linked_only_to_its_hub() {
        let mut t = Topology::quick();
        assert_eq!(t.tap(), None);
        t.set_tap(Some("hub2")).expect("hub2 is a hub");
        assert_eq!(t.tap(), Some("hub2"));
        let members = t.members();
        assert_eq!(members.len(), 6);
        let tap = members.last().expect("tap");
        assert_eq!(
            (tap.name.as_str(), tap.id, tap.role),
            (TAP_NAME, TAP_ID, Role::Leaf)
        );
        assert_well_formed(&t);
        let tap_links: Vec<_> = t
            .links()
            .into_iter()
            .filter(|(a, b)| a == TAP_NAME || b == TAP_NAME)
            .collect();
        assert_eq!(tap_links, [pair("hub2", TAP_NAME)]);
        assert_eq!(t.links().len(), 8);

        let certs = certs_for(&t);
        let rendered = t.render(&certs).expect("render");
        let net: NetworkConfig = toml::from_str(&rendered.network_toml).expect("parse");
        let entry = net.member.iter().find(|m| m.name == TAP_NAME).expect("tap");
        assert_eq!(entry.role, Role::Leaf);
        assert_eq!(entry.id, TAP_ID);
        // Votes 0 is the leaf default: no `votes` key.
        assert_eq!(entry.votes, None);
        assert_eq!(entry.cert_sha256, certs[TAP_NAME].sha256_hex);
        let links: Vec<_> = net
            .link
            .iter()
            .filter(|l| l.a == TAP_NAME || l.b == TAP_NAME)
            .map(|l| (l.a.clone(), l.b.clone()))
            .collect();
        assert_eq!(links, [pair("hub2", TAP_NAME)]);
        // The node's own view: no votes.
        let fingerprints = certs
            .iter()
            .map(|(n, c)| (n.clone(), c.sha256_hex.clone()))
            .collect();
        let all = members.iter().map(|m| m.name.clone()).collect();
        let node_net = t.member_network(&all, &fingerprints).expect("network");
        let m = node_net.member_by_name(TAP_NAME).expect("tap member");
        assert_eq!(m.votes(), 0);

        // Only the tap traces frames.
        for (name, text) in &rendered.node_tomls {
            let node: NodeConfig = toml::from_str(text).expect("parse");
            let want = (name == TAP_NAME).then_some(true);
            assert_eq!(node.trace_frames, want, "{name}");
        }
        assert!(rendered.node_tomls[TAP_NAME].contains("trace_frames = true"));
        assert!(!rendered.node_tomls["hub2"].contains("trace_frames"));

        t.set_tap(None).expect("no tap");
        assert_eq!(t.members().len(), 5);
        assert_eq!(t.links().len(), 7);
    }

    #[test]
    fn the_tap_is_configured_but_not_started_with_the_network() {
        let mut t = Topology::quick();
        assert!(!t.is_idle(TAP_NAME));
        assert!(t.not_started().is_empty());
        t.set_tap(Some("hub1")).expect("hub1 is a hub");
        assert!(t.is_idle(TAP_NAME));
        assert!(!t.starts_at_boot(TAP_NAME));
        for m in ["hub1", "hub2", "leaf1"] {
            assert!(t.starts_at_boot(m) && !t.is_idle(m), "{m}");
        }
        // It is still a member of the initial network (in every network.toml)...
        assert!(t.initial_members().iter().any(|m| m.name == TAP_NAME));
        assert!(
            t.initial_links()
                .contains(&("hub1".to_string(), TAP_NAME.to_string()))
        );
        // ...but, like a spare, not started.
        t.set_spare("hub3", true).expect("member");
        assert_eq!(t.not_started(), ["hub3", TAP_NAME]);
        t.set_tap(None).expect("no tap");
        assert_eq!(t.not_started(), ["hub3"]);
    }

    #[test]
    fn tap_needs_a_hub_of_the_topology() {
        let mut t = Topology::quick();
        for bad in ["leaf1", "hub9", "tap", ""] {
            let e = t.set_tap(Some(bad)).expect_err(bad).to_string();
            assert!(e.contains("hub"), "{bad}: {e}");
        }
        t.set_spare("hub3", true).expect("member");
        assert!(t.set_tap(Some("hub3")).is_err(), "a spare hub");
        assert_eq!(t.tap(), None);
    }

    /// Test topologies render `[his]` all off (servers visible to the suites); `set_his(None)` leaves the table out, so
    /// ircd runs IRCu's head-in-sand defaults (the interactive `irc_up` network).
    #[test]
    fn his_is_off_for_tests_and_ircus_defaults_on_request() {
        let mut t = Topology::quick();
        let rendered = t.render(&certs_for(&t)).expect("render");
        for m in t.members() {
            let node: NodeConfig = toml::from_str(&rendered.node_tomls[&m.name]).expect("parse");
            assert_eq!(node.his, Some(HisEntry::OFF), "{}", m.name);
        }
        t.set_his(None);
        let rendered = t.render(&certs_for(&t)).expect("render");
        for m in t.members() {
            let node: NodeConfig = toml::from_str(&rendered.node_tomls[&m.name]).expect("parse");
            assert_eq!(node.his, None, "{}", m.name);
            assert!(!rendered.node_tomls[&m.name].contains("[his]"));
        }
    }

    #[test]
    fn his_from_env_value() {
        assert_eq!(his_from(None).expect("default"), None);
        assert_eq!(his_from(Some("")).expect("empty"), None);
        assert_eq!(his_from(Some(" on ")).expect("on"), None);
        assert_eq!(his_from(Some("off")).expect("off"), Some(HisEntry::OFF));
        assert!(his_from(Some("maybe")).is_err());
    }

    #[test]
    fn tap_hub_from_env_value() {
        assert_eq!(tap_from(None), None);
        assert_eq!(tap_from(Some("")), None);
        assert_eq!(tap_from(Some("  ")), None);
        assert_eq!(tap_from(Some(" hub1 ")), Some("hub1".to_string()));
    }

    fn service_grant(name: &str) -> ServiceGrant {
        service_from(Some(name), None, None)
            .expect("valid")
            .expect("a service")
    }

    #[test]
    fn service_from_env_values() {
        assert_eq!(service_from(None, None, None).expect("unset"), None);
        assert_eq!(
            service_from(Some("  "), Some("gline"), None).expect("blank"),
            None
        );
        let g = service_grant(" x.testnet ");
        assert_eq!(g.member, "x.testnet");
        let names: Vec<&str> = g.scopes.iter().map(Scope::name).collect();
        assert_eq!(
            names,
            [
                "pseudo",
                "channel.mode",
                "channel.opmode",
                "channel.clearmode",
                "wallops",
                "server.notice"
            ]
        );
        assert_eq!(g.nicks, ["*"]);
        let g = service_from(
            Some("x.testnet"),
            Some(" pseudo , sasl.answer,,"),
            Some("X, W*"),
        )
        .expect("valid")
        .expect("a service");
        assert_eq!(g.scopes, Scopes::of(&[Scope::Pseudo, Scope::SaslAnswer]));
        assert_eq!(g.nicks, ["X", "W*"]);
        // `channel.join` may be named; it is not among the defaults.
        let g = service_from(Some("x.testnet"), Some("pseudo,channel.join"), None)
            .expect("valid")
            .expect("a service");
        assert_eq!(g.scopes, Scopes::of(&[Scope::Pseudo, Scope::ChannelJoin]));
        assert!(!DEFAULT_SERVICE_SCOPES.contains("channel.join"));
        // An empty scope list is a grant without scopes; an unknown scope is refused.
        let g = service_from(Some("x.testnet"), Some(""), None)
            .expect("valid")
            .expect("a service");
        assert_eq!(g.scopes, Scopes::NONE);
        let e = service_from(Some("x.testnet"), Some("pseudo,root"), None)
            .expect_err("unknown scope")
            .to_string();
        assert!(e.contains("root") && e.contains(SERVICE_SCOPES_ENV), "{e}");
    }

    #[test]
    fn netsplit_delay_from_env_values() {
        assert_eq!(netsplit_delay_from(None).expect("unset"), None);
        assert_eq!(netsplit_delay_from(Some(" ")).expect("blank"), None);
        assert_eq!(netsplit_delay_from(Some("0")).expect("zero"), Some(0));
        assert_eq!(netsplit_delay_from(Some(" 5000 ")).expect("ms"), Some(5000));
        let e = netsplit_delay_from(Some("soon"))
            .expect_err("refused")
            .to_string();
        assert!(e.contains(NETSPLIT_DELAY_ENV), "{e}");
    }

    #[test]
    fn service_max_pseudo_users_from_env_values() {
        let mut g = service_grant("x.testnet");
        let default = g.max_pseudo_users;
        service_max_pseudo_users(&mut g, None).expect("unset");
        service_max_pseudo_users(&mut g, Some(" ")).expect("blank");
        assert_eq!(g.max_pseudo_users, default);
        service_max_pseudo_users(&mut g, Some(" 32 ")).expect("valid");
        assert_eq!(g.max_pseudo_users, 32);
        for bad in ["0", "4097", "many", "-1"] {
            let e = service_max_pseudo_users(&mut g, Some(bad))
                .expect_err("refused")
                .to_string();
            assert!(e.contains(SERVICE_MAX_PSEUDO_USERS_ENV), "{e}");
        }
        assert_eq!(g.max_pseudo_users, 32, "a refused value changes nothing");
    }

    #[test]
    fn service_extras_from_env_values() {
        // Unset: no modes, and no class without scope `user.opmode`.
        let mut g = service_grant("x.testnet");
        service_extras(&mut g, None, None).expect("unset");
        assert_eq!(g.umodes, "");
        assert!(g.oper_classes.is_empty());
        // Letters are sorted and deduplicated; a letter that cannot be granted is refused.
        service_extras(&mut g, Some(" kdik "), None).expect("valid");
        assert_eq!(g.umodes, "dik");
        // `o`: pseudo-users shown as operators.
        service_extras(&mut g, Some("io"), None).expect("o is grantable");
        assert_eq!(g.umodes, "io");
        let e = service_extras(&mut g, Some("iz"), None)
            .expect_err("z is not grantable")
            .to_string();
        assert!(e.contains(SERVICE_UMODES_ENV), "{e}");
        // Scope `user.opmode` needs a class: IRCu's `oper` unless a list is named; the first is the default.
        let mut g = service_from(Some("x.testnet"), Some("pseudo,user.opmode"), None)
            .expect("valid")
            .expect("a service");
        service_extras(&mut g, None, Some(" ")).expect("blank class");
        assert_eq!(g.oper_classes, ["oper"]);
        service_extras(&mut g, None, Some("admin")).expect("named class");
        assert_eq!(g.oper_classes, ["admin"]);
        service_extras(&mut g, None, Some(" oper, admin ,,helper ")).expect("a list");
        assert_eq!(g.oper_classes, ["oper", "admin", "helper"]);
        let e = service_extras(&mut g, None, Some("oper,admin,oper"))
            .expect_err("a class twice")
            .to_string();
        assert!(
            e.contains(SERVICE_OPER_CLASS_ENV) && e.contains("twice"),
            "{e}"
        );
    }

    #[test]
    fn service_checks_from_env_values() {
        let grant = |scopes: &str| {
            service_from(Some("x.testnet"), Some(scopes), None)
                .expect("valid")
                .expect("a service")
        };
        let g = grant("pseudo,query.answer");
        // Unset or blank: none.
        assert_eq!(service_checks(&g, None).expect("unset"), []);
        assert_eq!(service_checks(&g, Some(" , ")).expect("blank"), []);
        // One entry per kind, named after it, routed to the service member, the defaults otherwise.
        let checks = service_checks(&g, Some(" verify, dronecheck,verify ")).expect("valid");
        assert_eq!(
            checks
                .iter()
                .map(|c| (c.name.as_str(), c.server.as_str(), c.kind))
                .collect::<Vec<_>>(),
            [
                ("verify", "x.testnet", CheckKind::Verify),
                ("dronecheck", "x.testnet", CheckKind::Dronecheck)
            ]
        );
        assert!(checks.iter().all(|c| c.hold == CheckHold::Soft
            && c.timeout_ms == ircu3_core::regcheck::DEFAULT_TIMEOUT_MS
            && c.wait_for_sasl
            && c.on_unreachable == OnUnreachable::Accept
            && c.query.is_none()));
        assert_eq!(ircu3_core::regcheck::check_all(&checks), Ok(()));
        // An unknown kind, `custom` (it needs a query template) and a grant without `query.answer` are refused.
        for (kinds, scopes, why) in [
            ("connect", "pseudo,query.answer", "connect"),
            ("custom", "pseudo,query.answer", "custom"),
            ("dronecheck", "pseudo", "query.answer"),
        ] {
            let e = service_checks(&grant(scopes), Some(kinds))
                .expect_err(kinds)
                .to_string();
            assert!(e.contains(SERVICE_CHECKS_ENV) && e.contains(why), "{e}");
        }
    }

    #[test]
    fn a_service_member_needs_a_free_host_name() {
        let mut t = Topology::quick();
        for bad in ["hub1", "leaf2", "10.0.0.1", "x testnet", "x.testnet:7000"] {
            assert!(
                t.set_service(Some(service_grant("x.testnet")).map(|g| ServiceGrant {
                    member: bad.into(),
                    ..g
                }))
                .is_err(),
                "{bad}"
            );
        }
        t.set_tap(Some("hub1")).expect("tap");
        assert!(t.set_service(Some(service_grant(TAP_NAME))).is_err());
        let bad_grant = ServiceGrant {
            max_pseudo_users: 0,
            ..service_grant("x.testnet")
        };
        assert!(t.set_service(Some(bad_grant)).is_err());
        assert_eq!(t.service(), None);
        t.set_service(Some(service_grant("x.testnet"))).expect("ok");
        assert_eq!(t.service().map(|g| g.member.as_str()), Some("x.testnet"));
        t.set_service(None).expect("none");
        assert_eq!(t.service(), None);
    }

    /// The external service member: in network.toml (role service, no address, links to every hub, its grant), with
    /// a certificate, but no node.toml and nobody dialling it; the signed config with its grant is well formed.
    #[test]
    fn a_service_member_renders_and_signs_with_its_grant() {
        let mut t = Topology::quick();
        let plain = t.render(&certs_for(&t)).expect("render");
        t.set_service(Some(service_grant("x.testnet")))
            .expect("service");
        // Not an ircd member: no container, no node.toml, not in `members`.
        assert_eq!(t.members().len(), 5);
        assert_eq!(t.service_name(), Some("x.testnet"));
        assert!(t.members().iter().all(|m| m.id != SERVICE_ID));
        let certified = t.certified_names();
        assert_eq!(
            certified,
            ["hub1", "hub2", "hub3", "leaf1", "leaf2", "x.testnet"]
        );
        assert_eq!(
            t.service_links(),
            [
                pair("hub1", "x.testnet"),
                pair("hub2", "x.testnet"),
                pair("hub3", "x.testnet")
            ]
        );

        let certs: BTreeMap<String, MemberCert> = t
            .certified_names()
            .into_iter()
            .map(|name| {
                let cert = generate_member_cert(&name);
                (name, cert)
            })
            .collect();
        // Without its certificate the network cannot be rendered.
        assert!(t.render(&certs_for(&t)).is_err());
        let rendered = t.render(&certs).expect("render");
        assert!(!rendered.node_tomls.contains_key("x.testnet"));
        assert_eq!(
            rendered.node_tomls.keys().collect::<Vec<_>>(),
            plain.node_tomls.keys().collect::<Vec<_>>()
        );
        for (name, text) in &rendered.node_tomls {
            let node: NodeConfig = toml::from_str(text).expect("parse");
            assert!(
                node.peer.iter().all(|p| p.name != "x.testnet"),
                "{name} dials the service"
            );
        }
        assert_eq!(rendered.network_toml, rendered.full_network_toml);
        let net: NetworkConfig = toml::from_str(&rendered.network_toml).expect("parse");
        let entry = net
            .member
            .iter()
            .find(|m| m.name == "x.testnet")
            .expect("service entry");
        assert_eq!(entry.role, MemberRole::Service);
        assert_eq!(entry.id, SERVICE_ID);
        assert_eq!(
            (&entry.address, &entry.client_address, entry.votes),
            (&None, &None, None)
        );
        assert_eq!(entry.cert_sha256, certs["x.testnet"].sha256_hex);
        let svc_links: Vec<_> = net
            .link
            .iter()
            .filter(|l| l.a == "x.testnet" || l.b == "x.testnet")
            .map(|l| (l.a.clone(), l.b.clone()))
            .collect();
        assert_eq!(svc_links, t.service_links());
        assert_eq!(net.service, [service_grant("x.testnet")]);
        assert!(rendered.network_toml.contains("[[service]]"));
        assert!(rendered.network_toml.contains("role = \"service\""));

        // The signed config: the initial members and the service, with its grant; NetConfig::check accepts it.
        let fingerprints: BTreeMap<String, String> = certs
            .iter()
            .map(|(n, c)| (n.clone(), c.sha256_hex.clone()))
            .collect();
        let admin = crate::netconfig::NetworkAdmin::new([9; 32], t.clone(), fingerprints.clone());
        let mut names: Vec<String> = t.initial_members().into_iter().map(|m| m.name).collect();
        names.push("x.testnet".into());
        let signed = admin.signed(&names, 1).expect("signed");
        let c = &signed.config;
        assert_eq!(c.check(), Ok(()));
        assert_eq!(c.services, [service_grant("x.testnet")]);
        let m = c
            .members
            .iter()
            .find(|m| m.name == "x.testnet")
            .expect("member");
        assert_eq!(
            (m.id.0, m.role, m.votes),
            (SERVICE_ID, ircu3_core::netconfig::NetRole::Service, 0)
        );
        assert_eq!((&m.address, &m.client_address), (&None, &None));
        assert_eq!(
            c.links
                .iter()
                .filter(|l| l.a == "x.testnet" || l.b == "x.testnet")
                .count(),
            3
        );
        let sig = signed.signature_bytes().expect("hex");
        assert_eq!(
            ircu3_core::netconfig::accepts(None, c, &sig, 0, ircu3_core::rules::INITIAL_RULES),
            Ok(())
        );
        // A config without the service carries no grant (a grant naming no member is refused by check).
        let without = admin.signed(&names[..names.len() - 1], 2).expect("signed");
        assert!(without.config.services.is_empty());
        assert_eq!(without.config.check(), Ok(()));

        // The node's view of the rendered genesis has it as a service member.
        let node_net = t
            .member_network(&names.iter().cloned().collect(), &fingerprints)
            .expect("network");
        let m = node_net.member_by_name("x.testnet").expect("member");
        assert_eq!(m.role, ircu3_node::config::Role::Service);
        assert_eq!(node_net.service_ids().len(), 1);

        // Without a service nothing changes.
        t.set_service(None).expect("none");
        assert_eq!(
            t.render(&certs_for(&t)).expect("render").node_tomls,
            plain.node_tomls
        );
        assert!(
            !t.render(&certs_for(&t))
                .expect("render")
                .network_toml
                .contains("service")
        );
    }

    /// `IRCU3_SERVICE_CHECKS`'s entries: in network.toml as `[[registration.check]]` and in the signed config naming
    /// the service member; a config without it has none. Checks need a service member.
    #[test]
    fn service_checks_render_and_sign() {
        let mut t = Topology::quick();
        let g = service_from(Some("x.testnet"), Some("pseudo,query.answer"), None)
            .expect("valid")
            .expect("a service");
        let checks = service_checks(&g, Some("dronecheck")).expect("checks");
        assert!(t.set_service_checks(checks.clone()).is_err(), "no service");
        t.set_service(Some(g)).expect("service");
        t.set_service_checks(checks.clone()).expect("checks");
        assert_eq!(t.service_checks(), checks.as_slice());
        let certs: BTreeMap<String, MemberCert> = t
            .certified_names()
            .into_iter()
            .map(|name| {
                let cert = generate_member_cert(&name);
                (name, cert)
            })
            .collect();
        let rendered = t.render(&certs).expect("render");
        assert!(rendered.network_toml.contains("[[registration.check]]"));
        let net: NetworkConfig = toml::from_str(&rendered.network_toml).expect("parse");
        assert_eq!(net.registration.check, checks);
        let fingerprints: BTreeMap<String, String> = certs
            .iter()
            .map(|(n, c)| (n.clone(), c.sha256_hex.clone()))
            .collect();
        let admin = crate::netconfig::NetworkAdmin::new([9; 32], t.clone(), fingerprints);
        let mut names: Vec<String> = t.initial_members().into_iter().map(|m| m.name).collect();
        names.push("x.testnet".into());
        let signed = admin.signed(&names, 1).expect("signed");
        assert_eq!(signed.config.registration_checks, checks);
        assert_eq!(signed.config.check(), Ok(()));
        let without = admin.signed(&names[..names.len() - 1], 2).expect("signed");
        assert!(without.config.registration_checks.is_empty());
        // Removing the service removes its checks; without checks nothing is rendered.
        t.set_service(None).expect("none");
        assert_eq!(t.service_checks(), []);
        assert!(
            !t.render(&certs_for(&t))
                .expect("render")
                .network_toml
                .contains("registration")
        );
    }

    #[test]
    fn render_is_deterministic() {
        let t = Topology::full();
        let certs = certs_for(&t);
        assert_eq!(
            t.render(&certs).expect("render"),
            t.render(&certs).expect("render")
        );
    }
}
