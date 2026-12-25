//! Loading and validating `node.toml` and `network.toml`.
//!
//! `node.toml` holds this server's identity, listen addresses, certificate paths, tunables and the peers it dials
//! (`[[peer]]`); `network.toml` lists every member and link of the mesh (a member's address is optional). Together
//! they produce an [`IrcdConfig`]: the sans-IO [`NodeConfig`] plus the file-only keys the shell needs.
//! Every error names the file and, where there is one, the field.
//!
//! One parser serves both programs: [`load`] takes the [`Profile`] of the process, and refuses the keys that profile
//! does not run (`p10_listen` and `[[p10_link]]` in `ircd`; client-facing settings in `ircu3-gateway`) and a
//! `server_name` whose network.toml role belongs to another program.

use std::fmt;
use std::net::SocketAddr;
use std::path::{Path, PathBuf};
use std::time::Duration;

use ircu3_core::ids::ServerId;
use ircu3_core::netconfig::{self, NetFeatures, NetLimits, NetQuorum, NetSettings};
use ircu3_irc::config::{
    AdminInfo, CapToggles, ClientBlock, ConnClass, FloodConfig, FloodOverflow, HisConfig, HisStats,
    ResumeConfig, ServerConfig,
};
use ircu3_irc::ipcheck::{IpCheckConfig, IpMask};
use ircu3_irc::lookup::LookupConfig;
use ircu3_irc::oper::OperBlock;
use ircu3_node::config::{
    self as node_config, LinkSpec, Member, NetworkConfig, NodeConfig, Peer, Role,
};
use serde::Deserialize;

use crate::launch::Profile;

mod blocks;
mod p10;
mod ports;
mod seed;

pub use p10::P10LinkConfig;
pub use ports::{ListenerOptions, PortConfig, ProxyMode};
pub use seed::{SeedMode, SeedPlan, seed_plan};

/// Everything `ircd` needs to run one node.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IrcdConfig {
    pub node: NodeConfig,
    pub mesh_listen: SocketAddr,
    /// `None` disables the admin listener.
    pub admin_listen: Option<SocketAddr>,
    /// When set, every admin endpoint requires `Authorization: Bearer <token>`.
    pub admin_token: Option<AdminToken>,
    /// A second admin bearer token that reaches `GET /network-chain` only (`admin::with_tokens`); only with
    /// `admin_token`.
    pub network_chain_token: Option<AdminToken>,
    pub cert: PathBuf,
    pub key: PathBuf,
    /// TLS client listener; `None` disables it.
    pub client_listen: Option<SocketAddr>,
    /// Plaintext client listener; off unless configured.
    pub client_listen_plain: Option<SocketAddr>,
    /// Client listeners with options (`[[port]]`, IRCu's `Port` blocks): TLS, WebSocket, PROXY protocol, mask.
    pub ports: Vec<PortConfig>,
    /// ircu2's `FEAT_WEBSOCKET_ALLOWED_ORIGINS` (`websocket_allowed_origins`): when not empty, a WebSocket upgrade must
    /// carry one of these `Origin`s. Empty (the default): not checked.
    pub websocket_allowed_origins: Vec<String>,
    /// Certificate and key for the client listener; default to the mesh `cert`/`key`.
    pub client_cert: PathBuf,
    pub client_key: PathBuf,
    /// The server name clients see, from the member name (`netconfig::client_server_name`): the name itself when it
    /// is a full DNS name, else `<server_name>.<network.name>`. node.toml's `client_server_name` may only repeat it.
    pub client_server_name: String,
    /// Path of the message of the day, if any.
    pub motd: Option<PathBuf>,
    /// The policy service as the SASL backend (`[policy]`; `crate::policy`). Without it (and without a service
    /// backend) SASL is not offered.
    pub policy: Option<crate::policy::PolicyConfig>,
    /// service-members.md: SASL by a service member instead (`[sasl] backend = "service"`): its name and
    /// the mechanisms offered.
    pub sasl_service: Option<SaslService>,
    /// SASL relayed to the P10 services through the P10 border (`[sasl] backend = "p10"`); the mechanisms come from
    /// the P10 network config.
    pub sasl_p10: bool,
    /// Client connections open at once over all listeners.
    pub max_clients: usize,
    /// Client connections from one IP address (IPv6: one /64) open at once.
    pub max_clients_per_ip: usize,
    /// Client connections from one IPv6 /48 open at once.
    pub max_clients_per_48: usize,
    /// Client TLS handshakes in progress at once.
    pub max_handshakes: usize,
    /// Client TLS handshakes in progress at once from one IP address (IPv6: one /64).
    pub max_handshakes_per_ip: usize,
    /// Log every mesh frame at start (`crate::trace`; `test-control` builds only).
    #[cfg(feature = "test-control")]
    pub trace_frames: bool,
    /// Head-in-sand server hiding (`[his]`); IRCu's defaults (everything hidden) when absent.
    pub his: HisConfig,
    /// IRCu's client flood protection (`[flood]`).
    pub flood: FloodConfig,
    /// ircu3's own message rate limit (`[flood]`), off unless enabled.
    pub msg_rate: MsgRateConfig,
    /// IRCu's IP registry (`[ipcheck]`): connection throttling per address.
    pub ipcheck: IpCheckConfig,
    /// DNS and ident lookups of new clients (`[lookup]`); IRCu's defaults (both on, 9 s) when absent.
    pub lookup: LookupConfig,
    /// WebIRC gateways (`[[webirc]]`).
    pub webirc: Vec<WebircConfig>,
    /// ADMIN's lines (`[admin]`, IRCu's `Admin` block); empty when absent.
    pub admin: AdminInfo,
    /// IRCu's `DEFAULT_LIST_PARAM` (`default_list_param`): the filters of a bare LIST.
    pub default_list_param: Option<String>,
    /// Hot reload (`[upgrade]`).
    pub upgrade: UpgradeConfig,
    /// The Prometheus metrics endpoint (`[metrics]`); off unless configured.
    pub metrics: MetricsConfig,
    /// Operators (`[[oper]]`, IRCu's `Operator` blocks).
    pub opers: Vec<OperBlock>,
    /// IRCu's `CONNEXIT_NOTICES` (`connexit_notices`, off): client connect/exit server notices.
    pub connexit_notices: bool,
    /// ircu3 (`reload_notices`, on): a server's hot reload is a server notice to this server's operators.
    pub reload_notices: bool,
    /// IRCu's `CONFIG_OPERCMDS` (`config_opercmds`, off): OPMODE and CLEARMODE are enabled.
    pub config_opercmds: bool,
    /// Hydra (`hydra_ip_check`, on): a standby must connect from the address its session was enabled from.
    pub hydra_ip_check: bool,
    /// Session resumption (`[resume]`, resume.md); off unless enabled.
    pub resume: ResumeConfig,
    /// Connection rules (`[[client]]`, IRCu's `Client` blocks); stored, enforced from.
    pub clients: Vec<ClientBlock>,
    /// Connection classes (`[[class]]`, IRCu's `Class` blocks), named by `[[client]]`.
    pub classes: Vec<ConnClass>,
    /// `TCP_USER_TIMEOUT` of client sockets (`[flood] tcp_user_timeout_secs`; Linux only).
    pub tcp_user_timeout: Option<Duration>,
    /// IRCv3 capability toggles (`[caps]`, IRCu's `FEAT_CAP_*`); all on when absent.
    pub caps: CapToggles,
    /// IRCv3 STS policy (`[sts]`); none when absent.
    pub sts: Option<ircu3_irc::caps::StsPolicy>,
    /// The members this server dials (`[[peer]]`, IRCu's `Connect` blocks), in file order, then the verified seeds
    /// (`[[seed]]`) of a node without `network_config`; reloaded by `REHASH`.
    pub peers: Vec<Peer>,
    /// A node without `network_config`: its cache and seeds (`config/seed.rs`); `None` with a `network.toml`.
    pub seed_mode: Option<SeedMode>,
    /// Where P10 servers connect to (`p10_listen`, a border's `[[p10_link]] accept_from`); none: P10 links are only
    /// dialled.
    pub p10_listen: Option<SocketAddr>,
    /// The border's links to a P10 network (`[[p10_link]]`, IRCu's `Connect` blocks for P10 servers;
    /// `config/p10.rs`); used only by the member the signed config names as its P10 border. Reloaded by `REHASH`.
    pub p10_links: Vec<P10LinkConfig>,
    /// Registration checks of the signed config this node does not run for its own clients (`[registration]
    /// disable_checks`): names only, never a new or changed check. Reloaded by `REHASH`.
    pub disabled_checks: Vec<String>,
    /// `[registration] forced_nick` (off): a registration check may force the client's nick (ircu2 PR #97).
    pub forced_nick: bool,
    /// The network config `network.toml` describes (`netadmin::net_config_from_toml` at version 0 with no admin key),
    /// for `STATS N`'s on-disk column; `None` without a `network.toml` (seed mode).
    pub network_file: Option<ircu3_core::netconfig::NetConfig>,
}

/// One `[[webirc]]` block (IRCu's `WebIRC` block): a gateway connecting from one of `hosts` with the password of
/// `password_hash` (an argon2id PHC string, as `ircd hash-password` prints) may pass on its users' addresses with
/// `WEBIRC`.
#[derive(Clone, PartialEq, Eq)]
pub struct WebircConfig {
    pub hosts: Vec<IpMask>,
    pub password_hash: String,
    /// Shown in WHOIS (`350`); IRCu's `description`.
    pub description: Option<String>,
}

impl fmt::Debug for WebircConfig {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("WebircConfig")
            .field("hosts", &self.hosts)
            .field("password_hash", &"<redacted>")
            .field("description", &self.description)
            .finish()
    }
}

/// `[upgrade]` of `node.toml`: hot reload (`docs/design/hot-reload.md`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeConfig {
    /// Upgrades without dropping connections: every TLS connection (clients and mesh) is handed to the kernel
    /// (kTLS) at the end of its handshake, so its descriptor can move to the next process. Start-up refuses a
    /// kernel without kTLS, or older than 6.14 (no kTLS rekey). Default: on for Linux builds, off elsewhere.
    pub enabled: bool,
    /// Run with `enabled` on a kernel older than 6.14 anyway (development and test machines): a peer's TLS 1.3
    /// KeyUpdate then closes that connection instead of rekeying it. Logged loudly at start. Default off.
    pub allow_old_kernel: bool,
    /// The binary an upgrade starts (an absolute path); default: the running binary's absolute `argv[0]`.
    pub binary: Option<PathBuf>,
    /// Let a successor whose `max_rules_version` is below the one this server advertised take over (never below
    /// the active rules version). Default off; `ircd upgrade --allow-rules-downgrade` allows it for one upgrade.
    pub allow_rules_downgrade: bool,
    /// How long an upgrade waits for client TLS handshakes in progress before freezing (default 1000).
    pub drain_ms: u64,
    /// Longest freeze: from parking the connections until the successor is ready; longer aborts the upgrade and
    /// the server carries on (default 500, a quarter of the default reachability timeout).
    pub max_freeze_ms: u64,
}

/// `[metrics]` of `node.toml`: the Prometheus metrics endpoint (`GET /metrics`, `crate::metrics`). Off by default:
/// without the table nothing serves `/metrics`.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct MetricsConfig {
    /// A listener of its own that serves `GET /metrics` only (`listen`), so a scraper needs no admin token.
    pub listen: Option<SocketAddr>,
    /// A bearer token `listen` requires (`token`); needed when `listen` is not a loopback address.
    pub token: Option<AdminToken>,
    /// `GET /metrics` on the admin listener too, behind `admin_token` like every admin endpoint (`on_admin`).
    pub on_admin: bool,
}

/// Default [`UpgradeConfig::drain_ms`].
pub const DEFAULT_DRAIN_MS: u64 = 1_000;
/// Default [`UpgradeConfig::max_freeze_ms`].
pub const DEFAULT_MAX_FREEZE_MS: u64 = 500;

// Not derived: the default of `enabled` depends on the target (clippy only sees the non-Linux case as derivable).
#[allow(clippy::derivable_impls)]
impl Default for UpgradeConfig {
    fn default() -> Self {
        UpgradeConfig {
            enabled: cfg!(target_os = "linux"),
            allow_old_kernel: false,
            binary: None,
            allow_rules_downgrade: false,
            drain_ms: DEFAULT_DRAIN_MS,
            max_freeze_ms: DEFAULT_MAX_FREEZE_MS,
        }
    }
}

/// Default [`IrcdConfig::max_clients_per_ip`]: client connections from one IPv4 address or IPv6 /64 open at once
/// Counted at accept, TLS handshakes included. Off by default (65535): IRCu has no per-address limit on
/// concurrent connections; clone limits are left to services.
pub const DEFAULT_MAX_CLIENTS_PER_IP: usize = 65535;
/// Default [`IrcdConfig::max_clients_per_48`]: client connections from one IPv6 /48 open at once. Off by default
/// (65535), as [`DEFAULT_MAX_CLIENTS_PER_IP`].
pub const DEFAULT_MAX_CLIENTS_PER_48: usize = 65535;
/// Default [`IrcdConfig::max_handshakes`]: client TLS handshakes in progress at once over all listeners.
pub const DEFAULT_MAX_HANDSHAKES: usize = 128;
/// Default [`IrcdConfig::max_handshakes_per_ip`]: client TLS handshakes in progress at once from one IPv4 address or
/// IPv6 /64.
pub const DEFAULT_MAX_HANDSHAKES_PER_IP: usize = 3;
/// Shortest accepted `admin_token`.
pub const ADMIN_TOKEN_MIN: usize = 16;
/// Longest accepted `admin_token`.
pub const ADMIN_TOKEN_MAX: usize = 256;

/// The admin API bearer token. `Debug` does not show it.
#[derive(Clone, PartialEq, Eq)]
pub struct AdminToken(pub String);

impl fmt::Debug for AdminToken {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("AdminToken(<redacted>)")
    }
}

/// Software version shown to IRC clients (`002`/`004`/`351`), the admin API and the mesh: the build's version
/// string (`ircu3_version::VERSION`).
pub const VERSION: &str = ircu3_version::VERSION;

impl IrcdConfig {
    /// The client-facing settings of the server; `created` is shown in `003`. Reads the MOTD
    /// file now. SASL is offered only with the policy service (`[policy]`'s `sasl_mechanisms`), as ircu2 offers the
    /// `sasl` capability only while its SASL server is linked (`sasl_available`). `EXTERNAL` needs a TLS client
    /// listener too.
    pub fn server_config(&self, created: &str) -> Result<ServerConfig, ConfigError> {
        let mut s = ServerConfig::new(&self.client_server_name, &self.node.network.name);
        s.version = VERSION.to_string();
        s.created = created.to_string();
        s.motd = match &self.motd {
            Some(path) => Some(motd_lines(&read(path)?)),
            None => None,
        };
        // A TLS `[[port]]` counts too, unless behind Cloudflare (its certificate is Cloudflare's edge, not the user's).
        let tls_listener = self.client_listen.is_some()
            || self
                .ports
                .iter()
                .any(|p| p.tls && p.options.proxy != ProxyMode::Cloudflare);
        // The `sasl` capability lists what the SASL backend offers, and is not offered without one.
        let (plain, external) = match &self.sasl_service {
            Some(svc) => (svc.plain, svc.external),
            None => self
                .policy
                .as_ref()
                .map_or((false, false), |p| (p.sasl_plain, p.sasl_external)),
        };
        s.sasl_plain = plain;
        s.sasl_external = tls_listener && external;
        s.sasl_service = self.sasl_service.as_ref().map(|svc| svc.member.clone());
        s.sasl_p10 = self.sasl_p10;
        // Service members' account lookups go to the policy service.
        s.account_lookup = self.policy.is_some();
        s.his = self.his.clone();
        s.flood = self.flood;
        s.msg_rate_limit = self.msg_rate.enabled;
        s.msg_burst = self.msg_rate.burst;
        s.msg_refill_ms = self.msg_rate.refill_ms;
        s.ipcheck = self.ipcheck.clone();
        s.lookup = self.lookup;
        s.admin = self.admin.clone();
        s.default_list_param = self.default_list_param.clone();
        s.opers = self.opers.clone();
        s.connexit_notices = self.connexit_notices;
        s.reload_notices = self.reload_notices;
        s.config_opercmds = self.config_opercmds;
        s.hydra_ip_check = self.hydra_ip_check;
        s.resume = self.resume;
        s.clients = self.clients.clone();
        s.classes = self.classes.clone();
        s.caps = self.caps;
        s.sts = self.sts;
        s.disabled_checks = self.disabled_checks.clone();
        s.forced_nick = self.forced_nick;
        s.network_file = self.network_file.clone();
        Ok(s)
    }
}

/// The MOTD file's lines, without line endings.
pub fn motd_lines(text: &str) -> Vec<String> {
    text.lines().map(str::to_string).collect()
}

/// Longest `his.servername` accepted (ircu's `HOSTLEN`).
const SERVER_NAME_MAX: usize = ircu3_core::netconfig::HOSTLEN;

/// A configuration problem, naming the file it was found in.
#[derive(Debug, thiserror::Error)]
pub enum ConfigError {
    #[error("{}: cannot read: {source}", path.display())]
    Read {
        path: PathBuf,
        source: std::io::Error,
    },
    /// TOML syntax or shape error; `message` names the offending field (missing, unknown or
    /// mistyped), as reported by the TOML parser.
    #[error("{}{}: {message}", path.display(), Line(*line))]
    Parse {
        path: PathBuf,
        line: Option<usize>,
        message: String,
    },
    #[error("{}: invalid field {field}: {reason}", path.display())]
    Invalid {
        path: PathBuf,
        field: String,
        reason: String,
    },
}

/// Formats an optional 1-based line number as `:<line>`.
struct Line(Option<usize>);

impl fmt::Display for Line {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.0 {
            Some(line) => write!(f, ":{line}"),
            None => Ok(()),
        }
    }
}

/// Why a `node.toml` with `[[kill]]` tables is refused.
const KILL_REMOVED: &str = "[[kill]] blocks are no longer supported: bans are network-wide (GLINE), and a server's \
own config only decides admission ([[client]]) and capacity; remove the [[kill]] tables";

/// `node.toml` as written on disk.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NodeFile {
    server_name: String,
    server_id: u32,
    /// The network's start-up member list; absent: bootstrap from `[[seed]]` (`config/seed.rs`).
    network_config: Option<PathBuf>,
    /// Without `network_config`: where the verified network config is kept (default `network-cache.json` next to
    /// node.toml).
    network_cache: Option<PathBuf>,
    /// Without `network_config`: the members to fetch the signed network config from.
    #[serde(default)]
    seed: Vec<seed::SeedEntry>,
    mesh_listen: String,
    admin_listen: Option<String>,
    admin_token: Option<String>,
    network_chain_token: Option<String>,
    max_clients: Option<usize>,
    max_clients_per_ip: Option<usize>,
    max_clients_per_48: Option<usize>,
    max_handshakes: Option<usize>,
    max_handshakes_per_ip: Option<usize>,
    cert: PathBuf,
    key: PathBuf,
    replay_buffer_max_events: Option<u64>,
    max_rules_version: Option<u16>,
    ack_timeout_ms: Option<u64>,
    heartbeat_interval_ms: Option<u64>,
    reachability_timeout_ms: Option<u64>,
    /// How long a smaller visible set must hold before its leader emits a `Partition`.
    partition_settle_ms: Option<u64>,
    /// The Hydra node lease and the P10 gateway's hub lease (`hydra_lease_check` bounds it).
    hydra_lease_ms: Option<u64>,
    /// The P10 gateway: how long its hub lease must hold without a lapse before it links again.
    p10_lease_stable_secs: Option<u64>,
    /// IRCu's server `pingfreq`: the link Ping timeout and the soft split's `Netsplit` come after twice this.
    ping_freq_secs: Option<u64>,
    gap_retry_ms: Option<u64>,
    snapshot_timeout_ms: Option<u64>,
    join_grace_ms: Option<u64>,
    client_listen: Option<String>,
    client_listen_plain: Option<String>,
    /// ircu2's `FEAT_WEBSOCKET_ALLOWED_ORIGINS`.
    #[serde(default)]
    websocket_allowed_origins: Vec<String>,
    client_cert: Option<PathBuf>,
    client_key: Option<PathBuf>,
    client_server_name: Option<String>,
    motd: Option<PathBuf>,
    /// Removed (configured SASL accounts): read only to be refused with a clear error.
    account: Option<serde::de::IgnoredAny>,
    /// The policy service (SASL backend).
    policy: Option<crate::policy::PolicyFile>,
    /// The SASL backend choice (`[sasl]`): the policy service (the default with `[policy]`) or a service member.
    #[serde(default)]
    sasl: Option<SaslFile>,
    /// Largest snapshot the node reassembles; default 256 MiB.
    max_snapshot_bytes: Option<u64>,
    /// Most bytes of client messages held for one server cut off by a soft split until the heal; default 256 MiB.
    msg_hold_max_bytes: Option<u64>,
    /// ed25519 public key (64 hex digits) the first signed network config must carry.
    network_admin_key: Option<String>,
    /// Log every mesh frame (`test-control` builds only: elsewhere the key is unknown and
    /// refused, as traces show private messages).
    #[cfg(feature = "test-control")]
    #[serde(default)]
    trace_frames: bool,
    /// Head-in-sand: IRCu's `HIS_*` features of this server.
    his: Option<HisEntry>,
    /// IRCu's client flood protection; every key defaults to IRCu's value.
    #[serde(default)]
    flood: FloodFile,
    /// IRCu's IP registry; every key defaults to IRCu's value.
    #[serde(default)]
    ipcheck: IpCheckFile,
    /// DNS and ident lookups; every key defaults to IRCu's value (on, 9 s).
    #[serde(default)]
    lookup: LookupFile,
    #[serde(default)]
    webirc: Vec<WebircEntry>,
    /// IRCu's `Admin` block: what ADMIN shows.
    #[serde(default)]
    admin: AdminFile,
    /// IRCu's `DEFAULT_LIST_PARAM`.
    default_list_param: Option<String>,
    /// Hot reload.
    #[serde(default)]
    upgrade: UpgradeFile,
    /// The Prometheus metrics endpoint.
    metrics: Option<MetricsFile>,
    #[serde(default)]
    oper: Vec<OperEntry>,
    /// IRCu's `CONNEXIT_NOTICES`.
    connexit_notices: Option<bool>,
    /// Hot reload notices (ircu3).
    reload_notices: Option<bool>,
    /// IRCu's `CONFIG_OPERCMDS`.
    config_opercmds: Option<bool>,
    /// Hydra standbys must come from the session's address.
    hydra_ip_check: Option<bool>,
    /// Session resumption (resume.md); every key defaults to `ResumeConfig::default()` (off).
    #[serde(default)]
    resume: ResumeFile,
    /// Test-only switches (`[test]`); only `test-control` builds accept any of them set.
    #[serde(default)]
    test: TestFile,
    /// IRCu's `Kill` blocks, removed (bans are network-wide): read only to be refused with a clear error.
    #[serde(default)]
    kill: Option<serde::de::IgnoredAny>,
    /// IRCu's `Client` blocks.
    #[serde(default)]
    client: Vec<blocks::ClientEntry>,
    /// IRCu's connection classes.
    #[serde(default)]
    class: Vec<blocks::ClassEntry>,
    /// IRCu's `FEAT_CAP_*`: every key defaults to on.
    #[serde(default)]
    caps: blocks::CapsFile,
    /// The IRCv3 STS policy.
    #[serde(default)]
    sts: Option<blocks::StsFile>,
    /// The members this server dials (IRCu's `Connect` blocks).
    #[serde(default)]
    peer: Vec<PeerEntry>,
    /// Where P10 servers connect to (`config/p10.rs`).
    p10_listen: Option<String>,
    /// The border's P10 links (`config/p10.rs`).
    #[serde(default)]
    p10_link: Vec<p10::P10LinkEntry>,
    /// Client listeners with options (IRCu's `Port` blocks; `config/ports.rs`).
    #[serde(default)]
    port: Vec<ports::PortEntry>,
    /// This node's part in the network's registration checks (`[registration]`).
    #[serde(default)]
    registration: RegistrationFile,
}

/// The `[sasl]` table of `node.toml` (service-members.md): which backend answers SASL.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct SaslFile {
    /// `"policy"` (the policy service of `[policy]`), `"service"` (the service member `service`) or `"p10"` (the P10
    /// services through the P10 border). Absent: `policy` when `[policy]` is configured, else no SASL.
    #[serde(default)]
    backend: Option<String>,
    /// The service member that answers SASL (its network.toml member name), with `backend = "service"`.
    #[serde(default)]
    service: Option<String>,
    /// The mechanisms offered with `backend = "service"` (`PLAIN`, `EXTERNAL`); default both. `EXTERNAL` also needs a
    /// TLS client listener.
    #[serde(default)]
    mechanisms: Option<Vec<String>>,
}

/// SASL by a service member (`[sasl] backend = "service"`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SaslService {
    /// The service member's name.
    pub member: String,
    pub plain: bool,
    pub external: bool,
}

/// The `[sasl]` table checked against the network and `[policy]`: the service backend, if chosen. Never both
/// backends: a service backend beside `[policy]` is an error (no silent fallback from one to the other).
fn sasl_service(
    f: Option<SaslFile>,
    has_policy: bool,
    network: &NetworkConfig,
) -> Result<Option<SaslService>, (&'static str, String)> {
    let Some(f) = f else {
        return Ok(None);
    };
    match f.backend.as_deref() {
        None | Some("policy") => {
            if f.backend.is_some() && !has_policy {
                return Err(("sasl.backend", "\"policy\" needs a [policy] table".into()));
            }
            if f.service.is_some() || f.mechanisms.is_some() {
                return Err((
                    "sasl.service",
                    "service and mechanisms belong to backend = \"service\"".into(),
                ));
            }
            Ok(None)
        }
        Some("service") => {
            if has_policy {
                return Err((
                    "sasl.backend",
                    "\"service\" with a [policy] table: choose one SASL backend (remove [policy] or the [sasl] \
                     backend)"
                        .into(),
                ));
            }
            let Some(member) = f.service else {
                return Err(("sasl.service", "required with backend = \"service\"".into()));
            };
            if !network
                .members
                .iter()
                .any(|m| m.name == member && m.role == ircu3_node::config::Role::Service)
            {
                return Err((
                    "sasl.service",
                    format!("{member:?} is no member of role \"service\" in network.toml"),
                ));
            }
            let mechs = f
                .mechanisms
                .unwrap_or_else(|| vec!["PLAIN".into(), "EXTERNAL".into()]);
            let (mut plain, mut external) = (false, false);
            for m in &mechs {
                match m.to_ascii_uppercase().as_str() {
                    "PLAIN" => plain = true,
                    "EXTERNAL" => external = true,
                    _ => {
                        return Err(("sasl.mechanisms", format!("{m:?} is not PLAIN or EXTERNAL")));
                    }
                }
            }
            if !plain && !external {
                return Err(("sasl.mechanisms", "empty".into()));
            }
            Ok(Some(SaslService {
                member,
                plain,
                external,
            }))
        }
        Some("p10") => {
            if has_policy {
                return Err((
                    "sasl.backend",
                    "\"p10\" with a [policy] table: choose one SASL backend (remove [policy] or the [sasl] \
                     backend)"
                        .into(),
                ));
            }
            if f.service.is_some() || f.mechanisms.is_some() {
                return Err((
                    "sasl.service",
                    "service and mechanisms belong to backend = \"service\" (with \"p10\" the mechanisms are \
                     the P10 network config's sasl.mechanisms)"
                        .into(),
                ));
            }
            Ok(None)
        }
        Some(other) => Err((
            "sasl.backend",
            format!("{other:?} is not \"policy\", \"service\" or \"p10\""),
        )),
    }
}

/// The `[registration]` table of `node.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct RegistrationFile {
    /// Names of the signed config's `[[registration.check]]` entries this node does not run. An unknown name is a
    /// warning when the server starts (the signed config may drop a check before the node config does), not an error.
    #[serde(default)]
    disable_checks: Vec<String>,
    /// A registration check may force the client's nick (`NICK <nick>`, ircu2 PR #97's iauth `f`).
    #[serde(default)]
    forced_nick: bool,
}

/// One `[[peer]]` of `node.toml`: `name` (a member) and, unless the network config gives the member an address,
/// `address`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct PeerEntry {
    name: String,
    address: Option<String>,
}

/// The `[test]` table of `node.toml`: switches for test networks. Parsed by every build so that a release build can
/// name the key it refuses; only `test-control` builds accept a switch turned on.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct TestFile {
    /// Lets `max_rules_version` name rules this build carries but does not release yet:
    /// `NodeConfig::allow_unreleased_rules`.
    allow_unreleased_rules: Option<bool>,
    /// Checkpoints (split-semantics.md): `NodeConfig::checkpoint_interval_ms` (default 10 min), so
    /// a test network takes time and growth checkpoints often (the sim's `IRCU3_SIM_CHECKPOINT_MS`).
    checkpoint_interval_ms: Option<u64>,
    /// `NodeConfig::checkpoint_max_events` (default 50 000): a checkpoint once the log and archive hold this many.
    checkpoint_max_events: Option<u64>,
    /// `NodeConfig::netsplit_delay_ms`: a soft split ends this long after its `Partition` instead of after the stage
    /// 2 timer (0: at once), so a test network shows clients IRCu's netsplit without waiting twice `ping_freq`.
    netsplit_delay_ms: Option<u64>,
}

/// One `[[oper]]` entry of `node.toml`: who may `OPER` here, as which class of the signed network
/// config, optionally narrowed to some servers, optionally with client certificates as a second factor.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperEntry {
    name: String,
    password_hash: String,
    hosts: Vec<String>,
    /// The operator class granted (required; a `[oper_class.<name>]` of the signed network config).
    class: Option<String>,
    /// `"network"` (the class's scope) or member names narrowing it.
    scope: Option<ScopeValue>,
    /// SHA-256 fingerprints; if given, the client must present one of these certificates.
    #[serde(default)]
    cert_sha256: Vec<String>,
    /// Removed with local operators: read only to be refused with a clear error.
    local: Option<serde::de::IgnoredAny>,
    /// Removed: privileges come from the class.
    privs: Option<serde::de::IgnoredAny>,
    /// Renamed to `cert_sha256` (a list).
    tls_fingerprint: Option<serde::de::IgnoredAny>,
}

/// A scope as `network.toml`'s `[oper_class.*]` and `node.toml`'s `[[oper]]` write it: `"network"` or a
/// list of member names.
#[derive(Debug, Clone, Deserialize)]
#[serde(untagged)]
enum ScopeValue {
    One(String),
    Many(Vec<String>),
}

impl ScopeValue {
    /// `None` for `"network"`, else the member names (each one of `members`, none twice, at least one); `Err` says
    /// why not.
    fn names(&self, members: &[String]) -> Result<Option<Vec<String>>, String> {
        match self {
            ScopeValue::One(s) if s == "network" => Ok(None),
            ScopeValue::One(s) => Err(format!(
                "{s:?}: a scope is \"network\" or a list of member names"
            )),
            ScopeValue::Many(names) if names.is_empty() => {
                Err("an empty scope list (use \"network\" for the whole network)".to_string())
            }
            ScopeValue::Many(names) => {
                let mut out: Vec<String> = Vec::with_capacity(names.len());
                for n in names {
                    let Some(m) = members.iter().find(|m| m.eq_ignore_ascii_case(n)) else {
                        return Err(format!("{n:?} is not a member of the network"));
                    };
                    if out.contains(m) {
                        return Err(format!("{n:?} is named twice"));
                    }
                    out.push(m.clone());
                }
                Ok(Some(out))
            }
        }
    }
}

/// What `node.toml` says about `[[account]]` entries.
const ACCOUNT_REMOVED: &str = "[[account]] (SASL accounts in node.toml) is removed: SASL accounts come from the \
     policy service; configure it in [policy] (cservice-api), or leave SASL off (no sasl capability) without one";

/// What `node.toml` says about an old-style `[[oper]]` field.
const OPER_LOCAL_REMOVED: &str = "local operators are removed: every operator is network-wide; name \
     a `class` of the signed network config and narrow it with `scope = [\"<member>\", …]` instead";
const OPER_PRIVS_REMOVED: &str = "per-entry privileges are removed: privileges come from the \
     operator class (`[oper_class.<name>] privs = [...]` in network.toml, signed); name it with `class = \"<name>\"`";
const OPER_TLS_FP_RENAMED: &str = "renamed: use `cert_sha256 = [\"<64 hex digits>\", …]` (any one of them is the required second factor)";

/// A SHA-256 fingerprint as config files write it (64 hex digits, `:` separators allowed), as lowercase hex.
fn fingerprint(fp: &str) -> Option<String> {
    let digits: String = fp.chars().filter(|c| *c != ':').collect();
    let mut bytes = [0u8; 32];
    hex::decode_to_slice(&digits, &mut bytes).ok()?;
    Some(hex::encode(bytes))
}

// The fields warned about by `warn_weak_hash` on this thread (tests read them instead of capturing the log, whose
// callsite interest other test threads share).
#[cfg(test)]
thread_local! {
    static WEAK_HASH_WARNINGS: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
}

/// A password hash (`field` of `who`) with argon2 parameters below `ircd hash-password`'s (`auth::weak_params`) is
/// allowed (tests use cheap hashes) but warned about at load (`[[oper]]` and `[[webirc]]` entries).
fn warn_weak_hash(field: &str, who: &str, phc: &str) {
    if crate::auth::weak_params(phc) {
        #[cfg(test)]
        WEAK_HASH_WARNINGS.with(|w| w.borrow_mut().push(field.to_string()));
        tracing::warn!(
            field,
            who,
            "password hash uses argon2 parameters below m=19456, t=2; rehash with `ircd hash-password`"
        );
    }
}

/// Validates the `[[oper]]` entries against the network's member names; an error is `(field, reason)`.
fn oper_config(
    entries: Vec<OperEntry>,
    members: &[String],
) -> Result<Vec<OperBlock>, (&'static str, String)> {
    let mut out = Vec::with_capacity(entries.len());
    for (i, e) in entries.into_iter().enumerate() {
        let token = |s: &str| !s.is_empty() && s.bytes().all(|b| b.is_ascii_graphic());
        if !token(&e.name) {
            return Err((
                "oper.name",
                format!("block {i}: must be printable ASCII without spaces"),
            ));
        }
        if e.local.is_some() {
            return Err(("oper.local", format!("block {i}: {OPER_LOCAL_REMOVED}")));
        }
        if e.privs.is_some() {
            return Err(("oper.privs", format!("block {i}: {OPER_PRIVS_REMOVED}")));
        }
        if e.tls_fingerprint.is_some() {
            return Err((
                "oper.tls_fingerprint",
                format!("block {i}: {OPER_TLS_FP_RENAMED}"),
            ));
        }
        if e.hosts.is_empty() {
            return Err((
                "oper.hosts",
                format!("block {i}: at least one host is required"),
            ));
        }
        if let Some(h) = e.hosts.iter().find(|h| !token(h) || h.ends_with('@')) {
            return Err((
                "oper.hosts",
                format!("block {i}: {h:?} is not a user@host mask"),
            ));
        }
        crate::auth::check_phc(&e.password_hash).map_err(|why| {
            (
                "oper.password_hash",
                format!(
                    "block {i}: {why}; expected an argon2id PHC string ($argon2id$...) as printed by `ircd hash-password`"
                ),
            )
        })?;
        warn_weak_hash(
            "oper.password_hash",
            &format!("oper {:?}", e.name),
            &e.password_hash,
        );
        let class = match e.class {
            None => {
                return Err((
                    "oper.class",
                    format!(
                        "block {i}: required: the operator class granted (`[oper_class.<name>]` of the signed network \
                         config; the defaults are helper, oper and admin)"
                    ),
                ));
            }
            Some(c) if !ircu3_core::oper::class_name_ok(&c) => {
                return Err((
                    "oper.class",
                    format!("block {i}: {c:?} is not a class name ([a-z0-9_-], 1 to 32)"),
                ));
            }
            Some(c) => c,
        };
        let scope = match &e.scope {
            None => None,
            Some(v) => v
                .names(members)
                .map_err(|why| ("oper.scope", format!("block {i}: {why}")))?,
        };
        let mut cert_sha256 = Vec::with_capacity(e.cert_sha256.len());
        for fp in &e.cert_sha256 {
            let Some(hex) = fingerprint(fp) else {
                return Err((
                    "oper.cert_sha256",
                    format!(
                        "block {i}: {fp:?} is not a SHA-256 (64 hex digits, `:` separators allowed)"
                    ),
                ));
            };
            cert_sha256.push(hex);
        }
        out.push(OperBlock {
            name: e.name,
            password_hash: e.password_hash,
            hosts: e.hosts,
            class,
            scope,
            cert_sha256,
        });
    }
    Ok(out)
}

/// One `[oper_class.<name>]` table of `network.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct OperClassEntry {
    /// IRCu privilege names (`kill`, `gline`, …; any case).
    #[serde(default)]
    privs: Vec<String>,
    /// `"network"` or member names.
    scope: ScopeValue,
}

/// The `[lookup]` table of `node.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct LookupFile {
    /// Reverse DNS with forward confirmation (on; IRCu `NODNS` off).
    dns: Option<bool>,
    /// RFC 1413 ident (on).
    ident: Option<bool>,
    /// IRCu `AUTH_TIMEOUT` in milliseconds (9000).
    timeout_ms: Option<u64>,
    /// Connections looked up at once, at least 1 (256); more skip their lookups.
    max_inflight: Option<usize>,
}

/// The `[resume]` table of `node.toml` (resume.md).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct ResumeFile {
    /// Offer `undernet.org/resume` (off).
    enabled: Option<bool>,
    /// Offer it on TLS connections only, and refuse to resume a session that was not on TLS (on).
    tls_only: Option<bool>,
    /// A session with an account resumes only after SASL as that account (off).
    sasl_first: Option<bool>,
    /// Seconds a session is held after its connection was lost (60).
    hold_secs: Option<u64>,
    /// Seconds `BRB` holds a session (60).
    brb_secs: Option<u64>,
    /// Hold the session when a resumable connection goes without `QUIT` (on).
    hold_on_disconnect: Option<bool>,
    /// A ping timeout holds too (on).
    hold_on_ping_timeout: Option<bool>,
    /// `RESUME` attempts per connection, at least 1 (3).
    max_attempts: Option<u32>,
}

/// Longest hold `[resume]` accepts, in seconds.
const RESUME_MAX_SECS: u64 = 3_600;

/// The `[resume]` table over its defaults; an error is `(field, reason)`.
fn resume_config(f: &ResumeFile) -> Result<ResumeConfig, (&'static str, String)> {
    let mut c = ResumeConfig::default();
    let secs = |field: &'static str, v: u64| {
        if (1..=RESUME_MAX_SECS).contains(&v) {
            Ok(v)
        } else {
            Err((field, format!("must be within 1..={RESUME_MAX_SECS}")))
        }
    };
    if let Some(v) = f.enabled {
        c.enabled = v;
    }
    if let Some(v) = f.tls_only {
        c.tls_only = v;
    }
    if let Some(v) = f.sasl_first {
        c.sasl_first = v;
    }
    if let Some(v) = f.hold_secs {
        c.hold_secs = secs("resume.hold_secs", v)?;
    }
    if let Some(v) = f.brb_secs {
        c.brb_secs = secs("resume.brb_secs", v)?;
    }
    if let Some(v) = f.hold_on_disconnect {
        c.hold_on_disconnect = v;
    }
    if let Some(v) = f.hold_on_ping_timeout {
        c.hold_on_ping_timeout = v;
    }
    if let Some(v) = f.max_attempts {
        if v == 0 {
            return Err(("resume.max_attempts", "must be greater than 0".into()));
        }
        c.max_attempts = v;
    }
    Ok(c)
}

/// One `[[webirc]]` entry of `node.toml`.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct WebircEntry {
    hosts: Vec<String>,
    password_hash: String,
    description: Option<String>,
}

/// Longest `webirc.description` accepted.
const WEBIRC_DESCRIPTION_MAX: usize = 160;

/// The `[lookup]` table over IRCu's defaults; an error is `(field, reason)`.
fn lookup_config(f: &LookupFile) -> Result<LookupConfig, (&'static str, String)> {
    let mut c = LookupConfig::IRCU;
    if let Some(v) = f.dns {
        c.dns = v;
    }
    if let Some(v) = f.ident {
        c.ident = v;
    }
    if let Some(v) = f.timeout_ms {
        if v == 0 {
            return Err(("lookup.timeout_ms", "must be greater than 0".into()));
        }
        c.timeout_ms = v;
    }
    if let Some(v) = f.max_inflight {
        if v == 0 {
            return Err(("lookup.max_inflight", "must be greater than 0".into()));
        }
        c.max_inflight = v;
    }
    Ok(c)
}

/// Validates the `[[webirc]]` entries; an error is `(field, reason)`.
fn webirc_config(entries: Vec<WebircEntry>) -> Result<Vec<WebircConfig>, (&'static str, String)> {
    let mut out = Vec::with_capacity(entries.len());
    for (i, e) in entries.into_iter().enumerate() {
        if e.hosts.is_empty() {
            return Err((
                "webirc.hosts",
                format!("block {i}: at least one host is required"),
            ));
        }
        let mut hosts = Vec::with_capacity(e.hosts.len());
        for h in &e.hosts {
            hosts.push(IpMask::parse(h).ok_or_else(|| {
                (
                    "webirc.hosts",
                    format!("block {i}: {h:?} is not an IP address or addr/bits mask"),
                )
            })?);
        }
        crate::auth::check_phc(&e.password_hash).map_err(|why| {
            (
                "webirc.password_hash",
                format!(
                    "block {i}: {why}; expected an argon2id PHC string ($argon2id$...) as printed by `ircd hash-password`"
                ),
            )
        })?;
        warn_weak_hash(
            "webirc.password_hash",
            &format!("webirc block {i}"),
            &e.password_hash,
        );
        if let Some(d) = &e.description
            && (d.len() > WEBIRC_DESCRIPTION_MAX || d.chars().any(char::is_control))
        {
            return Err((
                "webirc.description",
                format!(
                    "block {i}: must be at most {WEBIRC_DESCRIPTION_MAX} bytes without control characters"
                ),
            ));
        }
        out.push(WebircConfig {
            hosts,
            password_hash: e.password_hash,
            description: e.description,
        });
    }
    Ok(out)
}

/// `[admin]` in `node.toml` (IRCu's `Admin { Location; Location; Contact; }`): ADMIN's `257`, `258` and `259`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AdminFile {
    location1: Option<String>,
    location2: Option<String>,
    contact: Option<String>,
}

/// Longest `[admin]` text and `default_list_param` accepted.
const ADMIN_TEXT_MAX: usize = 160;

/// `[admin]` as ADMIN shows it; an error is `(field, reason)`.
fn admin_config(f: AdminFile) -> Result<AdminInfo, (&'static str, String)> {
    let text = |field: &'static str, t: Option<String>| {
        let t = t.unwrap_or_default();
        if t.len() <= ADMIN_TEXT_MAX && !t.chars().any(char::is_control) {
            Ok(t)
        } else {
            Err((
                field,
                format!("must be at most {ADMIN_TEXT_MAX} bytes without control characters"),
            ))
        }
    };
    Ok(AdminInfo {
        location1: text("admin.location1", f.location1)?,
        location2: text("admin.location2", f.location2)?,
        contact: text("admin.contact", f.contact)?,
    })
}

/// `default_list_param`: one line of printable ASCII (LIST parses it, and lists everything if it is bad).
fn default_list_param(p: Option<String>) -> Result<Option<String>, (&'static str, String)> {
    match p {
        Some(p) if p.len() > ADMIN_TEXT_MAX || !p.bytes().all(|b| (b' '..=b'~').contains(&b)) => {
            Err((
                "default_list_param",
                format!("must be at most {ADMIN_TEXT_MAX} printable ASCII characters"),
            ))
        }
        p => Ok(p),
    }
}

/// The `[upgrade]` table of `node.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct UpgradeFile {
    enabled: Option<bool>,
    allow_old_kernel: Option<bool>,
    binary: Option<PathBuf>,
    allow_rules_downgrade: Option<bool>,
    drain_ms: Option<u64>,
    max_freeze_ms: Option<u64>,
}

/// The `[metrics]` table of `node.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct MetricsFile {
    listen: Option<String>,
    token: Option<String>,
    on_admin: Option<bool>,
}

/// `[his]` in `node.toml`: each key overrides IRCu's default (every flag `true`, `servername = "*.<network>"`,
/// `serverinfo = "The <network> Underworld"`, no `urlservers`; `[his.stats]` every letter hidden but `u` and `w`).
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct HisEntry {
    whois_servername: Option<bool>,
    who_servername: Option<bool>,
    who_hopcount: Option<bool>,
    map: Option<bool>,
    links: Option<bool>,
    whois_idletime: Option<bool>,
    remote: Option<bool>,
    netsplit: Option<bool>,
    modewho: Option<bool>,
    snotices: Option<bool>,
    snotices_oper_only: Option<bool>,
    debug_oper_only: Option<bool>,
    wallops: Option<bool>,
    trace: Option<bool>,
    webirc: Option<bool>,
    banwho: Option<bool>,
    killwho: Option<bool>,
    rewrite: Option<bool>,
    /// `[his.stats]`: `HIS_STATS_<letter>` by letter (`a = false`) and `HIS_STATS_IAUTH` as `iauth`.
    #[serde(default)]
    stats: std::collections::BTreeMap<String, bool>,
    servername: Option<String>,
    serverinfo: Option<String>,
    urlservers: Option<String>,
}

/// Longest `his.serverinfo` / `his.urlservers` accepted.
const HIS_TEXT_MAX: usize = 160;

/// `[his]` over IRCu's defaults for `network`; an error is `(field, reason)`.
fn his_config(entry: Option<HisEntry>, network: &str) -> Result<HisConfig, (&'static str, String)> {
    let mut his = HisConfig::ircu(network);
    let Some(e) = entry else {
        return Ok(his);
    };
    for (flag, value) in [
        (&mut his.whois_servername, e.whois_servername),
        (&mut his.who_servername, e.who_servername),
        (&mut his.who_hopcount, e.who_hopcount),
        (&mut his.map, e.map),
        (&mut his.links, e.links),
        (&mut his.whois_idletime, e.whois_idletime),
        (&mut his.remote, e.remote),
        (&mut his.netsplit, e.netsplit),
        (&mut his.modewho, e.modewho),
        (&mut his.snotices, e.snotices),
        (&mut his.snotices_oper_only, e.snotices_oper_only),
        (&mut his.debug_oper_only, e.debug_oper_only),
        (&mut his.wallops, e.wallops),
        (&mut his.trace, e.trace),
        (&mut his.webirc, e.webirc),
        (&mut his.banwho, e.banwho),
        (&mut his.killwho, e.killwho),
        (&mut his.rewrite, e.rewrite),
    ] {
        if let Some(v) = value {
            *flag = v;
        }
    }
    for (key, hide) in &e.stats {
        let mut letters = key.chars();
        let known = match (letters.next(), letters.next()) {
            _ if key == "iauth" => {
                his.stats.iauth = *hide;
                true
            }
            (Some(letter), None) => his.stats.set(letter, *hide),
            _ => false,
        };
        if !known {
            return Err((
                "his.stats",
                format!(
                    "unknown key {key:?}: one of the letters {} or `iauth`",
                    HisStats::LETTERS
                ),
            ));
        }
    }
    if let Some(name) = e.servername {
        // Shown as one parameter of 312/352: one printable word.
        let ok = (1..=SERVER_NAME_MAX).contains(&name.len())
            && !name.starts_with(':')
            && name.bytes().all(|b| b.is_ascii_graphic());
        if !ok {
            return Err((
                "his.servername",
                format!(
                    "{name:?} must be 1..={SERVER_NAME_MAX} printable ASCII characters without spaces, not starting with ':'"
                ),
            ));
        }
        his.servername = name;
    }
    let text = |field: &'static str, t: String| {
        if t.len() <= HIS_TEXT_MAX && !t.chars().any(char::is_control) {
            Ok(t)
        } else {
            Err((
                field,
                format!("must be at most {HIS_TEXT_MAX} bytes without control characters"),
            ))
        }
    };
    if let Some(info) = e.serverinfo {
        his.serverinfo = text("his.serverinfo", info)?;
    }
    if let Some(url) = e.urlservers {
        his.urlservers = Some(text("his.urlservers", url)?);
    }
    Ok(his)
}

/// The `[ipcheck]` table of `node.toml` (IRCu's `IPCHECK_*` features and `IPcheck { except }`).
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct IpCheckFile {
    clone_limit: Option<u32>,
    clone_period: Option<u32>,
    clone_48_limit: Option<u32>,
    clone_48_period: Option<u32>,
    clone_delay: Option<u32>,
    /// Addresses never throttled (`addr` or `addr/bits`).
    #[serde(default)]
    except: Vec<String>,
}

/// The `[flood]` table of `node.toml`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct FloodFile {
    /// IRCu `CLIENT_FLOOD` (1024).
    client_flood: Option<usize>,
    /// IRCu `CLIENT_TAG_FLOOD` (8192; 0 disables).
    client_tag_flood: Option<usize>,
    /// IRCu's per-command input lag (on).
    client_throttle: Option<bool>,
    /// ircu3's own message rate limit (an extra: off).
    msg_rate_limit: Option<bool>,
    /// Its burst of messages (20).
    msg_burst: Option<u32>,
    /// Milliseconds per regained message (500).
    msg_refill_ms: Option<u64>,
    /// Operators skip the input lag (off: IRCu charges them).
    oper_lag_exempt: Option<bool>,
    /// Over the receive-queue limit: `"throttle"` (default) or `"kill"` (IRCu).
    overflow: Option<String>,
    /// A throttle this long without a break is `Excess Flood` (300).
    throttle_max_secs: Option<u64>,
    /// Throttled connections per IP address or IPv6 /64 (2).
    max_throttled_per_ip: Option<u32>,
    /// Throttled connections in percent of the client capacity (5).
    max_throttled_percent: Option<u32>,
    /// `TCP_USER_TIMEOUT` of client sockets in seconds (Linux; 180; 0: the kernel's default).
    tcp_user_timeout_secs: Option<u64>,
    /// Hydra: a primary promoted this recently that overflows its SendQ quits instead of handing off (600).
    sendq_handoff_window_secs: Option<u64>,
}

/// The message rate limit settings of `[flood]`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct MsgRateConfig {
    pub enabled: bool,
    pub burst: u32,
    pub refill_ms: u64,
}

/// `network.toml` as written on disk.
#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkFile {
    network: NetworkSection,
    member: Vec<MemberEntry>,
    #[serde(default)]
    link: Vec<LinkEntry>,
    /// Network features for `ircd network sign`; a node's own config ignores them (features only take effect through
    /// a signed config).
    #[serde(default)]
    features: NetFeatures,
    /// Network limits for `ircd network sign` (IRCu's defaults when absent); ignored by a node's own config, like
    /// `features`.
    #[serde(default)]
    limits: NetLimits,
    /// Quorum recovery parameters for `ircd network sign` (`suspend_ms`, `floor_votes`; the defaults when absent);
    /// ignored by a node's own config, like `features`.
    #[serde(default)]
    quorum: NetQuorum,
    /// Network-wide IRCu settings for `ircd network sign` (`host_hiding`, `hidden_host`,
    /// `hidden_ip`; IRCu's defaults when absent); ignored by a node's own config, like `features`.
    #[serde(default)]
    settings: NetSettings,
    /// Nick jupes for `ircd network sign` (IRCu's `Jupe { nick }` blocks, network-wide); ignored by a node's own
    /// config, like `features`.
    #[serde(default)]
    jupe: JupeSection,
    /// Operator classes for `ircd network sign` (operator classes, `[oper_class.<name>]`); absent: the default classes
    /// (helper, oper, admin). Ignored by a node's own config, like `features`.
    #[serde(default)]
    oper_class: Option<std::collections::BTreeMap<String, OperClassEntry>>,
    /// The P10 border for `ircd network sign` (p10-border.md: `name`, `numeric`, `description`, `gateway`,
    /// `oper_class`, `uworld`, `servers`, `uplinks`); absent: no border. Ignored by a node's own config, like `features`.
    #[serde(default)]
    p10: Option<ircu3_core::p10::P10Config>,
    /// Registration checks for `ircd network sign` (`[[registration.check]]`); none
    /// when absent. Ignored by a node's own config, like `features`.
    #[serde(default)]
    registration: NetRegistrationSection,
    /// S-lines for `ircd network sign` (`[sline]`: `hold_timeout`, `hold_timeout_block`); absent: S-lines disabled.
    /// The spam filter is the service member granted the `sline` scope. Ignored by a node's own config, like
    /// `features`.
    #[serde(default)]
    sline: Option<ircu3_core::sline::SlineConfig>,
    /// Service member grants for `ircd network sign` (`[[service]]`, service-members.md); none when absent. Ignored
    /// by a node's own config, like `features`.
    #[serde(default)]
    service: Vec<ircu3_core::service::ServiceGrant>,
}

/// The `[registration]` table of `network.toml`: `[[registration.check]]` entries.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetRegistrationSection {
    #[serde(default)]
    check: Vec<ircu3_core::regcheck::RegCheck>,
}

/// The `[jupe]` table of `network.toml`: `nick = "a,b"` or `nick = ["a", "b,c"]`.
#[derive(Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct JupeSection {
    #[serde(default)]
    nick: NickList,
}

/// One comma-separated string or a list of them (IRCu writes `nick = "a,b";`, possibly several times).
#[derive(Debug, Deserialize)]
#[serde(untagged)]
enum NickList {
    One(String),
    Many(Vec<String>),
}

impl Default for NickList {
    fn default() -> Self {
        NickList::Many(Vec::new())
    }
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct NetworkSection {
    name: String,
    casemapping: String,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct MemberEntry {
    name: String,
    id: u32,
    role: Role,
    /// Optional: a network that keeps addresses out of the signed config leaves it out (`[[peer]] address`).
    #[serde(default)]
    address: Option<String>,
    /// Certificate pins: the SHA-256 of the certificate's DER; one string or a list.
    #[serde(default, deserialize_with = "ircu3_core::netconfig::deserialize_pins")]
    cert_sha256: Vec<String>,
    /// Key pins: the SHA-256 of the certificate's public key (SubjectPublicKeyInfo DER); one string or a list.
    #[serde(default, deserialize_with = "ircu3_core::netconfig::deserialize_pins")]
    key_sha256: Vec<String>,
    /// Majority vote weight; absent = role default (1 hub, 0 leaf).
    #[serde(default)]
    votes: Option<u16>,
    /// Optional public client address (`host:port`, a client TLS port) Hydra suggests to clients in `HYDRA SERVERS`;
    /// distinct from the mesh `address`. Members without one are never suggested.
    #[serde(default)]
    client_address: Option<String>,
}

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct LinkEntry {
    a: String,
    b: String,
}

/// Reads `node.toml` at `path` and the `network.toml` it references, then validates both.
/// A relative `network_config` path is resolved against the directory of `node.toml`. Without `network_config` the
/// network comes from the verified cache a seed bootstrap wrote ([`seed_plan`], `crate::bootstrap`).
pub fn load(path: &Path, profile: Profile) -> Result<IrcdConfig, ConfigError> {
    let node_text = read(path)?;
    let node_file: NodeFile = parse(path, &node_text)?;
    check_profile_keys(path, &node_text, profile)?;
    let Some(network_config) = node_file.network_config.clone() else {
        return seed::load(path, node_file, profile);
    };
    seed::refuse_seed_keys(path, &node_file)?;
    let network_path = match path.parent() {
        Some(dir) if network_config.is_relative() => dir.join(&network_config),
        _ => network_config,
    };
    let network_text = read(&network_path)?;
    let network = parse_network(&network_path, &network_text)?;
    let mut cfg = build(path, &network_path, node_file, network, profile)?;
    // The tables only `ircd network sign` reads are not checked at start: one that does not parse leaves the file's
    // config out (`STATS N` shows `none`) rather than failing the start.
    cfg.network_file =
        crate::netadmin::net_config_from_toml(&network_path, &network_text, 0, [0; 32]).ok();
    Ok(cfg)
}

/// The top-level keys `ircu3-gateway` reads. The others configure client service (listeners, client limits, SASL,
/// registration, opers, lookups, ...): a gateway takes no clients, so it refuses them rather than ignore them.
/// `account` and `kill` are listed so that their own removal errors are the ones reported.
const GATEWAY_KEYS: &[&str] = &[
    "server_name",
    "server_id",
    "network_config",
    "network_cache",
    "seed",
    "mesh_listen",
    "admin_listen",
    "admin_token",
    "network_chain_token",
    "cert",
    "key",
    "replay_buffer_max_events",
    "max_rules_version",
    "ack_timeout_ms",
    "heartbeat_interval_ms",
    "reachability_timeout_ms",
    "partition_settle_ms",
    "hydra_lease_ms",
    "p10_lease_stable_secs",
    "ping_freq_secs",
    "gap_retry_ms",
    "snapshot_timeout_ms",
    "join_grace_ms",
    "max_snapshot_bytes",
    "msg_hold_max_bytes",
    "network_admin_key",
    "trace_frames",
    "client_server_name",
    "motd",
    "admin",
    "his",
    "upgrade",
    "metrics",
    "peer",
    "p10_listen",
    "p10_link",
    "test",
    "account",
    "kill",
];

/// The P10 border's keys, which only `ircu3-gateway` reads.
const P10_KEYS: &[&str] = &["p10_listen", "p10_link", "p10_lease_stable_secs"];

/// Refuses a top-level key of `text` (the node config at `path`, already parsed as a `NodeFile`, so every key is a
/// known one) that `profile` does not run.
fn check_profile_keys(path: &Path, text: &str, profile: Profile) -> Result<(), ConfigError> {
    let Ok(table) = toml::from_str::<toml::Table>(text) else {
        return Ok(());
    };
    let refused = table.keys().find_map(|key| {
        let reason = match profile {
            Profile::Server if P10_KEYS.contains(&key.as_str()) => {
                "P10 links run on ircu3-gateway (gateway.toml), not the ircd"
            }
            Profile::Gateway if !GATEWAY_KEYS.contains(&key.as_str()) => {
                "ircu3-gateway takes no clients: client-facing settings belong in an ircd's node.toml"
            }
            _ => return None,
        };
        Some((key.clone(), reason))
    });
    match refused {
        Some((field, reason)) => Err(ConfigError::Invalid {
            path: path.to_path_buf(),
            field,
            reason: reason.to_string(),
        }),
        None => Ok(()),
    }
}

/// Refuses running `server_name` under `profile` when its role in `network` belongs to another program: a service
/// member runs on `ircu3-service`, a gateway member on `ircu3-gateway`, hubs and leaves on the ircd.
fn check_member_role(
    profile: Profile,
    server_name: &str,
    network: &NetworkConfig,
) -> Result<(), (&'static str, String)> {
    let Some(role) = network
        .members
        .iter()
        .find(|m| m.name == server_name)
        .map(|m| m.role)
    else {
        // Not a member: `NodeConfig::validate` says so.
        return Ok(());
    };
    let fits = match profile {
        Profile::Server => matches!(role, Role::Hub | Role::Leaf),
        Profile::Gateway => role == Role::Gateway,
    };
    if fits {
        return Ok(());
    }
    let (role, runs_on) = match role {
        Role::Hub => ("hub", "the ircd"),
        Role::Leaf => ("leaf", "the ircd"),
        Role::Service => ("service", "ircu3-service"),
        Role::Gateway => ("gateway", "ircu3-gateway"),
    };
    Err((
        "server_name",
        format!(
            "{server_name:?} is a {role} member in network.toml: a {role} member runs on {runs_on}, not {}",
            profile.program()
        ),
    ))
}

/// Parses `network.toml` text; `path` is used in error messages only.
pub fn parse_network(path: &Path, text: &str) -> Result<NetworkConfig, ConfigError> {
    let file: NetworkFile = parse(path, text)?;
    Ok(NetworkConfig {
        name: file.network.name,
        casemapping: file.network.casemapping,
        members: file
            .member
            .into_iter()
            .map(|m| Member {
                name: m.name,
                id: ServerId(m.id),
                role: m.role,
                address: m.address,
                cert_sha256: m.cert_sha256,
                key_sha256: m.key_sha256,
                votes: m.votes,
                client_address: m.client_address,
            })
            .collect(),
        links: file
            .link
            .into_iter()
            .map(|l| LinkSpec { a: l.a, b: l.b })
            .collect(),
    })
}

/// The `[features]` table of `network.toml` text (all off when absent); `path` is used in error messages.
pub fn parse_network_features(path: &Path, text: &str) -> Result<NetFeatures, ConfigError> {
    let file: NetworkFile = parse(path, text)?;
    Ok(file.features)
}

/// The `[limits]` table of `network.toml` text (IRCu's defaults when absent, e.g. `nicklen = 12`); `path` is used
/// in error messages. The range is checked when the config is signed (`NetConfig::check`).
pub fn parse_network_limits(path: &Path, text: &str) -> Result<NetLimits, ConfigError> {
    let file: NetworkFile = parse(path, text)?;
    Ok(file.limits)
}

/// The `[quorum]` table of `network.toml` text (split-semantics.md Addendum A1: `suspend_ms`, one hour, and
/// `floor_votes`, 1, when absent); `path` is used in error messages. Values are checked when the config is signed
/// (`NetConfig::check`).
pub fn parse_network_quorum(path: &Path, text: &str) -> Result<NetQuorum, ConfigError> {
    let file: NetworkFile = parse(path, text)?;
    Ok(file.quorum)
}

/// The `[settings]` table of `network.toml` text (IRCu's defaults when absent: `host_hiding = true`, `hidden_host =
/// "users.undernet.org"`, `hidden_ip = "127.0.0.1"`); `path` is used in error messages. Values are checked when the
/// config is signed (`NetConfig::check`).
pub fn parse_network_settings(path: &Path, text: &str) -> Result<NetSettings, ConfigError> {
    let file: NetworkFile = parse(path, text)?;
    Ok(file.settings)
}

/// The nick jupes of the `[jupe]` table of `network.toml` text (none when absent), as IRCu's `addNickJupes` (`hash.c`
/// 367-402) reads them: each string split at commas, empty items skipped, a nick already listed (case-insensitively)
/// kept once. `path` is used in error messages. The nicks are checked when the config is signed (`NetConfig::check`).
pub fn parse_network_nick_jupes(path: &Path, text: &str) -> Result<Vec<String>, ConfigError> {
    let file: NetworkFile = parse(path, text)?;
    let strings = match file.jupe.nick {
        NickList::One(s) => vec![s],
        NickList::Many(v) => v,
    };
    let mut out: Vec<String> = Vec::new();
    for nick in strings.iter().flat_map(|s| s.split(',')) {
        let folded = ircu3_core::rules::casefold_rfc1459(nick);
        if !nick.is_empty()
            && !out
                .iter()
                .any(|n| ircu3_core::rules::casefold_rfc1459(n) == folded)
        {
            out.push(nick.to_string());
        }
    }
    Ok(out)
}

/// The `[p10]` table of `network.toml` text (p10-border.md): the mesh's P10 server (`name`, `numeric`
/// 0..=4095, `description`), the `gateway` member that hosts the link, the P10 operators' `oper_class` (`oper` when
/// absent), the `uworld` servers (IRCu's U:lines: their `ACCOUNT`s and KILLs apply), the allowed P10 server name masks
/// (`servers`; empty: any) and the `uplinks`, the P10 servers the gateway may be directly linked to. `None` when absent. `path` is used in error messages; the table is checked when the config
/// is signed (`NetConfig::check`).
pub fn parse_network_p10(
    path: &Path,
    text: &str,
) -> Result<Option<ircu3_core::p10::P10Config>, ConfigError> {
    let file: NetworkFile = parse(path, text)?;
    Ok(file.p10)
}

/// The `[[registration.check]]` entries of `network.toml` text, in file order: `name`,
/// `server`, `kind` (`dronecheck`, `verify` or `custom` with a `query` template), `hold` (`soft`), `timeout_ms`
/// (5000), `wait_for_sasl` (true), `on_unreachable` (`accept`). None when absent. `path` is used in error messages; the
/// checks are checked when the config is signed (`NetConfig::check`).
pub fn parse_network_registration_checks(
    path: &Path,
    text: &str,
) -> Result<Vec<ircu3_core::regcheck::RegCheck>, ConfigError> {
    let file: NetworkFile = parse(path, text)?;
    Ok(file.registration.check)
}

/// The `[sline]` table of `network.toml` text (ircu2's netconf `sline.*`): the `hold_timeout` in seconds (60) and
/// `hold_timeout_block` (true). `None` when absent: S-lines are disabled. The spam filter is the service member whose
/// `[[service]]` grant holds the `sline` scope. `path` is used in error messages; the table is checked when the config
/// is signed (`NetConfig::check`).
pub fn parse_network_sline(
    path: &Path,
    text: &str,
) -> Result<Option<ircu3_core::sline::SlineConfig>, ConfigError> {
    let file: NetworkFile = parse(path, text)?;
    Ok(file.sline)
}

/// The `[[service]]` grants of `network.toml` text (service-members.md), sorted by member name as the signed config
/// keeps them: `member`, `scopes` (names, e.g. `["pseudo", "account.set"]`), `nicks` (globs), `max_pseudo_users`
/// (4), `umodes` (none), `gline_max_ms` (0: IRCu's 7 days), `oper_classes` (none; the classes `user.opmode` may
/// grant, the first the default).
/// None when absent; checked when the config is signed (`NetConfig::check`).
pub fn parse_network_services(
    path: &Path,
    text: &str,
) -> Result<Vec<ircu3_core::service::ServiceGrant>, ConfigError> {
    let file: NetworkFile = parse(path, text)?;
    let mut grants = file.service;
    grants.sort_by(|a, b| a.member.cmp(&b.member));
    Ok(grants)
}

/// The operator classes of `network.toml` text: each `[oper_class.<name>]` table with `privs` (IRCu
/// privilege names, any case; retired ones refused) and `scope` (`"network"` or member names, turned into ids);
/// `ircu3_core::oper::default_oper_classes` when the file has no `oper_class` table. Sorted by name. `path` is used in
/// error messages; names and bounds are checked again when the config is signed (`NetConfig::check`).
pub fn parse_network_oper_classes(
    path: &Path,
    text: &str,
) -> Result<Vec<ircu3_core::oper::OperClass>, ConfigError> {
    use ircu3_core::oper::{OperClass, OperScope, class_name_ok};
    use ircu3_core::privs::{Priv, Privs};
    let file: NetworkFile = parse(path, text)?;
    let Some(classes) = file.oper_class else {
        return Ok(ircu3_core::oper::default_oper_classes());
    };
    let invalid = |name: &str, field: &str, reason: String| ConfigError::Invalid {
        path: path.to_path_buf(),
        field: format!("oper_class.{name}{field}"),
        reason,
    };
    let names: Vec<String> = file.member.iter().map(|m| m.name.clone()).collect();
    let mut out = Vec::with_capacity(classes.len());
    for (name, entry) in classes {
        if !class_name_ok(&name) {
            return Err(invalid(
                &name,
                "",
                "a class name is 1 to 32 of a-z, 0-9, _ and -".to_string(),
            ));
        }
        let mut privs = Privs::NONE;
        for p in &entry.privs {
            let Some(q) = Priv::from_name(p) else {
                return Err(invalid(
                    &name,
                    ".privs",
                    format!(
                        "{p:?} is not a privilege (retired ones, LOCAL_* and PROPAGATE, are refused)"
                    ),
                ));
            };
            privs.set(q);
        }
        let scope = match entry
            .scope
            .names(&names)
            .map_err(|why| invalid(&name, ".scope", why))?
        {
            None => OperScope::Network,
            Some(members) => {
                let mut ids: Vec<ServerId> = members
                    .iter()
                    .filter_map(|n| file.member.iter().find(|m| &m.name == n))
                    .map(|m| ServerId(m.id))
                    .collect();
                ids.sort();
                OperScope::Servers(ids)
            }
        };
        out.push(OperClass { name, privs, scope });
    }
    Ok(out)
}

/// Parses `node.toml` text against an already loaded network; paths are used in error messages.
#[cfg(test)]
fn parse_node(
    node_path: &Path,
    node_text: &str,
    network_path: &Path,
    network: NetworkConfig,
) -> Result<IrcdConfig, ConfigError> {
    parse_node_as(Profile::Server, node_path, node_text, network_path, network)
}

/// [`parse_node`] for the process `profile`.
#[cfg(test)]
fn parse_node_as(
    profile: Profile,
    node_path: &Path,
    node_text: &str,
    network_path: &Path,
    network: NetworkConfig,
) -> Result<IrcdConfig, ConfigError> {
    let file: NodeFile = parse(node_path, node_text)?;
    check_profile_keys(node_path, node_text, profile)?;
    build(node_path, network_path, file, network, profile)
}

fn build(
    node_path: &Path,
    network_path: &Path,
    f: NodeFile,
    network: NetworkConfig,
    profile: Profile,
) -> Result<IrcdConfig, ConfigError> {
    let invalid = |field: &str, reason: String| ConfigError::Invalid {
        path: node_path.to_path_buf(),
        field: field.to_string(),
        reason,
    };
    let addr = |field: &str, s: &str| -> Result<SocketAddr, ConfigError> {
        s.parse().map_err(|e| {
            invalid(
                field,
                format!("{s:?} is not an ip:port socket address: {e}"),
            )
        })
    };
    let admin_key = admin_key(node_path, &f)?;
    let mesh_listen = addr("mesh_listen", &f.mesh_listen)?;
    let admin_listen = f
        .admin_listen
        .as_deref()
        .map(|s| addr("admin_listen", s))
        .transpose()?;
    let client_listen = f
        .client_listen
        .as_deref()
        .map(|s| addr("client_listen", s))
        .transpose()?;
    let client_listen_plain = f
        .client_listen_plain
        .as_deref()
        .map(|s| addr("client_listen_plain", s))
        .transpose()?;
    let p10_listen = f
        .p10_listen
        .as_deref()
        .map(|s| addr("p10_listen", s))
        .transpose()?;
    let metrics_listen = f
        .metrics
        .as_ref()
        .and_then(|m| m.listen.as_deref())
        .map(|s| addr("metrics.listen", s))
        .transpose()?;
    let ports = ports::port_config(f.port).map_err(|(field, reason)| invalid(field, reason))?;
    let websocket_allowed_origins = ports::allowed_origins(f.websocket_allowed_origins)
        .map_err(|(field, reason)| invalid(field, reason))?;
    // Each listener needs its own address.
    let mut listeners = vec![
        ("mesh_listen", Some(mesh_listen)),
        ("admin_listen", admin_listen),
        ("client_listen", client_listen),
        ("client_listen_plain", client_listen_plain),
        ("p10_listen", p10_listen),
        ("metrics.listen", metrics_listen),
    ];
    listeners.extend(ports.iter().map(|p| ("port.address", Some(p.address))));
    for (i, (field, a)) in listeners.iter().enumerate() {
        let Some(a) = a else { continue };
        if let Some((other, _)) = listeners[..i].iter().find(|(_, b)| b.as_ref() == Some(a)) {
            return Err(invalid(field, format!("{a} is already used by {other}")));
        }
    }
    let (client_cert, client_key) = match (f.client_cert, f.client_key) {
        (Some(c), Some(k)) => (c, k),
        (None, None) => (f.cert.clone(), f.key.clone()),
        (Some(_), None) => {
            return Err(invalid(
                "client_key",
                "required when client_cert is set".into(),
            ));
        }
        (None, Some(_)) => {
            return Err(invalid(
                "client_cert",
                "required when client_key is set".into(),
            ));
        }
    };
    // Every server shows this server by the one name its member name gives; a node-local override would be seen on
    // this node only. The key stays accepted with that name, so configs that spell it out keep loading.
    let client_server_name = netconfig::client_server_name(&f.server_name, &network.name);
    if let Some(name) = f.client_server_name
        && !name.eq_ignore_ascii_case(&client_server_name)
    {
        return Err(invalid(
            "client_server_name",
            format!(
                "{name:?} differs from this server's name {client_server_name:?}, the name every server shows it by \
                 (its network.toml member name when that is a full DNS name, else <member>.<network>); remove \
                 client_server_name, or name the member {name:?} in network.toml (its certificate's SAN must match)"
            ),
        ));
    }
    if f.account.is_some() {
        return Err(invalid("account", ACCOUNT_REMOVED.to_string()));
    }
    let policy = f
        .policy
        .map(|p| crate::policy::policy_config(p, &f.cert, &f.key))
        .transpose()
        .map_err(|(field, reason)| invalid(field, reason))?;
    let sasl_p10 = f
        .sasl
        .as_ref()
        .is_some_and(|s| s.backend.as_deref() == Some("p10"));
    let sasl_service = sasl_service(f.sasl, policy.is_some(), &network)
        .map_err(|(field, reason)| invalid(field, reason))?;
    check_member_role(profile, &f.server_name, &network)
        .map_err(|(field, reason)| invalid(field, reason))?;
    let his = his_config(f.his, &network.name).map_err(|(field, reason)| invalid(field, reason))?;
    let admin = admin_config(f.admin).map_err(|(field, reason)| invalid(field, reason))?;
    let default_list_param = default_list_param(f.default_list_param)
        .map_err(|(field, reason)| invalid(field, reason))?;
    let token = |field: &str, t: Option<String>| {
        t.map(|t| {
            let ok = (ADMIN_TOKEN_MIN..=ADMIN_TOKEN_MAX).contains(&t.len())
                && t.bytes().all(|b| b.is_ascii_graphic());
            if ok {
                Ok(AdminToken(t))
            } else {
                Err(invalid(
                    field,
                    format!(
                        "must be {ADMIN_TOKEN_MIN}..={ADMIN_TOKEN_MAX} printable ASCII characters without spaces"
                    ),
                ))
            }
        })
        .transpose()
    };
    let admin_token = token("admin_token", f.admin_token)?;
    let network_chain_token = token("network_chain_token", f.network_chain_token)?;
    // The chain-only token narrows what a holder reaches; without admin_token the admin API is open anyway.
    if network_chain_token.is_some() && admin_token.is_none() {
        return Err(invalid(
            "network_chain_token",
            "needs admin_token: without it every admin endpoint is open".into(),
        ));
    }
    if network_chain_token.is_some() && network_chain_token == admin_token {
        return Err(invalid(
            "network_chain_token",
            "must differ from admin_token".into(),
        ));
    }
    let metrics = match f.metrics {
        None => MetricsConfig::default(),
        Some(m) => {
            let metrics = MetricsConfig {
                listen: metrics_listen,
                token: token("metrics.token", m.token)?,
                on_admin: m.on_admin.unwrap_or(false),
            };
            check_metrics(&metrics, admin_listen, admin_token.as_ref())
                .map_err(|(field, reason)| invalid(field, reason))?;
            metrics
        }
    };
    // An admin API anyone on the network can reach must not be open: `/state` shows every user's host and every
    // channel key, `/network-config` and `/upgrade` act on the server.
    if let Some(a) = admin_listen
        && !a.ip().is_loopback()
        && admin_token.is_none()
    {
        return Err(invalid(
            "admin_listen",
            format!(
                "{a} is not a loopback address and admin_token is not set: set admin_token \
                 ({ADMIN_TOKEN_MIN}..={ADMIN_TOKEN_MAX} characters) or listen on 127.0.0.1"
            ),
        ));
    }
    let positive = |field: &str, v: Option<usize>, default: usize| match v {
        Some(0) => Err(invalid(field, "must be greater than 0".into())),
        v => Ok(v.unwrap_or(default)),
    };
    let max_clients = positive(
        "max_clients",
        f.max_clients,
        ircu3_irc::config::DEFAULT_MAX_CLIENTS,
    )?;
    let max_clients_per_ip = positive(
        "max_clients_per_ip",
        f.max_clients_per_ip,
        DEFAULT_MAX_CLIENTS_PER_IP,
    )?;
    let max_clients_per_48 = positive(
        "max_clients_per_48",
        f.max_clients_per_48,
        DEFAULT_MAX_CLIENTS_PER_48,
    )?;
    let max_handshakes = positive("max_handshakes", f.max_handshakes, DEFAULT_MAX_HANDSHAKES)?;
    let max_handshakes_per_ip = positive(
        "max_handshakes_per_ip",
        f.max_handshakes_per_ip,
        DEFAULT_MAX_HANDSHAKES_PER_IP,
    )?;

    let flood = flood_config(&f.flood).map_err(|(field, reason)| invalid(field, reason))?;
    let msg_rate = msg_rate_config(&f.flood).map_err(|(field, reason)| invalid(field, reason))?;
    let ipcheck = ipcheck_config(&f.ipcheck).map_err(|(field, reason)| invalid(field, reason))?;
    let lookup = lookup_config(&f.lookup).map_err(|(field, reason)| invalid(field, reason))?;
    let resume = resume_config(&f.resume).map_err(|(field, reason)| invalid(field, reason))?;
    let webirc = webirc_config(f.webirc).map_err(|(field, reason)| invalid(field, reason))?;
    let member_names: Vec<String> = network.members.iter().map(|m| m.name.clone()).collect();
    let opers =
        oper_config(f.oper, &member_names).map_err(|(field, reason)| invalid(field, reason))?;
    // A P10 server may take neither a member's name nor the server name clients see for it.
    let mesh_names: Vec<String> = network
        .members
        .iter()
        .flat_map(|m| {
            [
                m.name.clone(),
                netconfig::client_server_name(&m.name, &network.name),
            ]
        })
        .collect();
    let p10_links = p10::p10_links(node_path, f.p10_link, &mesh_names, p10_listen.is_some())
        .map_err(|(field, reason)| invalid(field, reason))?;
    if f.kill.is_some() {
        return Err(invalid("kill", KILL_REMOVED.to_string()));
    }
    let classes = blocks::class_config(f.class, flood.client_flood)
        .map_err(|(field, reason)| invalid(field, reason))?;
    let tcp_user_timeout = tcp_user_timeout(&f.flood);
    let clients = blocks::client_config(f.client, &classes)
        .map_err(|(field, reason)| invalid(field, reason))?;
    let caps = blocks::caps_config(&f.caps);
    let sts =
        blocks::sts_config(f.sts.as_ref()).map_err(|(field, reason)| invalid(field, reason))?;

    let upgrade = upgrade_config(&f.upgrade).map_err(|(field, reason)| invalid(field, reason))?;
    let peers: Vec<Peer> = f
        .peer
        .into_iter()
        .map(|p| Peer {
            name: p.name,
            address: p.address,
        })
        .collect();
    node_config::validate_peers(&f.server_name, &network, &peers).map_err(|e| {
        let node_config::ConfigError::Invalid { field, reason } = e;
        invalid(&field, reason)
    })?;

    let mut node = NodeConfig::with_defaults(&f.server_name, ServerId(f.server_id), network);
    let d = &mut node;
    // The audit (`/audit`) is a test-control endpoint: a release build keeps no copy of its own events.
    d.audit_own_events = cfg!(feature = "test-control");
    if let Some(v) = f.replay_buffer_max_events {
        d.replay_buffer_max_events = v;
    }
    if let Some(v) = f.max_rules_version {
        d.max_rules_version = v;
    }
    if f.test.allow_unreleased_rules == Some(true) {
        if !cfg!(feature = "test-control") {
            return Err(invalid(
                "test.allow_unreleased_rules",
                "only test-control builds run unreleased rules".into(),
            ));
        }
        d.allow_unreleased_rules = true;
    }
    for (field, value, slot) in [
        (
            "test.checkpoint_interval_ms",
            f.test.checkpoint_interval_ms,
            &mut d.checkpoint_interval_ms,
        ),
        (
            "test.checkpoint_max_events",
            f.test.checkpoint_max_events,
            &mut d.checkpoint_max_events,
        ),
    ] {
        let Some(v) = value else {
            continue;
        };
        if !cfg!(feature = "test-control") {
            return Err(invalid(
                field,
                "only test-control builds take checkpoint knobs".into(),
            ));
        }
        if v == 0 {
            return Err(invalid(field, "must be greater than 0".into()));
        }
        *slot = v;
    }
    if let Some(v) = f.test.netsplit_delay_ms {
        if !cfg!(feature = "test-control") {
            return Err(invalid(
                "test.netsplit_delay_ms",
                "only test-control builds take the netsplit switch".into(),
            ));
        }
        d.netsplit_delay_ms = Some(v);
    }
    if let Some(v) = f.ack_timeout_ms {
        d.ack_timeout_ms = v;
    }
    if let Some(v) = f.heartbeat_interval_ms {
        d.heartbeat_interval_ms = v;
    }
    if let Some(v) = f.reachability_timeout_ms {
        d.reachability_timeout_ms = v;
    }
    if let Some(v) = f.partition_settle_ms {
        d.partition_settle_ms = v;
    }
    if let Some(v) = f.hydra_lease_ms {
        d.hydra_lease_ms = v;
    }
    if let Some(v) = f.p10_lease_stable_secs {
        d.p10_lease_stable_ms = v.saturating_mul(1_000);
    }
    if let Some(v) = f.ping_freq_secs {
        let ms = v.saturating_mul(1_000);
        if ms < node_config::MIN_PING_FREQ_MS {
            return Err(invalid(
                "ping_freq_secs",
                format!(
                    "must be at least {} (seconds)",
                    node_config::MIN_PING_FREQ_MS / 1_000
                ),
            ));
        }
        d.ping_freq_ms = ms;
    }
    if let Some(v) = f.gap_retry_ms {
        d.gap_retry_ms = v;
    }
    if let Some(v) = f.snapshot_timeout_ms {
        d.snapshot_timeout_ms = v;
    }
    if let Some(v) = f.join_grace_ms {
        d.join_grace_ms = v;
    }
    if let Some(v) = f.max_snapshot_bytes {
        d.max_snapshot_bytes = v;
    }
    if let Some(v) = f.msg_hold_max_bytes {
        d.msg_hold_max_bytes = v;
    }
    d.admin_key = admin_key;
    // Zero intervals would make the shell spin on timers; a zero size would refuse everything.
    for (field, v) in [
        ("replay_buffer_max_events", node.replay_buffer_max_events),
        ("ack_timeout_ms", node.ack_timeout_ms),
        ("heartbeat_interval_ms", node.heartbeat_interval_ms),
        ("reachability_timeout_ms", node.reachability_timeout_ms),
        ("gap_retry_ms", node.gap_retry_ms),
        ("snapshot_timeout_ms", node.snapshot_timeout_ms),
        ("join_grace_ms", node.join_grace_ms),
        ("max_snapshot_bytes", node.max_snapshot_bytes),
        ("msg_hold_max_bytes", node.msg_hold_max_bytes),
    ] {
        if v == 0 {
            return Err(invalid(field, "must be greater than 0".into()));
        }
    }

    node.validate().map_err(|e| {
        let node_config::ConfigError::Invalid { field, reason } = e;
        // Fields of the network document are reported against network.toml.
        let in_network = ["network.", "member", "link"]
            .iter()
            .any(|p| field.starts_with(p));
        ConfigError::Invalid {
            path: if in_network { network_path } else { node_path }.to_path_buf(),
            field,
            reason,
        }
    })?;

    // The reachable set is refreshed once per heartbeat tick, so a peer's last beacon is up to one heartbeat old when
    // it is judged: a timeout that does not span at least two heartbeats drops healthy peers in and out of reach from
    // tick to tick (and with them the majority).
    if node.reachability_timeout_ms < node.heartbeat_interval_ms.saturating_mul(2) {
        return Err(invalid(
            "reachability_timeout_ms",
            format!(
                "must be at least twice heartbeat_interval_ms ({} ms), or healthy peers flap in and out of reach",
                node.heartbeat_interval_ms
            ),
        ));
    }

    // A hot-reload freeze stalls this node's beacons; if it can last as long as the peers'
    // reachability timeout, every upgrade looks like a netsplit to them (users hidden, flooded
    // messages dropped). Keep the freeze cap at most half the timeout (default 500 of 2000 ms).
    if upgrade.max_freeze_ms.saturating_mul(2) > node.reachability_timeout_ms {
        return Err(invalid(
            "upgrade.max_freeze_ms",
            format!(
                "must be at most half of reachability_timeout_ms ({} ms), or an upgrade looks like a netsplit to the peers",
                node.reachability_timeout_ms
            ),
        ));
    }

    Ok(IrcdConfig {
        node,
        mesh_listen,
        admin_listen,
        admin_token,
        network_chain_token,
        cert: f.cert,
        key: f.key,
        client_listen,
        client_listen_plain,
        ports,
        websocket_allowed_origins,
        client_cert,
        client_key,
        client_server_name,
        motd: f.motd,
        policy,
        sasl_service,
        sasl_p10,
        max_clients,
        max_clients_per_ip,
        max_clients_per_48,
        max_handshakes,
        max_handshakes_per_ip,
        #[cfg(feature = "test-control")]
        trace_frames: f.trace_frames,
        his,
        flood,
        msg_rate,
        ipcheck,
        lookup,
        webirc,
        admin,
        default_list_param,
        upgrade,
        metrics,
        opers,
        connexit_notices: f.connexit_notices.unwrap_or(false),
        reload_notices: f.reload_notices.unwrap_or(true),
        config_opercmds: f.config_opercmds.unwrap_or(false),
        hydra_ip_check: f.hydra_ip_check.unwrap_or(true),
        resume,
        clients,
        classes,
        tcp_user_timeout,
        caps,
        sts,
        peers,
        seed_mode: None,
        p10_listen,
        p10_links,
        disabled_checks: f.registration.disable_checks.clone(),
        forced_nick: f.registration.forced_nick,
        network_file: None,
    })
}

/// Checks a `[metrics]` table: it must serve somewhere, `on_admin` needs the admin listener, and its own listener is
/// open only on loopback (the member names and the mesh's links are not public). An error is `(field, reason)`.
fn check_metrics(
    m: &MetricsConfig,
    admin_listen: Option<SocketAddr>,
    admin_token: Option<&AdminToken>,
) -> Result<(), (&'static str, String)> {
    if m.listen.is_none() && !m.on_admin {
        return Err((
            "metrics",
            "serves nothing: set listen, or on_admin = true (or remove the table)".into(),
        ));
    }
    if m.on_admin && admin_listen.is_none() {
        return Err((
            "metrics.on_admin",
            "needs admin_listen: /metrics would be served on the admin listener".into(),
        ));
    }
    match (m.listen, &m.token) {
        (None, Some(_)) => Err((
            "metrics.token",
            "guards metrics.listen only; set listen (on the admin listener admin_token applies)"
                .into(),
        )),
        (Some(_), Some(t)) if Some(t) == admin_token => Err((
            "metrics.token",
            "must differ from admin_token (a scraper should not hold the admin token)".into(),
        )),
        (Some(a), None) if !a.ip().is_loopback() => Err((
            "metrics.listen",
            format!(
                "{a} is not a loopback address and metrics.token is not set: set token \
                 ({ADMIN_TOKEN_MIN}..={ADMIN_TOKEN_MAX} characters) or listen on 127.0.0.1"
            ),
        )),
        _ => Ok(()),
    }
}

/// The `[upgrade]` table over its defaults; an error is `(field, reason)`.
fn upgrade_config(f: &UpgradeFile) -> Result<UpgradeConfig, (&'static str, String)> {
    let d = UpgradeConfig::default();
    if let Some(b) = &f.binary
        && !b.is_absolute()
    {
        return Err(("upgrade.binary", "must be an absolute path".into()));
    }
    for (field, v) in [
        ("upgrade.drain_ms", f.drain_ms),
        ("upgrade.max_freeze_ms", f.max_freeze_ms),
    ] {
        if v.is_some_and(|v| !(1..=60_000).contains(&v)) {
            return Err((field, "must be 1 to 60000".into()));
        }
    }
    Ok(UpgradeConfig {
        enabled: f.enabled.unwrap_or(d.enabled),
        allow_old_kernel: f.allow_old_kernel.unwrap_or(false),
        binary: f.binary.clone(),
        allow_rules_downgrade: f.allow_rules_downgrade.unwrap_or(false),
        drain_ms: f.drain_ms.unwrap_or(d.drain_ms),
        max_freeze_ms: f.max_freeze_ms.unwrap_or(d.max_freeze_ms),
    })
}

/// The `[ipcheck]` table over IRCu's defaults; an error is `(field, reason)`.
fn ipcheck_config(f: &IpCheckFile) -> Result<IpCheckConfig, (&'static str, String)> {
    let mut c = IpCheckConfig::default();
    for (field, v, slot) in [
        ("ipcheck.clone_limit", f.clone_limit, &mut c.clone_limit),
        (
            "ipcheck.clone_48_limit",
            f.clone_48_limit,
            &mut c.clone_48_limit,
        ),
    ] {
        if let Some(v) = v {
            if v == 0 {
                return Err((field, "must be greater than 0".into()));
            }
            *slot = v;
        }
    }
    for (v, slot) in [
        (f.clone_period, &mut c.clone_period),
        (f.clone_48_period, &mut c.clone_48_period),
        (f.clone_delay, &mut c.clone_delay),
    ] {
        if let Some(v) = v {
            *slot = i64::from(v);
        }
    }
    for mask in &f.except {
        let parsed = IpMask::parse(mask).ok_or_else(|| {
            (
                "ipcheck.except",
                format!("{mask:?} is not an IP address or addr/bits mask"),
            )
        })?;
        c.except.push(parsed);
    }
    Ok(c)
}

/// The message rate limit of `[flood]` over the server's defaults; an error is `(field, reason)`.
fn msg_rate_config(f: &FloodFile) -> Result<MsgRateConfig, (&'static str, String)> {
    let d = ServerConfig::new("", "");
    let c = MsgRateConfig {
        enabled: f.msg_rate_limit.unwrap_or(d.msg_rate_limit),
        burst: f.msg_burst.unwrap_or(d.msg_burst),
        refill_ms: f.msg_refill_ms.unwrap_or(d.msg_refill_ms),
    };
    if c.burst == 0 {
        return Err(("flood.msg_burst", "must be greater than 0".into()));
    }
    if c.refill_ms == 0 {
        return Err(("flood.msg_refill_ms", "must be greater than 0".into()));
    }
    Ok(c)
}

/// The `[flood]` table over IRCu's defaults; an error is `(field, reason)`.
fn flood_config(f: &FloodFile) -> Result<FloodConfig, (&'static str, String)> {
    let mut c = FloodConfig::DEFAULT;
    if let Some(v) = f.client_flood {
        if v == 0 {
            return Err(("flood.client_flood", "must be greater than 0".into()));
        }
        c.client_flood = v;
    }
    if let Some(v) = f.client_tag_flood {
        c.client_tag_flood = v;
    }
    if let Some(v) = f.client_throttle {
        c.client_throttle = v;
    }
    if let Some(v) = f.oper_lag_exempt {
        c.oper_lag_exempt = v;
    }
    if let Some(v) = &f.overflow {
        c.overflow = match v.as_str() {
            "throttle" => FloodOverflow::Throttle,
            "kill" => FloodOverflow::Kill,
            _ => {
                return Err((
                    "flood.overflow",
                    format!("{v:?}: expected \"throttle\" or \"kill\""),
                ));
            }
        };
    }
    if let Some(v) = f.throttle_max_secs {
        if v == 0 {
            return Err(("flood.throttle_max_secs", "must be greater than 0".into()));
        }
        c.throttle_max_secs = v;
    }
    if let Some(v) = f.max_throttled_per_ip {
        c.max_throttled_per_ip = v;
    }
    if let Some(v) = f.max_throttled_percent {
        if v > 100 {
            return Err(("flood.max_throttled_percent", "must be 0 to 100".into()));
        }
        c.max_throttled_percent = v;
    }
    if let Some(v) = f.sendq_handoff_window_secs {
        c.sendq_handoff_window_secs = v;
    }
    Ok(c)
}

/// `[flood] tcp_user_timeout_secs` (0: the kernel's default). Linux only: elsewhere the option does not exist and
/// the setting is ignored.
fn tcp_user_timeout(f: &FloodFile) -> Option<Duration> {
    match f.tcp_user_timeout_secs {
        Some(0) => None,
        Some(s) => Some(Duration::from_secs(s)),
        None => crate::runtime::DEFAULT_TCP_USER_TIMEOUT,
    }
}

/// A server name safe to send to clients as a prefix and parameter.
/// The permission bits of `path` if group or others have any access (`mode & 0o077`), as for
/// files that hold secrets. `Ok(None)` on non-Unix platforms.
pub fn loose_mode(path: &Path) -> std::io::Result<Option<u32>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
        Ok((mode & 0o077 != 0).then_some(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(None)
    }
}

/// The permission bits of `path` if group or others may write it (`mode & 0o022`). `Ok(None)` on non-Unix platforms.
pub fn writable_mode(path: &Path) -> std::io::Result<Option<u32>> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let mode = std::fs::metadata(path)?.permissions().mode() & 0o777;
        Ok((mode & 0o022 != 0).then_some(mode))
    }
    #[cfg(not(unix))]
    {
        let _ = path;
        Ok(None)
    }
}

/// Refuses an upgrade binary that someone other than root or this server's user (`euid`) could have replaced: it
/// must be owned by root or `euid`, not writable by group or others, and its directory not writable by group or
/// others. The error says why.
pub fn check_upgrade_binary(path: &Path, euid: u32) -> Result<(), String> {
    #[cfg(unix)]
    {
        use std::os::unix::fs::MetadataExt;
        let shown = path.display();
        let meta = std::fs::metadata(path).map_err(|e| format!("{shown}: {e}"))?;
        if meta.uid() != 0 && meta.uid() != euid {
            return Err(format!(
                "{shown} is owned by uid {}, not by root or the server's user (uid {euid})",
                meta.uid()
            ));
        }
        if let Some(mode) = writable_mode(path).map_err(|e| format!("{shown}: {e}"))? {
            return Err(format!(
                "{shown} is writable by group or others (mode {mode:o}); chmod 755 it"
            ));
        }
        let dir = match path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d,
            _ => Path::new("."),
        };
        if let Some(mode) = writable_mode(dir).map_err(|e| format!("{}: {e}", dir.display()))? {
            return Err(format!(
                "{shown} is in directory {} that group or others may write (mode {mode:o})",
                dir.display()
            ));
        }
        Ok(())
    }
    #[cfg(not(unix))]
    {
        let _ = (path, euid);
        Ok(())
    }
}

/// `network_admin_key` of `f`, decoded.
fn admin_key(node_path: &Path, f: &NodeFile) -> Result<Option<[u8; 32]>, ConfigError> {
    f.network_admin_key
        .as_ref()
        .map(|digits| {
            let mut key = [0u8; 32];
            hex::decode_to_slice(digits, &mut key).map_err(|_| ConfigError::Invalid {
                path: node_path.to_path_buf(),
                field: "network_admin_key".into(),
                reason: "must be 64 hex digits".into(),
            })?;
            Ok(key)
        })
        .transpose()
}

fn read(path: &Path) -> Result<String, ConfigError> {
    std::fs::read_to_string(path).map_err(|source| ConfigError::Read {
        path: path.to_path_buf(),
        source,
    })
}

fn parse<T: serde::de::DeserializeOwned>(path: &Path, text: &str) -> Result<T, ConfigError> {
    toml::from_str(text).map_err(|e| {
        let start = e.span().map(|s| s.start.min(text.len()));
        let message = e.message().trim_end();
        // Missing and unknown field messages already name the field; a mistyped value's
        // message does not, so take the key from the line the value is on.
        let key = start
            .filter(|_| !message.contains("field `"))
            .and_then(|start| key_on_line(text, start));
        ConfigError::Parse {
            path: path.to_path_buf(),
            line: start.map(|s| text[..s].matches('\n').count() + 1),
            message: match key {
                Some(key) => format!("field `{key}`: {message}"),
                None => message.to_string(),
            },
        }
    })
}

/// The bare key of a `key = value` line containing byte offset `at`, if any.
fn key_on_line(text: &str, at: usize) -> Option<&str> {
    let line_start = text[..at].rfind('\n').map_or(0, |i| i + 1);
    let line = text[line_start..].lines().next()?;
    let (key, _) = line.split_once('=')?;
    let key = key.trim();
    let bare = !key.is_empty()
        && key
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || b == b'_' || b == b'-');
    bare.then_some(key)
}

#[cfg(test)]
mod tests {
    use super::*;

    const HASH1: &str = "1111111111111111111111111111111111111111111111111111111111111111";
    const HASH2: &str = "2222222222222222222222222222222222222222222222222222222222222222";

    /// Design Reference `node.toml`.
    const NODE_TOML: &str = r#"
server_name = "hub1"
server_id = 1
network_config = "/etc/ircu3/network.toml"
mesh_listen = "0.0.0.0:7000"
admin_listen = "127.0.0.1:8080"   # omit to disable the admin listener
cert = "/etc/ircu3/certs/hub1.crt"
key = "/etc/ircu3/certs/hub1.key"
replay_buffer_max_events = 100000
max_rules_version = 1
ack_timeout_ms = 2000
heartbeat_interval_ms = 500
reachability_timeout_ms = 2000
"#;

    fn network_toml() -> String {
        format!(
            r#"
[network]
name = "testnet"
casemapping = "rfc1459"

[[member]]
name = "hub1"
id = 1
role = "hub"                      # "hub" | "leaf"
address = "hub1:7000"
cert_sha256 = "{HASH1}"

[[member]]
name = "leaf1"
id = 101
role = "leaf"
address = "leaf1:7000"
cert_sha256 = "{HASH2}"

[[link]]
a = "hub1"
b = "leaf1"
"#
        )
    }

    fn node_path() -> PathBuf {
        PathBuf::from("/etc/ircu3/node.toml")
    }

    fn net_path() -> PathBuf {
        PathBuf::from("/etc/ircu3/network.toml")
    }

    fn network() -> NetworkConfig {
        parse_network(&net_path(), &network_toml()).expect("network parses")
    }

    fn node(text: &str) -> Result<IrcdConfig, ConfigError> {
        parse_node(&node_path(), text, &net_path(), network())
    }

    /// `NODE_TOML` with the line starting with `key` removed.
    fn without(key: &str) -> String {
        NODE_TOML
            .lines()
            .filter(|l| !l.starts_with(&format!("{key} ")))
            .collect::<Vec<_>>()
            .join("\n")
    }

    /// `NODE_TOML` with the value of `key` replaced by `value` (a TOML literal).
    fn with(key: &str, value: &str) -> String {
        let mut s = without(key);
        s.push_str(&format!("\n{key} = {value}\n"));
        s
    }

    fn err(r: Result<IrcdConfig, ConfigError>) -> String {
        match r {
            Ok(c) => panic!("config accepted: {c:?}"),
            Err(e) => e.to_string(),
        }
    }

    #[test]
    fn parses_reference_node_toml() {
        let c = node(NODE_TOML).expect("reference node.toml parses");
        assert_eq!(c.node.server_name, "hub1");
        assert_eq!(c.node.server_id, ServerId(1));
        assert_eq!(c.mesh_listen, "0.0.0.0:7000".parse().expect("addr"));
        assert_eq!(
            c.admin_listen,
            Some("127.0.0.1:8080".parse().expect("addr"))
        );
        assert_eq!(c.admin_token, None);
        assert_eq!(c.max_clients_per_ip, DEFAULT_MAX_CLIENTS_PER_IP);
        assert_eq!(c.cert, PathBuf::from("/etc/ircu3/certs/hub1.crt"));
        assert_eq!(c.key, PathBuf::from("/etc/ircu3/certs/hub1.key"));
        assert_eq!(c.node.replay_buffer_max_events, 100_000);
        assert_eq!(c.node.max_rules_version, 1);
        assert_eq!(c.node.ack_timeout_ms, 2000);
        assert_eq!(c.node.heartbeat_interval_ms, 500);
        assert_eq!(c.node.reachability_timeout_ms, 2000);
        assert_eq!(c.node.gap_retry_ms, node_config::DEFAULT_GAP_RETRY_MS);
        assert_eq!(
            c.node.snapshot_timeout_ms,
            node_config::DEFAULT_SNAPSHOT_TIMEOUT_MS
        );
        assert_eq!(c.node.join_grace_ms, node_config::DEFAULT_JOIN_GRACE_MS);
        assert_eq!(c.node.network, network());
    }

    #[test]
    fn parses_reference_network_toml() {
        let n = network();
        assert_eq!(n.name, "testnet");
        assert_eq!(n.casemapping, "rfc1459");
        assert_eq!(
            n.members,
            vec![
                Member {
                    name: "hub1".into(),
                    id: ServerId(1),
                    role: Role::Hub,
                    address: Some("hub1:7000".into()),
                    cert_sha256: vec![HASH1.into()],
                    key_sha256: Vec::new(),
                    votes: None,
                    client_address: None,
                },
                Member {
                    name: "leaf1".into(),
                    id: ServerId(101),
                    role: Role::Leaf,
                    address: Some("leaf1:7000".into()),
                    cert_sha256: vec![HASH2.into()],
                    key_sha256: Vec::new(),
                    votes: None,
                    client_address: None,
                },
            ]
        );
        assert_eq!(
            n.links,
            vec![LinkSpec {
                a: "hub1".into(),
                b: "leaf1".into()
            }]
        );
    }

    #[test]
    fn features_table_is_optional_and_checked() {
        assert_eq!(
            parse_network_features(&net_path(), &network_toml()).ok(),
            Some(NetFeatures::default())
        );
        let text = format!("{}\n[features]\nban_exceptions = true\n", network_toml());
        assert!(
            parse_network(&net_path(), &text).is_ok(),
            "a node accepts the table"
        );
        let features = parse_network_features(&net_path(), &text).expect("features");
        assert!(features.ban_exceptions);
        // The IRCv3 extras of, by name.
        let text = format!(
            "{}\n[features]\nsetname = true\nbot_mode = true\nmonitor = true\nstandard_replies = true\nsts = true\n",
            network_toml()
        );
        let f = parse_network_features(&net_path(), &text).expect("features");
        assert!(
            f.setname
                && f.bot_mode
                && f.monitor
                && f.standard_replies
                && f.sts
                && !f.ban_exceptions
        );
        let text = format!("{}\n[features]\nwhatever = true\n", network_toml());
        assert!(
            parse_network(&net_path(), &text).is_err(),
            "unknown feature"
        );
    }

    #[test]
    fn limits_table_is_optional_and_checked() {
        assert_eq!(
            parse_network_limits(&net_path(), &network_toml()).ok(),
            Some(NetLimits::default())
        );
        let text = format!("{}\n[limits]\nnicklen = 15\n", network_toml());
        assert!(
            parse_network(&net_path(), &text).is_ok(),
            "a node accepts the table"
        );
        let limits = parse_network_limits(&net_path(), &text).expect("limits");
        assert_eq!(limits.nicklen, 15);
        let text = format!("{}\n[limits]\nnick_len = 15\n", network_toml());
        assert!(parse_network(&net_path(), &text).is_err(), "unknown limit");
    }

    /// `[jupe] nick` (IRCu's `Jupe { nick = "a,b"; }`, `ircd_parser.y` 342-353, `hash.c` `addNickJupes` 367-402): a
    /// comma-separated string or a list of them; empty items are skipped and a nick given twice (case-insensitively)
    /// is kept once, as `addNickJupes` does. Absent: none. A node's own config ignores the table.
    #[test]
    fn jupe_table_is_optional_and_lists_nick_jupes() {
        assert_eq!(
            parse_network_nick_jupes(&net_path(), &network_toml()).ok(),
            Some(Vec::new())
        );
        let text = format!("{}\n[jupe]\nnick = \"X,,Bot[1]\"\n", network_toml());
        assert!(
            parse_network(&net_path(), &text).is_ok(),
            "a node accepts it"
        );
        assert_eq!(
            parse_network_nick_jupes(&net_path(), &text).ok(),
            Some(vec!["X".to_string(), "Bot[1]".to_string()])
        );
        let text = format!(
            "{}\n[jupe]\nnick = [\"X\", \"bot{{1}},Y\", \"x\"]\n",
            network_toml()
        );
        assert_eq!(
            parse_network_nick_jupes(&net_path(), &text).ok(),
            Some(vec!["X".to_string(), "bot{1}".to_string(), "Y".to_string()])
        );
        let text = format!("{}\n[jupe]\nnick = []\n", network_toml());
        assert_eq!(
            parse_network_nick_jupes(&net_path(), &text).ok(),
            Some(Vec::new())
        );
        let text = format!("{}\n[jupe]\nserver = \"x\"\n", network_toml());
        assert!(parse_network(&net_path(), &text).is_err(), "unknown key");
    }

    #[test]
    fn member_votes_key_is_optional() {
        let text = network_toml().replace(
            "address = \"leaf1:7000\"\n",
            "address = \"leaf1:7000\"\nvotes = 2\n",
        );
        let n = parse_network(&net_path(), &text).expect("votes parses");
        assert_eq!(n.members[0].votes, None);
        assert_eq!(n.members[0].votes(), 1);
        assert_eq!(n.members[1].votes, Some(2));
        assert_eq!(n.members[1].votes(), 2);
        let text = network_toml().replace(
            "address = \"leaf1:7000\"\n",
            "address = \"leaf1:7000\"\nvotes = -1\n",
        );
        assert!(parse_network(&net_path(), &text).is_err());
    }

    #[test]
    fn missing_field_error_names_field() {
        for key in ["server_name", "server_id", "mesh_listen", "cert", "key"] {
            let e = err(node(&without(key)));
            assert!(e.contains("/etc/ircu3/node.toml"), "{key}: {e}");
            assert!(e.contains(&format!("missing field `{key}`")), "{key}: {e}");
        }
        let text = network_toml().replace("casemapping = \"rfc1459\"\n", "");
        let e = parse_network(&net_path(), &text).expect_err("missing casemapping");
        let e = e.to_string();
        assert!(e.contains("/etc/ircu3/network.toml"), "{e}");
        assert!(e.contains("casemapping"), "{e}");
    }

    #[test]
    fn optional_keys_default() {
        let mut text = without("admin_listen");
        for key in [
            "replay_buffer_max_events",
            "max_rules_version",
            "ack_timeout_ms",
            "heartbeat_interval_ms",
            "reachability_timeout_ms",
        ] {
            text = text
                .lines()
                .filter(|l| !l.starts_with(&format!("{key} ")))
                .collect::<Vec<_>>()
                .join("\n");
        }
        let c = node(&text).expect("minimal node.toml parses");
        assert_eq!(c.admin_listen, None);
        let mut defaults = NodeConfig::with_defaults("hub1", ServerId(1), network());
        // Only a test-control build keeps the audit (`/audit`).
        defaults.audit_own_events = cfg!(feature = "test-control");
        assert_eq!(c.node, defaults);
    }

    #[test]
    fn optional_timing_keys_override_defaults() {
        let text =
            format!("{NODE_TOML}\ngap_retry_ms = 7\nsnapshot_timeout_ms = 8\njoin_grace_ms = 9\n");
        let c = node(&text).expect("parses");
        assert_eq!(c.node.gap_retry_ms, 7);
        assert_eq!(c.node.snapshot_timeout_ms, 8);
        assert_eq!(c.node.join_grace_ms, 9);
    }

    /// The Hydra lease and the partition settle time are node.toml keys, checked against each other at load
    /// (`hydra_lease_check`).
    #[test]
    fn lease_keys_are_read_and_checked() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(c.node.hydra_lease_ms, node_config::DEFAULT_HYDRA_LEASE_MS);
        assert_eq!(
            c.node.partition_settle_ms,
            node_config::DEFAULT_PARTITION_SETTLE_MS
        );
        let c = node(&format!(
            "{NODE_TOML}\nhydra_lease_ms = 4000\npartition_settle_ms = 3000\n"
        ))
        .expect("parses");
        assert_eq!(c.node.hydra_lease_ms, 4_000);
        assert_eq!(c.node.partition_settle_ms, 3_000);
        // 4000 + margin 1000 > 2000 + 2000.
        let e = err(node(&format!("{NODE_TOML}\nhydra_lease_ms = 4000\n")));
        assert!(e.contains("node.toml: invalid field hydra_lease_ms"), "{e}");
        let e = err(node(&format!("{NODE_TOML}\npartition_settle_ms = 1000\n")));
        assert!(e.contains("node.toml: invalid field hydra_lease_ms"), "{e}");
    }

    #[test]
    fn max_snapshot_bytes_is_optional_and_positive() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(
            c.node.max_snapshot_bytes,
            node_config::DEFAULT_MAX_SNAPSHOT_BYTES
        );
        let c = node(&format!(
            "{NODE_TOML}
max_snapshot_bytes = 4096
"
        ))
        .expect("parses");
        assert_eq!(c.node.max_snapshot_bytes, 4096);
        let e = err(node(&format!(
            "{NODE_TOML}
max_snapshot_bytes = 0
"
        )));
        assert!(e.contains("max_snapshot_bytes"), "{e}");
        assert!(e.contains("must be greater than 0"), "{e}");
    }

    #[test]
    fn msg_hold_max_bytes_is_optional_and_positive() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(
            c.node.msg_hold_max_bytes,
            node_config::DEFAULT_MSG_HOLD_MAX_BYTES
        );
        assert_eq!(c.node.msg_hold_max_bytes, 256 * 1024 * 1024);
        let c = node(&format!("{NODE_TOML}\nmsg_hold_max_bytes = 1048576\n")).expect("parses");
        assert_eq!(c.node.msg_hold_max_bytes, 1_048_576);
        let e = err(node(&format!("{NODE_TOML}\nmsg_hold_max_bytes = 0\n")));
        assert!(e.contains("msg_hold_max_bytes"), "{e}");
        assert!(e.contains("must be greater than 0"), "{e}");
    }

    #[test]
    fn network_admin_key_is_optional_64_hex() {
        assert_eq!(node(NODE_TOML).expect("parses").node.admin_key, None);
        let key = "5a".repeat(32);
        let c = node(&format!("{NODE_TOML}\nnetwork_admin_key = \"{key}\"\n")).expect("parses");
        assert_eq!(c.node.admin_key, Some([0x5a; 32]));
        for bad in ["\"5a\"", "\"zz\"", &format!("\"{}\"", "g".repeat(64))] {
            let e = err(node(&format!("{NODE_TOML}\nnetwork_admin_key = {bad}\n")));
            assert!(e.contains("/etc/ircu3/node.toml"), "{e}");
            assert!(e.contains("network_admin_key"), "{e}");
            assert!(e.contains("64 hex digits"), "{e}");
        }
    }

    #[test]
    fn unknown_field_is_rejected_with_its_name() {
        let e = err(node(&format!("{NODE_TOML}\nbogus_key = 1\n")));
        assert!(e.contains("/etc/ircu3/node.toml"), "{e}");
        assert!(e.contains("unknown field `bogus_key`"), "{e}");

        let text = network_toml().replace("[[link]]", "[[link]]\ncolour = \"red\"");
        let e = parse_network(&net_path(), &text).expect_err("unknown link field");
        assert!(e.to_string().contains("unknown field `colour`"), "{e}");
    }

    #[test]
    fn mistyped_value_names_field_and_line() {
        let e = err(node(&with("server_id", "\"one\"")));
        assert!(e.contains("/etc/ircu3/node.toml:"), "{e}");
        assert!(e.contains("field `server_id`"), "{e}");
        assert!(e.contains("expected u32"), "{e}");
        // Negative id does not fit u32.
        let e = err(node(&with("server_id", "-1")));
        assert!(e.contains("/etc/ircu3/node.toml:"), "{e}");
        assert!(e.contains("field `server_id`"), "{e}");
        let e = err(node(&with("ack_timeout_ms", "true")));
        assert!(e.contains("field `ack_timeout_ms`"), "{e}");
    }

    /// `[[peer]]`: the members this server dials. A peer's address is needed only when network.toml gives its
    /// member none; a name that is not (yet) a member loads (it is dialled once a config lists it).
    #[test]
    fn peers_parse_with_optional_address() {
        assert_eq!(node(NODE_TOML).expect("no peers").peers, []);
        let text = format!(
            "{NODE_TOML}\n[[peer]]\nname = \"leaf1\"\n\n[[peer]]\nname = \"hub9\"\naddress = \"hub9.example.net:7000\"\n"
        );
        let c = node(&text).expect("peers parse");
        assert_eq!(
            c.peers,
            vec![
                Peer {
                    name: "leaf1".into(),
                    address: None
                },
                Peer {
                    name: "hub9".into(),
                    address: Some("hub9.example.net:7000".into())
                },
            ]
        );
        // network.toml without member addresses: the peer must name one.
        let bare = network_toml().replace("address = \"leaf1:7000\"\n", "");
        let net = parse_network(&net_path(), &bare).expect("address is optional");
        assert_eq!(
            net.member_by_name("leaf1").and_then(|m| m.address.clone()),
            None
        );
        let e = err(parse_node(
            &node_path(),
            &format!("{NODE_TOML}\n[[peer]]\nname = \"leaf1\"\n"),
            &net_path(),
            net.clone(),
        ));
        assert!(
            e.contains("node.toml: invalid field peer.address") && e.contains("no address"),
            "{e}"
        );
        let ok = parse_node(
            &node_path(),
            &format!("{NODE_TOML}\n[[peer]]\nname = \"leaf1\"\naddress = \"10.0.0.101:7000\"\n"),
            &net_path(),
            net,
        )
        .expect("peer address");
        assert_eq!(ok.peers[0].address.as_deref(), Some("10.0.0.101:7000"));
    }

    #[test]
    fn bad_peers_are_refused() {
        for (block, want) in [
            ("name = \"hub1\"\n", "invalid field peer:"),
            (
                "name = \"leaf1\"\naddress = \"leaf1\"\n",
                "invalid field peer.address",
            ),
            ("name = \"leaf1\"\nport = 7000\n", "unknown field"),
        ] {
            let e = err(node(&format!("{NODE_TOML}\n[[peer]]\n{block}")));
            assert!(e.contains(want), "{block}: {e}");
        }
        let twice =
            format!("{NODE_TOML}\n[[peer]]\nname = \"leaf1\"\n\n[[peer]]\nname = \"leaf1\"\n");
        assert!(err(node(&twice)).contains("listed twice"));
        let bad_member = network_toml().replace("address = \"leaf1:7000\"", "address = \"leaf1\"");
        let net = parse_network(&net_path(), &bad_member).expect("parses");
        let e = err(parse_node(&node_path(), NODE_TOML, &net_path(), net));
        assert!(
            e.contains("network.toml: invalid field member.address"),
            "{e}"
        );
    }

    #[test]
    fn bad_socket_address_names_field() {
        let e = err(node(&with("mesh_listen", "\"hub1:7000\"")));
        assert!(e.contains("/etc/ircu3/node.toml"), "{e}");
        assert!(e.contains("mesh_listen"), "{e}");
        let e = err(node(&with("admin_listen", "\"nope\"")));
        assert!(e.contains("admin_listen"), "{e}");
    }

    #[test]
    fn bad_role_is_rejected() {
        let text = network_toml().replace("role = \"leaf\"", "role = \"spoke\"");
        let e = parse_network(&net_path(), &text).expect_err("bad role");
        let e = e.to_string();
        assert!(e.contains("/etc/ircu3/network.toml:"), "{e}");
        assert!(e.contains("spoke"), "{e}");
        assert!(e.contains("field `role`"), "{e}");
    }

    #[test]
    fn zero_interval_is_rejected() {
        let e = err(node(&with("heartbeat_interval_ms", "0")));
        assert!(
            e.contains("node.toml: invalid field heartbeat_interval_ms"),
            "{e}"
        );
    }

    #[test]
    fn validation_errors_name_file_and_field() {
        // Self not a member: node.toml's server_name.
        let e = err(node(&with("server_name", "\"hub9\"")));
        assert!(e.contains("node.toml: invalid field server_name"), "{e}");
        // Unsupported rules version.
        let e = err(node(&with("max_rules_version", "99")));
        assert!(
            e.contains("node.toml: invalid field max_rules_version"),
            "{e}"
        );
        // Bad fingerprint: network.toml's member.cert_sha256.
        let text = network_toml().replace(HASH2, "XYZ");
        let net = parse_network(&net_path(), &text).expect("syntactically fine");
        let e = parse_node(&node_path(), NODE_TOML, &net_path(), net).expect_err("bad hash");
        let e = e.to_string();
        assert!(
            e.contains("network.toml: invalid field member.cert_sha256"),
            "{e}"
        );
        // Link to a non-member.
        let text = network_toml().replace("b = \"leaf1\"", "b = \"ghost\"");
        let net = parse_network(&net_path(), &text).expect("syntactically fine");
        let e = parse_node(&node_path(), NODE_TOML, &net_path(), net).expect_err("bad link");
        assert!(
            e.to_string().contains("network.toml: invalid field link.b"),
            "{e}"
        );
    }

    #[test]
    fn load_reads_both_files_and_resolves_relative_network_path() {
        let dir = std::env::temp_dir().join(format!(
            "ircd-config-test-{}-{}",
            std::process::id(),
            line!()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::write(dir.join("network.toml"), network_toml()).expect("write network");
        let node_text = with("network_config", "\"network.toml\"");
        std::fs::write(dir.join("node.toml"), &node_text).expect("write node");
        let c = load(&dir.join("node.toml"), Profile::Server).expect("load");
        assert_eq!(c.node.network, network());
        // The file's whole config, for `STATS N`'s on-disk column, reaches the IRC layer.
        let file = c.network_file.clone().expect("the file's config");
        assert_eq!((file.version, file.admin_key), (0, [0; 32]));
        assert_eq!(file.members.len(), network().members.len());
        let s = c.server_config("now").expect("server config");
        assert_eq!(s.network_file, Some(file));

        // Missing network file: the error names that file.
        std::fs::remove_file(dir.join("network.toml")).expect("rm");
        let e = load(&dir.join("node.toml"), Profile::Server).expect_err("missing network.toml");
        assert!(
            matches!(&e, ConfigError::Read { path, .. } if path.ends_with("network.toml")),
            "{e}"
        );
        let e = load(&dir.join("absent.toml"), Profile::Server).expect_err("missing node.toml");
        assert!(e.to_string().contains("absent.toml: cannot read"), "{e}");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    /// An argon2id PHC string (cheap test parameters).
    fn pw1() -> String {
        crate::auth::test_phc("password")
    }

    #[test]
    fn client_keys_default_off() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(c.client_listen, None);
        assert_eq!(c.client_listen_plain, None);
        assert_eq!(c.client_cert, c.cert);
        assert_eq!(c.client_key, c.key);
        assert_eq!(c.client_server_name, "hub1.testnet");
        assert_eq!(c.motd, None);
        assert!(c.policy.is_none());
    }

    /// Weak `[[oper]]` and `[[webirc]]` hashes are warned about (and still load).
    #[test]
    fn weak_oper_and_webirc_hashes_warn() {
        let text = format!(
            "{NODE_TOML}\n[[oper]]\nname = \"admin\"\npassword_hash = \"{phc}\"\nhosts = [\"*@*\"]\nclass = \"oper\"\n\
             [[webirc]]\nhosts = [\"192.0.2.0/24\"]\npassword_hash = \"{phc}\"\n",
            phc = pw1()
        );
        WEAK_HASH_WARNINGS.with(|w| w.borrow_mut().clear());
        let c = node(&text).expect("loads");
        assert_eq!((c.opers.len(), c.webirc.len()), (1, 1));
        let warned = WEAK_HASH_WARNINGS.with(|w| w.borrow().clone());
        assert!(
            warned.iter().any(|f| f == "oper.password_hash"),
            "{warned:?}"
        );
        assert!(
            warned.iter().any(|f| f == "webirc.password_hash"),
            "{warned:?}"
        );
    }

    #[test]
    fn parses_client_keys() {
        let text = format!(
            r#"{NODE_TOML}
client_listen = "0.0.0.0:6697"
client_listen_plain = "127.0.0.1:6667"
client_cert = "/etc/ircu3/certs/irc.crt"
client_key = "/etc/ircu3/certs/irc.key"
client_server_name = "hub1.testnet"
motd = "/etc/ircu3/motd.txt"
"#
        );
        let c = node(&text).expect("parses");
        assert_eq!(c.client_listen, Some("0.0.0.0:6697".parse().expect("addr")));
        assert_eq!(
            c.client_listen_plain,
            Some("127.0.0.1:6667".parse().expect("addr"))
        );
        assert_eq!(c.client_cert, PathBuf::from("/etc/ircu3/certs/irc.crt"));
        assert_eq!(c.client_key, PathBuf::from("/etc/ircu3/certs/irc.key"));
        assert_eq!(c.client_server_name, "hub1.testnet");
        assert_eq!(c.motd, Some(PathBuf::from("/etc/ircu3/motd.txt")));
    }

    #[test]
    fn bad_client_addresses_name_field() {
        for key in ["client_listen", "client_listen_plain"] {
            let e = err(node(&format!("{NODE_TOML}\n{key} = \"irc:6697\"\n")));
            assert!(
                e.contains(&format!("node.toml: invalid field {key}")),
                "{e}"
            );
        }
        let e = err(node(&format!("{NODE_TOML}\nclient_listen = 6697\n")));
        assert!(e.contains("field `client_listen`"), "{e}");
    }

    #[test]
    fn listen_addresses_must_differ() {
        let e = err(node(&format!(
            "{NODE_TOML}\nclient_listen = \"0.0.0.0:7000\"\n"
        )));
        assert!(e.contains("node.toml: invalid field client_listen"), "{e}");
        assert!(e.contains("mesh_listen"), "{e}");
        let e = err(node(&format!(
            "{NODE_TOML}\nclient_listen = \"0.0.0.0:6697\"\nclient_listen_plain = \"0.0.0.0:6697\"\n"
        )));
        assert!(
            e.contains("node.toml: invalid field client_listen_plain"),
            "{e}"
        );
        let e = err(node(&format!(
            "{NODE_TOML}\nclient_listen_plain = \"127.0.0.1:8080\"\n"
        )));
        assert!(
            e.contains("node.toml: invalid field client_listen_plain"),
            "{e}"
        );
    }

    /// `[[port]]` (IRCu's `Port` blocks with ircu2's `websocket`, `proxy` and `mask`).
    #[test]
    fn ports_parse_with_their_options() {
        let c = node(&format!(
            r#"{NODE_TOML}
websocket_allowed_origins = ["https://web.example"]

[[port]]
address = "0.0.0.0:6080"
websocket = true

[[port]]
address = "0.0.0.0:6443"
tls = true
websocket = true
proxy = "cloudflare"
mask = ["173.245.48.0/20", "2400:cb00::/32"]

[[port]]
address = "[::]:6667"
proxy = "yes"
mask = "10.0.0.0/8"

[[port]]
address = "0.0.0.0:6668"
proxy = false
"#
        ))
        .expect("parses");
        assert_eq!(c.websocket_allowed_origins, vec!["https://web.example"]);
        assert_eq!(c.ports.len(), 4);
        assert_eq!(
            c.ports[0],
            PortConfig {
                address: "0.0.0.0:6080".parse().expect("addr"),
                tls: false,
                options: ListenerOptions {
                    websocket: true,
                    proxy: ProxyMode::No,
                    mask: Vec::new(),
                },
            }
        );
        assert!(c.ports[1].tls);
        assert_eq!(c.ports[1].options.proxy, ProxyMode::Cloudflare);
        assert_eq!(c.ports[1].options.mask.len(), 2);
        assert_eq!(c.ports[2].options.proxy, ProxyMode::Protocol);
        assert!(!c.ports[2].options.websocket);
        assert!(c.ports[2].options.mask[0].contains("10.1.2.3".parse().expect("ip")));
        assert_eq!(c.ports[3].options.proxy, ProxyMode::No);
        // None at all: the existing listeners alone, as before.
        let c = node(NODE_TOML).expect("parses");
        assert!(c.ports.is_empty() && c.websocket_allowed_origins.is_empty());
    }

    #[test]
    fn port_refusals_name_the_field() {
        for (block, field) in [
            ("address = \"irc:6667\"", "port.address"),
            (
                "address = \"0.0.0.0:6667\"\nproxy = \"maybe\"",
                "port.proxy",
            ),
            (
                "address = \"0.0.0.0:6667\"\nproxy = \"cloudflare\"",
                "port.proxy",
            ),
            (
                "address = \"0.0.0.0:6667\"\nmask = \"10.0.0.0/33\"",
                "port.mask",
            ),
            (
                "address = \"0.0.0.0:6667\"\nmask = [\"nonsense\"]",
                "port.mask",
            ),
            ("address = \"0.0.0.0:7000\"", "port.address"),
        ] {
            let e = err(node(&format!("{NODE_TOML}\n[[port]]\n{block}\n")));
            assert!(
                e.contains(&format!("node.toml: invalid field {field}")),
                "{block}: {e}"
            );
        }
        let e = err(node(&format!(
            "{NODE_TOML}\n[[port]]\naddress = \"0.0.0.0:6667\"\nwebsoket = true\n"
        )));
        assert!(e.contains("websoket"), "{e}");
        let e = err(node(&format!(
            "{NODE_TOML}\nclient_listen_plain = \"0.0.0.0:6667\"\n[[port]]\naddress = \"0.0.0.0:6667\"\n"
        )));
        assert!(e.contains("node.toml: invalid field port.address"), "{e}");
        let e = err(node(&format!(
            "{NODE_TOML}\nwebsocket_allowed_origins = [\"a b\"]\n"
        )));
        assert!(
            e.contains("node.toml: invalid field websocket_allowed_origins"),
            "{e}"
        );
    }

    #[test]
    fn client_cert_and_key_go_together() {
        let e = err(node(&format!("{NODE_TOML}\nclient_cert = \"/x.crt\"\n")));
        assert!(e.contains("node.toml: invalid field client_key"), "{e}");
        let e = err(node(&format!("{NODE_TOML}\nclient_key = \"/x.key\"\n")));
        assert!(e.contains("node.toml: invalid field client_cert"), "{e}");
    }

    /// The server's client-visible name is its member's (`netconfig::client_server_name`), the name every server
    /// shows it by; `client_server_name` may repeat it (any case) but not change it.
    #[test]
    fn client_server_name_is_the_member_server_name() {
        assert_eq!(
            node(NODE_TOML).expect("parses").client_server_name,
            "hub1.testnet"
        );
        let c = node(&format!(
            "{NODE_TOML}\nclient_server_name = \"HUB1.testnet\"\n"
        ))
        .expect("same name");
        assert_eq!(c.client_server_name, "hub1.testnet");
        for bad in ["\"irc.example.org\"", "\"hub1\"", "\"\"", "\"irc example\""] {
            let e = err(node(&format!("{NODE_TOML}\nclient_server_name = {bad}\n")));
            assert!(
                e.contains("node.toml: invalid field client_server_name")
                    && e.contains("differs from this server's name \"hub1.testnet\""),
                "{bad}: {e}"
            );
        }
        // A member named by its full DNS name is shown by it.
        let mut net = network();
        let dotted = "Oslo.NO.EU.UnderNet.org";
        for l in &mut net.links {
            for end in [&mut l.a, &mut l.b] {
                if end == "hub1" {
                    *end = dotted.into();
                }
            }
        }
        net.members
            .iter_mut()
            .find(|m| m.name == "hub1")
            .expect("hub1")
            .name = dotted.into();
        let text = NODE_TOML.replace(
            "server_name = \"hub1\"",
            &format!("server_name = \"{dotted}\""),
        );
        let c = parse_node(&node_path(), &text, &net_path(), net).expect("dotted");
        assert_eq!(c.client_server_name, dotted);
        assert_eq!(c.server_config("now").expect("cfg").server_name, dotted);
    }

    /// `[[account]]` (configured SASL accounts) is removed: SASL accounts come from the policy service. A node.toml
    /// that still has entries fails to load, in every build, naming `[policy]`, so operators notice.
    #[test]
    fn account_entries_are_refused_pointing_to_policy() {
        let text = format!(
            "{NODE_TOML}\n[[account]]\nname = \"alice\"\npassword_hash = \"{}\"\n",
            pw1()
        );
        let e = err(node(&text));
        assert!(e.contains("node.toml: invalid field account"), "{e}");
        assert!(e.contains("[policy]"), "{e}");
        // Also beside [policy], and whatever the entry holds.
        let text = format!("{NODE_TOML}{POLICY}\n[[account]]\nname = \"alice\"\n");
        let e = err(node(&text));
        assert!(
            e.contains("invalid field account") && e.contains("[policy]"),
            "{e}"
        );
    }

    #[test]
    fn server_config_from_defaults() {
        let c = node(NODE_TOML).expect("parses");
        let s = c
            .server_config("2026-12-12T00:00:00.000Z")
            .expect("server config");
        assert_eq!(s.server_name, "hub1.testnet");
        assert_eq!(s.network_name, "testnet");
        assert_eq!(s.version, VERSION);
        assert!(VERSION.starts_with("ircu3-"), "{VERSION}");
        assert_eq!(
            VERSION,
            ircu3_version::VERSION,
            "the build's tag or revision"
        );
        assert_eq!(s.created, "2026-12-12T00:00:00.000Z");
        assert_eq!(s.motd, None);
        assert!(!s.sasl_external);
        // Every tunable keeps the server's default.
        let d = ServerConfig::new("hub1.testnet", "testnet");
        assert_eq!(s.sweep_interval_ms, d.sweep_interval_ms);
        assert_eq!(s.ghost_close_ms, d.ghost_close_ms);
        assert_eq!(s.msg_burst, d.msg_burst);
        assert_eq!(s.msg_rate_limit, d.msg_rate_limit);
    }

    #[test]
    fn msg_rate_limit_is_an_opt_in_extra() {
        let c = node(NODE_TOML).expect("parses");
        assert!(!c.server_config("now").expect("cfg").msg_rate_limit);
        let text = format!(
            "{NODE_TOML}\n[flood]\nmsg_rate_limit = true\nmsg_burst = 5\nmsg_refill_ms = 250\n"
        );
        let s = node(&text)
            .expect("parses")
            .server_config("now")
            .expect("cfg");
        assert!(s.msg_rate_limit);
        assert_eq!((s.msg_burst, s.msg_refill_ms), (5, 250));
        let e = err(node(&format!("{NODE_TOML}\n[flood]\nmsg_burst = 0\n")));
        assert!(e.contains("invalid field flood.msg_burst"), "{e}");
        let e = err(node(&format!("{NODE_TOML}\n[flood]\nmsg_refill_ms = 0\n")));
        assert!(e.contains("invalid field flood.msg_refill_ms"), "{e}");
    }

    #[test]
    fn server_config_reads_motd_file() {
        let dir = std::env::temp_dir().join(format!("ircd-motd-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("motd.txt");
        std::fs::write(&path, "Welcome to testnet\r\n\nBe nice.\n").expect("write motd");
        let mut c = node(NODE_TOML).expect("parses");
        c.client_server_name = "irc.example.org".into();
        c.motd = Some(path.clone());
        let s = c.server_config("now").expect("server config");
        assert_eq!(s.server_name, "irc.example.org");
        assert_eq!(
            s.motd,
            Some(vec![
                "Welcome to testnet".to_string(),
                String::new(),
                "Be nice.".to_string()
            ])
        );
        std::fs::remove_file(&path).expect("rm");
        let e = c.server_config("now").expect_err("missing motd");
        assert!(
            matches!(&e, ConfigError::Read { path: p, .. } if *p == path),
            "{e}"
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn sasl_external_needs_tls_listener_and_the_backend_offering_it() {
        let mut c = node(&format!("{NODE_TOML}{POLICY}")).expect("parses");
        let set_external = |c: &mut IrcdConfig, on: bool| {
            c.policy.as_mut().expect("policy").sasl_external = on;
        };
        set_external(&mut c, true);
        assert!(!c.server_config("now").expect("cfg").sasl_external);
        c.client_listen = Some("0.0.0.0:6697".parse().expect("addr"));
        assert!(c.server_config("now").expect("cfg").sasl_external);
        set_external(&mut c, false);
        assert!(!c.server_config("now").expect("cfg").sasl_external);
        // A TLS [[port]] counts, unless behind Cloudflare (the certificate is the edge's).
        set_external(&mut c, true);
        c.client_listen = None;
        let mut port = PortConfig {
            address: "0.0.0.0:6443".parse().expect("addr"),
            tls: true,
            options: ListenerOptions {
                websocket: true,
                proxy: ProxyMode::Cloudflare,
                mask: Vec::new(),
            },
        };
        c.ports = vec![port.clone()];
        assert!(!c.server_config("now").expect("cfg").sasl_external);
        port.options.proxy = ProxyMode::Protocol;
        c.ports = vec![port];
        assert!(c.server_config("now").expect("cfg").sasl_external);
    }

    fn invalid_field(r: Result<IrcdConfig, ConfigError>) -> Option<String> {
        match r {
            Err(ConfigError::Invalid { field, .. }) => Some(field),
            Err(e) => panic!("{e}"),
            Ok(_) => None,
        }
    }

    const POLICY: &str = "\n[policy]\nendpoints = [\"http://127.0.0.1:9000/irc\"]\n";

    /// `network.toml` with service member `x.example.net` (role `service`, linked to hub1) and its grant.
    fn service_network_toml() -> String {
        format!(
            "{}\n[[member]]\nname = \"x.example.net\"\nid = 900\nrole = \"service\"\ncert_sha256 = \"{HASH2}\"\n\n\
             [[link]]\na = \"x.example.net\"\nb = \"hub1\"\n\n[[service]]\nmember = \"x.example.net\"\n\
             scopes = [\"pseudo\", \"sasl.answer\", \"account.set\"]\nnicks = [\"X\"]\n",
            network_toml()
        )
    }

    fn service_node(text: &str) -> Result<IrcdConfig, ConfigError> {
        let network = parse_network(&net_path(), &service_network_toml()).expect("network parses");
        parse_node(&node_path(), text, &net_path(), network)
    }

    /// `[sasl]` (service-members.md): the policy service by default, a service member with `backend = "service"`;
    /// never both, and the service must be a service member.
    #[test]
    fn sasl_backend_policy_or_service() {
        // Default: the policy backend when [policy] is there, else none.
        let s = service_node(&format!("{NODE_TOML}{POLICY}"))
            .expect("parses")
            .server_config("now")
            .expect("cfg");
        assert!(s.sasl_plain && s.sasl_service.is_none());
        let s = service_node(NODE_TOML)
            .expect("parses")
            .server_config("now")
            .expect("cfg");
        assert!(!s.sasl_plain && s.sasl_service.is_none());
        // The service backend.
        let text = format!(
            "{NODE_TOML}\n[sasl]\nbackend = \"service\"\nservice = \"x.example.net\"\nmechanisms = [\"PLAIN\"]\n"
        );
        let s = service_node(&text)
            .expect("parses")
            .server_config("now")
            .expect("cfg");
        assert_eq!(s.sasl_service.as_deref(), Some("x.example.net"));
        assert!(s.sasl_plain && !s.sasl_external);
        // Errors.
        let bad = |extra: &str| invalid_field(service_node(&format!("{NODE_TOML}{extra}")));
        assert_eq!(
            bad("\n[sasl]\nbackend = \"service\"\n").as_deref(),
            Some("sasl.service")
        );
        assert_eq!(
            bad("\n[sasl]\nbackend = \"service\"\nservice = \"hub1\"\n").as_deref(),
            Some("sasl.service")
        );
        assert_eq!(
            bad(&format!(
                "{POLICY}\n[sasl]\nbackend = \"service\"\nservice = \"x.example.net\"\n"
            ))
            .as_deref(),
            Some("sasl.backend")
        );
        assert_eq!(
            bad("\n[sasl]\nbackend = \"policy\"\n").as_deref(),
            Some("sasl.backend")
        );
        assert_eq!(
            bad("\n[sasl]\nbackend = \"nope\"\n").as_deref(),
            Some("sasl.backend")
        );
        assert_eq!(
            bad("\n[sasl]\nbackend = \"service\"\nservice = \"x.example.net\"\nmechanisms = [\"SCRAM\"]\n")
                .as_deref(),
            Some("sasl.mechanisms")
        );
        // The P10 relay: no mechanisms of its own, never beside [policy].
        let s = service_node(&format!("{NODE_TOML}\n[sasl]\nbackend = \"p10\"\n"))
            .expect("parses")
            .server_config("now")
            .expect("cfg");
        assert!(s.sasl_p10 && s.sasl_service.is_none());
        assert!(!s.sasl_plain && !s.sasl_external);
        assert_eq!(
            bad(&format!("{POLICY}\n[sasl]\nbackend = \"p10\"\n")).as_deref(),
            Some("sasl.backend")
        );
        assert_eq!(
            bad("\n[sasl]\nbackend = \"p10\"\nmechanisms = [\"PLAIN\"]\n").as_deref(),
            Some("sasl.service")
        );
        // A service member never runs the ircd (no client listeners).
        let svc = NODE_TOML.replace("server_name = \"hub1\"", "server_name = \"x.example.net\"");
        assert_eq!(
            invalid_field(service_node(&svc)).as_deref(),
            Some("server_name")
        );
    }

    /// `[[service]]` of `network.toml` for `ircd network sign`, sorted by member.
    #[test]
    fn network_services() {
        assert!(
            parse_network_services(&net_path(), &network_toml())
                .expect("parses")
                .is_empty()
        );
        let grants = parse_network_services(&net_path(), &service_network_toml()).expect("parses");
        assert_eq!(grants.len(), 1);
        assert!(grants[0].has(ircu3_core::service::Scope::SaslAnswer));
        assert_eq!(grants[0].nicks, vec!["X".to_string()]);
        let bad = format!(
            "{}scopes = [\"nope\"]\n",
            network_toml() + "\n[[service]]\nmember = \"x\"\n"
        );
        assert!(parse_network_services(&net_path(), &bad).is_err());
    }

    /// The `sasl` capability lists the backend's mechanisms, and is not offered without a backend.
    #[test]
    fn the_sasl_mechanisms_follow_the_backend() {
        let mut c = node(NODE_TOML).expect("parses");
        c.client_listen = Some("0.0.0.0:6697".parse().expect("addr"));
        let s = c.server_config("now").expect("cfg");
        assert!(!s.sasl_plain && !s.sasl_external, "no backend, no SASL");

        let mut c = node(&format!("{NODE_TOML}{POLICY}")).expect("parses");
        let p = c.policy.clone().expect("policy");
        assert_eq!(p.endpoints[0].path, "/irc");
        assert_eq!(
            (p.client_cert, p.client_key),
            (c.cert.clone(), c.key.clone())
        );
        let s = c.server_config("now").expect("cfg");
        assert!(
            s.sasl_plain && !s.sasl_external,
            "EXTERNAL needs a TLS listener"
        );
        c.client_listen = Some("0.0.0.0:6697".parse().expect("addr"));
        let s = c.server_config("now").expect("cfg");
        assert!(s.sasl_plain && s.sasl_external);

        let mut c = node(&format!(
            "{NODE_TOML}{POLICY}sasl_mechanisms = [\"EXTERNAL\"]\n"
        ))
        .expect("parses");
        c.client_listen = Some("0.0.0.0:6697".parse().expect("addr"));
        let s = c.server_config("now").expect("cfg");
        assert!(!s.sasl_plain && s.sasl_external);

        assert_eq!(
            invalid_field(node(&format!("{NODE_TOML}\n[policy]\nendpoints = []\n"))).as_deref(),
            Some("policy.endpoints")
        );
    }

    #[test]
    fn motd_lines_split_on_any_line_ending() {
        assert_eq!(motd_lines(""), Vec::<String>::new());
        assert_eq!(motd_lines("a\r\nb\nc"), ["a", "b", "c"]);
        assert_eq!(motd_lines("a\n\n"), ["a", ""]);
    }

    #[test]
    fn admin_token_is_optional_and_checked() {
        let token = "s3cr3t-t0ken-0123456789";
        let c = node(&format!("{NODE_TOML}\nadmin_token = \"{token}\"\n")).expect("parses");
        assert_eq!(c.admin_token, Some(AdminToken(token.into())));
        assert!(!format!("{c:?}").contains(token), "Debug redacts the token");
        for bad in [
            "short",
            "has a space in it 0123",
            &"x".repeat(ADMIN_TOKEN_MAX + 1),
        ] {
            let e = err(node(&format!("{NODE_TOML}\nadmin_token = \"{bad}\"\n")));
            assert!(e.contains("node.toml: invalid field admin_token"), "{e}");
            assert!(!e.contains(bad), "the error does not echo the token: {e}");
        }
    }

    /// `network_chain_token`: optional, checked like `admin_token`, only next to it and not the same token.
    #[test]
    fn network_chain_token_needs_the_admin_token() {
        let admin = "s3cr3t-t0ken-0123456789";
        let chain = "chain-only-t0ken-9876543210";
        let c = node(&format!("{NODE_TOML}\nadmin_token = \"{admin}\"\n")).expect("parses");
        assert_eq!(c.network_chain_token, None);
        let c = node(&format!(
            "{NODE_TOML}\nadmin_token = \"{admin}\"\nnetwork_chain_token = \"{chain}\"\n"
        ))
        .expect("parses");
        assert_eq!(c.network_chain_token, Some(AdminToken(chain.into())));
        assert!(!format!("{c:?}").contains(chain), "Debug redacts the token");
        let e = err(node(&format!(
            "{NODE_TOML}\nnetwork_chain_token = \"{chain}\"\n"
        )));
        assert!(
            e.contains("invalid field network_chain_token") && e.contains("admin_token"),
            "{e}"
        );
        let e = err(node(&format!(
            "{NODE_TOML}\nadmin_token = \"{admin}\"\nnetwork_chain_token = \"{admin}\"\n"
        )));
        assert!(e.contains("invalid field network_chain_token"), "{e}");
        assert!(!e.contains(admin), "the error does not echo the token: {e}");
        for bad in ["short", "has a space in it 0123"] {
            let e = err(node(&format!(
                "{NODE_TOML}\nadmin_token = \"{admin}\"\nnetwork_chain_token = \"{bad}\"\n"
            )));
            assert!(e.contains("invalid field network_chain_token"), "{e}");
            assert!(!e.contains(bad), "the error does not echo the token: {e}");
        }
    }

    /// `[metrics]`: off without the table; `listen` (a listener of its own) and `on_admin` (on the admin API).
    #[test]
    fn metrics_are_off_by_default_and_opt_in() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(c.metrics, MetricsConfig::default());
        assert_eq!(c.metrics.listen, None);
        assert!(!c.metrics.on_admin);

        let c = node(&format!(
            "{NODE_TOML}\n[metrics]\nlisten = \"127.0.0.1:9615\"\n"
        ))
        .expect("parses");
        assert_eq!(
            c.metrics,
            MetricsConfig {
                listen: Some("127.0.0.1:9615".parse().expect("addr")),
                token: None,
                on_admin: false,
            }
        );
        let c = node(&format!("{NODE_TOML}\n[metrics]\non_admin = true\n")).expect("parses");
        assert_eq!(c.metrics.listen, None);
        assert!(c.metrics.on_admin);

        let token = "metrics-t0ken-0123456789";
        let c = node(&format!(
            "{NODE_TOML}\n[metrics]\nlisten = \"0.0.0.0:9615\"\ntoken = \"{token}\"\non_admin = true\n"
        ))
        .expect("parses");
        assert_eq!(c.metrics.token, Some(AdminToken(token.into())));
        assert!(c.metrics.on_admin);
        assert!(!format!("{c:?}").contains(token), "Debug redacts the token");
    }

    #[test]
    fn metrics_tables_that_cannot_work_are_refused() {
        let admin = "s3cr3t-t0ken-0123456789";
        let token = "metrics-t0ken-0123456789";
        for (extra, field, says) in [
            ("[metrics]\n", "metrics", "serves nothing"),
            ("[metrics]\non_admin = false\n", "metrics", "serves nothing"),
            (
                "[metrics]\nlisten = \"0.0.0.0:9615\"\n",
                "metrics.listen",
                "not a loopback address",
            ),
            (
                "[metrics]\nlisten = \"localhost:9615\"\n",
                "metrics.listen",
                "socket address",
            ),
            (
                "[metrics]\nlisten = \"127.0.0.1:8080\"\n",
                "metrics.listen",
                "already used by admin_listen",
            ),
            (
                &format!("[metrics]\non_admin = true\ntoken = \"{token}\"\n"),
                "metrics.token",
                "guards metrics.listen only",
            ),
            (
                "[metrics]\nlisten = \"127.0.0.1:9615\"\ntoken = \"short\"\n",
                "metrics.token",
                "printable ASCII",
            ),
            (
                "[metrics]\nlisten = \"127.0.0.1:9615\"\nport = 1\n",
                "",
                "unknown field",
            ),
        ] {
            let e = err(node(&format!("{NODE_TOML}\n{extra}")));
            assert!(e.contains(field) && e.contains(says), "{extra}: {e}");
        }
        // The scraper's token is not the admin token.
        let e = err(node(&format!(
            "{NODE_TOML}\nadmin_token = \"{admin}\"\n[metrics]\nlisten = \"127.0.0.1:9615\"\ntoken = \"{admin}\"\n"
        )));
        assert!(
            e.contains("metrics.token") && e.contains("must differ from admin_token"),
            "{e}"
        );
        // `on_admin` needs the admin listener.
        let e = err(node(&format!(
            "{}\n[metrics]\non_admin = true\n",
            without("admin_listen")
        )));
        assert!(
            e.contains("metrics.on_admin") && e.contains("admin_listen"),
            "{e}"
        );
    }

    /// `ircu3-gateway` reads `[metrics]` too.
    #[test]
    fn the_gateway_takes_metrics() {
        let text = format!("{NODE_TOML}\n[metrics]\nlisten = \"127.0.0.1:9615\"\n");
        check_profile_keys(&node_path(), &text, Profile::Gateway).expect("a gateway key");
        check_profile_keys(&node_path(), &text, Profile::Server).expect("an ircd key");
    }

    #[cfg(feature = "test-control")]
    #[test]
    fn trace_frames_is_optional_with_test_control() {
        assert!(!node(NODE_TOML).expect("parses").trace_frames);
        assert!(
            node(&with("trace_frames", "true"))
                .expect("parses")
                .trace_frames
        );
        assert!(
            !node(&with("trace_frames", "false"))
                .expect("parses")
                .trace_frames
        );
        let e = err(node(&with("trace_frames", "1")));
        assert!(e.contains("trace_frames"), "{e}");
    }

    #[cfg(not(feature = "test-control"))]
    #[test]
    fn trace_frames_is_refused_without_test_control() {
        let e = err(node(&with("trace_frames", "true")));
        assert!(e.contains("unknown field `trace_frames`"), "{e}");
    }

    /// `NODE_TOML` asking for the unreleased rules version with `[test] allow_unreleased_rules = <allow>`.
    fn unreleased(allow: &str) -> String {
        format!(
            "{}\n[test]\nallow_unreleased_rules = {allow}\n",
            with(
                "max_rules_version",
                &ircu3_core::rules::UNRELEASED_MAX_RULES.to_string()
            )
        )
    }

    #[test]
    fn unreleased_rules_need_the_test_key() {
        // The released rules need no key.
        let v = ircu3_core::rules::SUPPORTED_MAX_RULES;
        let c = node(&with("max_rules_version", &v.to_string())).expect("released");
        assert_eq!(c.node.max_rules_version, v);
        // Without the key, a version past the released ones is above what this build releases.
        let past = with(
            "max_rules_version",
            &(ircu3_core::rules::SUPPORTED_MAX_RULES + 1).to_string(),
        );
        let e = err(node(&past));
        assert!(e.contains("invalid field max_rules_version"), "{e}");
        assert!(!node(NODE_TOML).expect("parses").node.allow_unreleased_rules);
        // An empty `[test]` table and `false` change nothing.
        let c = node(&format!("{NODE_TOML}\n[test]\n")).expect("parses");
        assert!(!c.node.allow_unreleased_rules);
        let e = err(node(&format!(
            "{past}\n[test]\nallow_unreleased_rules = false\n"
        )));
        assert!(e.contains("invalid field max_rules_version"), "{e}");
        let e = err(node(&format!("{NODE_TOML}\n[test]\nbogus = 1\n")));
        assert!(e.contains("bogus"), "{e}");
    }

    #[cfg(feature = "test-control")]
    #[test]
    fn unreleased_rules_with_test_control() {
        let c = node(&unreleased("true")).expect("parses");
        assert!(c.node.allow_unreleased_rules);
        assert_eq!(
            c.node.max_rules_version,
            ircu3_core::rules::UNRELEASED_MAX_RULES
        );
    }

    #[cfg(feature = "test-control")]
    #[test]
    fn checkpoint_knobs_with_test_control() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(
            (c.node.checkpoint_interval_ms, c.node.checkpoint_max_events),
            (
                node_config::DEFAULT_CHECKPOINT_INTERVAL_MS,
                node_config::DEFAULT_CHECKPOINT_MAX_EVENTS
            )
        );
        let c = node(&format!(
            "{NODE_TOML}\n[test]\ncheckpoint_interval_ms = 3000\ncheckpoint_max_events = 200\n"
        ))
        .expect("parses");
        assert_eq!(
            (c.node.checkpoint_interval_ms, c.node.checkpoint_max_events),
            (3_000, 200)
        );
        let e = err(node(&format!(
            "{NODE_TOML}\n[test]\ncheckpoint_max_events = 0\n"
        )));
        assert!(
            e.contains("invalid field test.checkpoint_max_events"),
            "{e}"
        );
    }

    #[cfg(not(feature = "test-control"))]
    #[test]
    fn checkpoint_knobs_are_refused_without_test_control() {
        for key in ["checkpoint_interval_ms", "checkpoint_max_events"] {
            let e = err(node(&format!("{NODE_TOML}\n[test]\n{key} = 3000\n")));
            assert!(
                e.contains(&format!("invalid field test.{key}")) && e.contains("test-control"),
                "{e}"
            );
        }
    }

    #[cfg(not(feature = "test-control"))]
    #[test]
    fn unreleased_rules_are_refused_without_test_control() {
        let e = err(node(&unreleased("true")));
        assert!(
            e.contains("invalid field test.allow_unreleased_rules") && e.contains("test-control"),
            "{e}"
        );
        // Also with released rules: the key itself is refused.
        let e = err(node(&format!(
            "{NODE_TOML}\n[test]\nallow_unreleased_rules = true\n"
        )));
        assert!(e.contains("test.allow_unreleased_rules"), "{e}");
    }

    #[test]
    fn his_defaults_to_ircu_and_each_key_overrides() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(c.his, HisConfig::ircu("testnet"));
        let s = c.server_config("now").expect("cfg");
        assert_eq!(s.his, HisConfig::ircu("testnet"));
        let text = format!(
            "{NODE_TOML}\n[his]\nmap = false\nlinks = false\nwho_hopcount = false\n\
             servername = \"*.example.net\"\nserverinfo = \"Example servers\"\n\
             urlservers = \"https://example.net/servers\"\n"
        );
        let c = node(&text).expect("parses");
        let want = HisConfig {
            map: false,
            links: false,
            who_hopcount: false,
            servername: "*.example.net".into(),
            serverinfo: "Example servers".into(),
            urlservers: Some("https://example.net/servers".into()),
            ..HisConfig::ircu("testnet")
        };
        assert_eq!(c.his, want);
        assert_eq!(c.server_config("now").expect("cfg").his, want);
        // Everything off.
        let text = format!(
            "{NODE_TOML}\n[his]\nwhois_servername = false\nwho_servername = false\nwho_hopcount = false\n\
             map = false\nlinks = false\nwhois_idletime = false\nremote = false\nnetsplit = false\n\
             modewho = false\nsnotices = false\nsnotices_oper_only = false\ndebug_oper_only = false\n\
             wallops = false\ntrace = false\nwebirc = false\nbanwho = false\n\
             killwho = false\nrewrite = false\n[his.stats]\n{}iauth = false\n",
            HisStats::LETTERS
                .chars()
                .map(|l| format!("{l} = false\n"))
                .collect::<String>()
        );
        assert_eq!(node(&text).expect("parses").his, HisConfig::off("testnet"));
    }

    #[test]
    fn admin_block_and_default_list_param_reach_the_server_config() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(c.admin, AdminInfo::default());
        assert_eq!(c.default_list_param, None);
        let text = format!(
            "{}\n[admin]\nlocation1 = \"Hub one\"\nlocation2 = \"Somewhere\"\ncontact = \"admin@example.net\"\n",
            with("default_list_param", "\">1,<1000\"")
        );
        let s = node(&text)
            .expect("parses")
            .server_config("now")
            .expect("cfg");
        assert_eq!(
            s.admin,
            AdminInfo {
                location1: "Hub one".into(),
                location2: "Somewhere".into(),
                contact: "admin@example.net".into(),
            }
        );
        assert_eq!(s.default_list_param.as_deref(), Some(">1,<1000"));
        let e = err(node(&format!(
            "{NODE_TOML}\n[admin]\ncontact = \"a\\nb\"\n"
        )));
        assert!(e.contains("invalid field admin.contact"), "{e}");
        let e = err(node(&format!("{NODE_TOML}\n[admin]\nemail = \"x\"\n")));
        assert!(e.contains("email"), "{e}");
        let e = err(node(&with("default_list_param", "\"a\\u0007\"")));
        assert!(e.contains("invalid field default_list_param"), "{e}");
    }

    #[test]
    fn bad_his_keys_name_field() {
        for (key, value) in [
            ("servername", "\"two words\""),
            ("servername", "\"\""),
            ("servername", "\":colon\""),
            ("serverinfo", "\"a\\nb\""),
            ("urlservers", "\"a\\u0007\""),
        ] {
            let e = err(node(&format!("{NODE_TOML}\n[his]\n{key} = {value}\n")));
            assert!(
                e.contains(&format!("invalid field his.{key}")),
                "{key} = {value}: {e}"
            );
        }
        let e = err(node(&format!("{NODE_TOML}\n[his]\nstats = true\n")));
        assert!(e.contains("stats"), "{e}");
    }

    #[test]
    fn flood_table_defaults_to_ircu_and_reaches_the_server_config() {
        let c = node(NODE_TOML).expect("parses");
        // IRCu's limits, with the throttle instead of the kill.
        assert_eq!(c.flood, FloodConfig::DEFAULT);
        assert_eq!(c.tcp_user_timeout, crate::runtime::DEFAULT_TCP_USER_TIMEOUT);
        let text = format!(
            "{NODE_TOML}\n[flood]\nclient_flood = 2048\nclient_tag_flood = 0\nclient_throttle = false\n"
        );
        let c = node(&text).expect("parses");
        let s = c.server_config("now").expect("server config");
        assert_eq!(s.flood.client_flood, 2048);
        assert_eq!(s.flood.client_tag_flood, 0);
        assert!(!s.flood.client_throttle);
        let e = err(node(&format!("{NODE_TOML}\n[flood]\nclient_flood = 0\n")));
        assert!(e.contains("invalid field flood.client_flood"), "{e}");
        let e = err(node(&format!("{NODE_TOML}\n[flood]\nexcess = 1\n")));
        assert!(e.contains("excess"), "{e}");
    }

    /// The throttle's keys, the operator switch and the Hydra SendQ window.
    #[test]
    fn flood_throttle_keys_parse_and_validate() {
        let text = format!(
            "{NODE_TOML}\n[flood]\noverflow = \"kill\"\noper_lag_exempt = true\nthrottle_max_secs = 60\n\
             max_throttled_per_ip = 0\nmax_throttled_percent = 10\ntcp_user_timeout_secs = 30\n\
             sendq_handoff_window_secs = 120\n"
        );
        let c = node(&text).expect("parses");
        let s = c.server_config("now").expect("server config");
        assert_eq!(
            s.flood,
            FloodConfig {
                overflow: FloodOverflow::Kill,
                oper_lag_exempt: true,
                throttle_max_secs: 60,
                max_throttled_per_ip: 0,
                max_throttled_percent: 10,
                sendq_handoff_window_secs: 120,
                ..FloodConfig::DEFAULT
            }
        );
        assert_eq!(c.tcp_user_timeout, Some(Duration::from_secs(30)));
        let c = node(&format!(
            "{NODE_TOML}\n[flood]\ntcp_user_timeout_secs = 0\n"
        ))
        .expect("parses");
        assert_eq!(c.tcp_user_timeout, None, "0: the kernel's default");
        for (extra, field) in [
            ("overflow = \"drop\"\n", "invalid field flood.overflow"),
            (
                "throttle_max_secs = 0\n",
                "invalid field flood.throttle_max_secs",
            ),
            (
                "max_throttled_percent = 101\n",
                "invalid field flood.max_throttled_percent",
            ),
        ] {
            let e = err(node(&format!("{NODE_TOML}\n[flood]\n{extra}")));
            assert!(e.contains(field), "{extra:?}: {e}");
        }
    }

    /// `[[class]]` (IRCu's `Class` blocks): `name` required, the rest defaulting to the default class's values
    /// (`maxflood` to `[flood] client_flood`); `recvq` names `maxflood`; `[[client]] class` must name one.
    #[test]
    fn classes_parse_validate_and_are_named_by_client_blocks() {
        use ircu3_irc::config::{ClientBlock, ConnClass};
        assert!(node(NODE_TOML).expect("parses").classes.is_empty());
        let text = format!(
            "{NODE_TOML}\n[flood]\nclient_flood = 2048\n\
             [[class]]\nname = \"bots\"\nsendq = 4000000\nrecvq = 8192\npingfreq = 300\nmaxlinks = 50\n\
             [[class]]\nname = \"users\"\n\
             [[client]]\nip = \"192.0.2.0/24\"\nclass = \"bots\"\n\
             [[client]]\nclass = \"default\"\n"
        );
        let c = node(&text).expect("parses");
        let want = vec![
            ConnClass {
                name: "bots".into(),
                sendq: 4_000_000,
                maxflood: 8192,
                pingfreq_secs: 300,
                maxlinks: 50,
            },
            ConnClass {
                name: "users".into(),
                sendq: 512 << 10,
                maxflood: 2048,
                pingfreq_secs: 90,
                maxlinks: 0,
            },
        ];
        assert_eq!(c.classes, want);
        let s = c.server_config("now").expect("cfg");
        assert_eq!(s.classes, want);
        assert_eq!(s.clients[0].class.as_deref(), Some("bots"));
        assert_eq!(
            s.clients[1],
            ClientBlock {
                class: Some("default".into()),
                username: None,
                host: None,
                ip: None,
                password_hash: None,
                maxlinks: 65_535,
                port: 0,
            }
        );
        for (extra, field) in [
            ("[[class]]\nsendq = 1\n", "name"),
            ("[[class]]\nname = \"a b\"\n", "invalid field class.name"),
            (
                "[[class]]\nname = \"x\"\n[[class]]\nname = \"x\"\n",
                "invalid field class.name",
            ),
            (
                "[[class]]\nname = \"x\"\nsendq = 0\n",
                "invalid field class.sendq",
            ),
            (
                "[[class]]\nname = \"x\"\nmaxflood = 0\n",
                "invalid field class.maxflood",
            ),
            (
                "[[class]]\nname = \"x\"\npingfreq = 0\n",
                "invalid field class.pingfreq",
            ),
            ("[[class]]\nname = \"x\"\nconnectfreq = 1\n", "connectfreq"),
            (
                "[[client]]\nclass = \"missing\"\n",
                "invalid field client.class",
            ),
        ] {
            let e = err(node(&format!("{NODE_TOML}\n{extra}")));
            assert!(e.contains(field), "{extra:?}: {e}");
        }
    }

    #[test]
    fn ipcheck_table_defaults_to_ircu_and_reaches_the_server_config() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(c.ipcheck, IpCheckConfig::default());
        let text = format!(
            "{NODE_TOML}\n[ipcheck]\nclone_limit = 2\nclone_period = 10\nclone_48_limit = 9\n\
             clone_48_period = 3\nclone_delay = 0\nexcept = [\"10.0.0.0/8\", \"2001:db8::1\"]\n"
        );
        let s = node(&text)
            .expect("parses")
            .server_config("now")
            .expect("cfg");
        let i = &s.ipcheck;
        assert_eq!(
            (
                i.clone_limit,
                i.clone_period,
                i.clone_48_limit,
                i.clone_48_period,
                i.clone_delay
            ),
            (2, 10, 9, 3, 0)
        );
        assert_eq!(i.except.len(), 2);
        assert!(i.except[0].contains("10.1.2.3".parse().expect("ip")));
        let e = err(node(&format!("{NODE_TOML}\n[ipcheck]\nclone_limit = 0\n")));
        assert!(e.contains("invalid field ipcheck.clone_limit"), "{e}");
        let e = err(node(&format!(
            "{NODE_TOML}\n[ipcheck]\nexcept = [\"10.0.0.0/40\"]\n"
        )));
        assert!(e.contains("invalid field ipcheck.except"), "{e}");
    }

    #[test]
    fn lookup_table_defaults_to_ircu_on_and_is_switchable() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(c.lookup, LookupConfig::IRCU, "DNS and ident on, 9 s");
        let s = c.server_config("now").expect("cfg");
        assert_eq!(s.lookup, LookupConfig::IRCU);
        let text =
            format!("{NODE_TOML}\n[lookup]\ndns = false\nident = false\ntimeout_ms = 3000\n");
        let s = node(&text)
            .expect("parses")
            .server_config("now")
            .expect("cfg");
        assert_eq!(
            s.lookup,
            LookupConfig {
                dns: false,
                ident: false,
                timeout_ms: 3_000,
                max_inflight: 256,
            }
        );
        let c = node(&format!("{NODE_TOML}\n[lookup]\nident = false\n")).expect("parses");
        assert!(c.lookup.dns && !c.lookup.ident);
        let e = err(node(&format!("{NODE_TOML}\n[lookup]\ntimeout_ms = 0\n")));
        assert!(e.contains("invalid field lookup.timeout_ms"), "{e}");
        let e = err(node(&format!("{NODE_TOML}\n[lookup]\nrdns = true\n")));
        assert!(e.contains("rdns"), "{e}");
    }

    #[test]
    fn resume_table_is_off_by_default_and_validated() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(c.resume, ResumeConfig::default());
        assert!(!c.server_config("now").expect("cfg").resume.enabled);
        let text = format!(
            "{NODE_TOML}\n[resume]\nenabled = true\ntls_only = false\nsasl_first = true\nhold_secs = 30\n\
             brb_secs = 120\nhold_on_disconnect = true\nhold_on_ping_timeout = false\nmax_attempts = 1\n"
        );
        let s = node(&text)
            .expect("parses")
            .server_config("now")
            .expect("cfg");
        assert_eq!(
            s.resume,
            ResumeConfig {
                enabled: true,
                tls_only: false,
                sasl_first: true,
                hold_secs: 30,
                brb_secs: 120,
                hold_on_disconnect: true,
                hold_on_ping_timeout: false,
                max_attempts: 1,
            }
        );
        for (bad, field) in [
            ("hold_secs = 0", "resume.hold_secs"),
            ("brb_secs = 3601", "resume.brb_secs"),
            ("max_attempts = 0", "resume.max_attempts"),
        ] {
            let e = err(node(&format!("{NODE_TOML}\n[resume]\n{bad}\n")));
            assert!(e.contains(&format!("invalid field {field}")), "{e}");
        }
        let e = err(node(&format!("{NODE_TOML}\n[resume]\nhold = 5\n")));
        assert!(e.contains("hold"), "{e}");
    }

    #[test]
    fn lookup_max_inflight_defaults_to_256_and_must_be_positive() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(c.lookup.max_inflight, 256);
        let c = node(&format!("{NODE_TOML}\n[lookup]\nmax_inflight = 32\n")).expect("parses");
        assert_eq!(c.lookup.max_inflight, 32);
        assert_eq!(c.server_config("now").expect("cfg").lookup.max_inflight, 32);
        let e = err(node(&format!("{NODE_TOML}\n[lookup]\nmax_inflight = 0\n")));
        assert!(e.contains("invalid field lookup.max_inflight"), "{e}");
    }

    #[test]
    fn webirc_blocks_parse_and_validate() {
        let phc = crate::auth::test_phc("gw-secret");
        let block = |hosts: &str, hash: &str, extra: &str| {
            format!("{NODE_TOML}\n[[webirc]]\nhosts = {hosts}\npassword_hash = \"{hash}\"\n{extra}")
        };
        let c = node(&block(
            "[\"192.0.2.0/24\", \"2001:db8::1\"]",
            &phc,
            "description = \"KiwiIRC\"\n",
        ))
        .expect("parses");
        assert_eq!(c.webirc.len(), 1);
        let w = &c.webirc[0];
        assert_eq!(w.hosts.len(), 2);
        assert!(w.hosts[0].contains("192.0.2.77".parse().expect("ip")));
        assert_eq!(w.description.as_deref(), Some("KiwiIRC"));
        assert!(!format!("{w:?}").contains(&phc), "hash redacted");
        assert!(node(NODE_TOML).expect("parses").webirc.is_empty());

        let e = err(node(&block("[]", &phc, "")));
        assert!(e.contains("invalid field webirc.hosts"), "{e}");
        let e = err(node(&block("[\"gateway.example\"]", &phc, "")));
        assert!(e.contains("invalid field webirc.hosts"), "{e}");
        let e = err(node(&block("[\"192.0.2.1\"]", "plaintext", "")));
        assert!(e.contains("invalid field webirc.password_hash"), "{e}");
        let e = err(node(&block(
            "[\"192.0.2.1\"]",
            &phc,
            "description = \"a\\nb\"\n",
        )));
        assert!(e.contains("invalid field webirc.description"), "{e}");
        let e = err(node(&block("[\"192.0.2.1\"]", &phc, "password = \"x\"\n")));
        assert!(e.contains("password"), "{e}");
    }

    #[test]
    fn upgrade_table_defaults_to_on_for_linux_only() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(c.upgrade.enabled, cfg!(target_os = "linux"));
        assert!(!c.upgrade.allow_old_kernel);
        let c = node(&format!(
            "{NODE_TOML}\n[upgrade]\nenabled = true\nallow_old_kernel = true\n"
        ))
        .expect("parses");
        assert_eq!(
            c.upgrade,
            UpgradeConfig {
                enabled: true,
                allow_old_kernel: true,
                ..UpgradeConfig::default()
            }
        );
        let c = node(&format!("{NODE_TOML}\n[upgrade]\nenabled = false\n")).expect("parses");
        assert!(!c.upgrade.enabled);
        let e = err(node(&format!("{NODE_TOML}\n[upgrade]\nbinary = 1\n")));
        assert!(e.contains("binary"), "{e}");
        let e = err(node(&format!("{NODE_TOML}\n[upgrade]\nfrob = 1\n")));
        assert!(e.contains("frob"), "{e}");
    }

    #[test]
    fn the_reachability_timeout_spans_two_heartbeats() {
        // reachability_timeout_ms is 2000 in NODE_TOML: the heartbeat may be at most 1000.
        let toml = |heartbeat: u64| {
            NODE_TOML.replace(
                "heartbeat_interval_ms = 500",
                &format!("heartbeat_interval_ms = {heartbeat}"),
            )
        };
        for heartbeat in [1001, 2000] {
            let e = err(node(&toml(heartbeat)));
            assert!(e.contains("reachability_timeout_ms"), "{heartbeat}: {e}");
            assert!(
                e.contains("twice heartbeat_interval_ms"),
                "{heartbeat}: {e}"
            );
        }
        let c = node(&toml(1000)).expect("exactly twice is allowed");
        assert_eq!(c.node.heartbeat_interval_ms, 1000);
    }

    #[test]
    fn upgrade_table_names_the_binary_and_the_handover_limits() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(c.upgrade.binary, None);
        assert!(!c.upgrade.allow_rules_downgrade);
        assert_eq!(c.upgrade.drain_ms, 1_000);
        assert_eq!(c.upgrade.max_freeze_ms, 500);
        // reachability_timeout_ms is 2000 in NODE_TOML: the freeze cap may be at most 1000.
        let e = err(node(&format!(
            "{NODE_TOML}\n[upgrade]\nmax_freeze_ms = 1001\n"
        )));
        assert!(e.contains("upgrade.max_freeze_ms"), "{e}");
        let c = node(&format!("{NODE_TOML}\n[upgrade]\nmax_freeze_ms = 1000\n"))
            .expect("exactly half is allowed");
        assert_eq!(c.upgrade.max_freeze_ms, 1000);
        let c = node(&format!(
            "{NODE_TOML}\n[upgrade]\nbinary = \"/usr/local/bin/ircd-next\"\nallow_rules_downgrade = true\ndrain_ms = 200\nmax_freeze_ms = 250\n"
        ))
        .expect("parses");
        assert_eq!(
            c.upgrade.binary.as_deref(),
            Some(Path::new("/usr/local/bin/ircd-next"))
        );
        assert!(c.upgrade.allow_rules_downgrade);
        assert_eq!((c.upgrade.drain_ms, c.upgrade.max_freeze_ms), (200, 250));
        let e = err(node(&format!(
            "{NODE_TOML}\n[upgrade]\nbinary = \"ircd-next\"\n"
        )));
        assert!(e.contains("upgrade.binary"), "{e}");
        let e = err(node(&format!(
            "{NODE_TOML}\n[upgrade]\nmax_freeze_ms = 0\n"
        )));
        assert!(e.contains("upgrade.max_freeze_ms"), "{e}");
    }

    #[test]
    fn oper_blocks_parse_and_validate() {
        let phc = crate::auth::test_phc("admin-secret");
        let block = |extra: &str| {
            format!(
                "{NODE_TOML}\n[[oper]]\nname = \"admin\"\npassword_hash = \"{phc}\"\nhosts = [\"*@*\"]\n{extra}"
            )
        };
        let c = node(&block("class = \"oper\"\n")).expect("parses");
        assert_eq!(c.opers.len(), 1);
        let o = &c.opers[0];
        assert_eq!((o.name.as_str(), o.class.as_str()), ("admin", "oper"));
        assert_eq!(o.hosts, vec!["*@*".to_string()]);
        assert_eq!(o.scope, None);
        assert!(o.cert_sha256.is_empty());
        assert!(!format!("{o:?}").contains(&phc), "hash redacted");
        let s = c.server_config("now").expect("server config");
        assert_eq!(s.opers, c.opers);
        assert!(!s.connexit_notices, "IRCu's default");
        assert!(s.reload_notices, "ircu3's default");
        assert!(node(NODE_TOML).expect("parses").opers.is_empty());

        // Scope and certificates (a required second factor).
        let fp = "AB:".repeat(31) + "AB";
        let c = node(&block(&format!(
            "class = \"helper\"\nscope = [\"HUB1\", \"leaf1\"]\ncert_sha256 = [\"{fp}\", \"{}\"]\n",
            "cd".repeat(32)
        )))
        .expect("parses");
        let o = &c.opers[0];
        assert_eq!(o.class, "helper");
        assert_eq!(o.scope, Some(vec!["hub1".to_string(), "leaf1".to_string()]));
        assert_eq!(o.cert_sha256, vec!["ab".repeat(32), "cd".repeat(32)]);
        let c = node(&block("class = \"oper\"\nscope = \"network\"\n")).expect("parses");
        assert_eq!(c.opers[0].scope, None);

        // Refusals: missing or bad class, bad scope, bad fingerprints.
        let e = err(node(&block("")));
        assert!(
            e.contains("invalid field oper.class") && e.contains("required"),
            "{e}"
        );
        let e = err(node(&block("class = \"Oper\"\n")));
        assert!(e.contains("invalid field oper.class"), "{e}");
        for (scope, why) in [
            ("[\"hub9\"]", "not a member"),
            ("[]", "empty scope"),
            ("\"everywhere\"", "a scope is"),
            ("[\"hub1\", \"hub1\"]", "twice"),
        ] {
            let e = err(node(&block(&format!(
                "class = \"oper\"\nscope = {scope}\n"
            ))));
            assert!(
                e.contains("invalid field oper.scope") && e.contains(why),
                "{scope}: {e}"
            );
        }
        let e = err(node(&block("class = \"oper\"\ncert_sha256 = [\"abcd\"]\n")));
        assert!(e.contains("invalid field oper.cert_sha256"), "{e}");
        let e = err(node(&block("password = \"x\"\n")));
        assert!(e.contains("password"), "{e}");
        let bad = format!(
            "{NODE_TOML}\n[[oper]]\nname = \"admin\"\npassword_hash = \"plaintext\"\nhosts = [\"*@*\"]\n"
        );
        assert!(err(node(&bad)).contains("invalid field oper.password_hash"));
        let bad = format!(
            "{NODE_TOML}\n[[oper]]\nname = \"admin\"\npassword_hash = \"{phc}\"\nhosts = []\n"
        );
        assert!(err(node(&bad)).contains("invalid field oper.hosts"));
        let bad = format!(
            "{NODE_TOML}\n[[oper]]\nname = \"ad min\"\npassword_hash = \"{phc}\"\nhosts = [\"*@*\"]\n"
        );
        assert!(err(node(&bad)).contains("invalid field oper.name"));

        let c = node(NODE_TOML).expect("parses");
        assert!(c.hydra_ip_check, "on by default");
        let c = node(&format!("{NODE_TOML}\nhydra_ip_check = false\n")).expect("parses");
        assert!(
            !c.server_config("now")
                .expect("server config")
                .hydra_ip_check
        );

        let c = node(&format!("{NODE_TOML}\nreload_notices = false\n")).expect("parses");
        assert!(
            !c.server_config("now")
                .expect("server config")
                .reload_notices
        );

        let c = node(&format!("{NODE_TOML}\nconnexit_notices = true\n")).expect("parses");
        assert!(c.connexit_notices);
        assert!(
            c.server_config("now")
                .expect("server config")
                .connexit_notices
        );
        assert!(!c.config_opercmds, "IRCu's default: off");
        let c = node(&format!("{NODE_TOML}\nconfig_opercmds = true\n")).expect("parses");
        assert!(
            c.server_config("now")
                .expect("server config")
                .config_opercmds
        );
    }

    /// `[[kill]]` (IRCu's `Kill` blocks) was removed (bans are network-wide): a node.toml that still has one, in any
    /// shape, is refused with an error that says so, as any unknown table is refused.
    #[test]
    fn kill_blocks_are_refused_with_a_clear_error() {
        for extra in [
            "[[kill]]\nhost = \"*.au\"\nreason = \"Please use a nearer server\"\n",
            "[[kill]]\nusername = \"sub7\"\n[[kill]]\nhost = \"*\"\n",
            "[[kill]]\n",
            "kill = []\n",
        ] {
            let e = err(node(&format!("{NODE_TOML}\n{extra}")));
            assert!(
                e.contains("invalid field kill: [[kill]] blocks are no longer supported")
                    && e.contains("bans are network-wide (GLINE)")
                    && e.contains("remove the [[kill]] tables"),
                "{extra:?}: {e}"
            );
        }
        let e = err(node(&format!("{NODE_TOML}\n[[nonsense]]\n")));
        assert!(e.contains("unknown field `nonsense`"), "{e}");
    }

    /// Old-style `[[oper]]` fields (before operator classes) are refused with a clear error: `local` (no local operators),
    /// `[oper.privs]` (privileges come from the class), `tls_fingerprint` (renamed `cert_sha256`, a list).
    #[test]
    fn old_style_oper_fields_are_refused() {
        let phc = crate::auth::test_phc("admin-secret");
        let rows = [
            (
                "local = true\n",
                "oper.local",
                "local operators are removed",
            ),
            (
                "local = false\n",
                "oper.local",
                "local operators are removed",
            ),
            (
                "[oper.privs]\nkill = true\n",
                "oper.privs",
                "privileges come from the",
            ),
            (
                "[oper.privs]\nlocal_gline = true\n",
                "oper.privs",
                "operator class",
            ),
            (
                "tls_fingerprint = \"ab\"\n",
                "oper.tls_fingerprint",
                "cert_sha256",
            ),
        ];
        for (extra, field, why) in rows {
            let text = format!(
                "{NODE_TOML}\n[[oper]]\nname = \"admin\"\npassword_hash = \"{phc}\"\nhosts = [\"*@*\"]\n\
                 class = \"oper\"\n{extra}"
            );
            let e = err(node(&text));
            assert!(
                e.contains(&format!("invalid field {field}")) && e.contains(why),
                "{extra}: {e}"
            );
        }
    }

    /// `[oper_class.<name>]` of network.toml: privileges by IRCu name, scope `"network"` or member
    /// names as ids; the default classes without any table; retired privileges and non-members refused.
    #[test]
    fn network_oper_classes_parse() {
        use ircu3_core::oper::{OperScope, default_oper_classes};
        use ircu3_core::privs::Priv;
        assert_eq!(
            parse_network_oper_classes(&net_path(), &network_toml()).expect("defaults"),
            default_oper_classes()
        );
        let text = format!(
            "{}\n[oper_class.netadmin]\nprivs = [\"KILL\", \"gline\", \"set\"]\nscope = \"network\"\n\
             [oper_class.leafop]\nprivs = [\"kill\"]\nscope = [\"leaf1\"]\n",
            network_toml()
        );
        let classes = parse_network_oper_classes(&net_path(), &text).expect("parses");
        assert_eq!(classes.len(), 2);
        assert_eq!(classes[0].name, "leafop", "sorted by name");
        assert_eq!(classes[0].scope, OperScope::Servers(vec![ServerId(101)]));
        assert!(classes[1].privs.has(Priv::Set) && classes[1].privs.has(Priv::Gline));
        assert_eq!(classes[1].scope, OperScope::Network);
        for (table, why) in [
            (
                "[oper_class.x]\nprivs = [\"local_kill\"]\nscope = \"network\"\n",
                "not a privilege",
            ),
            (
                "[oper_class.x]\nprivs = [\"propagate\"]\nscope = \"network\"\n",
                "not a privilege",
            ),
            (
                "[oper_class.x]\nprivs = []\nscope = [\"hub9\"]\n",
                "not a member",
            ),
            (
                "[oper_class.Big]\nprivs = []\nscope = \"network\"\n",
                "class name",
            ),
        ] {
            let text = format!("{}\n{table}", network_toml());
            let e = parse_network_oper_classes(&net_path(), &text)
                .expect_err(table)
                .to_string();
            assert!(e.contains("oper_class.") && e.contains(why), "{table}: {e}");
        }
        // An empty table: no classes at all.
        let text = format!("{}\n[oper_class]\n", network_toml());
        assert!(
            parse_network_oper_classes(&net_path(), &text)
                .expect("parses")
                .is_empty()
        );
    }

    /// `[[client]]` (IRCu's `Client` blocks, `ircd_parser.y` `clientblock`): every key optional, `user@` in `host` or
    /// `ip` sets the username, `maxlinks` 65535 and `port` 0 by default; the password is an argon2id hash.
    #[test]
    fn client_blocks_parse_and_validate() {
        use ircu3_irc::config::ClientBlock;
        assert!(node(NODE_TOML).expect("parses").clients.is_empty());
        let phc = crate::auth::test_phc("pw");
        let text = format!(
            "{NODE_TOML}\n[[client]]\nip = \"*@*\"\nmaxlinks = 2\n\
             [[client]]\nhost = \"*@*.london.ac.uk\"\n\
             [[client]]\nip = \"193.37.0.0/16\"\nusername = \"\"\npassword_hash = \"{phc}\"\nport = 6697\n"
        );
        let c = node(&text).expect("parses");
        let want = vec![
            ClientBlock {
                class: None,
                username: Some("*".into()),
                host: None,
                ip: Some("*".into()),
                password_hash: None,
                maxlinks: 2,
                port: 0,
            },
            ClientBlock {
                class: None,
                username: Some("*".into()),
                host: Some("*.london.ac.uk".into()),
                ip: None,
                password_hash: None,
                maxlinks: 65_535,
                port: 0,
            },
            ClientBlock {
                class: None,
                username: Some(String::new()),
                host: None,
                ip: Some("193.37.0.0/16".into()),
                password_hash: Some(phc.clone()),
                maxlinks: 65_535,
                port: 6697,
            },
        ];
        assert_eq!(c.clients, want);
        assert_eq!(c.server_config("now").expect("cfg").clients, want);

        for (extra, field) in [
            ("ip = \"not-an-ip\"\n", "invalid field client.ip"),
            ("host = \"a b\"\n", "invalid field client.host"),
            (
                "host = \"u@h\"\nip = \"v@1.2.3.4\"\n",
                "invalid field client.ip",
            ),
            (
                "username = \"u\"\nhost = \"v@h\"\n",
                "invalid field client.host",
            ),
            ("username = \"a b\"\n", "invalid field client.username"),
            (
                "password_hash = \"plain\"\n",
                "invalid field client.password_hash",
            ),
            ("maxlinks = 0\n", "invalid field client.maxlinks"),
            ("maxlinks = 70000\n", "invalid field client.maxlinks"),
            ("class = \"Other\"\n", "invalid field client.class"),
        ] {
            let e = err(node(&format!("{NODE_TOML}\n[[client]]\n{extra}")));
            assert!(e.contains(field), "{extra:?}: {e}");
        }
    }

    /// `[caps]`: IRCu's `FEAT_CAP_*` (all on) plus multi-prefix and labeled-response (on), keyed by capability name.
    #[test]
    fn caps_default_on_and_each_key_overrides() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(c.caps, CapToggles::ALL_ON);
        let text = format!(
            "{NODE_TOML}\n[caps]\necho-message = false\nlabeled-response = false\nmulti-prefix = false\n"
        );
        let c = node(&text).expect("parses");
        let want = CapToggles {
            echo_message: false,
            labeled_response: false,
            multi_prefix: false,
            ..CapToggles::ALL_ON
        };
        assert_eq!(c.caps, want);
        assert_eq!(c.server_config("now").expect("cfg").caps, want);
        let e = err(node(&format!("{NODE_TOML}\n[caps]\ncap-notify = false\n")));
        assert!(e.contains("cap-notify"), "{e}");
        let e = err(node(&format!(
            "{NODE_TOML}\n[caps]\necho_message = false\n"
        )));
        assert!(e.contains("echo_message"), "{e}");
    }

    /// `[registration] disable_checks`: names reach the server config; any name is
    /// accepted here (an unknown one is the server's warning); other keys are refused.
    #[test]
    fn registration_disable_checks() {
        let c = node(NODE_TOML).expect("parses");
        assert!(c.disabled_checks.is_empty());
        let c = node(&format!(
            "{NODE_TOML}\n[registration]\ndisable_checks = [\"limits\", \"nosuch\"]\n"
        ))
        .expect("parses");
        assert_eq!(c.disabled_checks, ["limits", "nosuch"]);
        assert_eq!(
            c.server_config("now").expect("cfg").disabled_checks,
            ["limits", "nosuch"]
        );
        let e = err(node(&format!(
            "{NODE_TOML}\n[registration]\nadd_checks = []\n"
        )));
        assert!(e.contains("add_checks"), "{e}");
        assert!(!c.forced_nick, "off by default");
        let c = node(&format!(
            "{NODE_TOML}\n[registration]\nforced_nick = true\n"
        ))
        .expect("parses");
        assert!(c.server_config("now").expect("cfg").forced_nick);
    }

    /// `[[registration.check]]` of `network.toml` for `ircd network sign`, with the defaults left out.
    #[test]
    fn network_registration_checks() {
        use ircu3_core::regcheck::{CheckHold, CheckKind, OnUnreachable};
        assert!(
            parse_network_registration_checks(&net_path(), &network_toml())
                .expect("parses")
                .is_empty()
        );
        let text = format!(
            "{}\n[[registration.check]]\nname = \"limits\"\nserver = \"ccontrol.undernet.org\"\nkind = \
             \"dronecheck\"\n\n[[registration.check]]\nname = \"foo\"\nserver = \"foo.undernet.org\"\nkind = \
             \"custom\"\nquery = \"FOO {{nick}} :{{realname}}\"\nhold = \"hard\"\ntimeout_ms = 2000\n\
             wait_for_sasl = false\non_unreachable = \"reject\"\n",
            network_toml()
        );
        let checks = parse_network_registration_checks(&net_path(), &text).expect("parses");
        assert_eq!(checks.len(), 2);
        assert_eq!(checks[0].kind, CheckKind::Dronecheck);
        assert_eq!(checks[0].hold, CheckHold::Soft);
        assert_eq!(checks[0].timeout_ms, 5000);
        assert!(checks[0].wait_for_sasl);
        assert_eq!(checks[0].on_unreachable, OnUnreachable::Accept);
        assert_eq!(checks[1].query.as_deref(), Some("FOO {nick} :{realname}"));
        assert_eq!(checks[1].hold, CheckHold::Hard);
        assert!(!checks[1].wait_for_sasl);
        assert_eq!(checks[1].on_unreachable, OnUnreachable::Reject);
        assert!(ircu3_core::regcheck::check_all(&checks).is_ok());
        let bad = format!("{}\n[[registration.check]]\nname = \"x\"\n", network_toml());
        assert!(parse_network_registration_checks(&net_path(), &bad).is_err());
    }

    /// `[sline]` of `network.toml` for `ircd network sign`: absent is `None` (disabled), the timeouts default to
    /// ircu2's netconf values, unknown keys are refused.
    #[test]
    fn network_sline() {
        assert_eq!(
            parse_network_sline(&net_path(), &network_toml()).expect("parses"),
            None
        );
        let text = format!("{}\n[sline]\n", network_toml());
        let s = parse_network_sline(&net_path(), &text)
            .expect("parses")
            .expect("a table");
        assert_eq!(s.hold_timeout, 60);
        assert!(s.hold_timeout_block);
        let text = format!(
            "{}\n[sline]\nhold_timeout = 15\nhold_timeout_block = false\n",
            network_toml()
        );
        let s = parse_network_sline(&net_path(), &text)
            .expect("parses")
            .expect("a table");
        assert_eq!((s.hold_timeout, s.hold_timeout_block), (15, false));
        let bad = format!("{}\n[sline]\nholdtimeout = 1\n", network_toml());
        assert!(parse_network_sline(&net_path(), &bad).is_err());
        // The spam filter is no longer named in the table.
        let old = format!("{}\n[sline]\nserver = \"x.y\"\n", network_toml());
        assert!(parse_network_sline(&net_path(), &old).is_err());
    }

    /// `[sts]`: no policy unless the table is there; `port` is required, `duration_secs` defaults to
    /// 30 days, `preload` to off.
    #[test]
    fn sts_table_is_optional_and_checked() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(c.sts, None);
        assert_eq!(c.server_config("now").expect("cfg").sts, None);
        let c = node(&format!("{NODE_TOML}\n[sts]\nport = 6697\n")).expect("parses");
        let want = ircu3_irc::caps::StsPolicy {
            port: 6697,
            duration_secs: 2_592_000,
            preload: false,
        };
        assert_eq!(c.sts, Some(want));
        assert_eq!(c.server_config("now").expect("cfg").sts, Some(want));
        let c = node(&format!(
            "{NODE_TOML}\n[sts]\nport = 7000\nduration_secs = 60\npreload = true\n"
        ))
        .expect("parses");
        assert_eq!(
            c.sts,
            Some(ircu3_irc::caps::StsPolicy {
                port: 7000,
                duration_secs: 60,
                preload: true,
            })
        );
        for bad in ["duration_secs = 60", "port = 0"] {
            let e = err(node(&format!("{NODE_TOML}\n[sts]\n{bad}\n")));
            assert!(e.contains("invalid field sts.port"), "{e}");
        }
        let e = err(node(&format!(
            "{NODE_TOML}\n[sts]\nport = 1\nmax_age = 5\n"
        )));
        assert!(e.contains("max_age"), "{e}");
    }

    /// The `[his]` flags and `[his.stats]` (IRCu's `HIS_STATS_*`, `HIS_STATS_IAUTH`).
    #[test]
    fn his_phase_8_flags_and_stats_letters() {
        let text = format!(
            "{NODE_TOML}\n[his]\ntrace = false\nkillwho = false\n[his.stats]\nk = false\nu = true\niauth = false\n"
        );
        let his = node(&text).expect("parses").his;
        assert!(!his.trace && !his.killwho && his.banwho && his.rewrite);
        assert!(!his.stats.hides('k') && his.stats.hides('u') && !his.stats.iauth);
        assert!(his.stats.hides('a') && !his.stats.hides('w'));
        for bad in ["b", "kk", "IAUTH", ""] {
            let e = err(node(&format!(
                "{NODE_TOML}\n[his.stats]\n\"{bad}\" = true\n"
            )));
            assert!(e.contains("invalid field his.stats"), "{bad}: {e}");
        }
    }

    #[test]
    fn max_clients_per_ip_is_optional_and_positive() {
        let c = node(&format!("{NODE_TOML}\nmax_clients_per_ip = 3\n")).expect("parses");
        assert_eq!(c.max_clients_per_ip, 3);
        let e = err(node(&format!("{NODE_TOML}\nmax_clients_per_ip = 0\n")));
        assert!(e.contains("invalid field max_clients_per_ip"), "{e}");
    }

    #[test]
    fn connection_caps_have_defaults_and_are_positive() {
        let c = node(NODE_TOML).expect("parses");
        assert_eq!(c.max_clients, ircu3_irc::config::DEFAULT_MAX_CLIENTS);
        assert_eq!(c.max_clients, 4096);
        assert_eq!(c.max_clients_per_ip, 65535);
        assert_eq!(c.max_clients_per_48, 65535);
        assert_eq!(c.max_handshakes, 128);
        assert_eq!(c.max_handshakes_per_ip, 3);
        let c = node(&format!(
            "{NODE_TOML}\nmax_clients = 9\nmax_clients_per_48 = 8\nmax_handshakes = 7\nmax_handshakes_per_ip = 6\n"
        ))
        .expect("parses");
        assert_eq!(
            (
                c.max_clients,
                c.max_clients_per_48,
                c.max_handshakes,
                c.max_handshakes_per_ip
            ),
            (9, 8, 7, 6)
        );
        for field in [
            "max_clients",
            "max_clients_per_48",
            "max_handshakes",
            "max_handshakes_per_ip",
        ] {
            let e = err(node(&format!("{NODE_TOML}\n{field} = 0\n")));
            assert!(e.contains(&format!("invalid field {field}")), "{e}");
        }
    }

    #[test]
    fn an_exposed_admin_listener_needs_a_token() {
        let exposed = NODE_TOML.replace("127.0.0.1:8080", "0.0.0.0:8080");
        let e = err(node(&exposed));
        assert!(e.contains("invalid field admin_listen"), "{e}");
        assert!(e.contains("admin_token"), "{e}");
        let e = err(node(&NODE_TOML.replace("127.0.0.1:8080", "192.0.2.1:8080")));
        assert!(e.contains("invalid field admin_listen"), "{e}");
        let token = "s3cr3t-t0ken-0123456789";
        let c = node(&format!("{exposed}\nadmin_token = \"{token}\"\n")).expect("with a token");
        assert_eq!(c.admin_listen, Some("0.0.0.0:8080".parse().expect("addr")));
        for loopback in ["127.0.0.1:8080", "[::1]:8080", "127.0.0.2:8080"] {
            let text = NODE_TOML.replace("\"127.0.0.1:8080\"", &format!("\"{loopback}\""));
            node(&text).expect("loopback needs no token");
        }
    }

    #[cfg(unix)]
    #[test]
    fn writable_mode_reports_group_or_other_write_access() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ircd-wmode-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("node.toml");
        std::fs::write(&path, "x").expect("write");
        for (mode, writable) in [
            (0o600, None),
            (0o644, None),
            (0o640, None),
            (0o620, Some(0o620)),
            (0o602, Some(0o602)),
            (0o666, Some(0o666)),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
            assert_eq!(writable_mode(&path).expect("stat"), writable, "{mode:o}");
        }
        assert!(writable_mode(&dir.join("absent")).is_err());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn the_upgrade_binary_must_be_owned_by_root_or_us_in_a_private_directory() {
        use std::os::unix::fs::{MetadataExt, PermissionsExt};
        let dir = std::env::temp_dir().join(format!("ircd-bin-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let bin = dir.join("ircd-next");
        std::fs::write(&bin, "#!/bin/sh\n").expect("write");
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let me = std::fs::metadata(&bin).expect("stat").uid();
        check_upgrade_binary(&bin, me).expect("ours, in a 0755 directory");
        if me == 0 {
            // Run as root, the binary is root's, which any user may run: someone else's binary is one handed to
            // another (non-root) user.
            const OTHER: u32 = 54_321;
            std::os::unix::fs::chown(&bin, Some(OTHER), None).expect("chown");
            let e = check_upgrade_binary(&bin, OTHER + 1).expect_err("someone else's");
            assert!(e.contains("owned by uid 54321"), "{e}");
            check_upgrade_binary(&bin, OTHER).expect("the server user's own");
            std::os::unix::fs::chown(&bin, Some(0), None).expect("chown back");
        } else {
            let e = check_upgrade_binary(&bin, me + 1).expect_err("someone else's");
            assert!(e.contains("owned by"), "{e}");
        }
        if me != 0 {
            // Root-owned binaries are fine for any user.
            check_upgrade_binary(Path::new("/bin/sh"), me).expect("/bin/sh");
        }
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o775)).expect("chmod");
        let e = check_upgrade_binary(&bin, me).expect_err("group-writable binary");
        assert!(e.contains("writable"), "{e}");
        std::fs::set_permissions(&bin, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o777)).expect("chmod");
        let e = check_upgrade_binary(&bin, me).expect_err("world-writable directory");
        assert!(e.contains("directory"), "{e}");
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o755)).expect("chmod");
        let e = check_upgrade_binary(&dir.join("absent"), me).expect_err("missing");
        assert!(e.contains("absent"), "{e}");
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[cfg(unix)]
    #[test]
    fn loose_mode_reports_group_or_other_access() {
        use std::os::unix::fs::PermissionsExt;
        let dir = std::env::temp_dir().join(format!("ircd-mode-test-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("node.toml");
        std::fs::write(&path, "x").expect("write");
        for (mode, loose) in [
            (0o600, None),
            (0o400, None),
            (0o640, Some(0o640)),
            (0o604, Some(0o604)),
            (0o644, Some(0o644)),
        ] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
            assert_eq!(loose_mode(&path).expect("stat"), loose, "{mode:o}");
        }
        assert!(loose_mode(&dir.join("absent")).is_err());
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
