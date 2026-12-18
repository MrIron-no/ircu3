//! Docker control through the Docker API (`bollard`).
//!
//! A [`DockerCluster`] owns one user-defined bridge network `ircu3-<run_id>`
//! and one container `ircu3-<run_id>-<name>` per topology member. Containers
//! are removed by [`DockerCluster::destroy`], and best-effort from `Drop` so a
//! panicking test does not leak them.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::hash::{BuildHasher, Hasher};
use std::path::{Path, PathBuf};
use std::sync::Mutex;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use anyhow::{Context, anyhow, bail, ensure};
use bollard::Docker;
use bollard::container::LogOutput;
use bollard::exec::{CreateExecOptions, StartExecResults};
use bollard::models::{
    ContainerCreateBody, EndpointSettings, HostConfig, NetworkCreateRequest, NetworkingConfig,
    PortBinding,
};
use bollard::query_parameters::{
    CreateContainerOptionsBuilder, InspectContainerOptions, InspectNetworkOptions,
    KillContainerOptions, LogsOptionsBuilder, RemoveContainerOptionsBuilder, StartContainerOptions,
    StopContainerOptionsBuilder, UploadToContainerOptionsBuilder,
};
use futures::StreamExt;

use crate::certs::{CERT_DIR_ENV, MemberCert, generate_member_cert, member_cert};
use crate::csapi::PolicyBackend;
use crate::topology::{ADMIN_PORT, PolicySection, Role, Topology};

/// Image the Docker suites run (`just docker-build`).
pub const DEFAULT_IMAGE: &str = "ircu3:test";
/// Env var naming the host address that published ports are reachable on.
pub const HOST_IP_ENV: &str = "IRCU3_HOST_IP";
/// Host address used when `IRCU3_HOST_IP` is unset or empty.
pub const DEFAULT_HOST_IP: &str = "127.0.0.1";
/// Directory inside each container holding `node.toml`, `network.toml` and `certs/`.
pub const CONFIG_DIR: &str = "/etc/ircu3";

/// How long cservice-api's database and IRC listener may take to come up.
const CSAPI_READY: Duration = Duration::from_secs(90);
/// Seconds the Docker client waits for an API call.
const DOCKER_TIMEOUT_SECS: u64 = 120;
/// Admin port as a Docker port key.
const ADMIN_PORT_KEY: &str = "8080/tcp";
/// TLS IRC client port as a Docker port key.
const CLIENT_TLS_PORT_KEY: &str = "6697/tcp";
/// Plaintext IRC client port as a Docker port key.
const CLIENT_PLAIN_PORT_KEY: &str = "6667/tcp";
/// Container ports published to ephemeral host ports, all on the admin bind address (loopback
/// unless `IRCU3_HOST_IP` is set).
const PUBLISHED_PORT_KEYS: [&str; 3] = [ADMIN_PORT_KEY, CLIENT_TLS_PORT_KEY, CLIENT_PLAIN_PORT_KEY];
/// Env var: fixed host ports instead of ephemeral ones (`just irc-up`). With base `B`, member `i` (in
/// topology order) gets plaintext `B + i`, TLS `B + 30 + i` and admin `B + 1500 + i`; `B = 6667` gives
/// hub1 6667/6697/8167.
pub const PORT_BASE_ENV: &str = "IRCU3_PORT_BASE";
/// Members a port base can number before the plaintext range runs into the TLS range.
pub const MAX_FIXED_PORT_MEMBERS: usize = 30;
/// The mesh port as a Docker port key: published on the hubs only for an external service member
/// (`Topology::set_service`).
pub const MESH_PORT_KEY: &str = "7000/tcp";
/// Host port of hub1's published mesh port without `IRCU3_PORT_BASE`; the member with index `i` (topology order)
/// gets this plus `i`.
pub const DEFAULT_MESH_PORT_BASE: u16 = 30700;

/// Host port of the published mesh port of the member with index `index` (topology order): `base + 60 + index`
/// under port base `base` (above its TLS client range), else [`DEFAULT_MESH_PORT_BASE`]` + index`. Fixed either way,
/// so an external service's `[[peer]]` addresses hold across hub restarts.
pub fn mesh_host_port(base: Option<u16>, index: usize) -> u16 {
    match base {
        Some(base) => base + 60 + index as u16,
        None => DEFAULT_MESH_PORT_BASE + index as u16,
    }
}

/// The hubs' mesh addresses as a process on the host reaches them (`host_ip` and [`mesh_host_port`]), by hub name:
/// published only when the topology has a service member (`Topology::set_service`); empty otherwise.
pub fn hub_mesh_addresses(
    topology: &Topology,
    host_ip: &str,
    base: Option<u16>,
) -> BTreeMap<String, String> {
    if topology.service().is_none() {
        return BTreeMap::new();
    }
    topology
        .members()
        .iter()
        .enumerate()
        .filter(|(_, m)| m.role == Role::Hub)
        .map(|(index, m)| {
            (
                m.name.clone(),
                format!("{host_ip}:{}", mesh_host_port(base, index)),
            )
        })
        .collect()
}

/// `IRCU3_PORT_BASE`'s value: `None` when unset or blank (ephemeral ports).
pub fn port_base_from(value: Option<&str>) -> anyhow::Result<Option<u16>> {
    match value.map(str::trim) {
        None | Some("") => Ok(None),
        Some(v) => {
            let base: u16 = v
                .parse()
                .with_context(|| format!("{PORT_BASE_ENV}={v:?} is not a port number"))?;
            anyhow::ensure!(
                base >= 1024 && u32::from(base) + 1500 + MAX_FIXED_PORT_MEMBERS as u32 <= 65535,
                "{PORT_BASE_ENV}={base} must be in 1024..={}",
                65535 - 1500 - MAX_FIXED_PORT_MEMBERS as u32
            );
            Ok(Some(base))
        }
    }
}

/// The public client addresses of `topology`'s members as a client on the host reaches them (`host_ip` and the fixed
/// TLS client port of each member under port base `base`, in topology order): what the Docker backend renders as
/// every member's `client_address` (hydra.md "HYDRA SERVERS advice"). Without a port base the published ports are
/// ephemeral and unknown at render time, so the topology's in-network default stays.
pub fn fixed_client_addresses(
    topology: &Topology,
    host_ip: &str,
    base: u16,
) -> BTreeMap<String, String> {
    topology
        .members()
        .iter()
        .enumerate()
        .map(|(index, m)| {
            (
                m.name.clone(),
                format!("{host_ip}:{}", fixed_port(base, index, CLIENT_TLS_PORT_KEY)),
            )
        })
        .collect()
}

/// Host port of the published `p10_listen` port of member number `index` (topology order) under port base `base`:
/// `base + 150 + index`, above the WebSocket ranges.
pub fn p10_host_port(base: u16, index: usize) -> u16 {
    base + 150 + index as u16
}

/// Host port of `key` for member number `index` under port base `base`.
pub fn fixed_port(base: u16, index: usize, key: &str) -> u16 {
    let offset = match key {
        CLIENT_PLAIN_PORT_KEY => 0,
        CLIENT_TLS_PORT_KEY => 30,
        _ => 1500,
    };
    base + offset + index as u16
}
/// Timeout for fetching `/state` while capturing artifacts.
const STATE_FETCH_TIMEOUT: Duration = Duration::from_secs(5);

/// Returns a fresh run id: 8 lowercase hex digits from the process RNG.
pub fn new_run_id() -> String {
    // `RandomState` keys are seeded from the OS RNG once per process and then
    // perturbed per instance; mixing in a counter keeps ids distinct within a
    // process even if two instances happened to share keys.
    static COUNTER: AtomicU64 = AtomicU64::new(0);
    let mut hasher = std::collections::hash_map::RandomState::new().build_hasher();
    hasher.write_u64(COUNTER.fetch_add(1, Ordering::Relaxed));
    hasher.write_u32(std::process::id());
    format_run_id(hasher.finish() as u32)
}

/// Formats 32 bits as a run id (8 lowercase hex digits).
pub fn format_run_id(bits: u32) -> String {
    format!("{bits:08x}")
}

/// Name of the run's bridge network: `ircu3-<run_id>`.
pub fn network_name(run_id: &str) -> String {
    format!("ircu3-{run_id}")
}

/// Name of a member's container: `ircu3-<run_id>-<name>`.
pub fn container_name(run_id: &str, name: &str) -> String {
    format!("ircu3-{run_id}-{name}")
}

/// Host address for admin calls from the value of `IRCU3_HOST_IP`:
/// the trimmed value, or `127.0.0.1` when unset or blank.
pub fn host_ip_from(value: Option<&str>) -> String {
    match value.map(str::trim) {
        Some(v) if !v.is_empty() => v.to_string(),
        _ => DEFAULT_HOST_IP.to_string(),
    }
}

/// Host address the admin port is published on, from the value of
/// `IRCU3_HOST_IP`. The admin API is unauthenticated, so by default it is
/// published on loopback only. Setting `IRCU3_HOST_IP` means the harness
/// reaches containers via some other host address (e.g. a VM's IP), which a
/// loopback-only binding would not answer on, so then it binds all interfaces.
pub fn admin_bind_ip_from(host_ip_env: Option<&str>) -> &'static str {
    match host_ip_env.map(str::trim) {
        Some(v) if !v.is_empty() => "0.0.0.0",
        _ => DEFAULT_HOST_IP,
    }
}

/// Run state of a member container, from `docker inspect`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RunState {
    /// Running and not paused.
    Running,
    /// Frozen: processes exist but `docker exec` is refused.
    Paused,
    /// Created, exited, dead, or state unknown.
    Stopped,
}

impl RunState {
    /// Classifies an inspected container state. Docker reports a paused
    /// container as both running and paused, so paused is checked first.
    pub fn from_inspect(state: Option<&bollard::models::ContainerState>) -> Self {
        let Some(state) = state else {
            return Self::Stopped;
        };
        if state.paused == Some(true) {
            Self::Paused
        } else if state.running == Some(true) {
            Self::Running
        } else {
            Self::Stopped
        }
    }
}

/// Where to reach the Docker daemon.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DockerEndpoint {
    /// `DOCKER_HOST` is set; let bollard resolve it.
    FromEnv,
    /// A Unix socket path.
    Socket(PathBuf),
}

/// Picks the Docker endpoint: `DOCKER_HOST` if set and non-empty, else
/// `/var/run/docker.sock` if it exists, else `~/.colima/default/docker.sock`.
pub fn resolve_endpoint(
    docker_host: Option<&str>,
    home: Option<&Path>,
    exists: impl Fn(&Path) -> bool,
) -> anyhow::Result<DockerEndpoint> {
    if docker_host.is_some_and(|h| !h.trim().is_empty()) {
        return Ok(DockerEndpoint::FromEnv);
    }
    let system = PathBuf::from("/var/run/docker.sock");
    if exists(&system) {
        return Ok(DockerEndpoint::Socket(system));
    }
    if let Some(home) = home {
        let colima = home.join(".colima/default/docker.sock");
        if exists(&colima) {
            return Ok(DockerEndpoint::Socket(colima));
        }
    }
    bail!(
        "no Docker socket found: set DOCKER_HOST, or start a daemon listening on \
         /var/run/docker.sock or ~/.colima/default/docker.sock"
    )
}

/// The Docker CLI context named by `DOCKER_CONTEXT` (trimmed), unless unset, blank or `default`.
pub fn docker_context(value: Option<&str>) -> Option<String> {
    value
        .map(str::trim)
        .filter(|c| !c.is_empty() && *c != "default")
        .map(str::to_string)
}

/// The socket path of a context's `unix://` Docker endpoint.
pub fn context_socket(host: &str) -> anyhow::Result<PathBuf> {
    let host = host.trim();
    host.strip_prefix("unix://")
        .map(PathBuf::from)
        .with_context(|| {
            format!(
                "Docker context endpoint {host:?} is not a unix socket; set DOCKER_HOST instead"
            )
        })
}

/// The endpoint of Docker CLI context `context` (`docker context inspect`).
fn context_host(context: &str) -> anyhow::Result<String> {
    let out = std::process::Command::new("docker")
        .args([
            "context",
            "inspect",
            context,
            "--format",
            "{{.Endpoints.docker.Host}}",
        ])
        .output()
        .with_context(|| format!("running docker context inspect {context}"))?;
    ensure!(
        out.status.success(),
        "docker context inspect {context}: {}",
        String::from_utf8_lossy(&out.stderr).trim()
    );
    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
}

/// Connects to the Docker daemon (see [`resolve_endpoint`]; without `DOCKER_HOST`, a `DOCKER_CONTEXT` other
/// than `default` is resolved through the Docker CLI as `docker` itself does) and negotiates the API version
/// down to what the daemon supports.
pub async fn connect() -> anyhow::Result<Docker> {
    let docker_host = std::env::var("DOCKER_HOST").ok();
    let home = std::env::var_os("HOME").map(PathBuf::from);
    let context = docker_context(std::env::var("DOCKER_CONTEXT").ok().as_deref());
    let endpoint = match context {
        Some(ctx) if docker_host.as_deref().is_none_or(|h| h.trim().is_empty()) => {
            DockerEndpoint::Socket(context_socket(&context_host(&ctx)?)?)
        }
        _ => resolve_endpoint(docker_host.as_deref(), home.as_deref(), Path::exists)?,
    };
    let (docker, target) = match endpoint {
        DockerEndpoint::FromEnv => (
            Docker::connect_with_local_defaults()
                .context("connecting to Docker via DOCKER_HOST")?,
            "DOCKER_HOST".to_string(),
        ),
        DockerEndpoint::Socket(path) => {
            let addr = path.to_string_lossy().into_owned();
            let docker =
                Docker::connect_with_unix(&addr, DOCKER_TIMEOUT_SECS, bollard::API_DEFAULT_VERSION)
                    .with_context(|| format!("connecting to Docker at {addr}"))?;
            (docker, addr)
        }
    };
    docker
        .negotiate_version()
        .await
        .with_context(|| format!("negotiating the Docker API version with {target}"))
}

/// One tar archive entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum TarEntry {
    /// A directory (path without trailing slash).
    Dir(String),
    /// A regular file with its Unix mode and contents.
    File {
        /// Path relative to the extraction directory.
        path: String,
        /// Unix permission bits.
        mode: u32,
        /// File contents.
        data: Vec<u8>,
    },
}

const TAR_BLOCK: usize = 512;

/// Builds an uncompressed ustar archive. Paths must be under 100 bytes.
pub fn build_tar(entries: &[TarEntry]) -> anyhow::Result<Vec<u8>> {
    let mut out = Vec::new();
    for entry in entries {
        let (path, mode, typeflag, data): (String, u32, u8, &[u8]) = match entry {
            TarEntry::Dir(p) => (format!("{}/", p.trim_end_matches('/')), 0o755, b'5', &[]),
            TarEntry::File { path, mode, data } => (path.clone(), *mode, b'0', data),
        };
        ensure!(
            !path.is_empty() && path.len() < 100,
            "tar path {path:?} must be 1..=99 bytes"
        );
        let mut header = [0u8; TAR_BLOCK];
        header[..path.len()].copy_from_slice(path.as_bytes());
        write_octal(&mut header[100..108], u64::from(mode));
        write_octal(&mut header[108..116], 0);
        write_octal(&mut header[116..124], 0);
        write_octal(&mut header[124..136], data.len() as u64);
        write_octal(&mut header[136..148], 0);
        header[156] = typeflag;
        header[257..263].copy_from_slice(b"ustar\0");
        header[263..265].copy_from_slice(b"00");
        // The checksum is computed with its own field filled with spaces.
        header[148..156].copy_from_slice(b"        ");
        let sum: u32 = header.iter().map(|&b| u32::from(b)).sum();
        let chksum = format!("{sum:06o}\0 ");
        header[148..156].copy_from_slice(chksum.as_bytes());
        out.extend_from_slice(&header);
        out.extend_from_slice(data);
        let pad = (TAR_BLOCK - data.len() % TAR_BLOCK) % TAR_BLOCK;
        out.extend(std::iter::repeat_n(0u8, pad));
    }
    out.extend(std::iter::repeat_n(0u8, 2 * TAR_BLOCK));
    Ok(out)
}

/// Writes `value` as zero-padded octal followed by NUL, filling `field`.
fn write_octal(field: &mut [u8], value: u64) {
    let digits = field.len() - 1;
    let text = format!("{value:0digits$o}");
    field[..digits].copy_from_slice(text.as_bytes());
    field[digits] = 0;
}

/// The config files every member container gets under `/etc/ircu3/`: its config file `config_file` (`node.toml`, or
/// `gateway.toml` for a gateway member) and no `network.toml` for a member that joins from a seed (`network_toml`
/// `None`).
pub fn member_config_entries(
    network_toml: Option<&str>,
    config_file: &str,
    node_toml: &str,
    name: &str,
    cert: &MemberCert,
) -> Vec<TarEntry> {
    let network = network_toml.map(|text| TarEntry::File {
        path: "network.toml".to_string(),
        mode: 0o644,
        data: text.as_bytes().to_vec(),
    });
    network
        .into_iter()
        .chain([
            TarEntry::File {
                path: config_file.to_string(),
                mode: 0o600,
                data: node_toml.as_bytes().to_vec(),
            },
            TarEntry::Dir("certs".to_string()),
            TarEntry::File {
                path: format!("certs/{name}.crt"),
                mode: 0o644,
                data: cert.cert_pem.as_bytes().to_vec(),
            },
            TarEntry::File {
                path: format!("certs/{name}.key"),
                mode: 0o600,
                data: cert.key_pem.as_bytes().to_vec(),
            },
        ])
        .collect()
}

/// Name (and network alias, [`crate::topology::POLICYD_HOST`]) of the cluster's policy service container.
pub const POLICYD_NAME: &str = crate::topology::POLICYD_HOST;
/// The policyd test control port as a Docker port key.
const POLICYD_CONTROL_KEY: &str = "8444/tcp";

/// The policyd config every cluster's policyd container gets under `/etc/ircu3/`: `policyd.toml` (the harness
/// accounts, `pins` as the callers), its certificate and key.
pub fn policyd_config_entries(
    cert: &MemberCert,
    pins: Vec<String>,
) -> anyhow::Result<Vec<TarEntry>> {
    use crate::policyd::{CONTROL_PORT, POLICYD_PORT, PolicydConfig, test_accounts};
    let cfg = PolicydConfig {
        listen: format!("0.0.0.0:{POLICYD_PORT}").parse()?,
        control_listen: Some(format!("0.0.0.0:{CONTROL_PORT}").parse()?),
        cert: format!("{CONFIG_DIR}/certs/{POLICYD_NAME}.crt").into(),
        key: format!("{CONFIG_DIR}/certs/{POLICYD_NAME}.key").into(),
        base_path: crate::policyd::BASE_PATH.to_string(),
        pins,
        account: test_accounts(),
    };
    Ok(vec![
        TarEntry::File {
            path: "policyd.toml".to_string(),
            mode: 0o600,
            data: toml::to_string(&cfg)
                .context("serializing policyd.toml")?
                .into_bytes(),
        },
        TarEntry::Dir("certs".to_string()),
        TarEntry::File {
            path: format!("certs/{POLICYD_NAME}.crt"),
            mode: 0o644,
            data: cert.cert_pem.as_bytes().to_vec(),
        },
        TarEntry::File {
            path: format!("certs/{POLICYD_NAME}.key"),
            mode: 0o600,
            data: cert.key_pem.as_bytes().to_vec(),
        },
    ])
}

/// The policyd container: the image's `policyd` on the run's network as [`POLICYD_NAME`], its test control port
/// published on `bind_ip`.
/// The container of an ircu2 server (`DockerCluster::add_ircu2`): the image's own entrypoint, on the run's network
/// as `alias`, its client port published on `bind_ip` at an ephemeral port.
fn ircu2_body(
    image: &str,
    network: &str,
    alias: &str,
    run_id: &str,
    bind_ip: &str,
) -> ContainerCreateBody {
    let key = crate::ircu2::CLIENT_PORT_KEY.to_string();
    ContainerCreateBody {
        image: Some(image.to_string()),
        hostname: Some(alias.to_string()),
        exposed_ports: Some(vec![key.clone()]),
        labels: Some(HashMap::from([(
            "ircu3.run_id".to_string(),
            run_id.to_string(),
        )])),
        host_config: Some(HostConfig {
            network_mode: Some(network.to_string()),
            port_bindings: Some(HashMap::from([(
                key,
                Some(vec![PortBinding {
                    host_ip: Some(bind_ip.to_string()),
                    host_port: Some(String::new()),
                }]),
            )])),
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

fn policyd_body(image: &str, network: &str, run_id: &str, bind_ip: &str) -> ContainerCreateBody {
    ContainerCreateBody {
        image: Some(image.to_string()),
        hostname: Some(POLICYD_NAME.to_string()),
        entrypoint: Some(vec![
            "/usr/local/bin/policyd".to_string(),
            "--config".to_string(),
            format!("{CONFIG_DIR}/policyd.toml"),
        ]),
        exposed_ports: Some(vec![POLICYD_CONTROL_KEY.to_string()]),
        labels: Some(HashMap::from([(
            "ircu3.run_id".to_string(),
            run_id.to_string(),
        )])),
        host_config: Some(HostConfig {
            network_mode: Some(network.to_string()),
            port_bindings: Some(HashMap::from([(
                POLICYD_CONTROL_KEY.to_string(),
                Some(vec![PortBinding {
                    host_ip: Some(bind_ip.to_string()),
                    host_port: Some(String::new()),
                }]),
            )])),
            ..Default::default()
        }),
        networking_config: Some(NetworkingConfig {
            endpoints_config: Some(HashMap::from([(
                network.to_string(),
                EndpointSettings {
                    aliases: Some(vec![POLICYD_NAME.to_string()]),
                    ..Default::default()
                },
            )])),
        }),
        ..Default::default()
    }
}

/// One logged fault: when it was injected and what it was.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct FaultRecord {
    /// Wall-clock time of injection, milliseconds since the Unix epoch.
    pub unix_ms: u128,
    /// Human-readable description, e.g. `partition [hub1] | [hub2]`.
    pub description: String,
}

impl std::fmt::Display for FaultRecord {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "{} {}", self.unix_ms, self.description)
    }
}

/// A running test network in Docker.
pub struct DockerCluster {
    docker: Docker,
    run_id: String,
    network: String,
    network_created: bool,
    names: Vec<String>,
    /// Spares (`Topology::set_spare`) and the idle tap: created but not started by `start_all`.
    not_started: BTreeSet<String>,
    /// Each member's certificate fingerprint (64 lowercase hex digits), the service member's too.
    fingerprints: BTreeMap<String, String>,
    /// The external service member's certificate and key (`Topology::set_service`): it runs outside Docker.
    service_cert: Option<MemberCert>,
    /// The `network.toml` every member that is not a spare was given.
    network_toml: String,
    /// Containers created so far (cleanup list).
    containers: Vec<String>,
    host_ip: String,
    faults: Mutex<Vec<FaultRecord>>,
    destroyed: AtomicBool,
    /// The policy service container (`policyd`), the members' SASL backend; none with an overridden entrypoint.
    policyd: Option<String>,
    /// The `[policy]` the members were rendered with.
    policy: Option<PolicySection>,
    /// cservice-api, its database and Redis, instead of policyd (`IRCU3_POLICY=cservice-api`).
    csapi: Option<crate::csapi::Containers>,
    /// Containers added to the running network (`add_ircu2`), by network alias: removed with the cluster.
    extras: Mutex<BTreeMap<String, String>>,
}

impl std::fmt::Debug for DockerCluster {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DockerCluster")
            .field("run_id", &self.run_id)
            .field("names", &self.names)
            .finish_non_exhaustive()
    }
}

impl DockerCluster {
    /// Creates the network and one (not yet started) container per member of
    /// `topology` from `image`, with generated certs and rendered configs
    /// uploaded to `/etc/ircu3/` (a spare gets the full `network.toml`, every other member the
    /// initial one).
    pub async fn create(run_id: &str, topology: &Topology, image: &str) -> anyhow::Result<Self> {
        Self::create_with_entrypoint(run_id, topology, image, None).await
    }

    /// Like [`create`](Self::create), but overrides the image entrypoint when
    /// `entrypoint` is `Some` (used by tests that need no `ircd`).
    pub async fn create_with_entrypoint(
        run_id: &str,
        topology: &Topology,
        image: &str,
        entrypoint: Option<Vec<String>>,
    ) -> anyhow::Result<Self> {
        let members = topology.members();
        let cert_dir = std::env::var(CERT_DIR_ENV)
            .ok()
            .filter(|v| !v.trim().is_empty())
            .map(|v| std::path::PathBuf::from(v.trim()));
        // The service member (no container) gets a certificate too: the network pins it.
        let certs: BTreeMap<String, MemberCert> = topology
            .certified_names()
            .iter()
            .map(|name| Ok((name.clone(), member_cert(cert_dir.as_deref(), name)?)))
            .collect::<anyhow::Result<_>>()?;
        // The members' SASL backend is a policy service per cluster (the production path, `[policy]`): policyd, or
        // cservice-api with `IRCU3_POLICY=cservice-api`; none when the containers run no ircd.
        let backend = match entrypoint {
            None => Some(crate::csapi::policy_backend()?),
            Some(_) => None,
        };
        let policy_cert = backend.map(|b| {
            generate_member_cert(match b {
                PolicyBackend::Policyd => POLICYD_NAME,
                PolicyBackend::CserviceApi => crate::csapi::HOST,
            })
        });
        let section = |b: PolicyBackend, pin: &str| match b {
            PolicyBackend::Policyd => PolicySection::policyd(pin),
            PolicyBackend::CserviceApi => crate::csapi::policy_section(pin),
        };
        let mut topology = topology.clone();
        if let (Some(b), Some(c)) = (backend, &policy_cert) {
            topology.set_policy(Some(section(b, &c.sha256_hex)));
        }
        let rendered = topology.render(&certs)?;

        let bind_ip = admin_bind_ip_from(std::env::var(HOST_IP_ENV).ok().as_deref());
        let mut cluster = Self {
            docker: connect().await?,
            run_id: run_id.to_string(),
            network: network_name(run_id),
            network_created: false,
            names: members.iter().map(|m| m.name.clone()).collect(),
            not_started: topology.not_started().into_iter().collect(),
            fingerprints: certs
                .iter()
                .map(|(name, c)| (name.clone(), c.sha256_hex.clone()))
                .collect(),
            service_cert: topology
                .service()
                .and_then(|g| certs.get(&g.member))
                .cloned(),
            network_toml: rendered.network_toml.clone(),
            containers: Vec::new(),
            host_ip: host_ip_from(std::env::var(HOST_IP_ENV).ok().as_deref()),
            faults: Mutex::new(Vec::new()),
            destroyed: AtomicBool::new(false),
            policyd: None,
            policy: None,
            csapi: None,
            extras: Mutex::new(BTreeMap::new()),
        };
        // From here on, an early return drops `cluster`, which removes whatever
        // was already created.
        cluster
            .docker
            .create_network(NetworkCreateRequest {
                name: cluster.network.clone(),
                driver: Some("bridge".to_string()),
                labels: Some(HashMap::from([(
                    "ircu3.run_id".to_string(),
                    run_id.to_string(),
                )])),
                ..Default::default()
            })
            .await
            .with_context(|| format!("creating network {}", cluster.network))?;
        cluster.network_created = true;

        if let (Some(PolicyBackend::CserviceApi), Some(cert)) = (backend, &policy_cert) {
            // Pins from the signed network config when the members serve it to a chain token.
            let chain_root = topology.network_chain_token().and(topology.admin_key());
            cluster.create_csapi(cert, &certs, chain_root).await?;
            cluster.policy = Some(crate::csapi::policy_section(&cert.sha256_hex));
        }
        if let (Some(PolicyBackend::Policyd), Some(cert)) = (backend, &policy_cert) {
            let cname = container_name(run_id, POLICYD_NAME);
            let options = CreateContainerOptionsBuilder::new().name(&cname).build();
            cluster
                .docker
                .create_container(
                    Some(options),
                    policyd_body(image, &cluster.network, run_id, bind_ip),
                )
                .await
                .with_context(|| format!("creating container {cname} from {image}"))?;
            cluster.containers.push(cname.clone());
            // Every member of the topology may call (the signed config's pins).
            let pins = certs.values().map(|c| c.sha256_hex.clone()).collect();
            let tar = build_tar(&policyd_config_entries(cert, pins)?)?;
            cluster.upload_to(&cname, tar).await?;
            cluster.policyd = Some(cname);
            cluster.policy = Some(PolicySection::policyd(&cert.sha256_hex));
        }

        let port_base = port_base_from(std::env::var(PORT_BASE_ENV).ok().as_deref())?;
        if port_base.is_some() {
            anyhow::ensure!(
                members.len() <= MAX_FIXED_PORT_MEMBERS,
                "{PORT_BASE_ENV} numbers at most {MAX_FIXED_PORT_MEMBERS} members, topology has {}",
                members.len()
            );
        }
        for (index, m) in members.iter().enumerate() {
            let cname = container_name(run_id, &m.name);
            // An external service member dials the hubs from the host: their mesh ports are published.
            let mesh_port = (topology.service().is_some() && m.role == Role::Hub)
                .then(|| mesh_host_port(port_base, index));
            let body = container_body(
                image,
                &cluster.network,
                &m.name,
                run_id,
                entrypoint.clone(),
                bind_ip,
                port_base.map(|base| (base, index)),
                mesh_port,
            );
            let mut body = body;
            // `IRCU3_WS_PORTS=1`: the leaves' WebSocket listeners on fixed host ports, WSS at `base + 90 + i` and
            // plain WS at `base + 120 + i`.
            if let (Some(base), true) = (
                port_base,
                m.role == Role::Leaf && crate::topology::ws_ports_enabled(),
            ) {
                for (port, offset) in [
                    (crate::topology::WSS_PORT, 90u16),
                    (crate::topology::WS_PORT, 120u16),
                ] {
                    let key = format!("{port}/tcp");
                    body.exposed_ports
                        .get_or_insert_with(Vec::new)
                        .push(key.clone());
                    if let Some(b) = body
                        .host_config
                        .as_mut()
                        .and_then(|h| h.port_bindings.as_mut())
                    {
                        b.insert(
                            key,
                            Some(vec![PortBinding {
                                host_ip: Some(bind_ip.to_string()),
                                host_port: Some((base + offset + index as u16).to_string()),
                            }]),
                        );
                    }
                }
            }
            // A member accepting a P10 link (a gateway): its `p10_listen` port on the host, so a P10 server outside
            // the Docker network (a test's scripted peer, an ircu2 on the host) reaches it.
            if let Some(port) = topology.p10_port(&m.name) {
                let key = format!("{port}/tcp");
                body.exposed_ports
                    .get_or_insert_with(Vec::new)
                    .push(key.clone());
                if let Some(b) = body
                    .host_config
                    .as_mut()
                    .and_then(|h| h.port_bindings.as_mut())
                {
                    b.insert(
                        key,
                        Some(vec![PortBinding {
                            host_ip: Some(bind_ip.to_string()),
                            host_port: Some(
                                port_base
                                    .map(|base| p10_host_port(base, index).to_string())
                                    .unwrap_or_default(),
                            ),
                        }]),
                    );
                }
            }
            let options = CreateContainerOptionsBuilder::new().name(&cname).build();
            cluster
                .docker
                .create_container(Some(options), body)
                .await
                .with_context(|| format!("creating container {cname} from {image}"))?;
            cluster.containers.push(cname.clone());

            let node_toml = rendered
                .node_tomls
                .get(&m.name)
                .with_context(|| format!("no node.toml rendered for {}", m.name))?;
            let cert = certs
                .get(&m.name)
                .with_context(|| format!("no certificate for {}", m.name))?;
            let network_toml = (!rendered.seed_joins.contains(&m.name))
                .then(|| rendered.network_toml_for(&m.name));
            let mut entries = member_config_entries(
                network_toml,
                rendered.config_file_for(&m.name),
                node_toml,
                &m.name,
                cert,
            );
            for f in rendered.extra_files.get(&m.name).into_iter().flatten() {
                entries.push(TarEntry::File {
                    path: f.path.clone(),
                    mode: f.mode,
                    data: f.data.clone(),
                });
            }
            let tar = build_tar(&entries)?;
            cluster.upload(&m.name, tar).await?;
        }
        Ok(cluster)
    }

    /// The run id.
    pub fn run_id(&self) -> &str {
        &self.run_id
    }

    /// Member names in topology order.
    pub fn names(&self) -> &[String] {
        &self.names
    }

    /// Each member's certificate fingerprint, keyed by member name (the service member's too).
    pub fn fingerprints(&self) -> &BTreeMap<String, String> {
        &self.fingerprints
    }

    /// The external service member's certificate and key, if the topology has one (`Topology::set_service`).
    pub fn service_cert(&self) -> Option<&MemberCert> {
        self.service_cert.as_ref()
    }

    /// The `network.toml` the members (not the spares) started with: what an external service member starts with.
    pub fn network_toml(&self) -> &str {
        &self.network_toml
    }

    /// Host address published ports are reached on (`IRCU3_HOST_IP`).
    pub fn host_ip(&self) -> &str {
        &self.host_ip
    }

    fn container(&self, name: &str) -> anyhow::Result<String> {
        ensure!(
            self.names.iter().any(|n| n == name),
            "{name:?} is not a member of cluster {}",
            self.run_id
        );
        Ok(container_name(&self.run_id, name))
    }

    async fn upload(&self, name: &str, tar: Vec<u8>) -> anyhow::Result<()> {
        let cname = self.container(name)?;
        self.upload_to(&cname, tar).await
    }

    async fn upload_to(&self, cname: &str, tar: Vec<u8>) -> anyhow::Result<()> {
        self.upload_to_dir(cname, CONFIG_DIR, tar).await
    }

    async fn upload_to_dir(&self, cname: &str, dir: &str, tar: Vec<u8>) -> anyhow::Result<()> {
        let options = UploadToContainerOptionsBuilder::new().path(dir).build();
        self.docker
            .upload_to_container(cname, Some(options), bollard::body_full(tar.into()))
            .await
            .with_context(|| format!("uploading config to {cname}:{dir}"))
    }

    /// Creates cservice-api, its Postgres and its Redis (not started) with `cert` as the IRC listener's
    /// certificate and the members of `certs` pinned, or with `chain_root` the members of the signed network config
    /// rooted at that admin key (its config is then written at start, once the members' IPs are known).
    async fn create_csapi(
        &mut self,
        cert: &MemberCert,
        certs: &BTreeMap<String, MemberCert>,
        chain_root: Option<[u8; 32]>,
    ) -> anyhow::Result<()> {
        use crate::csapi::{DB_HOST, HOST, REDIS_HOST};
        let image = crate::csapi::image();
        let bodies = [
            (DB_HOST, crate::csapi::db_body(&self.network, &self.run_id)),
            (
                REDIS_HOST,
                crate::csapi::redis_body(&self.network, &self.run_id),
            ),
            (
                HOST,
                crate::csapi::api_body(&image, &self.network, &self.run_id),
            ),
        ];
        for (name, body) in bodies {
            let cname = container_name(&self.run_id, name);
            let shown = body.image.clone().unwrap_or_default();
            let options = CreateContainerOptionsBuilder::new().name(&cname).build();
            self.docker
                .create_container(Some(options), body)
                .await
                .with_context(|| format!("creating container {cname} from {shown}"))?;
            self.containers.push(cname);
        }
        let fingerprint = &crate::csapi::cert_account_cert().sha256_hex;
        self.csapi = Some(crate::csapi::Containers {
            db: container_name(&self.run_id, DB_HOST),
            redis: container_name(&self.run_id, REDIS_HOST),
            api: container_name(&self.run_id, HOST),
            seed: crate::csapi::seed_sql(&crate::csapi::seed_accounts(fingerprint)),
            cert: cert.clone(),
            member_pins: crate::csapi::member_pins(certs),
            chain_root,
        });
        Ok(())
    }

    /// Writes cservice-api's config (with `pins`) and certificate into its (created) container.
    async fn upload_csapi_config(
        &self,
        c: &crate::csapi::Containers,
        pins: &crate::csapi::Pins,
    ) -> anyhow::Result<()> {
        let tar = build_tar(&crate::csapi::config_entries(&c.cert, pins)?)?;
        self.upload_to_dir(&c.api, crate::csapi::CONFIG_DIR, tar)
            .await
    }

    /// Starts cservice-api's containers: Postgres (until it accepts TCP connections, i.e. its init is done), Redis,
    /// cservice-api (which migrates the database before its IRC listener comes up), then seeds the accounts.
    async fn start_csapi(&self, c: &crate::csapi::Containers) -> anyhow::Result<()> {
        let start = async |cname: &str| {
            self.docker
                .start_container(cname, None::<StartContainerOptions>)
                .await
                .with_context(|| format!("starting {cname}"))
        };
        start(&c.db).await?;
        let user = crate::csapi::DB_NAME;
        self.wait_exec_ok(
            &c.db,
            &["pg_isready", "-h", "127.0.0.1", "-U", user],
            CSAPI_READY,
        )
        .await?;
        start(&c.redis).await?;
        start(&c.api).await?;
        let port = crate::csapi::PORT.to_string();
        self.wait_exec_ok(&c.api, &["nc", "-z", "127.0.0.1", &port], CSAPI_READY)
            .await?;
        let (code, out, err) = exec_in(
            &self.docker,
            &c.db,
            &[
                "psql",
                "-q",
                "-v",
                "ON_ERROR_STOP=1",
                "-U",
                user,
                "-d",
                user,
                "-c",
                &c.seed,
            ],
        )
        .await?;
        ensure!(
            code == 0,
            "seeding cservice-api's accounts: exit {code}: {out}{err}"
        );
        Ok(())
    }

    /// Runs `cmd` in `cname` until it exits 0, for at most `budget`; fails at once (with the container's logs) if the
    /// container stops.
    async fn wait_exec_ok(
        &self,
        cname: &str,
        cmd: &[&str],
        budget: Duration,
    ) -> anyhow::Result<()> {
        let deadline = tokio::time::Instant::now() + budget;
        loop {
            let info = self
                .docker
                .inspect_container(cname, None::<InspectContainerOptions>)
                .await
                .with_context(|| format!("inspecting {cname}"))?;
            if RunState::from_inspect(info.state.as_ref()) == RunState::Stopped {
                bail!(
                    "{cname} stopped while waiting for `{}`; its logs:\n{}",
                    cmd.join(" "),
                    self.container_logs(cname).await.unwrap_or_default()
                );
            }
            if let Ok((0, _, _)) = exec_in(&self.docker, cname, cmd).await {
                return Ok(());
            }
            if tokio::time::Instant::now() >= deadline {
                bail!(
                    "`{}` in {cname} did not succeed within {budget:?}; its logs:\n{}",
                    cmd.join(" "),
                    self.container_logs(cname).await.unwrap_or_default()
                );
            }
            tokio::time::sleep(Duration::from_millis(250)).await;
        }
    }

    /// Appends a fault to the run's fault schedule, stamped with the current time.
    pub fn record_fault(&self, description: impl Into<String>) {
        let unix_ms = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|d| d.as_millis())
            .unwrap_or_default();
        let record = FaultRecord {
            unix_ms,
            description: description.into(),
        };
        self.faults
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .push(record);
    }

    /// The fault schedule so far, oldest first.
    pub fn fault_schedule(&self) -> Vec<FaultRecord> {
        self.faults
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone()
    }

    /// Starts every container but those of spares and the idle tap; the policy service first.
    pub async fn start_all(&self) -> anyhow::Result<()> {
        if let Some(c) = &self.csapi {
            if let Some(admin_key) = c.chain_root {
                // cservice-api fetches the chain from the members' admin APIs by IP: start them first.
                let mut urls = Vec::new();
                for name in self.names.iter().filter(|n| !self.not_started.contains(*n)) {
                    self.start_container(name).await?;
                    urls.push(crate::csapi::chain_url(&self.container_ip(name).await?));
                }
                self.upload_csapi_config(c, &crate::csapi::Pins::Chain { admin_key, urls })
                    .await?;
                return self.start_csapi(c).await;
            }
            self.upload_csapi_config(c, &crate::csapi::Pins::Static(c.member_pins.clone()))
                .await?;
            self.start_csapi(c).await?;
        }
        if let Some(cname) = &self.policyd {
            self.docker
                .start_container(cname, None::<StartContainerOptions>)
                .await
                .with_context(|| format!("starting {cname}"))?;
        }
        for name in self.names.iter().filter(|n| !self.not_started.contains(*n)) {
            self.start_container(name).await?;
        }
        Ok(())
    }

    async fn start_container(&self, name: &str) -> anyhow::Result<()> {
        let cname = self.container(name)?;
        self.docker
            .start_container(&cname, None::<StartContainerOptions>)
            .await
            .with_context(|| format!("starting {cname}"))?;
        Ok(())
    }

    async fn inspect(
        &self,
        name: &str,
    ) -> anyhow::Result<bollard::models::ContainerInspectResponse> {
        let cname = self.container(name)?;
        self.docker
            .inspect_container(&cname, None::<InspectContainerOptions>)
            .await
            .with_context(|| format!("inspecting {cname}"))
    }

    /// The member container's run state.
    pub async fn run_state(&self, name: &str) -> anyhow::Result<RunState> {
        let info = self.inspect(name).await?;
        Ok(RunState::from_inspect(info.state.as_ref()))
    }

    /// Whether the member's container is running (paused counts as running).
    pub async fn is_running(&self, name: &str) -> anyhow::Result<bool> {
        Ok(self.run_state(name).await? != RunState::Stopped)
    }

    /// Whether the member's container is paused.
    pub async fn is_paused(&self, name: &str) -> anyhow::Result<bool> {
        Ok(self.run_state(name).await? == RunState::Paused)
    }

    /// The `[policy]` every member was rendered with (the cluster's policyd), if any: a topology that renders a
    /// member's `node.toml` again needs it ([`Topology::set_policy`]).
    pub fn policy(&self) -> Option<PolicySection> {
        self.policy.clone()
    }

    /// `http://<IRCU3_HOST_IP>:<published port>` of the policyd test control (`POST /_script`, `GET /_requests`),
    /// if the cluster has a policyd.
    pub async fn policyd_control_url(&self) -> anyhow::Result<Option<String>> {
        let Some(cname) = &self.policyd else {
            return Ok(None);
        };
        let info = self
            .docker
            .inspect_container(cname, None::<InspectContainerOptions>)
            .await
            .with_context(|| format!("inspecting {cname}"))?;
        let port = published_port(info, POLICYD_CONTROL_KEY)
            .with_context(|| format!("{cname}: control port is not published (not running?)"))?;
        Ok(Some(format!("http://{}:{port}", self.host_ip)))
    }

    /// `http://<IRCU3_HOST_IP>:<published port>` of the member's admin listener.
    /// The published port changes when a container restarts, so this inspects
    /// the container on every call.
    pub async fn admin_url(&self, name: &str) -> anyhow::Result<String> {
        let info = self.inspect(name).await?;
        let port = published_port(info, ADMIN_PORT_KEY).with_context(|| {
            format!("{name}: admin port {ADMIN_PORT} is not published (container not running?)")
        })?;
        Ok(format!("http://{}:{port}", self.host_ip))
    }

    /// `<IRCU3_HOST_IP>:<published port>` of the member's IRC client listener: TLS (6697) or
    /// plaintext (6667, enabled in harness-rendered configs for tests only). Inspects the
    /// container on every call, like [`admin_url`](Self::admin_url).
    pub async fn client_addr(&self, name: &str, tls: bool) -> anyhow::Result<String> {
        let info = self.inspect(name).await?;
        let key = client_port_key(tls);
        let port = published_port(info, key).with_context(|| {
            format!("{name}: client port {key} is not published (container not running?)")
        })?;
        Ok(format!("{}:{port}", self.host_ip))
    }

    /// `<IRCU3_HOST_IP>:<published port>` of the member's `p10_listen` port (`port`, a gateway member's). Inspects the
    /// container on every call, like [`admin_url`](Self::admin_url).
    pub async fn p10_addr(&self, name: &str, port: u16) -> anyhow::Result<String> {
        let info = self.inspect(name).await?;
        let key = format!("{port}/tcp");
        let host = published_port(info, &key).with_context(|| {
            format!("{name}: P10 port {key} is not published (container not running?)")
        })?;
        Ok(format!("{}:{host}", self.host_ip))
    }

    /// The run network's IPv4 gateway and subnet (e.g. `172.18.0.1`, `172.18.0.0/16`): connections through a
    /// published port reach a container from the gateway (Docker's port proxy).
    pub async fn network_gateway(&self) -> anyhow::Result<(String, String)> {
        let info = self
            .docker
            .inspect_network(&self.network, None::<InspectNetworkOptions>)
            .await
            .with_context(|| format!("inspecting network {}", self.network))?;
        info.ipam
            .and_then(|i| i.config)
            .into_iter()
            .flatten()
            .find_map(|c| match (c.gateway, c.subnet) {
                (Some(g), Some(s)) if g.parse::<std::net::Ipv4Addr>().is_ok() => Some((g, s)),
                _ => None,
            })
            .with_context(|| format!("network {} has no IPv4 gateway", self.network))
    }

    /// The member's IP address on the run's network.
    pub async fn container_ip(&self, name: &str) -> anyhow::Result<String> {
        let info = self.inspect(name).await?;
        info.network_settings
            .and_then(|s| s.networks)
            .and_then(|mut nets| nets.remove(&self.network))
            .and_then(|ep| ep.ip_address)
            .filter(|ip| !ip.is_empty())
            .with_context(|| {
                format!(
                    "{name}: no IP address on {} (container not running?)",
                    self.network
                )
            })
    }

    /// SIGKILLs the member's container.
    pub async fn kill(&self, name: &str) -> anyhow::Result<()> {
        let cname = self.container(name)?;
        self.record_fault(format!("kill {name}"));
        self.docker
            .kill_container(&cname, None::<KillContainerOptions>)
            .await
            .with_context(|| format!("killing {cname}"))
    }

    /// Starts the member's container (e.g. after [`kill`](Self::kill)).
    pub async fn start(&self, name: &str) -> anyhow::Result<()> {
        self.record_fault(format!("start {name}"));
        self.start_container(name).await
    }

    /// Freezes the member's container.
    pub async fn pause(&self, name: &str) -> anyhow::Result<()> {
        let cname = self.container(name)?;
        self.record_fault(format!("pause {name}"));
        self.docker
            .pause_container(&cname)
            .await
            .with_context(|| format!("pausing {cname}"))
    }

    /// Thaws the member's container.
    pub async fn unpause(&self, name: &str) -> anyhow::Result<()> {
        let cname = self.container(name)?;
        self.record_fault(format!("unpause {name}"));
        self.docker
            .unpause_container(&cname)
            .await
            .with_context(|| format!("unpausing {cname}"))
    }

    /// Replaces the member's config file `/etc/ircu3/<config_file>` (`node.toml`, or a gateway's `gateway.toml`).
    pub async fn replace_config(
        &self,
        name: &str,
        config_file: &str,
        node_toml: &str,
    ) -> anyhow::Result<()> {
        let tar = build_tar(&[TarEntry::File {
            path: config_file.to_string(),
            mode: 0o600,
            data: node_toml.as_bytes().to_vec(),
        }])?;
        self.upload(name, tar).await
    }

    /// The member container's stdout and stderr so far.
    pub async fn logs(&self, name: &str) -> anyhow::Result<String> {
        let cname = self.container(name)?;
        self.container_logs(&cname).await
    }

    /// Container `cname`'s stdout and stderr so far.
    async fn container_logs(&self, cname: &str) -> anyhow::Result<String> {
        let options = LogsOptionsBuilder::new().stdout(true).stderr(true).build();
        let mut stream = self.docker.logs(cname, Some(options));
        let mut out = String::new();
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.with_context(|| format!("reading logs of {cname}"))?;
            out.push_str(&String::from_utf8_lossy(&chunk.into_bytes()));
        }
        Ok(out)
    }

    /// Runs `cmd` inside the member's container; returns `(exit, stdout, stderr)`.
    pub async fn exec<S: AsRef<str>>(
        &self,
        name: &str,
        cmd: &[S],
    ) -> anyhow::Result<(i64, String, String)> {
        let cname = self.container(name)?;
        exec_in(&self.docker, &cname, cmd).await
    }

    /// Writes each member's logs and `/state` JSON plus the fault schedule to
    /// `<dir>/<run_id>/`; returns that directory. Per-member failures are
    /// written into the files instead of aborting the capture.
    pub async fn capture_artifacts(&self, dir: &Path) -> anyhow::Result<PathBuf> {
        let out = dir.join(&self.run_id);
        std::fs::create_dir_all(&out).with_context(|| format!("creating {}", out.display()))?;
        let http = crate::admin_auth::admin_client(
            reqwest::Client::builder().timeout(STATE_FETCH_TIMEOUT),
        )?;
        for name in &self.names {
            let logs = match self.logs(name).await {
                Ok(l) => l,
                Err(e) => format!("<failed to read logs: {e:#}>\n"),
            };
            write_file(&out.join(format!("{name}.log")), logs.as_bytes())?;
            let state = match self.fetch_state(&http, name).await {
                Ok(s) => s,
                Err(e) => serde_json::json!({ "error": format!("{e:#}") }).to_string(),
            };
            write_file(&out.join(format!("{name}.state.json")), state.as_bytes())?;
        }
        if let Some(c) = &self.csapi {
            for (file, cname) in [("cservice-api.log", &c.api), ("csapi-db.log", &c.db)] {
                let logs = match self.container_logs(cname).await {
                    Ok(l) => l,
                    Err(e) => format!("<failed to read logs: {e:#}>\n"),
                };
                write_file(&out.join(file), logs.as_bytes())?;
            }
        }
        let extras = self
            .extras
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .clone();
        for (alias, cname) in extras {
            let logs = match self.container_logs(&cname).await {
                Ok(l) => l,
                Err(e) => format!("<failed to read logs: {e:#}>\n"),
            };
            write_file(&out.join(format!("{alias}.log")), logs.as_bytes())?;
        }
        let schedule: String = self
            .fault_schedule()
            .iter()
            .map(|r| format!("{r}\n"))
            .collect();
        write_file(&out.join("faults.log"), schedule.as_bytes())?;
        Ok(out)
    }

    async fn fetch_state(&self, http: &reqwest::Client, name: &str) -> anyhow::Result<String> {
        let url = format!("{}/state", self.admin_url(name).await?);
        let resp = http
            .get(&url)
            .send()
            .await
            .with_context(|| format!("GET {url}"))?;
        let status = resp.status();
        let body = resp
            .text()
            .await
            .with_context(|| format!("reading {url}"))?;
        ensure!(status.is_success(), "GET {url}: {status}: {body}");
        Ok(body)
    }

    /// Every container to remove: the members' and the policy service's, then the extra ones.
    fn all_containers(&self) -> Vec<String> {
        let extras = self.extras.lock().unwrap_or_else(|e| e.into_inner());
        self.containers
            .iter()
            .chain(extras.values())
            .cloned()
            .collect()
    }

    /// The container of extra container `alias` ([`add_ircu2`](Self::add_ircu2)).
    fn extra(&self, alias: &str) -> anyhow::Result<String> {
        self.extras
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(alias)
            .cloned()
            .with_context(|| format!("{alias:?} is no extra container of cluster {}", self.run_id))
    }

    /// Adds a real ircu2 server from `image` to the running network as `alias` (its network alias and container
    /// name suffix), with `conf` as its `ircd.conf` ([`crate::ircu2::render_conf`]), its client port
    /// ([`crate::ircu2::CLIENT_PORT`]) published on the host, and starts it. It is removed with the cluster.
    pub async fn add_ircu2(&self, alias: &str, image: &str, conf: &str) -> anyhow::Result<()> {
        ensure!(
            !self.names.iter().any(|n| n == alias),
            "{alias:?} is a member of cluster {}",
            self.run_id
        );
        let cname = container_name(&self.run_id, alias);
        let bind_ip = admin_bind_ip_from(std::env::var(HOST_IP_ENV).ok().as_deref());
        let body = ircu2_body(image, &self.network, alias, &self.run_id, bind_ip);
        let options = CreateContainerOptionsBuilder::new().name(&cname).build();
        self.docker
            .create_container(Some(options), body)
            .await
            .with_context(|| format!("creating container {cname} from {image}"))?;
        self.extras
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(alias.to_string(), cname.clone());
        let tar = build_tar(&[TarEntry::File {
            path: "ircd.conf".to_string(),
            mode: 0o644,
            data: conf.as_bytes().to_vec(),
        }])?;
        self.upload_to_dir(&cname, crate::ircu2::CONF_DIR, tar)
            .await?;
        self.docker
            .start_container(&cname, None::<StartContainerOptions>)
            .await
            .with_context(|| format!("starting {cname}"))?;
        Ok(())
    }

    /// `<IRCU3_HOST_IP>:<published port>` of extra container `alias`'s client port.
    pub async fn extra_client_addr(&self, alias: &str) -> anyhow::Result<String> {
        let cname = self.extra(alias)?;
        let info = self
            .docker
            .inspect_container(&cname, None::<InspectContainerOptions>)
            .await
            .with_context(|| format!("inspecting {cname}"))?;
        let key = crate::ircu2::CLIENT_PORT_KEY;
        let port = published_port(info, key).with_context(|| {
            format!("{alias}: client port {key} is not published (container not running?)")
        })?;
        Ok(format!("{}:{port}", self.host_ip))
    }

    /// Extra container `alias`'s stdout and stderr so far.
    pub async fn extra_logs(&self, alias: &str) -> anyhow::Result<String> {
        let cname = self.extra(alias)?;
        self.container_logs(&cname).await
    }

    /// Whether [`destroy`](Self::destroy) has completed successfully.
    pub fn is_destroyed(&self) -> bool {
        self.destroyed.load(Ordering::SeqCst)
    }

    #[cfg(test)]
    fn for_test(docker: Docker, run_id: &str, containers: Vec<String>) -> Self {
        Self {
            docker,
            run_id: run_id.to_string(),
            network: network_name(run_id),
            network_created: false,
            names: Vec::new(),
            not_started: BTreeSet::new(),
            fingerprints: BTreeMap::new(),
            service_cert: None,
            network_toml: String::new(),
            containers,
            host_ip: DEFAULT_HOST_IP.to_string(),
            faults: Mutex::new(Vec::new()),
            destroyed: AtomicBool::new(false),
            policyd: None,
            policy: None,
            csapi: None,
            extras: Mutex::new(BTreeMap::new()),
        }
    }

    /// Removes all containers and the network. Idempotent.
    ///
    /// The cluster is marked destroyed only once removal fully succeeds, so if
    /// this fails or its future is dropped part-way, `Drop` retries the
    /// (idempotent) removal.
    pub async fn destroy(&self) -> anyhow::Result<()> {
        if self.is_destroyed() {
            return Ok(());
        }
        let network = self.network_created.then_some(self.network.as_str());
        remove_all(&self.docker, &self.all_containers(), network).await?;
        self.destroyed.store(true, Ordering::SeqCst);
        Ok(())
    }
}

impl Drop for DockerCluster {
    fn drop(&mut self) {
        if self.is_destroyed() {
            return;
        }
        // Drop cannot await, and may run inside a Tokio runtime (where
        // block_on panics), so clean up on a fresh thread with its own runtime
        // and its own client.
        let containers = self.all_containers();
        let network = self.network_created.then(|| self.network.clone());
        let handle = std::thread::spawn(move || -> anyhow::Result<()> {
            let rt = tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()?;
            rt.block_on(async {
                let docker = connect().await?;
                remove_all(&docker, &containers, network.as_deref()).await
            })
        });
        match handle.join() {
            Ok(Ok(())) => {}
            Ok(Err(e)) => eprintln!(
                "DockerCluster {}: cleanup on drop failed: {e:#}",
                self.run_id
            ),
            Err(_) => eprintln!("DockerCluster {}: cleanup thread panicked", self.run_id),
        }
    }
}

/// Docker port key of the IRC client listener: TLS or plaintext.
pub fn client_port_key(tls: bool) -> &'static str {
    if tls {
        CLIENT_TLS_PORT_KEY
    } else {
        CLIENT_PLAIN_PORT_KEY
    }
}

/// The host port `key` is published on, if it is (a running container).
fn published_port(info: bollard::models::ContainerInspectResponse, key: &str) -> Option<String> {
    info.network_settings
        .and_then(|s| s.ports)
        .and_then(|mut ports| ports.remove(key).flatten())
        .and_then(|bindings| {
            bindings
                .into_iter()
                .find_map(|b| b.host_port.filter(|p| !p.is_empty()))
        })
}

fn write_file(path: &Path, data: &[u8]) -> anyhow::Result<()> {
    std::fs::write(path, data).with_context(|| format!("writing {}", path.display()))
}

#[allow(clippy::too_many_arguments)]
fn container_body(
    image: &str,
    network: &str,
    alias: &str,
    run_id: &str,
    entrypoint: Option<Vec<String>>,
    admin_bind_ip: &str,
    fixed_ports: Option<(u16, usize)>,
    mesh_port: Option<u16>,
) -> ContainerCreateBody {
    let mut exposed: Vec<String> = PUBLISHED_PORT_KEYS.iter().map(|k| k.to_string()).collect();
    let mut bindings: HashMap<String, Option<Vec<PortBinding>>> = PUBLISHED_PORT_KEYS
        .iter()
        .map(|key| {
            // An empty host port asks Docker for an ephemeral one.
            let host_port = fixed_ports
                .map(|(base, index)| fixed_port(base, index, key).to_string())
                .unwrap_or_default();
            (
                key.to_string(),
                Some(vec![PortBinding {
                    host_ip: Some(admin_bind_ip.to_string()),
                    host_port: Some(host_port),
                }]),
            )
        })
        .collect();
    if let Some(port) = mesh_port {
        exposed.push(MESH_PORT_KEY.to_string());
        bindings.insert(
            MESH_PORT_KEY.to_string(),
            Some(vec![PortBinding {
                host_ip: Some(admin_bind_ip.to_string()),
                host_port: Some(port.to_string()),
            }]),
        );
    }
    ContainerCreateBody {
        image: Some(image.to_string()),
        hostname: Some(alias.to_string()),
        entrypoint,
        exposed_ports: Some(exposed),
        labels: Some(HashMap::from([(
            "ircu3.run_id".to_string(),
            run_id.to_string(),
        )])),
        host_config: Some(HostConfig {
            cap_add: Some(vec!["NET_ADMIN".to_string()]),
            network_mode: Some(network.to_string()),
            port_bindings: Some(bindings),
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

/// Runs `cmd` in container `cname`; returns `(exit, stdout, stderr)`.
pub(crate) async fn exec_in<S: AsRef<str>>(
    docker: &Docker,
    cname: &str,
    cmd: &[S],
) -> anyhow::Result<(i64, String, String)> {
    let argv: Vec<String> = cmd.iter().map(|s| s.as_ref().to_string()).collect();
    let shown = argv.join(" ");
    let created = docker
        .create_exec(
            cname,
            CreateExecOptions {
                cmd: Some(argv),
                attach_stdout: Some(true),
                attach_stderr: Some(true),
                ..Default::default()
            },
        )
        .await
        .with_context(|| format!("creating exec `{shown}` in {cname}"))?;
    let mut stdout = String::new();
    let mut stderr = String::new();
    match docker
        .start_exec(&created.id, None)
        .await
        .with_context(|| format!("starting exec `{shown}` in {cname}"))?
    {
        StartExecResults::Attached { mut output, .. } => {
            while let Some(item) = output.next().await {
                match item.with_context(|| format!("reading output of `{shown}` in {cname}"))? {
                    LogOutput::StdErr { message } => {
                        stderr.push_str(&String::from_utf8_lossy(&message))
                    }
                    other => stdout.push_str(&String::from_utf8_lossy(&other.into_bytes())),
                }
            }
        }
        StartExecResults::Detached => bail!("exec `{shown}` in {cname} unexpectedly detached"),
    }
    // The exit code can lag the end of the output stream briefly.
    for _ in 0..50 {
        let info = docker
            .inspect_exec(&created.id)
            .await
            .with_context(|| format!("inspecting exec `{shown}` in {cname}"))?;
        if info.running != Some(true)
            && let Some(code) = info.exit_code
        {
            return Ok((code, stdout, stderr));
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    Err(anyhow!(
        "exec `{shown}` in {cname}: no exit code after output ended"
    ))
}

/// Seconds a container gets after SIGTERM before Docker kills it, at teardown.
const STOP_GRACE_SECS: i32 = 3;

/// Stops `containers` at once with SIGTERM, so each ircd closes its clients with `ERROR :Closing
/// Link: (Server shutting down)` instead of their connections breaking; Docker kills any that is
/// still running after [`STOP_GRACE_SECS`]. Errors (gone, already stopped) are ignored: removal
/// follows.
async fn stop_all(docker: &Docker, containers: &[String]) {
    let stops = containers.iter().map(|cname| async move {
        let options = StopContainerOptionsBuilder::new()
            .t(STOP_GRACE_SECS)
            .build();
        let _ = docker.stop_container(cname, Some(options)).await;
    });
    futures::future::join_all(stops).await;
}

/// Stops `containers` gracefully ([`stop_all`]), then force-removes them and `network`, ignoring
/// ones already gone and containers whose removal is already in progress (e.g. a concurrent
/// teardown).
pub(crate) async fn remove_all(
    docker: &Docker,
    containers: &[String],
    network: Option<&str>,
) -> anyhow::Result<()> {
    stop_all(docker, containers).await;
    let mut errors = Vec::new();
    for cname in containers {
        let options = RemoveContainerOptionsBuilder::new()
            .force(true)
            .v(true)
            .build();
        if let Err(e) = docker.remove_container(cname, Some(options)).await
            && !is_not_found(&e)
            && !is_removal_in_progress(&e)
        {
            errors.push(format!("removing {cname}: {e}"));
        }
    }
    if let Some(net) = network
        && let Err(e) = docker.remove_network(net).await
        && !is_not_found(&e)
    {
        errors.push(format!("removing network {net}: {e}"));
    }
    ensure!(errors.is_empty(), "cleanup failed: {}", errors.join("; "));
    Ok(())
}

fn is_not_found(e: &bollard::errors::Error) -> bool {
    matches!(
        e,
        bollard::errors::Error::DockerResponseServerError {
            status_code: 404,
            ..
        }
    )
}

/// HTTP 409 "removal of container … is already in progress": another removal of the same
/// container (e.g. a concurrent teardown) is under way, so it is going away anyway.
fn is_removal_in_progress(e: &bollard::errors::Error) -> bool {
    matches!(
        e,
        bollard::errors::Error::DockerResponseServerError {
            status_code: 409,
            message,
        } if message.contains("already in progress")
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn removal_in_progress_is_harmless_but_other_conflicts_are_not() {
        let err = |status_code, message: &str| bollard::errors::Error::DockerResponseServerError {
            status_code,
            message: message.to_string(),
        };
        assert!(is_removal_in_progress(&err(
            409,
            "removal of container ircu3-ab12cd34-hub1 is already in progress"
        )));
        assert!(!is_removal_in_progress(&err(
            409,
            "You cannot remove a running container"
        )));
        assert!(!is_removal_in_progress(&err(500, "already in progress")));
        assert!(is_not_found(&err(404, "No such container")));
        assert!(!is_not_found(&err(409, "already in progress")));
    }

    #[test]
    fn run_id_is_8_lowercase_hex() {
        for _ in 0..100 {
            let id = new_run_id();
            assert_eq!(id.len(), 8, "{id}");
            assert!(
                id.chars()
                    .all(|c| c.is_ascii_digit() || ('a'..='f').contains(&c)),
                "{id}"
            );
        }
    }

    #[test]
    fn run_ids_differ_between_calls() {
        let ids: std::collections::BTreeSet<String> = (0..100).map(|_| new_run_id()).collect();
        assert!(ids.len() >= 99, "too many collisions: {}", ids.len());
    }

    #[test]
    fn format_run_id_zero_pads() {
        assert_eq!(format_run_id(0), "00000000");
        assert_eq!(format_run_id(0xab), "000000ab");
        assert_eq!(format_run_id(u32::MAX), "ffffffff");
    }

    #[test]
    fn names_follow_run_id_scheme() {
        assert_eq!(network_name("0badf00d"), "ircu3-0badf00d");
        assert_eq!(container_name("0badf00d", "hub1"), "ircu3-0badf00d-hub1");
        assert_eq!(
            container_name("0badf00d", "leaf10"),
            "ircu3-0badf00d-leaf10"
        );
    }

    #[test]
    fn host_ip_defaults_to_loopback() {
        assert_eq!(host_ip_from(None), "127.0.0.1");
        assert_eq!(host_ip_from(Some("")), "127.0.0.1");
        assert_eq!(host_ip_from(Some("   ")), "127.0.0.1");
    }

    #[test]
    fn host_ip_uses_env_value_trimmed() {
        assert_eq!(host_ip_from(Some("192.168.5.2")), "192.168.5.2");
        assert_eq!(host_ip_from(Some(" 10.0.0.1\n")), "10.0.0.1");
    }

    #[test]
    fn endpoint_prefers_docker_host() {
        let ep = resolve_endpoint(Some("unix:///x.sock"), Some(Path::new("/home/u")), |_| true);
        assert_eq!(ep.expect("resolves"), DockerEndpoint::FromEnv);
    }

    #[test]
    fn endpoint_ignores_empty_docker_host() {
        let ep = resolve_endpoint(Some(""), None, |p| p == Path::new("/var/run/docker.sock"));
        assert_eq!(
            ep.expect("resolves"),
            DockerEndpoint::Socket(PathBuf::from("/var/run/docker.sock"))
        );
    }

    #[test]
    fn endpoint_falls_back_to_colima_socket() {
        let ep = resolve_endpoint(None, Some(Path::new("/home/u")), |p| {
            p == Path::new("/home/u/.colima/default/docker.sock")
        });
        assert_eq!(
            ep.expect("resolves"),
            DockerEndpoint::Socket(PathBuf::from("/home/u/.colima/default/docker.sock"))
        );
    }

    #[test]
    fn context_hosts_must_be_unix_sockets() {
        assert_eq!(
            context_socket("unix:///Users/u/.colima/rekey/docker.sock\n").expect("unix"),
            PathBuf::from("/Users/u/.colima/rekey/docker.sock")
        );
        let err = context_socket("tcp://1.2.3.4:2375").expect_err("tcp");
        assert!(err.to_string().contains("DOCKER_HOST"), "{err}");
        assert_eq!(docker_context(Some(" rekey ")), Some("rekey".to_string()));
        assert_eq!(docker_context(Some("default")), None);
        assert_eq!(docker_context(Some("")), None);
        assert_eq!(docker_context(None), None);
    }

    #[test]
    fn endpoint_errors_when_nothing_found() {
        let err = resolve_endpoint(None, Some(Path::new("/home/u")), |_| false)
            .expect_err("no socket exists");
        assert!(err.to_string().contains("DOCKER_HOST"), "{err}");
    }

    /// Parses a ustar archive back into (path, typeflag, mode, data).
    fn parse_tar(bytes: &[u8]) -> Vec<(String, u8, u32, Vec<u8>)> {
        assert_eq!(bytes.len() % TAR_BLOCK, 0, "archive is block aligned");
        let mut out = Vec::new();
        let mut off = 0;
        loop {
            let header = &bytes[off..off + TAR_BLOCK];
            if header.iter().all(|&b| b == 0) {
                assert!(
                    bytes[off..].iter().all(|&b| b == 0) && bytes.len() - off == 2 * TAR_BLOCK,
                    "archive ends with exactly two zero blocks"
                );
                return out;
            }
            let octal = |f: &[u8]| {
                let s = std::str::from_utf8(f).expect("ascii");
                u64::from_str_radix(s.trim_matches(|c| c == '\0' || c == ' '), 8).expect("octal")
            };
            let mut check = header.to_vec();
            check[148..156].copy_from_slice(b"        ");
            let sum: u64 = check.iter().map(|&b| u64::from(b)).sum();
            assert_eq!(octal(&header[148..156]), sum, "header checksum");
            assert_eq!(&header[257..263], b"ustar\0");
            let name_end = header[..100].iter().position(|&b| b == 0).unwrap_or(100);
            let name = String::from_utf8(header[..name_end].to_vec()).expect("utf8 name");
            let size = octal(&header[124..136]) as usize;
            let mode = octal(&header[100..108]) as u32;
            off += TAR_BLOCK;
            let data = bytes[off..off + size].to_vec();
            off += size.div_ceil(TAR_BLOCK) * TAR_BLOCK;
            out.push((name, header[156], mode, data));
        }
    }

    #[test]
    fn tar_roundtrips_files_and_dirs() {
        let big = vec![b'x'; 1300];
        let tar = build_tar(&[
            TarEntry::File {
                path: "node.toml".into(),
                mode: 0o644,
                data: b"server_name = \"hub1\"\n".to_vec(),
            },
            TarEntry::Dir("certs".into()),
            TarEntry::File {
                path: "certs/hub1.key".into(),
                mode: 0o600,
                data: big.clone(),
            },
            TarEntry::File {
                path: "empty".into(),
                mode: 0o644,
                data: Vec::new(),
            },
        ])
        .expect("builds");
        let parsed = parse_tar(&tar);
        assert_eq!(
            parsed,
            vec![
                (
                    "node.toml".into(),
                    b'0',
                    0o644,
                    b"server_name = \"hub1\"\n".to_vec()
                ),
                ("certs/".into(), b'5', 0o755, Vec::new()),
                ("certs/hub1.key".into(), b'0', 0o600, big),
                ("empty".into(), b'0', 0o644, Vec::new()),
            ]
        );
    }

    #[test]
    fn tar_rejects_long_paths() {
        let long = "a".repeat(100);
        assert!(build_tar(&[TarEntry::Dir(long)]).is_err());
    }

    #[test]
    fn member_config_has_configs_and_certs() {
        let cert = crate::certs::generate_member_cert("hub1");
        let entries = member_config_entries(Some("NET"), "node.toml", "NODE", "hub1", &cert);
        let parsed = parse_tar(&build_tar(&entries).expect("builds"));
        let paths: Vec<&str> = parsed.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(
            paths,
            [
                "network.toml",
                "node.toml",
                "certs/",
                "certs/hub1.crt",
                "certs/hub1.key"
            ]
        );
        assert_eq!(parsed[0].3, b"NET");
        assert_eq!(parsed[1].3, b"NODE");
        assert_eq!(parsed[3].3, cert.cert_pem.as_bytes());
        assert_eq!(parsed[4].2, 0o600, "private key is not world readable");
        assert_eq!(
            parsed[1].2, 0o600,
            "node.toml (oper hashes, tokens) is not world readable"
        );
        // A member joining from a seed gets no network.toml; a gateway member's config is gateway.toml.
        let entries = member_config_entries(None, "gateway.toml", "NODE", "hub1", &cert);
        let parsed = parse_tar(&build_tar(&entries).expect("builds"));
        assert_eq!(parsed[0].0, "gateway.toml");
        assert_eq!(parsed.len(), 4);
    }

    /// The cluster's policyd: its config (the harness accounts, the members as pinned callers) and certificate, and a
    /// container on the run's network as `policyd` with only the test control published.
    #[test]
    fn policyd_gets_its_config_and_container() {
        let cert = crate::certs::generate_member_cert(POLICYD_NAME);
        let pins = vec!["ab".repeat(32), "cd".repeat(32)];
        let entries = policyd_config_entries(&cert, pins.clone()).expect("entries");
        let parsed = parse_tar(&build_tar(&entries).expect("builds"));
        let paths: Vec<&str> = parsed.iter().map(|e| e.0.as_str()).collect();
        assert_eq!(
            paths,
            [
                "policyd.toml",
                "certs/",
                "certs/policyd.crt",
                "certs/policyd.key"
            ]
        );
        assert_eq!((parsed[0].2, parsed[3].2), (0o600, 0o600));
        let cfg: crate::policyd::PolicydConfig =
            toml::from_str(std::str::from_utf8(&parsed[0].3).expect("utf8")).expect("toml");
        assert_eq!(cfg.pins, pins);
        assert_eq!(cfg.listen.port(), crate::policyd::POLICYD_PORT);
        assert_eq!(cfg.cert.to_str(), Some("/etc/ircu3/certs/policyd.crt"));
        let names: Vec<&str> = cfg.account.iter().map(|a| a.name.as_str()).collect();
        assert_eq!(names, ["alice", "bob", "carol", "dave", "eve"]);

        let body = policyd_body("ircu3:test", "ircu3-x", "x", "127.0.0.1");
        assert_eq!(
            body.entrypoint,
            Some(vec![
                "/usr/local/bin/policyd".to_string(),
                "--config".to_string(),
                "/etc/ircu3/policyd.toml".to_string()
            ])
        );
        assert_eq!(body.exposed_ports, Some(vec!["8444/tcp".to_string()]));
        let aliases = body
            .networking_config
            .and_then(|n| n.endpoints_config)
            .and_then(|mut e| e.remove("ircu3-x"))
            .and_then(|e| e.aliases);
        assert_eq!(aliases, Some(vec!["policyd".to_string()]));
    }

    #[test]
    fn admin_port_binds_loopback_unless_host_ip_set() {
        assert_eq!(admin_bind_ip_from(None), "127.0.0.1");
        assert_eq!(admin_bind_ip_from(Some("")), "127.0.0.1");
        assert_eq!(admin_bind_ip_from(Some("  ")), "127.0.0.1");
        assert_eq!(admin_bind_ip_from(Some("192.168.5.2")), "0.0.0.0");
    }

    #[test]
    fn an_ircu2_container_keeps_its_entrypoint_and_publishes_its_client_port() {
        let body = ircu2_body(
            "ircu2:conf",
            "ircu3-0badf00d",
            "ircu2",
            "0badf00d",
            "127.0.0.1",
        );
        assert_eq!(body.entrypoint, None);
        let aliases = body
            .networking_config
            .and_then(|n| n.endpoints_config)
            .and_then(|mut e| e.remove("ircu3-0badf00d"))
            .and_then(|e| e.aliases);
        assert_eq!(aliases, Some(vec!["ircu2".to_string()]));
        let bindings = body
            .host_config
            .and_then(|h| h.port_bindings)
            .and_then(|mut p| p.remove("6667/tcp").flatten())
            .expect("6667 bound");
        assert_eq!(bindings[0].host_ip.as_deref(), Some("127.0.0.1"));
        assert_eq!(bindings[0].host_port.as_deref(), Some(""));
    }

    #[test]
    fn container_body_publishes_admin_port_on_given_bind_ip() {
        let body = container_body(
            "ircu3:test",
            "ircu3-0badf00d",
            "hub1",
            "0badf00d",
            None,
            "0.0.0.0",
            None,
            None,
        );
        let bindings = body
            .host_config
            .and_then(|h| h.port_bindings)
            .and_then(|mut p| p.remove("8080/tcp").flatten())
            .expect("8080 bound");
        assert_eq!(bindings[0].host_ip.as_deref(), Some("0.0.0.0"));
    }

    #[test]
    fn run_state_from_inspect_state() {
        use bollard::models::ContainerState;
        let st = |running, paused| ContainerState {
            running: Some(running),
            paused: Some(paused),
            ..Default::default()
        };
        assert_eq!(RunState::from_inspect(None), RunState::Stopped);
        assert_eq!(
            RunState::from_inspect(Some(&ContainerState::default())),
            RunState::Stopped
        );
        assert_eq!(
            RunState::from_inspect(Some(&st(false, false))),
            RunState::Stopped
        );
        assert_eq!(
            RunState::from_inspect(Some(&st(true, false))),
            RunState::Running
        );
        // Docker reports paused containers as both running and paused.
        assert_eq!(
            RunState::from_inspect(Some(&st(true, true))),
            RunState::Paused
        );
    }

    /// A cluster whose destroy fails (unreachable daemon) must stay marked for
    /// cleanup so `Drop` retries it.
    #[tokio::test]
    async fn failed_destroy_leaves_cluster_marked_for_cleanup() {
        // A regular file: the path exists, but connecting to it fails.
        let run_id = new_run_id();
        let bogus = std::env::temp_dir().join(format!("ircu3-harness-not-a-socket-{run_id}"));
        std::fs::write(&bogus, b"").expect("create placeholder");
        let docker =
            Docker::connect_with_unix(&bogus.to_string_lossy(), 1, bollard::API_DEFAULT_VERSION)
                .expect("lazy client");
        let cluster = DockerCluster::for_test(
            docker,
            &run_id,
            vec![container_name(&run_id, "nonexistent")],
        );
        assert!(cluster.destroy().await.is_err(), "daemon is unreachable");
        assert!(
            !cluster.is_destroyed(),
            "failed destroy must not mark destroyed"
        );
        std::fs::remove_file(&bogus).expect("remove placeholder");
    }

    #[test]
    fn container_body_sets_alias_caps_and_ephemeral_admin_port() {
        let body = container_body(
            "ircu3:test",
            "ircu3-0badf00d",
            "hub1",
            "0badf00d",
            None,
            "127.0.0.1",
            None,
            None,
        );
        assert_eq!(body.image.as_deref(), Some("ircu3:test"));
        let host = body.host_config.expect("host config");
        assert_eq!(host.cap_add, Some(vec!["NET_ADMIN".to_string()]));
        assert_eq!(host.network_mode.as_deref(), Some("ircu3-0badf00d"));
        let bindings = host
            .port_bindings
            .expect("port bindings")
            .remove("8080/tcp")
            .flatten()
            .expect("8080 bound");
        assert_eq!(bindings.len(), 1);
        assert_eq!(bindings[0].host_port.as_deref(), Some(""), "ephemeral port");
        assert_eq!(bindings[0].host_ip.as_deref(), Some("127.0.0.1"));
        let ep = body
            .networking_config
            .and_then(|n| n.endpoints_config)
            .and_then(|mut e| e.remove("ircu3-0badf00d"))
            .expect("endpoint on run network");
        assert_eq!(ep.aliases, Some(vec!["hub1".to_string()]));
        assert_eq!(body.entrypoint, None, "image entrypoint kept by default");
    }

    #[test]
    fn port_base_parses_and_numbers_members() {
        assert_eq!(port_base_from(None).expect("unset"), None);
        assert_eq!(port_base_from(Some(" ")).expect("blank"), None);
        assert_eq!(port_base_from(Some("6667")).expect("valid"), Some(6667));
        for bad in ["80", "65000", "x"] {
            let err = port_base_from(Some(bad)).expect_err("rejected");
            assert!(format!("{err:#}").contains(PORT_BASE_ENV), "{err:#}");
        }
        assert_eq!(fixed_port(6667, 0, CLIENT_PLAIN_PORT_KEY), 6667);
        assert_eq!(fixed_port(6667, 0, CLIENT_TLS_PORT_KEY), 6697);
        assert_eq!(fixed_port(6667, 0, ADMIN_PORT_KEY), 8167);
        assert_eq!(fixed_port(6667, 4, CLIENT_TLS_PORT_KEY), 6701);
    }

    #[test]
    fn fixed_client_addresses_are_the_published_tls_ports() {
        let t = Topology::custom(3, 3, 2).expect("topology");
        let a = fixed_client_addresses(&t, "127.0.0.1", 36667);
        let names: Vec<String> = t.members().into_iter().map(|m| m.name).collect();
        assert_eq!(a.len(), names.len());
        for (i, name) in names.iter().enumerate() {
            assert_eq!(a[name], format!("127.0.0.1:{}", 36667 + 30 + i));
        }
    }

    #[test]
    fn container_body_uses_fixed_ports_when_given() {
        let body = container_body(
            "ircu3:test",
            "ircu3-0badf00d",
            "leaf1",
            "0badf00d",
            None,
            "127.0.0.1",
            Some((6667, 3)),
            None,
        );
        let bindings = body
            .host_config
            .and_then(|h| h.port_bindings)
            .expect("port bindings");
        let port = |key: &str| {
            bindings[key].as_ref().expect("binding")[0]
                .host_port
                .clone()
                .expect("host port")
        };
        assert_eq!(port(CLIENT_PLAIN_PORT_KEY), "6670");
        assert_eq!(port(CLIENT_TLS_PORT_KEY), "6700");
        assert_eq!(port(ADMIN_PORT_KEY), "8170");
    }

    #[test]
    fn container_body_publishes_client_ports_on_ephemeral_ports() {
        let body = container_body(
            "ircu3:test",
            "ircu3-0badf00d",
            "hub1",
            "0badf00d",
            None,
            "0.0.0.0",
            None,
            None,
        );
        let exposed = body.exposed_ports.clone().expect("exposed ports");
        let mut ports = body
            .host_config
            .and_then(|h| h.port_bindings)
            .expect("port bindings");
        for key in ["6697/tcp", "6667/tcp"] {
            assert!(exposed.iter().any(|p| p == key), "{key} not exposed");
            let bindings = ports.remove(key).flatten().expect("client port bound");
            assert_eq!(bindings.len(), 1, "{key}");
            assert_eq!(
                bindings[0].host_port.as_deref(),
                Some(""),
                "{key} ephemeral"
            );
            assert_eq!(bindings[0].host_ip.as_deref(), Some("0.0.0.0"), "{key}");
        }
    }

    #[test]
    fn p10_ports_sit_above_the_websocket_ranges() {
        assert_eq!(p10_host_port(35000, 0), 35150);
        // Clear of the plain WS range (base + 120 + i) and of the admin range (base + 1500 + i).
        assert!(p10_host_port(35000, 0) > 35000 + 120 + MAX_FIXED_PORT_MEMBERS as u16 - 1);
        assert!(
            p10_host_port(35000, MAX_FIXED_PORT_MEMBERS - 1) < fixed_port(35000, 0, "8080/tcp")
        );
    }

    #[test]
    fn mesh_ports_are_fixed_and_follow_the_port_base() {
        assert_eq!(mesh_host_port(None, 0), DEFAULT_MESH_PORT_BASE);
        assert_eq!(mesh_host_port(None, 2), DEFAULT_MESH_PORT_BASE + 2);
        // Above the TLS client range of the same base.
        assert_eq!(mesh_host_port(Some(36667), 0), 36667 + 60);
        assert_eq!(
            mesh_host_port(Some(36667), 29),
            fixed_port(36667, 29, CLIENT_TLS_PORT_KEY) + 30
        );
        let mut t = Topology::quick();
        assert!(hub_mesh_addresses(&t, "127.0.0.1", None).is_empty());
        let grant = crate::topology::service_from(Some("x.testnet"), None, None)
            .expect("valid")
            .expect("service");
        t.set_service(Some(grant)).expect("service");
        let a = hub_mesh_addresses(&t, "127.0.0.1", None);
        assert_eq!(
            a.into_iter().collect::<Vec<_>>(),
            [
                ("hub1".to_string(), "127.0.0.1:30700".to_string()),
                ("hub2".to_string(), "127.0.0.1:30701".to_string()),
                ("hub3".to_string(), "127.0.0.1:30702".to_string()),
            ]
        );
        let a = hub_mesh_addresses(&t, "10.0.0.5", Some(40000));
        assert_eq!(a["hub2"], "10.0.0.5:40061");
    }

    #[test]
    fn container_body_publishes_the_mesh_port_only_when_given() {
        let body = |mesh| {
            container_body(
                "ircu3:test",
                "ircu3-0badf00d",
                "hub1",
                "0badf00d",
                None,
                "127.0.0.1",
                None,
                mesh,
            )
        };
        let without = body(None);
        assert!(
            !without
                .exposed_ports
                .expect("exposed")
                .iter()
                .any(|p| p == MESH_PORT_KEY)
        );
        assert!(
            !without
                .host_config
                .and_then(|h| h.port_bindings)
                .expect("bindings")
                .contains_key(MESH_PORT_KEY)
        );
        let with = body(Some(30700));
        assert!(
            with.exposed_ports
                .expect("exposed")
                .iter()
                .any(|p| p == MESH_PORT_KEY)
        );
        let bindings = with
            .host_config
            .and_then(|h| h.port_bindings)
            .and_then(|mut p| p.remove(MESH_PORT_KEY).flatten())
            .expect("mesh port bound");
        assert_eq!(bindings[0].host_port.as_deref(), Some("30700"));
        assert_eq!(bindings[0].host_ip.as_deref(), Some("127.0.0.1"));
    }

    #[test]
    fn client_port_keys() {
        assert_eq!(client_port_key(true), "6697/tcp");
        assert_eq!(client_port_key(false), "6667/tcp");
    }

    #[test]
    fn published_port_is_read_from_inspect_info() {
        use bollard::models::{ContainerInspectResponse, NetworkSettings};
        let info = |key: &str, port: &str| ContainerInspectResponse {
            network_settings: Some(NetworkSettings {
                ports: Some(HashMap::from([(
                    key.to_string(),
                    Some(vec![PortBinding {
                        host_ip: Some("127.0.0.1".into()),
                        host_port: Some(port.into()),
                    }]),
                )])),
                ..Default::default()
            }),
            ..Default::default()
        };
        assert_eq!(
            published_port(info("6667/tcp", "49153"), "6667/tcp").as_deref(),
            Some("49153")
        );
        assert_eq!(published_port(info("6667/tcp", "49153"), "6697/tcp"), None);
        // A binding without a host port yet (not running) counts as unpublished.
        assert_eq!(published_port(info("6667/tcp", ""), "6667/tcp"), None);
        assert_eq!(
            published_port(ContainerInspectResponse::default(), "6667/tcp"),
            None
        );
    }

    #[test]
    fn fault_record_display_has_timestamp_then_description() {
        let r = FaultRecord {
            unix_ms: 1_767_225_600_000,
            description: "heal".into(),
        };
        assert_eq!(r.to_string(), "1767225600000 heal");
    }

    fn docker_enabled() -> bool {
        std::env::var("IRCU3_DOCKER").is_ok_and(|v| v == "1")
    }

    /// TCP port the integration test's listener uses.
    const PROBE_PORT: u16 = 9000;

    /// Entrypoint for the integration test: a perl TCP listener (the image has
    /// perl-base but no ping/nc) that accepts and closes connections forever.
    fn listener_entrypoint() -> Vec<String> {
        vec![
            "perl".into(),
            "-MIO::Socket::INET".into(),
            "-e".into(),
            format!(
                "my $s = IO::Socket::INET->new(LocalPort => {PROBE_PORT}, Listen => 16, ReuseAddr => 1) \
                 or die $!; while (my $c = $s->accept) {{ close $c }}"
            ),
        ]
    }

    /// Whether `from` can open a TCP connection to `to_ip:PROBE_PORT` within 2s.
    async fn can_connect(cluster: &DockerCluster, from: &str, to_ip: &str) -> bool {
        let script = format!("timeout 2 bash -c '</dev/tcp/{to_ip}/{PROBE_PORT}'");
        let (code, _, _) = cluster
            .exec(from, &["bash", "-c", &script])
            .await
            .expect("exec runs");
        code == 0
    }

    async fn connected_both_ways(cluster: &DockerCluster) -> (bool, bool) {
        let ip1 = cluster.container_ip("hub1").await.expect("hub1 ip");
        let ip2 = cluster.container_ip("hub2").await.expect("hub2 ip");
        (
            can_connect(cluster, "hub1", &ip2).await,
            can_connect(cluster, "hub2", &ip1).await,
        )
    }

    /// Gated on `IRCU3_DOCKER=1`; needs the `ircu3:test` image.
    #[tokio::test]
    async fn docker_partition_blocks_and_heal_restores_tcp() {
        if !docker_enabled() {
            eprintln!("skipping: set IRCU3_DOCKER=1 to run");
            return;
        }
        let topology = Topology::custom(2, 0, 0).expect("topology");
        let run_id = new_run_id();
        let cluster = DockerCluster::create_with_entrypoint(
            &run_id,
            &topology,
            DEFAULT_IMAGE,
            Some(listener_entrypoint()),
        )
        .await
        .expect("cluster created");
        cluster.start_all().await.expect("started");

        // Configs were uploaded.
        let (code, out, _) = cluster
            .exec(
                "hub1",
                &["cat", "/etc/ircu3/node.toml", "/etc/ircu3/certs/hub1.crt"],
            )
            .await
            .expect("exec");
        assert_eq!(code, 0);
        assert!(out.contains("server_name = \"hub1\""), "{out}");
        assert!(out.contains("BEGIN CERTIFICATE"), "{out}");

        // The network alias resolves.
        let (code, out, _) = cluster
            .exec("hub1", &["getent", "hosts", "hub2"])
            .await
            .expect("exec");
        assert_eq!(code, 0, "alias hub2 resolves");
        let ip2 = cluster.container_ip("hub2").await.expect("ip");
        assert!(out.contains(&ip2), "{out} vs {ip2}");

        let url = cluster.admin_url("hub1").await.expect("admin url");
        assert!(
            url.starts_with(&format!("http://{}:", cluster.host_ip())),
            "{url}"
        );

        // The listener may need a moment to bind.
        let mut ready = false;
        for _ in 0..50 {
            if connected_both_ways(&cluster).await == (true, true) {
                ready = true;
                break;
            }
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(ready, "nodes reach each other before the partition");

        crate::faults::partition(&cluster, &[vec!["hub1"], vec!["hub2"]])
            .await
            .expect("partition");
        assert_eq!(
            connected_both_ways(&cluster).await,
            (false, false),
            "partitioned"
        );

        crate::faults::heal(&cluster).await.expect("heal");
        assert_eq!(connected_both_ways(&cluster).await, (true, true), "healed");

        crate::faults::delay(&cluster, "hub1", 50)
            .await
            .expect("delay");
        let (code, out, _) = cluster
            .exec("hub1", &["tc", "qdisc", "show", "dev", "eth0"])
            .await
            .expect("exec");
        assert_eq!(code, 0);
        assert!(out.contains("netem") && out.contains("delay 50ms"), "{out}");
        crate::faults::clear_delay(&cluster, "hub1")
            .await
            .expect("clear delay");
        crate::faults::clear_delay(&cluster, "hub1")
            .await
            .expect("clearing twice is fine");

        let schedule = cluster.fault_schedule();
        let descriptions: Vec<&str> = schedule.iter().map(|r| r.description.as_str()).collect();
        assert_eq!(
            descriptions,
            [
                "partition [hub1] | [hub2]",
                "heal",
                "delay hub1 50ms",
                "clear_delay hub1",
                "clear_delay hub1"
            ]
        );

        let dir = std::env::temp_dir().join("ircu3-harness-artifacts-test");
        let out_dir = cluster.capture_artifacts(&dir).await.expect("artifacts");
        assert_eq!(out_dir, dir.join(&run_id));
        let faults_log = std::fs::read_to_string(out_dir.join("faults.log")).expect("faults.log");
        assert_eq!(faults_log.lines().count(), 5);
        assert!(out_dir.join("hub1.log").exists() && out_dir.join("hub2.state.json").exists());
        std::fs::remove_dir_all(&out_dir).expect("cleanup artifacts");

        cluster.destroy().await.expect("destroy");
        assert_gone(&run_id).await;
    }

    async fn assert_gone(run_id: &str) {
        let docker = connect().await.expect("docker");
        for name in ["hub1", "hub2"] {
            let cname = container_name(run_id, name);
            let res = docker
                .inspect_container(&cname, None::<InspectContainerOptions>)
                .await;
            assert!(res.is_err(), "{cname} still exists");
        }
        let res = docker
            .inspect_network(
                &network_name(run_id),
                None::<bollard::query_parameters::InspectNetworkOptions>,
            )
            .await;
        assert!(res.is_err(), "network still exists");
    }

    /// Gated on `IRCU3_DOCKER=1`: a destroy cancelled before it finishes must
    /// not stop `Drop` from removing everything.
    #[tokio::test]
    async fn docker_cancelled_destroy_still_cleans_up_on_drop() {
        if !docker_enabled() {
            eprintln!("skipping: set IRCU3_DOCKER=1 to run");
            return;
        }
        let topology = Topology::custom(2, 0, 0).expect("topology");
        let run_id = new_run_id();
        let cluster = DockerCluster::create_with_entrypoint(
            &run_id,
            &topology,
            DEFAULT_IMAGE,
            Some(vec!["sleep".into(), "infinity".into()]),
        )
        .await
        .expect("cluster created");
        cluster.start_all().await.expect("started");
        let res = tokio::time::timeout(Duration::from_nanos(1), cluster.destroy()).await;
        assert!(res.is_err(), "destroy was cancelled mid-way");
        assert!(!cluster.is_destroyed());
        drop(cluster);
        assert_gone(&run_id).await;
    }

    /// Connects to `addr`, registers as `nick` and returns the `001` line; `Err` if the
    /// connection closes or fails first (e.g. ircd not listening yet behind Docker's proxy).
    async fn register_plain(addr: &str, nick: &str) -> anyhow::Result<String> {
        use tokio::io::{AsyncReadExt, AsyncWriteExt};
        let mut tcp = tokio::net::TcpStream::connect(addr).await?;
        tcp.write_all(format!("NICK {nick}\r\nUSER {nick} 0 * :smoke test\r\n").as_bytes())
            .await?;
        let mut buf = Vec::new();
        let mut chunk = [0u8; 4096];
        loop {
            let n = tokio::time::timeout(Duration::from_secs(15), tcp.read(&mut chunk))
                .await
                .context("no reply within 15 s")??;
            ensure!(
                n > 0,
                "closed: {:?}",
                String::from_utf8_lossy(&buf).to_string()
            );
            buf.extend_from_slice(&chunk[..n]);
            let text = String::from_utf8_lossy(&buf);
            if let Some(line) = text
                .split("\r\n")
                .find(|l| l.split(' ').nth(1) == Some("001"))
            {
                return Ok(line.to_string());
            }
        }
    }

    /// Gated on `IRCU3_DOCKER=1` (needs `just docker-build`): a raw TCP client registers on a
    /// container's published plaintext client port.
    #[tokio::test]
    async fn docker_plaintext_client_registers() {
        if !docker_enabled() {
            eprintln!("skipping: set IRCU3_DOCKER=1 to run");
            return;
        }
        let topology = Topology::custom(1, 0, 0).expect("topology");
        let run_id = new_run_id();
        let cluster = DockerCluster::create(&run_id, &topology, DEFAULT_IMAGE)
            .await
            .expect("cluster created");
        cluster.start_all().await.expect("started");
        let tls_addr = cluster.client_addr("hub1", true).await.expect("TLS port");
        let addr = cluster
            .client_addr("hub1", false)
            .await
            .expect("plain port");
        assert_ne!(tls_addr, addr);
        assert!(addr.starts_with(cluster.host_ip()), "{addr}");
        let deadline = std::time::Instant::now() + Duration::from_secs(60);
        let welcome = loop {
            match register_plain(&addr, "smoke").await {
                Ok(line) => break line,
                Err(e) => {
                    let logs = cluster.logs("hub1").await.unwrap_or_default();
                    assert!(
                        std::time::Instant::now() < deadline,
                        "never registered: {e:#}\n{logs}"
                    );
                    tokio::time::sleep(Duration::from_millis(500)).await;
                }
            }
        };
        assert!(
            welcome.starts_with(":hub1.testnet 001 smoke :"),
            "{welcome}"
        );
        cluster.destroy().await.expect("destroy");
    }

    /// Gated on `IRCU3_DOCKER=1`: dropping a cluster (as on test panic) removes it.
    #[tokio::test]
    async fn docker_drop_cleans_up() {
        if !docker_enabled() {
            eprintln!("skipping: set IRCU3_DOCKER=1 to run");
            return;
        }
        let topology = Topology::custom(2, 0, 0).expect("topology");
        let run_id = new_run_id();
        let id = run_id.clone();
        // Panic while the cluster is alive, as a failing test would.
        let joined = tokio::spawn(async move {
            let cluster = DockerCluster::create_with_entrypoint(
                &id,
                &topology,
                DEFAULT_IMAGE,
                Some(vec!["sleep".into(), "infinity".into()]),
            )
            .await
            .expect("cluster created");
            cluster.start_all().await.expect("started");
            assert!(cluster.is_running("hub1").await.expect("inspect"));
            panic!("simulated test failure");
        })
        .await;
        // Only the deliberate panic counts: a failure to create the cluster
        // would trivially leave nothing behind.
        let panic = joined.expect_err("task panicked").into_panic();
        assert_eq!(
            panic.downcast_ref::<&str>().copied(),
            Some("simulated test failure")
        );
        assert_gone(&run_id).await;
    }
}
