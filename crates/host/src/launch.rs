//! What a node is built from: its loaded configuration and the parts made from it once (TLS transport and client
//! acceptor), the listeners it serves on, and the runtime [`Setup`] over them. A fresh start binds the listeners; a
//! successor (hot reload) takes the predecessor's over and binds only what its configuration adds; a rolled-back
//! upgrade takes its own back.
//!
//! The same node and server run in two programs, told apart by their [`Profile`]: `ircd` serves IRC clients, and
//! `ircu3-gateway` runs the gateway member, which hosts the P10 border and takes no clients.

use std::net::SocketAddr;
use std::path::Path;
use std::sync::Arc;

use anyhow::Context;
use tokio::net::TcpListener;
use tokio_rustls::TlsAcceptor;
use tracing::{info, warn};

use crate::config::{self, IrcdConfig, ListenerOptions, ProxyMode};
use crate::handover::state::{ListenerKind, ListenerRecord};
use crate::runtime::{self, Setup};
use crate::{auth, lookup, tls};

/// The program a host runs as. Both run a full mesh member (the same `Node` and `Server`); they differ in what they
/// listen on and which config keys they take (`config::load`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Profile {
    /// `ircd`: a hub or leaf serving IRC clients (client, WebSocket and PROXY listeners, DNS and ident lookups,
    /// SASL, registration checks). Runs no P10 link.
    Server,
    /// `ircu3-gateway`: the gateway member, which hosts the P10 border (`p10_listen`, `[[p10_link]]`). Binds no client
    /// listener and looks nothing up; P10 users still get its MOTD and `[admin]` info.
    Gateway,
}

impl Profile {
    /// The program's name, as messages name it.
    pub fn program(self) -> &'static str {
        match self {
            Profile::Server => "ircd",
            Profile::Gateway => "ircu3-gateway",
        }
    }

    /// The config file's conventional name.
    pub fn config_file(self) -> &'static str {
        match self {
            Profile::Server => "node.toml",
            Profile::Gateway => "gateway.toml",
        }
    }
}

/// A loaded configuration and what is built from it once.
pub struct NodeParts {
    pub cfg: IrcdConfig,
    pub profile: Profile,
    /// TLS connections go to the kernel (`[upgrade] enabled`).
    pub ktls: bool,
    transport: Arc<tls::TlsTransport>,
    /// For `client_listen` and TLS `[[port]]`s.
    client_tls: Option<TlsAcceptor>,
    /// Our identity on `[[p10_link]]`s with TLS (the mesh certificate); none without such a link.
    p10_tls: Option<Arc<tls::p10::P10Tls>>,
}

/// The listeners a node serves on.
pub struct Listeners {
    pub mesh: TcpListener,
    /// In [`NodeParts::client_specs`] order.
    pub clients: Vec<TcpListener>,
    pub admin: Option<TcpListener>,
    /// `p10_listen`.
    pub p10: Option<TcpListener>,
}

impl NodeParts {
    /// Loads `path` (node.toml or gateway.toml, and the network.toml it names) for `profile`, checks the kernel for
    /// kTLS when upgrades are on, and loads the certificates and keys.
    pub fn load(path: &Path, profile: Profile) -> anyhow::Result<NodeParts> {
        check_files(path)?;
        let cfg = config::load(path, profile)?;
        if let Some(binary) = &cfg.upgrade.binary {
            config::check_upgrade_binary(binary, ircu3_platform::effective_uid()).map_err(|e| {
                anyhow::anyhow!("{}: refusing [upgrade] binary: {e}", path.display())
            })?;
        }
        // The config file holds password hashes and the admin token: warn if others can read it.
        match config::loose_mode(path) {
            Ok(Some(mode)) => warn!(
                config = %path.display(),
                mode = format_args!("{mode:o}"),
                "the config file is accessible by group or others; chmod 600 it"
            ),
            Ok(None) => {}
            Err(e) => {
                warn!(config = %path.display(), error = %e, "cannot check the config file's permissions")
            }
        }
        let policy = if cfg.upgrade.enabled {
            tls::ktls_policy(&cfg.upgrade, &ircu3_platform::probe())?
        } else {
            tls::KtlsPolicy::Off
        };
        match &policy {
            tls::KtlsPolicy::Off => {
                info!("hot reload off (upgrade.enabled=false): TLS in userspace")
            }
            tls::KtlsPolicy::On => {
                info!("hot reload on: TLS connections handed to the kernel (kTLS)")
            }
            tls::KtlsPolicy::OnWithoutRekey(warning) => warn!("!!! {warning}"),
        }
        let ktls = policy.ktls();
        // Loading the certificates and keys here checks that they exist and are usable before anything listens.
        let transport =
            tls::TlsTransport::load(&cfg.node.network, &cfg.cert, &cfg.key)?.with_ktls(ktls);
        let client_tls = if cfg.client_listen.is_some() || cfg.ports.iter().any(|p| p.tls) {
            Some(tls::load_client_acceptor(
                &cfg.client_cert,
                &cfg.client_key,
            )?)
        } else {
            None
        };
        let p10_tls = if cfg.p10_links.iter().any(|l| l.tls) {
            Some(Arc::new(
                tls::p10::P10Tls::load(&cfg.cert, &cfg.key)?.with_ktls(ktls),
            ))
        } else {
            None
        };
        Ok(NodeParts {
            cfg,
            profile,
            ktls,
            transport: Arc::new(transport),
            client_tls,
            p10_tls,
        })
    }

    /// The client listeners this configuration wants: `client_listen` (TLS), `client_listen_plain`, then the
    /// `[[port]]`s in file order. None for a gateway.
    pub fn client_specs(&self) -> Vec<ClientSpec> {
        if self.profile == Profile::Gateway {
            return Vec::new();
        }
        let plain = |addr, tls| ClientSpec {
            addr,
            tls,
            options: ListenerOptions::default(),
        };
        let tls = self.cfg.client_listen.map(|a| plain(a, true));
        let plaintext = self.cfg.client_listen_plain.map(|a| plain(a, false));
        let ports = self.cfg.ports.iter().map(|p| ClientSpec {
            addr: p.address,
            tls: p.tls,
            options: p.options.clone(),
        });
        tls.into_iter().chain(plaintext).chain(ports).collect()
    }

    /// Binds every listener of the configuration (a fresh start).
    pub async fn bind(&self) -> anyhow::Result<Listeners> {
        let mesh = bind_mesh(self.cfg.mesh_listen).await?;
        let mut clients = Vec::new();
        for spec in self.client_specs() {
            clients.push(bind_client(&spec).await?);
        }
        let admin = match self.cfg.admin_listen {
            Some(addr) => Some(self.bind_admin(addr).await?),
            None => None,
        };
        let p10 = match self.cfg.p10_listen {
            Some(addr) => Some(bind_p10(addr).await?),
            None => None,
        };
        Ok(Listeners {
            mesh,
            clients,
            admin,
            p10,
        })
    }

    /// The listeners of this configuration from the handed-over ones (matched by kind and address), binding those
    /// it adds; handed-over listeners it no longer has are closed (dropped). Needs a tokio runtime.
    pub async fn take_listeners(
        &self,
        handed: Vec<(ListenerRecord, std::net::TcpListener)>,
        admin: Option<std::net::TcpListener>,
    ) -> anyhow::Result<Listeners> {
        let mut handed: Vec<(
            ListenerKind,
            Option<SocketAddr>,
            Option<std::net::TcpListener>,
        )> = handed
            .into_iter()
            .map(|(r, l)| (r.kind, r.addr.parse().ok(), Some(l)))
            .collect();
        let mut take = |kind: ListenerKind, addr: SocketAddr| {
            handed
                .iter_mut()
                .find(|(k, a, l)| *k == kind && *a == Some(addr) && l.is_some())
                .and_then(|(_, _, l)| l.take())
        };
        let mesh = match take(ListenerKind::Mesh, self.cfg.mesh_listen) {
            Some(l) => TcpListener::from_std(l)?,
            None => bind_mesh(self.cfg.mesh_listen).await?,
        };
        let mut clients = Vec::new();
        for spec in self.client_specs() {
            clients.push(
                match take(ListenerKind::Client { tls: spec.tls }, spec.addr) {
                    Some(l) => TcpListener::from_std(l)?,
                    None => bind_client(&spec).await?,
                },
            );
        }
        let admin = match (self.cfg.admin_listen, admin) {
            (None, _) => None,
            (Some(addr), Some(l)) if l.local_addr().ok() == Some(addr) => {
                Some(TcpListener::from_std(l)?)
            }
            (Some(addr), _) => Some(self.bind_admin(addr).await?),
        };
        let p10 = match self.cfg.p10_listen {
            None => None,
            Some(addr) => Some(match take(ListenerKind::P10, addr) {
                Some(l) => TcpListener::from_std(l)?,
                None => bind_p10(addr).await?,
            }),
        };
        Ok(Listeners {
            mesh,
            clients,
            admin,
            p10,
        })
    }

    async fn bind_admin(&self, addr: SocketAddr) -> anyhow::Result<TcpListener> {
        let l = TcpListener::bind(addr)
            .await
            .with_context(|| format!("cannot listen on admin address {addr}"))?;
        info!(admin = %addr, token = self.cfg.admin_token.is_some(), "admin API listening");
        // Config loading refuses a non-loopback admin_listen without admin_token.
        if crate::admin_is_exposed(addr) {
            warn!(
                admin = %addr,
                "admin API listens on a non-loopback address; /state exposes every user's host and every channel key to anyone with the token"
            );
        }
        Ok(l)
    }

    /// The runtime setup on `mesh`, `clients` (in [`NodeParts::client_specs`] order) and `p10` (`p10_listen`).
    pub fn setup(
        &self,
        mesh: TcpListener,
        clients: Vec<TcpListener>,
        p10: Option<TcpListener>,
    ) -> anyhow::Result<Setup> {
        let cfg = &self.cfg;
        let server_cfg = cfg.server_config(&ircu3_irc::render::iso8601_ms(runtime::unix_ms()))?;
        let mut client_listeners = Vec::new();
        for (listener, spec) in clients.into_iter().zip(self.client_specs()) {
            client_listeners.push(runtime::ClientListener {
                listener,
                tls: if spec.tls {
                    self.client_tls.clone()
                } else {
                    None
                },
                options: spec.options,
            });
        }
        let mut setup = Setup::new(cfg.node.clone(), mesh, self.transport.clone());
        setup.server = server_cfg;
        // The SASL backend is the policy service; without `[policy]` SASL is not offered (see `server_config`).
        setup.auth = match &cfg.policy {
            Some(policy) => Arc::new(
                crate::policy::PolicyAuth::new(policy, &cfg.node.server_name)
                    .context("[policy]")?,
            ),
            None => Arc::new(auth::NoSasl),
        };
        // A gateway has no clients to look up.
        if self.profile == Profile::Server {
            setup.lookup = Arc::new(lookup::SystemLookup::new(&cfg.lookup));
        }
        setup.webirc = Arc::new(auth::WebircAuth::new(cfg.webirc.clone()));
        setup.client_listeners = client_listeners;
        setup.websocket_allowed_origins = cfg.websocket_allowed_origins.clone();
        setup.client_limits.max_clients = cfg.max_clients;
        setup.client_limits.max_clients_per_ip = cfg.max_clients_per_ip;
        setup.client_limits.max_clients_per_48 = cfg.max_clients_per_48;
        setup.client_limits.max_handshakes = cfg.max_handshakes;
        setup.client_limits.max_handshakes_per_ip = cfg.max_handshakes_per_ip;
        setup.peers = cfg.peers.clone();
        setup.p10 = runtime::P10Setup {
            links: cfg.p10_links.clone(),
            listener: p10,
            tls: self.p10_tls.clone(),
            ..runtime::P10Setup::default()
        };
        setup.client_limits.tcp_user_timeout = cfg.tcp_user_timeout;
        setup.server.flood.max_clients = setup.client_limits.max_clients;
        setup.ktls = self.ktls;
        #[cfg(feature = "test-control")]
        {
            setup.trace = crate::trace_settings(cfg.trace_frames, |k| std::env::var(k).ok());
            if setup.trace.frames {
                info!(
                    target = crate::trace::TARGET,
                    "mesh frame tracing on (stderr)"
                );
            }
        }
        Ok(setup)
    }
}

/// Refuses a `node.toml` (at `path`) that group or others may write: whoever can write it can name the binary an
/// upgrade runs, the operators and the admin token.
fn check_files(path: &Path) -> anyhow::Result<()> {
    match config::writable_mode(path) {
        Ok(Some(mode)) => anyhow::bail!(
            "{}: writable by group or others (mode {mode:o}); chmod 600 it (or 640/644 with no write bit beyond the owner)",
            path.display()
        ),
        Ok(None) => Ok(()),
        // config::load names a file it cannot read.
        Err(_) => Ok(()),
    }
}

async fn bind_mesh(addr: SocketAddr) -> anyhow::Result<TcpListener> {
    TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot listen on {addr}"))
}

async fn bind_p10(addr: SocketAddr) -> anyhow::Result<TcpListener> {
    let l = TcpListener::bind(addr)
        .await
        .with_context(|| format!("cannot listen on p10_listen address {addr}"))?;
    info!(p10 = %addr, "P10 listener (servers of the P10 network connect here)");
    Ok(l)
}

async fn bind_client(spec: &ClientSpec) -> anyhow::Result<TcpListener> {
    let (addr, tls) = (spec.addr, spec.tls);
    let l = TcpListener::bind(addr).await.with_context(|| {
        let what = if tls { "client" } else { "plaintext client" };
        format!("cannot listen on {what} address {addr}")
    })?;
    let (websocket, proxy) = (spec.options.websocket, spec.options.proxy);
    if tls {
        info!(client = %addr, websocket, ?proxy, "IRC client listener (TLS)");
    } else if proxy == ProxyMode::Cloudflare {
        // Cloudflare's edge may speak plaintext to the origin while the user's leg is TLS.
        info!(client = %addr, websocket, ?proxy, "IRC client listener without TLS behind Cloudflare");
    } else {
        warn!(
            client = %addr,
            websocket,
            ?proxy,
            "IRC client listener without TLS: passwords travel in the clear"
        );
    }
    if proxy != ProxyMode::No && spec.options.mask.is_empty() {
        warn!(
            client = %addr,
            "proxy listener without a mask: anyone who reaches it can claim any address; firewall it to the proxy"
        );
    }
    Ok(l)
}

/// One client listener a configuration wants.
pub struct ClientSpec {
    pub addr: SocketAddr,
    pub tls: bool,
    pub options: ListenerOptions,
}

#[cfg(all(test, unix))]
mod tests {
    use std::os::unix::fs::PermissionsExt;

    use super::*;

    #[test]
    fn a_node_toml_others_may_write_is_refused() {
        let dir = std::env::temp_dir().join(format!("ircd-launch-files-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("node.toml");
        std::fs::write(&path, "x").expect("write");
        for mode in [0o600, 0o640, 0o644] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
            check_files(&path).expect("no write bit beyond the owner");
        }
        for mode in [0o660, 0o622, 0o666] {
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode)).expect("chmod");
            let e = check_files(&path)
                .expect_err("writable by others")
                .to_string();
            assert!(e.contains("writable by group or others"), "{mode:o}: {e}");
        }
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }
}
