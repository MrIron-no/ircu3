//! The process around a node, shared by `ircd` and `ircu3-gateway`: logging, the start (fresh, after a seed
//! bootstrap, or taking over from a predecessor in a hot reload), the pidfile, signals, the admin API, and the serve
//! loop with its upgrades, `REHASH`, `RESTART` and `DIE`. The [`Profile`] says which program runs; everything else is
//! the same in both.

use std::ffi::OsString;
use std::os::fd::AsFd;
use std::path::{Path, PathBuf};
use std::process::ExitCode;
use std::time::Duration;

use anyhow::{Context, anyhow};
use tokio::net::TcpListener;
use tokio::sync::oneshot;
use tokio::task::JoinHandle;
use tracing::{info, warn};
use tracing_subscriber::EnvFilter;

use crate::handover::upgrade::{UpgradeState, UpgradeStatus, Upgrades};
use crate::launch::{self, Profile};
#[cfg(feature = "test-control")]
use crate::trace;
use crate::{admin, bootstrap, config, handover, metrics, runtime};

/// Runs the server of `profile` on the config file `config` until it stops: what both programs do once their command
/// line is parsed. Errors go to stderr, prefixed with the program's name.
pub fn main(profile: Profile, config: PathBuf, pidfile: Option<PathBuf>) -> ExitCode {
    let program = profile.program();
    init_logging();
    let rt = match tokio::runtime::Runtime::new() {
        Ok(rt) => rt,
        Err(e) => {
            eprintln!("{program}: cannot start tokio runtime: {e}");
            return ExitCode::FAILURE;
        }
    };
    let cwd = std::env::current_dir().unwrap_or_default();
    let argv0 = std::env::args_os().next().unwrap_or_default();
    let inv = Invocation {
        started_unix_ms: runtime::unix_ms(),
        profile,
        config,
        pidfile,
        argv0: absolute_argv0(Path::new(&argv0), &cwd, || std::env::current_exe().ok()),
        args: std::env::args_os().skip(1).collect(),
    };
    match rt.block_on(run(inv)) {
        Ok(()) => ExitCode::SUCCESS,
        Err(e) => {
            eprintln!("{program}: {e:#}");
            ExitCode::FAILURE
        }
    }
}

/// The log on stdout, filtered by `RUST_LOG` (default `info`).
#[cfg(not(feature = "test-control"))]
fn init_logging() {
    tracing_subscriber::fmt()
        .with_env_filter(EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into()))
        .init();
}

/// The log on stdout, filtered by `RUST_LOG` (default `info`), and mesh frame traces
/// (`trace::TARGET`) on stderr, apart from it and whatever `RUST_LOG` says: they are switched on
/// and off with `trace_frames` and the admin `/trace` endpoint.
#[cfg(feature = "test-control")]
fn init_logging() {
    use tracing_subscriber::Layer;
    use tracing_subscriber::filter::{LevelFilter, Targets};
    use tracing_subscriber::layer::SubscriberExt;
    use tracing_subscriber::util::SubscriberInitExt;

    let filter = EnvFilter::try_from_default_env().unwrap_or_else(|_| "info".into());
    let filter = match format!("{}=off", trace::TARGET).parse() {
        Ok(directive) => filter.add_directive(directive),
        Err(_) => filter,
    };
    let log = tracing_subscriber::fmt::layer().with_filter(filter);
    let frames = tracing_subscriber::fmt::layer()
        .with_writer(std::io::stderr)
        .with_ansi(false)
        .with_level(false)
        .with_filter(Targets::new().with_target(trace::TARGET, LevelFilter::TRACE));
    tracing_subscriber::registry().with(log).with(frames).init();
}

/// How the process is started: what an upgrade runs (the successor gets the same arguments).
struct Invocation {
    /// When this process started (ms since the Unix epoch).
    started_unix_ms: u64,
    profile: Profile,
    config: PathBuf,
    pidfile: Option<PathBuf>,
    /// The absolute `argv[0]` (the default `[upgrade] binary`).
    argv0: PathBuf,
    /// The arguments after `argv[0]`.
    args: Vec<OsString>,
}

async fn run(inv: Invocation) -> anyhow::Result<()> {
    let handover_fd = std::env::var(handover::control::ENV_HANDOVER_FD).ok();
    let (node, runtime, admin, status, metrics) = match handover_fd {
        Some(fd) => {
            let fd = fd
                .parse()
                .with_context(|| format!("{}={fd:?}", handover::control::ENV_HANDOVER_FD))?;
            let t = handover::upgrade::take_over(&inv.config, fd, inv.profile).await?;
            let last_upgrade = t.runtime.last_upgrade();
            info!(
                id = %t.id,
                from = t.from_pid,
                freeze_ms = last_upgrade.map(|u| u.freeze_ms),
                "upgrade succeeded: serving"
            );
            let mut status = UpgradeStatus::idle(last_upgrade);
            status.state = UpgradeState::Succeeded;
            status.id = Some(t.id);
            status.phase = Some("done".into());
            status.finished_unix_ms = Some(runtime::unix_ms());
            notify(&format!("MAINPID={}\nREADY=1", std::process::id()));
            // The predecessor serves the metrics listener until it exits: bind it once it is free.
            let metrics = t.node.cfg.metrics.listen.map(MetricsListener::Wait);
            (t.node, t.runtime, t.admin, status, metrics)
        }
        None => {
            // No network.toml and no cache yet: fetch and verify the signed config from a seed first.
            if let Some(plan) = config::seed_plan(&inv.config, inv.profile)? {
                bootstrap::run(&plan).await?;
            }
            let node = launch::NodeParts::load(&inv.config, inv.profile)?;
            let listeners = node.bind().await?;
            let metrics = match node.cfg.metrics.listen {
                Some(addr) => Some(MetricsListener::Bound(metrics::bind(addr).await?)),
                None => None,
            };
            let setup = node.setup(listeners.mesh, listeners.clients, listeners.p10)?;
            let runtime = runtime::Runtime::launch(setup).context("starting node")?;
            notify("READY=1");
            (
                node,
                runtime,
                listeners.admin,
                UpgradeStatus::idle(None),
                metrics,
            )
        }
    };
    if let Some(path) = &inv.pidfile {
        write_pidfile(path, std::process::id())
            .with_context(|| format!("{}: cannot write the pidfile", path.display()))?;
    }
    serve(&inv, node, runtime, admin, metrics, status).await
}

/// The `[metrics] listen` listener: bound at a fresh start (an address in use fails the start), or after a hot
/// reload bound as soon as the predecessor lets go of it.
enum MetricsListener {
    Bound(TcpListener),
    Wait(std::net::SocketAddr),
}

/// Tells systemd (`Type=notify`) about the process; nothing without `NOTIFY_SOCKET`.
fn notify(state: &str) {
    if let Err(e) = ircu3_platform::sd_notify(state) {
        warn!(error = %e, "sd_notify failed");
    }
}

/// Writes `pid` to `path` atomically (a temporary file renamed over it). The temporary file is created anew and never
/// through a symlink (`O_EXCL`, `O_NOFOLLOW`; a leftover one is removed first), and the rename replaces whatever is
/// at `path` (a symlink included) without following it.
fn write_pidfile(path: &Path, pid: u32) -> std::io::Result<()> {
    use std::io::Write;
    let mut tmp = path.as_os_str().to_owned();
    tmp.push(".tmp");
    let tmp = PathBuf::from(tmp);
    match std::fs::remove_file(&tmp) {
        Ok(()) => {}
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => {}
        Err(e) => return Err(e),
    }
    let mut open = std::fs::OpenOptions::new();
    open.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        open.custom_flags(libc::O_NOFOLLOW).mode(0o644);
    }
    let mut f = open.open(&tmp)?;
    f.write_all(format!("{pid}\n").as_bytes())?;
    f.sync_all()?;
    drop(f);
    std::fs::rename(&tmp, path)
}

/// What happened while serving.
enum Event {
    Stop(anyhow::Result<()>),
    Upgrade(handover::upgrade::UpgradeRequest),
}

/// Serves until a signal stops the node or a runtime task fails; runs the upgrades requested meanwhile.
async fn serve(
    inv: &Invocation,
    node: launch::NodeParts,
    mut node_runtime: runtime::Runtime,
    admin: Option<TcpListener>,
    metrics_listener: Option<MetricsListener>,
    status: UpgradeStatus,
) -> anyhow::Result<()> {
    let (upgrades, mut requests) = Upgrades::new(status);
    let live = admin::LiveNode::new(node_runtime.handle());
    let metrics_source = metrics::Source {
        node: live.clone(),
        upgrades: upgrades.clone(),
        profile: inv.profile,
        started_unix_ms: inv.started_unix_ms,
    };
    let (stop_metrics, metrics_stopped) = oneshot::channel::<()>();
    let metrics_task = metrics_listener.map(|listener| {
        let router =
            metrics::listener_router(metrics_source.clone(), node.cfg.metrics.token.as_ref());
        tokio::spawn(async move {
            let run = async move {
                let l = match listener {
                    MetricsListener::Bound(l) => l,
                    MetricsListener::Wait(addr) => metrics::bind_retrying(addr).await,
                };
                admin::serve(l, router, std::future::pending()).await
            };
            // Stopping drops the listener at once, so a successor can bind it; a scrape in flight is cut off.
            tokio::select! {
                r = run => if let Err(e) = r {
                    warn!(error = %e, "metrics endpoint failed");
                },
                _ = metrics_stopped => {}
            }
        })
    });
    let mut stop_metrics = Some((stop_metrics, metrics_task));
    let admin_fd = admin
        .as_ref()
        .map(|l| l.as_fd().try_clone_to_owned())
        .transpose()
        .context("duplicating the admin listener")?;
    let (stop_admin, admin_stopped) = oneshot::channel::<()>();
    let mut admin_task = admin.map(|l| {
        let router = admin::router(live.clone(), node.cfg.node.ack_timeout_ms)
            .merge(admin::upgrade_routes(upgrades.clone()));
        let router = if node.cfg.metrics.on_admin {
            router.merge(metrics::routes(metrics_source.clone()))
        } else {
            router
        };
        let router = admin::harden(admin::with_tokens(
            router,
            node.cfg.admin_token.as_ref(),
            node.cfg.network_chain_token.as_ref(),
        ));
        tokio::spawn(admin::serve(l, router, async {
            let _ = admin_stopped.await;
        }))
    });
    let mut signals = Signals::new()?;
    let binary = node
        .cfg
        .upgrade
        .binary
        .clone()
        .unwrap_or_else(|| inv.argv0.clone());

    let mut controls = node_runtime.take_controls();
    let mut cache_tick = tokio::time::interval(bootstrap::CACHE_REFRESH);
    let result = loop {
        let admin_ended = async {
            match admin_task.as_mut() {
                Some(task) => task.await,
                None => std::future::pending().await,
            }
        };
        let event = tokio::select! {
            sig = signals.next() => match sig {
                Sig::Stop => {
                    info!("shutting down");
                    Event::Stop(Ok(()))
                }
                Sig::Upgrade => {
                    match upgrades.request(handover::upgrade::UpgradeOptions::default()) {
                        Ok(id) => info!(%id, "SIGUSR2: upgrade requested"),
                        Err(busy) => warn!("SIGUSR2 ignored: {busy}"),
                    }
                    continue;
                }
                // IRCu rehashes on SIGHUP; a gateway, which has no operators to send REHASH, reloads only this way.
                Sig::Rehash => {
                    if rehash(&inv.config, inv.profile, &node_runtime, false).await {
                        info!("SIGHUP: config reloaded");
                    }
                    continue;
                }
            },
            Some(request) = requests.recv() => Event::Upgrade(request),
            _ = cache_tick.tick(), if node.cfg.seed_mode.is_some() => {
                if let Some(mode) = &node.cfg.seed_mode {
                    let n = &node.cfg.node;
                    bootstrap::keep_cache(&node_runtime.handle(), mode, &n.server_name, n.server_id).await;
                }
                continue;
            }
            Some(ctl) = controls.recv() => match ctl {
                runtime::OperControl::Rehash { motd_only } => {
                    rehash(&inv.config, inv.profile, &node_runtime, motd_only).await;
                    continue;
                }
                // IRCu re-executes itself; with hot reload on, an upgrade to this binary keeps every connection.
                runtime::OperControl::Restart { by } if node.cfg.upgrade.enabled => {
                    match upgrades.request(handover::upgrade::UpgradeOptions::default()) {
                        Ok(id) => info!(%id, %by, "RESTART: upgrade requested"),
                        Err(busy) => warn!(%by, "RESTART ignored: {busy}"),
                    }
                    continue;
                }
                // Without it the process stops with a failure, for its supervisor (systemd `Restart=`) to start it
                // again.
                runtime::OperControl::Restart { by } => {
                    warn!(%by, "RESTART without hot reload: stopping for the supervisor to restart");
                    Event::Stop(Err(anyhow!("RESTART by {by}")))
                }
                runtime::OperControl::Die { by } => {
                    info!(%by, "DIE: shutting down");
                    Event::Stop(Ok(()))
                }
            },
            failure = node_runtime.failed() => Event::Stop(Err(anyhow!("node failed: {failure}"))),
            r = admin_ended => Event::Stop(Err(match r {
                Ok(Ok(())) => anyhow!("admin API stopped unexpectedly"),
                Ok(Err(e)) => anyhow!("admin API failed: {e}"),
                Err(e) => anyhow!("admin API task failed: {e}"),
            })),
        };
        match event {
            Event::Stop(r) => break r,
            Event::Upgrade(request) => {
                let old = handover::upgrade::OldSide {
                    node: &node,
                    upgrades: &upgrades,
                    binary: binary.clone(),
                    args: inv.args.clone(),
                    admin: admin_fd.as_ref(),
                };
                match handover::upgrade::hand_over(&old, node_runtime, request).await? {
                    handover::upgrade::HandOver::RolledBack(runtime) => {
                        node_runtime = runtime;
                        controls = node_runtime.take_controls();
                        live.set(node_runtime.handle());
                    }
                    handover::upgrade::HandOver::Committed(committed) => {
                        // The successor serves the admin listener already: stop accepting on it, answer what is in
                        // flight (the `POST /upgrade` response) and close the kept-alive connections, so no client
                        // loses an answer or goes on asking this process. The metrics listener is let go of too, for
                        // the successor to bind.
                        stop_metrics_task(stop_metrics.take()).await;
                        let _ = stop_admin.send(());
                        if let Some(task) = admin_task
                            && !finish_admin(task, COMMIT_ADMIN_GRACE).await
                        {
                            warn!(
                                grace = ?COMMIT_ADMIN_GRACE,
                                "admin API did not finish its requests after Commit; aborted them"
                            );
                        }
                        committed.exit()
                    }
                }
            }
        }
    };
    stop_metrics_task(stop_metrics.take()).await;
    let _ = stop_admin.send(());
    if let Some(task) = admin_task
        && !task.is_finished()
        && !finish_admin(task, ADMIN_SHUTDOWN_GRACE).await
    {
        warn!(
            grace = ?ADMIN_SHUTDOWN_GRACE,
            "admin API did not stop in time; aborted open requests"
        );
    }
    node_runtime.shutdown().await;
    result
}

/// Stops the metrics listener's task, if there is one, and waits until it has let go of the listener.
async fn stop_metrics_task(stop: Option<(oneshot::Sender<()>, Option<JoinHandle<()>>)>) {
    let Some((stop, task)) = stop else { return };
    let _ = stop.send(());
    if let Some(task) = task {
        let _ = task.await;
    }
}

/// An operator's `REHASH` (or SIGHUP): the config file's server settings (MOTD, `[his]`, `[[oper]]`, `[[client]]`,
/// `[caps]`, …) re-read and handed to the server, and (unless `motd_only`) its `[[peer]]` and `[[p10_link]]` lists
/// handed to the dialers (new entries are dialled, removed ones no longer redialled; links up stay until they drop);
/// the other settings need a restart or an upgrade. A config that does not load is logged and the running settings
/// stay. True if the config was reloaded.
async fn rehash(
    path: &Path,
    profile: Profile,
    node_runtime: &runtime::Runtime,
    motd_only: bool,
) -> bool {
    let loaded = config::load(path, profile)
        .map_err(anyhow::Error::from)
        .and_then(|cfg| {
            let created = ircu3_irc::render::iso8601_ms(runtime::unix_ms());
            Ok((cfg.server_config(&created)?, cfg.peers, cfg.p10_links))
        });
    match loaded {
        Ok((server_cfg, peers, p10_links)) => {
            if !motd_only {
                node_runtime.set_peers(peers);
                node_runtime.set_p10_links(p10_links);
            }
            if node_runtime
                .handle()
                .reconfigure(server_cfg, motd_only)
                .await
                .is_err()
            {
                warn!("REHASH: the node stopped");
                return false;
            }
            true
        }
        Err(e) => {
            warn!(config = %path.display(), error = %e, "REHASH: config not reloaded");
            false
        }
    }
}

/// SIGINT/SIGTERM (stop), SIGUSR2 (upgrade) and SIGHUP (rehash).
struct Signals {
    term: tokio::signal::unix::Signal,
    int: tokio::signal::unix::Signal,
    usr2: tokio::signal::unix::Signal,
    hup: tokio::signal::unix::Signal,
}

enum Sig {
    Stop,
    Upgrade,
    Rehash,
}

impl Signals {
    fn new() -> anyhow::Result<Signals> {
        use tokio::signal::unix::{SignalKind, signal};
        Ok(Signals {
            term: signal(SignalKind::terminate()).context("installing SIGTERM handler")?,
            int: signal(SignalKind::interrupt()).context("installing SIGINT handler")?,
            usr2: signal(SignalKind::user_defined2()).context("installing SIGUSR2 handler")?,
            hup: signal(SignalKind::hangup()).context("installing SIGHUP handler")?,
        })
    }

    async fn next(&mut self) -> Sig {
        tokio::select! {
            _ = self.term.recv() => Sig::Stop,
            _ = self.int.recv() => Sig::Stop,
            _ = self.usr2.recv() => Sig::Upgrade,
            _ = self.hup.recv() => Sig::Rehash,
        }
    }
}

/// The default `[upgrade] binary`: `argv[0]` made absolute against the start-up directory; a bare name (found on
/// `PATH`) falls back to the running executable's path.
fn absolute_argv0(argv0: &Path, cwd: &Path, exe: impl FnOnce() -> Option<PathBuf>) -> PathBuf {
    if argv0.is_absolute() {
        return argv0.to_path_buf();
    }
    if argv0.components().count() > 1 {
        return cwd.join(argv0);
    }
    exe().unwrap_or_else(|| cwd.join(argv0))
}

/// How long the admin API may take to finish in-flight requests on shutdown.
const ADMIN_SHUTDOWN_GRACE: Duration = Duration::from_secs(5);

/// How long the old process's admin API may take to finish in-flight requests after an upgrade's `Commit`.
const COMMIT_ADMIN_GRACE: Duration = Duration::from_secs(1);

/// Waits up to `grace` for `task` to end, then aborts it. True if it ended on its own.
async fn finish_admin<T>(mut task: JoinHandle<T>, grace: Duration) -> bool {
    if tokio::time::timeout(grace, &mut task).await.is_ok() {
        return true;
    }
    task.abort();
    let _ = task.await;
    false
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pidfile_is_replaced_whole() {
        let dir = std::env::temp_dir().join(format!("ircd-pidfile-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let path = dir.join("ircd.pid");
        write_pidfile(&path, 41).expect("write");
        write_pidfile(&path, 4242).expect("rewrite");
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "4242\n");
        assert!(!dir.join("ircd.pid.tmp").exists());
    }

    #[cfg(unix)]
    #[test]
    fn pidfile_write_follows_no_symlink() {
        let dir = std::env::temp_dir().join(format!("ircd-pidfile-link-{}", std::process::id()));
        std::fs::create_dir_all(&dir).expect("mkdir");
        let victim = dir.join("victim");
        std::fs::write(&victim, "precious\n").expect("write");
        let path = dir.join("ircd.pid");
        // A planted temporary file and pidfile pointing elsewhere.
        std::os::unix::fs::symlink(&victim, dir.join("ircd.pid.tmp")).expect("symlink");
        std::os::unix::fs::symlink(&victim, &path).expect("symlink");
        write_pidfile(&path, 77).expect("write");
        assert_eq!(
            std::fs::read_to_string(&victim).expect("read"),
            "precious\n"
        );
        assert_eq!(std::fs::read_to_string(&path).expect("read"), "77\n");
        assert!(
            !std::fs::symlink_metadata(&path)
                .expect("stat")
                .file_type()
                .is_symlink()
        );
        std::fs::remove_dir_all(&dir).expect("cleanup");
    }

    #[test]
    fn the_default_upgrade_binary_is_the_absolute_argv0() {
        let cwd = Path::new("/srv/ircd");
        let exe = || Some(PathBuf::from("/proc-exe/ircd"));
        assert_eq!(
            absolute_argv0(Path::new("/usr/local/bin/ircd"), cwd, exe),
            PathBuf::from("/usr/local/bin/ircd")
        );
        assert_eq!(
            absolute_argv0(Path::new("bin/ircd"), cwd, exe),
            PathBuf::from("/srv/ircd/bin/ircd")
        );
        assert_eq!(
            absolute_argv0(Path::new("ircd"), cwd, exe),
            PathBuf::from("/proc-exe/ircd"),
            "a bare name was found on PATH"
        );
        assert_eq!(
            absolute_argv0(Path::new("ircd"), cwd, || None),
            PathBuf::from("/srv/ircd/ircd")
        );
    }

    #[tokio::test]
    async fn admin_task_that_does_not_stop_is_aborted() {
        let (dropped_tx, dropped_rx) = oneshot::channel::<()>();
        let task = tokio::spawn(async move {
            let _guard = dropped_tx;
            std::future::pending::<anyhow::Result<()>>().await
        });
        let began = tokio::time::Instant::now();
        let stopped = finish_admin(task, std::time::Duration::from_millis(50)).await;
        assert!(!stopped, "a hung task did not stop on its own");
        assert!(began.elapsed() < std::time::Duration::from_secs(2));
        // Aborting dropped the task's future.
        assert!(dropped_rx.await.is_err());

        let task = tokio::spawn(async {});
        assert!(finish_admin(task, std::time::Duration::from_secs(5)).await);
    }
}
