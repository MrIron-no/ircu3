//! `just hydra-demo mode="split"`: Hydra (docs/design/hydra.md) end to end in Docker.
//!
//! Starts 3 hubs and 3 leaves (`ircu3_harness::hydra::topology`) from image `IRCU3_IMAGE` (default `ircu3:test`,
//! needs `just docker-build`) and a signed network config, serves the mesh dashboard
//! (as `just irc-up`: `IRCU3_UI_BIND`/`IRCU3_UI_PORT`, default 127.0.0.1:8090, one-server mode on hub1 unless
//! `IRCU3_DASHBOARD_MODE=all`), joins an observer to `#hydra` on leaf3 and runs the Python demo client
//! (`contrib/hydra-client/hydra_client.py`) with its primary on leaf1 and a standby on leaf2. After ~10 s the
//! primary is lost (mode `split`: leaf1 partitioned from every other member; `kill`: leaf1 killed; `handoff`: the
//! client sends `HYDRA HANDOFF`), then the fault heals (the partition is lifted, leaf1 restarted, or handed back)
//! and the client re-attaches a standby on leaf1.
//!
//! Prints a summary and exits non-zero if the observer saw a QUIT/JOIN of the Hydra user, the client stopped
//! chatting in a phase, lost its session, or the network did not converge: it doubles as an acceptance test.
//! `IRCU3_PORT_BASE` fixes the published ports (as for `just irc-up`); mode `kill` needs it, since a restarted
//! container gets new ephemeral ports and the client re-attaches to the address it was given.
//!
//! The second argument picks how the client learns its standby servers: `advice` (default) gives it only leaf1
//! (`--servers <leaf1>`) and it follows the network's `HYDRA SERVERS` advice (the signed config carries every
//! member's published TLS address as its `client_address`, so this needs `IRCU3_PORT_BASE`); `explicit` gives it
//! `--servers <leaf1>,<leaf2>` (the operator override) as before.
//! `HYDRA_DEMO_KEEP=1` keeps the network up after the summary until Ctrl-C.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::time::Duration;

use anyhow::{Context, bail};
use ircu3_harness::dashboard::{self, SharedView, UI_BIND_ENV, UI_PORT_ENV};
use ircu3_harness::docker::{PORT_BASE_ENV, port_base_from};
use ircu3_harness::hydra::{self, DemoOpts, Mode};
use ircu3_harness::{DockerBackend, Network, meshview};

const READY_TIMEOUT: Duration = Duration::from_secs(120);
const KEEP_ENV: &str = "HYDRA_DEMO_KEEP";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mode = Mode::parse(std::env::args().nth(1).as_deref().unwrap_or("split"))?;
    let advice = match std::env::args().nth(2).as_deref().unwrap_or("advice") {
        "advice" => true,
        "explicit" => false,
        other => bail!("unknown servers mode {other:?}: expected advice or explicit"),
    };
    let fixed = port_base_from(std::env::var(PORT_BASE_ENV).ok().as_deref())?.is_some();
    if mode == Mode::Kill && !fixed {
        bail!(
            "mode kill needs fixed client ports: set {PORT_BASE_ENV} (e.g. {PORT_BASE_ENV}=16667), since a restarted \
             container gets new ephemeral ports"
        );
    }
    if advice && !fixed {
        bail!(
            "servers mode advice needs fixed client ports: set {PORT_BASE_ENV} (the signed config's client addresses \
             are the published ports), or use servers mode explicit"
        );
    }
    if hydra::python3_version().is_none() {
        bail!("python3 not found: the demo runs contrib/hydra-client/hydra_client.py");
    }
    let ui_port = dashboard::ui_port_from(std::env::var(UI_PORT_ENV).ok().as_deref())?;
    let ui_bind = dashboard::ui_bind_from(std::env::var(UI_BIND_ENV).ok().as_deref())?;
    let ui = tokio::net::TcpListener::bind((ui_bind, ui_port))
        .await
        .with_context(|| {
            format!("binding the dashboard to {ui_bind}:{ui_port} ({UI_BIND_ENV}, {UI_PORT_ENV})")
        })?;
    let mut net = DockerBackend::new()?;
    let topology = hydra::topology();
    eprintln!(
        "hydra demo, mode {}: starting {} nodes from image {} (run {})...",
        mode.name(),
        topology.members().len(),
        net.image(),
        net.run_id()
    );
    let result = tokio::select! {
        r = run(&mut net, mode, advice, ui) => r,
        r = tokio::signal::ctrl_c() => r.context("waiting for Ctrl-C").and(Ok(false)),
    };
    eprintln!("tearing down...");
    let teardown = net.teardown().await;
    let passed = result?;
    teardown?;
    if !passed {
        std::process::exit(1);
    }
    Ok(())
}

/// Runs the demo; `Ok(passed)`.
async fn run(
    net: &mut DockerBackend,
    mode: Mode,
    advice: bool,
    ui: tokio::net::TcpListener,
) -> anyhow::Result<bool> {
    let topology = hydra::topology();
    let dash_mode = dashboard::mode_from(
        std::env::var(dashboard::MODE_ENV).ok().as_deref(),
        std::env::var(dashboard::NODE_ENV).ok().as_deref(),
    )?;
    hydra::start(net, &topology, READY_TIMEOUT).await?;

    let cluster = net.cluster().context("cluster not started")?;
    println!();
    println!("Hydra test network is up (signed network config).");
    println!(
        "{:<8} {:<22} {:<22}",
        "node", "TLS (6697)", "plaintext (6667)"
    );
    // Admin URLs for the dashboard, taken once: hub1 (the default dashboard node) is never restarted.
    let mut targets = Vec::new();
    for node in net.nodes() {
        let tls = cluster.client_addr(&node, true).await?;
        let plain = cluster.client_addr(&node, false).await?;
        println!("{node:<8} {tls:<22} {plain:<22}");
        targets.push((node.clone(), cluster.admin_url(&node).await?));
    }
    let ui_addr = ui.local_addr().context("dashboard address")?;
    println!();
    println!("Mesh dashboard: http://{ui_addr}/");
    println!();
    let view: SharedView = dashboard::shared_view();
    let app = dashboard::router(view.clone());
    tokio::spawn(async move {
        if let Err(e) = axum::serve(ui, app).await {
            eprintln!("dashboard stopped: {e}");
        }
    });
    tokio::spawn(poll_dashboard(targets, dash_mode, view));

    let mut opts = DemoOpts::new(mode);
    opts.advice = advice;
    opts.echo = Some("client | ".into());
    let mut log = |line: &str| println!("demo   | {line}");
    let report = hydra::run_demo(net, &opts, &mut log).await?;
    println!();
    print!("{}", report.render());
    let passed = report.failures().is_empty();
    if std::env::var(KEEP_ENV).is_ok_and(|v| v == "1") {
        println!();
        println!(
            "{KEEP_ENV}=1: the network stays up; press Ctrl-C to stop and remove the containers."
        );
        std::future::pending::<()>().await;
    }
    Ok(passed)
}

/// The dashboard poll of `just irc-up` over fixed admin URLs (the backend stays borrowed by the demo).
async fn poll_dashboard(
    targets: Vec<(String, String)>,
    mode: dashboard::DashboardMode,
    view: SharedView,
) {
    let Ok(http) = dashboard::probe_client() else {
        return;
    };
    loop {
        let next = match &mode {
            dashboard::DashboardMode::One(name) => {
                let url = targets
                    .iter()
                    .find(|(n, _)| n == name)
                    .map(|(_, u)| u.clone())
                    .with_context(|| format!("{name} is not a node"));
                meshview::build_one(&dashboard::probe(&http, name, url).await)
            }
            dashboard::DashboardMode::All => {
                let probes = targets
                    .iter()
                    .map(|(n, u)| dashboard::probe(&http, n, Ok(u.clone())));
                meshview::build(&futures::future::join_all(probes).await)
            }
        };
        *view.lock().unwrap_or_else(|p| p.into_inner()) = next;
        tokio::time::sleep(dashboard::POLL_INTERVAL).await;
    }
}
