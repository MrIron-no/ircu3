//! `just irc-up`: starts a test network in Docker for trying it with a real IRC client.
//!
//! Starts the quick topology (or `full` given as the first argument) from image `IRCU3_IMAGE`
//! (default `ircu3:test`), waits until every node is ready with the default rules, prints each node's TLS
//! and plaintext client address and the test SASL accounts, then runs until Ctrl-C and removes
//! the containers. Ctrl-C during startup also removes them.
//!
//! With `IRCU3_TAP=<hub>` the network gets one more member, `tap`: a leaf without votes linked
//! only to that hub, tracing every mesh frame (`ircu3_harness::topology::Topology::set_tap`).
//! Its container is created but not started, and nothing waits for it: `just s2s-tap` starts it
//! and shows its whole join, from the first connection on.
//!
//! With `IRCU3_SERVICE=<name>` (e.g. `x.testnet`) the network gets a service member for a process run outside
//! Docker on `ircu3-service` (`Topology::set_service`): role `service`, no votes, linked to every hub, with a grant
//! of `IRCU3_SERVICE_SCOPES` (comma-separated; default `pseudo,server.notice,channel.mode,channel.opmode,
//! channel.clearmode,wallops`), `IRCU3_SERVICE_NICKS` (globs; default `*`), `IRCU3_SERVICE_UMODES` (the user mode
//! letters its pseudo-users may carry, e.g. `idk`; default none) and `IRCU3_SERVICE_OPER_CLASS` (the classes its
//! `OPMODE +o` may give with scope `user.opmode`, comma-separated, the first the default, e.g. `oper,admin`; default
//! `oper`), `IRCU3_SERVICE_MAX_PSEUDO_USERS` (the most pseudo-users at once, 1 to 4096; default 4). `IRCU3_SERVICE_CHECKS` (comma-separated registration check kinds, `dronecheck` and `verify`; default none)
//! adds one `[[registration.check]]` per kind with `server` the service member, so the service can refuse
//! connections at registration; it needs scope `query.answer`. No container is started for it. The
//! hubs' mesh ports are published on the host (`docker::hub_mesh_addresses`: `IRCU3_PORT_BASE + 60 + i`, or
//! `30700 + i` without a port base), the harness proposes the signed config carrying the grant once the network is
//! up, and writes the member's certificate, key, `network.toml`, signed config, the admin key and a `service.toml` to
//! `tests-output/irc-up/` (`ircu3_harness::service_member`), described by `service.json` there.
//!
//! With `IRCU3_GATEWAY=<n>` (1 to 9) the network gets `n` gateway members, `gw1` to `gw<n>`, for a P10 server
//! (`Topology::set_gateways`, docs/gateway.md): role `gateway`, no votes, no address, each linked to every hub and
//! running `ircu3-gateway` on a `gateway.toml` that accepts `services.testnet` (GNUWorld, `contrib/gnuworld-link`) in
//! plaintext on port 4400 from the Docker networks, with a link password drawn for the run. Their `p10_listen` port
//! is published too (`IRCU3_PORT_BASE + 150 + i` with a port base). Once the network is up the harness proposes the
//! signed config with the `[p10]` table (`gw1` the gateway, `services.testnet` its uplink and a uworld server) and
//! writes `tests-output/irc-up/gateway/`: `gnuworld.env` for `contrib/gnuworld-link` (the Docker network, the
//! gateway's alias and port, the password), and the admin key, `network.toml` and the signed config for signing the
//! next config by hand (moving the link to `gw2`). `[p10] network_features` is off unless
//! `IRCU3_P10_NETWORK_FEATURES=1`, for a GNUWorld built with `NEW_IRCU_FEATURES`. `IRCU3_SASL=p10` renders `[sasl] backend = "p10"` on every ircd
//! instead of the policy service, so SASL logins are relayed to GNUWorld through the gateway.
//!
//! `IRCU3_NETSPLIT_DELAY_MS` renders `[test] netsplit_delay_ms` into every node: clients see a netsplit that long
//! after the split (0: at once) instead of after the stage 2 timer (twice `ping_freq`, 180 s by default).
//!
//! Next to the admin UI it serves the fault control (`ircu3_harness::fault_control`): `POST /_fault/partition`,
//! `/_fault/heal`, `/_fault/delay` (`just irc-fault`).
//!
//! The network runs IRCu's head-in-sand defaults (no `[his]` table: MAP and LINKS hidden from non-operators, server
//! names hidden in WHOIS and WHO, remote queries operator-only), as an IRCu network does; the automated suites keep
//! HIS off. `IRCU3_HIS=off` turns it off here too, for debugging.
//!
//! While up, it serves the network admin UI (`ircu3-admin`, in-process, no login; `ircu3_harness::admin_ui`) on
//! `<IRCU3_UI_BIND>:<IRCU3_UI_PORT>` (default 127.0.0.1:8090), read-only unless `IRCU3_ADMIN=rw`. It talks to one
//! node's admin API (`IRCU3_DASHBOARD_NODE`, default hub1), whose beacon digests describe the whole mesh;
//! `IRCU3_DASHBOARD_MODE=all` also polls every node directly, for the comparison on its Diagnostics page.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::collections::BTreeMap;
use std::time::Duration;

use anyhow::{Context, bail};
use ircu3_harness::admin_ui::{self, UiSettings};
use ircu3_harness::docker::{PORT_BASE_ENV, hub_mesh_addresses, port_base_from};
use ircu3_harness::docker_backend::{ARTIFACTS_ENV, artifacts_dir_from};
use ircu3_harness::fault_control;
use ircu3_harness::gateway_link;
use ircu3_harness::netconfig::SignedNetConfig;
use ircu3_harness::service_member::{self, NodeAddrs, ServiceInfo, ServiceSetup};
use ircu3_harness::topology::{
    GATEWAY_ENV, GatewaySetup, HIS_ENV, NETSPLIT_DELAY_ENV, P10_FEATURES_ENV, SASL_ENV,
    SERVICE_CHECKS_ENV, SERVICE_ENV, SERVICE_ID, SERVICE_MAX_PSEUDO_USERS_ENV, SERVICE_NICKS_ENV,
    SERVICE_OPER_CLASS_ENV, SERVICE_SCOPES_ENV, SERVICE_UMODES_ENV, TAP_ENV, TAP_NAME,
    TEST_ACCOUNTS, TEST_OPER, TEST_OPER_CLASS, gateways_from, his_from, netsplit_delay_from,
    p10_features_from, sasl_p10_from, service_checks, service_extras, service_from,
    service_max_pseudo_users, tap_from,
};
use ircu3_harness::{DockerBackend, InjectResult, Network, Topology};

const READY_TIMEOUT: Duration = Duration::from_secs(120);
/// The rules version `irc_up` waits for by default: the released default, which the network activates once every
/// node is up.
const RULES_VERSION: u16 = ircu3_node::config::DEFAULT_MAX_RULES_VERSION;
/// `IRCU3_MAX_RULES=<n>`: every node runs rules up to `n` and `irc_up` waits until `n` is
/// active; an unreleased `n` also renders `[test]
/// allow_unreleased_rules` (test-control images only).
const MAX_RULES_ENV: &str = "IRCU3_MAX_RULES";

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut topology = match std::env::args().nth(1).as_deref() {
        None | Some("quick") => Topology::quick(),
        Some("full") => Topology::full(),
        Some(other) => bail!("unknown topology {other:?}: expected quick or full"),
    };
    let target = match std::env::var(MAX_RULES_ENV).ok().filter(|v| !v.is_empty()) {
        Some(v) => {
            let n: u16 = v
                .parse()
                .with_context(|| format!("{MAX_RULES_ENV}={v}: expected a rules version"))?;
            topology.set_unreleased_rules(Some(n));
            n
        }
        None => RULES_VERSION,
    };
    // IRCu's head-in-sand defaults unless `IRCU3_HIS=off` (the test network shows what an
    // IRCu network shows).
    topology.set_his(his_from(std::env::var(HIS_ENV).ok().as_deref())?);
    topology.set_netsplit_delay(netsplit_delay_from(
        std::env::var(NETSPLIT_DELAY_ENV).ok().as_deref(),
    )?);
    let tap = tap_from(std::env::var(TAP_ENV).ok().as_deref());
    topology
        .set_tap(tap.as_deref())
        .with_context(|| format!("{TAP_ENV}={}", tap.as_deref().unwrap_or_default()))?;
    let mut service = service_from(
        std::env::var(SERVICE_ENV).ok().as_deref(),
        std::env::var(SERVICE_SCOPES_ENV).ok().as_deref(),
        std::env::var(SERVICE_NICKS_ENV).ok().as_deref(),
    )?;
    if let Some(grant) = service.as_mut() {
        service_extras(
            grant,
            std::env::var(SERVICE_UMODES_ENV).ok().as_deref(),
            std::env::var(SERVICE_OPER_CLASS_ENV).ok().as_deref(),
        )?;
        service_max_pseudo_users(
            grant,
            std::env::var(SERVICE_MAX_PSEUDO_USERS_ENV).ok().as_deref(),
        )?;
    }
    let checks = match service.as_ref() {
        Some(grant) => service_checks(grant, std::env::var(SERVICE_CHECKS_ENV).ok().as_deref())?,
        None => Vec::new(),
    };
    topology.set_service(service).context(SERVICE_ENV)?;
    let gateways = gateways_from(std::env::var(GATEWAY_ENV).ok().as_deref())?;
    if gateways > 0 {
        // A password per run (the link is plaintext on the Docker network; never printed).
        let password = hex::encode(&ircu3_harness::netconfig::random_admin_secret()?[..8]);
        let mut setup = GatewaySetup::services(gateways, &password);
        setup.p10.network_features =
            p10_features_from(std::env::var(P10_FEATURES_ENV).ok().as_deref())?;
        topology.set_gateways(Some(setup)).context(GATEWAY_ENV)?;
    }
    let sasl_p10 = sasl_p10_from(std::env::var(SASL_ENV).ok().as_deref())?;
    if sasl_p10 && gateways == 0 {
        bail!("{SASL_ENV}=p10 needs a gateway ({GATEWAY_ENV}=1)");
    }
    topology.set_sasl_p10(sasl_p10);
    topology
        .set_service_checks(checks)
        .context(SERVICE_CHECKS_ENV)?;
    let files = service_member::files_dir(&artifacts_dir_from(
        std::env::var(ARTIFACTS_ENV).ok().as_deref(),
    ));
    let settings = UiSettings::from_env()?;
    // Bound before any container starts, so a busy port fails fast.
    let ui = admin_ui::bind_from_env().await?;
    let mut net = DockerBackend::new()?;
    eprintln!(
        "starting {} nodes from image {} (run {})...",
        topology.members().len(),
        net.image(),
        net.run_id()
    );
    // Ctrl-C at any point (also while starting) stops the run and still tears down.
    let result = tokio::select! {
        r = run(&mut net, &topology, ui, &settings, target, &files) => r,
        r = tokio::signal::ctrl_c() => r.context("waiting for Ctrl-C"),
    };
    eprintln!("tearing down...");
    let teardown = net.teardown().await;
    if topology.service().is_some()
        && let Err(e) = service_member::remove_info(&files)
    {
        eprintln!("{e:#}");
    }
    if topology.gateway_setup().is_some() {
        gateway_link::remove(&gateway_link::dir(&files));
    }
    result?;
    teardown
}

async fn run(
    net: &mut DockerBackend,
    topology: &Topology,
    ui: tokio::net::TcpListener,
    settings: &UiSettings,
    target: u16,
    files: &std::path::Path,
) -> anyhow::Result<()> {
    net.start(topology, BTreeMap::new())
        .await
        .context("start")?;
    // The idle tap is not started: nothing waits for it.
    let booted: Vec<String> = net
        .nodes()
        .into_iter()
        .filter(|n| topology.starts_at_boot(n))
        .collect();
    // Rules activation needs every member to advertise the version, the idle tap included: start
    // it until the network is ready, then stop it again so `just s2s-tap` can show
    // a fresh join from its first line.
    let mut activation: Vec<String> = booted.clone();
    if topology.tap().is_some() {
        net.restart(TAP_NAME, Default::default())
            .await
            .context("starting the tap for rules activation")?;
        activation.push(TAP_NAME.to_string());
    }
    for node in &activation {
        net.wait_ready(node, READY_TIMEOUT).await?;
    }
    wait_rules(net, &activation, target).await?;
    if topology.tap().is_some() {
        net.kill(TAP_NAME)
            .await
            .context("stopping the tap after rules activation")?;
    }
    let ui_addr = ui.local_addr().context("admin UI address")?;
    let ui_url = format!("http://{ui_addr}");
    // Config 1 carries the service member's grant and the gateways' `[p10]` table.
    let signed = if topology.service().is_some() || topology.gateway_setup().is_some() {
        Some(
            propose_config(net, topology, &booted)
                .await
                .context("proposing the signed network config")?,
        )
    } else {
        None
    };
    let service = match (topology.service(), &signed) {
        (Some(_), Some(signed)) => Some(
            setup_service(net, topology, &booted, target, &ui_url, files, signed)
                .await
                .context("setting up the service member")?,
        ),
        _ => None,
    };
    let gateway_env = match (topology.gateway_setup(), &signed) {
        (Some(setup), Some(signed)) => {
            let cluster = net.cluster().context("cluster not started")?;
            Some(gateway_link::write(
                &gateway_link::dir(files),
                &ircu3_harness::docker::network_name(cluster.run_id()),
                setup,
                cluster.network_toml(),
                signed,
                net.network_admin()?.secret(),
            )?)
        }
        _ => None,
    };

    let cluster = net.cluster().context("cluster not started")?;
    println!();
    println!("ircu3 test network is up ({} nodes).", booted.len());
    println!();
    println!(
        "{:<8} {:<22} {:<22}",
        "node", "TLS (6697)", "plaintext (6667)"
    );
    for node in booted.iter().filter(|n| !topology.is_gateway(n)) {
        let tls = cluster.client_addr(node, true).await?;
        let plain = cluster.client_addr(node, false).await?;
        println!("{node:<8} {tls:<22} {plain:<22}");
    }
    println!();
    if topology.sasl_p10() {
        println!(
            "SASL: relayed to the P10 services through the gateway ([sasl] backend = \"p10\"); offered while they \
             announce sasl.server and sasl.mechanisms on the P10 network."
        );
    } else {
        println!(
            "SASL PLAIN accounts (account / password; the cluster's policyd checks them, authzid required):"
        );
        for (name, password) in TEST_ACCOUNTS {
            println!("  {name} / {password}");
        }
        println!(
            "  dave / dave-secret <TOTP code> (base32 secret {})",
            ircu3_harness::policyd::TEST_TOTP_SECRET
        );
        println!("  eve / eve-secret (suspended: always denied)");
    }
    if let Some(url) = cluster.policyd_control_url().await? {
        println!("policyd test control: {url}/_requests, POST {url}/_script");
    }
    println!();
    let (oper, oper_password) = TEST_OPER;
    println!(
        "Operator ([[oper]] on every node, any host, class {TEST_OPER_CLASS}; connect/exit notices on):"
    );
    println!("  /OPER {oper} {oper_password}");
    println!(
        "  then /MODE <nick> +s +1851392 adds client connects/exits (here and elsewhere), nick changes and mesh events"
    );
    println!();
    println!("TLS uses a self-signed certificate: disable verification in your client, e.g.");
    println!("  irssi:   /connect -tls -notls_verify <host> <port>");
    println!("  weechat: /server add ircu3 <host>/<port> -tls -tls_verify=off");
    println!();
    println!(
        "Admin UI (ircu3-admin, {}): {ui_url}/",
        if settings.read_only {
            "read-only"
        } else {
            "read-write"
        }
    );
    println!(
        "  the mesh as {} hears it ({}=<node>; {}=rw allows changes)",
        settings.node,
        admin_ui::NODE_ENV,
        admin_ui::ADMIN_ENV
    );
    if settings.compare {
        println!(
            "  {}=all: every node is also polled directly (Diagnostics page)",
            admin_ui::MODE_ENV
        );
    }
    for (name, url) in &settings.extra {
        println!("  extra node {name} at {url}");
    }
    println!();
    match topology.tap() {
        Some(hub) => {
            println!(
                "S2S tap: member {TAP_NAME} (no votes, linked to {hub}) is configured but idle;"
            );
            println!(
                "  run `just s2s-tap` to connect it and watch the handshake (Ctrl-C stops it)."
            );
        }
        None => println!("S2S tap: none (start with {TAP_ENV}=<hub> to add one)."),
    }
    println!(
        "  trace any node:  just s2s-tap <node>   (e.g. just s2s-tap hub1; --reconnect, --filter <kind>)"
    );
    println!();
    match &service {
        Some(info) => print_service(info, files),
        None => println!("Service member: none (start with {SERVICE_ENV}=<name> to add one)."),
    }
    println!();
    match (topology.gateway_setup(), &gateway_env) {
        (Some(setup), Some(env)) => {
            println!(
                "P10 gateways: {} (role gateway, no votes, linked to every hub; {} carries the link, [p10] name {} numeric {})",
                topology.gateway_members().join(", "),
                setup.p10.gateway,
                setup.p10.name,
                setup.p10.numeric.0
            );
            println!(
                "  [p10] network_features {}: pair with a GNUWorld built with GNUWORLD_NEW_IRCU_FEATURES={} ({P10_FEATURES_ENV})",
                setup.p10.network_features,
                u8::from(setup.p10.network_features)
            );
            for gw in topology.gateway_members() {
                let port = setup.link.port;
                println!(
                    "  {gw}: p10_listen {gw}:{port} on the Docker network, {} from the host",
                    cluster.p10_addr(&gw, port).await?
                );
            }
            println!(
                "  accepts {} (plaintext, password in {}), SASL backend {}",
                setup.link.name,
                env.display(),
                if topology.sasl_p10() { "p10" } else { "policy" }
            );
            println!(
                "  link GNUWorld: cd contrib/gnuworld-link && ./scripts/harness-link.sh up {}",
                env.display()
            );
        }
        _ => println!("P10 gateway: none (start with {GATEWAY_ENV}=1 to add one)."),
    }
    println!();
    println!("Faults (fault control at {ui_url}/_fault; or just irc-fault ...):");
    println!(
        "  curl -X POST {ui_url}/_fault/partition -H 'content-type: application/json' -d '{{\"groups\":[[\"hub1\"],[\"hub2\",\"hub3\"]]}}'"
    );
    println!("  curl -X POST {ui_url}/_fault/heal");
    println!(
        "  curl -X POST {ui_url}/_fault/delay -H 'content-type: application/json' -d '{{\"node\":\"hub1\",\"ms\":200}}'   (ms 0 clears)"
    );
    println!();
    println!("Press Ctrl-C to stop and remove the containers.");
    // A node that is not running (yet) has no admin URL: the UI shows the hub as not answering until it has one.
    let hub_url = match admin_ui::admin_url(cluster, &settings.extra, &settings.node).await {
        Ok(url) => url,
        Err(e) => {
            eprintln!(
                "admin UI: {} ({}) has no admin API yet: {e:#}",
                settings.node,
                admin_ui::NODE_ENV
            );
            admin_ui::NO_ADMIN_URL.to_string()
        }
    };
    let app = admin_ui::app(&hub_url, settings.read_only)?;
    let (fault_tx, fault_rx) = tokio::sync::mpsc::channel(8);
    let router = app.router().merge(fault_control::router(fault_tx));
    tokio::spawn(admin_ui::serve(ui, router));
    let external = topology.service().map(|g| g.member.clone());
    // Polls and applies faults until `main`'s Ctrl-C branch wins the select.
    tokio::select! {
        r = admin_ui::follow_cluster(cluster, settings, &app) => r,
        r = fault_control::serve(cluster, &booted, external.as_deref(), fault_rx) => r,
    }
}

/// How long the hubs may refuse the signed config with the service's grant (e.g. while settling after start).
const PROPOSE_TIMEOUT: Duration = Duration::from_secs(60);

/// Signs config 1 (the initial members and the service member, with its grant and the gateways' `[p10]` table),
/// proposes it until a hub takes it, and waits until every node applied it.
async fn propose_config(
    net: &mut DockerBackend,
    topology: &Topology,
    booted: &[String],
) -> anyhow::Result<SignedNetConfig> {
    let admin = net.network_admin()?;
    let mut members: Vec<String> = topology
        .initial_members()
        .into_iter()
        .map(|m| m.name)
        .collect();
    if let Some(grant) = topology.service() {
        members.push(grant.member.clone());
    }
    let signed = admin.signed(&members, 1)?;
    let hub = booted
        .iter()
        .find(|n| n.starts_with("hub"))
        .context("no hub")?
        .clone();
    let deadline = tokio::time::Instant::now() + PROPOSE_TIMEOUT;
    loop {
        match net.propose_network_config(&hub, signed.clone()).await? {
            InjectResult::Confirmed { .. } | InjectResult::Unconfirmed { .. } => break,
            InjectResult::Refused { reason } if tokio::time::Instant::now() < deadline => {
                eprintln!("signed network config refused ({reason}), retrying");
                tokio::time::sleep(Duration::from_millis(500)).await;
            }
            InjectResult::Refused { reason } => {
                bail!("signed network config refused: {reason}")
            }
        }
    }
    for node in booted {
        loop {
            let applied = net
                .state(node)
                .await?
                .state
                .network
                .as_ref()
                .is_some_and(|c| c.version >= signed.config.version);
            if applied {
                break;
            }
            if tokio::time::Instant::now() >= deadline {
                bail!("{node} did not apply the signed network config");
            }
            tokio::time::sleep(Duration::from_millis(200)).await;
        }
    }
    Ok(signed)
}

/// Writes the service member's files to `files`: its certificate and key, the network, `signed` (config 1, already
/// applied) and a `service.toml`.
async fn setup_service(
    net: &mut DockerBackend,
    topology: &Topology,
    booted: &[String],
    target: u16,
    ui_url: &str,
    files: &std::path::Path,
    signed: &SignedNetConfig,
) -> anyhow::Result<ServiceInfo> {
    let grant = topology.service().context("no service member")?;
    let admin = net.network_admin()?;

    let cluster = net.cluster().context("cluster not started")?;
    let cert = cluster
        .service_cert()
        .context("no certificate for the service member")?;
    let port_base = port_base_from(std::env::var(PORT_BASE_ENV).ok().as_deref())?;
    let hubs = hub_mesh_addresses(topology, cluster.host_ip(), port_base);
    let mut nodes = BTreeMap::new();
    for node in booted {
        nodes.insert(
            node.clone(),
            NodeAddrs {
                tls: cluster.client_addr(node, true).await?,
                plain: cluster.client_addr(node, false).await?,
                admin: cluster.admin_url(node).await?,
            },
        );
    }
    let max_rules = (target != RULES_VERSION)
        .then_some((target, target > ircu3_core::rules::SUPPORTED_MAX_RULES));
    service_member::write_files(
        files,
        &ServiceSetup {
            run_id: cluster.run_id(),
            name: &grant.member,
            id: SERVICE_ID,
            cert,
            network_toml: cluster.network_toml(),
            signed,
            admin_secret: admin.secret(),
            hubs: &hubs,
            max_rules,
            nodes,
            ui_url: ui_url.to_string(),
        },
    )
}

fn print_service(info: &ServiceInfo, files: &std::path::Path) {
    println!(
        "Service member {} (id {}, role service, no votes, linked to every hub; not started: run it yourself):",
        info.name, info.id
    );
    println!(
        "  grant: scopes {} nicks {}",
        info.scopes.join(","),
        info.nicks.join(",")
    );
    println!("  hub mesh addresses (TLS names: the hub names):");
    for (hub, address) in &info.hubs {
        println!("    {hub:<6} {address}");
    }
    println!("  files in {}:", files.display());
    println!(
        "    cert / key:     {} / {}",
        info.cert.display(),
        info.key.display()
    );
    println!(
        "    network.toml:   {} (what the service starts with; the certificates are pinned there)",
        info.network_toml.display()
    );
    println!(
        "    signed config:  {} (version {}, with the grant; already applied)",
        info.signed_config.display(),
        info.config_version
    );
    println!(
        "    admin key:      {} (ircd network sign --key; public {})",
        info.admin_key.display(),
        info.admin_public_key
    );
    println!("    service.toml:   {}", info.service_toml.display());
    println!(
        "    all of it:      {}",
        files.join(service_member::SERVICE_JSON).display()
    );
    println!(
        "  e.g. cargo run -p ircu3-service --example echo -- {}",
        info.service_toml.display()
    );
}

async fn wait_rules(net: &mut DockerBackend, nodes: &[String], target: u16) -> anyhow::Result<()> {
    let deadline = tokio::time::Instant::now() + READY_TIMEOUT;
    loop {
        let mut behind = Vec::new();
        for node in nodes {
            let s = net.state(node).await?;
            if s.rules_version < target {
                behind.push(format!("{node} v{}", s.rules_version));
            }
        }
        if behind.is_empty() {
            return Ok(());
        }
        if tokio::time::Instant::now() >= deadline {
            bail!(
                "rules v{target} not active after {READY_TIMEOUT:?}: {}",
                behind.join(", ")
            );
        }
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
}
