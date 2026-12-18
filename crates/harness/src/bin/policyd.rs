//! `policyd --config policyd.toml`: the fake policy service of test networks (`ircu3_harness::policyd`).

use anyhow::Context;
use ircu3_harness::policyd::{PolicydConfig, start};

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let mut args = std::env::args().skip(1);
    let path = match (args.next().as_deref(), args.next()) {
        (Some("--config"), Some(path)) => path,
        _ => anyhow::bail!("usage: policyd --config <policyd.toml>"),
    };
    let text = std::fs::read_to_string(&path).with_context(|| format!("reading {path}"))?;
    let cfg: PolicydConfig = toml::from_str(&text).with_context(|| format!("parsing {path}"))?;
    let p = start(&cfg).await?;
    println!(
        "policyd: listening on {} (mutual TLS, {} pinned callers, {} accounts), control {:?}",
        p.addr,
        cfg.pins.len(),
        cfg.account.len(),
        p.control
    );
    // PID 1 of its container: SIGTERM (docker stop) ends it as SIGINT does.
    let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate())
        .context("SIGTERM handler")?;
    tokio::select! {
        r = tokio::signal::ctrl_c() => r.context("waiting for a signal")?,
        _ = term.recv() => {}
    }
    Ok(())
}
