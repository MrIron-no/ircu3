//! `just s2s-tap [node]`: shows one node's mesh trace in the running `just irc-up` network. See
//! [`ircu3_harness::s2s_tap::USAGE`].
//!
//! The tap (no node given): finds its container `ircu3-<run>-tap` (created idle by `irc-up`),
//! starts it and streams `docker logs -f --since <its start>` (the trace is on its stderr), so
//! the whole join is shown from its first line; Ctrl-C stops the container again. A tap that is
//! already running is followed from now on and left running.
//!
//! Any other node: switches tracing on through the node's admin endpoint, streams
//! `docker logs -f` from now on and, with `--reconnect`, drops the node's links once following
//! so that they handshake again. On Ctrl-C (or when the container stops) the node's previous
//! trace settings are restored.

#![allow(clippy::disallowed_types, clippy::disallowed_methods)]

use std::io::{IsTerminal, Write};
use std::process::Stdio;
use std::time::Duration;

use anyhow::{Context, bail};
use ircu3_harness::s2s_tap::{
    BEACON_SUMMARY_SECS, BeaconTally, DEFAULT_NODE, Reconnect, TapArgs, USAGE, admin_url_from_port,
    docker_logs_args, docker_ps_args, parse_line, pick_container, render_json, render_pretty,
};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;

/// Wait before `--reconnect` drops the links, so that `docker logs` follows already.
const RECONNECT_DELAY: Duration = Duration::from_millis(500);

#[tokio::main]
async fn main() -> anyhow::Result<()> {
    let argv: Vec<String> = std::env::args().skip(1).collect();
    let Some(args) = TapArgs::parse(&argv).context(USAGE)? else {
        println!("{USAGE}");
        return Ok(());
    };
    let container = find_container(&args.node).await?;
    if args.beacons_hidden() {
        eprintln!(
            "(beacons hidden; --all to show; a summary every {BEACON_SUMMARY_SECS} s instead)"
        );
    }
    if args.is_tap() {
        run_tap(&container, &args).await
    } else {
        run_node(&container, &args).await
    }
}

/// Starts the idle tap and shows its trace from its first line; stops it on Ctrl-C.
async fn run_tap(container: &str, args: &TapArgs) -> anyhow::Result<()> {
    let running = docker(&["inspect", "-f", "{{.State.Running}}", container]).await?;
    if running.trim() == "true" {
        eprintln!(
            "{container} is already running (another viewer?): following it from now on, \
             leaving it running (stop it to watch a fresh join)"
        );
        return until_ctrl_c(follow(container, args, None)).await;
    }
    docker(&["start", container]).await?;
    let started = docker(&["inspect", "-f", "{{.State.StartedAt}}", container]).await?;
    let started = started.trim().to_string();
    eprintln!("started {container}: its join from the first line, then live (Ctrl-C stops it)");
    let result = until_ctrl_c(follow(container, args, Some(&started))).await;
    eprintln!("stopping {container}...");
    if let Err(e) = docker(&["stop", container]).await {
        eprintln!("could not stop {container}: {e:#}");
    }
    result
}

/// Traces a running node through its admin endpoint until Ctrl-C, then restores its settings.
async fn run_node(container: &str, args: &TapArgs) -> anyhow::Result<()> {
    let url = admin_url(container).await?;
    let before = trace_settings(&url, None).await?;
    trace_settings(&url, Some(json!({"frames": true, "full": args.full}))).await?;
    eprintln!("following the mesh trace of {container} (Ctrl-C stops)");
    let reconnect = args.reconnect.clone().map(|r| {
        let url = url.clone();
        tokio::spawn(async move {
            tokio::time::sleep(RECONNECT_DELAY).await;
            match drop_links(&url, &r).await {
                Ok(dropped) => eprintln!("reconnect: dropped {dropped}"),
                Err(e) => eprintln!("reconnect failed: {e:#}"),
            }
        })
    });
    let result = until_ctrl_c(follow(container, args, None)).await;
    if let Some(task) = reconnect {
        task.abort();
    }
    let restore = json!({"frames": before["frames"], "full": before["full"]});
    if let Err(e) = trace_settings(&url, Some(restore)).await {
        eprintln!("could not restore the trace settings of {container}: {e:#}");
    }
    result
}

/// Runs `fut` until it ends or Ctrl-C.
async fn until_ctrl_c(fut: impl Future<Output = anyhow::Result<()>>) -> anyhow::Result<()> {
    tokio::select! {
        r = fut => r,
        r = tokio::signal::ctrl_c() => r.context("waiting for Ctrl-C"),
    }
}

/// The container of `node`, most recent run first (the tap's may be stopped).
async fn find_container(node: &str) -> anyhow::Result<String> {
    let ps = docker(&docker_ps_args(node)).await?;
    match pick_container(&ps, node) {
        Some(c) => Ok(c),
        None if node == DEFAULT_NODE => {
            bail!("no container ircu3-<run>-{node}: is `just irc-up` running with IRCU3_TAP=<hub>?")
        }
        None => bail!("no running container ircu3-<run>-{node}: is `just irc-up` running?"),
    }
}

/// The admin API base URL of `container` (its published 8080).
async fn admin_url(container: &str) -> anyhow::Result<String> {
    let out = docker(&["port", container, "8080/tcp"]).await?;
    admin_url_from_port(&out)
        .with_context(|| format!("{container}: admin port 8080 is not published ({out:?})"))
}

/// Sends `req` to `url`; returns the JSON answer.
async fn admin_call(url: &str, req: reqwest::RequestBuilder) -> anyhow::Result<Value> {
    let resp = req.send().await.with_context(|| url.to_string())?;
    let status = resp.status();
    let text = resp.text().await.with_context(|| url.to_string())?;
    if status == reqwest::StatusCode::NOT_FOUND {
        bail!("{url}: 404: the image has no test-control endpoints (`just docker-build`)");
    }
    if !status.is_success() {
        bail!("{url}: {status}: {text}");
    }
    serde_json::from_str(&text).with_context(|| format!("{url}: not JSON: {text}"))
}

/// `GET /trace` (`body` none) or `POST /trace` with `body`; returns the settings answered.
async fn trace_settings(base: &str, body: Option<Value>) -> anyhow::Result<Value> {
    let client = ircu3_harness::admin_auth::admin_client(reqwest::Client::builder())?;
    let url = format!("{base}/trace");
    let req = match &body {
        None => client.get(&url),
        Some(b) => client.post(&url).json(b),
    };
    admin_call(&url, req).await
}

/// `POST /links/drop`; returns the links dropped, readably.
async fn drop_links(base: &str, which: &Reconnect) -> anyhow::Result<String> {
    let url = format!("{base}/links/drop");
    let req = ircu3_harness::admin_auth::admin_client(reqwest::Client::builder())?
        .post(&url)
        .json(&which.body());
    let answer = admin_call(&url, req).await?;
    let dropped: Vec<String> = answer["dropped"]
        .as_array()
        .map(|links| {
            links
                .iter()
                .map(|l| format!("#{} ({})", l["link"], l["peer"].as_str().unwrap_or("?")))
                .collect()
        })
        .unwrap_or_default();
    Ok(if dropped.is_empty() {
        "no links (none up?)".to_string()
    } else {
        dropped.join(", ")
    })
}

/// Streams the container's log (from `since`, else from now on) and prints its trace lines
/// until it ends; hidden beacons are summarised every [`BEACON_SUMMARY_SECS`].
async fn follow(container: &str, args: &TapArgs, since: Option<&str>) -> anyhow::Result<()> {
    let mut child = Command::new("docker")
        .args(docker_logs_args(container, since))
        .stdin(Stdio::null())
        .stdout(Stdio::null())
        .stderr(Stdio::piped())
        .kill_on_drop(true)
        .spawn()
        .context("running docker logs")?;
    let stderr = child.stderr.take().context("docker logs stderr")?;
    let mut lines = BufReader::new(stderr).lines();
    let colour =
        !args.json && std::io::stdout().is_terminal() && std::env::var_os("NO_COLOR").is_none();
    let mut out = std::io::stdout().lock();
    let mut beacons = BeaconTally::default();
    let period = Duration::from_secs(BEACON_SUMMARY_SECS);
    let mut summary = tokio::time::interval_at(tokio::time::Instant::now() + period, period);
    loop {
        let line = tokio::select! {
            line = lines.next_line() => line.context("reading docker logs")?,
            _ = summary.tick() => {
                if let Some(s) = beacons.take_summary() {
                    // JSON output stays one object per line.
                    if args.json {
                        eprintln!("{s}");
                    } else if writeln!(out, "{s}").is_err() {
                        return Ok(());
                    }
                }
                continue;
            }
        };
        let Some(line) = line else {
            break;
        };
        let Some(l) = parse_line(&line) else {
            continue;
        };
        if !args.shows(&l.kind) {
            if args.beacons_hidden() {
                beacons.record(&l);
            }
            continue;
        }
        let text = if args.json {
            render_json(&l)
        } else {
            render_pretty(&l, colour)
        };
        if writeln!(out, "{text}").is_err() {
            // Stdout closed (e.g. piped into `head`).
            return Ok(());
        }
    }
    let status = child.wait().await.context("waiting for docker logs")?;
    if !status.success() {
        bail!("docker logs {container} ended with {status}");
    }
    eprintln!("{container} stopped");
    Ok(())
}

/// Runs `docker <args>`; returns stdout, failing with stderr if it fails.
async fn docker(args: &[&str]) -> anyhow::Result<String> {
    let out = Command::new("docker")
        .args(args)
        .output()
        .await
        .with_context(|| format!("running docker {}", args.join(" ")))?;
    if !out.status.success() {
        bail!(
            "docker {} failed: {}",
            args.join(" "),
            String::from_utf8_lossy(&out.stderr).trim()
        );
    }
    Ok(String::from_utf8_lossy(&out.stdout).into_owned())
}
