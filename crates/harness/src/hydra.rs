//! Hydra demo and test support (hydra.md).
//!
//! - [`topology`]: 3 hubs and 3 leaves (each leaf on two hubs)
//!   (`Topology::set_unreleased_rules`); the primary's leaf is [`PRIMARY_LEAF`], the standby's
//!   [`STANDBY_LEAF`], an observer sits on [`OBSERVER_LEAF`]. Cutting off the primary's leaf leaves the
//!   three hubs on the standby's side: a leaf failure (hydra.md "Owner-uplink domain"), so that side promotes.
//! - [`start`]: starts a topology, waits for links and readiness and applies a signed network config
//!   (Hydra needs one: without it a registration starts no session, `NOT_ELIGIBLE`).
//! - [`PyClient`]: `contrib/hydra-client/hydra_client.py` as a child process, its output collected.
//! - [`run_demo`]: the demo script shared by `just hydra-demo` and the `hydra_python_client` scenario:
//!   the Python client (primary on leaf1, standby on leaf2) chats while an observer on leaf3 watches;
//!   after a warm-up the primary is cut off ([`Mode::Split`]), killed ([`Mode::Kill`]) or handed off
//!   ([`Mode::Handoff`]), or the client drops every connection and resumes on the standby's server
//!   ([`Mode::Resume`], resume.md); then the fault heals and the client re-attaches. [`DemoReport::failures`] lists
//!   what went wrong: the observer saw a QUIT or JOIN of the Hydra user, the client stopped chatting in a
//!   phase, no promotion, no re-attach, the client lost its session, or the network did not converge.
//!
//! The Python client needs real sockets: [`run_demo`] runs on backends with [`Network::irc_addr`]
//! (Docker), and on Docker only with a published client port that stays put across a restart for
//! [`Mode::Kill`] (`IRCU3_PORT_BASE`).

use std::collections::BTreeMap;
use std::path::PathBuf;
use std::process::Stdio;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use anyhow::{Context, bail, ensure};
use ircu3_irc::line::{IrcLine, parse};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::process::{Child, ChildStdin, Command};

use crate::irc_client::{ClientId, IrcConnectOpts};
use crate::netconfig::propose_members;
use crate::network::{InjectResult, Network, NodeState};
use crate::topology::{TEST_ACCOUNTS, Topology};

/// The channel the demo chats in.
pub const CHANNEL: &str = "#hydra";
/// Where the Hydra session's primary starts.
pub const PRIMARY_LEAF: &str = "leaf1";
/// Where its standby attaches.
pub const STANDBY_LEAF: &str = "leaf2";
/// Where the observer watches from (on the side that keeps the session).
pub const OBSERVER_LEAF: &str = "leaf3";
/// The Hydra user's nick and SASL account.
pub const HYDRA_NICK: &str = "alice";
/// The observer's nick and SASL account.
pub const OBSERVER_NICK: &str = "bob";

/// Poll interval of the waits here (backend time).
const POLL_MS: u64 = 100;

/// Password of test account `name`.
pub fn password(name: &str) -> anyhow::Result<&'static str> {
    TEST_ACCOUNTS
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, p)| *p)
        .with_context(|| format!("{name} is not a test account"))
}

/// 3 hubs and 3 leaves on 2 hubs each (leaf1: hub1+hub2, leaf2: hub2+hub3, leaf3: hub3+hub1).
/// Session resumption (resume.md) is on, for TLS connections only (its default policy): the Python client connects
/// with TLS and negotiates it; the harness's plaintext test clients do not see it.
pub fn topology() -> Topology {
    let mut t = Topology::custom(3, 3, 2).expect("the hydra topology is valid");
    t.set_resume(Some(crate::topology::ResumeSection {
        tls_only: true,
        ..crate::topology::ResumeSection::test()
    }));
    t
}

/// Polls every node of `nodes` until `check` holds on each (backend time); `Err` after `timeout` with what
/// the last poll saw.
pub async fn wait_all(
    net: &mut dyn Network,
    nodes: &[String],
    what: &str,
    timeout: Duration,
    check: impl Fn(&str, &NodeState) -> bool,
) -> anyhow::Result<()> {
    let budget = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
    let mut waited = 0;
    loop {
        let mut behind = Vec::new();
        for node in nodes {
            match net.state(node).await {
                Ok(s) if check(node, &s) => {}
                Ok(s) => behind.push(format!(
                    "{node} (ready {}, rules v{}, links up {}, config {:?})",
                    s.ready,
                    s.rules_version,
                    s.links.iter().filter(|l| l.established).count(),
                    s.state.network.as_ref().map(|c| c.version)
                )),
                Err(e) => behind.push(format!("{node}: {e:#}")),
            }
        }
        if behind.is_empty() {
            return Ok(());
        }
        ensure!(
            waited < budget,
            "not {what} after {timeout:?}: {}",
            behind.join(", ")
        );
        net.sleep(POLL_MS).await?;
        waited += POLL_MS;
    }
}

/// Every booted member's configured link count.
fn degrees(topology: &Topology) -> BTreeMap<String, usize> {
    let mut out: BTreeMap<String, usize> = topology
        .initial_members()
        .into_iter()
        .filter(|m| topology.starts_at_boot(&m.name))
        .map(|m| (m.name, 0))
        .collect();
    for (a, b) in topology.initial_links() {
        if out.contains_key(&a) && out.contains_key(&b) {
            *out.entry(a).or_default() += 1;
            *out.entry(b).or_default() += 1;
        }
    }
    out
}

/// Waits until every node is ready with all its links and holds a signed network config (version 1,
/// every member), proposing it on hub1 until a node takes it.
pub async fn prepare(
    net: &mut dyn Network,
    topology: &Topology,
    timeout: Duration,
) -> anyhow::Result<()> {
    let want = degrees(topology);
    let nodes: Vec<String> = want.keys().cloned().collect();
    wait_all(net, &nodes, "ready and linked", timeout, |n, s| {
        s.ready && s.links.iter().filter(|l| l.established).count() >= want[n]
    })
    .await?;
    let members: Vec<String> = topology
        .initial_members()
        .into_iter()
        .map(|m| m.name)
        .collect();
    let budget = u64::try_from(timeout.as_millis()).unwrap_or(u64::MAX);
    let mut waited = 0;
    loop {
        match propose_members(net, "hub1", &members, 1).await? {
            InjectResult::Confirmed { .. } | InjectResult::Unconfirmed { .. } => break,
            InjectResult::Refused { reason } if waited < budget => {
                // A node still settling answers "not ready" or "no majority".
                let _ = reason;
                net.sleep(POLL_MS).await?;
                waited += POLL_MS;
            }
            InjectResult::Refused { reason } => bail!("network config refused: {reason}"),
        }
    }
    wait_all(
        net,
        &nodes,
        "holding the network config",
        timeout,
        |_, s| s.state.network.is_some(),
    )
    .await
}

/// [`Network::start`] of `topology` (no per-node overrides), then [`prepare`].
pub async fn start(
    net: &mut dyn Network,
    topology: &Topology,
    timeout: Duration,
) -> anyhow::Result<()> {
    net.start(topology, BTreeMap::new())
        .await
        .context("start")?;
    prepare(net, topology, timeout).await
}

// ---------------------------------------------------------------------------------------------
// The Python client
// ---------------------------------------------------------------------------------------------

/// `contrib/hydra-client/hydra_client.py` of this checkout.
pub fn script_path() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../contrib/hydra-client/hydra_client.py")
}

/// `python3 --version`, or `None` when no `python3` runs here.
pub fn python3_version() -> Option<String> {
    let out = std::process::Command::new("python3")
        .arg("--version")
        .output()
        .ok()?;
    out.status.success().then(|| {
        let text = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if text.is_empty() {
            String::from_utf8_lossy(&out.stderr).trim().to_string()
        } else {
            text
        }
    })
}

/// The Python demo client as a child process. Its stdout and stderr (`stderr: ` prefixed) are collected line by
/// line and, with `echo`, printed as they arrive. Killed when dropped.
pub struct PyClient {
    child: Child,
    stdin: Option<ChildStdin>,
    lines: Arc<Mutex<Vec<String>>>,
}

impl PyClient {
    /// Starts `python3 -u hydra_client.py <args>`.
    pub fn spawn(args: &[String], echo: Option<&str>) -> anyhow::Result<Self> {
        let mut child = Command::new("python3")
            .arg("-u")
            .arg(script_path())
            .args(args)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .kill_on_drop(true)
            .spawn()
            .context("starting python3 hydra_client.py")?;
        let lines = Arc::new(Mutex::new(Vec::new()));
        let stdout = child.stdout.take().context("client stdout")?;
        let stderr = child.stderr.take().context("client stderr")?;
        let echo = echo.map(str::to_string);
        for (stream, tag) in [
            (
                Box::new(stdout) as Box<dyn tokio::io::AsyncRead + Send + Unpin>,
                "",
            ),
            (Box::new(stderr), "stderr: "),
        ] {
            let lines = lines.clone();
            let echo = echo.clone();
            tokio::spawn(async move {
                let mut rd = BufReader::new(stream).lines();
                while let Ok(Some(line)) = rd.next_line().await {
                    let line = format!("{tag}{line}");
                    if let Some(prefix) = &echo {
                        println!("{prefix}{line}");
                    }
                    lock(&lines).push(line);
                }
            });
        }
        let stdin = child.stdin.take();
        Ok(Self {
            child,
            stdin,
            lines,
        })
    }

    /// Every line so far.
    pub fn lines(&self) -> Vec<String> {
        lock(&self.lines).clone()
    }

    /// Writes `line` to the client's stdin (a command such as `/handoff`, or text to say).
    pub async fn send(&mut self, line: &str) -> anyhow::Result<()> {
        let stdin = self.stdin.as_mut().context("client stdin closed")?;
        stdin
            .write_all(format!("{line}\n").as_bytes())
            .await
            .context("writing to the client")?;
        stdin.flush().await.context("writing to the client")
    }

    /// Whether the client exited (and how).
    pub fn exited(&mut self) -> Option<std::process::ExitStatus> {
        self.child.try_wait().ok().flatten()
    }

    /// Waits (real time) until an output line from index `from` on satisfies `pred`; returns its index and text.
    /// `Err` on timeout or when the client exits first, with its output.
    pub async fn wait_line(
        &mut self,
        from: usize,
        what: &str,
        timeout: Duration,
        pred: impl Fn(&str) -> bool,
    ) -> anyhow::Result<(usize, String)> {
        let deadline = Instant::now() + timeout;
        loop {
            let hit = lock(&self.lines)
                .iter()
                .enumerate()
                .skip(from)
                .find(|(_, l)| pred(l))
                .map(|(i, l)| (i, l.clone()));
            if let Some(hit) = hit {
                return Ok(hit);
            }
            if let Some(status) = self.exited() {
                // Let the readers catch the last lines.
                tokio::time::sleep(Duration::from_millis(200)).await;
                bail!(
                    "client exited ({status}) before {what}; output:\n{}",
                    self.lines().join("\n")
                );
            }
            if Instant::now() >= deadline {
                bail!(
                    "no {what} within {timeout:?}; client output:\n{}",
                    self.lines().join("\n")
                );
            }
            tokio::time::sleep(Duration::from_millis(POLL_MS)).await;
        }
    }

    /// Sends `/quit`, closes stdin and waits up to `timeout` for the exit (killing it after); returns the exit
    /// code (`None`: killed or by signal).
    pub async fn finish(&mut self, timeout: Duration) -> anyhow::Result<Option<i32>> {
        let _ = self.send("/quit").await;
        self.stdin = None;
        let status = match tokio::time::timeout(timeout, self.child.wait()).await {
            Ok(s) => s.context("waiting for the client")?,
            Err(_) => {
                self.child.kill().await.ok();
                return Ok(None);
            }
        };
        tokio::time::sleep(Duration::from_millis(200)).await;
        Ok(status.code())
    }
}

fn lock<T>(m: &Mutex<T>) -> std::sync::MutexGuard<'_, T> {
    m.lock().unwrap_or_else(|p| p.into_inner())
}

/// The `key=value` pairs of the client's last `SUMMARY` line.
pub fn parse_summary(lines: &[String]) -> Option<BTreeMap<String, String>> {
    let line = lines.iter().rev().find(|l| l.starts_with("SUMMARY "))?;
    Some(
        line["SUMMARY ".len()..]
            .split_whitespace()
            .filter_map(|kv| kv.split_once('='))
            .map(|(k, v)| (k.to_string(), v.to_string()))
            .collect(),
    )
}

/// Whether a client output line is the event `*** <text…>` of connection `label` (`HH:MM:SS [label] *** text`).
pub fn is_event(line: &str, label: &str, text: &str) -> bool {
    event_label(line, text).is_some_and(|l| l == label)
}

/// The connection label of a client output line that is the event `*** <text…>` (`HH:MM:SS [label] *** text`).
pub fn event_label<'a>(line: &'a str, text: &str) -> Option<&'a str> {
    let (head, rest) = line.split_once("] *** ")?;
    if !rest.starts_with(text) {
        return None;
    }
    head.rsplit_once('[').map(|(_, label)| label)
}

/// The servers of the client's `HYDRA SERVERS advice: …` line (`(none)`: empty), if `line` is one.
pub fn advice_of(line: &str) -> Option<Vec<String>> {
    let (_, rest) = line.split_once("] *** HYDRA SERVERS advice: ")?;
    let list = rest.split(" (").next().unwrap_or("");
    Some(
        list.split(' ')
            .filter(|s| !s.is_empty() && *s != "(none)" && *s != "none)")
            .map(str::to_string)
            .collect(),
    )
}

// ---------------------------------------------------------------------------------------------
// The observer's lines
// ---------------------------------------------------------------------------------------------

fn from_nick(l: &IrcLine, nick: &str) -> bool {
    l.prefix
        .as_deref()
        .and_then(|p| p.split_once('!'))
        .is_some_and(|(n, _)| n.eq_ignore_ascii_case(nick))
}

/// Lines in which the observer sees `nick` leave or come back: `QUIT`, `JOIN`, `PART`, `KICK` of it.
pub fn membership_violations(lines: &[String], nick: &str) -> Vec<String> {
    lines
        .iter()
        .filter(|raw| {
            parse(raw.as_bytes()).is_ok_and(|l| match l.command.as_str() {
                "QUIT" | "JOIN" | "PART" => from_nick(&l, nick),
                "KICK" => l
                    .params
                    .get(1)
                    .is_some_and(|t| t.eq_ignore_ascii_case(nick)),
                _ => false,
            })
        })
        .cloned()
        .collect()
}

/// The texts of the `PRIVMSG`s from `nick` to `channel` in `lines`.
pub fn privmsgs_from(lines: &[String], nick: &str, channel: &str) -> Vec<String> {
    lines
        .iter()
        .filter_map(|raw| parse(raw.as_bytes()).ok())
        .filter(|l| {
            l.command == "PRIVMSG"
                && from_nick(l, nick)
                && l.params
                    .first()
                    .is_some_and(|t| t.eq_ignore_ascii_case(channel))
        })
        .map(|l| l.params.get(1).cloned().unwrap_or_default())
        .collect()
}

/// `n` of a demo client line `hydra tick <n> (…)`.
pub fn tick_number(text: &str) -> Option<u64> {
    text.strip_prefix("hydra tick ")?
        .split(' ')
        .next()?
        .parse()
        .ok()
}

// ---------------------------------------------------------------------------------------------
// The demo run
// ---------------------------------------------------------------------------------------------

/// What happens to the primary.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Mode {
    /// Its leaf is partitioned from every other member, then healed.
    Split,
    /// Its leaf is killed, then restarted.
    Kill,
    /// The client hands the session off to the standby (`HYDRA HANDOFF`), then back.
    Handoff,
    /// The client drops every connection without QUIT and resumes on the standby's server (`RESUME`, resume.md);
    /// then a standby re-attaches on the primary's old leaf.
    Resume,
}

impl Mode {
    pub fn parse(s: &str) -> anyhow::Result<Mode> {
        match s.trim() {
            "split" => Ok(Mode::Split),
            "kill" => Ok(Mode::Kill),
            "handoff" => Ok(Mode::Handoff),
            "resume" => Ok(Mode::Resume),
            other => bail!("unknown mode {other:?}: expected split, kill, handoff or resume"),
        }
    }

    pub fn name(self) -> &'static str {
        match self {
            Mode::Split => "split",
            Mode::Kill => "kill",
            Mode::Handoff => "handoff",
            Mode::Resume => "resume",
        }
    }
}

/// Timings and options of [`run_demo`].
#[derive(Debug, Clone)]
pub struct DemoOpts {
    pub mode: Mode,
    /// The client connects with TLS (`--insecure`: test certificates are self-signed); servers offer Hydra on nothing
    /// else, so the demo refuses `false`.
    pub tls: bool,
    /// The client's `--say-every`.
    pub say_every: Duration,
    /// Chatting before the fault.
    pub warmup: Duration,
    /// Chatting after the promotion, before the heal.
    pub hold: Duration,
    /// Chatting after the re-attach, before the client quits.
    pub after: Duration,
    /// Budget of each wait (the promotion, the re-attach, the client's attach).
    pub wait: Duration,
    /// Print the client's output as it arrives, with this prefix.
    pub echo: Option<String>,
    /// The client's `--raw`: every IRC line, in its output.
    pub raw: bool,
    /// The client gets only the primary's server (`--servers <leaf1>`) and follows the network's `HYDRA SERVERS`
    /// advice for its standby (the topology's client addresses must be reachable from the host: Docker with
    /// `IRCU3_PORT_BASE`, the default when it is set); `false`: the explicit `--servers <leaf1>,<leaf2>` of the
    /// operator override.
    pub advice: bool,
}

impl DemoOpts {
    pub fn new(mode: Mode) -> Self {
        Self {
            mode,
            tls: true,
            say_every: Duration::from_secs(1),
            warmup: Duration::from_secs(10),
            hold: Duration::from_secs(10),
            after: Duration::from_secs(6),
            wait: Duration::from_secs(60),
            echo: None,
            raw: false,
            advice: crate::docker::port_base_from(
                std::env::var(crate::docker::PORT_BASE_ENV).ok().as_deref(),
            )
            .ok()
            .flatten()
            .is_some(),
        }
    }
}

/// The observer's view of one phase.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Phase {
    pub name: &'static str,
    /// `PRIVMSG`s from the Hydra user in the channel.
    pub messages: usize,
    /// `QUIT`/`JOIN`/`PART`/`KICK` lines of the Hydra user.
    pub violations: Vec<String>,
    /// The numbers of the client's `hydra tick <n>` lines among them.
    pub ticks: Vec<u64>,
}

/// What [`run_demo`] saw.
#[derive(Debug, Clone, Default)]
pub struct DemoReport {
    pub mode: Option<Mode>,
    pub servers: Vec<(String, String)>,
    pub phases: Vec<Phase>,
    /// Fault to the client's `PRIMARY` notice on the standby.
    pub takeover: Option<Duration>,
    /// Heal to the re-attach (split, kill) or the second handoff (handoff).
    pub recovery: Option<Duration>,
    pub client_exit: Option<i32>,
    pub client_summary: BTreeMap<String, String>,
    /// The first `HYDRA SERVERS` advice the client showed (advice mode).
    pub advice: Option<Vec<String>>,
    /// The converged state hash, the Hydra user's owner and generation before the client quit.
    pub converged: Option<String>,
    pub owner: Option<String>,
    pub problems: Vec<String>,
}

impl DemoReport {
    /// Ticks below the highest one the observer saw that it did not see: lines the client sent through a primary
    /// that was already cut off (at most once in the failover window, hydra.md).
    pub fn missing_ticks(&self) -> Vec<u64> {
        let seen: std::collections::BTreeSet<u64> = self
            .phases
            .iter()
            .flat_map(|p| p.ticks.iter().copied())
            .collect();
        let max = seen.last().copied().unwrap_or(0);
        (1..=max).filter(|n| !seen.contains(n)).collect()
    }

    /// Everything that makes the demo fail; empty when it passed.
    pub fn failures(&self) -> Vec<String> {
        let mut out = self.problems.clone();
        for p in &self.phases {
            for v in &p.violations {
                out.push(format!("observer saw {v:?} during {}", p.name));
            }
            if p.messages == 0 {
                out.push(format!(
                    "the observer saw no message from {HYDRA_NICK} during {}",
                    p.name
                ));
            }
        }
        if self.takeover.is_none() {
            out.push("no promotion".into());
        }
        if self.recovery.is_none() {
            out.push("no recovery after the heal".into());
        }
        if self
            .advice
            .as_ref()
            .is_some_and(|a| a.first() != self.servers.get(1).map(|(_, s)| s))
        {
            out.push("the first standby did not attach on the first advised server".into());
        }
        if self.client_exit != Some(0) {
            out.push(format!("client exit code {:?}", self.client_exit));
        }
        if self.client_summary.get("lost").is_some_and(|v| v != "0") {
            out.push("the client lost its session".into());
        }
        if self.mode == Some(Mode::Resume)
            && self.client_summary.get("resumes").is_none_or(|v| v == "0")
        {
            out.push("the client did not resume".into());
        }
        if self.converged.is_none() {
            out.push("the network did not converge".into());
        }
        out
    }

    /// A printable summary.
    pub fn render(&self) -> String {
        let mut s = String::new();
        let mode = self.mode.map_or("?", Mode::name);
        s.push_str(&format!("hydra demo summary (mode {mode})\n"));
        for (role, addr) in &self.servers {
            s.push_str(&format!("  {role:<9} {addr}\n"));
        }
        if let Some(a) = &self.advice {
            s.push_str(&format!("  advice    {}\n", a.join(" ")));
        }
        for p in &self.phases {
            s.push_str(&format!(
                "  {:<8} observer saw {:>3} messages from {HYDRA_NICK}, {} QUIT/JOIN\n",
                p.name,
                p.messages,
                p.violations.len()
            ));
        }
        let ms =
            |d: Option<Duration>| d.map_or("-".to_string(), |d| format!("{} ms", d.as_millis()));
        let missing = self.missing_ticks();
        s.push_str(&format!(
            "  ticks     {} missing {:?} (sent through the cut-off primary; at most once)\n",
            missing.len(),
            missing
        ));
        s.push_str(&format!("  takeover  {}\n", ms(self.takeover)));
        s.push_str(&format!("  recovery  {}\n", ms(self.recovery)));
        s.push_str(&format!(
            "  session   {}\n",
            self.owner.as_deref().unwrap_or("-")
        ));
        s.push_str(&format!(
            "  converged {}\n",
            self.converged.as_deref().unwrap_or("no")
        ));
        let summary: Vec<String> = self
            .client_summary
            .iter()
            .map(|(k, v)| format!("{k}={v}"))
            .collect();
        s.push_str(&format!(
            "  client    exit {:?}; {}\n",
            self.client_exit,
            summary.join(" ")
        ));
        let failures = self.failures();
        if failures.is_empty() {
            s.push_str("  result    PASS\n");
        } else {
            s.push_str("  result    FAIL\n");
            for f in failures {
                s.push_str(&format!("    - {f}\n"));
            }
        }
        s
    }
}

/// Drains the observer's lines into a phase.
async fn phase(
    net: &mut dyn Network,
    observer: ClientId,
    name: &'static str,
) -> anyhow::Result<Phase> {
    let lines = net.irc_lines(observer).await?;
    let texts = privmsgs_from(&lines, HYDRA_NICK, CHANNEL);
    Ok(Phase {
        name,
        messages: texts.len(),
        violations: membership_violations(&lines, HYDRA_NICK),
        ticks: texts.iter().filter_map(|t| tick_number(t)).collect(),
    })
}

/// The Hydra user's owner server name and generation on `node`.
async fn session_owner(net: &mut dyn Network, node: &str) -> anyhow::Result<Option<String>> {
    let s = net.state(node).await?;
    let names: BTreeMap<u32, String> = s
        .state
        .network
        .as_ref()
        .map(|c| c.members.iter().map(|m| (m.id.0, m.name.clone())).collect())
        .unwrap_or_default();
    Ok(s.state
        .users
        .values()
        .find(|u| u.nick.eq_ignore_ascii_case(HYDRA_NICK))
        .map(|u| {
            let owner = names
                .get(&u.owner.server.0)
                .cloned()
                .unwrap_or_else(|| u.owner.server.0.to_string());
            let standbys = u.hydra.as_ref().map_or(0, |h| h.standbys.len());
            format!(
                "{HYDRA_NICK} owned by {owner}, generation {}, {standbys} standby(s)",
                u.generation.0
            )
        }))
}

/// The demo script (module docs) on a started, [`prepare`]d network. `log` gets progress lines. `Err` only for
/// infrastructure failures; what the demo checks ends up in [`DemoReport::failures`].
pub async fn run_demo(
    net: &mut dyn Network,
    opts: &DemoOpts,
    log: &mut (dyn FnMut(&str) + Send),
) -> anyhow::Result<DemoReport> {
    let mut report = DemoReport {
        mode: Some(opts.mode),
        ..DemoReport::default()
    };
    let primary = net.irc_addr(PRIMARY_LEAF, opts.tls).await?;
    // Advice mode: the standby goes where the network advises (learnt from the client's output below).
    let mut standby = net.irc_addr(STANDBY_LEAF, opts.tls).await?;
    report.servers = vec![(format!("primary ({PRIMARY_LEAF})"), primary.clone())];

    // The observer, on the side that keeps the session.
    let observer = net
        .irc_connect(
            OBSERVER_LEAF,
            IrcConnectOpts::new(OBSERVER_NICK).sasl(OBSERVER_NICK, password(OBSERVER_NICK)?),
        )
        .await
        .context("observer")?;
    net.irc_send(observer, &format!("JOIN {CHANNEL}")).await?;
    log(&format!(
        "observer {OBSERVER_NICK} joined {CHANNEL} on {OBSERVER_LEAF}"
    ));

    let servers = if opts.advice {
        primary.clone()
    } else {
        format!("{primary},{standby}")
    };
    let mut args = vec![
        "--servers".to_string(),
        servers,
        "--account".into(),
        HYDRA_NICK.into(),
        "--password".into(),
        password(HYDRA_NICK)?.into(),
        "--nick".into(),
        HYDRA_NICK.into(),
        "--channel".into(),
        CHANNEL.into(),
        "--say-every".into(),
        format!("{}", opts.say_every.as_secs_f64()),
    ];
    // Hydra is offered only over TLS; the test certificates are self-signed.
    anyhow::ensure!(opts.tls, "Hydra is offered only over TLS");
    args.push("--insecure".into());
    if opts.raw {
        args.push("--raw".into());
    }
    if opts.advice {
        log(&format!(
            "starting the Python client: primary {primary} ({PRIMARY_LEAF}), its standby where HYDRA SERVERS advises"
        ));
    } else {
        log(&format!(
            "starting the Python client: primary {primary} ({PRIMARY_LEAF}), standby {standby} ({STANDBY_LEAF})"
        ));
    }
    let mut client = PyClient::spawn(&args, opts.echo.as_deref())?;
    let (_, attached) = client
        .wait_line(0, "the standby attach", opts.wait, |l| {
            if opts.advice {
                event_label(l, "STANDBY: attached").is_some()
            } else {
                is_event(l, &standby, "STANDBY: attached")
            }
        })
        .await?;
    if opts.advice {
        standby = event_label(&attached, "STANDBY: attached")
            .unwrap_or_default()
            .to_string();
        report.advice = client.lines().iter().find_map(|l| advice_of(l));
        report
            .servers
            .push(("standby (advised)".to_string(), standby.clone()));
        log(&format!(
            "advice {:?}; the standby attached on {standby}",
            report.advice.clone().unwrap_or_default()
        ));
    } else {
        report
            .servers
            .push((format!("standby ({STANDBY_LEAF})"), standby.clone()));
    }

    // From the observer's first sight of the Hydra user on, it must never leave or come back.
    let mut seen_join = false;
    let deadline = Instant::now() + opts.wait;
    let mut first = Vec::new();
    while !seen_join {
        first.extend(net.irc_lines(observer).await?);
        // Either the observer saw the JOIN, or the Hydra user was in the channel already (NAMES).
        seen_join = first.iter().any(|raw| {
            parse(raw.as_bytes()).is_ok_and(|l| {
                (l.command == "JOIN" && from_nick(&l, HYDRA_NICK))
                    || (l.command == "353"
                        && l.params.last().is_some_and(|names| {
                            names.split(' ').any(|n| {
                                n.trim_start_matches(['@', '+'])
                                    .eq_ignore_ascii_case(HYDRA_NICK)
                            })
                        }))
            })
        });
        ensure!(
            Instant::now() < deadline,
            "the observer never saw {HYDRA_NICK} in {CHANNEL}: {first:?}"
        );
        if !seen_join {
            net.sleep(POLL_MS).await?;
        }
    }
    log(&format!(
        "session up; chatting for {} s before the fault",
        opts.warmup.as_secs()
    ));
    say(net, observer, "before").await?;
    net.sleep(ms(opts.warmup)).await?;
    report.phases.push(phase(net, observer, "before").await?);

    let mark = client.lines().len();
    let fault_mark = mark;
    let fault_at = Instant::now();
    match opts.mode {
        Mode::Split => {
            log(&format!(
                "partitioning {PRIMARY_LEAF} from every other member"
            ));
            net.partition(vec![vec![PRIMARY_LEAF.to_string()]]).await?;
        }
        Mode::Kill => {
            log(&format!("killing {PRIMARY_LEAF}"));
            net.kill(PRIMARY_LEAF).await?;
        }
        Mode::Handoff => {
            log("handing the session off to the standby (HYDRA HANDOFF)");
            client.send("/handoff").await?;
        }
        Mode::Resume => {
            log(&format!(
                "the client drops every connection and resumes on {STANDBY_LEAF}"
            ));
            client.send(&format!("/drop {standby}")).await?;
        }
    }
    let takeover = if opts.mode == Mode::Resume {
        "RESUMED"
    } else {
        "PRIMARY: promoted"
    };
    match client
        .wait_line(mark, "the promotion of the standby", opts.wait, |l| {
            is_event(l, &standby, takeover)
        })
        .await
    {
        Ok(_) => {
            let took = fault_at.elapsed();
            report.takeover = Some(took);
            log(&format!(
                "standby on {standby} promoted {} ms after the fault",
                took.as_millis()
            ));
        }
        Err(e) => report.problems.push(format!("{e:#}")),
    }
    say(net, observer, "during").await?;
    net.sleep(ms(opts.hold)).await?;
    report.phases.push(phase(net, observer, "during").await?);

    let mark = client.lines().len();
    let heal_at = Instant::now();
    let recovered = match opts.mode {
        // Advice mode, losing the standby to the promotion: the client attaches a new one where the network now
        // advises (any server but the new primary's), without waiting for the heal; the fault heals afterwards.
        Mode::Split | Mode::Kill | Mode::Resume if opts.advice => {
            let attached = client
                .wait_line(
                    fault_mark,
                    "a new standby where the network advises",
                    opts.wait,
                    |l| {
                        event_label(l, "STANDBY: attached")
                            .is_some_and(|label| label != standby && label != primary)
                            || is_event(l, &primary, "STANDBY: attached")
                    },
                )
                .await;
            match opts.mode {
                Mode::Split => {
                    log("healing the partition");
                    net.heal().await?;
                }
                Mode::Kill => {
                    log(&format!("restarting {PRIMARY_LEAF}"));
                    net.restart(PRIMARY_LEAF, Default::default()).await?;
                    net.wait_ready(PRIMARY_LEAF, opts.wait).await?;
                }
                _ => {}
            }
            attached.inspect(|(_, l)| {
                log(&format!(
                    "new standby on {} (advised)",
                    event_label(l, "STANDBY: attached").unwrap_or("?")
                ));
            })
        }
        Mode::Resume => {
            // The client re-attaches as soon as it resumed: look from the fault on.
            log(&format!("waiting for a standby on {PRIMARY_LEAF} again"));
            client
                .wait_line(
                    fault_mark,
                    "the re-attach on the primary's old leaf",
                    opts.wait,
                    |l| is_event(l, &primary, "STANDBY: attached"),
                )
                .await
        }
        Mode::Split | Mode::Kill => {
            if opts.mode == Mode::Split {
                log("healing the partition");
                net.heal().await?;
            } else {
                log(&format!("restarting {PRIMARY_LEAF}"));
                net.restart(PRIMARY_LEAF, Default::default()).await?;
                net.wait_ready(PRIMARY_LEAF, opts.wait).await?;
            }
            client
                .wait_line(
                    mark,
                    "the re-attach on the primary's old leaf",
                    opts.wait,
                    |l| is_event(l, &primary, "STANDBY: attached"),
                )
                .await
        }
        Mode::Handoff => {
            log("handing the session back (HYDRA HANDOFF)");
            client.send("/handoff").await?;
            client
                .wait_line(mark, "the second handoff", opts.wait, |l| {
                    is_event(l, &primary, "PRIMARY: promoted")
                })
                .await
        }
    };
    match recovered {
        Ok(_) => {
            let took = heal_at.elapsed();
            report.recovery = Some(took);
            log(&format!(
                "{PRIMARY_LEAF} carries the session again ({} ms after the heal)",
                took.as_millis()
            ));
        }
        Err(e) => report.problems.push(format!("{e:#}")),
    }
    say(net, observer, "after").await?;
    net.sleep(ms(opts.after)).await?;
    report.phases.push(phase(net, observer, "after").await?);

    // Convergence and the session as the network holds it, before the client quits.
    match net.wait_converged(opts.wait).await {
        Ok(c) => report.converged = Some(c.state_hash),
        Err(e) => report.problems.push(format!("convergence: {e:#}")),
    }
    report.owner = session_owner(net, OBSERVER_LEAF).await?;
    report.client_exit = client.finish(Duration::from_secs(15)).await?;
    let lines = client.lines();
    report.client_summary = parse_summary(&lines).unwrap_or_default();
    if report.client_summary.is_empty() {
        report.problems.push(format!(
            "no SUMMARY from the client; output:\n{}",
            lines.join("\n")
        ));
    }
    net.irc_close(observer).await.ok();
    Ok(report)
}

/// The observer says hello, so the client's feed shows a message both its connections received, once.
async fn say(net: &mut dyn Network, observer: ClientId, phase: &str) -> anyhow::Result<()> {
    net.irc_send(
        observer,
        &format!("PRIVMSG {CHANNEL} :hello from {OBSERVER_NICK} ({phase})"),
    )
    .await
}

fn ms(d: Duration) -> u64 {
    u64::try_from(d.as_millis()).unwrap_or(u64::MAX)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(v: &[&str]) -> Vec<String> {
        v.iter().map(|x| (*x).to_string()).collect()
    }

    #[test]
    fn hydra_topology_has_the_hubs_on_the_standby_side() {
        let t = topology();
        assert_eq!(t.unreleased_rules(), None);
        let links = t.links();
        let uplinks = |leaf: &str| -> Vec<String> {
            links
                .iter()
                .filter(|(_, b)| b == leaf)
                .map(|(a, _)| a.clone())
                .collect()
        };
        assert_eq!(uplinks(PRIMARY_LEAF), ["hub1", "hub2"]);
        assert_eq!(uplinks(STANDBY_LEAF), ["hub2", "hub3"]);
        assert_eq!(uplinks(OBSERVER_LEAF), ["hub3", "hub1"]);
        assert_eq!(degrees(&t)["hub1"], 4);
        assert_eq!(degrees(&t)["leaf1"], 2);
    }

    #[test]
    fn summary_and_events_parse() {
        let lines = s(&[
            "SUMMARY sent=1",
            "10:00:00 [127.0.0.1:6668] *** PRIMARY: promoted, generation 1",
            "SUMMARY sent=5 lost=0 generations=a@g0,b@g1",
        ]);
        let m = parse_summary(&lines).expect("summary");
        assert_eq!(m["sent"], "5");
        assert_eq!(m["generations"], "a@g0,b@g1");
        assert!(parse_summary(&s(&["nothing"])).is_none());
        assert!(is_event(&lines[1], "127.0.0.1:6668", "PRIMARY: promoted"));
        assert!(!is_event(&lines[1], "127.0.0.1:6667", "PRIMARY: promoted"));
        assert!(!is_event(&lines[1], "127.0.0.1:6668", "STANDBY"));
        assert_eq!(
            event_label(&lines[1], "PRIMARY: promoted"),
            Some("127.0.0.1:6668")
        );
        assert_eq!(event_label(&lines[1], "STANDBY"), None);
        let advice = "10:00:00 [127.0.0.1:6668] *** HYDRA SERVERS advice: 127.0.0.1:6699 127.0.0.1:6700 (followed)";
        assert_eq!(
            advice_of(advice),
            Some(s(&["127.0.0.1:6699", "127.0.0.1:6700"]))
        );
        let none = "10:00:00 [127.0.0.1:6668] *** HYDRA SERVERS advice: (none) (followed)";
        assert_eq!(advice_of(none), Some(Vec::new()));
        assert_eq!(advice_of(&lines[1]), None);
    }

    #[test]
    fn observer_lines_count_messages_and_violations() {
        let lines = s(&[
            "@msgid=1 :alice!~a@h PRIVMSG #hydra :hydra tick 1",
            ":alice!~a@h PRIVMSG #Hydra :hydra tick 2",
            ":alice!~a@h PRIVMSG bob :private",
            ":carol!~c@h PRIVMSG #hydra :hi",
            ":carol!~c@h QUIT :bye",
            ":Alice!~a@h QUIT :*.net *.split",
            ":alice!~a@h JOIN #hydra",
            ":op!~o@h KICK #hydra alice :out",
            ":srv 353 bob = #hydra :alice bob",
        ]);
        assert_eq!(
            privmsgs_from(&lines, "alice", "#hydra"),
            ["hydra tick 1", "hydra tick 2"]
        );
        assert_eq!(tick_number("hydra tick 12 (primary 127.0.0.1:1)"), Some(12));
        assert_eq!(tick_number("hello"), None);
        assert_eq!(
            membership_violations(&lines, "alice"),
            s(&[
                ":Alice!~a@h QUIT :*.net *.split",
                ":alice!~a@h JOIN #hydra",
                ":op!~o@h KICK #hydra alice :out",
            ])
        );
    }

    #[test]
    fn report_failures() {
        let ok_phase = |name| Phase {
            name,
            messages: 3,
            violations: vec![],
            ticks: vec![],
        };
        let mut r = DemoReport {
            mode: Some(Mode::Split),
            phases: vec![ok_phase("before"), ok_phase("during"), ok_phase("after")],
            takeover: Some(Duration::from_millis(4500)),
            recovery: Some(Duration::from_secs(3)),
            client_exit: Some(0),
            client_summary: [("lost".to_string(), "0".to_string())].into(),
            converged: Some("abc".into()),
            ..DemoReport::default()
        };
        assert!(r.failures().is_empty(), "{:?}", r.failures());
        r.phases[0].ticks = vec![1, 2, 3];
        r.phases[1].ticks = vec![6, 7];
        assert_eq!(r.missing_ticks(), [4, 5]);
        assert!(r.render().contains("result    PASS"));
        r.phases[1].messages = 0;
        r.phases[2].violations.push(":alice!~a@h QUIT :x".into());
        r.takeover = None;
        r.client_summary.insert("lost".into(), "1".into());
        let f = r.failures();
        assert_eq!(f.len(), 4, "{f:?}");
        assert!(f.iter().any(|x| x.contains("during")));
        assert!(f.iter().any(|x| x.contains("QUIT") && x.contains("after")));
        assert!(r.render().contains("result    FAIL"));
    }

    #[test]
    fn modes_parse() {
        for m in [Mode::Split, Mode::Kill, Mode::Handoff] {
            assert_eq!(Mode::parse(m.name()).expect("mode"), m);
        }
        assert!(Mode::parse("crash").is_err());
    }

    #[test]
    fn the_script_is_in_the_checkout() {
        assert!(script_path().is_file(), "{}", script_path().display());
    }
}
