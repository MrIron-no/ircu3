//! Upgrading the running binary without dropping a connection (`docs/design/hot-reload.md`, "Handover protocol"):
//! the old process's side ([`hand_over`]) and the new one's ([`take_over`]), over the control protocol
//! (`control.rs`).
//!
//! An upgrade is requested with `POST /upgrade`, `ircd upgrade` (`ircu3-gateway upgrade`) or SIGUSR2
//! ([`Upgrades::request`]); one runs at a time and `GET /upgrade/status` reports it ([`UpgradeStatus`]). The old process spawns `[upgrade] binary` (default:
//! its own absolute `argv[0]`) with the same arguments and the control socket at descriptor 3, checks its `Hello`,
//! offers the handover, and once the successor accepts: drains (`drain_ms`), freezes (`max_freeze_ms` from parking
//! the connections until `Ready`), exports, and sends the blob and every descriptor. On `Ready` it sends `Commit`
//! and exits (`exit(0)`: no shutdown, nothing written or closed on any connection) as soon as its admin API has
//! answered the requests in flight, the `POST /upgrade` that started the upgrade among them ([`Committed`]). Under
//! systemd it makes the successor the service's main process (`MAINPID=`, confirmed with `BARRIER=1`) right before
//! that exit.
//!
//! **Atomicity.** Until `Commit` is sent, any failure (no or a refused `Hello`, `Decline`, a freeze that does not
//! finish in time, an export or transfer error, `Abort`, the successor dying or not being ready in time) rolls the
//! upgrade back: the old process SIGKILLs and reaps the child first, then resumes (accepting again, or thawing, or
//! taking its own exported state back from its copies of the descriptors). The successor never touches a
//! connection before `Commit`, or before the old process's end of the control socket closes after `Ready` while a
//! pidfd (Linux; elsewhere the parent pid changing) confirms it is dead. A crash of the successor after `Commit` is
//! an ordinary crash.

use std::os::fd::{AsFd, OwnedFd, RawFd};
use std::os::unix::net::UnixStream;
use std::path::PathBuf;
use std::process::Child;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use anyhow::{Context, anyhow, bail};
use ircu3_irc::server::Server;
use serde::{Deserialize, Serialize};
use tokio::sync::mpsc;
use tokio::time::Instant;
use tracing::{info, warn};

use super::codec;
use super::control::{self, Control, ControlError, Msg, Offer, Sent};
use super::state::{
    HANDOVER_FORMAT, HandoverState, LastUpgrade, ListenerKind, MIN_ACCEPTED_FORMAT,
};
use super::transfer::{self, Attached, DetachError, FdLayout};
use crate::config::IrcdConfig;
use crate::launch::{Listeners, NodeParts};
use crate::runtime::{self, AdoptOptions, Runtime};

/// This binary, as `Hello`, `Offer` and `GET /upgrade/status` name it: `IRCU3_BUILD_ID` at compile time if set (the
/// Docker image builds its `ircd-next` with another id, so a status shows the binary changed), else `ircd <version>`.
pub const BUILD: &str = match option_env!("IRCU3_BUILD_ID") {
    Some(id) => id,
    None => concat!("ircd ", env!("CARGO_PKG_VERSION")),
};

/// How long the old process waits for the successor's `Hello`.
const HELLO_TIMEOUT: Duration = Duration::from_secs(10);
/// How long it waits for `Accept` (the successor loads its configuration, certificates and probes kTLS).
const ACCEPT_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the successor waits for the `Offer`.
const OFFER_TIMEOUT: Duration = Duration::from_secs(10);
/// How long the successor waits for the state once it accepted (the old process drains and freezes meanwhile).
const TRANSFER_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the successor waits for `Commit` after `Ready` (the old process gives up much sooner).
const COMMIT_TIMEOUT: Duration = Duration::from_secs(30);
/// How long the successor waits for a predecessor that closed the control socket to be confirmed dead.
const DEATH_CONFIRM: Duration = Duration::from_secs(2);
/// How long the old process waits, after `Commit`, for systemd to confirm the successor is the main process.
const MAINPID_BARRIER_TIMEOUT: Duration = Duration::from_secs(1);
/// Exit status of a successor that injected a crash (test-control).
#[cfg(feature = "test-control")]
const FAULT_EXIT: i32 = 70;

/// Where an upgrade stands.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum UpgradeState {
    /// None requested since this process started.
    Idle,
    Running,
    Succeeded,
    /// Rolled back: the old process runs on.
    Failed,
}

/// `GET /upgrade/status`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct UpgradeStatus {
    pub state: UpgradeState,
    /// The latest upgrade's id (`POST /upgrade` answers it); the successor reports the one it took over with.
    pub id: Option<String>,
    /// The step a running upgrade is at, or the one a failed upgrade failed in.
    pub phase: Option<String>,
    pub error: Option<String>,
    /// The process answering.
    pub pid: u32,
    /// Its build id ([`BUILD`]), which the upgrade's checks compare.
    pub build: String,
    /// Its version string (`ircu3_version::VERSION`: the release tag or git revision it was built from), as its IRC
    /// `351` and the mesh show it. Empty from a build before it was reported.
    #[serde(default)]
    pub version: String,
    pub started_unix_ms: Option<u64>,
    pub finished_unix_ms: Option<u64>,
    /// The upgrade that started this process, carried over from upgrade to upgrade.
    pub last_upgrade: Option<LastUpgrade>,
}

impl UpgradeStatus {
    pub fn idle(last_upgrade: Option<LastUpgrade>) -> UpgradeStatus {
        UpgradeStatus {
            state: UpgradeState::Idle,
            id: None,
            phase: None,
            error: None,
            pid: std::process::id(),
            build: BUILD.to_string(),
            version: crate::config::VERSION.to_string(),
            started_unix_ms: None,
            finished_unix_ms: None,
            last_upgrade,
        }
    }
}

/// One requested upgrade.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UpgradeRequest {
    pub id: String,
    /// Accept a successor whose `max_rules_version` is below the advertised one (never below the active one).
    pub allow_rules_downgrade: bool,
    /// Test-control builds: the fault the successor injects (`IRCU3_HANDOVER_FAULT`).
    pub fault: Option<String>,
}

/// Options of `POST /upgrade` (and SIGUSR2: all off).
#[derive(Debug, Clone, Default, PartialEq, Eq, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct UpgradeOptions {
    #[serde(default)]
    pub allow_rules_downgrade: bool,
    /// Test-control builds only (elsewhere the field is unknown and refused).
    #[cfg(feature = "test-control")]
    #[serde(default)]
    pub fault: Option<String>,
    /// Test-control builds only: `POST /upgrade` answers this long after the upgrade started, so the upgrade can
    /// commit before the answer is written (as a busy host may schedule it).
    #[cfg(feature = "test-control")]
    #[serde(default)]
    pub answer_after_ms: Option<u64>,
}

/// An upgrade is already running.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("upgrade {0} is already running")]
pub struct Busy(pub String);

/// Requests upgrades and shares their status (admin API, SIGUSR2, the main loop).
#[derive(Clone)]
pub struct Upgrades {
    requests: mpsc::Sender<UpgradeRequest>,
    status: Arc<Mutex<UpgradeStatus>>,
    /// Upgrades this process attempted that failed (rolled back, or never got anywhere).
    failed: Arc<std::sync::atomic::AtomicU64>,
}

/// How the upgrades seen by this process ended, for the metrics endpoint.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct UpgradeOutcomes {
    /// 1 when this process was started by a successful upgrade (it took over from its predecessor), else 0. A
    /// successful upgrade ends the process that ran it, so no process counts more than one.
    pub succeeded: u64,
    /// Upgrades this process ran that failed and were rolled back.
    pub failed: u64,
}

impl Upgrades {
    /// The upgrade control, starting from `status`, and where its requests arrive.
    pub fn new(status: UpgradeStatus) -> (Upgrades, mpsc::Receiver<UpgradeRequest>) {
        let (requests, rx) = mpsc::channel(1);
        let upgrades = Upgrades {
            requests,
            status: Arc::new(Mutex::new(status)),
            failed: Arc::default(),
        };
        (upgrades, rx)
    }

    /// How the upgrades seen by this process ended.
    pub fn outcomes(&self) -> UpgradeOutcomes {
        // `last_upgrade` is set only in a process that an upgrade started.
        let took_over = self.lock().last_upgrade.is_some();
        UpgradeOutcomes {
            succeeded: u64::from(took_over),
            failed: self.failed.load(std::sync::atomic::Ordering::Relaxed),
        }
    }

    /// Starts an upgrade unless one is running; returns its id.
    pub fn request(&self, options: UpgradeOptions) -> Result<String, Busy> {
        let mut status = self.lock();
        if status.state == UpgradeState::Running {
            return Err(Busy(status.id.clone().unwrap_or_default()));
        }
        static NEXT: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(1);
        let now = runtime::unix_ms();
        let n = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let id = format!("{now}-{}-{n}", std::process::id());
        #[cfg(feature = "test-control")]
        let fault = options.fault;
        #[cfg(not(feature = "test-control"))]
        let fault = None;
        let request = UpgradeRequest {
            id: id.clone(),
            allow_rules_downgrade: options.allow_rules_downgrade,
            fault,
        };
        // The channel holds one request; the main loop takes it before the next can be made.
        if self.requests.try_send(request).is_err() {
            return Err(Busy(status.id.clone().unwrap_or_default()));
        }
        status.state = UpgradeState::Running;
        status.id = Some(id.clone());
        status.phase = Some("requested".into());
        status.error = None;
        status.started_unix_ms = Some(now);
        status.finished_unix_ms = None;
        Ok(id)
    }

    pub fn status(&self) -> UpgradeStatus {
        self.lock().clone()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, UpgradeStatus> {
        self.status.lock().unwrap_or_else(|p| p.into_inner())
    }

    fn phase(&self, phase: &str) {
        self.lock().phase = Some(phase.to_string());
    }

    fn failed(&self, error: String) {
        self.failed
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let mut s = self.lock();
        s.state = UpgradeState::Failed;
        s.error = Some(error);
        s.finished_unix_ms = Some(runtime::unix_ms());
    }
}

/// The control socket, driven from blocking threads.
#[derive(Clone)]
struct Chan(Arc<Mutex<Control>>);

impl Chan {
    fn new(control: Control) -> Chan {
        Chan(Arc::new(Mutex::new(control)))
    }

    async fn run<T: Send + 'static>(
        &self,
        f: impl FnOnce(&mut Control) -> T + Send + 'static,
    ) -> T {
        let control = self.0.clone();
        let task = tokio::task::spawn_blocking(move || {
            let mut c = control.lock().unwrap_or_else(|p| p.into_inner());
            f(&mut c)
        });
        match task.await {
            Ok(v) => v,
            Err(e) => std::panic::resume_unwind(e.into_panic()),
        }
    }

    async fn send(&self, msg: Msg) -> Result<(), ControlError> {
        self.run(move |c| c.send(&msg)).await
    }
}

/// What the old process needs besides its runtime.
pub struct OldSide<'a> {
    pub node: &'a NodeParts,
    pub upgrades: &'a Upgrades,
    /// The binary to start (`[upgrade] binary`, else the absolute `argv[0]`).
    pub binary: PathBuf,
    /// The arguments this process was started with (the successor gets the same).
    pub args: Vec<std::ffi::OsString>,
    /// A duplicate of the admin listener's descriptor, handed over with the rest.
    pub admin: Option<&'a OwnedFd>,
}

/// How [`hand_over`] ended.
// Made once per upgrade and moved once: the size does not matter.
#[allow(clippy::large_enum_variant)]
pub enum HandOver {
    /// Rolled back (or never got anywhere): the runtime runs on.
    RolledBack(Runtime),
    /// `Commit` is sent: the successor owns every connection and listener now.
    Committed(Committed),
}

/// An upgrade past `Commit`. The process must end with [`Committed::exit`] once its admin API has answered the
/// requests in flight (the `POST /upgrade` response may not be written yet: an exit right at `Commit` loses it, and
/// the client sees its connection closed although the upgrade succeeded). Meanwhile this process holds on to what it
/// handed over, so nothing is closed or dropped before the exit.
#[must_use = "the process must exit after Commit"]
pub struct Committed {
    /// The successor's pid, as spawning it returned it.
    successor: u32,
    _held: (HandoverState, Vec<OwnedFd>, Option<Child>),
}

impl Committed {
    /// Ends the process at once (`exit(0)`): no shutdown, nothing written or closed on any connection. Under systemd
    /// (`Type=notify`) it first makes the successor the service's main process and waits, at most
    /// [`MAINPID_BARRIER_TIMEOUT`], until systemd has processed that: were this, the main process, to exit while
    /// systemd still names it, systemd would consider the service ended and stop it, successor included. A failure or
    /// no answer in time is logged and the exit goes ahead (the successor still sends `MAINPID=` itself).
    pub fn exit(self) -> ! {
        match ircu3_platform::sd_notify_main_pid(self.successor, MAINPID_BARRIER_TIMEOUT) {
            Ok(true) => info!(
                pid = self.successor,
                "systemd: main pid handed to the new process"
            ),
            Ok(false) => {}
            Err(e) => warn!(
                pid = self.successor,
                error = %e,
                "systemd: handing the main pid to the new process not confirmed; exiting anyway"
            ),
        }
        std::process::exit(0)
    }
}

/// The old process's side of an upgrade: [`HandOver::RolledBack`] with the runtime running on if it was rolled back
/// (or never got anywhere), [`HandOver::Committed`] once `Commit` is sent. An error means the runtime could not be
/// resumed.
pub async fn hand_over(
    old: &OldSide<'_>,
    runtime: Runtime,
    request: UpgradeRequest,
) -> anyhow::Result<HandOver> {
    let upgrades = old.upgrades;
    info!(id = %request.id, binary = %old.binary.display(), "upgrade requested");
    let fail = |phase: &str, error: String, runtime: Runtime| {
        warn!(id = %request.id, phase, error = %error, "upgrade failed; running on");
        upgrades.phase(phase);
        upgrades.failed(error);
        Ok(HandOver::RolledBack(runtime))
    };

    // 1. Spawn.
    upgrades.phase("spawn");
    let (child, chan) = match spawn(old, &request) {
        Ok(c) => c,
        Err(e) => return fail("spawn", format!("{e:#}"), runtime),
    };
    let mut child = Some(child);

    // 2. Hello / Offer.
    upgrades.phase("hello");
    let hello = chan
        .run(|c| {
            c.expect(Some(HELLO_TIMEOUT), "Hello", |m| match m {
                Msg::Hello {
                    control_ver,
                    formats,
                    build,
                    pid,
                } => Ok((control_ver, formats, build, pid)),
                other => Err(other),
            })
        })
        .await;
    let (control_ver, formats, build, child_pid) = match hello {
        Ok(h) => h,
        Err(e) => {
            kill(&mut child).await;
            return fail(
                "hello",
                format!("no Hello from the new process: {e}"),
                runtime,
            );
        }
    };
    info!(build = %build, pid = child_pid, "new process said Hello");
    if let Err(reason) = check_hello(control_ver, formats) {
        let _ = chan
            .send(Msg::Refuse {
                reason: reason.clone(),
            })
            .await;
        kill(&mut child).await;
        return fail("hello", reason, runtime);
    }
    let snapshot = match runtime.handle().snapshot().await {
        Ok(s) => s,
        Err(e) => {
            kill(&mut child).await;
            return fail("hello", e.to_string(), runtime);
        }
    };
    let offer = Offer {
        format: HANDOVER_FORMAT,
        build: BUILD.to_string(),
        pid: std::process::id(),
        server_id: old.node.cfg.node.server_id.0,
        server_name: old.node.cfg.node.server_name.clone(),
        network: old.node.cfg.node.network.name.clone(),
        rules_active: snapshot.state.rules_version,
        rules_max_advertised: snapshot.max_rules_version,
        allow_rules_downgrade: request.allow_rules_downgrade,
        upgrade_id: request.id.clone(),
    };
    drop(snapshot);

    // 3. Compatibility (the successor decides).
    upgrades.phase("compat");
    let accepted = async {
        chan.send(Msg::Offer(offer)).await?;
        chan.run(|c| {
            c.expect(Some(ACCEPT_TIMEOUT), "Accept", |m| match m {
                Msg::Accept => Ok(()),
                other => Err(other),
            })
        })
        .await
    }
    .await;
    if let Err(e) = accepted {
        kill(&mut child).await;
        let error = match e {
            ControlError::Protocol(p) => match p.strip_prefix("expected Accept, got Decline: ") {
                Some(reason) => format!("the new process declined: {reason}"),
                None => p,
            },
            other => format!("the new process did not accept: {other}"),
        };
        return fail("compat", error, runtime);
    }

    // 4. Drain.
    upgrades.phase("drain");
    let drain = Duration::from_millis(old.node.cfg.upgrade.drain_ms);
    let unfinished = runtime.drain(drain).await;
    if unfinished > 0 {
        info!(
            unfinished,
            "client TLS handshakes still running after the drain; they are dropped"
        );
    }

    // 5. Freeze.
    upgrades.phase("freeze");
    let max_freeze = Duration::from_millis(old.node.cfg.upgrade.max_freeze_ms);
    let deadline = Instant::now() + max_freeze;
    let frozen = match runtime.freeze(max_freeze).await {
        Ok(f) => f,
        Err((runtime, e)) => {
            runtime.resume_accepting();
            abort(&chan, &mut child, &e.to_string()).await;
            return fail("freeze", e.to_string(), runtime);
        }
    };
    let (mut state, handles) = frozen.export().await.context("export")?;
    let detached = match transfer::detach(&mut state, handles, dup(old.admin)) {
        Ok(d) => d,
        Err(e) => {
            let error = e.to_string();
            let DetachError::Userspace { handles, .. } = e else {
                return Err(anyhow!(error).context("taking the descriptors out of the connections"));
            };
            abort(&chan, &mut child, &error).await;
            let runtime = resume_in_process(old.node, state, *handles)?;
            return fail("transfer", error, runtime);
        }
    };

    // 6. Send the state.
    upgrades.phase("transfer");
    let sent = send_state(&chan, &state, detached.fds, detached.layout).await;
    let fds = match sent {
        (fds, Ok(())) => fds,
        (fds, Err(e)) => {
            let error = format!("sending the state: {e}");
            abort(&chan, &mut child, &error).await;
            let runtime = resume_from_fds(old.node, state, detached.layout, fds)?;
            return fail("transfer", error, runtime);
        }
    };

    // 7. Ready.
    upgrades.phase("ready");
    let wait = deadline.saturating_duration_since(Instant::now());
    let ready = chan
        .run(move |c| {
            if wait.is_zero() {
                return Err(ControlError::Timeout(wait));
            }
            c.expect(Some(wait), "Ready", |m| match m {
                Msg::Ready => Ok(()),
                other => Err(other),
            })
        })
        .await;
    if let Err(e) = ready {
        let error = match e {
            ControlError::Timeout(_) => format!(
                "the new process was not ready within max_freeze_ms ({} ms)",
                max_freeze.as_millis()
            ),
            other => format!("the new process is not ready: {other}"),
        };
        abort(&chan, &mut child, &error).await;
        let runtime = resume_from_fds(old.node, state, detached.layout, fds)?;
        return fail("ready", error, runtime);
    }

    // 8. Commit.
    if let Err(e) = chan.send(Msg::Commit).await {
        let error = format!("sending Commit: {e}");
        kill(&mut child).await;
        let runtime = resume_from_fds(old.node, state, detached.layout, fds)?;
        return fail("commit", error, runtime);
    }
    info!(id = %request.id, pid = child_pid, "upgrade committed; the new process takes over");
    Ok(HandOver::Committed(Committed {
        successor: child.as_ref().map_or(child_pid, Child::id),
        _held: (state, fds, child),
    }))
}

/// Starts the successor with the control socket at [`control::HANDOVER_FD`].
fn spawn(old: &OldSide<'_>, request: &UpgradeRequest) -> anyhow::Result<(Child, Chan)> {
    // Checked again here: the file may have changed since the config was loaded.
    crate::config::check_upgrade_binary(&old.binary, ircu3_platform::effective_uid())
        .map_err(|e| anyhow!("refusing to start the new binary: {e}"))?;
    let (ours, theirs) = UnixStream::pair().context("control socketpair")?;
    let mut cmd = std::process::Command::new(&old.binary);
    cmd.args(&old.args)
        .env(control::ENV_HANDOVER_FD, control::HANDOVER_FD.to_string());
    if let Some(fault) = &request.fault {
        cmd.env(control::ENV_FAULT, fault);
    }
    let child = ircu3_platform::spawn_with_fd(&mut cmd, theirs.as_fd(), control::HANDOVER_FD)
        .with_context(|| format!("cannot start {}", old.binary.display()))?;
    drop(theirs);
    Ok((child, Chan::new(Control::new(ours)?)))
}

/// Refuses a successor that speaks another control protocol or cannot read this blob format.
pub fn check_hello(control_ver: u32, formats: (u32, u32)) -> Result<(), String> {
    if control_ver != control::CONTROL_VERSION {
        return Err(format!(
            "the new binary speaks control protocol {control_ver}, this one {}",
            control::CONTROL_VERSION
        ));
    }
    if !(formats.0..=formats.1).contains(&HANDOVER_FORMAT) {
        return Err(format!(
            "the new binary reads handover formats {}..={}, this one writes {HANDOVER_FORMAT}",
            formats.0, formats.1
        ));
    }
    Ok(())
}

/// Tells the successor the upgrade is off (best effort) and kills it.
async fn abort(chan: &Chan, child: &mut Option<Child>, reason: &str) {
    let msg = Msg::Abort {
        reason: reason.to_string(),
    };
    // The successor may be stuck or gone: do not wait for the write.
    let chan = chan.clone();
    let _ = tokio::time::timeout(Duration::from_millis(100), chan.send(msg)).await;
    kill(child).await;
}

/// SIGKILLs the successor and reaps it, before anything resumes.
async fn kill(child: &mut Option<Child>) {
    let Some(mut c) = child.take() else {
        return;
    };
    let pid = c.id();
    let reaped = tokio::task::spawn_blocking(move || {
        let _ = c.kill();
        c.wait()
    })
    .await;
    match reaped {
        Ok(Ok(status)) => info!(pid, %status, "new process killed and reaped"),
        Ok(Err(e)) => warn!(pid, error = %e, "cannot reap the new process"),
        Err(e) => warn!(pid, error = %e, "cannot reap the new process"),
    }
}

fn dup(fd: Option<&OwnedFd>) -> Option<OwnedFd> {
    fd.and_then(|f| match f.try_clone() {
        Ok(d) => Some(d),
        Err(e) => {
            warn!(error = %e, "cannot duplicate the admin listener; the successor binds its own");
            None
        }
    })
}

/// Sends the blob, the descriptors and `Sent`; gives the descriptors back (for a rollback).
async fn send_state(
    chan: &Chan,
    state: &HandoverState,
    fds: Vec<OwnedFd>,
    layout: FdLayout,
) -> (Vec<OwnedFd>, Result<(), ControlError>) {
    let blob = match codec::encode(state) {
        Ok(b) => b,
        Err(e) => return (fds, Err(ControlError::Protocol(format!("encoding: {e}")))),
    };
    let sent = Sent {
        blob_sha256: control::sha256_hex(&blob),
        node_state_hash: state.server.node().state().hash_hex(),
        frozen_at_mono_ns: state.frozen_at_mono_ns,
        layout,
    };
    info!(
        bytes = blob.len(),
        descriptors = fds.len(),
        "sending the state"
    );
    chan.run(move |c| {
        let result = (|| {
            c.send_blob(&blob)?;
            let borrowed: Vec<_> = fds.iter().map(AsFd::as_fd).collect();
            c.send_fds(&borrowed)?;
            c.send(&Msg::Sent(sent))
        })();
        (fds, result)
    })
    .await
}

/// Takes the exported state back from this process's own copies of the descriptors (rollback after the export).
fn resume_from_fds(
    node: &NodeParts,
    state: HandoverState,
    layout: FdLayout,
    fds: Vec<OwnedFd>,
) -> anyhow::Result<Runtime> {
    let Attached {
        listeners,
        admin: _,
        streams,
    } = transfer::attach(&state, layout, fds).context("rollback: attaching the descriptors")?;
    let mut mesh = None;
    let mut clients = Vec::new();
    let mut p10 = None;
    for (record, l) in listeners {
        let l = tokio::net::TcpListener::from_std(l)?;
        match record.kind {
            ListenerKind::Mesh => mesh = Some(l),
            ListenerKind::Client { .. } => clients.push(l),
            ListenerKind::P10 => p10 = Some(l),
        }
    }
    let mesh = mesh.ok_or_else(|| anyhow!("rollback: no mesh listener"))?;
    let setup = node.setup(mesh, clients, p10)?;
    let options = AdoptOptions {
        rollback: true,
        ..AdoptOptions::default()
    };
    Runtime::adopt_with(setup, state, streams, options).context("rollback: resuming")
}

/// Takes the exported state back with its stream objects (TLS in userspace cannot become descriptors).
fn resume_in_process(
    node: &NodeParts,
    state: HandoverState,
    handles: runtime::Handles,
) -> anyhow::Result<Runtime> {
    let setup = node.setup(
        handles.mesh_listener,
        handles.client_listeners,
        handles.p10_listener,
    )?;
    let options = AdoptOptions {
        rollback: true,
        ..AdoptOptions::default()
    };
    Runtime::adopt_with(setup, state, handles.streams, options).context("rollback: resuming")
}

/// Whether the successor's configuration may take over from the old process's offer; `Ok(allow_rules_downgrade)`.
pub fn compat(offer: &Offer, cfg: &IrcdConfig) -> Result<bool, String> {
    if !(MIN_ACCEPTED_FORMAT..=HANDOVER_FORMAT).contains(&offer.format) {
        return Err(format!(
            "handover format {} cannot be read (this binary reads {MIN_ACCEPTED_FORMAT}..={HANDOVER_FORMAT})",
            offer.format
        ));
    }
    let node = &cfg.node;
    for (what, old, new) in [
        (
            "server id",
            offer.server_id.to_string(),
            node.server_id.0.to_string(),
        ),
        (
            "server name",
            offer.server_name.clone(),
            node.server_name.clone(),
        ),
        (
            "network name",
            offer.network.clone(),
            node.network.name.clone(),
        ),
    ] {
        if old != new {
            return Err(format!("{what} changed from {old} to {new}"));
        }
    }
    let supported = node.max_rules_version;
    if supported < offer.rules_active {
        return Err(format!(
            "rules version {} is active but the new config supports at most {supported}; a downgrade below the active rules version is never allowed",
            offer.rules_active
        ));
    }
    let allow = offer.allow_rules_downgrade || cfg.upgrade.allow_rules_downgrade;
    if supported < offer.rules_max_advertised && !allow {
        return Err(format!(
            "rules version {} was advertised but the new config supports at most {supported}; set [upgrade] allow_rules_downgrade = true or run `ircd upgrade --allow-rules-downgrade` to allow it",
            offer.rules_max_advertised
        ));
    }
    Ok(allow)
}

/// A successor that took over.
pub struct TakenOver {
    pub node: NodeParts,
    pub runtime: Runtime,
    pub admin: Option<tokio::net::TcpListener>,
    /// The upgrade's id.
    pub id: String,
    /// The predecessor's pid.
    pub from_pid: u32,
}

/// The fault this successor injects (test-control builds, `IRCU3_HANDOVER_FAULT`).
#[cfg(feature = "test-control")]
fn fault_from_env() -> Option<control::Fault> {
    let name = std::env::var(control::ENV_FAULT).ok()?;
    let fault = control::Fault::parse(&name);
    match fault {
        Some(f) => warn!(fault = f.name(), "handover fault injection on"),
        None => warn!(fault = %name, "unknown handover fault ignored"),
    }
    fault
}

/// Whether this successor injects `fault` here.
macro_rules! fault {
    ($fault:ident, $name:ident) => {{
        #[cfg(feature = "test-control")]
        let hit = $fault == Some(control::Fault::$name);
        #[cfg(not(feature = "test-control"))]
        let hit = {
            let _ = &$fault;
            false
        };
        hit
    }};
}

/// Ends this process at once for an injected crash.
#[cfg(feature = "test-control")]
fn crash(what: &str) -> ! {
    tracing::error!("handover fault injection: {what}");
    std::process::exit(FAULT_EXIT)
}

#[cfg(not(feature = "test-control"))]
fn crash(_what: &str) -> ! {
    unreachable!("fault injection needs test-control")
}

/// The new process's side of an upgrade, on the control socket inherited at `fd`: says Hello, checks the offer
/// against its freshly loaded configuration, receives the state and the descriptors, gets ready, and adopts the
/// state once the old process commits (see the module docs). An error ends the process; the old one runs on.
pub async fn take_over(
    path: &std::path::Path,
    fd: RawFd,
    profile: crate::launch::Profile,
) -> anyhow::Result<TakenOver> {
    #[cfg(feature = "test-control")]
    let fault = fault_from_env();
    #[cfg(not(feature = "test-control"))]
    let fault: Option<()> = None;
    let chan = Chan::new(Control::inherited(fd).context("the handover control socket")?);
    chan.send(Msg::Hello {
        control_ver: control::CONTROL_VERSION,
        formats: (MIN_ACCEPTED_FORMAT, HANDOVER_FORMAT),
        build: BUILD.to_string(),
        pid: std::process::id(),
    })
    .await?;
    if fault!(fault, CrashAfterHello) {
        crash("crash after Hello");
    }
    let offer = chan
        .run(|c| {
            c.expect(Some(OFFER_TIMEOUT), "Offer", |m| match m {
                Msg::Offer(o) => Ok(o),
                other => Err(other),
            })
        })
        .await?;
    info!(from = offer.pid, build = %offer.build, id = %offer.upgrade_id, "taking over");

    // Compatibility: the freshly loaded configuration against the offer.
    let checked = NodeParts::load(path, profile)
        .map_err(|e| format!("{e:#}"))
        .and_then(|node| compat(&offer, &node.cfg).map(|allow| (node, allow)));
    let (node, allow_rules_downgrade) = match checked {
        Ok(c) if !fault!(fault, Decline) => c,
        Ok(_) => {
            let reason = "fault injection: decline".to_string();
            chan.send(Msg::Decline {
                reason: reason.clone(),
            })
            .await?;
            bail!("declined the handover: {reason}");
        }
        Err(reason) => {
            chan.send(Msg::Decline {
                reason: reason.clone(),
            })
            .await?;
            bail!("declined the handover: {reason}");
        }
    };
    chan.send(Msg::Accept).await?;

    // The state.
    let corrupt = fault!(fault, CorruptBlob);
    let crash_mid_fds = fault!(fault, CrashMidFds);
    let received = chan
        .run(move |c| {
            let len = c.expect(Some(TRANSFER_TIMEOUT), "Blob", |m| match m {
                Msg::Blob { len } => Ok(len),
                other => Err(other),
            })?;
            // It carries kTLS traffic secrets: zeroed once taken over.
            let mut blob = zeroize::Zeroizing::new(c.recv_blob(len, Some(TRANSFER_TIMEOUT))?);
            if corrupt && let Some(b) = blob.last_mut() {
                *b ^= 0xff;
            }
            let count = c.expect(Some(TRANSFER_TIMEOUT), "Fds", |m| match m {
                Msg::Fds { count } => Ok(count),
                other => Err(other),
            })?;
            if crash_mid_fds {
                crash("crash in the middle of the descriptors");
            }
            let fds = c.recv_fds(count, Some(TRANSFER_TIMEOUT))?;
            let sent = c.expect(Some(TRANSFER_TIMEOUT), "Sent", |m| match m {
                Msg::Sent(s) => Ok(s),
                other => Err(other),
            })?;
            Ok::<_, ControlError>((blob, fds, sent))
        })
        .await;
    let (blob, fds, sent) = match received {
        Ok(r) => r,
        Err(ControlError::Protocol(p)) if p.starts_with("expected") && p.contains("Abort") => {
            bail!("the old process aborted the upgrade: {p}");
        }
        Err(e) => bail!("receiving the state: {e}"),
    };
    let prepared = prepare(&node, &blob, &sent, fds, allow_rules_downgrade).await;
    let (state, streams, listeners) = match prepared {
        Ok(p) => p,
        Err(reason) => {
            let _ = chan
                .send(Msg::Abort {
                    reason: reason.clone(),
                })
                .await;
            bail!("cannot take the state over: {reason}");
        }
    };
    if fault!(fault, HangBeforeReady) {
        warn!("handover fault injection: hanging before Ready");
        std::future::pending::<()>().await;
    }
    let kill_old = fault!(fault, KillOldAfterReady);
    if kill_old {
        // Stopped first, so it cannot answer Ready with Commit before it dies.
        signal(offer.pid, "-STOP");
    }
    chan.send(Msg::Ready).await?;
    if kill_old {
        warn!(
            pid = offer.pid,
            "handover fault injection: killing the old process"
        );
        signal(offer.pid, "-KILL");
    }

    // Commit, or the old process's end closing with the old process dead.
    let commit = chan
        .run(|c| {
            c.expect(Some(COMMIT_TIMEOUT), "Commit", |m| match m {
                Msg::Commit => Ok(()),
                other => Err(other),
            })
        })
        .await;
    match commit {
        Ok(()) => {}
        Err(ControlError::Eof) => {
            let old = offer.pid;
            let dead = tokio::task::spawn_blocking(move || old_is_dead(old))
                .await
                .unwrap_or(false);
            if !dead {
                bail!(
                    "the old process closed the control socket without Commit and is still running"
                );
            }
            warn!(
                pid = old,
                "the old process died after Ready without Commit; taking over"
            );
        }
        Err(e) => bail!("no Commit: {e}"),
    }
    if fault!(fault, CrashAfterCommit) {
        crash("crash after Commit");
    }
    let Listeners {
        mesh,
        clients,
        admin,
        p10,
    } = listeners;
    let setup = node.setup(mesh, clients, p10)?;
    let options = AdoptOptions {
        allow_rules_downgrade,
        rollback: false,
    };
    let runtime =
        Runtime::adopt_with(setup, state, streams, options).context("adopting the state")?;
    Ok(TakenOver {
        node,
        runtime,
        admin,
        id: offer.upgrade_id,
        from_pid: offer.pid,
    })
}

/// Sends `sig` to `pid` (fault injection).
fn signal(pid: u32, sig: &str) {
    let _ = std::process::Command::new("kill")
        .args([sig, &pid.to_string()])
        .status();
}

/// Checks and decodes the received state, rebuilds every connection and listener (none is read or written yet).
async fn prepare(
    node: &NodeParts,
    blob: &[u8],
    sent: &Sent,
    fds: Vec<OwnedFd>,
    allow_rules_downgrade: bool,
) -> Result<(HandoverState, Vec<runtime::ConnStream>, Listeners), String> {
    if control::sha256_hex(blob) != sent.blob_sha256 {
        return Err("the state blob's sha256 does not match".into());
    }
    let mut state = codec::decode(blob).map_err(|e| format!("decoding the state: {e}"))?;
    let hash = state.server.node().state().hash_hex();
    if hash != sent.node_state_hash {
        return Err(format!(
            "node state hash {hash} differs from the sent {}",
            sent.node_state_hash
        ));
    }
    let server_cfg = node
        .cfg
        .server_config(&ircu3_irc::render::iso8601_ms(runtime::unix_ms()))
        .map_err(|e| e.to_string())?;
    // Restored here, before Ready, so a refusal rolls back; the views left out of the blob are recomputed once
    // (`Runtime::adopt` restores the restored server again, which only replaces its configs).
    state.server = Server::restore_with(
        state.server,
        node.cfg.node.clone(),
        server_cfg,
        allow_rules_downgrade,
    )
    .map_err(|e| format!("restoring the server: {e}"))?;
    let attached = transfer::attach(&state, sent.layout, fds).map_err(|e| e.to_string())?;
    let listeners = node
        .take_listeners(attached.listeners, attached.admin)
        .await
        .map_err(|e| format!("{e:#}"))?;
    Ok((state, attached.streams, listeners))
}

/// Whether process `pid` (the predecessor, this process's parent) has ended: its pidfd on Linux, elsewhere this
/// process's parent changing (it is re-parented when the predecessor dies).
fn old_is_dead(pid: u32) -> bool {
    match ircu3_platform::pidfd_wait(pid, DEATH_CONFIRM) {
        Ok(dead) => dead,
        Err(e) if e.kind() == std::io::ErrorKind::Unsupported => {
            let until = std::time::Instant::now() + DEATH_CONFIRM;
            while std::time::Instant::now() < until {
                if std::os::unix::process::parent_id() != pid {
                    return true;
                }
                std::thread::sleep(Duration::from_millis(10));
            }
            false
        }
        Err(e) => {
            warn!(pid, error = %e, "cannot watch the old process");
            false
        }
    }
}

#[cfg(test)]
mod tests;
