//! Resume (docs/design/resume.md, `undernet.org/resume` = `draft/resume-0.6`) end to end, on the simulator and
//! Docker, over `ircu3_harness::hydra::topology` (3 hubs, 3 leaves, a signed network
//! config) with `[resume]` on. The `IRCU3_TOPOLOGY` setting does not
//! apply here.
//!
//! - `resume_after_drop_on_another_leaf`: alice (on leaf1) loses her connection without QUIT; her session is held
//!   everywhere; a new connection on leaf2 sends `RESUME <token>` and gets `RESUME SUCCESS alice` and the replay;
//!   bob (leaf3, with `chghost`) sees no QUIT/JOIN and her next message, and a `CHGHOST` to the address of alice's
//!   new connection exactly when that address differs from her old one (the simulator gives every connection its
//!   own; on Docker both come from the Docker host, so there is no host change to show); every node holds alice
//!   owned by leaf2 at generation 1, at the new connection's address.
//! - `resume_from_the_same_address`: the same with both of alice's connections from one address, on the simulator
//!   (Docker cannot choose a client's address; it skips with a SKIP line): the session keeps its address and bob
//!   sees no `CHGHOST`.
//! - `resume_brb_expiry`: `BRB :<reason>` answers `BRB <secs>` and closes; bob sees the reason as alice's away
//!   message and, when the window closes, `QUIT :Quit: <reason>`.
//! - `resume_python_client`: `contrib/hydra-client/hydra_client.py` through `ircu3_harness::hydra::run_demo` in
//!   mode resume: the client drops every connection (no QUIT) and resumes on leaf2 over TLS, then re-attaches a
//!   standby on leaf1. Needs real sockets and python3: Docker only, skipped on the simulator and without python3,
//!   with a SKIP line.

use std::time::Duration;

use anyhow::{Context, ensure};
use ircu3_harness::hydra::{
    self, CHANNEL, DemoOpts, HYDRA_NICK, Mode, OBSERVER_LEAF, OBSERVER_NICK, PRIMARY_LEAF,
    STANDBY_LEAF, membership_violations, password,
};
use ircu3_harness::irc::line::{IrcLine, parse};
use ircu3_harness::irc_client::{RESUME_CAP, resume_token};
use ircu3_harness::topology::ResumeSection;
use ircu3_harness::{ClientId, IrcConnectOpts};
use ircu3_scenarios::{Ctx, IrcLines, prefix_nick, scenario};

/// Budget of one expected line.
const LINE: Duration = Duration::from_secs(10);
/// Budget of starting and preparing the network.
const READY: Duration = Duration::from_secs(90);
/// Sim seeds per scenario.
const SEEDS: u64 = 10;
/// The BRB window of these scenarios.
const BRB_SECS: u64 = 5;
/// The one client address of `resume_from_the_same_address` (TEST-NET-1).
const CLIENT_IP: &str = "192.0.2.7";

/// Starts the Hydra topology with resume on (plaintext allowed: the harness's clients use the plaintext port).
async fn start(ctx: &mut Ctx) -> anyhow::Result<()> {
    let mut t = hydra::topology();
    t.set_resume(Some(ResumeSection {
        brb_secs: BRB_SECS,
        ..ResumeSection::test()
    }));
    ctx.topology = t;
    ctx.start().await?;
    hydra::prepare(ctx.net.as_mut(), &ctx.topology, READY).await
}

fn says(nick: &'static str, text: &'static str) -> impl Fn(&IrcLine) -> bool {
    move |l| {
        l.command == "PRIVMSG"
            && prefix_nick(l).is_some_and(|n| n.eq_ignore_ascii_case(nick))
            && l.params.get(1).is_some_and(|t| t == text)
    }
}

/// alice (resume cap) on leaf1 and bob on leaf3, both in the channel.
struct Setup {
    alice: ClientId,
    token: String,
    bob: ClientId,
    lines: IrcLines,
    /// bob's lines from this index on must not show alice leave or come back (before it, the channel's
    /// creation may have merged).
    watch_from: usize,
}

async fn setup(ctx: &mut Ctx) -> anyhow::Result<Setup> {
    setup_from(ctx, None).await
}

/// [`setup`] with alice connecting from `from_ip` where the backend chooses the client's address.
async fn setup_from(ctx: &mut Ctx, from_ip: Option<&str>) -> anyhow::Result<Setup> {
    let mut lines = IrcLines::new();
    let mut opts = IrcConnectOpts::new(HYDRA_NICK).extra_caps(&[RESUME_CAP]);
    if let Some(ip) = from_ip {
        opts = opts.from_ip(ip);
    }
    let alice = ctx.net.irc_connect(PRIMARY_LEAF, opts).await?;
    let token = lines
        .expect(ctx.net.as_mut(), alice, "RESUME TOKEN", LINE, |l| {
            resume_token(l).is_some()
        })
        .await
        .map(|l| resume_token(&l))?
        .context("token")?;
    ctx.net.irc_send(alice, &format!("JOIN {CHANNEL}")).await?;
    lines
        .expect(ctx.net.as_mut(), alice, "366", LINE, |l| l.command == "366")
        .await?;
    let bob = ctx
        .net
        .irc_connect(
            OBSERVER_LEAF,
            IrcConnectOpts::new(OBSERVER_NICK)
                .sasl(OBSERVER_NICK, password(OBSERVER_NICK)?)
                .extra_caps(&["chghost"]),
        )
        .await?;
    ctx.net.irc_send(bob, &format!("JOIN {CHANNEL}")).await?;
    lines
        .expect(ctx.net.as_mut(), bob, "366", LINE, |l| l.command == "366")
        .await?;
    // The token's hash must have reached every node before another one can check it.
    let nodes = all_nodes(ctx);
    hydra::wait_all(
        ctx.net.as_mut(),
        &nodes,
        "holding alice's resume token",
        LINE,
        |_, s| {
            s.state
                .users
                .values()
                .any(|u| u.nick.eq_ignore_ascii_case(HYDRA_NICK) && u.resume.is_some())
        },
    )
    .await?;
    ctx.net.sleep(1_000).await?;
    let watch_from = lines.all(ctx.net.as_mut(), bob).await?.len();
    Ok(Setup {
        alice,
        token,
        bob,
        lines,
        watch_from,
    })
}

/// Waits until every node holds alice's session held (or not).
async fn wait_held(ctx: &mut Ctx, held: bool) -> anyhow::Result<()> {
    let nodes = all_nodes(ctx);
    hydra::wait_all(
        ctx.net.as_mut(),
        &nodes,
        if held {
            "holding alice's session"
        } else {
            "holding alice's live session"
        },
        LINE,
        move |_, s| {
            s.state.users.values().any(|u| {
                u.nick.eq_ignore_ascii_case(HYDRA_NICK)
                    && u.resume.as_ref().is_some_and(|r| r.held.is_some() == held)
            })
        },
    )
    .await
}

/// alice's host and IP as `node` holds them.
async fn alice_address(ctx: &mut Ctx, node: &str) -> anyhow::Result<(String, String)> {
    let s = ctx.net.state(node).await?;
    s.state
        .users
        .values()
        .find(|u| u.nick.eq_ignore_ascii_case(HYDRA_NICK))
        .map(|u| (u.host.clone(), u.ip.clone()))
        .with_context(|| format!("{node} holds no {HYDRA_NICK}"))
}

fn is_chghost_of(nick: &str, l: &IrcLine) -> bool {
    l.command == "CHGHOST" && prefix_nick(l).is_some_and(|n| n.eq_ignore_ascii_case(nick))
}

fn all_nodes(ctx: &Ctx) -> Vec<String> {
    ctx.topology.members().into_iter().map(|m| m.name).collect()
}

/// bob saw alice neither leave nor come back since the setup.
async fn no_quit_or_join(ctx: &mut Ctx, s: &mut Setup) -> anyhow::Result<()> {
    let all = s.lines.all(ctx.net.as_mut(), s.bob).await?;
    let bad = membership_violations(&all[s.watch_from..], HYDRA_NICK);
    ensure!(bad.is_empty(), "bob saw alice leave or come back: {bad:?}");
    Ok(())
}

/// alice drops on leaf1 and resumes on leaf2, both connections from `from_ip` where the backend chooses the
/// client's address (else the sim gives each its own).
async fn resume_after_drop(ctx: &mut Ctx, from_ip: Option<&str>) -> anyhow::Result<()> {
    start(ctx).await?;
    let mut s = setup_from(ctx, from_ip).await?;
    let before = alice_address(ctx, PRIMARY_LEAF).await?;
    ctx.net.irc_close(s.alice).await?;
    wait_held(ctx, true).await?;
    let nodes = all_nodes(ctx);
    let mut opts = IrcConnectOpts::new("backup").resume(&s.token);
    if let Some(ip) = from_ip {
        opts = opts.from_ip(ip);
    }
    let back = ctx.net.irc_connect(STANDBY_LEAF, opts).await?;
    let lines = &mut s.lines;
    let bob = s.bob;
    lines
        .expect(ctx.net.as_mut(), back, "RESUME SUCCESS", LINE, |l| {
            l.command == "RESUME"
                && l.params.first().is_some_and(|p| p == "SUCCESS")
                && l.params
                    .get(1)
                    .is_some_and(|n| n.eq_ignore_ascii_case(HYDRA_NICK))
        })
        .await?;
    lines
        .expect(ctx.net.as_mut(), back, "the replayed JOIN", LINE, |l| {
            l.command == "JOIN"
                && prefix_nick(l).is_some_and(|n| n.eq_ignore_ascii_case(HYDRA_NICK))
                && l.params.first().is_some_and(|c| c == CHANNEL)
        })
        .await?;
    // leaf2 replicates the new connection's address (`UserAddress`) before it answers `RESUME SUCCESS`, and only
    // when it differs from the session's.
    let after = alice_address(ctx, STANDBY_LEAF).await?;
    let moved = after != before;
    if ctx.is_sim() {
        ensure!(
            moved == from_ip.is_none(),
            "alice's address {before:?} -> {after:?} with from_ip {from_ip:?}"
        );
    }
    if moved {
        // The session takes the new connection's address: bob sees a host change, not a quit.
        let chghost = lines
            .expect(ctx.net.as_mut(), bob, "alice's CHGHOST", LINE, |l| {
                is_chghost_of(HYDRA_NICK, l)
            })
            .await?;
        ensure!(
            chghost.params.get(1).is_some_and(|h| *h == after.0),
            "CHGHOST not to the new host {}: {chghost:?}",
            after.0
        );
    }
    ctx.net
        .irc_send(back, &format!("PRIVMSG {CHANNEL} :resumed on leaf2"))
        .await?;
    lines
        .expect(
            ctx.net.as_mut(),
            bob,
            "alice's message",
            LINE,
            says(HYDRA_NICK, "resumed on leaf2"),
        )
        .await?;
    let leaf2 = ctx
        .topology
        .members()
        .into_iter()
        .find(|m| m.name == STANDBY_LEAF)
        .map(|m| m.id)
        .context("leaf2")?;
    hydra::wait_all(
        ctx.net.as_mut(),
        &nodes,
        "holding alice owned by leaf2 at generation 1",
        LINE,
        |_, s| {
            let alices: Vec<_> = s
                .state
                .users
                .values()
                .filter(|u| u.nick.eq_ignore_ascii_case(HYDRA_NICK))
                .collect();
            alices.len() == 1
                && alices[0].owner.server.0 == leaf2
                && alices[0].generation.0 == 1
                && alices[0].resume.as_ref().is_some_and(|r| r.held.is_none())
                && (alices[0].host.as_str(), alices[0].ip.as_str())
                    == (after.0.as_str(), after.1.as_str())
        },
    )
    .await?;
    if !moved {
        // Same address as before: no host change to show. bob already saw alice's later message, so a CHGHOST
        // sent before it would be among these lines.
        let all = s.lines.all(ctx.net.as_mut(), s.bob).await?;
        let shown: Vec<&String> = all[s.watch_from..]
            .iter()
            .filter(|raw| parse(raw.as_bytes()).is_ok_and(|l| is_chghost_of(HYDRA_NICK, &l)))
            .collect();
        ensure!(shown.is_empty(), "CHGHOST without a host change: {shown:?}");
    }
    no_quit_or_join(ctx, &mut s).await?;
    ctx.wait_converged().await?;
    Ok(())
}

scenario!(
    seeds = SEEDS,
    async fn resume_after_drop_on_another_leaf(ctx: &mut Ctx) -> anyhow::Result<()> {
        resume_after_drop(ctx, None).await
    }
);

scenario!(
    seeds = SEEDS,
    async fn resume_from_the_same_address(ctx: &mut Ctx) -> anyhow::Result<()> {
        if !ctx.is_sim() {
            eprintln!(
                "SKIP resume_from_the_same_address on {}: every Docker client connects from the Docker host, \
                 so resume_after_drop_on_another_leaf already resumes from the same address there",
                ctx.net.label()
            );
            return Ok(());
        }
        resume_after_drop(ctx, Some(CLIENT_IP)).await
    }
);

scenario!(
    seeds = SEEDS,
    async fn resume_brb_expiry(ctx: &mut Ctx) -> anyhow::Result<()> {
        start(ctx).await?;
        let mut s = setup(ctx).await?;
        ctx.net.irc_send(s.alice, "BRB :Software updates").await?;
        let brb = s
            .lines
            .expect(ctx.net.as_mut(), s.alice, "BRB", LINE, |l| {
                l.command == "BRB"
            })
            .await?;
        ensure!(
            brb.params
                .first()
                .is_some_and(|s| *s == BRB_SECS.to_string()),
            "{brb:?}"
        );
        wait_held(ctx, true).await?;
        let bob = s.bob;
        ctx.net
            .irc_send(bob, &format!("WHOIS {HYDRA_NICK}"))
            .await?;
        s.lines
            .expect(ctx.net.as_mut(), bob, "301", LINE, |l| {
                l.command == "301" && l.params.last().is_some_and(|t| t == "Software updates")
            })
            .await?;
        no_quit_or_join(ctx, &mut s).await?;
        s.lines
            .expect(
                ctx.net.as_mut(),
                bob,
                "alice's QUIT",
                Duration::from_secs(BRB_SECS + 10),
                |l| {
                    l.command == "QUIT"
                        && prefix_nick(l).is_some_and(|n| n.eq_ignore_ascii_case(HYDRA_NICK))
                        && l.params
                            .first()
                            .is_some_and(|r| r == "Quit: Software updates")
                },
            )
            .await?;
        ctx.wait_converged().await?;
        Ok(())
    }
);

scenario!(
    seeds = 1,
    async fn resume_python_client(ctx: &mut Ctx) -> anyhow::Result<()> {
        if ctx.is_sim() {
            eprintln!(
                "SKIP resume_python_client on {}: the Python client needs real sockets (IRCU3_DOCKER=1)",
                ctx.net.label()
            );
            return Ok(());
        }
        let Some(version) = hydra::python3_version() else {
            eprintln!("SKIP resume_python_client: python3 not found");
            return Ok(());
        };
        eprintln!("resume_python_client: {version}");
        // The demo's topology: resume over TLS only, as the client connects.
        ctx.topology = hydra::topology();
        ctx.start().await?;
        hydra::prepare(ctx.net.as_mut(), &ctx.topology, READY).await?;
        let mut opts = DemoOpts::new(Mode::Resume);
        opts.warmup = Duration::from_secs(4);
        opts.hold = Duration::from_secs(6);
        opts.after = Duration::from_secs(4);
        let mut log = |line: &str| eprintln!("resume_python_client: {line}");
        let report = hydra::run_demo(ctx.net.as_mut(), &opts, &mut log).await?;
        eprintln!("{}", report.render());
        let failures = report.failures();
        ensure!(failures.is_empty(), "{failures:#?}\n{}", report.render());
        Ok(())
    }
);
