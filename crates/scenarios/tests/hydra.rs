//! Hydra (docs/design/hydra.md) end to end, on the simulator and Docker: one session (nick alice) with
//! its primary on leaf1 and a standby on leaf2, an observer (bob) on leaf3, over `ircu3_harness::hydra::topology`
//! (3 hubs, 3 leaves, a signed network config). The
//! `IRCU3_TOPOLOGY` setting does not apply here.
//!
//! - `hydra_attach_mirror`: the standby gets the session's burst and every delivery with the primary's `msgid`;
//!   it may not send; `HYDRA LIST` shows it eligible.
//! - `hydra_handoff_socket_close`: the primary's socket closes, the standby is promoted (generation 1, new token) and
//!   speaks; bob sees no QUIT/JOIN.
//! - `hydra_leaf_partition_migrates`: leaf1 cut off (a leaf failure): the hubs' side promotes the standby; leaf1's
//!   own side holds no hub of alice's domain while the acked standby is outside, so the old primary is killed (`HYDRA
//!   DETACHED ISOLATED`); the heal converges to one alice owned by leaf2.
//! - `hydra_leaf_kill_migrates`: leaf1 killed and restarted: the same through the restart.
//! - `hydra_hub_split_no_migration`: a 3-way hub split: nothing migrates; alice keeps talking on her primary's side
//!   (carol on hub1 hears her), the standby is told `HYDRA DETACHED SPLIT`, bob sees the split QUIT; after the heal
//!   alice is back at generation 0 owned by leaf1 and a standby attaches on leaf2 again.
//! - `hydra_merge_after_migration`: the promoted session acts during the split (message, a new channel); the heal
//!   merges every node to the same state and a standby attaches on leaf1 with the new token.
//! - `hydra_python_client`: `contrib/hydra-client/hydra_client.py` through `ircu3_harness::hydra::run_demo` (leaf1
//!   cut off and healed). Needs real sockets and python3: Docker only, skipped on the simulator and without python3,
//!   with a SKIP line.

use std::time::Duration;

use anyhow::{Context, ensure};
use ircu3_harness::hydra::{
    self, CHANNEL, DemoOpts, HYDRA_NICK, Mode, OBSERVER_LEAF, OBSERVER_NICK, PRIMARY_LEAF,
    STANDBY_LEAF, membership_violations, password,
};
use ircu3_harness::irc::line::{IrcLine, parse};
use ircu3_harness::irc_client::HYDRA_CAP;
use ircu3_harness::{ClientId, IrcConnectOpts, TlsVersion};
use ircu3_scenarios::{Ctx, IrcLines, assert_identical_states, prefix_nick, scenario};

/// Budget of one expected line.
const LINE: Duration = Duration::from_secs(10);
/// Budget of a promotion after a fault: reachability timeout + partition settle + margin (backend time).
const TAKEOVER: Duration = Duration::from_secs(20);
/// Budget of starting and preparing the network.
const READY: Duration = Duration::from_secs(90);
/// Sim seeds per scenario: each run spans tens of seconds of virtual time.
const SEEDS: u64 = 20;
/// alice's client host on the sim (Hydra checks a standby comes from the session's address; on Docker every client
/// comes from the Docker host).
const ALICE_IP: &str = "192.0.2.7";

/// One Hydra session and its observer.
struct Session {
    primary: ClientId,
    standby: ClientId,
    bob: ClientId,
    id: String,
    lines: IrcLines,
    /// bob's lines from this index on must not show alice leave or come back.
    watch_from: usize,
}

/// Starts the Hydra topology and a network config.
async fn start(ctx: &mut Ctx) -> anyhow::Result<()> {
    ctx.topology = hydra::topology();
    // The scenarios check what clients see at a netsplit, not the stage 2 timer.
    ctx.topology.set_netsplit_delay(Some(0));
    ctx.start().await?;
    hydra::prepare(ctx.net.as_mut(), &ctx.topology, READY).await
}

fn hydra(sub: &'static str) -> impl Fn(&IrcLine) -> bool {
    move |l| l.command == "HYDRA" && l.params.first().is_some_and(|s| s == sub)
}

fn from(nick: &'static str, command: &'static str) -> impl Fn(&IrcLine) -> bool {
    move |l| l.command == command && prefix_nick(l).is_some_and(|n| n.eq_ignore_ascii_case(nick))
}

fn says(nick: &'static str, text: &'static str) -> impl Fn(&IrcLine) -> bool {
    move |l| from(nick, "PRIVMSG")(l) && l.params.get(1).is_some_and(|t| t == text)
}

/// `(generation, token)` of the next `HYDRA TOKEN` of `client`.
async fn token(ctx: &mut Ctx, lines: &mut IrcLines, client: ClientId) -> anyhow::Result<String> {
    let t = lines
        .expect(
            ctx.net.as_mut(),
            client,
            "HYDRA TOKEN",
            LINE,
            hydra("TOKEN"),
        )
        .await?;
    t.params.get(2).cloned().context("token")
}

/// alice (SASL, the Hydra caps) on leaf1 joins `#hydra` and enables Hydra; bob on leaf3 joins; a standby attaches on
/// leaf2 with the token.
async fn session(ctx: &mut Ctx) -> anyhow::Result<(Session, String)> {
    let mut lines = IrcLines::new();
    let alice_opts = || -> anyhow::Result<IrcConnectOpts> {
        Ok(IrcConnectOpts::new(HYDRA_NICK)
            .sasl(HYDRA_NICK, password(HYDRA_NICK)?)
            .from_ip(ALICE_IP)
            .tls(TlsVersion::Any))
    };
    let primary = ctx
        .net
        .irc_connect(PRIMARY_LEAF, alice_opts()?.extra_caps(&[HYDRA_CAP]))
        .await?;
    // The session starts with the registration.
    let s = lines
        .expect(
            ctx.net.as_mut(),
            primary,
            "HYDRA SESSION",
            LINE,
            hydra("SESSION"),
        )
        .await?;
    ensure!(s.params.get(2).is_some_and(|g| g == "0"), "{s:?}");
    let id = s.params.get(1).cloned().context("session id")?;
    let token = token(ctx, &mut lines, primary).await?;
    ctx.net
        .irc_send(primary, &format!("JOIN {CHANNEL}"))
        .await?;
    lines
        .expect(ctx.net.as_mut(), primary, "366", LINE, |l| {
            l.command == "366"
        })
        .await?;

    let bob = ctx
        .net
        .irc_connect(
            OBSERVER_LEAF,
            IrcConnectOpts::new(OBSERVER_NICK).sasl(OBSERVER_NICK, password(OBSERVER_NICK)?),
        )
        .await?;
    ctx.net.irc_send(bob, &format!("JOIN {CHANNEL}")).await?;
    lines
        .expect(ctx.net.as_mut(), bob, "366", LINE, |l| l.command == "366")
        .await?;

    // The attach needs the session replicated to leaf2 (else UNKNOWN_SESSION).
    hydra::wait_all(
        ctx.net.as_mut(),
        &[STANDBY_LEAF.to_string()],
        "holding the Hydra session",
        LINE,
        |_, st| st.state.users.values().any(|u| u.hydra.is_some()),
    )
    .await?;
    let standby = ctx
        .net
        .irc_connect(STANDBY_LEAF, alice_opts()?.hydra_attach(&id, &token))
        .await?;
    let sb = lines
        .expect(
            ctx.net.as_mut(),
            standby,
            "HYDRA STANDBY",
            LINE,
            hydra("STANDBY"),
        )
        .await?;
    ensure!(sb.params.get(1).is_some_and(|g| g == "0"), "{sb:?}");
    // bob sees alice in the channel (her JOIN, or NAMES if she was there first); from here on he must never see
    // her leave or come back.
    let budget = u64::try_from(LINE.as_millis()).unwrap_or(u64::MAX);
    let mut waited = 0;
    let watch_from = loop {
        let all = lines.all(ctx.net.as_mut(), bob).await?;
        let seen = all.iter().any(|raw| {
            parse(raw.as_bytes()).is_ok_and(|l| {
                from(HYDRA_NICK, "JOIN")(&l)
                    || l.command == "353"
                        && l.params.last().is_some_and(|names| {
                            names.split(' ').any(|n| {
                                n.trim_start_matches(['@', '+'])
                                    .eq_ignore_ascii_case(HYDRA_NICK)
                            })
                        })
            })
        });
        if seen {
            break all.len();
        }
        ensure!(waited < budget, "bob never saw alice: {all:?}");
        ctx.net.sleep(100).await?;
        waited += 100;
    };
    Ok((
        Session {
            primary,
            standby,
            bob,
            id,
            lines,
            watch_from,
        },
        token,
    ))
}

/// bob saw alice neither leave nor come back since she was set up.
async fn no_quit_or_join(ctx: &mut Ctx, s: &mut Session) -> anyhow::Result<()> {
    let all = s.lines.all(ctx.net.as_mut(), s.bob).await?;
    let bad = membership_violations(&all[s.watch_from..], HYDRA_NICK);
    ensure!(bad.is_empty(), "bob saw alice leave or come back: {bad:?}");
    Ok(())
}

/// Polls until every live node holds exactly one alice owned by `owner` at `generation`.
async fn wait_owner(
    ctx: &mut Ctx,
    nodes: &[&str],
    owner: &str,
    generation: u32,
) -> anyhow::Result<()> {
    let owner_id = ctx
        .topology
        .members()
        .into_iter()
        .find(|m| m.name == owner)
        .map(|m| m.id)
        .context("owner")?;
    let nodes: Vec<String> = nodes.iter().map(|n| (*n).to_string()).collect();
    hydra::wait_all(
        ctx.net.as_mut(),
        &nodes,
        &format!("holding alice owned by {owner} at generation {generation}"),
        TAKEOVER,
        |_, s| {
            let alices: Vec<_> = s
                .state
                .users
                .values()
                .filter(|u| u.nick.eq_ignore_ascii_case(HYDRA_NICK))
                .collect();
            alices.len() == 1
                && alices[0].owner.server.0 == owner_id
                && alices[0].generation.0 == generation
                && alices[0].hydra.is_some()
        },
    )
    .await
}

/// The nodes of the Hydra topology.
fn all_nodes(ctx: &Ctx) -> Vec<String> {
    ctx.topology.members().into_iter().map(|m| m.name).collect()
}

scenario!(
    seeds = SEEDS,
    async fn hydra_attach_mirror(ctx: &mut Ctx) -> anyhow::Result<()> {
        start(ctx).await?;
        let (mut s, _) = session(ctx).await?;
        let net = ctx.net.as_mut();
        // The standby's burst (before its HYDRA STANDBY): the session's nick and channel.
        let burst = s.lines.all(net, s.standby).await?;
        ensure!(
            burst.iter().any(
                |raw| parse(raw.as_bytes()).is_ok_and(|l| from(HYDRA_NICK, "JOIN")(&l)
                    && l.params.first().is_some_and(|c| c == CHANNEL))
            ),
            "no burst JOIN on the standby: {burst:?}"
        );
        // A delivery reaches both connections with the same msgid.
        net.irc_send(s.bob, &format!("PRIVMSG {CHANNEL} :mirror me"))
            .await?;
        let a = s
            .lines
            .expect(
                net,
                s.primary,
                "bob's message",
                LINE,
                says(OBSERVER_NICK, "mirror me"),
            )
            .await?;
        let b = s
            .lines
            .expect(
                net,
                s.standby,
                "bob's message",
                LINE,
                says(OBSERVER_NICK, "mirror me"),
            )
            .await?;
        let msgid = |l: &IrcLine| l.tags.get("msgid").cloned().flatten();
        ensure!(
            msgid(&a).is_some() && msgid(&a) == msgid(&b),
            "msgids differ: {a:?} {b:?}"
        );
        // The mirror: both connections show the same channel members.
        let pa = net.irc_model(s.primary).await?;
        let pb = net.irc_model(s.standby).await?;
        ensure!(pb.nick.eq_ignore_ascii_case(HYDRA_NICK), "{pb:?}");
        let members = |v: &ircu3_harness::irc::client_model::ComparableView| {
            v.channels
                .get(CHANNEL)
                .map(|c| c.members.keys().cloned().collect::<Vec<_>>())
        };
        ensure!(
            members(&pa).is_some() && members(&pa) == members(&pb),
            "views differ: {pa:?} {pb:?}"
        );
        // Only the primary may send.
        net.irc_send(s.standby, &format!("PRIVMSG {CHANNEL} :from the standby"))
            .await?;
        s.lines
            .expect(net, s.standby, "FAIL PRIVMSG NOT_PRIMARY", LINE, |l| {
                l.command == "FAIL"
                    && l.params.first().is_some_and(|c| c == "PRIVMSG")
                    && l.params.get(1).is_some_and(|c| c == "NOT_PRIMARY")
            })
            .await?;
        // HYDRA LIST names the primary and the standby, eligible once the owner acked it.
        let budget = 20;
        let mut eligible = false;
        for _ in 0..budget {
            net.irc_send(s.primary, "HYDRA LIST").await?;
            let mut list = Vec::new();
            loop {
                let l = s
                    .lines
                    .expect(net, s.primary, "HYDRA LIST", LINE, |l| {
                        hydra("LIST")(l) || hydra("LISTEND")(l)
                    })
                    .await?;
                if l.params.first().is_some_and(|p| p == "LISTEND") {
                    break;
                }
                list.push(l.params.join(" "));
            }
            ensure!(
                list.iter().any(|l| l.contains(" PRIMARY ")),
                "no primary in {list:?}"
            );
            if list
                .iter()
                .any(|l| l.contains(" STANDBY ") && l.ends_with("ELIGIBLE"))
            {
                eligible = true;
                break;
            }
            net.sleep(200).await?;
        }
        ensure!(eligible, "the standby never became eligible");
        no_quit_or_join(ctx, &mut s).await
    }
);

scenario!(
    seeds = SEEDS,
    async fn hydra_handoff_socket_close(ctx: &mut Ctx) -> anyhow::Result<()> {
        start(ctx).await?;
        let (mut s, old_token) = session(ctx).await?;
        // Wait until the standby is eligible (acked), or the close quits the session instead.
        wait_acked(ctx, &s).await?;
        ctx.net.irc_close(s.primary).await?;
        let p = s
            .lines
            .expect(
                ctx.net.as_mut(),
                s.standby,
                "HYDRA PRIMARY",
                LINE,
                hydra("PRIMARY"),
            )
            .await?;
        ensure!(p.params.get(1).is_some_and(|g| g == "1"), "{p:?}");
        let new_token = token(ctx, &mut s.lines, s.standby).await?;
        ensure!(new_token.starts_with("1.") && new_token != old_token);
        ctx.net
            .irc_send(s.standby, &format!("PRIVMSG {CHANNEL} :still here"))
            .await?;
        s.lines
            .expect(
                ctx.net.as_mut(),
                s.bob,
                "alice's message",
                LINE,
                says(HYDRA_NICK, "still here"),
            )
            .await?;
        wait_owner(
            ctx,
            &[PRIMARY_LEAF, STANDBY_LEAF, OBSERVER_LEAF],
            STANDBY_LEAF,
            1,
        )
        .await?;
        no_quit_or_join(ctx, &mut s).await
    }
);

/// Waits until every node holds the standby as acked (eligible).
async fn wait_acked(ctx: &mut Ctx, s: &Session) -> anyhow::Result<()> {
    let _ = s;
    let nodes = all_nodes(ctx);
    hydra::wait_all(
        ctx.net.as_mut(),
        &nodes,
        "holding an acked standby",
        LINE,
        |_, st| {
            st.state.users.values().any(|u| {
                u.hydra
                    .as_ref()
                    .is_some_and(|h| h.standbys.values().any(|sb| sb.acked))
            })
        },
    )
    .await
}

scenario!(
    seeds = SEEDS,
    async fn hydra_leaf_partition_migrates(ctx: &mut Ctx) -> anyhow::Result<()> {
        start(ctx).await?;
        let (mut s, _) = session(ctx).await?;
        wait_acked(ctx, &s).await?;
        ctx.net
            .partition(vec![vec![PRIMARY_LEAF.to_string()]])
            .await?;
        let p = s
            .lines
            .expect(
                ctx.net.as_mut(),
                s.standby,
                "HYDRA PRIMARY",
                TAKEOVER,
                hydra("PRIMARY"),
            )
            .await?;
        ensure!(p.params.get(1).is_some_and(|g| g == "1"), "{p:?}");
        ctx.net
            .irc_send(s.standby, &format!("PRIVMSG {CHANNEL} :during the split"))
            .await?;
        s.lines
            .expect(
                ctx.net.as_mut(),
                s.bob,
                "alice's message",
                LINE,
                says(HYDRA_NICK, "during the split"),
            )
            .await?;
        // The cut-off leaf's own Partition leaves it no hub of alice's domain while her acked standby is outside:
        // the old primary is killed (no suspended state).
        s.lines
            .expect(
                ctx.net.as_mut(),
                s.primary,
                "HYDRA DETACHED ISOLATED",
                TAKEOVER,
                |l| hydra("DETACHED")(l) && l.params.get(1).is_some_and(|r| r == "ISOLATED"),
            )
            .await?;
        ctx.net.heal().await?;
        let report = ctx.wait_converged().await?;
        assert_identical_states(&report)?;
        let nodes = all_nodes(ctx);
        let nodes: Vec<&str> = nodes.iter().map(String::as_str).collect();
        wait_owner(ctx, &nodes, STANDBY_LEAF, 1).await?;
        no_quit_or_join(ctx, &mut s).await
    }
);

scenario!(
    seeds = SEEDS,
    async fn hydra_leaf_kill_migrates(ctx: &mut Ctx) -> anyhow::Result<()> {
        start(ctx).await?;
        let (mut s, _) = session(ctx).await?;
        wait_acked(ctx, &s).await?;
        ctx.net.kill(PRIMARY_LEAF).await?;
        let p = s
            .lines
            .expect(
                ctx.net.as_mut(),
                s.standby,
                "HYDRA PRIMARY",
                TAKEOVER,
                hydra("PRIMARY"),
            )
            .await?;
        ensure!(p.params.get(1).is_some_and(|g| g == "1"), "{p:?}");
        ctx.net
            .irc_send(s.standby, &format!("PRIVMSG {CHANNEL} :after the crash"))
            .await?;
        s.lines
            .expect(
                ctx.net.as_mut(),
                s.bob,
                "alice's message",
                LINE,
                says(HYDRA_NICK, "after the crash"),
            )
            .await?;
        ctx.net.restart(PRIMARY_LEAF, Default::default()).await?;
        ctx.net.wait_ready(PRIMARY_LEAF, READY).await?;
        let report = ctx.wait_converged().await?;
        assert_identical_states(&report)?;
        let nodes = all_nodes(ctx);
        let nodes: Vec<&str> = nodes.iter().map(String::as_str).collect();
        wait_owner(ctx, &nodes, STANDBY_LEAF, 1).await?;
        no_quit_or_join(ctx, &mut s).await
    }
);

scenario!(
    seeds = SEEDS,
    async fn hydra_hub_split_no_migration(ctx: &mut Ctx) -> anyhow::Result<()> {
        start(ctx).await?;
        let (mut s, token) = session(ctx).await?;
        wait_acked(ctx, &s).await?;
        // carol on hub1, on the primary's side of the split.
        let carol = ctx
            .net
            .irc_connect("hub1", IrcConnectOpts::new("carol"))
            .await?;
        ctx.net.irc_send(carol, &format!("JOIN {CHANNEL}")).await?;
        s.lines
            .expect(ctx.net.as_mut(), carol, "366", LINE, |l| l.command == "366")
            .await?;
        // Three sides with one hub each: no side keeps every hub, a hub split everywhere.
        let side = |a: &str, b: &str| vec![a.to_string(), b.to_string()];
        ctx.net
            .partition(vec![
                side("hub1", PRIMARY_LEAF),
                side("hub2", STANDBY_LEAF),
                side("hub3", OBSERVER_LEAF),
            ])
            .await?;
        s.lines
            .expect(
                ctx.net.as_mut(),
                s.standby,
                "HYDRA DETACHED SPLIT on the standby",
                TAKEOVER,
                |l| hydra("DETACHED")(l) && l.params.get(1).is_some_and(|r| r == "SPLIT"),
            )
            .await?;
        let quit = s
            .lines
            .expect(
                ctx.net.as_mut(),
                s.bob,
                "alice's split QUIT",
                TAKEOVER,
                from(HYDRA_NICK, "QUIT"),
            )
            .await?;
        ensure!(
            quit.params.first().is_some_and(|r| r == "*.net *.split"
                || r.split(' ').count() == 2 && r.split(' ').all(|x| x.contains('.'))),
            "split QUIT reason: {quit:?}"
        );
        // No migration, no suspension: alice keeps talking on her primary's side.
        ctx.net
            .irc_send(
                s.primary,
                &format!("PRIVMSG {CHANNEL} :during the hub split"),
            )
            .await?;
        s.lines
            .expect(
                ctx.net.as_mut(),
                carol,
                "alice's message on her side",
                LINE,
                says(HYDRA_NICK, "during the hub split"),
            )
            .await?;
        let primary = s.lines.all(ctx.net.as_mut(), s.primary).await?;
        ensure!(
            !primary.iter().any(|l| l.contains("HYDRA DETACHED")),
            "the primary was detached: {primary:?}"
        );
        ctx.net.heal().await?;
        let report = ctx.wait_converged().await?;
        assert_identical_states(&report)?;
        let nodes = all_nodes(ctx);
        let names: Vec<&str> = nodes.iter().map(String::as_str).collect();
        wait_owner(ctx, &names, PRIMARY_LEAF, 0).await?;
        // She is back for bob.
        s.lines
            .expect(
                ctx.net.as_mut(),
                s.bob,
                "alice's JOIN after the heal",
                TAKEOVER,
                |l| from(HYDRA_NICK, "JOIN")(l) && l.params.first().is_some_and(|c| c == CHANNEL),
            )
            .await?;
        // A standby attaches on leaf2 again with the generation-0 token.
        let mut attached = None;
        for _ in 0..20 {
            let opts = IrcConnectOpts::new(HYDRA_NICK)
                .from_ip(ALICE_IP)
                .sasl(HYDRA_NICK, password(HYDRA_NICK)?)
                .hydra_attach(&s.id, &token)
                .tls(TlsVersion::Any);
            match ctx.net.irc_connect(STANDBY_LEAF, opts).await {
                Ok(c) => {
                    attached = Some(c);
                    break;
                }
                Err(_) => ctx.net.sleep(500).await?,
            }
        }
        let back = attached.context("no standby attach on leaf2 after the heal")?;
        let sb = s
            .lines
            .expect(
                ctx.net.as_mut(),
                back,
                "HYDRA STANDBY",
                LINE,
                hydra("STANDBY"),
            )
            .await?;
        ensure!(sb.params.get(1).is_some_and(|g| g == "0"), "{sb:?}");
        Ok(())
    }
);

scenario!(
    seeds = SEEDS,
    async fn hydra_merge_after_migration(ctx: &mut Ctx) -> anyhow::Result<()> {
        start(ctx).await?;
        let (mut s, _) = session(ctx).await?;
        wait_acked(ctx, &s).await?;
        ctx.net
            .partition(vec![vec![PRIMARY_LEAF.to_string()]])
            .await?;
        s.lines
            .expect(
                ctx.net.as_mut(),
                s.standby,
                "HYDRA PRIMARY",
                TAKEOVER,
                hydra("PRIMARY"),
            )
            .await?;
        let token = token(ctx, &mut s.lines, s.standby).await?;
        // The promoted session acts during the split.
        ctx.net.irc_send(s.standby, "JOIN #split").await?;
        s.lines
            .expect(ctx.net.as_mut(), s.standby, "JOIN #split", LINE, |l| {
                from(HYDRA_NICK, "JOIN")(l) && l.params.first().is_some_and(|c| c == "#split")
            })
            .await?;
        ctx.net
            .irc_send(s.standby, &format!("PRIVMSG {CHANNEL} :split side"))
            .await?;
        s.lines
            .expect(
                ctx.net.as_mut(),
                s.bob,
                "alice's message",
                LINE,
                says(HYDRA_NICK, "split side"),
            )
            .await?;
        ctx.net.heal().await?;
        let report = ctx.wait_converged().await?;
        assert_identical_states(&report)?;
        let nodes = all_nodes(ctx);
        let names: Vec<&str> = nodes.iter().map(String::as_str).collect();
        wait_owner(ctx, &names, STANDBY_LEAF, 1).await?;
        let report = ctx.wait_converged().await?;
        for (name, st) in &report.states {
            let alice = st
                .state
                .users
                .values()
                .find(|u| u.nick.eq_ignore_ascii_case(HYDRA_NICK))
                .with_context(|| format!("{name}: no alice"))?;
            ensure!(
                alice.channels.contains("#split"),
                "{name}: alice not in #split: {:?}",
                alice.channels
            );
        }
        // leaf1 takes a standby again, with the new generation's token, once the merge applied the session.
        let mut attached = None;
        for _ in 0..20 {
            let opts = IrcConnectOpts::new(HYDRA_NICK)
                .from_ip(ALICE_IP)
                .sasl(HYDRA_NICK, password(HYDRA_NICK)?)
                .hydra_attach(&s.id, &token)
                .tls(TlsVersion::Any);
            match ctx.net.irc_connect(PRIMARY_LEAF, opts).await {
                Ok(c) => {
                    attached = Some(c);
                    break;
                }
                Err(_) => ctx.net.sleep(500).await?,
            }
        }
        let back = attached.context("no standby attach on leaf1 after the merge")?;
        let sb = s
            .lines
            .expect(
                ctx.net.as_mut(),
                back,
                "HYDRA STANDBY",
                LINE,
                hydra("STANDBY"),
            )
            .await?;
        ensure!(sb.params.get(1).is_some_and(|g| g == "1"), "{sb:?}");
        no_quit_or_join(ctx, &mut s).await
    }
);

scenario!(
    seeds = 1,
    async fn hydra_python_client(ctx: &mut Ctx) -> anyhow::Result<()> {
        if ctx.is_sim() {
            eprintln!(
                "SKIP hydra_python_client on {}: the Python client needs real sockets (IRCU3_DOCKER=1)",
                ctx.net.label()
            );
            return Ok(());
        }
        let Some(version) = hydra::python3_version() else {
            eprintln!("SKIP hydra_python_client: python3 not found");
            return Ok(());
        };
        eprintln!("hydra_python_client: {version}");
        start(ctx).await?;
        let mut opts = DemoOpts::new(Mode::Split);
        opts.warmup = Duration::from_secs(4);
        opts.hold = Duration::from_secs(6);
        opts.after = Duration::from_secs(4);
        let mut log = |line: &str| eprintln!("hydra_python_client: {line}");
        let report = hydra::run_demo(ctx.net.as_mut(), &opts, &mut log).await?;
        eprintln!("{}", report.render());
        let failures = report.failures();
        ensure!(failures.is_empty(), "{failures:#?}\n{}", report.render());
        Ok(())
    }
);
