//! Operator commands end to end, on the simulator and Docker, every member:
//!
//! - `oper_kill_across_servers`: an operator (the harness's `[[oper]]` block, `TEST_OPER`) on the first hub kills a
//!   user on the last member; the victim gets IRCu's `KILL` and `ERROR :Closing Link` and is closed, a witness on
//!   another server sees `QUIT :Killed (…)`, and every node converges with no trace of the victim.
//! - `oper_classes_flow`: `OPER` answers `381` and names the class and scope; `MODE +O` is `501`; PRIVS
//!   shows the class's privileges; a signed network config that takes `KILL` from the class takes effect without a new
//!   `OPER` (`481`), and one that removes the class de-opers the operator on every node (`MODE -o`).

use std::time::Duration;

use anyhow::{Context, ensure};
use ircu3_harness::IrcConnectOpts;
use ircu3_harness::topology::{TEST_OPER, TEST_OPER_CLASS};
use ircu3_scenarios::{Ctx, IrcLines, prefix_nick, scenario};

/// Budget of one expected line.
const LINE: Duration = Duration::from_secs(15);

scenario!(
    async fn oper_kill_across_servers(ctx: &mut Ctx) -> anyhow::Result<()> {
        ctx.start().await?;
        ctx.wait_ready().await?;
        let members = ctx.topology.members();
        ensure!(members.len() >= 3, "needs three members");
        let (first, middle, last) = (
            members[0].name.clone(),
            members[1].name.clone(),
            members[members.len() - 1].name.clone(),
        );
        let net = ctx.net.as_mut();
        let op = net.irc_connect(&first, IrcConnectOpts::new("op")).await?;
        let victim = net
            .irc_connect(&last, IrcConnectOpts::new("victim"))
            .await?;
        let witness = net
            .irc_connect(&middle, IrcConnectOpts::new("witness"))
            .await?;
        let mut lines = IrcLines::new();
        let (oper, password) = TEST_OPER;
        net.irc_send(op, &format!("OPER {oper} {password}")).await?;
        lines
            .expect(net, op, "381", LINE, |l| l.command == "381")
            .await?;
        for c in [victim, witness] {
            net.irc_send(c, "JOIN #kill").await?;
        }
        // The witness sees the victim either join or, when the victim's JOIN went first, in its NAMES reply.
        lines
            .expect(net, witness, "victim in #kill", LINE, |l| {
                (l.command == "JOIN" && prefix_nick(l) == Some("victim"))
                    || (l.command == "353"
                        && l.params.last().is_some_and(|names| {
                            names
                                .split(' ')
                                .any(|n| n.trim_start_matches(['@', '+']) == "victim")
                        }))
            })
            .await?;
        net.irc_send(op, "KILL victim :across the mesh").await?;
        let error = lines
            .expect(net, victim, "ERROR", LINE, |l| l.command == "ERROR")
            .await?;
        let text = error.params.last().context("ERROR text")?;
        ensure!(
            text.starts_with("Closing Link: victim by ") && text.ends_with("(across the mesh)))"),
            "ERROR: {text}"
        );
        lines
            .expect(net, witness, "the victim's QUIT", LINE, |l| {
                l.command == "QUIT"
                    && prefix_nick(l) == Some("victim")
                    && l.params.first().is_some_and(|r| {
                        r.starts_with("Killed (") && r.ends_with("(across the mesh))")
                    })
            })
            .await?;
        ctx.wait_converged().await?;
        for m in &members {
            let snap = ctx.net.as_mut().state(&m.name).await?;
            ensure!(
                !snap.state.users.values().any(|u| u.nick == "victim"),
                "{} still has the victim",
                m.name
            );
        }
        Ok(())
    }
);

scenario!(
    async fn oper_classes_flow(ctx: &mut Ctx) -> anyhow::Result<()> {
        ctx.start().await?;
        ctx.wait_ready().await?;
        let members: Vec<String> = ctx.topology.members().into_iter().map(|m| m.name).collect();
        ensure!(members.len() >= 2, "needs two members");
        let (first, last) = (members[0].clone(), members[members.len() - 1].clone());
        let admin = ctx.net.network_admin()?;
        let r = ctx
            .net
            .propose_network_config(&first, admin.signed(&members, 1)?)
            .await?;
        ensure!(r.is_confirmed() || r.id().is_some(), "config 1: {r:?}");
        ctx.wait_converged().await?;
        let net = ctx.net.as_mut();
        let op = net.irc_connect(&first, IrcConnectOpts::new("op")).await?;
        let victim = net
            .irc_connect(&last, IrcConnectOpts::new("victim"))
            .await?;
        let mut lines = IrcLines::new();
        let (oper, password) = TEST_OPER;
        net.irc_send(op, &format!("OPER {oper} {password}")).await?;
        lines
            .expect(net, op, "381", LINE, |l| l.command == "381")
            .await?;
        lines
            .expect(net, op, "the class notice", LINE, |l| {
                l.command == "NOTICE"
                    && l.params.last().is_some_and(|t| {
                        t.contains(&format!(
                            "operator of class {TEST_OPER_CLASS} (scope: network)"
                        ))
                    })
            })
            .await?;
        net.irc_send(op, "MODE op +O").await?;
        lines
            .expect(net, op, "501 for O", LINE, |l| {
                l.command == "501" && l.params.get(1).is_some_and(|f| f == "O")
            })
            .await?;
        net.irc_send(op, "PRIVS").await?;
        lines
            .expect(net, op, "270 with KILL", LINE, |l| {
                l.command == "270" && l.params.last().is_some_and(|p| p.contains("KILL"))
            })
            .await?;
        // The class loses KILL: refused without a new OPER.
        let mut config = admin.config(&members, 2)?;
        let class = config
            .oper_classes
            .iter_mut()
            .find(|c| c.name == TEST_OPER_CLASS)
            .context("default class")?;
        class.privs.clear(ircu3_core::privs::Priv::Kill);
        let r = ctx
            .net
            .propose_network_config(&last, admin.sign(config.clone()))
            .await?;
        ensure!(r.is_confirmed() || r.id().is_some(), "config 2: {r:?}");
        ctx.wait_converged().await?;
        let net = ctx.net.as_mut();
        net.irc_send(op, "KILL victim :no").await?;
        lines
            .expect(net, op, "481", LINE, |l| l.command == "481")
            .await?;
        // The class goes: the operator is de-opered everywhere.
        config.version = 3;
        config.oper_classes.retain(|c| c.name != TEST_OPER_CLASS);
        let r = ctx
            .net
            .propose_network_config(&last, admin.sign(config))
            .await?;
        ensure!(r.is_confirmed() || r.id().is_some(), "config 3: {r:?}");
        let net = ctx.net.as_mut();
        lines
            .expect(net, op, "MODE -o", LINE, |l| {
                l.command == "MODE" && l.params.last().is_some_and(|m| m == "-o")
            })
            .await?;
        ctx.wait_converged().await?;
        for m in &members {
            let snap = ctx.net.as_mut().state(m).await?;
            let user = snap
                .state
                .users
                .values()
                .find(|u| u.nick == "op")
                .context("op")?;
            ensure!(user.oper.is_none(), "{m} still has op as an operator");
        }
        let _ = victim;
        Ok(())
    }
);
