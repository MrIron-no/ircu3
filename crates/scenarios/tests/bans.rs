//! Global bans end to end, on the simulator and Docker, every member (test
//! networks render `config_opercmds = true`):
//!
//! - `gline_split_merge`: during a 2-way split an operator (`TEST_OPER`) on one side G-lines a user of the other side
//!   (`victim@<host>`: on Docker every client connects from the same host); the user stays until the heal, then the merge
//!   enforces the G-line (G-line enforcement, `merge_sides_at` at the Merge's stamp): the user's server sends it `465` and `ERROR …
//!   (G-lined (<reason>))` and closes it, and every node converges with the G-line kept and no trace of the user.

use std::time::Duration;

use anyhow::{Context, ensure};
use ircu3_harness::IrcConnectOpts;
use ircu3_harness::topology::TEST_OPER;
use ircu3_scenarios::{Ctx, IrcLines, prefix_nick, scenario, split_groups};

/// Budget of one expected line.
const LINE: Duration = Duration::from_secs(20);

scenario!(
    async fn gline_split_merge(ctx: &mut Ctx) -> anyhow::Result<()> {
        ctx.start().await?;
        ctx.wait_ready().await?;
        let [a, b] = split_groups(&ctx.topology);
        let (op_on, victim_on) = (a[0].clone(), b[0].clone());
        let net = ctx.net.as_mut();
        let op = net.irc_connect(&op_on, IrcConnectOpts::new("op")).await?;
        let victim = net
            .irc_connect(&victim_on, IrcConnectOpts::new("victim"))
            .await?;
        let mut lines = IrcLines::new();
        let (oper, password) = TEST_OPER;
        net.irc_send(op, &format!("OPER {oper} {password}")).await?;
        lines
            .expect(net, op, "381", LINE, |l| l.command == "381")
            .await?;
        net.irc_send(victim, "JOIN #gline").await?;
        // The victim's own JOIN shows its user@host (the operator might see it in NAMES only).
        let join = lines
            .expect(net, victim, "the victim's JOIN", LINE, |l| {
                l.command == "JOIN" && prefix_nick(l) == Some("victim")
            })
            .await?;
        // `victim@<host>`: the user part tells the victim from the operator, who may share its host (Docker).
        let mask = join
            .prefix
            .as_deref()
            .and_then(|p| p.split_once('!'))
            .map(|(_, uh)| uh.to_string())
            .context("the victim's user@host")?;
        ctx.net.partition(vec![a.to_vec(), b.to_vec()]).await?;
        // Both sides partition (a later heal is then a Merge).
        ctx.sleep(2 * ircu3_core::rules::PARTITION_SETTLE_MS)
            .await?;
        let net = ctx.net.as_mut();
        net.irc_send(op, &format!("GLINE +{mask} * 3600 :split ban"))
            .await?;
        ctx.sleep(1_000).await?;
        let snap = ctx.net.as_mut().state(&victim_on).await?;
        ensure!(
            snap.state.users.values().any(|u| u.nick == "victim"),
            "the victim's side saw the G-line during the split"
        );
        ensure!(
            snap.state.glines.is_empty(),
            "{victim_on} has a G-line during the split"
        );
        ctx.net.heal().await?;
        let net = ctx.net.as_mut();
        lines
            .expect(net, victim, "465", LINE, |l| {
                l.command == "465" && l.params.last().is_some_and(|t| t == "split ban")
            })
            .await?;
        let error = lines
            .expect(net, victim, "ERROR", LINE, |l| l.command == "ERROR")
            .await?;
        let text = error.params.last().context("ERROR text")?;
        ensure!(
            text.starts_with("Closing Link: victim by ")
                && text.ends_with(" (G-lined (split ban))"),
            "ERROR: {text}"
        );
        ctx.wait_converged().await?;
        for m in ctx.topology.members() {
            let snap = ctx.net.as_mut().state(&m.name).await?;
            ensure!(
                !snap.state.users.values().any(|u| u.nick == "victim"),
                "{} still has the victim",
                m.name
            );
            ensure!(
                snap.state
                    .glines
                    .contains_key(&ircu3_core::rules::casefold_rfc1459(&mask)),
                "{} lacks the G-line",
                m.name
            );
        }
        Ok(())
    }
);
