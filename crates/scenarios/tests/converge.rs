//! Walking-skeleton scenarios: a started topology converges on probes and on users with
//! colliding nicks, identically on the simulator and Docker.

use std::collections::{BTreeMap, BTreeSet};

use anyhow::ensure;
use ircu3_core::ids::{OriginId, SessionId};
use ircu3_core::rules::casefold_rfc1459;
use ircu3_harness::network::InjectOp;
use ircu3_scenarios::{Confirmed, Ctx, assert_identical_states, scenario};

scenario!(
    async fn probes_converge(ctx: &mut Ctx) -> anyhow::Result<()> {
        ctx.start().await?;
        let ops = (0..10).map(|value| InjectOp::Probe { value }).collect();
        let results = ctx.inject_round_robin(ops).await?;
        let mut confirmed = Confirmed::new();
        confirmed.record_all(results.iter().map(|(_, r)| r));
        ensure!(
            confirmed.len() == 10,
            "expected 10 confirmed probes, got {results:?}"
        );
        // A probe is keyed by its origin and value.
        let expected: BTreeSet<(OriginId, u64)> = results
            .iter()
            .zip(0..)
            .filter_map(|((_, r), value)| r.id().map(|(origin, _)| (origin, value)))
            .collect();

        let report = ctx.wait_converged().await?;
        ensure!(
            report.nodes == ctx.net.nodes(),
            "not every node converged: {:?}",
            report.nodes
        );
        for (name, s) in &report.states {
            ensure!(
                s.state.probes.len() == 10,
                "{name} has {} probes, expected 10",
                s.state.probes.len()
            );
            ensure!(
                s.state.probes == expected,
                "{name} probes {:?} != injected {expected:?}",
                s.state.probes
            );
        }
        assert_identical_states(&report)
    }
);

scenario!(
    async fn users_and_nicks_converge(ctx: &mut Ctx) -> anyhow::Result<()> {
        ctx.start().await?;
        // Every nick is requested once per node, so each is contended across servers. Mixed
        // case checks that collisions use the casefolded nick.
        let wanted = ["alice", "Bob", "[carol]"];
        let nodes = ctx.net.nodes();
        let mut ops = Vec::new();
        let mut requested: BTreeMap<SessionId, String> = BTreeMap::new();
        for nick in wanted {
            for i in 0..nodes.len() {
                let session = ctx.session_id();
                let asked = if i % 2 == 0 {
                    nick.to_string()
                } else {
                    nick.to_uppercase()
                };
                requested.insert(session, casefold_rfc1459(&asked));
                ops.push(InjectOp::Connect {
                    session,
                    nick: asked,
                    ident: format!("u{i}"),
                    host: format!("host{i}.example"),
                });
            }
        }
        let results = ctx.inject_round_robin(ops).await?;
        let mut confirmed = Confirmed::new();
        confirmed.record_all(results.iter().map(|(_, r)| r));
        ensure!(
            confirmed.len() == requested.len(),
            "expected {} confirmed connects, got {results:?}",
            requested.len()
        );

        let report = ctx.wait_converged().await?;
        assert_identical_states(&report)?;
        let state = &report.states[0].1.state;
        // IRCu's nick collision rule (`m_nick.c` 408-497) kills the losers: a requester still there holds the nick
        // it asked for, and at most one is left per nick.
        for (session, asked) in &requested {
            if let Some(user) = state.users.get(session) {
                ensure!(
                    casefold_rfc1459(&user.nick) == *asked,
                    "{session} asked for {asked} but has nick {}",
                    user.nick
                );
                ensure!(
                    state.nicks.get(asked) == Some(session),
                    "nick index does not map {asked} to {session}"
                );
            }
        }
        for nick in wanted {
            let folded = casefold_rfc1459(nick);
            let left = requested
                .iter()
                .filter(|(s, a)| **a == folded && state.users.contains_key(s))
                .count();
            ensure!(left <= 1, "{left} users hold {nick}");
        }
        ensure!(
            state.nicks.len() == state.users.len(),
            "nick index has {} entries for {} users",
            state.nicks.len(),
            state.users.len()
        );
        Ok(())
    }
);
