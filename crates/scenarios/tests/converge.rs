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
        ensure!(
            state.users.len() == requested.len(),
            "expected {} users, got {}",
            requested.len(),
            state.users.len()
        );
        for nick in wanted {
            let folded = casefold_rfc1459(nick);
            let holder = state.nicks.get(&folded).copied();
            let Some(holder) = holder else {
                anyhow::bail!("nobody holds {nick}");
            };
            ensure!(
                requested.get(&holder) == Some(&folded),
                "{nick} is held by {holder}, which did not ask for it"
            );
            for (session, asked) in requested.iter().filter(|(_, a)| **a == folded) {
                let user = &state.users[session];
                if *session == holder {
                    ensure!(
                        casefold_rfc1459(&user.nick) == folded,
                        "holder nick mismatch"
                    );
                } else {
                    ensure!(
                        user.nick.starts_with("Guest-"),
                        "{session} asked for {asked} and lost, but has nick {}",
                        user.nick
                    );
                }
                ensure!(
                    state.nicks.get(&casefold_rfc1459(&user.nick)) == Some(session),
                    "nick index does not map {} to {session}",
                    user.nick
                );
            }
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
