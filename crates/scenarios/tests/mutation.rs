//! Mutation check: the harness must detect a core that applies events in arrival
//! order instead of total order.
//!
//! `just mutation-check` is the real check. It
//! 1. runs the controls: `--test partitions` with `SIM_SEEDS=200` and `just docker-test-quick`
//!    on `ircu3:test`, both on the unmutated core, which must pass;
//! 2. runs `cargo nextest run -p ircu3-scenarios --features ircu3-core/mutation-arrival-order
//!    --test partitions` with `SIM_SEEDS=200`, which must fail, and
//! 3. builds the image `ircu3:mutant` (`--build-arg CORE_FEATURES=mutation-arrival-order`) and runs
//!    `IRCU3_IMAGE=ircu3:mutant just docker-test-quick`, which must fail too.
//!
//! It prints `MUTATION CHECK PASS: harness detected the arrival-order bug` only if both controls
//! pass and both mutant runs fail as test failures (nextest exit code 100) whose output shows a
//! divergence (`state_hash differs`, `not converged`, `oracle found` or `SCENARIO FAILURE`). A
//! failed control, a build error or any other mutant failure fails the check.
//!
//! The ignored test below is the in-process version of step 1:
//!
//! ```sh
//! cargo nextest run -p ircu3-scenarios --features mutation-arrival-order \
//!     --test mutation --run-ignored only
//! ```

use std::panic::{AssertUnwindSafe, catch_unwind};

use ircu3_scenarios::{Ctx, run_scenario, split_groups};
use ircu3_sim::workload::WorkloadConfig;

/// A 2-way partition with nick traffic on both sides: arrival order differs per side, so a core
/// that ignores the total order cannot converge.
async fn split_traffic(ctx: &mut Ctx) -> anyhow::Result<()> {
    ctx.start().await?;
    ctx.wait_ready().await?;
    let sides = split_groups(&ctx.topology);
    ctx.net.partition(sides.to_vec()).await?;
    let config = WorkloadConfig {
        ops: 50,
        ..WorkloadConfig::default()
    };
    for side in &sides {
        ctx.run_workload(side, &config).await?;
    }
    ctx.net.heal().await?;
    ctx.converge_and_check().await?;
    Ok(())
}

/// Whether the core under test is the mutant.
const MUTANT: bool = cfg!(feature = "mutation-arrival-order");

#[test]
#[ignore = "needs the mutant core: --features mutation-arrival-order (see `just mutation-check`)"]
fn mutant_must_fail() {
    if !MUTANT {
        panic!(
            "build with --features mutation-arrival-order; without the mutant this test proves \
             nothing"
        );
    }
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        run_scenario("mutant_split_traffic", split_traffic)
    }));
    assert!(
        outcome.is_err(),
        "MUTATION CHECK FAIL: mutant survived sim (split_traffic passed on every seed)"
    );
}
