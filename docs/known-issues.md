# Known issues

Problems that are understood, reproducible and not fixed yet. Each entry says what happens, what a network sees, how
to reproduce it and what fixing it would take. Limits by design are in the README's "Known limits" and in
[operating.md](operating.md#limitations).

## A folded base can conflict with a late Partition

**What happens.** During a split, a side's leader cuts the servers it lost out of the watermark (W) as soon as its
`Partition` is effective, so finality and checkpoints keep moving ([mesh-protocol.md](mesh-protocol.md), section 6).
A server cut out that way can still hold a `Partition` of its own that it emitted just before it was isolated and
that never reached anyone. That `Partition` is keyed earlier, so at the heal it wins (of two concurrent `Partition`s,
the earlier one wins at a server that is in both sides). Under it, events of a third server that the first side
already folded into its base below W are foreign. The base then disagrees with the branch the log resolves to.

**What a network sees.** Nothing from the outside. The server detects the conflict (`base_conflicts` in its
counters), rebuilds its history locally (`history_rebuilds`) and converges to the same state as everyone else. It
needs no snapshot and adopts no other server's state.

**How rare.** The 1,000-seed simulator run hit it once in about 3,800 seeds of
`random_partitions_and_heals_converge`: two splits in quick succession, the second isolating the old leader right
after it emitted a `Partition`, while a third server's events reach the new side.

**Reproduce.** `SIM_SEEDS=1 SIM_SEED_BASE=828 cargo nextest run --release -p ircu3-sim --test splits
random_partitions`; the pinned test `random_partitions_seed_828_repairs_its_base_conflict_locally` checks that n2
counts one base conflict and repairs it. The simulator checks accept a base conflict only when it was repaired by a
local rebuild, with no adoption and no snapshot load.

**What a fix would take.** Each option has a cost:

- A later concurrent `Partition` whose side leaves out the earlier one's emitter could take the earlier one back, as a
  `Merge` takes a `Partition` back. That changes branch resolution and makes the race rarer without removing it.
- The lost servers could stay in W until the cutting `Partition` is final. That is correct, but finality, compaction
  and checkpoints would stop for the length of every split, and the history would grow until the heal.

## Heavy packet loss on two of three hubs

`just lag-full` (the lag suites with 50 seeds) has two known failures under loss far beyond a working network:

- `lag packet_loss`, two hubs at 35% loss: the watermark can lag up to 29 s against the suite's 20 s bound.
- `p10_lag p10_link_stays_up_on_a_quiet_lagged_network`, profile D: the P10 link can drop once when the gateway
  loses its hub lease.

Both recover on their own. Slow or lossy paths need larger `hydra_lease_ms` and `partition_settle_ms` (see the README's
"Known limits").
