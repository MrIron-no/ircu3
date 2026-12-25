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

**Reproduce.** `cargo nextest run --release -p ircu3-sim --test splits random_partitions_seed_828`: the pinned test
`random_partitions_seed_828_repairs_its_base_conflict_locally` runs seed 828 of `random_partitions_and_heals_converge`
on rules 1, where it was found, and checks that n2 counts one base conflict and repairs it. The simulator checks accept a base conflict only when it was repaired by a
local rebuild, with no adoption and no snapshot load.

**What a fix would take.** Each option has a cost:

- A later concurrent `Partition` whose side leaves out the earlier one's emitter could take the earlier one back, as a
  `Merge` takes a `Partition` back. That changes branch resolution and makes the race rarer without removing it.
- The lost servers could stay in W until the cutting `Partition` is final. That is correct, but finality, compaction
  and checkpoints would stop for the length of every split, and the history would grow until the heal.

## Changes that cross on the P10 link

**What happens.** Two changes to one channel, one made on the mesh and one on the P10 side, can be on the link at
the same time, each sent before its server saw the other. Each end then applies them in a different order, and some
pairs end differently on the two ends:

- a `TOPIC` of the same second from both sides (`ms_topic` takes either, `ircd/m_topic.c` 207);
- a `MODE` crossing a `CLEARMODE`, or a `CREATE` crossing a `KILL` of the creator;
- a net burst (a relink, or a member back from a split) crossing a `CREATE`, `JOIN` or `MODE` of the P10 side, and a
  netsplit or a crash removing the last mesh member of a channel while a P10 user parts and rejoins it.

Two real ircu2 servers linked to each other end the same way: neither line carries what its sender had seen, so the
receiving server cannot tell a crossing from an ordinary change. ircu3 keeps ircu2's behaviour here; the gateway
does not detect crossings.

**What a network sees.** Rarely, after such a crossing, one channel differs between a mesh client's view and a P10
client's (a mode, a topic time, an op). It stays until a later change from either side sets that value again, as
between two ircu2 servers.

**How it is tested.** The P10 border fuzz (`p10_fuzz`) checks that both sides hold exactly the same state after
every settle point. It spaces a channel change from the other side's last change of that channel by the link lag
plus 3 s, and treats a split, heal, crash or relink as a change of every channel once its effects can have landed, so
that what it finds is a divergence of ours, not one of these races. While the P10 link is being linked again it waits
until both net bursts have ended (`EB` and `EA` both ways) before either side changes a channel. The real-ircu2 soak
(`gateway_ircu2`, testing.md "Soak") spaces its changes the same way.

## What a P10 net burst does not carry

**What happens.** After the P10 link is linked again, a few things can differ between the sides, as they do between
two ircu2 servers relinking:

- **Ban setter and time.** A `BURST` carries ban masks only. ircu2 records a ban it learns from a burst as set by `*`
  at the time the burst arrived (`ms_burst`, `ircd/m_burst.c`), so its ban list shows `*` and the relink time where
  the mesh shows who set the ban and when. Each server lists the bans set by `MODE` newest first and appends the bans
  of a burst after them, so the two sides list the bans either learned from the other in another order.
- **A limit and key the older burst wipes.** When ircu2 takes the older timestamp of a burst, it clears its channel
  modes but not its limit and key: it announces `-l` and `-k` to its clients when the burst carries a mode string
  without them (`MODE_PARSE_WIPEOUT`, `ircd/channel.c` `mode_parse`), yet keeps both in force and in its `MODE`
  replies (`ms_burst`, `ircd/m_burst.c`, clears only the mode flags). The mesh, taking the older side the same way,
  drops its limit and key, so after the relink the ircu2 server can keep a `+l` or `+k` the mesh does not have. Two
  ircu2 servers relinking end the same way.
- **A cleared topic.** A server bursts a channel's topic only when there is one (`send_channel_modes`,
  `ircd/channel.c`). If one side cleared a channel's topic while the link was down and the other side set one
  earlier, the side that cleared it refuses the older topic and sends nothing back: one side keeps the topic, the
  other has none.
- **Hidden members of a `+D` channel.** A burst does not say which members are still hidden. The receiving server
  hides every member without op or voice that the burst brings into a channel it holds as `+D` (`ms_burst`), whether
  or not the sending side shows it (a member revealed by speaking or setting the topic stays shown there), and it
  shows every one when it does not hold the channel as `+D` (a member still hidden on the sending side included).

**What a network sees.** The ban list's setter column, a topic present on one side only, a limit or key on the ircu2
side only, or a member of a `+D` (or `+d`) channel listed in `NAMES` and `WHO` on one side and hidden on the other,
until the ban is set again, the topic is set or cleared again, the limit or key is set or removed again, or the
member speaks, is voiced or opped, or leaves.

**How it is tested.** The soak compares ban lists without setter and time for a ban either side holds from a burst,
and without their order after the other bans, which it compares in order; it does not clear topics while the link is
down, and drops the link only in seeds that do not set `+D` (even seeds; odd seeds set `+D` and keep the link up).
After a relink it accepts a limit or key that only ircu2 still holds, until a later change of that mode reaches
both sides; bans set in one `MODE` line are compared in any order, and ban times may differ by one second.

## Heavy packet loss on two of three hubs

`just lag-full` (the lag suites with 50 seeds) has two known failures under loss far beyond a working network:

- `lag packet_loss`, two hubs at 35% loss: the watermark can lag up to 29 s against the suite's 20 s bound.
- `p10_lag p10_link_stays_up_on_a_quiet_lagged_network`, profile D: the P10 link can drop once when the gateway
  loses its hub lease.

Both recover on their own. Slow or lossy paths need larger `hydra_lease_ms` and `partition_settle_ms` (see the README's
"Known limits").
