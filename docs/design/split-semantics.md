# IRCu split semantics as epoch branches with a burst merge

Requirements: IRCu split and merge outcomes; a split never freezes anything on either side; majority only where
safety needs it (network config and membership); splits may last very long (hours, days, permanently) and must cost
nothing proportional to their length; room for Hydra (hydra.md).

## Target semantics (ircu2 source)

| Situation | Rule |
|---|---|
| Split | Far users QUIT `*.net *.split`; channels left empty are deleted. |
| JOIN of a missing channel | Created with `created = event stamp`; joiner gets op. |
| Merge, different TS (`m_burst.c` 281–360) | Older `created` wins. Newer side: modes, key, limit, bans wiped, topic cleared, members kept but deopped/devoiced. From rules version 2 the TS compares in whole seconds, as ircu2's channel TS: instances created in the same second are an equal TS. |
| Net Rider (`m_burst.c` 290–321) | If the winner is +i, or +k with a different key, newer-side members are KICKed "Net Rider"; invites cleared. |
| Merge, equal TS (pre-split channel; from rules 2 also instances of the same second) | Union of members with their own status; flags ORed; key: smaller under `ircd_strcmp` (`channel.c` 2567); limit: smaller (`channel.c` 2453); bans union, encompassed masks dropped (order-free). |
| Topic (`m_topic.c` 204–210) | Newer `set_at` wins on equal TS. |
| Nick collision (`m_nick.c` 408–497) | New `User.nick_ts`, compared in seconds. User name or IP differ → older nick survives; same → newer survives; equal TS → both killed. |

No zannel ±4 s tolerance needed: empty channels are never kept.

**Channel TS in seconds.** A channel's `created` is a full `Stamp` (milliseconds, counter, server, incarnation); ircu2
knows only its TS in seconds. On rules version 1 the merge compares the full stamps, so of two instances created in
the same second (two mesh-native channels created milliseconds apart, or one TS adopted from P10 through two origins,
which `ts_stamp` makes stamps of different servers) the later one loses as if its TS were newer: wiped, deopped and
possibly kicked as Net Riders. From rules version 2 (`rules::CHANNEL_TS_SECONDS_RULES`) every instance created in the
oldest second wins and they merge as an equal-TS burst; the merged channel takes the oldest full stamp among them, so
the outcome does not depend on side order. The soft kicks and the newer members' fork op (below) match against the
winners by the same rule. The client layer follows: on rules 2 a client's instance counts as lost (its topic cleared
before the burst) only if the merged TS is older in seconds. Everywhere else the channel TS is already compared in
seconds: the P10 `BURST`, `JOIN`, `CREATE`, `MODE` and `TOPIC` timestamps (`apply_p10`, `p10::strict`), a service's
burst join and timestamped `MODE` (`apply_service`, `service::check`) and the gateway's diff, whose channels carry
the TS in seconds.

## Design

### Core
- New payloads (variants 18 and 19; 17 is `UserMode`): `Partition { side, cut }` (cut = emitter's contig for
  origins outside `side`); `Merge { sides: Vec<SideRef { side, cut, max_stamp, hash }> }`.
- `State`: `User.nick_ts: Stamp`, `State.side: Option<BTreeSet<ServerId>>`.
- Apply `Partition`: remove every user not attached to `side` (deletes emptied channels); set `state.side`.
  (Since "Soft split" below, the `Partition` keeps those users as soft users and a `Netsplit` event removes them.)
  `attached` = owner server in side today; Hydra turns it into an attachment set.
- Apply `Merge`: `state = merge::merge_sides(&blobs)` — pure, n-ary, permutation-invariant
  (`core/src/merge.rs`): lattice fields (rules version, restarted, highest valid signed network config), users
  union by `SessionId` (same session on two sides merges — Hydra), nick-collision rule, channels per the table above.
- Log branch placement: after a `Partition`, events of outside origins with `seq > cut` are foreign (held, never
  applied). After a `Merge`, post-cut events are placed after M (keeps per-origin FIFO; not those of
  an incarnation older than one M's cut names, which are foreign: "Restarts in a split" 13); pre-cut events of the
  other side are subsumed. The Log is rebuilt from the merged state at M; the branch log is dropped once M is
  final. Concurrent overlapping Merges: lowest `(stamp, origin)` wins, except over a Merge that was already final
  where the lower one arrived late (stamped at or below that node's base frontier): the final one stays. A snapshot
  does not say which of its held Merges came late at the provider; the loader takes a held Merge that conflicts with
  a folded one as late, since the provider could not have folded that one otherwise.

### Node
- Partition: emitted by the side leader (min `ServerId` of `visible`) when `visible ⊊ state.side` has been
  stable for `partition_settle_ms` (default 2000). Visibility hiding still gives clients the immediate QUIT; the
  old no-op-join/433 behaviour remains only for that ≤2 s window.
- Heal: the leader of a visible set spanning ≥2 branches fetches each foreign branch's `SideState` (snapshot
  frames, content-addressed chunks), then emits `Merge`. A node missing blobs stalls and fetches by hash.
- No cross-branch replay; W and the archive count only members of `state.side` (no archive for the far side);
  `Confirmed` needs only a same-side peer ack; Exclude/Readmit remain only for old incarnations within a branch.
- Split vs dead: no distinction needed — a gone side costs O(members) bookkeeping, no events. Members are only
  removed by the signed config (majority).
- Pruning: a final Merge is a prune horizon; a periodic single-side Merge checkpoint bounds memory without
  splits, replaces invariant H and restores snapshot join. With the history below a Merge pruned, a node keeps its
  base right after the latest Merge it folded, and a base conflict (rule R) is rebuilt from there over the events it
  holds since, as after a snapshot load, instead of adopting a peer's snapshot. Such a conflict comes, for example,
  from a Merge that reaches the producer of a side state it names after that offer ran out there: the leader heard
  the offer late over a slow path, and the producer had since folded later events of its own that the Merge places
  after itself.

### Client layer
`diff(shown, project(...))` already produces the lines: split → QUIT `*.net *.split`; recreate → JOIN with `@`;
merge → JOINs + server `MODE +o/+v`; losing side gets server `MODE -o… -flags -k -l -b…` and TOPIC change;
Net Riders get KICK "Net Rider"; collision losers are killed (`436`, `ERROR :Closing Link` to their own client,
`QUIT :Killed (<server> (<reason>))` to the others). 433/401 split special cases become
dead code after the Partition. Large netjoins vs SendQ: exempt merge flushes up to 2× the cap; later IRCv3
`batch netjoin`.

### Hydra sessions across a split
A `Partition` whose side keeps every hub of the current side (`NetRole::Hub` in the signed config) is a **leaf
failure**: Hydra may promote a standby there, and a resumable session whose owner it cut off is held as an orphan.
Any other `Partition` is a **hub split**: users go exactly as above (kept with their owner, removed elsewhere with the
`*.net *.split` QUIT), Hydra sessions included, and nothing is held for a resume; at the heal the `Merge` brings them
back (a one-sided union, or the higher generation). The quorum of A1 governs network configs only. See hydra.md.

## Attacker analysis
Forcing a split in a mesh means cutting every path between two groups. Split-riding yields op only in a newer,
side-local copy — deopped and wiped at merge, kicked if the real channel is +i/+k. Equal-TS takeover needs op you
already had. Nick collisions: you only win a nick claimed after yours by another user (the newer of two different
users is killed); a takeover of your nick from your own user name and IP kills your older session, as in IRCu.
Nothing freezes, so DDoS buys only temporary side-local copies.

**Three-way merge for equal TS** (the default, see A4): the fork-point state lets one-sided removals (-i, unban, -k)
survive and members who were op in the older instance keep op after recreating. The P10 border translates to strict
IRCu outcomes where it meets real ircu servers.

## Addendum A: automatic quorum recovery and config reconciliation

Losing the voting majority reconciles and is fixed automatically; there is no manual override.

### A1. Quorum derived from the log; long absence suspends votes
- Apply derives the quorum from state, so every node agrees; the `votes` number a `NetworkConfig` claims is
  ignored.
- `State.absent_since: BTreeMap<ServerId, Stamp>`: a `Partition` sets it for members outside `side` (if not set);
  a `Merge` clears every server in the merged sides; servers in no merging side keep the earliest value (`min`).
- `suspended(t) = { s : t.wall_ms − absent_since[s].wall_ms ≥ q.suspend_ms }`, evaluated at the stamp of the event
  that needs it (no extra event).
- `quorum_ok(state, t)`: `2*side_votes > eff_total` and `eff_total ≥ q.floor_votes`, where `eff_total` counts
  non-suspended members.
- `NetConfig.quorum: NetQuorum { suspend_ms = 3_600_000, floor_votes = 1 }` (serde default; changes the canonical
  encoding → re-sign). `check()` rejects `suspend_ms < 10 × partition_settle_ms`.
- One hour: far longer than a netsplit, restart or flap; short enough to reconfigure the same day. Absence must be
  continuous (any Merge including the server clears it), so flapping never reaches the timeout. A returning member
  gets its votes back immediately (the safe direction).
- Used by apply (`network_config`), the node pre-check (`network.rs:77`, advisory), and rules activation (only
  non-suspended members must advertise; one dead member no longer blocks activation).
- Majority still only governs network config and membership; users and channels never consult it.

### A2. Reconciling config chains that diverged
Both sides of a long split can regain quorum and apply admin-signed configs; the Merge reconciles them without
the admin key at runtime.
- The chain becomes a DAG: `ChainEntry::Signed { signed, quorum }` and `ChainEntry::Merged { parents, version }`
  (content recomputed, never trusted). `verify_chain` checks signed entries against their parent's `admin_key`
  and merged entries by re-running `merge_configs`; genesis stays pinned via `admin_root`: every root must carry it
  (`verify_chain_rooted`, see "Trust in the config chain" under A3).
- `merge_configs(ancestor, tips)`, pure and n-ary, per-field changes against the latest common ancestor:
  - **Rule V:** a side may only reconfigure members it contained. A change to member `m` survives only if `m` was
    in the side when applied, or `m` is in none of the merging sides. A minority removing the "dead" majority is
    discarded as soon as the majority shows up alive in the Merge; a removal of an own-side member stands.
  - Additions kept; the same `ServerId` added on two sides with different entries → the side containing it wins,
    else the conflict rule.
  - Links: three-way set merge, then drop links whose ends aren't both members.
  - Features, quorum parameters, name, `admin_key`: a one-sided change is taken.
  - Conflict (both changed a field differently): the side with more absolute `side_votes` (ancestor weights)
    wins; tie → lower `blake3(encode(config))`.
  - Merged `version = max(tips) + 1`; an in-flight signed config at or below it is refused `NotNewer`.
  - Members removed by the merged config lose their users in `merge_sides`.

### A3. Attacker who isolates a minority
Only an admin signature can change config: without the key nothing is created (replays → `NotNewer`). With a
misused signature on an isolated minority, Rule V discards changes to majority members at merge and field
conflicts go to the majority; what survives is limited to the minority's own servers and untouched fields, all
admin-signed. Suspension depends on stamps bounded by `MAX_FUTURE_SKEW_MS` and continuous absence, so it can't be
sped up. A lone 0-vote leaf never reaches quorum (floor). Same trust limit as today: a compromised member can
forge `Partition` events, bounded by the admin signature.

#### Trust in the config chain
Invariant: even a compromised mesh member cannot change the network config without the admin's signature, i.e.
without a chain every root of which carries the network's genesis admin key (`State::admin_root`, the node's pinned
`NodeConfig::admin_key`). Two holes are closed:
- **A foreign root merged in.** `verify_chain` accepted any parentless `Signed` entry signed by its own key, and a
  `Merged` entry over unrelated roots took the "strongest" tip whole, weighed by that tip's own config votes and the
  side its `MergeParent` claims, both written by the entry's author. The node checked only the chain's *first* entry
  (`rebase::rooted_at`), so a chain `[admin v1, admin v2, self-signed root F (name ground so it sorts after v1),
  Merged{v2, F}]` put F's config (its admin key and members) into effect, through a snapshot (`rebase::load`) or a
  Merge's side state. Now `merged_config` refuses tips without a common ancestor (`BadParent`), so a verified chain
  has exactly one root, and `netconfig::verify_chain_rooted(chain, root)` (every parentless entry carries `root`;
  `None` admits only the empty chain) is the single trust check: `State::validate` (rooted at the state's own
  `admin_root`), `State::chain_rooted_at(pinned)` (also `admin_root == pinned`) for a snapshot's base and loaded
  state, `rebase::rooted_at` in the node's adoption backstop (`unbacked_network`), and the seed bootstrap
  (`verify_chain_for`).
- **Unverified side chains in a merge.** `merge_chains` unioned every side's entries without checking signatures, so
  a side state with a forged entry made the merged chain the forger's and unverifiable, halting every node for good
  in `unbacked_network`. `merge_chains(chains, root)` now drops a side's chain that does not verify rooted at `root`;
  chains of two different (admin-signed) roots, possible only if both sides of a split applied a different first
  config, keep the root of the strongest head and drop the rest, so the result always verifies. `merge_sides` takes
  `admin_root` as the sides' common root (`None` if they differ, so no chain survives), never the minimum.
- **Merge side states are not trusted.** A side state is whatever bytes hash to its `SideRef`, served by any peer
  (`Log::provide_blob` checks only the hash). And a member *can* get a Merge naming side states of its own making
  applied outside any real heal: a checkpoint is a one-side `Merge` that nothing ties to the leader or to a heal (the
  Log checks only that its `SideRef` names the branch side with a covering cut, which every member knows), and a
  one-side Merge takes its side state whole. So `apply_split::merge` makes a Merge inert unless every side state
  carries the applying state's `admin_root` and a chain rooted there that ends at its config
  (`State::chain_rooted_at`). The decision depends on the blobs and the genesis root only, so every node makes it
  alike (no stall, no halt, no divergence); honest side states always pass, since apply only builds rooted chains.
  What stays trusted, as before, is the rest of a side state or snapshot (users, channels): a member is trusted for
  that content as for the events it relays; the config is what the admin signature protects.
Tests: `core/tests/config_trust.rs` (chain, merge and apply level), node `forged_snapshot_with_a_foreign_root_merged_in_is_not_adopted`
and `a_member_checkpoint_with_a_forged_side_state_is_inert` (a member's forged checkpoint in a three-hub mesh).

### A4. Interactions
- `absent_since` and the chain DAG are lattice fields in `merge_sides`; `merge_configs` runs before users and
  channels so later steps see the final membership.
- **KILL on nick collision:** the losing session is removed with reason `Killed (*.net (overruled by older nick))`
  (`m_nick.c` 408-497 rules, the same function as for a nick claim in the log and a P10 `NICK`). The state records
  the kill (`State::nick_kills`, not replicated), so the client layer closes the client at once with `436` and
  `ERROR :Closing Link …` and the P10 border sends the tree a `KILL` with the reason.
  Under Hydra a KILL ends the whole session; the same `SessionId` on two sides is one user, not a collision.
- **Three-way merge (default):** each side's blob carries `fork_base` (channel modes, lists, topic just before
  its Partition; a stack per nested partition, bounded by membership). Equal TS: a one-sided change wins; both
  changed → IRCu rule; neither → base. Different TS: on the newer side, members who were op in the older instance
  at their fork keep op; the rest follows IRCu. The P10 border translates to strict IRCu.

## Addendum B: beacon traffic reduction
A naive design has every server flood a Beacon every 500 ms across the mesh, each carrying a full `view` map: per link
O(N) frames per interval of O(N) size, i.e. O(N²) per link even when idle (≈1.5 KB/s at 6 nodes, ≈25 KB/s at 50,
≈100 KB/s at 100). Liveness and visibility therefore: (1) replaces per-origin beacon relaying with
one digest frame per link per interval carrying the latest known state of every origin; (2) suppresses an
origin's beacon content when its events in the last interval already carried it; (3) backs the interval off when
idle (e.g. to 2 s) with the reachability timeout scaled accordingly; (4) send `view` as a delta. Idle per-link
overhead is O(N) bytes per interval, and liveness and split detection latency are unchanged.

## Messages across a heal
Client messages (PRIVMSG, NOTICE, TAGMSG and the other message kinds) are not log events: they are flooded (frame kind 9) and
buffered per origin (`node/src/msgbuf.rs`), released once the sender's event `after_seq` is applied,
never retransmitted.

**Expected (IRCu).** What a server sends after the link is up follows its burst on that link, so a message sent once
the sender's server shows the target arrives, after the netjoin; one sent while the target is absent gets `401` and
never arrives. Here: no silent loss of a message the sender's server accepted (no `401`), no duplicate, per-origin
order kept, and the receiver sees the netjoin (`JOIN`) before the message. A channel message sent after the links are
up but before the sender's server shows the other side reaches the other side's members after the netjoin, as in IRCu
(the sender's burst precedes it on the link), as long as that netjoin comes within the dependency timeout (10 s);
one sent while no path led there is lost (no retransmission), as before.

**Windows found** (sim `heal_messages.rs`, `[h1 l1] | [h2 l2]`, messages every 10 ms through the heal):
1. *Before the Merge reaches the sender's server* and *before the sender's server shows the target* (short split): `401`, nothing delivered. Correct.
2. *Merge applied at the sender's server, not yet at the receiver's.* Safe already: the message depends on the sender's
   own events, which the receiver holds as foreign (or whose server it does not show) until it applies the Merge, and
   the Merge makes the other side visible in the same call (`sync_split`).
3. *Lost: the sender's server shows the target, the target's server does not show the sender yet* (no Partition: a
   split shorter than `partition_settle_ms` past the reachability timeout). Each server passes the
   caught-up gate (`Liveness::visible_next`) at its own tick; a message accepted after the sender's tick reached the
   receiver before its tick, was released (its dependency was a pre-split event, applied everywhere), and the irc layer
   dropped it as split-hidden (`dropped_hidden`).
4. *Lost: overtaken at the stream start.* The links come back one by one; a message sent over the first path back
   (l1-h2-l2) was overtaken by the next one over the direct l1-l2 link that came up just after. The overtaking one
   started the origin's message stream at the receiver (first seen, or first above the floor after
   `forget_unreachable`), and the first arrived below `next`: a duplicate, dropped.

**Fix** (`msgbuf.rs`, `node/messages.rs`):
- A blocked head is released only when its dependency is applied **and its origin's server is visible here**
  (`MsgBuf::release` takes the visible set). It waits for the netjoin instead of being dropped; past the dependency
  timeout it is dropped and counted (`msg_hidden_timeouts`, new counter, apart from `msg_dep_timeouts`). The node runs
  `release_messages` after every input, the tick's visibility recompute included, and the irc layer renders the view
  diff (the netjoin) before queued deliveries, so the `JOIN` comes first. The irc layer's `dropped_hidden` check stays
  as a backstop.
- **Overtaken at the start:** the first message seen from an origin (or the first above the floor after
  `forget_unreachable`), at `first`, no longer sets `next` to itself. `next` is set to the lowest `msg_seq` that may
  still come before it: 1 for an origin never heard from (an origin's `msg_seq`s are contiguous from 1), else the floor,
  but at most `MSG_CAP` below `first`. What lies between is an ordinary gap: a message that arrives within the gap
  timeout takes its place in order before `first`, and after the timeout the gap is skipped. While `next` is below
  `first` the `msg_seq` window counts from `first` (`MsgBuf::first`), so the stream can go on above it. A stream that
  starts exactly at that lowest `msg_seq` (an origin's first message, or the floor itself) has no gap and is released at
  once; one that starts above it waits up to the gap timeout (2 s) before its first release. That costs a node that
  comes up, or comes back after a split, in the middle of a busy origin's stream that wait once per origin; in exchange
  no message is lost for being overtaken at the start, whether or not the origin is visible here. Per-origin FIFO
  holds: `blocked` is filled in `msg_seq` order only. (A first variant, superseded, accepted such a message late as the
  new head of `blocked` while nothing of the stream had been released; it still lost a message overtaken at an origin
  already visible here, whose stream was released at once. A variant that delivered a late message after the ones that
  overtook it failed `adversarial::message_flood_under_partitions` on order.)

No frame or core change; `MsgBuf` gains `first` (`serde(default)`, handover-compatible; the superseded variant's
`start` is ignored when decoding an older state).

Tests: `msgbuf` units `a_hidden_origin_waits_until_visible`, `a_first_message_late_is_delivered_before_the_one_that_overtook_it`,
`a_stream_start_gives_up_on_what_it_overtook_after_the_gap_timeout`, `a_stream_start_waits_for_at_most_cap_below_it`,
`a_middle_message_late_is_delivered_in_order`, `a_first_message_late_while_hidden_comes_first_once_shown`,
`a_new_incarnation_waits_for_its_first_message`; node tests `a_first_message_overtaken_on_another_path_is_delivered_first`,
`a_middle_message_overtaken_on_another_path_is_delivered_in_order`, `a_stream_over_two_paths_is_delivered_once_in_order`,
`a_stream_first_seen_in_the_middle_waits_the_gap_timeout`; sim `feature_lag::resume_under_lag_first_message_overtaken`
(a link drop under 400 ms lag and 5% loss sends the first line of a stream round a longer path; the receiver had never
heard from the sender, whose server was visible there); sim `heal_messages.rs`:
`a_message_accepted_before_the_receiver_shows_the_sender_arrives_without_a_partition` (window 3; asserts the window
opened), `a_message_accepted_before_the_receiver_applies_the_merge_arrives` (windows 1-2, tree and full mesh, both
directions, hub and leaf senders), `a_message_overtaken_by_a_link_that_came_up_later_arrives` (window 4, the second
message 0-58 ms after the direct link), and the randomized `random_heal_windows_lose_no_accepted_message` (topology,
split length with or without a Partition, per-node delays, cross links back in random order, messages both ways at
random intervals; `SIM_SEEDS`). Each checks: accepted PRIVMSG exactly once, refused never, channel message at most once
and exactly once when the step's PRIVMSG was accepted, order, and the netjoin `JOIN` before the first message after a
split `QUIT`. Without the visibility gate the first and third fail, and the randomized one; without the late window the third fails.

## Visible to the network
A server's `visible` set is what *it* shows; nothing in it says whether others show *it*. A Ready server that others do
not show is a silent outage: its process, links and `/summary` health look fine, and clients connect.

- **`/summary`** (`summary::Summary`): `visible_to_network` (false while `unseen_by` is not empty), `unseen_by`
  (`Node::unseen_by`: reachable servers that report another branch, and, while this node is outside its own branch's
  side, every reachable server of its branch too) and `hidden_reachable` (reachable servers not shown here). The node
  knows only the branch reasons; another server may also hide this one while it lacks its latest events (the caught-up
  gate), which this node cannot see. `/state` carries `unseen_by` too.
- **Log.** The irc layer warns once a gap (`unseen_by` or `hidden_reachable` non-empty while Ready) has lasted
  `VISIBILITY_WARN_MS` (30 s, `server/visibility.rs`), naming the servers, and logs again when it ends. Heals, joins by
  snapshot and growth checkpoints close such gaps in a few seconds, so a warning means something is stuck.
- **Clients get nothing new.** ircu2 has no such state (a server is linked or it is not), so a client connecting
  meanwhile is answered as on any server. A notice would tell a user about mesh internals they cannot act on; the
  operator signal above is where it belongs.

## Lagging servers and flapping links

Measured with the simulator's link impairments (`sim/src/net.rs` `Impairment`: latency, jitter, TCP-like loss,
bandwidth with the host's write limits, black holes) in `sim/tests/lag.rs`: one leaf, one hub, two hubs or every link
impaired under client load, from just under the reachability timeout to minutes. Nothing waits for a lagging server:
clients on the other servers see PRIVMSG, JOIN, MODE and NICK with the latency of their own path in every scenario.
Two things did not hold, and one behaviour changed for each.

**A peer that talks but does not keep up held finality back everywhere.** A slow reader (a hub-to-leaf direction
dripping 100 bytes/s; a CPU-starved peer behaves alike) keeps sending its own beacons on time, so every server hears it
and counts it in W, while what it is sent queues in socket buffers that absorb minutes of traffic before the host's
write timeout trips. Its beacons' frontier stops moving, so W stopped on every server (160 s behind after 3 minutes and
growing; checkpoints stopped with it), and the leaf was never split off. Liveness cannot see it: what reaches the leaf
arrives, late, and each old beacon that trickles in counts as heard. **Change** (`node/acks.rs`, `Node::peer_behind`):
a node closes an established link whose peer, shown here, reports a frontier behind its own by more than 4
reachability timeouts plus 2 heartbeats and the partition and merge settle times (13 s at the defaults), for the
longer of 2 reachability timeouts and the settle times (4 s) ("peer not keeping up"; both bounds stretched by either
side's idle back-off). Both frontiers are bounded by the slowest server's events, so a server lagging elsewhere holds
both back alike. Only peers shown here are judged, and none while a heal is under way here (a stalled Merge or
Readmit, an own side-state offer), nor one that vouches for nothing (`Stamp::ZERO`): during and right after a heal
frontiers move with the heal (a first version that judged every reachable peer with a bound of 4 reachability
timeouts closed healthy links right after heals in the irc layer's Hydra split tests). The peer is then split off
like any silent server, and W of the rest trails by at most ~22 s while it happens.

**A link flapping around the timeouts kept heals from completing.** Latency alternating between 0 and 5 s every 6 s
closed the link with "link idle timeout" each time it rose and brought it back each time it fell: every reconnect
started a heal that the next lag interrupted, and a leader checkpoints only with no heal under way, so no checkpoint
was taken for the whole run and the log grew with the event rate. Heavy loss (35-50 %, RTO back-off stalls of several
seconds) split the leaf off every 30-40 s. **Change** (flap damping, `node/link_ctl.rs`, `Node::note_link_failed`):
the first time in 15 minutes a node closes a link to a peer as failing (idle timeout or not keeping up) it holds
nothing; each further time it holds the peer's links down ("held down", as after `SQUIT`) for 30 s, doubling to at
most 10 minutes. A Hello timeout does not count (no Partition or Merge follows it). An operator `CONNECT` ends a hold.
The cost: a server whose link failed repeatedly comes back up to one hold after its network recovers (114 s in the
worst measured case).

**Unchanged, measured.** Steady lag under the timeout keeps the server in: W trails by about its round trip plus a
heartbeat (1.5 s one-way: 4 s median), with peaks of a few round trips when a checkpoint waits for its side state
(12 s). Lag above it, minutes of it, or a black hole (no RST, no FIN): the link idle timeout (2 × the reachability
timeout without a byte) closes the link, never TCP's retransmission timeout, and the server is split off once and
merged back once the lag ends. A Merge carries state, not history, so the replay buffer is never involved in a
split's heal. Memory of the healthy servers stays at a checkpoint interval's events.

On Docker (the quick topology, a client on hub1 messaging one on hub2 every 200 ms and joining and parting every
second while leaf1 or hub3 is impaired with `tc netem`, `iptables` drops, `docker update --cpus 0.02` or `docker
pause`): no message lost or doubled in any phase, PRIVMSG p99 under 45 ms and max under 115 ms in every phase that
impaired a single server (baseline max 10 ms; the peaks fall on the netsplit and netjoin flushes), hub1's
uncompacted log at most 7 events (W kept moving), every server back on 5 servers at the end. A 100 bytes/s drip from
both hubs to leaf1 starves leaf1's own sends of TCP ACKs as well, so the link idle timeout drops it before the
slow-reader bound does.

**Messages towards a server that already left the sender's branch.** With two of three hubs losing 35 % of their
packets, the lagging hub's own Partition can name an idle leaf of the healthy hub in its side: the leaf creates no
events, so it counts as caught up there, while the healthy hub, whose events stall on the lossy link, does not. The
leaf applies that Partition (it forks the leaf's branch and names the leaf) and moves to the lagging hub's branch,
although its one link, to the healthy hub, is fine. From then on the leaf hides the servers of its old side, while
they still show it until their leader splits it off (3 s later in the case measured) and a heal brings it back (11 s
after it left). A message accepted meanwhile by a server that still shows the leaf (no `401`) reaches the leaf, which
holds it until it shows the sender's server again and drops it at the message dependency timeout
(`msg_dep_timeout_ms`, 10 s):
messages are not retransmitted, and the heal took longer than that. The sender sees the recipient quit in the
netsplit a few seconds after sending. This is a netsplit, as in ircu2, where what is sent towards a server that is
splitting off is lost; the message machinery (flooding, dedup, the visibility and dependency gates) is not at fault,
and no message is delivered twice. The sim's `lag.rs` allows exactly this loss: a PRIVMSG to a client on a healthy
server may be missing only if, when it was sent, the recipient's server did not show the sender's, and the sender then
saw the recipient quit in a netsplit within the dependency timeout; every other PRIVMSG arrives exactly once. Whether
an idle leaf should follow a Partition authored by a hub it is not linked to is a question for the Partition rules,
not for message delivery; it is left as it is.

Tests: node `acks` (`a_peer_falling_behind_is_dropped`, `a_peer_keeping_up_stays_linked`,
`a_link_that_keeps_failing_is_held_down_longer_each_time`); sim `lag.rs` (every scenario above, with bounds on
healthy clients' latency, W, memory, Partitions emitted by the healthy part and convergence after the lag, and
PRIVMSGs exactly once but for the case above); sim `feature_lag.rs`, `network_lag.rs`, `p10_lag.rs` and
`services_lag.rs` (Hydra, resume, the P10 gateway, service members, G-lines, channel modes, configs and upgrades under
the same impairments and under minutes-long black holes, latency and loss).

Since the soft split, the link idle timeout of 2 reachability timeouts is gone: a silent link closes at the Ping
timeout (twice `ping_freq`), flap damping counts "Ping timeout" and "peer not keeping up" closes, and a silent link is
replaced by a probe dial in seconds (see "Stage 2 and the link timers" below).

## Soft split: lag must not look like a netsplit

A lagging server should not look split to clients. The plan has two stages. **Stage 1** begins a few seconds into the
silence. The `Partition` records the split in the log, so finality, checkpoints and memory keep moving, but the
cut-off servers' users stay in the state as **soft** users. Channels, nicks, modes and bans keep applying to them, and
clients see no `QUIT`. Everything the cut-off server sends (its state changes and its users' messages) is held and
replayed in order at the heal. **Stage 2** begins after 2 × `ping_freq` (180 s) of silence. A replicated `Netsplit`
event removes the soft users, and clients see `*.net *.split`. What this side does to soft users during stage 1 (`KICK`,
`MODE`, `KILL`, G-line) stands after the heal.

This section covers the core, the client layer, the held messages and the timers ("Stage 2 and the link timers"
below).

### State

- `State.soft_split: BTreeMap<ServerId, Stamp>`: the servers a `Partition` cut off whose users the state still holds,
  each with the stamp of that `Partition`. A nested `Partition` keeps the earlier stamp.
- `State.soft_kills: BTreeMap<SessionId, SoftKill>`: the soft users this side killed. Each `SoftKill { server,
  reason }` holds the killed user's server and the killer's reason, so the kill stands at the heal (see "Kills, modes
  and G-lines of soft users" below).
- `ChannelBase.soft_members: BTreeMap<SessionId, Membership>`: the memberships of the soft users when the fork base
  was taken. They are the three-way base for what this side does to those users.
- A **soft user** (`rules::is_soft`) is a user whose server is in `soft_split` and that is not held as an orphan. A
  resumable session that a leaf failure orphaned is settled by the resume rules, as before.
  `rules::shown_servers(state)` is the side (every member if the state never partitioned) plus the `soft_split`
  servers. The client layer projects views through it (see "Client layer" below).

### Partition

The fork base, `absent_since`, `side`, and the Hydra promotions and orphan holds (`partition_fate`
`Promote`/`Orphan`) are unchanged, so a leaf failure still moves Hydra sessions at stage 1. Changed:

- A user whose fate is `Remove` is kept as a soft user.
- Every cut-off server enters `soft_split`.
- The new fork base records the soft users' memberships.
- A user already held as an orphan whose owner is cut off is still removed at once, because no server holds it.
- The P10 side is no longer dropped here. That moved to the `Netsplit`.

### Netsplit (payload 46)

`Netsplit { servers }` comes from a server of the current side. For each server in both `servers` and `soft_split`,
it:

- removes that server's soft users, exactly as the `Partition` used to (emptied channels go)
- removes them from the fork bases' `soft_members`
- drops the server from `soft_split`
- drops the P10 side if that server holds the P10 link (`apply_p10::partition`)

Every other server named is ignored. The event is therefore idempotent and changes nothing once a `Merge` has taken
the server back in.

### Merge

`merge_sides` gains five rules. In them, `union` is the servers of the merging sides.

1. **Owner side authoritative.** A side's copy of one of its soft users is dropped when the user's server is in
   `union`. The user is then taken from its own side, with its nick, modes and channels as that side holds them. Copies
   that are soft on every merging side stay, and the server stays in the merged `soft_split` with the earliest stamp.
   A soft user that the merged state lacks for any reason other than a kill or a G-line is reported in
   `MergeOutcome::soft_gone`. The client layer shows it leaving with the split reason, as the user left that side's
   clients.
2. **Kills stand.** Every session in any side's `soft_kills` is removed from the merged users and reported in
   `MergeOutcome::kills` as `KillReason::Killed(reason)`. The client renders that as `Killed (<HIS server>
   (<reason>))`. The tombstone is settled (dropped) once its server is in `union`. Otherwise it stays for the heal with
   the user's own side.
3. **Soft memberships.** A side's soft members count only for what that side changed against the membership its fork
   base recorded (same channel instance, same `created`).
   - **Kicks.** A recorded soft member that is still a soft user of the side but no longer a member of that instance
     was kicked there, because a soft user cannot leave on its own. The kick wins for the merged channel of that
     `created` (from rules version 2, of that `created`'s second). This holds even when the kick emptied the channel on that side and a later local join made a new
     instance there.
   - **Membership.** For a user in rule 1's case, whether it is a member comes from the other instances. An op or
     voice change the soft side made merges three-way against the recorded membership: the changed values OR, as for
     channel flags. So a deop here wins over an unchanged op there, and an op given on the owner's side stands.
   - **Newer instances.** Soft members of a newer instance add nothing.
   - **Shadow instances.** A side's instance whose only members are such soft users, unchanged since the fork
     (membership, modes, topic, lists), is dropped. The other instances decide alone, as if the owner's side had been
     the only one to keep the channel.
4. **Joins during stage 1.** Soft users keep their channels, so a local `JOIN` meets the existing instance. It gets
   no op, and `+i`/`+k`/`+l`/bans apply. At the heal the TS is equal, so the merge is three-way, with no deop and no
   Net Rider kick.
5. **Nicks.** Soft users keep their nicks in `nicks`: a local `NICK` to one gets `433`. In apply, a claim of one
   collides as any claim does (IRCu's rule may kill either or both); a killed soft user leaves its tombstone.

**Asymmetric Netsplit.** If one side passed stage 2 and the other did not, the users come back by the union rule as
before. Kicks of a user since netsplit there are not kept. A kill's tombstone is kept.

**Limit.** When two sides merge that both hold a third side's users as soft, the fork base they merged across is
consumed. The merged state then has no `soft_members` base for the later heal with the third side. That heal merges
those memberships by the strict IRCu rule (union), like any equal-TS merge without a base. The kill tombstones still
stand.

### Kills, modes and G-lines of soft users

All of these apply to soft users at once, under the normal rules.

- **Kills.** A `KILL` (`UserKill`, a service's kill, a P10 kill) removes the user and, for a soft user, records the
  tombstone in `soft_kills`.
- **Kicks and modes.** These change the channel. The fork base's `soft_members` makes them stand at the heal
  (rule 3).
- **G-lines.** A G-line set here removes matching soft users here. The merge enforces it on their own side's copies at
  the `Merge` stamp (`MergeOutcome::glined`), as for any user.
- **Config removals.** A network config that removes a server drops it from `soft_split` and drops its tombstones.

### Node

The leader of the branch side (its lowest server) emits one `Netsplit` naming every soft server that is due
(`Node::emit_netsplit`, `Node::netsplit_in_ms`):

- **Stage 2 timer.** A soft server is due once this node has heard no beacon from its current origin for twice
  `ping_freq` (180 s at the default 90 s; counted from when this node first saw it soft if it never heard it), and it
  is not reachable. A server that is heard again but not merged back yet (heal damping, a heal under way) is never
  due. Each node judges by what it hears itself; only the side's leader emits, so a leader change restarts nothing
  but uses the new leader's own silence.
- **Goodbye.** A server that shuts down sends `Frame::Bye { reason: "shutdown" }` on every link (`Input::Shutdown`,
  sent by the host before it stops). A neighbour that got it, leader or not, names that server in a `Netsplit` as soon
  as the `Partition` without it is applied on its side. A plain EOF or reset does not advance stage 2: a link that
  drops tells nothing about whether the server is coming back.
- If the servers are still soft `ack_timeout_ms` after a `Netsplit` it sent (`Split::may_netsplit`), the node sends
  it again; not while a Merge waits for its side states, nor from a node outside its branch's side.

A `ServerRestarted` removes the old incarnation's users as before: a restart is stage 2 at once.

`NodeConfig::netsplit_delay_ms` (not in node.toml; `[test] netsplit_delay_ms` in test-control builds) replaces the
timer in tests: `Some(d)` names every soft server once its `Partition` stamp is `d` ms old (0: right after it),
`Some(u64::MAX)` never.

`/state` and `/summary` list the soft split as `soft_split: [{server, since_ms, netsplit_in_ms}]`, `since_ms` being the
wall time of the `Partition` that cut the server off and `netsplit_in_ms` the countdown to its `Netsplit` on this
server (0: due, the leader emits it; the full twice `ping_freq` while it is heard again).

### Client layer

Clients follow `Node::shown`, not the node's visible set. `Node::shown` is `rules::shown_servers` of the state (every
member of the effective network config while the state never partitioned) plus this server, recomputed on every state
change. The visible set (reachable and caught up, recomputed each tick) stays for the mesh's own decisions: partition
candidates, the slow-reader bound, heal groups, Hydra and resume.

- **Views and queries.** View projection, deliveries (`dropped_hidden`), WHO, WHOIS, NAMES, LIST, LUSERS user counts,
  ISON, USERHOST, nick-in-use (`433`) and `401` use `shown`. So a server that falls silent keeps its users shown from
  the moment it stops being visible until the `Netsplit` removes them or a heal takes it back: no `QUIT` across a
  `Partition`, a message to a soft user is accepted (no `401`), and a nick held by one is in use.
- **Server lists and notices.** LINKS, MAP, the LUSERS server count, server targets of remote queries (PING,
  hunted commands) and the `Net junction`/`Net break` notices use `Node::linked_servers`: the shown servers that have
  been visible here since they entered the shown set, plus the soft split servers. A shown member that never came up
  is not listed, a lagging one stays listed, and `Net break` comes at the `Netsplit` (when the server leaves `shown`),
  not when it stops being visible, as in ircu2, where a lagging link breaks at its ping timeout.
- **A heal** that takes back soft users renders only what changed (a `NICK`, modes, kicks that stand); they never
  left, so there is no netjoin for them.

### Held messages

Everything a soft server sends is held until the heal. Its state changes already are (foreign events). Its users'
messages are held by the message buffer (`msgbuf.rs`, "Holds"): the node holds every server that is shown but not
visible (`shown ∖ visible`), so the soft split servers and any shown server not caught up yet. For a held server:

- Nothing times out: neither the gap timeout nor the dependency timeout skips or drops its messages. They wait, in
  `msg_seq` order, until the server is visible again. The heal (`Merge`) applies the state changes they depend on and
  makes the server visible; the client layer renders the view changes (the `NICK`) before the deliveries, so clients
  see the `NICK` and then the message with the new prefix. After the hold the timeouts count from its end, so what is
  still on the way gets the usual time.
- The `Netsplit` ends the hold without visibility: what it held is dropped and counted (`msg_hold_dropped`), and
  `next` moves past it, so none of it can come later.
- Memory is bounded per held server by bytes over all its origins: `msg_hold_max_bytes` in node.toml, default
  256 MiB, instead of the per-origin bounds (10 000 messages, 4 MiB); its `msg_seq` window grows by what it holds, so a
  stream with a gap is not cut off while nothing is skipped. Past the cap the oldest messages are dropped (counted in
  `msg_hold_overflow`), and the first drop of a hold is reported (`Output::HeldMessagesDropped`): a `SNO_NETWORK`
  server notice "Messages held for <server> reached <n> MiB: dropping the oldest …" and a log warning.

Messages from this side to the soft server's users are sent as usual; the far side holds them in the same way. Only
what reaches the other side is held: a message is never retransmitted, so one sent into a link that then closes is
lost, as in ircu2. Exactly-once and per-origin FIFO hold as before: a hold only keeps messages longer, and every drop
moves `next` past what it dropped.

**A shown server with no path.** Holding is on the receiving side only, for messages that reached a server (a hub
that got them over a slow link holds them and releases them in order, after the state changes they depend on, at
the heal). No server keeps its own users' messages to send them later: a server that has no live link leading to
a soft server floods a message to it into no link, and it is lost, as in ircu2, where what a server cannot send over
a live link is gone with the link. Neither the probe dial nor a relink resends anything; what was queued on a link
that closes is lost with it, and TCP's own send queue on a slow but live link is transport, not a buffer of the
mesh. Since a soft server's users stay shown until the `Netsplit`, such a message is accepted (no `401`) for up to
twice `ping_freq`, and if the server comes back before the `Netsplit`, no split explains the loss. `heal_messages.rs`
and the lag suites allow exactly this loss: a message accepted while the sender's server did not have the receiver's
in its visible set may be missing, never doubled.

Tests: msgbuf units (`a_held_origin_waits_past_the_timeouts_and_is_released_in_order`,
`timeouts_count_from_the_end_of_the_hold`, `a_dependency_waited_for_through_a_hold_times_out_after_it`,
`a_hold_ending_without_visibility_drops_and_counts`, `a_held_server_drops_its_oldest_past_the_hold_cap`,
`a_held_stream_with_a_gap_is_not_cut_by_the_window`); node `tests/soft_split.rs` (held past both timeouts and released
in order at the `Merge`, dropped and counted at the `Netsplit`, the cap and its report); irc `server/tests/soft_split.rs`
(no `QUIT` across a `Partition`, `NICK` then messages both ways at a silent heal, WHOIS/WHO/NAMES/LUSERS during stage 1,
`*.net *.split` and `Net break` at the `Netsplit`); sim `soft_split.rs` (a 10 s lag of a hub with the `Netsplit` held
back: no `QUIT`, and everything sent during it replayed once and in order when the links outlast the lag).

### Stage 2 and the link timers

The timers follow ircu2's `check_pings` for server links, with `ping_freq_secs` in node.toml and gateway.toml
(default 90, at least 10; `NodeConfig::ping_freq_ms`). The load refuses a `ping_freq` whose double is not above the
reachability timeout plus the partition and merge settle times, so stage 2 never comes before the mesh had time to
notice a server was gone and take it back.

| What | When (defaults) | Where |
|---|---|---|
| Server unreachable (beacons stop counting) | 2 s of silence (`reachability_timeout_ms`) | `liveness.rs` |
| Stage 1: `Partition`, soft split | out of the visible set for 2 s (`partition_settle_ms`), or 4 s within 8 s; the side keeps the stable servers linked to the node through each other | `Split::partition_due` |
| Probe dial | a link silent for 4 s; again after 4 s, 8 s, … up to `ping_freq` | `Node::probe_silent_links` |
| Stage 2: `Netsplit` (QUIT for the clients) | 180 s not heard (2 × `ping_freq`), at once after a goodbye | `Node::netsplit_in_ms` |
| Link closed "Ping timeout" | 180 s without a byte (2 × `ping_freq`) | `Node::close_idle_links` |
| Link closed "Hello timeout" | no Hello within 4 s (2 × reachability timeout) | `Node::close_idle_links` |
| Link closed "peer not keeping up" | frontier 13 s behind for 4 s | `Node::peer_behind` |
| Host write stall | one write blocked for `ping_freq`; or 64 MiB queued ("Max SendQ exceeded") | `LinkLimits` |
| Heal damping | 2nd cut-off in 15 min: merge after 15 s, doubling up to `ping_freq` | `Split::heal_hold_ms` |
| Failed heal | offer ran out without a `Merge`: no new attempt for 15 s, doubling up to `ping_freq` | `Split::note_failed_heal` |
| Flap damping | 2nd "Ping timeout"/"not keeping up" close in 15 min: links held 30 s, doubling to 10 min | `Node::note_link_failed` |

- **Ping timeout.** A link is closed only after twice `ping_freq` without a byte; the digest every heartbeat serves as
  ircu2's `PING`. A shorter silence only stops the peer's beacons from counting: the server goes soft at stage 1 and
  comes back without a netsplit if its link recovers. (Before, a link was closed after twice the reachability timeout,
  4 s, so every lag past that cost a reconnect, and a reconnect is a heal.)
- **Probe dial.** A link that a NAT or a firewall dropped without a reset stays "up" until the Ping timeout. So once
  every established link to a peer has carried nothing for twice the reachability timeout, the node asks the host for
  a probe dial (`Output::ProbeDial`): the dial loop of that peer, if this server dials it, opens a second connection
  alongside the silent one, at most one at a time, with growing intervals while the link stays silent. When the new
  link's Hello arrives, every silent link to the same peer is closed ("superseded by a new link"; counter
  `links_superseded`) without counting as a failure. The peer comes back in seconds instead of after 180 s. A server
  that does not dial the peer ignores the request; the peer dials. The simulator replaces a stalled connection when a
  new one could be opened (see "Simulator" below).
- **Heal damping.** A server cut off by its second `Partition` within 15 minutes is merged back only after 15 s,
  doubling with each further one up to `ping_freq` (node-local, `Split::heal_hold_ms`, applied in `divergence_settled`
  as the larger of the merge settle time and the hold of any server of the heal). A link flapping around the
  timeouts then costs a heal once per hold, not every few seconds; the users meanwhile stay shown (stage 1). While a
  hold lasts the branch leaders checkpoint as usual (finality and memory keep moving), and the groups count as
  unchanged while the same servers stay in reach, whatever branches they report: a checkpoint is a new branch, which
  a side's servers apply one after another, and neither that nor the leader's own branch change restarts the hold.
  A change of the branch side restarts the merge settle time; it restarts the hold only when the side takes servers
  in (a heal's `Merge`, a growth checkpoint). A side that only shrinks (a `Partition`) leaves the hold running: the
  servers it cuts off stood apart already. This matters when a short cut-off ends after one side partitioned and
  before the other did: the other side partitions only on hearing the first side's offer, after the holds ran out,
  and that `Partition` used to restart its hold, so the first side's offer ran out meanwhile and the failed heal held
  both sides back once more (up to twice the hold in all). The count is per incarnation (a
  restarted server starts afresh), and a node whose heal is only held does not count as stranded until the hold has
  passed. Each node counts the cut-offs it sees itself, so the sides of a heal may hold for different times: a side
  still held joins an attempt another side started (an offer it first heard after its own last failed heal, and within
  the first half of the offer's lifetime), once the groups stood apart for the merge settle time. A later join is too
  late: the Merge would reach the offer's producer after the offer ran out there, its frontier cap gone and its log
  compacted past the Merge, and that producer could only go on by adopting a snapshot. A heal waits for an offer of every group, so without that the side
  whose hold ran out first would offer alone, and a node of a side that waits long enough counts as stranded and
  leaves its branch by snapshot.
- **Failed heals.** A `Merge` waits until every server of the heal holds every side state on offer. Over a path that
  cannot carry that within the offer's lifetime (a slow reader, a link that keeps coming and going) the offer runs
  out, and an offer made again at once would keep one standing nearly all the time, capping the frontier and holding
  back the leader's checkpoints, so W stalls. An offer that runs out therefore counts as a failed heal: the producer starts no new attempt for 15 s, doubling with each further failure within 15 minutes
  up to `ping_freq`, and its branch checkpoints meanwhile. The server stays in the soft split, its users shown; it
  heals once its path holds up for one attempt. A side still held joins an attempt another side starts. Measuring the
  path instead, and making the offer live as long as the slowest member needs, does not work: the beacons arrive
  over the path toward this node, and a slow reader is slow only in the other direction. While another side has a
  side state on offer, a leader takes no checkpoint: it would be a new branch, and the attempt would wait for an
  offer of the old one in vain.
- **Onset under flicker.** Each server of the side is judged on its own: it is due once it has been out of the
  visible set for the settle time in one go, or for the reachability timeout plus the settle time within the last
  twice that. Before, one timer covered the whole visible set, and under heavy loss the flicker of some servers
  restarted it again and again (in the lag suite's heavy-loss runs the stage 1 split came up to 23 s late, and W of
  the healthy part stalled that long). Once a server is due, the `Partition`'s side is the servers that are stable here:
  visible now and out for less than half the settle time within that window. So a hub and the leaf behind it that go
  out a tick apart leave in one `Partition`, and a node that is itself losing packets, which sees every other server
  flicker, partitions itself off alone rather than naming the others in its side: a first version that kept every
  server not yet due in the side let a lossy hub's `Partition` take the healthy servers onto its branch (a P10 gateway
  with 50 % loss on one of its hubs ended up alone, without a hub lease). The side also keeps only the stable servers
  linked to this node through each other (each server's established links, as the mesh reports them): a side is what
  stays together once the others are cut off. A leaf reading its only hub slowly still hears another leaf through
  that hub now and then, and that leaf may look stable from there; without the check the slow leaf took it onto its
  branch, cutting it off from the healthy part, and every heal then waited for the slow leaf as well.
- **A silence the rest does not confirm.** The stability check judges the others by when their beacons arrive, and
  a lossy node's view arrives in bursts: a stalled stream delivers old beacons late, all at once. The servers whose
  latest beacon made it into a burst count as reachable and look stable; one whose latest beacon fell just before a
  gap does not, though it is no staler. The lossy hub then named the burst's servers as its side and left the other
  out, and they followed its `Partition` despite their clean links to it (the P10 gateway again: its other hub went
  with the lossy one, and the gateway lost its hub lease). So a server this node does not hear is due only once the
  rest of what it hears confirms the silence, judged by stamps rather than arrival times. The silent server was last
  seen alive at the newest stamp it vouches for here: its latest beacon's, or that of any beacon it sent on a direct
  link to this node, its own or one it relayed (a link that just came up carries what the peer relays at once, but
  the peer's own beacons only from its next tick on). The silence is confirmed once some reachable server's latest
  beacon here was stamped at least the reachability timeout (stretched by the silent server's announced idle
  back-off) after that. Every server relays each beacon it accepts at once, ahead of its own later beacons on the
  same link, so a beacon of a third server sent that much later shows the silence there too. A first version also
  counted any bytes arriving on the silent server's direct link as a sign of life; under loss a stalled link keeps
  delivering old duplicates, and a leaf with 40 % loss was then never split off. An unconfirmed silence still lets a
  node partition itself off alone, which takes no one else along: a lossy node sees every other server's silence
  unconfirmed (all it knows is equally stale) and must still be able to leave (a first version held that back too, and
  a leaf with 40 % loss stayed in for minutes, its Hydra sessions never taken over). A node that hears no one at all has
  nothing to compare with and partitions itself off as before. The stamps come from different clocks, but each
  server's clock observes the stamps it receives: a clock running behind delays the onset by at most its lag.
- **Activation and links.** Rules activation counts a peer with an established link as reachable only while the link
  is not silent, since a silent link now lives until the Ping timeout.
- **An offer whose heal drops out of reach.** A side state on offer stands for its whole lifetime even when no
  reachable server is on another branch any more. A Merge naming it may still be on its way over a lossy path, and the
  offer's frontier cap keeps the log from compacting past that Merge, which the node could then only take by adopting
  a snapshot. (Ending such an offer at once let a hub with 50 % loss compact past a Merge sent while it briefly heard
  no one.) An offer that runs out is a failed heal, so a server that flickers in and out of reach does not keep an
  offer standing nearly all the time: the hold that follows lets the branch checkpoint.
- **Simulator.** A probe dial replaces the simulated connection only when what was sent on it is held back by the
  loss model's retransmission back-off (a merely quiet connection stays), and lifting a bandwidth limit sends what
  the sender had queued behind it at once, as a real send queue drains once its path is fast again.

Tests: node `tests/stage2.rs` (the `Netsplit` from the leader only after twice `ping_freq` of silence; never while
the server is heard again; at once after a goodbye, from any neighbour; not after a plain drop), `tests/acks.rs`
(probe dials and their back-off, the Ping timeout, a new link superseding a silent one and not a talking one, flap
damping counting Ping timeouts), `split.rs` units (each server's own onset timer, a flickering server not holding back
a silent one's split, a server out most of the time split off, a side holding only linked servers, an unconfirmed
silence not due but still counted, the heal damping
schedule, a damped hold running on through checkpoints and a side that shrinks and restarting on one that grows, the failed-heal hold and
joining another side's attempt, `Netsplit` retries), `tests/split.rs` (a stale burst of beacons does not split off
a server no staler than the rest, nor one heard of only through what it relays); sim
`lag.rs` (a hub with 50 % loss never splits off a server the rest hears; no split `QUIT` for any impairment under 180 s: a 2.5 s stall, 5 % and 20-50 % loss, 0/5 s alternating
latency, 60 s and 120 s black holes, minutes of latency up to 120 s; exactly one netsplit and one netjoin per watcher
for a 200 s or 300 s black hole; W and checkpoints moving throughout, also under a link flickering around the
timeouts and a slow reader), `heal_damping.rs` (hub1 and a service member cut off for 10 s every 3 minutes:
each heal within its hold plus a few seconds, also when only one side partitioned before the cut ended) and
`p10_lag.rs` (the tree sees no `Q` in
stage 1; the gateway waits for a settled lease before it relinks).

### State encoding

`State` has `soft_split` and `soft_kills` after `slines`. They
are serde defaults, so named MessagePack handover blobs from before still read. `ChannelBase` gains `soft_members` at
the end, also a serde default. The postcard encoding of every state changes. The empty state is two bytes longer
(`EMPTY_STATE_BYTES`, 22 bytes, hash `ea79283b…`). The frozen sample (`tests/fixtures/state.postcard`,
`state.msgpack`) now carries a soft split, a tombstone and a soft member, with hash `096638eb…`. `Payload::Netsplit`
is variant 46 (`2e` + the server set).

Tests: core `tests/soft_split.rs`. Its unit tests cover:

- `Partition` keeping users and channels
- no op and `+i`/`+k` on a join to a soft-only channel
- reserved nicks
- exact and idempotent `Netsplit`
- `Netsplit` after a `Merge`
- the owner's side winning
- kick, kick-emptied, mode, kill and G-line surviving the heal
- soft on every merging side
- asymmetric netsplit
- order-free merges

Core `tests/merge.rs` has the properties:

- `partition_then_netsplit_removes_exactly_non_side_users`
- `merge_is_permutation_invariant_and_keeps_invariants`, now over sides with and without soft users, comparing state
  hashes
- `soft_copies_merge_as_their_own_sides_hold_them`: merging sides with soft copies equals merging them with the soft
  users projected out, apart from soft-member bases

The core tests that modelled the old `Partition` (Hydra, resume, P10, services, log) apply the `Netsplit` right after
it, as the node does.

## A message and a later event in one batch

A server applies everything one read brought before the client layer renders the messages released in it. A message
is resolved against the state at its place in the order: the state once its dependency is applied, before the events
that come after it in the same batch. So `PRIVMSG` then `QUIT` from a user, or a service that introduces a
pseudo-user, sends a `NOTICE` from it and quits it at once, is delivered on every server, and a channel member
kicked right behind a message still gets it, as in IRCu.

- **Node** (`node/messages.rs`). Before each event goes into the log, the node releases what is ready (the
  dependency applied, the origin's server visible), so a message is released before the events that come after it.
  It notes the sender's record and, for a channel target, the channel's members that this server owns with their
  status, as the state has them then. The `Deliver` outputs come at the end of the call, after `StateChanged`, in
  release order (per origin in `msg_seq` order). Where the state at the end of the call differs (the sender is gone,
  one of those members left or its status changed), the note is kept until the next call (`Node::at_release`, an
  `io::AtRelease` per message).
- **Client layer** (`server/delivery.rs`). A sender the state no longer has is taken from the note: the prefix, the
  `account` and `bot` tags, the service grant checks, the operator check of a `$mask` and the target's `+R`,
  `SILENCE` and `+c` checks use that record, and `+c` counts the channels the sender was on then. When the flush
  shows its events one by one (in-order views, the usual case for live traffic), each message is delivered at its
  place among them: after the steps of the events before it and before the steps of those after it, to the clients
  shown the channel then, resolved against the state then (`Output::Deliver::before`, `Queued::step`). So a client
  kicked right behind a message reads the message and then the `KICK`, and nothing sent after the `KICK`, also if it
  rejoined before the flush; a message before a `NICK` carries the old prefix and comes before the `NICK`. A flush
  that shows the net change (a heal, a split, a burst, a rewind) delivers after the views: a sender the state still
  has is rendered from the state (after a `NICK` the new prefix), and a client that was a member when the message was
  released and is still shown the channel gets it with its status then (a `WALLCHOPS` before a deop). One a `KICK`
  behind the message took out was shown the `KICK` already and does not get it: a channel line after the `KICK` that
  removed the client is one IRCu never sends.
- **Other targets.** A private message targets a session, so a later rename of the target does not matter. `+n` and
  `+m` are checked where the message is sent: a message that the sender's server accepted before its `PART` is
  delivered, and one sent after a `PART` to a `+n` channel never left that server.

The sender's own server delivers locally when the message is sent. Nothing is buffered on the sending side; the hold
stays on the receiving side, and a message is never released before its dependency. Not covered: a message that
arrives after its sender's `QUIT` was applied (overtaken on another path) has no record to render and is dropped; a
channel recipient whose session another server owns (a Hydra attachment) is checked against the state after the
batch; a local client that a later event of the batch disconnected (a `KILL`) does not get it.
