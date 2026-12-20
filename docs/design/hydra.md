# Hydra: sessions that survive a leaf failure

One logical session (one nick, one set of channels) can be attached through several connections on different
servers. When a leaf is cut off or dies, the session continues through another connection, and no `QUIT` is seen on
the side that keeps it. Hydra rests on the split semantics (split-semantics.md) and the node's beacons.

The client-facing protocol is the `draft/hydra` extension of IRCv3, offered under the vendor name
`undernet.org/hydra`. The Python reference client is `contrib/hydra-client/hydra_client.py`. Sessions are part of
rules version 1, and their encodings are frozen like every other replicated format (golden known-answer tests in
`core`); a change needs a new rules version.

## Model: one primary and mirrored passive standbys, ownership in the log

- Exactly one connection per session, the **primary**, may send commands. Its server is the user's owner
  (`User.owner`).
- **Standbys** are passive (they may send only `PING`, `PONG`, `QUIT`, `CAP` and `HYDRA`) but receive a full mirror:
  their own view and every delivery, which the client deduplicates by `msgid`. Promotion therefore needs no resync
  and loses nothing. Standbys keep mirroring even though a dormant standby with replay on promotion would cost less:
  a hung primary connection, noticed only at the ping timeout, costs the client nothing, and no delivery depends on
  a server-side buffer, a replay window or the client's last `msgid`.
- Ownership moves only through the total order: a voluntary handoff (`HydraPromote`, made by the owner after it
  stopped the old primary), a takeover when a leaf fails (the `Partition` that cuts the owner off promotes a standby
  on the side that holds the session's domain, see below), a restart of the owner's server (`ServerRestarted` promotes:
  the old incarnation is provably dead) and a signed config that removes the owner's server.
- A hub split does not migrate sessions: it behaves as an ordinary IRCu split, and sessions reappear at the heal.
  Hydra migrates a session only when a leaf fails (a leaf or a set of leaves is cut off or dies while the hub mesh
  stays connected, the DDoS case).
- A **node lease** makes a primary's server stop taking commands before any other side can promote. Users without a
  Hydra session are unchanged and never freeze.

Replicated payloads (`core/src/apply_hydra.rs`): `HydraIntroduce` (starts a session with the user's introduction),
`HydraAttach` (a standby's server, one per server, at most 3 standbys, same account and IP), `HydraAck` (the owner
confirms a standby for the current generation), `HydraDetach`, `HydraPromote` (generation + 1, owner := target) and
`HydraRekey`. A session has a generation that rises with every promotion, a token hash, the standbys and the
session's **domain** (below). A standby is *eligible* once the owner acknowledged it in the current generation. On a
merge the higher generation wins the whole record. Limits are rules constants: 3 standbys per session, 5 sessions
per account.

## Client protocol

The cap is `undernet.org/hydra=standbys=3`, offered over TLS only; clients also need `sasl`, `message-tags` and
`echo-message`, and should take `server-time`.

- **Start a session.** A connection that negotiated the cap, logged in with SASL before `CAP END` and registers
  normally starts a session (see "Starting a session"). Right after the welcome burst the server sends
  `HYDRA SESSION <sid> <gen> <attach-id>`, `HYDRA PRIMARY <gen>`, `HYDRA TOKEN <gen> <token>` and
  `HYDRA SERVERS …`; or `FAIL HYDRA <code>`, and the connection is an ordinary one. A client that wants an ordinary
  session does not request the cap.
- **Attach a standby.** A new TLS connection requests `undernet.org/hydra message-tags echo-message server-time`,
  logs in with SASL as the same account, sends `HYDRA ATTACH <sid> <token>` and `CAP END` (`NICK` and `USER` are
  ignored). The server checks account, address, token hash, current session and limits, then sends `001` and `005`
  with the session's nick (no `002` to `004`), the state as if joined from nothing, and `HYDRA STANDBY <gen>
  <attach-id>`. One attempt per connection; a failure is `FAIL HYDRA <code>` and a close (`STALE_TOKEN` for a token of
  an older generation).
- **Notifications.** `HYDRA PRIMARY <gen>` (this connection is now the primary; a new `HYDRA TOKEN` follows),
  `HYDRA STANDBY`, `HYDRA SERVERS [<host:port> …]` (advice, primary only) and `HYDRA DETACHED <reason>` with
  `SESSION_ENDED`, `REMOVED`, `REPLACED`, `SPLIT` or `ISOLATED` (a primary that lost its lease is killed; there is no
  suspended state). The server closes a detached connection.
- **Commands.** `HYDRA HANDOFF [<attach-id>]` makes an eligible standby the primary; `HYDRA LIST` lists the session's
  attachments (`PRIMARY`, `STANDBY … ELIGIBLE|PENDING`, then `LISTEND`); `HYDRA REKEY` issues a new token. `QUIT` on a
  standby detaches it, `QUIT` on the primary ends the session. A standby's other commands are answered `FAIL
  <command> NOT_PRIMARY`.
- **At most once.** Only the primary sends, and there are no idempotency keys: a command can be lost in the failover
  window, and a client resends only after a real failover. Clients queue from losing the primary until
  `HYDRA PRIMARY`.

Tokens are opaque, single-generation credentials: a promotion invalidates earlier tokens. They are 32 bytes from a
keyed hash of a host secret (carried across a hot reload), compared in constant time, and only their hash is
replicated.

## Owner-uplink domain
A session migrates only when its failure is measured against its own **domain**: the uplinks (hubs) that its owner's server declared. An isolated primary is killed rather than suspended.

### The rules
- **Declared uplinks** (`Node::hydra_uplinks`). Each server declares its uplinks from its own effective network config:
  itself on a hub; on a leaf, its link neighbours in the signed config that are hubs. They travel in the payload:
  `HydraEnable{session, token_hash, ip, uplinks}` and `HydraAttach{session, attach, account, ip, uplinks}` (last fields,
  serde default). Apply stores them **as given** (`HydraSession.domain`, `Standby.uplinks`, last fields) and never
  recomputes them from a config, so every branch holding the event holds the same data whatever config it has. The
  node refuses to start a session when it declares no uplink (`HydraRefusal::NoUplinks`, "no hub uplink in the network
  config"); an attach may declare none.
- **Partition** (`apply_hydra::partition_fate`, `domain_failure`). A user whose owner is on the side `S` is kept. A
  Hydra session whose owner is outside is promoted (best eligible standby on `S`, rendezvous) only if its domain `D` is
  not empty and `D ⊆ S`; otherwise it is removed as a split user (the far side's standbys `HYDRA DETACHED SPLIT`; a
  resumable session is held as an orphan only under the same condition). Users without a Hydra session keep the
  side-relative `leaf_failure` for the resume orphan hold. `acked_servers` is reset to the eligible standbys left only
  when `D ⊆ S` held before the promotion.
- **Derive or inherit** (`apply_hydra::next_domain`). The version a promotion creates, `g + 1`, takes the target
  standby's declared uplinks (if not empty) **only** when `D_g` lies wholly on the current side at the event creating
  `g + 1`; otherwise it inherits `D_g`. A `Partition` promotion always satisfies the condition; a `HydraPromote`
  handoff, a leaf's `ServerRestarted` and a merge-time promotion check it against `current_side` (the merged side for
  the latter). A former primary kept by a handoff declares nothing (promoted back, it inherits).
- **Config** (`refresh_domains`, the parked rule). Links or hubs added to the config never join an existing domain; a
  removed link does not shrink one. A hub removed from the config, or made a leaf, leaves every domain only while the
  state is whole (a network config applied while whole, or the `Merge` that makes it whole); a domain left empty takes
  the config's hubs.
- **Merge.** The higher generation's record wins whole, domain included; equal generations keep the union of the
  records' domains (each a subset of `D_g`).
- **Lease** (`Node::hydra_session_lease_until`). A primary on a hub of `D` needs none; any other primary holds it while
  a hub of `D ∩ hubs of its current side` confirms it with a branch-aware echo. It is needed only with an
  acknowledged standby **and** a non-empty domain (`hydra_lease_needed`); otherwise the primary runs as an ordinary
  client, also when cut off.
- **Fences** (`track_hydra_owners`, which keeps `(owner, generation, domain)` per session; `lease::Takeover`). When this
  node becomes the owner of a version: through a `Partition` (the previous owner outside its branch side), the
  takeover fence over the hubs of the **previous** domain `D_prev` (as configured hubs), with the old owner's lease
  held out after the last hub reports our branch; through a handoff, a restart or a merge-time promotion, only if the
  domain changed, the same structure **without the hold** (`hold = false`, the *domain fence*): wait until every hub
  of `D_prev` has echoed one of our own beacons sent at or after the takeover from a beacon reporting our branch
  (`note_takeover_hub`), and never end before the takeover itself. In the whole network that is about one beacon
  round (740-810 ms measured at the default 500 ms heartbeat). During a hub split that cut off a hub of `D_prev` the
  domain is inherited, so there is no fence at all. A branch report alone is not enough ("hold until every hub of `D_prev` reports its
  branch"): it let a handoff applied while the state still showed the whole network (the
  `Partition` of a split already under way pending) count hubs already cut off, whose sibling `Partition` then
  promoted the previous version: the two sides overlapped for several seconds, hub
  against hub. A fresh echo proves the hub heard us after we applied the new version.
- **No suspended state** (`irc/src/server/hydra.rs`). While the lease is lost (or a fence holds) a primary's lines are
  held **silently** (at most 100) and run in order when it clears; nothing is sent to the client either way. A lease
  lost for longer than the **isolation grace** (twice the node's `reachability_timeout_ms + partition_settle_ms`, 8 s
  at the defaults; see "Isolation grace and the per-server onset" below) kills the primary: `HYDRA DETACHED ISOLATED`, then the ordinary close path (`hydra_left`): a handoff to a
  visible eligible standby, else a resumable hold, else a quit on this branch; its held lines are dropped (at most
  once). The node's own `Partition` to a side holding no hub of `D` while some acked server is outside it kills at once.
  Fence holds never kill. The Python client treats `DETACHED ISOLATED` as the connection lost and continues through the
  standby the network promotes.
- **Flood**: `Excess Flood` quits, a SendQ overflow hands off at most once per window (kept
  local; the window is not replicated in `HydraPromote`).

### Informal proof
Definitions as in "Informal proof: no two servers accept commands of one session at once": server `x` accepts for
session `s` when its state names its exact origin as owner, no hold applies (fences, own handoff, rewind, stalled
`Merge`) and `x` is a hub of the domain `D_x(s)` its state shows, or its lease from a hub of `D_x(s)` holds (or the
lease is not needed: no acked standby or an empty domain, in which case no `Partition` can promote `s` anywhere).

*Lemma A (one domain per version, never grown by a branch's own config).* The domain of version `(s, g)` is fixed by
the event creating `g` from data that event's branch carries (the `HydraEnable` uplinks; a promotion's derive or
inherit from the record's own `D_{g-1}` and the target's declared uplinks), so it does not depend on a branch's config.
`Partition`s never change it; an equal-generation `Merge` takes a union of records of the same version; a config
shrinks it only while whole (config assumption: a dropped hub is gone), the empty fallback being the only growth.

*Lemma B (handing over the confirming hubs).* Ownership passes from `O` at `(s, g)` to `P` at `g + 1` by (1) a
handoff, (2) `ServerRestarted` or a merge-time promotion, (3) `ResumeTake`, (4) a `Partition` promotion. In case (4)
the promoting side held every hub of `D_g` (`D_g ⊆ S`), and `P` waits until each reported `P`'s branch plus the old
owner's lease; `O`'s lease needs a hub of `D_g` (Lemma A on `O`'s branch), so it has run out (the `ViewSeen`
argument). Sibling sides of the split hold no hub of `D_g` (or, under double membership, all of them: then each
promoter's fence waits for every one, and a hub reports one branch at a time). In cases (1) and (2) `O` stopped first
(own handoff hold) or is dead; if the domain changed, `D_g` was on `P`'s side, so no other branch of the split held a
hub of `D_g` and could promote `(s, g)`, and the domain fence makes `P` wait until every hub of `D_g` reports `P`'s
branch with an echo of a beacon `P` sent after applying it, after which none confirms any other branch's owner of
version `g`. Hubs of `D_{g+1} \ D_g` never confirm an
owner of version `g` (their leases count only `D_g`). If the domain did not change, the earlier argument applies
unchanged. So the acceptance intervals of `O` and `P` are disjoint, and by induction over generations (they only grow;
a node holds while its state shows a lower one than it applied) no two servers accept at once.

*The residual cases* (a) double membership and (b) partial merge of the final rule stay closed: a sibling lineage
lacking a hub of `D` cannot promote, and a cut-off leaf holding no hub of `D` while an acked standby is outside is now
killed at its own `Partition` instead of waiting for a hub to merge back (b: it quits on its branch, so the partial
merge restores nothing; a: it keeps the session only while its side holds a hub of `D`).

**Residual R (accepted).** The derive-or-inherit choice is measured against the current side of the branch applying
the promotion. Under double membership the same `HydraPromote` (or `ServerRestarted`) can apply on two sibling
branches whose sides differ in whether they hold all of `D_g`, so version `g + 1` can carry the derived domain on one
and the inherited one on the other. The new owner's fence then waits for the hubs of `D_g` on its own branch only. A
schedule that turns this into an overlap needs double membership overlapping a handoff or a leaf restart and a later
`Partition` promotion of `g + 1` on the other sibling; the simulator's safety oracle has not produced one. Accepted
and documented with the **rewind caveat** (a hub that reported the promoter's branch rewinding to an older one, and
`hydra_high` forgetting a session that leaves the state), both known limits.

### Availability
- **Unchanged where the network is whole**: a leaf failure holds every uplink and migrates within the takeover budget;
  a handoff that changes the domain holds the new primary's lines for about one beacon round (the domain fence).
- **After a hub split that keeps the owner's uplinks** on its side (a hub the owner is not linked to split off, or
  dead), a leaf failure still migrates; the new owner's domain is its own uplinks, and a later hub split that keeps one
  of them costs nothing (0 ms gap measured).
- **After a hub split that cuts off one of the owner's uplinks**, or with such a hub dead, a leaf failure does not
  migrate until the heal (or until the dead hub is removed from the config while whole); the cut-off primary is killed
  `ISOLATED` and quits on its branch, so the session ends there unless it is resumable.
- **No acked standby**: no lease, no kill: the primary keeps running on a cut-off leaf.
- **A brief lease blip** shorter than the isolation grace kills nothing; the held lines run when the lease returns.

## A dead owner voted out
A Hydra session whose owner leaf a signed config removes is **promoted** to an eligible standby, like a dead or
restarted leaf's, under the owner-uplink domain rule, instead of being removed with the server's other users. Whichever
comes first, the config or the `Partition` without the leaf, promotes the session; the other finds it owned by a
member on the side.

### The rule (`apply_netconfig::network_config`, `apply_hydra::removal_promotions`)
Before the config replaces `state.network` and removes the users of servers outside it, every Hydra session
whose owner's server the config drops is promoted when all of these hold, measured against the state before the
config (the current side, `current_side`, and the current config's roles):
- the owner's server is a **leaf** of the current config (a hub's sessions end, as at a hub's restart: "Final rule");
- its domain is not empty and lies wholly on the current side (`domain_failure`, as for a `Partition` promotion); on a
  split branch that cut off a hub of the domain it is removed as a split user;
- it has an acked standby (current generation) on a server that stays a member and is on the current side: the one with
  the highest `rendezvous` weight is promoted (`promote`, the old primary not kept, generation + 1, every standby
  unacked). The new domain is derived from the new owner's declared uplinks (`next_domain`: the old domain lay on the
  side); a config applied while whole then drops removed hubs from it as before (`refresh_domains`).

Everything else is unchanged: a session the rule does not promote goes with its owner's other users, **resumable or
not** (a removal never holds an orphan: a held session owned by a non-member could only be taken over, while every
other path relies on "a removed server owns no user", e.g. membership gating in `apply`), and an orphan hold owned by
the removed server goes too. Standbys on removed servers go (`retain_standbys`). The order of the config and the
`Partition` without the leaf no longer matters: whichever comes first promotes (the `Partition` only if the domain is on
its side), the other finds the session owned by a member on the side.

### The removal fence (node)
A config can remove a **live** leaf. Until it applies the config itself (and halts, "removed from network") or loses its
lease, the old owner still accepts alice's commands; the hubs' closing its links ends its confirmations, but a lease it
already holds runs on. The domain fence of a restart (no hold) therefore let the new owner accept while the removed
leaf still did: two servers would accept together for about 1.5 s
(`a_live_owner_voted_out_is_promoted_away_safely`). So a takeover whose previous owner's server is
not a member of the state's config is a **removal** takeover (`TakeoverKind::Removal`, `track_hydra_owners`): the
takeover fence over the hubs of the previous domain **with** the hold, where a hub counts as having left the old owner
once a beacon of it reporting our branch no longer echoes the old owner's server. Hubs now put only members of their
effective config into their beacon view (`tick.rs`), so a hub that applied the config never confirms the removed server
again; `ViewSeen::dropped` records, per hub, when the last value it echoed of that server first arrived here, and the
fence ends at the latest such bound plus the old owner's lease, back-off and margin (`takeover_hold_ns`), as for a
`Partition` takeover. A restarted old incarnation ends the fence at once, as before.

*Safety.* The old owner `O` accepts only with a lease confirmed by a hub of `D_prev` (Lemma A). Each such hub `v`
confirms `O` only through an echo in its beacon view; once `v` applied the config, `O` is not in its view, so every
confirmation `v` ever gave `O` rests on a beacon of `O` that `v` had heard by the time its last echo of `O` first
reached the new owner `P` (the `ViewSeen` argument of the takeover fence, with "left the old branch" read as "dropped
`O` from its view"). `P` waits for that from every hub of `D_prev`, then for the longest lease `O` can hold from it, so
`O`'s acceptance has ended before `P`'s starts. Apart from that, nothing `O` does after the config counts anywhere: its
events ordered after the config are ignored by membership gating (and cut off by the `Exclude` the proposer emits),
those ordered before are version `g`'s own, its links are closed and its certificate is no longer pinned, and on
applying the config it halts. Sibling branches: the promotion needs `D_prev` on the promoting side, so as for a
`Partition` promotion no other branch of a split holds a hub of `D_prev` and could promote version `g`.

*Cost.* For a dead owner the hubs stopped echoing it long before, so the fence ends one beacon round after the config
applied on the hubs (`config_remove_dead_owner_*` on the sim, the config proposed right after the kill: promoted 100 ms after the owner's
death). A hub of `D_prev` that never
reports a beacon without the old owner (dead, not yet partitioned off) holds the new owner's lines (silently, never a
kill) until it does or a `Partition` changes the branch: the same limitation as the domain fence.

## HYDRA SERVERS advice
The network **advises** the client which servers to attach standbys to, so the client needs no list of its own.

### Signed config: `client_address`
`NetMember.client_address: Option<String>` (last field, serde default; `network.toml` `client_address =
"irc2.example.net:6697"` on a `[[member]]`, also on the node's `Member` and the harness's `MemberEntry`): the member's
**public client address**, normally a client TLS port. One address per member (decision: a list would make an advice
entry ambiguous; a DNS name covers several address families). `NetConfig::check` takes `client_address_ok`:
`address_ok` (`host:port`, port 1-65535, no whitespace), at most 255 bytes, not starting with `:` and without a comma
(it travels as one IRC middle parameter). It is distinct from the mesh `address`, which stays optional and private:
no mesh address and no server name is ever sent to a client. Members without one are never advised. `NetConfig::uplinks(id)` gives a member's Hydra
uplinks from the config (as `Node::hydra_uplinks` does for its own server: itself on a hub, its hub link neighbours on
a leaf).

### `HYDRA SERVERS`
`:<server> HYDRA SERVERS [<host:port> …]` goes to the **primary** connection only (`Server::hydra_advise`, at the end
of every reconcile, so at every view flush): always once after `HYDRA SESSION` and after `HYDRA PRIMARY` (a promotion,
a handoff to this connection, a resume), then whenever the computed list differs from the last one sent to that
connection (`HydraConn::advised`, reset by every role change): membership or visibility changes, a standby attached or
lost, a migration. **Empty advice is sent** (no parameters) when there is no candidate: it tells the client the server
advises and has nothing now (decision: omitting it would make an advising server look like an older one). Standbys
are never advised.

**The choice** (`irc::hydra::advise`, deterministic for a given state): candidates are the members of the state's
signed config that have a `client_address`, are visible to this server and on its current side (`Node::visible` ∩
`apply_hydra::current_side`; visible already means reachable and caught up), are not the primary's server and hold no
attachment of the session. Sorted by
1. the number of the candidate's uplinks shared with the session's domain (the owner's uplinks when the domain is
   empty), fewest first: a standby whose hubs are independent of the primary's survives the failure that migrates it;
2. leaves before hubs;
3. the rendezvous weight `blake3(canonical("ircu3 hydra servers advice v1", session, server))`, highest first, which
   spreads sessions over equal candidates;
4. the lowest server id;

at most `MAX_ADVISED_SERVERS` = 5. In the demo topology (leaf1 on hub1+hub2) the primary on leaf1 is advised hub3 first
(no shared uplink), then the leaves, then hub1/hub2. After a migration the new owner's domain is used, so the advice
follows the session.

### `FAIL HYDRA NOT_REACHABLE`
After a leaf failure promoted a standby, a client may still try the cut-off old leaf with the new token. An attach fails
`NOT_REACHABLE` when this server cannot serve it from its view: the token is well formed and of a **later**
generation than this server's state shows (`TokenCheck::Later`; checked after the account and the address, so another
account learns nothing), or the session is unknown here while this server does not see every member of the config
(not all visible and on its side). The second answer depends on the server's view only, never on the session, so it
leaks nothing either; with the whole network in view an unknown session stays `UNKNOWN_SESSION`. `INVALID_TOKEN`
remains for a malformed token or a wrong token of the current generation, `STALE_TOKEN` for an earlier generation.

### Standby registration burst
A standby keeps the full mirrored stream, but its registration
burst skips `002`, `003` and `004` (and, as before, LUSERS and MOTD): `001`, `005`, the `JOIN`/topic/`NAMES` baseline,
`HYDRA STANDBY` (`ClientConn::complete_attach`).

### Client (`contrib/hydra-client/hydra_client.py`)
With one `--servers` entry (or `--auto`) the client follows the advice: it keeps `--standbys` (1-3, default 1)
standbys on advised servers, tries them in the advised order, skips a server that refuses (`NOT_REACHABLE`,
`UNKNOWN_SESSION`, …) or cannot be reached, retries a server with exponential backoff (1 s doubling to 30 s, ±20 %
jitter, reset on success) only while the advice still lists it, and never tries a server the advice dropped. With
several `--servers` entries the operator's list wins (a standby on each of the others, the advice only shown), and
re-attach retries use the same backoff. The advice is printed on its own yellow line (`*** HYDRA SERVERS advice: …
(followed|shown only…)`). An operator `KILL` ends the whole session (the primary gets `KILL` and
`ERROR … (Killed (…))`, every standby `HYDRA DETACHED SESSION_ENDED`). `HYDRA DETACHED SESSION_ENDED` on any
connection, a `KILL` of its own nick or an `ERROR` reporting `Killed (…)` is terminal: one line `*** SESSION ENDED:
killed by <who> (<reason>)` (or `session ended`), no re-attach, no queueing, every connection closed (no `QUIT`: they
are detached already), the summary (`ended=1`) and exit status 3.

### Harness and demo
Topologies render a `client_address` for every member (`Topology::client_address`): `<name>:6697` by default (the TLS
client port inside the test network, which the sim uses as is); the Docker backend, with fixed ports
(`IRCU3_PORT_BASE`), renders the host's published TLS port (`docker::fixed_client_addresses`), so the signed config
advises addresses the host can reach. `just hydra-demo mode servers="advice"` (default) gives the Python client only
leaf1; `servers="explicit"` gives it leaf1 and leaf2. In advice mode the demo learns the standby's server from the
client's output, checks it is the first advised one, and after the promotion waits for a new standby where the network
then advises (the recovery), before the heal. `DemoOpts::advice` defaults to on when `IRCU3_PORT_BASE` is set (the
scenarios thereby use it on Docker with fixed ports, the explicit servers otherwise).

## Starting a session
A connection starts a Hydra session with its registration; there is no `HYDRA ENABLE` command. It must have negotiated
`undernet.org/hydra` (offered only over TLS), have logged in with SASL by `CAP END`, and register rather than attach: a
connection that sent `HYDRA ATTACH` before `CAP END` is a standby. `HYDRA ENABLE` is an unknown
subcommand (`FAIL HYDRA UNKNOWN_SUBCOMMAND`). A client that wants an ordinary session
does not request the cap.

### Checks and codes
Before the introduction the server checks, in this order (`Server::hydra_start`, `server/hydra.rs`):

1. a SASL account: `ACCOUNT_REQUIRED`;
2. `message-tags` and `echo-message` with the cap: `NEED_CAPS`;
3. fewer Hydra sessions of the account than `MAX_HYDRA_SESSIONS_PER_ACCOUNT` (5): `TOO_MANY_SESSIONS`;
4. the server can host a session: a signed network config, and a hub uplink of this server in it (`Node::hydra_uplinks`:
   itself on a hub, its hub link neighbours on a leaf), else the session's domain would be empty: `NOT_ELIGIBLE`;
5. one of those hubs reachable now (visible and on this server's current side; a hub is its own): `NOT_REACHABLE`.

`TLS_REQUIRED` cannot occur, since the cap is offered only over TLS. A failed check costs the client nothing else: the
user is introduced as an ordinary one, the connection gets `FAIL HYDRA <code> :<description>` right after the welcome
burst and goes on as an ordinary connection (its `HYDRA LIST`, `HANDOFF` and `REKEY` answer `NOT_ENABLED`). The
descriptions of `NOT_ELIGIBLE` ("This server cannot host a Hydra session") and `NOT_REACHABLE` ("This server cannot
reach the network now, try another server or later") are those of this case (`hydra::start_fail`); the codes are
shared with `HANDOFF` and `ATTACH`.

### Ordering
On success the lines go out right after the end of the welcome burst (`376`, or `422` without a MOTD), before the
rest of the registration (IPcheck's notice, `396`, the user modes):

    :<server> HYDRA SESSION <sid> <gen> <attach-id>
    :<server> HYDRA PRIMARY <gen>
    :<server> HYDRA TOKEN <gen> <token>
    :<server> HYDRA SERVERS [<host:port> …]

`<gen>` is 0 and `<attach-id>` is `<origin>/<seq>` of the introduction. A failure's `FAIL HYDRA` takes the same place.
All of them are sent in the same step as the welcome burst, so nothing (a delivery, a `PING`) comes between.

### Replicated: `HydraIntroduce` (payload 44)
The introduction itself carries the session, so every server, and the P10 border rendering users for services, sees
the user as a Hydra session from its first appearance. A `HydraEnable` ordered right after the introduction would not
do: servers render the state after every frame they apply, and the introduction and the enable are separate frames, so
for a moment the user would be an ordinary one (services would see an ordinary `NICK`, then a change).

`HydraIntroduce` has `UserIntroduce`'s fields and `token_hash` and `uplinks`. Apply introduces the user as
`UserIntroduce` does and then, only for the user this event introduced, creates the session as `HydraEnable` does
(`apply_hydra::enable`): primary `(event.origin, event.seq)`, the token hash, the user's address as the session's,
`uplinks` as its domain; it needs an account, a network config, room under the account's session limit and at least
one uplink, and without them the user is introduced as an ordinary one. An existing session is never made a Hydra
session by it. The node creates it from `InjectOp::Introduce` with `hydra: Some(token_hash)`, filling in its declared
uplinks (`node/parity.rs`); a service member never introduces a Hydra session. `HydraEnable` (20) stays: the node still offers
`InjectOp::HydraEnable` to hosts and tests, but the IRC server no longer creates it.

The checks run on the server's state before the introduction. If apply introduces the user without the session (an
event ordered before it changed what the checks saw, e.g. a session of the same account created elsewhere reached the
limit first), the connection gets the code the checks give then (else `TRY_AGAIN`) and goes on as an ordinary one.

### Resume
After a `RESUME` of a Hydra session `HYDRA SESSION` is the very first line after the resume batch ends (`BATCH
-<ref>`), with nothing between them: the view flush announces Hydra roles (`Server::hydra_announce`) right after it
sent the bursts and closed the resume batches, before the deliveries queued meanwhile, monitor notices or anything
else it sends; a `PING` that falls due while the replay waits goes out before the batch ends (untagged inside it).
`HYDRA PRIMARY` and the new `HYDRA TOKEN` follow at once, then `HYDRA SERVERS`. A client decides from that one line
what it resumed: `HYDRA SESSION` for a Hydra session, anything else for an ordinary session. Without `batch` the same
lines follow the replayed channel state.

## Immediate echo

The lease of a primary on a leaf, and the P10 gateway's hub lease (p10-border.md, "Hub lease"), rest on hub echoes of
the server's own beacons. A beacon's `view` carries the echo, so a confirmation would otherwise arrive with the hub's
next beacon, up to the idle interval later. Mesh protocol 4 therefore adds frame kind 12, `Echo { origin, branch,
of }`: when a hub accepts a new beacon from the non-hub at the other end of the link, it answers at once with its own
current origin, its branch and the beacon number. Echoes are never relayed. The receiver accepts one only from a link
whose peer is `origin.server`, only if `origin` is that server's current origin and `branch` is its own branch, and
records it as a beacon of that hub whose `view` echoes `of` (`lease::Echoes::note`). The beacon `view` echoes stay as
the fallback.

- **Rolling upgrades.** Protocol 3 builds close a link on an unknown frame kind, so an `Echo` never reaches one. The
  protocol version is negotiated per link (each side offers `min..=max`; the build that added it spoke 3 and 4, current builds speak 4 and 5, so every link
  carries `Echo`). A link
  negotiated at 3 carries no `Echo` (`Frame::spoken_at`), and the protocol 3 decoder refuses kind 12. Against an
  older hub the lease gets the beacon echoes only, with the old timing.
- **The lease stays sound.** The lease rests on what an echo proves, not on when it arrives: an echo of beacon `n` from
  hub `h` on our branch proves `h` had heard `n` while on our branch. An immediate echo proves the same fact as a
  beacon's view, under the same branch rule, so it gives the lease sooner but never longer. The takeover and removal
  fences bound what a hub can still confirm from its beacons (`ViewSeen`), adjusted for echoes sent between two
  beacons: when a hub changes branch with its view of the old owner unchanged, the bound stays; when the view went up,
  the bound is the arrival of the hub's first beacon from the new branch.
- **Liveness and the config check.** A beacon sent at `s` is confirmed at `s + rtt`, and the next confirmation must
  arrive before the lease of the previous one ends. `hydra_lease_check` requires `heartbeat_interval_ms <
  hydra_lease_ms` and `beacon_idle_interval_ms < hydra_lease_ms + (k - 1) * reachability_timeout_ms`, where `k` is the
  idle stretch of the interval. The round trip the lease tolerates is about 2.5 s while active and 7 s while idle, at
  the defaults. The safety inequality `hydra_lease_ms + margin <= reachability_timeout_ms + partition_settle_ms` is
  unchanged. `hydra_lease_ms` and `partition_settle_ms` are `node.toml` and `gateway.toml` keys, checked at load.
- **Hubs back off.** A hub's beacon interval follows the idle back-off like any server's.
- **A primary is not shown the split.** A leaf's lease can outlast its visibility of the hubs by up to `hydra_lease_ms -
  reachability_timeout_ms`, so the client layer also holds the primary's view while no hub of the session's domain is
  visible and some acknowledged standby's server is not either (`Server::unseen_domain`).

Over a mesh with 400 ms links and 5 % loss the longest stretch without a lease shrank from about 1.5 s to 0.4 s. A
round trip beyond the lease window (3 s) still loses the lease and detaches the primary `ISOLATED`; such a path needs
longer `hydra_lease_ms` and `partition_settle_ms`.

## The IRCv3 draft (`draft/hydra`, offered as `undernet.org/hydra`): current behaviour
The draft in the IRCv3 specifications (`extensions/hydra.md`) is the protocol; ircu3 offers it under its vendor name.
This section says how ircu3 meets each of its rules and why, where the code is not obvious.

### Capability and transport
- **TLS only** (`conn.rs` `on_cap`, `caps.rs` `CapConfig::hydra`). Attach tokens and the whole mirrored stream would
  travel in the clear otherwise, and a plaintext standby promoted to primary would carry `+z` (and what `+Z` channels
  admit) onto a plaintext connection. The cap is listed and accepted only on a connection with `PeerInfo::tls`: TLS
  to this server, or a `WEBIRC` gateway that marks the client `secure` over a TLS link of its own. A `WEBIRC` that
  does not mark it takes the cap away even if the client enabled it before (`ClientConn::drop_tls`). On plaintext
  every `HYDRA` command fails `NEED_CAPS`; an attach check also refuses a connection that is not on TLS. The
  `FAIL HYDRA TLS_REQUIRED` code of the earlier per-session check is gone: no attachment is ever plaintext.
- **Value**: `undernet.org/hydra=standbys=<n>` in `CAP LS 302` (the bare name in a legacy `LS`), `n` the core rule
  `MAX_HYDRA_STANDBYS` (3). The limit is a rule every server applies the same way, not a setting, so it never changes
  at run time (not on `REHASH` either) and no `CAP NEW` is needed for it.
- **Required caps**: a session started at registration and `ATTACH` need `undernet.org/hydra`, `message-tags` and
  `echo-message` (`hydra::SESSION_CAPS`; else `FAIL HYDRA NEED_CAPS :The undernet.org/hydra, message-tags and
  echo-message capabilities are required`, after the welcome burst for a start). While a connection is part of a session (`conn::HydraLink`, set with the role by
  `Client::set_hydra`) a `CAP REQ` removing one of them is refused whole (`CAP NAK`, `CapConfig::locked`).
- **Registration**: `HYDRA ATTACH` on a connection that is already registering another way (a `RESUME` outstanding,
  or a `ReadyToRegister` emitted) is answered `462` and changes nothing: that registration goes on, as a `RESUME` on
  an attaching connection is `CANNOT_RESUME` and the attach goes on. The draft names no code for this case.

### The account cannot change
A primary's `AUTHENTICATE` is `907` (an account, once set, is fixed for every client: `UserAccount` never renames
one), so a reauthentication is refused whether or not it names the same account. A standby may not send
`AUTHENTICATE` at all: `FAIL AUTHENTICATE NOT_PRIMARY`, as the draft's standby restrictions say (the connection
answers it itself, so the server's standby filter never sees it).

### Resume
- **`BRB` holds, nothing is promoted.** A held session (`BRB`, or a primary lost without a standby that could take
  over) is never promoted: `apply_hydra::promotable` (eligible and not held) gates `HydraPromote`, `Partition`,
  `ServerRestarted`, a dead owner voted out and the merge-time promotion. A held session whose owner a leaf failure
  cuts off is held as an orphan instead. The server neither hands it off when the `BRB` connection closes
  (`Server::hydra_left`) nor lists its standbys as `ELIGIBLE`. The standbys stay attached and keep mirroring; a
  `RESUME` detaches them (`HYDRA DETACHED REMOVED`, also one on the resuming server itself) and expiry ends the
  session (`HYDRA DETACHED SESSION_ENDED`). Before this, closing the primary for `BRB` promoted a standby and the
  hold's expiry then removed the live session.
- **After the replay.** `HYDRA SESSION <sid> <gen> <attach-id>` (as at the start of a session, so a client that lost its
  state can attach standbys again), `HYDRA PRIMARY`, the new `HYDRA TOKEN` and the first `HYDRA SERVERS` of a resumed primary
  are not part of the replay: `HydraConn::announce` holds them until the view burst went out and the resume batch
  closed (`Server::hydra_announce`), so they are untagged and follow `BATCH -`.
- A connection that resumed a Hydra session without the cap is the primary but is sent no `HYDRA` line at all
  (`Server::hydra_send` checks the cap).

### Operators
Operator status is session state and survives promotion, handoff and resume. A promotion never adds privileges, and
an `OPER` grant stays only if the new primary's connection still meets its `[[oper]]` entry: the entry's address
restriction (`hosts`, against the session's user name and the connection's host and address) and, if the entry
requires one, a client certificate of it (`Server::recheck_oper`); otherwise `MODE <nick> -o`. Service grants follow
the account, which never changes.

### Flood, send queue, echo, limits
- `Excess Flood` on a primary ends the session (no promotion); a send-queue overflow promotes at most once per
  `[flood] sendq_handoff_window_secs` (10 minutes); a promoted primary starts with its burst used (full input lag, no
  free target). A standby whose send queue overflows is closed and detached; the session is unaffected.
- Every connection with `echo-message` (all of a session's, now) gets the echo of every message the session sends,
  with the same `msgid`; the `label` is only on the sender's.
- Limits: 3 standbys per session, 5 sessions per account, one attachment of a session per server, attach attempts
  per account per server a bucket of 5 regaining one per 12 s (every attempt past the account check counts), 100 held
  commands, one send-queue promotion per 10 minutes.

### A primary that cannot confirm its session is not shown the split
A primary whose server cannot confirm the session (its lease is lost while an acknowledged standby exists elsewhere,
or its own `Partition` cut it off from every hub of the session's domain) already has its commands held. Its view is
held the same way (`Server::hydra_held_views`, `Client::view_held`): the view flush leaves it out, so its server's
`Partition` does not show it netsplit `QUIT`s (and the kicks and modes that follow) for users on the other side.
Typically a standby there is promoted, on a side where those users never left and nothing would re-add them; a client
building its rosters from the primary's lines and then the new primary's would otherwise keep them wrong. If the
primary is isolated the held change is never shown; if its server confirms the session again, the next flush shows
the whole change from the held view at once (the narrowed flush is skipped for it), which also makes a split that
heals within the window invisible. Messages that reach the server are still delivered. Sim:
`an_isolated_primary_is_never_shown_the_split`.

### Message ids on state changes
View changes shown to a connection of a Hydra session (`JOIN`, `PART`, `QUIT`, `KICK`, `MODE`, `NICK`, `TOPIC`,
`AWAY`, `ACCOUNT`, `CHGHOST`, `SETNAME`) carry a `msgid` when the connection negotiated `message-tags`, the same on
every connection and server, so a client can apply each change once, from whichever connection delivers it first: a
change only a standby saw during a takeover is not lost. View lines are computed from the state, not carried by
events, so the id is derived (`server/hydra/view_ids.rs`) from the replicated event the change is attributed to (the
last of the flush's events naming one of the line's users or channels, `view::scope::Scope`, else the last that may
change more than it names, such as a `Partition`) and from the change itself, without its stamp. Every server applies
the same events in the same order, and live events are shown one at a time (`server/delivery.rs`, in-order views:
a flush steps the views through its events, one P10 op at a time, the op's index then part of the id), so every
server shows a live change as the same line under the same id however its reads grouped the events. Only a flush that
shows the net change of its events (a heal, a split, a burst, a rewind or rebuild) attributes it to its last event; a
server that took the same events one by one shows them under their own ids, which only costs the deduplication of
those lines. A change no event explains gets no id. A first burst (an attach's, a
resume's) carries none, and connections outside a Hydra session are unchanged. The ids start with `v` and never
collide with message ids (`<server>-<incarnation>-<seq>`).

### Can `HYDRA PRIMARY` follow every message the network ran for the session?
The question: could ircu3 deliver every message it executed for the session before a promotion to the promoted
connection before its `HYDRA PRIMARY`, so that a client could resend at once every message without an echo, with no
timer? Not with a contained change, for two reasons.

1. **Messages are not ordered against the promotion.** `PRIVMSG`/`NOTICE` are off-log `Message` frames
   (`node/messages.rs`, `msgbuf.rs`): FIFO per origin, held only for the sender's own earlier events (`after_seq`),
   flooded with no retransmission, a gap skipped after `msg_gap_timeout_ms`. A promotion is a log event. Nothing ties
   the old owner's message stream to it: a `Partition` promotion is made by the side that lost the old owner and
   cannot know how far that owner's stream went; a handoff's `HydraPromote` comes from the old owner, but the new
   owner's server releases messages and applies events independently. The handoff could carry the old owner's
   `msg_seq` high-water mark and the new primary's server could hold `HYDRA PRIMARY` until its message buffer has
   released or skipped past it (a field in a frozen payload, so a new rules version, plus a node query and a wait in
   the server). For a failover there is no such mark to carry: the best is "every message that reached some server of
   the promoting side", which needs the `Partition` (or the takeover fence) to collect each side member's high-water
   mark of the old owner and the new owner to wait for all of them, a new round in the split protocol.
2. **A cut-off server can run a message that never propagates.** Yes. `Node::on_send_message` delivers locally at
   once and then floods: with a valid lease (confirmed within `hydra_lease_ms`), a message reaches the old primary's
   server's local users and is lost on the dead link. No other server ever learns of it; a resend duplicates it for
   those local users only (who are on the side that splits away and see the session quit there). Held commands
   (lease not confirmed) are executed only when the lease is confirmed again (`Server::hydra_resume`) and discarded
   when the primary is demoted, detached or isolated, so an isolated primary's held commands never run anywhere.

So the guarantee cannot be complete for a failover, and the partial one for a failover costs a change to the split
protocol. The reference client therefore resends at `HYDRA PRIMARY` every message whose echo no connection has shown
(`resend_unechoed`), accepting the duplicate when a message ran but its echo had not reached any connection yet (on
the far side of the split, or still in flight); the draft's delivery guarantees already allow this.

### Where the draft and ircu3 differ, or the draft is silent
- `HYDRA ATTACH` while a `RESUME` is outstanding or a registration has started: the draft names no reply; ircu3
  answers `462` without closing.
- `ERR_SASLALREADY` for a reauthentication: ircu3 refuses every one, the same account included (the draft allows
  either), because the account of any client is fixed once set.
- The draft's "Server advice" lists servers reachable from the primary's server; with a held session there is no
  primary connection and no advice until the `RESUME`.
- The draft calls a standby eligible once acknowledged; ircu3 also lists a held session's standbys as `PENDING`, since
  none can be promoted while it is held.

## Isolation grace and the per-server onset

A primary whose lease is lost but whose own server has not partitioned itself off is killed after the isolation
grace, through the ordinary close path: with no visible standby that is a quit on the server's current branch. If
the hubs have not partitioned the server off by then, that quit reaches them and ends the session everywhere, where
a `Partition` on the hubs' side would have promoted a standby (and, the server's quit then landing on its own branch,
the merge would keep the promoted session). Since the `Partition` onset judges each server on its own
(split-semantics.md, "Stage 2 and the link timers"), a leaf under heavy loss may see every hub out of its visible set
before the hubs see it out of theirs, and links no longer close after 4 s of silence, which used to give both sides a
clean outage. Measured: under 40 % loss on the leaf the leaf's lease was lost and its primary killed at 10.8 s, the hubs
partitioned it off at 13.4 s, and the observer saw the user quit (`feature_lag.rs` `hydra_under_minutes_long_attacks`).
The grace is therefore twice the reachability timeout plus the partition settle time (8 s at the defaults):
the hubs' `Partition` (at most the settle time after the server was out continuously, or the reachability timeout
plus the settle time within twice that) comes first, and the standby is promoted without a `QUIT` at stage 1. The
lease's safety bound is unchanged: a longer grace only keeps the primary's lines held longer.
