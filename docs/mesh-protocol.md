# The ircu3 mesh: protocol and design

This document explains how ircu3 servers link to each other, what they exchange, and which rules keep the network
consistent when links fail. It is written for people who know IRC servers well (RFC 1459 and 2812, and ideally ircu2
and its P10 server protocol) and want to understand what ircu3 does differently and why. It describes the design and
its guarantees; it is not a byte-level wire specification. The deeper design notes it summarises are linked at the
end of each section.

Contents:

1. [Why a mesh](#1-why-a-mesh)
2. [Server roles](#2-server-roles)
3. [Links](#3-links)
4. [The event log](#4-the-event-log)
5. [State and convergence](#5-state-and-convergence)
6. [Netsplits in two stages](#6-netsplits-in-two-stages)
7. [Hydra sessions](#7-hydra-sessions)
8. [Services and the P10 gateway](#8-services-and-the-p10-gateway)
9. [Guarantees and non-guarantees](#9-guarantees-and-non-guarantees)
10. [Glossary](#10-glossary)

Timings are given with their defaults. Where a key is named (`ping_freq_secs`, `msg_hold_max_bytes`, ...), it is a
`node.toml` setting described in [operating.md](operating.md).

## 1. Why a mesh

### What goes wrong in a tree

An ircu2 network is a spanning tree: between any two servers there is exactly one path. That has consequences that
every ircu2 operator knows.

- **Every link is a cut point.** Losing one link, or the server at its far end, splits the network in two. Each half
  sends `QUIT *.net *.split` for everyone on the other half, and channels that lose all their members disappear.
  A DDoS on one link or one hub is enough to cause this.
- **Netjoins are repairs of divergence.** While the halves are apart each one changes on its own: channels are
  recreated, nicks are reused, operators are opped and deopped. When the link returns, the two servers exchange a
  full `BURST` and a set of rules decides who wins: the older channel timestamp (TS), nick collisions that `KILL` one
  or both users, "Net Rider" kicks, deopped members on the losing side.
- **No server has an authoritative view.** A change reaches each server along the one path of the tree, in whatever
  order it arrives. The TS rules exist so that the servers end up agreeing anyway, and when they do not (a desync) the
  result is ghosts and wrong modes that nothing repairs.
- **A lagging link is a failing link.** A link that is slow but alive is cut when its ping times out, and everything
  behind it is split off.

### The core idea

ircu3 links servers as a mesh: each server may link to several others, and the network stays connected as long as
any path remains. On top of the links, the servers keep one **replicated, totally ordered event log**.

- Every change of network state (a user connects, joins a channel, sets a mode, is killed, a ban is set) is an
  **event**, created by exactly one server.
- Every event carries a **stamp**, a hybrid logical clock value that gives all events of the network one total order.
- Events are flooded over every link. Each server applies all events in stamp order with the same deterministic
  rules (`apply`), so servers that hold the same set of events hold the same state.
- Everything a client sees is derived from that state: a server never writes a line to a client "because a message
  arrived", it computes what the client has been shown, compares it with what the state now says, and sends the
  difference. A join that arrives twice by two paths is the same event once.

```text
  Tree (ircu2)                          Mesh (ircu3)

       hub1                             hub1 ────── hub2
      /    \                             │ ╲        ╱ │
   hub2    hub3                          │   ╲    ╱   │
    |        |                           │     hub3   │
  leaf1    leaf2                         │    ╱   ╲   │
                                        leaf1       leaf2

  one path between two servers;         several paths; a link or a server can
  a link loss splits the network        fail and the rest stay connected

  every server merges what it           every server applies the same events
  hears, in arrival order               in the same total order
```

A mesh does not make real partitions impossible. If every path between two groups of servers is gone, the groups
still diverge, and ircu3 reconciles them with IRCu's rules when they meet again (section 5). What the mesh changes is
how rarely that happens, and what happens in the cases that look like a split but are only a slow or briefly
unreachable server (section 6).

### How the pieces fit

```text
  clients ──── IRC layer ──────── per-client view, commands, numerics (IRCu behaviour)
                  │  injects operations, reads state
               node ──────────── links, flooding, acks, beacons, snapshots, partitions and merges
                  │  appends and applies events
               core ──────────── events, stamps, state, apply rules, merge rules, signed config
                  ▲
  other servers ──┘  (mutual TLS, frames)
```

The core and the node are deterministic state machines with no clocks, randomness or I/O of their own; the same
input produces the same output on every server and in the test simulator. See [CODEMAP.md](CODEMAP.md).

## 2. Server roles

Every server is a **member** of the network, named in the signed network configuration with an id, a role, the pins
of its mesh certificate (the certificate's SHA-256, its public key's, or both), and the links it may have.

| Role | Votes | Takes clients | What it is for |
| --- | --- | --- | --- |
| `hub` | yes (usually 1) | yes | Votes on network configuration changes. Hubs vouch for leaves: the Hydra lease and the P10 gateway's link rest on hub echoes (sections 7 and 8). |
| `leaf` | no | yes | An ordinary client-serving server. Links to one or more hubs. |
| `service` | none, by rule | no | A service member such as a channel service, with scoped authority. |
| `gateway` | none, by rule | no | Hosts the P10 link to an ircu2 network or GNUWorld. |

Hubs and leaves are both full replicas: each holds the whole network state and applies every event. The difference is
what the network asks of them, not what they store. Only hubs vote, and the only thing a vote decides is a change to
the network configuration (below). Creating, joining, kicking and every other IRC operation needs no majority and no
coordination, so nothing on any side of a partition ever freezes.

### Service members

A service member is a server that takes no clients and no votes. It has no mesh address (nobody dials it; it dials
its hubs) and links to hubs only. It is a full replica like any other server and reads network state locally. What it
may do is limited by a `[[service]]` grant in the signed configuration: a list of **scopes** such as `pseudo`
(introduce its own pseudo-users), `channel.mode`, `channel.kick`, `channel.join`, `account.set`, `gline`,
`user.kill`, `user.opmode`, `query.answer` or `sasl.answer`, with limits on the nicks and user modes its
pseudo-users may use. Every server checks the scope when it applies an event, so an event from a service outside its
grant is simply not applied anywhere. A grant moves authority at its position in the log: events before a new
configuration are judged by the old grant, events after it by the new one, on every server alike.

- **Pseudo-users act as ordinary users first.** A pseudo-user joins, parts, invites and sets modes under IRCu's
  rules and needs no scope for that. A pseudo-user that joins a channel that does not exist creates it and is opped,
  as a services server's `CREATE` does over P10. A scope is authority beyond that. `channel.join`, for example, lets
  it join an existing channel past `+i`, `+k`, `+l`, bans, `+r` and `+Z`, as ircu2 never checks a services server's
  `JOIN`. `channel.burst` lets a pseudo-user join as one member of an ircu2 `BURST` (`ServiceAct::BurstJoin`,
  GNUWorld's `xServer::JoinChannel`): opped or voiced and with modes, at the channel's TS; with `channel.burst.ts` at
  an older TS, which wipes the channel's modes, bans, topic and every member's status as an older `BURST` does.
  From rules version 2, `channel.ts` lets a service set modes with the channel's timestamp (`ServiceAct::ModeTs`), as
  GNUWorld's `Mode(chan, "+R", channelTS)` does: an older one becomes the channel's and nothing is wiped, a newer one
  is refused.
- **TLS fingerprints are for services only.** From rules version 2 the state holds the SHA-256 fingerprint of every
  user's TLS client certificate (as ircu2 keeps it, 64 lowercase hex digits), recorded just before its introduction
  and again after a resume or a Hydra promotion onto another certificate. Clients never see it and the admin API's
  JSON leaves it out. Every replica holds them all, service members included; `ServiceCore::tls_fingerprint`, which
  needs the `user.tls.fingerprint` scope, is the only check. A P10 user's comes from its `N` line.
- **A service acts as a pseudo-user or as its server.** An act (`ServiceAct`: a forced mode, a kick, a kill, a
  G-line, ...) may name one of the service's pseudo-users as its source (`by`). It is then checked against the
  service's grant, not against anything the pseudo-user is in IRC terms, and shown to clients and to P10 as that
  pseudo-user's own act. Without a source the act is the server's, as `uworld` and GNUWorld's `ccontrol` act over P10.
- **A pseudo-user may be shown as an operator.** If the grant's `umodes` includes `o`, its pseudo-users carry `+o`:
  `WHOIS` shows them as operators, `WHO` marks them and `LUSERS` counts them, as with an IRCu services clone. The mode
  is only visible. It carries no operator grant and no privilege; what the service may do is its scopes.
- **A pseudo-user is on TLS by default.** Its only connection is its service's mesh link, which is mutual TLS with a
  pinned key, so a service introduces it `+z` unless it opts out; `z` is no grant letter. Clients see it as any TLS
  user (`671` in `WHOIS`, `z` in `WHO`, admitted to `+Z` channels), and its P10 `N` line carries `+z` (with the
  fingerprint argument `_` when `network_features` is on, as for a mesh user without a client certificate).
- **Operator grants by a service.** With `user.opmode` a service may make a mesh user an operator, as a uworld server's
  `OPMODE +o` does. The grant's `oper_classes` lists the classes it may give, the first being the default, and each act
  names the class for that user, so a service can give different operators different classes by level. A class not in
  the list is refused.

Services run on this model natively; for GNUWorld over P10 see section 8.
Details: [design/service-members.md](design/service-members.md).

### The P10 gateway

The P10 border to an ircu2 network or to GNUWorld runs in a separate binary, `ircu3-gateway`, as a member of role
`gateway`. It has no votes, no clients, no mesh address, and links to hubs only. The signed configuration's `[p10]`
table names which gateway member carries the P10 link; other gateway members may exist as standbys. Without a `[p10]`
table there is no border. See section 8 and [gateway.md](gateway.md).

### The signed network configuration

The member list, links, certificates' fingerprints, operator classes, service grants, feature switches and other
network-wide settings are one document, the **network configuration**, signed with an Ed25519 key held by the
network administrator. Servers only trust the public key (`network_admin_key`); the private key never has to be on a
server.

- **Who signs.** The administrator, offline, with `ircd network sign`. The signature is the authority: a compromised
  member cannot change the configuration without the key, and a configuration signed for another network is refused.
- **Versions are signing times.** `ircd network sign` sets the version to the signing time in Unix milliseconds, so
  successive configurations are always newer and nobody tracks a counter. A server accepts only a configuration whose
  version is above the one the network runs.
- **How servers adopt it.** The signed document is handed to any server (`POST /network-config`). That server turns it
  into a replicated event, which takes effect only if a majority of the votes on its side of the mesh accepts it.
  Every server then applies the same event: it pins the new members' certificates, dials new links, and drops removed
  servers and their users. The configuration is kept as a chain of signed entries, verified back to the pinned key.
  A running server holds the chain in memory only (section 9).
- **Majority and absent hubs.** A hub that has been continuously unreachable for an hour has its vote suspended, so
  the loss of voting hubs cannot block configuration changes for good; the vote returns the moment the hub does.
- **Divergence is reconciled.** If both sides of a long partition adopt different configurations, the merge combines
  them without the key: each side may only reconfigure members it contained, and a conflict goes to the side with
  more votes.
- **Joining.** A new server needs no copy of the configuration: it can fetch the signed chain from any member (a
  *seed*), verify it against the pinned key, and check that it is listed. See
  [design/seed-bootstrap.md](design/seed-bootstrap.md).

Behaviour changes that every server must apply identically are versioned separately, as a **rules version**; the
network moves to a new one only when every member advertises it, and never back. A network starts on rules 1; this
build runs rules 1 and 2 and advertises 2, so a network whose members all run it moves to rules 2 by itself, while
one member advertising 1 keeps it on rules 1. It also applies an unreleased rules 3, advertised only by test
configurations. Details:
[operating.md](operating.md#network-config-and-membership-changes-networktoml) and
[design/split-semantics.md](design/split-semantics.md) (Addendum A).

## 3. Links

### Mutual TLS with pinned certificates

Servers link over TLS 1.3 with certificates on both sides. A server accepts a connection only if the peer's
certificate matches a pin the signed configuration lists for a member (`cert_sha256`: the SHA-256 of the certificate;
`key_sha256`: the SHA-256 of its SubjectPublicKeyInfo, unchanged by a renewal that keeps the key; a member may list
up to four of each, and any one matches), the certificate's DNS name matches the member's name, and that member is a link neighbour of this server in the configuration's `[[link]]` list.
The `[[link]]` list is the policy of which servers may link; which end dials, and where, is each server's own
`[[peer]]` setting. When two servers dial each other at once, the link dialled by the lower server id is kept.
Because the pins come from the signed configuration, adding or removing a server is a configuration change, not a
per-server edit.

### The version preamble and protocol versions

The first thing each end of a link sends, before any frame, is a **preamble**: the magic `MESH`, the lowest and
highest mesh protocol version it speaks, and its build name (for diagnostics). The preamble layout never changes, so
any two builds can read each other's. Each side picks the highest version both speak and the link uses that version.
If the ranges do not overlap, the link is refused and the reason is logged.

This build speaks **protocols 2 and 3**. Protocol 2 is the preamble and frame kinds 1 to 13 below, with the `Echo`
frame, link reports and each server's version string in its topology ([Server versions](#server-versions)).
Protocol 3 has protocol 2's frames and adds kind 14, `MsgPositions`
([Message stream positions](#message-stream-positions)). A link between this build and one that speaks protocol 2
only uses protocol 2.

**Protocol 1 is retired.** It was protocol 2 without the version string. This build neither speaks nor reads it: a
peer that speaks protocol 1 only is refused (no common mesh protocol), and a link handed over at protocol 1 is closed
and redialled. The last build that spoke it is `16b9b068`, which speaks 1 to 3. A network still running a build of
protocol 1 only (such as `5f40bb69`) is upgraded to this one either through a build that speaks 1 to 3, such as
`16b9b068`, one server at a time and then again to this build, or by a cold restart of the whole network
([operating.md](operating.md#restarting-the-whole-network)).

**The version rule.** A build that introduces a new protocol also speaks the one before it, so a network is upgraded
one server at a time: old and new builds link at the old version, and links between upgraded servers use the new
one. A server that is hot upgraded (`ircd upgrade`) keeps every link with the version it negotiated, and moves each
link to the newest version both ends speak by itself, without dropping it (below).

The mesh protocol version (how bytes travel on a link) and the rules version (what the servers apply to state) are
independent. After the preamble every frame is a length, the protocol version byte, a kind byte and a body, at most
1 MiB. The version byte names the layout of that one frame, which is what lets a link change version between two
frames.

### Renegotiation after a hot upgrade

A link handed over to a new process keeps its version, but the new build may speak a newer one. The link then moves
up in-band with frame kind 13, `Protocol`:

1. **Offer.** An end whose range changed since the peer heard it (in its preamble or an earlier offer) sends, while
   the link runs below its own highest version, an `Offer` with its range. Without an answer it offers again after
   1, 2, 4 and 8 s, five offers at most. Any answer ends the round.
2. **Accept.** A peer that speaks a common version above the link's answers `Accept` with the highest one, as the
   preambles would have chosen it. The accept is sent at the old version; every frame after it at the new one. A
   peer that cannot go higher answers with an offer of its own range if the offer names a version above its highest
   (so the offering end stops offering), and otherwise ignores the offer.
3. **Switch.** The offering end reads the accept and from then on reads and writes the new version. The accepting end
   reads either version until the first frame of the new one arrives: the offering end may have sent frames at the
   old version before it read the accept, but none after.

Each frame names its version, so the switch falls exactly between two frames on each direction of the link and no
frame is read in the wrong layout. When both ends offer at once (both were upgraded), each accepts the other's offer
with the same version and reads the other's accept as the end of its own switch. A link never moves down in-band: an
offer that would not raise it is not accepted, and an accept below the link's version, or of a version the receiver
does not speak, closes the link. A link that drops mid-switch is redialled and negotiates from the preambles as any
new link does. A hot upgrade during a pending switch carries the switch with the link; the successor completes it.

The mechanism is part of every protocol, so a link between an older build and this one moves to protocol 3 as soon
as the older end is hot upgraded to this build, without a reconnect.

**After a switch.** Protocols 2 and 3 lay out every frame kind they share alike, so nothing a link carried before
its switch to 3 is sent again. A link that moves up to protocol 3 gets each end's message stream positions right
after the switch: the accepting end sends its own after its accept, the offering end after it read the accept.

### Frame kinds

| Kind | Frame | Purpose |
| --- | --- | --- |
| 1 | `Hello` | First frame after the preamble: who this server is, its incarnation, the rules versions it supports and has active, which events it holds per origin, whether it is ready, and which branch it is on (section 6). |
| 2 | `Event` | One state-changing event of the log. |
| 3 | `Ack` | The receiver holds this event contiguously; the sender may count it durable. |
| 4 | `Digest` | Beacons (heartbeats) of any number of servers, each with a short report about that server: its beacon interval, a digest of its state and, when it changed, its links, the servers it hears and its link reports. |
| 5 | `ReplayRequest` | Ask the peer for events the receiver is missing. |
| 6, 7 | `SnapshotRequest`, `Snapshot` | A state snapshot in chunks, and also the side states a merge needs. |
| 8 | `Bye` | The sender is closing this link, with a reason (`shutdown` for a clean shutdown). |
| 9 | `Message` | A client message (`PRIVMSG`, `NOTICE`, ...) flooded outside the log. |
| 10, 11 | `Query`, `QueryReply` | A remote query (`WHOIS`, `ADMIN`, `INFO`, ...) flooded towards a server, and its answer. |
| 12 | `Echo` | A hub's immediate acknowledgement of a beacon it just received from the server at the other end of the link. Never relayed. |
| 13 | `Protocol` | Renegotiation of the link's protocol version: an `Offer` of the sender's range or an `Accept` of a version (above). Never relayed. |
| 14 | `MsgPositions` | Protocol 3 on: per origin, the client message sequence number below which the sender relays nothing more on this link. Sent once, when the peer's `Hello` arrived (or after a switch to protocol 3). Never relayed. |

On connect, the two sides send `Hello`, then exchange the events the other lacks according to the `Hello`'s record of
what each holds. A reconnect is a replay of the difference, not a new burst.

### Heartbeats and echoes

Every server sends a **beacon** every `heartbeat_interval_ms` (500 ms), and relays the beacons it learns about, once
per link, in `Digest` frames. A beacon says: "I am alive, my clock is at this stamp, I have created events up to this
sequence number, and everything before this stamp (my **frontier**) I have already received." Beacons are not stored
in the log. They are used for three things:

- **Reachability.** A server is *reachable* while a beacon from it has arrived, by any path, within
  `reachability_timeout_ms` (2 s). A server that has had no events for 30 s beacons only every 2 s and says so, and
  receivers stretch their timeouts to match, so an idle network does not chatter.
- **Finality.** The frontiers in the beacons give the watermark W (section 4).
- **Leases.** A hub confirms a non-hub server by echoing its beacon number, either in its own next beacon or, at
  at once in an `Echo` frame. The Hydra lease and the P10 gateway's link depend on that confirmation.
  An echo proves only that the hub had heard the beacon, so it can safely arrive late.

With its beacon a server reports its **topology**: its direct links (established, or TLS up with the `Hello`
awaited) and the servers it hears. The topology has a revision, the beacon number it last changed with, and crosses
each link once per revision; a link that carried the revision gets only the beacon. One server's view of the
topologies is enough to draw the whole mesh (`GET /summary`, the admin map).

### Link reports

The topology also carries the server's **link reports**: one per link neighbour (each server
the signed configuration links it to, and any other it has a link to), saying why that link is in its state.

| Field | Meaning |
| --- | --- |
| `peer` | The neighbour. |
| `since_ms` | Since when the link is in the state the topology gives it: when it was established (or, in the handshake, when its TLS link came up); without a link, when its last established link ended. 0: not linked since the server started. |
| `hold` | The link is held down: by an operator `SQUIT` or by flap damping, and until when. |
| `dial` | The server dials this neighbour and its dials fail: the step that failed (`connect`, `handshake`, `identify`), the error (at most 96 bytes), how many attempts failed in a row and since when. |

Times are wall clock milliseconds of the reporting server. The reports share the topology's revision and so cross a
link only when they change: a change raises the revision at once, except one that only moves a dial's failure count
(or a hold's end by a moment), which is published at most every 30 s, so a neighbour redialled every two seconds
does not resend the topology on every beacon. A healthy hub of seven members with six links adds about 56 bytes to
its topology (2 bytes, then 9 per neighbour), once per change; a hold adds 7 bytes and a failing dial at most
about 106. The beacon sent on every interval does not grow.

The admin map shows a server's hold-downs and failing dials from its link reports, and "not in its link report" for a
server whose reports it has not heard yet.

### Server versions

The topology ends with the server's **version string**: the same string its IRC `351` reply
shows, `ircu3-` and the release tag it was built from (`ircu3-v0.1.0`), or its git revision as 12 hex digits
(`ircu3-5f40bb6942d2`, with `-dirty` for uncommitted changes). A service member reports the library's, or its own
program's (`rustworld-0.3.0`). On the wire it is an `Option`, then the string: at most 64 bytes of printable ASCII
without spaces, checked on decode (a topology with anything else does not decode). It adds 1 byte to a topology
without a version and up to 66 with one, once per topology revision; a new version (a hot upgrade to another build)
raises the revision, so every server learns it.

`GET /summary` and the admin show none (`null`) for a server until its first topology arrives, and for one that
reports no version.

### Link timers

All defaults; each key is a `node.toml` setting.

| What | Default | Effect |
| --- | --- | --- |
| Heartbeat (`heartbeat_interval_ms`) | 500 ms | Beacon interval while the network is active. |
| Reachability timeout (`reachability_timeout_ms`) | 2 s | A server not heard from for this long stops counting as reachable. |
| **Hello timeout** | 2 × reachability timeout (4 s) | A link whose `Hello` has not arrived within this time of the connection is closed, whatever else it carried. |
| **Ping timeout** | 2 × `ping_freq_secs` (180 s) | A link with no byte received for this long is closed with "Ping timeout". `ping_freq_secs` defaults to 90, as ircu2's server `pingfreq`, and must be at least 10. The beacon digests serve as ircu2's `PING`. |
| **Peer not keeping up** | frontier 13 s behind, for 4 s | A link is closed ("peer not keeping up") when its peer still sends beacons but its frontier falls far behind this server's: more than 4 reachability timeouts plus 2 heartbeats plus the partition and merge settle times, for longer than 2 reachability timeouts. This catches a peer that reads too slowly (a starved CPU, a trickling connection): its beacons arrive, so it counts as reachable, but it holds finality back for the whole network. Only a peer this server shows is judged, and none during a heal. |
| **Probe dial** | link silent for 4 s, then 4, 8, ... s up to `ping_freq_secs` | A link that carries nothing for 2 × reachability timeout may have been dropped by a NAT or firewall without a reset. The server that dials this peer opens a second connection alongside it, at most one at a time. When the new link's `Hello` arrives, silent links to the same peer are closed ("superseded by a new link"), which does not count as a failure. The other end ignores the request; its peer dials. |
| **Flap damping** | 30 s, doubling to 10 min | The first time in 15 minutes this server closes a link to a peer as failing ("Ping timeout" or "peer not keeping up"), nothing is held. Each further time, links to that peer are held down for 30 s, doubling to at most 10 minutes. A Hello timeout and a superseded link do not count. An operator `CONNECT` ends the hold. The count and the hold belong to the peer's incarnation, so a peer that restarted is taken at once. |
| Write stall, queue limit | `ping_freq_secs`, 64 MiB | The host closes a link when one write blocks that long, or 64 MiB are queued ("Max SendQ exceeded"), as ircu2's SendQ for servers. |

The load refuses a configuration where twice `ping_freq_secs` does not exceed the reachability timeout plus the
partition and merge settle times, so stage 2 of a split (section 6) never comes before the mesh has had time to
notice a server is gone. Keep these settings identical on every server.

Details: [design/split-semantics.md](design/split-semantics.md) ("Stage 2 and the link timers"),
[operating.md](operating.md#lagging-servers), and, for how rolling upgrades use the protocol versions,
[operating.md](operating.md#rolling-upgrades-and-the-mesh-protocol).

## 4. The event log

### Stamps and total order

Each event has an **origin** (the server and its incarnation, section 5), a sequence number that is contiguous per
origin, and a **stamp**. A stamp is a hybrid logical clock value:

```text
  (wall_ms, counter, server, incarnation)        compared field by field
```

A server's clock only moves forward: if the wall clock is ahead of the last stamp it uses it, otherwise it increments
the counter; and it raises its clock to any stamp it receives. So a stamp is close to real time, never goes backwards,
and an event caused by another event always sorts after it. The last two fields break ties, so no two events share a
stamp. Sorting by stamp gives every server the same total order.

Events arrive at different servers in different orders. A server places each in stamp order; one that arrives
"in the past" is inserted and the later events are re-applied on top of it (a *rewind*). Because `apply` is
deterministic, the result is the same as if everything had arrived in order.

Flooding is simple. A server sends each event on every link except the one it came from. Receivers deduplicate by
`(origin, sequence)`, release each origin's events strictly in sequence order, and ask for missing numbers with a
`ReplayRequest`. A receiver acks an event once it holds it contiguously; the first ack from any direct peer makes an
event *confirmed*, that is, it survives the loss of the server that created it.

### Finality and the watermark W

The **stable watermark W** is the point of the stamp order below which no new event can still arrive. Each beacon
reports its sender's frontier, the stamp below which it holds everything. A beacon counts only once the receiver holds
all of the sender's events up to the beacon's sequence number. W is the lowest frontier among the servers that count,
and events at or below W are *final*: every counted server has them.

Final events are folded into a base state and need not be kept. This bounds memory. To keep W moving even when
nothing else changes, the branch leader (the lowest server id) periodically takes a **checkpoint**, a merge with a
single side that changes nothing but marks a point to prune up to. It is due when the branch is 10 minutes old
(`checkpoint_interval_ms`) or the log holds 50,000 events (`checkpoint_max_events`), and only when every server of its
side is visible and no heal is waiting for side states.

A checkpoint also takes in servers that rejoined the branch by snapshot from outside its side (a **growth
checkpoint**). Two concurrent merges whose servers overlap cannot both apply, and the older one wins. If the rejoined
servers had healed with each other on a branch they have all left, the leader's checkpoint covers that heal in its
cut, so the two do not conflict and the heal, which applies nowhere, does not hold the checkpoint back.

Memory is therefore bounded by checkpoints, not by size. While a server is unreachable, a split lasts or a heal is
under way, no checkpoint can be taken and the history grows with the network's event rate. A heal that damping holds
back (section 6) does not stop checkpoints, so a flapping server does not cost the rest of the network its pruning.

W is also why one slow server matters. If a server's frontier stops moving, W stops moving everywhere. The rules in
section 6 exist to cut such a server out of W quickly without the users noticing.

### What is an event, and what is not

An event is a change of replicated state: a user connecting, `NICK`, `JOIN`, `PART`, `KICK`, `MODE`, `TOPIC`, `AWAY`,
`KILL`, G-lines and jupes, account and oper grants, Hydra and resume session changes, P10 operations, the network
configuration, and the mesh's own events (`Partition`, `Netsplit`, `Merge`, `ServerRestarted`). Every server applies
them all and holds the result.

Several things are deliberately not events.

- **`PRIVMSG`, `NOTICE`, `TAGMSG`, `WALLOPS` and the like** travel as `Message` frames. A message is flooded to every
  server, deduplicated by `(origin, message sequence)`, and delivered to clients in order per origin, but it is not
  stored, not acknowledged, and not retransmitted. Each message records the last event its server had created when it
  was sent (`after_seq`), and a receiving server will not deliver it until it has applied that event, so a message
  never reaches a client before the state it was sent in (the sender's `JOIN`, for instance). A message gets a
  network-unique id `<server>-<incarnation>-<number>`, the `msgid` that clients see.

  A message is released at its place in the order, not at the end of the batch of events that arrived with it. When
  a message and a later event arrive together (`PRIVMSG` and then `QUIT` from the same user, or a `KICK` right behind
  a message to a channel), the message is rendered with its sender and the channel's members as they were when it
  was released, so the receiving side delivers what was sent before the `QUIT` or the `KICK`, as IRCu does. A message
  that arrives only after its sender's `QUIT` has been applied (it took a slower path) has no sender left to render
  and is dropped.
- **Remote queries** (`Query`, `QueryReply`) are flooded towards one server and answered once.
- **Beacons**, as described above.

The reason is cost and meaning. Keeping every chat line in a replicated, totally ordered log would make the common
case expensive in order to protect something IRC never promised. State is different: if two servers disagreed about
who is opped, nobody could repair it, so state is logged and ordered. The price is that messages have IRC's usual
delivery semantics: what cannot be sent over a live link is lost (section 6).

### Snapshots, adoption and catching up

There is no burst. A server that is new, restarted or far behind catches up in one of two ways.

- **Replay.** A server that holds most of the history asks its peer for the events it lacks, per origin, from the
  sequence numbers in the `Hello`. This is also what a reconnect does.
- **Snapshot.** A server whose history is too old to replay (the peer has already pruned past what it holds, see
  checkpoints above) asks a *ready* peer for a snapshot: the state at a finalised point plus the events since. It checks the
  state against the pinned network key (a snapshot's configuration chain must be rooted at the admin key), loads it,
  and replays whatever it still holds on top. The snapshot comes in chunks; a hash verifies it.
  Taking over another server's state this way is what the log calls *adoption*.
  A server that loaded a snapshot judges the split and heal events that snapshot held as its provider did, until they
  are folded into its base. The snapshot does not carry that judgement, so meanwhile such a server declines a
  snapshot request and the asking server tries its other ready peers; a request repeated on the same link after
  every other peer failed it is served.

A starting server begins as *joining*: it takes the highest sequence numbers its ready peers report as its target and
is ready when it reaches them. If no ready peer answers within the join grace (2 s), it starts from an empty network;
that is how a whole network starts. A server that is joining or has not caught up is not *visible* (below), so it does
not take part in finality, and clients on the other servers do not lose anything because of it.

Details: [design/split-semantics.md](design/split-semantics.md) (checkpoints and pruning).

## 5. State and convergence

### Conflicts are resolved by rules, as in IRCu

Because all servers apply the same events in the same order, most conflicts simply do not arise: if two servers
accept `JOIN #chan` at nearly the same time, the log orders them and both users are in the channel. The conflicts that
remain are the ones IRCu already has rules for, and ircu3 uses IRCu's rules.

- **Channel timestamps.** A channel's TS is the stamp of the event that created it, and a join to a nonexistent
  channel creates it and gives the joiner op. When two copies of a channel meet (a heal, section 6) the older TS wins:
  on the newer side its modes, key, limit and bans are wiped, its topic is cleared, and its members are kept but
  deopped and devoiced. If the winner is `+i`, `+r`, `+Z`, or `+k` with a different key, the newer side's members it
  would not admit are kicked ("Net Rider"); with a different key, all of them. On rules version 1 the TS compares as
  the full stamp, so a copy created later in the same second loses too; from rules version 2 it compares in whole
  seconds, as ircu2's channel TS, and copies created in the same second have equal TS: they merge as below and keep
  the oldest stamp among them.
- **Equal TS, a three-way merge.** For a channel that both sides had before the split, ircu3 does not just union
  both sides' modes as ircu2's burst does. Each side records the channel as it was when the split began, and the
  merge compares each side with that base: a mode one side removed (`-i`, an unban, `-k`) stays removed unless the
  other side changed the same thing, and a member who was opped before the split keeps op after the channel is
  recreated. Where both sides changed the same thing, IRCu's rule decides (flags OR together, the smaller key and
  limit win, bans union). This is a deliberate improvement over IRCu; the P10 border translates to strict IRCu
  outcomes where it meets a real ircu2 server.
- **Nick collisions.** Each user has a nick TS, compared in seconds as IRCu's. When two users claim the same nick,
  `m_nick.c`'s rule between servers applies: if they have the same user name (case-insensitive) and IP address, the
  older nick loses (the user reconnected elsewhere); if either differs, the newer one loses; if the timestamps are
  equal both lose. The loser is killed, as in IRCu, with the reason IRCu gives: `overruled by older nick` when they
  differ, `nick collision from same user@host` when they match. Its own client gets `436` and `ERROR :Closing Link`,
  everyone else its `QUIT :Killed (<server> (<reason>))`, and a P10 server behind the gateway a `KILL` with that
  reason. The same rule decides wherever two claims meet: at a merge after a split, between a mesh user and a user
  of the P10 tree, and inside the log, when two servers accept the same nick (a registration or a nick change)
  before either has heard of the other's event: the log orders the two events and the later one collides with the
  earlier, as an ircu2 server's `NICK` from another server collides with the nick it holds. A Hydra session is one
  user whatever its connections: a collision kills it whole.
- **Topics.** On equal TS the newer topic time wins.

The client layer shows these outcomes as IRCu does: the `JOIN`s and server `MODE +o`/`+v` lines of a netjoin, deops
as `MODE -o`, `KICK ... :Net Rider`, `KILL` and `ERROR :Closing Link`.

### Incarnations and restarts

A server's **incarnation** is its start time. An **origin** is a server together with an incarnation, and events,
sequence numbers and message ids belong to an origin. A server that restarts comes back empty (the log is kept in
memory), under a new origin, and catches up from its peers as described above.

The old origin cannot be allowed to leave ghosts. When the others see a server's newer incarnation, one of them
creates a `ServerRestarted` event: users of the dead incarnation are removed (a Hydra or resume session is promoted
or held instead, section 7), late events of the old incarnation are ignored, and the old origin no longer counts for
W. Clients on the restarted server are gone with the process, and the rest of the network sees them leave at once: a
restart is stage 2 of a split with no waiting (section 6). An in-place upgrade (hot reload) is different: the new
process takes over the old one's state and sockets in the same incarnation, so no other server notices
([design/hot-reload.md](design/hot-reload.md)).

Details: [design/split-semantics.md](design/split-semantics.md) ("Stage 2 and the link timers").

## 6. Netsplits in two stages

ircu2 has one kind of split: a link breaks, or its ping times out, and everything behind it is gone from the
clients' view at once. In a mesh that is too eager. A server that is merely slow, or unreachable for a few seconds,
is still a member whose users are fine, and splitting it off costs every user on it a `QUIT`, a reconnect, and a
netjoin, and every channel it touched a TS merge, for nothing.

ircu3 therefore splits in two stages and tells clients only about the second.

```text
  silence of server X
  ───────────────────────────────────────────────────────────────────────────────▶ time
  0        2 s            about 4 s                                   180 s
  │         │                │                                          │
  │ normal  │ X unreachable  │ stage 1: Partition                       │ stage 2: Netsplit
  │         │ (beacons stop  │  X is cut out of W; X's users stay       │  X's users removed;
  │         │  counting)     │  shown as soft users; no QUIT            │  clients see *.net *.split
  │         │                │                                          │
  │         │                │◀── X may return: silent Merge, ─────────▶│  X returns: netjoin
  │         │                │    nobody sees anything                  │
```

### Stage 1: a lagging or silent server is partitioned, users see nothing

**Onset.** The servers on one side of the mesh agree, through events, on what the network looks like. Each server
judges every other server of its side on its own. A server is *due* for a split once it has been out of the visible
set for `partition_settle_ms` (2 s) in one stretch, or for the reachability timeout plus the settle time (4 s)
within the last 8 s; the second case catches a server that flickers. Once any server is due, the leader of the side
(its lowest server id) creates a `Partition` event naming the servers that remain: those that are visible now and
have been steady. A hub and the leaf behind it that disappear a tick apart go in one `Partition`. A server that is
itself losing packets and sees everyone else flicker partitions itself off alone rather than naming the healthy
servers as gone. A server this node does not hear at all is due only once the rest of what it hears confirms the
silence, by stamps rather than arrival times: some other server's beacon has arrived that was stamped at least the
reachability timeout after the newest stamp the silent server vouches for here (its own latest beacon, or any beacon
it sent on a direct link to this node, relayed ones included). A lossy server's stalled links deliver old beacons in
bursts, and without this check one whose latest beacon just missed a burst looked gone while the others looked fine.
An unconfirmed silence still lets a server partition itself off alone, which takes no one else along.
A server is *visible* here when it is reachable and caught up; this is different from *shown*, below.

**What the `Partition` does.**

- It cuts the lagging servers out of the watermark, so W, checkpoints and memory keep moving for the rest.
  Each server keeps its own branch of the log from the `Partition` on (a *branch* is a side of the mesh that has
  stopped listening to the other).
- It records the channels' state at the fork (the *fork base*), which the later three-way merge compares each side
  against.
- Hydra sessions whose primary is on a cut-off leaf are promoted to a standby on this side (section 7).

**The users stay.** The cut-off servers' users are kept as **soft users**, a **soft split**. They remain in the
state, in their channels, holding their nicks, and clients on this side see no `QUIT` or `PART`. `WHOIS`, `WHO`,
`NAMES`, `LUSERS` and `ISON` still show them, a nick they hold gives `433`, and a message to one is accepted (no
`401`). The client layer follows the set of *shown* servers (the side plus the soft ones) rather than the *visible*
ones. `LINKS`, `MAP` and the netsplit notices follow the same set, so `Net break` appears at stage 2, not at the
`Partition`.

**Soft members and soft kills.** Things keep happening to soft users, and they stand after the heal:

- A soft user is a member of its channels like any other. A `KICK` of one, a `MODE` change that deops it, or a `KILL`
  takes effect immediately. Kicks and mode changes are recorded against the fork base so the merge can tell what this
  side changed. A kill leaves a **soft kill** record (the killer's reason), so the kill still holds when the user's
  own side comes back, even though that side never saw it. A G-line set here removes soft users it matches; at the
  heal it removes the matching users on their own side's copy as well.
- A user who joins a channel that soft users hold meets the existing channel: no op, and `+i`, `+k`, `+l` and bans
  apply. At the heal the timestamps are equal, so the merge is three-way and nobody is deopped or kicked as a Net
  Rider.
- A local `NICK` to a nick that a soft user holds is refused with `433`.

The same holds in reverse: a server that is cut off from the rest partitions the others off on its own side, and its
users see them as soft in turn.

**Heal.** When the lagging server's beacons arrive again the leader of the combined set creates a `Merge`. The
merge is a pure function of the sides' states (an IRCu BURST): each side's state is fetched as a content-addressed
side state, and the result does not depend on the order of the sides. For soft users, the rules are:

1. The user's **own side is authoritative**: its copy of the user, with the nick, modes and channels it held, is taken.
   Copies held only as soft elsewhere are dropped.
2. **Kills stand.** A soft kill record removes the user from the merged state, shown to clients as `Killed (...)`.
3. **Kicks and mode changes made to soft members stand**, and an op or voice change made on each side is merged
   three-way against the fork base.
4. Everything else follows section 5.

The client layer shows only what changed: a `NICK`, modes, a kick that stands. The soft users never left, so there is
no netjoin for them.

**Heal damping.** A server cut off for the second time within 15 minutes is merged back only after 15 s, doubling with
each further cut-off up to `ping_freq_secs`. A link flapping around the timeouts then costs one heal per hold instead
of one every few seconds. The users stay shown meanwhile. Checkpoints and finality continue throughout. The count is
per incarnation, so a restarted server starts afresh. A heal that fails, because a side's offered state ran out before
the `Merge` could use it (a slow reader, a path that keeps coming and going), is held back the same way: no new
attempt for 15 s, doubling to `ping_freq_secs`, with the server still shown.

### Stage 2: the visible netsplit

A `Netsplit` event ends the soft split of the servers it names. It removes their soft users, empties and deletes any
channel they leave empty, and drops them from the soft split. Clients see the split exactly as in IRCu: `QUIT` with
the reason `*.net *.split` (or `<this server> <their server>` when `netsplit` in `[his]` is turned off), operators see
`Net break`, and the P10 side sees one `SQUIT` per split server (section 8). After a `Netsplit`, whoever joins an emptied channel next
recreates it and gets op, and the nicks of the other side are free here. A later heal is a real netjoin: `JOIN`s,
server modes, TS rules and Net Riders as in section 5.

When stage 2 comes:

- **After 2 × `ping_freq_secs` (180 s by default) without hearing the server.** Each server judges this by what it
  hears itself: a soft server is due once no beacon from its current origin has been heard for that long and it is
  not reachable (counted from when this server first saw it soft, if it never heard it). A server that is heard
  again, even if it has not been merged back yet, is never due. Only the leader of the side creates the `Netsplit`
  (but see the goodbye below), so if the leader changes the new leader's own silence counts. This is the mesh's version of ircu2 pinging a server
  link out after twice its class `pingfreq`. `ping_freq_secs` should be the same on every server.
- **At once on a clean shutdown.** A server that shuts down sends `Bye` with the reason `shutdown` on every link first.
  A neighbour that received it names the server in a `Netsplit` as soon as the `Partition` without it is applied on
  its side, a few seconds after the shutdown, whether or not it leads the side. A link that merely drops (end of file, reset) says nothing about whether
  the server is coming back and does not hasten stage 2.
- **A restart.** The old incarnation's users are removed by the `ServerRestarted` event, at once.
- **A configuration change** that removes a server removes its soft users and its soft-kill records.

If one side passes stage 2 and the other does not, the users come back at the heal by the ordinary union rule, and
a kick of such a user made on the side that had already split is not kept. A soft kill's record is.

### Message delivery during a split

Messages are not in the log (section 4), so the rules for them are separate. Two statements hold in every stage.

- **Holding is receive-side only.** A server that receives messages from a server it still shows, but whose
  state changes it has not yet applied (a soft server whose events are still on the way, or a server it has not caught
  up with), **holds** them. It delivers them in order, after the state they depend on, when the heal applies that
  state. Nothing about a held server's messages times out, and the usual timeouts count from the end of the hold.
  The memory for a held server is bounded by `msg_hold_max_bytes` (256 MiB by default) for all its origins together;
  past the cap the oldest messages are dropped and operators get one server notice ("Messages held for ... reached
  ... MiB: dropping the oldest ..."). When the server's stage 2 comes first, the `Netsplit` ends the hold and what is
  still held is dropped.
- **No server buffers its own outgoing messages for later.** A server that is splitting off, or is cut off, does not
  keep what its users send in order to deliver it at the heal. A message goes into the links that are up; what cannot
  be sent over a live link is lost, with the link. This is ircu2's behaviour, where what sits in a link's SendQ is lost
  with the link. In particular, a message to a soft server's user is accepted (no `401`), because the user is
  still shown, even when no live link leads to the server; it is flooded into nothing and lost, and if the server comes
  back before stage 2 nothing explains the loss.

Other bounds on messages in ordinary operation: a message that arrives behind a gap is waited for `msg_gap_timeout_ms`
(2 s), and one whose dependency is still unapplied after `msg_dep_timeout_ms` (10 s) is dropped. No message is delivered
twice.

### Message stream positions

Each server numbers the client messages it originates (`msg_seq`, from 1 for each incarnation), and every receiver
delivers them in that order, once each. A server that has just started, or restarted, does not know where another
server's stream stands: the first message it sees may have overtaken earlier ones on another path, so without more it
waits `msg_gap_timeout_ms` for them before delivering. After a cold start that held the first message from every
other server for about two seconds (a service's first command to a pseudo-user, for example), while every later one
took milliseconds. A hot upgrade carries the message buffer and never had the delay.

Protocol 3 removes the wait. When the peer's `Hello` arrives, which is when a link starts relaying messages, each end
sends `MsgPositions`: for its own server the next `msg_seq` it will give, and for every other server whose stream it
has, the lowest `msg_seq` it may still accept as new. A server relays a message only when it accepts it as new, and
from then on on that link, so nothing below those positions can ever come over it. (The `Hello` itself goes out
earlier, before the link relays anything; positions in it could name a message the link never carries.) For a server whose messages it has never seen, a node takes the lowest
position over all its established links, a link without one (a protocol 2 link, or a peer that has not seen that
server's messages either) counting as "from 1". A first message at that position is delivered at once; one above it
waits the gap timeout for the messages in between only.

Nothing that could still arrive is given up: with the links it has, a node delivers exactly the messages it would have
delivered before, only without waiting for ones that cannot come. The only messages it does not wait for are those
that every one of its neighbours had already passed before it linked with them: they went round the mesh before this
server joined it, as in ircu2, where a server gets what is sent after its link is up and nothing from before. The
frame holds at most one entry per server (and at most 1024), is checked on decode, and its positions are used only for
a server the node has no state for; they change nothing else in how messages are ordered, held or dropped. On a mesh
of 50 servers the frame is a few hundred bytes, once per link.

### What operators and users see

By how long a server X has been silent, with the defaults:

| X silent for | Users on the other servers | Operators | Mesh |
| --- | --- | --- | --- |
| under 2 s | Nothing. | Nothing. | Nothing; W trails by the lag. |
| 2 s | Nothing. | Nothing. | X's beacons stop counting. |
| about 4 s | Nothing. X's users stay shown, messages from them wait. | A `Partition` notice (`SNO_NETWORK`); X appears in `soft_split` in `/summary` and `/state` with a countdown to its `Netsplit`. | Stage 1: `Partition`; W, checkpoints and Hydra promotions go on; probe dials from 4 s. |
| X back before 180 s | Held messages arrive in order after the state they depend on; changes made to its users meanwhile show as `NICK`, `MODE`, `KICK`. No `QUIT`, no `JOIN`. | A `Merge` notice. | Heal, damped to 15 s, 30 s, ... if it keeps happening. |
| 180 s, or at once after a clean shutdown | `QUIT :*.net *.split` for X's users. | `Net break` (`SNO_NETWORK`). | Stage 2: `Netsplit`; X's links close ("Ping timeout") if still open. |
| X back after the `Netsplit` | A netjoin: `JOIN`s and server `MODE +o`/`+v`; Net Riders kicked, collisions killed. | `Net junction`. | Heal. |

For a server that is merely lagging, the timers decide which row applies: lag under the reachability timeout costs
nothing but a late W; lag longer than that but shorter than 180 s costs only late messages; only silence beyond
180 s is a netsplit. Because a `Merge` carries state and not history, the length of a stage-2 split does not make the
heal any slower than its state, and the replay buffer is never involved.

Details: [design/split-semantics.md](design/split-semantics.md) ("Soft split", "Lagging servers and flapping links")
and [operating.md](operating.md#netsplits).

## 7. Hydra sessions

A **Hydra session** is one client session (one nick, one set of channels) that is attached through several servers at
once, so that the failure of one server does not log the user out. It is for clients that choose to speak the
`undernet.org/hydra` extension over TLS, and it is built on the same replicated state: a session is a user record
whose owner is one server.

- **Primary and standbys.** Exactly one connection, the **primary**, may send commands. The others are **standbys**
  (at most three): each receives a full mirror of what the primary receives, with the same message ids, but may send
  nothing but `PING`, `PONG`, `CAP`, `QUIT` and `HYDRA`.
- **Ownership is in the log.** The session's owner is the primary's server. Ownership changes only by an event in
  the total order, and each change raises the session's **generation**, which invalidates the old attach tokens.
- **Promotion.** A standby becomes the primary in three ways: a **voluntary handoff** (`HYDRA HANDOFF`, the old
  primary stops first and then issues the promotion); a `Partition` that cuts off the primary's leaf (stage 1 of a
  split; the standby is promoted at that moment, without waiting for stage 2, and nobody sees a `QUIT`); and a
  `ServerRestarted` for the primary's server. A promotion on a `Partition` happens only when the session's whole hub
  domain (the hubs its primary's server declared as uplinks) is on the promoting side; a split between hubs does not
  move a session, which comes back at the heal. When several standbys qualify, a hash of the session spreads the
  choice.
- **The lease.** A primary on a leaf accepts commands only while it holds a **lease**: a hub that the session's
  uplinks include has confirmed it recently, by an echo of its beacon (an `Echo` frame). The lease is
  `hydra_lease_ms` (3 s) long from the beacon's send time and is kept shorter than the time the mesh needs to
  partition the leaf off, so the old primary stops before another side can promote a standby. A primary on a hub of
  its own uplinks needs no lease. The server that takes a session over waits for the old primary's lease to have run
  out before it accepts commands (a *fence*).
- **An isolated primary.** While the lease is lost, the primary's commands are held silently (up to 100). If the lease
  stays lost longer than the isolation grace (8 s: twice the reachability timeout plus the partition settle time added together, so
  the other side's `Partition`, and the promotion, come first), the
  primary is detached (`HYDRA DETACHED ISOLATED`) and its held commands are dropped. Its server does not show it the
  split as netsplit `QUIT`s meanwhile, so a client building its roster from its primary is not told that users have
  left, when on the standby's side they never did.
- **Resume.** `undernet.org/resume` covers the opposite failure: the client's own connections drop (a network change,
  a sleeping phone). The session is held with no connection and a deadline, and `RESUME <token>` on a new connection,
  to any server, takes it over as a new primary through the same generation rule. `BRB` holds a session on purpose. A
  held session is never promoted.

**Delivery semantics.**

- **Standbys get every message, and clients deduplicate.** Every connection of a session receives each message with the
  same `msgid` (and every `echo-message` echo of the primary's own messages). A client keeps the ids it has shown and
  drops repeats. State changes shown to a session (`JOIN`, `MODE`, `NICK`, ...) carry a derived id the same way, so
  a change only a standby saw during a takeover is not lost.
- **Commands are at most once.** A command goes to the primary and nowhere else. Commands held on a primary that is
  replaced, demoted, detached or isolated are dropped, not replayed on the new primary. A command sent just before a
  failover may therefore be lost.
- **The server does not deduplicate client resends.** There are no idempotency keys. After a failover a client that
  wants to be sure a message ran can send it again, and if the first copy had in fact run (its echo had not reached
  the client yet), the message appears twice. That is the client's trade-off to make. A well-behaved client resends only
  after a real failover, that is, when a promotion has replaced its primary and a message it sent has no echo. It
  never resends after a planned handoff, or after a repeated `HYDRA PRIMARY` on the same connection.

Details: [design/hydra.md](design/hydra.md), [design/resume.md](design/resume.md).

## 8. Services and the P10 gateway

To a P10 network or to services such as GNUWorld, the mesh looks like **one server with the mesh's servers directly
below it**, a flat tree behind the gateway. The gateway itself is the P10 server named in the `[p10]` table of the
signed configuration (`name`, `numeric`). Every member that carries users (hubs, leaves and service members, not
gateway members) is a P10 server of its own directly under it, at the numeric `numeric` plus the member's id, named as
clients see it. Hydra sessions sit on one more server, `hydra.<name>`, at `numeric + 1023`, so a session whose primary
moves between members does not move on the P10 side. The signing tool refuses a configuration whose numerics do not fit
or collide. P10 servers and users behind the link are replicated into the mesh's state as foreign servers and users
owned by the gateway, and inbound P10 operations follow IRCu's strict timestamp rules.

Each mesh user keeps one numnick for as long as it stays on its server. Numnicks are part of the replicated state, so
every gateway projects the same ones: moving the P10 link to another gateway renumbers nobody. A user that resumes on
another member moves to that member's server, which P10 sees as a quit and a new user, as for an IRCu reconnect.
A Hydra promotion changes nothing on the P10 side.

- **Only stage 2 is visible to P10.** A soft split is not a P10 event. The users of a cut-off mesh server are still
  in the state during stage 1, so the P10 side sees nothing. At the `Netsplit` the gateway sends one `SQUIT` of that
  member's server, which takes its users with it on the peer as in an IRCu split, and no `QUIT` per user. A heal
  brings the server back as a netjoin: its `SERVER`, its users and channels, then the end of burst. A gateway that
  loses its hubs, or whose link closes, drops the whole mesh from the P10 side with one `SQUIT` of its own server.
- **One live link at a time.** At most one gateway holds a P10 link at any instant, so a P10 tree never sees two
  introductions of the mesh server. Two rules provide it. The **hub lease** (the same lease as Hydra's) means the
  gateway keeps its link only while a hub of its side confirms it; a gateway cut off from the hubs closes its link and
  squits the mesh's P10 server on its own side before the rest of the mesh drops the P10 side. The **handoff
  fence** makes moving the link to another gateway (a new signed configuration naming it) wait until the old gateway is
  known to have closed its link, or is partitioned off from every other hub that has applied the move. A gateway that
  has just regained a lease relinks only after the lease has held 15 s (`p10_lease_stable_secs`).
- **The `+6` requirement.** The mesh announces its `SERVER` line with the flags `+h6`, and client addresses always go
  to the peer in the base64 IPv6 form. A directly linked P10 server must therefore announce the `6` (IPv6-capable)
  flag, or the link is refused (`IPv6 support (+6) required`) and operators see the reason.
- **The compatibility gate.** Recent ircu2 sends some server-to-server extensions (the TLS fingerprint after `+z`, a
  second `ACCOUNT` when account flags change) only when its `FEATURE NETWORK_FEATURES` is on, because older servers in
  production cannot parse them. The gateway follows the same switch with `network_features` in the `[p10]` table, and
  `network_time` (ircu2's `NETWORK_TIME`, valid only together with `network_features`, with no effect yet). Both are off by
  default, so the gateway sends nothing an older P10 server cannot parse. The setting must equal what the gateway's
  direct peers use: GNUWorld's compile-time `NEW_IRCU_FEATURES` and the P10 hub's `FEATURE NETWORK_FEATURES`. A
  mismatch does not show at the link; it desyncs users, or makes GNUWorld fail on a line. Inbound extensions are
  accepted whatever the setting.
- **SASL.** SASL is normally answered by the mesh's own policy API or a service member. An opt-in relay can instead
  pass a client's `AUTHENTICATE` through the gateway to GNUWorld's cservice. It needs GNUWorld built with
  `NEW_IRCU_FEATURES` and `network_features` on; a stock GNUWorld announces no SASL, and the `sasl` capability is not
  offered.
- **Recommended topology.** One gateway, linked to one P10 hub (an ircu2 server), with GNUWorld and any other P10
  servers behind that hub. Each P10 server gates its output towards older peers with its own feature switch, so the
  gateway only has to match the hub it is directly linked to. Linking GNUWorld straight to the gateway works as well.
- **Services in the mesh.** A service that links as a native service member (section 2) needs no P10 at all. GNUWorld
  and ircu2 servers link through the gateway.

Details: [gateway.md](gateway.md) (setup, compatibility, numerics, hub lease and handoff),
[design/p10-border.md](design/p10-border.md), [design/service-members.md](design/service-members.md).

## 9. Guarantees and non-guarantees

**Converges.**

- Servers that hold the same events hold the same state, and after a heal every server of the merged network does. The merge is a pure function of the sides' states, whatever the order.
- No IRC operation needs a majority or waits for another server, on either side of any partition. Only network
  configuration changes need a majority of the votes.
- A server that comes back, restarts or joins catches up by replay or snapshot with no operator action.
- State changes made to users of a cut-off server by this side (kicks, modes, kills, G-lines) stand after a heal that
  happens in stage 1.

**Ordered.**

- All events are in one total order (stamp order). A state change that is a consequence of another sorts after it.
- Messages from one origin are delivered in the order they were sent, and never before the state they depend on.

**Can be lost.**

- Messages: anything sent into a link that then closes; a message to a soft server's user when no live link leads there;
  a message that waits behind a gap or an unapplied dependency past its timeout; messages held for a server when the
  hold cap is reached, or when its `Netsplit` comes; for a server that has just started, a message that every one of
  its neighbours had passed before linking with it ([Message stream positions](#message-stream-positions)). As in
  ircu2, no server retries a message, and no server buffers its own for later.
- Hydra: commands held on a primary that is replaced, demoted or isolated. A command sent just before a failover.
- Events: an event is durable once one other server has acked it, so a confirmed event survives one server crash, not
  the simultaneous loss of several servers. The history is held in memory, with no on-disk log.
- The signed network configuration a running server holds is kept in memory only. After every server of a network
  restarts at once, each comes back on the unsigned `network.toml` it was started with until the administrator posts
  the signed configuration again. Persisting it is on the [roadmap](roadmap.md).
- Channel and nick state on the losing side of a merge, exactly as IRCu loses it: the newer channel's ops and modes,
  the user a nick collision kills (two servers that accept the same nick at once collide the same way).

**Not guaranteed.**

- No message is delivered twice by the mesh, but a client that resends after a failover can cause a duplicate.
- Stage 2 timing is a judgement of each server about its own silence. Servers may disagree about whether a server is
  "heard" for a short time. Only the side's leader creates the `Netsplit`, except for a server that said goodbye.
- A bound on the history's size. Checkpoints prune it, but none is taken during a long split or while a heal waits
  for side states, so the history grows with the event rate until then ([roadmap](roadmap.md)).

## 10. Glossary

**Ack.** A receiver's confirmation that it holds an event contiguously. The first ack from a direct peer *confirms* the event.

**Adoption.** Taking over another server's state from a snapshot, after verifying its network configuration chain.

**Base state.** The state at the last final event; the log is folded into it up to W.

**Beacon.** A server's periodic heartbeat: its clock, its last event number, its frontier and its branch. Relayed in digests, never stored.

**Branch.** The line of events a side of the mesh follows after a `Partition`, until a `Merge`.

**Bye.** The frame a server sends on each link when it closes it; with the reason `shutdown` it advances stage 2 at once.

**Checkpoint.** A `Merge` with a single side, taken periodically by the branch leader; a point below which history can be pruned.

**Digest.** The frame that carries beacons, each with a short report about its sender.

**Echo.** A hub's immediate acknowledgement of a beacon it just received (frame kind 12). Evidence for leases.

**Event.** A state-changing, stamped, replicated entry of the log.

**Frontier.** The stamp below which a server holds everything; the basis of W.

**Gateway member.** A server of role `gateway` that hosts the P10 link (the binary `ircu3-gateway`).

**Generation.** The version number of a Hydra session's ownership; each promotion raises it and invalidates older tokens.

**Heal.** The reunion of branches by a `Merge`. After stage 2 it is a netjoin; during stage 1 it is invisible.

**HLC (hybrid logical clock).** A clock that follows wall time but never goes back, used to stamp events.

**Hub.** A voting member. Confirms leaves' leases and the gateway's link.

**Incarnation.** A server's start time. Distinguishes one run of a server from the next.

**Leaf.** A member without votes that serves clients and links to hubs.

**Lease.** The time a Hydra primary on a leaf, or the P10 gateway, may act on a hub's recent confirmation.

**Link report.** What a server says about one of its link neighbours in its topology: since when the
link is in its state, its hold-down, and its failing dials.

**Log.** The totally ordered, replicated collection of events that every server holds and applies.

**Merge.** The event that combines the states of branches (or, with a single side, checkpoints one). Its result is a pure function of those states.

**Message.** A client message (`PRIVMSG`, `NOTICE`, ...) flooded outside the log, without storage or retransmission.

**Netsplit (event).** Stage 2 of a split: ends the soft split of the named servers and removes their users.

**Numnick.** A P10 user's short numeric identity (server numeric plus client numeric). Mesh users' numnicks are replicated in the state, so they survive a change of gateway.

**Origin.** A server together with an incarnation; the producer of an event stream.

**P10 gateway.** See *Gateway member*.

**Partition.** Stage 1 of a split: records that servers have been cut off, removes them from W, keeps their users as soft users.

**Preamble.** The first bytes of a mesh link: the protocol versions this build speaks.

**Primary, standby.** The connection of a Hydra session that may send commands, and the passive mirrors of it.

**Probe dial.** A second connection opened alongside a silent link to see whether the peer can still be reached.

**Protocol version.** How frames are laid out on a mesh link; this build speaks protocols 2 and 3. Negotiated per
link from the preambles, and raised in-band after a hot upgrade (renegotiation).

**Reachable.** A server whose beacon has been heard within the reachability timeout.

**Rules version.** The version of the replicated behaviour that all members apply; changes only when every member supports it.

**Service member.** A zero-vote member with a scoped grant, running a service such as a channel service.

**Shown.** What the client layer presents as present: the side of the mesh plus the soft split servers.

**Snapshot.** A state transferred in chunks to a server that is joining or too far behind to replay.

**Soft kill.** The record of a kill made while its target was a soft user, so that the kill still holds when the user's own side comes back.

**Soft user, soft split.** A user of a cut-off server that stays in the state and in clients' view during stage 1, and the state of that.

**Stamp.** The HLC value of an event; compared as (wall time, counter, server, incarnation).

**Visible.** A server that is reachable and whose events up to its latest beacon this server holds. Used for the mesh's own decisions.

**W (stable watermark).** The stamp below which no new event can still arrive; events at or below it are final.
