# Changelog

All notable changes to ircu3 are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/).

## [Unreleased]

The first release. A network starts at rules version 1 and activates rules version 2 once every member advertises it;
this release speaks mesh protocols 2 and 3.

### Added

#### Mesh and replication

- Servers link as a mesh with mutual TLS and pinned certificates, with no spanning tree.
- Every server replicates the network state as a log of events in a total order (a hybrid logical clock stamps the
  events) and applies it deterministically, so servers converge on their own.
- Per-origin ordering with gap requests, beacons for liveness, replay on link-up, peer acknowledgement before an event
  counts as confirmed, bounded replay buffers, and crash restart with a new incarnation and a snapshot fetch.
- Rules versions: every change to replicated behaviour is gated by a numbered version that the network activates as a
  whole once every member supports it.
- Rolling upgrades: the mesh protocol is negotiated per link (this release speaks protocols 2 and 3), and after a hot upgrade
  each link moves to the newest protocol both ends speak in-band, without a reconnect.
- A mesh dashboard, an admin HTTP API and `GET /summary` and `GET /state` for operators.

#### Netsplits

- IRCu split and netjoin semantics on a mesh: far-side users are removed with `*.net *.split` QUITs, and a merge
  follows IRCu's rules (older channel wins, Net Rider kicks, nick collisions kill the loser, topics and modes
  reconcile). Nothing freezes on either side of a split.
- Soft splits: a lagging server keeps its users shown for a while and its changes are held and replayed at the heal; the
  full netsplit follows after twice the ping frequency.
- Checkpoints prune the event history. Flap damping holds down links that keep failing.
- Quorum is derived from the log and recovers automatically; diverged config chains reconcile at a merge.

#### Network configuration

- A signed network configuration (Ed25519) holds the member list, links, network-wide settings, nick jupes,
  operator classes and feature switches. A change needs a majority of votes.
- `ircd network sign` and the admin API to roll out a config; seed bootstrap lets a new server join without a copied
  `network.toml`; commented example configs in `examples/`.

#### IRCu behaviour

- IRCu's command set, numerics, user and channel modes, WHOX, delayed joins, G-lines, jupes, SILENCE, opers and
  privileges, `STATS`, `TRACE`, `OPMODE`, `CLEARMODE`, head-in-sand, DNS and ident lookups, WebIRC, IPcheck, connection
  classes and IRCu's flood protection (with a throttle instead of the kill by default).
- Operators are network-wide and defined by classes in the signed config.
- WebSocket clients (RFC 6455), PROXY protocol and `CF-Connecting-IP` handling.
- Deliberate differences and opt-in extras are listed in `docs/ircu-differences.md`.

#### IRCv3

- Capabilities: `cap-notify`, `message-tags`, `server-time`, `multi-prefix`, `account-notify`, `account-tag`,
  `away-notify`, `chghost`, `echo-message`, `extended-join`, `invite-notify`, `userhost-in-names`, `batch`,
  `labeled-response` and `sasl`.
- Opt-in per network: `setname`, `MONITOR`, bot mode, `standard-replies` and `sts`.

#### Hydra and resume

- Hydra: one session attached through several servers. A standby takes over when the primary's leaf fails, with no
  `QUIT` seen on the side that keeps the session; `HYDRA SERVERS` advises where to attach standbys.
- Resume: `undernet.org/resume` and `BRB` reattach a dropped connection to its session, on the same or another server.
- A Python reference client in `contrib/hydra-client`.

#### Hot reload

- `ircd upgrade` hands every client and mesh connection to a new binary as kernel TLS, with a freeze of a few
  milliseconds and a rollback on failure. Linux 6.14 or newer.

#### Services and ircu2

- The P10 gateway (`ircu3-gateway`) links the mesh to an ircu2 network or to GNUWorld.
- Service members: services as zero-vote mesh members with scoped grants (`crates/service`).
- SASL through a policy service over mutual TLS (compatible with cservice-api), or through a service member or the
  P10 services.
- Registration checks and S-lines against a services server.
- Rules version 2, released and advertised by default (`max_rules_version = 2`): users' TLS client certificate fingerprints (SHA-256, as ircu2
  keeps them) are replicated, updated after a resume or a Hydra promotion, never shown to clients, handed to service
  members with the `user.tls.fingerprint` scope, and sent after `+z` to the P10 side with `network_features`; a
  service may set a channel's modes with its timestamp (`ModeTs`/`OpModeTs`, scope `channel.ts`), as GNUWorld's
  `Mode(chan, "+R", channelTS)`: an older one becomes the channel's without a wipe, a newer one is refused; a heal
  compares channel timestamps in whole seconds, as ircu2's `BURST`, so copies of a channel created in the same second
  merge as an equal TS instead of the later one losing its modes, bans, topic and status and its members riding; a
  service grant with `user.opmode` may list no `oper_classes`, for a service that only sets `+x` and removes `+o`. On
  rules 1 nothing changes on the wire or in the state's encodings, and such a grant is refused. A network activates
  rules 2 by itself once every member advertises it, and never goes back; upgrade service members before hubs, as a
  service member on a rules-1 build halts when the network activates rules 2, and keep `max_rules_version = 1` on a
  member to hold the network on rules 1.
- Rules version 3, unreleased (advertised only under the test-only `allow_unreleased_rules`): a service member's
  pseudo-user has no SILENCE entry or length cap, as ircu2 checks `MAXSILES` and the byte budget only for its own
  users, so a services server's X can silence many flooders at once. Below rules 3 its list is capped as every user's.
- The P10 gateway sends a channel timestamp the mesh lowered outside a net junction (a heal without a netjoin, a
  service's `MODE` with an older timestamp) as a `MODE` carrying it, with every change explicit, instead of a `BURST`,
  which made ircu2 wipe the channel's modes and status.

#### Testing and tooling

- A deterministic simulator with virtual time and injected faults, acceptance scenarios that run on the simulator and
  on Docker containers, an edge-case campaign, and `just ircu2-diff`, which compares a scripted session against a real
  ircu2.
- Golden known-answer tests freeze every replicated encoding.
- Docker images report the version of the commit they were built from: `just docker-build` passes it to
  `docker/Dockerfile` as the build argument `IRCU3_VERSION`, because the build context leaves out `.git`.
