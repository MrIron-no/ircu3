# ircu3

**An IRC server that links as a mesh, not a tree, and still behaves like IRCu.**

ircu3 is an IRC server written from scratch in Rust. Servers form a mesh instead of a spanning tree, so
there is no single link or hub whose loss splits the network. Every server replicates the network state as
a log of events in a total order and applies it deterministically, so the servers converge to the same
state on their own after a netsplit. Clients and operators see IRCu (Undernet's ircu2) behaviour: its
commands, numerics, modes, split and netjoin semantics and operator model.

```text
  Tree (ircu2)                    Mesh (ircu3)

       hub1                       hub1 ────── hub2
      /    \                       │ ╲        ╱ │
   hub2    hub3                    │   ╲    ╱   │
    |        |                     │     hub3   │
  leaf1    leaf2                   │    ╱   ╲   │
                                  leaf1       leaf2

  one broken link splits          any single link or server can fail;
  the network in two              the rest stay connected
```

> ircu3 is pre-release software. It is not ready to run on the open internet; see [Status](#status).

## Why ircu3

- **Mesh instead of tree.** Servers link with mutual TLS, pinned by certificate or public key. No spanning tree to
  repair, no single point of failure.
- **Netsplits that reconcile themselves.** Replicated state is merged by applying the same events in the same
  order everywhere. Clients still see IRCu's `*.net *.split` QUITs and netjoin (older channel wins, Net Rider
  kicks, nick collisions), and nothing freezes on either side of a split. Only network configuration changes need a
  majority.
- **Hydra: sessions that survive a leaf failure.** One session (one nick, its channels) can be attached through
  several servers. When the primary's leaf is cut off, DDoSed or dies, a standby takes over and nobody sees the
  user quit. A `resume` extension is built on the same machinery.
- **Zero-downtime hot reload.** `ircd upgrade` swaps the binary without dropping a client or a mesh link. TLS
  connections are handed to the new process as kernel TLS (kTLS) over a socketpair; the measured freeze is a few
  milliseconds. Linux only.
- **Signed network config.** The member list and network-wide settings are an Ed25519-signed document. Adding or
  removing servers takes a signed config accepted by a majority.
- **IRCu parity, with IRCv3 where it helps.** IRCu's command set, flood protection, IPcheck, G-lines and jupes,
  head-in-sand, DNS and ident lookups and WebIRC, plus IRCv3 `labeled-response`, `batch`, `message-tags`,
  `server-time`, SASL and more. Features beyond ircu2 are opt-in; the few deliberate differences are listed in
  [docs/ircu-differences.md](docs/ircu-differences.md).
- **A bridge to ircu2 and GNUWorld.** The P10 gateway (`ircu3-gateway`) links the mesh to an ircu2 network or to
  GNUWorld services, so a network can migrate gradually.
- **Deterministic by construction.** All server logic is a sans-IO state machine, run in tests by a seeded
  simulator with virtual time and injected faults, and in production by a thin tokio shell. The same acceptance
  scenarios run on the simulator and on real Docker containers, and `just ircu2-diff` compares a scripted
  session against a real ircu2.

## Status

Pre-release. The event core, the mesh with durable replication, channels and the IRCu merge rules, netsplit handling,
signed network config and membership votes, the client layer, hot reload, Hydra and resume, IRCu parity with IRCv3
breadth, the P10 gateway and service members are implemented and tested on a simulator and on Docker. Everything the
network replicates is rules version 1, the version a network starts on; later changes to replicated behaviour ship
as new rules versions, and this build runs rules 2, which a network activates once every member advertises it (see
[Rules versions](docs/operating.md#rules-versions)). Known limits:

- The server is not hardened for untrusted networks. Flood protection follows IRCu, but the rest has not run in
  production: do not put it on the open internet yet.
- The event history in memory is bounded by checkpoints, not by size. A checkpoint is taken every 10 minutes or 50,000
  events, and only while every server of the branch is visible and no heal is under way, so during a split or a heal
  the history grows with the event rate until the next checkpoint.
- A confirmed event survives one server crash, not the simultaneous loss of several.
- The signed network config is kept in memory only: if every server restarts at once, post the signed config
  again (see the [roadmap](docs/roadmap.md)). A server that restarts while any other member runs gets it back.
- Hydra and the P10 gateway depend on a lease from the hubs. A leaf whose round trip to its hubs exceeds about 2.5 s
  (7 s when idle) at the default timings can lose it: its Hydra primary is held, and after 8 s detached
  (`HYDRA DETACHED ISOLATED`) so a standby takes over. Slow or lossy paths need a larger `hydra_lease_ms` and
  `partition_settle_ms`.
- Linux for production. Hot reload needs kernel TLS with rekey support, so Linux 6.14 or newer and the `tls` module;
  macOS builds run without hot reload. FreeBSD is planned (see [docs/roadmap.md](docs/roadmap.md)).

See [docs/operating.md](docs/operating.md#limitations) for the full list, and [docs/known-issues.md](docs/known-issues.md)
for known bugs that are not fixed yet.

## Quick start

You need Rust 1.95 or newer, installed with [rustup](https://rustup.rs) (distribution packages such as Debian
trixie's 1.85 are too old; see [INSTALL.md](INSTALL.md#requirements)), [`just`](https://github.com/casey/just), [`cargo-nextest`](https://nexte.st) and Docker (on a
Linux kernel with the `tls`, `sch_netem` and `nf_tables` modules; `just preflight` checks). The test servers are
built into a Docker image first.

```sh
just test             # unit, property, simulator and scenario suites
just docker-build     # build the ircu3:test image
just irc-up           # 3 hubs + 2 leaves in Docker; prints addresses and test accounts
```

`irc-up` prints each node's TLS and plaintext port and the test SASL accounts (`alice` / `alice-secret`, ...), and
runs until Ctrl-C. The test servers use self-signed certificates, so turn verification off:

```text
/connect -tls -notls_verify 127.0.0.1 <TLS port>      # irssi
```

Connect two clients to different nodes, join the same channel and talk across servers. The network admin UI
(`ircu3-admin`, read-only, with the mesh map) is served at `http://127.0.0.1:8090/`. The Hydra demo (`just hydra-demo`) migrates a live session off a failing leaf. More in
[Try it with an IRC client](docs/operating.md#try-it-with-an-irc-client) and the
[Hydra demo](docs/operating.md#hydra-demo).

For a real deployment, see [INSTALL.md](INSTALL.md); [docs/operating.md](docs/operating.md) is the reference.

## Documentation

| Document | What it covers |
| --- | --- |
| [INSTALL.md](INSTALL.md) | Installing on Linux: requirements, build or Docker image, `/etc/ircu3` layout, systemd units, a first network step by step, checking it, hot-reload upgrades |
| [docs/mesh-protocol.md](docs/mesh-protocol.md) | How the mesh works and why: server roles, links, the replicated event log, two-stage netsplits, Hydra delivery semantics, the P10 gateway, guarantees, glossary |
| [docs/operating.md](docs/operating.md) | Running a server: Linux requirements, `node.toml` reference, `network.toml` and signing, hot reload, admin API, netsplit behaviour, the Docker test network and Hydra demo |
| [docs/gateway.md](docs/gateway.md) | Linking the network to GNUWorld or an ircu2 network: the P10 gateway (`ircu3-gateway`), quickstart, `gateway.toml`, P10 links and the compatibility gate, gateway members, moving and upgrading the gateway |
| [examples/](examples/README.md) | Complete, commented example configs of one network: a hub's and a leaf's `node.toml`, `gateway.toml`, `service.toml` and the signed `network.toml` |
| [docs/ircu-differences.md](docs/ircu-differences.md) | Where ircu3 deliberately differs from ircu2, and the opt-in extras with their switches |
| [docs/testing.md](docs/testing.md) | Test layers, seeds and environment variables, writing scenarios, the ircu2 diff tool |
| [docs/CODEMAP.md](docs/CODEMAP.md) | Where things live, the design rules, and which IRCu source each IRC command follows |
| [docs/roadmap.md](docs/roadmap.md) | What is planned after the first release |
| [docs/design/split-semantics.md](docs/design/split-semantics.md) | IRCu split and netjoin semantics as epoch branches, soft splits |
| [docs/design/hot-reload.md](docs/design/hot-reload.md) | Handover with kTLS, rollback, upgrade protocol |
| [docs/design/hydra.md](docs/design/hydra.md) | Redundant client connections and session migration |
| [docs/design/resume.md](docs/design/resume.md) | The `undernet.org/resume` extension |
| [docs/design/p10-border.md](docs/design/p10-border.md) | The P10 gateway to ircu2 and GNUWorld |
| [docs/design/service-members.md](docs/design/service-members.md) | Services as zero-vote mesh members |
| [docs/design/policy-api.md](docs/design/policy-api.md) | The policy service that answers SASL |
| [docs/design/seed-bootstrap.md](docs/design/seed-bootstrap.md) | Joining a network from a seed peer |
| [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md), [CHANGELOG.md](CHANGELOG.md) | Contributing, reporting a vulnerability, release notes |

## Repository layout

| Path | Role |
| --- | --- |
| `crates/core` | Pure event core: IDs, HLC, events, canonical encoding, state, `apply`, rules versions, ordered log |
| `crates/node` | Sans-IO mesh node: links, replay, acks, liveness and majority, rebase, restart |
| `crates/irc` | Sans-IO IRC layer: line codec, per-client view and diffs, `Server` wrapping a `Node` |
| `crates/host` | The server runtime library: tokio shell, TLS, config files, admin HTTP API, hot reload |
| `crates/ircd` | The server binary (`ircd`): a hub or leaf serving IRC clients, a command line over `crates/host` |
| `crates/gateway` | The P10 gateway binary (`ircu3-gateway`): the gateway member, hosting the link to ircu2 or GNUWorld |
| `crates/p10` | Sans-IO P10 protocol: parsing and rendering, the peer mirror, translation between P10 and mesh state |
| `crates/service` | The library a Rust service links to run as a service member |
| `crates/sim` | Deterministic simulator with virtual time, faults and simulated clients |
| `crates/harness` | `Network` trait with simulator and Docker backends, IRC test client, oracle |
| `crates/admin` | `ircu3-admin`: the optional network admin web UI (mesh map, sign-in, audit log) |
| `crates/scenarios` | Acceptance scenarios, each run on both backends |
| `crates/platform` | OS-specific and unsafe code: kTLS install and rekey, descriptor passing, pidfd, `sd_notify` |
| `examples/` | Commented example configs (`node.toml` of a hub and a leaf, `gateway.toml`, `service.toml`, `network.toml`) |
| `contrib/` | systemd units, the Python Hydra client and the ircu2 diff configuration |
| `docker/`, `spikes/` | Test image and entrypoint; the kTLS handover spike |

`core`, `node`, `irc` and `p10` contain no async, clocks, randomness, I/O or `HashMap`.

## Relationship to ircu2

ircu2 is the behaviour reference: where IRCu defines an answer, ircu3 gives the same one, and
[docs/CODEMAP.md](docs/CODEMAP.md) names the ircu2 source each command follows. Deliberate differences, and
features beyond ircu2 (which are opt-in and off by default), are listed in
[docs/ircu-differences.md](docs/ircu-differences.md). ircu3 links to ircu2 servers and P10 services such as GNUWorld
through its gateway, `ircu3-gateway` (see [P10 gateway](docs/operating.md#p10-gateway-ircu3-gateway)).

## How ircu3 is made

ircu3 is designed by people: its architecture, protocol and behaviour are human decisions. The code is written with
the assistance of AI coding tools, under human direction and review.

## License

GPL-2.0-or-later. See [LICENSE](LICENSE).
